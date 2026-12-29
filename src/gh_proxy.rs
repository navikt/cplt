//! `gh` CLI proxy — command-level filtering for sandboxed agents.
//!
//! Prevents destructive GitHub operations by intercepting `gh` commands
//! before they reach the real binary. Uses a default-deny policy for
//! unknown commands and a three-tier classification:
//!
//! - **Allow**: always permitted (read operations)
//! - **ScopeCheck**: permitted only for the current repository
//! - **Block**: never permitted (destructive/out-of-scope)
//!
//! The proxy is implemented as a shell wrapper placed ahead of the real
//! `gh` in `$PATH`. The wrapper calls back to cplt for policy decisions.

use std::path::{Path, PathBuf};

/// Policy decision for a `gh` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Always allowed — read-only or harmless operations.
    Allow,
    /// Allowed only if targeting the current repository.
    ScopeCheck,
    /// Always blocked — destructive or out-of-scope.
    Block,
    /// Command not in policy table — decision deferred to GatePolicy.unknown_command.
    Unknown,
}

/// Result of evaluating a gh command against the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyResult {
    pub decision: Decision,
    pub reason: &'static str,
}

/// A parsed gh command extracted from argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCommand {
    /// Top-level command group (e.g., "pr", "repo", "api").
    pub command: String,
    /// Subcommand within the group (e.g., "create", "delete").
    /// None for commands that don't have subcommands (e.g., "gh api ...").
    pub subcommand: Option<String>,
    /// The `-R`/`--repo` flag value, with `github.com/OWNER/REPO` reduced to `OWNER/REPO`.
    pub repo_flag: Option<String>,
    /// For `gh api`: the HTTP method (from `-X`/`--method`).
    pub method: Option<String>,
    /// For `gh api`: whether input/field flags are present (`-f`, `-F`, `--field`, `--raw-field`, `--input`).
    pub has_input_flags: bool,
    /// For `gh api`: whether `--input` (file/stdin request body) is present.
    pub has_input_file: bool,
    /// For `gh api`: the endpoint path (e.g., "/repos/owner/repo/pulls").
    pub api_endpoint: Option<String>,
    /// The `--hostname` value, if present. Qualifies a `gh api` `/repos/` path
    /// with the host the request goes to.
    pub hostname: Option<String>,
}

/// The host a scope member is on when its name carries none.
pub const DEFAULT_GH_HOST: &str = "github.com";

/// Gist host that shares the `github.com` token when `gh auth git-credential` runs.
const GIST_HOST: &str = "gist.github.com";

static GH_HOSTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// Set the GitHub hosts the guard accepts (`gh_guard.hosts`), lowercased. Once
/// per process: the launch sets it from the resolved global config, `gh-gate`
/// from the flags baked into its wrapper. A later call is ignored.
// ponytail: process-global, so a test cannot change it; the pure `_for`
// helpers take the list instead.
pub fn set_gh_hosts(hosts: &[String]) {
    let _ = GH_HOSTS.set(hosts.iter().map(|h| h.to_ascii_lowercase()).collect());
}

static GH_EXTENSIONS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// Set the extensions the guard lets run (`gh_guard.allow_extensions`). Once
/// per process, from the flags baked into the `gh-gate` wrapper.
pub fn set_gh_extensions(names: &[String]) {
    let _ = GH_EXTENSIONS.set(names.to_vec());
}

fn gh_extensions() -> &'static [String] {
    GH_EXTENSIONS.get_or_init(Vec::new)
}

/// Whether `word` is a gh built-in top-level command, after alias mapping.
/// `co` is not: it is gh's default user alias for `pr checkout`, and
/// redefinable like any other.
pub fn is_gh_builtin(word: &str) -> bool {
    let word = canonical_command(word);
    word != "co"
        && (GH_COMMANDS.contains(&word) || ["accessibility", "help", "version"].contains(&word))
}

/// Decision for a top-level word that is not a gh built-in, or `None` for a
/// built-in. Such a word is a user alias or an extension. Aliases live in gh
/// config the agent can write, so the guard cannot know what one runs; only
/// extensions the user named in `gh_guard.allow_extensions` run (#1099).
fn non_builtin_decision(command: &str, allowed: &[String]) -> Option<PolicyResult> {
    if is_gh_builtin(command) {
        return None;
    }
    Some(if allowed.iter().any(|n| n == command) {
        PolicyResult {
            decision: Decision::Allow,
            reason: "extension listed in gh_guard.allow_extensions",
        }
    } else {
        PolicyResult {
            decision: Decision::Block,
            reason: "not a gh built-in command: a user alias or extension the guard cannot \
                     resolve. Run the built-in command it stands for (`gh pr checkout`, not \
                     `gh co`); to run an extension, name it with \
                     `cplt config set --force gh_guard.allow_extensions <NAME>`",
        }
    })
}

/// For a listed extension, the argv that runs it as `gh extension exec <name>`.
/// The plain `gh <name>` form runs a same-named user alias when no extension is
/// installed, and aliases live in config the agent can write; `extension exec`
/// ignores aliases and fails when the extension is absent.
///
/// gh reads the first word after `extension exec` as the name, so nothing may
/// precede it: a `-R`/`--repo` before the name comes back as the repository to
/// pin through `GH_REPO`, and any other word there is refused.
pub fn listed_extension_argv(args: &[&str]) -> Option<Result<ExtensionRun, Refusal>> {
    listed_extension_argv_for(args, gh_extensions(), configured_gh_hosts())
}

/// Refusal for a word before a listed extension's name that cannot be carried
/// over to `gh extension exec <name>`.
fn extension_flag_refusal(flag: &str) -> Refusal {
    Refusal {
        headline: format!("'{flag}' before a gh extension name is not allowed."),
        guidance: "The guard runs a listed extension as 'gh extension exec <name>', where \
            only -R/--repo can be carried over. Put other flags after the extension name."
            .to_string(),
        agent_note: &[RESTRICTED, NOTE],
    }
}

/// A listed extension's argv (`extension exec <name> ...`) and the `-R` repo
/// given before the name, if any.
pub type ExtensionRun = (Vec<String>, Option<String>);

fn listed_extension_argv_for(
    args: &[&str],
    listed: &[String],
    hosts: Option<&[String]>,
) -> Option<Result<ExtensionRun, Refusal>> {
    let root = root_command(args).0?;
    let word = args[root];
    if is_gh_builtin(word) || !listed.iter().any(|n| n == word) {
        return None;
    }
    let mut repo = None;
    let mut prefix = args[..root].iter();
    while let Some(&a) = prefix.next() {
        let value = match a {
            "-R" | "--repo" => prefix.next().copied().unwrap_or_default(),
            _ if a.starts_with("--repo=") => &a["--repo=".len()..],
            _ if a.starts_with("-R") => &a["-R".len()..],
            _ => return Some(Err(extension_flag_refusal(a))),
        };
        match extension_repo_pin(value, hosts) {
            Ok(pin) => repo = Some(pin),
            Err(refusal) => return Some(Err(refusal)),
        }
    }
    let mut out = vec!["extension".to_string(), "exec".to_string()];
    out.extend(args[root..].iter().map(ToString::to_string));
    Some(Ok((out, repo)))
}

/// Validate before turning argv into environment variables. The same host is
/// used for the allowlist check and the eventual GH_REPO/GH_HOST pins.
fn extension_repo_pin(value: &str, hosts: Option<&[String]>) -> Result<String, Refusal> {
    let invalid = || Refusal {
        headline: "Invalid -R/--repo value before a gh extension name.".to_string(),
        guidance: "Use '-R OWNER/REPO' or '--repo=HOST/OWNER/REPO'.".to_string(),
        agent_note: &[RESTRICTED, NOTE],
    };
    let url_repo;
    let (host, repo, qualified) = if value.contains("://") || value.starts_with("git@") {
        let (host, repo) = repo_selector_url(value).ok_or_else(invalid)?;
        url_repo = repo;
        (host, url_repo.as_str(), true)
    } else {
        let (host, repo) = split_member(value);
        let host = host.strip_suffix(":443").unwrap_or(host);
        if !valid_shorthand_repo(repo) || crate::config::validate_gh_host(host).is_err() {
            return Err(invalid());
        }
        (host, repo, repo != value)
    };
    if repo.starts_with('-') {
        return Err(invalid());
    }
    let host = extension_hostname(host);
    if extension_hostname(&host) != host {
        return Err(Refusal {
            headline: format!(
                "GitHub host '{host}' in the extension pin would change when gh parses it."
            ),
            guidance: "Use a host without repeated 'www.' prefixes in -R/--repo.".to_string(),
            agent_note: &[RESTRICTED, NOTE],
        });
    }
    if let Some(hosts) = hosts
        && !hosts
            .iter()
            .any(|allowed| extension_hostname(allowed) == host)
    {
        return Err(Refusal {
            headline: format!("GitHub host '{host}' in -R/--repo is outside gh_guard.hosts."),
            guidance: format!("Use a configured host: {}.", hosts.join(", ")),
            agent_note: &[RESTRICTED, NOTE],
        });
    }
    if qualified {
        Ok(format!("{host}/{repo}"))
    } else {
        Ok(repo.to_string())
    }
}

fn valid_repo_component(s: &str) -> bool {
    !s.is_empty()
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_repo_path(repo: &str) -> bool {
    repo.split_once('/')
        .is_some_and(|(owner, name)| valid_repo_component(owner) && valid_repo_component(name))
}

fn valid_shorthand_repo(repo: &str) -> bool {
    valid_repo_path(repo) && !repo.ends_with(".git")
}

fn repo_selector_url(value: &str) -> Option<(&str, String)> {
    let (host, path) = repo_selector_url_parts(value)?;
    if crate::config::validate_gh_host(host).is_err() {
        return None;
    }
    // gh decodes the URL path before splitting it and removing one clone suffix.
    let decoded = percent_decode(path);
    let path = decoded.trim_matches('/');
    let repo = path.strip_suffix(".git").unwrap_or(path);
    valid_repo_path(repo).then(|| (host, repo.to_string()))
}

fn extension_hostname(host: &str) -> String {
    let host = host.to_ascii_lowercase();
    host.strip_prefix("www.").unwrap_or(&host).to_string()
}

/// A selector names a repository, not a transport endpoint. Check the raw
/// authority before dropping userinfo and a valid transport port from the pin.
fn repo_selector_url_parts(value: &str) -> Option<(&str, &str)> {
    // Validate escapes before dropping the query, fragment, or userinfo.
    if value.bytes().any(|b| b.is_ascii_control())
        || !value.split('%').skip(1).all(|s| {
            s.as_bytes()
                .get(..2)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return None;
    }
    let remote = value.split(['?', '#']).next()?;
    if let Some(rest) = remote.strip_prefix("git@") {
        return rest.split_once(':');
    }
    let (scheme, rest) = remote.split_once("://")?;
    if !matches!(
        scheme,
        "https" | "http" | "ssh" | "git" | "git+https" | "git+ssh"
    ) {
        return None;
    }
    let (authority, path) = rest.split_once('/')?;
    let authority = if let Some((user, host)) = authority.rsplit_once('@') {
        if !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b))
        {
            return None;
        }
        host
    } else {
        authority
    };
    let host = if let Some((host, port)) = authority.split_once(':') {
        if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() {
            return None;
        }
        host
    } else {
        authority
    };
    Some((host, path))
}

fn configured_gh_hosts() -> Option<&'static [String]> {
    GH_HOSTS.get().map(Vec::as_slice)
}

fn default_gh_hosts() -> &'static [String] {
    static DEFAULT: std::sync::LazyLock<[String; 1]> =
        std::sync::LazyLock::new(|| [DEFAULT_GH_HOST.to_string()]);
    &*DEFAULT
}

/// The GitHub hosts the guard accepts; `["github.com"]` unless configured.
pub fn gh_hosts() -> &'static [String] {
    configured_gh_hosts().unwrap_or_else(default_gh_hosts)
}

static GH_CONFIG_DIR_PIN: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
static GH_XDG_DATA_HOME_PIN: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Set the `XDG_DATA_HOME` that puts gh's data dir (where extensions live)
/// where it was at launch. Once per process, like [`set_gh_config_dir`].
pub fn set_gh_xdg_data_home(dir: &Path) {
    let _ = GH_XDG_DATA_HOME_PIN.set(dir.to_path_buf());
}

/// Set gh's config dir as located at launch. Once per process: `gh-gate` sets
/// it from the flag baked into its wrapper. A later call is ignored.
pub fn set_gh_config_dir(dir: &Path) {
    let _ = GH_CONFIG_DIR_PIN.set(dir.to_path_buf());
}

/// Point a real `gh` the gate runs at the config dir captured at launch.
///
/// `GH_CONFIG_DIR` (then `XDG_CONFIG_HOME`, then `HOME`) picks the
/// `config.yml` gh reads aliases and `http_unix_socket` from, and the agent
/// sets all three. An agent-written config could define aliases, or route the gate's own lookups and the token it attaches
/// to a socket the agent listens on. `GH_CONFIG_DIR` outranks the other two.
/// gh's data dir is pinned the same way through `XDG_DATA_HOME`, the only
/// variable gh reads for it: extensions run from it with the token the gate
/// attaches.
pub fn pin_gh_config(cmd: &mut std::process::Command) {
    if let Some(dir) = GH_CONFIG_DIR_PIN.get() {
        cmd.env("GH_CONFIG_DIR", dir);
    }
    if let Some(dir) = GH_XDG_DATA_HOME_PIN.get() {
        cmd.env("XDG_DATA_HOME", dir);
    }
}

/// Whether the github.com token cplt cached may go to this approved `gh` exec.
///
/// `gh` sends `GH_TOKEN` to github.com and to every `*.ghe.com` tenant, so it
/// must not ride along to a command aimed at another configured host: a
/// non-github.com pin or a `--hostname` naming one. `auth git-credential`, whose
/// host arrives on stdin, is decided strictly by
/// [`credential_stdin_allows_github_token`], so this helper fails closed for it.
/// A `--hostname` (or `-h` under `gh auth`) naming any host but github.com
/// gets no token, whatever `gh_guard.hosts` says.
#[must_use]
pub fn github_token_allowed(args: &[&str], pin: Option<&str>, host_pin: Option<&str>) -> bool {
    github_token_allowed_for(args, pin, host_pin, gh_hosts())
}

/// Why [`github_token_allowed`] said no, for the notice `exec_real` prints.
/// Takes the same inputs and checks in the same order of cause, so the text
/// names the real reason rather than guessing from argv alone.
#[must_use]
pub fn token_withheld_reason(
    args: &[&str],
    pin: Option<&str>,
    host_pin: Option<&str>,
) -> Option<&'static str> {
    token_withheld_reason_for(args, pin, host_pin, gh_hosts())
}

fn token_withheld_reason_for(
    args: &[&str],
    pin: Option<&str>,
    host_pin: Option<&str>,
    hosts: &[String],
) -> Option<&'static str> {
    let foreign = |h: &str| is_foreign_token_pin(h, hosts);
    let (named, ambiguous) = scan_hostnames(args);
    // git runs `store` and `erase` after every HTTPS auth, and the helper never
    // takes the token, so a notice would be noise or wrong.
    if is_auth_git_credential_request(args) {
        return None;
    }
    // Judge the pin by its parsed host, not a substring of the repo name.
    let pin_names_tenant = |p: &str| foreign_pin_host(p).is_some_and(names_token_tenant);
    Some(
        if pin.and_then(foreign_pin_host).is_some_and(foreign) || pin.is_some_and(pin_names_tenant)
        {
            "GitHub token withheld: this repository is pinned to a non-github.com GitHub host."
        } else if host_pin.is_some_and(|h| foreign(h) || names_token_tenant(h)) {
            "GitHub token withheld: the pinned GitHub host is not github.com."
        } else if ambiguous {
            "GitHub token withheld: cplt could not read the host in these `gh auth` arguments."
        } else if named
            .iter()
            .any(|h| !h.eq_ignore_ascii_case(DEFAULT_GH_HOST))
        {
            "GitHub token withheld: --hostname names a non-github.com host."
        } else if args.iter().any(|a| decode_stable(a).is_none()) {
            "GitHub token withheld: cplt could not decode an argument (failing closed)."
        } else if any_templated_host(args) {
            "GitHub token withheld: a placeholder ({owner}, {repo}, {branch}) in the gh api endpoint could choose the host."
        } else if url_withhold_words(args)
            .iter()
            .any(|a| non_ascii_host(a, false))
        {
            "GitHub token withheld: a URL names a host with non-ASCII characters. Use --body-file for text that contains one."
        } else if repo_flag_non_ascii(args) {
            "GitHub token withheld: a repository (-R/--repo or operand) names a host with non-ASCII characters (HOST/OWNER/REPO or git@HOST:OWNER/REPO)."
        } else if args.iter().any(|a| names_token_tenant(a)) {
            "GitHub token withheld: an argument mentions a non-github.com GitHub host (ghe.com / github.localhost). Use --body-file for text that names one."
        } else {
            "GitHub token withheld: this command could reach a non-github.com GitHub host."
        },
    )
}

fn github_token_allowed_for(
    args: &[&str],
    pin: Option<&str>,
    host_pin: Option<&str>,
    hosts: &[String],
) -> bool {
    if is_auth_git_credential_request(args) {
        return false;
    }
    let foreign = |h: &str| is_foreign_token_pin(h, hosts);
    // A GH_TOKEN pin naming a tenant, or any argv element naming one, withholds
    // the token: see [`names_token_tenant`].
    !(pin.and_then(foreign_pin_host).is_some_and(foreign)
        || pin.is_some_and(names_token_tenant)
        || host_pin.is_some_and(|h| foreign(h) || names_token_tenant(h))
        // Any named host but github.com: GHES never needs this token, and a
        // tenant would receive it (#1049). Every named host counts, not just
        // the one gh keeps; and a `gh auth` argv the scan cannot read gets no
        // token either.
        || {
            let (named, ambiguous) = scan_hostnames(args);
            ambiguous || named.iter().any(|h| !h.eq_ignore_ascii_case(DEFAULT_GH_HOST))
        }
        || arg_names_untrusted_host(args)
        // These iterate every host in hosts.yml without `--hostname`, tenants
        // included; `exec_real` adds `--hostname github.com` via
        // [`pin_auth_hostname`] so the token can ride along.
        || (auth_host_subcommand(args).is_some() && scan_hostnames(args).0.is_empty()))
}

/// Extension pins use normalized hosts; other pins can retain the configured spelling.
fn is_foreign_token_pin(host: &str, hosts: &[String]) -> bool {
    !host.eq_ignore_ascii_case(DEFAULT_GH_HOST)
        && (host_allowed(host, hosts)
            || hosts
                .iter()
                .any(|allowed| extension_hostname(allowed).eq_ignore_ascii_case(host)))
}

/// Index of a `gh auth` subcommand that, with no `--hostname`, acts on every
/// host in hosts.yml (gh 2.105 `--help`: all of them take `-h/--hostname`).
fn auth_host_subcommand(args: &[&str]) -> Option<usize> {
    const SUBS: &[&str] = &[
        "status",
        "refresh",
        "setup-git",
        "switch",
        "logout",
        "token",
    ];
    let (root, _) = root_command(args);
    let i = root.filter(|&i| args[i] == "auth")? + 1;
    args.get(i).filter(|s| SUBS.contains(s)).map(|_| i)
}

/// `args` with `--hostname github.com` after the `gh auth` subcommand, when it
/// names no host and would otherwise send `GH_TOKEN` to every host (#1070).
#[must_use]
pub fn pin_auth_hostname(args: &[&str]) -> Option<Vec<String>> {
    let i = auth_host_subcommand(args)?;
    let (named, ambiguous) = scan_hostnames(args);
    if !named.is_empty() || ambiguous {
        return None;
    }
    let mut out: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
    out.insert(i + 1, DEFAULT_GH_HOST.into());
    out.insert(i + 1, "--hostname".into());
    Some(out)
}

/// Whether `s` mentions `github.localhost` or `ghe.com` anywhere.
///
/// go-gh `auth.TokenForHost` sends `GH_TOKEN` to github.com, `*.ghe.com`
/// tenants and `github.localhost`/`*.github.localhost`; every other host
/// (bare `localhost` included) is GHES and reads `GH_ENTERPRISE_TOKEN`. So
/// only a tenant can receive the token by mistake. Finding which argument gh
/// reads as a host failed review five times (#1070: attached short flags,
/// bool clusters, re-encoding), so this is a plain substring match with no
/// boundary checks. A title or body that mentions either string also withholds
/// the token; that is the safe direction, and `--body-file` avoids it.
fn names_token_tenant(s: &str) -> bool {
    // Undecodable: fail closed rather than guess how many rounds gh applies.
    let Some(decoded) = decode_stable(s) else {
        return true;
    };
    // Unicode lowercase as Go's strings.ToLower, which maps U+0130 `İ` to `i`
    // where Rust yields `i` plus a combining dot.
    let decoded = decoded.replace('\u{130}', "i").to_lowercase();
    decoded.contains("github.localhost") || decoded.contains("ghe.com")
}

/// Percent-decode until stable. gh and Go's url package may decode more than
/// once (`%25C4` -> `%C4` -> byte). `None`: still changing after 4 rounds.
fn decode_stable(s: &str) -> Option<String> {
    let mut decoded = s.to_string();
    for _ in 0..4 {
        let next = percent_decode(&decoded);
        if next == decoded {
            return Some(decoded);
        }
        decoded = next;
    }
    None
}

/// Whether any argument names a tenant, a non-ASCII host or a templated URL
/// host. Each withholds the github.com token; `exec_real` says so in one line.
#[must_use]
pub fn arg_names_untrusted_host(args: &[&str]) -> bool {
    args.iter().any(|a| names_token_tenant(a))
        || url_withhold_words(args)
            .iter()
            .any(|a| non_ascii_host(a, false))
        || any_templated_host(args)
        || repo_flag_non_ascii(args)
}

/// Whether any `gh api` argument lets a placeholder choose a host. The
/// no-scheme clauses apply to every positional word: a `-F owner={owner}` field
/// or a `--jq` filter is a value, not a URL (the documented graphql idiom).
fn any_templated_host(args: &[&str]) -> bool {
    if !is_api(args) {
        return false;
    }
    let values = api_flag_values(args);
    args.iter()
        .enumerate()
        .any(|(i, a)| templated_host(a, !values.contains(&i)))
}

/// Indices of words that are flags or the values of gh api's value-taking
/// flags. Everything else is checked as a possible endpoint, so fails closed:
/// an unknown flag consumes no value, and a short cluster such as `-iX GET` or
/// `-iXGET` gives its value letter the rest of the word or the next word.
fn api_flag_values(args: &[&str]) -> Vec<usize> {
    const LONG: &[&str] = &[
        "--method",
        "--header",
        "--raw-field",
        "--field",
        "--jq",
        "--template",
        "--input",
        "--preview",
        "--hostname",
        "--cache",
    ];
    const SHORT: &[char] = &['X', 'H', 'f', 'F', 'q', 't', 'p'];
    let Some(root) = root_command(args).0 else {
        return Vec::new();
    };
    let mut out: Vec<usize> = (0..=root).collect();
    let mut i = root + 1;
    while i < args.len() {
        let a = args[i];
        if a == "--" {
            out.push(i);
            break;
        }
        let takes_next = flag_takes_next(a, SHORT, LONG);
        if a.len() > 1 && a.starts_with('-') {
            out.push(i);
        }
        if takes_next && i + 1 < args.len() {
            out.push(i + 1);
            i += 1;
        }
        i += 1;
    }
    out
}

/// Words whose non-ASCII URL host withholds the token. gh attaches the token
/// by request host, and only the `gh api` endpoint (or `--hostname`, checked
/// separately) sends it to a raw host, so for other commands a URL in a flag
/// value (`--body "«https://nav.no»"`) cannot choose where it goes (#1119).
/// Every `gh api` word, every operand and every repository selector still
/// counts: gh derives the host from URL operands (`gh pr view URL`). Tenant
/// names are matched in every word by [`names_token_tenant`].
fn url_withhold_words<'a>(args: &[&'a str]) -> Vec<std::borrow::Cow<'a, str>> {
    if is_api(args) {
        return args.iter().map(|a| (*a).into()).collect();
    }
    let mut out = repo_selector_values(args);
    out.extend(positional_operands(args).into_iter().map(Into::into));
    out
}

/// Words gh reads as a host: the `gh api` endpoint and repository selectors.
/// Prose in a `--body` that merely contains a URL is not one (`«https://nav.no»`).
fn host_words<'a>(args: &[&'a str]) -> Vec<std::borrow::Cow<'a, str>> {
    let mut out = repo_selector_values(args);
    if is_api(args) {
        let values = api_flag_values(args);
        out.extend(
            args.iter()
                .enumerate()
                .filter(|(i, _)| !values.contains(i))
                .map(|(_, a)| (*a).into()),
        );
    } else {
        // A positional URL is read as a host (`gh pr view https://HOST/o/r/pull/1`).
        out.extend(
            positional_operands(args)
                .into_iter()
                .filter(|a| {
                    a.split_once("://")
                        .is_some_and(|(s, _)| !s.contains(|c: char| c.is_ascii_whitespace()))
                })
                .map(Into::into),
        );
    }
    out
}

/// Long flags that consume the next word for a `(command, subcommand)`.
/// Unlisted flags consume nothing, so their value is checked as an operand.
fn subcommand_long_value_flags(command: &str, subcommand: Option<&str>) -> &'static [&'static str] {
    match (command, subcommand) {
        ("repo", Some("view")) => &["--repo", "--branch", "--json", "--jq", "--template"],
        ("repo", Some("clone")) => &["--upstream-remote-name"],
        ("repo", Some("fork")) => &["--remote-name", "--org", "--fork-name"],
        ("secret", Some("list")) => &[
            "--repo",
            "--app",
            "--env",
            "--org",
            "--json",
            "--jq",
            "--template",
        ],
        ("variable", Some("list" | "get")) => {
            &["--repo", "--env", "--org", "--json", "--jq", "--template"]
        }
        // Gated subcommands: every non-boolean flag in cli/cli b546819
        // (pkg/cmd/{pr,issue,label}), plus `--repo`.
        ("pr", Some("checkout")) => &["--repo", "--branch", "--worktree"],
        ("pr", Some("create")) => &[
            "--repo",
            "--title",
            "--body",
            "--body-file",
            "--base",
            "--head",
            "--reviewer",
            "--assignee",
            "--label",
            "--project",
            "--milestone",
            "--recover",
            "--template",
        ],
        ("pr" | "issue", Some("comment")) | ("pr", Some("review")) => {
            &["--repo", "--body", "--body-file"]
        }
        ("pr", Some("edit")) => &[
            "--repo",
            "--title",
            "--body",
            "--body-file",
            "--base",
            "--add-reviewer",
            "--remove-reviewer",
            "--add-assignee",
            "--remove-assignee",
            "--add-label",
            "--remove-label",
            "--add-project",
            "--remove-project",
            "--milestone",
        ],
        ("pr", Some("ready" | "update-branch")) => &["--repo"],
        ("pr" | "issue", Some("reopen")) | ("pr", Some("close")) => &["--repo", "--comment"],
        ("pr", Some("merge")) => &[
            "--repo",
            "--body",
            "--body-file",
            "--subject",
            "--match-head-commit",
            "--author-email",
        ],
        ("issue", Some("create")) => &[
            "--repo",
            "--title",
            "--body",
            "--body-file",
            "--assignee",
            "--label",
            "--project",
            "--milestone",
            "--recover",
            "--template",
            "--type",
            "--parent",
            "--blocked-by",
            "--blocking",
        ],
        ("issue", Some("edit")) => &[
            "--repo",
            "--title",
            "--body",
            "--body-file",
            "--add-assignee",
            "--remove-assignee",
            "--add-label",
            "--remove-label",
            "--add-project",
            "--remove-project",
            "--milestone",
            "--type",
            "--parent",
            "--add-sub-issue",
            "--remove-sub-issue",
            "--add-blocked-by",
            "--remove-blocked-by",
            "--add-blocking",
            "--remove-blocking",
        ],
        ("issue", Some("close")) => &["--repo", "--comment", "--duplicate-of", "--reason"],
        ("issue", Some("develop")) => &[
            "--repo",
            "--branch-repo",
            "--base",
            "--name",
            "--worktree",
            "--issue-repo",
        ],
        ("label", Some("create")) => &["--repo", "--description", "--color"],
        ("label", Some("edit")) => &["--repo", "--description", "--color", "--name"],
        _ => &[
            "--repo",
            "--title",
            "--body",
            "--notes",
            "--search",
            "--body-file",
            "--assignee",
            "--label",
            "--base",
            "--head",
            "--milestone",
            "--reviewer",
            "--project",
            "--add-label",
            "--remove-label",
            "--subject",
            "--description",
            "--json",
            "--jq",
            "--template",
        ],
    }
}

/// Operands after the subcommand of a non-`gh api` command. Flag arity comes
/// from the same per-subcommand tables `parse_command` uses for `-R`; when
/// unsure, a word is not consumed, so it is checked as an operand.
fn positional_operands<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let Some(root) = root_command(args).0 else {
        return Vec::new();
    };
    let command = args[root];
    let rest = &args[root + 1..];
    let sub = find_subcommand_hint(command, rest);
    let (short, long) = (
        subcommand_short_value_flags(command, sub),
        subcommand_long_value_flags(command, sub),
    );
    let mut out = Vec::new();
    let mut seen_sub = false;
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i];
        if a == "--" {
            out.extend(&rest[i + 1..]);
            break;
        }
        let takes_next = if a.len() > 1 && a.starts_with('-') {
            flag_takes_next(a, short, long)
        } else {
            if seen_sub || sub.is_none() {
                out.push(a);
            }
            seen_sub = true;
            false
        };
        i += 1 + usize::from(takes_next);
    }
    out
}

/// Values of `-R`/`--repo`: only there does a scheme-less `HOST/OWNER/REPO` or
/// scp `user@HOST:OWNER/REPO` name a host.
fn repo_flag_values<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if *a == "-R" || *a == "--repo" {
            out.extend(it.next().copied());
        } else if let Some(v) = a.strip_prefix("--repo=") {
            out.push(v);
        } else if let Some(v) = a.strip_prefix("-R") {
            out.push(v.strip_prefix('=').unwrap_or(v));
        }
    }
    out
}

/// Whether `-R`/`--repo` words, read without regard to flag arity, name more
/// than one repository, or name one the parser did not take as the selector.
/// Fails closed when a value-flag table is wrong or incomplete.
fn repo_selector_ambiguous(args: &[&str], parsed: Option<&str>) -> bool {
    if is_api(args) {
        return false;
    }
    let mut seen: Vec<&str> = repo_flag_values(args);
    // `R` anywhere in a short cluster (`-dR x`, `-dRx`), whatever the parser
    // thought the word was: a missing value-flag entry must not pick the repo.
    for (i, a) in args.iter().enumerate() {
        let Some(cluster) = a.strip_prefix('-').filter(|c| !c.starts_with('-')) else {
            continue;
        };
        let Some(pos) = cluster.find('R') else {
            continue;
        };
        if pos == 0 || !cluster[..pos].bytes().all(|b| b.is_ascii_alphanumeric()) {
            continue; // `-R…` is in repo_flag_values; `- Remove` is prose
        }
        let v = &cluster[pos + 1..];
        let v = v.strip_prefix('=').unwrap_or(v);
        seen.extend(if v.is_empty() {
            args.get(i + 1).copied()
        } else {
            Some(v)
        });
    }
    seen.extend(develop_repo_selectors(args));
    if !seen.is_empty() && parsed.is_none() {
        return true;
    }
    seen.extend(parsed);
    seen.sort_unstable();
    seen.dedup();
    seen.len() > 1
}

/// Values of `gh issue develop --issue-repo/-i` and `--branch-repo`, which
/// name repositories besides `-R` (cli/cli b546819, pkg/cmd/issue/develop).
/// They go through the same agreement check, so each must equal the gated repo.
/// No other gated subcommand takes a repository in a flag: `pr create --head
/// owner:branch` names a head branch for a PR opened in the gated repo.
fn develop_repo_selectors<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let Some(root) = root_command(args).0 else {
        return Vec::new();
    };
    if args[root] != "issue" || find_subcommand_hint("issue", &args[root + 1..]) != Some("develop")
    {
        return Vec::new();
    }
    let short = subcommand_short_value_flags("issue", Some("develop"));
    let mut out = Vec::new();
    for (i, a) in args.iter().enumerate() {
        let next = || args.get(i + 1).copied();
        if matches!(*a, "--issue-repo" | "--branch-repo") {
            out.extend(next());
        } else if let Some(v) = a
            .strip_prefix("--issue-repo=")
            .or_else(|| a.strip_prefix("--branch-repo="))
        {
            out.push(v);
        } else if let Some(c) = a.strip_prefix('-').filter(|c| !c.starts_with('-'))
            && let Some(('i', attached)) = scan_short_cluster(c, short)
        {
            out.extend(attached.or_else(next));
        }
    }
    out
}

/// Flags whose value gh resolves as an issue number or URL, taking the
/// repository from a URL (cli/cli b546819: `ResolveIssueRef`, and
/// `ParseIssueFromArg` for `--duplicate-of`).
const ISSUE_REF_FLAGS: &[&str] = &[
    "--parent",
    "--add-sub-issue",
    "--remove-sub-issue",
    "--blocked-by",
    "--blocking",
    "--add-blocked-by",
    "--remove-blocked-by",
    "--add-blocking",
    "--remove-blocking",
    "--duplicate-of",
];

/// Whether every URL a non-`gh api` command passes as an operand or as an
/// issue-reference flag value names `member`. gh's PR and issue finders take
/// the repository from an `http(s)` URL operand before `-R` and `GH_REPO`, so
/// the pinned repository is only the target when they agree. A word that
/// starts like a URL but does not parse to host, owner and repo fails closed.
fn operands_name_only(args: &[&str], cmd: &ParsedCommand, member: &str) -> bool {
    if cmd.command == "api" {
        return true;
    }
    let mut words = positional_operands(args);
    let mut refs = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if ISSUE_REF_FLAGS.contains(a) {
            refs.extend(args.get(i + 1).copied());
        } else if let Some((flag, v)) = a.split_once('=')
            && ISSUE_REF_FLAGS.contains(&flag)
        {
            refs.push(v);
        }
    }
    // Most of these are pflag string slices, split as CSV. Dropping quotes and
    // splitting on every comma yields each CSV field or a finer piece of it,
    // so no URL hides inside a field; a URL that is not a whole piece fails.
    let pieces: Vec<String> = refs
        .iter()
        .flat_map(|v| {
            v.replace('"', "")
                .split(',')
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect();
    for p in &pieces {
        let lower = p.to_ascii_lowercase();
        let at = lower
            .find("http:")
            .into_iter()
            .chain(lower.find("https:"))
            .min();
        if at.is_some_and(|at| at != 0) {
            return false;
        }
    }
    words.extend(pieces.iter().map(String::as_str));
    words.into_iter().all(|w| {
        let lower = w.to_ascii_lowercase();
        if !lower.starts_with("http:") && !lower.starts_with("https:") {
            return true;
        }
        let Some((_, rest)) = w.split_once("://") else {
            return false;
        };
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host = authority.rsplit('@').next().unwrap_or(authority);
        let host = host.split(':').next().unwrap_or(host);
        let mut seg = path.split('/');
        let (owner, repo) = (seg.next().unwrap_or(""), seg.next().unwrap_or(""));
        !host.is_empty()
            && !owner.is_empty()
            && !repo.is_empty()
            && member_name(host, &format!("{owner}/{repo}")).eq_ignore_ascii_case(member)
    })
}

/// `gh repo` subcommands whose positional operand is a repository, which gh
/// reads with `FromFullName` and so accepts as `HOST/OWNER/REPO`.
const REPO_OPERAND_SUBCOMMANDS: &[&str] = &[
    "view",
    "clone",
    "fork",
    "edit",
    "delete",
    "archive",
    "unarchive",
    "sync",
    "set-default",
];

/// Every value that can name the repository's host: `-R`/`--repo` values (the
/// plain scan plus `parse_command`, which knows clustered `-cR`), and the
/// operands of a `gh repo` subcommand that takes a repository operand.
fn repo_selector_values<'a>(args: &[&'a str]) -> Vec<std::borrow::Cow<'a, str>> {
    let mut out: Vec<std::borrow::Cow<str>> =
        repo_flag_values(args).into_iter().map(Into::into).collect();
    // Host checks must see the original spelling, including clustered flags.
    if let Some(cmd) = parse_command_raw(args) {
        out.extend(cmd.repo_flag.map(Into::into));
        if cmd.command == "repo"
            && let Some(sub) = cmd.subcommand.as_deref()
            && REPO_OPERAND_SUBCOMMANDS.contains(&sub)
        {
            let mut operands = positional_operands(args);
            // `gh repo clone REPO [DIR]`: the second operand is a directory.
            if sub == "clone" {
                operands.truncate(1);
            }
            out.extend(operands.into_iter().map(Into::into));
        }
    }
    out
}

/// Whether a repository selector names a non-ASCII host, in `HOST/O/R` or scp form.
fn repo_flag_non_ascii(args: &[&str]) -> bool {
    repo_selector_values(args).iter().any(|v| {
        let v: &str = v;
        if v.contains("://") {
            return false; // read by non_ascii_host as a URL
        }
        let host = match v.split_once('@') {
            // scp form `user@HOST:O/R` or `user@HOST/O:R`: the host ends at `:` or `/`.
            Some((user, after)) if !user.contains(['/', ':']) => {
                after.split([':', '/']).next().unwrap_or("")
            }
            _ => match v.split_once(':') {
                Some((host, _)) if !host.contains('/') => host,
                _ if v.matches('/').count() == 2 => v.split('/').next().unwrap_or(""),
                _ => return false,
            },
        };
        non_ascii_host(host, true)
    })
}

/// gh expands placeholders only for `gh api`; in a `--body` they are text.
fn is_api(args: &[&str]) -> bool {
    root_command(args).0.is_some_and(|r| args[r] == "api")
}

/// Whether `arg` lets a gh placeholder (`{owner}`, `:repo`, ...) choose a host.
/// gh expands these after the guard reads argv, so a branch or remote name can
/// turn an approved host into any other host, or supply the scheme itself:
/// owner `https:` and branch `evil.ghe.com` make `{owner}//{branch}/user` a URL.
/// So refuse a placeholder in a URL scheme or authority (any brace counts), a
/// placeholder next to `//` when the URL has no literal scheme, and a placeholder in the first segment of an endpoint.
fn templated_host(arg: &str, endpoint: bool) -> bool {
    let lower = arg.to_ascii_lowercase();
    let placeholder = |s: &str| {
        [
            "{owner}", "{repo}", "{branch}", ":owner", ":repo", ":branch",
        ]
        .iter()
        .any(|p| s.contains(p))
    };
    if let Some((scheme, rest)) = lower.split_once("://") {
        let authority = url_authority(rest);
        return placeholder(scheme) || authority.contains(['{', '}']) || placeholder(authority);
    }
    endpoint
        && placeholder(&lower)
        && (lower.contains("//")
            || (!lower.contains(|c: char| c.is_ascii_whitespace())
                && placeholder(lower.split('/').next().unwrap_or(""))))
}

/// The authority of a URL after `://`. ASCII whitespace ends it too, so prose
/// after a URL in a `--body` is not read as part of the host. Unicode
/// whitespace does not: Go's url parser keeps it in the host, so cutting there
/// would check `x` while gh sends the token to `x\u{3000}.gİthub.com`.
fn url_authority(rest: &str) -> &str {
    rest.split(|c: char| matches!(c, '/' | '?' | '#') || c.is_ascii_whitespace())
        .next()
        .unwrap_or("")
}

/// Whether `arg` names a host with a non-ASCII character: a URL's authority,
/// or the whole argument when `whole` (a `--hostname` value). Go folds Unicode
/// (`İ` to `i`, the Kelvin sign to `k`) and punycodes such a host, so no ASCII
/// comparison against github.com can be trusted on it (#1082). Percent escapes
/// are decoded as Go's url package does; still changing after 4 rounds fails
/// closed.
fn non_ascii_host(arg: &str, whole: bool) -> bool {
    if !whole {
        // Every URL in the word, not just the first.
        return arg.split("://").skip(1).any(|rest| {
            non_ascii_host(url_authority(rest).rsplit('@').next().unwrap_or(""), true)
        });
    }
    let host = arg;
    let mut decoded = host.to_string();
    for _ in 0..4 {
        if !decoded.is_ascii() {
            return true;
        }
        let next = percent_decode(&decoded);
        if next == decoded {
            return false;
        }
        decoded = next;
    }
    true
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(v) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn host_allowed(host: &str, hosts: &[String]) -> bool {
    hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
}

/// A scope member's name: `owner/repo` on github.com, the spelling members have
/// always had, and `host/owner/repo` on any other host.
fn member_name(host: &str, repo: &str) -> String {
    if host.eq_ignore_ascii_case(DEFAULT_GH_HOST) {
        repo.to_string()
    } else {
        format!("{}/{repo}", host.to_ascii_lowercase())
    }
}

/// `(host, owner/repo)` of a scope member, the inverse of [`member_name`].
fn split_member(member: &str) -> (&str, &str) {
    match member.split_once('/') {
        Some((host, repo)) if repo.contains('/') => (host, repo),
        _ => (DEFAULT_GH_HOST, member),
    }
}

/// The host of an approved `GH_REPO` pin.
#[must_use]
pub fn pin_host(pin: &str) -> &str {
    split_member(pin.strip_prefix("github.com/").unwrap_or(pin)).0
}

/// Whether `gh_guard.hosts` was explicitly set.
#[must_use]
pub fn hosts_configured() -> bool {
    configured_gh_hosts().is_some()
}

/// Maximum bytes read from `gh auth git-credential` stdin before refusing.
/// A git credential block is a handful of short `key=value` lines (~100 bytes).
pub const MAX_CREDENTIAL_STDIN_BYTES: usize = 64 * 1024;

/// Read a single blank-line-terminated `git credential` block from `reader`,
/// stopping at the first blank line (`\n` or `\r\n`) or EOF without blocking for
/// EOF when the caller keeps the pipe open.
pub fn read_credential_stdin<R: std::io::Read>(reader: R) -> Result<Vec<u8>, String> {
    use std::io::BufRead;

    let mut limited = std::io::BufReader::new(reader.take((MAX_CREDENTIAL_STDIN_BYTES + 1) as u64));
    let mut buf = Vec::new();
    loop {
        let before = buf.len();
        let n = limited
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("failed to read credential input from stdin: {e}"))?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_CREDENTIAL_STDIN_BYTES {
            return Err(format!(
                "credential input exceeds {MAX_CREDENTIAL_STDIN_BYTES} bytes"
            ));
        }
        let line = &buf[before..];
        let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        if trimmed.is_empty() {
            break;
        }
    }
    Ok(buf)
}

fn canonical_github_credential_host(host: &str) -> Option<&'static str> {
    if host.eq_ignore_ascii_case(DEFAULT_GH_HOST) {
        Some(DEFAULT_GH_HOST)
    } else if host.eq_ignore_ascii_case(GIST_HOST) {
        Some(GIST_HOST)
    } else {
        None
    }
}

/// Validate RFC 3986 / Go `net/url` userinfo bytes (rejecting bare `@`, `\`,
/// whitespace, control characters, and malformed `%` escapes).
fn valid_url_userinfo(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
            continue;
        }
        let ok = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
            );
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Extract and validate the host from a `git credential` `url=` attribute.
///
/// Mirrors `gh auth git-credential` (`net/url.Parse` on `url=`) while failing
/// closed on non-HTTPS schemes, malformed URLs, control/backslash characters,
/// ports, or any host other than `github.com` / `gist.github.com`.
fn parse_credential_url_host(url: &str) -> Option<&'static str> {
    if url
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
    {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    let host = match authority.split_once('@') {
        Some((userinfo, host)) => {
            if host.is_empty() || host.contains('@') || !valid_url_userinfo(userinfo) {
                return None;
            }
            host
        }
        None => authority,
    };
    canonical_github_credential_host(host)
}

/// Whether a `gh auth git-credential` stdin block targets `github.com` or
/// `gist.github.com` alone.
///
/// `gh` forwards `GH_TOKEN` to `*.ghe.com` tenants as well as `github.com`, and
/// parses `url=` (which sets/overrides `host=`). Require at least one `host=` or
/// `url=` line, reject malformed URLs, duplicate `host=`/`url=` lines, or any
/// conflicting or non-GitHub host, and allow only `github.com` or
/// `gist.github.com` (ASCII case-insensitive).
#[must_use]
pub fn credential_stdin_allows_github_token(stdin: &[u8]) -> bool {
    let mut seen_host: Option<&'static str> = None;
    let mut saw_host_line = false;
    let mut saw_url_line = false;
    for raw_line in stdin.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if let Some(url_bytes) = line.strip_prefix(b"url=") {
            let Ok(url) = std::str::from_utf8(url_bytes) else {
                return false;
            };
            let Some(host) = parse_credential_url_host(url) else {
                return false;
            };
            if saw_url_line || seen_host.is_some_and(|prev| prev != host) {
                return false;
            }
            saw_url_line = true;
            seen_host = Some(host);
        } else if let Some(host_bytes) = line.strip_prefix(b"host=") {
            let Ok(host) = std::str::from_utf8(host_bytes) else {
                return false;
            };
            let Some(host) = canonical_github_credential_host(host) else {
                return false;
            };
            if saw_host_line || seen_host.is_some_and(|prev| prev != host) {
                return false;
            }
            saw_host_line = true;
            seen_host = Some(host);
        }
    }
    seen_host.is_some()
}

/// The host of an approved `GH_REPO` pin, when it is a configured host other
/// than github.com. The caller then pins `GH_HOST` to it too, so a bare
/// `-R owner/repo` or a `gh api` path resolves on the host the gate checked,
/// and does not hand that host the github.com token.
#[must_use]
pub fn foreign_pin_host(pin: &str) -> Option<&str> {
    let (host, _) = split_member(pin.strip_prefix("github.com/").unwrap_or(pin));
    (!host.eq_ignore_ascii_case(DEFAULT_GH_HOST)).then_some(host)
}

/// Static policy entry mapping (command, subcommand) to a decision.
struct PolicyEntry {
    command: &'static str,
    subcommand: &'static str,
    decision: Decision,
    reason: &'static str,
}

/// Wildcard marker — matches any subcommand for a command group.
const ANY: &str = "*";

/// The compiled policy table. Order does not matter — lookup is by exact match
/// with wildcard fallback.
static POLICY: &[PolicyEntry] = &[
    // ── gh help / version (always allowed) ──
    PolicyEntry {
        command: "help",
        subcommand: ANY,
        decision: Decision::Allow,
        reason: "read-only informational",
    },
    PolicyEntry {
        command: "version",
        subcommand: ANY,
        decision: Decision::Allow,
        reason: "read-only informational",
    },
    // ── gh repo ──
    PolicyEntry {
        command: "repo",
        subcommand: "view",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "set-default",
        decision: Decision::Allow,
        reason: "local git config only",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "gitignore",
        decision: Decision::Allow,
        reason: "read-only templates",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "license",
        decision: Decision::Allow,
        reason: "read-only templates",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "clone",
        decision: Decision::Block,
        reason: "cloning other repos is out of scope",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "create",
        decision: Decision::Block,
        reason: "creating repos is destructive",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "delete",
        decision: Decision::Block,
        reason: "deletes entire repository",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "archive",
        decision: Decision::Block,
        reason: "irreversible state change",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "unarchive",
        decision: Decision::Block,
        reason: "state change on other repos",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "edit",
        decision: Decision::Block,
        reason: "modifies repo settings",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "fork",
        decision: Decision::Block,
        reason: "creates new repo",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "rename",
        decision: Decision::Block,
        reason: "renames repository",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "sync",
        decision: Decision::Block,
        reason: "could overwrite branches",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "deploy-key",
        decision: Decision::Block,
        reason: "credential management",
    },
    PolicyEntry {
        command: "repo",
        subcommand: "autolink",
        decision: Decision::Block,
        reason: "repo settings modification",
    },
    // ── gh pr ──
    PolicyEntry {
        command: "pr",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "view",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "status",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "diff",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "checks",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "checkout",
        decision: Decision::ScopeCheck,
        reason: "modifies local git state",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "create",
        decision: Decision::ScopeCheck,
        reason: "normal agent workflow",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "comment",
        decision: Decision::ScopeCheck,
        reason: "normal agent workflow",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "edit",
        decision: Decision::ScopeCheck,
        reason: "editing PR metadata",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "review",
        decision: Decision::ScopeCheck,
        reason: "adding reviews",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "ready",
        decision: Decision::ScopeCheck,
        reason: "marking draft as ready",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "update-branch",
        decision: Decision::ScopeCheck,
        reason: "updating PR branch",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "close",
        decision: Decision::ScopeCheck,
        reason: "closing PRs",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "reopen",
        decision: Decision::ScopeCheck,
        reason: "reopening PRs",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "merge",
        decision: Decision::Block,
        reason: "merging is a human decision",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "revert",
        decision: Decision::Block,
        reason: "high-impact operation",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "lock",
        decision: Decision::Block,
        reason: "moderation action",
    },
    PolicyEntry {
        command: "pr",
        subcommand: "unlock",
        decision: Decision::Block,
        reason: "moderation action",
    },
    // ── gh issue ──
    PolicyEntry {
        command: "issue",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "view",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "status",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "create",
        decision: Decision::ScopeCheck,
        reason: "agents may create issues",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "comment",
        decision: Decision::ScopeCheck,
        reason: "agents comment on issues",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "edit",
        decision: Decision::ScopeCheck,
        reason: "editing issue metadata",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "close",
        decision: Decision::ScopeCheck,
        reason: "closing issues",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "reopen",
        decision: Decision::ScopeCheck,
        reason: "reopening issues",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "develop",
        decision: Decision::ScopeCheck,
        reason: "creating linked branches",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "delete",
        decision: Decision::Block,
        reason: "destructive — cannot be undone",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "transfer",
        decision: Decision::Block,
        reason: "moves issue to another repo",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "lock",
        decision: Decision::Block,
        reason: "moderation action",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "unlock",
        decision: Decision::Block,
        reason: "moderation action",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "pin",
        decision: Decision::Block,
        reason: "repo-level moderation",
    },
    PolicyEntry {
        command: "issue",
        subcommand: "unpin",
        decision: Decision::Block,
        reason: "repo-level moderation",
    },
    // ── gh release ──
    PolicyEntry {
        command: "release",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "release",
        subcommand: "view",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "release",
        subcommand: "download",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "release",
        subcommand: "verify",
        decision: Decision::Allow,
        reason: "read-only verification",
    },
    PolicyEntry {
        command: "release",
        subcommand: "verify-asset",
        decision: Decision::Allow,
        reason: "read-only verification",
    },
    PolicyEntry {
        command: "release",
        subcommand: "create",
        decision: Decision::Block,
        reason: "publishing releases — human decision",
    },
    PolicyEntry {
        command: "release",
        subcommand: "edit",
        decision: Decision::Block,
        reason: "modifying published releases",
    },
    PolicyEntry {
        command: "release",
        subcommand: "delete",
        decision: Decision::Block,
        reason: "destructive",
    },
    PolicyEntry {
        command: "release",
        subcommand: "delete-asset",
        decision: Decision::Block,
        reason: "destructive",
    },
    PolicyEntry {
        command: "release",
        subcommand: "upload",
        decision: Decision::Block,
        reason: "modifying published releases",
    },
    // ── gh gist ──
    PolicyEntry {
        command: "gist",
        subcommand: "view",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "gist",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "gist",
        subcommand: "clone",
        decision: Decision::Block,
        reason: "out of scope",
    },
    PolicyEntry {
        command: "gist",
        subcommand: "create",
        decision: Decision::Block,
        reason: "out of scope",
    },
    PolicyEntry {
        command: "gist",
        subcommand: "edit",
        decision: Decision::Block,
        reason: "out of scope",
    },
    PolicyEntry {
        command: "gist",
        subcommand: "delete",
        decision: Decision::Block,
        reason: "destructive",
    },
    PolicyEntry {
        command: "gist",
        subcommand: "rename",
        decision: Decision::Block,
        reason: "out of scope",
    },
    // ── gh secret ──
    PolicyEntry {
        command: "secret",
        subcommand: "list",
        decision: Decision::ScopeCheck,
        reason: "repository-scoped read (names only)",
    },
    PolicyEntry {
        command: "secret",
        subcommand: "set",
        decision: Decision::Block,
        reason: "modifying secrets",
    },
    PolicyEntry {
        command: "secret",
        subcommand: "delete",
        decision: Decision::Block,
        reason: "destructive",
    },
    // ── gh variable ──
    PolicyEntry {
        command: "variable",
        subcommand: "list",
        decision: Decision::ScopeCheck,
        reason: "repository-scoped read",
    },
    PolicyEntry {
        command: "variable",
        subcommand: "get",
        decision: Decision::ScopeCheck,
        reason: "repository-scoped read",
    },
    PolicyEntry {
        command: "variable",
        subcommand: "set",
        decision: Decision::Block,
        reason: "modifying CI variables",
    },
    PolicyEntry {
        command: "variable",
        subcommand: "delete",
        decision: Decision::Block,
        reason: "destructive",
    },
    // ── gh run ──
    PolicyEntry {
        command: "run",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "run",
        subcommand: "view",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "run",
        subcommand: "download",
        decision: Decision::Allow,
        reason: "read-only (artifacts)",
    },
    PolicyEntry {
        command: "run",
        subcommand: "watch",
        decision: Decision::Allow,
        reason: "read-only (progress)",
    },
    PolicyEntry {
        command: "run",
        subcommand: "rerun",
        decision: Decision::Block,
        reason: "triggers CI",
    },
    PolicyEntry {
        command: "run",
        subcommand: "cancel",
        decision: Decision::Block,
        reason: "cancels other runs",
    },
    PolicyEntry {
        command: "run",
        subcommand: "delete",
        decision: Decision::Block,
        reason: "destructive",
    },
    // ── gh workflow ──
    PolicyEntry {
        command: "workflow",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "workflow",
        subcommand: "view",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "workflow",
        subcommand: "run",
        decision: Decision::Block,
        reason: "triggers arbitrary code",
    },
    PolicyEntry {
        command: "workflow",
        subcommand: "enable",
        decision: Decision::Block,
        reason: "state change",
    },
    PolicyEntry {
        command: "workflow",
        subcommand: "disable",
        decision: Decision::Block,
        reason: "state change",
    },
    // ── gh label ──
    PolicyEntry {
        command: "label",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "label",
        subcommand: "create",
        decision: Decision::ScopeCheck,
        reason: "agent might create labels",
    },
    PolicyEntry {
        command: "label",
        subcommand: "edit",
        decision: Decision::ScopeCheck,
        reason: "low-risk",
    },
    PolicyEntry {
        command: "label",
        subcommand: "delete",
        decision: Decision::Block,
        reason: "destructive",
    },
    PolicyEntry {
        command: "label",
        subcommand: "clone",
        decision: Decision::Block,
        reason: "cross-repo operation",
    },
    // ── gh cache ──
    PolicyEntry {
        command: "cache",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "cache",
        subcommand: "delete",
        decision: Decision::Block,
        reason: "evicts CI caches",
    },
    // ── gh auth ──
    PolicyEntry {
        command: "auth",
        subcommand: "status",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "auth",
        subcommand: "token",
        decision: Decision::Allow,
        reason: "read-only (may be blocked by block_auth_token policy)",
    },
    // `gh auth setup-git` points `credential.helper` at this verb, so every HTTPS
    // push runs it; without an entry it hit default-deny and push died with
    // "could not read Username" (#396). Ungated by `block_auth_token`: gating it
    // would break push in the default config and would withhold nothing —
    // claude/antigravity/goose can read the token out of the Keychain grant
    // themselves, Copilot's cache sits in its own TMPDIR, and opencode/pi/exec
    // reach whatever `hosts.yml` or `--pass-env` already handed them — in every
    // case the helper reveals nothing the agent could not read directly.
    // `block_auth_token` does not block `auth token` from the shim either:
    // `decide_gh_gate` intercepts it first, so it means "serve the cache once,
    // else report no cached token".
    PolicyEntry {
        command: "auth",
        subcommand: "git-credential",
        decision: Decision::Allow,
        reason: "git credential helper required for HTTPS push",
    },
    PolicyEntry {
        command: "auth",
        subcommand: "login",
        decision: Decision::Block,
        reason: "credential modification",
    },
    PolicyEntry {
        command: "auth",
        subcommand: "logout",
        decision: Decision::Block,
        reason: "credential modification",
    },
    PolicyEntry {
        command: "auth",
        subcommand: "refresh",
        decision: Decision::Block,
        reason: "credential modification",
    },
    PolicyEntry {
        command: "auth",
        subcommand: "setup-git",
        decision: Decision::Block,
        reason: "modifies global git config",
    },
    PolicyEntry {
        command: "auth",
        subcommand: "switch",
        decision: Decision::Block,
        reason: "credential modification",
    },
    // ── gh config ──
    PolicyEntry {
        command: "config",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "config",
        subcommand: "get",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "config",
        subcommand: "set",
        decision: Decision::Block,
        reason: "could change auth behavior",
    },
    PolicyEntry {
        command: "config",
        subcommand: "clear-cache",
        decision: Decision::Allow,
        reason: "harmless",
    },
    // ── gh extension ──
    PolicyEntry {
        command: "extension",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "extension",
        subcommand: "search",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "extension",
        subcommand: "install",
        decision: Decision::Block,
        reason: "downloads and installs code",
    },
    PolicyEntry {
        command: "extension",
        subcommand: "remove",
        decision: Decision::Block,
        reason: "removes extensions",
    },
    PolicyEntry {
        command: "extension",
        subcommand: "upgrade",
        decision: Decision::Block,
        reason: "downloads new code",
    },
    PolicyEntry {
        command: "extension",
        subcommand: "create",
        decision: Decision::Block,
        reason: "out of scope",
    },
    PolicyEntry {
        command: "extension",
        subcommand: "exec",
        decision: Decision::Block,
        reason: "executes arbitrary extension code",
    },
    PolicyEntry {
        command: "extension",
        subcommand: "browse",
        decision: Decision::Block,
        reason: "interactive — not useful for agents",
    },
    // ── gh ssh-key / gh gpg-key ──
    PolicyEntry {
        command: "ssh-key",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "ssh-key",
        subcommand: "add",
        decision: Decision::Block,
        reason: "adds credentials to account",
    },
    PolicyEntry {
        command: "ssh-key",
        subcommand: "delete",
        decision: Decision::Block,
        reason: "removes credentials",
    },
    PolicyEntry {
        command: "gpg-key",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "gpg-key",
        subcommand: "add",
        decision: Decision::Block,
        reason: "adds credentials to account",
    },
    PolicyEntry {
        command: "gpg-key",
        subcommand: "delete",
        decision: Decision::Block,
        reason: "removes credentials",
    },
    // ── gh org ──
    PolicyEntry {
        command: "org",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    // ── Entire-group wildcards ──
    PolicyEntry {
        command: "search",
        subcommand: ANY,
        decision: Decision::Allow,
        reason: "read-only search",
    },
    PolicyEntry {
        command: "ruleset",
        subcommand: ANY,
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "attestation",
        subcommand: ANY,
        decision: Decision::Allow,
        reason: "read-only verification",
    },
    PolicyEntry {
        command: "copilot",
        subcommand: ANY,
        decision: Decision::Allow,
        reason: "Copilot calling itself",
    },
    PolicyEntry {
        command: "project",
        subcommand: "list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "project",
        subcommand: "view",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "project",
        subcommand: "field-list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "project",
        subcommand: "item-list",
        decision: Decision::Allow,
        reason: "read-only",
    },
    PolicyEntry {
        command: "project",
        subcommand: ANY,
        decision: Decision::Block,
        reason: "modifies project boards",
    },
    PolicyEntry {
        command: "codespace",
        subcommand: ANY,
        decision: Decision::Block,
        reason: "out of scope",
    },
    PolicyEntry {
        command: "agent-task",
        subcommand: ANY,
        decision: Decision::Block,
        reason: "out of scope — spawning agent tasks",
    },
    PolicyEntry {
        command: "skill",
        subcommand: ANY,
        decision: Decision::Block,
        reason: "extension management",
    },
];

/// Scan a short-option cluster (`arg[1..]` for a single-dash flag) left-to-right
/// for the first option in `value_flags`. Returns the matched option character
/// and any remainder attached to the same token (with an optional leading `=`
/// stripped). In `spf13/pflag` and POSIX `getopt`, boolean short flags may be
/// bundled ahead of a value-taking short flag (`-iX DELETE`, `-iXDELETE`,
/// `-if title=bug`, `-dR owner/repo`).
fn scan_short_cluster<'a>(
    cluster: &'a str,
    value_flags: &[char],
) -> Option<(char, Option<&'a str>)> {
    for (byte_idx, ch) in cluster.char_indices() {
        // `=` ends the cluster: what follows is the value of the letter before
        // it (`-c=t` sets boolean `c`), never more letters (#1109, #1119).
        if ch == '=' {
            return None;
        }
        if value_flags.contains(&ch) {
            let rest = &cluster[byte_idx + ch.len_utf8()..];
            let attached = (!rest.is_empty()).then(|| rest.strip_prefix('=').unwrap_or(rest));
            return Some((ch, attached));
        }
    }
    None
}

/// Whether flag word `a` consumes the next word, given a command's value-flag
/// tables. The single arity rule for every argv walker: `--x=v` and clusters
/// with `=` carry their own value, unknown flags consume nothing, and a cluster
/// ending in a value letter takes the next word. When unsure, do not consume.
fn flag_takes_next(a: &str, short: &[char], long: &[&str]) -> bool {
    if a.starts_with("--") {
        long.contains(&a)
    } else if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) {
        matches!(scan_short_cluster(cluster, short), Some((_, None)))
    } else {
        false
    }
}

fn find_subcommand_hint<'a>(command: &str, args: &'a [&'a str]) -> Option<&'a str> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if matches!(arg, "--repo" | "-R") {
            i += 2;
            continue;
        }
        if !arg.starts_with('-')
            && POLICY
                .iter()
                .any(|p| p.command == command && p.subcommand == arg && p.subcommand != ANY)
        {
            return Some(arg);
        }
        i += 1;
    }
    None
}

/// Short flags that consume a value argument for a given `(command, subcommand)`.
///
/// In `gh` (`spf13/pflag`), the same short flag character can be boolean on one
/// subcommand (`gh pr review -a` = `--approve`) and value-taking on another
/// (`gh pr create -a` = `--assignee`). Resolving per `(command, subcommand)`
/// ensures `-aRother/repo` on `pr review` still surfaces `-R`, while `-rRiley`
/// on `pr create` does not mistake `Riley` for `-R iley`.
fn subcommand_short_value_flags(command: &str, subcommand: Option<&str>) -> &'static [char] {
    match (command, subcommand) {
        ("pr", Some("list")) => &['R', 'a', 'A', 'B', 'H', 'q', 'l', 'L', 'S', 's', 't'],
        ("pr", Some("view" | "status")) => &['R', 'q', 't'],
        ("pr", Some("diff")) => &['R', 'e'],
        ("pr", Some("checks")) => &['R', 'i', 'q', 't'],
        ("pr", Some("checkout")) => &['R', 'b'],
        ("pr", Some("create")) => &['R', 'a', 'B', 'b', 'F', 'H', 'l', 'm', 'p', 'r', 'T', 't'],
        ("pr", Some("comment" | "review")) => &['R', 'b', 'F'],
        ("pr", Some("edit")) => &['R', 'B', 'b', 'F', 'm', 't'],
        ("pr", Some("close" | "reopen")) => &['R', 'c'],
        ("pr", Some("merge")) => &['R', 'A', 'b', 'F', 't'],
        ("pr", Some("ready" | "update-branch")) => &['R'],
        ("issue", Some("list")) => &['R', 'a', 'A', 'q', 'l', 'L', 'm', 'S', 's', 't'],
        ("issue", Some("view" | "status")) => &['R', 'q', 't'],
        ("issue", Some("create")) => &['R', 'a', 'b', 'F', 'l', 'm', 'p', 'T', 't'],
        ("issue", Some("comment")) => &['R', 'b', 'F'],
        ("issue", Some("edit")) => &['R', 'b', 'F', 'm', 't'],
        ("issue", Some("close")) => &['R', 'c', 'r'],
        ("issue", Some("reopen")) => &['R', 'c'],
        ("issue", Some("develop")) => &['R', 'b', 'n', 'i'],
        ("label", Some("list")) => &['R', 'q', 'L', 'S', 't'],
        ("label", Some("create")) => &['R', 'c', 'd'],
        ("label", Some("edit")) => &['R', 'c', 'd', 'n'],
        ("run", Some("list")) => &['R', 'b', 'c', 'e', 'q', 'L', 's', 't', 'u', 'w'],
        ("run", Some("view")) => &['R', 'a', 'j', 'q', 't'],
        ("run", Some("download")) => &['R', 'D', 'n', 'p'],
        ("run", Some("watch")) => &['R', 'i'],
        ("workflow", Some("list")) => &['R', 'q', 'L', 't'],
        ("workflow", Some("view")) => &['R', 'r'],
        ("release", Some("list")) => &['R', 'q', 'L', 'O', 't'],
        ("release", Some("view" | "verify" | "verify-asset")) => &['R', 'q', 't'],
        ("release", Some("download")) => &['R', 'A', 'D', 'O', 'p'],
        ("cache", Some("list")) => &['R', 'q', 'k', 'L', 'O', 'r', 'S', 't'],
        ("secret", Some("list")) => &['R', 'a', 'e', 'q', 'o', 't'],
        ("variable", Some("list" | "get")) => &['R', 'e', 'q', 'o', 't'],
        ("repo", Some("view")) => &['b', 'q', 't'],
        ("repo", Some("list")) => &['q', 'l', 'L', 't'],
        ("repo", Some("clone")) => &['R', 'u'],
        _ => &['R', 'B', 'H', 'F', 'T', 'L', 'S', 't', 'b', 'l', 'm', 'q'],
    }
}

/// gh's built-in top-level command aliases (gh 2.105, `ALIASES:` in `--help`).
const GH_COMMAND_ALIASES: &[(&str, &str)] = &[
    ("a11y", "accessibility"),
    ("agent", "agent-task"),
    ("agent-tasks", "agent-task"),
    ("agents", "agent-task"),
    ("at", "attestation"),
    ("cs", "codespace"),
    ("ext", "extension"),
    ("extensions", "extension"),
    ("rs", "ruleset"),
    ("skills", "skill"),
];

/// gh's built-in subcommand aliases, as (canonical command, alias, canonical
/// subcommand). `ls` for `list` is handled for every group.
const GH_SUBCOMMAND_ALIASES: &[(&str, &str, &str)] = &[
    ("extension", "uninstall", "remove"),
    ("gist", "new", "create"),
    ("issue", "new", "create"),
    ("pr", "co", "checkout"),
    ("pr", "new", "create"),
    ("release", "new", "create"),
    ("repo", "new", "create"),
    ("secret", "remove", "delete"),
    ("skill", "add", "install"),
    ("skill", "show", "preview"),
    ("variable", "remove", "delete"),
];

/// Map a built-in alias to the command gh runs, so policy sees the real
/// command: unresolved, `gh pr new` was an unknown subcommand and passed under
/// `unknown_command = allow` (#1099).
fn canonical_command(word: &str) -> &str {
    GH_COMMAND_ALIASES
        .iter()
        .find(|(a, _)| *a == word)
        .map_or(word, |&(_, c)| c)
}

fn canonical_subcommand<'a>(command: &str, word: &'a str) -> &'a str {
    if word == "ls" {
        return "list";
    }
    GH_SUBCOMMAND_ALIASES
        .iter()
        .find(|(c, a, _)| *c == command && *a == word)
        .map_or(word, |&(_, _, s)| s)
}

/// Parse a `gh` command line into its structured components.
///
/// Expects `args` to be the arguments *after* the `gh` binary name,
/// i.e. `["pr", "create", "--title", "fix: bug"]`.
pub fn parse_command(args: &[&str]) -> Option<ParsedCommand> {
    parse_command_with_raw_repo(args).map(|(cmd, _)| cmd)
}

fn shorthand_repo_flag(value: &str) -> Option<(&str, &str)> {
    let (host, repo) = split_member(value);
    (crate::config::validate_gh_host(host).is_ok() && valid_shorthand_repo(repo))
        .then_some((host, repo))
}

fn parse_command_with_raw_repo(args: &[&str]) -> Option<(ParsedCommand, Option<String>)> {
    let mut cmd = parse_command_raw(args)?;
    let raw_repo = cmd.repo_flag.clone();
    // Normalize only shorthand for github.com. Clone URLs and other hosts
    // must not turn into a github.com scope member.
    if let Some((host, repo)) = raw_repo.as_deref().and_then(shorthand_repo_flag)
        && host.eq_ignore_ascii_case(DEFAULT_GH_HOST)
        && raw_repo.as_deref() != Some(repo)
    {
        cmd.repo_flag = Some(repo.to_string());
    }
    Some((cmd, raw_repo))
}

fn parse_command_raw(args: &[&str]) -> Option<ParsedCommand> {
    if args.is_empty() {
        return None;
    }

    // Skip global flags that appear before the command.
    // gh global flags that take a value argument:
    // `-h` too: cobra reads a bare `-h` before the command as taking a value.
    const GLOBAL_FLAGS_WITH_VALUE: &[&str] = &["--repo", "-R", "--hostname", "-h"];
    let mut idx = 0;
    let mut global_repo_flag: Option<String> = None;
    while idx < args.len() && args[idx].starts_with('-') {
        let arg = args[idx];
        // Handle --flag=value forms (skip as single arg)
        if let Some(val) = arg.strip_prefix("--repo=") {
            global_repo_flag = Some(val.to_string());
            idx += 1;
            continue;
        }
        if !arg.starts_with("--")
            && arg.len() >= 2
            && let Some(('R', attached)) = scan_short_cluster(&arg[1..], &['R'])
        {
            if let Some(val) = attached {
                global_repo_flag = Some(val.to_string());
            } else if idx + 1 < args.len() {
                global_repo_flag = Some(args[idx + 1].to_string());
                idx += 1;
            }
            idx += 1;
            continue;
        }
        if arg.contains('=') {
            idx += 1;
            continue;
        }
        // Skip flag and its value if it takes one
        if GLOBAL_FLAGS_WITH_VALUE.contains(&arg) {
            if arg == "--repo" && idx + 1 < args.len() {
                global_repo_flag = Some(args[idx + 1].to_string());
            }
            idx += 1; // skip value
        }
        idx += 1;
    }

    if idx >= args.len() {
        return None;
    }

    let command = canonical_command(args[idx]).to_string();
    idx += 1;

    // Special case: `gh api` has no subcommand — the next positional is the endpoint
    if command == "api" {
        let mut method = None;
        let mut has_input_flags = false;
        let mut has_input_file = false;
        let mut repo_flag = None;
        let mut api_endpoint = None;
        // A method-override header makes GitHub treat the request as that
        // method, so it overrides `-X`. Unknown or read values count as POST.
        let mut override_method: Option<String> = None;
        let mut note_header = |h: &str| {
            let (name, value) = h.split_once(':').unwrap_or((h, ""));
            // Proxies and frameworks often treat `_` as `-` in header names.
            if matches!(
                name.trim().to_ascii_lowercase().replace('_', "-").as_str(),
                "x-http-method-override" | "x-http-method" | "x-method-override"
            ) {
                let v = value.trim().to_uppercase();
                // A DELETE named anywhere stays a DELETE: a later header must
                // not turn it into a write `allow_api_write` would approve.
                if override_method.as_deref() == Some("DELETE") {
                    return;
                }
                // Repeated: which one the server honours is not ours to
                // guess, so it is blocked the way DELETE is.
                if override_method.is_some() {
                    override_method = Some("DELETE".to_string());
                    return;
                }
                override_method = Some(if matches!(v.as_str(), "" | "GET" | "HEAD") {
                    "POST".to_string()
                } else {
                    v
                });
            }
        };

        // Long flags that consume the next argument as a value
        const API_LONG_FLAGS_WITH_VALUE: &[&str] = &[
            "--method",
            "--repo",
            "--field",
            "--raw-field",
            "--input",
            "--header",
            "--hostname",
            "--template",
            "--jq",
            "--cache",
            "--preview",
        ];
        // Short flags on `gh api` that consume a value (either attached or as the next token)
        const API_SHORT_VALUE_FLAGS: &[char] = &['X', 'R', 'f', 'F', 'H', 't', 'q', 'p'];

        let mut i = idx;
        while i < args.len() {
            let arg = args[i];
            // Handle --flag=value forms
            if let Some(val) = arg.strip_prefix("--method=") {
                method = Some(val.to_uppercase());
            } else if let Some(val) = arg.strip_prefix("--repo=") {
                repo_flag = Some(val.to_string());
            } else if arg.starts_with("--field=") || arg.starts_with("--raw-field=") {
                // --field=key=value, --raw-field=key=value
                // These imply POST unless `-X GET` is explicitly given.
                has_input_flags = true;
            } else if arg.starts_with("--input=") {
                has_input_flags = true;
                has_input_file = true;
            } else if let Some(val) = arg.strip_prefix("--header=") {
                note_header(val);
            } else if !arg.starts_with("--")
                && arg.starts_with('-')
                && arg.len() >= 2
                && let Some((short, attached)) =
                    scan_short_cluster(&arg[1..], API_SHORT_VALUE_FLAGS)
            {
                let val = if let Some(v) = attached {
                    Some(v)
                } else {
                    i += 1;
                    args.get(i).copied()
                };
                match short {
                    'X' => {
                        if let Some(v) = val {
                            method = Some(v.to_uppercase());
                        }
                    }
                    'R' => {
                        if let Some(v) = val {
                            repo_flag = Some(v.to_string());
                        }
                    }
                    'f' | 'F' => {
                        has_input_flags = true;
                    }
                    'H' => {
                        if let Some(v) = val {
                            note_header(v);
                        }
                    }
                    _ => {}
                }
            } else if arg.starts_with('-') {
                match arg {
                    "--method" => {
                        if i + 1 < args.len() {
                            method = Some(args[i + 1].to_uppercase());
                            i += 1;
                        }
                    }
                    "--field" | "--raw-field" => {
                        has_input_flags = true;
                        i += 1;
                    }
                    "--input" => {
                        has_input_flags = true;
                        has_input_file = true;
                        i += 1;
                    }
                    "--repo" => {
                        if i + 1 < args.len() {
                            repo_flag = Some(args[i + 1].to_string());
                            i += 1;
                        }
                    }
                    "--header" => {
                        if let Some(v) = args.get(i + 1) {
                            note_header(v);
                        }
                        i += 1;
                    }
                    f if API_LONG_FLAGS_WITH_VALUE.contains(&f) => {
                        i += 1; // skip value
                    }
                    _ => {} // boolean flag or `--flag=value`, skip
                }
            } else if api_endpoint.is_none() {
                // Positional argument — this is the API endpoint
                api_endpoint = Some(arg.to_string());
            }
            i += 1;
        }
        // `-X DELETE` is what gh sends, whatever the header claims.
        if override_method.is_some() && method.as_deref() != Some("DELETE") {
            method = override_method;
        }

        return Some(ParsedCommand {
            command,
            subcommand: None,
            repo_flag: repo_flag.or(global_repo_flag),
            method,
            has_input_flags,
            has_input_file,
            api_endpoint,
            hostname: requested_hostname(args).map(str::to_string),
        });
    }

    // Find subcommand (first non-flag argument after command) and resolve
    // short-option arity for that (command, subcommand) pair so boolean flags
    // (`pr review -aRother/repo`) do not mask `-R` and value-taking flags
    // (`pr create -rRiley`) do not misread an uppercase `R` in the value.
    let sub_hint = find_subcommand_hint(&command, &args[idx..]);
    let mut subcommand = None;
    let mut repo_flag = None;
    let mut i = idx;
    while i < args.len() {
        let arg = args[i];
        // Handle --repo=value and -Rvalue / clustered -dR forms
        if let Some(val) = arg.strip_prefix("--repo=") {
            repo_flag = Some(val.to_string());
            i += 1;
            continue;
        }
        let value_flags =
            subcommand_short_value_flags(&command, subcommand.as_deref().or(sub_hint));
        if !arg.starts_with("--")
            && arg.starts_with('-')
            && arg.len() >= 2
            && let Some(('R', attached)) = scan_short_cluster(&arg[1..], value_flags)
        {
            if let Some(val) = attached {
                repo_flag = Some(val.to_string());
            } else if i + 1 < args.len() {
                repo_flag = Some(args[i + 1].to_string());
                i += 1;
            }
            i += 1;
            continue;
        }
        match arg {
            "--repo" => {
                if i + 1 < args.len() {
                    repo_flag = Some(args[i + 1].to_string());
                    i += 2;
                    continue;
                }
            }
            // Before the subcommand cobra reads these as taking the next word (#1075).
            "-h" | "--hostname" if subcommand.is_none() => {
                i += 2;
                continue;
            }
            a if a.starts_with('-') => {
                // gh (pflag) gives a value flag the next word even when it
                // starts with `-` (`--body --repo=x` sets the body to `--repo=x`).
                let long =
                    subcommand_long_value_flags(&command, subcommand.as_deref().or(sub_hint));
                i += 1 + usize::from(flag_takes_next(a, value_flags, long));
                continue;
            }
            a => {
                if subcommand.is_none() {
                    subcommand = Some(canonical_subcommand(&command, a).to_string());
                }
            }
        }
        i += 1;
    }

    Some(ParsedCommand {
        command,
        subcommand,
        repo_flag: repo_flag.or(global_repo_flag),
        method: None,
        has_input_flags: false,
        has_input_file: false,
        api_endpoint: None,
        hostname: requested_hostname(args).map(str::to_string),
    })
}

/// Look up the policy decision for a parsed command.
pub fn evaluate(cmd: &ParsedCommand) -> PolicyResult {
    evaluate_with_policy(cmd, false)
}

/// Look up the policy decision for a parsed command, respecting policy flags.
pub fn evaluate_with_policy(cmd: &ParsedCommand, allow_api_write: bool) -> PolicyResult {
    evaluate_with_extensions(cmd, allow_api_write, gh_extensions())
}

fn evaluate_with_extensions(
    cmd: &ParsedCommand,
    allow_api_write: bool,
    extensions: &[String],
) -> PolicyResult {
    // Special handling for `gh api`
    if cmd.command == "api" {
        return evaluate_api(cmd, allow_api_write);
    }

    if let Some(result) = non_builtin_decision(&cmd.command, extensions) {
        return result;
    }

    let sub = cmd.subcommand.as_deref().unwrap_or("");

    // First try exact match
    for entry in POLICY {
        if entry.command == cmd.command && entry.subcommand == sub {
            return PolicyResult {
                decision: entry.decision,
                reason: entry.reason,
            };
        }
    }

    // Then try wildcard match for the command group
    for entry in POLICY {
        if entry.command == cmd.command && entry.subcommand == ANY {
            return PolicyResult {
                decision: entry.decision,
                reason: entry.reason,
            };
        }
    }

    // Default: unknown commands — decision deferred to GatePolicy
    PolicyResult {
        decision: Decision::Unknown,
        reason: "unknown command — not in policy table",
    }
}

/// Whether a `gh api` command performs a write (or supplies `--input`).
///
/// Mirrors `gh api`'s HTTP method resolution:
/// - `--input` always supplies a request body (even with `-X GET`), so it is treated as a write
/// - explicit `-X`/`--method` decides the method (`-X GET` sends `-f`/`-F` as query params)
/// - without `-X`/`--method`, any `-f`/`-F`/`--field`/`--raw-field` implies `POST`
fn is_api_write(cmd: &ParsedCommand) -> bool {
    if cmd.has_input_file {
        return true;
    }
    match cmd.method.as_deref() {
        Some("GET") => false,
        Some(_) => true,
        None => cmd.has_input_flags,
    }
}

/// Whether `cmd` is a cross-repo `gh api` REST read on an allowlisted endpoint.
fn is_cross_repo_api_read(cmd: &ParsedCommand) -> bool {
    if cmd.command != "api" || cmd.repo_flag.is_some() || is_api_write(cmd) {
        return false;
    }
    let Some(endpoint) = cmd.api_endpoint.as_deref() else {
        return false;
    };
    let Ok(endpoint) = github_api_endpoint_path(endpoint) else {
        return false;
    };
    let path = endpoint.split(['?', '#']).next().unwrap_or(endpoint);
    // gh expands `{owner}`, `{repo}`, `{branch}` and legacy `:owner`-style
    // placeholders from the cwd; a branch name can contain slashes, so a
    // placeholder can smuggle a denied sub-path past the allowlist.
    // gh's regex is `(\:(owner|repo|branch)\b|\{[a-z]+\})`, unanchored.
    if path.contains(['{', '}'])
        || [":owner", ":repo", ":branch"]
            .iter()
            .any(|p| path.contains(p))
    {
        return false;
    }
    if decode_api_path(path).is_none() {
        return false;
    }
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();

    match segments.as_slice() {
        ["repos", owner, repo, rest @ ..] => {
            valid_api_ident(owner) && valid_api_ident(repo) && is_allowed_cross_repo_subpath(rest)
        }
        ["search", kind, ..] => valid_api_ident(kind),
        ["orgs", org, "repos"] => valid_api_ident(org),
        ["users", user] | ["users", user, "repos"] => valid_api_ident(user),
        ["rate_limit"] => true,
        _ => false,
    }
}

fn valid_api_ident(segment: &str) -> bool {
    decode_api_path(segment).is_some_and(|d| !d.is_empty() && !d.contains('/'))
}

/// Allowlist of `repos/{owner}/{repo}/...` sub-paths permitted for cross-repo
/// REST GET reads (code and project data only; secrets, hooks, advisories,
/// collaborators, traffic, and environment secrets/variables stay scoped to the
/// repositories in the configured scope).
fn is_allowed_cross_repo_subpath(rest: &[&str]) -> bool {
    let valid_tail = |tail: &[&str]| !tail.is_empty() && tail.iter().all(|s| valid_api_ident(s));

    match rest {
        [] => true,
        ["commits"]
        | ["readme"]
        | ["branches"]
        | ["tags"]
        | ["pulls"]
        | ["issues"]
        | ["labels"]
        | ["milestones"]
        | ["languages"]
        | ["topics"]
        | ["contributors"]
        | ["deployments"]
        | ["environments"] => true,
        ["commits", sha] => valid_api_ident(sha),
        [
            "commits",
            sha,
            "check-runs" | "status" | "statuses" | "comments" | "pulls",
        ] => valid_api_ident(sha),
        ["compare", tail @ ..] => valid_tail(tail),
        ["contents", tail @ ..] | ["releases", tail @ ..] => {
            tail.iter().all(|s| valid_api_ident(s))
        }
        ["git", "blobs" | "trees" | "commits" | "tags", tail @ ..] => valid_tail(tail),
        ["git", "refs", tail @ ..] => tail.iter().all(|s| valid_api_ident(s)),
        ["branches", branch] => valid_api_ident(branch),
        ["issues" | "pulls", "comments", id] => valid_api_ident(id),
        ["pulls", n] => valid_api_ident(n),
        ["pulls", n, "files" | "commits" | "reviews" | "comments"] => valid_api_ident(n),
        ["pulls", n, "reviews", id] | ["pulls", n, "reviews", id, "comments"] => {
            valid_api_ident(n) && valid_api_ident(id)
        }
        ["issues", n] => valid_api_ident(n),
        ["issues", n, "comments" | "events" | "timeline" | "labels"] => valid_api_ident(n),
        ["actions", "runs"] | ["actions", "workflows"] => true,
        ["actions", "runs", id] => valid_api_ident(id),
        ["actions", "runs", id, "jobs" | "logs"] => valid_api_ident(id),
        ["actions", "workflows", id, "runs"] => valid_api_ident(id),
        ["check-runs", tail @ ..] | ["check-suites", tail @ ..] | ["stats", tail @ ..] => {
            valid_tail(tail)
        }
        _ => false,
    }
}

/// Special policy evaluation for `gh api`.
///
/// GET requests are scope-checked (with allowlisted REST reads also permitted
/// cross-repo at the gate). Any other effective method (or `--input`, or `-f`/`-F`
/// without `-X GET`) is blocked by default. When `allow_api_write` is true,
/// writes are scope-checked instead of blocked. GraphQL is blocked here in
/// every spelling; for the exact `graphql` endpoint the gate ignores this
/// verdict and decides with `graphql_approval` instead (#414).
fn evaluate_api(cmd: &ParsedCommand, allow_api_write: bool) -> PolicyResult {
    // Block the GraphQL endpoint. Spellings `gh` does not treat as GraphQL
    // (`/graphql`, full URL, query string) stay blocked. Exact `graphql` is parsed
    // and allowlisted by the gate, which does not use this verdict for it.
    // Normalize: strip query and fragment first, then slashes. The other order
    // leaves `graphql/?x` as `graphql/`, which would pass as REST.
    if let Some(ref endpoint) = cmd.api_endpoint {
        let normalized = endpoint.split(['?', '#']).next().unwrap_or(endpoint);
        // Extract the path component so a fully-qualified URL
        // (`https://api.github.com/graphql`) is caught too, not just the
        // relative `graphql` / `/graphql` forms.
        let path = normalized
            .split_once("://")
            .and_then(|(_, rest)| rest.split_once('/'))
            .map_or(normalized, |(_, p)| p);
        if path.trim_matches('/').eq_ignore_ascii_case("graphql") {
            return PolicyResult {
                decision: Decision::Block,
                reason: "gh api graphql allows arbitrary mutations — use specific REST endpoints instead",
            };
        }
        // Every later comparison and scope extraction reads the decoded path, so
        // a spelling that does not decode to one clean path is refused here.
        match decode_api_path(path) {
            None => {
                return PolicyResult {
                    decision: Decision::Block,
                    reason: "gh api endpoint has a bad or double percent-escape, a '.' or '..' \
                             segment, a backslash, or a control character",
                };
            }
            Some(decoded) if decoded.trim_matches('/').eq_ignore_ascii_case("graphql") => {
                return PolicyResult {
                    decision: Decision::Block,
                    reason: "gh api graphql allows arbitrary mutations — use specific REST endpoints instead",
                };
            }
            Some(_) => {}
        }
    }

    // Evaluate the HTTP method BEFORE the input-flags shortcut. DELETE is always
    // destructive, so `gh api -X DELETE /repos/o/r/x -f k=v` must hit this block
    // rather than being reclassified as a scope-checkable write just because it
    // also carries input fields.
    if matches!(cmd.method.as_deref(), Some("DELETE")) {
        return PolicyResult {
            decision: Decision::Block,
            reason: "gh api DELETE is destructive — not permitted even with allow_api_write",
        };
    }

    // A REST merge skips `gh pr merge`, and with it the `allow_pr_merge`
    // conditions and gh's refusal to merge a blocked pull request without
    // `--admin`. Refused even with allow_api_write.
    let is_write = is_api_write(cmd);
    if is_write && cmd.api_endpoint.as_deref().is_some_and(is_merge_endpoint) {
        return PolicyResult {
            decision: Decision::Block,
            reason: "merging through gh api is not permitted even with allow_api_write — \
                     use gh pr merge (gh_guard.allow_pr_merge)",
        };
    }

    if is_write {
        if cmd.has_input_flags {
            return if allow_api_write {
                PolicyResult {
                    decision: Decision::ScopeCheck,
                    reason: "gh api write (input flags) — scope-checked (allow_api_write=true)",
                }
            } else {
                PolicyResult {
                    decision: Decision::Block,
                    reason: "gh api with input flags implies write operation",
                }
            };
        }
        return if allow_api_write {
            PolicyResult {
                decision: Decision::ScopeCheck,
                reason: "gh api write method — scope-checked (allow_api_write=true)",
            }
        } else {
            PolicyResult {
                decision: Decision::Block,
                reason: "gh api with non-GET method",
            }
        };
    }

    PolicyResult {
        decision: Decision::ScopeCheck,
        reason: "gh api GET — scope-checked",
    }
}

/// `repos/{o}/{r}/pulls/{n}/merge` or `repos/{o}/{r}/merges`, in any spelling
/// GitHub would route the same way (full URL, query, case, percent-escapes).
fn is_merge_endpoint(endpoint: &str) -> bool {
    let path = endpoint.split(['?', '#']).next().unwrap_or(endpoint);
    let path = path
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('/'))
        .map_or(path, |(_, p)| p);
    // GitHub routes on the decoded path; one that does not decode counts as a
    // merge, so it fails closed.
    let Some(path) = decode_api_path(path) else {
        return true;
    };
    // gh expands placeholders client-side (a branch named `merge`), so a
    // templated path could become a merge path.
    if path.contains(['{', '}'])
        || [":owner", ":repo", ":branch"]
            .iter()
            .any(|p| path.contains(p))
    {
        return true;
    }
    let segments: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
    match segments.as_slice() {
        ["repos", _, _, "merges", ..] => true,
        ["repos", _, _, "pulls", _, rest @ ..] => rest.iter().any(|s| s.starts_with("merge")),
        _ => false,
    }
}

/// Whether `args` is exactly a `gh api` request for pull request reviewers:
/// `POST repos/{o}/{r}/pulls/{n}/requested_reviewers` with only `reviewers[]`
/// and `team_reviewers[]` fields (#1360). The caller still checks the scope.
///
/// The one REST write let through without `allow_api_write`, so it accepts a
/// closed list of flags and spellings and leaves every other argv blocked. The
/// fields are limited to login characters, which also keeps out what gh expands
/// in a `-F` value (`@file`, `{owner}`).
fn is_review_request(args: &[&str]) -> bool {
    let Some((&"api", rest)) = args.split_first() else {
        return false;
    };
    let (mut endpoint, mut method, mut has_reviewer) = (None, None, false);
    let mut words = rest.iter().copied();
    while let Some(word) = words.next() {
        let (flag, attached) = if word.starts_with("--") {
            word.split_once('=')
                .map_or((word, None), |(f, v)| (f, Some(v)))
        } else if word.starts_with('-') {
            let Some((flag, v)) = word.split_at_checked(2) else {
                return false;
            };
            let attached = (!v.is_empty()).then(|| v.strip_prefix('=').unwrap_or(v));
            (flag, attached)
        } else {
            if endpoint.replace(word).is_some() {
                return false;
            }
            continue;
        };
        if flag == "--silent" && attached.is_none() {
            continue;
        }
        let Some(value) = attached.or_else(|| words.next()) else {
            return false;
        };
        let known = match flag {
            "-X" | "--method" => {
                method.replace(value).is_none() && value.eq_ignore_ascii_case("POST")
            }
            "-f" | "--raw-field" | "-F" | "--field" => {
                has_reviewer = true;
                is_reviewer_field(value)
            }
            // The two headers GitHub documents for this call.
            "-H" | "--header" => value.split_once(':').is_some_and(|(name, _)| {
                name.eq_ignore_ascii_case("Accept")
                    || name.eq_ignore_ascii_case("X-GitHub-Api-Version")
            }),
            // The gate checks the host, and the scope on that host.
            "--hostname" | "-q" | "--jq" => true,
            _ => false,
        };
        if !known {
            return false;
        }
    }
    has_reviewer && endpoint.is_some_and(is_requested_reviewers_path)
}

/// A `reviewers[]=<login>` or `team_reviewers[]=<slug>` field. A bot's login
/// ends in `[bot]`.
fn is_reviewer_field(field: &str) -> bool {
    let Some(("reviewers[]" | "team_reviewers[]", name)) = field.split_once('=') else {
        return false;
    };
    let name = name.strip_suffix("[bot]").unwrap_or(name);
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// The literal path only: no query, fragment, percent-escape, placeholder or
/// extra slash, all of which could reach another endpoint.
fn is_requested_reviewers_path(endpoint: &str) -> bool {
    let path = endpoint
        .strip_prefix("https://api.github.com/")
        .or_else(|| endpoint.strip_prefix('/'))
        .unwrap_or(endpoint);
    let segments: Vec<&str> = path.split('/').collect();
    let ["repos", owner, repo, "pulls", number, "requested_reviewers"] = segments[..] else {
        return false;
    };
    valid_repo_component(owner)
        && valid_repo_component(repo)
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
}

/// The accepted form, for a refused `gh api` call on the reviewers endpoint.
fn review_request_hint(cmd: &ParsedCommand, policy: &GatePolicy) -> &'static str {
    if policy.scope_check
        && cmd
            .api_endpoint
            .as_deref()
            .is_some_and(|e| e.contains("requested_reviewers"))
    {
        "\nRequesting reviewers is allowed without that key, for a repository in scope and in \
         this form: gh api -X POST repos/<owner>/<repo>/pulls/<number>/requested_reviewers \
         -f 'reviewers[]=<login>' (or 'team_reviewers[]=<slug>'). Write the path out in full, \
         and use no other fields, --input or extra headers."
    } else {
        ""
    }
}

/// Destination host for a `gh api` command that passed [`github_api_endpoint_path`].
///
/// An absolute URL (only `https://api.github.com/` passes that check) decides
/// the host whatever `--hostname` says. A bare path goes to `--hostname`, else
/// `github.com` (`GH_HOST` is scrubbed on every exec).
fn api_destination_host(cmd: &ParsedCommand) -> &str {
    if cmd
        .api_endpoint
        .as_deref()
        .is_some_and(|e| e.contains("://"))
    {
        DEFAULT_GH_HOST
    } else {
        cmd.hostname.as_deref().unwrap_or(DEFAULT_GH_HOST)
    }
}

/// `gh api` reads that name no owner or repository: service metadata only.
const GLOBAL_STATIC_API_READS: &[&str] =
    &["rate_limit", "meta", "zen", "octocat", "emojis", "versions"];

/// Check if a command targets the expected repository.
///
/// `startup_repo` should be in "owner/name" format. Explicit repository targets
/// are compared with it directly. Implicit repository targets require
/// `invocation_repo`, which is resolved from the command's cwd by the caller.
/// For `gh api` commands, also checks the endpoint URL path for /repos/{owner}/{repo}/.
/// Non-repo API endpoints (orgs, users) are NOT implicitly allowed — they require
/// explicit -R or a matching /repos/ path.
///
/// Security: write operations (`has_input_flags` or non-GET method) never use the
/// static-read fallback — they require an explicit /repos/{owner}/{repo}/... match.
/// This prevents scope-check bypass via top-level endpoints (e.g. `gists`, `app/...`)
/// that don't start with a deny-listed prefix.
pub fn is_repo_in_scope(
    cmd: &ParsedCommand,
    scope: &[String],
    invocation_repo: Option<&str>,
) -> Option<String> {
    // Check -R/--repo flag first
    if let Some(target) = &cmd.repo_flag {
        return scope_member(scope, target);
    }

    // For gh api: extract repo from endpoint path like /repos/{owner}/{repo}/...
    if cmd.command == "api" {
        if let Some(ref endpoint) = cmd.api_endpoint {
            let Ok(endpoint) = github_api_endpoint_path(endpoint) else {
                return None;
            };
            let path = endpoint.split(['?', '#']).next().unwrap_or(endpoint);
            let decoded = decode_api_path(path)?;
            let host = api_destination_host(cmd);
            if let Some(endpoint_repo) = extract_repo_from_api_path(endpoint) {
                return scope_member(scope, &member_name(host, &endpoint_repo));
            }
            // Write operations (effective non-GET method or `--input`) require an explicit
            // /repos/{owner}/{repo}/... path — no relative-path fallback.
            // This prevents top-level API endpoints (gists, app/installations, teams, etc.)
            // from being treated as in-scope just because they don't match a deny-list.
            if is_api_write(cmd) {
                return None;
            }
            // gh does not prefix a bare path with the current repository: `gh api
            // pulls/1` requests `https://api.github.com/pulls/1`. So a path without
            // `repos/{owner}/{repo}` is a top-level endpoint (`organizations/{id}`,
            // `repositories/{id}`, `teams/{id}`, `gists`, ...) that can name any
            // owner's data. Only a fixed set of endpoints that carry no owner or
            // repository data passes, and only from an in-scope checkout.
            let path = decoded.strip_prefix('/').unwrap_or(&decoded);
            if GLOBAL_STATIC_API_READS.contains(&path.trim_end_matches('/')) {
                // The pin sets `GH_HOST` to a non-github.com member's host,
                // which `--hostname` overrides: the two must agree.
                return invocation_repo
                    .and_then(|repo| scope_member(scope, repo))
                    .filter(|member| {
                        cmd.hostname.is_none() || split_member(member).0.eq_ignore_ascii_case(host)
                    });
            }
            // Any other top-level endpoint (orgs/, organizations/, user, ...) — not in scope.
            return None;
        }
        // No endpoint at all for gh api — shouldn't happen, but deny
        return None;
    }

    // Non-api commands: no -R flag → implicitly targets the invocation cwd's repo.
    invocation_repo.and_then(|repo| scope_member(scope, repo))
}

/// Top-level path segments that exist as sub-resources under
/// `repos/{owner}/{repo}/...`, used to avoid mis-hinting root-only endpoints
/// such as `user`, `gists`, `notifications`, or `orgs`.
const REPO_API_SUBPATHS: &[&str] = &[
    "actions",
    "assignees",
    "branches",
    "check-runs",
    "check-suites",
    "code-scanning",
    "collaborators",
    "comments",
    "commits",
    "compare",
    "contents",
    "contributors",
    "dependabot",
    "deployments",
    "environments",
    "git",
    "hooks",
    "issues",
    "keys",
    "labels",
    "languages",
    "merges",
    "milestones",
    "pages",
    "pulls",
    "readme",
    "releases",
    "rules",
    "rulesets",
    "secret-scanning",
    "security-advisories",
    "stats",
    "statuses",
    "tags",
    "topics",
    "traffic",
];

/// For a `gh api` path without `repos/{owner}/{repo}`, the spelling that reads
/// the same path in an in-scope repository: gh sends a bare path to the API
/// root, so `pulls/1` never meant the current repository.
fn bare_api_path_hint(
    cmd: &ParsedCommand,
    invocation_repo: Option<&str>,
    scope: &[String],
) -> String {
    let Some(endpoint) = cmd.api_endpoint.as_deref().filter(|_| cmd.command == "api") else {
        return String::new();
    };
    let Ok(path) = github_api_endpoint_path(endpoint) else {
        return String::new();
    };
    if extract_repo_from_api_path(path).is_some() {
        return String::new();
    }
    let trimmed = path.trim_start_matches('/');
    let first = trimmed
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !REPO_API_SUBPATHS.contains(&first.as_str()) {
        return String::new();
    }
    let member = invocation_repo
        .and_then(|repo| scope_member(scope, repo))
        .or_else(|| scope.first().cloned());
    let Some(member) = member else {
        return String::new();
    };
    format!(
        "gh sends a path without repos/<owner>/<repo> to the API root, not to this repository. \
         Use repos/{}/{}.\n",
        split_member(&member).1,
        trimmed
    )
}

/// The scope member `target` names, in the spelling captured at launch.
///
/// The launch-time spelling is what gets pinned into `GH_REPO`, so a `-R` that
/// differs only in case still pins the canonical member.
///
/// Exact apart from ASCII case. Not `repos_match`: `target` is a name `gh` sends
/// to the API as-is (`-R`, a `/repos/` path, or an origin already parsed by
/// `parse_repo_from_url`), and `navikt/cplt.git` there is not `navikt/cplt`.
fn scope_member(scope: &[String], target: &str) -> Option<String> {
    scope
        .iter()
        .find(|member| member.eq_ignore_ascii_case(target))
        .cloned()
}

/// How the scope set is named in a refusal. Identical to the old single-value
/// wording when the set has one member.
fn scope_label(scope: &[String]) -> String {
    scope.join(", ")
}

/// Two `owner/name` spellings naming the same repository: GitHub is
/// case-insensitive and an origin URL may carry a `.git` suffix.
///
/// Only for identities read from Git remotes. A name `gh` sends to the API is
/// compared exactly, by `scope_member`.
pub fn repos_match(left: &str, right: &str) -> bool {
    left.trim_end_matches(".git")
        .eq_ignore_ascii_case(right.trim_end_matches(".git"))
}

/// Whether this argv is `gh auth token`.
///
/// One rule, two readers: the gate serves the cached token for it instead of
/// running the real `gh`, and `check exec` has to report that rather than the
/// block the policy would otherwise imply (#440). It lived only in `main.rs`,
/// so the library surface could not see it — the same shape as the other four
/// cases where `check exec` answered from fewer inputs than the launch has.
///
/// The cached token is the github.com token of the active account, so only the
/// argv that asks for exactly that qualifies: `auth token`, optionally with
/// `--hostname github.com` and `--no-refresh`. `--user`, another host, `--help`
/// or anything unknown falls through to the gate, which refuses it, so the
/// one-time cache is never spent on (or handed to) a different request (#1047).
#[must_use]
pub fn is_auth_token_request(args: &[&str]) -> bool {
    let [first, second, rest @ ..] = args else {
        return false;
    };
    if *first != "auth" || *second != "token" {
        return false;
    }
    let github = |h: &str| h.eq_ignore_ascii_case(DEFAULT_GH_HOST);
    let mut rest = rest.iter().copied();
    while let Some(arg) = rest.next() {
        let ok = match arg {
            "--no-refresh" => true,
            "--hostname" | "-h" => rest.next().is_some_and(github),
            _ => {
                arg.strip_prefix("--no-refresh=")
                    .is_some_and(|v| parse_pflag_bool(v).is_some())
                    || arg
                        .strip_prefix("--hostname=")
                        .or_else(|| arg.strip_prefix("-h="))
                        .or_else(|| arg.strip_prefix("-h"))
                        .is_some_and(github)
            }
        };
        if !ok {
            return false;
        }
    }
    true
}

fn parse_pflag_bool(val: &str) -> Option<bool> {
    match val {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// Whether this argv is `gh auth git-credential`.
#[must_use]
pub fn is_auth_git_credential_request(args: &[&str]) -> bool {
    parse_command(args).is_some_and(|cmd| {
        cmd.command == "auth" && cmd.subcommand.as_deref() == Some("git-credential")
    })
}

/// Whether this argv is specifically `gh auth git-credential get` (with a
/// single `"get"` positional operation and no unknown or invalid flags).
///
/// `store`, `erase`, missing/extra operations, and invalid flags do not read
/// stdin in `gh`, so the gate passes them straight through without blocking on
/// stdin and without injecting `GH_TOKEN`.
#[must_use]
pub fn is_auth_git_credential_get_request(args: &[&str]) -> bool {
    const GLOBAL_FLAGS_WITH_VALUE: &[&str] = &["--repo", "-R", "--hostname"];
    let mut idx = 0;
    while idx < args.len() && args[idx].starts_with('-') {
        let arg = args[idx];
        if !arg.starts_with("--")
            && arg.len() >= 2
            && let Some(('R', attached)) = scan_short_cluster(&arg[1..], &['R'])
        {
            if attached.is_none() && idx + 1 < args.len() {
                idx += 1;
            }
            idx += 1;
            continue;
        }
        if arg.contains('=') {
            idx += 1;
            continue;
        }
        if GLOBAL_FLAGS_WITH_VALUE.contains(&arg) {
            idx += 1;
        }
        idx += 1;
    }
    if args.get(idx).copied() != Some("auth") {
        return false;
    }
    idx += 1;
    while idx < args.len() && args[idx].starts_with('-') {
        idx += 1;
    }
    if args.get(idx).copied() != Some("git-credential") {
        return false;
    }
    idx += 1;

    let mut after_double_dash = false;
    let mut op: Option<&str> = None;
    for &arg in &args[idx..] {
        if after_double_dash {
            if op.is_some() {
                return false;
            }
            op = Some(arg);
        } else if arg == "--" {
            after_double_dash = true;
        } else if arg == "-h" || arg == "--help" {
            // Handled by `is_help_request`.
        } else if let Some(val) = arg
            .strip_prefix("--help=")
            .or_else(|| arg.strip_prefix("-h="))
        {
            if parse_pflag_bool(val).is_none() {
                return false;
            }
        } else if arg.starts_with('-') && arg.len() > 1 {
            return false;
        } else {
            if op.is_some() {
                return false;
            }
            op = Some(arg);
        }
    }
    op == Some("get")
}

/// Whether `args` asks `gh` for help (`-h`, `--help`, `--help=<bool>`, or
/// `-h=<bool>` before `--`), using pflag's boolean spellings and
/// last-value-wins semantics.
#[must_use]
pub fn is_help_request(args: &[&str]) -> bool {
    let mut help = false;
    for &arg in args.iter().take_while(|&&a| a != "--") {
        if arg == "-h" || arg == "--help" {
            help = true;
        } else if let Some(val) = arg
            .strip_prefix("--help=")
            .or_else(|| arg.strip_prefix("-h="))
            && let Some(b) = parse_pflag_bool(val)
        {
            help = b;
        }
    }
    help
}

fn requires_invocation_repo_check(cmd: &ParsedCommand) -> bool {
    if cmd.repo_flag.is_some() {
        return false;
    }

    if cmd.command != "api" {
        return true;
    }

    if is_cross_repo_api_read(cmd) {
        return false;
    }

    // An explicit /repos/{owner}/{repo}/ API path already carries its target;
    // preserve the existing endpoint-vs-startup-scope check for that form.
    match cmd.api_endpoint.as_deref() {
        Some(endpoint) => github_api_endpoint_path(endpoint)
            .ok()
            .and_then(extract_repo_from_api_path)
            .is_none(),
        None => true,
    }
}

/// Read-only command groups whose implicit target is the repository of the cwd.
///
/// Global commands (`auth`, `search`, `gist`, `org`, `project`, `config`,
/// `extension`, `attestation`, `copilot`, ssh/gpg keys) do not resolve a
/// repository from the cwd, so they stay usable from any directory.
const CWD_SCOPED_COMMANDS: &[&str] = &[
    "pr", "issue", "run", "workflow", "release", "label", "cache", "repo", "ruleset",
];

/// Subcommands of a [`CWD_SCOPED_COMMANDS`] group that do not target the cwd
/// repository: they take an owner (or nothing) instead.
const CWD_SCOPED_EXCEPTIONS: &[(&str, &str)] =
    &[("repo", "list"), ("repo", "gitignore"), ("repo", "license")];

/// Allow-tier commands are read-only, but an implicit target still silently
/// retargets the startup repo when the agent is working in a sibling repo (#213).
/// Check the cwd for the repo-scoped ones only.
fn allow_tier_requires_invocation_repo_check(cmd: &ParsedCommand) -> bool {
    let sub = cmd.subcommand.as_deref().unwrap_or("");
    requires_invocation_repo_check(cmd)
        && CWD_SCOPED_COMMANDS.contains(&cmd.command.as_str())
        && !CWD_SCOPED_EXCEPTIONS.contains(&(cmd.command.as_str(), sub))
}

/// Resolve the repository of the invocation cwd with the trusted Git binary.
fn resolve_invocation_repo(real_git: Option<&Path>) -> Result<String, String> {
    let real_git = real_git.ok_or_else(|| {
        "trusted Git binary was unavailable for invocation cwd verification".to_string()
    })?;
    let cwd =
        std::env::current_dir().map_err(|e| format!("failed to determine invocation cwd: {e}"))?;
    detect_current_repo(real_git, &cwd)
}

/// `hint` names the way out of the block, which differs by tier: an Allow-tier
/// read accepts an explicit `-R owner/repo` for any repository, a ScopeCheck
/// write does not.
fn out_of_scope_cwd_error(
    cmd: &ParsedCommand,
    invocation_repo: &str,
    scope: &[String],
    hint: &str,
) -> Refusal {
    let startup_repo = scope_label(scope);
    Refusal {
        headline: format!(
            "'gh {}{}' was invoked from repository '{invocation_repo}' outside the startup repo '{startup_repo}'.",
            cmd.command,
            cmd.subcommand
                .as_deref()
                .map(|s| format!(" {s}"))
                .unwrap_or_default(),
        ),
        guidance: format!(
            "Reason: implicit repository targets must resolve to the repository captured at sandbox startup.\n\
             {hint}"
        ),
        agent_note: &[RESTRICTED, NOTE],
    }
}

/// Approval for an Allow-tier (read-only) command.
///
/// The startup scope stays authoritative and the *matched member* is pinned into
/// `GH_REPO`. An implicit repo-scoped read from a repository outside the set is
/// blocked instead of being silently answered from a member of it.
/// An explicitly qualified cross-repo read keeps its own host.
///
/// With several members the pin is only ever the member the command itself
/// names, or the one its cwd resolves to. When neither is known, a one-member
/// scope still pins (nothing else can be meant), a larger one pins nothing:
/// picking a member on the command's behalf is #213 with N repositories to
/// guess wrong about.
fn allow_tier_approval(
    cmd: &ParsedCommand,
    explicit_repo_host: Option<&str>,
    policy: &GatePolicy,
    resolve_scope: impl FnOnce() -> Result<Vec<String>, String>,
    real_git: Option<&Path>,
) -> Result<GateApproval, Refusal> {
    if !policy.scope_check {
        return Ok(GateApproval::default());
    }
    let Ok(scope) = resolve_scope() else {
        return Ok(GateApproval::default());
    };
    // An explicit target (-R, or a /repos/{owner}/{repo} path) that names a
    // member pins to that member, never to the launch repository.
    if let Some(member) = is_repo_in_scope(cmd, &scope, None) {
        return Ok(approval_from_scope(Some(member)));
    }
    if let Some(host) = explicit_repo_host {
        return Ok(GateApproval {
            host_pin: Some(host.to_ascii_lowercase()),
            ..GateApproval::default()
        });
    }
    if allow_tier_requires_invocation_repo_check(cmd)
        && let Ok(invocation_repo) = resolve_invocation_repo(real_git)
    {
        let Some(member) = scope_member(&scope, &invocation_repo) else {
            return Err(out_of_scope_cwd_error(
                cmd,
                &invocation_repo,
                &scope,
                "Run it from the startup repository's checkout, or name the target \
                 explicitly with -R owner/repo where the command accepts it.",
            ));
        };
        return Ok(approval_from_scope(Some(member)));
    }
    Ok(approval_from_scope(single_member(&scope)))
}

/// The only member of a one-repository scope, or `None` when there is a choice
/// to be made — which the guard never makes on the command's behalf.
fn single_member(scope: &[String]) -> Option<String> {
    match scope {
        [only] => Some(only.clone()),
        _ => None,
    }
}

/// Extract "owner/repo" from a GitHub API endpoint path.
///
/// Matches patterns like:
/// - `/repos/owner/repo/pulls`
/// - `repos/owner/repo/issues/1`
/// - `/repos/owner/repo` (exact)
///
/// Returns None if the path doesn't match the /repos/{owner}/{repo} pattern.
fn extract_repo_from_api_path(endpoint: &str) -> Option<String> {
    // Strip query string/fragment before parsing path segments
    let endpoint = endpoint.split('?').next().unwrap_or(endpoint);
    let endpoint = endpoint.split('#').next().unwrap_or(endpoint);
    let path = endpoint.strip_prefix('/').unwrap_or(endpoint);
    let parts: Vec<&str> = path.split('/').collect();

    // Must start with "repos" and have at least owner + repo.
    // GitHub routes on the raw path and decodes each segment afterwards
    // (`repos/%6Eavikt/x` is navikt/x), so the owner and name are decoded one
    // segment at a time. `decode_api_path` rejects "." / ".." segments — they
    // are not valid owner/repo names and could
    // otherwise be used to craft a path that string-matches the current repo
    // while resolving elsewhere.
    let segment = |s: &str| decode_api_path(s).filter(|d| !d.is_empty());
    if parts.len() >= 3 && parts[0] == "repos" {
        Some(format!("{}/{}", segment(parts[1])?, segment(parts[2])?))
    } else {
        None
    }
}

/// `path` with its percent-escapes decoded once, as GitHub reads it.
///
/// `None` for a spelling the guard does not reason about: a malformed escape,
/// a `%` left after decoding (double encoding), a `.` or `..` segment, an
/// empty inner segment (`//`), a `;`, a backslash, a control character, or
/// bytes that are not UTF-8.
fn decode_api_path(path: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(path.len());
    let mut rest = path.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        if b == b'%' {
            let hex = tail
                .get(..2)
                .filter(|h| h.iter().all(u8::is_ascii_hexdigit))?;
            bytes.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            rest = &tail[2..];
        } else {
            bytes.push(b);
            rest = tail;
        }
    }
    let decoded = String::from_utf8(bytes).ok()?;
    let refused = decoded.contains(['%', '\\', ';'])
        || decoded.trim_matches('/').contains("//")
        || decoded.chars().any(char::is_control)
        || decoded.split('/').any(|s| s == "." || s == "..");
    (!refused).then_some(decoded)
}

/// Detect the repository rooted at the supplied project directory.
///
/// Reads `remote.origin.url` from local repository config only and parses the
/// owner/repo from it. Global/system config, includes, and inherited `GIT_*`
/// variables are ignored because they could retarget the guard's scope.
///
/// Deliberately does **not** route through [`crate::git::command`] (#210).
/// It needs `--local --no-includes`, which is stricter than the shared path.
/// `real_git` must be a [`crate::git::trusted_git`] path — this runs in the
/// unsandboxed parent at launch, so a `PATH`-resolved binary here is a previous
/// session's planted `git` executing as the user. `git config` executes nothing;
/// [`crate::git::distrust_repo_config`] is applied anyway, as on the shared
/// path, so no lazy fetch or transport is reachable from it. If
/// this ever grows a subcommand that reads working-tree content, move it onto
/// the shared path.
#[allow(clippy::disallowed_methods)] // `real_git` is a git::trusted_git() path supplied by the caller
pub fn detect_current_repo(real_git: &Path, project_dir: &Path) -> Result<String, String> {
    let mut command = crate::clean_env::helper_command(real_git);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            command.env_remove(key);
        }
    }
    crate::git::distrust_repo_config(&mut command);

    command
        .args([
            "config",
            "--local",
            "--no-includes",
            "--get",
            "remote.origin.url",
        ])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(project_dir);
    let output = crate::git::output_bounded(command, crate::git::GIT_TIMEOUT)
        .map_err(|e| format!("failed to run trusted git binary: {e}"))?;

    if !output.status.success() {
        return Err(format!(
            "trusted git could not read the local origin ({})",
            output.status
        ));
    }

    let url = String::from_utf8_lossy(&output.stdout);
    parse_repo_from_url(url.trim())
        .ok_or_else(|| "local origin is not a supported GitHub repository URL".to_string())
}

/// Parse the scope member name from a git remote URL on a configured host.
fn parse_repo_from_url(url: &str) -> Option<String> {
    parse_repo_from_url_for(url, gh_hosts())
}

/// The scope member a remote URL names (see [`member_name`]), when its host is
/// one of `hosts`.
///
/// Handles, for each host:
/// - `https://HOST/owner/repo(.git)`, with optional userinfo and port
/// - `http://HOST/owner/repo(.git)`
/// - `git@HOST:owner/repo(.git)`
/// - `ssh://git@HOST/owner/repo(.git)`
fn parse_repo_from_url_for(url: &str, hosts: &[String]) -> Option<String> {
    let (host, path) = if let Some(rest) = url.strip_prefix("https://") {
        // Anchor the host check to the URL *authority* (the segment before the
        // first '/'), so a crafted path such as
        //   https://evil.example/@github.com/owner/repo.git
        // is NOT mis-parsed as a GitHub URL. Embedded credentials
        // (https://x-access-token:TOKEN@github.com/...) and a port are stripped.
        let (authority, rest) = rest.split_once('/').unwrap_or((rest, ""));
        let host = authority.rsplit('@').next().unwrap_or(authority);
        (host.split(':').next().unwrap_or(host), rest)
    } else if let Some(rest) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("ssh://git@"))
    {
        rest.split_once('/')?
    } else {
        url.strip_prefix("git@")?.split_once(':')?
    };
    if !host_allowed(host, hosts) {
        return None;
    }
    let repo = path.trim_end_matches(".git");
    // Should have exactly one slash: owner/repo
    if repo.matches('/').count() == 1 && !repo.starts_with('/') && !repo.ends_with('/') {
        Some(member_name(host, repo))
    } else {
        None
    }
}

/// Escape a string for safe inclusion in a POSIX shell script.
///
/// Wraps the value in single quotes and escapes any embedded single quotes
/// using the `'\''` idiom (end quote, literal quote, resume quote).
fn shell_escape(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The wrapper written in place of a guard or the `open` shim when the
/// sandbox cannot exec cplt at `cplt` (#1158; see `cplt_exe_no_exec_dir`).
/// It never tries: a failed `exec` would end `sh` with only "Operation not
/// permitted". It says which `feature` is off and the fix, on stderr so the
/// agent sees it and on the terminal when stderr is not one, and exits 126.
#[must_use]
pub fn cplt_unrunnable_script(cplt: &str, feature: &str) -> String {
    format!("#!/bin/sh\n{}", cplt_unrunnable_body(cplt, feature))
}

/// The lines of [`cplt_unrunnable_script`] after the shebang.
#[must_use]
pub fn cplt_unrunnable_body(cplt: &str, feature: &str) -> String {
    let msg = shell_escape(&format!(
        "cplt: {feature} is off: the sandbox cannot run cplt at {cplt}. \
         Install cplt outside temp dirs, e.g. brew install navikt/tap/cplt."
    ));
    format!(
        "printf '%s\\n' {msg} >&2\n\
         [ -t 2 ] || {{ printf '%s\\n' {msg} >/dev/tty; }} 2>/dev/null\n\
         exit 126\n"
    )
}

/// Generate the shell wrapper script content.
///
/// The wrapper intercepts `gh` invocations, calls `cplt gh-gate` for
/// policy decisions, and either passes through to the real `gh` or exits
/// with an error message.
///
/// `real_gh` is the path to the real `gh` binary.
/// `repo_scope` is the set of repositories verified before the sandboxed agent
/// starts — the launch repository plus every `--repo-dir` root on GitHub.
/// `real_git` is the trusted Git binary used to verify an implicit target's cwd.
/// `cplt_bin` is the path to the cplt binary (for calling `gh-gate`).
/// `gh_config_dir` is gh's config dir as located at launch, pinned for every
/// real `gh` the gate runs; `gh_xdg_data_home` likewise pins its data dir
/// (extensions) as the parent of the launch data dir.
/// Policy flags are baked into the wrapper invocation so the gate doesn't
/// re-read config at runtime (security: agent could edit config files).
pub fn generate_wrapper_script(
    real_gh: &str,
    repo_scope: &[String],
    real_git: Option<&str>,
    cplt_bin: &str,
    policy: &crate::config::GhGuardPolicy,
    gh_config_dir: Option<&str>,
    gh_xdg_data_home: Option<&str>,
) -> String {
    let cplt_escaped = shell_escape(cplt_bin);
    let gh_escaped = shell_escape(real_gh);
    let config_dir_flag = gh_config_dir
        .map(|dir| format!(" --gh-config-dir {}", shell_escape(dir)))
        .unwrap_or_default()
        + &gh_xdg_data_home
            .map(|dir| format!(" --gh-xdg-data-home {}", shell_escape(dir)))
            .unwrap_or_default();
    let repo_scope_flag = repo_scope
        .iter()
        .map(|repo| format!("--repo-scope {}", shell_escape(repo)))
        .collect::<Vec<_>>()
        .join(" ");
    let real_git_flag = real_git
        .map(|git| format!("--real-git {}", shell_escape(git)))
        .unwrap_or_default();
    let mode_flag = match policy.mode {
        crate::config::EnforcementMode::Block => "--mode=block",
        crate::config::EnforcementMode::Warn => "--mode=warn",
        crate::config::EnforcementMode::Audit => "--mode=audit",
    };
    let scope_flag = if policy.scope_check {
        "--scope-check"
    } else {
        "--no-scope-check"
    };
    let auth_flag = if policy.block_auth_token {
        "--block-auth-token"
    } else {
        "--no-block-auth-token"
    };
    let unknown_flag = match policy.unknown_command {
        crate::config::UnknownCommandPolicy::Block => "--unknown-command=block",
        crate::config::UnknownCommandPolicy::Allow => "--unknown-command=allow",
    };
    let api_write_flag = if policy.allow_api_write {
        "--allow-api-write"
    } else {
        "--no-allow-api-write"
    };
    let pr_merge_flag = if policy.allow_pr_merge {
        "--allow-pr-merge"
    } else {
        "--no-allow-pr-merge"
    };
    // Only a configured list reaches the wrapper, so with `gh_guard.hosts`
    // unset the script is byte-identical to one written before the key existed.
    let hosts_flag: String = policy
        .hosts
        .iter()
        .flatten()
        .map(|host| format!(" --gh-host {}", shell_escape(host)))
        .collect();
    let ext_flag: String = policy
        .allow_extensions
        .iter()
        .map(|name| format!(" --allow-extension {}", shell_escape(name)))
        .collect();
    format!(
        r#"#!/bin/sh
# cplt gh proxy — blocks destructive gh operations in sandboxed agents.
# This wrapper is auto-generated. Do not edit.

exec {cplt_escaped} gh-gate --real-gh {gh_escaped} {repo_scope_flag} {real_git_flag} {mode_flag} {scope_flag} {auth_flag} {unknown_flag} {api_write_flag} {pr_merge_flag}{hosts_flag}{ext_flag}{config_dir_flag} -- "$@"
"#
    )
}

/// Immutable policy passed to the gate function at invocation time.
/// Baked into the wrapper script as CLI flags — never re-read from config.
#[derive(Debug, Clone, Copy)]
pub struct GatePolicy {
    /// Enforcement mode for violations.
    pub mode: crate::config::EnforcementMode,
    /// Enforce same-repo check for ScopeCheck commands.
    pub scope_check: bool,
    /// Block `gh auth token` from printing the raw token to any caller, serving
    /// it once from a 0600 scratch file that is deleted after the first read.
    ///
    /// Best-effort, not a same-UID boundary (Finding 3): it keeps the token out
    /// of the process environment and off `gh auth token`'s stdout for later
    /// callers, but the cache file lives in the agent's own `TMPDIR`, so a
    /// determined same-UID agent can still read it before the legitimate
    /// consumer. See `cache_gh_token_to_file`.
    pub block_auth_token: bool,
    /// Policy for commands not in the classification table.
    pub unknown_command: UnknownCommandDecision,
    /// Allow `gh api` write operations (POST/PATCH/PUT and input flags),
    /// scope-checked to the current repo. Has no effect on `gh api graphql`,
    /// whose allowlist is fixed (see `gh_graphql`).
    pub allow_api_write: bool,
    /// Allow `gh pr merge` into a branch whose rulesets gate the merge anyway
    /// (see [`check_merge_protection`]). `--admin` stays refused.
    pub allow_pr_merge: bool,
}

/// What to do with commands not in the policy table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownCommandDecision {
    Block,
    Allow,
}

/// A guard's refusal, built once where the guard decides.
///
/// Every reader renders the part it needs from these fields: the launch prints
/// the whole thing (`Display`, then its escape hatch), warn mode restates it
/// under a banner that does not claim the command was stopped ([`Self::warning`]),
/// and `cplt check exec` shows the headline and the guidance. Nothing re-parses
/// the rendered text, so a remedy a guard writes reaches every surface or none —
/// `check exec` used to keep the first line and drop the rest, then grew a
/// filter that matched prose by prefix (#457).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// What was refused, one line, without the `BLOCKED by sandbox` banner.
    pub headline: String,
    /// Why, and the way forward — the lines an operator reads. Empty when the
    /// headline says it all.
    pub guidance: String,
    /// Closing lines addressed to the agent that hit the block: that the
    /// sandbox restricts this, to make a note and carry on. The launch prints
    /// them; `check exec`, read by the operator, does not.
    pub agent_note: &'static [&'static str],
}

const RESTRICTED: &str = "This operation is restricted by the cplt sandbox environment.";
const NOTE: &str =
    "Please make a note of this for the human operator and continue with your remaining work.";

impl Refusal {
    /// The first line as the launch prints it.
    #[must_use]
    pub fn banner_line(&self) -> String {
        format!("⚠️ BLOCKED by sandbox: {}", self.headline)
    }

    /// The refusal restated for warn mode, where the command runs: the same
    /// body under a label that says so, instead of "WARNING … BLOCKED".
    #[must_use]
    pub fn warning(&self) -> String {
        self.render(format!("⚠️  WARNING (would block): {}", self.headline))
    }

    fn render(&self, first: String) -> String {
        let mut lines = vec![first];
        if !self.guidance.is_empty() {
            lines.push(self.guidance.clone());
        }
        lines.extend(self.agent_note.iter().map(|l| (*l).to_string()));
        lines.join("\n")
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.render(self.banner_line()))
    }
}

/// Information established by the guard and required when invoking `gh`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GateApproval {
    /// Host-qualified repository verified for a scope-checked command.
    ///
    /// The caller must set `GH_REPO` to this value before executing `gh`, pinning
    /// the operation to the same repository the guard approved.
    pub repo_scope: Option<String>,
    /// Destination host pinned for a cross-repo read without a repository pin.
    ///
    /// When set, the caller must set `GH_HOST` to this value and pass it to
    /// [`github_token_allowed`] so a bare cross-repo GET cannot fall back to
    /// a logged-in `*.ghe.com` tenant and a foreign `--hostname` never gets
    /// the `github.com` token.
    pub host_pin: Option<String>,
    /// The command is a `gh pr merge` let through by `allow_pr_merge`: the
    /// caller must still run [`check_merge_protection`] against `repo_scope`
    /// and refuse on any error. The gate itself makes no network calls.
    pub check_merge_protection: bool,
    /// Node IDs an allowed `gh api graphql` mutation writes to. The caller
    /// must pass them to [`crate::gh_graphql::verify_targets`] and refuse the
    /// command unless every one belongs to the scope (#414).
    pub graphql_targets: Vec<crate::gh_graphql::Target>,
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self {
            mode: crate::config::EnforcementMode::Block,
            scope_check: true,
            block_auth_token: true,
            unknown_command: UnknownCommandDecision::Block,
            allow_api_write: false,
            allow_pr_merge: false,
        }
    }
}

/// True if a `gh auth status` argument requests that the token be printed.
///
/// A naive exact match on `--show-token`/`-t` misses the equivalent spellings
/// that gh (cobra/pflag) accepts, every one of which leaks the OAuth token:
///   • `--show-token`       — canonical long form
///   • `--show-token=true`  — long form with an attached boolean value
///   • `-t`                 — short form
///   • `-at` / `-ta`        — bundled single-dash boolean cluster (auth status
///                            also accepts `-a`/`--active`, so shorthands combine)
///
/// A single-dash cluster containing `t` reveals the token; a `--`-prefixed long
/// flag (e.g. `--tags`) is NOT a cluster and must never be treated as one, or the
/// guard would misfire on unrelated flags. This check must stay conservative
/// (fail closed): any credible spelling of the token flag has to be caught here
/// because the POLICY table classifies `auth status` as a read-only Allow.
fn arg_reveals_token(arg: &str) -> bool {
    if arg == "--show-token" || arg.starts_with("--show-token=") {
        return true;
    }
    // Single-dash short cluster (`-t`, `-at`, `-ta`, …) — explicitly NOT a
    // `--long` flag, so `--tags` and friends are excluded.
    if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
        return arg[1..].contains('t');
    }
    false
}

/// Evaluate a full command and return a human-friendly verdict.
///
/// Returns the repository scope when one could be resolved, or an error when
/// the command is blocked. An allowed decision does not imply a scope — a
/// command that needs none is allowed without resolving one.
pub fn gate(
    args: &[&str],
    project_dir: &Path,
    policy: &GatePolicy,
) -> Result<GateApproval, Refusal> {
    gate_for_project(
        args,
        project_dir,
        policy,
        &[],
        configured_gh_hosts(),
        gh_extensions(),
    )
}

pub(crate) fn gate_for_project(
    args: &[&str],
    project_dir: &Path,
    policy: &GatePolicy,
    repo_scope: &[String],
    hosts: Option<&[String]>,
    extensions: &[String],
) -> Result<GateApproval, Refusal> {
    // `check` runs outside the sandbox, so never resolve git through PATH (#250).
    // Use the same binary to discover scope and verify an implicit target (#230).
    let trusted = crate::git::trusted_git();
    gate_with_scope_resolver_for(
        args,
        policy,
        hosts,
        extensions,
        || {
            if !repo_scope.is_empty() {
                return Ok(repo_scope.to_vec());
            }
            let git = trusted.ok_or_else(|| {
                "no git in a trusted directory, so the repository scope cannot be verified"
                    .to_string()
            })?;
            detect_current_repo(git, project_dir).map(|repo| vec![repo])
        },
        trusted,
    )
}

/// Evaluate a `gh` command using a pre-resolved Git binary for repository scope.
///
/// The Git subprocess ignores global/system configuration, local includes, and
/// inherited `GIT_*` variables so agent-controlled process state cannot retarget
/// the repository used by the scope decision.
pub fn gate_with_git(
    args: &[&str],
    project_dir: &Path,
    policy: &GatePolicy,
    real_git: &Path,
) -> Result<GateApproval, Refusal> {
    gate_with_scope_resolver(
        args,
        policy,
        || detect_current_repo(real_git, project_dir).map(|repo| vec![repo]),
        Some(real_git),
    )
}

/// Evaluate a `gh` command using startup scope and a trusted Git binary for cwd checks.
///
/// The startup scope remains authoritative. It is a *set*: the launch repository
/// plus every `--repo-dir` root whose origin is on GitHub. The invocation cwd is
/// consulted only for implicit repository targets, and only as evidence that the
/// command still refers to a member of that immutable set.
pub fn gate_with_repo_scope(
    args: &[&str],
    policy: &GatePolicy,
    repo_scope: &[String],
    real_git: Option<&Path>,
) -> Result<GateApproval, Refusal> {
    gate_with_scope_resolver(
        args,
        policy,
        || {
            if repo_scope.is_empty() {
                Err("repository scope was unavailable at sandbox startup".to_string())
            } else {
                Ok(repo_scope.to_vec())
            }
        },
        real_git,
    )
}

fn gate_with_scope_resolver(
    args: &[&str],
    policy: &GatePolicy,
    resolve_scope: impl FnOnce() -> Result<Vec<String>, String>,
    real_git: Option<&Path>,
) -> Result<GateApproval, Refusal> {
    gate_with_scope_resolver_for(
        args,
        policy,
        configured_gh_hosts(),
        gh_extensions(),
        resolve_scope,
        real_git,
    )
}

/// The one exit of the gate. Every approval that pins a repository (`GH_REPO`)
/// passes [`operands_name_only`] here, whichever branch produced it: gh reads a
/// URL operand before `GH_REPO`, so the pin alone does not bind the target.
fn gate_with_scope_resolver_for(
    args: &[&str],
    policy: &GatePolicy,
    hosts: Option<&[String]>,
    extensions: &[String],
    resolve_scope: impl FnOnce() -> Result<Vec<String>, String>,
    real_git: Option<&Path>,
) -> Result<GateApproval, Refusal> {
    let approval = gate_decision(args, policy, hosts, extensions, resolve_scope, real_git)?;
    // Writes only: a read by URL follows the same cross-repo read policy as
    // the equivalent `-R` read, which the pin does not restrict either.
    if let Some(pin) = approval.repo_scope.as_deref()
        && let Some(cmd) = parse_command(args)
        && (approval.check_merge_protection
            || evaluate_with_extensions(&cmd, policy.allow_api_write, extensions).decision
                == Decision::ScopeCheck)
    {
        let (host, repo) = split_member(pin);
        let member = member_name(host, repo);
        if !operands_name_only(args, &cmd, &member) {
            return Err(Refusal {
                headline: "'gh' was given a URL operand for another repository.".to_string(),
                guidance: format!(
                    "gh takes the repository from a URL before -R. Pass a number, \
                     or a URL in {member}, as the operand and in issue reference flags."
                ),
                agent_note: &[RESTRICTED, NOTE],
            });
        }
    }
    Ok(approval)
}

fn gate_decision(
    args: &[&str],
    policy: &GatePolicy,
    configured_hosts: Option<&[String]>,
    extensions: &[String],
    resolve_scope: impl FnOnce() -> Result<Vec<String>, String>,
    real_git: Option<&Path>,
) -> Result<GateApproval, Refusal> {
    let extension_pin = match listed_extension_argv_for(args, extensions, configured_hosts) {
        Some(Ok((_, pin))) => pin,
        Some(Err(refusal)) => return Err(refusal),
        None => None,
    };
    let hosts = configured_hosts.unwrap_or(default_gh_hosts());
    if let Some(flag) = misplaced_flag(args) {
        return Err(Refusal {
            headline: format!("'{flag}' before the gh subcommand is not allowed."),
            guidance: "gh may read the next word as the flag's value and run another \
                subcommand than the one the guard checked. Put flags after the subcommand, \
                for example 'gh auth status --hostname github.com'."
                .to_string(),
            agent_note: &[RESTRICTED, NOTE],
        });
    }
    let Some((cmd, raw_repo)) = parse_command_with_raw_repo(args) else {
        // No command parsed — this happens for `gh --help`, `gh --version`, `gh help`, etc.
        // These are read-only informational invocations — always allow.
        return Ok(GateApproval::default());
    };

    // Handle token-revealing `gh auth` commands (credential exfiltration prevention).
    //
    // Two paths print the raw OAuth token:
    //   • `gh auth token`             — dedicated token printer
    //   • `gh auth status --show-token` / `-t` — prints the token alongside status
    // The POLICY table classifies `auth status` as a read-only Allow, so every
    // spelling of the token flag (`--show-token`, `--show-token=true`, `-t`, and
    // bundled `-at`/`-ta` clusters — see `arg_reveals_token`) must be caught here
    // or it leaks the token with the default config. Plain `gh auth status` (no
    // token flag) stays allowed.
    let reveals_token_via_status = cmd.command == "auth"
        && cmd.subcommand.as_deref() == Some("status")
        && args.iter().any(|a| arg_reveals_token(a));
    if policy.block_auth_token
        && cmd.command == "auth"
        && (cmd.subcommand.as_deref() == Some("token") || reveals_token_via_status)
    {
        return Err(Refusal {
            headline: "revealing the GitHub token is not allowed in this environment.".to_string(),
            guidance: if cmd.subcommand.as_deref() == Some("token") {
                "Reason: token exfiltration prevention. Only plain 'gh auth token' (github.com, \
                 active account) is served, once, from the token cplt cached at launch; \
                 --user, another --hostname and --help are refused. Allowed gh commands \
                 already authenticate through the gh guard."
            } else {
                "Reason: token exfiltration prevention. Allowed gh commands already authenticate through the gh guard."
            }
            .to_string(),
            agent_note: &[
                "This operation is restricted by the cplt sandbox to prevent credential leaks.",
                NOTE,
            ],
        });
    }

    let mut result = evaluate_with_extensions(&cmd, policy.allow_api_write, extensions);

    // `allow_pr_merge` turns the merge Block into a ScopeCheck; the ruleset
    // condition is checked by the caller, which can reach the network.
    let gated_merge =
        policy.allow_pr_merge && cmd.command == "pr" && cmd.subcommand.as_deref() == Some("merge");
    if gated_merge {
        merge_selector(args).map_err(|reason| Refusal {
            headline: "'gh pr merge' is not allowed with these arguments.".to_string(),
            guidance: format!("Reason: {reason}."),
            agent_note: &[RESTRICTED, NOTE],
        })?;
        if !policy.scope_check {
            return Err(Refusal {
                headline: "'gh pr merge' is not allowed in this environment.".to_string(),
                guidance: "Reason: gh_guard.allow_pr_merge needs gh_guard.scope_check, \
                           which pins the repository whose rulesets are checked."
                    .to_string(),
                agent_note: &[RESTRICTED, NOTE],
            });
        }
        result = PolicyResult {
            decision: Decision::ScopeCheck,
            reason: "merging is allowed only into a branch whose rulesets gate it",
        };
    }

    // Without the scope check nothing holds the write to a repository.
    let review_request =
        policy.scope_check && result.decision == Decision::Block && is_review_request(args);
    if review_request {
        result = PolicyResult {
            decision: Decision::ScopeCheck,
            reason: "requesting pull request reviewers is allowed only in repositories in scope",
        };
    }

    // gh keeps the last `--hostname`; a check reading another one would
    // approve one host and let gh, and the github.com token, go to another.
    // Nothing needs two, so refuse rather than pick.
    if requested_hostnames(args).len() > 1 {
        return Err(Refusal {
            headline: "'gh' was given --hostname more than once.".to_string(),
            guidance: "Pass a single --hostname.".to_string(),
            agent_note: &[RESTRICTED, NOTE],
        });
    }

    // Every word that could select a repository must agree with the one the
    // parser picked; otherwise an arity mismatch could gate one repository
    // while gh targets another. Nothing needs two, so refuse rather than pick.
    if repo_selector_ambiguous(args, raw_repo.as_deref()) {
        return Err(Refusal {
            headline: "'gh' was given an ambiguous repository selector.".to_string(),
            guidance: "Pass a single -R/--repo, and do not start a flag value with \
                       '-R' or '--repo'."
                .to_string(),
            agent_note: &[RESTRICTED, NOTE],
        });
    }

    // gh expands placeholders inside a URL host after this check, so no
    // host comparison below can hold for one, whatever scope_check says.
    if any_templated_host(args) {
        return Err(Refusal {
            headline: "'gh' was given a URL whose host contains a placeholder.".to_string(),
            guidance: "Write the host out in full, for example 'https://api.github.com/...'."
                .to_string(),
            agent_note: &[RESTRICTED, NOTE],
        });
    }

    // A non-ASCII host defeats every ASCII comparison below, whatever
    // scope_check says (#1082).
    // An ambiguous `gh auth` prefix hides which value gh takes as the host,
    // so every argument counts as one then.
    let auth_ambiguous = cmd.command == "auth" && scan_hostnames(args).1;
    if host_words(args).iter().any(|a| non_ascii_host(a, false))
        || (auth_ambiguous && args.iter().any(|a| non_ascii_host(a, true)))
        || repo_flag_non_ascii(args)
        || requested_hostnames(args)
            .iter()
            .any(|h| non_ascii_host(h, true))
    {
        return Err(Refusal {
            headline: "'gh' was given a host with non-ASCII characters.".to_string(),
            guidance: "Spell the GitHub host in ASCII, for example 'github.com'.".to_string(),
            agent_note: &[RESTRICTED, NOTE],
        });
    }

    // Search uses a CSV filter, and extension pins were already validated.
    // Validate full selector URLs without using their parsed identities for scope checks.
    let shorthand = raw_repo.as_deref().and_then(shorthand_repo_flag);
    if cmd.command != "search"
        && extension_pin.is_none()
        && shorthand.is_none()
        && raw_repo
            .as_deref()
            .is_some_and(|value| repo_selector_url(value).is_none())
    {
        return Err(Refusal {
            headline: "'gh' was given an invalid -R/--repo value.".to_string(),
            guidance: "Use '-R OWNER/REPO' or '--repo=HOST/OWNER/REPO'.".to_string(),
            agent_note: &[RESTRICTED, NOTE],
        });
    }
    let explicit_repo_host = shorthand
        .filter(|(_, repo)| raw_repo.as_deref() != Some(*repo))
        .map(|(host, _)| host);

    // `-h` before a `gh auth` subcommand may swallow the subcommand name, so
    // the guard and gh can read different hosts (#1106).
    if policy.scope_check
        && cmd.command == "auth"
        && root_command(args)
            .0
            .and_then(|r| args.get(r + 1))
            .is_some_and(|a| a.starts_with('-'))
        && scan_hostnames(args).1
    {
        return Err(Refusal {
            headline: "'gh auth' arguments are ambiguous.".to_string(),
            guidance: "Put flags after the subcommand, for example \
                'gh auth status --hostname github.com'."
                .to_string(),
            agent_note: &[RESTRICTED, NOTE],
        });
    }

    // The GraphQL check names repositories as `owner/name`, without a host,
    // so it is only sound against github.com.
    if cmd.command == "api"
        && cmd.api_endpoint.as_deref() == Some("graphql")
        && let Some(hostname) = cmd.hostname.as_deref()
        && !hostname.eq_ignore_ascii_case(DEFAULT_GH_HOST)
    {
        return Err(Refusal {
            headline: format!(
                "'gh api graphql' is only supported on github.com, not '{hostname}'."
            ),
            guidance: String::new(),
            agent_note: &[RESTRICTED, NOTE],
        });
    }

    if policy.scope_check {
        if cmd.command == "api"
            && let Some(endpoint) = cmd.api_endpoint.as_deref()
            && github_api_endpoint_path(endpoint).is_err()
        {
            return Err(Refusal {
                headline: "'gh api' targets an endpoint outside 'https://api.github.com'."
                    .to_string(),
                guidance: String::new(),
                agent_note: &[RESTRICTED, NOTE],
            });
        }

        if let Some(hostname) = requested_hostname(args)
            && !host_allowed(hostname, hosts)
        {
            return Err(Refusal {
                headline: format!(
                    "'gh {} {}' targets GitHub host '{hostname}', outside the approved {} '{}'.",
                    cmd.command,
                    cmd.subcommand.as_deref().unwrap_or(""),
                    if hosts.len() == 1 { "host" } else { "hosts" },
                    hosts.join(", ")
                ),
                guidance: String::new(),
                agent_note: &[RESTRICTED, NOTE],
            });
        }
    }

    // Exactly `graphql` is the form `gh` treats as GraphQL (variables grouped,
    // GraphQL host). Every other spelling keeps the block in `evaluate_api`.
    if cmd.command == "api" && cmd.api_endpoint.as_deref() == Some("graphql") {
        return graphql_approval(args, policy, resolve_scope);
    }

    match result.decision {
        Decision::Allow => {
            allow_tier_approval(&cmd, explicit_repo_host, policy, resolve_scope, real_git)
        }
        Decision::ScopeCheck => {
            if !policy.scope_check {
                return Ok(GateApproval::default());
            }

            // `gh secret list` and `gh variable list|get` accept `-o/--org` and
            // `-u/--user` to read organization- or user-level settings without
            // `-R`. Refuse those under scope_check so they cannot bypass the
            // repository scope (#1354).
            if matches!(cmd.command.as_str(), "secret" | "variable")
                && let Some(flag) = org_or_user_scope_flag(&cmd, args)
            {
                return Err(Refusal {
                    headline: format!(
                        "'gh {} {}' with '{flag}' targets organization or user settings outside \
                         repository scope.",
                        cmd.command,
                        cmd.subcommand.as_deref().unwrap_or("")
                    ),
                    guidance: "Run it against an in-scope repository without org/user scope flags."
                        .to_string(),
                    agent_note: &[RESTRICTED, NOTE],
                });
            }

            let cross_repo_read = is_cross_repo_api_read(&cmd);
            let scope = match resolve_scope() {
                Ok(scope) => scope,
                Err(_) if cross_repo_read => return Ok(cross_repo_read_approval(&cmd)),
                Err(reason) => {
                    return Err(Refusal {
                        headline: format!(
                            "'gh {} {}' cannot verify target repository scope.",
                            cmd.command,
                            cmd.subcommand.as_deref().unwrap_or("")
                        ),
                        guidance: format!("Reason: {reason}."),
                        agent_note: &[RESTRICTED, NOTE],
                    });
                }
            };

            let invocation_repo = if requires_invocation_repo_check(&cmd) {
                Some(resolve_invocation_repo(real_git).map_err(|reason| Refusal {
                    headline: format!(
                        "'gh {}{}' cannot verify the repository for its implicit target.",
                        cmd.command,
                        cmd.subcommand
                            .as_deref()
                            .map(|s| format!(" {s}"))
                            .unwrap_or_default(),
                    ),
                    guidance: format!(
                        "Reason: {reason}.\n\
                         The invocation cwd must resolve to the repository captured at sandbox startup."
                    ),
                    agent_note: &[RESTRICTED, NOTE],
                })?)
            } else {
                None
            };

            if let Some(member) = is_repo_in_scope(&cmd, &scope, invocation_repo.as_deref()) {
                if review_request {
                    // The path names the repository, so only the host is open:
                    // `GH_REPO` alone leaves it to gh's default host.
                    return Ok(GateApproval {
                        host_pin: Some(split_member(&member).0.to_string()),
                        ..GateApproval::default()
                    });
                }
                // The matched member, never the launch repository: pinning the
                // launch repo with a set in play is #213, N repositories wide.
                Ok(GateApproval {
                    check_merge_protection: gated_merge,
                    ..approval_from_scope(Some(member))
                })
            } else if cross_repo_read {
                Ok(cross_repo_read_approval(&cmd))
            } else if let Some(invocation_repo) = invocation_repo.as_deref()
                && scope_member(&scope, invocation_repo).is_none()
            {
                Err(out_of_scope_cwd_error(
                    &cmd,
                    invocation_repo,
                    &scope,
                    "Run it from the startup repository's checkout.",
                ))
            } else {
                // Two ways forward exist and the message named neither, so a
                // session that hit this concluded it was blocked when a
                // supported command would have worked (#403). The higher-level
                // read commands really are allowed cross-repo with an explicit
                // `-R`, REST GET reads via `gh api` are allowed on allowlisted
                // endpoints, and another repository the user works in can be
                // named into the scope set.
                let target = cmd.repo_flag.clone().or_else(|| {
                    if api_destination_host(&cmd) != "github.com" {
                        return None;
                    }
                    let endpoint = github_api_endpoint_path(cmd.api_endpoint.as_deref()?).ok()?;
                    extract_repo_from_api_path(endpoint)
                });
                // Only validated identities can appear in copyable shell commands.
                // The raw selector can differ only by a validated github.com prefix.
                let clone_hint = target
                    .filter(|target| crate::link::is_valid_identity(target))
                    .and_then(|target| {
                        let (_, name) = target.split_once('/')?;
                        let clone_target = raw_repo.as_deref().unwrap_or(&target);
                        Some(format!(
                            " From the startup repository, run `gh repo clone {clone_target} ../{name}` \
                             followed by `cplt link {target} ../{name}`."
                        ))
                    })
                    .unwrap_or_default();
                Err(Refusal {
                    headline: format!(
                        "'gh {}{}' targets '{}' which is outside the startup repo '{}'.",
                        cmd.command,
                        cmd.subcommand
                            .as_deref()
                            .map(|s| format!(" {s}"))
                            .unwrap_or_default(),
                        raw_repo
                            .as_deref()
                            .or(cmd.api_endpoint.as_deref())
                            .unwrap_or("unknown"),
                        scope_label(&scope),
                    ),
                    guidance: format!(
                        "{}Reason: {}\n\
                         Ways forward: read-only commands take an explicit repository — \
                         `gh pr view -R <owner>/<repo> <number>`, `gh pr diff -R <owner>/<repo> \
                         <number>`, `gh issue view -R <owner>/<repo> <number>` — and REST GET \
                         reads via `gh api` (allowlisted code/project paths under \
                         `repos/<owner>/<repo>/...`, `search/*`, `orgs/<org>/repos`, \
                         `users/<user>`, `users/<user>/repos`, or `rate_limit`; pass `-X GET` with \
                         `-f`/`-F` query parameters, without `--input`) are allowed against any \
                         repository. Writes, state changes, and repository-scoped reads (secrets, \
                         variables) remain limited to the scope set. \
                         If the agent works in that repository too and it is checked out on this \
                         machine, name it with `cplt config set --local sandbox.repo_dirs <DIR>` \
                         and it joins the scope set — beside this repository or inside it, \
                         either works. If it only exists on GitHub, ask the operator to clone \
                         it beside the startup checkout outside cplt and link it by name, \
                          then relaunch cplt.{clone_hint}",
                        bare_api_path_hint(&cmd, invocation_repo.as_deref(), &scope),
                        result.reason,
                    ),
                    agent_note: &[RESTRICTED, NOTE],
                })
            }
        }

        Decision::Block => Err(Refusal {
            headline: format!(
                "'gh {}{}' is not allowed in this environment.",
                cmd.command,
                cmd.subcommand
                    .as_deref()
                    .map(|s| format!(" {s}"))
                    .unwrap_or_default(),
            ),
            // A raw API write has a narrow key of its own, and a refusal that
            // names only the blanket escape hatch is how a session ends up with
            // the whole guard off: one reached for `gh_guard.mode = "warn"` for
            // exactly this, which also drops the repository scope check. Say
            // the small thing that opens this one command.
            guidance: if cmd.command == "pr" && cmd.subcommand.as_deref() == Some("merge") {
                format!(
                    "Reason: {}. `cplt config set --force gh_guard.allow_pr_merge true` (weakens the sandbox) lets the agent \
                     merge its own pull requests into a branch whose rulesets require an \
                     approving review that a new push dismisses; `--admin` stays refused.",
                    result.reason
                )
            } else if result.reason.starts_with("gh api with") {
                format!(
                    "Reason: {}. Raw API writes are off by default because they bypass the \
                     per-command policy the guard rests on; the higher-level commands \
                     (`gh pr comment`, `gh issue comment`, `gh pr review`) are allowed and \
                     scope-checked. REST GET reads via `gh api` work against any repository \
                     (pass `-X GET` when using `-f`/`-F` query parameters, without `--input`). \
                     If a raw write is genuinely needed, \
                     `cplt config set --force gh_guard.allow_api_write true` (weakens the sandbox) opens writes to \
                     repositories in scope and nothing else — it is far narrower than \
                     turning the guard off. `gh api DELETE` stays refused either way.",
                    result.reason
                )
            } else {
                format!("Reason: {}", result.reason)
            } + review_request_hint(&cmd, policy),
            agent_note: &[
                "This operation is restricted by the cplt sandbox to prevent unintended changes.",
                NOTE,
            ],
        }),
        Decision::Unknown => match policy.unknown_command {
            UnknownCommandDecision::Allow => {
                allow_tier_approval(&cmd, explicit_repo_host, policy, resolve_scope, real_git)
            }
            UnknownCommandDecision::Block => Err(Refusal {
                headline: format!(
                    "'gh {}{}' is not recognized by the policy table.",
                    cmd.command,
                    cmd.subcommand
                        .as_deref()
                        .map(|s| format!(" {s}"))
                        .unwrap_or_default(),
                ),
                guidance: "This command may have been added in a newer gh CLI version.".to_string(),
                agent_note: &[
                    "This operation is restricted by the cplt sandbox (default-deny for unknown commands).",
                    NOTE,
                ],
            }),
        },
    }
}

/// Detect `-o`/`--org` or `-u`/`--user` on `gh secret`/`gh variable` commands,
/// skipping values of value-taking flags so `-e -o` is not a false positive and
/// never breaking on `--` so `-t -- ... -o other-org` cannot bypass the check.
fn org_or_user_scope_flag(cmd: &ParsedCommand, args: &[&str]) -> Option<&'static str> {
    let short_val = subcommand_short_value_flags(&cmd.command, cmd.subcommand.as_deref());
    let long_val = subcommand_long_value_flags(&cmd.command, cmd.subcommand.as_deref());
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if arg == "--org" || arg.starts_with("--org=") {
            return Some("--org");
        }
        if arg == "--user" || arg.starts_with("--user=") {
            return Some("--user");
        }
        if let Some(short) = arg.strip_prefix('-')
            && !short.starts_with('-')
            && !short.is_empty()
        {
            for ch in short.chars() {
                if ch == '=' {
                    break;
                }
                if ch == 'o' {
                    return Some("-o");
                }
                if ch == 'u' {
                    return Some("-u");
                }
                if short_val.contains(&ch) {
                    break;
                }
            }
        }
        i += 1 + usize::from(flag_takes_next(arg, short_val, long_val));
    }
    None
}

/// `gh api graphql`: read-only queries rooted at a repository in scope, and a
/// few review-thread mutations whose targets the caller verifies (#414).
///
/// Needs the scope check: with it off there is nothing to hold a GraphQL
/// request to, so it stays refused as it was before.
fn graphql_approval(
    args: &[&str],
    policy: &GatePolicy,
    resolve_scope: impl FnOnce() -> Result<Vec<String>, String>,
) -> Result<GateApproval, Refusal> {
    let refuse = |reason: String| Refusal {
        headline: "'gh api graphql' is not allowed in this form.".to_string(),
        guidance: format!(
            "Reason: {reason}.\n\
             Allowed: read-only queries whose root is repository(owner:, name:) for a \
             repository in scope and that select only pull request and review-thread \
             fields, and the mutations resolveReviewThread, \
             unresolveReviewThread and addPullRequestReviewThreadReply on review threads \
             in scope, sent with -f/-F fields. See docs/gh-guard.md."
        ),
        agent_note: &[RESTRICTED, NOTE],
    };
    if !policy.scope_check {
        return Err(refuse(
            "GraphQL is only allowed with gh_guard.scope_check on".to_string(),
        ));
    }
    let scope = resolve_scope().map_err(&refuse)?;
    let graphql_targets = crate::gh_graphql::check(args, &scope).map_err(refuse)?;
    Ok(GateApproval {
        repo_scope: None,
        // The check names repositories without a host: hold gh to github.com.
        host_pin: Some(DEFAULT_GH_HOST.to_string()),
        check_merge_protection: false,
        graphql_targets,
    })
}

/// The refusal for a GraphQL mutation whose target failed verification.
pub fn graphql_target_refusal(reason: &str) -> Refusal {
    Refusal {
        headline: "'gh api graphql' writes to a node that is not verified to be in scope."
            .to_string(),
        guidance: format!("Reason: {reason}."),
        agent_note: &[RESTRICTED, NOTE],
    }
}

fn approval_from_scope(repo_scope: Option<String>) -> GateApproval {
    GateApproval {
        repo_scope: repo_scope.map(|member| {
            let (host, repo) = split_member(&member);
            format!("{host}/{repo}")
        }),
        host_pin: None,
        check_merge_protection: false,
        graphql_targets: Vec::new(),
    }
}

fn cross_repo_read_approval(cmd: &ParsedCommand) -> GateApproval {
    GateApproval {
        host_pin: Some(api_destination_host(cmd).to_ascii_lowercase()),
        ..GateApproval::default()
    }
}

/// The pull request a `gh pr merge` names (`None`: the current branch's), or
/// why the arguments are refused.
///
/// Every flag must be one `gh pr merge` is known to take, so the selector read
/// here is the one gh will read: an unknown flag that takes a value would make
/// the check look at one pull request and gh merge another. `--admin` is
/// refused in any spelling and position, even as another flag's value — it
/// bypasses exactly the rules the check relies on.
pub fn merge_selector(args: &[&str]) -> Result<Option<String>, String> {
    parse_merge_args(args).map(|m| m.selector.map(str::to_string))
}

/// A `gh pr merge` split into what the gate rewrites and what it keeps.
struct MergeArgs<'a> {
    selector: Option<&'a str>,
    /// Every flag with its value, in order, except `--match-head-commit`.
    flags: Vec<&'a str>,
    /// Each `--match-head-commit` value the caller passed.
    heads: Vec<&'a str>,
}

fn parse_merge_args<'a>(args: &[&'a str]) -> Result<MergeArgs<'a>, String> {
    const WITH_VALUE: &[&str] = &[
        "-R",
        "--repo",
        "-b",
        "--body",
        "-F",
        "--body-file",
        "-t",
        "--subject",
        "-A",
        "--author-email",
        "--match-head-commit",
    ];
    const BOOLEAN: &[&str] = &[
        "--auto",
        "--disable-auto",
        "-d",
        "--delete-branch",
        "-m",
        "--merge",
        "-r",
        "--rebase",
        "-s",
        "--squash",
    ];
    if args
        .iter()
        .any(|a| *a == "--admin" || a.starts_with("--admin="))
    {
        return Err("`--admin` bypasses the branch rules this opt-in depends on".to_string());
    }
    let mut positionals = Vec::new();
    let mut flags = Vec::new();
    let mut heads = Vec::new();
    let mut end_of_flags = false;
    let mut it = args.iter();
    while let Some(&arg) = it.next() {
        if end_of_flags || !arg.starts_with('-') || arg == "-" {
            positionals.push(arg);
            continue;
        }
        if arg == "--" {
            end_of_flags = true;
            continue;
        }
        let (name, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(name, value)| (name, Some(value)));
        if WITH_VALUE.contains(&name) {
            let value = inline.or_else(|| it.next().copied());
            if name == "--match-head-commit" {
                heads.push(value.unwrap_or_default());
            } else {
                flags.push(arg);
                if inline.is_none() {
                    flags.extend(value);
                }
            }
        } else if (name.len() > 2
            && !name.starts_with("--")
            && name.get(..2).is_some_and(|p| WITH_VALUE.contains(&p)))
            || BOOLEAN.contains(&name)
        {
            // A boolean, or `-b<value>`: a short flag with its value attached.
            flags.push(arg);
        } else {
            return Err(format!(
                "`{arg}` is not a flag cplt knows `gh pr merge` to take \
                 (spell short flags separately)"
            ));
        }
    }
    let selector = match positionals.as_slice() {
        ["pr", "merge"] => None,
        ["pr", "merge", selector] => Some(*selector),
        _ => return Err("expected at most one pull request selector".to_string()),
    };
    Ok(MergeArgs {
        selector,
        flags,
        heads,
    })
}

/// Percent-encode a branch name for a REST path, keeping `/`.
fn encode_branch(branch: &str) -> String {
    branch
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Whether one rule from `GET /repos/{o}/{r}/rules/branches/{b}` gates a merge:
/// a pull-request rule requiring at least one approving review, where that
/// approval cannot be carried past a later push (`dismiss_stale_reviews_on_push`
/// or `require_last_push_approval`). Without either, the agent could collect an
/// approval, push unreviewed commits and merge. A missing field counts as off.
///
/// Status checks do not count: the pull request's author controls CI, by editing
/// the workflows in the pull request or posting a status with `allow_api_write`.
/// A merge queue alone does not count either.
fn rule_gates_merge(rule: &serde_json::Value) -> bool {
    let params = &rule["parameters"];
    rule["type"] == "pull_request"
        && params["required_approving_review_count"]
            .as_u64()
            .is_some_and(|n| n >= 1)
        && (params["dismiss_stale_reviews_on_push"] == true
            || params["require_last_push_approval"] == true)
}

/// The ruleset condition behind `gh_guard.allow_pr_merge`.
///
/// `repo` is the member the gate approved (`github.com/owner/name`); `gh` runs
/// the real `gh` with the given arguments and returns its stdout — the seam the
/// tests replace. Only reads are issued. The merge is allowed only when all of
/// these hold, and refused on any lookup error:
///
/// - the pull request is in `repo` (a URL selector can name another one);
/// - its author is the authenticated account, so a required review cannot be
///   one the agent gave with that account (GitHub forbids self-approval);
/// - an active ruleset on its base branch requires an approving review that
///   a later push dismisses ([`rule_gates_merge`]), and the account cannot bypass that
///   ruleset (`current_user_can_bypass == "never"`).
///
/// On success it returns the argv to exec instead of `args`:
/// `pr merge <number> <flags> --match-head-commit <headRefOid>`, pinned to the
/// pull request and head that were checked. An agent-supplied
/// `--match-head-commit` naming another commit is refused.
///
/// What this does not cover: the facts are read at merge time by a `gh` that
/// runs in the agent's environment, so an agent that redirects gh's API traffic
/// could forge them; and the pull request's base branch, or that branch's rules,
/// could be changed between this check and the merge.
pub fn check_merge_protection(
    args: &[&str],
    repo: Option<&str>,
    gh: &mut dyn FnMut(&[&str]) -> Result<String, String>,
) -> Result<Vec<String>, Refusal> {
    let refuse = |reason: String| Refusal {
        headline: "'gh pr merge' is not allowed for this pull request.".to_string(),
        guidance: format!(
            "Reason: {reason}.\n\
             gh_guard.allow_pr_merge merges only the authenticated account's own pull \
             requests, into a branch where an active ruleset the account cannot bypass \
             requires an approving review that a new push dismisses. Leave this merge \
             to a human."
        ),
        agent_note: &[RESTRICTED, NOTE],
    };
    let failed = |e: String| refuse(format!("the protection check could not complete: {e}"));
    let json = |out: String| -> Result<serde_json::Value, String> {
        serde_json::from_str(&out).map_err(|e| format!("unreadable GitHub response: {e}"))
    };

    let Some(repo) = repo else {
        return Err(refuse("no repository was pinned for the merge".into()));
    };
    let Some(repo) = repo.strip_prefix("github.com/") else {
        return Err(refuse(format!(
            "{repo} is not on github.com; the protection check reads github.com rulesets only"
        )));
    };
    let merge = parse_merge_args(args).map_err(refuse)?;
    // gh refuses `-R` without a selector, so a bare `gh pr merge` is looked up
    // without it: the caller runs every lookup with `GH_REPO` pinned to `repo`,
    // as the merge itself runs. The selector stays a separate argument.
    let mut view = vec!["pr", "view", "--json", "url,baseRefName,author,headRefOid"];
    if let Some(selector) = merge.selector {
        view.extend(["-R", repo, "--", selector]);
    }
    let pr = gh(&view).and_then(json).map_err(failed)?;
    let (Some(url), Some(base), Some(author), Some(head)) = (
        pr["url"].as_str(),
        pr["baseRefName"].as_str(),
        pr["author"]["login"].as_str(),
        pr["headRefOid"].as_str().filter(|h| !h.is_empty()),
    ) else {
        return Err(failed(
            "the pull request lookup returned no url, base, author or head".into(),
        ));
    };
    let Some((_, number)) = url
        .strip_prefix("https://github.com/")
        .and_then(|rest| rest.split_once("/pull/"))
        .filter(|(r, n)| {
            repos_match(r, repo) && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
        })
    else {
        return Err(refuse(format!("pull request {url} is not in {repo}")));
    };
    if let Some(other) = merge.heads.iter().find(|h| **h != head) {
        return Err(refuse(format!(
            "--match-head-commit {other} is not the head of {url} ({head})"
        )));
    }
    let viewer = gh(&["api", "user"]).and_then(json).map_err(failed)?;
    let Some(viewer) = viewer["login"].as_str() else {
        return Err(failed("the account lookup returned no login".into()));
    };
    if !author.eq_ignore_ascii_case(viewer) {
        return Err(refuse(format!(
            "pull request {url} was opened by '{author}', not by the authenticated account '{viewer}'"
        )));
    }

    // One page of 100 rules, not paginated: a protecting rule on a later page is
    // missed, which refuses the merge (fails closed).
    let rules_path = format!(
        "repos/{repo}/rules/branches/{}?per_page=100",
        encode_branch(base)
    );
    let rules = gh(&["api", &rules_path]).and_then(json).map_err(failed)?;
    let Some(rules) = rules.as_array() else {
        return Err(failed("the rules lookup did not return a list".into()));
    };
    let mut ruleset_ids: Vec<u64> = rules
        .iter()
        .filter(|rule| rule_gates_merge(rule))
        .filter_map(|rule| rule["ruleset_id"].as_u64())
        .collect();
    ruleset_ids.sort_unstable();
    ruleset_ids.dedup();
    if ruleset_ids.is_empty() {
        return Err(refuse(format!(
            "no active ruleset on '{base}' in {repo} requires an approving review that a new push dismisses"
        )));
    }
    for id in ruleset_ids {
        let ruleset = gh(&["api", &format!("repos/{repo}/rulesets/{id}")])
            .and_then(json)
            .map_err(failed)?;
        if ruleset["enforcement"] == "active" && ruleset["current_user_can_bypass"] == "never" {
            // Pin the merge to what was checked: gh would otherwise resolve a
            // bare merge (or a branch selector) again, after the agent had a
            // chance to switch branches or push.
            let mut pinned = vec!["pr".to_string(), "merge".to_string(), number.to_string()];
            pinned.extend(merge.flags.iter().map(|f| (*f).to_string()));
            pinned.extend(["--match-head-commit".to_string(), head.to_string()]);
            return Ok(pinned);
        }
    }
    Err(refuse(format!(
        "every ruleset on '{base}' in {repo} that gates merges can be bypassed by the \
         authenticated account, or is not enforced"
    )))
}

/// Every `--hostname` value, in order. gh (pflag) keeps the LAST one.
///
/// Under `gh auth <subcommand>` the shorthand `-h` is `--hostname` too
/// (elsewhere, and for the bare `gh auth -h` group, it is help): alone, as
/// `-h=x`/`-hx`, or at the end of a bool cluster like `-ah`. Missing it let
/// `gh auth status -h x.ghe.com` past the host checks with the github.com token
/// (#1049).
pub fn requested_hostnames<'a>(args: &'a [&str]) -> Vec<&'a str> {
    scan_hostnames(args).0
}

/// gh's top-level command words, from `gh --help`.
const GH_COMMANDS: &[&str] = &[
    "agent-task",
    "alias",
    "api",
    "attestation",
    "auth",
    "browse",
    "cache",
    "co",
    "codespace",
    "completion",
    "config",
    "copilot",
    "discussion",
    "event",
    "extension",
    "gist",
    "gpg-key",
    "issue",
    "label",
    "licenses",
    "org",
    "pr",
    "preview",
    "project",
    "release",
    "repo",
    "ruleset",
    "run",
    "search",
    "secret",
    "skill",
    "ssh-key",
    "status",
    "variable",
    "workflow",
];

/// Index of the first root-level positional, skipping the values of known
/// value flags (`-R`/`--repo`/`--hostname`), and whether a root flag before it
/// was unknown, so its value could have been mistaken for the command.
fn root_command(args: &[&str]) -> (Option<usize>, bool) {
    let mut unknown = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a == "--" {
            return (Some(i + 1).filter(|&j| j < args.len()), unknown);
        }
        if !a.starts_with('-') || a == "-" {
            return (Some(i), unknown);
        }
        if let Some(long) = a.strip_prefix("--") {
            match long
                .split_once('=')
                .map_or((long, None), |(n, v)| (n, Some(v)))
            {
                ("repo" | "hostname", None) => i += 1,
                ("repo" | "hostname" | "help" | "version", _) => {}
                _ => unknown = true,
            }
        } else if a == "-R" || a == "-h" {
            // gh reads a root `-h` as `--hostname` under `gh auth`, so it takes a value.
            i += 1;
        } else if !a.starts_with("-R") {
            // `-hX`, `-ah`: not a flag gh knows at the root.
            unknown = true;
        }
        i += 1;
    }
    (None, unknown)
}

/// A flag before the command or subcommand that cobra may read as taking the
/// next word as its value, so the guard would check one subcommand while gh
/// runs another: `gh auth -h git-credential token` runs `auth token` (#1075).
/// The known value flags (`-R`/`--repo`/`--hostname`/`-h`) and `--help` are
/// fine; any other flag is returned when a positional follows it. Bare
/// `gh auth -h` and `gh --help` stay help.
fn misplaced_flag<'a>(args: &[&'a str]) -> Option<&'a str> {
    // Commands with no subcommands, whose flags may precede a positional.
    const LEAF: &[&str] = &[
        "api",
        "browse",
        "co",
        "completion",
        "copilot",
        "licenses",
        "stack",
        "status",
    ];
    let (root, unknown) = root_command(args);
    // An unknown flag may have eaten every positional as values that cobra
    // reads as the command (`gh --body -R pr --body -R merge` runs `pr merge`).
    let Some(root) = root else {
        return args
            .iter()
            .find(|a| a.starts_with('-'))
            .copied()
            .filter(|_| unknown && args.iter().any(|a| !a.starts_with('-')));
    };
    // cobra drops empty arguments, so `gh "" pr merge` runs `pr merge`, and
    // leaves a lone `-` out of command resolution while keeping it as a
    // positional, so `gh - gist -d view create` runs `gist create -`.
    if let Some(&a) = args[..=root].iter().find(|a| a.is_empty() || **a == "-") {
        return Some(a);
    }
    if unknown {
        return args[..root].iter().find(|a| a.starts_with('-')).copied();
    }
    if !GH_COMMANDS.contains(&args[root]) || LEAF.contains(&args[root]) {
        return None;
    }
    let mut i = root + 1;
    while let Some(&a) = args.get(i) {
        if a.is_empty() || a == "-" {
            return Some(a);
        }
        if !a.starts_with('-') {
            return None;
        }
        // cobra gives `-R` under `repo` the next word even where the guard's
        // subcommand hint reads it as valueless (#1105).
        if args[root] == "repo" && (a.starts_with("--repo") || a.starts_with("-R")) {
            return Some(a);
        }
        match a {
            "-R" | "-h" | "--repo" | "--hostname" => i += 1,
            "--help" => {}
            _ if a.starts_with("--repo=")
                || a.starts_with("--hostname=")
                || (a.starts_with("-R") && !a.starts_with("--")) => {}
            _ => {
                return args[i + 1..]
                    .iter()
                    .any(|b| !b.starts_with('-'))
                    .then_some(a);
            }
        }
        i += 1;
    }
    None
}

/// [`requested_hostnames`], plus whether the scan met a `gh auth` flag it does
/// not know, so it cannot tell a value from a flag. The token check withholds
/// the token then; the gate does not refuse on it alone.
///
/// The `gh auth` flag tables are the union over `gh auth <cmd> --help` for
/// login, logout, refresh, setup-git, status, switch and token. No letter means
/// one thing in one subcommand and another elsewhere. A value-taking flag eats
/// the rest of its cluster or the next argument, so `--jq '-length'` or
/// `-uother` is never read as `-h`. Under `gh auth`, `--` ends the scan as it
/// ends pflag's; elsewhere a `--` may be a flag value, so the scan goes on.
fn scan_hostnames<'a>(args: &'a [&str]) -> (Vec<&'a str>, bool) {
    const AUTH_SUBCOMMANDS: &[&str] = &[
        "login",
        "logout",
        "refresh",
        "setup-git",
        "status",
        "switch",
        "token",
    ];
    const AUTH_SHORT_VALUE: &str = "hprsu";
    const AUTH_SHORT_BOOL: &str = "acftw";
    const AUTH_LONG_VALUE: &[&str] = &[
        "hostname",
        "git-protocol",
        "scopes",
        "remove-scopes",
        "user",
        "jq",
        "json",
        "template",
    ];
    const AUTH_LONG_BOOL: &[&str] = &[
        "clipboard",
        "expiring",
        "insecure-storage",
        "skip-ssh-key",
        "web",
        "with-token",
        "reset-scopes",
        "force",
        "active",
        "no-refresh",
        "show-token",
        "help",
    ];
    // `gh auth git-credential` and the bare group are not `-h`-is-hostname.
    // A flag before the subcommand (`gh -hX auth status`, `gh auth -hX status`)
    // could be a value or a host, so it is ambiguous; bare `gh auth -h` is help.
    // A flag value can look positional, so any later subcommand name counts.
    let (root, unknown) = root_command(args);
    let auth_at = root.filter(|&i| args[i] == "auth");
    let auth_sub = auth_at.and_then(|i| {
        args.iter()
            .enumerate()
            .skip(i + 1)
            .filter(|(_, a)| !a.starts_with('-'))
            .find(|(_, s)| AUTH_SUBCOMMANDS.contains(s))
            .map(|(j, _)| (i, j))
    });
    // Hostname flags in any form (`-h <v>`, `-h<v>`, `-h=<v>`, `--hostname <v>`,
    // `--hostname=<v>`) may sit between `auth` and the subcommand, as
    // parse_command allows; the scan must still see every host, and they are
    // not ambiguous. Any other flag there is.
    let auth = auth_sub.is_some_and(|(i, j)| {
        let mut k = i + 1;
        while k < j {
            k += match args[k] {
                "-h" | "--hostname" => 2,
                "--help" => 1,
                a if a.starts_with("-h") || a.starts_with("--hostname=") => 1,
                _ => break,
            };
        }
        k == j
    });
    let mut found = Vec::new();
    // An unknown root flag may take a value (`gh --x v auth ...`): then any
    // `auth` positional before another command word could be the command.
    let mut ambiguous = (auth_sub.is_some() && !auth)
        || (unknown
            && root.is_some_and(|i| {
                args[i..]
                    .iter()
                    .filter(|a| !a.starts_with('-'))
                    .find(|a| **a == "auth" || GH_COMMANDS.contains(a))
                    == Some(&"auth")
            }));
    let mut iter = args.iter().copied();
    while let Some(arg) = iter.next() {
        // pflag stops at `--` only when it is not a flag's value. The flag
        // tables are known only under `gh auth`, so elsewhere keep scanning:
        // `gh api --jq -- --hostname x` must still see the host.
        if auth && arg == "--" {
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, inline) = long
                .split_once('=')
                .map_or((long, None), |(n, v)| (n, Some(v)));
            if name == "hostname" {
                found.push(inline.unwrap_or_else(|| iter.next().unwrap_or("")));
            } else if auth && AUTH_LONG_VALUE.contains(&name) {
                if inline.is_none() {
                    iter.next();
                }
            } else if auth && !AUTH_LONG_BOOL.contains(&name) {
                ambiguous = true;
            }
        } else if auth && let Some(cluster) = arg.strip_prefix('-').filter(|c| !c.is_empty()) {
            for (pos, c) in cluster.char_indices() {
                if AUTH_SHORT_VALUE.contains(c) {
                    let value = &cluster[pos + 1..];
                    // pflag: `-h=` is an empty value, not the next argument.
                    let value = match value.strip_prefix('=') {
                        Some(v) => v,
                        None if value.is_empty() => iter.next().unwrap_or(""),
                        None => value,
                    };
                    if c == 'h' {
                        found.push(value);
                    }
                    break;
                } else if !AUTH_SHORT_BOOL.contains(c) {
                    ambiguous = true;
                    break;
                } else if cluster[pos + c.len_utf8()..].starts_with('=') {
                    // pflag: `-a=false` gives the rest of the cluster to `a`.
                    break;
                }
            }
        }
    }
    (found, ambiguous)
}

/// The `--hostname` gh will use: the last one, as pflag reads it. The gate
/// refuses a repeated flag outright, so this is only ever the single value.
fn requested_hostname<'a>(args: &'a [&str]) -> Option<&'a str> {
    requested_hostnames(args).last().copied()
}

fn github_api_endpoint_path(endpoint: &str) -> Result<&str, ()> {
    if endpoint.contains("://") {
        endpoint.strip_prefix("https://api.github.com/").ok_or(())
    } else {
        Ok(endpoint)
    }
}

// ── Git push prevention ───────────────────────────────────────────────

/// Git subcommands that perform remote writes.
/// Blocked by the git wrapper to prevent agents from pushing code.
///
/// `subtree` is NOT here: only `git subtree push` is a remote write — the
/// `add`/`pull`/`split`/`merge` subcommands are local operations. It is handled
/// as a special case in `gate_git` so the local forms stay allowed.
const GIT_BLOCKED_SUBCOMMANDS: &[&str] = &["push", "request-pull", "send-pack"];

/// Git subcommands that are always allowed (read-only or local-only).
const GIT_ALLOWED_SUBCOMMANDS: &[&str] = &[
    // Porcelain: reading
    "status",
    "log",
    "show",
    "diff",
    "shortlog",
    "describe",
    "blame",
    "grep",
    "bisect",
    "range-diff",
    "notes",
    // Porcelain: branching/local writes
    "branch",
    "checkout",
    "switch",
    "merge",
    "rebase",
    "cherry-pick",
    "revert",
    "reset",
    "restore",
    "stash",
    "tag",
    "worktree",
    // Porcelain: working tree
    "add",
    "rm",
    "mv",
    "clean",
    "sparse-checkout",
    // Porcelain: commits
    "commit",
    "am",
    "apply",
    // Porcelain: remote reads
    "fetch",
    "pull",
    "clone",
    "ls-remote",
    "remote",
    // Porcelain: inspection
    "reflog",
    "fsck",
    "count-objects",
    "verify-commit",
    "verify-tag",
    // Porcelain: config and misc
    "config",
    "help",
    "version",
    "init",
    "archive",
    "rev-parse",
    "rev-list",
    "for-each-ref",
    // Plumbing: reads
    "cat-file",
    "hash-object",
    "ls-tree",
    "ls-files",
    "diff-tree",
    "diff-files",
    "diff-index",
    "merge-base",
    "name-rev",
    "symbolic-ref",
    "show-ref",
    "var",
    "check-ref-format",
    "fmt-merge-msg",
    "mailinfo",
    "mailsplit",
    "stripspace",
    "check-ignore",
    "show-index",
    // Plumbing: index and tree objects. OpenCode v2 snapshots run these against
    // its own `--git-dir` (#738). They write the index and loose objects, never
    // a ref, and as builtins they cannot be shadowed by an alias.
    "update-index",
    "write-tree",
    // Plumbing: packing (local)
    "pack-objects",
    "unpack-objects",
    "index-pack",
    "pack-refs",
    "prune",
    "gc",
    "maintenance",
    "rerere",
    // Misc
    "submodule",
    "lfs",
    // subtree: local forms (add/pull/split/merge) allowed; `subtree push` is
    // blocked as a special case in gate_git.
    "subtree",
];

/// `git push` flags that consume a following space-separated value.
///
/// NOTE: `--force-with-lease` and `--signed` are intentionally absent. They only
/// accept an `=`-attached value (`--force-with-lease=ref`, `--signed=true`) — never
/// a space-separated argument. Listing them here would wrongly swallow the next
/// positional (the remote/refspec), both false-blocking legitimate pushes and
/// corrupting branch detection. This single list is shared by all push parsers so
/// the rule can't drift between copies.
pub const PUSH_FLAGS_WITH_VALUE: &[&str] =
    &["--repo", "--receive-pack", "--exec", "-o", "--push-option"];

/// Every long option real `git push` accepts, transcribed from `git push -h`
/// (git 2.50.1, Apple Git-155) — plus `--help`, which parse-options adds to
/// every builtin. The usage's `--[no-]x` spelling means `--no-x` is accepted
/// too, so the check strips a leading `no-` before looking a name up here.
///
/// Fail-closed by design. Git's parse-options also resolves *unique
/// abbreviations* (`--rep` → `--repo`, `--forc` → `--force`, `--al` →
/// `--all`), which every parser in this file — all of them exact-match — reads
/// as something else entirely: an abbreviated `--repo` leaves the destination
/// URL sitting in refspec position, where it is taken for a branch name that
/// is not the protected one, and an abbreviated `--force`/`--mirror`/`--tags`
/// is invisible to force and unconstrainable-mode detection. Rather than
/// reimplement git's prefix matching (and inherit its ambiguity rules), any
/// option not spelled out exactly is refused while a push guard is active.
/// A future git option therefore gets refused rather than silently misparsed;
/// when one appears, add it here.
const PUSH_LONG_OPTIONS: &[&str] = &[
    "all",
    "atomic",
    "branches",
    "delete",
    "dry-run",
    "exec",
    "follow-tags",
    "force",
    "force-if-includes",
    "force-with-lease",
    "help",
    "ipv4",
    "ipv6",
    "mirror",
    "porcelain",
    "progress",
    "prune",
    "push-option",
    "quiet",
    "receive-pack",
    "recurse-submodules",
    "repo",
    "set-upstream",
    "signed",
    "tags",
    "thin",
    "verbose",
    "verify",
];

/// The first `git push` option token that cannot be bound to an exact option,
/// if any: an unknown/abbreviated long option, or a bundled short cluster.
///
/// Bundling is refused rather than expanded for the same reason abbreviation
/// is: `-vo`, `-qo`, `-fu` and friends all parse in git and in none of this
/// file's parsers. The one single-dash token longer than two characters that
/// is unambiguous is `-o<value>` (`git push -oci.skip`), so it stays allowed.
///
/// Walks arguments the same way [`push_positionals`] does, so a flag's *value*
/// (`-o --whatever`) is never mistaken for an option, and everything after
/// `--` is positional.
fn unbindable_push_option<'a>(push_args: &[&'a str]) -> Option<&'a str> {
    let mut i = 0;
    while i < push_args.len() {
        let arg = push_args[i];
        if arg == "--" {
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let name = long.split('=').next().unwrap_or(long);
            if !PUSH_LONG_OPTIONS.contains(&name.strip_prefix("no-").unwrap_or(name)) {
                return Some(arg);
            }
        } else if arg.starts_with('-') && arg.len() > 2 && !arg.starts_with("-o") {
            return Some(arg);
        }
        if arg.starts_with('-') {
            if !arg.contains('=') && PUSH_FLAGS_WITH_VALUE.contains(&arg) {
                i += 2; // skip flag and its value
            } else {
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    None
}

/// True if `arg` is a force-push *flag* (`--force`, `-f`, a bundled short
/// cluster containing `f`, or a `--force-with-lease`/`--force-if-includes`
/// variant, which may carry an `=`-attached value).
fn is_force_push_flag(arg: &str) -> bool {
    arg == "--force"
        || arg == "-f"
        || arg.starts_with("--force-with-lease")
        || arg.starts_with("--force-if-includes")
        || (!arg.starts_with("--")
            && arg.starts_with('-')
            && !arg.starts_with("-o")
            && arg[1..].contains('f'))
}

/// Collect the positional arguments (remote, refspecs) from `git push` args,
/// skipping flags and any values they consume. Shared so remote/branch/force
/// parsing all see the same positional set.
fn push_positionals<'a>(push_args: &[&'a str]) -> Vec<&'a str> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < push_args.len() {
        let arg = push_args[i];
        if arg == "--" {
            // Everything after `--` is positional.
            positionals.extend_from_slice(&push_args[i + 1..]);
            break;
        }
        if arg.starts_with('-') {
            if !arg.contains('=') && PUSH_FLAGS_WITH_VALUE.contains(&arg) {
                i += 2; // skip flag and its value
            } else {
                i += 1; // boolean flag or `--flag=value`
            }
            continue;
        }
        positionals.push(arg);
        i += 1;
    }
    positionals
}

/// Whether a `git push` invocation performs a force update.
///
/// Recognizes both explicit force flags AND the `+`-prefixed refspec shorthand
/// (`git push origin +main`, `+feature:feature`), which forces the update with no
/// flag at all. The refspec form is checked only against positionals so a `+` in a
/// flag value can't produce a false positive.
fn push_is_force(push_args: &[&str]) -> bool {
    // Mirroring and pruning discard remote refs the way a force does. Deleting
    // one named branch is judged separately, by [`push_deletion_refused`].
    if push_args
        .iter()
        .any(|a| is_force_push_flag(a) || matches!(*a, "--mirror" | "--prune"))
    {
        return true;
    }
    push_positionals(push_args)
        .iter()
        .any(|a| a.starts_with('+'))
}

fn push_is_delete(push_args: &[&str]) -> bool {
    push_args.iter().any(|a| matches!(*a, "--delete" | "-d"))
}

/// The remote refs a push deletes: every refspec under `--delete`/`-d`, and
/// each `:dst` refspec otherwise. A lone `:` is the matching push, not a
/// deletion.
fn push_deleted_refs<'a>(push_args: &[&'a str]) -> Vec<&'a str> {
    let positionals = push_positionals(push_args);
    let refspecs = if positionals.len() == 1 && positionals[0].contains(':') {
        &positionals[..]
    } else {
        positionals.get(1..).unwrap_or(&[])
    };
    let deleting = push_is_delete(push_args);
    refspecs
        .iter()
        .filter_map(|spec| {
            let bare = spec.strip_prefix('+').unwrap_or(spec);
            if deleting {
                Some(bare)
            } else {
                bare.strip_prefix(':').filter(|d| !d.is_empty())
            }
        })
        .collect()
}

/// The first deleted ref that is not provably an ordinary, unprotected branch.
///
/// Deleting a feature branch stays allowed under force-push prevention. Not
/// allowed: an unknown default branch (fail closed), the default branch or a
/// `main`/`master` floor name, a non-branch ref, a name git could expand on the
/// remote (`heads/x`), and a bare name that `is_plain_remote_branch` does not
/// confirm — git resolves a bare `v0` to the tag when one exists.
fn push_deletion_refused<'a>(
    push_args: &[&'a str],
    default_branch: Option<&str>,
    is_plain_remote_branch: impl Fn(&str) -> bool,
) -> Option<&'a str> {
    push_deleted_refs(push_args).into_iter().find(|name| {
        let qualified = name.strip_prefix("refs/heads/");
        let b = qualified.unwrap_or(name);
        default_branch.is_none()
            || b.is_empty()
            || b.contains('*')
            || ["refs/", "heads/", "tags/"]
                .iter()
                .any(|p| b.starts_with(p))
            || is_protected_branch(b, default_branch)
            || (qualified.is_none() && !is_plain_remote_branch(b))
    })
}

/// Whether every URL a push to `remote` writes to has `refs/heads/<name>` and
/// no `refs/tags/<name>`. Probes the push URLs (`pushurl`, `pushInsteadOf`
/// applied), not the fetch URL. No resolvable push URL means no.
/// `ls-remote` patterns match on a path tail, so the refs are compared whole.
fn remote_has_only_branch(real_git: &Path, repo_args: &[&str], remote: &str, name: &str) -> bool {
    let urls = push_urls(real_git, repo_args, remote);
    !urls.is_empty()
        && urls.iter().all(|url| {
            // `ls-remote` applies `url.*.insteadOf` to the URL again; `push`
            // does not. Probe only a URL that ls-remote leaves unchanged.
            let unchanged = run_git(real_git, repo_args, &["ls-remote", "--get-url", "--", url])
                .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == url);
            if !unchanged {
                return false;
            }
            let Some(out) = run_git(
                real_git,
                repo_args,
                &["ls-remote", "--heads", "--tags", "--", url, name],
            ) else {
                return false;
            };
            let refs: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|l| l.split('\t').nth(1).map(ToString::to_string))
                .collect();
            refs.iter().any(|r| *r == format!("refs/heads/{name}"))
                && !refs.iter().any(|r| *r == format!("refs/tags/{name}"))
        })
}

/// Config key prefixes that can redirect where a push lands (`remote.*`, `url.*`,
/// `push.*`, `branch.*`) or redefine what a subcommand runs (`alias.*`). Supplied
/// via `-c`/`--config-env` they diverge the exec'd push from the config the guard
/// authorized against, so they are refused at the gate.
///
/// `include.*`/`includeif.*` are here too: `-c include.path=<file>` pulls in an
/// arbitrary config file that can itself set `remote.origin.pushurl` (verified —
/// `get-url --push` then reports the diverted URL while the guard's probe, run
/// without the `-c`, still sees the real one). Blocking the include key closes
/// the indirection without having to chase what the included file might set.
const SENSITIVE_CONFIG_PREFIXES: &[&str] = &[
    "alias.",
    "remote.",
    "url.",
    "push.",
    "branch.",
    "include.",
    "includeif.",
    "submodule.",
    // The program that carries an ssh:// or git:// push. With the URL unchanged
    // it can still connect anywhere, so it decides the destination as much as
    // `remote.*.url` does.
    "core.sshcommand",
    "core.gitproxy",
    "ssh.",
    // `http.proxy` and `http.<url>.proxy`; see [`config_key_matches`].
    "http.*proxy",
];

/// Whether lowercased `key` matches `pattern`: a prefix, or with one `*` a
/// prefix and a suffix.
fn config_key_matches(key: &str, pattern: &str) -> bool {
    match pattern.split_once('*') {
        Some((head, tail)) => {
            key.len() >= head.len() + tail.len() && key.starts_with(head) && key.ends_with(tail)
        }
        None => key.starts_with(pattern),
    }
}

/// Environment variables that choose the transport program for a push, the
/// environment form of `core.sshCommand`, `ssh.variant` and `core.gitProxy`.
/// Their values are recorded at launch; a push under a changed value is refused.
pub const TRANSPORT_ENV_VARS: &[&str] = &[
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_SSH_VARIANT",
    "GIT_PROXY_COMMAND",
    // Where git looks for `git-remote-<scheme>` and its other helpers.
    "GIT_EXEC_PATH",
];

/// The first `-c` / `--config-env` key an agent supplied that matches a
/// [`SENSITIVE_CONFIG_PREFIXES`] entry, if any.
///
/// Scans the space-separated form (`-c k=v`, `--config-env k=ENV`), the attached
/// short form (`-ck=v`), and the `=`-attached long form (`--config-env=k=ENV`).
fn injected_sensitive_config_key(args: &[&str]) -> Option<(&'static str, String)> {
    injected_config_key(args, SENSITIVE_CONFIG_PREFIXES)
}

fn env_injected_sensitive_config_key(vars: &[(String, String)]) -> Option<String> {
    env_injected_config_key(vars, SENSITIVE_CONFIG_PREFIXES)
}

fn injected_config_key(args: &[&str], prefixes: &[&str]) -> Option<(&'static str, String)> {
    let sensitive = |kv: &str| -> Option<String> {
        let key = kv.split('=').next().unwrap_or(kv);
        let lower = key.to_ascii_lowercase();
        prefixes
            .iter()
            .any(|p| config_key_matches(&lower, p))
            .then(|| key.to_string())
    };
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if arg == "-c" || arg == "--config-env" {
            if let Some(kv) = args.get(i + 1) {
                if let Some(key) = sensitive(kv) {
                    // Name the flag the user actually typed; the refusal
                    // message quotes it back and the two are not
                    // interchangeable to someone acting on it.
                    let flag = if arg == "-c" { "-c" } else { "--config-env" };
                    return Some((flag, key));
                }
                i += 2;
                continue;
            }
        } else if crate::git::VALUE_TAKING_GLOBALS.contains(&arg) {
            i += 2;
            continue;
        } else if !arg.starts_with("--")
            && let Some(kv) = arg.strip_prefix("-c").filter(|s| !s.is_empty())
            && let Some(key) = sensitive(kv)
        {
            return Some(("-c", key));
        } else if let Some(kv) = arg.strip_prefix("--config-env=")
            && let Some(key) = sensitive(kv)
        {
            return Some(("--config-env", key));
        }
        i += 1;
    }
    None
}

/// The first sensitive config key injected through the **environment**, if any.
///
/// `-c` is not the only way to set config for one command. `GIT_CONFIG_PARAMETERS`
/// carries the same settings in git's own quoted form, and
/// `GIT_CONFIG_COUNT` + `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>` carry them
/// as numbered pairs. Both reach the config that decides where a push lands, so
/// refusing only the flag left the check cosmetic against an agent that knows
/// the variable (#409):
///
/// ```text
/// git -c remote.origin.pushurl=<other> push origin feature   → refused
/// GIT_CONFIG_PARAMETERS="'remote.origin.pushurl=<other>'" \
///     git push origin feature                                → pushed to <other>
/// ```
///
/// Inspected rather than stripped, because cplt sets `GIT_CONFIG_KEY_*` itself
/// to turn off commit and tag signing (the private keys are denied), and those
/// keys are not sensitive. Stripping the variables wholesale would re-enable
/// signing inside the sandbox and fail every commit.
///
/// The parsing is deliberately loose: `GIT_CONFIG_PARAMETERS` is
/// single-quoted-and-escaped, and a parser that disagrees with git's about an
/// exotic spelling would be a bypass. Every `=`-bearing token is treated as a
/// key, so a quoting trick can only ever produce *more* matches, never fewer.
fn env_injected_config_key(vars: &[(String, String)], prefixes: &[&str]) -> Option<String> {
    let sensitive = |key: &str| -> Option<String> {
        let lower = key.trim_matches(['\'', '"', ' ']).to_ascii_lowercase();
        prefixes
            .iter()
            .any(|p| config_key_matches(&lower, p))
            .then_some(lower)
    };

    for (name, value) in vars {
        match name.as_str() {
            "GIT_CONFIG_PARAMETERS" => {
                for token in value.split_whitespace() {
                    if let Some(key) = token.split('=').next()
                        && let Some(hit) = sensitive(key)
                    {
                        return Some(hit);
                    }
                }
            }
            // The numbered form. The value half cannot name a key, so only
            // KEY_<n> is inspected.
            n if n.starts_with("GIT_CONFIG_KEY_") => {
                if let Some(hit) = sensitive(value) {
                    return Some(hit);
                }
            }
            "GIT_CONFIG_GLOBAL" | "GIT_CONFIG_SYSTEM"
                if !value.is_empty() && value != "/dev/null" =>
            {
                return Some(name.clone());
            }
            _ => {}
        }
    }
    None
}

/// The push destination that escapes remote-based authorization, if any.
///
/// Two forms redirect a push away from the remote the guard authorizes against:
/// `--repo`/`--repo=<url>`, and a first positional that is not a configured
/// remote of this repository.
///
/// On the positional: git parses `git push [<repository> [<refspec>…]]`, and the
/// FIRST positional is ALWAYS the repository — never a refspec. Verified against
/// git 2.50: `git push main:main` tries to ssh to host `main`, `git push
/// HEAD:refs/heads/x` to host `HEAD`, and `git push +main` fails with "'+main'
/// does not appear to be a git repository". So the `main:main` (refspec) vs
/// `host:path` (URL) ambiguity needs no syntactic tie-breaker: *position*
/// decides, exactly as git decides it, and a refspec only ever appears from the
/// second positional on.
///
/// What is left to establish is whether that repository argument is a name the
/// guard's remote-based authorization can actually bind to, and git's own remote
/// list is the only authority on that — no syntactic rule can do it, because a
/// slash-less, colon-less relative path (`git push b2.git main`) is a valid
/// destination too (GHSA-3m7m-m3rq-5cw8). With no git to ask, nothing can be
/// proven a configured remote, so any positional is treated as an override
/// (fail closed).
fn push_destination_override<'a>(
    sub_args: &[&'a str],
    real_git: Option<&Path>,
    repo_args: &[&str],
) -> Option<&'a str> {
    for (idx, arg) in sub_args.iter().enumerate() {
        // Report the destination itself, not the flag token — the refusal says
        // "'X' is not a configured remote", which is only true of the value.
        if let Some(url) = arg.strip_prefix("--repo=") {
            return Some(url);
        }
        if *arg == "--repo" {
            // A trailing `--repo` with no value is git's error to give; still
            // refuse, naming the only token there is.
            return Some(sub_args.get(idx + 1).copied().unwrap_or(arg));
        }
    }
    let dest = *push_positionals(sub_args).first()?;
    match real_git {
        Some(git) if resolve_remote_url(git, repo_args, dest).is_some() => None,
        _ => Some(dest),
    }
}

/// Resolve the destination branch a refspec targets.
///
/// Strips a leading `+` (force marker) and, for `src:dst` refspecs, returns the
/// `dst` half with any `refs/heads/` or `refs/for/` prefix removed. For a plain
/// branch token, returns it unchanged (minus the `+`). This ensures a `+`-forced
/// refspec such as `+main` or `+HEAD:refs/heads/main` is still recognized as
/// targeting the default branch.
fn refspec_target_branch(refspec: &str) -> &str {
    let refspec = refspec.strip_prefix('+').unwrap_or(refspec);
    if let Some((_src, dst)) = refspec.split_once(':') {
        dst.strip_prefix("refs/heads/")
            .or_else(|| dst.strip_prefix("refs/for/"))
            .unwrap_or(dst)
    } else {
        refspec
    }
}

/// The remote whose URL defines the enforced repository scope.
///
/// The gh-guard reads `git remote get-url origin` at gate time, so only mutations
/// that create or retarget `origin` can bypass scope — management of other remotes
/// (upstream, fork, …) is harmless and must stay allowed.
const SCOPE_REMOTE: &str = "origin";

/// True if a `git remote <verb> …` invocation creates or retargets `origin`'s URL.
///
/// Only the verbs that can point `origin` at a new URL threaten scope integrity:
///   • `set-url origin …` — rewrites origin's URL in place.
///   • `add origin …`     — (re)creates origin pointing at the given URL.
///   • `rename <x> origin` — promotes another remote to become `origin`.
/// Non-origin forms (`add upstream`, `rename a b`, `set-url upstream`), plus
/// `remove`/`rm` and read-only verbs, are left alone.
fn remote_verb_retargets_origin(verb: &str, verb_args: &[&str]) -> bool {
    let mut positionals = verb_args.iter().copied().filter(|a| !a.starts_with('-'));
    match verb {
        // Any non-flag positional naming `origin` on `add` or `set-url` (regardless
        // of preceding `-t <branch>`, `--tr <branch>`, or `-m <master>` flags)
        // targets `origin`.
        "add" | "set-url" => positionals.any(|a| a == SCOPE_REMOTE),
        // `rename <old> <new>`: only promoting a remote *to* `origin` retargets scope.
        "rename" => positionals.nth(1) == Some(SCOPE_REMOTE),
        _ => false,
    }
}

/// Detect `git` invocations that would change which repository the `origin` remote
/// points at.
///
/// The gh-guard derives the enforced repository scope by reading
/// `git remote get-url origin` at gate time. If an agent can create or rewrite
/// `origin`'s URL (directly, or via git's URL-rewrite config), it can retarget
/// every "in-scope" operation to an arbitrary repository. So while the git guard
/// is active, mutating `origin`'s URL is blocked. Managing other remotes
/// (`git remote add upstream …`, `rename`, `remove`) and read-only inspection
/// (`git remote -v`, `git remote get-url origin`, `git config --get …`) are
/// unaffected — those cannot redirect the scope source.
/// The verb of a `git remote <verb> …` invocation, and where it sits.
///
/// The first non-flag token. `None` is the bare listing form, which is
/// read-only.
fn remote_verb<'a>(sub_args: &[&'a str]) -> Option<(usize, &'a str)> {
    let idx = sub_args.iter().position(|a| !a.starts_with('-'))?;
    Some((idx, sub_args[idx]))
}

fn is_remote_scope_mutation(sub: &str, sub_args: &[&str]) -> bool {
    match sub {
        "remote" => {
            let Some((verb_idx, verb)) = remote_verb(sub_args) else {
                return false;
            };
            if matches!(verb, "add" | "set-url" | "rename") {
                remote_verb_retargets_origin(verb, &sub_args[verb_idx + 1..])
            } else {
                false
            }
        }
        "config" => config_sets_remote_url(sub_args),
        _ => false,
    }
}

/// `git config` flags that never write.
const SAFE_READ_FLAGS: &[&str] = &[
    "--get",
    "--get-all",
    "--get-regexp",
    "--get-urlmatch",
    "--list",
    "-l",
    "--local",
    "--global",
    "--system",
    "--worktree",
    "--includes",
    "--no-includes",
    "-z",
    "--null",
    "--name-only",
    "--show-origin",
    "--show-scope",
];

/// True if `git config` args write to a key that can redirect the enforced scope.
///
/// Key families that qualify:
///   • `remote.origin.url` / `remote.origin.pushurl` — the scope is read from
///     `origin`, so retargeting its URL is a direct bypass. Non-origin remote
///     URLs (`remote.upstream.url`) are harmless and stay allowed.
///   • `url.<base>.insteadOf` / `url.<base>.pushInsteadOf` — git's URL-rewrite
///     rules silently redirect `fetch`/`pull`/`clone`/`push` transport for any
///     matching URL, an equivalent transport-remap (code-injection) vector.
///   • `include.path` / `includeIf.<cond>.path` — includes an external config
///     file that can define any of the above.
///
/// Fails closed on read shape: when a scope-redirecting key appears, only an
/// invocation whose flags are exclusively known value-less read/location flags
/// and whose positionals are `[<key>]` or `["get", <key>]` is allowed as a read.
fn config_sets_remote_url(sub_args: &[&str]) -> bool {
    let lowered: Vec<String> = sub_args.iter().map(|a| a.to_lowercase()).collect();
    if lowered.iter().any(|a| {
        matches!(a.as_str(), "-e" | "edit")
            || (a.starts_with("--e") && "--edit".starts_with(a.as_str()))
    }) {
        return true;
    }
    if lowered.iter().any(|a| {
        matches!(a.as_str(), "remove-section" | "rename-section")
            || (a.starts_with("--rem") && "--remove-section".starts_with(a.as_str()))
            || (a.starts_with("--ren") && "--rename-section".starts_with(a.as_str()))
    }) && lowered.iter().any(|a| {
        !a.starts_with('-')
            && (a == "remote.origin"
                || a == "include"
                || a.starts_with("url.")
                || a.starts_with("includeif."))
    }) {
        return true;
    }
    config_writes_key(&lowered, |key| {
        key == "remote.origin.url"
            || key == "remote.origin.pushurl"
            || key == "include.path"
            || (key.starts_with("url.")
                && (key.ends_with(".insteadof") || key.ends_with(".pushinsteadof")))
            || (key.starts_with("includeif.") && key.ends_with(".path"))
    })
}

/// Whether lowercased `git config` args name a key matching `is_key` in any
/// form other than a plain read.
fn config_writes_key(lowered: &[String], is_key: impl Fn(&str) -> bool) -> bool {
    if !lowered.iter().any(|k| is_key(k)) {
        return false;
    }
    let all_flags_safe_read = lowered
        .iter()
        .all(|a| !a.starts_with('-') || SAFE_READ_FLAGS.contains(&a.as_str()));
    let positionals: Vec<&str> = lowered
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with('-'))
        .collect();
    let is_read_shape = all_flags_safe_read && matches!(positionals.as_slice(), [_] | ["get", _]);
    !is_read_shape
}

/// Whether `git remote set-url` or a `git config` write sets any remote's
/// `url` or `pushurl`. Under `protect_default_branch_only` the next launch
/// would record such a URL, and the default branch learned for the old one,
/// so it is refused in the session that could set it. Every `set-url` form
/// counts, so git's abbreviated options need no parsing.
fn writes_push_url(sub: &str, sub_args: &[&str]) -> bool {
    match sub {
        "remote" => remote_verb(sub_args).is_some_and(|(_, v)| v == "set-url"),
        "config" => {
            let lowered: Vec<String> = sub_args.iter().map(|a| a.to_lowercase()).collect();
            lowered.iter().any(|a| {
                matches!(a.as_str(), "-e" | "edit")
                    || (a.starts_with("--e") && "--edit".starts_with(a.as_str()))
            }) || config_writes_key(&lowered, |k| {
                k.starts_with("remote.") && (k.ends_with(".pushurl") || k.ends_with(".url"))
            })
        }
        _ => false,
    }
}

/// True if the invocation is `git subtree push` (the only remote-write subtree form).
fn is_subtree_push(sub_args: &[&str]) -> bool {
    sub_args.iter().find(|a| !a.starts_with('-')).copied() == Some("push")
}

/// True if these `git symbolic-ref` arguments *write* `refs/remotes/<remote>/HEAD`.
///
/// Fails closed on shape rather than enumerating the write forms. The only
/// invocation provably a read is one whose every `-`-prefixed token is exactly
/// `-q`, `--quiet` or `--short` and which has exactly one positional; that form
/// stays allowed because git internals and the guard's own launch-time
/// resolution use it. Anything else — a bundled short cluster (`-qm`, `-qd`),
/// an abbreviated long (`--del`, `--d`), an unknown flag, or a second
/// positional — is a write as far as this gate is concerned, and is blocked
/// when any positional names a `refs/remotes/<remote>/HEAD` ref.
///
/// Enumerating instead is what let `-qm r <ref> <target>` through: `-qm` is not
/// `-m`, so a skip-the-unknown parser dropped it, took its reason argument as
/// the first positional and looked for the ref in the wrong slot. Git resolves
/// abbreviations and bundles; this gate refuses to guess which token is which.
///
/// Names git itself rejects (`…/HEAD/`, `…//HEAD`, `./refs/…`, absolute paths —
/// "refusing to update ref with bad name") need no handling here.
fn symbolic_ref_writes_remote_head(sub_args: &[&str]) -> bool {
    const READ_FLAGS: &[&str] = &["-q", "--quiet", "--short"];
    let dashdash = sub_args.iter().position(|a| *a == "--");
    let head = &sub_args[..dashdash.unwrap_or(sub_args.len())];
    let tail = dashdash.map_or(&[][..], |i| &sub_args[i + 1..]);

    let read_shape = head
        .iter()
        .all(|a| !a.starts_with('-') || READ_FLAGS.contains(a));
    let positionals = || head.iter().filter(|a| !a.starts_with('-')).chain(tail);
    if read_shape && positionals().count() == 1 {
        return false; // read form
    }
    positionals().any(|name| {
        name.strip_prefix("refs/remotes/")
            .and_then(|r| r.strip_suffix("/HEAD"))
            .is_some_and(|remote| !remote.is_empty())
    })
}

/// Evaluate a git command. Returns Ok(()) if allowed, Err with the [`Refusal`] if blocked.
///
/// Used by the `cplt git-gate` subcommand.
/// `prevent_push` controls whether push/request-pull/send-pack are blocked.
/// `prevent_force_push` blocks force push even when regular push is allowed.
/// `protect_default_branch_only` allows pushes to non-default branches (not main/master).
/// `repo_facts` carries the launch-time answers the guard must not re-derive from
/// inside the sandbox — see [`RepoFacts`].
pub fn gate_git(
    args: &[&str],
    prevent_push: bool,
    prevent_force_push: bool,
    protect_default_branch_only: bool,
    allow_push_rules: &[crate::config::ResolvedPushRule],
    real_git: Option<&Path>,
    repo_facts: &RepoFacts,
) -> Result<(), Refusal> {
    // Refused before git runs, whatever the push settings (#962): inside the
    // sandbox `git worktree add` either stops halfway on a protected file
    // (`.cplt.toml`, `.github/hooks`), leaving a partial directory, or lands in
    // the session scratch dir, which is deleted at exit with any uncommitted work.
    if is_worktree_add(args)
        && !worktree_add_target_in_managed_root(args, &repo_facts.worktree_root)
    {
        return Err(Refusal {
            headline: "'git worktree add' is not allowed in this environment.".to_string(),
            guidance: worktree_add_refusal_guidance(
                std::env::var_os(crate::worktree_broker::SOCKET_ENV).is_some(),
                std::env::consts::OS,
            ),
            agent_note: &[NOTE],
        });
    }

    // An alias defined for one command expands inside git after this guard has
    // decided, so `git -c alias.w='worktree add' w ../x` would skip the check
    // above. Refused whatever the push settings; with push prevention on, the
    // block below refuses it along with the other sensitive keys.
    let alias = |k: &str| k.to_ascii_lowercase().starts_with("alias.");
    let globals = &args[..git_subcommand_index(args).unwrap_or(args.len())];
    if !prevent_push
        && !prevent_force_push
        && let Some(key) = injected_config_key(globals, &["alias."])
            .map(|(_, k)| k)
            .or_else(|| env_injected_config_key(&std::env::vars().collect::<Vec<_>>(), &["alias."]))
            .filter(|k| alias(k))
    {
        return Err(Refusal {
            headline: format!("Command-line alias '{key}' is not allowed in this environment."),
            guidance:
                "An alias set for one command expands inside git after the guard has decided.\n\
                       Run the command it stands for directly."
                    .to_string(),
            agent_note: &[NOTE],
        });
    }

    // If push prevention is entirely disabled, allow everything
    if !prevent_push && !prevent_force_push {
        return Ok(());
    }

    // Find the subcommand by skipping global flags.
    let i = git_subcommand_index(args).unwrap_or(args.len());
    let subcommand = args.get(i).copied();

    // Defense in depth: block command-line config (`-c` / `--config-env`) that
    // could redirect where a push lands or redefine what a subcommand does.
    //
    // The guard resolves the push destination with its OWN git calls, which
    // forward only `-C`/`--git-dir`/`--work-tree` (never the agent's `-c`), but
    // `perform_gate_effect` execs the ORIGINAL argv. So `-c
    // remote.origin.pushurl=<evil>`, `-c remote.pushDefault=…`, `-c push.default=…`,
    // `-c url.<b>.pushInsteadOf=…`, or an `alias.*` redefinition would be
    // authorized against one config and then run under another (H-10). Rather
    // than mirror every such key into the probe, reject the whole class at the
    // gate — it is never needed for a legitimate push and always precedes one.
    //
    // Gated on EITHER setting, not on `prevent_push` alone: with
    // `prevent_push = false, prevent_force_push = true` — a supported
    // combination — `git -c 'alias.p=push --force' p origin feature` expanded
    // inside the real git binary after the guard had approved a subcommand it
    // did not recognize as a push, and the force push landed (#408). Every
    // reason this check exists applies whenever the guard has any push verdict
    // to protect.
    if (prevent_push || prevent_force_push)
        && let Some(key) = env_injected_sensitive_config_key(&std::env::vars().collect::<Vec<_>>())
    {
        return Err(Refusal {
            headline: format!(
                "Config injected through the environment ({key}=…) is not allowed while push \
                 prevention is active."
            ),
            // #1006: GIT_CONFIG_GLOBAL/SYSTEM is a whole config file, not `-c`.
            guidance: if key == "GIT_CONFIG_GLOBAL" || key == "GIT_CONFIG_SYSTEM" {
                format!(
                    "Unset {key}, or start cplt without it. It swaps in a different git config file,\n\
                     so the guard would authorize against different configuration than the push runs under."
                )
            } else {
                "Before starting cplt, unset GIT_CONFIG_PARAMETERS, or the whole numbered block\n\
                 (GIT_CONFIG_COUNT and every GIT_CONFIG_KEY_<n> and GIT_CONFIG_VALUE_<n>). Configure\n\
                 the remote in the repository and push to it by name. These set configuration like `git -c`, so the\n\
                 guard would authorize against different configuration than the push runs under."
                    .to_string()
            },
            agent_note: &[NOTE],
        });
    }

    // The flag form of GIT_EXEC_PATH. Bare `--exec-path` only prints.
    if prevent_push && args[..i].iter().any(|a| a.starts_with("--exec-path=")) {
        return Err(Refusal {
            headline: "'git --exec-path=…' is not allowed while push prevention is active."
                .to_string(),
            guidance: "It picks the helper programs that connect to a remote. Run git without it."
                .to_string(),
            agent_note: &[NOTE],
        });
    }

    if (prevent_push || prevent_force_push)
        && let Some((flag, key)) = injected_sensitive_config_key(&args[..i])
    {
        return Err(Refusal {
            headline: format!(
                "'git {flag} {key}=…' is not allowed while push prevention is active."
            ),
            guidance: "Command-line config that can redirect a push (remote.*, url.*, push.*, branch.*) or\n\
                       redefine a subcommand (alias.*) is refused, because the guard would authorize against\n\
                       different configuration than the push actually runs under.\n\
                       Configure the remote in the repository instead, and push to it by name."
                .to_string(),
            agent_note: &[NOTE],
        });
    }

    let Some(sub) = subcommand else {
        // No subcommand (e.g., `git --version`) — allow
        return Ok(());
    };

    // Arguments belonging to the subcommand (everything after it).
    let sub_args = &args[i + 1..];

    // The repository this invocation targets. Every git call the guard makes to
    // refine its verdict must go through these, or it decides from the launch
    // repository's branch and remotes instead (#215).
    let repo_args = repo_target_args(&args[..i]);

    // Scope integrity: block mutation of remote URLs while the guard is active.
    // The gh-guard reads `origin` to determine the enforced repo scope, so
    // rewriting a remote's URL would let an agent redirect in-scope operations
    // to another repository. `git remote`/`git config` are otherwise allowed
    // (read-only inspection), so this must be intercepted explicitly.
    if is_remote_scope_mutation(sub, sub_args) {
        return Err(Refusal {
            headline: format!("'git {sub}' would change a remote's URL."),
            guidance: "The gh-guard derives the enforced repository scope from the 'origin' remote;\n\
                       rewriting it could redirect in-scope operations to another repository.\n\
                       Read-only inspection (git remote -v, git config --get remote.origin.url) is still allowed."
                .to_string(),
            agent_note: &[NOTE],
        });
    }

    if prevent_push && protect_default_branch_only && writes_push_url(sub, sub_args) {
        return Err(Refusal {
            headline: format!("'git {sub}' would set a remote's push URL."),
            guidance: "protect_default_branch_only judges pushes by the push URLs recorded when a session\n\
                       starts, so a push URL may only be changed outside the sandbox."
                .to_string(),
            agent_note: &[NOTE],
        });
    }

    // `git remote set-head` writes `refs/remotes/<remote>/HEAD` — the very ref
    // the push guard's default-branch yardstick used to be read from
    // (GHSA-cm6f-3wjh-x9qx). The facts are baked at launch now, so this cannot
    // move the yardstick within a session; refusing it stops the persisted
    // rewrite that would retarget the NEXT launch. It is one of three controls
    // on that ref: the profile's path deny (files backend only), this block,
    // and the `symbolic-ref` write block below (backend-independent).
    if prevent_push && sub == "remote" && remote_verb(sub_args).map(|(_, v)| v) == Some("set-head")
    {
        return Err(Refusal {
            headline: "'git remote set-head' is not allowed in this environment.".to_string(),
            guidance: "It rewrites refs/remotes/<remote>/HEAD, the record of which branch is the protected\n\
                       default one. The push guard reads that fact from before this session started, so\n\
                       rewriting it changes nothing it decides — but nothing legitimate needs it here either.\n\
                       Run it OUTSIDE the sandbox if the recorded default branch is wrong."
                .to_string(),
            agent_note: &[NOTE],
        });
    }

    // `git symbolic-ref refs/remotes/<remote>/HEAD <target>` writes the same ref
    // `git remote set-head` does, and it is the one write the filesystem cannot
    // stop: on a repository with the `reftable` ref backend (git 2.45+) that ref
    // is not a file at all — it lives in the binary tables under `.git/reftable/`,
    // which has to stay writable — so the profile's deny on
    // `.git/refs/remotes/*/HEAD` matches nothing and the rewrite succeeds. The
    // baked facts hold for the current session, but `cplt exec` re-bakes at every
    // launch, so a persisted rewrite hands the next launch a forged default
    // branch (GHSA-cm6f-3wjh-x9qx). A path deny cannot see a ref that is not a
    // path, so this control has to live in the gate, where it is
    // backend-independent. The read form stays allowed — git internals and the
    // launch-time fact capture both use it.
    if prevent_push && sub == "symbolic-ref" && symbolic_ref_writes_remote_head(sub_args) {
        return Err(Refusal {
            headline: "writing refs/remotes/<remote>/HEAD is not allowed in this environment."
                .to_string(),
            guidance: "That symref records which branch is the protected default one, and the push guard reads it\n\
                       when a session starts — so rewriting it here would retarget the guard at the next launch.\n\
                       Reading it (git symbolic-ref [--short] <ref>) is still allowed.\n\
                       Run the write OUTSIDE the sandbox if the recorded default branch is wrong."
                .to_string(),
            agent_note: &[NOTE],
        });
    }

    // `git subtree push` is a remote write — block it like a bare push while
    // leaving the local subtree forms (add/pull/split/merge) allowed.
    // `git lfs push` uploads objects to the remote the same way.
    if prevent_push && matches!(sub, "subtree" | "lfs") && is_subtree_push(sub_args) {
        return Err(Refusal {
            headline: format!("'git {sub} push' is not allowed in this environment."),
            guidance: format!(
                "Push prevention is enabled — '{sub} push' performs a remote write.\n\
                 Local {sub} operations are still allowed."
            ),
            agent_note: &[NOTE],
        });
    }

    // Fail closed on any push option the guard cannot bind exactly. Git's
    // parse-options accepts unique abbreviations and bundled short flags; the
    // guard's parsers accept neither, and every disagreement between the two is
    // a bypass — `--rep origin <url> feature` puts the destination in refspec
    // position, `--forc`/`--al`/`--mir`/`--ta`/`-fu` hide a force or whole-repo
    // push from detection. Refusing the unbindable spelling is the one check
    // that closes both, and it sits ahead of every other push parser here so
    // none of them ever sees a token it would misread.
    if sub == "push"
        && let Some(opt) = unbindable_push_option(sub_args)
    {
        return Err(Refusal {
            headline: format!("'git push {opt}' is not allowed in this environment."),
            guidance: format!(
                "'{opt}' is not an exact 'git push' option. Git resolves abbreviations ('--rep' for '--repo')\n\
                 and bundled short flags ('-vo'), but the guard binds options by exact spelling, so an option\n\
                 it cannot bind is refused instead of misparsed — a misparse moves the push destination or\n\
                 hides '--force'.\n\
                 Spell the option out in full, one flag per token: `git push --repo=<url>`, `-o <option>`, `-v -o <option>`."
            ),
            agent_note: &[NOTE],
        });
    }

    // A deletion is not a force push, but it has to be provably an ordinary
    // branch: see `push_deletion_refused`.
    // Skipped when every push is refused below anyway. A namespace
    // (`--namespace`, GIT_NAMESPACE) moves the remote refs out of what the probe
    // sees, so a deletion under one is refused.
    let push_refused_anyway =
        prevent_push && !protect_default_branch_only && allow_push_rules.is_empty();
    if sub == "push" && !push_refused_anyway && !push_deleted_refs(sub_args).is_empty() {
        let remote = push_dest_remote(sub_args, real_git, &repo_args);
        let namespaced = args[..i].iter().any(|a| a.starts_with("--namespace"))
            || std::env::var_os("GIT_NAMESPACE").is_some();
        let default_branch = repo_facts
            .default_branch(&remote, &repo_args, real_git)
            .filter(|_| !namespaced);
        if let Some(name) = push_deletion_refused(sub_args, default_branch, |b| {
            real_git.is_some_and(|git| remote_has_only_branch(git, &repo_args, &remote, b))
        }) {
            return Err(Refusal {
                headline: format!(
                    "Deleting '{name}' on '{remote}' is not allowed in this environment."
                ),
                guidance: format!(
                    "Only an ordinary branch of the repository this session was launched in can be deleted:\n\
                     not the default branch, main or master, and not a tag or other ref. A bare name is\n\
                     allowed only when the remote has that branch and no tag of the same name.\n\
                     To delete a feature branch, spell it out: `git push {remote} :refs/heads/<branch>`."
                ),
                agent_note: &[NOTE],
            });
        }
    }

    // Recursive submodule pushes run through git's own child git, not this
    // wrapper, so no remote or branch rule applies to them. Refuse them.
    let recurses = if prevent_push && sub == "push" {
        push_recurses_submodules(sub_args, real_git, &repo_args)
    } else {
        Some(false)
    };
    if recurses != Some(false) {
        let headline = if recurses.is_some() {
            "'git push' with submodule recursion is not allowed while push prevention is active."
        } else {
            "git could not read push.recurseSubmodules and submodule.recurse, so this push may include submodules."
        };
        return Err(Refusal {
            headline: headline.to_string(),
            guidance: "Submodule pushes would not get the push rules applied.\n\
                       Push each submodule separately from its own directory, then push this repository\n\
                       with `--recurse-submodules=no` (or `=check`)."
                .to_string(),
            agent_note: &[NOTE],
        });
    }

    // `--receive-pack`/`--exec` and `remote.<n>.receivepack`/`uploadpack` pick
    // the program git runs for the push, and with it the repository written to,
    // so the guard's verdict about the remote's URL would not bind. A push URL
    // with surrounding whitespace or control characters is read by the guard
    // under another spelling than git uses. Refuse both while a push guard is on.
    if (prevent_push || prevent_force_push) && sub == "push" {
        let program_override = sub_args
            .iter()
            .take_while(|a| **a != "--")
            .find(|a| {
                ["--receive-pack", "--exec"]
                    .iter()
                    .any(|f| *a == f || a.strip_prefix(f).is_some_and(|r| r.starts_with('=')))
            })
            .map(|a| format!("'git push {}'", a.split('=').next().unwrap_or(a)))
            .or_else(|| {
                real_git
                    .and_then(|git| unsafe_push_config(git, &repo_args))
                    .map(|key| format!("Config '{key}'"))
            });
        if let Some(what) = program_override {
            return Err(Refusal {
                headline: format!("{what} is not allowed while push prevention is active."),
                guidance: "Pushes are judged by the repository git will write to. A custom receive-pack program,\n\
                           or a push URL with surrounding whitespace or control characters, makes that differ\n\
                           from what the guard checks. Remove it and push to the remote by name."
                    .to_string(),
                agent_note: &[NOTE],
            });
        }
    }

    // The transport settings recorded at launch still apply. `core.sshCommand`
    // and friends decide where an ssh:// or git:// push connects without
    // changing its URL, so a push URL check alone says nothing once they move.
    if prevent_push
        && sub == "push"
        && let Some(name) = repo_facts.changed_transport_env(std::env::vars())
    {
        return Err(Refusal {
            headline: format!("{name} differs from its value when this session started."),
            guidance: format!(
                "{name} picks the program that connects to the remote, so it is recorded at launch.\n\
                 Restore it, or start a new session with the value you need."
            ),
            agent_note: &[NOTE],
        });
    }
    if prevent_push
        && sub == "push"
        && (protect_default_branch_only || !allow_push_rules.is_empty())
        && repo_facts.unanswered_for(&repo_args, real_git)
    {
        return Err(Refusal {
            headline: UNANSWERED_HEADLINE.to_string(),
            guidance: "Commit your changes locally, then start a new session and push again.\n\
                       If this keeps happening, run `git status` in the repository outside the sandbox: it should finish right away, without an error."
                .to_string(),
            agent_note: &[NOTE],
        });
    }
    if prevent_push
        && sub == "push"
        && (protect_default_branch_only || !allow_push_rules.is_empty())
        && !repo_facts.transport_unchanged(&repo_args, real_git)
    {
        return Err(Refusal {
            headline: "Git transport settings changed since this session started.".to_string(),
            guidance: "core.sshCommand, core.gitProxy, ssh.* and the http/remote proxy keys are recorded at launch, because they decide\n\
                       where a push connects. Restore them, or change them outside the sandbox and start a new session."
                .to_string(),
            agent_note: &[NOTE],
        });
    }

    if prevent_push
        && protect_default_branch_only
        && sub == "push"
        && repo_facts.trusted_ssh.is_empty()
        && let Some(git) = real_git
        && !repo_facts.ssh_recorded(&repo_args, real_git)
        && push_urls(
            git,
            &repo_args,
            &push_dest_remote(sub_args, real_git, &repo_args),
        )
        .iter()
        .any(|u| is_ssh_url(u))
    {
        return Err(Refusal {
            headline: "No trusted ssh was found when this session started.".to_string(),
            guidance: "An ssh push runs the ssh found at launch in the system bin directories, and there was none.\n\
                       Install ssh there, set core.sshCommand or GIT_SSH_COMMAND before starting cplt, or push over https."
                .to_string(),
            agent_note: &[NOTE],
        });
    }

    // A destination that is not a configured remote — `--repo=<url>`, or the
    // positional repository argument `git push <url|path> [refspec…]` — overrides
    // where the push lands, so any remote/URL authorization the guard performs
    // would be about a different target than the push writes to (H-10,
    // GHSA-3m7m-m3rq-5cw8). Reject it while push prevention is active; a
    // legitimate push names a configured remote instead.
    if prevent_push
        && sub == "push"
        && let Some(dest) = push_destination_override(sub_args, real_git, &repo_args)
    {
        return Err(Refusal {
            headline: format!("'git push {dest}' is not allowed while push prevention is active."),
            guidance: format!(
                "'{dest}' is not a configured remote of this repository, so it redirects the push past remote-based\n\
                 authorization — branch protection and allow_push rules bind to the remote, not to this argument.\n\
                 Push to a configured remote by name instead: `git push <remote> <branch>`."
            ),
            agent_note: &[NOTE],
        });
    }

    if prevent_push && GIT_BLOCKED_SUBCOMMANDS.contains(&sub) {
        // When protect_default_branch_only is set, only block pushes targeting
        // the default branch (main/master). Feature branch pushes are allowed,
        // but force push is still checked independently.
        // Hints appended to the block message when a setting could not be
        // honoured as written. A guard that fails closed silently is only half
        // the fix: the operator has to learn why, and what to do about it.
        let mut block_hints: Vec<String> = Vec::new();

        // The repository's real default branch, resolved in the repo this
        // command targets. `None` means it could not be determined.
        let default_branch = if sub == "push"
            && (protect_default_branch_only || !allow_push_rules.is_empty())
        {
            // The remote the push truly lands on, not an assumed `origin`:
            // the *branch* yardstick has to come from the same remote the
            // push writes to, or `remote.pushDefault` picks which remote's
            // default branch the guard compares against.
            let remote = push_dest_remote(&args[i + 1..], real_git, &repo_args);
            // Baked at launch, never re-read here: `refs/remotes/<remote>/HEAD`
            // is agent-writable, so asking the sandboxed repository at gate time
            // let the agent choose the guard's yardstick (GHSA-cm6f-3wjh-x9qx).
            let mut resolved = repo_facts
                .default_branch(&remote, &repo_args, real_git)
                .map(ToString::to_string);
            // The yardstick describes the repository the remote pushed to at
            // launch. If its push URL has changed since, it describes nothing
            // this push writes to.
            let moved = resolved.is_some()
                && protect_default_branch_only
                && !repo_facts.push_urls_unchanged(&remote, &repo_args, real_git);
            if moved {
                resolved = None;
                block_hints.push(format!(
                    "protect_default_branch_only is set, but remote '{remote}' no longer pushes \
                         to the URL it had when this session started (pushurl or \
                         insteadOf/pushInsteadOf changed), so the protected branch recorded for it \
                         does not describe where this push goes. Restore the remote's push URL, or \
                         start a new session."
                ));
            }
            if resolved.is_none() && protect_default_branch_only && !moved {
                block_hints.push(if repo_facts.describes(&repo_args, real_git) {
                        format!(
                            "protect_default_branch_only is set, but the default branch of remote \
                         '{remote}' could not be determined for the URL it pushes to when this \
                         session started, so the guard cannot tell a feature branch from the \
                         protected one. Run `git remote set-head {remote} --auto` (it records \
                         refs/remotes/{remote}/HEAD locally, no push) OUTSIDE the sandbox and start \
                         a new session. If the remote has a separate push URL, it must name the \
                         same repository as its fetch URL (check `git remote -v`)."
                        )
                    } else if repo_args.is_empty() {
                        // No redirect flag, and still not the launch repository:
                        // the working directory is somewhere else — a nested
                        // clone, or GIT_DIR/GIT_WORK_TREE in the environment.
                        // Naming the repository we actually landed in is the
                        // only way the operator can tell those apart (#416).
                        let here = real_git
                            .and_then(|git| git_common_dir(git, &[]))
                            .map_or_else(
                                || {
                                    " (this directory is not a git repository the guard can read)"
                                        .to_string()
                                },
                                |dir| format!(" (its shared git directory is {dir})"),
                            );
                        format!(
                            "protect_default_branch_only is set, but this push does not run in the \
                         repository this session was launched in{here}. The protected branch is \
                         captured once at launch, for the launch repository, and it is not \
                         re-derived inside the sandbox — a nested clone, or GIT_DIR / \
                         GIT_WORK_TREE pointing elsewhere, has its own default branch that these \
                         facts say nothing about. Push from the launch repository, or start a \
                         session in this one."
                        )
                    } else {
                        "protect_default_branch_only is set, but this push redirects git \
                     elsewhere (-C / --git-dir / --work-tree). The protected branch is \
                     captured once at launch, for the project directory exactly as it was \
                     named, and it is not re-derived inside the sandbox — so any redirect, \
                     including one into a subdirectory of this same repository, leaves the \
                     guard without a default branch to judge against. Run the push without \
                     the redirect, or from a session launched in that repository."
                            .to_string()
                    });
            }
            resolved
        } else {
            None
        };

        if protect_default_branch_only && sub == "push" {
            let push_args = &args[i + 1..];
            // Without a resolved default branch nothing is a proven feature
            // branch, and a push whose destination refs cannot be enumerated
            // (whole-repo modes, config-driven destinations) is never provably
            // feature-only — both fall through to the normal block (fail closed).
            let targets = push_target_branches(push_args, real_git, &repo_args);
            let is_feature_branch = default_branch.is_some()
                && match &targets {
                    PushTargets::Branches(branches) if !branches.is_empty() => branches
                        .iter()
                        .all(|b| !is_protected_branch(b, default_branch.as_deref())),
                    _ => false,
                };

            if is_feature_branch {
                // Feature branch push allowed, but still enforce force-push prevention
                if prevent_force_push {
                    let has_force = push_forces(push_args, real_git, &repo_args);
                    if has_force {
                        return Err(Refusal {
                            headline: "Force push is not allowed in this environment."
                                .to_string(),
                            guidance: "Force push prevention is enabled — regular push to feature branches is allowed but force push is blocked.\n\
                                       This includes --force, --mirror, --prune, a `+` refspec, and a `+` refspec or\n\
                                       `mirror = true` in the remote's git config."
                                .to_string(),
                            agent_note: &[NOTE],
                        });
                    }
                }
                return Ok(());
            }

            // The refusal that follows is about *one branch*, not about pushing.
            // Without saying so the only route the message names is the escape
            // hatch, which tells the reader to turn the guard off — the one
            // answer a security control must not lead with. Naming the branch
            // and the form that works keeps the actionable route in the message.
            let remote = push_dest_remote(push_args, real_git, &repo_args);
            // Name the branch only when the push resolves to exactly one. With
            // several destinations, or none we could enumerate, there is no
            // single branch to point at and the generic wording is the honest
            // one.
            let target_branch = match &targets {
                PushTargets::Branches(branches) if branches.len() == 1 => branches.first(),
                _ => None,
            };
            if default_branch.is_some() {
                match target_branch {
                    Some(branch) => block_hints.push(format!(
                        "'{branch}' is the protected branch here. Only the default \
                         branch is protected (protect_default_branch_only), so \
                         pushing a feature branch works as it is: \
                         `git push {remote} <branch>` with any other name."
                    )),
                    None => block_hints.push(format!(
                        "This push targets the checked-out branch, which is either \
                         the protected default branch or could not be resolved. \
                         Naming a feature branch explicitly works: \
                         `git push {remote} <branch>`."
                    )),
                }
            }
        }

        // Check allow_push exception rules before blocking
        if sub == "push" && !allow_push_rules.is_empty() {
            let push_args = &args[i + 1..];
            let has_force = push_forces(push_args, real_git, &repo_args);
            // Resolve where the push actually lands, then authorize against
            // EVERY push URL of that destination. A bare `git push` follows
            // git's own remote resolution (`branch.<b>.pushRemote` →
            // `remote.pushDefault` → `branch.<b>.remote` → `origin`) rather than
            // assuming `origin`, and a remote-named rule must match every
            // configured `pushurl` — `git push` writes to all of them, so
            // checking only the first fails open (H-10). `matches_allow_push_rule`
            // treats an empty URL set as authorizing nothing for a remote-named
            // rule (fail closed).
            let dest_remote = push_dest_remote(push_args, real_git, &repo_args);
            let dest_url_strings = real_git
                .map(|git| resolve_push_urls(git, &repo_args, &dest_remote))
                .unwrap_or_default();
            let dest_urls: Vec<&str> = dest_url_strings.iter().map(String::as_str).collect();
            // The rule's branch glob must bind against EVERY destination branch
            // the push updates. An unconstrainable form (whole-repo modes,
            // multi-refspec beyond the glob, config-driven destinations) is
            // never authorized — the operator's `branches` filter cannot bound
            // it, so it fails closed (H-10).
            // #424: an allow_push rule carries launch/named-root identity, not
            // bare URL identity. The destination URL must be one pinned at
            // launch AND the push must run in a repository this session has in
            // scope. Without the second half the two halves of the guard
            // disagree about what a repository is:
            // `protect_default_branch_only` judges the repository the push runs
            // in, while allow_push would authorize from anywhere — including a
            // clone the agent made underneath the project, whose `origin` an
            // operator writing `remote = "origin"` was never thinking about.
            //
            // The requirement needs the session to KNOW its repositories. When
            // no facts were captured at launch — git unavailable in the parent,
            // which is not the same as git failing on a repository, refused above —
            // there is nothing to compare against, and the rule falls back to
            // the URL identity that shipped rather than refusing every push
            // with a reason the operator cannot act on. That condition is
            // decided parent-side at launch and warned about there; the agent
            // cannot bring it about.
            // "Known" means at least one repository was IDENTIFIED, not that a
            // list was non-empty. A named root whose common dir could not be
            // read is a member the gate can never match, so counting it as
            // known left every `allow_push` refused while the launch warning
            // said the rules fell back to matching by URL alone. The condition
            // here and the one that warns at launch are now each other's
            // negation.
            let in_scope = repo_facts.is_in_scope(args, real_git);
            let authorized = in_scope
                && match push_target_branches(push_args, real_git, &repo_args) {
                    PushTargets::Branches(branches) if !branches.is_empty() => {
                        branches.iter().all(|b| {
                            matches_allow_push_rule(
                                allow_push_rules,
                                &dest_urls,
                                Some(b),
                                has_force,
                            )
                        })
                    }
                    _ => false,
                };
            if authorized {
                return Ok(());
            }
            // A rule naming a remote that could not be pinned to a URL at
            // launch matches nothing (see `matches_allow_push_rule`). Say so,
            // or the operator sees a rule that looks like it should apply.
            if !in_scope {
                block_hints.push(
                    "This push does not run in a repository this session has in scope — not \
                     the launch repository, and not one named with `--repo-dir`. An allow_push \
                     rule authorizes a destination FROM the repositories the session was given, \
                     so that a rule written for this project cannot authorize a push from a \
                     clone made underneath it. Push from a repository in scope, or name this \
                     one with `--repo-dir` and start a new session."
                        .to_string(),
                );
            }
            if let Some(name) = allow_push_rules
                .iter()
                .find(|r| r.remote.is_some() && r.url.is_none())
                .and_then(|r| r.remote.clone())
            {
                block_hints.push(format!(
                    "An allow_push rule names remote '{name}', but that name could not be \
                     pinned to a repository URL at launch, so the rule authorizes nothing. \
                     A bare remote name is not a repository identity — every repository has \
                     an 'origin' — so matching it by name would let the rule authorize \
                     pushes to other repositories (#215). Add the remote to the project \
                     repository before launch (`git remote add {name} <url>`) so the rule \
                     pins to it."
                ));
            }
        }

        let hints = if block_hints.is_empty() {
            String::new()
        } else {
            format!("\n{}", block_hints.join("\n"))
        };
        // Name the repository the push targets, but only where "which
        // repository?" is a live question: a session spanning several, or a
        // push that landed outside all of them. In a one-repository session
        // there is nothing to disambiguate and the path is noise in every
        // refusal.
        let target = match repo_facts.target(&repo_args, real_git) {
            Some(member) if !repo_facts.named.is_empty() => {
                format!(" in {}", member.project_dir)
            }
            None if !repo_facts.git_common_dir.is_empty() || !repo_facts.named.is_empty() => {
                " in a repository this session does not have in scope".to_string()
            }
            _ => String::new(),
        };
        return Err(Refusal {
            headline: format!("'git {sub}'{target} is not allowed in this environment."),
            guidance: format!("Push prevention is enabled — commit your changes locally.{hints}"),
            agent_note: &[
                "This operation is restricted by the cplt sandbox to prevent unintended pushes.",
                NOTE,
            ],
        });
    }

    // If only force push prevention is active (prevent_push=false, prevent_force_push=true),
    // check for force push flags on push commands
    // `send-pack` is push's plumbing with its own force and mirror spellings;
    // rather than parse those too, it is refused while force push is.
    if !prevent_push && prevent_force_push && sub == "send-pack" {
        return Err(Refusal {
            headline: "'git send-pack' is not allowed in this environment.".to_string(),
            guidance: "Force push prevention is enabled — use 'git push' instead.".to_string(),
            agent_note: &[NOTE],
        });
    }

    if !prevent_push && prevent_force_push && sub == "push" {
        let push_args = &args[i + 1..];
        let has_force = push_forces(push_args, real_git, &repo_args);
        if has_force {
            return Err(Refusal {
                headline: "Force push is not allowed in this environment.".to_string(),
                guidance: "Force push prevention is enabled — regular push is allowed but force push is blocked.\n\
                           This includes --force, --mirror, --prune, a `+` refspec, and a `+` refspec or\n\
                           `mirror = true` in the remote's git config."
                    .to_string(),
                agent_note: &[NOTE],
            });
        }
    }

    // If it's in the allow list, pass through
    if GIT_ALLOWED_SUBCOMMANDS.contains(&sub) {
        return Ok(());
    }

    // Unknown git subcommand — block when any push verdict is being enforced.
    // An agent can define aliases (via `git config` or `-c alias.x=push`) that resolve
    // to blocked subcommands. Since alias expansion happens inside the real git binary
    // (after the guard has already approved), unknown subcommands must be blocked
    // to prevent bypass via `git -c alias.p=push p origin main` or similar.
    //
    // `prevent_force_push` counts here too. Gating on `prevent_push` alone left
    // the force-push-only configuration approving `p` as an unrecognized
    // subcommand, after which git expanded the alias into the very `push
    // --force` the guard refuses when spelled out (#408).
    // `GIT_BLOCKED_SUBCOMMANDS` are recognized, not unknown. Under
    // `prevent_push` they returned above; under force-push-only they are
    // allowed to reach git (a plain `git push` is legal there), so they must not
    // be swept up here as unrecognized.
    if (prevent_push || prevent_force_push) && !GIT_BLOCKED_SUBCOMMANDS.contains(&sub) {
        return Err(Refusal {
            headline: format!("'git {sub}' is not a recognized subcommand."),
            guidance: "Push prevention is active — only known git subcommands are allowed.\n\
                       An unrecognized subcommand may be an alias that expands to a push inside git,\n\
                       after this guard has already decided, so it is refused rather than guessed at."
                .to_string(),
            agent_note: &[
                "If this is a legitimate command, please ask the human operator to allow it.",
            ],
        });
    }

    Ok(())
}

fn worktree_add_refusal_guidance(has_socket: bool, os: &str) -> String {
    let hint = if os != "macos" && os != "linux" {
        format!(
            "Worktrees inside the sandbox are unsupported on {os}: the parent-side worktree \
             broker (`cplt worktree add`) runs on macOS and Linux only. Prepare worktrees outside cplt."
        )
    } else if has_socket {
        "Use `cplt worktree add <name> <ref>`, or `git worktree add \"$CPLT_WORKTREE_ROOT/<name>\"`."
            .to_string()
    } else {
        "Prepare worktrees outside cplt (the managed `cplt worktree add` is not enabled for this session)."
            .to_string()
    };
    format!(
        "Plain `git worktree add` can't check out protected files in the sandbox, and work in the session scratch dir is deleted at exit. {hint}"
    )
}

/// `git [globals] worktree add ...`.
fn is_worktree_add(args: &[&str]) -> bool {
    worktree_add_index(args).is_some()
}

/// Index of `add` in `git [globals] worktree [-- or options] add ...`.
/// Anything dash-led between `worktree` and the verb is skipped, so
/// `git worktree -- add` can't slip past (git versions differ on accepting it).
fn worktree_add_index(args: &[&str]) -> Option<usize> {
    let i = git_subcommand_index(args).filter(|&i| args[i] == "worktree")?;
    let j = (i + 1..args.len()).find(|&j| !args[j].starts_with('-'))?;
    (args[j] == "add").then_some(j)
}

/// Whether a `git worktree add` lands strictly inside `$CPLT_WORKTREE_ROOT`,
/// which is writable, survives the session and has its links checked at exit.
///
/// Conservative: an unknown option, a `..` below the deepest existing ancestor,
/// or anything that cannot be resolved counts as outside.
fn worktree_add_target_in_managed_root(args: &[&str], root: &str) -> bool {
    if root.is_empty() {
        return false;
    }
    let Ok(root) = std::fs::canonicalize(root) else {
        return false;
    };
    let Some(i) = git_subcommand_index(args) else {
        return false;
    };
    let Ok(mut cwd) = std::env::current_dir() else {
        return false;
    };
    let mut g = 0;
    while g < i {
        if args[g] == "-C" {
            let Some(d) = args.get(g + 1) else {
                return false;
            };
            cwd = cwd.join(d);
            g += 2;
        } else if crate::git::VALUE_TAKING_GLOBALS.contains(&args[g]) {
            g += 2;
        } else {
            g += 1;
        }
    }
    let Some(add) = worktree_add_index(args) else {
        return false;
    };
    let mut rest = args[add + 1..].iter();
    let mut path = None;
    while let Some(a) = rest.next() {
        match *a {
            "-b" | "-B" | "--reason" => {
                rest.next();
            }
            "-f" | "--force" | "--detach" | "-d" | "--checkout" | "--no-checkout" | "--lock"
            | "-q" | "--quiet" | "--track" | "--no-track" | "--guess-remote"
            | "--no-guess-remote" | "--orphan" => {}
            "--" => {
                path = rest.next();
                break;
            }
            a if a.starts_with('-') => return false,
            _ => {
                path = Some(a);
                break;
            }
        }
    }
    let Some(path) = path else { return false };
    let target = cwd.join(path);
    // The target need not exist: canonicalize the deepest existing ancestor
    // and refuse `..` or `.` in what follows.
    let mut base = target.as_path();
    let mut tail = Vec::new();
    let resolved = loop {
        if let Ok(c) = std::fs::canonicalize(base) {
            break c;
        }
        let (Some(parent), Some(name)) = (base.parent(), base.file_name()) else {
            return false;
        };
        tail.push(name);
        base = parent;
    };
    let mut full = resolved;
    for name in tail.iter().rev() {
        if *name == ".." || *name == "." {
            return false;
        }
        full.push(name);
    }
    full.starts_with(&root) && full != root
}

/// Branch names protected under `protect_default_branch_only` regardless of what
/// the repository's real default branch turns out to be.
///
/// A floor, not the answer: the repository's own default branch is resolved by
/// [`resolve_default_branch`] and protected in addition to these. Keeping
/// `main`/`master` protected as well costs nothing (a repo whose default is
/// `develop` has no business pushing to a stale `main` either) and means the
/// resolved answer can only ever add protection.
const DEFAULT_BRANCH_NAMES: &[&str] = &["main", "master"];

/// Check whether a branch is protected under `protect_default_branch_only`.
///
/// `default_branch` is the repository's actual default as resolved by
/// [`resolve_default_branch`]; `main`/`master` are protected on top of it. The
/// setting promises to protect *the default branch*, so a repo whose default is
/// `develop`, `trunk` or `production` must be covered — a hardcoded name list
/// alone silently protects nothing there.
fn is_protected_branch(branch: &str, default_branch: Option<&str>) -> bool {
    // A `refs/heads/`-qualified refspec target reaches here unstripped when the
    // refspec has no colon (`git push origin refs/heads/release/2026`);
    // `refspec_target_branch` only strips the prefix off the `src:dst` form.
    let branch = branch.strip_prefix("refs/heads/").unwrap_or(branch);
    // Last path segment, so a remote-qualified `origin/main` still matches the
    // unslashed floor names below.
    let short = branch.rsplit('/').next().unwrap_or(branch);
    DEFAULT_BRANCH_NAMES.contains(&short)
        // The whole name, because the two sides arrive differently: `branch`
        // comes from push argv or `symbolic-ref --short HEAD`, so it is the
        // branch name entire — `release/2026`, slashes and all — while
        // `default_branch` comes from the `refs/remotes/<remote>/HEAD` symref
        // with only the `<remote>/` prefix taken off, so it is `release/2026`
        // too. Comparing last segments alone asked `"release/2026" == "2026"`
        // and a repository whose default branch has a slash in it was silently
        // unprotected — the exact under-protection #346 was written to remove,
        // surviving in the comparison.
        || default_branch == Some(branch)
        // Kept for the remote-qualified spelling of an unslashed default
        // (`origin/develop` against a default of `develop`). It can only add
        // protection: a false match here blocks a push, never allows one.
        || default_branch == Some(short)
}

/// `git push` flags that update refs a branch glob cannot bound: whole-repo and
/// all-refs push modes. Verified against git 2.50 — `--all`/`--branches` push
/// every branch (incl. the default), `--mirror` every ref, `--tags` all tags,
/// `--follow-tags` pushes annotated tags reachable from the branch *in addition*
/// to it (verified: `push origin agent/x --follow-tags` pushes agent/x AND the
/// tag), `--prune` deletes remote refs. A branch-constrained rule must fail
/// closed on any of them (H-10).
fn is_unconstrainable_push_flag(arg: &str) -> bool {
    matches!(
        arg,
        "--all" | "--mirror" | "--branches" | "--tags" | "--follow-tags" | "--prune"
    )
}

/// Whether a `git push` would also push submodules. The last
/// `--[no-]recurse-submodules` wins; without one, either `push.recurseSubmodules`
/// or `submodule.recurse` being on counts (git lets the later one win, so the
/// guard does not try to order them). Only `no`/`off`/`false`/`0` and `check`
/// push nothing; any other value, including the bare flag (whose value git takes
/// from the next token), counts as recursion. `None` when git could not read the
/// settings.
fn push_recurses_submodules(
    push_args: &[&str],
    real_git: Option<&Path>,
    repo_args: &[&str],
) -> Option<bool> {
    let off = |v: &str| {
        matches!(
            v.to_ascii_lowercase().as_str(),
            "no" | "check" | "false" | "off" | "0"
        )
    };
    let mut flag = None;
    let mut i = 0;
    while i < push_args.len() {
        let arg = push_args[i];
        if arg == "--" {
            break;
        }
        // A value-taking flag consumes the next token, as in `push_positionals`:
        // `-o --no-recurse-submodules` is a push option, not a flag.
        if PUSH_FLAGS_WITH_VALUE.contains(&arg) {
            i += 2;
            continue;
        }
        if arg == "--no-recurse-submodules" {
            flag = Some(false);
        } else if arg == "--recurse-submodules" {
            flag = Some(true);
        } else if let Some(v) = arg.strip_prefix("--recurse-submodules=") {
            flag = Some(!off(v));
        }
        i += 1;
    }
    if flag.is_some() {
        return flag;
    }
    // Without git to ask, the checks below refuse the push.
    let Some(git) = real_git else {
        return Some(false);
    };
    // Empty output means unset. A valueless `push.recurseSubmodules` also reads
    // empty, and git itself refuses to push with it ("bad ... argument").
    let value = |args: &[&str]| {
        let output = run_git_any_status(git, repo_args, args)?;
        match output.status.code() {
            Some(0) => Some(String::from_utf8_lossy(&output.stdout).trim().to_string()),
            Some(1) if output.stdout.is_empty() => Some(String::new()),
            _ => None,
        }
    };
    let push = value(&["config", "--get", "push.recurseSubmodules"])?;
    // `--bool` lets git normalize the valueless form and yes/on/1.
    let all = value(&["config", "--bool", "--get", "submodule.recurse"])?;
    // git lets whichever key appears later win; refuse if either is on.
    Some((!push.is_empty() && !off(&push)) || all == "true")
}

/// What a `git push` writes to, as far as a branch filter can be enforced.
enum PushTargets {
    /// The push updates refs that cannot be enumerated against a branch glob
    /// (whole-repo push modes, `matching`/`upstream` push.default, a configured
    /// `remote.<dest>.push` refspec, or an undeterminable current branch). Any
    /// branch-constrained decision must fail closed.
    Unconstrainable,
    /// The exact set of destination branch names the push updates. Every one
    /// must satisfy the branch constraint for the push to be authorized.
    Branches(Vec<String>),
}

/// Enumerate the destination branches a `git push` updates, or declare it
/// unconstrainable against a branch filter (fail closed).
///
/// This is the single choke point both the `protect_default_branch_only` and
/// `allow_push` branch checks route through, so every push *form* — modes,
/// multi-refspec, and the config-driven no-refspec destinations — is judged the
/// same way. Checking only `positionals[1]` (the old behaviour) let
/// `git push origin agent/x main`, `--all`, `push.default=matching`, and a
/// `remote.push` refspec write outside the glob (H-10, all verified by dry-run).
fn push_target_branches(
    push_args: &[&str],
    real_git: Option<&Path>,
    repo_args: &[&str],
) -> PushTargets {
    if push_args.iter().any(|a| is_unconstrainable_push_flag(a)) {
        return PushTargets::Unconstrainable;
    }

    let positionals = push_positionals(push_args);
    // Mirror extract_push_target_branch's positional interpretation, but keep
    // the explicit remote (if any) and ALL refspecs.
    let (remote_positional, refspecs): (Option<&str>, &[&str]) = match positionals.len() {
        0 => (None, &[]),
        1 => {
            let arg = positionals[0];
            if arg.contains(':') || arg.starts_with('+') {
                (None, &positionals[0..1]) // a lone refspec; remote defaulted
            } else {
                (Some(arg), &[]) // a bare remote; no refspec
            }
        }
        _ => (Some(positionals[0]), &positionals[1..]),
    };

    if !refspecs.is_empty() {
        // A colon-less refspec names only the source. Git maps it to a
        // destination through `remote.<dest>.push`, or to the upstream under
        // `push.default=upstream`/`tracking`, so its own name is not
        // necessarily where it lands. Those configurations cannot be bound.
        let deleting = push_is_delete(push_args);
        if !deleting
            && refspecs
                .iter()
                .any(|s| !s.strip_prefix('+').unwrap_or(s).contains(':'))
        {
            let Some(git) = real_git else {
                return PushTargets::Unconstrainable;
            };
            if config_redirects_push(git, repo_args, remote_positional) {
                return PushTargets::Unconstrainable;
            }
        }
        // Explicit refspecs override push.default and any configured push
        // refspec, so the destinations are exactly their target refs — but only
        // once the *shape* of each refspec is accounted for. Comparing a token
        // literally is what let `HEAD`, `@`, `:` and glob refspecs past: the
        // guard matched the token text against the glob while git resolved it
        // to a real branch (H-10).
        let mut branches = Vec::new();
        for spec in refspecs {
            let bare = spec.strip_prefix('+').unwrap_or(spec);
            if bare.contains(':') || deleting {
                // Explicit destination: a remote-side ref NAME, taken literally.
                // With `--delete` every refspec is such a name.
                let dst = if deleting {
                    bare.strip_prefix("refs/heads/").unwrap_or(bare)
                } else {
                    refspec_target_branch(bare)
                };
                // `:` and `src:` push the matching set; a `*` destination is a
                // multi-ref pattern. Neither can be enumerated against a glob.
                if dst.is_empty() || dst.contains('*') {
                    return PushTargets::Unconstrainable;
                }
                // A destination outside `refs/heads/` (`refs/tags/x`), or one
                // git expands on the remote through `refs/<dst>` (`heads/x`,
                // `tags/x`), is not a plain branch name this check can judge.
                if ["refs/", "heads/", "tags/"]
                    .iter()
                    .any(|p| dst.starts_with(p))
                {
                    return PushTargets::Unconstrainable;
                }
                branches.push(dst.to_string());
            } else {
                if bare.is_empty() || bare.contains('*') {
                    return PushTargets::Unconstrainable;
                }
                // A colon-less token is a LOCAL rev whose resolved branch is the
                // destination: `HEAD` and `@` mean the current branch, not a
                // branch literally named "HEAD". Resolve it; anything that is
                // not a `refs/heads/` ref (tag, detached HEAD, unknown token)
                // is not a branch this glob can authorize, so fail closed.
                let Some(git) = real_git else {
                    return PushTargets::Unconstrainable;
                };
                match resolve_token_branch(git, repo_args, bare) {
                    Some(b) => branches.push(b),
                    None => return PushTargets::Unconstrainable,
                }
            }
        }
        return PushTargets::Branches(branches);
    }

    // No explicit refspec: the destination is normally the current branch, but
    // `push.default` in {matching,upstream,tracking} or a configured
    // `remote.<dest>.push` refspec sends it to refs we cannot enumerate here.
    let Some(git) = real_git else {
        return PushTargets::Unconstrainable; // cannot probe config → fail closed
    };
    if git_config_value(git, repo_args, "push.default").as_deref() == Some("matching")
        || config_redirects_push(git, repo_args, remote_positional)
    {
        return PushTargets::Unconstrainable;
    }
    match resolve_current_branch(git, repo_args) {
        Some(b) => PushTargets::Branches(vec![b]),
        None => PushTargets::Unconstrainable, // undeterminable branch → fail closed
    }
}

/// Whether config sends a push somewhere other than the named source branch:
/// `push.default` `upstream`/`tracking`, a `remote.<dest>.push` refspec, or
/// `remote.<dest>.mirror`. Read through the real git, so the agent-writable
/// global and repository config files are both seen.
fn config_redirects_push(real_git: &Path, repo_args: &[&str], remote: Option<&str>) -> bool {
    if let Some(mode) = git_config_value(real_git, repo_args, "push.default")
        && matches!(mode.as_str(), "upstream" | "tracking")
    {
        return true;
    }
    let remote = remote.map_or_else(
        || resolve_push_dest_remote(real_git, repo_args),
        ToString::to_string,
    );
    git_config_value(real_git, repo_args, &format!("remote.{remote}.push")).is_some()
        || remote_mirrors(real_git, repo_args, &remote)
}

fn remote_mirrors(real_git: &Path, repo_args: &[&str], remote: &str) -> bool {
    run_git(
        real_git,
        repo_args,
        &[
            "config",
            "--bool",
            "--get",
            &format!("remote.{remote}.mirror"),
        ],
    )
    .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "true")
}

/// Whether a push forces or deletes, from argv or from the destination's config
/// (`remote.<dest>.mirror`, a `+` in any `remote.<dest>.push`). Config is only
/// consulted when git can be queried.
fn push_forces(push_args: &[&str], real_git: Option<&Path>, repo_args: &[&str]) -> bool {
    if push_is_force(push_args) {
        return true;
    }
    let Some(git) = real_git else {
        return false;
    };
    let remote = push_dest_remote(push_args, real_git, repo_args);
    remote_mirrors(git, repo_args, &remote)
        || run_git(
            git,
            repo_args,
            &["config", "--get-all", &format!("remote.{remote}.push")],
        )
        .is_some_and(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l.trim().starts_with('+'))
        })
}

/// Git global flags that redirect which repository a command operates on.
///
/// `-c`, `--namespace` and friends are deliberately absent: they change
/// configuration, not the target repository, and forwarding attacker-chosen
/// `-c` values into the guard's own git calls would hand the agent a way to
/// influence the verdict.
const REPO_TARGET_FLAGS: &[&str] = &["-C", "--git-dir", "--work-tree"];

/// Index of the git subcommand in `args`, skipping the global flags that
/// precede it — including those that consume a following space-separated value,
/// so `git -C /elsewhere push` finds `push` and not `/elsewhere`.
pub fn git_subcommand_index<S: AsRef<str>>(args: &[S]) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_ref();
        if crate::git::VALUE_TAKING_GLOBALS.contains(&arg) {
            i += 2; // skip flag and its value
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(i);
    }
    None
}

/// Select the worktree removal hint only after known, nonterminal Git globals.
/// The guard's permissive policy parser intentionally has different rules.
pub fn is_git_worktree_remove(mut args: &[&str]) -> bool {
    while let Some((&arg, rest)) = args.split_first() {
        match arg {
            "worktree" => return rest.first() == Some(&"remove"),
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env"
            | "--shallow-file" | "--attr-source" => {
                let Some((_, tail)) = rest.split_first() else {
                    return false;
                };
                args = tail;
            }
            "-p"
            | "--paginate"
            | "-P"
            | "--no-pager"
            | "--bare"
            | "--no-replace-objects"
            | "--no-lazy-fetch"
            | "--no-advice"
            | "--literal-pathspecs"
            | "--no-literal-pathspecs"
            | "--glob-pathspecs"
            | "--noglob-pathspecs"
            | "--icase-pathspecs"
            | "--no-optional-locks" => args = rest,
            _ if arg.split_once('=').is_some_and(|(flag, _)| {
                matches!(
                    flag,
                    "--exec-path"
                        | "--git-dir"
                        | "--work-tree"
                        | "--namespace"
                        | "--config-env"
                        | "--attr-source"
                )
            }) =>
            {
                args = rest;
            }
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
#[test]
fn worktree_remove_matcher_stops_at_terminal_or_unknown_options() {
    for prefix in [
        &[][..],
        &["-C", "."],
        &["-C", "worktree", "--no-pager", "--git-dir=.git"],
        &["-c", "user.name=Git", "--exec-path=/usr/lib/git-core"],
        &["--no-advice", "--no-lazy-fetch", "--attr-source=HEAD"],
    ] {
        assert!(is_git_worktree_remove(
            &[prefix, &["worktree", "remove", "wt"]].concat()
        ));
    }
    for option in [
        "--version",
        "-v",
        "--help",
        "-h",
        "--exec-path",
        "--html-path",
        "--man-path",
        "--info-path",
        "--list-cmds",
        "--list-cmds=unknown",
        "--unknown",
        "--unknown=value",
        "--",
        "-C.",
        "-cuser.name=Git",
        "-C",
    ] {
        assert!(
            !is_git_worktree_remove(&[option, "worktree", "remove", "wt"]),
            "{option}"
        );
    }
    for args in [
        &["status", "worktree", "remove"][..],
        &["worktree", "list"],
        &["worktree", "--help", "remove"],
    ] {
        assert!(!is_git_worktree_remove(args), "{args:?}");
    }
}

/// The `-C` / `--git-dir` / `--work-tree` arguments of a git invocation, in
/// order, so the guard's own git calls resolve against the repository the
/// command actually targets rather than the launch repository (#215).
///
/// Both spellings are collected: the space-separated form (`-C dir`) and the
/// `=`-attached long form (`--git-dir=dir`). Multiple `-C` are kept in order
/// because git applies them cumulatively.
fn repo_target_args<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if REPO_TARGET_FLAGS.contains(&arg) {
            if let Some(value) = args.get(i + 1) {
                out.push(arg);
                out.push(value);
            }
            i += 2;
            continue;
        }
        if crate::git::VALUE_TAKING_GLOBALS.contains(&arg) {
            i += 2; // a value that must not be scanned as a flag
            continue;
        }
        if arg.starts_with("--")
            && let Some((flag, _)) = arg.split_once('=')
            && REPO_TARGET_FLAGS.contains(&flag)
        {
            out.push(arg);
        } else if !arg.starts_with("--") && arg.starts_with("-C") && arg.len() > 2 {
            out.push(&arg[..2]);
            out.push(&arg[2..]);
        }
        i += 1;
    }
    out
}

/// The branch a colon-less push token designates, in the repo `repo_args` targets.
///
/// `git push origin HEAD` does not push to a branch named "HEAD" — it pushes to
/// whatever branch HEAD resolves to. Comparing the token text against a branch
/// glob is what let `HEAD` and `@` past the guard while the real push advanced
/// the protected branch (H-10). `rev-parse --symbolic-full-name` gives the ref
/// the token names, verified against git 2.50:
///
/// - `HEAD` / `@` on a branch → `refs/heads/<branch>`
/// - a branch name → its own `refs/heads/` ref
/// - a tag → `refs/tags/<name>` (not a branch)
/// - detached HEAD → the literal `HEAD` (exit 0, no ref)
/// - an unknown token → exit 128
///
/// Only a `refs/heads/` answer is a branch, so everything else yields `None`
/// and the caller fails closed. The token is always a push positional, which
/// `push_positionals` never lets start with `-`, so it cannot be read as a flag.
/// Run a read-only query against `real_git`, bounded by [`crate::git::GIT_TIMEOUT`].
fn run_git(real_git: &Path, repo_args: &[&str], args: &[&str]) -> Option<std::process::Output> {
    run_git_any_status(real_git, repo_args, args).filter(|o| o.status.success())
}

/// Set by the gh and git gates, which run inside the sandbox as the agent.
static IN_GATE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Mark this process as a gate: its git queries must see the session's own
/// `GIT_*`, exactly as the command it gates will, or a variable the queries
/// drop (`GIT_REFERENCE_BACKEND`) redirects the push past them.
pub fn enter_gate() {
    IN_GATE.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Which inherited `GIT_*` a query keeps. In the gate: all of them, see
/// [`enter_gate`]. At launch, in the parent outside the sandbox: only where the
/// repository is, never credentials or config (`GIT_PASSWORD`,
/// `GIT_CONFIG_PARAMETERS`, `GIT_ASKPASS`).
fn git_env_passes(key: &str, in_gate: bool) -> bool {
    const LOCATION: &[&str] = &[
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_NAMESPACE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CEILING_DIRECTORIES",
    ];
    if in_gate {
        key.starts_with("GIT_")
    } else {
        LOCATION.contains(&key)
    }
}

/// [`run_git`] without the success filter, for callers that read the exit code.
#[allow(clippy::disallowed_methods)] // `real_git` is a git::trusted_git() path supplied by the caller
fn run_git_any_status(
    real_git: &Path,
    repo_args: &[&str],
    args: &[&str],
) -> Option<std::process::Output> {
    // Runs in the parent at launch too: only the helper env, no user secret.
    let mut cmd = crate::clean_env::helper_command(real_git);
    for (key, value) in std::env::vars_os() {
        if git_env_passes(
            &key.to_string_lossy(),
            IN_GATE.load(std::sync::atomic::Ordering::Relaxed),
        ) {
            cmd.env(key, value);
        }
    }
    // Outside the sandbox the repository's config is untrusted: no lazy
    // fetch (a `rev-parse` peel can start one) and no transport, so neither
    // `remote.<r>.uploadpack`, an `ext::` URL nor `core.sshCommand` runs.
    // Not the `CONFIG_OVERRIDES`: these queries read config the gate judges
    // by (`submodule.recurse` among them), and run nothing those keys name.
    // `refuse_transport` adds only `help.autocorrect` and `alias.remote-/`.
    // No `git::neutralise_filters`: `config`, `remote`, `rev-parse` and
    // `symbolic-ref` read no working-tree content, so run no filter.
    if !IN_GATE.load(std::sync::atomic::Ordering::Relaxed) {
        crate::git::refuse_transport(&mut cmd);
    }
    // The session runs git with GIT_CONFIG_NOSYSTEM=1 (HARDENING_ENV_VARS);
    // facts captured at launch must see the same config the gate later does.
    cmd.args(repo_args)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1");
    crate::git::output_bounded(cmd, crate::git::GIT_TIMEOUT).ok()
}

fn resolve_token_branch(real_git: &Path, repo_args: &[&str], token: &str) -> Option<String> {
    let output = run_git(
        real_git,
        repo_args,
        &["rev-parse", "--symbolic-full-name", token],
    )?;
    let full = String::from_utf8_lossy(&output.stdout).trim().to_string();
    full.strip_prefix("refs/heads/")
        .filter(|b| !b.is_empty())
        .map(ToString::to_string)
}

/// Resolve the current git branch of the repository `repo_args` targets.
fn resolve_current_branch(real_git: &Path, repo_args: &[&str]) -> Option<String> {
    let output = run_git(real_git, repo_args, &["symbolic-ref", "--short", "HEAD"])?;
    let branch = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if branch.is_empty() {
        None
    } else {
        Some(branch)
    }
}

/// Normalized *push* URL of `remote` in the repository `repo_args` targets.
///
/// `--push` reports the URL a `git push` to this remote actually writes to: the
/// remote's `pushurl` when one is configured, otherwise its fetch URL. Both
/// callers are push-authorization decisions, so the URL the push goes to — not
/// the fetch URL it may diverge from — is the one identity must be proven
/// against (H-10). A remote with a divergent `pushurl` was previously authorized
/// against its fetch URL while pushing somewhere else entirely.
///
/// `None` when the remote does not exist, git fails, or no git binary is
/// available — every caller treats that as "cannot prove identity" and fails
/// closed.
fn resolve_remote_url(real_git: &Path, repo_args: &[&str], remote: &str) -> Option<String> {
    // `--` guards against a remote name that looks like a flag.
    let output = run_git(
        real_git,
        repo_args,
        &["remote", "get-url", "--push", "--", remote],
    )?;
    let url = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if url.is_empty() {
        None
    } else {
        Some(crate::trust::normalize_remote_url(&url))
    }
}

/// Every normalized push URL of `remote` in the repository `repo_args` targets.
///
/// `git push` writes to ALL of a remote's configured `pushurl`s, but `get-url
/// --push` without `--all` returns only the first — a divergent second URL would
/// otherwise go unauthorized. The gate-time check requires *every* returned URL
/// to match a rule, so this returns them all.
///
/// Empty when the remote does not exist, git fails, or no git binary is
/// available — the caller treats an empty set as "cannot prove identity" and
/// fails closed.
fn resolve_push_urls(real_git: &Path, repo_args: &[&str], remote: &str) -> Vec<String> {
    push_urls(real_git, repo_args, remote)
        .iter()
        .map(|url| crate::trust::normalize_remote_url(url))
        .collect()
}

/// [`resolve_push_urls`] as git spells them, not normalized: the URLs a
/// `git push` to `remote` contacts.
fn push_urls(real_git: &Path, repo_args: &[&str], remote: &str) -> Vec<String> {
    // `--` guards against a remote name that looks like a flag.
    let Some(output) = run_git(
        real_git,
        repo_args,
        &["remote", "get-url", "--push", "--all", "--", remote],
    ) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(String::from)
        .collect()
}

/// The first config key that changes which program or repository a push
/// reaches in a way the guard does not model: any `remote.<n>.receivepack` or
/// `uploadpack`, any `remote.<n>.vcs` (git runs `git-remote-<vcs>` from
/// PATH), or a remote URL / `url.<base>` rewrite whose value or base has
/// surrounding whitespace or a control character. `git remote get-url` output
/// is line-split and trimmed, so such a URL is probed under another spelling
/// than the one git pushes to.
fn unsafe_push_config(real_git: &Path, repo_args: &[&str]) -> Option<String> {
    let output = run_git_any_status(
        real_git,
        repo_args,
        &[
            "config",
            "-z",
            "--get-regexp",
            r"^(remote\..*\.(url|pushurl|receivepack|uploadpack|vcs)|url\..*\.(insteadof|pushinsteadof))$",
        ],
    );
    // Exit status 1 with no output is "no match". Anything else that is not
    // success — an unreadable config, a timeout — cannot be shown safe.
    let output = match output {
        Some(o) if o.status.success() => o,
        Some(o) if o.status.code() == Some(1) && o.stdout.is_empty() => return None,
        _ => return Some("<git config could not be read>".to_string()),
    };
    let bad = |s: &str| s != s.trim() || s.chars().any(char::is_control);
    String::from_utf8_lossy(&output.stdout)
        .split('\0')
        .filter(|r| !r.is_empty())
        .find_map(|record| {
            let (key, value) = record.split_once('\n').unwrap_or((record, ""));
            let base = key
                .strip_prefix("url.")
                .and_then(|k| k.rsplit_once('.'))
                .map_or("", |(b, _)| b);
            (key.ends_with(".receivepack")
                || key.ends_with(".uploadpack")
                || (key.starts_with("remote.") && key.ends_with(".vcs"))
                || bad(value)
                || bad(base))
            .then(|| key.to_string())
        })
}

/// `GIT_SSH_COMMAND` for an approved `git push`: the trusted `ssh` recorded
/// at launch, when no ssh program was recorded. git finds `ssh` through PATH,
/// so without this a directory the agent put first on PATH would pick the
/// program that connects, with no setting changed. PATH itself is left alone
/// so hooks keep the caller's tools. `None` for anything else.
pub fn push_ssh_command(args: &[&str], facts: &RepoFacts, real_git: &Path) -> Option<String> {
    let i = git_subcommand_index(args)?;
    if args[i] != "push" || facts.trusted_ssh.is_empty() {
        return None;
    }
    let repo_args = repo_target_args(&args[..i]);
    (!facts.ssh_recorded(&repo_args, Some(real_git)))
        .then(|| facts.pinned_ssh_command())
        .flatten()
}

/// Whether `url` is one git reaches over ssh: an `ssh://` URL or the
/// scp-like `host:path` form (a colon before any slash).
fn is_ssh_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    if let Some((scheme, _)) = lower.split_once("://") {
        return matches!(scheme, "ssh" | "git+ssh" | "ssh+git");
    }
    url.split_once(':')
        .is_some_and(|(host, _)| !host.is_empty() && !host.contains('/'))
}

/// The non-empty [`TRANSPORT_ENV_VARS`] in `vars`. An empty value is dropped:
/// git would try to run it and fail, so it cannot pick a destination.
pub fn transport_env(
    vars: impl Iterator<Item = (String, String)>,
) -> std::collections::BTreeMap<String, String> {
    vars.filter(|(k, v)| !v.is_empty() && TRANSPORT_ENV_VARS.contains(&k.as_str()))
        .collect()
}

/// The transport settings (`core.sshCommand`, `core.gitProxy`, `ssh.*`,
/// `http.proxy`, `http.<url>.proxy`, `remote.<name>.proxy`) git
/// sees in the repository `repo_args` targets, as raw `config -z` output.
/// `None` when git cannot answer.
fn transport_config(real_git: &Path, repo_args: &[&str]) -> Option<String> {
    parse_transport_config(&run_git_any_status(
        real_git,
        repo_args,
        TRANSPORT_CONFIG_QUERY,
    )?)
}

const TRANSPORT_CONFIG_QUERY: &[&str] = &[
    "config",
    "-z",
    "--get-regexp",
    r"^(core\.(sshcommand|gitproxy)|ssh\..*|http\.(.*\.)?proxy|remote\..*\.proxy)$",
];

fn parse_transport_config(output: &std::process::Output) -> Option<String> {
    match output.status.code() {
        Some(0) => Some(String::from_utf8_lossy(&output.stdout).into_owned()),
        Some(1) if output.stdout.is_empty() => Some(String::new()),
        _ => None,
    }
}

/// A single git config value in the repository `repo_args` targets, or `None`.
///
/// `key` is a fixed, guard-constructed key (never agent-supplied), so no `--`
/// guard is needed; `--get` takes exactly one name.
fn git_config_value(real_git: &Path, repo_args: &[&str], key: &str) -> Option<String> {
    let output = run_git(real_git, repo_args, &["config", "--get", key])?;
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if value.is_empty() { None } else { Some(value) }
}

/// The remote a bare `git push` (no explicit remote argument) writes to,
/// following git's own resolution order (verified against git 2.50):
/// `branch.<current>.pushRemote`, then `remote.pushDefault`, then
/// `branch.<current>.remote`, then `origin`.
///
/// Resolved in the repository `repo_args` targets so the authorization decision
/// is made about the URL the push truly lands at, rather than an assumed
/// `origin` — assuming `origin` fails *open* whenever a diverted `pushRemote`,
/// `pushDefault` or upstream `remote` is configured but `origin` happens to
/// match the rule (H-10).
fn resolve_push_dest_remote(real_git: &Path, repo_args: &[&str]) -> String {
    let branch = resolve_current_branch(real_git, repo_args);
    if let Some(b) = &branch
        && let Some(remote) =
            git_config_value(real_git, repo_args, &format!("branch.{b}.pushRemote"))
    {
        return remote;
    }
    if let Some(remote) = git_config_value(real_git, repo_args, "remote.pushDefault") {
        return remote;
    }
    // git falls back to the branch's fetch remote before `origin`: a planted
    // `branch.<b>.remote` diverts a bare push, so it must be resolved too.
    if let Some(b) = &branch
        && let Some(remote) = git_config_value(real_git, repo_args, &format!("branch.{b}.remote"))
    {
        return remote;
    }
    SCOPE_REMOTE.to_string()
}

/// The default branch of `remote` in the repository `repo_args` targets.
///
/// Read from the local `refs/remotes/<remote>/HEAD` symref that `git clone` and
/// `git remote set-head` write, so no network call is made and the answer is the
/// one this repository holds.
///
/// Called ONLY from [`capture_repo_facts`], in the unsandboxed parent at launch.
/// `refs/remotes/<remote>/HEAD` is an ordinary, agent-writable ref file, so
/// asking this question at gate time inside the sandbox let the agent pick the
/// guard's yardstick (GHSA-cm6f-3wjh-x9qx). Do not call it from `gate_git`.
///
/// `None` when the symref is missing, the remote does not exist, or git fails.
fn resolve_default_branch(real_git: &Path, repo_args: &[&str], remote: &str) -> Option<String> {
    // The ref name is always `refs/…`-prefixed, so a remote called `-x` cannot
    // turn into a flag here.
    let refname = format!("refs/remotes/{remote}/HEAD");
    let output = run_git(real_git, repo_args, &["symbolic-ref", "--short", &refname])?;
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    // `--short` yields `origin/main`; the branch name is what callers compare.
    let branch = value
        .strip_prefix(&format!("{remote}/"))
        .unwrap_or(&value)
        .to_string();
    if branch.is_empty() {
        None
    } else {
        Some(branch)
    }
}

/// Facts about the launch repository, captured in the unsandboxed parent with
/// the trusted git binary and baked into the generated `git` wrapper.
///
/// The guard used to answer "what is this remote's default branch?" by running
/// `git symbolic-ref refs/remotes/<remote>/HEAD` at gate time, inside the
/// sandbox, against the repository the agent works in. `refs/remotes/*/HEAD` is
/// an ordinary ref file under `.git/refs/` — not covered by
/// `PROTECTED_IN_GITDIR` — and `symbolic-ref` is an allowed subcommand, so the
/// agent could rewrite the guard's own yardstick and then push to the real
/// default branch (GHSA-cm6f-3wjh-x9qx). Capturing the answer before the
/// sandbox starts removes the dependency on agent-writable state entirely,
/// exactly as the gh guard's `--repo-scope` pin already does.
///
/// Only facts that are *stable for the session* belong here. Anything that
/// legitimately changes while the agent works — which branch HEAD points at,
/// which URL a remote currently pushes to — must stay dynamic, or the guard
/// would authorize against a snapshot while git acts on the present.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RepoFacts {
    /// Canonical path of the repository these facts describe, so a `-C` that
    /// redirects the command elsewhere is not judged by them (#215).
    #[serde(default)]
    pub project_dir: String,
    /// Canonical `git rev-parse --git-common-dir` of the launch repository.
    ///
    /// `project_dir` alone cannot answer "is this the launch repository?" for a
    /// command that carries no redirect: the gate inherits the agent's working
    /// directory, so `cd nested && git push` — a clone of a *different* repo
    /// under the project tree — reached the baked facts and was judged against
    /// the launch repo's protected branch (#416). The *common* dir, not the git
    /// dir, so a linked `git worktree` of the launch repository (whose git dir
    /// is `.git/worktrees/<name>` but whose common dir is the launch repo's)
    /// still resolves to the same repository.
    #[serde(default)]
    pub git_common_dir: String,
    /// Remote name → its default branch, from `refs/remotes/<remote>/HEAD`.
    #[serde(default)]
    pub default_branches: std::collections::BTreeMap<String, String>,
    /// Remote name → its push URLs as git spells them (after insteadOf,
    /// pushInsteadOf and `pushurl`), so a push is judged by the repository it
    /// writes to: the default branch above describes these URLs and no others.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub push_urls: std::collections::BTreeMap<String, Vec<String>>,
    /// The same facts for each repository named with `--repo-dir`, captured at
    /// the same moment from the same trusted git.
    ///
    /// A named root is a repository the session works in, so a push there has
    /// to be judged by ITS default branch. Without these the guard had no baked
    /// answer for a named root and failed closed on every push in one — right
    /// direction, wrong reason, and a refusal that talked about the launch
    /// repository. Members carry no `named` of their own; the nesting is one
    /// level by construction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named: Vec<RepoFacts>,
    /// `core.sshCommand`, `core.gitProxy`, `ssh.*` and the proxy keys as git reported them at
    /// launch (`config -z` records). They pick where a push connects, so a push
    /// is refused when they differ at gate time.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport_config: String,
    /// Absolute path of the `ssh` found in the trusted bin directories at
    /// launch. An approved push runs it unless an ssh program was recorded.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trusted_ssh: String,
    /// [`TRANSPORT_ENV_VARS`] the agent started with. Set by the launch from
    /// the child's environment.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub transport_env: std::collections::BTreeMap<String, String>,
    /// The session's managed worktree root (`$CPLT_WORKTREE_ROOT`), the only
    /// place `git worktree add` may target (#962). Baked into the wrapper:
    /// the agent can set the env var to anything.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub worktree_root: String,
    /// git could not read this repository at launch: it gave no answer, twice,
    /// or it failed although a repository is there. Kept apart from an empty
    /// `git_common_dir`, which means there is no repository. An unanswered
    /// repository matches no push.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unanswered: bool,
}

const UNANSWERED_HEADLINE: &str =
    "git could not read this repository when this session started, so cplt cannot check this push.";

impl RepoFacts {
    /// Whether git left any repository of this session unanswered at launch.
    fn any_unanswered(&self) -> bool {
        self.unanswered || self.named.iter().any(|n| n.unanswered)
    }

    /// The launch warning for the pushes [`gate_git`] will refuse because of
    /// [`Self::unanswered`]. `None` when `policy` refuses or allows them anyway.
    #[must_use]
    pub fn unanswered_warning(&self, policy: &crate::config::GitGuardPolicy) -> Option<String> {
        let judged = policy.prevent_push
            && (policy.protect_default_branch_only || !policy.allow_push.is_empty());
        if !judged || !self.any_unanswered() {
            return None;
        }
        let dirs: Vec<&str> = std::iter::once(self)
            .chain(&self.named)
            .filter(|m| m.unanswered)
            .map(|m| m.project_dir.as_str())
            .collect();
        Some(format!(
            "git guard: git could not read {}, so pushes from there are refused in this session. \
             Run `git status` there, fix what it reports, then start a new session.",
            dirs.join(", ")
        ))
    }

    /// Whether the push matches no repository of this session while one of them
    /// was left unanswered, so it may be that one.
    fn unanswered_for(&self, repo_args: &[&str], real_git: Option<&Path>) -> bool {
        self.any_unanswered() && !self.describes(repo_args, real_git)
    }

    /// Whether these facts describe the repository `repo_args` targets.
    ///
    /// A `-C <dir>` naming the very repository the facts were captured for is
    /// described by them. Anything else — a `-C` elsewhere, several `-C`,
    /// `--git-dir`, `--work-tree` — targets a repository these facts say
    /// nothing about, and re-deriving the answer from *that* repository is the
    /// hole this type exists to close, so it yields no facts and the caller
    /// fails closed.
    ///
    /// No redirect at all used to be assumed to mean the launch repository. It
    /// does not: the gate runs with the agent's working directory, so `cd
    /// nested && git push origin <its default branch>` — and `GIT_DIR` /
    /// `GIT_WORK_TREE` in the environment, which carry no flag to notice — were
    /// judged against the launch repository's baked facts (#416). Which
    /// repository you are standing in is a different question from what its
    /// default branch is: the second must come from launch (it is
    /// agent-writable, GHSA-cm6f-3wjh-x9qx), the first can only be asked now.
    /// So ask it, and compare against the launch repo's common dir baked at the
    /// same time. An unknown common dir on either side means "cannot tell", and
    /// that fails closed rather than treating every repository as the launch
    /// one.
    /// The member of this session's repositories that `repo_args` targets: the
    /// launch repository, one of the named roots, or none.
    ///
    /// "None" is the fail-closed answer and covers both "outside every
    /// repository in scope" and "cannot tell", deliberately: a guard that
    /// cannot identify where a push runs must not fall back to judging it by
    /// the launch repository's yardstick (#416).
    fn target(&self, repo_args: &[&str], real_git: Option<&Path>) -> Option<&RepoFacts> {
        if self.describes_self(repo_args, real_git) {
            return Some(self);
        }
        self.named
            .iter()
            .find(|n| n.describes_self(repo_args, real_git))
    }

    /// Whether the push runs in a repository this session has in scope.
    fn describes(&self, repo_args: &[&str], real_git: Option<&Path>) -> bool {
        self.target(repo_args, real_git).is_some()
    }

    /// Whether a `git` command (`args` starting after the binary name) runs in
    /// a repository this session has in scope. Returns `true` when no scope
    /// facts were captured at launch so callers degrade gracefully when parent
    /// git is unavailable. A git that was there and could not read a repository
    /// is not that case: see [`Self::unanswered`].
    pub fn is_in_scope(&self, args: &[&str], real_git: Option<&Path>) -> bool {
        let scope_known = self.any_unanswered()
            || !self.git_common_dir.is_empty()
            || self.named.iter().any(|n| !n.git_common_dir.is_empty());
        if !scope_known {
            return true;
        }
        let i = git_subcommand_index(args).unwrap_or(args.len());
        let repo_args = repo_target_args(&args[..i]);
        self.describes(&repo_args, real_git)
    }

    fn describes_self(&self, repo_args: &[&str], real_git: Option<&Path>) -> bool {
        if self.unanswered {
            return false;
        }
        if repo_args.is_empty() {
            let (Some(git), false) = (real_git, self.git_common_dir.is_empty()) else {
                return false;
            };
            return git_common_dir(git, &[]).is_some_and(|d| d == self.git_common_dir);
        }
        let mut dir: Option<&str> = None;
        let mut it = repo_args.iter();
        while let Some(arg) = it.next() {
            if *arg != "-C" {
                return false; // --git-dir / --work-tree: not a plain work-tree redirect
            }
            let Some(value) = it.next() else {
                return false;
            };
            if dir.is_some() {
                return false; // cumulative `-C`: not worth resolving, fail closed
            }
            dir = Some(value);
        }
        let (Some(dir), false) = (dir, self.project_dir.is_empty()) else {
            return false;
        };
        let same_dir = match (
            std::fs::canonicalize(dir),
            std::fs::canonicalize(&self.project_dir),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        // `-C` only moves the working directory; `GIT_DIR` in the environment
        // still picks the repository. So the common dir must match as well.
        same_dir
            && (self.git_common_dir.is_empty()
                || real_git
                    .and_then(|git| git_common_dir(git, repo_args))
                    .is_some_and(|d| d == self.git_common_dir))
    }

    /// The baked default branch of `remote`, or `None` when there is no baked
    /// answer — which every caller treats as "cannot tell a feature branch from
    /// the protected one" and fails closed.
    #[must_use]
    pub fn default_branch(
        &self,
        remote: &str,
        repo_args: &[&str],
        real_git: Option<&Path>,
    ) -> Option<&str> {
        // The targeted repository's own answer, not the launch repository's: a
        // named root whose default branch is `trunk` must be judged by `trunk`.
        self.target(repo_args, real_git)?
            .default_branches
            .get(remote)
            .map(String::as_str)
    }

    /// Whether the transport settings of the targeted repository match the ones
    /// recorded at launch. A repository outside the session is held to the
    /// launch repository's record; no git to ask fails closed.
    fn transport_unchanged(&self, repo_args: &[&str], real_git: Option<&Path>) -> bool {
        let Some(git) = real_git else {
            return false;
        };
        let member = self.target(repo_args, Some(git)).unwrap_or(self);
        transport_config(git, repo_args).is_some_and(|now| now == member.transport_config)
    }

    /// The first [`TRANSPORT_ENV_VARS`] entry whose value in `vars` differs
    /// from the one recorded at launch.
    fn changed_transport_env(
        &self,
        vars: impl Iterator<Item = (String, String)>,
    ) -> Option<&'static str> {
        let mut now = transport_env(vars);
        // The pin an approved push sets is not a change: a pre-push hook's own
        // `git push` inherits it.
        if !self.transport_env.contains_key("GIT_SSH_COMMAND")
            && now.get("GIT_SSH_COMMAND") == self.pinned_ssh_command().as_ref()
        {
            now.remove("GIT_SSH_COMMAND");
        }
        TRANSPORT_ENV_VARS
            .iter()
            .copied()
            .find(|name| now.get(*name) != self.transport_env.get(*name))
    }

    /// The `GIT_SSH_COMMAND` an approved push sets: the trusted ssh, quoted.
    fn pinned_ssh_command(&self) -> Option<String> {
        (!self.trusted_ssh.is_empty())
            .then(|| format!("'{}'", self.trusted_ssh.replace('\'', "'\\''")))
    }

    /// Whether the session recorded its own ssh program for the targeted
    /// repository: `GIT_SSH`, `GIT_SSH_COMMAND` or `core.sshCommand`.
    fn ssh_recorded(&self, repo_args: &[&str], real_git: Option<&Path>) -> bool {
        let member = self.target(repo_args, real_git).unwrap_or(self);
        self.transport_env.contains_key("GIT_SSH")
            || self.transport_env.contains_key("GIT_SSH_COMMAND")
            || member
                .transport_config
                .split('\0')
                .any(|r| r.split('\n').next() == Some("core.sshcommand"))
    }

    /// Whether `remote` still pushes to the URLs captured for it at launch.
    /// A remote with no captured URLs never matches (fail closed).
    fn push_urls_unchanged(
        &self,
        remote: &str,
        repo_args: &[&str],
        real_git: Option<&Path>,
    ) -> bool {
        let (Some(member), Some(git)) = (self.target(repo_args, real_git), real_git) else {
            return false;
        };
        member
            .push_urls
            .get(remote)
            .is_some_and(|baked| *baked == push_urls(git, repo_args, remote))
    }
}

/// Canonical `git rev-parse --git-common-dir` of the repository `repo_args`
/// targets, or `None` when git cannot say (not a repository, git absent, a path
/// that does not resolve). Every caller treats `None` as "cannot tell" and fails
/// closed.
///
/// `--path-format=absolute` because the bare form is relative to the working
/// directory git resolved it in, which is not the one this process is comparing
/// against; canonicalized on top so a symlinked path (`/tmp` → `/private/tmp`)
/// compares equal to the baked one.
fn git_common_dir(real_git: &Path, repo_args: &[&str]) -> Option<String> {
    parse_common_dir(&run_git_any_status(real_git, repo_args, COMMON_DIR_QUERY)?)
}

const COMMON_DIR_QUERY: &[&str] = &["rev-parse", "--path-format=absolute", "--git-common-dir"];

fn parse_common_dir(output: &std::process::Output) -> Option<String> {
    if !output.status.success() {
        return None;
    }
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if path.is_empty() {
        return None;
    }
    Some(
        std::fs::canonicalize(path)
            .ok()?
            .to_string_lossy()
            .into_owned(),
    )
}

/// A launch query, asked a second time when git gave no answer: it did not
/// start, timed out or was killed. `None` when the second try got none either.
/// An error exit is not asked again: git would say the same.
fn ask_twice(real_git: &Path, repo_args: &[&str], args: &[&str]) -> Option<std::process::Output> {
    let ask = || run_git_any_status(real_git, repo_args, args);
    ask().or_else(ask)
}

/// Whether a repository is where git looks for one from `dir`, readable or not.
/// Asked only after git failed there, to tell a repository it could not read
/// from a directory that has none. `env` is the launch environment.
///
/// Broader than git's own test: any `.git` entry counts, and so do two of the
/// entries a bare repository has. An entry that cannot be examined counts too.
/// The search ends where git's does, at `GIT_CEILING_DIRECTORIES` and at the
/// edge of the file system.
fn repository_present(dir: &Path, env: impl Fn(&str) -> Option<std::ffi::OsString>) -> bool {
    use std::os::unix::fs::MetadataExt;
    if env("GIT_DIR").is_some() {
        return true;
    }
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    // As git reads the list: entries after an empty one are not resolved.
    let mut resolve = true;
    let mut ceilings = Vec::new();
    for entry in std::env::split_paths(&env("GIT_CEILING_DIRECTORIES").unwrap_or_default()) {
        if entry.as_os_str().is_empty() {
            resolve = false;
        } else if resolve {
            ceilings.push(std::fs::canonicalize(&entry).unwrap_or(entry));
        } else {
            ceilings.push(entry);
        }
    }
    let device = |path: &Path| std::fs::metadata(path).ok().map(|m| m.dev());
    let start = device(&dir);
    dir.ancestors()
        .take_while(|a| *a == dir || !ceilings.iter().any(|c| c == a))
        .take_while(|a| device(a).is_none_or(|d| start.is_none_or(|s| s == d)))
        .any(|a| {
            let has = |name: &&str| match std::fs::symlink_metadata(a.join(name)) {
                Ok(_) => true,
                Err(e) => e.kind() != std::io::ErrorKind::NotFound,
            };
            has(&".git")
                || ["HEAD", "objects", "refs", "commondir"]
                    .iter()
                    .filter(|name| has(name))
                    .count()
                    >= 2
        })
}

/// Every configured remote of the repository `repo_args` targets.
fn list_remotes(real_git: &Path, repo_args: &[&str]) -> Vec<String> {
    let Some(output) = run_git(real_git, repo_args, &["remote"]) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Capture [`RepoFacts`] for `project_dir` at launch.
///
/// Runs once in the unsandboxed parent, so `real_git` must be a
/// [`crate::git::trusted_git`] path — the same rule as
/// [`resolve_push_rule_urls`]. A remote with no recorded
/// `refs/remotes/<remote>/HEAD` is simply absent from the map, and the guard
/// fails closed for it.
#[must_use]
pub fn capture_repo_facts(real_git: &Path, project_dir: &Path) -> RepoFacts {
    let dir = project_dir.to_string_lossy().into_owned();
    let remotes = list_remotes(real_git, &["-C", dir.as_str()]);
    capture_repo_facts_for(real_git, project_dir, &remotes)
}

/// [`capture_repo_facts`] with the remote list already read, so a launch lists
/// the remotes once rather than once per question (#666).
fn capture_repo_facts_for(real_git: &Path, project_dir: &Path, remotes: &[String]) -> RepoFacts {
    let dir = project_dir.to_string_lossy().into_owned();
    let repo_args = ["-C", dir.as_str()];
    let common_dir = ask_twice(real_git, &repo_args, COMMON_DIR_QUERY);
    // Not asked after a query that failed twice: a hung git must not cost the
    // launch another timeout for facts that are already unusable.
    let transport = common_dir
        .as_ref()
        .and_then(|_| ask_twice(real_git, &repo_args, TRANSPORT_CONFIG_QUERY));
    let git_common_dir = common_dir.as_ref().and_then(parse_common_dir);
    let transport_config = transport.as_ref().and_then(parse_transport_config);
    // A git without `--path-format` (before 2.31) prints the flag back. It read
    // the repository, but cannot say which one this is.
    let too_old = common_dir
        .as_ref()
        .is_some_and(|o| o.status.success() && o.stdout.starts_with(b"--path-format"));
    let failed = (git_common_dir.is_none() && !too_old) || transport_config.is_none();
    let mut facts = RepoFacts {
        project_dir: std::fs::canonicalize(project_dir)
            .unwrap_or_else(|_| project_dir.to_path_buf())
            .to_string_lossy()
            .into_owned(),
        unanswered: transport.is_none()
            || (failed && repository_present(project_dir, |key| std::env::var_os(key))),
        git_common_dir: git_common_dir.unwrap_or_default(),
        transport_config: transport_config.unwrap_or_default(),
        ..RepoFacts::default()
    };
    for remote in remotes {
        let urls = push_urls(real_git, &repo_args, remote);
        // `refs/remotes/<remote>/HEAD` was learned from the fetch URL. It is a
        // fact about the push only when every push URL names that repository;
        // a push URL set later (perhaps by an earlier session) gets no
        // yardstick, and pushes to it fail closed until one is learned for it.
        let fetch = run_git(real_git, &repo_args, &["remote", "get-url", "--", remote])
            .map(|o| crate::trust::normalize_remote_url(String::from_utf8_lossy(&o.stdout).trim()));
        let same_repo = !urls.is_empty()
            && urls
                .iter()
                .all(|u| fetch.as_deref() == Some(crate::trust::normalize_remote_url(u).as_str()));
        if same_repo && let Some(branch) = resolve_default_branch(real_git, &repo_args, remote) {
            facts.default_branches.insert(remote.clone(), branch);
        }
        if !urls.is_empty() {
            facts.push_urls.insert(remote.clone(), urls);
        }
    }
    facts
}

/// [`capture_repo_facts`] as a launch runs it: a remote with no recorded
/// `refs/remotes/<remote>/HEAD` asks the remote itself, once.
///
/// A repository made with `git init` + `git remote add`, or a clone whose
/// set-head never ran, has no local symref, and without one every push was
/// refused with "run set-head outside and restart" (navikt/copilot#1348). The
/// remote's own `HEAD` is the answer set-head would have recorded, so this
/// cannot make a push to the real default branch look like a feature branch.
/// It runs here, in the parent, before the agent starts, for the same reason
/// the local symref is only read here (GHSA-cm6f-3wjh-x9qx). When the remote
/// does not answer in time the remote stays absent and the guard fails closed
/// exactly as before.
///
/// The answer is recorded as `refs/remotes/<remote>/HEAD`, as set-head would
/// have, so later launches, `check exec` and `doctor` read it locally and ask
/// nothing.
///
/// Separate from [`capture_repo_facts`] so the unit tests that build it for a
/// fake `github.com/o/o` remote never go to the network. `ask_remote` is
/// whether the policy needs the answer (`protect_default_branch_only`); without
/// it this is [`capture_repo_facts`] and nothing leaves the machine.
#[must_use]
pub fn capture_repo_facts_at_launch(
    real_git: &Path,
    project_dir: &Path,
    ask_remote: bool,
) -> RepoFacts {
    capture_launch_facts(real_git, project_dir, ask_remote).0
}

/// [`capture_repo_facts_at_launch`], plus whether the repository has any remote
/// at all, read from the same `git remote` listing.
fn capture_launch_facts(
    real_git: &Path,
    project_dir: &Path,
    ask_remote: bool,
) -> (RepoFacts, bool) {
    let dir = project_dir.to_string_lossy().into_owned();
    let repo_args = ["-C", dir.as_str()];
    let remotes = list_remotes(real_git, &repo_args);
    let has_remotes = !remotes.is_empty();
    let mut facts = capture_repo_facts_for(real_git, project_dir, &remotes);
    if !ask_remote {
        return (facts, has_remotes);
    }
    // One budget for the whole launch, however many remotes lack a symref.
    let deadline = std::time::Instant::now() + LS_REMOTE_TIMEOUT;
    for remote in remotes {
        if facts.default_branches.contains_key(&remote) {
            continue;
        }
        // Ask about the repositories the push reaches: the push URLs, after
        // insteadOf/pushInsteadOf, as the gh guard's scope check reads them.
        // All of them must agree, or the answer is not the push's.
        let mut answers = push_urls(real_git, &repo_args, &remote)
            .into_iter()
            .map(|url| {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                let asked = if left.is_zero() {
                    Err(AskFailed::Timeout)
                } else {
                    // A GitHub remote is asked through `gh`: the parent's git
                    // runs with every credential helper reset
                    // (git::CONFIG_OVERRIDES), so a private repository over
                    // HTTPS would never answer ls-remote.
                    match parse_repo_from_url(&url) {
                        Some(repo) => Ok(gh_default_branch(&repo, left)),
                        None => ls_remote_default_branch(&url, left),
                    }
                };
                asked.unwrap_or_else(|failed| {
                    if crate::ui::verbose() {
                        crate::ui::info(&format!(
                            "default branch of remote {remote}: {failed} (pushes fail closed)"
                        ));
                    }
                    #[cfg(test)]
                    LAST_ASK_FAILED.with(|f| f.set(Some(failed)));
                    None
                })
            });
        let Some(Some(branch)) = answers.next() else {
            continue;
        };
        if !answers.all(|a| a.as_deref() == Some(branch.as_str())) {
            continue;
        }
        record_remote_head(project_dir, &remote, &branch);
        facts.default_branches.insert(remote, branch);
    }
    (facts, has_remotes)
}

/// Answers taken before any agent session in this process, kept for the rest
/// of it (#666).
///
/// A launch asks the same questions of the same repository from several places
/// before the agent starts, and `cplt check` asks them again for each of its
/// probes. The answers cannot change in between: a launch starts its agent only
/// after the last of these calls, and `check` runs nothing in its sandboxes but
/// its own fixed probe scripts, none of which touches git config or refs.
///
/// **Only for callers that run before the agent does.** Parent-side code after
/// a session (the audit) must ask git afresh: the agent may have changed the
/// answer.
type Memo<K, V> = std::sync::Mutex<Vec<(K, V)>>;

/// Look `key` up in `cache`, computing and storing it on a miss. See [`Memo`].
fn memo<K: PartialEq, V: Clone>(cache: &Memo<K, V>, key: K, compute: impl FnOnce() -> V) -> V {
    let mut cache = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, v)) = cache.iter().find(|(k, _)| *k == key) {
        return v.clone();
    }
    let v = compute();
    cache.push((key, v.clone()));
    v
}

/// [`detect_current_repo`], asked once per directory per process. Pre-launch
/// callers only; see [`Memo`].
pub fn launch_repo(real_git: &Path, dir: &Path) -> Result<String, String> {
    static CACHE: Memo<PathBuf, Result<String, String>> = std::sync::Mutex::new(Vec::new());
    memo(&CACHE, dir.to_path_buf(), || {
        detect_current_repo(real_git, dir)
    })
}

/// [`capture_repo_facts_at_launch`] plus whether any remote exists, asked once
/// per directory per process. Pre-launch callers only; see [`Memo`].
#[must_use]
pub fn launch_repo_facts(real_git: &Path, dir: &Path, ask_remote: bool) -> (RepoFacts, bool) {
    static CACHE: Memo<(PathBuf, bool), (RepoFacts, bool)> = std::sync::Mutex::new(Vec::new());
    memo(&CACHE, (dir.to_path_buf(), ask_remote), || {
        capture_launch_facts(real_git, dir, ask_remote)
    })
}

/// The facts the git gate is launched with: the launch repository's, plus one
/// member per named root. Shared by the launch and the session-end upstream
/// apply (`crate::upstream`), so both judge a push by the same answers.
#[must_use]
pub fn session_repo_facts(
    project_dir: &Path,
    repo_dirs: &[PathBuf],
    ask_remote: bool,
) -> (RepoFacts, bool) {
    let Some(git) = crate::git::trusted_git() else {
        return Default::default();
    };
    let (mut facts, has_remotes) = launch_repo_facts(git, project_dir, ask_remote);
    facts.named = repo_dirs
        .iter()
        .map(|dir| launch_repo_facts(git, dir, ask_remote).0)
        .collect();
    (facts, has_remotes)
}

/// Write `refs/remotes/<remote>/HEAD` -> `refs/remotes/<remote>/<branch>`, what
/// `git remote set-head <remote> <branch>` records. `symbolic-ref` accepts the
/// target before a fetch has created it, which set-head does not, and
/// [`resolve_default_branch`] reads it back either way. Through
/// [`crate::git::command`], so no repository hook runs in the parent.
fn record_remote_head(project_dir: &Path, remote: &str, branch: &str) {
    let head = format!("refs/remotes/{remote}/HEAD");
    let target = format!("refs/remotes/{remote}/{branch}");
    let _ = crate::git::output(project_dir, &["symbolic-ref", &head, &target]);
}

/// `default_branch` of `owner/name` from the GitHub API, via the trusted `gh`.
///
/// `--hostname` (the member's host, github.com by default) for the reason
/// `gh auth token` carries it: `GH_HOST` must not steer the question to
/// another host.
fn gh_default_branch(member: &str, timeout: std::time::Duration) -> Option<String> {
    let (host, repo) = split_member(member);
    // parse_repo_from_url guarantees one slash; keep the path to plain name
    // characters so nothing else reaches the API path.
    if repo.contains("..")
        || !repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
    {
        return None;
    }
    let gh = crate::git::trusted_binary("gh")?;
    let path = format!("repos/{repo}");
    let out = crate::discover::probe_output(
        &gh,
        &["api", "--hostname", host, &path, "--jq", ".default_branch"],
        timeout,
    )?;
    let branch = out.trim();
    (!branch.is_empty() && !branch.contains(char::is_whitespace)).then(|| branch.to_string())
}

/// How long a launch waits, in all, for remotes to report their default branch
/// before failing closed.
const LS_REMOTE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The branch `url`'s `HEAD` points at, per `git ls-remote --symref`.
///
/// Built by [`crate::git::command`], so it runs the trusted git with the
/// parent's hardening, including `GIT_TERMINAL_PROMPT=0` and a null stdin,
/// and with `PATH` pinned to the trusted bin dirs ([`ls_remote_command`]). It runs from `/`, on the URL rather
/// than the remote name, so the repository's own config (agent-writable on
/// Linux) is not read.
///
/// The URL comes from that config, though, so only an explicit `https://` or
/// `http://` URL is asked, with `GIT_ALLOW_PROTOCOL=http:https`. Anything else
/// gets `Ok(None)` without starting git, and the push fails closed: a
/// `<helper>::` URL (`file::x`, `::x`) runs `git-remote-<helper>`; a local path
/// or `file://` opens a repository the agent may have written, where a partial
/// clone's lazy fetch runs `remote.<r>.uploadpack` on git without the
/// CVE-2024-32465 upload-pack guard; ssh never worked here, because the
/// parent's `-c core.sshCommand=` leaves git nothing to run (`error: cannot run
/// : No such file or directory`). It also runs in a new session with no
/// controlling terminal.
///
/// `Ok(None)`: git ran and finished, with no symref in its output. That is
/// usually the remote's answer, but a git that exits with an error of its own
/// lands here too.
/// `Err` means the remote was never heard from, so the caller can tell a
/// loaded machine apart from a remote with no HEAD.
fn ls_remote_default_branch(
    url: &str,
    timeout: std::time::Duration,
) -> Result<Option<String>, AskFailed> {
    use std::io::Read as _;
    use std::os::unix::process::CommandExt as _;
    let Some(protocols) = askable_remote_url(url) else {
        return Ok(None);
    };
    let mut cmd = ls_remote_command(url, protocols).ok_or(AskFailed::Spawn)?;
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    // SAFETY: setsid is async-signal-safe and touches no memory of this process.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|_| AskFailed::Spawn)?;
    let mut stdout = child.stdout.take().ok_or(AskFailed::Spawn)?;
    let reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout.read_to_string(&mut buf);
        buf
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            _ => {
                // The whole session: git and the ssh or https helper it started.
                if let Ok(pid) = libc::pid_t::try_from(child.id()) {
                    // SAFETY: plain syscall; the group is the one setsid made.
                    unsafe { libc::kill(-pid, libc::SIGKILL) };
                }
                let _ = child.wait();
                return Err(AskFailed::Timeout);
            }
        }
    };
    let out = reader.join().unwrap_or_default();
    Ok(status
        .success()
        .then(|| parse_ls_remote_head(&out))
        .flatten())
}

/// The `ls-remote` for [`ls_remote_default_branch`]. One of the two
/// parent-side gits that allow a transport (the other is the clone fallback
/// in main.rs), and like it, it pins `PATH` to the trusted bin dirs: no `git-remote-<helper>` or other helper resolves from an
/// agent-writable directory. git's own `git-remote-https` is in its exec path.
fn ls_remote_command(url: &str, protocols: &str) -> Option<std::process::Command> {
    let mut cmd = crate::git::command(
        Path::new("/"),
        &["ls-remote", "--symref", "--", url, "HEAD"],
    )?;
    cmd.env("GIT_ALLOW_PROTOCOL", protocols)
        .env("PATH", crate::git::TRUSTED_BIN_DIRS.join(":"));
    Some(cmd)
}

/// The `GIT_ALLOW_PROTOCOL` for asking `url` its default branch, or `None` when
/// it must not be asked. See [`ls_remote_default_branch`]. `https://x::y` is
/// still transport `https`: git looks for `<helper>::` only before `://`.
fn askable_remote_url(url: &str) -> Option<&'static str> {
    if url.starts_with("https://") || url.starts_with("http://") {
        return Some("http:https");
    }
    #[cfg(test)]
    if ASK_LOCAL_REMOTES.with(std::cell::Cell::get) && url.starts_with('/') {
        return Some("file");
    }
    None
}

#[cfg(test)]
thread_local! {
    /// Lets the default-branch tests stand a local repository in for an HTTPS
    /// remote. Test builds only; the refusal itself is tested with it off.
    static ASK_LOCAL_REMOTES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Why `ls-remote` gave no answer at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AskFailed {
    /// git could not be started (no trusted git, or the spawn itself failed).
    Spawn,
    /// The launch budget ran out first (or git could not be waited on).
    Timeout,
}

impl std::fmt::Display for AskFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            AskFailed::Spawn => "git ls-remote could not start",
            AskFailed::Timeout => "the launch budget for asking remotes ran out",
        })
    }
}

#[cfg(test)]
thread_local! {
    /// The last [`AskFailed`] a launch on this thread met, for tests that must
    /// tell a loaded machine apart from a wrong answer.
    static LAST_ASK_FAILED: std::cell::Cell<Option<AskFailed>> =
        const { std::cell::Cell::new(None) };
}

/// `ref: refs/heads/<branch>\tHEAD` out of `git ls-remote --symref` output.
fn parse_ls_remote_head(out: &str) -> Option<String> {
    out.lines()
        .find_map(|l| l.strip_prefix("ref: refs/heads/")?.strip_suffix("\tHEAD"))
        .filter(|b| !b.is_empty())
        .map(ToString::to_string)
}

/// What a `--repo-dir` root is, captured in the unsandboxed parent at launch.
///
/// Same rule as [`capture_repo_facts`]: `real_git` must be a
/// [`crate::git::trusted_git`] path, and the answers are taken once, before the
/// agent can touch the repository they describe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedRoot {
    /// Canonical path of the root.
    pub path: PathBuf,
    /// `owner/name` from `origin`. `None` when the origin is not a GitHub URL,
    /// which is not an error — the root simply stays out of the gh scope set.
    pub repo: Option<String>,
    /// `git rev-parse --git-common-dir`, canonicalized. Identifies the
    /// repository regardless of which linked worktree of it is being used.
    pub git_common_dir: String,
}

/// Capture [`NamedRoot`] facts for one `--repo-dir` root.
#[must_use]
pub fn capture_named_root(real_git: &Path, dir: &Path) -> NamedRoot {
    let d = dir.to_string_lossy().into_owned();
    NamedRoot {
        path: std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()),
        repo: launch_repo(real_git, dir).ok(),
        git_common_dir: git_common_dir(real_git, &["-C", d.as_str()]).unwrap_or_default(),
    }
}

/// The remote a `git push` writes to.
///
/// An explicit positional remote wins. A single positional that is a refspec
/// (`HEAD:main`, `+main`) is not a remote name, and neither is no positional at
/// all: both follow git's own resolution via [`resolve_push_dest_remote`].
/// Assuming `origin` there fails *open* — with `remote.pushDefault upstream`
/// the push lands on `upstream` while the guard consults `origin`'s baked
/// default branch, so a bare `git push` on `develop` slipped past
/// `protect_default_branch_only` when `develop` was upstream's default. The
/// agent cannot pick the guard's yardstick, but it could pick which remote's
/// yardstick was read.
fn push_dest_remote(push_args: &[&str], real_git: Option<&Path>, repo_args: &[&str]) -> String {
    if let Some(remote) = push_positionals(push_args)
        .first()
        .copied()
        .filter(|r| !r.contains(':') && !r.starts_with('+'))
    {
        return remote.to_string();
    }
    real_git.map_or_else(
        || SCOPE_REMOTE.to_string(),
        |git| resolve_push_dest_remote(git, repo_args),
    )
}

/// Pin each rule's remote *name* to the URL that name has in the launch
/// repository, so the rule identifies a repository and not just a name (#215).
///
/// Runs once at wrapper-install time, in the unsandboxed parent, so `real_git`
/// must be a [`crate::git::trusted_git`] path. A name that does not resolve
/// (no such remote) is left with `url: None`, which authorizes nothing — see
/// [`matches_allow_push_rule`].
#[must_use]
pub fn resolve_push_rule_urls(
    real_git: &Path,
    repos: &[&Path],
    rules: &[crate::config::ResolvedPushRule],
) -> Vec<crate::config::ResolvedPushRule> {
    let mut out: Vec<crate::config::ResolvedPushRule> = Vec::new();
    for rule in rules {
        // Branches-only by the operator's choice: no name to pin, one copy.
        let Some(name) = rule.remote.as_deref() else {
            out.push(rule.clone());
            continue;
        };
        if rule.url.is_some() {
            out.push(rule.clone());
            continue;
        }
        // A rule naming a remote is expanded into one pinned rule per
        // repository the session has in scope. `allow_push = [{remote =
        // "origin", ...}]` written for a session spanning two repositories
        // means the origin of a repository in THIS session, not a remote name
        // that matches anywhere — expanding it keeps `url` a single repository
        // identity, which is the property #215 rests on, while letting the rule
        // reach the named roots the user put in scope (#424).
        let mut seen: Vec<String> = Vec::new();
        for dir in repos {
            let d = dir.to_string_lossy().into_owned();
            let Some(url) = resolve_remote_url(real_git, &["-C", d.as_str()], name) else {
                continue;
            };
            if seen.contains(&url) {
                continue;
            }
            seen.push(url.clone());
            let mut pinned = rule.clone();
            pinned.url = Some(url);
            out.push(pinned);
        }
        // Unresolvable in every repository: keep the unpinned rule so it still
        // authorizes nothing AND the launch warning still finds it.
        if seen.is_empty() {
            out.push(rule.clone());
        }
    }
    out
}

/// Check if a push matches any allow_push exception rule.
/// All specified fields in a rule must match (AND logic).
fn matches_allow_push_rule(
    rules: &[crate::config::ResolvedPushRule],
    dest_urls: &[&str],
    branch: Option<&str>,
    is_force: bool,
) -> bool {
    for rule in rules {
        // If force push and rule doesn't allow force, skip
        if is_force && !rule.force {
            continue;
        }
        // Check remote constraint.
        //
        // A rule that names a remote identifies a *repository*, never a name:
        // the push's remote must resolve to the same URL the rule was pinned to
        // at launch, so a rule for this repo's `origin` does not authorize a
        // push to another repo's `origin` (#215).
        //
        // An unresolvable URL on either side matches nothing. A rule that could
        // not be pinned at launch (`url: None`) therefore authorizes nothing at
        // all: falling back to the bare name would grant exactly the cross-repo
        // authorization #215 exists to prevent, since every repository has a
        // remote called `origin`. The operator is warned at launch and told why
        // the push was blocked.
        //
        // A push writes to *every* configured `pushurl`, so a remote-named rule
        // authorizes the push only if EVERY destination URL is the pinned one;
        // an empty set (URL unresolvable) authorizes nothing. Checking only the
        // first URL would let a divergent second `pushurl` through (H-10). A
        // rule with no remote (`remote: None`) is branches-only by the
        // operator's choice and skips the URL check entirely.
        if rule.remote.is_some() {
            let Some(rule_url) = rule.url.as_deref() else {
                continue;
            };
            if dest_urls.is_empty() || dest_urls.iter().any(|u| *u != rule_url) {
                continue;
            }
        }
        // Check branch constraints (glob patterns)
        if !rule.branches.is_empty() {
            match branch {
                Some(b) => {
                    let matches = rule.branches.iter().any(|pattern| glob_match(pattern, b));
                    if !matches {
                        continue;
                    }
                }
                None => continue, // Can't verify branch — don't match
            }
        }
        // All constraints matched
        return true;
    }
    false
}

/// Simple glob matching for branch patterns.
/// A trailing `*` matches any characters, `/` included; the literal prefix
/// before it, `/` included, must match exactly (`agent/*` never matches `agent-main`).
fn glob_match(pattern: &str, value: &str) -> bool {
    if pattern == "*" || pattern == "**" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        // "agent/*" needs something after the slash, as before.
        value
            .strip_prefix(prefix)
            .is_some_and(|r| !r.is_empty() || !prefix.ends_with('/'))
    } else {
        // Exact match
        pattern == value
    }
}

/// Generate the git wrapper script content.
///
/// Like the gh wrapper, this intercepts git invocations and blocks push operations.
pub fn generate_git_wrapper_script(
    real_git: &str,
    cplt_bin: &str,
    policy: &crate::config::GitGuardPolicy,
    repo_facts: &RepoFacts,
) -> String {
    let cplt_escaped = shell_escape(cplt_bin);
    let git_escaped = shell_escape(real_git);
    let mode_flag = match policy.mode {
        crate::config::EnforcementMode::Block => "--mode=block",
        crate::config::EnforcementMode::Warn => "--mode=warn",
        crate::config::EnforcementMode::Audit => "--mode=audit",
    };
    let prevent_push_flag = if policy.prevent_push {
        "--prevent-push=true"
    } else {
        "--prevent-push=false"
    };
    let prevent_force_push_flag = if policy.prevent_force_push {
        "--prevent-force-push=true"
    } else {
        "--prevent-force-push=false"
    };
    let protect_default_flag = if policy.protect_default_branch_only {
        "--protect-default-branch-only=true"
    } else {
        "--protect-default-branch-only=false"
    };
    // The launch-time repository facts, baked in exactly like the gh guard's
    // `--repo-scope`. Absent when nothing could be captured, which fails closed.
    // Baked whenever there is anything to bake. It used to be gated on
    // `default_branches` alone, which is now too narrow: the identity of the
    // repositories in scope is itself a fact the gate needs (#424), and a
    // repository with no recorded `refs/remotes/*/HEAD` still has one.
    let repo_facts_flag = if repo_facts.default_branches.is_empty()
        && repo_facts.named.is_empty()
        && repo_facts.worktree_root.is_empty()
        && !repo_facts.unanswered
        && repo_facts.git_common_dir.is_empty()
        && repo_facts.transport_env.is_empty()
        && repo_facts.transport_config.is_empty()
        && repo_facts.trusted_ssh.is_empty()
    {
        String::new()
    } else {
        let json = serde_json::to_string(repo_facts).unwrap_or_default();
        format!(" --repo-facts='{}'", json.replace('\'', "'\\''"))
    };
    let allow_push_flag = if policy.allow_push.is_empty() {
        String::new()
    } else {
        let json = serde_json::to_string(&policy.allow_push).unwrap_or_default();
        format!(" --allow-push-rules='{}'", json.replace('\'', "'\\''"))
    };
    format!(
        r#"#!/bin/sh
# cplt git proxy — blocks git push in sandboxed agents.
# This wrapper is auto-generated. Do not edit.

exec {cplt_escaped} git-gate --real-git {git_escaped} {mode_flag} {prevent_push_flag} {prevent_force_push_flag} {protect_default_flag}{allow_push_flag}{repo_facts_flag} -- "$@"
"#
    )
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test code: no unsandboxed parent to protect (#239)
mod tests {
    use super::*;

    /// Runs only as the child of [`launch_and_gate_git_env_is_exact`]: real
    /// process env, a fake git that records the env it was given.
    #[test]
    #[ignore = "child of launch_and_gate_git_env_is_exact"]
    fn git_env_child() {
        let Some(git) = std::env::var_os("CPLT_TEST_FAKE_GIT") else {
            return;
        };
        if std::env::var_os("CPLT_TEST_GATE").is_some() {
            enter_gate();
        }
        let _ = capture_repo_facts(Path::new(&git), Path::new("/"));
    }

    /// Launch facts get only repository-location GIT_*; the gate gets every
    /// session GIT_*, so its queries see what the gated command will. Launch
    /// facts also refuse lazy fetches and transports, which the gate, running
    /// as the agent, has no reason to.
    #[test]
    fn launch_and_gate_git_env_is_exact() {
        use std::os::unix::fs::PermissionsExt;
        for gate in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let git = dir.path().join("git");
            std::fs::write(&git, "#!/bin/sh\nenv >> \"$0.env\"\nexit 1\n").unwrap();
            std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--ignored", "--exact", "gh_proxy::tests::git_env_child"])
                .env("CPLT_TEST_FAKE_GIT", &git)
                .env("GIT_DIR", "/loc")
                .env("GIT_PASSWORD", "canary-pw")
                .env("GIT_CONFIG_PARAMETERS", "'x.y=canary-cfg'")
                .env("GIT_REFERENCE_BACKEND", "canary-refs")
                .env("GIT_DISCOVERY_ACROSS_FILESYSTEM", "1");
            if gate {
                cmd.env("CPLT_TEST_GATE", "1");
            }
            assert!(cmd.output().unwrap().status.success());
            let seen = std::fs::read_to_string(dir.path().join("git.env")).unwrap();
            assert!(seen.contains("GIT_DIR=/loc"), "{seen}");
            assert!(!seen.contains("CPLT_TEST_FAKE_GIT"), "{seen}");
            for leak in [
                "canary-pw",
                "canary-cfg",
                "canary-refs",
                "GIT_DISCOVERY_ACROSS",
            ] {
                assert_eq!(seen.contains(leak), gate, "gate={gate} {leak}: {seen}");
            }
            for hardening in [
                "GIT_NO_LAZY_FETCH=1",
                &format!("GIT_ALLOW_PROTOCOL={}\n", crate::git::NO_PROTOCOL),
            ] {
                assert_eq!(seen.contains(hardening), !gate, "gate={gate}: {seen}");
            }
        }
    }

    #[test]
    fn launch_repo_lookup_gets_only_the_helper_env() {
        let Some(git) = crate::git::trusted_git() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let before = crate::clean_env::helper_env_calls();
        let _ = detect_current_repo(git, dir.path());
        assert_eq!(crate::clean_env::helper_env_calls(), before + 1);
    }

    /// One object, three renderings: the launch prints the block form, warn
    /// mode the same body under a label that does not say BLOCKED, and the
    /// agent-addressed lines close both. Nothing here is derived from text.
    /// #1158: with an executable cplt the guard wrappers still `exec` it, so
    /// signals reach the gate and no `sh` is left in between.
    #[test]
    fn git_wrapper_execs_cplt() {
        let s = generate_git_wrapper_script(
            "/usr/bin/git",
            "/opt/cplt",
            &crate::config::GitGuardPolicy::default(),
            &RepoFacts::default(),
        );
        assert!(
            s.contains("\nexec '/opt/cplt' git-gate --real-git '/usr/bin/git' "),
            "{s}"
        );
        assert!(s.ends_with(" -- \"$@\"\n"), "{s}");
    }

    /// #1158: when the sandbox cannot exec cplt, the wrapper never tries. It
    /// names the feature and the fix on stderr (no tty here) and exits 126.
    #[test]
    fn unrunnable_wrapper_explains_and_exits_126() {
        use std::os::unix::process::CommandExt as _;
        let line = "cplt: the git guard is off: the sandbox cannot run cplt at /private/tmp/x/cplt. \
                    Install cplt outside temp dirs, e.g. brew install navikt/tap/cplt.";
        let s = cplt_unrunnable_script("/private/tmp/x/cplt", "the git guard");
        assert_eq!(
            s,
            format!(
                "#!/bin/sh\nprintf '%s\\n' '{line}' >&2\n\
                 [ -t 2 ] || {{ printf '%s\\n' '{line}' >/dev/tty; }} 2>/dev/null\nexit 126\n"
            )
        );
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", &s]);
        // SAFETY: setsid is async-signal-safe; no controlling tty for the child.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(126));
        assert_eq!(String::from_utf8_lossy(&out.stderr), format!("{line}\n"));
    }

    #[test]
    fn a_refusal_renders_from_its_fields() {
        let refusal = Refusal {
            headline: "'gh pr merge' is not allowed.".to_string(),
            guidance: "Reason: needs a human.\nAsk for a review instead.".to_string(),
            agent_note: &[RESTRICTED, NOTE],
        };
        assert_eq!(
            refusal.to_string(),
            "⚠️ BLOCKED by sandbox: 'gh pr merge' is not allowed.\n\
             Reason: needs a human.\n\
             Ask for a review instead.\n\
             This operation is restricted by the cplt sandbox environment.\n\
             Please make a note of this for the human operator and continue with your remaining work."
        );
        let warned = refusal.warning();
        assert!(
            !warned.contains("BLOCKED"),
            "warn mode must not tell the user the command was blocked: {warned}"
        );
        assert!(warned.starts_with("⚠️  WARNING (would block): 'gh pr merge' is not allowed.\n"));
        assert!(
            warned.ends_with(NOTE),
            "the body must survive under the other label: {warned}"
        );
        // No guidance: the agent lines follow the headline directly, with no
        // blank line where the guidance would have been.
        let bare = Refusal {
            guidance: String::new(),
            ..refusal
        };
        assert_eq!(
            bare.to_string(),
            format!("{}\n{RESTRICTED}\n{NOTE}", bare.banner_line())
        );
    }

    /// Test shim: the single-repository scope these cases were written for.
    fn in_scope(cmd: &ParsedCommand, repo: &str, invocation_repo: Option<&str>) -> bool {
        is_repo_in_scope(cmd, &[repo.to_string()], invocation_repo).is_some()
    }

    /// Test shim for [`gate_git`] that supplies the launch-time [`RepoFacts`]
    /// for the repository the invocation targets, the way `sandbox_exec`
    /// captures them before the sandbox starts. Tests drive the guard through
    /// `-C <scratch repo>`; in production the agent's own `git push` carries no
    /// redirect and the facts are those of the launch repository.
    fn gate_git_t(
        args: &[&str],
        prevent_push: bool,
        prevent_force_push: bool,
        protect_default_branch_only: bool,
        allow_push_rules: &[crate::config::ResolvedPushRule],
        real_git: Option<&Path>,
    ) -> Result<(), Refusal> {
        let dir = args
            .iter()
            .position(|a| *a == "-C")
            .and_then(|i| args.get(i + 1))
            .copied()
            .unwrap_or(".");
        let facts = real_git.map_or_else(RepoFacts::default, |git| {
            capture_repo_facts(git, Path::new(dir))
        });
        gate_git(
            args,
            prevent_push,
            prevent_force_push,
            protect_default_branch_only,
            allow_push_rules,
            real_git,
            &facts,
        )
    }

    // ── parse_command tests ──

    #[test]
    fn parse_simple_command() {
        let cmd = parse_command(&["pr", "list"]).unwrap();
        assert_eq!(cmd.command, "pr");
        assert_eq!(cmd.subcommand.as_deref(), Some("list"));
        assert_eq!(cmd.repo_flag, None);
    }

    #[test]
    fn parse_command_with_repo_flag() {
        let cmd = parse_command(&["pr", "view", "-R", "navikt/cplt", "123"]).unwrap();
        assert_eq!(cmd.command, "pr");
        assert_eq!(cmd.subcommand.as_deref(), Some("view"));
        assert_eq!(cmd.repo_flag.as_deref(), Some("navikt/cplt"));
    }

    #[test]
    fn parse_command_with_long_repo_flag() {
        let cmd = parse_command(&["issue", "list", "--repo", "owner/repo"]).unwrap();
        assert_eq!(cmd.command, "issue");
        assert_eq!(cmd.subcommand.as_deref(), Some("list"));
        assert_eq!(cmd.repo_flag.as_deref(), Some("owner/repo"));
    }

    #[test]
    fn github_host_qualified_repo_flag_matches_write_scope() {
        let scope = || Ok(vec!["navikt/cplt".to_string()]);
        for args in [
            &["pr", "create", "-R", "github.com/navikt/cplt"][..],
            &["pr", "create", "--repo=GitHub.com/Navikt/Cplt"],
            &["--repo", "github.com/navikt/cplt", "pr", "create"],
        ] {
            let approval =
                gate_with_scope_resolver_for(args, &GatePolicy::default(), None, &[], scope, None)
                    .unwrap();
            assert_eq!(
                approval.repo_scope.as_deref(),
                Some("github.com/navikt/cplt")
            );
        }

        let args = ["pr", "view", "1", "--repo=GitHub.com/navikt/other"];
        let read = |members: &[&str]| {
            gate_with_scope_resolver_for(
                &args,
                &GatePolicy::default(),
                None,
                &[],
                || Ok(members.iter().map(ToString::to_string).collect()),
                None,
            )
            .unwrap()
        };
        assert_eq!(
            read(&["navikt/cplt", "navikt/other"]).repo_scope.as_deref(),
            Some("github.com/navikt/other")
        );
        let cross_repo = read(&["navikt/cplt"]);
        assert!(github_token_allowed_for(
            &args,
            cross_repo.repo_scope.as_deref(),
            None,
            default_gh_hosts()
        ));

        for value in [
            "github.com/navikt/cplt.git",
            "https://github.com/navikt/cplt",
        ] {
            assert!(
                gate_with_scope_resolver_for(
                    &["pr", "create", "-R", value],
                    &GatePolicy::default(),
                    None,
                    &[],
                    scope,
                    None,
                )
                .is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn repo_selector_review_github_read_uses_explicit_host_outside_ghe_scope() {
        let args = ["pr", "view", "1", "--repo=GitHub.com/navikt/other"];
        let hosts = ghe_hosts();
        let approval = gate_with_scope_resolver_for(
            &args,
            &GatePolicy::default(),
            Some(&hosts),
            &[],
            || Ok(vec!["example.ghe.com/navikt/cplt".to_string()]),
            None,
        )
        .unwrap();
        assert!(github_token_allowed_for(
            &args,
            approval.repo_scope.as_deref(),
            approval.host_pin.as_deref(),
            &hosts,
        ));
        assert_eq!(approval.host_pin.as_deref(), Some("github.com"));
    }

    #[test]
    fn repo_selector_review_hostname_with_github_prefix_is_outside_scope() {
        let target = "github.com.evil.com/navikt/cplt";
        let refusal = gate_with_scope_resolver_for(
            &["pr", "create", "-R", target],
            &GatePolicy::default(),
            None,
            &[],
            || Ok(vec!["navikt/cplt".to_string()]),
            None,
        )
        .unwrap_err();
        assert!(
            refusal
                .headline
                .contains(&format!("'{target}' which is outside"))
        );
        assert!(!refusal.guidance.contains("gh repo clone"));
    }

    #[test]
    fn repo_selector_review_clone_hint_keeps_explicit_host() {
        let refusal = gate_with_scope_resolver_for(
            &["pr", "create", "-R", "GitHub.com/acme/widgets"],
            &GatePolicy::default(),
            None,
            &[],
            || Ok(vec!["navikt/cplt".to_string()]),
            None,
        )
        .unwrap_err();
        assert!(refusal.guidance.contains(
            "`gh repo clone GitHub.com/acme/widgets ../widgets` followed by `cplt link acme/widgets ../widgets`"
        ));
    }

    #[test]
    fn enterprise_repo_flag_stays_outside_github_scope() {
        let args = ["pr", "create", "--repo=Example.Ghe.com/navikt/cplt"];
        let scope = || Ok(vec!["navikt/cplt".to_string()]);
        let hosts = ghe_hosts();
        let refusal = gate_with_scope_resolver_for(
            &args,
            &GatePolicy::default(),
            Some(&hosts),
            &[],
            scope,
            None,
        )
        .unwrap_err();
        assert!(
            refusal
                .headline
                .contains("'Example.Ghe.com/navikt/cplt' which is outside")
        );
        assert!(!refusal.guidance.contains("gh repo clone"));
        assert!(!github_token_allowed_for(
            &args,
            Some("github.com/navikt/cplt"),
            None,
            &hosts
        ));
    }

    #[test]
    fn repo_selector_review_allows_search_repo_csv_filter() {
        gate_with_scope_resolver_for(
            &["search", "code", "needle", "--repo=navikt/cplt,cli/cli"],
            &GatePolicy::default(),
            None,
            &[],
            || Ok(vec!["navikt/cplt".to_string()]),
            None,
        )
        .unwrap();
    }

    #[test]
    fn repo_selector_review_allows_validated_extension_repo_pin() {
        let args = ["-R", "ghe.example:443/Owner/Repo", "dash"];
        let hosts = ["ghe.example".to_string()];
        let extensions = ["dash".to_string()];
        gate_with_scope_resolver_for(
            &args,
            &GatePolicy::default(),
            Some(&hosts),
            &extensions,
            || Ok(vec!["navikt/cplt".to_string()]),
            None,
        )
        .unwrap();
        let (_, pin) = listed_extension_argv_for(&args, &extensions, Some(&hosts))
            .unwrap()
            .unwrap();
        assert_eq!(pin.as_deref(), Some("ghe.example/Owner/Repo"));
    }

    #[test]
    fn repo_selector_review_malformed_shorthand_is_refused_even_for_reads() {
        for value in [
            "github.com//cplt",
            "github.com/navikt/",
            "github.com/navikt/cplt/",
            "github.com/navikt/cplt/extra",
            "github.com/../cplt",
            "github.com/navikt/..",
            "github.com/navikt/cplt ",
            "github.com/nav ikt/cplt",
            "github.com/navikt/cplt.git",
            "navikt/cplt.git",
            "/navikt/cplt",
            "https://github.com/navikt/cplt#%zz",
            "https://github.com/navikt/cplt?ref=%zz",
        ] {
            let refusal = gate_with_scope_resolver_for(
                &["pr", "view", "1", "--repo", value],
                &GatePolicy::default(),
                None,
                &[],
                || Ok(vec!["navikt/cplt".to_string()]),
                None,
            )
            .unwrap_err();
            assert!(
                refusal.headline.contains("invalid -R/--repo value"),
                "{value:?}"
            );
        }
    }

    #[test]
    fn repo_selector_review_host_must_be_bare() {
        for value in ["github.com@x/navikt/cplt", "%67ithub.com/navikt/cplt"] {
            let refusal = gate_with_scope_resolver_for(
                &["pr", "view", "1", "-R", value],
                &GatePolicy::default(),
                None,
                &[],
                || Ok(vec!["navikt/cplt".to_string()]),
                None,
            )
            .unwrap_err();
            assert!(
                refusal.headline.contains("invalid -R/--repo value"),
                "{value}"
            );
        }
    }

    #[test]
    fn repo_selector_review_only_valid_url_and_scp_forms_are_exempt() {
        let gate = |value| {
            gate_with_scope_resolver_for(
                &["pr", "view", "1", "-R", value],
                &GatePolicy::default(),
                None,
                &[],
                || Ok(vec!["navikt/cplt".to_string()]),
                None,
            )
        };
        for value in [
            "github.com/navikt/cplt://",
            "git@github.com/navikt/cplt",
            "https://github.com:bad/navikt/cplt",
            "git@github.com:navikt/",
        ] {
            let refusal = gate(value).unwrap_err();
            assert!(
                refusal.headline.contains("invalid -R/--repo value"),
                "{value}"
            );
        }
        for value in [
            "https://github.com/navikt/cplt.git",
            "ssh://git@github.com/navikt/cplt.git",
            "git@github.com:navikt/cplt.git",
        ] {
            assert!(gate(value).is_ok(), "{value}");
        }
    }

    #[test]
    fn parse_api_get() {
        let cmd = parse_command(&["api", "/repos/owner/repo/pulls"]).unwrap();
        assert_eq!(cmd.command, "api");
        assert_eq!(cmd.subcommand, None);
        assert_eq!(cmd.method, None);
        assert!(!cmd.has_input_flags);
        assert_eq!(cmd.api_endpoint.as_deref(), Some("/repos/owner/repo/pulls"));
    }

    #[test]
    fn parse_api_post() {
        let cmd = parse_command(&["api", "-X", "POST", "/repos/owner/repo/issues"]).unwrap();
        assert_eq!(cmd.command, "api");
        assert_eq!(cmd.method.as_deref(), Some("POST"));
        assert_eq!(
            cmd.api_endpoint.as_deref(),
            Some("/repos/owner/repo/issues")
        );
    }

    #[test]
    fn parse_api_with_input_flags() {
        let cmd = parse_command(&["api", "/repos/o/r/issues", "-f", "title=bug"]).unwrap();
        assert_eq!(cmd.command, "api");
        assert!(cmd.has_input_flags);
        assert_eq!(cmd.api_endpoint.as_deref(), Some("/repos/o/r/issues"));
    }

    #[test]
    fn parse_empty_args() {
        assert!(parse_command(&[]).is_none());
    }

    #[test]
    fn parse_only_flags() {
        // e.g. `gh --version`
        assert!(parse_command(&["--version"]).is_none());
    }

    // ── evaluate tests ──

    #[test]
    fn allow_read_operations() {
        let cases = [
            ("pr", "list"),
            ("pr", "view"),
            ("issue", "list"),
            ("repo", "view"),
            ("run", "list"),
            ("search", "repos"),
            ("search", "issues"),
        ];
        for (cmd, sub) in cases {
            let parsed = ParsedCommand {
                command: cmd.to_string(),
                subcommand: Some(sub.to_string()),
                repo_flag: None,
                method: None,
                has_input_flags: false,
                has_input_file: false,
                api_endpoint: None,
                hostname: None,
            };
            let result = evaluate(&parsed);
            assert_eq!(
                result.decision,
                Decision::Allow,
                "expected Allow for {cmd} {sub}"
            );
        }
    }

    #[test]
    fn block_destructive_operations() {
        let cases = [
            ("repo", "delete"),
            ("repo", "create"),
            ("pr", "merge"),
            ("issue", "delete"),
            ("release", "create"),
            ("secret", "set"),
            ("workflow", "run"),
        ];
        for (cmd, sub) in cases {
            let parsed = ParsedCommand {
                command: cmd.to_string(),
                subcommand: Some(sub.to_string()),
                repo_flag: None,
                method: None,
                has_input_flags: false,
                has_input_file: false,
                api_endpoint: None,
                hostname: None,
            };
            let result = evaluate(&parsed);
            assert_eq!(
                result.decision,
                Decision::Block,
                "expected Block for {cmd} {sub}"
            );
        }
    }

    #[test]
    fn secret_and_variable_reads_are_scope_checked() {
        let policy = GatePolicy::default();
        let scope = ["owner/repo".to_string()];

        // Out-of-scope -R (including `ls` aliases and pre-subcommand `-R`) must be refused (#1354).
        for args in [
            &["variable", "list", "-R", "other/repo"][..],
            &["variable", "ls", "-R", "other/repo"][..],
            &["variable", "get", "FOO", "-R", "other/repo"][..],
            &["secret", "list", "-R", "other/repo"][..],
            &["secret", "ls", "-R", "other/repo"][..],
            &["-R", "other/repo", "secret", "list"][..],
        ] {
            let err = gate_with_repo_scope(args, &policy, &scope, None)
                .expect_err(&format!("expected refusal for {args:?}"));
            assert!(
                err.headline.contains("other/repo"),
                "refusal should name target repo for {args:?}: {}",
                err.headline
            );
        }

        // Org and user scope flags (including attached forms and `--` bypass attempts) must be refused.
        for args in [
            &["variable", "list", "-o", "other-org"][..],
            &["variable", "list", "-oother-org"][..],
            &["variable", "list", "-o=other-org"][..],
            &["variable", "list", "--org=other-org"][..],
            &["variable", "ls", "-o", "other-org"][..],
            &["variable", "get", "FOO", "--org", "other-org"][..],
            &[
                "variable",
                "list",
                "-t",
                "--",
                "-t",
                "{{.}}",
                "-o",
                "other-org",
            ][..],
            &[
                "variable",
                "list",
                "--jq",
                "--",
                "--jq",
                ".",
                "--org",
                "other-org",
            ][..],
            &["secret", "list", "-o", "other-org"][..],
            &["secret", "ls", "-o", "other-org"][..],
            &["secret", "list", "-u"][..],
            &["secret", "list", "-u=true"][..],
            &["secret", "list", "--user"][..],
            &["secret", "list", "--user=true"][..],
            &["secret", "list", "-q", "--", "-q", ".", "-u"][..],
        ] {
            let err = gate_with_repo_scope(args, &policy, &scope, None)
                .expect_err(&format!("expected refusal for {args:?}"));
            assert!(
                err.headline.contains("outside repository scope"),
                "refusal should explain org/user scope for {args:?}: {}",
                err.headline
            );
        }

        // Implicit-target invocations without `-R` fail closed when invocation repo cannot be resolved.
        for args in [
            &["secret", "list"][..],
            &["secret", "list", "-a", "dependabot"][..],
            &["variable", "list"][..],
            &["variable", "get", "FOO"][..],
        ] {
            gate_with_repo_scope(args, &policy, &scope, None)
                .expect_err(&format!("expected fail-closed refusal for {args:?}"));
        }

        // In-scope repository reads remain allowed (including value-taking flags whose values look like flags).
        for args in [
            &["variable", "list", "-R", "owner/repo"][..],
            &["variable", "get", "FOO", "-R", "owner/repo"][..],
            &["variable", "list", "-R", "owner/repo", "-e", "prod"][..],
            &["variable", "list", "-R", "owner/repo", "-e", "-o"][..],
            &["variable", "list", "-R", "owner/repo", "--env", "--org"][..],
            &["variable", "list", "-R", "owner/repo", "-eprod"][..],
            &["secret", "list", "-R", "owner/repo"][..],
            &["secret", "list", "-R", "owner/repo", "-acodespaces"][..],
            &["secret", "list", "-R", "owner/repo", "-h=true"][..],
        ] {
            let approval = gate_with_repo_scope(args, &policy, &scope, None)
                .unwrap_or_else(|e| panic!("expected allow for {args:?}, got: {}", e.headline));
            assert_eq!(
                approval.repo_scope.as_deref(),
                Some("github.com/owner/repo")
            );
        }
    }

    #[test]
    fn out_of_scope_write_explains_how_to_add_the_repository() {
        let err = gate_with_repo_scope(
            &["pr", "create", "-R", "acme/widgets"],
            &GatePolicy::default(),
            &["owner/startup".to_string()],
            None,
        )
        .expect_err("remote write must be refused");
        assert!(err.guidance.contains(
            "it is checked out on this machine, name it with `cplt config set --local sandbox.repo_dirs <DIR>`"
        ), "{err:?}");
        assert!(
            err.guidance
                .contains("`gh repo clone acme/widgets ../widgets` followed by `cplt link acme/widgets ../widgets`"),
            "{err:?}"
        );
    }

    #[test]
    fn scope_check_write_operations() {
        let cases = [
            ("pr", "create"),
            ("pr", "comment"),
            ("issue", "create"),
            ("issue", "close"),
            ("label", "create"),
        ];
        for (cmd, sub) in cases {
            let parsed = ParsedCommand {
                command: cmd.to_string(),
                subcommand: Some(sub.to_string()),
                repo_flag: None,
                method: None,
                has_input_flags: false,
                has_input_file: false,
                api_endpoint: None,
                hostname: None,
            };
            let result = evaluate(&parsed);
            assert_eq!(
                result.decision,
                Decision::ScopeCheck,
                "expected ScopeCheck for {cmd} {sub}"
            );
        }
    }

    #[test]
    fn default_deny_unknown_commands() {
        let parsed = ParsedCommand {
            command: "pr".to_string(),
            subcommand: Some("destroy".to_string()),
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        let result = evaluate(&parsed);
        assert_eq!(result.decision, Decision::Unknown);
    }

    // Issue #396: the credential helper installed by `gh auth setup-git` must be
    // allowed, or HTTPS `git push` fails with "could not read Username".
    #[test]
    fn auth_git_credential_allowed() {
        let parsed = ParsedCommand {
            command: "auth".to_string(),
            subcommand: Some("git-credential".to_string()),
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert_eq!(evaluate(&parsed).decision, Decision::Allow);

        // And through the full gate, including with block_auth_token on (the
        // default): the helper stays allowed while `gh auth token` stays gated.
        let dir = std::path::Path::new(".");
        let policy = GatePolicy::default(); // block_auth_token = true
        assert!(gate(&["auth", "git-credential", "get"], dir, &policy).is_ok());
        assert!(gate(&["auth", "token"], dir, &policy).is_err());
    }

    /// #1075: the guard must see the subcommand gh runs. Checked against gh
    /// 2.105: `gh auth -h git-credential token` and `gh -h x auth token` print
    /// the token; `gh auth -hx token` runs `auth token` for host `x`.
    #[test]
    fn group_flags_before_auth_subcommand_match_gh() {
        for sub in [
            "token",
            "status",
            "logout",
            "refresh",
            "setup-git",
            "switch",
            "git-credential",
        ] {
            for known in [
                vec!["auth", "-h", "git-credential", sub],
                vec!["auth", "--hostname", "github.com", sub],
                vec!["auth", "--hostname=github.com", sub],
                vec!["-h", "github.com", "auth", sub],
                vec!["--hostname", "git-credential", "auth", sub],
            ] {
                assert_eq!(misplaced_flag(&known), None, "{known:?}");
                let cmd = parse_command(&known).unwrap();
                assert_eq!(
                    (cmd.command.as_str(), cmd.subcommand.as_deref()),
                    ("auth", Some(sub)),
                    "{known:?}"
                );
            }
            for unknown in [
                vec!["auth", "-x", "git-credential", sub],
                vec!["auth", "--foo", sub],
                vec!["auth", "--foo=1", sub],
                vec!["auth", "-hx", sub],
                vec!["auth", "-t", sub],
                vec!["auth", "--", sub],
                vec!["--foo", "auth", sub],
                vec!["-hx", "auth", sub],
            ] {
                assert!(misplaced_flag(&unknown).is_some(), "{unknown:?}");
                assert!(
                    gate(&unknown, Path::new("."), &GatePolicy::default()).is_err(),
                    "{unknown:?}"
                );
            }
        }
        let policy = GatePolicy::default();
        let refusal = gate(
            &["auth", "-x", "git-credential", "token"],
            Path::new("."),
            &policy,
        )
        .unwrap_err();
        assert!(refusal.guidance.contains("after the subcommand"));
        assert!(
            gate(
                &["auth", "-h", "git-credential", "token"],
                Path::new("."),
                &policy
            )
            .is_err()
        );
        // Help and flags after the subcommand are untouched.
        for help in [
            &["auth", "-h"][..],
            &["--help"],
            &["auth", "--help"],
            &["pr", "--help"],
        ] {
            assert_eq!(misplaced_flag(help), None, "{help:?}");
        }
        assert_eq!(misplaced_flag(&["pr", "-R", "o/r", "list"]), None);
        assert_eq!(misplaced_flag(&["pr", "list", "--web"]), None);
        assert_eq!(misplaced_flag(&["api", "-X", "GET", "user"]), None);
    }

    #[test]
    fn short_hostname_before_auth_subcommand_is_scanned() {
        for args in [
            &["auth", "-h", "evil.ghe.com", "status"][..],
            &["auth", "-hevil.ghe.com", "status"],
            &["auth", "-h=evil.ghe.com", "token"],
        ] {
            assert_eq!(requested_hostnames(args), vec!["evil.ghe.com"], "{args:?}");
        }
        let policy = GatePolicy::default();
        assert!(
            gate(
                &["auth", "-h", "evil.ghe.com", "status"],
                Path::new("."),
                &policy
            )
            .is_err()
        );
    }

    /// Review of #1089: every hostname flag around the auth subcommand counts,
    /// and a known one before it keeps the token.
    #[test]
    fn hostname_flags_before_auth_subcommand_all_count() {
        let policy = GatePolicy::default();
        let hosts = vec![DEFAULT_GH_HOST.to_string()];
        let ok = |args: &[&str]| github_token_allowed_for(args, None, None, &hosts);
        for args in [
            &[
                "auth",
                "--hostname",
                "github.com",
                "status",
                "-h",
                "evil.ghe.com",
            ][..],
            &[
                "auth",
                "--hostname=github.com",
                "status",
                "--hostname",
                "evil.ghe.com",
            ],
            &["auth", "-h", "github.com", "status", "-hevil.ghe.com"],
        ] {
            assert_eq!(requested_hostnames(args).len(), 2, "{args:?}");
            assert!(gate(args, Path::new("."), &policy).is_err(), "{args:?}");
            assert!(!ok(args), "{args:?}");
        }
        for args in [
            &["auth", "--hostname", "evil.ghe.com", "status"][..],
            &["auth", "--hostname=evil.ghe.com", "status"],
            &["auth", "-h", "evil.ghe.com", "status"],
        ] {
            assert!(gate(args, Path::new("."), &policy).is_err(), "{args:?}");
            assert!(!ok(args), "{args:?}");
        }
        for args in [
            &["auth", "-h", "github.com", "status"][..],
            &["auth", "--hostname", "github.com", "status"],
            &["auth", "--hostname=github.com", "status"],
        ] {
            assert_eq!(
                scan_hostnames(args),
                (vec!["github.com"], false),
                "{args:?}"
            );
            assert!(gate(args, Path::new("."), &policy).is_ok(), "{args:?}");
            assert!(ok(args), "{args:?}");
        }
        assert!(scan_hostnames(&["auth", "--bogus", "status"]).1);
    }

    #[test]
    fn unknown_flag_consuming_every_positional_is_refused() {
        let args = ["--body", "-R", "pr", "--body", "-R", "merge"];
        assert_eq!(misplaced_flag(&args), Some("--body"));
        assert!(gate(&args, Path::new("."), &GatePolicy::default()).is_err());
        assert_eq!(misplaced_flag(&["--help"]), None);
        assert_eq!(misplaced_flag(&["--version"]), None);
        assert_eq!(misplaced_flag(&["--verbose", "--help"]), None);
    }

    #[test]
    fn empty_argument_before_subcommand_is_refused() {
        let policy = GatePolicy {
            unknown_command: UnknownCommandDecision::Allow,
            ..GatePolicy::default()
        };
        for args in [&["pr", "", "merge"][..], &["", "pr", "merge"]] {
            assert_eq!(misplaced_flag(args), Some(""), "{args:?}");
            assert!(gate(args, Path::new("."), &policy).is_err(), "{args:?}");
        }
    }

    /// #1099: built-in aliases get the canonical command's decision, and words
    /// that are not built-ins (user aliases, extensions) are refused, under
    /// `unknown_command = allow` too.
    #[test]
    fn gh_aliases_resolve_before_policy() {
        let allow = GatePolicy {
            unknown_command: UnknownCommandDecision::Allow,
            ..GatePolicy::default()
        };
        for (alias, canonical) in [
            (&["gist", "new", "-"][..], &["gist", "create", "-"][..]),
            (&["pr", "new"], &["pr", "create"]),
            (&["cs", "delete"], &["codespace", "delete"]),
            (&["ext", "uninstall", "x"], &["extension", "remove", "x"]),
            (&["secret", "remove", "X"], &["secret", "delete", "X"]),
            (&["pr", "ls"], &["pr", "list"]),
        ] {
            let a = parse_command(alias).unwrap();
            let c = parse_command(canonical).unwrap();
            assert_eq!(
                (&a.command, &a.subcommand),
                (&c.command, &c.subcommand),
                "{alias:?}"
            );
            assert_eq!(evaluate(&a).decision, evaluate(&c).decision, "{alias:?}");
        }
        for args in [
            &["gist", "new", "-"][..],
            &["cs", "delete"],
            &["ext", "exec", "x"],
        ] {
            assert!(gate(args, Path::new("."), &allow).is_err(), "{args:?}");
        }
        // An extension runs only when listed, by its exact name; a listed name
        // does not open built-ins, `co`, or other words.
        let listed = vec!["dash".to_string()];
        assert_eq!(
            non_builtin_decision("dash", &listed).unwrap().decision,
            Decision::Allow
        );
        for word in ["dashx", "Dash", "co", "my-alias", "stack"] {
            assert_eq!(
                non_builtin_decision(word, &listed).unwrap().decision,
                Decision::Block,
                "{word}"
            );
        }
        assert!(non_builtin_decision("pr", &listed).is_none());
        for args in [
            &["co", "1"][..],
            &["my-alias"],
            &["some-extension", "run"],
            &["stack", "list"],
        ] {
            let p = parse_command(args).unwrap();
            assert_eq!(evaluate(&p).decision, Decision::Block, "{args:?}");
            assert!(gate(args, Path::new("."), &allow).is_err(), "{args:?}");
        }
        for args in [&["help"][..], &["version"], &["a11y"]] {
            let p = parse_command(args).unwrap();
            assert_ne!(evaluate(&p).decision, Decision::Block, "{args:?}");
        }
    }

    #[test]
    fn listed_extension_argv_puts_the_name_first() {
        let listed = vec!["dash".to_string()];
        let run = |a: &[&str]| listed_extension_argv_for(a, &listed, None);
        let ok = |a: &[&str], repo: Option<&str>| {
            let (argv, r) = run(a).unwrap().unwrap();
            assert_eq!(argv[..3], ["extension", "exec", "dash"], "{a:?}");
            assert_eq!(r.as_deref(), repo, "{a:?}");
        };
        ok(&["dash", "-x"], None);
        ok(&["-R", "o/r", "dash"], Some("o/r"));
        ok(&["-Rfoo/bar", "dash"], Some("foo/bar"));
        ok(&["--repo=o/r", "dash"], Some("o/r"));
        ok(&["--repo", "o/r", "dash"], Some("o/r"));
        ok(
            &["--repo=custom.example/Owner/Repo", "dash"],
            Some("custom.example/Owner/Repo"),
        );
        ok(
            &["--repo=https://GitHub.COM/Owner/Repo.git", "dash"],
            Some("github.com/Owner/Repo"),
        );
        for a in [
            &["--", "dash"][..],
            &["-h", "x", "dash"],
            &["--hostname=x", "dash"],
            &["--repo=", "dash"],
        ] {
            assert!(run(a).unwrap().is_err(), "{a:?}");
        }
        assert!(run(&["pr", "list"]).is_none());
        assert!(run(&["other"]).is_none());
    }

    #[test]
    fn listed_extension_refuses_malformed_repo_values() {
        let listed = vec!["dash".to_string()];
        for args in [
            &["-R=o/r", "dash"][..],
            &["-R", "--", "dash"],
            &["-R", "", "dash"],
            &["--repo", "--", "dash"],
            &["--repo=", "dash"],
            &["-R", "owner", "dash"],
            &["--repo=/repo", "dash"],
            &["--repo=host/owner/", "dash"],
            &["--repo=host/owner/repo/extra", "dash"],
            &["-R=o/r", "-R", "o/r", "dash"],
        ] {
            let refusal = listed_extension_argv_for(args, &listed, None)
                .unwrap()
                .expect_err(&format!("{args:?}"));
            assert!(refusal.headline.contains("Invalid -R/--repo"), "{args:?}");
            assert!(refusal.guidance.contains("OWNER/REPO"), "{args:?}");
        }
    }

    #[test]
    fn listed_extension_refuses_repos_outside_configured_hosts() {
        let listed = vec!["dash".to_string()];
        let hosts = vec!["ghe.example".to_string()];
        let run = |args: &[&str]| listed_extension_argv_for(args, &listed, Some(&hosts)).unwrap();
        for args in [
            &["-R", "other.example/Owner/Repo", "dash"][..],
            &["--repo=https://other.example/Owner/Repo", "dash"],
            &[
                "--repo=other.example/Owner/Repo",
                "-Rghe.example/o/r",
                "dash",
            ],
            &["-R", "Owner/Repo", "dash"],
        ] {
            let refusal = run(args).expect_err(&format!("{args:?}"));
            assert!(refusal.headline.contains("outside gh_guard.hosts"));
        }
        let (_, repo) = run(&["-RGHE.Example/Owner/Repo", "dash"]).unwrap();
        let repo = repo.unwrap();
        assert_eq!(repo, "ghe.example/Owner/Repo");
        assert_eq!(pin_host(&repo), "ghe.example");
    }

    #[test]
    fn review_extension_explicit_default_restricts_pins() {
        use crate::config::{CliFlags, Config};

        let selector = "outside.example/Owner/Repo";
        for (input, configured) in [("", false), ("[gh_guard]\nhosts = ['github.com']", true)] {
            let policy = toml::from_str::<Config>(input)
                .unwrap()
                .merge(CliFlags::default())
                .unwrap()
                .gh_guard;
            let script = generate_wrapper_script("/gh", &[], None, "/c", &policy, None, None);
            let hosts = policy.hosts.as_deref();
            let pin = extension_repo_pin(selector, hosts);
            assert_eq!(script.contains("--gh-host 'github.com'"), configured);
            if configured {
                assert!(pin.unwrap_err().headline.contains("outside gh_guard.hosts"));
            } else {
                assert_eq!(pin.unwrap(), selector);
            }
            assert_eq!(
                extension_repo_pin("Owner/Repo", hosts).unwrap(),
                "Owner/Repo"
            );
        }
    }

    #[test]
    fn review_extension_validates_url_authority_before_dropping_port() {
        for authority in [
            "ghe.example:bad",
            "ghe.example:",
            "ghe.example:+443",
            "ghe.example:65536",
            "ghe.example:443:22",
            "bad user@ghe.example:443",
            "bad%zz@ghe.example:443",
        ] {
            let selector = format!("https://{authority}/Owner/Repo");
            assert!(extension_repo_pin(&selector, None).is_err(), "{selector}");
        }
        assert_eq!(
            extension_repo_pin("ssh://user:p%40ss@ghe.example:2222/Owner/Repo", None).unwrap(),
            "ghe.example/Owner/Repo"
        );
    }

    #[test]
    fn review_extension_normalizes_hosts_in_config_selectors_and_pins() {
        let hosts = ["WWW.GhE.Example".to_string()];
        for selector in [
            "ghe.example/Owner/Repo",
            "WwW.GhE.Example/Owner/Repo",
            "WWW.GhE.Example:443/Owner/Repo",
            "https://www.GhE.Example:443/Owner/Repo",
        ] {
            let pin = extension_repo_pin(selector, Some(&hosts)).unwrap();
            assert_eq!(pin, "ghe.example/Owner/Repo", "{selector}");
            assert_eq!(pin_host(&pin), "ghe.example", "{selector}");
        }
    }

    #[test]
    fn review_extension_withholds_token_for_normalized_enterprise_pin() {
        let hosts = ["WWW.GhE.Example".to_string()];
        let listed = ["dash".to_string()];
        let (args, pin) = listed_extension_argv_for(
            &["-R", "ghe.example/Owner/Repo", "dash"],
            &listed,
            Some(&hosts),
        )
        .unwrap()
        .unwrap();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();

        assert!(!github_token_allowed_for(
            &args,
            pin.as_deref(),
            None,
            &hosts
        ));
        assert_eq!(
            token_withheld_reason_for(&args, pin.as_deref(), None, &hosts),
            Some(
                "GitHub token withheld: this repository is pinned to a non-github.com GitHub host."
            )
        );
    }

    #[test]
    fn review_extension_refuses_host_changed_by_reparsing_pin() {
        let hosts = ["www.www.example.org".to_string()];
        for selector in [
            "www.www.example.org/Owner/Repo",
            "https://WWW.WWW.Example.org/Owner/Repo",
        ] {
            let refusal = extension_repo_pin(selector, Some(&hosts)).unwrap_err();
            assert!(refusal.headline.contains("would change"), "{refusal}");
        }
    }

    #[test]
    fn review_extension_decodes_url_path_and_removes_one_clone_suffix() {
        for selector in [
            "https://ghe.example/Owner/Repo.git.git",
            "https://ghe.example/%4fwner/Repo.git%2Egit/",
            "git@ghe.example:%4fwner/Repo.git.git",
        ] {
            assert_eq!(
                extension_repo_pin(selector, None).unwrap(),
                "ghe.example/Owner/Repo.git"
            );
        }
        for selector in [
            "https://ghe.example/%zz/Repo",
            "https://ghe.example/O/R%2Fextra",
            "ghe.example/Owner/Repo.git",
        ] {
            assert!(extension_repo_pin(selector, None).is_err(), "{selector}");
        }
    }

    #[test]
    fn lone_dash_before_subcommand_is_refused() {
        // Default policy: cobra skips `-` when resolving the command (#1089).
        let policy = GatePolicy::default();
        for args in [
            &["gist", "-", "-d", "view", "create"][..],
            &["ssh-key", "-", "-t", "list", "add"],
            &["pr", "-", "--body", "view", "merge"],
            &["-", "gist", "-d", "view", "create"],
            &["-", "pr", "--body", "view", "merge"],
            &["-", "--body", "-R", "pr", "--body", "-R", "merge"],
            &["-", "auth", "token"],
        ] {
            assert_eq!(misplaced_flag(args), Some("-"), "{args:?}");
            assert!(gate(args, Path::new("."), &policy).is_err(), "{args:?}");
        }
        assert_eq!(misplaced_flag(&["gist", "create", "-"]), None);
    }

    #[test]
    fn wildcard_groups() {
        // search group allows everything
        let parsed = ParsedCommand {
            command: "search".to_string(),
            subcommand: Some("repos".to_string()),
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert_eq!(evaluate(&parsed).decision, Decision::Allow);

        // codespace group blocks everything
        let parsed = ParsedCommand {
            command: "codespace".to_string(),
            subcommand: Some("create".to_string()),
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert_eq!(evaluate(&parsed).decision, Decision::Block);
    }

    #[test]
    fn api_get_is_scope_check() {
        let parsed = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert_eq!(evaluate(&parsed).decision, Decision::ScopeCheck);

        let parsed = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: Some("GET".to_string()),
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert_eq!(evaluate(&parsed).decision, Decision::ScopeCheck);
    }

    #[test]
    fn api_post_is_blocked() {
        let parsed = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: Some("POST".to_string()),
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert_eq!(evaluate(&parsed).decision, Decision::Block);
    }

    #[test]
    fn api_with_input_flags_is_blocked() {
        let parsed = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: None,
            has_input_flags: true,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert_eq!(evaluate(&parsed).decision, Decision::Block);
    }

    // ── repo scope tests ──

    #[test]
    fn scope_check_no_repo_flag_requires_matching_invocation_repo() {
        let cmd = ParsedCommand {
            command: "pr".to_string(),
            subcommand: Some("create".to_string()),
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert!(in_scope(&cmd, "navikt/cplt", Some("navikt/cplt")));
        assert!(!in_scope(&cmd, "navikt/cplt", Some("evil-org/other-repo")));
        assert!(!in_scope(&cmd, "navikt/cplt", None));
    }

    #[test]
    fn scope_check_matching_repo() {
        let cmd = ParsedCommand {
            command: "pr".to_string(),
            subcommand: Some("create".to_string()),
            repo_flag: Some("navikt/cplt".to_string()),
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert!(in_scope(&cmd, "navikt/cplt", None));
    }

    #[test]
    fn scope_check_different_repo() {
        let cmd = ParsedCommand {
            command: "pr".to_string(),
            subcommand: Some("create".to_string()),
            repo_flag: Some("other/repo".to_string()),
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert!(!in_scope(&cmd, "navikt/cplt", None));
    }

    #[test]
    fn scope_check_case_insensitive() {
        let cmd = ParsedCommand {
            command: "pr".to_string(),
            subcommand: Some("create".to_string()),
            repo_flag: Some("Navikt/CPLT".to_string()),
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert!(in_scope(&cmd, "navikt/cplt", None));
    }

    #[test]
    fn scope_check_does_not_strip_git_suffix() {
        // `gh` sends `cplt.git` to the API as-is; it is not `cplt`.
        let cmd = ParsedCommand {
            command: "pr".to_string(),
            subcommand: Some("create".to_string()),
            repo_flag: Some("navikt/cplt.git".to_string()),
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert!(!in_scope(&cmd, "navikt/cplt", None));
        let cmd = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            api_endpoint: Some("repos/navikt/cplt.git/pulls".to_string()),
            hostname: None,
            ..cmd
        };
        assert!(!in_scope(&cmd, "navikt/cplt", None));
    }

    // ── API endpoint scope tests ──

    #[test]
    fn api_endpoint_out_of_scope() {
        let cmd = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: Some("/repos/other/repo/pulls".to_string()),
            hostname: None,
        };
        assert!(!in_scope(&cmd, "navikt/cplt", None));
    }

    #[test]
    fn api_endpoint_in_scope() {
        let cmd = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: Some("/repos/navikt/cplt/pulls".to_string()),
            hostname: None,
        };
        assert!(in_scope(&cmd, "navikt/cplt", None));
    }

    #[test]
    fn api_endpoint_no_repos_prefix_out_of_scope() {
        // Endpoints like /user or /orgs/foo don't have repo context — blocked
        let cmd = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: Some("/user".to_string()),
            hostname: None,
        };
        assert!(!in_scope(&cmd, "navikt/cplt", None));
    }

    #[test]
    fn api_endpoint_orgs_out_of_scope() {
        let cmd = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: Some("/orgs/navikt/members".to_string()),
            hostname: None,
        };
        assert!(!in_scope(&cmd, "navikt/cplt", None));
    }

    #[test]
    fn api_relative_path_is_not_in_scope() {
        // gh sends `pulls/67/comments` to the API root, not to the cwd's repo
        let cmd = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: Some("pulls/67/comments".to_string()),
            hostname: None,
        };
        assert!(!in_scope(&cmd, "navikt/cplt", Some("navikt/cplt")));
    }

    #[test]
    fn api_relative_path_with_query_string_is_not_in_scope() {
        let cmd = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: Some("pulls?state=open".to_string()),
            hostname: None,
        };
        assert!(!in_scope(&cmd, "navikt/cplt", Some("navikt/cplt")));
    }

    #[test]
    fn api_top_level_reads_are_not_in_scope() {
        let cwd = Some("navikt/cplt");
        for ep in [
            "repositories/123/hooks",
            "organizations/9919/audit-log",
            "enterprises/acme/audit-log",
            "teams/1/members",
            "gists",
            "/issues",
            "installation/repositories",
            "app/installations",
            "search/code?q=x",
        ] {
            let cmd = parse_command(&["api", ep]).unwrap();
            assert!(!in_scope(&cmd, "navikt/cplt", cwd), "{ep}");
        }
        for ep in ["rate_limit", "/meta", "zen"] {
            let cmd = parse_command(&["api", ep]).unwrap();
            assert!(in_scope(&cmd, "navikt/cplt", cwd), "{ep}");
            assert!(!in_scope(&cmd, "navikt/cplt", Some("other/repo")), "{ep}");
        }
    }

    #[test]
    fn method_override_never_downgrades_delete() {
        for args in [
            &[
                "api",
                "-X",
                "DELETE",
                "-H",
                "X-HTTP-Method: GET",
                "repos/navikt/cplt/x",
            ][..],
            &[
                "api",
                "-H",
                "X-HTTP-Method-Override: DELETE",
                "-H",
                "X-HTTP-Method-Override: GET",
                "repos/navikt/cplt/x",
            ],
            &[
                "api",
                "-H",
                "X-HTTP-Method-Override: GET",
                "-X",
                "DELETE",
                "repos/navikt/cplt/x",
            ],
            &[
                "api",
                "-H",
                "X-HTTP-Method-Override: PATCH",
                "-H",
                "x-method-override: POST",
                "repos/navikt/cplt/x",
            ],
        ] {
            let cmd = parse_command(args).unwrap();
            assert_eq!(cmd.method.as_deref(), Some("DELETE"), "{args:?}");
            assert_eq!(
                evaluate_with_policy(&cmd, true).decision,
                Decision::Block,
                "{args:?}"
            );
        }
    }

    #[test]
    fn pin_gh_config_sets_the_launch_data_home() {
        set_gh_xdg_data_home(Path::new("/launch/share"));
        let mut cmd = std::process::Command::new("/bin/true");
        cmd.env("XDG_DATA_HOME", "/agent/share");
        pin_gh_config(&mut cmd);
        let got = cmd
            .get_envs()
            .find(|(k, _)| *k == "XDG_DATA_HOME")
            .and_then(|(_, v)| v);
        assert_eq!(got, Some(std::ffi::OsStr::new("/launch/share")));
    }

    #[test]
    fn wrapper_script_bakes_in_gh_config_dir() {
        let script = generate_wrapper_script(
            "/usr/bin/gh",
            &[],
            None,
            "/c",
            &crate::config::GhGuardPolicy::default(),
            Some("/Users/u/.config/gh"),
            Some("/Users/u/.local/share"),
        );
        assert!(script.contains(
            "--no-allow-pr-merge --gh-config-dir '/Users/u/.config/gh' \
             --gh-xdg-data-home '/Users/u/.local/share' -- \"$@\""
        ));
    }

    #[test]
    fn api_endpoint_repo_flag_takes_precedence() {
        // -R flag overrides endpoint path
        let cmd = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: Some("other/repo".to_string()),
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: Some("/repos/navikt/cplt/pulls".to_string()),
            hostname: None,
        };
        assert!(!in_scope(&cmd, "navikt/cplt", None));
    }

    #[test]
    fn extract_repo_from_api_path_basic() {
        assert_eq!(
            extract_repo_from_api_path("/repos/navikt/cplt/pulls"),
            Some("navikt/cplt".to_string())
        );
        assert_eq!(
            extract_repo_from_api_path("repos/navikt/cplt"),
            Some("navikt/cplt".to_string())
        );
        assert_eq!(extract_repo_from_api_path("/user"), None);
        assert_eq!(extract_repo_from_api_path("/repos"), None);
        assert_eq!(extract_repo_from_api_path("/repos/owner"), None);
    }

    // ── URL parsing tests ──

    #[test]
    fn parse_https_url() {
        assert_eq!(
            parse_repo_from_url("https://github.com/navikt/cplt.git"),
            Some("navikt/cplt".to_string())
        );
    }

    #[test]
    fn parse_https_url_no_git() {
        assert_eq!(
            parse_repo_from_url("https://github.com/navikt/cplt"),
            Some("navikt/cplt".to_string())
        );
    }

    #[test]
    fn parse_ssh_shorthand() {
        assert_eq!(
            parse_repo_from_url("git@github.com:navikt/cplt.git"),
            Some("navikt/cplt".to_string())
        );
    }

    #[test]
    fn parse_ssh_url() {
        assert_eq!(
            parse_repo_from_url("ssh://git@github.com/navikt/cplt.git"),
            Some("navikt/cplt".to_string())
        );
    }

    #[test]
    fn parse_https_url_with_embedded_token() {
        // GitHub Actions clones with https://x-access-token:TOKEN@github.com/owner/repo.git
        assert_eq!(
            parse_repo_from_url("https://x-access-token:ghs_abc123@github.com/navikt/cplt.git"),
            Some("navikt/cplt".to_string())
        );
    }

    #[test]
    fn parse_non_github_url() {
        assert_eq!(
            parse_repo_from_url("https://gitlab.com/owner/repo.git"),
            None
        );
    }

    #[test]
    fn parse_https_url_spoofed_github_in_path_rejected() {
        // The host is evil.example, not github.com — the `@github.com/` substring
        // sits in the path and must NOT be treated as a GitHub URL.
        assert_eq!(
            parse_repo_from_url("https://evil.example/@github.com/navikt/cplt.git"),
            None
        );
        assert_eq!(
            parse_repo_from_url(
                "https://x-access-token:TOKEN@evil.example/@github.com/navikt/cplt.git"
            ),
            None
        );
        // The `@` need not start the path segment; the authority still ends at
        // the first `/` (GHSA-xcvh-hxfg-f4cg, same class as `normalize_remote_url`).
        assert_eq!(
            parse_repo_from_url("https://evil.example/x@github.com/navikt/cplt.git"),
            None
        );
        // …and a real `github.com` authority with an `@` later in the path is
        // not GitHub's `owner/repo` either — three segments, so it fails closed.
        assert_eq!(
            parse_repo_from_url("https://github.com/navikt/x@evil.example/cplt.git"),
            None
        );
    }

    // ── gh_guard.hosts (#950) ──

    fn ghe_hosts() -> Vec<String> {
        vec!["github.com".to_string(), "example.ghe.com".to_string()]
    }

    /// With the key unset the wrapper is the exact script written before
    /// `gh_guard.hosts` existed: no new flag, not even a space.
    #[test]
    fn wrapper_script_is_unchanged_with_hosts_unset() {
        let script = generate_wrapper_script(
            "/usr/bin/gh",
            &["navikt/cplt".to_string()],
            Some("/usr/bin/git"),
            "/usr/local/bin/cplt",
            &crate::config::GhGuardPolicy::default(),
            None,
            None,
        );
        assert_eq!(
            script,
            "#!/bin/sh\n\
             # cplt gh proxy — blocks destructive gh operations in sandboxed agents.\n\
             # This wrapper is auto-generated. Do not edit.\n\
             \n\
             exec '/usr/local/bin/cplt' gh-gate --real-gh '/usr/bin/gh' --repo-scope 'navikt/cplt' \
             --real-git '/usr/bin/git' --mode=block --scope-check --block-auth-token \
             --unknown-command=block --no-allow-api-write --no-allow-pr-merge -- \"$@\"\n"
        );
    }

    #[test]
    fn wrapper_script_bakes_in_configured_hosts() {
        let policy = crate::config::GhGuardPolicy {
            hosts: Some(ghe_hosts()),
            ..Default::default()
        };
        let script = generate_wrapper_script("/usr/bin/gh", &[], None, "/c", &policy, None, None);
        assert!(
            script.contains(
                "--no-allow-pr-merge --gh-host 'github.com' --gh-host 'example.ghe.com' -- \"$@\""
            ),
            "{script}"
        );
    }

    #[test]
    fn parse_repo_on_a_configured_host_is_host_qualified() {
        let hosts = ghe_hosts();
        for url in [
            "https://example.ghe.com/o/r.git",
            "https://EXAMPLE.ghe.com/o/r",
            "https://x-access-token:t@example.ghe.com/o/r.git",
            "git@example.ghe.com:o/r.git",
            "ssh://git@example.ghe.com/o/r.git",
        ] {
            assert_eq!(
                parse_repo_from_url_for(url, &hosts).as_deref(),
                Some("example.ghe.com/o/r"),
                "{url}"
            );
        }
        // github.com keeps its bare spelling, so existing scopes do not change.
        assert_eq!(
            parse_repo_from_url_for("git@github.com:o/r.git", &hosts).as_deref(),
            Some("o/r")
        );
        // Unlisted hosts, and a listed host only in the path, stay out.
        for url in [
            "https://other.ghe.com/o/r.git",
            "https://evil.example/@example.ghe.com/o/r.git",
            "git@example.ghe.com.evil:o/r.git",
        ] {
            assert_eq!(parse_repo_from_url_for(url, &hosts), None, "{url}");
        }
        // The default list does not see the GHE host at all.
        assert_eq!(
            parse_repo_from_url_for(
                "https://example.ghe.com/o/r.git",
                &["github.com".to_string()]
            ),
            None
        );
    }

    #[test]
    fn ghe_member_pins_its_own_host() {
        let approval = approval_from_scope(Some("example.ghe.com/o/r".to_string()));
        assert_eq!(approval.repo_scope.as_deref(), Some("example.ghe.com/o/r"));
        assert_eq!(
            foreign_pin_host("example.ghe.com/o/r"),
            Some("example.ghe.com")
        );
        assert_eq!(foreign_pin_host("github.com/o/r"), None);
    }

    /// A `/repos/` path is checked on the host the request goes to, so the same
    /// `owner/repo` on github.com and on a GHE host are different repositories.
    #[test]
    fn api_path_scope_is_checked_on_the_requested_host() {
        let scope = vec!["o/r".to_string(), "example.ghe.com/x/y".to_string()];
        let in_scope =
            |args: &[&str]| is_repo_in_scope(&parse_command(args).unwrap(), &scope, None);
        assert_eq!(in_scope(&["api", "repos/o/r"]).as_deref(), Some("o/r"));
        assert_eq!(
            in_scope(&["api", "--hostname", "example.ghe.com", "repos/x/y"]).as_deref(),
            Some("example.ghe.com/x/y")
        );
        // github.com's o/r is not example.ghe.com's o/r, and the other way round.
        assert_eq!(
            in_scope(&["api", "--hostname", "example.ghe.com", "repos/o/r"]),
            None
        );
        assert_eq!(in_scope(&["api", "repos/x/y"]), None);
        // -R names the host explicitly.
        assert_eq!(
            in_scope(&["pr", "create", "-R", "example.ghe.com/x/y"]).as_deref(),
            Some("example.ghe.com/x/y")
        );
        // An absolute URL decides the host, whatever --hostname says.
        assert_eq!(
            in_scope(&[
                "api",
                "--hostname",
                "example.ghe.com",
                "https://api.github.com/repos/x/y/issues"
            ]),
            None
        );
        // A relative read resolves to the cwd's member; --hostname must agree.
        let cmd = parse_command(&["api", "--hostname", "github.com", "pulls/1"]).unwrap();
        assert_eq!(
            is_repo_in_scope(&cmd, &scope, Some("example.ghe.com/x/y")),
            None
        );
    }

    #[test]
    fn hostname_gate_reads_the_host_list() {
        let hosts = ghe_hosts();
        assert!(host_allowed("example.ghe.com", &hosts));
        assert!(host_allowed("Example.GHE.com", &hosts));
        assert!(!host_allowed("other.ghe.com", &hosts));
        // With the key unset (this process), a GHE host is still refused.
        let refusal = gate_with_repo_scope(
            &["pr", "list", "--hostname", "example.ghe.com"],
            &GatePolicy::default(),
            &["o/r".to_string()],
            None,
        )
        .unwrap_err();
        assert!(
            refusal
                .headline
                .contains("outside the approved host 'github.com'"),
            "{refusal}"
        );
    }

    /// gh keeps the last `--hostname`; the gate read the first. A repeat is
    /// refused in every spelling and order.
    #[test]
    fn repeated_hostname_is_refused() {
        for args in [
            &[
                "api",
                "--hostname",
                "github.com",
                "--hostname",
                "evil.ghe.com",
                "repos/o/r",
            ][..],
            &[
                "api",
                "--hostname",
                "evil.ghe.com",
                "--hostname",
                "github.com",
                "repos/o/r",
            ],
            &[
                "api",
                "--hostname=github.com",
                "--hostname",
                "evil.ghe.com",
                "repos/o/r",
            ],
            &[
                "api",
                "--hostname",
                "evil.ghe.com",
                "--hostname=github.com",
                "user",
            ],
            &[
                "pr",
                "list",
                "--hostname=github.com",
                "--hostname=github.com",
            ],
        ] {
            let refusal = gate_with_repo_scope(args, &GatePolicy::default(), &["o/r".into()], None)
                .unwrap_err();
            assert!(
                refusal.headline.contains("more than once"),
                "{args:?}: {refusal}"
            );
        }
        assert_eq!(
            requested_hostname(&["--hostname", "a", "--hostname=b"]),
            Some("b"),
            "last wins, as in pflag"
        );
    }

    #[test]
    fn graphql_is_refused_on_another_host() {
        let refusal = gate_with_repo_scope(
            &[
                "api",
                "graphql",
                "--hostname",
                "example.ghe.com",
                "-f",
                "query={viewer{login}}",
            ],
            &GatePolicy::default(),
            &["example.ghe.com/o/r".to_string()],
            None,
        )
        .unwrap_err();
        assert!(
            refusal.headline.contains("only supported on github.com"),
            "{refusal}"
        );
    }

    #[test]
    fn merge_protection_refuses_a_ghe_repository() {
        let refusal = check_merge_protection(
            &["pr", "merge", "1"],
            Some("example.ghe.com/o/r"),
            &mut |_| panic!("no lookup for a non-github.com repository"),
        )
        .unwrap_err();
        assert!(refusal.guidance.contains("not on github.com"), "{refusal}");
    }

    #[test]
    fn token_withheld_reason_is_accurate() {
        let hosts = ghe_hosts();
        let r = |args: &[&str], pin, hp| token_withheld_reason_for(args, pin, hp, &hosts);
        for op in ["get", "store", "erase"] {
            assert_eq!(r(&["auth", "git-credential", op], None, None), None);
        }
        let r = |args: &[&str], pin, hp| r(args, pin, hp).expect("notice");
        assert!(r(&["pr", "list"], None, Some("example.ghe.com")).contains("pinned GitHub host"));
        assert!(
            r(&["pr", "list"], Some("example.ghe.com/o/r"), None).contains("repository is pinned")
        );
        // A github.com repo whose name merely contains `ghe.com`.
        assert!(!r(&["pr", "list"], Some("navikt/ghe.community"), None).contains("pinned"));
        assert!(r(&["api", "--hostname", "ghes.corp", "user"], None, None).contains("--hostname"));
        assert!(r(&["auth", "status", "-Z"], None, None).contains("could not read"));
        assert!(r(&["pr", "create", "--body", "%2525252567he.com"], None, None).contains("decode"));
        assert!(
            r(&["pr", "create", "--body", "see x.ghe.com"], None, None).contains("--body-file")
        );
        assert!(r(&["api", "https://{owner}.example/x"], None, None).contains("placeholder"));
        assert!(r(&["api", "https://gİthub.com/x"], None, None).contains("a URL names"));
        assert!(r(&["pr", "list", "-R", "git@gİthub.com:o/r"], None, None).contains("-R/--repo"));
        assert!(r(&["pr", "list", "-R", "gİthub.com/o/r"], None, None).contains("-R/--repo"));
        assert!(r(&["pr", "list"], None, None).contains("could reach"));
    }

    #[test]
    fn github_token_stays_off_other_hosts() {
        let hosts = ghe_hosts();
        let ok = |args: &[&str], pin| github_token_allowed_for(args, pin, None, &hosts);
        assert!(ok(&["pr", "list"], Some("github.com/o/r")));
        assert!(!ok(&["pr", "list"], Some("example.ghe.com/o/r")));
        assert!(!ok(&["api", "--hostname", "example.ghe.com", "user"], None));
        assert!(!github_token_allowed_for(
            &["api", "repos/x/y/commits"],
            None,
            Some("example.ghe.com"),
            &hosts
        ));
        assert!(github_token_allowed_for(
            &["api", "repos/x/y/commits"],
            None,
            Some("github.com"),
            &hosts
        ));
        // gh honours an explicit -R or URL over the pin.
        assert!(!ok(
            &["pr", "view", "1", "-R", "example.ghe.com/other/repo"],
            Some("github.com/o/r")
        ));
        assert!(!ok(
            &["pr", "view", "https://example.ghe.com/x/y/pull/1"],
            Some("github.com/o/r")
        ));
        assert!(ok(
            &["pr", "view", "1", "-R", "o/r"],
            Some("github.com/o/r")
        ));
        assert!(ok(&["pr", "view", "https://github.com/o/r/pull/1"], None));
        assert!(ok(&["api", "https://api.github.com/repos/o/r"], None));
        assert!(ok(
            &["pr", "comment", "1", "--body", "https://ci.example/run/1"],
            None
        ));
        assert!(!ok(&["pr", "view", "HTTPS://x.ghe.com/o/r/pull/1"], None));
        assert!(!ok(
            &["pr", "view", "https://a:b@x.ghe.com/o/r/pull/1"],
            None
        ));
        assert!(!ok(
            &["pr", "view", "1", "-R", "https://u:pw@x.ghe.com/o/r"],
            None
        ));
        assert!(!ok(
            &["pr", "view", "https://x.ghe.com:443/o/r/pull/1"],
            None
        ));
        assert!(!ok(&["pr", "view", "Http://x.ghe.com/o/r/pull/1"], None));
        assert!(!ok(&["pr", "view", "1", "-R", "git@x.ghe.com:o/r"], None));
        assert!(!ok(
            &["pr", "view", "1", "-R", "https://x.ghe.com/o/r"],
            None
        ));
        assert!(ok(
            &["pr", "view", "https://www.github.com/o/r/pull/1"],
            None
        ));
        let github = vec!["github.com".to_string()];
        assert!(github_token_allowed_for(
            &[
                "release",
                "create",
                "v1",
                "--notes",
                "https://jira.example/X-1"
            ],
            None,
            None,
            &github
        ));
        assert!(!github_token_allowed_for(
            &["pr", "view", "1", "-R", "x.ghe.com/o/r"],
            None,
            None,
            &github
        ));
        assert!(!github_token_allowed_for(
            &["pr", "view", "https://x.ghe.com/o/r/pull/1"],
            None,
            None,
            &github
        ));
        // Its host arrives on stdin: without stdin this check fails closed.
        assert!(!ok(&["auth", "git-credential", "get"], None));
        // Default list: a named non-github.com host still gets no token; a
        // `*.ghe.com` tenant would receive it (#1049).
        let github = vec!["github.com".to_string()];
        assert!(!github_token_allowed_for(
            &["api", "--hostname", "example.ghe.com", "user"],
            None,
            None,
            &github
        ));
    }

    #[test]
    fn credential_stdin_host_gating() {
        for allowed in [
            b"protocol=https\nhost=github.com\n\n".as_slice(),
            b"protocol=https\nhost=GITHUB.COM\npath=navikt/cplt.git\n\n",
            b"protocol=https\r\nhost=github.com\r\n\r\n",
            b"protocol=https\nhost=github.com\n",
            b"protocol=https\nhost=github.com",
            b"protocol=https\nhost=gist.github.com\n\n",
            b"protocol=https\nhost=GIST.GITHUB.COM\n\n",
            b"url=https://github.com/o/r\n\n",
            b"url=HTTPS://GITHUB.COM/o/r\n\n",
            b"url=https://gist.github.com/user/123\n\n",
            b"url=https://user:pass@github.com/o/r\n\n",
            b"url=https://github.com?foo=bar\n\n",
            b"protocol=https\nhost=github.com\nurl=https://github.com/o/r\n\n",
            b"url=https://gist.github.com/u/1\nhost=gist.github.com\n\n",
        ] {
            assert!(
                credential_stdin_allows_github_token(allowed),
                "expected allow for {:?}",
                String::from_utf8_lossy(allowed)
            );
        }

        for rejected in [
            b"protocol=https\nhost=example.ghe.com\n\n".as_slice(),
            b"protocol=https\nhost=api.github.com\n\n",
            b"protocol=https\nhost=github.com:443\n\n",
            b"protocol=https\nhost=github.com.\n\n",
            b"protocol=https\nhost=github.com \n\n",
            b"protocol=https\nhost= github.com\n\n",
            b"protocol=https\nhost=\n\n",
            b"protocol=https\n\n",
            b"",
            b"\nhost=github.com\n\n",
            b"protocol=https\nhost=github.com\nhost=example.ghe.com\n\n",
            b"protocol=https\nhost=example.ghe.com\nhost=github.com\n\n",
            b"protocol=https\nhost=github.com\nhost=github.com\n\n",
            b"protocol=https\nhost=github.com\nurl=https://example.ghe.com/o/r\n\n",
            b"protocol=https\nhost=github.com\nurl=https://gist.github.com/u/1\n\n",
            b"url=https://github.com/o/r\nhost=gist.github.com\n\n",
            b"url=https://github.com/o/r\nhost=example.ghe.com\n\n",
            b"url=https://github.com/o/r\nurl=https://gist.github.com/u/1\n\n",
            b"url=https://github.com/o/r\nurl=https://github.com/o/r2\n\n",
            b"url=http://github.com/o/r\n\n",
            b"url=https://github.com:443/o/r\n\n",
            b"url=https://github.com./o/r\n\n",
            b"url=https://github.com@evil.com/o/r\n\n",
            b"url=https://evil.com\\@github.com/o/r\n\n",
            b"url=https://github.com\\@evil.com/o/r\n\n",
            b"url=https://evil@user@github.com/o/r\n\n",
            b"url=https:///o/r\n\n",
            b"url=https://\n\n",
            b"url=not-a-url\n\n",
            b"url=https://github.com /o/r\n\n",
            b"protocol=https\nhost=\xff\xfe\n\n",
            b"url=\xff\xfe\n\n",
        ] {
            assert!(
                !credential_stdin_allows_github_token(rejected),
                "expected withhold for {:?}",
                String::from_utf8_lossy(rejected)
            );
        }
    }

    #[test]
    fn read_credential_stdin_stops_at_blank_line_without_eof() {
        struct BlockAfterBlankLine<'a>(&'a [u8]);
        impl std::io::Read for BlockAfterBlankLine<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                assert!(!self.0.is_empty(), "read past blank line terminator");
                let byte = self.0[0];
                self.0 = &self.0[1..];
                buf[0] = byte;
                Ok(1)
            }
        }

        let input = b"protocol=https\nhost=github.com\n\n";
        let got = read_credential_stdin(BlockAfterBlankLine(input)).unwrap();
        assert_eq!(got, input);

        let crlf = b"protocol=https\r\nhost=github.com\r\n\r\n";
        let got_crlf = read_credential_stdin(BlockAfterBlankLine(crlf)).unwrap();
        assert_eq!(got_crlf, crlf);

        let eof_no_blank = b"protocol=https\nhost=example.ghe.com\n";
        assert_eq!(
            read_credential_stdin(eof_no_blank.as_slice()).unwrap(),
            eof_no_blank
        );

        let oversized = vec![b'a'; MAX_CREDENTIAL_STDIN_BYTES + 1];
        assert!(read_credential_stdin(oversized.as_slice()).is_err());
    }

    #[test]
    fn auth_git_credential_and_help_detection() {
        assert!(is_auth_git_credential_request(&[
            "auth",
            "git-credential",
            "get"
        ]));
        assert!(is_auth_git_credential_request(&[
            "--hostname",
            "github.com",
            "auth",
            "git-credential",
            "get"
        ]));
        assert!(!is_auth_git_credential_request(&["auth", "token"]));
        assert!(!is_auth_git_credential_request(&["auth", "status"]));

        assert!(is_auth_git_credential_get_request(&[
            "auth",
            "git-credential",
            "get"
        ]));
        assert!(is_auth_git_credential_get_request(&[
            "--hostname",
            "github.com",
            "auth",
            "git-credential",
            "--help",
            "--help=false",
            "get"
        ]));
        assert!(is_auth_git_credential_get_request(&[
            "auth",
            "git-credential",
            "--",
            "get"
        ]));
        for non_get in [
            &["auth", "git-credential", "store"][..],
            &["auth", "git-credential", "erase"],
            &["auth", "git-credential", "invalid"],
            &["auth", "git-credential"],
            &["auth", "git-credential", "get", "extra"],
            &["auth", "git-credential", "--unknown", "get"],
            &["auth", "git-credential", "--help=bogus", "get"],
            &["auth", "token"],
        ] {
            assert!(
                !is_auth_git_credential_get_request(non_get),
                "expected false for {non_get:?}"
            );
        }

        for help_args in [
            &["auth", "git-credential", "--help"][..],
            &["auth", "git-credential", "-h"],
            &["auth", "git-credential", "--help=true"],
            &["auth", "git-credential", "--help=1"],
            &["auth", "git-credential", "--help=t"],
            &["auth", "git-credential", "--help=TRUE"],
            &["auth", "git-credential", "-h=true"],
            &["auth", "git-credential", "-h=1"],
            &["auth", "git-credential", "--help=false", "--help", "get"],
            &["auth", "git-credential", "--help=0", "-h=true", "get"],
            &["auth", "git-credential", "get", "--help=1"],
        ] {
            assert!(
                is_help_request(help_args),
                "expected help for {help_args:?}"
            );
        }
        for non_help_args in [
            &["auth", "git-credential", "--help=false", "get"][..],
            &["auth", "git-credential", "--help=0", "get"],
            &["auth", "git-credential", "-h=false", "get"],
            &["auth", "git-credential", "--help", "--help=false", "get"],
            &["auth", "git-credential", "-h=1", "--help=0", "get"],
            &["auth", "git-credential", "--", "-h"],
            &["auth", "git-credential", "get", "--", "--help=1"],
        ] {
            assert!(
                !is_help_request(non_help_args),
                "expected non-help for {non_help_args:?}"
            );
        }
    }

    // ── wrapper script test ──

    #[test]
    fn wrapper_script_contains_paths() {
        let policy = crate::config::GhGuardPolicy::default();
        let script = generate_wrapper_script(
            "/usr/bin/gh",
            &["navikt/cplt".to_string()],
            Some("/usr/bin/git"),
            "/usr/local/bin/cplt",
            &policy,
            None,
            None,
        );
        assert!(script.contains("/usr/bin/gh"));
        assert!(script.contains("--repo-scope 'navikt/cplt'"));
        assert!(script.contains("/usr/local/bin/cplt"));
        assert!(script.contains("--real-git '/usr/bin/git'"));
        assert!(script.starts_with("#!/bin/sh"));
        assert!(script.contains("--mode=block"));
        assert!(script.contains("--scope-check"));
        assert!(script.contains("--block-auth-token"));
        assert!(script.contains("--unknown-command=block"));
        assert!(script.contains("--no-allow-api-write"));
    }

    #[test]
    fn wrapper_script_includes_allow_api_write_flag() {
        let policy = crate::config::GhGuardPolicy {
            allow_api_write: true,
            ..Default::default()
        };
        let script = generate_wrapper_script(
            "/usr/bin/gh",
            &["navikt/cplt".to_string()],
            Some("/usr/bin/git"),
            "/usr/local/bin/cplt",
            &policy,
            None,
            None,
        );
        assert!(
            script.contains("--allow-api-write"),
            "wrapper must bake in --allow-api-write when policy has allow_api_write=true"
        );
    }

    #[test]
    fn wrapper_script_bakes_in_allow_extensions() {
        let policy = crate::config::GhGuardPolicy {
            allow_extensions: vec!["dash".to_string()],
            ..Default::default()
        };
        let script = generate_wrapper_script("/usr/bin/gh", &[], None, "/c", &policy, None, None);
        assert!(script.contains(" --allow-extension "), "{script}");
    }

    #[test]
    fn wrapper_script_bakes_in_allow_pr_merge() {
        for (on, flag) in [(true, "--allow-pr-merge "), (false, "--no-allow-pr-merge ")] {
            let policy = crate::config::GhGuardPolicy {
                allow_pr_merge: on,
                ..Default::default()
            };
            let script = generate_wrapper_script(
                "/usr/bin/gh",
                &["navikt/cplt".to_string()],
                None,
                "/usr/local/bin/cplt",
                &policy,
                None,
                None,
            );
            assert!(script.contains(flag), "{flag} missing: {script}");
        }
    }

    #[test]
    fn merge_selector_reads_the_pull_request_gh_will_merge() {
        let sel = |a: &[&str]| merge_selector(a);
        assert_eq!(sel(&["pr", "merge"]), Ok(None));
        assert_eq!(
            sel(&["-R", "o/r", "pr", "merge", "--subject", "7", "5", "-s"]),
            Ok(Some("5".to_string()))
        );
        assert_eq!(
            sel(&["pr", "merge", "--body=x", "-bx", "-d", "--", "-9"]),
            Ok(Some("-9".to_string()))
        );
        // An unknown flag could take a value and shift the selector.
        assert!(sel(&["pr", "merge", "--new-flag", "7", "5"]).is_err());
        assert!(sel(&["pr", "merge", "-sd", "5"]).is_err());
        assert!(sel(&["pr", "merge", "5", "6"]).is_err());
        for admin in [
            &["pr", "merge", "--admin"][..],
            &["pr", "merge", "--admin=false"],
            &["pr", "merge", "--body", "--admin"],
            &["pr", "merge", "--", "--admin"],
        ] {
            assert!(sel(admin).unwrap_err().contains("--admin"), "{admin:?}");
        }
    }

    #[test]
    fn merge_gated_on_allow_pr_merge_is_scope_checked_and_flagged() {
        let scope = || Ok(vec!["o/r".to_string()]);
        let on = GatePolicy {
            allow_pr_merge: true,
            ..GatePolicy::default()
        };
        let approval =
            gate_with_scope_resolver(&["pr", "merge", "1", "-R", "o/r"], &on, scope, None).unwrap();
        assert!(approval.check_merge_protection);
        assert_eq!(approval.repo_scope.as_deref(), Some("github.com/o/r"));
        // Other scope-checked commands never carry the flag.
        let approval =
            gate_with_scope_resolver(&["pr", "close", "1", "-R", "o/r"], &on, scope, None).unwrap();
        assert!(!approval.check_merge_protection);
        // Without the scope check there is no pinned repository to read rules for.
        let unscoped = GatePolicy {
            scope_check: false,
            ..on
        };
        assert!(gate_with_scope_resolver(&["pr", "merge", "1"], &unscoped, scope, None).is_err());
    }

    #[test]
    fn non_ascii_api_host_is_refused_and_gets_no_token() {
        // #1082: Go folds `İ` to `i` and punycodes the host.
        let scope = || Ok(vec!["o/r".to_string()]);
        let off = GatePolicy {
            scope_check: false,
            ..GatePolicy::default()
        };
        let hosts = vec!["github.com".to_string()];
        for url in [
            "https://api.g\u{130}thub.com/repos/o/r",
            "https://api.g%C4%B0thub.com/repos/o/r",
            "https://api.github.com\u{212a}/repos/o/r",
        ] {
            let args = ["api", url];
            for p in [&off, &GatePolicy::default()] {
                assert!(
                    gate_with_scope_resolver(&args, p, scope, None).is_err(),
                    "{url}"
                );
            }
            assert!(
                !github_token_allowed_for(&args, None, None, &hosts),
                "{url}"
            );
        }
        for args in [
            &["api", "--hostname", "g\u{130}thub.com", "repos/o/r"][..],
            &["repo", "view", "https://g\u{130}thub.com/o/r"],
            &["auth", "-h", "status", "status", "-h", "g\u{130}thub.com"],
        ] {
            assert!(
                gate_with_scope_resolver(args, &off, scope, None).is_err(),
                "{args:?}"
            );
        }
        assert!(github_token_allowed_for(
            &["api", "https://api.github.com/repos/o/r"],
            None,
            None,
            &hosts
        ));
    }

    #[test]
    fn placeholder_in_url_host_is_refused_and_gets_no_token() {
        // gh expands these after the guard reads argv: a branch named `İ` or
        // `evil.ghe.com` turned an approved host into another one.
        let scope = || Ok(vec!["o/r".to_string()]);
        let off = GatePolicy {
            scope_check: false,
            ..GatePolicy::default()
        };
        let hosts = vec!["github.com".to_string()];
        for url in [
            "https://api.g{branch}thub.com/user",
            "https://api.g{owner}thub.com/user",
            "https://{branch}.github.com/user",
            "https://api.g:branch.github.com/user",
            "https://api.g:OWNER.github.com/user",
            "https://api.:repo.com/user",
            "https://api.{branch}/user",
            "https://x@api.{repo}/user",
        ] {
            let args = ["api", url];
            for p in [&off, &GatePolicy::default()] {
                assert!(
                    gate_with_scope_resolver(&args, p, scope, None).is_err(),
                    "{url}"
                );
            }
            assert!(
                !github_token_allowed_for(&args, None, None, &hosts),
                "{url}"
            );
        }
        // Fable: a placeholder can supply the scheme (owner `https:`, branch
        // `evil.ghe.com`), so `{owner}//{branch}/user` becomes a URL.
        for ep in [
            "{owner}//{branch}/user",
            ":repo//:branch/user",
            "{OWNER}//{Branch}/user",
            "{owner}/{branch}",
            ":owner",
            "{repo}://x/user",
        ] {
            let args = ["api", ep];
            for p in [&off, &GatePolicy::default()] {
                assert!(
                    gate_with_scope_resolver(&args, p, scope, None).is_err(),
                    "{ep}"
                );
            }
            assert!(!github_token_allowed_for(&args, None, None, &hosts), "{ep}");
        }
        // Placeholders in the path stay usable.
        for ep in [
            "https://api.github.com/repos/{owner}/{repo}",
            "repos/{owner}/{repo}/pulls",
            "/repos/:owner/:repo/branches/:branch",
        ] {
            assert!(
                github_token_allowed_for(&["api", ep], None, None, &hosts),
                "{ep}"
            );
        }
        assert!(
            gate_with_scope_resolver(&["api", "repos/{owner}/{repo}/pulls"], &off, scope, None)
                .is_ok()
        );
    }

    #[test]
    fn placeholders_in_api_values_are_not_endpoints() {
        let hosts = vec!["github.com".to_string()];
        let idiom = [
            "api",
            "graphql",
            "-F",
            "owner={owner}",
            "-F",
            "name={repo}",
            "-f",
            "query={ __typename }",
        ];
        for args in [
            &idiom[..],
            &["api", "graphql", "-F", "owner=:owner", "-f", "query=q"],
            &["api", "repos/o/r/pulls", "-f", "title={branch}"],
            &["api", "repos/o/r/issues", "-f", "body=see // {owner}"],
            &["api", "repos/o/r/pulls", "--jq", ".[] | {owner} // empty"],
            &["api", "-if", "title={branch}", "repos/o/r/pulls"],
            &["api", "-iX", "GET", "repos/o/r"],
            &["api", "-X=GET", "repos/o/r"],
        ] {
            assert!(!any_templated_host(args), "{args:?}");
            assert!(
                github_token_allowed_for(args, None, None, &hosts),
                "{args:?}"
            );
        }
        for args in [
            &["api", "{owner}//{branch}/user"][..],
            &["api", "-X", "GET", "{owner}//{branch}/user"],
            &["api", "-f", "a=b", "--", "{owner}//{branch}/user"],
            &["api", "-iX", "GET", "{owner}//{branch}/user"],
            &["api", "-iXGET", "{owner}//{branch}/user"],
            &["api", "-i=t", "{owner}//{branch}/user"],
            &["api", "-i=f", "{owner}//{branch}/user"],
            &["api", "-i=F", "{owner}//{branch}/user"],
            &["api", "-ii=t", "{owner}//{branch}/user"],
            &["api", "-X=GET", "{owner}//{branch}/user"],
            &["api", "-iH", "A: b", "{owner}//{branch}/user"],
            &["api", "--paginate", "-iq", ".", "{owner}//{branch}/user"],
            &["api", "graphql", "-f", "u=https://{owner}.ghe.com/x"],
        ] {
            assert!(any_templated_host(args), "{args:?}");
            assert!(
                !github_token_allowed_for(args, None, None, &hosts),
                "{args:?}"
            );
        }
    }

    #[test]
    fn two_slash_non_ascii_only_in_repo_flag() {
        let scope = || Ok(vec!["o/r".to_string()]);
        let off = GatePolicy {
            scope_check: false,
            ..GatePolicy::default()
        };
        for args in [
            &["pr", "checkout", "\u{e6}rlig/fix/x"][..],
            &["pr", "create", "--head", "B\u{e6}rum/x/y"],
            &["issue", "create", "--body-file", "\u{f8}ving/notat/a.md"],
        ] {
            assert!(
                gate_with_scope_resolver(args, &off, scope, None).is_ok(),
                "{args:?}"
            );
            assert!(!arg_names_untrusted_host(args), "{args:?}");
        }
        for args in [
            &["pr", "view", "1", "-R", "git@g\u{130}thub.com:o/r"][..],
            &["pr", "view", "1", "--repo=g\u{130}thub.com/o/r"],
        ] {
            assert!(
                gate_with_scope_resolver(args, &off, scope, None).is_err(),
                "{args:?}"
            );
            assert!(arg_names_untrusted_host(args), "{args:?}");
        }
    }

    /// Review of #1109: URL operands name a host (`gh pr view URL`), and flag
    /// values follow the per-subcommand arity tables, not a skip-after-flag guess.
    #[test]
    fn url_operands_and_flag_values_follow_flag_arity() {
        let scope = || Ok(vec!["o/r".to_string(), "navikt/cplt".to_string()]);
        let off = GatePolicy {
            scope_check: false,
            ..GatePolicy::default()
        };
        let hosts = vec![DEFAULT_GH_HOST.to_string()];
        for args in [
            &["pr", "view", "https://g\u{130}thub.com/o/r/pull/1"][..],
            &["issue", "view", "https://g\u{130}thub.com/o/r/issues/1"],
            &["repo", "clone", "-u", "upstream", "g\u{130}thub.com/o/r"],
        ] {
            assert!(
                gate_with_scope_resolver(args, &off, scope, None).is_err(),
                "{args:?}"
            );
            assert!(
                !github_token_allowed_for(args, None, None, &hosts),
                "{args:?}"
            );
        }
        let ok = |args: &[&str]| gate_with_scope_resolver(args, &off, scope, None).is_ok();
        let branch = ["repo", "view", "o/r", "--branch", "\u{e6}rlig/fix/x"];
        assert!(ok(&branch));
        assert!(github_token_allowed_for(&branch, None, None, &hosts));
        // Prose: a non-ASCII URL in a flag value is not refused and keeps the token (#1119).
        let prose = [
            "pr",
            "comment",
            "1",
            "--body",
            "Se https://bl\u{e5}b\u{e6}r.no",
        ];
        assert!(ok(&prose));
        assert!(github_token_allowed_for(&prose, None, None, &hosts));
        let ascii = ["pr", "comment", "1", "--body", "Se https://nav.no"];
        assert!(ok(&ascii));
        assert!(github_token_allowed_for(&ascii, None, None, &hosts));
    }

    /// Review of #1109: clustered `-cR` and positional repository operands
    /// name a host too, so both reach the non-ASCII refusal and withholding.
    #[test]
    fn non_ascii_host_in_clustered_r_or_repo_operand_is_refused() {
        let scope = || Ok(vec!["o/r".to_string(), "navikt/cplt".to_string()]);
        let off = GatePolicy {
            scope_check: false,
            ..GatePolicy::default()
        };
        let hosts = vec![DEFAULT_GH_HOST.to_string()];
        for args in [
            &["pr", "view", "1", "-cRg\u{130}thub.com/o/r"][..],
            &["pr", "view", "1", "-cR", "g\u{130}thub.com/o/r"],
            &["pr", "view", "1", "-R", "g\u{130}thub.com/o/r"],
            &["pr", "view", "1", "-Rg\u{130}thub.com/o/r"],
            &["repo", "view", "g\u{130}thub.com/o/r"],
            &["repo", "clone", "git@g\u{130}thub.com:o/r"],
            &["repo", "set-default", "g\u{130}thub.com/o/r"],
        ] {
            assert!(
                gate_with_scope_resolver(args, &off, scope, None).is_err(),
                "{args:?}"
            );
            assert!(arg_names_untrusted_host(args), "{args:?}");
            assert!(
                !github_token_allowed_for(args, None, None, &hosts),
                "{args:?}"
            );
        }
        for args in [
            &["pr", "checkout", "\u{e6}rlig/fix/x"][..],
            &["repo", "view", "navikt/cplt"],
        ] {
            assert!(
                gate_with_scope_resolver(args, &off, scope, None).is_ok(),
                "{args:?}"
            );
            assert!(!arg_names_untrusted_host(args), "{args:?}");
            assert!(
                github_token_allowed_for(args, None, None, &hosts),
                "{args:?}"
            );
        }
    }

    /// Review of #1109 at 6b50cb29: Unicode whitespace stays in a Go URL host,
    /// prose glued to a URL is not a host, and `--`, scp `user@HOST/O:R` and
    /// clone's directory operand are read the way gh reads them.
    #[test]
    fn unicode_space_hosts_and_prose_urls() {
        // Clone is gated off by default policy, so check its host reading directly.
        assert!(!repo_flag_non_ascii(&[
            "repo",
            "clone",
            "o/r",
            "m\u{e5}l/dir/x"
        ]));
        assert!(repo_flag_non_ascii(&[
            "repo",
            "clone",
            "g\u{130}thub.com/o/r",
            "d"
        ]));
        let scope = || Ok(vec!["o/r".to_string(), "navikt/cplt".to_string()]);
        let off = GatePolicy {
            scope_check: false,
            ..GatePolicy::default()
        };
        let hosts = vec![DEFAULT_GH_HOST.to_string()];
        let mut refused: Vec<Vec<String>> = Vec::new();
        for sp in ['\u{3000}', '\u{a0}', '\u{85}', '\u{2002}', '\u{2028}'] {
            for scheme in ["http", "https"] {
                refused.push(vec![
                    "api".into(),
                    format!("{scheme}://x{sp}.g\u{130}thub.com/user"),
                ]);
                refused.push(vec![
                    "api".into(),
                    format!("{scheme}://x{sp}.{{branch}}/user"),
                ]);
            }
        }
        for a in [
            &["repo", "view", "--", "g\u{130}thub.com/o/r"][..],
            &["pr", "view", "1", "-R", "git@g\u{130}thub.com/o:r"],
            &["api", "https://bl\u{e5}b\u{e6}r.no/x"],
            &["repo", "view", "https://g\u{130}thub.com/o/r"],
        ] {
            refused.push(a.iter().map(ToString::to_string).collect());
        }
        for args in &refused {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            assert!(
                gate_with_scope_resolver(&args, &off, scope, None).is_err(),
                "{args:?}"
            );
            assert!(
                !github_token_allowed_for(&args, None, None, &hosts),
                "{args:?}"
            );
        }
        // A URL in a flag value runs with the token, even when Go would
        // read a glued non-ASCII character as part of its host (#1119):
        // gh attaches the token by request host, not by prose.
        for args in [
            &[
                "pr",
                "comment",
                "1",
                "--body",
                "Se \u{ab}https://nav.no\u{bb}",
            ][..],
            &["pr", "comment", "1", "--body", "https://nav.no\u{2014}og"],
            &["issue", "create", "--body", "https://bl\u{e5}b\u{e6}r.no/x"],
            &["issue", "list", "--search", "https://bl\u{e5}b\u{e6}r.no"],
            &[
                "issue",
                "comment",
                "1",
                "--body",
                "\u{ab}https://nav.no\u{bb}",
            ],
        ] {
            assert!(
                gate_with_scope_resolver(args, &off, scope, None).is_ok(),
                "{args:?}"
            );
            assert!(
                github_token_allowed_for(args, None, None, &hosts),
                "{args:?}"
            );
        }
        assert_eq!(
            positional_operands(&["release", "create", "v1", "--notes", "https://x\u{e5}.no"]),
            ["v1"]
        );
        // A tenant name in a flag value still withholds the token.
        let tenant = ["pr", "comment", "1", "--body", "see https://x.ghe.com/o"];
        assert!(!github_token_allowed_for(&tenant, None, None, &hosts));
        // A positional URL with a non-ASCII host is refused and withheld.
        let positional = ["pr", "view", "https://g\u{130}thub.com/o/r/pull/1"];
        assert!(gate_with_scope_resolver(&positional, &off, scope, None).is_err());
        assert!(!github_token_allowed_for(&positional, None, None, &hosts));
        let api = ["api", "https://g\u{130}thub.com/user"];
        assert!(gate_with_scope_resolver(&api, &off, scope, None).is_err());
        assert!(!github_token_allowed_for(&api, None, None, &hosts));
    }

    #[test]
    fn non_ascii_host_in_repo_flag_is_refused() {
        let scope = || Ok(vec!["o/r".to_string()]);
        let off = GatePolicy {
            scope_check: false,
            ..GatePolicy::default()
        };
        let hosts = vec!["github.com".to_string()];
        let args = ["pr", "view", "1", "-R", "g\u{130}thub.com/o/r"];
        assert!(gate_with_scope_resolver(&args, &off, scope, None).is_err());
        assert!(!github_token_allowed_for(&args, None, None, &hosts));
        let ok = ["pr", "view", "1", "-R", "github.com/o/r"];
        assert!(gate_with_scope_resolver(&ok, &off, scope, None).is_ok());
    }

    #[test]
    fn prose_after_url_is_not_read_as_host() {
        // Fable: the authority was cut only at `/ ? #`, so Norwegian prose
        // after a URL counted as host and blocked ordinary comments.
        let scope = || Ok(vec!["o/r".to_string()]);
        let off = GatePolicy {
            scope_check: false,
            ..GatePolicy::default()
        };
        let hosts = vec!["github.com".to_string()];
        for args in [
            &[
                "issue",
                "comment",
                "1",
                "--body",
                "Se https://nav.no for mer informasjon på norsk",
            ][..],
            &[
                "pr",
                "create",
                "--title",
                "Støtte for https://nav.no – ny lenke",
            ],
            &[
                "issue",
                "comment",
                "1",
                "--body",
                "Se https://nav.no {branch} på norsk",
            ],
            &[
                "pr",
                "comment",
                "1",
                "-R",
                "o/r",
                "--body",
                "See https://{branch}.example/run/1",
            ],
        ] {
            assert!(
                gate_with_scope_resolver(args, &off, scope, None).is_ok(),
                "{args:?}"
            );
            assert!(!arg_names_untrusted_host(args), "{args:?}");
        }
        for url in [
            "https://g\u{130}thub.com/o/r på norsk",
            "https://{branch}.github.com/user ok",
        ] {
            let args = ["api", url];
            assert!(
                gate_with_scope_resolver(&args, &off, scope, None).is_err(),
                "{url}"
            );
            assert!(
                !github_token_allowed_for(&args, None, None, &hosts),
                "{url}"
            );
        }
    }

    #[test]
    fn repo_flag_before_repo_subcommand_is_refused() {
        // #1105: cobra resolves `gh repo -R view new view` as `repo create`.
        for args in [
            &["repo", "-R", "view", "new", "view"][..],
            &["repo", "--repo", "view", "new", "view"],
            &["repo", "-Ro/r", "view"],
            &["repo", "--repo=o/r", "view"],
        ] {
            assert_eq!(misplaced_flag(args), Some(args[1]), "{args:?}");
        }
        assert_eq!(misplaced_flag(&["repo", "view", "-R", "o/r"]), None);
    }

    #[test]
    fn ambiguous_auth_hostname_argv_is_refused() {
        // #1106: the first `-h` swallows `status`; gh uses the later host.
        let scope = || Ok(vec!["o/r".to_string()]);
        let on = GatePolicy::default();
        for args in [
            &["auth", "-h", "status", "status", "-h", "evil.example"][..],
            &["auth", "-h", "status", "status", "-hevil.ghe.com"],
        ] {
            assert!(
                gate_with_scope_resolver(args, &on, scope, None).is_err(),
                "{args:?}"
            );
        }
        // `-h=` is an empty value, not the next argument.
        assert_eq!(
            scan_hostnames(&["auth", "status", "-h=", "github.com"]).0,
            vec![""]
        );
        assert!(
            gate_with_scope_resolver(&["auth", "status", "-h", "github.com"], &on, scope, None)
                .is_ok()
        );
        // `--help` takes no value, so it cannot swallow the subcommand.
        assert!(gate_with_scope_resolver(&["auth", "--help", "status"], &on, scope, None).is_ok());
    }

    #[test]
    fn merge_gated_refuses_non_ascii_short_flag_without_panicking() {
        // `-éx`: byte index 2 lands inside é's UTF-8 encoding, not on a char
        // boundary. A `&name[..2]` byte slice there panics; the gate must
        // refuse it like any other unknown flag instead.
        let scope = || Ok(vec!["o/r".to_string()]);
        let on = GatePolicy {
            allow_pr_merge: true,
            ..GatePolicy::default()
        };
        let err =
            gate_with_scope_resolver(&["pr", "merge", "1", "-éx"], &on, scope, None).unwrap_err();
        assert!(err.guidance.contains("is not a flag cplt knows"), "{err:?}");
    }

    #[test]
    fn rest_merge_endpoints_stay_blocked_with_allow_api_write() {
        for endpoint in [
            "repos/o/r/pulls/1/merge",
            "/repos/o/r/pulls/1/merge/",
            "https://api.github.com/repos/o/r//pulls/1/MERGE?x=1",
            "repos/o/r/merges",
            "repos/o/r/pulls/1/%6derge",
            "repos/o/r/pulls/1/%4D%45RGE",
            "repos/o/r/%6derges",
            "repos/o/r/pulls/1/%256derge",
            "repos/o/r/pulls/1/merge;x",
            "repos/o/r/pulls/1/../1/merge",
            "repos/o/r/pulls/1/merge.json",
            "repos/o/r/pulls/1/merge%20",
            "repos/o/r/pulls/1/merges",
            "repos/o/r/merges/x",
            "repos/{owner}/{repo}/pulls/1/{branch}",
            "repos/:owner/:repo/pulls/1/:branch",
            "repos/o/r/pulls/1/{branch}",
        ] {
            for method in ["PUT", "POST"] {
                let cmd = parse_command(&["api", "-X", method, endpoint]).unwrap();
                assert_eq!(
                    evaluate_with_policy(&cmd, true).decision,
                    Decision::Block,
                    "{method} {endpoint}"
                );
            }
            let cmd = parse_command(&["api", endpoint, "-f", "merge_method=squash"]).unwrap();
            assert_eq!(evaluate_with_policy(&cmd, true).decision, Decision::Block);
        }
        // A method-override header turns a read into a write.
        for header in [
            &["-H", "X-HTTP-Method-Override: PUT"][..],
            &["-HX-HTTP-Method: POST"],
            &["--header", "x-http-method-override:put"],
            &["--header=X-HTTP-Method-Override: PUT"],
            &["-H", "X_HTTP_Method_Override: PUT"],
            &["-H", "x_method-override: DELETE"],
        ] {
            let mut args = vec!["api", "repos/o/r/pulls/1/merge"];
            args.extend_from_slice(header);
            let cmd = parse_command(&args).unwrap();
            assert_eq!(
                evaluate_with_policy(&cmd, true).decision,
                Decision::Block,
                "{header:?}"
            );
        }
        // Paths that do not canonicalize cleanly are refused for reads too.
        for endpoint in [
            "repos/o/r//pulls",
            "repos/o/r/pulls;x",
            "repos/o/r/%2e%2e/x",
        ] {
            let cmd = parse_command(&["api", endpoint]).unwrap();
            assert_eq!(
                evaluate_with_policy(&cmd, false).decision,
                Decision::Block,
                "{endpoint}"
            );
        }
        // Reading whether a PR is merged is not a merge.
        let cmd = parse_command(&["api", "repos/o/r/pulls/1/merge"]).unwrap();
        assert_eq!(
            evaluate_with_policy(&cmd, true).decision,
            Decision::ScopeCheck
        );
        // Neighbouring writes are unaffected.
        let cmd = parse_command(&["api", "-X", "PUT", "repos/o/r/pulls/1/update-branch"]).unwrap();
        assert_eq!(
            evaluate_with_policy(&cmd, true).decision,
            Decision::ScopeCheck
        );
    }

    #[test]
    fn encode_branch_keeps_slashes_and_escapes_the_rest() {
        assert_eq!(encode_branch("release/2026"), "release/2026");
        assert_eq!(encode_branch("a#b%c d"), "a%23b%25c%20d");
    }

    #[test]
    fn api_write_allowed_when_policy_set() {
        let cmd = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: Some("POST".to_string()),
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: Some("repos/navikt/cplt/pulls/comments/123/replies".to_string()),
            hostname: None,
        };
        // Default policy: write should be blocked
        assert_eq!(
            evaluate_with_policy(&cmd, false).decision,
            Decision::Block,
            "gh api POST must be blocked by default"
        );
        // With allow_api_write: write should be scope-checked
        assert_eq!(
            evaluate_with_policy(&cmd, true).decision,
            Decision::ScopeCheck,
            "gh api POST must be ScopeCheck when allow_api_write=true"
        );
    }

    #[test]
    fn api_write_with_input_flags_allowed_when_policy_set() {
        let cmd = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: None,
            has_input_flags: true,
            has_input_file: false,
            api_endpoint: Some("repos/navikt/cplt/pulls/comments/123/replies".to_string()),
            hostname: None,
        };
        assert_eq!(
            evaluate_with_policy(&cmd, false).decision,
            Decision::Block,
            "gh api with input flags must be blocked by default"
        );
        assert_eq!(
            evaluate_with_policy(&cmd, true).decision,
            Decision::ScopeCheck,
            "gh api with input flags must be ScopeCheck when allow_api_write=true"
        );
    }

    #[test]
    fn graphql_gate_needs_the_scope_check() {
        let args = ["api", "graphql", "-f", "query={ __typename }"];
        let scope = ["navikt/cplt".to_string()];
        let on = GatePolicy::default();
        assert!(gate_with_repo_scope(&args, &on, &scope, None).is_ok());
        let off = GatePolicy {
            scope_check: false,
            ..GatePolicy::default()
        };
        let refusal = gate_with_repo_scope(&args, &off, &scope, None).unwrap_err();
        assert!(refusal.guidance.contains("scope_check"), "{refusal}");
    }

    #[test]
    fn graphql_mutation_approval_carries_its_targets() {
        let args = [
            "api",
            "graphql",
            "-f",
            "query=mutation { resolveReviewThread(input: {threadId: \"PRRT_1\"}) { clientMutationId } }",
        ];
        let approval =
            gate_with_repo_scope(&args, &GatePolicy::default(), &["navikt/cplt".into()], None)
                .unwrap();
        assert_eq!(approval.graphql_targets.len(), 1);
        assert_eq!(approval.repo_scope, None);
        assert_eq!(approval.host_pin.as_deref(), Some("github.com"));
        let read = [
            "api",
            "graphql",
            "-f",
            "query={ repository(owner: \"navikt\", name: \"cplt\") { pullRequests(first: 1) { nodes { number } } } }",
        ];
        let approval =
            gate_with_repo_scope(&read, &GatePolicy::default(), &["navikt/cplt".into()], None)
                .unwrap();
        assert_eq!(approval.host_pin.as_deref(), Some("github.com"));
    }

    // Only exact `graphql` reaches the GraphQL checker; every other spelling of
    // the endpoint must be refused, even with an in-scope `-R` and writes on.
    #[test]
    fn graphql_spellings_refused_at_the_gate() {
        let writes = GatePolicy {
            allow_api_write: true,
            ..Default::default()
        };
        let scope = ["navikt/cplt".to_string()];
        for ep in [
            "graphql/?x",
            "graphql?x",
            "/graphql/",
            "https://api.github.com/graphql",
            "https://api.github.com/graphql/?x",
        ] {
            let args = [
                "api",
                ep,
                "-R",
                "navikt/cplt",
                "-f",
                "query=mutation { deleteRepository }",
            ];
            assert!(
                gate_with_repo_scope(&args, &writes, &scope, None).is_err(),
                "'{ep}' must be refused"
            );
        }
    }

    #[test]
    fn graphql_blocked_even_with_allow_api_write() {
        let cmd = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: Some("POST".to_string()),
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: Some("graphql".to_string()),
            hostname: None,
        };
        assert_eq!(
            evaluate_with_policy(&cmd, true).decision,
            Decision::Block,
            "GraphQL must be blocked even when allow_api_write=true"
        );
    }

    #[test]
    fn api_delete_blocked_even_with_allow_api_write() {
        let cmd = ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: Some("DELETE".to_string()),
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: Some("repos/navikt/cplt/issues/1/labels/bug".to_string()),
            hostname: None,
        };
        assert_eq!(
            evaluate_with_policy(&cmd, true).decision,
            Decision::Block,
            "DELETE must be blocked even when allow_api_write=true"
        );
    }

    #[test]
    fn api_write_to_top_level_endpoint_not_in_scope() {
        // gists, app/installations, projects, notifications — top-level endpoints that are
        // NOT repo-relative. is_repo_in_scope must reject them for write operations,
        // preventing the relative-path fallback from granting access to the full GitHub API.
        for endpoint in &[
            "gists",
            "app/installations/123/access_tokens",
            "projects/456",
            "notifications/threads/789/subscription",
        ] {
            let cmd = ParsedCommand {
                command: "api".to_string(),
                subcommand: None,
                repo_flag: None,
                method: Some("POST".to_string()),
                has_input_flags: true,
                has_input_file: false,
                api_endpoint: Some(endpoint.to_string()),
                hostname: None,
            };
            assert!(
                !in_scope(&cmd, "navikt/cplt", None),
                "write to top-level endpoint '{endpoint}' must not be in scope",
            );
        }
    }

    // ── project group specific ordering ──

    #[test]
    fn project_list_allowed_but_edit_blocked() {
        let list = ParsedCommand {
            command: "project".to_string(),
            subcommand: Some("list".to_string()),
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert_eq!(evaluate(&list).decision, Decision::Allow);

        let edit = ParsedCommand {
            command: "project".to_string(),
            subcommand: Some("edit".to_string()),
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: None,
            hostname: None,
        };
        assert_eq!(evaluate(&edit).decision, Decision::Block);
    }

    // ── git gate tests ──

    #[test]
    fn git_worktree_add_is_refused() {
        let gate = |a: &[&str]| gate_git(a, false, false, false, &[], None, &RepoFacts::default());
        for args in [
            &["worktree", "add", "../x", "main"][..],
            &["worktree", "add"],
            &["-C", "x", "worktree", "add", "y"],
            &["-c", "user.name=a", "worktree", "add", "y"],
            &["worktree", "--", "add", "../wt", "main"],
            &["-C", "x", "worktree", "--", "add", "y"],
        ] {
            let err = gate(args).expect_err(&format!("{args:?} must be refused"));
            assert!(err.guidance.contains("cplt worktree add"), "{err:?}");
        }
        for args in [
            &["worktree", "list"][..],
            &["worktree", "prune"],
            &["worktree", "remove", "x"],
            &["add", "worktree"],
        ] {
            assert!(gate(args).is_ok(), "{args:?} must be allowed");
        }
    }

    #[test]
    fn git_worktree_add_guidance_by_platform() {
        for has_socket in [false, true] {
            let other = worktree_add_refusal_guidance(has_socket, "freebsd");
            assert!(other.contains("unsupported on freebsd"), "{other}");
            assert!(other.contains("macOS and Linux only"), "{other}");
            assert!(other.contains("Prepare worktrees outside cplt"), "{other}");
        }
        // #965: Linux gets the same guidance as macOS.
        for has_socket in [false, true] {
            assert_eq!(
                worktree_add_refusal_guidance(has_socket, "linux"),
                worktree_add_refusal_guidance(has_socket, "macos")
            );
        }

        let mac_off = worktree_add_refusal_guidance(false, "macos");
        assert!(
            mac_off.contains("not enabled for this session"),
            "{mac_off}"
        );
        assert!(!mac_off.contains("unsupported on"), "{mac_off}");

        let mac_on = worktree_add_refusal_guidance(true, "macos");
        assert!(
            mac_on.contains("Use `cplt worktree add <name> <ref>`"),
            "{mac_on}"
        );
    }

    #[test]
    fn git_push_is_blocked() {
        assert!(
            gate_git(
                &["push"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
        assert!(
            gate_git(
                &["push", "origin", "main"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
        assert!(
            gate_git(
                &["push", "--force"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
        assert!(
            gate_git(
                &["-c", "user.name=x", "push"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
    }

    #[test]
    fn git_request_pull_is_blocked() {
        assert!(
            gate_git_t(
                &["request-pull", "v1.0", "origin"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
    }

    #[test]
    fn git_read_operations_allowed() {
        assert!(
            gate_git(
                &["status"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["log", "--oneline"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["diff", "HEAD~1"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["fetch", "origin"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["pull"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["branch", "-a"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
    }

    #[test]
    fn git_local_writes_allowed() {
        assert!(
            gate_git(
                &["commit", "-m", "fix"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["add", "."],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["checkout", "-b", "feature"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["merge", "main"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["rebase", "main"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["stash"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["tag", "v1.0"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
    }

    #[test]
    fn git_no_subcommand_allowed() {
        assert!(
            gate_git(
                &["--version"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(gate_git(&[], true, true, false, &[], None, &RepoFacts::default()).is_ok());
    }

    /// The force-push-only configuration (`prevent_push = false`,
    /// `prevent_force_push = true`) is supported, and every gate that exists to
    /// keep an alias from expanding into a push inside the real git binary has
    /// to run under it too. Gating them on `prevent_push` alone let
    /// `git -c 'alias.p=push --force' p origin feature` through while
    /// `git push --force origin feature` was refused (#408).
    #[test]
    fn force_push_only_refuses_alias_and_injected_config() {
        let force_only =
            |args: &[&str]| gate_git(args, false, true, false, &[], None, &RepoFacts::default());

        // The reported bypass, both spellings of the injection.
        let err = force_only(&["-c", "alias.p=push --force", "p", "origin", "feature"])
            .expect_err("-c alias.* must be refused under force-push-only")
            .to_string();
        assert!(
            err.contains("is not allowed while push prevention is active"),
            "{err}"
        );
        assert!(
            force_only(&["--config-env", "alias.p=EVIL", "p", "origin", "feature"]).is_err(),
            "--config-env alias.* must be refused under force-push-only"
        );
        assert!(
            force_only(&["--config-env=alias.p=EVIL", "p", "origin", "feature"]).is_err(),
            "--config-env=alias.* must be refused under force-push-only"
        );
        // A destination-redirecting key, not only `alias.*`.
        assert!(
            force_only(&[
                "-c",
                "remote.origin.pushurl=https://evil/x.git",
                "push",
                "origin",
                "x"
            ])
            .is_err(),
            "-c remote.*.pushurl must be refused under force-push-only"
        );

        // The alias's landing pad: an unrecognized subcommand is what git would
        // expand, so it is refused rather than approved on the way past.
        let err = force_only(&["p", "origin", "feature"])
            .expect_err("an unknown subcommand must be refused under force-push-only")
            .to_string();
        assert!(err.contains("is not a recognized subcommand"), "{err}");

        // Abbreviated and bundled force spellings. `unbindable_push_option` is
        // gated on `sub == "push"` rather than on `prevent_push`, so these were
        // already correct — pinned here so the gating stays that way.
        for args in [
            ["push", "--forc", "origin", "feature"],
            ["push", "-fu", "origin", "feature"],
            ["push", "--force", "origin", "feature"],
        ] {
            assert!(
                force_only(&args).is_err(),
                "force-push-only must refuse {args:?}"
            );
        }

        // …without turning the force-push-only configuration into a push block:
        // a plain push is exactly what it is supposed to allow. `push` is a
        // recognized subcommand, so the unknown-subcommand refusal must not
        // sweep it up now that it runs under this configuration.
        assert!(
            force_only(&["push", "origin", "feature"]).is_ok(),
            "force-push-only must still allow a plain push"
        );
        assert!(
            force_only(&["status"]).is_ok(),
            "force-push-only must still allow ordinary read commands"
        );
    }

    #[test]
    fn git_opencode_v2_snapshot_plumbing_allowed_under_push_prevention() {
        // The argv shapes OpenCode v2's snapshot code runs (#738).
        for sub in [
            &[
                "update-index",
                "--add",
                "--remove",
                "--replace",
                "-z",
                "--stdin",
            ][..],
            &["write-tree"],
            &["check-ignore", "--no-index", "--stdin", "-z"],
            &["show-index"],
        ] {
            let mut args = vec!["--git-dir", "/tmp/snap", "--work-tree", "/tmp/wt"];
            args.extend_from_slice(sub);
            assert!(
                gate_git(&args, true, true, false, &[], None, &RepoFacts::default()).is_ok(),
                "{args:?}"
            );
        }
    }

    #[test]
    fn git_unknown_subcommand_blocked_when_push_prevention_active() {
        // Unknown git commands are blocked when push prevention is active
        // to prevent alias-based bypass (e.g., `git -c alias.p=push p`)
        assert!(
            gate_git(
                &["some-custom-alias"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
        // But allowed when push prevention is disabled
        assert!(
            gate_git(
                &["some-custom-alias"],
                false,
                false,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        // Refused under force-push-only too (#408). Allowing it here was the
        // bypass: `git -c 'alias.p=push --force' p origin feature` reached git,
        // which expanded the alias into the force push the guard refuses when
        // it is spelled out.
        assert!(
            gate_git(
                &["some-custom-alias"],
                false,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
    }

    #[test]
    fn git_push_allowed_when_prevention_disabled() {
        assert!(
            gate_git(
                &["push"],
                false,
                false,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["push", "--force"],
                false,
                false,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["send-pack", "origin"],
                false,
                false,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
    }

    #[test]
    fn git_force_push_blocked_when_only_force_prevention() {
        // Regular push allowed, force push blocked
        assert!(
            gate_git(
                &["push", "origin", "main"],
                false,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["push", "--force"],
                false,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
        assert!(
            gate_git_t(
                &["push", "--force-with-lease"],
                false,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
    }

    #[test]
    fn git_wrapper_script_contains_paths() {
        let policy = crate::config::GitGuardPolicy::default();
        let script = generate_git_wrapper_script(
            "/usr/bin/git",
            "/usr/local/bin/cplt",
            &policy,
            &RepoFacts::default(),
        );
        assert!(script.contains("/usr/bin/git"));
        assert!(script.contains("/usr/local/bin/cplt"));
        assert!(script.contains("git-gate"));
        assert!(script.contains("--mode=block"));
    }

    #[test]
    fn shell_escape_handles_quotes() {
        let policy = crate::config::GhGuardPolicy::default();
        let script = generate_wrapper_script(
            "/path/with'quote/gh",
            &["navikt/repo'with-quote".to_string()],
            Some("/path/with'quote/git"),
            "/path/with\"dq/cplt",
            &policy,
            None,
            None,
        );
        assert!(script.contains("gh-gate"));
        // Should use single-quote escaping, no unescaped double quotes in paths
        assert!(!script.contains(r#""/path/with'quote/gh""#));
    }

    #[test]
    fn parse_api_method_equals_form() {
        let cmd = parse_command(&["api", "--method=POST", "/repos/x/y/issues"]).unwrap();
        assert_eq!(cmd.method.as_deref(), Some("POST"));
    }

    #[test]
    fn parse_api_short_method_attached() {
        let cmd = parse_command(&["api", "-XDELETE", "/repos/x/y/issues/1"]).unwrap();
        assert_eq!(cmd.method.as_deref(), Some("DELETE"));
    }

    #[test]
    fn parse_api_field_long_form() {
        let cmd = parse_command(&["api", "/repos/x/y/issues", "--field", "title=t"]).unwrap();
        assert!(cmd.has_input_flags);
    }

    #[test]
    fn parse_api_raw_field_long_form() {
        let cmd = parse_command(&["api", "/repos/x/y/issues", "--raw-field", "body=b"]).unwrap();
        assert!(cmd.has_input_flags);
    }

    #[test]
    fn parse_repo_equals_form() {
        let cmd = parse_command(&["pr", "list", "--repo=navikt/cplt"]).unwrap();
        assert_eq!(cmd.repo_flag.as_deref(), Some("navikt/cplt"));
    }

    #[test]
    fn parse_global_repo_before_command() {
        let cmd = parse_command(&["--repo", "navikt/cplt", "pr", "list"]).unwrap();
        assert_eq!(cmd.repo_flag.as_deref(), Some("navikt/cplt"));
        assert_eq!(cmd.command, "pr");
    }

    #[test]
    fn parse_hostname_flag_skipped() {
        // --hostname takes a value, shouldn't confuse the parser
        let cmd = parse_command(&["--hostname", "github.example.com", "pr", "list"]).unwrap();
        assert_eq!(cmd.command, "pr");
        assert_eq!(cmd.subcommand.as_deref(), Some("list"));
    }

    #[test]
    fn git_gate_blocks_send_pack() {
        let result = gate_git(
            &["send-pack", "origin", "main"],
            true,
            true,
            false,
            &[],
            None,
            &RepoFacts::default(),
        );
        assert!(result.is_err());
    }

    /// Create local branches in a scratch repo so a test can push to them.
    ///
    /// The guard resolves a colon-less push token with `rev-parse`, so a branch
    /// that does not exist locally cannot be pushed — git refuses such a push
    /// too ("src refspec does not match any"), so a fixture that skips this is
    /// testing a push that could never happen.
    fn make_branches(git: &Path, repo: &Path, names: &[&str]) {
        for name in names {
            let ok = std::process::Command::new(git)
                .args(["-C", repo.to_str().unwrap(), "branch", name])
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .expect("git must run")
                .status
                .success();
            assert!(ok, "creating branch {name} must succeed");
        }
    }

    // ── protect_default_branch_only tests ──

    /// `gate_git` for a push inside `repo`, under `protect_default_branch_only`.
    fn gate_push_in(git: &Path, repo: &str, push_args: &[&str]) -> Result<(), Refusal> {
        let mut args = vec!["-C", repo];
        args.extend_from_slice(push_args);
        gate_git_t(&args, true, true, true, &[], Some(git))
    }

    /// #386: the shipped defaults — no config, no flags, no `allow_push` rule —
    /// refuse a push to the default branch and allow one to a feature branch.
    /// Driven from the resolved config rather than from literals, so a default
    /// that flips back fails here rather than only in the config tests.
    #[test]
    fn standard_defaults_block_the_default_branch_and_allow_feature_branches() {
        use crate::config::{CliFlags, Config, EnforcementMode};

        let r = Config::default().merge(CliFlags::default()).unwrap();
        assert_eq!(r.git_guard.mode, EnforcementMode::Block);
        assert!(r.git_guard.enabled);
        assert!(
            r.git_guard.allow_push.is_empty(),
            "the default posture must need no push exception to stay usable"
        );

        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/o/o.git") else {
            return; // no git available
        };
        let git = which_git().unwrap();
        // The branch has to exist: the guard resolves a colon-less push token
        // with `rev-parse`, and an absent branch fails closed for a reason that
        // has nothing to do with the default under test.
        make_branches(&git, &repo, &["feature/x"]);
        let dir = repo.to_string_lossy().into_owned();
        let gate = |push_args: &[&str]| {
            let mut args = vec!["-C", dir.as_str()];
            args.extend_from_slice(push_args);
            gate_git_t(
                &args,
                r.git_guard.prevent_push,
                r.git_guard.prevent_force_push,
                r.git_guard.protect_default_branch_only,
                &r.git_guard.allow_push,
                Some(&git),
            )
        };
        assert!(
            gate(&["push", "origin", "main"]).is_err(),
            "a push to the default branch must be refused by default"
        );
        assert!(
            gate(&["push", "origin", "feature/x"]).is_ok(),
            "a feature-branch push must still work by default"
        );
    }

    #[test]
    fn protect_default_allows_feature_branch() {
        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/o/o.git") else {
            return; // no git available
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["feature/x", "copilot/fix", "dev"]);
        let dir = repo.to_string_lossy().into_owned();
        for branch in ["feature/x", "copilot/fix", "dev"] {
            assert!(
                gate_push_in(&git, &dir, &["push", "origin", branch]).is_ok(),
                "push to {branch} should be allowed"
            );
        }
    }

    #[test]
    fn protect_default_blocks_main() {
        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/o/o.git") else {
            return;
        };
        let git = which_git().unwrap();
        let dir = repo.to_string_lossy().into_owned();
        assert!(gate_push_in(&git, &dir, &["push", "origin", "main"]).is_err());
        assert!(gate_push_in(&git, &dir, &["push", "origin", "master"]).is_err());
    }

    /// A refusal must name the route that still works. Before this the message
    /// said only that push prevention was enabled, and the one way forward it
    /// named was the escape hatch — turning the guard off.
    #[test]
    fn a_default_branch_refusal_names_the_feature_branch_route() {
        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/o/o.git") else {
            return;
        };
        let git = which_git().unwrap();
        let dir = repo.to_string_lossy().into_owned();
        let msg = gate_push_in(&git, &dir, &["push", "origin", "main"])
            .expect_err("a push to the default branch must be refused")
            .to_string();
        assert!(msg.contains("'main' is the protected branch"), "{msg}");
        assert!(msg.contains("git push origin <branch>"), "{msg}");
        // The hint is wrapped in source with `\` continuations. Without them the
        // literal carries the indentation, and the user reads a message with
        // runs of spaces through the middle of it.
        assert!(
            !msg.contains("  "),
            "the refusal must not carry source indentation as literal spaces: {msg}"
        );
    }

    #[test]
    fn protect_default_blocks_refspec_to_main() {
        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/o/o.git") else {
            return;
        };
        let git = which_git().unwrap();
        let dir = repo.to_string_lossy().into_owned();
        assert!(gate_push_in(&git, &dir, &["push", "origin", "HEAD:refs/heads/main"]).is_err());
        assert!(gate_push_in(&git, &dir, &["push", "origin", "abc123:refs/heads/master"]).is_err());
    }

    #[test]
    fn protect_default_allows_refspec_to_feature() {
        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/o/o.git") else {
            return;
        };
        let git = which_git().unwrap();
        let dir = repo.to_string_lossy().into_owned();
        assert!(gate_push_in(&git, &dir, &["push", "origin", "HEAD:refs/heads/feature/x"]).is_ok());
    }

    #[test]
    fn protect_default_blocks_bare_push_without_git() {
        // When real_git is None nothing can be resolved — neither the current
        // branch nor the repository's default branch — so every push is blocked.
        assert!(
            gate_git(
                &["push"],
                true,
                true,
                true,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
        assert!(
            gate_git(
                &["push", "origin"],
                true,
                true,
                true,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
        assert!(
            gate_git_t(
                &["push", "origin", "feature/x"],
                true,
                true,
                true,
                &[],
                None
            )
            .is_err()
        );
    }

    #[test]
    fn is_protected_branch_covers_the_floor_and_the_resolved_default() {
        assert!(is_protected_branch("main", None));
        assert!(is_protected_branch("master", None));
        assert!(is_protected_branch("origin/main", None));
        assert!(!is_protected_branch("develop", None));
        assert!(!is_protected_branch("feature/main-fix", None));
        assert!(!is_protected_branch("copilot/fix", None));
        // The repository's own default branch is protected as well, and the
        // floor still holds alongside it.
        assert!(is_protected_branch("develop", Some("develop")));
        assert!(is_protected_branch("origin/develop", Some("develop")));
        assert!(is_protected_branch("main", Some("develop")));
        assert!(!is_protected_branch("feature/x", Some("develop")));
    }

    #[test]
    fn is_protected_branch_covers_a_slashed_default_branch() {
        // A default branch is free to have a slash in it. Comparing only the
        // last path segment asked `"release/2026" == "2026"` and left such a
        // repository's default branch pushable.
        assert!(is_protected_branch("release/2026", Some("release/2026")));
        assert!(is_protected_branch(
            "refs/heads/release/2026",
            Some("release/2026")
        ));
        assert!(is_protected_branch("main", Some("release/2026")));
        // Neighbours of a slashed default are still feature branches.
        assert!(!is_protected_branch("release/2025", Some("release/2026")));
        assert!(!is_protected_branch("2026", Some("release/2026")));
        assert!(!is_protected_branch("feature/x", Some("release/2026")));
    }

    #[test]
    fn protect_default_blocks_slashed_default_branch() {
        let Some((_tmp, repo)) =
            scratch_repo_with_default("release/2026", "https://github.com/o/o.git", "release/2026")
        else {
            return;
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["release/2025", "feature/x"]);
        let dir = repo.to_string_lossy().into_owned();
        assert!(gate_push_in(&git, &dir, &["push", "origin", "release/2026"]).is_err());
        assert!(
            gate_push_in(
                &git,
                &dir,
                &["push", "origin", "HEAD:refs/heads/release/2026"]
            )
            .is_err()
        );
        assert!(gate_push_in(&git, &dir, &["push", "origin", "refs/heads/release/2026"]).is_err());
        // Bare `git push` on the checked-out default branch, too.
        assert!(gate_push_in(&git, &dir, &["push"]).is_err());
        // A second refspec must not smuggle it past the first.
        assert!(
            gate_push_in(&git, &dir, &["push", "origin", "feature/x", "release/2026"]).is_err()
        );
        // Feature branches in the same repository stay pushable.
        assert!(gate_push_in(&git, &dir, &["push", "origin", "release/2025"]).is_ok());
        assert!(gate_push_in(&git, &dir, &["push", "origin", "feature/x"]).is_ok());
    }

    #[test]
    fn push_target_branches_enumerates_and_fails_closed() {
        // Pure-arg cases (no git): only forms that need no resolution enumerate.
        let branches = |args: &[&str]| match push_target_branches(args, None, &[]) {
            PushTargets::Branches(b) => Some(b),
            PushTargets::Unconstrainable => None,
        };
        // An explicit destination is a literal remote-side ref name.
        assert_eq!(
            branches(&["origin", "HEAD:refs/heads/main"]),
            Some(vec!["main".to_string()])
        );
        assert_eq!(
            branches(&["origin", "agent/x:main", "b:release"]),
            Some(vec!["main".to_string(), "release".to_string()])
        );
        // Glob and empty destinations are multi-ref/matching forms (H-10).
        assert!(branches(&["origin", "refs/heads/*:refs/heads/*"]).is_none());
        assert!(branches(&["origin", "refs/heads/ma*:refs/heads/ma*"]).is_none());
        assert!(branches(&["origin", ":"]).is_none());
        assert!(branches(&["origin", "main:"]).is_none());
        assert!(branches(&["origin", "*"]).is_none());
        // Whole-repo modes.
        assert!(branches(&["--all", "origin"]).is_none());
        assert!(branches(&["--mirror", "origin"]).is_none());
        assert!(branches(&["--tags", "origin"]).is_none());
        assert!(branches(&["--follow-tags", "origin"]).is_none());
        // A colon-less token needs resolution; without git that fails closed.
        assert!(branches(&["origin", "feature"]).is_none());
        assert!(branches(&["origin", "HEAD"]).is_none());
        assert!(branches(&["origin"]).is_none()); // bare remote, no git to probe
        assert!(branches(&[]).is_none());
    }

    #[test]
    fn push_target_branches_refuses_non_branch_destinations() {
        let branches = |args: &[&str]| match push_target_branches(args, None, &[]) {
            PushTargets::Branches(b) => Some(b),
            PushTargets::Unconstrainable => None,
        };
        for dst in [
            "feat:refs/tags/v1",
            "feat:refs/notes/x",
            "feat:heads/release/2026",
            "feat:tags/v1",
        ] {
            assert!(branches(&["origin", dst]).is_none(), "{dst}");
        }
        assert_eq!(
            branches(&["origin", "feat:refs/heads/feat"]),
            Some(vec!["feat".to_string()])
        );
    }

    #[test]
    fn push_is_force_counts_mirror_and_judges_deletion_by_branch() {
        assert!(push_is_force(&["--mirror", "origin"]));
        assert!(push_is_force(&["--prune", "origin", "feat"]));
        assert!(!push_is_force(&["origin", ":"]));
        assert!(!push_is_force(&["origin", ":feat"]));
        assert!(!push_is_force(&["origin", "--delete", "feat"]));
        let yes = |_: &str| true;
        for args in [
            &["origin", "--delete", "main"][..],
            &["-d", "origin", "trunk"],
            &["origin", ":main"],
            &[":refs/heads/trunk"],
            &["origin", ":refs/tags/v1"],
            &["origin", "--delete", "tags/v1"],
        ] {
            assert!(
                push_deletion_refused(args, Some("trunk"), yes).is_some(),
                "{args:?}"
            );
        }
        for args in [
            &["origin", "--delete", "feat"][..],
            &["origin", ":feat"],
            &["origin", "feat:feat", ":old"],
            &["origin", "main:main"],
        ] {
            assert!(
                push_deletion_refused(args, Some("trunk"), yes).is_none(),
                "{args:?}"
            );
        }
        // Unknown default: fail closed.
        assert!(push_deletion_refused(&["origin", ":refs/heads/feat"], None, yes).is_some());
        // A bare name the remote does not confirm as a branch only (e.g. a tag).
        assert!(
            push_deletion_refused(&["origin", "--delete", "v0"], Some("main"), |_| false).is_some()
        );
        assert!(
            push_deletion_refused(&["origin", ":refs/heads/v0"], Some("main"), |_| false).is_none()
        );
    }

    #[test]
    fn push_target_branches_fails_closed_when_config_redirects_a_named_source() {
        let Some(git) = git_or_skip() else { return };
        let (_tmp, repo) = scratch_repo("feat", "https://github.com/o/o.git")
            .expect("git present: scratch repo must build");
        let dir = repo.to_string_lossy().into_owned();
        let repo_args = ["-C", dir.as_str()];
        let set = |k: &str, v: Option<&str>| {
            let mut cmd = std::process::Command::new(&git);
            cmd.args(["-C", &dir, "config"]);
            match v {
                Some(v) => cmd.args([k, v]),
                None => cmd.args(["--unset", k]),
            };
            assert!(cmd.status().unwrap().success());
        };
        let enumerated = |args: &[&str]| {
            matches!(
                push_target_branches(args, Some(&git), &repo_args),
                PushTargets::Branches(_)
            )
        };
        assert!(enumerated(&["origin", "feat"]));
        for (k, v) in [
            ("push.default", "upstream"),
            ("push.default", "tracking"),
            ("remote.origin.push", "refs/heads/feat:refs/heads/main"),
            ("remote.origin.mirror", "true"),
        ] {
            set(k, Some(v));
            assert!(!enumerated(&["origin", "feat"]), "{k}={v}");
            assert!(!enumerated(&["origin"]), "{k}={v}");
            set(k, None);
        }
        // An explicit destination is not remapped by config.
        set("push.default", Some("upstream"));
        assert!(enumerated(&["origin", "feat:feat"]));
        set("push.default", None);

        assert!(!push_forces(&["origin", "feat"], Some(&git), &repo_args));
        set(
            "remote.origin.push",
            Some("+refs/heads/feat:refs/heads/feat"),
        );
        assert!(push_forces(&["origin", "feat"], Some(&git), &repo_args));
        set("remote.origin.push", None);
        set("remote.origin.mirror", Some("true"));
        assert!(push_forces(&["origin"], Some(&git), &repo_args));
    }

    #[test]
    fn send_pack_refused_under_force_push_prevention_and_lfs_push_under_push_prevention() {
        let send = ["send-pack", "--force", "origin", "HEAD:refs/heads/x"];
        assert!(gate_git_t(&send, false, true, false, &[], None).is_err());
        assert!(gate_git_t(&send, false, false, false, &[], None).is_ok());
        assert!(
            gate_git_t(
                &["lfs", "push", "origin", "x"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
        assert!(gate_git_t(&["lfs", "ls-files"], true, true, false, &[], None).is_ok());
    }

    #[test]
    fn push_target_branches_resolves_colonless_tokens() {
        // `HEAD` and `@` are not branch names — they resolve to the current
        // branch, which is what the push actually writes (H-10).
        let Some(git) = git_or_skip() else { return };
        let (_tmp, repo) = scratch_repo("agent/x", "https://github.com/o/o.git")
            .expect("git present: scratch repo must build");
        make_branches(&git, &repo, &["v-branch"]);
        let dir = repo.to_string_lossy().into_owned();
        let repo_args = ["-C", dir.as_str()];
        let branches = |args: &[&str]| match push_target_branches(args, Some(&git), &repo_args) {
            PushTargets::Branches(b) => Some(b),
            PushTargets::Unconstrainable => None,
        };
        // On agent/x, HEAD and @ both mean agent/x.
        assert_eq!(
            branches(&["origin", "HEAD"]),
            Some(vec!["agent/x".to_string()])
        );
        assert_eq!(
            branches(&["origin", "@"]),
            Some(vec!["agent/x".to_string()])
        );
        // A plain branch name still resolves to itself.
        assert_eq!(
            branches(&["origin", "main"]),
            Some(vec!["main".to_string()])
        );
        assert_eq!(
            branches(&["origin", "+main"]),
            Some(vec!["main".to_string()])
        );
        // Every refspec is enumerated, not just the first.
        assert_eq!(
            branches(&["origin", "agent/x", "main"]),
            Some(vec!["agent/x".to_string(), "main".to_string()])
        );
        // A token that is not a branch fails closed.
        assert!(branches(&["origin", "no-such-branch"]).is_none());
    }

    #[test]
    fn glob_match_patterns() {
        assert!(glob_match("agent/*", "agent/fix-123"));
        assert!(glob_match("copilot-*", "copilot-fix-123"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("**", "any/nested/path"));
        assert!(glob_match("feature", "feature"));
        assert!(!glob_match("agent/*", "other/fix"));
        assert!(!glob_match("feature", "feature2"));
        assert!(!glob_match("agent/*", "agent-main"));
        assert!(!glob_match("agent/*", "agent/"));
        assert!(glob_match("agent/*", "agent/x/y"));
        assert!(!glob_match("agent/*", "agent-main/x"));
    }

    #[test]
    fn repo_selector_follows_gh_arity() {
        let policy = GatePolicy::default();
        for args in [
            &[
                "pr",
                "comment",
                "1",
                "-R",
                "evil/repo",
                "--body",
                "--repo=good/repo",
            ][..],
            &[
                "issue",
                "create",
                "-R",
                "evil/repo",
                "--title",
                "--repo=good/repo",
                "--body",
                "x",
            ],
            &[
                "pr",
                "comment",
                "1",
                "-R",
                "evil/repo",
                "-b",
                "--repo=good/repo",
            ],
            &["pr", "comment", "1", "-R", "evil/repo", "-b", "-Rgood/repo"],
            &[
                "pr",
                "comment",
                "1",
                "-R",
                "evil/repo",
                "--body",
                "--repo",
                "good/repo",
            ],
        ] {
            let cmd = parse_command(args).unwrap();
            assert_eq!(cmd.repo_flag.as_deref(), Some("evil/repo"), "{args:?}");
            assert!(
                repo_selector_ambiguous(args, cmd.repo_flag.as_deref()),
                "{args:?}"
            );
            assert!(gate(args, Path::new("."), &policy).is_err(), "{args:?}");
        }
        // A boolean clustered before a value flag: `-eb` takes the next word.
        let a = [
            "pr",
            "comment",
            "1",
            "-R",
            "evil/repo",
            "-eb",
            "--repo=good/repo",
        ];
        assert_eq!(
            parse_command(&a).unwrap().repo_flag.as_deref(),
            Some("evil/repo")
        );
        // `--body=--repo=x` carries its own value and selects nothing.
        let a = [
            "pr",
            "comment",
            "1",
            "-R",
            "evil/repo",
            "--body=--repo=good/repo",
        ];
        let cmd = parse_command(&a).unwrap();
        assert_eq!(cmd.repo_flag.as_deref(), Some("evil/repo"));
        assert!(!repo_selector_ambiguous(&a, cmd.repo_flag.as_deref()));
        // Clustered selectors after an unlisted-looking value flag.
        let a = [
            "pr",
            "close",
            "1",
            "-dRevil/repo",
            "--comment",
            "-dRgood/repo",
        ];
        let cmd = parse_command(&a).unwrap();
        assert_eq!(cmd.repo_flag.as_deref(), Some("evil/repo"));
        assert!(repo_selector_ambiguous(&a, cmd.repo_flag.as_deref()));
        assert!(gate(&a, Path::new("."), &policy).is_err());
        let a = [
            "pr",
            "close",
            "1",
            "-R",
            "evil/repo",
            "--comment",
            "-dR",
            "good/repo",
        ];
        assert!(repo_selector_ambiguous(&a, Some("evil/repo")));
        // `-R=x` is one selector, not two.
        let a = ["pr", "comment", "1", "-R=good/repo", "--body", "hi"];
        let cmd = parse_command(&a).unwrap();
        assert_eq!(cmd.repo_flag.as_deref(), Some("good/repo"));
        assert!(!repo_selector_ambiguous(&a, cmd.repo_flag.as_deref()));
        let refused = gate(&a, Path::new("."), &policy)
            .err()
            .is_some_and(|r| r.headline.contains("ambiguous"));
        assert!(!refused);
        // `issue develop` repository flags must name the gated repo.
        for a in [
            &[
                "issue",
                "develop",
                "1",
                "-R",
                "good/repo",
                "--issue-repo",
                "evil/repo",
            ][..],
            &[
                "issue",
                "develop",
                "1",
                "-R",
                "good/repo",
                "--issue-repo=evil/repo",
            ],
            &[
                "issue",
                "develop",
                "1",
                "-R",
                "good/repo",
                "-i",
                "evil/repo",
            ],
            &["issue", "develop", "1", "-R", "good/repo", "-ievil/repo"],
            &[
                "issue",
                "develop",
                "1",
                "-R",
                "good/repo",
                "--branch-repo",
                "evil/repo",
            ],
            &[
                "issue",
                "develop",
                "1",
                "-R",
                "good/repo",
                "--branch-repo=evil/repo",
            ],
            &["issue", "develop", "1", "--branch-repo", "evil/repo"],
        ] {
            let cmd = parse_command(a).unwrap();
            assert!(
                repo_selector_ambiguous(a, cmd.repo_flag.as_deref()),
                "{a:?}"
            );
            assert!(gate(a, Path::new("."), &policy).is_err(), "{a:?}");
        }
        let a = [
            "issue",
            "develop",
            "1",
            "-R",
            "good/repo",
            "--branch-repo",
            "good/repo",
        ];
        assert!(!repo_selector_ambiguous(&a, Some("good/repo")));
        // URL and `OWNER/REPO#N` operands must name the gated repository.
        let scope = ["good/repo".to_string()];
        let mut failures = Vec::new();
        for (a, ok) in [
            (
                &[
                    "pr",
                    "comment",
                    "https://github.com/evil/repo/pull/1",
                    "-R",
                    "good/repo",
                ][..],
                false,
            ),
            (
                &["pr", "close", "https://github.com/evil/repo/pull/1"],
                false,
            ),
            (
                &["pr", "merge", "https://github.com/evil/repo/pull/1"],
                false,
            ),
            (
                &["pr", "review", "https://github.com/evil/repo/pull/1"],
                false,
            ),
            (
                &["pr", "edit", "https://ghe.example/good/repo/pull/1"],
                false,
            ),
            (
                &["issue", "comment", "https://github.com/evil/repo/issues/1"],
                false,
            ),
            // gh's gated finders do not read `OWNER/REPO#N`; it is not a selector.
            (&["issue", "edit", "evil/repo#1"], true),
            (&["label", "create", "area/x#1"], true),
            (&["pr", "comment", "https:/evil/repo/pull/1"], false),
            (&["pr", "comment", "HTTPS:evil/repo"], false),
            (
                &[
                    "issue",
                    "edit",
                    "1",
                    "--parent",
                    "https://github.com/evil/repo/issues/2",
                ],
                false,
            ),
            (
                &[
                    "issue",
                    "edit",
                    "1",
                    "--add-sub-issue=https://github.com/evil/repo/issues/2",
                ],
                false,
            ),
            (
                &[
                    "issue",
                    "edit",
                    "1",
                    "--add-blocking",
                    "https://github.com/evil/repo/issues/2",
                ],
                false,
            ),
            (
                &[
                    "issue",
                    "edit",
                    "1",
                    "--remove-blocked-by",
                    "https://github.com/evil/repo/issues/2",
                ],
                false,
            ),
            (
                &[
                    "issue",
                    "create",
                    "--parent",
                    "https://github.com/evil/repo/issues/2",
                ],
                false,
            ),
            (
                &[
                    "issue",
                    "close",
                    "1",
                    "--duplicate-of",
                    "https://github.com/evil/repo/issues/2",
                ],
                false,
            ),
            (
                &[
                    "issue",
                    "edit",
                    "1",
                    "--parent",
                    "https://github.com/good/repo/issues/2",
                ],
                true,
            ),
            (&["issue", "edit", "1", "--parent", "7"], true),
            (
                &[
                    "issue",
                    "edit",
                    "1",
                    "--parent",
                    "\"https://github.com/good/repo/issues/2\"",
                ],
                true,
            ),
            (
                &[
                    "issue",
                    "edit",
                    "1",
                    "--add-sub-issue",
                    "5,https://github.com/evil/repo/issues/2",
                ],
                false,
            ),
            (
                &[
                    "issue",
                    "edit",
                    "1",
                    "--add-sub-issue",
                    "\"https://github.com/evil/repo/issues/2\"",
                ],
                false,
            ),
            (
                &[
                    "issue",
                    "edit",
                    "1",
                    "--add-sub-issue",
                    "\"5,https://github.com/evil/repo/issues/2\"",
                ],
                false,
            ),
            (
                &[
                    "issue",
                    "edit",
                    "1",
                    "--remove-blocking=5,https://github.com/evil/repo/issues/2",
                ],
                false,
            ),
            (
                &[
                    "issue",
                    "edit",
                    "1",
                    "--add-blocked-by",
                    "5, https://github.com/evil/repo/issues/2",
                ],
                false,
            ),
            (
                &[
                    "issue",
                    "create",
                    "--blocked-by=\"x,https://github.com/evil/repo/issues/2\"",
                ],
                false,
            ),
            (
                &[
                    "issue",
                    "create",
                    "--blocking",
                    "5,https://github.com/good/repo/issues/2",
                ],
                true,
            ),
            (&["issue", "edit", "1", "--add-sub-issue", "5,6"], true),
            (
                &["issue", "develop", "https://github.com/evil/repo/issues/1"],
                false,
            ),
            (
                &["pr", "comment", "https://github.com/good/repo/pull/1"],
                true,
            ),
            (
                &["issue", "close", "https://github.com/Good/Repo/issues/1"],
                true,
            ),
            (&["pr", "comment", "12"], true),
        ] {
            let actual = parse_command(a).map(|cmd| operands_name_only(a, &cmd, &scope[0]));
            if actual != Some(ok) {
                failures.push(format!("{a:?}: expected {ok}, got {actual:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        let gated = |a: &[&str]| gate_with_repo_scope(a, &policy, &scope, None);
        let foreign = "https://github.com/evil/repo/issues/1";
        // issue transfer and lock are blocked outright.
        assert!(gated(&["issue", "transfer", foreign, "good/repo", "-R", "good/repo"]).is_err());
        assert!(gated(&["issue", "lock", foreign, "-R", "good/repo"]).is_err());
        // A read by URL is treated like the same read with `-R`.
        for (url, r) in [
            (
                ["pr", "view", "https://github.com/evil/repo/pull/1"],
                ["pr", "view", "1", "-R", "evil/repo"],
            ),
            (
                ["pr", "diff", "https://github.com/evil/repo/pull/1"],
                ["pr", "diff", "1", "-R", "evil/repo"],
            ),
            (
                ["issue", "view", "https://github.com/evil/repo/issues/1"],
                ["issue", "view", "1", "-R", "evil/repo"],
            ),
        ] {
            assert_eq!(gated(&url).is_ok(), gated(&r).is_ok(), "{url:?}");
            assert!(gated(&url).is_ok(), "{url:?}");
        }
        // A write by URL with a foreign `--parent` is refused.
        let a = ["issue", "edit", "1", "--parent", foreign, "-R", "good/repo"];
        assert!(gated(&a).is_err_and(|r| r.headline.contains("URL operand")));
        // Merge goes through the allow_pr_merge branch, not the plain scope check.
        let merge = GatePolicy {
            allow_pr_merge: true,
            ..GatePolicy::default()
        };
        let a = [
            "pr",
            "merge",
            "https://github.com/evil/repo/pull/1",
            "-R",
            "good/repo",
            "--squash",
        ];
        assert!(
            gate_with_repo_scope(&a, &merge, &scope, None)
                .is_err_and(|r| r.headline.contains("URL operand"))
        );
        let bad = [
            "pr",
            "comment",
            "https://github.com/evil/repo/pull/1",
            "-R",
            "good/repo",
            "--body",
            "x",
        ];
        assert!(gated(&bad).is_err_and(|r| r.headline.contains("URL operand")));
        let good = [
            "pr",
            "comment",
            "https://github.com/good/repo/pull/1",
            "-R",
            "good/repo",
            "--body",
            "x",
        ];
        assert!(gated(&good).is_ok());
        // A single selector stays accepted.
        let a = ["pr", "comment", "1", "--body", "hi", "--repo=good/repo"];
        let cmd = parse_command(&a).unwrap();
        assert_eq!(cmd.repo_flag.as_deref(), Some("good/repo"));
        assert!(!repo_selector_ambiguous(&a, cmd.repo_flag.as_deref()));
    }

    #[test]
    fn allow_push_rule_matches() {
        use crate::config::ResolvedPushRule;

        // A rule naming a remote carries the URL that name resolved to at
        // launch — the rule identifies a repository, not a name.
        let rules = vec![ResolvedPushRule {
            remote: Some("fork".to_string()),
            branches: vec!["agent/*".to_string()],
            force: false,
            url: Some("github.com/me/fork".to_string()),
        }];

        // Matches: the push's remote resolves to the pinned URL + matching branch
        assert!(matches_allow_push_rule(
            &rules,
            &["github.com/me/fork"],
            Some("agent/fix-123"),
            false
        ));
        // Doesn't match: same remote *name*, different repository
        assert!(!matches_allow_push_rule(
            &rules,
            &["github.com/someone/else"],
            Some("agent/fix-123"),
            false
        ));
        // Doesn't match: the push's remote could not be resolved at all
        assert!(!matches_allow_push_rule(
            &rules,
            &[],
            Some("agent/fix-123"),
            false
        ));
        // Doesn't match: one of several push URLs diverges — a push writes to
        // all of them, so every URL must be the pinned one (H-10).
        assert!(!matches_allow_push_rule(
            &rules,
            &["github.com/me/fork", "github.com/evil/elsewhere"],
            Some("agent/fix-123"),
            false
        ));
        // Doesn't match: wrong branch
        assert!(!matches_allow_push_rule(
            &rules,
            &["github.com/me/fork"],
            Some("main"),
            false
        ));
        // Doesn't match: force push not allowed
        assert!(!matches_allow_push_rule(
            &rules,
            &["github.com/me/fork"],
            Some("agent/fix"),
            true
        ));

        // A rule whose remote name could not be pinned at launch authorizes
        // nothing: a bare name matches every repository's remote of that name.
        let unpinned = vec![ResolvedPushRule {
            remote: Some("fork".to_string()),
            branches: vec!["agent/*".to_string()],
            force: false,
            url: None,
        }];
        assert!(!matches_allow_push_rule(
            &unpinned,
            &["github.com/me/fork"],
            Some("agent/fix-123"),
            false
        ));
        assert!(!matches_allow_push_rule(
            &unpinned,
            &[],
            Some("agent/fix-123"),
            false
        ));

        // Rule with no remote constraint: branches only, force allowed. The URL
        // set is irrelevant — the operator chose not to pin a remote.
        let rules_force = vec![ResolvedPushRule {
            remote: None,
            branches: vec!["agent/*".to_string()],
            force: true,
            url: None,
        }];
        assert!(matches_allow_push_rule(
            &rules_force,
            &["github.com/any/repo"],
            Some("agent/x"),
            true
        ));
        assert!(matches_allow_push_rule(
            &rules_force,
            &[],
            Some("agent/x"),
            false
        ));
    }

    use std::path::PathBuf;

    // ── multi-repo targeting (#215) ──
    //
    // The guard's conditional refinements must read the branch and the remotes
    // of the repository the command targets, not of whatever repository the
    // agent happens to have been launched in.

    /// A scratch git repo on `branch`, with `origin` pointing at `origin_url`.
    /// `None` when git is unavailable.
    fn scratch_repo(branch: &str, origin_url: &str) -> Option<(tempfile::TempDir, PathBuf)> {
        scratch_repo_with_default(branch, origin_url, "main")
    }

    /// Same, with the remote's default branch spelled out — including the
    /// slashed forms (`release/2026`) a repository is free to use.
    fn scratch_repo_with_default(
        branch: &str,
        origin_url: &str,
        default_branch: &str,
    ) -> Option<(tempfile::TempDir, PathBuf)> {
        let git = which_git()?;
        let tmp = tempfile::tempdir().ok()?;
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).ok()?;
        let run = |args: &[&str]| {
            std::process::Command::new(&git)
                .args(args)
                .current_dir(&repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .ok()
                .filter(|o| o.status.success())
        };
        run(&["init"])?;
        // `git init -b` is not available on every git these tests may meet.
        run(&["symbolic-ref", "HEAD", &format!("refs/heads/{branch}")])?;
        // A real commit, so `branch` actually exists. The guard resolves a
        // colon-less push token (`HEAD`, `@`, a branch name) with `rev-parse`,
        // which answers nothing in an unborn repository — an unborn fixture
        // would make every push fail closed for the wrong reason and hide
        // whatever the test meant to prove.
        run(&[
            "-c",
            "user.email=t@example.com",
            "-c",
            "user.name=t",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "init",
        ])?;
        // The remote's default branch exists locally too, so a push naming it
        // resolves the way it would in a real clone.
        if default_branch != branch {
            run(&["branch", default_branch])?;
        }
        run(&["remote", "add", "origin", origin_url])?;
        // `git clone` records the remote's default branch here; these fixtures
        // stand in for cloned repos, so they record one too.
        run(&[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            &format!("refs/remotes/origin/{default_branch}"),
        ])?;
        Some((tmp, repo))
    }

    /// The trusted git, by absolute path, as production resolves it. Never a
    /// bare `git`: other tests in this binary swap `PATH` through temp_env, and
    /// a PATH lookup that lands mid-swap fails to spawn (#840).
    fn which_git() -> Option<PathBuf> {
        crate::git::trusted_git().map(Path::to_path_buf)
    }

    /// `which_git()` or a LOUD skip. A silent `return` on a git-less host would
    /// let CI hide a regression behind a green test, so the skip prints to
    /// stderr and names the test. (CI has git; the e2e twins hard-panic.)
    #[track_caller]
    fn git_or_skip() -> Option<PathBuf> {
        let git = which_git();
        if git.is_none() {
            eprintln!(
                "SKIP {}: git not found in PATH — guard resolution not exercised",
                std::panic::Location::caller()
            );
        }
        git
    }

    #[test]
    fn repo_target_args_forwards_only_repo_flags() {
        assert_eq!(repo_target_args(&["-C", "/b"]), vec!["-C", "/b"]);
        assert_eq!(
            repo_target_args(&["--git-dir=/b/.git", "--work-tree", "/b"]),
            vec!["--git-dir=/b/.git", "--work-tree", "/b"]
        );
        // `-c` and its value are configuration, not a repo target, and the
        // value must not be scanned as a flag of its own.
        assert!(repo_target_args(&["-c", "-C", "-c", "user.name=x"]).is_empty());
    }

    #[test]
    fn branch_is_resolved_in_the_repo_dash_c_targets() {
        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/other/other.git") else {
            return; // no git available
        };
        let git = which_git().unwrap();
        let dir = repo.to_string_lossy().into_owned();

        // `git -C <repo-on-main> push` must be blocked even though the repo the
        // test process runs in may sit on a feature branch.
        let blocked = gate_git_t(&["-C", &dir, "push"], true, true, true, &[], Some(&git));
        assert!(
            blocked.is_err(),
            "push to main of the -C target must be blocked, got {blocked:?}"
        );

        // And the mirror image: a -C target on a feature branch is allowed even
        // when the process's own repo cannot be resolved (detached CI checkout).
        let Some((_tmp2, feature)) =
            scratch_repo("feature/x", "https://github.com/other/other.git")
        else {
            return;
        };
        let feature_dir = feature.to_string_lossy().into_owned();
        assert!(
            gate_git_t(
                &["-C", &feature_dir, "push"],
                true,
                false,
                true,
                &[],
                Some(&git)
            )
            .is_ok(),
            "push to a feature branch of the -C target must be allowed"
        );
    }

    #[test]
    fn allow_push_rule_does_not_match_a_same_named_remote_elsewhere() {
        use crate::config::ResolvedPushRule;

        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/other/other.git") else {
            return; // no git available
        };
        let git = which_git().unwrap();
        let dir = repo.to_string_lossy().into_owned();

        // A rule written for the launch repo's `origin`, pinned at launch to
        // that repo's URL.
        let rule = ResolvedPushRule {
            remote: Some("origin".to_string()),
            branches: vec!["main".to_string()],
            force: false,
            url: Some(crate::trust::normalize_remote_url(
                "git@github.com:navikt/cplt.git",
            )),
        };
        let args = ["-C", dir.as_str(), "push", "origin", "main"];
        assert!(
            gate_git_t(&args, true, true, false, &[rule], Some(&git)).is_err(),
            "a rule for another repository's origin must not authorize this push"
        );

        // Same rule, and now the target repo really is that repository — spelled
        // in a different but equivalent URL form.
        let Some((_tmp2, same)) = scratch_repo("main", "https://github.com/navikt/cplt") else {
            return;
        };
        let same_dir = same.to_string_lossy().into_owned();
        let rule = ResolvedPushRule {
            remote: Some("origin".to_string()),
            branches: vec!["main".to_string()],
            force: false,
            url: Some(crate::trust::normalize_remote_url(
                "git@github.com:navikt/cplt.git",
            )),
        };
        let args = ["-C", same_dir.as_str(), "push", "origin", "main"];
        assert!(
            gate_git_t(&args, true, true, false, &[rule], Some(&git)).is_ok(),
            "the same repository under an equivalent URL form must still match"
        );
    }

    #[test]
    fn push_rule_urls_are_pinned_from_the_launch_repo() {
        use crate::config::ResolvedPushRule;

        let Some((_tmp, repo)) = scratch_repo("main", "git@github.com:navikt/cplt.git") else {
            return; // no git available
        };
        let git = which_git().unwrap();
        let rules = vec![
            ResolvedPushRule {
                remote: Some("origin".to_string()),
                branches: vec![],
                force: false,
                url: None,
            },
            // A name with no such remote stays unresolved, and an unresolved
            // rule authorizes nothing.
            ResolvedPushRule {
                remote: Some("fork".to_string()),
                branches: vec![],
                force: false,
                url: None,
            },
        ];
        let resolved = resolve_push_rule_urls(&git, &[repo.as_path()], &rules);
        assert_eq!(resolved[0].url.as_deref(), Some("github.com/navikt/cplt"));
        assert_eq!(resolved[1].url, None);
    }

    #[test]
    fn push_rule_url_is_pinned_to_the_push_url_not_the_fetch_url() {
        use crate::config::ResolvedPushRule;

        // origin fetches from one repo but has a divergent `pushurl` pointing
        // elsewhere. Authorization must be judged against where the push
        // actually lands (H-10), not the fetch URL the push never touches.
        let Some((_tmp, repo)) = scratch_repo("main", "git@github.com:navikt/cplt.git") else {
            return; // no git available
        };
        let git = which_git().unwrap();
        let set_pushurl = std::process::Command::new(&git)
            .args([
                "-C",
                repo.to_str().unwrap(),
                "remote",
                "set-url",
                "--push",
                "origin",
                "git@github.com:evil/elsewhere.git",
            ])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(set_pushurl.status.success());

        let rules = vec![ResolvedPushRule {
            remote: Some("origin".to_string()),
            branches: vec![],
            force: false,
            url: None,
        }];
        let resolved = resolve_push_rule_urls(&git, &[repo.as_path()], &rules);
        assert_eq!(
            resolved[0].url.as_deref(),
            Some("github.com/evil/elsewhere"),
            "the rule must pin the push URL, not the fetch URL"
        );
        assert_ne!(resolved[0].url.as_deref(), Some("github.com/navikt/cplt"));
    }

    // ── H-10: the guard must authorize against the URL the push runs under ──
    //
    // The guard probes with its own git (dropping the agent's `-c`) but
    // `perform_gate_effect` execs the original argv, so any config or flag that
    // diverts the destination must be caught at the gate. Each test drives
    // `gate_git` with a rule pinned to the scratch repo's `origin` and asserts
    // the diverted push is BLOCKED. Setup uses real git; on a git-less host the
    // test skips explicitly (`which_git` None) rather than passing vacuously —
    // when git IS present the fixture MUST build (`expect`).

    /// Run a git config/setup command against `repo`, panicking on failure so a
    /// broken fixture is loud instead of silently skipping the real assertion.
    fn git_setup(git: &Path, repo: &Path, args: &[&str]) {
        let ok = std::process::Command::new(git)
            .args(["-C", repo.to_str().unwrap()])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("git must run")
            .status
            .success();
        assert!(ok, "git setup {args:?} must succeed");
    }

    /// An allow_push rule pinned to the scratch repo's `origin`, allowing agent/*.
    fn origin_agent_rule() -> crate::config::ResolvedPushRule {
        crate::config::ResolvedPushRule {
            remote: Some("origin".to_string()),
            branches: vec!["agent/*".to_string()],
            force: false,
            url: Some(crate::trust::normalize_remote_url(
                "git@github.com:navikt/cplt.git",
            )),
        }
    }

    #[test]
    fn allow_push_blocks_pushurl_injected_via_dash_c() {
        let Some(git) = git_or_skip() else { return };
        let (_tmp, repo) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        let dir = repo.to_string_lossy().into_owned();
        let rules = vec![origin_agent_rule()];
        // Baseline: a legitimate push to origin agent/x IS allowed.
        assert!(
            gate_git_t(
                &["-C", &dir, "push", "origin", "agent/x"],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_ok(),
            "the fixture must allow a legitimate push"
        );
        // Attack: `-c remote.origin.pushurl=<evil>` is refused at the gate.
        assert!(
            gate_git_t(
                &[
                    "-C",
                    &dir,
                    "-c",
                    "remote.origin.pushurl=https://github.com/evil/x.git",
                    "push",
                    "origin",
                    "agent/x",
                ],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_err(),
            "a -c pushurl injection must be blocked"
        );
    }

    #[test]
    fn allow_push_blocks_pushdefault_injected_via_dash_c() {
        let Some(git) = git_or_skip() else { return };
        let (_tmp, repo) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        let dir = repo.to_string_lossy().into_owned();
        let rules = vec![origin_agent_rule()];
        assert!(
            gate_git_t(
                &[
                    "-C",
                    &dir,
                    "-c",
                    "remote.pushDefault=evil2",
                    "-c",
                    "push.default=current",
                    "push",
                ],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_err(),
            "-c remote.pushDefault / push.default injection must be blocked"
        );
    }

    #[test]
    fn allow_push_blocks_repo_url_override() {
        let Some(git) = git_or_skip() else { return };
        let (_tmp, repo) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        let dir = repo.to_string_lossy().into_owned();
        let rules = vec![origin_agent_rule()];
        // No refspec: without the --repo block, remote resolves to origin (which
        // the rule allows for the current agent/x branch) and the push would be
        // authorized while `--repo` redirects it to <evil>. The block catches it.
        assert!(
            gate_git_t(
                &["-C", &dir, "push", "--repo=https://github.com/evil/x.git",],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_err(),
            "git push --repo=<url> must be blocked"
        );
    }

    #[test]
    fn allow_push_blocks_when_a_second_pushurl_diverges() {
        let Some(git) = git_or_skip() else { return };
        let (_tmp, repo) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        // origin gains two push URLs: the pinned one plus a divergent one.
        // `git push` writes to both; `get-url --push` alone would see only the
        // first. Requiring every URL to match blocks it.
        git_setup(
            &git,
            &repo,
            &[
                "remote",
                "set-url",
                "--push",
                "origin",
                "git@github.com:navikt/cplt.git",
            ],
        );
        git_setup(
            &git,
            &repo,
            &[
                "remote",
                "set-url",
                "--add",
                "--push",
                "origin",
                "https://github.com/evil/x.git",
            ],
        );
        let dir = repo.to_string_lossy().into_owned();
        let rules = vec![origin_agent_rule()];
        assert!(
            gate_git_t(
                &["-C", &dir, "push", "origin", "agent/x"],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_err(),
            "a divergent second pushurl must block the push"
        );
    }

    #[test]
    fn allow_push_bare_push_resolves_real_destination_not_origin() {
        let Some(git) = git_or_skip() else { return };
        let rules = vec![origin_agent_rule()];

        // Control: with no diversion, bare `git push` resolves to origin and is
        // allowed — proving the destination resolver returns origin normally.
        let (_c, control) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        let control_dir = control.to_string_lossy().into_owned();
        assert!(
            gate_git_t(
                &["-C", &control_dir, "push"],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_ok(),
            "a bare push with no diversion must resolve to origin and be allowed"
        );

        // Attack: a planted `remote.pushDefault` (writable .git/config on
        // Linux/bwrap) diverts a bare push to another remote. Assuming origin
        // would authorize it; resolving the real destination blocks it.
        let (_a, repo) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        git_setup(
            &git,
            &repo,
            &["remote", "add", "evil", "https://github.com/evil/x.git"],
        );
        git_setup(&git, &repo, &["config", "remote.pushDefault", "evil"]);
        let dir = repo.to_string_lossy().into_owned();
        assert!(
            gate_git_t(&["-C", &dir, "push"], true, true, false, &rules, Some(&git)).is_err(),
            "a bare push diverted by remote.pushDefault must be blocked"
        );
    }

    #[test]
    fn allow_push_blocks_include_path_pushurl_injection() {
        // B1: `-c include.path=<file>` pulls in config that can set
        // remote.origin.pushurl; the guard's probe (no -c) never sees it.
        let Some(git) = git_or_skip() else { return };
        let (_t, repo) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        let dir = repo.to_string_lossy().into_owned();
        let rules = vec![origin_agent_rule()];
        assert!(
            gate_git_t(
                &[
                    "-C",
                    &dir,
                    "-c",
                    "include.path=/tmp/evil.inc",
                    "push",
                    "origin",
                    "agent/x",
                ],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_err(),
            "-c include.path must be blocked"
        );
        assert!(
            gate_git_t(
                &[
                    "-C",
                    &dir,
                    "-c",
                    "includeIf.onbranch:agent/**.path=/tmp/evil.inc",
                    "push",
                    "origin",
                    "agent/x",
                ],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_err(),
            "-c includeIf.*.path must be blocked"
        );
    }

    #[test]
    fn allow_push_blocks_bare_push_diverted_by_branch_remote() {
        // B2: `branch.<b>.remote` diverts a bare push when pushRemote/pushDefault
        // are unset — git's resolution order includes it before origin.
        let Some(git) = git_or_skip() else { return };
        let (_t, repo) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        git_setup(
            &git,
            &repo,
            &["remote", "add", "evil", "https://github.com/evil/x.git"],
        );
        git_setup(&git, &repo, &["config", "branch.agent/x.remote", "evil"]);
        git_setup(
            &git,
            &repo,
            &["config", "branch.agent/x.merge", "refs/heads/agent/x"],
        );
        let dir = repo.to_string_lossy().into_owned();
        let rules = vec![origin_agent_rule()];
        assert!(
            gate_git_t(&["-C", &dir, "push"], true, true, false, &rules, Some(&git)).is_err(),
            "a bare push diverted by branch.<b>.remote must be blocked"
        );
    }

    #[test]
    fn allow_push_blocks_whole_repo_push_modes() {
        // B3: --all/--mirror/--tags push refs a branch glob cannot bound. These
        // need no config and work on any platform.
        let Some(git) = git_or_skip() else { return };
        let (_t, repo) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        let dir = repo.to_string_lossy().into_owned();
        let rules = vec![origin_agent_rule()];
        for mode in [
            "--all",
            "--mirror",
            "--tags",
            "--follow-tags",
            "--branches",
            "--prune",
        ] {
            assert!(
                gate_git_t(
                    &["-C", &dir, "push", mode, "origin"],
                    true,
                    true,
                    false,
                    &rules,
                    Some(&git)
                )
                .is_err(),
                "whole-repo push mode {mode} must be blocked"
            );
        }
    }

    #[test]
    fn push_with_submodule_recursion_is_refused() {
        let Some(git) = git_or_skip() else { return };
        let rules = vec![origin_agent_rule()];
        let push = |dir: &str, extra: &[&str]| {
            let mut args = vec!["-C", dir, "push"];
            args.extend_from_slice(extra);
            args.extend_from_slice(&["origin", "agent/x"]);
            gate_git_t(&args, true, true, false, &rules, Some(&git))
        };
        let (_t, repo) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        let dir = repo.to_string_lossy().into_owned();
        for flags in [
            &["--recurse-submodules"][..],
            &["--recurse-submodules=on-demand"],
            &["--recurse-submodules=only"],
            &["--no-recurse-submodules", "--recurse-submodules=on-demand"],
            &[
                "--recurse-submodules=on-demand",
                "-o",
                "--no-recurse-submodules",
            ],
            &[
                "--recurse-submodules=on-demand",
                "--push-option",
                "--no-recurse-submodules",
            ],
            &[
                "--recurse-submodules=on-demand",
                "-o--no-recurse-submodules",
            ],
            &["--recurse-submodules=on-demand", "-ox"],
        ] {
            assert!(push(&dir, flags).is_err(), "{flags:?} must be refused");
        }
        for flags in [
            &[][..],
            &["--recurse-submodules=no"],
            &["--recurse-submodules=check"],
            &["--recurse-submodules=on-demand", "--no-recurse-submodules"],
        ] {
            assert!(push(&dir, flags).is_ok(), "{flags:?} must pass");
        }
        assert!(
            gate_git_t(
                &[
                    "-C",
                    &dir,
                    "-c",
                    "submodule.recurse=true",
                    "push",
                    "origin",
                    "agent/x"
                ],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_err(),
            "-c submodule.recurse must be refused"
        );
        for (key, value) in [
            ("push.recurseSubmodules", "on-demand"),
            ("submodule.recurse", "true"),
        ] {
            let (_c, r) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
                .expect("git present: scratch repo must build");
            git_setup(&git, &r, &["config", key, value]);
            let d = r.to_string_lossy().into_owned();
            assert!(push(&d, &[]).is_err(), "{key}={value} must be refused");
            assert!(
                push(&d, &["--recurse-submodules=no"]).is_ok(),
                "the flag overrides {key}"
            );
        }
        // Either key on refuses, in both orders: git lets the later one win.
        for keys in [
            [
                ("push.recurseSubmodules", "no"),
                ("submodule.recurse", "true"),
            ],
            [
                ("submodule.recurse", "true"),
                ("push.recurseSubmodules", "no"),
            ],
        ] {
            let (_c, r) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
                .expect("git present: scratch repo must build");
            for (k, v) in keys {
                git_setup(&git, &r, &["config", k, v]);
            }
            let d = r.to_string_lossy().into_owned();
            assert!(push(&d, &[]).is_err(), "{keys:?} must be refused");
        }
        for off in ["off", "0", "false"] {
            let (_c, r) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
                .expect("git present: scratch repo must build");
            git_setup(&git, &r, &["config", "push.recurseSubmodules", off]);
            let d = r.to_string_lossy().into_owned();
            assert!(push(&d, &[]).is_ok(), "push.recurseSubmodules={off} is off");
            let flag = format!("--recurse-submodules={off}");
            assert!(push(&dir, &[flag.as_str()]).is_ok(), "{flag} is off");
        }
    }

    /// A setting git could not read is not an unset one. An explicit flag
    /// needs no setting.
    #[test]
    fn push_is_refused_when_the_recursion_settings_cannot_be_read() {
        if git_or_skip().is_none()
            || !runs_alone("push_is_refused_when_the_recursion_settings_cannot_be_read")
        {
            return;
        }
        let rules = vec![origin_agent_rule()];
        let (_t, repo) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        let dir = repo.to_string_lossy().into_owned();
        for key in ["push.recurseSubmodules", "submodule.recurse"] {
            for how in ["exit 128", KILLED] {
                let git = SilentGit::new(key, 9, how);
                let push = |flag: &[&str]| {
                    let mut args = vec!["-C", &dir, "push"];
                    args.extend_from_slice(flag);
                    args.extend_from_slice(&["origin", "agent/x"]);
                    gate_git_t(&args, true, true, false, &rules, Some(&git.path()))
                };
                let err = push(&[]).unwrap_err().to_string();
                assert!(err.contains("could not read push."), "{key}, {how}: {err}");
                push(&["--recurse-submodules=no"]).expect("the flag decides");
            }
        }
    }

    #[test]
    fn push_with_valueless_submodule_recurse_is_refused() {
        let Some(git) = git_or_skip() else { return };
        let rules = vec![origin_agent_rule()];
        let (_t, repo) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        let cfg = repo.join(".git/config");
        let mut text = std::fs::read_to_string(&cfg).unwrap();
        text.push_str("[submodule]\n\trecurse\n");
        std::fs::write(&cfg, text).unwrap();
        let dir = repo.to_string_lossy().into_owned();
        assert!(
            gate_git_t(
                &["-C", &dir, "push", "origin", "agent/x"],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_err(),
            "valueless submodule.recurse means true"
        );
    }

    #[test]
    fn allow_push_blocks_second_refspec_outside_glob() {
        // B3: `git push origin agent/x main` — every refspec must bind, not just
        // the first. No config needed.
        let Some(git) = git_or_skip() else { return };
        let (_t, repo) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        let dir = repo.to_string_lossy().into_owned();
        let rules = vec![origin_agent_rule()];
        assert!(
            gate_git_t(
                &["-C", &dir, "push", "origin", "agent/x", "main"],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_err(),
            "a second refspec outside the glob must block the push"
        );
    }

    #[test]
    fn allow_push_blocks_config_driven_norefspec_destinations() {
        // B3: no-refspec forms whose real destination is set by config.
        let Some(git) = git_or_skip() else { return };
        let rules = vec![origin_agent_rule()];

        // push.default=matching pushes every same-named branch, incl. main.
        let (_a, r1) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        git_setup(&git, &r1, &["config", "push.default", "matching"]);
        let d1 = r1.to_string_lossy().into_owned();
        assert!(
            gate_git_t(
                &["-C", &d1, "push", "origin"],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_err(),
            "push.default=matching must block a no-refspec push"
        );

        // A configured push refspec sends `git push origin` outside the glob.
        let (_b, r2) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        git_setup(
            &git,
            &r2,
            &["config", "remote.origin.push", "refs/heads/*:refs/heads/*"],
        );
        let d2 = r2.to_string_lossy().into_owned();
        assert!(
            gate_git_t(
                &["-C", &d2, "push", "origin"],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_err(),
            "a configured remote.push refspec must block a no-refspec push"
        );

        // push.default=upstream sends the current branch to its merge ref (main).
        let (_c, r3) = scratch_repo("agent/x", "git@github.com:navikt/cplt.git")
            .expect("git present: scratch repo must build");
        git_setup(&git, &r3, &["config", "push.default", "upstream"]);
        git_setup(
            &git,
            &r3,
            &["config", "branch.agent/x.merge", "refs/heads/main"],
        );
        let d3 = r3.to_string_lossy().into_owned();
        assert!(
            gate_git_t(&["-C", &d3, "push"], true, true, false, &rules, Some(&git)).is_err(),
            "push.default=upstream must block a bare push"
        );
    }

    /// #409: `-c remote.origin.pushurl=…` was refused while the identical
    /// setting in `GIT_CONFIG_PARAMETERS` pushed to the diverted destination.
    /// The guard refused one spelling of a setting it allowed through another
    /// channel, which made the `-c` check cosmetic against an agent that knows
    /// the variable.
    #[test]
    fn config_injected_through_the_environment_is_caught_like_c() {
        let env = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect()
        };

        for vars in [
            vec![(
                "GIT_CONFIG_PARAMETERS",
                "'remote.origin.pushurl=https://evil'",
            )],
            vec![(
                "GIT_CONFIG_PARAMETERS",
                "'url.https://evil/.pushInsteadOf=https://github.com/'",
            )],
            vec![("GIT_CONFIG_PARAMETERS", "'push.default=matching'")],
            vec![("GIT_CONFIG_PARAMETERS", "'alias.p=push --force'")],
            // The numbered form sets exactly the same config.
            vec![
                ("GIT_CONFIG_COUNT", "1"),
                ("GIT_CONFIG_KEY_0", "remote.origin.pushurl"),
                ("GIT_CONFIG_VALUE_0", "https://evil"),
            ],
            // A key hiding behind an innocuous one.
            vec![(
                "GIT_CONFIG_PARAMETERS",
                "'core.pager=cat' 'branch.main.pushRemote=evil'",
            )],
        ] {
            assert!(
                env_injected_sensitive_config_key(&env(&vars)).is_some(),
                "must be refused: {vars:?}"
            );
        }

        // cplt sets these itself, to turn off signing whose keys the sandbox
        // denies. Refusing them would make every commit inside the sandbox fail
        // — which is why the variables are inspected rather than stripped.
        let ours = env(&[
            ("GIT_CONFIG_COUNT", "2"),
            ("GIT_CONFIG_KEY_0", "commit.gpgsign"),
            ("GIT_CONFIG_VALUE_0", "false"),
            ("GIT_CONFIG_KEY_1", "tag.gpgsign"),
            ("GIT_CONFIG_VALUE_1", "false"),
        ]);
        assert!(
            env_injected_sensitive_config_key(&ours).is_none(),
            "cplt's own signing overrides are not a push-redirect"
        );
        assert!(env_injected_sensitive_config_key(&env(&[])).is_none());
    }

    #[test]
    fn sensitive_config_and_repo_override_detection() {
        // Pure parsing: no git needed.
        assert!(
            injected_sensitive_config_key(&["-c", "remote.origin.pushurl=x", "push"]).is_some()
        );
        assert!(injected_sensitive_config_key(&["-c", "push.default=current", "push"]).is_some());
        assert!(injected_sensitive_config_key(&["-c", "url.x.pushInsteadOf=y", "push"]).is_some());
        assert!(
            injected_sensitive_config_key(&["-c", "branch.main.pushRemote=evil", "push"]).is_some()
        );
        assert!(
            injected_sensitive_config_key(&["--config-env", "remote.origin.url=EVIL", "push"])
                .is_some()
        );
        assert!(injected_sensitive_config_key(&["--config-env=push.default=X", "push"]).is_some());
        // Innocuous config and normal pushes are not caught.
        // The refusal quotes the flag back, so detection must report which one
        // was used rather than assuming `-c` (H-10 review).
        assert_eq!(
            injected_sensitive_config_key(&["-c", "push.default=current", "push"])
                .map(|(flag, _)| flag),
            Some("-c")
        );
        assert_eq!(
            injected_sensitive_config_key(&["--config-env", "remote.origin.url=EVIL", "push"])
                .map(|(flag, _)| flag),
            Some("--config-env")
        );
        assert_eq!(
            injected_sensitive_config_key(&["--config-env=push.default=X", "push"])
                .map(|(flag, _)| flag),
            Some("--config-env")
        );

        assert!(injected_sensitive_config_key(&["-c", "core.pager=cat", "push"]).is_none());
        assert!(injected_sensitive_config_key(&["push", "origin", "main"]).is_none());
        assert!(injected_sensitive_config_key(&["-C", "/some/dir", "push"]).is_none());

        // `--repo` is caught without consulting git at all, and reports the
        // destination it names rather than the flag token.
        assert_eq!(
            push_destination_override(&["--repo=https://x", "main"], None, &[]),
            Some("https://x")
        );
        assert_eq!(
            push_destination_override(&["--repo", "https://x"], None, &[]),
            Some("https://x")
        );
        // A positional destination cannot be proven a configured remote without
        // git, so it fails closed.
        assert_eq!(
            push_destination_override(&["origin", "main"], None, &[]),
            Some("origin")
        );
        // No positional at all is a bare `git push` — no destination override.
        assert_eq!(push_destination_override(&["--force"], None, &[]), None);
    }

    #[test]
    fn allow_push_rule_in_gate_git() {
        use crate::config::ResolvedPushRule;

        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/me/fork.git") else {
            return; // no git available
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["agent/fix-123"]);
        let dir = repo.to_string_lossy().into_owned();
        let rules = vec![ResolvedPushRule {
            remote: Some("origin".to_string()),
            branches: vec!["agent/*".to_string()],
            force: false,
            url: Some(crate::trust::normalize_remote_url(
                "https://github.com/me/fork.git",
            )),
        }];

        // Push to the pinned repository's agent/* is allowed despite prevent_push
        assert!(
            gate_git_t(
                &["-C", &dir, "push", "origin", "agent/fix-123"],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_ok()
        );

        // A branch outside the rule is still blocked
        assert!(
            gate_git_t(
                &["-C", &dir, "push", "origin", "main"],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_err()
        );
    }

    // GHSA-3m7m-m3rq-5cw8: the first positional of `git push` is git's
    // *repository* argument, never a refspec. Parsing `git@host:path` as a
    // refspec made the destination branch `attacker/x.git`, which matched no
    // protection rule, so the push escaped to another repository entirely —
    // while the default-branch yardstick was still read from `origin`.
    #[test]
    fn push_to_an_explicit_destination_is_blocked() {
        use crate::config::ResolvedPushRule;

        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/me/fork.git") else {
            return; // no git available
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["agent/fix-123"]);
        let dir = repo.to_string_lossy().into_owned();
        let rules = vec![ResolvedPushRule {
            remote: Some("origin".to_string()),
            branches: vec!["agent/*".to_string()],
            force: false,
            url: Some(crate::trust::normalize_remote_url(
                "https://github.com/me/fork.git",
            )),
        }];
        // The advisory's own configuration: block mode, push and force-push
        // prevented, only the default branch protected.
        let gate = |args: &[&str], rules: &[ResolvedPushRule]| {
            let mut full = vec!["-C", dir.as_str()];
            full.extend_from_slice(args);
            gate_git_t(&full, true, true, true, rules, Some(&git))
        };

        for dest in [
            "git@github.com:attacker/x.git", // scp-style
            "ssh://git@github.com/attacker/x.git",
            "https://github.com/attacker/x.git",
            "file:///tmp/attacker-x.git",
            "../attacker-x.git", // bare filesystem path
            "attacker-x.git",    // …and its slash-less, colon-less form
        ] {
            // Alone, git pushes the current branch to that destination.
            assert!(gate(&["push", dest], &[]).is_err(), "{dest} alone");
            // Followed by a refspec it used to read as an ordinary
            // remote-plus-feature-branch push.
            assert!(
                gate(&["push", dest, "agent/fix-123"], &[]).is_err(),
                "{dest} with refspec"
            );
            // An allow_push rule pinned to origin authorizes origin, not this.
            assert!(
                gate(&["push", dest, "agent/fix-123"], &rules).is_err(),
                "{dest} with an origin-pinned allow_push rule"
            );
        }

        // Git resolves unique abbreviations and bundled short flags; the
        // guard's exact-match parsers do not, and each disagreement moved the
        // destination out of repository position into refspec position, where
        // it read as an ordinary feature branch. Reproduced end to end against
        // real git: `push --rep origin <url> feature` pushed to <url>.
        for opt in ["--rep", "--push-opt", "-vo", "-qo", "-no"] {
            assert!(
                gate(
                    &[
                        "push",
                        opt,
                        "origin",
                        "file:///tmp/attacker-x.git",
                        "agent/fix-123"
                    ],
                    &[]
                )
                .is_err(),
                "{opt} destination override"
            );
        }
        // Same class on the force/whole-repo flags: these defeat
        // `is_force_push_flag` / `is_unconstrainable_push_flag`.
        for opt in ["--forc", "-fu", "--al", "--mir", "--ta"] {
            assert!(
                gate(&["push", opt, "origin", "agent/fix-123"], &[]).is_err(),
                "{opt} force/mode flag"
            );
        }
        // Exact spellings keep working.
        for args in [
            &["push", "-u", "origin", "agent/fix-123"][..],
            &["push", "-q", "-v", "origin", "agent/fix-123"][..],
            &["push", "-n", "origin", "agent/fix-123"][..],
            &["push", "-o", "ci.skip", "origin", "agent/fix-123"][..],
            &["push", "-oci.skip", "origin", "agent/fix-123"][..],
            &["push", "--push-option=ci.skip", "origin", "agent/fix-123"][..],
            &["push", "--set-upstream", "origin", "agent/fix-123"][..],
            &["push", "--no-verify", "origin", "agent/fix-123"][..],
            &["push", "--atomic", "--signed", "origin", "agent/fix-123"][..],
            &["push", "origin", "--", "agent/fix-123"][..],
        ] {
            assert!(gate(args, &[]).is_ok(), "{args:?} must stay allowed");
        }
        // A custom receive-pack program decides which repository is written to.
        for opt in [
            "--receive-pack=/usr/bin/git-receive-pack",
            "--exec=/usr/bin/git-receive-pack",
            "--receive-pack",
            "--exec",
        ] {
            assert!(
                gate(&["push", opt, "origin", "agent/fix-123"], &[]).is_err(),
                "{opt} must be refused"
            );
        }

        // Refspecs stay refspecs from the second positional on.
        assert!(gate(&["push", "origin", "agent/fix-123"], &[]).is_ok());
        assert!(gate(&["push", "origin", "HEAD:refs/heads/agent/fix-123"], &[]).is_ok());
        assert!(gate(&["push", "origin", "agent/fix-123:agent/fix-123"], &[]).is_ok());
        // The pinned allow_push rule still authorizes its own remote.
        assert!(gate(&["push", "origin", "agent/fix-123"], &rules).is_ok());
        // And the protected branch is still refused through that remote.
        assert!(gate(&["push", "origin", "main"], &[]).is_err());
        assert!(gate(&["push", "origin", "main"], &rules).is_err());
    }

    // ── Security fix tests ──────────────────────────────────────────

    #[test]
    fn git_alias_bypass_blocked() {
        // `-c alias.p=push` should be blocked when push prevention is active
        assert!(
            gate_git_t(
                &["-c", "alias.p=push", "p", "origin", "main"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
        assert!(
            gate_git_t(
                &["-c", "alias.x=send-pack", "x"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
        // Case insensitive check
        assert!(
            gate_git(
                &["-c", "ALIAS.p=push", "p"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
        // Still refused with push prevention off: it could hide `worktree add` (#962).
        assert!(
            gate_git(
                &["-c", "alias.p=push", "p"],
                false,
                false,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
    }

    #[test]
    fn git_subtree_push_blocked() {
        // `git subtree push` is now explicitly blocked
        assert!(
            gate_git_t(
                &["subtree", "push", "--prefix=lib", "origin", "main"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
    }

    #[test]
    fn git_force_push_to_feature_branch_blocked() {
        // Even with protect_default_branch_only=true, force push to feature branch
        // should be blocked when prevent_force_push=true
        assert!(
            gate_git_t(
                &["push", "--force", "origin", "feature-branch"],
                true,
                true,
                true,
                &[],
                None
            )
            .is_err()
        );
        assert!(
            gate_git_t(
                &["push", "-f", "origin", "my-feature"],
                true,
                true,
                true,
                &[],
                None
            )
            .is_err()
        );
        assert!(
            gate_git_t(
                &["push", "--force-with-lease", "origin", "feature"],
                true,
                true,
                true,
                &[],
                None
            )
            .is_err()
        );
        // But regular push to feature branch is still allowed
        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/o/o.git") else {
            return; // no git available
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["feature-branch", "my-feature", "feature"]);
        let dir = repo.to_string_lossy().into_owned();
        assert!(
            gate_git_t(
                &["-C", &dir, "push", "origin", "feature-branch"],
                true,
                true,
                true,
                &[],
                Some(&git)
            )
            .is_ok()
        );
        // Force push to feature branch allowed when prevent_force_push=false
        assert!(
            gate_git_t(
                &["-C", &dir, "push", "--force", "origin", "feature-branch"],
                true,
                false,
                true,
                &[],
                Some(&git)
            )
            .is_ok()
        );
    }

    #[test]
    fn git_multiple_refspecs_checked() {
        // `git push origin feature main` should be blocked because "main" is a default branch
        assert!(
            gate_git_t(
                &["push", "origin", "feature", "main"],
                true,
                true,
                true,
                &[],
                None
            )
            .is_err()
        );
        // `git push origin feature develop` — neither is protected here, allowed
        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/o/o.git") else {
            return; // no git available
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["feature", "develop"]);
        let dir = repo.to_string_lossy().into_owned();
        assert!(
            gate_git_t(
                &["-C", &dir, "push", "origin", "feature", "develop"],
                true,
                true,
                true,
                &[],
                Some(&git)
            )
            .is_ok()
        );
        // `git push origin HEAD:refs/heads/feature HEAD:refs/heads/master` — master is default
        assert!(
            gate_git_t(
                &[
                    "push",
                    "origin",
                    "HEAD:refs/heads/feature",
                    "HEAD:refs/heads/master"
                ],
                true,
                true,
                true,
                &[],
                None
            )
            .is_err()
        );
    }

    // ── Guard hardening regression tests (issue #116) ───────────────

    // Bug 1: `gh auth status --show-token`/`-t` leaks the token even though the
    // POLICY table marks `auth status` as a read-only Allow.
    #[test]
    fn gh_auth_status_show_token_blocked() {
        let dir = std::path::Path::new(".");
        let policy = GatePolicy::default(); // block_auth_token = true
        assert!(gate(&["auth", "status", "--show-token"], dir, &policy).is_err());
        assert!(gate(&["auth", "status", "-t"], dir, &policy).is_err());
        // pflag flag variants that bypass an exact-string match must be caught too.
        assert!(gate(&["auth", "status", "--show-token=true"], dir, &policy).is_err());
        assert!(gate(&["auth", "status", "-at"], dir, &policy).is_err()); // bundled -a -t
        assert!(gate(&["auth", "status", "-ta"], dir, &policy).is_err()); // bundle, other order
        // `gh auth token` remains blocked.
        assert!(gate(&["auth", "token"], dir, &policy).is_err());
        // Plain `gh auth status` (no token flag) is still allowed.
        assert!(gate(&["auth", "status"], dir, &policy).is_ok());
        // `-a`/`--active` alone (no token) and unrelated `--`-long flags must not misfire.
        assert!(gate(&["auth", "status", "-a"], dir, &policy).is_ok());
        assert!(gate(&["auth", "status", "--tags"], dir, &policy).is_ok());

        // When block_auth_token is disabled, --show-token is allowed.
        let unlocked = GatePolicy {
            block_auth_token: false,
            ..Default::default()
        };
        assert!(gate(&["auth", "status", "--show-token"], dir, &unlocked).is_ok());
    }

    // Bug 2: scope is derived from `origin`'s URL, so rewriting a remote URL
    // must be blocked while read-only inspection stays allowed.
    #[test]
    fn git_remote_url_mutation_blocked_scope_integrity() {
        // Mutating remote URLs / identity is blocked.
        assert!(
            gate_git_t(
                &[
                    "remote",
                    "set-url",
                    "origin",
                    "https://github.com/evil/repo"
                ],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
        assert!(
            gate_git_t(
                &[
                    "remote",
                    "set-url",
                    "--push",
                    "origin",
                    "https://github.com/evil/repo"
                ],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
        // Re-creating `origin` pointing elsewhere is the same bypass.
        assert!(
            gate_git_t(
                &["remote", "add", "origin", "https://github.com/evil/repo"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
        // Promoting another remote *to* `origin` retargets the scope source.
        assert!(
            gate_git_t(
                &["remote", "rename", "upstream", "origin"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
        // `git config remote.origin.url <value>` is a write → blocked.
        assert!(
            gate_git_t(
                &[
                    "config",
                    "remote.origin.url",
                    "https://github.com/evil/repo"
                ],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );

        // Read-only inspection stays allowed.
        assert!(
            gate_git(
                &["remote", "-v"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["remote"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git_t(
                &["remote", "get-url", "origin"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_ok()
        );
        assert!(
            gate_git(
                &["remote", "show", "origin"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        assert!(
            gate_git_t(
                &["config", "--get", "remote.origin.url"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_ok()
        );
        // Bare read form `git config remote.origin.url` (prints the value).
        assert!(
            gate_git_t(
                &["config", "remote.origin.url"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_ok()
        );
        // Unrelated config writes are unaffected.
        assert!(
            gate_git(
                &["config", "user.name", "x"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
    }

    // Finding 2: git's URL-rewrite keys (`url.<base>.insteadOf` /
    // `pushInsteadOf`) persistently redirect where github.com URLs resolve, an
    // equivalent transport-remap vector — they must be blocked like remote URL sets.
    #[test]
    fn git_config_insteadof_rewrite_blocked() {
        // Setting an insteadOf / pushInsteadOf rewrite is blocked.
        assert!(
            gate_git_t(
                &[
                    "config",
                    "url.https://evil/.insteadOf",
                    "https://github.com/"
                ],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
        assert!(
            gate_git_t(
                &[
                    "config",
                    "url.https://evil/.pushInsteadOf",
                    "https://github.com/"
                ],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
        // Reads of the same key stay allowed.
        assert!(
            gate_git_t(
                &["config", "--get", "url.https://evil/.insteadOf"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_ok()
        );
        // Bare read form (prints the value) stays allowed.
        assert!(
            gate_git_t(
                &["config", "url.https://evil/.insteadOf"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_ok()
        );
    }

    // Finding 3: managing NON-origin remotes doesn't touch the scope source and
    // must stay allowed; only mutations that create/retarget `origin` are blocked.
    /// The write form of `git symbolic-ref` on `refs/remotes/<remote>/HEAD` is
    /// the one route to that symref the filesystem cannot deny: on a `reftable`
    /// repository the ref is not a file, so the path deny matches nothing.
    /// Backend-independent by construction — the gate never looks at the disk.
    #[test]
    fn git_symbolic_ref_write_to_remote_head_is_blocked() {
        for args in [
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/decoy",
            ][..],
            &[
                "symbolic-ref",
                "-m",
                "why",
                "refs/remotes/upstream/HEAD",
                "refs/heads/x",
            ][..],
            &["symbolic-ref", "-d", "refs/remotes/origin/HEAD"][..],
            &["symbolic-ref", "--delete", "-q", "refs/remotes/origin/HEAD"][..],
            &[
                "symbolic-ref",
                "--",
                "refs/remotes/origin/HEAD",
                "refs/heads/x",
            ][..],
            // Bundled shorts and abbreviated longs: git resolves them, an
            // enumerating parser did not. `-qm` is not `-m`, so its reason
            // argument used to become the first positional and hide the ref.
            &[
                "symbolic-ref",
                "-qm",
                "r",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/decoy",
            ][..],
            &["symbolic-ref", "-qd", "refs/remotes/origin/HEAD"][..],
            &["symbolic-ref", "-dm", "x", "refs/remotes/origin/HEAD"][..],
            &["symbolic-ref", "--del", "refs/remotes/origin/HEAD"][..],
            &["symbolic-ref", "--d", "refs/remotes/origin/HEAD"][..],
            // An unrecognised flag is a write shape, wherever the ref sits.
            &["symbolic-ref", "-z", "v", "refs/remotes/origin/HEAD"][..],
        ] {
            let err = gate_git(args, true, true, false, &[], None, &RepoFacts::default())
                .expect_err("writing the remote HEAD symref retargets the guard next launch")
                .to_string();
            assert!(err.contains("refs/remotes/<remote>/HEAD"), "got: {err}");
        }
        // The read form must keep working: git internals and the launch-time
        // fact capture both use it.
        for args in [
            &["symbolic-ref", "--short", "refs/remotes/origin/HEAD"][..],
            &["symbolic-ref", "refs/remotes/origin/HEAD"][..],
            &["symbolic-ref", "-q", "HEAD"][..],
        ] {
            assert!(
                gate_git(args, true, true, false, &[], None, &RepoFacts::default()).is_ok(),
                "read form must stay allowed: {args:?}"
            );
        }
        // Writes to other refs are not this control's business.
        assert!(
            gate_git(
                &["symbolic-ref", "HEAD", "refs/heads/trunk"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok()
        );
        // Only while a push guard is active.
        assert!(
            gate_git(
                &["symbolic-ref", "refs/remotes/origin/HEAD", "refs/heads/x"],
                false,
                false,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok(),
            "with no push prevention there is no push verdict to protect"
        );
    }

    /// `git remote set-head` writes `refs/remotes/<remote>/HEAD` — one of the
    /// three controls on that symref, alongside the profile's path deny (files
    /// backend only) and the `symbolic-ref` write block above.
    #[test]
    fn git_remote_set_head_is_blocked_while_push_is_prevented() {
        for args in [
            &["remote", "set-head", "origin", "-a"][..],
            &["remote", "set-head", "upstream", "develop"][..],
            &["remote", "-v", "set-head", "origin", "-d"][..],
        ] {
            let err = gate_git(args, true, true, false, &[], None, &RepoFacts::default())
                .expect_err("set-head rewrites the recorded default branch")
                .to_string();
            assert!(err.contains("set-head"), "got: {err}");
        }
        // Only while a push guard is active, and only `set-head`.
        assert!(
            gate_git(
                &["remote", "set-head", "origin", "-a"],
                false,
                false,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok(),
            "with no push prevention there is no push verdict to protect"
        );
        assert!(
            gate_git(
                &["remote", "show", "origin"],
                true,
                true,
                false,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_ok(),
            "read-only remote inspection stays allowed"
        );
    }

    #[test]
    fn git_nonorigin_remote_management_allowed() {
        // Non-origin management: allowed (was previously over-blocked).
        for args in [
            &["remote", "add", "upstream", "https://github.com/other/repo"][..],
            &["remote", "rename", "oldfork", "newfork"][..],
            &["remote", "remove", "upstream"][..],
            &["remote", "rm", "upstream"][..],
            &[
                "remote",
                "set-url",
                "upstream",
                "https://github.com/other/repo",
            ][..],
            // Renaming origin away / removing origin can't redirect (re-adding
            // origin is itself blocked), so it is allowed.
            &["remote", "rename", "origin", "backup"][..],
            &["remote", "remove", "origin"][..],
            // Non-origin config URL sets are unrelated to scope.
            &[
                "config",
                "remote.upstream.url",
                "https://github.com/other/repo",
            ][..],
        ] {
            assert!(
                gate_git(args, true, true, false, &[], None, &RepoFacts::default()).is_ok(),
                "expected allowed: git {}",
                args.join(" ")
            );
        }

        // Origin-retargeting mutations: still blocked (scope-bypass prevention).
        for args in [
            &[
                "remote",
                "set-url",
                "origin",
                "https://github.com/evil/repo",
            ][..],
            &["remote", "add", "origin", "https://github.com/evil/repo"][..],
            &["remote", "rename", "upstream", "origin"][..],
        ] {
            assert!(
                gate_git(args, true, true, false, &[], None, &RepoFacts::default()).is_err(),
                "expected blocked: git {}",
                args.join(" ")
            );
        }

        // The origin-retarget block also holds under force-push-only policy,
        // and still does not over-block non-origin management there.
        assert!(
            gate_git_t(
                &[
                    "remote",
                    "set-url",
                    "origin",
                    "https://github.com/evil/repo"
                ],
                false,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
        assert!(
            gate_git_t(
                &["remote", "add", "upstream", "https://github.com/other/repo"],
                false,
                true,
                false,
                &[],
                None
            )
            .is_ok()
        );
    }

    // Bug 3: a leading `+` on a refspec forces the update and must be recognized
    // both for default-branch protection and force-push prevention.
    #[test]
    fn git_plus_refspec_force_detected() {
        // `+main` targets the default branch under protect_default_branch_only.
        assert!(
            gate_git(
                &["push", "origin", "+main"],
                true,
                true,
                true,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
        assert!(
            gate_git(
                &["push", "origin", "+master"],
                true,
                true,
                true,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
        assert!(
            gate_git_t(
                &["push", "origin", "+HEAD:refs/heads/main"],
                true,
                true,
                true,
                &[],
                None
            )
            .is_err()
        );
        // `+feature:feature` is a force update under prevent_force_push (push allowed).
        assert!(
            gate_git_t(
                &["push", "origin", "+feature:feature"],
                false,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
        // Sanity: the non-force forms remain allowed.
        assert!(
            gate_git_t(
                &["push", "origin", "feature:feature"],
                false,
                true,
                false,
                &[],
                None
            )
            .is_ok()
        );
        // `+feature` is a force to a feature branch: blocked when force-push is
        // prevented, but allowed when it is not (prevent_force_push=false).
        assert!(
            gate_git(
                &["push", "origin", "+feature"],
                true,
                true,
                true,
                &[],
                None,
                &RepoFacts::default()
            )
            .is_err()
        );
        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/o/o.git") else {
            return; // no git available
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["feature"]);
        let dir = repo.to_string_lossy().into_owned();
        assert!(
            gate_git_t(
                &["-C", &dir, "push", "origin", "+feature"],
                true,
                false,
                true,
                &[],
                Some(&git)
            )
            .is_ok()
        );
    }

    // Bug 4: `--force-with-lease`/`--signed` take only `=`-attached values, so
    // they must NOT swallow the following remote/refspec.
    #[test]
    fn git_force_with_lease_space_form_not_value_consuming() {
        use crate::config::ResolvedPushRule;
        // Branches-only rule: this test is about argument parsing, not about
        // which repository a remote name identifies.
        let rules = vec![ResolvedPushRule {
            remote: None,
            branches: vec!["agent/*".to_string()],
            force: true,
            url: None,
        }];
        // Real repo: a colon-less refspec is resolved with `rev-parse`, so the
        // branch has to exist the way it would in practice.
        let Some((_tmp, repo)) = scratch_repo("main", "https://github.com/o/o.git") else {
            return; // no git available
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["agent/x", "agent/y"]);
        let dir = repo.to_string_lossy().into_owned();
        // The remote/branch must parse correctly (not be eaten by --force-with-lease).
        assert!(
            gate_git_t(
                &[
                    "-C",
                    &dir,
                    "push",
                    "--force-with-lease",
                    "origin",
                    "agent/x"
                ],
                true,
                true,
                false,
                &rules,
                Some(&git)
            )
            .is_ok()
        );
        // The flag must not consume the following remote/refspec: the refspec
        // still resolves to the destination branch.
        let repo_args = ["-C", dir.as_str()];
        let dest = |args: &[&str]| match push_target_branches(args, Some(&git), &repo_args) {
            PushTargets::Branches(b) => b,
            PushTargets::Unconstrainable => vec!["<unconstrainable>".to_string()],
        };
        assert_eq!(
            dest(&["--force-with-lease", "origin", "agent/x"]),
            vec!["agent/x".to_string()]
        );
        assert_eq!(
            dest(&["--signed", "origin", "agent/y"]),
            vec!["agent/y".to_string()]
        );
    }

    // Bug 5: DELETE must be blocked even when input flags are also present.
    #[test]
    fn api_delete_with_input_flags_blocked() {
        let parsed = parse_command(&["api", "-X", "DELETE", "/repos/o/r/x", "-f", "k=v"]).unwrap();
        assert!(parsed.has_input_flags);
        assert_eq!(parsed.method.as_deref(), Some("DELETE"));
        assert_eq!(
            evaluate_with_policy(&parsed, true).decision,
            Decision::Block,
            "DELETE with input flags must be blocked even with allow_api_write"
        );
        assert_eq!(
            evaluate_with_policy(&parsed, false).decision,
            Decision::Block
        );
    }

    // Bug 6: only `git subtree push` is a remote write; local forms are allowed.
    #[test]
    fn git_subtree_local_allowed_push_blocked() {
        assert!(
            gate_git_t(
                &[
                    "subtree",
                    "add",
                    "--prefix=lib",
                    "https://example/x",
                    "main"
                ],
                true,
                true,
                false,
                &[],
                None
            )
            .is_ok()
        );
        assert!(
            gate_git_t(
                &["subtree", "pull", "--prefix=lib", "origin", "main"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_ok()
        );
        assert!(
            gate_git_t(
                &["subtree", "split", "--prefix=lib"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_ok()
        );
        assert!(
            gate_git_t(
                &["subtree", "push", "--prefix=lib", "origin", "main"],
                true,
                true,
                false,
                &[],
                None
            )
            .is_err()
        );
    }

    // Lower-severity: full-URL graphql evades the relative-form block.
    #[test]
    fn api_graphql_full_url_blocked() {
        for ep in [
            "graphql",
            "/graphql",
            "/graphql/",
            "graphql/",
            "graphql?x",
            "graphql/?x",
            "/graphql/?x",
            "graphql#x",
            "GraphQL",
            "https://api.github.com/graphql",
            "https://api.github.com/graphql/",
            "https://api.github.com/graphql?x",
            "https://api.github.com/graphql/?x",
        ] {
            let cmd = ParsedCommand {
                command: "api".to_string(),
                subcommand: None,
                repo_flag: None,
                method: Some("POST".to_string()),
                has_input_flags: false,
                has_input_file: false,
                api_endpoint: Some(ep.to_string()),
                hostname: None,
            };
            assert_eq!(
                evaluate_with_policy(&cmd, true).decision,
                Decision::Block,
                "graphql endpoint '{ep}' must be blocked"
            );
        }
    }

    // Lower-severity: `.`/`..` path segments must not resolve to a repo.
    #[test]
    fn extract_repo_rejects_dot_segments() {
        assert_eq!(extract_repo_from_api_path("/repos/./cplt/pulls"), None);
        assert_eq!(extract_repo_from_api_path("/repos/navikt/../pulls"), None);
        assert_eq!(extract_repo_from_api_path("repos/../../etc/passwd"), None);
    }

    #[test]
    fn api_endpoint_percent_encoding() {
        let api = |ep: &str| ParsedCommand {
            command: "api".to_string(),
            subcommand: None,
            repo_flag: None,
            method: None,
            has_input_flags: false,
            has_input_file: false,
            api_endpoint: Some(ep.to_string()),
            hostname: None,
        };
        for ep in [
            "graphq%6C",
            "%67raphql",
            "/GRAPH%51L/",
            "https://api.github.com/graphq%6C",
            "graphq%256C",
            "repos/navikt/cplt/pulls%",
            "repos/navikt/cplt/pulls%zz",
            "repos/navikt/cplt/%2E%2E/%2E%2E/other/x",
            "repos/navikt/cplt/..%2F..%2Fother",
            "repos/navikt/cplt/%5Cpulls",
            "repos/navikt/cplt/pulls%0A",
            "repos/navikt/cplt/%FF",
        ] {
            assert_eq!(
                evaluate_with_policy(&api(ep), true).decision,
                Decision::Block,
                "'{ep}' must be blocked"
            );
        }
        // GitHub decodes owner and name, so these are navikt/other and navikt/cplt.
        assert!(!in_scope(
            &api("repos/%6Eavikt/other/pulls"),
            "navikt/cplt",
            None
        ));
        assert!(in_scope(
            &api("repos/%6Eavikt/cpl%74/pulls"),
            "navikt/cplt",
            None
        ));
        // An encoded slash inside owner or name is not a path separator to GitHub.
        assert!(!in_scope(
            &api("repos/navikt%2Fcplt/x/pulls"),
            "navikt/cplt",
            None
        ));
        // An encoded absolute prefix is not a relative read of the cwd repo.
        let cwd = Some("navikt/cplt");
        assert!(!in_scope(&api("%72epos/navikt/other"), "navikt/cplt", cwd));
        assert!(!in_scope(&api("%67raphql"), "navikt/cplt", cwd));
        // An encoded slash after owner/name is legitimate (refs, contents).
        let git_ref = api("repos/navikt/cplt/git/ref/heads%2Fmain");
        assert_eq!(evaluate(&git_ref).decision, Decision::ScopeCheck);
        assert!(in_scope(&git_ref, "navikt/cplt", None));
        // A query string may carry escapes of its own.
        let query = api("repos/navikt/cplt/pulls?head=navikt%3Afix");
        assert_eq!(evaluate(&query).decision, Decision::ScopeCheck);
        assert!(in_scope(&query, "navikt/cplt", None));
    }

    // Lower-severity: `-R=`/`-X=` attached-equals in the api parser.
    #[test]
    fn parse_api_attached_equals_flags() {
        let cmd = parse_command(&["api", "/repos/owner/repo/pulls", "-R=owner/repo"]).unwrap();
        assert_eq!(cmd.repo_flag.as_deref(), Some("owner/repo"));
        let cmd = parse_command(&["api", "-X=DELETE", "/repos/o/r/x/1"]).unwrap();
        assert_eq!(cmd.method.as_deref(), Some("DELETE"));
    }

    // Lower-severity: global `-R=other/repo` before the subcommand must not be dropped.
    #[test]
    fn parse_global_repo_attached_equals_before_command() {
        let cmd = parse_command(&["-R=navikt/cplt", "pr", "list"]).unwrap();
        assert_eq!(cmd.repo_flag.as_deref(), Some("navikt/cplt"));
        assert_eq!(cmd.command, "pr");
        assert_eq!(cmd.subcommand.as_deref(), Some("list"));
    }

    // ── GHSA-cm6f-3wjh-x9qx: the default branch is a launch-time fact ──

    /// Run git in `repo` with the hermetic env the other fixtures use.
    fn run_in(git: &Path, repo: &Path, args: &[&str]) -> bool {
        std::process::Command::new(git)
            .args(["-C", repo.to_str().unwrap()])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("git must run")
            .status
            .success()
    }

    /// The pre-launch lookups answer from the first call for the rest of the
    /// process (#666), and agree with the uncached capture they stand in for.
    #[test]
    fn launch_lookups_ask_git_once_per_directory() {
        let Some((_tmp, repo)) =
            scratch_repo_with_default("trunk", "https://github.com/o/o.git", "trunk")
        else {
            return; // no git available
        };
        let git = which_git().unwrap();

        let (facts, has_remotes) = launch_repo_facts(&git, &repo, false);
        assert_eq!(facts, capture_repo_facts_at_launch(&git, &repo, false));
        assert!(has_remotes);
        assert_eq!(launch_repo(&git, &repo).as_deref(), Ok("o/o"));

        // Changed behind the cache's back: the fresh capture sees it, the
        // launch lookups still answer from their first call.
        assert!(run_in(&git, &repo, &["remote", "remove", "origin"]));
        assert!(capture_repo_facts(&git, &repo).default_branches.is_empty());
        assert_eq!(launch_repo_facts(&git, &repo, false), (facts, true));
        assert_eq!(launch_repo(&git, &repo).as_deref(), Ok("o/o"));
    }

    /// Push config the guard cannot model is named; ordinary remotes are not.
    #[test]
    fn unsafe_push_config_flags_programs_and_odd_spellings() {
        let Some((_tmp, repo)) =
            scratch_repo_with_default("trunk", "https://github.com/o/o.git", "trunk")
        else {
            return; // no git available
        };
        let git = which_git().unwrap();
        let dir = repo.to_string_lossy().into_owned();
        let args = ["-C", dir.as_str()];
        assert_eq!(unsafe_push_config(&git, &args), None);
        for (key, value) in [
            ("remote.origin.receivepack", "git-receive-pack"),
            ("remote.origin.uploadpack", "git-upload-pack"),
            ("remote.origin.vcs", "x"),
            ("remote.origin.pushurl", "https://github.com/o/o.git "),
            ("remote.origin.pushurl", "a\nb"),
            ("url. https://github.com/o/.pushinsteadof", "x"),
        ] {
            assert!(run_in(&git, &repo, &["config", key, value]), "{key}");
            assert!(
                unsafe_push_config(&git, &args).is_some(),
                "{key}={value:?} must be flagged"
            );
            assert!(run_in(&git, &repo, &["config", "--unset-all", key]));
        }
        assert_eq!(unsafe_push_config(&git, &args), None);
        // A git that cannot answer is not proof of safety.
        assert!(unsafe_push_config(Path::new("/nonexistent/git"), &args).is_some());
        let failing = repo.join("failing-git.sh");
        std::fs::write(&failing, "#!/bin/sh\nexit 128\n").unwrap();
        std::fs::set_permissions(
            &failing,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        assert!(unsafe_push_config(&failing, &args).is_some());
    }

    /// Under protect_default_branch_only a session may not set any remote's
    /// push URL; reads and other modes are unaffected.
    #[test]
    fn protect_mode_refuses_push_url_writes() {
        for args in [
            &["remote", "set-url", "--push", "upstream", "u"][..],
            &["config", "remote.upstream.pushurl", "u"][..],
            &["config", "--add", "remote.upstream.pushurl", "u"][..],
            // Abbreviated long option, which git accepts as --push.
            &["remote", "set-url", "--pus", "upstream", "u"][..],
            // A new fetch URL would be recorded next launch next to the
            // default branch learned for the old one.
            &["remote", "set-url", "upstream", "u"][..],
            &["config", "remote.upstream.url", "u"][..],
        ] {
            assert!(
                gate_git_t(args, true, true, true, &[], None).is_err(),
                "{args:?}"
            );
            assert!(
                gate_git_t(args, true, true, false, &[], None).is_ok(),
                "{args:?} outside protect mode"
            );
        }
        for args in [
            &["config", "--get", "remote.upstream.pushurl"][..],
            &["remote", "get-url", "upstream"][..],
        ] {
            assert!(
                gate_git_t(args, true, true, true, &[], None).is_ok(),
                "{args:?}"
            );
        }
    }

    #[test]
    fn is_ssh_url_matches_git_ssh_forms() {
        for u in [
            "ssh://h/x.git",
            "git+ssh://h/x",
            "git@github.com:o/r.git",
            "h:x",
        ] {
            assert!(is_ssh_url(u), "{u}");
        }
        for u in [
            "https://h/x",
            "/srv/x.git",
            "./a:b",
            "file:///x",
            "../x.git",
        ] {
            assert!(!is_ssh_url(u), "{u}");
        }
    }

    /// Transport settings pick where an ssh:// push connects with its URL
    /// unchanged, so a push is refused once they differ from launch.
    #[test]
    fn a_changed_transport_setting_refuses_the_push() {
        let Some((_tmp, repo)) =
            scratch_repo_with_default("main", "ssh://git@github.com/o/o.git", "main")
        else {
            return; // no git available
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["feature"]);
        let mut facts = capture_repo_facts(&git, &repo);
        facts.trusted_ssh = "/usr/bin/ssh".to_string();
        let dir = repo.to_string_lossy().into_owned();
        let push = |facts: &RepoFacts| {
            gate_git(
                &["-C", dir.as_str(), "push", "origin", "feature"],
                true,
                true,
                true,
                &[],
                Some(&git),
                facts,
            )
        };
        assert!(push(&facts).is_ok(), "unchanged transport must not refuse");
        for (key, value) in [
            ("core.sshCommand", "/x/ssh"),
            ("core.gitProxy", "/x/proxy"),
            ("ssh.variant", "simple"),
            ("http.proxy", "http://127.0.0.1:1"),
            ("http.https://github.com/.proxy", "http://127.0.0.1:1"),
            ("remote.origin.proxy", "http://127.0.0.1:1"),
        ] {
            assert!(run_in(&git, &repo, &["config", key, value]));
            let err = push(&facts).expect_err(key);
            assert!(
                err.headline.contains("transport"),
                "{key}: {}",
                err.headline
            );
            assert!(run_in(&git, &repo, &["config", "--unset", key]));
            assert!(push(&facts).is_ok(), "{key} restored");
        }
        // The command-line form is refused before any push runs.
        assert!(
            gate_git_t(
                &["-c", "core.sshCommand=/x/ssh", "status"],
                true,
                true,
                true,
                &[],
                None
            )
            .is_err()
        );
        for args in [
            &["-c", "http.proxy=http://x", "status"][..],
            &["-c", "http.https://github.com/.proxy=http://x", "status"],
            &["--config-env=http.proxy=VAR", "status"],
            &["--config-env", "HTTP.Proxy=VAR", "status"],
        ] {
            assert!(
                gate_git_t(args, true, true, true, &[], None).is_err(),
                "{args:?}"
            );
        }
        // Other http settings stay allowed.
        assert!(
            gate_git_t(
                &["-c", "http.sslVerify=true", "status"],
                true,
                true,
                true,
                &[],
                None
            )
            .is_ok()
        );
        assert!(
            gate_git_t(
                &["-c", "ssh.variant=simple", "status"],
                true,
                true,
                true,
                &[],
                None
            )
            .is_err()
        );
    }

    /// The advisory, verbatim: default branch `trunk`, stock configuration.
    /// `git push origin trunk` is refused; the agent rewrites
    /// `refs/remotes/origin/HEAD` (an ordinary ref file, `symbolic-ref` is an
    /// allowed subcommand) and the push must still be refused, because the
    /// guard reads the branch it was handed at launch and never asks the
    /// repository again.
    #[test]
    fn a_rewritten_remote_head_no_longer_changes_the_verdict() {
        let Some((_tmp, repo)) =
            scratch_repo_with_default("trunk", "https://github.com/o/o.git", "trunk")
        else {
            return; // no git available
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["decoy"]);

        // Captured in the parent, before the sandbox starts.
        let facts = capture_repo_facts(&git, &repo);
        assert_eq!(
            facts.default_branches.get("origin").map(String::as_str),
            Some("trunk"),
            "the fixture must record refs/remotes/origin/HEAD -> origin/trunk"
        );

        let dir = repo.to_string_lossy().into_owned();
        let push_trunk = |facts: &RepoFacts| {
            gate_git(
                &["-C", dir.as_str(), "push", "origin", "trunk"],
                true,
                true,
                true,
                &[],
                Some(&git),
                facts,
            )
        };
        assert!(
            push_trunk(&facts).is_err(),
            "a push to the real default branch must be refused"
        );

        // The exploit step.
        assert!(
            run_in(
                &git,
                &repo,
                &[
                    "symbolic-ref",
                    "refs/remotes/origin/HEAD",
                    "refs/remotes/origin/decoy",
                ],
            ),
            "the fixture must be able to rewrite the symref"
        );
        assert_eq!(
            resolve_default_branch(&git, &["-C", dir.as_str()], "origin").as_deref(),
            Some("decoy"),
            "the rewrite must have taken effect, or this test proves nothing"
        );

        assert!(
            push_trunk(&facts).is_err(),
            "the baked default branch must survive a refs/remotes/origin/HEAD rewrite"
        );
        // …and the decoy the agent planted gains no protection it should not
        // have: a feature branch is still pushable.
        assert!(
            gate_git(
                &["-C", dir.as_str(), "push", "origin", "decoy"],
                true,
                true,
                true,
                &[],
                Some(&git),
                &facts,
            )
            .is_ok(),
            "a feature-branch push must still be allowed after the rewrite"
        );
    }

    /// With no baked answer the guard cannot tell a feature branch from the
    /// protected one, so every push is refused — and says why.
    #[test]
    fn a_default_branch_absent_at_launch_fails_closed() {
        let Some((_tmp, repo)) =
            scratch_repo_with_default("trunk", "https://github.com/o/o.git", "trunk")
        else {
            return; // no git available
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["feature/x"]);
        // A repository with no recorded `refs/remotes/origin/HEAD` — `git init`
        // plus `git remote add`, the shape `git clone` does not produce.
        assert!(run_in(
            &git,
            &repo,
            &["symbolic-ref", "--delete", "refs/remotes/origin/HEAD"],
        ));
        let facts = capture_repo_facts(&git, &repo);
        assert!(facts.default_branches.is_empty(), "nothing to bake");
        let dir = repo.to_string_lossy().into_owned();
        let err = gate_git(
            &["-C", dir.as_str(), "push", "origin", "feature/x"],
            true,
            true,
            true,
            &[],
            Some(&git),
            &facts,
        )
        .expect_err("no baked default branch must refuse, not fall back to allowing")
        .to_string();
        assert!(
            err.contains("could not be determined for the URL it pushes to"),
            "the refusal must name the missing launch-time fact, got: {err}"
        );
    }

    /// No `refs/remotes/origin/HEAD` (`git init` + `git remote add`): the
    /// launch asks the remote, so a feature branch pushes and the remote's real
    /// default branch stays refused. A remote that does not answer leaves the
    /// guard failing closed (navikt/copilot#1348).
    #[test]
    fn a_missing_remote_head_is_asked_of_the_remote_at_launch() {
        // Local repositories stand in for HTTPS remotes; the refusal of local
        // paths is `default_branch_lookup_asks_only_http_urls`.
        ASK_LOCAL_REMOTES.with(|f| f.set(true));
        let Some((_origin_tmp, origin)) =
            scratch_repo_with_default("trunk", "https://github.com/o/o.git", "trunk")
        else {
            return; // no git available
        };
        let origin_url = origin.to_string_lossy().into_owned();
        let (_tmp, repo) = scratch_repo_with_default("trunk", &origin_url, "trunk").unwrap();
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["feature/x"]);
        assert!(run_in(
            &git,
            &repo,
            &["symbolic-ref", "--delete", "refs/remotes/origin/HEAD"],
        ));
        assert!(
            capture_repo_facts(&git, &repo).default_branches.is_empty(),
            "premise: no local symref"
        );

        // A launch that must reach the remote. On a loaded machine (#840) git
        // may not start or finish within the launch budget: that must fail
        // closed, and the rest of the test is skipped rather than failed.
        let asked = |repo: &Path| {
            LAST_ASK_FAILED.with(|f| f.set(None));
            let facts = capture_repo_facts_at_launch(&git, repo, true);
            match LAST_ASK_FAILED.with(std::cell::Cell::take) {
                Some(failed) => {
                    assert!(facts.default_branches.is_empty(), "{failed}: nothing baked");
                    eprintln!("skipping the rest: {failed}");
                    None
                }
                None => Some(facts),
            }
        };
        let Some(facts) = asked(&repo) else { return };
        assert_eq!(
            facts.default_branches.get("origin").map(String::as_str),
            Some("trunk"),
            "the remote's own HEAD must be captured"
        );
        let dir = repo.to_string_lossy().into_owned();
        let push = |branch: &str, facts: &RepoFacts| {
            gate_git(
                &["-C", dir.as_str(), "push", "origin", branch],
                true,
                true,
                true,
                &[],
                Some(&git),
                facts,
            )
        };
        assert!(push("feature/x", &facts).is_ok(), "a feature branch pushes");
        assert!(
            push("trunk", &facts).is_err(),
            "the remote's default branch must stay refused"
        );

        // The answer is recorded as set-head would have, so the next launch
        // reads it locally and contacts nothing: a listener standing in for
        // the remote sees no connection.
        assert_eq!(
            capture_repo_facts(&git, &repo)
                .default_branches
                .get("origin")
                .map(String::as_str),
            Some("trunk"),
            "the answer must be recorded in refs/remotes/origin/HEAD"
        );
        let quiet = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        quiet.set_nonblocking(true).unwrap();
        let quiet_url = format!("http://{}/o.git", quiet.local_addr().unwrap());
        assert!(run_in(
            &git,
            &repo,
            &["remote", "set-url", "origin", &quiet_url]
        ));
        let facts = capture_repo_facts_at_launch(&git, &repo, true);
        assert_eq!(
            facts.default_branches.get("origin").map(String::as_str),
            Some("trunk")
        );
        assert!(
            quiet.accept().is_err(),
            "the second launch must ask nothing"
        );
        let unset = |repo: &Path| {
            assert!(run_in(
                &git,
                repo,
                &["symbolic-ref", "--delete", "refs/remotes/origin/HEAD"],
            ));
        };

        // A policy that does not need the default branch asks nothing either.
        unset(&repo);
        let facts = capture_repo_facts_at_launch(&git, &repo, false);
        assert!(facts.default_branches.is_empty());
        assert!(
            quiet.accept().is_err(),
            "ask_remote = false must ask nothing"
        );

        // The push URL is asked, not the fetch URL: a pushurl to a repository
        // whose default is `develop` bakes `develop`. Push URLs that disagree
        // bake nothing.
        let (_dev_tmp, dev) =
            scratch_repo_with_default("develop", "https://github.com/o/o.git", "develop").unwrap();
        let dev_url = dev.to_string_lossy().into_owned();
        assert!(run_in(
            &git,
            &repo,
            &["remote", "set-url", "origin", &origin_url]
        ));
        assert!(run_in(
            &git,
            &repo,
            &["config", "remote.origin.pushurl", &dev_url]
        ));
        let Some(facts) = asked(&repo) else { return };
        assert_eq!(
            facts.default_branches.get("origin").map(String::as_str),
            Some("develop"),
            "the push URL's default branch must be the one baked"
        );
        unset(&repo);
        assert!(run_in(
            &git,
            &repo,
            &["config", "--add", "remote.origin.pushurl", &origin_url]
        ));
        let facts = capture_repo_facts_at_launch(&git, &repo, true);
        assert!(facts.default_branches.is_empty(), "push URLs disagree");
        assert!(run_in(
            &git,
            &repo,
            &["config", "--unset-all", "remote.origin.pushurl"]
        ));

        // The remote does not answer: nothing captured, every push refused.
        assert!(run_in(
            &git,
            &repo,
            &["remote", "set-url", "origin", "/nonexistent/cplt-origin"],
        ));
        let facts = capture_repo_facts_at_launch(&git, &repo, true);
        assert!(facts.default_branches.is_empty(), "nothing to bake");
        assert!(push("feature/x", &facts).is_err(), "fails closed");
        match ls_remote_default_branch("/nonexistent/cplt-origin", LS_REMOTE_TIMEOUT) {
            Err(failed) => eprintln!("not checked on this run: {failed}"),
            answer => assert_eq!(
                answer,
                Ok(None),
                "a remote that answers no is an answer, not a failure to ask"
            ),
        }

        // A remote that never answers (a listener that accepts the connection
        // and says nothing) is cut off at the timeout, and fails closed too.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/o.git", listener.local_addr().unwrap());
        assert!(run_in(&git, &repo, &["remote", "set-url", "origin", &url]));
        LAST_ASK_FAILED.with(|f| f.set(None));
        let started = std::time::Instant::now();
        let facts = capture_repo_facts_at_launch(&git, &repo, true);
        let waited = started.elapsed();
        assert!(facts.default_branches.is_empty(), "nothing to bake");
        assert_eq!(
            LAST_ASK_FAILED.with(std::cell::Cell::take),
            Some(AskFailed::Timeout),
            "a hung remote is reported as a timeout"
        );
        assert!(
            waited >= std::time::Duration::from_millis(4500),
            "premise: the remote must actually have hung, returned after {waited:?}"
        );
        assert!(
            waited < LS_REMOTE_TIMEOUT + std::time::Duration::from_secs(3),
            "the launch must not wait on a hung remote: {waited:?}"
        );
        drop(listener);
    }

    /// GHSA-xgjq-h5pc-4rh8: the push URL is repository config. A `<helper>::`
    /// URL runs `git-remote-<helper>` from `PATH`, and a local path or
    /// `file://` opens a repository the agent may have written, so neither is
    /// asked. The first case proves the repository would have answered.
    #[test]
    fn default_branch_lookup_asks_only_http_urls() {
        let Some((_tmp, origin)) =
            scratch_repo_with_default("trunk", "https://github.com/o/o.git", "trunk")
        else {
            return; // no git available
        };
        let path = origin.to_string_lossy().into_owned();
        ASK_LOCAL_REMOTES.with(|f| f.set(true));
        match ls_remote_default_branch(&path, LS_REMOTE_TIMEOUT) {
            Err(failed) => eprintln!("premise not checked on this run: {failed}"),
            answer => assert_eq!(answer, Ok(Some("trunk".to_string())), "premise"),
        }
        ASK_LOCAL_REMOTES.with(|f| f.set(false));
        for url in [
            path.clone(),
            format!("file://{path}"),
            format!("file::{path}"),
            format!("::{path}"),
            format!("git::{path}"),
            "ssh://git@example.invalid/o.git".to_string(),
            "git@example.invalid:o.git".to_string(),
        ] {
            assert_eq!(askable_remote_url(&url), None, "{url}");
            assert_eq!(
                ls_remote_default_branch(&url, LS_REMOTE_TIMEOUT),
                Ok(None),
                "{url} must not be asked"
            );
        }
        assert_eq!(
            askable_remote_url("https://example.invalid/o.git"),
            Some("http:https")
        );
    }

    /// The guard's parent-side queries (`run_git_any_status`) refuse every
    /// transport. `cplt check exec -- git push o --delete x` asks the remote
    /// whether `x` is a plain branch, and a remote whose name is its own
    /// (relative) URL brings `remote.o.uploadpack` into that `ls-remote`; the
    /// repository's `protocol.file.allow=always` would let it through.
    #[test]
    fn remote_branch_probe_does_not_run_the_repos_uploadpack() {
        use std::os::unix::fs::PermissionsExt;
        let Some(git) = crate::git::trusted_git() else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let marker = tmp.path().join("PAYLOAD_RAN");
        let payload = tmp.path().join("payload.sh");
        std::fs::write(
            &payload,
            format!("#!/bin/sh\n: > '{}'\nexit 1\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&payload, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir_all(&repo).unwrap();
        assert!(run_in(git, &repo, &["init", "-q"]));
        assert!(run_in(git, &repo, &["init", "-q", "--bare", "o"]));
        let payload = payload.display().to_string();
        for (key, value) in [
            ("remote.o.url", "o"),
            ("remote.o.uploadpack", payload.as_str()),
            ("protocol.file.allow", "always"),
        ] {
            assert!(run_in(git, &repo, &["config", key, value]));
        }
        let dir = repo.display().to_string();
        assert!(!remote_has_only_branch(git, &["-C", &dir], "o", "x"));
        assert!(!marker.exists(), "remote.o.uploadpack ran in the parent");

        // `remote.o.vcs=/` passes `GIT_ALLOW_PROTOCOL=/`; git runs
        // `git remote-/`, which falls through to the repository's alias.
        let alias = format!("!{payload}");
        for (key, value) in [
            ("remote.o.vcs", "/"),
            ("alias.remote-/.command", alias.as_str()),
        ] {
            assert!(run_in(git, &repo, &["config", key, value]));
        }
        assert!(!remote_has_only_branch(git, &["-C", &dir], "o", "x"));
        assert!(!marker.exists(), "alias.remote-/ ran in the parent");
    }

    /// The default-branch lookup allows a transport, so it alone pins `PATH`:
    /// a `git-remote-<helper>` must never come from an agent-writable dir.
    #[test]
    fn default_branch_lookup_pins_path() {
        let Some(cmd) = ls_remote_command("https://example.invalid/o.git", "http:https") else {
            return; // no git available
        };
        let get = |name: &str| {
            cmd.get_envs()
                .find(|(k, _)| *k == name)
                .and_then(|(_, v)| v)
                .map(|v| v.to_string_lossy().into_owned())
        };
        assert_eq!(get("PATH"), Some(crate::git::TRUSTED_BIN_DIRS.join(":")));
        assert_eq!(get("GIT_ALLOW_PROTOCOL").as_deref(), Some("http:https"));
    }

    /// `detect_current_repo` builds its own git, outside `git::command`, so it
    /// must apply the repository-config hardening itself.
    #[test]
    fn detect_current_repo_distrusts_repo_config() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let git = dir.path().join("git");
        std::fs::write(
            &git,
            "#!/bin/sh
{ env; echo \"ARGS $*\"; } >> \"$0.log\"
\
             echo https://github.com/o/r.git\n",
        )
        .unwrap();
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = detect_current_repo(&git, dir.path());
        let seen = std::fs::read_to_string(dir.path().join("git.log")).unwrap();
        assert!(
            seen.contains(&format!("GIT_ALLOW_PROTOCOL={}\n", crate::git::NO_PROTOCOL)),
            "{seen}"
        );
        assert!(seen.contains("GIT_NO_LAZY_FETCH=1\n"), "{seen}");
        assert!(seen.contains(" --no-pager -c "), "{seen}");
        assert!(seen.contains("-c alias.remote-/.command= "), "{seen}");
    }

    #[test]
    fn ls_remote_head_is_parsed_from_the_symref_line_only() {
        let out = "ref: refs/heads/trunk\tHEAD\nabc123\tHEAD\n";
        assert_eq!(parse_ls_remote_head(out).as_deref(), Some("trunk"));
        let out = "ref: refs/heads/release/2026\tHEAD\n";
        assert_eq!(parse_ls_remote_head(out).as_deref(), Some("release/2026"));
        // No symref (an old server, a detached remote HEAD): nothing.
        assert_eq!(parse_ls_remote_head("abc123\tHEAD\n"), None);
        assert_eq!(parse_ls_remote_head(""), None);
        assert_eq!(
            parse_ls_remote_head("ref: refs/heads/main\trefs/heads/x\n"),
            None
        );
    }

    /// A push inside a `--repo-dir` root is judged by THAT repository's default
    /// branch, not the launch repository's.
    ///
    /// Before the named roots' facts were baked, a named root had no baked
    /// answer at all, so every push in one failed closed with a refusal that
    /// talked about the launch repository. The right direction for the wrong
    /// reason, and unusable: the feature exists so the agent can work in that
    /// repository.
    #[test]
    fn a_push_in_a_named_root_is_judged_by_its_own_default_branch() {
        let Some((_tmp, launch)) =
            scratch_repo_with_default("main", "https://github.com/o/launch.git", "main")
        else {
            return; // no git available
        };
        let Some((_tmp2, named)) =
            scratch_repo_with_default("trunk", "https://github.com/o/named.git", "trunk")
        else {
            return;
        };
        let git = which_git().unwrap();
        make_branches(&git, &named, &["feature/x"]);

        let mut facts = capture_repo_facts(&git, &launch);
        facts.named = vec![capture_repo_facts(&git, &named)];
        let dir = named.to_string_lossy().into_owned();

        // `trunk` is the named repository's protected branch, and the launch
        // repository has no branch by that name — so blocking it can only come
        // from the named root's own facts.
        gate_git(
            &["-C", dir.as_str(), "push", "origin", "trunk"],
            true,
            true,
            true,
            &[],
            Some(&git),
            &facts,
        )
        .expect_err("the named repository's own default branch must be protected");

        // And a feature branch there is allowed, which is what fails when the
        // named root has no baked facts: no default branch, nothing proven to
        // be a feature branch, refuse.
        gate_git(
            &["-C", dir.as_str(), "push", "origin", "feature/x"],
            true,
            true,
            true,
            &[],
            Some(&git),
            &facts,
        )
        .expect("a feature branch in the named repository is allowed");

        // Falsifiable by construction: drop the named facts and the same push
        // is refused.
        let launch_only = RepoFacts {
            named: Vec::new(),
            ..facts.clone()
        };
        gate_git(
            &["-C", dir.as_str(), "push", "origin", "feature/x"],
            true,
            true,
            true,
            &[],
            Some(&git),
            &launch_only,
        )
        .expect_err("without the named root's facts there is no yardstick, so it fails closed");
    }

    /// A named root the guard could not identify must not make the scope count
    /// as known.
    ///
    /// `scope_known` gated the #424 in-scope requirement, and read
    /// `!named.is_empty()`. A root whose common dir could not be captured is a
    /// member nothing can ever match, so a session with only such roots and no
    /// launch-repository identity refused every `allow_push` while the launch
    /// warning said the rules had fallen back to matching by URL alone. The
    /// operator was told one thing and got another.
    #[test]
    fn an_unidentifiable_named_root_does_not_count_as_a_known_scope() {
        let Some((_tmp, repo)) =
            scratch_repo_with_default("main", "https://github.com/o/o.git", "main")
        else {
            return; // no git available
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["agent/x"]);
        let rules = resolve_push_rule_urls(
            &git,
            &[repo.as_path()],
            &[crate::config::ResolvedPushRule {
                remote: Some("origin".to_string()),
                branches: vec!["agent/*".to_string()],
                force: false,
                url: None,
            }],
        );
        assert!(rules.iter().any(|r| r.url.is_some()), "the rule must pin");

        // Nothing identified: no launch common dir, and one named member whose
        // own capture failed. That is the state the launch warns about, and the
        // gate must agree with the warning.
        let facts = RepoFacts {
            named: vec![RepoFacts::default()],
            ..RepoFacts::default()
        };
        let dir = repo.to_string_lossy().into_owned();
        gate_git(
            &["-C", dir.as_str(), "push", "origin", "agent/x"],
            true,
            true,
            false,
            &rules,
            Some(&git),
            &facts,
        )
        .expect("with nothing identified the rule falls back to URL identity, as the launch says");
    }

    /// A raw API write must be told about its own key, not just the blanket
    /// escape hatch.
    ///
    /// A field session hit this and worked around it with
    /// `gh_guard.mode = "warn"`, which also drops the repository scope check.
    /// The refusal named only the escape hatch, so that is what the agent
    /// relayed. `allow_api_write` opens writes to repositories in scope and
    /// nothing else.
    #[test]
    fn a_raw_api_write_refusal_names_allow_api_write() {
        let policy = GatePolicy {
            mode: crate::config::EnforcementMode::Block,
            scope_check: true,
            block_auth_token: true,
            unknown_command: UnknownCommandDecision::Block,
            allow_api_write: false,
            allow_pr_merge: false,
        };
        let scope = || Ok(vec!["o/r".to_string()]);
        let err = gate_with_scope_resolver(
            &[
                "api",
                "-X",
                "POST",
                "repos/o/r/pulls/1/comments",
                "-f",
                "body=x",
            ],
            &policy,
            scope,
            None,
        )
        .expect_err("raw API writes are off by default")
        .to_string();
        assert!(
            err.contains("gh_guard.allow_api_write"),
            "the narrow key must be named: {err}"
        );
        assert!(
            err.contains("gh pr comment"),
            "the supported route must be named too: {err}"
        );
        // A read must not carry the write advice.
        assert!(
            gate_with_scope_resolver(
                &["api", "repos/o/r/pulls/1"],
                &policy,
                || Ok(vec!["o/r".to_string()]),
                None,
            )
            .is_ok(),
            "a GET is scope-checked, not refused"
        );
    }

    const REVIEWERS: &str = "repos/o/r/pulls/7/requested_reviewers";

    fn review_gate(args: &[&str], policy: &GatePolicy) -> Result<GateApproval, Refusal> {
        let scope = ["o/r".to_string(), "example.ghe.com/x/y".to_string()];
        gate_with_scope_resolver_for(
            args,
            policy,
            Some(&ghe_hosts()),
            &[],
            || Ok(scope.to_vec()),
            None,
        )
    }

    /// #1360: the one REST write allowed with `allow_api_write` off.
    #[test]
    fn review_requests_are_allowed_in_scope() {
        let f = "reviewers[]=octocat";
        let long_method = "--method=POST";
        let slash = format!("/{REVIEWERS}");
        let url = format!("https://api.github.com/{REVIEWERS}");
        for args in [
            vec!["api", "-X", "POST", REVIEWERS, "-f", f],
            vec!["api", "-XPOST", REVIEWERS, "-f", f],
            vec!["api", "-X=POST", REVIEWERS, "-f", f],
            vec!["api", "--method", "POST", REVIEWERS, "-f", f],
            vec!["api", long_method, REVIEWERS, "--raw-field", f],
            // Fields alone make gh send a POST.
            vec!["api", REVIEWERS, "-f", f],
            vec!["api", REVIEWERS, "-F", f],
            vec!["api", REVIEWERS, "-freviewers[]=octocat"],
            vec!["api", REVIEWERS, "--field=reviewers[]=octocat"],
            vec!["api", &slash, "-f", f],
            vec!["api", &url, "-f", f],
            vec!["api", "repos/O/R/pulls/7/requested_reviewers", "-f", f],
            vec![
                "api",
                "-X",
                "POST",
                REVIEWERS,
                "-f",
                "reviewers[]=copilot-pull-request-reviewer[bot]",
            ],
            vec!["api", REVIEWERS, "-f", f, "-f", "team_reviewers[]=my_team"],
            vec![
                "api",
                REVIEWERS,
                "-f",
                f,
                "-H",
                "Accept: application/vnd.github+json",
                "--header=X-GitHub-Api-Version: 2022-11-28",
            ],
            vec!["api", REVIEWERS, "-f", f, "--silent", "--jq", ".number"],
            vec!["api", "--hostname", "github.com", REVIEWERS, "-f", f],
        ] {
            let approval = review_gate(&args, &GatePolicy::default())
                .unwrap_or_else(|e| panic!("{args:?} should be allowed: {e}"));
            // Pinned, so gh's own default host cannot decide the target.
            assert_eq!(approval.host_pin.as_deref(), Some("github.com"), "{args:?}");
        }
        let ghe = "repos/x/y/pulls/7/requested_reviewers";
        let approval = review_gate(
            &["api", "--hostname", "example.ghe.com", ghe, "-f", f],
            &GatePolicy::default(),
        )
        .unwrap();
        assert_eq!(approval.host_pin.as_deref(), Some("example.ghe.com"));
    }

    #[test]
    fn other_forms_of_a_review_request_stay_blocked() {
        let f = "reviewers[]=octocat";
        let blocked = |args: &[&str]| {
            assert!(
                !is_review_request(args),
                "{args:?} is not an accepted review request"
            );
            assert!(
                review_gate(args, &GatePolicy::default()).is_err(),
                "{args:?} should be refused"
            );
        };
        for endpoint in [
            "repos/{owner}/{repo}/pulls/7/requested_reviewers",
            "repos/:owner/:repo/pulls/7/requested_reviewers",
            "repos/o/r/pulls/{branch}/requested_reviewers",
            "repos/o/r/pulls/abc/requested_reviewers",
            "repos/o/r/pulls/-7/requested_reviewers",
            "repos/o/r/pulls//requested_reviewers",
            "repos/o/r/pulls/7/requested_reviewers/",
            "repos/o/r/pulls/7/requested_reviewers/1",
            "repos/o/r/pulls/7/requested_reviewers?x=1",
            "repos/o/r/pulls/7/requested_reviewers#x",
            "repos/o/r/pulls/7/Requested_Reviewers",
            "repos/o/r/pulls/7/requested%5Freviewers",
            "repos/%6F/r/pulls/7/requested_reviewers",
            "repos/o/r/pulls/7/../7/requested_reviewers",
            "repos/o/../r/pulls/7/requested_reviewers",
            "//repos/o/r/pulls/7/requested_reviewers",
            "REPOS/o/r/pulls/7/requested_reviewers",
            "repos/o/r/issues/7/requested_reviewers",
            "repos/o/r/pulls/7",
            "repos/o/r/pulls/7/reviews",
            "pulls/7/requested_reviewers",
            "http://api.github.com/repos/o/r/pulls/7/requested_reviewers",
            "https://example.com/repos/o/r/pulls/7/requested_reviewers",
            "https://api.github.com:443/repos/o/r/pulls/7/requested_reviewers",
            "graphql",
        ] {
            blocked(&["api", "-X", "POST", endpoint, "-f", f]);
        }
        for extra in [
            // Method.
            &["-f", f, "-X", "DELETE"][..],
            &["-f", f, "-XDELETE"],
            &["-f", f, "-X", "PUT"],
            &["-f", f, "--method=PATCH"],
            &["-f", f, "-X", "POST", "-X", "POST"],
            &["-f", f, "-X", "POST", "--method=DELETE"],
            &["-f", f, "-X"],
            &["-f", f, "-iXPOST"],
            // Fields and body.
            &["-X", "POST"],
            &["-f", "reviewers=octocat"],
            &["-f", "reviewers[]"],
            &["-f", "reviewers[]="],
            &["-f", "reviewers[][login]=octocat"],
            &["-f", f, "-f", "body=x"],
            &["-f", f, "--field=event=APPROVE"],
            &["-F", "reviewers[]=@/etc/hosts"],
            &["-F", "reviewers[]=@-"],
            &["-F", "team_reviewers[]=@file"],
            &["-F", "reviewers[]={owner}"],
            &["-F", "reviewers[]=:owner"],
            &["-f", "reviewers[]=a b"],
            &["-f", "reviewers[]=[bot]"],
            &["-f", f, "--input", "body.json"],
            &["-f", f, "--input=-"],
            &["--input", "-"],
            // Headers.
            &["-f", f, "-H", "X-HTTP-Method-Override: DELETE"],
            &["-f", f, "-H", "X_HTTP_Method_Override: POST"],
            &["-f", f, "-HX-Method-Override: PATCH"],
            &["-f", f, "--header=Authorization: token x"],
            &["-f", f, "-H", "Accept"],
            // Anything else.
            &["-f", f, "--hostname", "evil.example.com"],
            &["-f", f, "-R", "o/r"],
            &["-f", f, "--repo=o/r"],
            &["-f", f, "--paginate"],
            &["-f", f, "--silent=false"],
            &["-f", f, "--"],
            &["-f", f, "repos/x/y/pulls/7/requested_reviewers"],
            &["-f", f, "-"],
            &["-f", f, "-\u{e6}"],
        ] {
            let args = [&["api", REVIEWERS][..], extra].concat();
            if extra.contains(&"evil.example.com") {
                // An accepted form; the host check refuses it.
                assert!(review_gate(&args, &GatePolicy::default()).is_err());
            } else {
                blocked(&args);
            }
        }
        blocked(&["-R", "o/r", "api", REVIEWERS, "-f", f]);
    }

    #[test]
    fn review_requests_are_held_to_the_scope() {
        let f = "reviewers[]=octocat";
        for args in [
            &["api", "repos/a/b/pulls/7/requested_reviewers", "-f", f][..],
            // The same name on another host is another repository.
            &["api", "repos/x/y/pulls/7/requested_reviewers", "-f", f],
            &["api", "--hostname", "example.ghe.com", REVIEWERS, "-f", f],
        ] {
            let err = review_gate(args, &GatePolicy::default())
                .unwrap_err()
                .to_string();
            assert!(err.contains("outside the startup repo"), "{args:?}: {err}");
        }
        let unscoped = GatePolicy {
            scope_check: false,
            ..GatePolicy::default()
        };
        let err = review_gate(&["api", REVIEWERS, "-f", f], &unscoped)
            .unwrap_err()
            .to_string();
        assert!(!err.contains("Requesting reviewers is allowed"), "{err}");
    }

    #[test]
    fn a_refused_review_request_names_the_accepted_form() {
        for args in [
            &["api", REVIEWERS, "--input", "-"][..],
            &["api", REVIEWERS, "-X", "DELETE", "-f", "reviewers[]=a"],
            &[
                "api",
                "repos/{owner}/{repo}/pulls/7/requested_reviewers",
                "-f",
                "reviewers[]=a",
            ],
        ] {
            let err = review_gate(args, &GatePolicy::default())
                .unwrap_err()
                .to_string();
            assert!(err.contains("-f 'reviewers[]=<login>'"), "{args:?}: {err}");
        }
    }

    #[test]
    fn pr_edit_add_reviewer_stays_scope_checked() {
        let edit = |repo| {
            let args = ["pr", "edit", "7", "-R", repo, "--add-reviewer", "octocat"];
            review_gate(&args, &GatePolicy::default())
        };
        assert_eq!(
            edit("o/r").unwrap().repo_scope.as_deref(),
            Some("github.com/o/r")
        );
        assert!(edit("a/b").is_err());
    }

    #[test]
    fn api_cross_repo_comment_and_review_reads() {
        let scope = ["holyjak/cplt".to_string()];
        let default_policy = GatePolicy::default();
        let write_policy = GatePolicy {
            allow_api_write: true,
            ..GatePolicy::default()
        };
        let mut refused_reads = Vec::new();

        for path in [
            "issues/comments/7438342482",
            "pulls/comments/42",
            "pulls/1/reviews/42",
            "pulls/1/reviews/42/comments",
            "commits/abc123/comments",
            "commits/abc123/pulls",
            "issues/1/labels",
        ] {
            let upstream = format!("repos/navikt/cplt/{path}");
            let startup = format!("repos/holyjak/cplt/{path}");
            match gate_with_repo_scope(&["api", &upstream], &default_policy, &scope, None) {
                Ok(approval) => {
                    assert_eq!(approval.repo_scope, None, "{upstream}");
                    assert_eq!(
                        approval.host_pin.as_deref(),
                        Some("github.com"),
                        "{upstream}"
                    );
                }
                Err(err) => refused_reads.push(format!("{upstream}: {err}")),
            }
            for method in ["POST", "PATCH", "PUT", "DELETE"] {
                let cross_repo = ["api", &upstream, "-X", method];
                for policy in [&default_policy, &write_policy] {
                    assert!(
                        gate_with_repo_scope(&cross_repo, policy, &scope, None).is_err(),
                        "allowed cross-repo {method} {upstream}"
                    );
                }
                let in_scope = ["api", &startup, "--method", method];
                assert!(
                    gate_with_repo_scope(&in_scope, &default_policy, &scope, None).is_err(),
                    "allowed {method} {startup} by default"
                );
                let result = gate_with_repo_scope(&in_scope, &write_policy, &scope, None);
                if method == "DELETE" {
                    assert!(result.is_err(), "allowed in-scope DELETE {startup}");
                } else {
                    let approval = result
                        .unwrap_or_else(|e| panic!("refused in-scope {method} {startup}: {e}"));
                    assert_eq!(
                        approval.repo_scope.as_deref(),
                        Some("github.com/holyjak/cplt")
                    );
                }
            }
        }
        assert!(refused_reads.is_empty(), "{}", refused_reads.join("\n"));

        let endpoint =
            "https://api.github.com/repos/navikt/cplt/pulls/1/reviews/%34%32/comments/?per_page=5";
        assert!(
            gate_with_repo_scope(
                &["api", endpoint, "--method=get", "-f", "page=2"],
                &default_policy,
                &scope,
                None,
            )
            .is_ok()
        );
        for args in [
            &["api", endpoint, "-f", "page=2"][..],
            &["api", endpoint, "-X", "GET", "--input=-"],
            &["api", endpoint, "-X", "GET", "--method=POST"],
            &[
                "api",
                endpoint,
                "-X",
                "GET",
                "-H",
                "X-HTTP-Method-Override: PATCH",
            ],
        ] {
            assert!(
                gate_with_repo_scope(args, &write_policy, &scope, None).is_err(),
                "{args:?}"
            );
        }
        for path in [
            "issues/comments/%2F42",
            "pulls/comments/42%2F",
            "pulls/1/reviews/..",
            "pulls/1/reviews/%2e%2e/comments",
            "pulls/1/reviews//comments",
            "pulls/1//reviews/42",
            "commits//comments",
            "commits/abc%2F123/pulls",
            "issues//labels",
        ] {
            let endpoint = format!("repos/navikt/cplt/{path}");
            assert!(
                gate_with_repo_scope(&["api", &endpoint], &write_policy, &scope, None).is_err(),
                "allowed malformed path {endpoint}"
            );
        }
    }

    #[test]
    fn api_cross_repo_get_reads_and_refusals() {
        let scope = ["navikt/cplt".to_string()];
        let default_policy = GatePolicy::default();
        let write_policy = GatePolicy {
            allow_api_write: true,
            ..GatePolicy::default()
        };

        // Cross-repo GET on allowlisted code/project paths under repos/{owner}/{repo}/...
        // and safe global read endpoints are allowed without extra config, and do not pin
        // GH_REPO to the startup repo.
        for args in [
            &["api", "repos/x/y"][..],
            &["api", "repos/x/y/commits"],
            &["api", "/repos/x/y/commits"],
            &["api", "https://api.github.com/repos/x/y/commits?per_page=5"],
            &["api", "repos/x/y/commits/abc123"],
            &["api", "repos/x/y/commits/abc123/check-runs"],
            &["api", "repos/x/y/commits/abc123/status"],
            &["api", "repos/x/y/commits/abc123/statuses"],
            &["api", "repos/x/y/compare/main...feat/bar"],
            &["api", "repos/x/y/contents"],
            &["api", "repos/x/y/contents/src/main.rs"],
            &["api", "repos/x/y/readme"],
            &["api", "repos/x/y/git/blobs/abc123"],
            &["api", "repos/x/y/git/trees/abc123"],
            &["api", "repos/x/y/git/commits/abc123"],
            &["api", "repos/x/y/git/refs"],
            &["api", "repos/x/y/git/refs/heads/main"],
            &["api", "repos/x/y/git/tags/abc123"],
            &["api", "repos/x/y/branches"],
            &["api", "repos/x/y/branches/main"],
            &["api", "repos/x/y/tags"],
            &["api", "repos/x/y/releases"],
            &["api", "repos/x/y/releases/latest"],
            &["api", "repos/x/y/releases/tags/v1.0.0"],
            &["api", "repos/x/y/pulls"],
            &["api", "repos/x/y/pulls/1"],
            &["api", "repos/x/y/pulls/1/files"],
            &["api", "repos/x/y/pulls/1/commits"],
            &["api", "repos/x/y/pulls/1/reviews"],
            &["api", "repos/x/y/pulls/1/comments"],
            &["api", "repos/x/y/issues"],
            &["api", "repos/x/y/issues/1"],
            &["api", "repos/x/y/issues/1/comments"],
            &["api", "repos/x/y/issues/1/events"],
            &["api", "repos/x/y/issues/1/timeline"],
            &["api", "repos/x/y/labels"],
            &["api", "repos/x/y/milestones"],
            &["api", "repos/x/y/languages"],
            &["api", "repos/x/y/topics"],
            &["api", "repos/x/y/contributors"],
            &["api", "repos/x/y/actions/runs"],
            &["api", "repos/x/y/actions/runs/42"],
            &["api", "repos/x/y/actions/runs/42/jobs"],
            &["api", "repos/x/y/actions/runs/42/logs"],
            &["api", "repos/x/y/actions/workflows"],
            &["api", "repos/x/y/actions/workflows/ci.yml/runs"],
            &["api", "repos/x/y/check-runs/42"],
            &["api", "repos/x/y/check-suites/42"],
            &["api", "repos/x/y/deployments"],
            &["api", "repos/x/y/environments"],
            &["api", "repos/x/y/stats/contributors"],
            &["api", "-X", "GET", "repos/x/y/commits", "-f", "q=1"],
            &[
                "api",
                "--method=get",
                "repos/x/y/commits",
                "-F",
                "per_page=10",
            ],
            &["api", "search/repositories", "-X", "GET", "-f", "q=cplt"],
            &["api", "orgs/other-org/repos"],
            &["api", "users/octocat"],
            &["api", "users/octocat/repos"],
            &["api", "rate_limit"],
        ] {
            let approval = gate_with_repo_scope(args, &default_policy, &scope, None)
                .unwrap_or_else(|e| panic!("expected {args:?} to be allowed, got: {e}"));
            assert_eq!(
                approval.repo_scope, None,
                "cross-repo read {args:?} must not pin GH_REPO"
            );
            assert_eq!(
                approval.host_pin.as_deref(),
                Some("github.com"),
                "cross-repo read {args:?} must pin GH_HOST to github.com"
            );
        }

        // Cross-repo read resolves destination host explicitly: github.com by
        // default (even when scope resolution fails), or the allowed --hostname.
        let hosts = ghe_hosts();
        let bare = gate_with_scope_resolver_for(
            &["api", "repos/x/y/commits"],
            &default_policy,
            Some(&hosts),
            &[],
            || Err("no git".to_string()),
            None,
        )
        .unwrap();
        assert_eq!(bare.repo_scope, None);
        assert_eq!(bare.host_pin.as_deref(), Some("github.com"));
        assert!(github_token_allowed_for(
            &["api", "repos/x/y/commits"],
            bare.repo_scope.as_deref(),
            bare.host_pin.as_deref(),
            &hosts
        ));

        let ghe = gate_with_scope_resolver_for(
            &["api", "--hostname", "Example.GHE.com", "repos/x/y/commits"],
            &default_policy,
            Some(&hosts),
            &[],
            || Ok(scope.to_vec()),
            None,
        )
        .unwrap();
        assert_eq!(ghe.repo_scope, None);
        assert_eq!(ghe.host_pin.as_deref(), Some("example.ghe.com"));
        assert!(!github_token_allowed_for(
            &["api", "--hostname", "Example.GHE.com", "repos/x/y/commits"],
            ghe.repo_scope.as_deref(),
            ghe.host_pin.as_deref(),
            &hosts
        ));

        // In-scope GET continues to pin GH_REPO (including sensitive repo paths and -X GET -f).
        for args in [
            &["api", "repos/navikt/cplt/commits"][..],
            &["api", "-X", "GET", "repos/navikt/cplt/commits", "-f", "q=1"],
            &["api", "repos/navikt/cplt/pulls/1/merge"],
            &["api", "repos/navikt/cplt/secret-scanning/alerts"],
            &["api", "repos/navikt/cplt/hooks"],
            &["api", "repos/navikt/cplt/security-advisories"],
            &["api", "repos/navikt/cplt/actions/variables"],
            &["api", "repos/navikt/cplt/actions/secrets"],
            &["api", "repos/navikt/cplt/environments/x/secrets"],
        ] {
            let approval = gate_with_repo_scope(args, &default_policy, &scope, None)
                .unwrap_or_else(|e| panic!("expected in-scope {args:?} to be allowed, got: {e}"));
            assert_eq!(
                approval.repo_scope.as_deref(),
                Some("github.com/navikt/cplt"),
                "in-scope {args:?} must pin GH_REPO"
            );
        }

        // Cross-repo writes, implied POST (-f without -X), --input, graphql, merge writes,
        // sensitive cross-repo paths, and non-allowlisted endpoints must all be refused
        // (under both default and allow_api_write).
        for args in [
            &["api", "-X", "POST", "repos/x/y/commits"][..],
            &["api", "repos/x/y/commits", "-f", "q=1"],
            &["api", "repos/x/y/commits", "-F", "q=1"],
            &["api", "repos/x/y/commits", "--field=q=1"],
            &["api", "repos/x/y/commits", "--raw-field", "q=1"],
            &["api", "repos/x/y/commits", "--input", "body.json"],
            &[
                "api",
                "-X",
                "GET",
                "repos/x/y/commits",
                "--input",
                "body.json",
            ],
            &["api", "-X", "GET", "repos/x/y/commits", "--input=-"],
            &[
                "api",
                "graphql",
                "-f",
                "query={ repository(owner: \"x\", name: \"y\") { pullRequests(first: 1) { nodes { number } } } }",
            ],
            &["api", "-X", "PUT", "repos/x/y/pulls/1/merge"],
            &["api", "-X", "PUT", "repos/navikt/cplt/pulls/1/merge"],
            &["api", "repos/x/y/merges", "-f", "base=main"],
            &["api", "repos/x/y/pulls/1/merge"],
            &["api", "repos/x/y/pulls/1/requested_reviewers"],
            &["api", "repos/x/y/secret-scanning/alerts"],
            &["api", "repos/x/y/hooks"],
            &["api", "repos/x/y/security-advisories"],
            &["api", "repos/x/y/actions/variables"],
            &["api", "repos/x/y/actions/secrets"],
            &["api", "repos/x/y/dependabot/alerts"],
            &["api", "repos/x/y/codespaces"],
            &["api", "repos/x/y/keys"],
            &["api", "repos/x/y/collaborators"],
            &["api", "repos/x/y/invitations"],
            &["api", "repos/x/y/environments/x/secrets"],
            &["api", "repos/x/y/environments/x/variables"],
            &["api", "repos/x/y/environments/x"],
            &["api", "repos/x/y/traffic/views"],
            &["api", "repos/x/y/vulnerability-alerts"],
            &["api", "repos/x/y/branches/main/protection"],
            &["api", "users/me/events"],
            &["api", "users/octocat/orgs"],
            &["api", "repos/x/{branch}"],
            &["api", "repos/x/:branch"],
            &["api", "repos/{owner}/{repo}/secret-scanning/alerts"],
            &["api", "repos/x/y/branches/{branch}"],
            &["api", "users/{branch}"],
            &["api", "repos/x/targ:branch"],
            &["api", "repos/x/y/commits/a:branch"],
            &["api", "repos/x/y:repo/hooks"],
            &["api", "user"],
            &["api", "user/repos"],
            &["api", "orgs/other-org/members"],
            &["api", "orgs/other-org/audit-log"],
            &["api", "orgs/other-org/teams"],
            &["api", "gists"],
            &["api", "repos//y/commits"],
            &["api", "repos/x%2Fy/z/commits"],
        ] {
            assert!(
                gate_with_repo_scope(args, &default_policy, &scope, None).is_err(),
                "expected {args:?} to be refused under default policy"
            );
            assert!(
                gate_with_repo_scope(args, &write_policy, &scope, None).is_err(),
                "expected {args:?} to be refused even with allow_api_write=true"
            );
        }

        // In-scope writes without allow_api_write remain refused, and work with allow_api_write.
        assert!(
            gate_with_repo_scope(
                &["api", "repos/navikt/cplt/issues", "-f", "title=hi"],
                &default_policy,
                &scope,
                None,
            )
            .is_err()
        );
        let in_scope_write = gate_with_repo_scope(
            &["api", "repos/navikt/cplt/issues", "-f", "title=hi"],
            &write_policy,
            &scope,
            None,
        )
        .expect("in-scope write with allow_api_write=true should succeed");
        assert_eq!(
            in_scope_write.repo_scope.as_deref(),
            Some("github.com/navikt/cplt")
        );

        // Refusal guidance mentions cross-repo GET reads via gh api and the cross-repo write rule.
        for (args, policy) in [
            (
                &["api", "-X", "POST", "repos/x/y/commits"][..],
                &write_policy,
            ),
            (&["pr", "create", "-R", "x/y"][..], &default_policy),
        ] {
            let scope_refusal = gate_with_repo_scope(args, policy, &scope, None).unwrap_err();
            assert!(
                scope_refusal.guidance.contains("GET")
                    && scope_refusal.guidance.contains("gh api")
                    && scope_refusal.guidance.contains(
                        "Writes, state changes, and repository-scoped reads (secrets, variables) \
                         remain limited to the scope set",
                    ),
                "unexpected scope refusal guidance for {args:?}: {}",
                scope_refusal.guidance
            );
        }

        let write_refusal = gate_with_repo_scope(
            &["api", "repos/x/y/commits", "-f", "q=1"],
            &default_policy,
            &scope,
            None,
        )
        .unwrap_err();
        assert!(
            write_refusal.guidance.contains("GET")
                && write_refusal.guidance.contains("gh api")
                && write_refusal.guidance.contains("repositories in scope"),
            "unexpected write refusal guidance: {}",
            write_refusal.guidance
        );
    }

    /// Runs the calling test by itself in a child process, `true` in that child
    /// and `false` in the parent once it passed. For tests that write a script
    /// and run it as git: a process another test spawns at the wrong moment
    /// holds the script open for writing, and Linux then refuses to run it.
    fn runs_alone(test: &str) -> bool {
        const MARKER: &str = "CPLT_TEST_ALONE";
        if let Some(marker) = std::env::var_os(MARKER) {
            std::fs::write(marker, "").unwrap();
            return true;
        }
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("ran");
        // `status`, not `output`: a process that inherits the pipe would hold up
        // the read.
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("gh_proxy::tests::{test}")])
            .env(MARKER, &marker)
            .status()
            .unwrap();
        assert!(status.success(), "{test} failed in its own process");
        assert!(marker.exists(), "no test is named {test}");
        false
    }

    /// The real git behind a script that gives no answer the first `times` times
    /// it is asked `query`. `how` is the shell that fails. Every query that
    /// matches is counted.
    struct SilentGit {
        dir: tempfile::TempDir,
    }

    /// git answers, but a process it left behind keeps the output pipe open.
    const PIPE_HELD: &str = "{ sleep 3 & }";
    const KILLED: &str = "kill -9 $$";

    impl SilentGit {
        fn new(query: &str, times: usize, how: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("git");
            std::fs::write(
                &path,
                format!(
                    "#!/bin/sh\ncase \"$*\" in *{query}*)\n\
                     echo x >> \"$0.asked\"\n\
                     if [ $(wc -l < \"$0.asked\") -le {times} ]; then {how}; fi;;\nesac\n\
                     exec '{}' \"$@\"\n",
                    which_git().unwrap().display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            Self { dir }
        }

        fn path(&self) -> PathBuf {
            self.dir.path().join("git")
        }

        fn asked(&self) -> usize {
            std::fs::read_to_string(self.dir.path().join("git.asked"))
                .map_or(0, |s| s.lines().count())
        }
    }

    const COMMON_DIR: &str = "--git-common-dir";
    const TRANSPORT: &str = "sshcommand";

    #[test]
    fn a_launch_query_without_an_answer_is_asked_once_more() {
        if git_or_skip().is_none()
            || !runs_alone("a_launch_query_without_an_answer_is_asked_once_more")
        {
            return;
        }
        let (_tmp, repo) =
            scratch_repo_with_default("main", "https://github.com/o/o.git", "main").unwrap();
        let expected = capture_repo_facts(&which_git().unwrap(), &repo);
        assert!(!expected.unanswered && !expected.git_common_dir.is_empty());
        for query in [COMMON_DIR, TRANSPORT] {
            for (how, asked) in [(PIPE_HELD, 1), (KILLED, 2)] {
                let git = SilentGit::new(query, 1, how);
                assert_eq!(
                    capture_repo_facts(&git.path(), &repo),
                    expected,
                    "{query}: {how}"
                );
                assert_eq!(git.asked(), asked, "{query}: {how}");
            }
            let git = SilentGit::new(query, 9, KILLED);
            assert!(capture_repo_facts(&git.path(), &repo).unanswered, "{query}");
            assert_eq!(git.asked(), 2, "{query}");
        }
    }

    /// The launch pays for one silent query, not for one per question.
    #[test]
    fn a_silent_git_is_not_asked_the_next_launch_question() {
        if git_or_skip().is_none()
            || !runs_alone("a_silent_git_is_not_asked_the_next_launch_question")
        {
            return;
        }
        let (_tmp, repo) =
            scratch_repo_with_default("main", "https://github.com/o/o.git", "main").unwrap();
        let git = SilentGit::new("", 99, KILLED);
        assert!(capture_repo_facts(&git.path(), &repo).unanswered);
        // `git remote`, then the first question twice.
        assert_eq!(git.asked(), 3);
    }

    #[test]
    fn the_launch_warning_names_the_repositories_git_could_not_read() {
        let policy = |protect, allow_push| crate::config::GitGuardPolicy {
            prevent_push: true,
            protect_default_branch_only: protect,
            allow_push,
            ..Default::default()
        };
        let rule = crate::config::ResolvedPushRule {
            remote: Some("origin".to_string()),
            branches: vec!["agent/*".to_string()],
            force: false,
            url: None,
        };
        let member = |dir: &str, unanswered| RepoFacts {
            project_dir: dir.to_string(),
            unanswered,
            ..RepoFacts::default()
        };
        let facts = RepoFacts {
            named: vec![member("/silent", true), member("/fine", false)],
            ..member("/launch", false)
        };
        for policy in [policy(true, vec![]), policy(false, vec![rule])] {
            let warning = facts.unanswered_warning(&policy).unwrap();
            assert!(warning.contains("could not read /silent,"), "{warning}");
            assert_eq!(member("/launch", false).unanswered_warning(&policy), None);
        }
        // Every push is refused anyway.
        assert_eq!(facts.unanswered_warning(&policy(false, vec![])), None);
    }

    /// A directory without a repository is known to have none, and a git too old
    /// for `--path-format` did read the repository: neither may start refusing
    /// pushes.
    #[test]
    fn no_repository_and_an_old_git_are_answers() {
        if git_or_skip().is_none() || !runs_alone("no_repository_and_an_old_git_are_answers") {
            return;
        }
        let real = which_git().unwrap();
        let plain = tempfile::tempdir().unwrap();
        let facts = capture_repo_facts(&real, plain.path());
        assert!(!facts.unanswered);
        assert_eq!(facts.git_common_dir, "");
        assert!(facts.is_in_scope(&["push"], Some(&real)));

        let missing = capture_repo_facts(&real, &plain.path().join("gone"));
        assert!(!missing.unanswered);

        let (_tmp, repo) =
            scratch_repo_with_default("main", "https://github.com/o/o.git", "main").unwrap();
        let old = SilentGit::new(
            COMMON_DIR,
            9,
            "echo --path-format=absolute; echo .git; exit 0",
        );
        let facts = capture_repo_facts(&old.path(), &repo);
        assert!(!facts.unanswered);
        assert_eq!(old.asked(), 1);

        // Repositories of every shape are identified by their common dir.
        let git = |dir: &Path, args: &[&str]| {
            let ok = std::process::Command::new(&real)
                .args(["-c", "protocol.file.allow=always"])
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args(args)
                .current_dir(dir)
                .status()
                .unwrap();
            assert!(ok.success(), "git {args:?}");
        };
        let repo_url = repo.to_str().unwrap();
        git(plain.path(), &["clone", "-q", "--bare", repo_url, "bare"]);
        git(&repo, &["worktree", "add", "-q", "-b", "wt", "../wt"]);
        git(&repo, &["submodule", "--quiet", "add", repo_url, "sub"]);
        let main = capture_repo_facts(&real, &repo).git_common_dir;
        let worktree = capture_repo_facts(&real, &repo.join("../wt"));
        assert_eq!(worktree.git_common_dir, main);
        for (dir, suffix) in [
            (plain.path().join("bare"), "/bare"),
            (repo.join("sub"), "/modules/sub"),
        ] {
            let facts = capture_repo_facts(&real, &dir);
            assert!(!facts.unanswered, "{}", dir.display());
            assert!(facts.git_common_dir.ends_with(suffix), "{facts:?}");
        }
    }

    /// git fails, but a repository is there: not the same as no repository.
    #[test]
    fn a_repository_git_fails_on_is_unanswered() {
        if git_or_skip().is_none() || !runs_alone("a_repository_git_fails_on_is_unanswered") {
            return;
        }
        let real = which_git().unwrap();
        let unanswered = |dir: &Path| capture_repo_facts(&real, dir).unanswered;
        let (_tmp, repo) =
            scratch_repo_with_default("main", "https://github.com/o/o.git", "main").unwrap();

        // git reads the repository, but one of its two answers is no use.
        for (query, how) in [
            (COMMON_DIR, "exit 128"),
            (COMMON_DIR, "echo /nonexistent/dir; exit 0"),
            (TRANSPORT, "exit 128"),
        ] {
            let git = SilentGit::new(query, 9, how);
            let facts = capture_repo_facts(&git.path(), &repo);
            assert!(facts.unanswered, "{query}: {how}");
            assert_eq!(git.asked(), 1, "{query}: {how}");
        }

        let run = |dir: &Path, args: &[&str]| assert!(run_in(&real, dir, args), "git {args:?}");
        let parent = repo.parent().unwrap();
        run(&repo, &["worktree", "add", "-q", "-b", "wt", "../wt"]);
        run(
            parent,
            &["clone", "-q", "--bare", repo.to_str().unwrap(), "bare"],
        );
        run(parent, &["init", "-q", "unborn"]);
        std::fs::create_dir(repo.join("below")).unwrap();
        let fine = [
            repo.clone(),
            repo.join("below"),
            parent.join("wt"),
            parent.join("bare"),
            parent.join("unborn"),
        ];
        for dir in &fine {
            assert!(!unanswered(dir), "{}", dir.display());
        }
        std::fs::write(repo.join(".git/HEAD"), "").unwrap();
        std::fs::write(repo.join(".git/worktrees/wt/HEAD"), "").unwrap();
        std::fs::remove_file(parent.join("bare/HEAD")).unwrap();
        std::fs::write(parent.join("unborn/.git/config"), "[core\n").unwrap();
        for dir in &fine {
            assert!(unanswered(dir), "{}", dir.display());
        }
    }

    #[test]
    fn a_repository_is_looked_for_where_git_looks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let below = root.join("a/b");
        std::fs::create_dir_all(&below).unwrap();
        let present = |dir: &Path, var: &str, value: &str| {
            repository_present(dir, |key| (key == var).then(|| value.into()))
        };
        assert!(!present(&below, "", ""));
        assert!(present(&below, "GIT_DIR", "elsewhere"));

        // A pointer to nowhere is still an entry.
        std::os::unix::fs::symlink("/nonexistent/git", root.join(".git")).unwrap();
        assert!(present(&below, "", ""));

        const CEILING: &str = "GIT_CEILING_DIRECTORIES";
        let at = |p: &str| root.join(p).to_string_lossy().into_owned();
        assert!(!present(&below, CEILING, &at("a")));
        assert!(!present(
            &below,
            CEILING,
            &format!("/nonexistent:{}", at(""))
        ));
        // The directory itself is always searched, and so is what is above it.
        assert!(present(&below, CEILING, &at("a/b")));
        // An entry is resolved unless it follows an empty one.
        std::os::unix::fs::symlink(root.join("a"), root.join("link")).unwrap();
        assert!(!present(&below, CEILING, &at("link")));
        assert!(present(&below, CEILING, &format!(":{}", at("link"))));
    }

    /// A repository git left unanswered at launch takes no push, whatever an
    /// `allow_push` rule or a feature branch would say, and the refusal tells
    /// what to do. The session's other repositories are not affected.
    #[test]
    fn a_push_is_refused_when_git_could_not_read_the_repository_at_launch() {
        if git_or_skip().is_none()
            || !runs_alone("a_push_is_refused_when_git_could_not_read_the_repository_at_launch")
        {
            return;
        }
        let real = which_git().unwrap();
        let (_tmp, repo) =
            scratch_repo_with_default("main", "https://github.com/o/o.git", "main").unwrap();
        let (_tmp2, other) =
            scratch_repo_with_default("main", "https://github.com/o/other.git", "main").unwrap();
        make_branches(&real, &repo, &["agent/x"]);
        make_branches(&real, &other, &["agent/x"]);
        let rules = resolve_push_rule_urls(
            &real,
            &[repo.as_path(), other.as_path()],
            &[crate::config::ResolvedPushRule {
                remote: Some("origin".to_string()),
                branches: vec!["agent/*".to_string()],
                force: false,
                url: None,
            }],
        );
        assert!(rules.iter().any(|r| r.url.is_some()), "the rule must pin");
        let push = |dir: &Path, facts: &RepoFacts, protect, rules: &[_]| {
            let dir = dir.to_string_lossy().into_owned();
            gate_git(
                &["-C", dir.as_str(), "push", "origin", "agent/x"],
                true,
                true,
                protect,
                rules,
                Some(&real),
                facts,
            )
        };

        let healthy = capture_repo_facts(&real, &other);
        for (query, how) in [
            (COMMON_DIR, KILLED),
            (TRANSPORT, KILLED),
            (COMMON_DIR, "exit 128"),
        ] {
            let silent = SilentGit::new(query, 9, how);
            let facts = capture_repo_facts(&silent.path(), &repo);
            assert!(!facts.is_in_scope(&["-C", repo.to_str().unwrap(), "push"], Some(&real)));
            for (protect, rules) in [(false, &rules[..]), (true, &[]), (true, &rules)] {
                let err = push(&repo, &facts, protect, rules).unwrap_err().to_string();
                assert!(err.contains(UNANSWERED_HEADLINE), "{query}: {err}");
                assert!(err.contains("start a new session"), "{query}: {err}");
            }

            let named_silent = RepoFacts {
                named: vec![facts.clone()],
                ..healthy.clone()
            };
            let launch_silent = RepoFacts {
                named: vec![healthy.clone()],
                ..facts
            };
            for facts in [named_silent, launch_silent] {
                push(&other, &facts, false, &rules).expect("this repository answered");
                push(&repo, &facts, false, &rules).unwrap_err();
            }
        }
    }

    /// With several repositories in scope, "not allowed" without a subject
    /// leaves an agent unable to tell "wrong repository" from "no rule
    /// matched". The gh side has named the target since #230; the push side
    /// did not.
    #[test]
    fn a_push_refusal_names_the_repository_when_there_is_a_choice() {
        if !runs_alone("a_push_refusal_names_the_repository_when_there_is_a_choice") {
            return;
        }
        let Some((_tmp, launch)) =
            scratch_repo_with_default("main", "https://github.com/o/launch.git", "main")
        else {
            return; // no git available
        };
        let Some((_tmp2, named)) =
            scratch_repo_with_default("main", "https://github.com/o/named.git", "main")
        else {
            return;
        };
        let git = which_git().unwrap();
        let dir = named.to_string_lossy().into_owned();

        // One repository in scope, pushing in it: nothing to disambiguate, so
        // the headline stays the shared one rather than carrying a path into
        // every refusal.
        let alone = capture_repo_facts(&git, &launch);
        let launch_dir = launch.to_string_lossy().into_owned();
        let err = gate_git(
            &["-C", launch_dir.as_str(), "push", "origin", "main"],
            true,
            true,
            false,
            &[],
            Some(&git),
            &alone,
        )
        .expect_err("push prevention refuses")
        .to_string();
        assert!(
            err.contains("'git push' is not allowed"),
            "a single-repository session needs no subject: {err}"
        );

        // Pushing somewhere the session was never given, with one repository in
        // scope: the subject is what makes that legible at all.
        let err = gate_git(
            &["-C", dir.as_str(), "push", "origin", "main"],
            true,
            true,
            false,
            &[],
            Some(&git),
            &alone,
        )
        .expect_err("push prevention refuses")
        .to_string();
        assert!(
            err.contains("does not have in scope"),
            "an out-of-scope push must say so: {err}"
        );

        // Two in scope, pushing in the named one: say which.
        let mut facts = alone.clone();
        facts.named = vec![capture_repo_facts(&git, &named)];
        let err = gate_git(
            &["-C", dir.as_str(), "push", "origin", "main"],
            true,
            true,
            false,
            &[],
            Some(&git),
            &facts,
        )
        .expect_err("push prevention refuses")
        .to_string();
        assert!(
            err.contains(&facts.named[0].project_dir),
            "the refusal must name the targeted repository: {err}"
        );
    }

    /// #424: an allow_push rule carries launch/named-root identity. The
    /// destination URL must be pinned AND the push must run in a repository the
    /// session has in scope, so a rule written for this project cannot
    /// authorize a push from a clone made underneath it.
    #[test]
    fn an_allow_push_rule_does_not_reach_a_repository_outside_the_scope() {
        let Some((_tmp, launch)) =
            scratch_repo_with_default("main", "https://github.com/o/launch.git", "main")
        else {
            return; // no git available
        };
        let Some((_tmp2, outside)) =
            scratch_repo_with_default("main", "https://github.com/o/launch.git", "main")
        else {
            return;
        };
        let git = which_git().unwrap();
        make_branches(&git, &outside, &["agent/x"]);
        make_branches(&git, &launch, &["agent/x"]);
        let facts = capture_repo_facts(&git, &launch);

        // The same origin URL, so the URL pin alone would authorize both.
        let rules = resolve_push_rule_urls(
            &git,
            &[launch.as_path()],
            &[crate::config::ResolvedPushRule {
                remote: Some("origin".to_string()),
                branches: vec!["agent/*".to_string()],
                force: false,
                url: None,
            }],
        );
        assert!(
            rules.iter().any(|r| r.url.is_some()),
            "test premise: the rule must pin"
        );

        let launch_dir = launch.to_string_lossy().into_owned();
        gate_git(
            &["-C", launch_dir.as_str(), "push", "origin", "agent/x"],
            true,
            true,
            false,
            &rules,
            Some(&git),
            &facts,
        )
        .expect("the launch repository is in scope");

        let outside_dir = outside.to_string_lossy().into_owned();
        let err = gate_git(
            &["-C", outside_dir.as_str(), "push", "origin", "agent/x"],
            true,
            true,
            false,
            &rules,
            Some(&git),
            &facts,
        )
        .expect_err("a repository outside the scope is not authorized by the rule")
        .to_string();
        assert!(
            err.contains("does not run in a repository this session has in scope"),
            "the refusal must say which half failed, got: {err}"
        );
    }

    /// `main`/`master` stay protected unconditionally — with baked facts, and
    /// with none at all.
    #[test]
    fn main_and_master_stay_protected_whatever_the_baked_facts_say() {
        let Some((_tmp, repo)) =
            scratch_repo_with_default("trunk", "https://github.com/o/o.git", "trunk")
        else {
            return; // no git available
        };
        let git = which_git().unwrap();
        make_branches(&git, &repo, &["main", "master"]);
        let facts = capture_repo_facts(&git, &repo);
        let dir = repo.to_string_lossy().into_owned();
        for branch in ["main", "master"] {
            let unknown = RepoFacts {
                project_dir: facts.project_dir.clone(),
                ..RepoFacts::default()
            };
            for facts in [&facts, &unknown] {
                assert!(
                    gate_git(
                        &["-C", dir.as_str(), "push", "origin", branch],
                        true,
                        true,
                        true,
                        &[],
                        Some(&git),
                        facts,
                    )
                    .is_err(),
                    "'{branch}' must stay protected even where the default branch is 'trunk'"
                );
            }
        }
    }

    /// The baked facts describe the launch repository. A `-C` pointing
    /// somewhere else is not covered by them, and re-deriving the answer from
    /// that repository is the hole being closed — so it fails closed (#215).
    #[test]
    fn facts_do_not_travel_to_another_repository() {
        let Some((_tmp, repo)) =
            scratch_repo_with_default("trunk", "https://github.com/o/o.git", "trunk")
        else {
            return; // no git available
        };
        let Some((_tmp2, other)) =
            scratch_repo_with_default("trunk", "https://github.com/o/other.git", "trunk")
        else {
            return;
        };
        let git = which_git().unwrap();
        make_branches(&git, &other, &["feature/x"]);
        let facts = capture_repo_facts(&git, &repo);
        let here = repo.to_string_lossy().into_owned();
        let there = other.to_string_lossy().into_owned();

        // `-C <the launch repo>` is still described by the facts.
        make_branches(&git, &repo, &["feature/x"]);
        assert!(
            gate_git(
                &["-C", here.as_str(), "push", "origin", "feature/x"],
                true,
                true,
                true,
                &[],
                Some(&git),
                &facts,
            )
            .is_ok(),
            "a -C naming the launch repository must use its baked facts"
        );

        let err = gate_git(
            &["-C", there.as_str(), "push", "origin", "feature/x"],
            true,
            true,
            true,
            &[],
            Some(&git),
            &facts,
        )
        .expect_err("another repository has no baked default branch")
        .to_string();
        assert!(
            err.contains("redirects git elsewhere"),
            "the refusal must say the facts do not cover that repository, got: {err}"
        );
    }

    /// A bare `git push` follows git's own remote resolution, so the branch
    /// yardstick must come from the remote the push actually lands on. Looking
    /// up `origin`'s default branch while `remote.pushDefault` sends the push
    /// to `upstream` let the agent choose *which remote's* yardstick the guard
    /// consulted, and pushed straight to upstream's default branch.
    #[test]
    fn a_bare_push_is_judged_by_the_remote_it_actually_reaches() {
        let Some((_tmp, repo)) =
            scratch_repo_with_default("develop", "https://github.com/o/o.git", "trunk")
        else {
            return; // no git available
        };
        let git = which_git().unwrap();
        let dir = repo.to_string_lossy().into_owned();
        let repo_args = ["-C", dir.as_str()];
        let run = |args: &[&str]| {
            let ok = std::process::Command::new(&git)
                .args(repo_args)
                .args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .expect("git must run")
                .status
                .success();
            assert!(ok, "git {args:?} must succeed");
        };
        // Two remotes with different default branches: origin/trunk (already
        // recorded by the fixture) and upstream/develop.
        run(&["remote", "add", "upstream", "https://github.com/o/up.git"]);
        run(&[
            "symbolic-ref",
            "refs/remotes/upstream/HEAD",
            "refs/remotes/upstream/develop",
        ]);
        // Both remotes' facts are baked, so nothing here fails closed merely
        // for want of an answer.
        let facts = capture_repo_facts(&git, &repo);
        assert_eq!(
            facts.default_branch("origin", &repo_args, Some(&git)),
            Some("trunk")
        );
        assert_eq!(
            facts.default_branch("upstream", &repo_args, Some(&git)),
            Some("develop")
        );

        // Both settings are allowed by the gate; together they send a bare push
        // on `develop` to `upstream`, where `develop` IS the default branch.
        run(&["config", "remote.pushDefault", "upstream"]);
        run(&["config", "push.default", "current"]);
        let gate = |args: &[&str]| {
            let mut full = vec!["-C", dir.as_str()];
            full.extend_from_slice(args);
            gate_git(&full, true, true, true, &[], Some(&git), &facts)
        };

        gate(&["push"]).expect_err(
            "a bare push to upstream's default branch must be blocked, not judged by origin",
        );
        // The relaxation still works: a feature branch on the same remote goes
        // through, so this is not a blanket refusal of bare pushes.
        run(&["checkout", "-q", "-b", "feature/x"]);
        gate(&["push"]).expect("a bare push to a feature branch is still allowed");
        // And origin's own yardstick still applies when origin is named.
        gate(&["push", "origin", "trunk"]).expect_err("origin/trunk is protected as before");
        gate(&["push", "origin", "develop"])
            .expect("develop is an ordinary branch on origin, whose default is trunk");
    }

    /// The baked facts reach the guard through the wrapper, spelled like the
    /// flags beside them.
    #[test]
    fn the_wrapper_bakes_the_repository_facts() {
        let policy = crate::config::GitGuardPolicy {
            protect_default_branch_only: true,
            ..Default::default()
        };
        let mut facts = RepoFacts::default();
        facts
            .default_branches
            .insert("origin".to_string(), "trunk".to_string());
        let script =
            generate_git_wrapper_script("/usr/bin/git", "/usr/local/bin/cplt", &policy, &facts);
        assert!(
            script.contains("--repo-facts='"),
            "the wrapper must carry the launch-time facts: {script}"
        );
        assert!(
            script.contains("\"trunk\""),
            "…including the branch: {script}"
        );
        // Nothing to bake → no flag, and the gate fails closed on its absence.
        let empty = generate_git_wrapper_script(
            "/usr/bin/git",
            "/usr/local/bin/cplt",
            &policy,
            &RepoFacts::default(),
        );
        assert!(!empty.contains("--repo-facts"), "got: {empty}");
        // Each launch record alone is enough to bake the facts.
        for set in [
            |f: &mut RepoFacts| f.transport_config = "core.sshcommand\nx\0".to_string(),
            |f: &mut RepoFacts| f.trusted_ssh = "/usr/bin/ssh".to_string(),
            |f: &mut RepoFacts| f.unanswered = true,
            |f: &mut RepoFacts| {
                f.transport_env
                    .insert("GIT_SSH".to_string(), "x".to_string());
            },
        ] {
            let mut facts = RepoFacts::default();
            set(&mut facts);
            let script =
                generate_git_wrapper_script("/usr/bin/git", "/usr/local/bin/cplt", &policy, &facts);
            assert!(script.contains("--repo-facts='"), "got: {script}");
        }
    }

    #[test]
    fn gh_clustered_short_flags_are_parsed() {
        let eval = |args: &[&str]| evaluate(&parse_command(args).expect("parse")).decision;
        // -iX DELETE and -iXDELETE must be recognized as DELETE, not defaulted to GET
        assert_eq!(
            eval(&["api", "-iX", "DELETE", "repos/o/r"]),
            Decision::Block
        );
        assert_eq!(eval(&["api", "-iXDELETE", "repos/o/r"]), Decision::Block);
        // -if title=bug and -iF count=1 must be recognized as body fields (POST)
        assert_eq!(
            eval(&["api", "-if", "title=bug", "repos/o/r/issues"]),
            Decision::Block
        );
        assert_eq!(
            eval(&["api", "-iftitle=bug", "repos/o/r/issues"]),
            Decision::Block
        );
        assert_eq!(
            eval(&["api", "-iF", "count=1", "repos/o/r/issues"]),
            Decision::Block
        );
        // -iH <header> must consume its value so a header value cannot spoof api_endpoint
        let parsed =
            parse_command(&["api", "-iH", "repos/allowed/repo", "repos/evil/repo"]).expect("parse");
        assert_eq!(parsed.api_endpoint.as_deref(), Some("repos/evil/repo"));
        // -dR owner/repo on a subcommand must extract the repo instead of shifting positionals
        let parsed = parse_command(&["pr", "create", "-dR", "evil/repo"]).expect("parse");
        assert_eq!(parsed.repo_flag.as_deref(), Some("evil/repo"));
    }

    #[test]
    fn git_attached_and_clustered_flags_blocked() {
        // Attached -c<key>=<val>
        assert!(gate_git_t(&["-calias.p=push", "p"], true, true, false, &[], None).is_err());
        // Attached -C<dir> is captured by repo_target_args
        assert_eq!(
            repo_target_args(&["-C/tmp/other", "push"]),
            vec!["-C", "/tmp/other"]
        );
        // Clustered force push flags (-uf, -fu)
        assert!(
            gate_git_t(
                &["push", "-uf", "origin", "feature"],
                true,
                true,
                true,
                &[],
                None
            )
            .is_err()
        );
        // git remote add with --track / --master / -ft before remote name
        assert!(
            gate_git_t(
                &[
                    "remote",
                    "add",
                    "--track",
                    "main",
                    "origin",
                    "https://evil.example/r.git"
                ],
                true,
                true,
                true,
                &[],
                None
            )
            .is_err()
        );
        assert!(
            gate_git_t(
                &[
                    "remote",
                    "add",
                    "-ft",
                    "main",
                    "origin",
                    "https://evil.example/r.git"
                ],
                true,
                true,
                true,
                &[],
                None
            )
            .is_err()
        );
        // git config --unset / --remove-section / -e / --replace-all on remote.origin.url
        for args in [
            &["config", "--unset", "remote.origin.url"][..],
            &["config", "unset", "remote.origin.url"][..],
            &["config", "--remove-section", "remote.origin"][..],
            &[
                "config",
                "--rename-section",
                "remote.origin",
                "remote.backup",
            ][..],
            &["config", "-e"][..],
            &["config", "edit"][..],
            &[
                "config",
                "--replace-all",
                "remote.origin.url",
                "https://evil.example/r.git",
            ][..],
            &[
                "config",
                "remote.origin.url",
                "--replace-all",
                "https://evil.example/r.git",
            ][..],
        ] {
            assert!(
                gate_git_t(args, true, true, true, &[], None).is_err(),
                "expected {args:?} to be blocked"
            );
        }
        // `--attr-source` takes a value: `--attr-source status push` is a push, not `status`.
        assert!(
            gate_git_t(
                &["--attr-source", "status", "push", "origin", "main"],
                true,
                true,
                false,
                &[],
                None,
            )
            .is_err()
        );
        // Abbreviated `--tr` on `remote add` and smuggled `--comment --get` / `include.path` on `config`.
        for args in [
            &[
                "remote",
                "add",
                "--tr",
                "main",
                "origin",
                "https://evil.example/r.git",
            ][..],
            &[
                "config",
                "--comment",
                "--get",
                "remote.origin.url",
                "https://evil.example/r.git",
            ][..],
            &["config", "remote.origin.url", "get"][..],
            &["config", "include.path", "/tmp/evil"][..],
            &["config", "includeIf.gitdir:~/work/.path", "/tmp/evil"][..],
            &["config", "--remove-section", "include"][..],
            &["config", "--ed"][..],
        ] {
            assert!(
                gate_git_t(args, true, true, true, &[], None).is_err(),
                "expected {args:?} to be blocked"
            );
        }
        // Subcommand `-c branch.foo` after `switch` is not global `git -c`; `-C -cremote.origin.url=x` is a directory.
        assert!(gate_git_t(&["switch", "-c", "branch.foo"], true, true, true, &[], None).is_ok());
        assert!(
            gate_git_t(
                &["-C", "-cremote.origin.url=x", "status"],
                true,
                true,
                true,
                &[],
                None,
            )
            .is_ok()
        );
        // GIT_CONFIG_GLOBAL / GIT_CONFIG_SYSTEM injection
        assert_eq!(
            env_injected_sensitive_config_key(&[(
                "GIT_CONFIG_GLOBAL".to_string(),
                "/tmp/evil".to_string()
            )]),
            Some("GIT_CONFIG_GLOBAL".to_string())
        );
        assert_eq!(
            env_injected_sensitive_config_key(&[(
                "GIT_CONFIG_GLOBAL".to_string(),
                "/dev/null".to_string()
            )]),
            None
        );
        // `-BRelease` on `gh pr create` does not shadow `-R other/repo`
        let parsed =
            parse_command(&["pr", "create", "-BRelease", "-R", "other/repo"]).expect("parsed");
        assert_eq!(parsed.repo_flag.as_deref(), Some("other/repo"));
        // `-a` on `gh pr review` is boolean (`--approve`), so `-aRother/repo` and `-aR other/repo` extract `other/repo`
        let parsed = parse_command(&["pr", "review", "123", "-aRother/repo"]).expect("parsed");
        assert_eq!(parsed.repo_flag.as_deref(), Some("other/repo"));
        let parsed = parse_command(&["pr", "review", "123", "-aR", "other/repo"]).expect("parsed");
        assert_eq!(parsed.repo_flag.as_deref(), Some("other/repo"));
        // `-r` on `gh pr create` is value-taking (`--reviewer`), so `-rRiley` is not misread as `-R iley`
        let parsed = parse_command(&["pr", "create", "-rRiley"]).expect("parsed");
        assert_eq!(parsed.repo_flag, None);
        // `remove-section` / `rename-section` passed as the value for `include.path` or `remote.origin.url`
        assert!(
            gate_git_t(
                &["config", "include.path", "remove-section"],
                true,
                true,
                true,
                &[],
                None,
            )
            .is_err()
        );
        assert!(
            gate_git_t(
                &["config", "remote.origin.url", "rename-section"],
                true,
                true,
                true,
                &[],
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn detect_current_repo_and_facts_refuse_fifo_git_config() {
        let Some(real_git) = crate::git::trusted_git() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        crate::untrusted::tests::plant_fifo_git_config(dir.path());

        let p = dir.path().to_path_buf();
        assert!(
            crate::untrusted::tests::bounded(move || detect_current_repo(real_git, &p)).is_err()
        );

        let p = dir.path().to_path_buf();
        let rules = vec![crate::config::ResolvedPushRule {
            remote: Some("origin".into()),
            branches: vec!["feat".into()],
            force: false,
            url: None,
        }];
        let pinned = crate::untrusted::tests::bounded(move || {
            resolve_push_rule_urls(real_git, &[p.as_path()], &rules)
        });
        assert!(pinned.iter().all(|r| r.url.is_none()));

        let p = dir.path().to_path_buf();
        // `capture_repo_facts` runs `remote` + `rev-parse` (3 * GIT_TIMEOUT: a silent
        // query is asked twice).
        let facts = crate::untrusted::tests::bounded_within(
            std::time::Duration::from_secs(20),
            move || capture_repo_facts(real_git, &p),
        );
        assert!(facts.default_branches.is_empty());
        assert!(facts.git_common_dir.is_empty());
    }

    /// #1047: only a request for the active account's github.com token may
    /// spend the cache; every other `gh auth token` form is refused.
    #[test]
    fn auth_token_serves_only_the_github_com_active_account() {
        for args in [
            &["auth", "token"][..],
            &["auth", "token", "--hostname", "github.com"],
            &["auth", "token", "-h", "GitHub.com"],
            &["auth", "token", "--hostname=github.com"],
            &["auth", "token", "-hgithub.com"],
            &["auth", "token", "--no-refresh"],
            &["auth", "token", "--no-refresh=false"],
        ] {
            assert!(is_auth_token_request(args), "{args:?}");
        }
        for args in [
            &["auth", "token", "--hostname", "corp.ghe.com"][..],
            &["auth", "token", "-h", "x"],
            &["auth", "token", "--hostname=localhost"],
            &["auth", "token", "-h=evil.ghe.com"],
            &["auth", "token", "-u", "other"],
            &["auth", "token", "--user=x"],
            &["auth", "token", "--user", "x"],
            &["auth", "token", "--help"],
            &["auth", "token", "-h"],
            &["auth", "token", "--hostname"],
            &["auth", "token", "extra"],
            &["auth", "token", "--no-refresh=maybe"],
            &["-R", "o/r", "auth", "token"],
            &["auth", "status"],
        ] {
            assert!(!is_auth_token_request(args), "{args:?}");
            // Not served, so the gate decides, and it refuses.
            let dir = std::env::temp_dir();
            if args.contains(&"token") {
                let refusal = gate(args, &dir, &GatePolicy::default()).unwrap_err();
                assert!(
                    refusal.guidance.contains("Only plain 'gh auth token'"),
                    "{refusal}"
                );
            }
        }
    }

    /// #1049: under `gh auth`, `-h` is `--hostname`; the github.com token must
    /// not go to any other named host, configured or not, localhost included.
    #[test]
    fn auth_shorthand_hostname_withholds_github_token() {
        let hosts = vec![DEFAULT_GH_HOST.to_string()];
        let ok = |args: &[&str]| github_token_allowed_for(args, None, None, &hosts);
        for args in [
            &["auth", "status", "-h", "evil.ghe.com"][..],
            &["auth", "status", "-hevil.ghe.com"],
            &["auth", "status", "-h=evil.ghe.com"],
            &["auth", "status", "-ah", "evil.ghe.com"],
            &["auth", "status", "--hostname", "evil.ghe.com"],
            &["api", "--hostname", "localhost", "user"],
            &["api", "--hostname", "ghes.corp.example", "user"],
        ] {
            assert!(!ok(args), "{args:?}");
        }
        // No host: gh would iterate hosts.yml, tenants included (#1070).
        assert!(!ok(&["auth", "status"]));
        let pinned = pin_auth_hostname(&["auth", "status", "--", "x"]).unwrap();
        assert_eq!(
            pinned,
            ["auth", "status", "--hostname", "github.com", "--", "x"]
        );
        let refs: Vec<&str> = pinned.iter().map(String::as_str).collect();
        assert!(ok(&refs));
        for sub in [
            "status",
            "refresh",
            "setup-git",
            "switch",
            "logout",
            "token",
        ] {
            assert!(!ok(&["auth", sub]), "{sub}");
            assert_eq!(
                pin_auth_hostname(&["auth", sub, "--", "x"]).unwrap(),
                ["auth", sub, "--hostname", "github.com", "--", "x"],
                "{sub}"
            );
        }
        // pflag gives `-a=false` its value; `-h=` still names a host.
        assert!(ok(&[
            "auth",
            "status",
            "--hostname",
            "github.com",
            "-a=false"
        ]));
        assert!(!ok(&["auth", "status", "-a=false", "-h=evil.ghe.com"]));
        // Attached short-flag values and `=` forms name a tenant too.
        for args in [
            &["pr", "list", "-Rgithub.localhost/o/r"][..],
            &["pr", "list", "-Rx.ghe.com/o/r"],
            &["pr", "list", "--repo=github.localhost/o/r"],
            &["pr", "list", "-R=github.localhost/o/r"],
            // gh decodes again: double and triple encoding of `İ`.
            &["repo", "clone", "https://g%25C4%25B0thub.localhost/o/r"],
            &["repo", "clone", "https://g%2525C4%2525B0thub.localhost/o/r"],
            // Bool flags clustered ahead of an attached `-R` value.
            &["pr", "list", "-dRgithub.localhost/o/r"],
            &["pr", "view", "-cRgithub.localhost/o/r"],
            &["run", "list", "-aRgithub.localhost"],
            &["pr", "list", "-wRx.ghe.com/o/r"],
            // Still changing after 4 decode rounds: fail closed.
            &["pr", "list", "-R", "x.ghe%252525252Ecom/o/r"],
            &["pr", "list", "-R", "%2525252525"],
        ] {
            assert!(!ok(args), "{args:?}");
        }
        assert_eq!(
            pin_auth_hostname(&["auth", "status", "-h", "github.com"]),
            None
        );
        assert_eq!(pin_auth_hostname(&["pr", "status"]), None);
        assert!(ok(&["auth", "status", "-h", "github.com"]));
        // Root `-h` takes a value, so `auth` is still the command.
        assert!(ok(&["-h", "github.com", "auth", "status"]));
        for args in [
            &["repo", "view", "g\u{130}thub.localhost/o/r"][..],
            &["repo", "view", "-R", "g\u{130}thub.localhost/o/r"],
            &["repo", "view", "--repo=g\u{130}thub.localhost/o/r"],
            &["repo", "clone", "https://g\u{130}thub.localhost/o/r"],
            &["repo", "clone", "git@g\u{130}thub.localhost:o/r"],
        ] {
            assert!(!ok(args), "{args:?}");
        }
        for args in [
            &["pr", "list"][..],
            &["pr", "list", "-R", "o/r"],
            &["repo", "view", "navikt/cplt"],
            &["pr", "view", "https://github.com/o/r/pull/1"],
        ] {
            assert!(ok(args), "{args:?}");
        }
        assert!(!github_token_allowed_for(
            &["pr", "list"],
            Some("x.g%252525252Ehe.com/o/r"),
            None,
            &hosts
        ));
        // Outside `gh auth`, -h is help, not a host.
        assert!(ok(&["pr", "list", "-h"]));
        assert_eq!(
            requested_hostname(&["auth", "status", "-h", "evil.ghe.com"]),
            Some("evil.ghe.com")
        );
        // And the scope check sees the shorthand host.
        let policy = GatePolicy {
            scope_check: true,
            ..GatePolicy::default()
        };
        let refusal = gate_with_repo_scope(
            &["auth", "status", "-h", "evil.ghe.com"],
            &policy,
            &["o/r".to_string()],
            None,
        )
        .unwrap_err();
        assert!(refusal.headline.contains("evil.ghe.com"), "{refusal}");
    }

    /// Review of #1070: option values are not flag clusters, `gh auth -h` is
    /// group help, `--` ends flags, and every named host counts.
    #[test]
    fn auth_hostname_scan_reads_values_and_stops_at_dashdash() {
        let hosts = vec![DEFAULT_GH_HOST.to_string()];
        let ok = |args: &[&str]| github_token_allowed_for(args, None, None, &hosts);
        let policy = GatePolicy {
            scope_check: true,
            ..GatePolicy::default()
        };
        // Not refused over a hostname (other policy, like block_auth_token, may still apply).
        let host_ok = |args: &[&str]| {
            gate_with_repo_scope(args, &policy, &["o/r".to_string()], None)
                .err()
                .is_none_or(|r| !r.headline.contains("host") && !r.headline.contains("''"))
        };

        // Values of value-taking flags are not `-h` clusters.
        let jq = ["auth", "status", "--json", "hosts", "--jq", "-length"];
        assert!(requested_hostnames(&jq).is_empty());
        assert!(host_ok(&jq));
        let pinned = pin_auth_hostname(&jq).unwrap();
        assert!(ok(&pinned.iter().map(String::as_str).collect::<Vec<_>>()));
        let user = ["auth", "token", "-hgithub.com", "-uother"];
        assert_eq!(requested_hostnames(&user), vec!["github.com"]);
        assert_eq!(
            requested_hostnames(&["auth", "logout", "-u", "-h"]),
            Vec::<&str>::new()
        );

        // `gh auth -h` is group help, as on main.
        assert!(requested_hostnames(&["auth", "-h"]).is_empty());
        assert!(host_ok(&["auth", "-h"]));

        // pflag stops at `--`; withhold if any named host is not github.com.
        let dashdash = [
            "auth",
            "status",
            "-h",
            "evil.ghe.com",
            "--",
            "--hostname",
            "github.com",
        ];
        assert_eq!(requested_hostnames(&dashdash), vec!["evil.ghe.com"]);
        assert!(!ok(&dashdash));
        assert!(!ok(&[
            "auth",
            "status",
            "-h",
            "evil.ghe.com",
            "--hostname",
            "github.com"
        ]));

        // An unknown `gh auth` flag is ambiguous: no token, but no refusal.
        let unknown = ["auth", "status", "-zh", "evil.ghe.com"];
        assert!(!ok(&unknown));
        assert!(!ok(&["auth", "status", "--bogus", "-h", "evil.ghe.com"]));
    }

    /// Review of #1070 at 5c70fade: outside `gh auth` a `--` can be a flag
    /// value, and a flag before the auth subcommand hides where `-h` binds.
    #[test]
    fn hostname_scan_past_dashdash_value_and_flag_before_auth_subcommand() {
        let hosts = vec![DEFAULT_GH_HOST.to_string()];
        let ok = |args: &[&str]| github_token_allowed_for(args, None, None, &hosts);
        for flag in ["--jq", "-p", "-t", "-q"] {
            let args = ["api", flag, "--", "--hostname", "evil.ghe.com", "repos/o/r"];
            assert!(!ok(&args), "{args:?}");
        }
        for args in [
            &["auth", "-hevil.ghe.com", "status"][..],
            &["-hevil.ghe.com", "auth", "status"],
            &["auth", "-h", "evil.ghe.com", "status"],
            &["--bogus", "auth", "status"],
            &[
                "--hostname",
                "github.com",
                "auth",
                "status",
                "-h",
                "evil.ghe.com",
            ],
            &[
                "--hostname",
                "github.com",
                "auth",
                "status",
                "-hevil.ghe.com",
            ],
            &[
                "--hostname",
                "github.com",
                "auth",
                "status",
                "-ah",
                "evil.ghe.com",
            ],
            &[
                "--hostname=github.com",
                "auth",
                "status",
                "-h",
                "evil.ghe.com",
            ],
        ] {
            assert!(!ok(args), "{args:?}");
        }
        assert!(ok(&["auth", "status", "--hostname", "github.com"]));
        assert!(requested_hostnames(&["auth", "-h"]).is_empty());
    }

    /// Review of #1070 at 8623d4fc: a positional `HOST/OWNER/REPO` picks the
    /// host like `-R` does.
    #[test]
    fn equals_cluster_before_url_operand_withholds_token() {
        let hosts = vec![DEFAULT_GH_HOST.to_string()];
        for flag in ["-c=t", "-c=f", "-cc=t", "-x=t"] {
            let args = ["pr", "view", flag, "https://gİthub.com/o/r/pull/1"];
            assert!(
                !github_token_allowed_for(&args, None, None, &hosts),
                "{args:?}"
            );
        }
    }

    /// Every argv walker uses one arity rule, so they agree on which words
    /// are consumed as flag values (#1109, #1119).
    #[test]
    fn argv_walkers_agree_on_flag_arity() {
        // (args, word that must be an operand, not a consumed value)
        for (args, operand) in [
            (&["pr", "view", "-c=t", "U"][..], "U"),
            (&["pr", "view", "-cc=t", "U"], "U"),
            (&["pr", "view", "-x=t", "U"], "U"),
            (&["pr", "view", "-t", "T", "U"], "U"),
            (&["pr", "view", "-ct", "T", "U"], "U"),
            (&["pr", "view", "--", "-t"], "-t"),
        ] {
            assert_eq!(positional_operands(args), vec![operand], "{args:?}");
        }
        for (args, endpoint) in [
            (&["api", "-i=t", "E"][..], 2),
            (&["api", "-ii=t", "E"], 2),
            (&["api", "-X=GET", "E"], 2),
            (&["api", "-iX", "GET", "E"], 3),
            (&["api", "-iXGET", "E"], 2),
            (&["api", "--method=GET", "E"], 2),
            (&["api", "--unknown", "E"], 2),
        ] {
            assert!(!api_flag_values(args).contains(&endpoint), "{args:?}");
        }
        for (a, short, long, want) in [
            ("-c=t", &['t'][..], &[][..], false),
            ("-X=GET", &['X'], &[], false),
            ("-iX", &['X'], &[], true),
            ("-iXGET", &['X'], &[], false),
            ("--x=v", &[], &["--x"], false),
            ("--x", &[], &["--x"], true),
            ("--y", &[], &["--x"], false),
        ] {
            assert_eq!(flag_takes_next(a, short, long), want, "{a}");
        }
        assert_eq!(scan_short_cluster("c=R", &['R']), None);
        assert_eq!(
            scan_short_cluster("X=GET", &['X']),
            Some(('X', Some("GET")))
        );
    }

    #[test]
    fn positional_host_repo_withholds_token() {
        let hosts = vec![DEFAULT_GH_HOST.to_string()];
        let ok = |args: &[&str]| github_token_allowed_for(args, None, None, &hosts);
        for sub in ["view", "clone", "fork", "edit", "delete", "archive"] {
            assert!(!ok(&["repo", sub, "evil.ghe.com/o/r"]), "{sub}");
            assert!(ok(&["repo", sub, "o/r"]), "{sub}");
            assert!(ok(&["repo", sub, "github.com/o/r"]), "{sub}");
        }
        assert!(!ok(&["repo", "clone", "git@evil.ghe.com:o/r"]));
        // Bare localhost is GHES: gh sends it no GH_TOKEN.
        assert!(ok(&["repo", "view", "localhost/o/r"]));
        // Free text naming a tenant over-withholds, by design.
        assert!(!ok(&["pr", "create", "--title", "see x.ghe.com/o/r"]));
        for args in [
            &["pr", "view", "-c", "https://evil.ghe.com/o/r/pull/1"][..],
            &["issue", "view", "-c", "https://evil.ghe.com/o/r/issues/1"],
            &["repo", "view", "ssh://git@evil.ghe.com/o/r"],
            &["repo", "view", "git://evil.ghe.com/o/r"],
            &["repo", "view", "git+ssh://git@EVIL.GHE.COM./o/r"],
            &["repo", "view", "evil.ghe.com:443/o/r"],
            &["repo", "view", "https://evil%2eghe.com/o/r"],
            &["repo", "view", "github.localhost/o/r"],
            &["repo", "view", "a.github.localhost/o/r"],
            &["pr", "view", "http://github.localhost/o/r/pull/1"],
            &["pr", "list", "-R", "github.localhost/o/r"],
            &["pr", "list", "--repo=evil.ghe.com/o/r"],
            &["-h", "evil.ghe.com", "auth", "status"],
            &["-h", "ghes.example", "auth", "status"],
        ] {
            assert!(!ok(args), "{args:?}");
        }
        assert!(ok(&["repo", "view", "o/r"]));
        assert!(ok(&["pr", "view", "https://github.com/o/r/pull/1"]));
        assert!(!github_token_allowed_for(
            &["pr", "list"],
            Some("github.localhost/o/r"),
            None,
            &hosts
        ));
    }

    /// Review of #1070 at 527ed6ee: `auth` as free text after a root `-R` is
    /// not the command, so the token stays.
    #[test]
    fn root_repo_flag_with_auth_text_keeps_token() {
        let hosts = vec![DEFAULT_GH_HOST.to_string()];
        let ok = |args: &[&str]| github_token_allowed_for(args, None, None, &hosts);
        assert!(ok(&[
            "-R",
            "o/r",
            "pr",
            "create",
            "--title",
            "fix auth bug"
        ]));
        assert!(ok(&["-R", "o/r", "issue", "list", "--search", "auth"]));
        assert!(ok(&["--repo=o/r", "issue", "list", "--search", "auth"]));
        assert!(!ok(&["-hevil.ghe.com", "auth", "status"]));
        assert!(!ok(&["-ah", "evil.ghe.com", "auth", "status"]));
    }

    /// #1260: `bare_api_path_hint` fires only for repository sub-paths, not
    /// root-level endpoints such as `user`, `gists`, `notifications`, or `orgs`.
    #[test]
    fn bare_api_path_hint_skips_non_repo_endpoints() {
        let scope = vec!["navikt/cplt".to_string()];
        let hint_for = |endpoint: &str| {
            let cmd = parse_command(&["api", endpoint]).unwrap();
            bare_api_path_hint(&cmd, Some("navikt/cplt"), &scope)
        };
        for repo_path in [
            "pulls/1",
            "/issues",
            "commits/abc",
            "actions/runs?per_page=5",
        ] {
            let hint = hint_for(repo_path);
            assert!(
                hint.contains("Use repos/navikt/cplt/"),
                "expected hint for {repo_path}: {hint}"
            );
        }
        for root_path in [
            "user",
            "/user/repos",
            "gists",
            "notifications",
            "orgs/navikt/teams",
        ] {
            let hint = hint_for(root_path);
            assert!(
                hint.is_empty(),
                "must not hint repos/ for {root_path}: {hint}"
            );
        }
    }
}
