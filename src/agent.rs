//! Agent abstraction for different AI coding tools.
//!
//! cplt can sandbox multiple AI coding agents — currently GitHub Copilot CLI,
//! OpenCode, Antigravity, Pi, Claude Code, Goose, DSH, and a plain shell. Each agent has
//! different binary names, config directories, and runtime requirements, but
//! shares the same core sandbox infrastructure.

use crate::ui;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::OnceLock;

// ── Per-agent default allowlists ─────────────────────────────────────────────
//
// These lists are the fail-closed egress allowlist each agent gets under
// `--default-allowlist` / `proxy.default_allowlist`. They should be captured
// EMPIRICALLY, not guessed: run the agent under discovery mode and paste the
// observed set. See the "Verifying / generating an agent's domain allowlist"
// section in docs/proxy.md for the workflow:
//
//     cplt --agent <X> --observe-domains -- <do a representative task>
//
// Convention: when you add or refresh an agent's list, record its PROVENANCE in
// a comment on the const — which agent + version and the date the domains were
// observed — so a reviewer can tell whether the list is current, e.g.:
//     // Observed with copilot 0.24.1 on 2026-01-15 via `--observe-domains`.
// The existing lists below predate this convention and carry NO verified
// provenance yet; do not fabricate one — capture it the next time each is run.

/// Package registries that virtually every coding agent needs to fetch
/// dependencies (npm, Yarn, Maven, Gradle, crates.io, PyPI). This is the
/// shared base for every agent's built-in allowlist so that, when fail-closed
/// networking is opted into, a normal `npm/pip/cargo install` still works.
///
/// Entries are bare registrable domains: the proxy's `is_domain_match` does
/// exact-or-subdomain matching, so `crates.io` also covers `static.crates.io`
/// (both are listed explicitly for clarity, matching issue #52).
pub const PACKAGE_REGISTRY_DOMAINS: &[&str] = &[
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "repo.maven.apache.org",
    "plugins.gradle.org",
    // The plugin portal serves only POMs and marker files itself; every plugin
    // jar answers `303 See Other` to this host (checked 2026-09-29 with
    // kotlin-gradle-plugin 2.0.0). Without it a `plugins {}` block resolves
    // the marker and then fails on the jar. Not a subdomain of the entry
    // above, so it needs its own line.
    "plugins-artifacts.gradle.org",
    // Gradle wrapper distribution host (checked 2026-11-02: 307 -> github.com -> release-assets.githubusercontent.com;
    // covered for Copilot via its infra list; non-Copilot agents still need github.com allowed as github.com itself is too broad for this base).
    "services.gradle.org",
    "crates.io",
    "static.crates.io",
    "pypi.org",
    "files.pythonhosted.org",
    // Confluent's Maven repository: Kafka clients and Avro serdes resolve from
    // here, not Maven Central, so a Kafka-shaped JVM build fails without it.
    "packages.confluent.io",
    // JitPack builds Maven/Gradle artifacts straight from git tags — the usual
    // home for forks and libraries that were never published to Central.
    "jitpack.io",
    // GitHub Packages npm registry; tarballs 302 to pkg-npm.githubusercontent.com (checked 2026-11-02).
    "npm.pkg.github.com",
    "pkg-npm.githubusercontent.com",
    // GitHub Packages Maven registry; jars 302 to github-registry-files.githubusercontent.com (checked 2026-11-02).
    "maven.pkg.github.com",
    "github-registry-files.githubusercontent.com",
    // Go module mirror; serves module info and zip archives directly without redirect (checked 2026-11-02).
    "proxy.golang.org",
    // Go module checksum database; direct responses without redirect (checked 2026-11-02).
    "sum.golang.org",
    // GitHub release asset downloads destination (releases/download 302 target, checked 2026-11-02).
    "release-assets.githubusercontent.com",
    // GitHub archive/tarball download host (archive/refs/tags 302 target, checked 2026-11-02).
    "codeload.github.com",
    // Raw file content from GitHub repositories; direct 200 without redirect (checked 2026-11-02).
    "raw.githubusercontent.com",
    // Node.js release index and binary distributions; direct 200 via Cloudflare (checked 2026-11-02).
    "nodejs.org",
    // GitHub Container Registry for OCI images and packages; answers 405 on root (checked 2026-11-02).
    "ghcr.io",
    // GitHub Container Registry layer/blob storage redirect host (checked 2026-11-02).
    "pkg-containers.githubusercontent.com",
    // Google Maven repository for Android dependencies; 301 redirects to dl.google.com (checked 2026-11-02).
    "maven.google.com",
    // Google download host; direct 200 destination for Google Maven artifacts (checked 2026-11-02).
    "dl.google.com",
];

/// GitHub Copilot infrastructure domains (issue #52). These are the endpoints
/// the Copilot CLI itself talks to for auth, model access, and telemetry.
///
/// The list uses BARE domains, not `*.wildcard` syntax: the proxy allowlist
/// matcher (`crate::proxy::is_domain_match`) treats each entry as an
/// exact-or-subdomain match, so `githubcopilot.com` already covers
/// `api.githubcopilot.com`, `proxy.githubcopilot.com`, etc. — the same effect
/// the issue's `*.githubcopilot.com` intends — and `actions.githubusercontent.com`
/// covers `*.actions.githubusercontent.com`. Do not add a leading `*.`; the
/// matcher does not interpret glob syntax.
///
/// MCP is already covered, and deliberately has no entry of its own. Checked
/// against the shipped Copilot CLI 1.0.83 (`app.js` and the native
/// `prebuilds/<platform>/runtime.node`), which carries exactly three MCP hosts:
///
/// - `api.mcp.github.com` — the MCP Registry client's base URL
///   (`https://api.mcp.github.com/v0.1`, plus an `/enterprise` variant). A
///   subdomain of `github.com`, so the bare entry below already matches it.
/// - `api.githubcopilot.com/mcp` — the built-in `github-mcp-server`, a remote
///   server rather than a local process. Under `githubcopilot.com`.
/// - `api.enterprise.githubcopilot.com/mcp` — its GHEC variant. Same entry.
///
/// This is why there is no `mcp-proxy.anthropic.com` equivalent here: Anthropic
/// puts its connector proxy on a host outside every other entry, GitHub does
/// not. Removing the bare `github.com` entry, or narrowing it to
/// `api.github.com`, would take the registry with it — hence the assertions in
/// `copilot_default_domains_cover_subdomains_via_matcher`.
const COPILOT_INFRA_DOMAINS: &[&str] = &[
    "githubcopilot.com",
    "api.github.com",
    "github.com",
    "copilot-proxy.githubusercontent.com",
    "actions.githubusercontent.com",
    "default.exp2.cds.s9ch.io",
];

/// Google AI infrastructure used by Antigravity (a Google product, which stores
/// its config under `~/.gemini`). Covers the Gemini API, the Code Assist
/// backend, and Google OAuth for login.
///
/// BARE domains, matched exact-or-subdomain by `crate::proxy::is_domain_match`.
/// Do not add a leading `*.`; the matcher does not interpret glob syntax.
///
/// Gemini API + Code Assist backend + Google OAuth. High confidence.
const GOOGLE_AI_DOMAINS: &[&str] = &[
    "generativelanguage.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "oauth2.googleapis.com",
    "accounts.google.com",
];

/// Antigravity's own endpoint, used in addition to `GOOGLE_AI_DOMAINS`.
/// Antigravity lives at antigravity.google.
///
/// BARE domain — see `COPILOT_INFRA_DOMAINS` for the no-glob convention.
const ANTIGRAVITY_DOMAINS: &[&str] = &["antigravity.google"];

/// Anthropic infrastructure for Claude Code: the API, sign-in, and the MCP
/// connector proxy.
///
/// BARE domains, matched exact-or-subdomain — see `COPILOT_INFRA_DOMAINS`.
///
/// Verified 2026-09-04 against Anthropic's published "Network access
/// requirements" table (code.claude.com/docs/en/network-config) and the host
/// strings in the shipped Claude Code 2.1.260 binary. What each entry buys:
///
/// - `api.anthropic.com` — model requests, WebFetch domain safety check,
///   feature flags, telemetry event logging.
/// - `claude.ai` — claude.ai account authentication. Its subdomain match also
///   covers `downloads.claude.ai` (native installer, auto-updater and plugin
///   executable downloads), which the docs list separately.
/// - `claude.com` — sign-in opens a `claude.com` page that redirects to
///   claude.ai. Its subdomain match also covers `platform.claude.com`, which
///   the docs make a hard requirement for BOTH account types (Console
///   authentication, and OAuth token exchange/refresh/revocation for claude.ai
///   accounts), and `code.claude.com`, the documentation host the built-in
///   claude-code-guide agent and pre-approved WebFetch lookups read. Missing
///   `platform.claude.com` is what issue #218 reported: token refresh failed
///   and surfaced as a generic API error, not as a domain block.
/// - `mcp-proxy.anthropic.com` — MCP connectors from claude.ai route through
///   this host, and they are on by default for claude.ai-authenticated users,
///   so an allowlisted session without it loses connectors silently. This
///   widens what a connector can reach (#62); turn the connectors off with
///   `ENABLE_CLAUDEAI_MCP_SERVERS=false` or `disableClaudeAiConnectors` if
///   that is not a trade you want.
///
/// Two inherited entries are kept but NOT corroborated by either source above,
/// so neither should be read as verified. Both are kept because removing an
/// entry from a fail-closed list can only break a session, and this change is
/// meant to be additive; both are candidates for deletion once someone
/// observes a run with `--observe-domains`:
///
/// - `console.anthropic.com` — the old Console hostname. Anthropic's current
///   table attributes Console authentication to `platform.claude.com`, and the
///   2.1.260 binary carries no `console.` host at all, so this looks like a
///   legacy redirect target rather than a host the CLI still reaches.
/// - `statsig.anthropic.com` — the docs attribute feature-flag fetches to
///   `api.anthropic.com`, and the binary carries no statsig host either.
///
/// Deliberately left out of Claude's own infra list, all documented but none
/// on the path to a working terminal session: `storage.googleapis.com` (plugin
/// metadata — far too broad a host to grant by default), `formulae.brew.sh`
/// (Homebrew update check), the two Datadog intake hosts (optional telemetry,
/// which is what `blocked-domains.txt` exists to strip) and
/// `*.claudeusercontent.com` (Claude in Chrome and artifacts, neither of which
/// is a CLI-under-cplt path). `registry.npmjs.org` and
/// `raw.githubusercontent.com` are covered by `PACKAGE_REGISTRY_DOMAINS`.
const ANTHROPIC_DOMAINS: &[&str] = &[
    "api.anthropic.com",
    "console.anthropic.com",
    "claude.ai",
    "claude.com",
    "mcp-proxy.anthropic.com",
    "statsig.anthropic.com",
];

/// OpenCode's OWN infrastructure only. OpenCode is provider-agnostic: it routes
/// model traffic to a user-configured provider (Anthropic/OpenAI/Google/…), so
/// enabling `default_allowlist` for OpenCode requires adding that provider's
/// domain via `allowed_domains`. Only OpenCode's own infra is listed here;
/// a connected GitHub Copilot provider is detected separately, see
/// [`Agent::provider_domains`] (#609).
///
/// BARE domains, matched exact-or-subdomain — see `COPILOT_INFRA_DOMAINS`.
const OPENCODE_DOMAINS: &[&str] = &["opencode.ai", "models.dev"];

/// DeepSeek Harness (`dsh`) infrastructure. The shipped `dsh-llm-deepseek`
/// adapter defaults to `https://api.deepseek.com` (its `PUBLIC_BASE_URL`), so
/// the bare registrable domain `deepseek.com` covers the API host and any
/// sibling host the adapter reaches.
///
/// BARE domain — see `COPILOT_INFRA_DOMAINS` for the no-glob convention.
const DEEPSEEK_DOMAINS: &[&str] = &["deepseek.com"];

/// #710: does this resolved `opencode` binary belong to OpenCode v2?
///
/// The install path settles most cases with no subprocess: v2 ships as the
/// npm package `@opencode/cli` (1.x is `opencode-ai`), and Homebrew or a
/// version manager keeps it under `opencode/<version>`. Anything else (the
/// upstream installer puts both majors at `~/.opencode/bin`) is asked
/// `--version` once, and the answer is cached per binary path, size and
/// mtime, so steady-state launch spawns nothing. An unanswered or unparseable
/// probe is retried once with a longer timeout; if that also fails and the path
/// is not the 1.x npm package `opencode-ai`, the verdict is `None` (#725) and
/// the launch refuses rather than run a possible v2 without its isolation. An
/// unknown verdict is never cached.
///
/// The verdict lives in cplt's state directory, which the sandbox denies, not
/// in `~/.cache/cplt`, which the agent can write: a forged "1.x" verdict for a
/// v2 binary would bypass this gate.
pub fn is_opencode_v2(bin: &Path, home: &Path) -> Option<bool> {
    opencode_v2_within(bin, home, |real, timeout| {
        crate::discover::probe_version_within(real, &["--version"], timeout)
    })
}

/// [`is_opencode_v2`] with the probe passed in, so a test can make an attempt
/// time out without racing a real child against the clock.
fn opencode_v2_within(
    bin: &Path,
    home: &Path,
    mut probe: impl FnMut(&Path, std::time::Duration) -> crate::discover::VersionProbe,
) -> Option<bool> {
    let cache_dir = &home.join(crate::sandbox::CPLT_STATE_DIR);
    let real = std::fs::canonicalize(bin).unwrap_or_else(|_| bin.to_path_buf());
    let parts: Vec<String> = real
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    // `opencode-v2`: the anomalyco/tap Homebrew formula (Cellar/opencode-v2/<ver>).
    if parts.iter().any(|p| p == "@opencode" || p == "opencode-v2") {
        return Some(true);
    }
    if let Some([_, ver]) = parts
        .windows(2)
        .find(|w| w[0] == "opencode" && crate::discover::parse_version(&w[1]).is_some())
    {
        return Some(major_at_least_2(ver));
    }
    let is_v1_npm = parts.iter().any(|p| p == "opencode-ai");
    let Some(key) = version_cache_key(&real) else {
        return is_v1_npm.then_some(false);
    };
    let cache = cache_dir.join("opencode-version");
    if let Some(v) = cached_version(&cache, &key) {
        return Some(major_at_least_2(&v));
    }
    let first = crate::discover::PROBE_TIMEOUT;
    for timeout in [first, first * 3] {
        if let crate::discover::VersionProbe::Version(v) = probe(&real, timeout) {
            let _ = std::fs::create_dir_all(cache_dir);
            // Before `prepare` validates the state dir: never through a link.
            crate::launch_state::write_regular(&cache, &format!("{key}{v}\n"));
            return Some(major_at_least_2(&v));
        }
    }
    // The 1.x npm package, reached through a shim that did not canonicalize
    // into it; v2's packages are all `@opencode/*`, caught above.
    is_v1_npm.then_some(false)
}

/// The cache key for a binary: path, size and mtime, so an upgrade in place
/// is probed again.
fn version_cache_key(real: &Path) -> Option<String> {
    let meta = std::fs::metadata(real).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Some(format!("{}\t{}\t{mtime}\t", real.display(), meta.len()))
}

fn cached_version(cache: &Path, key: &str) -> Option<String> {
    crate::untrusted::read_untrusted(cache, SMALL_FILE_LIMIT)
        .ok()
        .flatten()
        .and_then(|c| c.strip_prefix(key).map(|v| v.trim().to_string()))
}

/// The OpenCode version, from a Homebrew (`Cellar/opencode/X.Y.Z`) or mise
/// (`installs/opencode/X.Y.Z`) install path, else the cache
/// [`is_opencode_v2`] fills. Never runs the binary.
pub fn opencode_version(bin: &Path, home: &Path) -> Option<String> {
    let real = std::fs::canonicalize(bin).unwrap_or_else(|_| bin.to_path_buf());
    let parts: Vec<String> = real
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if let Some(v) = parts
        .windows(3)
        .find(|w| {
            matches!(w[0].as_str(), "Cellar" | "installs")
                && matches!(w[1].as_str(), "opencode" | "opencode-v2")
        })
        .map(|w| w[2].as_str())
        .filter(|v| {
            let n: Vec<&str> = v.split('.').collect();
            n.len() == 3
                && n.iter()
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        })
        .map(str::to_string)
    {
        return Some(v);
    }
    let cache = home
        .join(crate::sandbox::CPLT_STATE_DIR)
        .join("opencode-version");
    cached_version(&cache, &version_cache_key(&real)?)
}

/// OpenCode v2 releases cplt has run end to end (#1138): `run` and the TUI.
/// The CI smoke matrix (`opencode-v2-e2e`) runs both bounds; a unit test keeps
/// them in step.
pub const OPENCODE_V2_TESTED: (&str, &str) = ("2.0.24", "2.4");

/// A note when `version` is outside [`OPENCODE_V2_TESTED`].
pub fn opencode_v2_untested(version: &str) -> Option<String> {
    let num = |v: &str| -> Vec<u32> { v.split('.').filter_map(|p| p.parse().ok()).collect() };
    let v = num(version);
    let (lo, hi) = (num(OPENCODE_V2_TESTED.0), num(OPENCODE_V2_TESTED.1));
    let above = v.iter().take(hi.len()).cmp(hi.iter()).is_gt();
    (v < lo || above).then(|| {
        format!(
            "OpenCode {version} is outside the range cplt has tested ({} to {}.x). \
             If it fails under cplt, run `cplt doctor` and report the error at \
             https://github.com/navikt/cplt/issues.",
            OPENCODE_V2_TESTED.0, OPENCODE_V2_TESTED.1
        )
    })
}

fn major_at_least_2(version: &str) -> bool {
    crate::discover::parse_version(version)
        .and_then(|v| v.split('.').next()?.parse::<u32>().ok())
        .is_some_and(|major| major >= 2)
}

/// The provider hosts an OpenCode `auth.json` body calls for. Split from
/// [`Agent::provider_domains`] so the parse is testable without a home dir.
/// Anything that is not a JSON object with a `github-copilot` key, including
/// a malformed file, yields nothing: this only ever widens an allowlist, so
/// the failure direction is to add no hosts.
fn opencode_provider_domains(auth_json: &str) -> Vec<&'static str> {
    // An enterprise login is stored under the same key with an
    // `enterpriseUrl`; its hosts are the customer's own, so it adds nothing.
    let connected = serde_json::from_str::<serde_json::Value>(auth_json).is_ok_and(|v| {
        v.get("github-copilot")
            .is_some_and(|e| e.get("enterpriseUrl").is_none())
    });
    if connected {
        COPILOT_INFRA_DOMAINS.to_vec()
    } else {
        Vec::new()
    }
}

/// OpenCode's credential store, `$XDG_DATA_HOME/opencode/auth.json`
/// (default `~/.local/share`). A relative or empty XDG_DATA_HOME would resolve
/// against the project dir and let a repo supply the file; the spec says to
/// ignore it. The same goes for an unset or empty HOME.
fn opencode_auth_json(home: &Path) -> Option<PathBuf> {
    let data_base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| home.is_absolute().then(|| home.join(".local/share")))?;
    Some(data_base.join("opencode/auth.json"))
}

/// [`Agent::provider_domains`] for OpenCode v2 (#710): its logins live in
/// `opencode.db`, and the gh handover does not apply (v2 ignores
/// `OPENCODE_AUTH_CONTENT`), so only a stored Copilot login adds hosts.
pub fn opencode_v2_provider_domains(home: &Path) -> Vec<&'static str> {
    if opencode_auth_json(home)
        .is_some_and(|p| opencode_db_has_copilot(&p.with_file_name("opencode.db")))
    {
        COPILOT_INFRA_DOMAINS.to_vec()
    } else {
        Vec::new()
    }
}

/// Does OpenCode v2's credential store hold a github.com Copilot login?
///
/// Opened read-only by the system sqlite3, and only the integration id and
/// the enterprise marker are selected: no secret leaves the database. A
/// missing file, a 1.x database without the table or a failed run is "no".
#[allow(clippy::disallowed_methods)] // fixed absolute /usr/bin/sqlite3
fn opencode_db_has_copilot(db: &Path) -> bool {
    // The db is agent-writable: `symlink_metadata` so a symlink or FIFO there
    // is "no" (a FIFO would hang sqlite3 before the sandbox starts), and
    // `-init /dev/null` so no `~/.sqliterc` runs.
    if !db.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return false;
    }
    // Bounded: a FIFO swapped in after the check above would otherwise hang
    // the launch.
    let Some(db) = db.to_str() else { return false };
    crate::discover::probe_output(
        Path::new("/usr/bin/sqlite3"),
        &[
            "-init",
            "/dev/null",
            "-readonly",
            "-batch",
            db,
            "SELECT 1 FROM credential WHERE integration_id = 'github-copilot' \
             AND json_extract(value, '$.metadata.enterpriseUrl') IS NULL LIMIT 1",
        ],
        std::time::Duration::from_secs(5),
    )
    .is_some_and(|o| o.trim() == "1")
}

/// `Ok(None)` when the file does not exist, `Ok(Some(body))` when it was
/// read, `Err` when it exists but was refused (FIFO, oversize, unreadable).
fn read_opencode_auth_json(path: &Path) -> Result<Option<String>, ()> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
        // The data dir is agent-writable: a symlink here could point at any
        // host JSON (gcloud ADC, ~/.docker/config.json) and have it handed
        // to the agent in OPENCODE_AUTH_CONTENT. Refuse it.
        Ok(m) if m.is_symlink() => return Err(()),
        Ok(_) => {}
    }
    // nlink == 1 on the opened fd: a hard link to a host file is refused too.
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let file = crate::untrusted::open_untrusted(path)
        .ok()
        .flatten()
        .filter(|f| {
            f.metadata()
                .is_ok_and(|m| m.nlink() == 1 && m.len() <= SMALL_FILE_LIMIT)
        })
        .ok_or(())?;
    let mut s = String::new();
    file.take(SMALL_FILE_LIMIT + 1)
        .read_to_string(&mut s)
        .map_err(|_| ())?;
    (s.len() as u64 <= SMALL_FILE_LIMIT)
        .then_some(Some(s))
        .ok_or(())
}

/// The `OPENCODE_AUTH_CONTENT` value that logs OpenCode in to GitHub Copilot
/// with the host's gh token (#695). OpenCode reads this variable *instead of*
/// `auth.json`, so the user's other providers are copied in unchanged.
///
/// `None` (leave OpenCode alone) when the store already has a
/// `github-copilot` entry (a `/connect` login, or Enterprise in its
/// `enterpriseUrl` form), or is not a JSON object. A store holding only a
/// `github-copilot-enterprise` key is not matched and does get the github.com
/// login added beside it; OpenCode then has both providers. Bailing out
/// otherwise: replacing what the user set up, or hiding a store cplt cannot
/// parse, would break a working setup.
fn opencode_auth_overlay(auth_json: Option<&str>, token: &str) -> Option<String> {
    let mut map = match auth_json {
        None => serde_json::Map::new(),
        Some(s) => match serde_json::from_str(s).ok()? {
            serde_json::Value::Object(m) => m,
            _ => return None,
        },
    };
    if map.contains_key("github-copilot") {
        return None;
    }
    map.insert(
        "github-copilot".into(),
        serde_json::json!({"type": "oauth", "access": token, "refresh": token, "expires": 0}),
    );
    Some(serde_json::Value::Object(map).to_string())
}

/// Why the OpenCode credential store in `home` must not be read for the
/// handover (#1057), or `None`. The store dir itself is agent-writable by
/// design, which the leaf checks in [`read_opencode_auth_json`] cover. Its
/// parent is not: an agent that can write the XDG data base, any entry on
/// the way to it, or a symlink it passes through can swap `opencode/` for a
/// link and choose what the next launch reads. `writable` is
/// `check::writable_tree_on_path` against the session's policy.
pub fn opencode_auth_store_refusal(
    home: &Path,
    writable: impl Fn(&Path) -> Option<PathBuf>,
) -> Option<String> {
    let store = opencode_auth_json(home)?.parent()?.to_path_buf();
    let base = store.parent()?;
    if let Some(tree) = writable(base) {
        return Some(format!(
            "{} is inside {}, which the sandbox makes writable",
            base.display(),
            tree.display()
        ));
    }
    store
        .symlink_metadata()
        .is_ok_and(|m| m.is_symlink())
        .then(|| format!("{} is a symlink", store.display()))
}

/// [`opencode_auth_overlay`] for the store in `home`. `refused` is
/// [`opencode_auth_store_refusal`] for this session: the handover is skipped,
/// loudly, and `auth.json` is not read.
pub fn opencode_host_login(home: &Path, token: &str, refused: Option<&str>) -> Option<String> {
    if let Some(why) = refused {
        crate::ui::warn(&format!(
            "{why}; skipping the Copilot login handover for OpenCode. Move XDG_DATA_HOME out of \
             every write grant, or replace the symlink with a plain dir."
        ));
        return None;
    }
    let path = opencode_auth_json(home)?;
    if path.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
        crate::ui::warn(&format!(
            "{} is a symlink; skipping the Copilot login handover. Replace it with a plain file.",
            path.display()
        ));
        return None;
    }
    let stored = read_opencode_auth_json(&path).ok()?;
    opencode_auth_overlay(stored.as_deref(), token)
}

/// Upper bound for [`read_small_regular_file`]; OpenCode's `auth.json` is a
/// few hundred bytes.
const SMALL_FILE_LIMIT: u64 = 64 * 1024;

/// Read a file the sandboxed agent can write, without letting it hang the
/// next launch. See [`crate::untrusted::read_regular_following`].
pub(crate) fn read_small_regular_file(path: &Path) -> Option<String> {
    crate::untrusted::read_regular_following(path, SMALL_FILE_LIMIT)
        .ok()
        .flatten()
}

/// Read + execute grants for the scripts Claude Code's user-level hooks and
/// status line run, so a hook at e.g. `~/.config/claude/hooks/gate.py` does
/// not fail with "Operation not permitted" and block every tool call.
///
/// Source is `<root>/settings.json` only. That file is write-denied in the
/// sandbox (`host_persistence_denies`), so the agent cannot plant a path here
/// to read itself into, say, `~/.ssh`. `settings.local.json` and the project's
/// `.claude/settings*.json` are agent-writable and deliberately not read.
///
/// Per command one path is granted: the executable (first token), or, when
/// that is an interpreter, its first non-flag argument, so both `/x/gate.py`
/// and `python3 /x/gate.py --log /p/log` grant only `gate.py`. Never other
/// arguments: the grant write-protects the file, so a log or state file
/// would become unwritable. Only an absolute path (after `~`/`$HOME`
/// expansion) to an existing regular file counts. File-level, never the directory: a
/// script that imports siblings needs an `allow.read` on its dir. The grant is
/// exec-only, so the file is also write-denied in the sandbox. Skipped, never
/// refused: paths under `root` or any of `writable` (canonicalized; an exec
/// grant there would write-protect the agent's own files), credential dirs
/// and files,
/// `~/Library/Keychains`, and anything SBPL cannot name.
///
/// On Linux `settings.json` is write-denied only under bubblewrap; with
/// Landlock alone the whole root is writable, so the agent could plant a hook
/// naming any file and get it granted on the next launch. `prepare_impl`
/// drops these grants again when bubblewrap does not resolve active (#705).
fn claude_hook_script_grants(root: &Path, home: &Path, writable: &[PathBuf]) -> Vec<AgentDir> {
    let Some(text) = read_small_regular_file(&root.join("settings.json")) else {
        return vec![];
    };
    script_grants(claude_hook_script_paths(&text, home), root, home, writable)
}

/// Copilot CLI's equivalent of [`claude_hook_script_grants`] (#704): the
/// scripts named by user-level hooks (`hooks.<event>[]` with `bash`,
/// `command`, or `exec` + `args`) in `<root>/hooks/*.json`, and by
/// `mcpServers.<n>.command` + `args` in `<root>/mcp-config.json`. Both are
/// `host_persistence_denies` entries, so the agent cannot plant a path in
/// them. `<root>/settings.json` is agent-writable (#1282), so hooks named
/// there earn no grant: the agent could name any file for the next launch.
/// A launch warns once when it holds hooks ([`warn_copilot_settings_hooks`]). A symlinked file or
/// `hooks/` dir is not read: Seatbelt matches the resolved path, so the deny
/// would not cover the target. Project-level config is never read. Same
/// grant shape and skips as the Claude version; macOS only for the same
/// reason.
fn copilot_hook_script_grants(root: &Path, home: &Path) -> Vec<AgentDir> {
    if !cfg!(target_os = "macos") {
        return vec![];
    }
    let plain = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink());
    warn_copilot_settings_hooks(&root.join("settings.json"));
    let mut files = vec![root.join("mcp-config.json")];
    if plain(&root.join("hooks"))
        && let Ok(rd) = std::fs::read_dir(root.join("hooks"))
    {
        files.extend(
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "json")),
        );
    }
    let mut commands: Vec<Vec<String>> = vec![];
    for f in files.iter().filter(|f| plain(f)) {
        let Some(v) = read_small_regular_file(f)
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        else {
            continue;
        };
        let with_args = |head: &str, e: &serde_json::Value| {
            let args = e.get("args").and_then(|a| a.as_array());
            std::iter::once(head.to_string())
                .chain(
                    args.into_iter()
                        .flatten()
                        .filter_map(|a| a.as_str())
                        .map(String::from),
                )
                .collect::<Vec<_>>()
        };
        for e in v
            .get("hooks")
            .and_then(|h| h.as_object())
            .into_iter()
            .flat_map(|events| events.values())
            .filter_map(|e| e.as_array())
            .flatten()
        {
            for key in ["bash", "command"] {
                commands.extend(e.get(key).and_then(|c| c.as_str()).map(shell_words));
            }
            commands.extend(
                e.get("exec")
                    .and_then(|c| c.as_str())
                    .map(|x| with_args(x, e)),
            );
        }
        for s in v
            .get("mcpServers")
            .and_then(|m| m.as_object())
            .into_iter()
            .flat_map(|m| m.values())
        {
            commands.extend(
                s.get("command")
                    .and_then(|c| c.as_str())
                    .map(|x| with_args(x, s)),
            );
        }
    }
    script_grants(script_paths(commands, home), root, home, &[])
}

/// Whether the Copilot `settings.json` at `path` names any hook. Read as
/// untrusted: the agent can write it.
fn copilot_settings_has_hooks(path: &Path) -> bool {
    read_small_regular_file(path)
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("hooks")?.as_object().map(|h| !h.is_empty()))
        .unwrap_or(false)
}

/// No silent grants: hooks in agent-writable `settings.json` used to earn a
/// read + exec grant. Say once per launch that they no longer do.
fn warn_copilot_settings_hooks(path: &Path) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    if copilot_settings_has_hooks(path) {
        ONCE.call_once(|| {
            crate::ui::warn(&format!(
                "Hooks in {} get no extra sandbox grants: the agent can edit that file. \
                 Move them to ~/.copilot/hooks/*.json, or grant the hook script's directory \
                 with `allow.exec` (read + execute) in your cplt config.",
                path.display()
            ));
        });
    }
}

/// Read + execute grants for OpenCode's `file://` plugins and local MCP
/// server commands in the user config (`config.json` in `config_dir`), as
/// [`claude_hook_script_grants`] does for Claude hooks (#703). The config dir
/// is granted read-only, so the agent cannot plant a path there. Project
/// config is never read. macOS only, for the same reason as the Claude grant.
///
/// `opencode.json(c)` are agent-writable (#1282, [`OPENCODE_WRITABLE_CONFIG`]),
/// so entries there earn no grant: the agent could name any file for the next
/// launch. A launch warns once when they name a local plugin or MCP command.
fn opencode_script_grants(config_dir: &Path, home: &Path, writable: &[PathBuf]) -> Vec<AgentDir> {
    if cfg!(target_os = "macos") {
        warn_opencode_writable_config(config_dir, home);
    }
    opencode_config_grants(config_dir, &["config.json"], true, home, writable)
}

/// The user-level OpenCode config files the sandbox may write (#1282).
const OPENCODE_WRITABLE_CONFIG: [&str; 2] = ["opencode.json", "opencode.jsonc"];

/// No silent grants: say once that plugins and MCP commands named in an
/// agent-writable `opencode.json(c)` get no extra grants.
fn warn_opencode_writable_config(config_dir: &Path, home: &Path) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    let named = OPENCODE_WRITABLE_CONFIG.iter().any(|f| {
        read_small_regular_file(&config_dir.join(f)).is_some_and(|t| {
            !opencode_script_paths(&t, home).is_empty()
                || !opencode_v2_plugin_dirs(&t, config_dir).is_empty()
        })
    });
    if named {
        ONCE.call_once(|| {
            crate::ui::warn(&format!(
                "Local plugins and MCP commands in {}/opencode.json get no extra sandbox \
                 grants: cplt lets the agent edit opencode.json, so it takes grants only from \
                 config.json. Grant their directory with `allow.exec` (read + execute) in \
                 your cplt config.",
                config_dir.display()
            ));
        });
    }
}

/// [`opencode_script_grants`] for a config dir that is the provenance of the
/// config but, unless `readable`, not itself granted: a script inside it is
/// then granted like any other.
fn opencode_config_grants(
    config_dir: &Path,
    files: &[&str],
    readable: bool,
    home: &Path,
    writable: &[PathBuf],
) -> Vec<AgentDir> {
    if !cfg!(target_os = "macos") {
        return vec![];
    }
    // The config files are trusted only because nothing on their path is
    // agent-writable. Record every location they resolve through: the
    // configured dir, each symlink hop, the resolved dir, and for each file
    // read its own hops and resolved target (a dotfiles-managed
    // `opencode.json` symlink is fine as long as it points outside every
    // writable tree). If any of these sits in a project or `allow.write`
    // tree, the agent could edit the config, or swap the dir with `mv`, and
    // plant a path for the next launch; `drop_script_grants_under` then drops
    // every grant.
    let resolved = |p: &Path| {
        symlink_locations(p)
            .into_iter()
            .chain(std::fs::canonicalize(p).ok())
    };
    let mut locs: Vec<PathBuf> = resolved(config_dir).collect();
    let mut paths = vec![];
    let mut dirs = vec![];
    for f in files.iter().map(|f| config_dir.join(f)) {
        if let Some(t) = read_small_regular_file(&f) {
            locs.extend(resolved(&f));
            paths.extend(opencode_script_paths(&t, home));
            dirs.extend(opencode_v2_plugin_dirs(&t, config_dir));
        }
    }
    let root = if readable { config_dir } else { Path::new("") };
    let mut out = script_grants(paths, root, home, writable);
    out.extend(plugin_dir_grants(dirs, home, writable));
    for g in &mut out {
        g.via.extend(locs.iter().cloned());
    }
    out
}

/// Read-only grants for the OpenCode 2.x config sources outside its config
/// dir (#800): the admin-managed system dir (`/Library/Application
/// Support/opencode`, `/etc/opencode`), and in each `.opencode` dir from `cwd`
/// up to `/` (e.g. `~/.opencode`) its `plugin`, `plugins` and
/// `opencode.json(c)`, plus the plugin and MCP grants of their config. The
/// rest of an ancestor `.opencode` stays denied (#729). An entry that is or
/// reaches into a credential tree is skipped. Each grant carries `via`, so
/// [`drop_script_grants_under`] drops any in a writable tree.
#[must_use]
pub fn opencode_launch_config_grants(home: &Path, launch_dir: &Path) -> Vec<AgentDir> {
    let system = if cfg!(target_os = "macos") {
        "/Library/Application Support/opencode"
    } else {
        "/etc/opencode"
    };
    opencode_extra_config_grants(Path::new(system), launch_dir, home, &[], unsafe {
        libc::getuid()
    })
}

/// See [`opencode_launch_config_grants`]; `cwd` is OpenCode's launch dir.
fn opencode_extra_config_grants(
    system: &Path,
    cwd: &Path,
    home: &Path,
    writable: &[PathBuf],
    uid: u32,
) -> Vec<AgentDir> {
    use std::os::unix::fs::MetadataExt as _;
    let mut out = vec![];
    let mut paths = vec![system.to_path_buf()];
    for dir in
        std::iter::once(system.to_path_buf()).chain(cwd.ancestors().map(|a| a.join(".opencode")))
    {
        // An ancestor `.opencode` another user owns (a shared `/tmp`, a
        // group dir) is theirs to plant in: skip it. Root's is trusted.
        if dir != system
            && std::fs::symlink_metadata(&dir).is_ok_and(|m| m.uid() != uid && m.uid() != 0)
        {
            continue;
        }
        if dir != system {
            paths.extend(
                ["plugin", "plugins", "opencode.json", "opencode.jsonc"].map(|n| dir.join(n)),
            );
        }
        if dir.is_dir() {
            out.extend(opencode_config_grants(
                &dir,
                &["opencode.json", "opencode.jsonc", "config.json"],
                dir == system,
                home,
                writable,
            ));
        }
    }
    let keychains = home.join("Library/Keychains");
    let unsafe_ = |p: &Path| {
        p.starts_with(&keychains)
            || keychains.starts_with(p)
            || crate::sandbox::dir_overlaps_credentials(home, p)
            || crate::sandbox::validate_sbpl_path(p).is_err()
    };
    for path in paths {
        let Ok(real) = std::fs::canonicalize(&path) else {
            continue;
        };
        // A config file must be a plain first-party file (a hardlink to a
        // key is refused); anything else must be a dir.
        let ok = if path.extension().is_some() {
            real.is_file() && crate::sandbox::first_party_read_target(home, &path).is_some()
        } else {
            real.is_dir()
        };
        let via = symlink_locations(&path);
        if !ok || unsafe_(&real) || via.iter().any(|p| unsafe_(p)) {
            continue;
        }
        out.push(AgentDir {
            is_file: real.is_file(),
            path: real,
            write: false,
            map_exec: false,
            process_exec: false,
            write_files: vec![],
            create_dirs: vec![],
            via,
        });
    }
    out
}

/// An absolute `OPENCODE_CONFIG_DIR`, the config dir OpenCode v2 uses in
/// place of `$XDG_CONFIG_HOME/opencode`.
fn opencode_custom_config_dir() -> Option<PathBuf> {
    std::env::var_os("OPENCODE_CONFIG_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// The env-relocated config root of `agent` (`CLAUDE_CONFIG_DIR`, `DSH_HOME`,
/// `OPENCODE_CONFIG_DIR`) when it is, contains or lies in a credential dir
/// (`~/.ssh`, `~/.aws`, ...). Its grant would become a Landlock rule on Linux,
/// which no deny can narrow, so the launch must refuse it (#720, #723).
#[must_use]
pub fn env_config_dir_on_credentials(agent: Agent, home: &Path) -> Option<(&'static str, PathBuf)> {
    let var = |v: &str| std::env::var_os(v).filter(|s| !s.is_empty());
    let custom = match agent {
        Agent::Claude => var("CLAUDE_CONFIG_DIR").map(|d| ("CLAUDE_CONFIG_DIR", d.into())),
        Agent::Dsh => var("DSH_HOME").map(|_| ("DSH_HOME", dsh_home(home))),
        Agent::OpenCode => opencode_custom_config_dir().map(|d| ("OPENCODE_CONFIG_DIR", d)),
        _ => None,
    };
    // `$HOME` and its ancestors are left to `first_unsafe_agent_dir`'s broader refusal.
    let bad = |p: &Path| !home.starts_with(p) && crate::sandbox::dir_overlaps_credentials(home, p);
    if let Some(found) = custom.filter(|f| bad(&f.1)) {
        return Some(found);
    }
    // An agent dir under a relocated XDG base gets the same refusal.
    let xdg: Vec<(&'static str, PathBuf)> = [
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
    ]
    .into_iter()
    .filter_map(|v| Some((v, PathBuf::from(var(v)?))))
    .filter(|(_, p)| p.is_absolute())
    .collect();
    if xdg.is_empty() {
        return None;
    }
    agent.config_dirs(home).into_iter().find_map(|d| {
        let (v, _) = xdg.iter().find(|(_, base)| d.path.starts_with(base))?;
        bad(&d.path).then_some((*v, d.path))
    })
}

/// Candidate paths in an OpenCode config: each `plugin[]` entry (string or
/// `[spec, options]`) that is a `file://` URL, and the script token of each
/// `mcp.<name>.command` array, or OpenCode 2.x's `mcp.servers.<name>.command`
/// (#717).
fn opencode_script_paths(text: &str, home: &Path) -> Vec<PathBuf> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&strip_jsonc(text)) else {
        return vec![];
    };
    let plugins = v
        .get("plugin")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
        .filter_map(|p| p.as_str().or_else(|| p.get(0)?.as_str()))
        .filter_map(|p| p.strip_prefix("file://"))
        .filter_map(|p| expand_home(&percent_decode(p), home))
        .filter_map(|p| {
            if p.is_dir() {
                plugin_entrypoint(&p, false)
            } else {
                Some(p)
            }
        });
    let servers = |m: &serde_json::Value| -> Vec<serde_json::Value> {
        m.as_object()
            .into_iter()
            .flat_map(|m| m.values().cloned())
            .collect()
    };
    let commands = v
        .get("mcp")
        .map(|m| {
            let mut all = servers(m);
            all.extend(m.get("servers").map(servers).unwrap_or_default());
            all
        })
        .unwrap_or_default()
        .into_iter()
        .filter_map(|s| s.get("command")?.as_array().cloned())
        .map(|c| {
            c.iter()
                .filter_map(|w| Some(w.as_str()?.to_string()))
                .collect()
        });
    plugins.chain(script_paths(commands, home)).collect()
}

/// Local plugin directories in an OpenCode 2.x config (#717): each
/// `plugins[]` entry (string or `{package}`) that is a `file://` URL, an
/// absolute path, or `./`/`../` relative to `base` (the config dir). npm
/// names and `-name` removals are skipped; v2 refuses a file target, so only
/// directories count.
fn opencode_v2_plugin_dirs(text: &str, base: &Path) -> Vec<PathBuf> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&strip_jsonc(text)) else {
        return vec![];
    };
    v.get("plugins")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
        .filter_map(|p| p.as_str().or_else(|| p.get("package")?.as_str()))
        .filter_map(|p| {
            let p = if let Some(u) = p.strip_prefix("file://") {
                PathBuf::from(percent_decode(u))
            } else if p.starts_with("./") || p.starts_with("../") {
                base.join(p)
            } else {
                PathBuf::from(p)
            };
            p.is_absolute().then_some(p)
        })
        .filter(|p| p.is_dir())
        .collect()
}

/// Read-only grants for OpenCode 2.x plugin directories. A v2 plugin is a
/// directory imported in-process (its entrypoint plus siblings and
/// `node_modules`), so the whole directory is readable; nothing is exec'd,
/// so unlike [`script_grants`] there is no exec. Refused like a script: a
/// directory in or containing a writable tree, a credential entry or the
/// Keychains, reached through such a link, unnameable in SBPL, or without a
/// `server`/`index` entrypoint inside it. The config dir is not refused: it is
/// read-only, and a `./plugin` symlink out of it (dotfiles) is fine.
fn plugin_dir_grants(dirs: Vec<PathBuf>, home: &Path, writable: &[PathBuf]) -> Vec<AgentDir> {
    let own: Vec<PathBuf> = writable
        .iter()
        .flat_map(|p| [p.clone(), std::fs::canonicalize(p).unwrap_or_default()])
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    let mut out: Vec<AgentDir> = vec![];
    for dir in dirs {
        let Ok(real) = std::fs::canonicalize(&dir) else {
            continue;
        };
        if out.iter().any(|d| d.path == real) || plugin_entrypoint(&dir, true).is_none() {
            continue;
        }
        let keychains = home.join("Library/Keychains");
        let sensitive = |p: &Path| {
            own.iter().any(|o| p.starts_with(o) || o.starts_with(p))
                || p.starts_with(&keychains)
                || keychains.starts_with(p)
                || crate::sandbox::dir_overlaps_credentials(home, p)
                || crate::sandbox::validate_sbpl_path(p).is_err()
        };
        let via = symlink_locations(&dir);
        if sensitive(&real) || via.iter().any(|p| sensitive(p)) {
            continue;
        }
        // ponytail: native `.node` addons need file-map-executable, which is not granted.
        out.push(AgentDir {
            is_file: false,
            path: real,
            write: false,
            map_exec: false,
            process_exec: false,
            write_files: vec![],
            create_dirs: vec![],
            via,
        });
    }
    out
}

/// `%XX` decoding for the path of a `file://` URL, as `fileURLToPath` does.
/// Invalid escapes are kept literally.
pub(crate) fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%')
            .then(|| s.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        if let Some(v) = hex {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The file a directory plugin loads: `package.json` `main`, else
/// `index.ts` or `index.js`. OpenCode 2.x (`v2`) ignores `main` and tries
/// `server` before `index`, with Bun's extensions. `None` when that file resolves outside `dir`
/// (an absolute or `..` `main`, or a symlink out), so the grant cannot be
/// pointed at an arbitrary file.
fn plugin_entrypoint(dir: &Path, v2: bool) -> Option<PathBuf> {
    let real_dir = std::fs::canonicalize(dir).ok()?;
    let main = (!v2)
        .then(|| read_small_regular_file(&dir.join("package.json")))
        .flatten()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| Some(v.get("main")?.as_str()?.to_string()));
    // v2 resolves `server`, then `index`, as Bun does: by extension, then as a directory.
    const EXTS: [&str; 6] = ["ts", "tsx", "js", "jsx", "mjs", "cjs"];
    let v2_names = ["server", "server/index", "index"]
        .into_iter()
        .filter(|_| v2)
        .flat_map(|n| EXTS.map(|e| format!("{n}.{e}")));
    main.into_iter()
        .chain(v2_names)
        .chain(["index.ts".into(), "index.js".into()])
        .map(|m| dir.join(m))
        .find(|p| p.is_file())
        .filter(|p| std::fs::canonicalize(p).is_ok_and(|r| r.starts_with(&real_dir)))
}

/// JSONC to JSON: drops `//` and `/* */` comments outside strings and
/// trailing commas before `}` or `]`.
pub(crate) fn strip_jsonc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_str = false;
    while let Some(c) = chars.next() {
        if in_str {
            out.push(c);
            if c == '\\' {
                out.extend(chars.next());
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match (c, chars.peek()) {
            ('"', _) => {
                in_str = true;
                out.push(c);
            }
            ('/', Some('/')) => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        out.push(c);
                        break;
                    }
                }
            }
            ('/', Some('*')) => {
                chars.next();
                let mut prev = ' ';
                for c in chars.by_ref() {
                    if prev == '*' && c == '/' {
                        break;
                    }
                    prev = c;
                }
                out.push(' ');
            }
            (c @ ('}' | ']'), _) => {
                let t = out.trim_end().len();
                if out[..t].ends_with(',') {
                    out.truncate(t - 1);
                }
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// `~/` and `$HOME/` expansion; `None` unless the result is absolute.
fn expand_home(w: &str, home: &Path) -> Option<PathBuf> {
    let w = if let Some(rest) = w.strip_prefix("~/") {
        home.join(rest)
    } else if let Some(rest) = w
        .strip_prefix("$HOME/")
        .or_else(|| w.strip_prefix("${HOME}/"))
    {
        home.join(rest)
    } else {
        PathBuf::from(w)
    };
    w.is_absolute().then_some(w)
}

/// Read + exec grants for `paths`, minus anything under `root`/`writable`,
/// credentials or unnameable in SBPL. See [`claude_hook_script_grants`].
fn script_grants(
    paths: Vec<PathBuf>,
    root: &Path,
    home: &Path,
    writable: &[PathBuf],
) -> Vec<AgentDir> {
    let own: Vec<PathBuf> = std::iter::once(root)
        .chain(writable.iter().map(PathBuf::as_path))
        .flat_map(|p| {
            [
                p.to_path_buf(),
                std::fs::canonicalize(p).unwrap_or_default(),
            ]
        })
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    let mut out: Vec<AgentDir> = vec![];
    for path in paths {
        let Ok(real) = std::fs::canonicalize(&path) else {
            continue;
        };
        if !real.is_file() || out.iter().any(|d| d.path == real) {
            continue;
        }
        let sensitive = |p: &Path| {
            own.iter().any(|o| p.starts_with(o))
                || p.starts_with(home.join("Library/Keychains"))
                || crate::sandbox::DENIED_DOTFILES
                    .iter()
                    .chain(crate::sandbox::DENIED_FILES)
                    .any(|d| p.starts_with(home.join(d)))
                || crate::sandbox::validate_sbpl_path(p).is_err()
        };
        let via = symlink_locations(&path);
        if sensitive(&real) || via.iter().any(|p| sensitive(p)) {
            continue;
        }
        out.push(AgentDir {
            is_file: false,
            path: real,
            write: false,
            map_exec: false,
            process_exec: true,
            write_files: vec![],
            create_dirs: vec![],
            via,
        });
    }
    out
}

/// `path` plus the location of every symlink crossed resolving it, each with
/// its parent canonicalized. Used to refuse a script grant reached through a
/// link the agent could rewrite.
fn symlink_locations(path: &Path) -> Vec<PathBuf> {
    let canon_parent = |p: &Path| {
        let parent = p.parent().unwrap_or(Path::new("/"));
        std::fs::canonicalize(parent)
            .unwrap_or(parent.to_path_buf())
            .join(p.file_name().unwrap_or_default())
    };
    let mut out = vec![canon_parent(path)];
    let mut queue = vec![path.to_path_buf()];
    // Bounded like the kernel's ELOOP; past it canonicalize fails anyway.
    while let Some(p) = queue.pop().filter(|_| out.len() < 64) {
        let comps: Vec<_> = p.components().collect();
        let mut cur = PathBuf::new();
        for (i, c) in comps.iter().enumerate() {
            cur.push(c);
            let Ok(target) = std::fs::read_link(&cur) else {
                continue;
            };
            let link = canon_parent(&cur);
            out.push(link.clone());
            let mut next = link.parent().unwrap_or(Path::new("/")).join(target);
            next.extend(&comps[i + 1..]);
            queue.push(next);
            break;
        }
    }
    out
}

/// Candidate script paths in a Claude `settings.json`: the script token (see
/// [`script_token`]) of each `hooks.<event>[].hooks[].command` and
/// `statusLine.command`, if absolute.
fn claude_hook_script_paths(text: &str, home: &Path) -> Vec<PathBuf> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return vec![];
    };
    let mut commands: Vec<&str> = v
        .get("hooks")
        .and_then(|h| h.as_object())
        .into_iter()
        .flat_map(|events| events.values())
        .filter_map(|e| e.as_array())
        .flatten()
        .filter_map(|m| m.get("hooks")?.as_array())
        .flatten()
        .filter_map(|h| h.get("command")?.as_str())
        .collect();
    commands.extend(v.pointer("/statusLine/command").and_then(|c| c.as_str()));
    script_paths(commands.into_iter().map(shell_words), home)
}

/// The absolute script path (see [`script_token`]) of each command, after
/// `~` and `$HOME` expansion.
fn script_paths(commands: impl IntoIterator<Item = Vec<String>>, home: &Path) -> Vec<PathBuf> {
    commands
        .into_iter()
        .filter_map(script_token)
        .filter_map(|w| expand_home(&w, home))
        .collect()
}

/// The file a command runs: the first word, or for an interpreter the first
/// argument that is not a flag (`uv run` and `uvx` skip `run` too).
fn script_token(words: Vec<String>) -> Option<String> {
    const INTERPRETERS: &[&str] = &[
        "python", "node", "bash", "sh", "zsh", "ruby", "perl", "deno", "bun", "uv", "uvx",
    ];
    let mut it = words.into_iter();
    let first = it.next()?;
    let name = first.rsplit('/').next().unwrap_or(&first);
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if !INTERPRETERS.contains(&name) {
        return Some(first);
    }
    it.find(|w| !w.starts_with('-') && w != "run")
}

/// Whitespace split honouring single and double quotes. ponytail: no escapes
/// or `$(...)`; a token it gets wrong is simply not an existing file and is
/// skipped.
fn shell_words(cmd: &str) -> Vec<String> {
    let mut words = vec![];
    let mut cur = String::new();
    let mut quote = None;
    let mut started = false;
    for c in cmd.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started || !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                started = false;
            }
            (None, c) => cur.push(c),
        }
    }
    if started || !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// A credential an agent can use instead of the macOS login Keychain (#242).
///
/// Returned by [`crate::sandbox::keychain_substitute`]. The variants exist
/// because the two kinds need different handling downstream: an env var has to
/// be forwarded into the sandbox explicitly (credential vars that were not
/// already in `ENV_ALLOWLIST` on main are deliberately still not in it, so they
/// reach the agent only as part of this trade), while a file the agent reads
/// itself needs nothing forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeychainSubstitute {
    /// A credential already set in the parent environment.
    EnvVar(&'static str),
    /// A credential file inside a directory the sandbox already grants.
    File(PathBuf),
    /// Copilot only: the token `gh auth token` printed at launch, set in the
    /// child as `var` (#277). The normal case for Copilot, where the user signed
    /// in through `gh` and exported nothing, reaches the grant decision this way.
    GhToken {
        var: &'static str,
        token: SecretToken,
    },
    /// Copilot on Linux only: Copilot's own stored login, read on the host from
    /// the Secret Service with `secret-tool` and set in the child as
    /// `COPILOT_GITHUB_TOKEN` (#600). The sandbox masks the session bus, so
    /// Copilot could not read it itself.
    SecretService(SecretToken),
}

/// A token that never prints: `Debug` redacts it, and there is no `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretToken(pub(crate) String);

impl SecretToken {
    #[doc(hidden)] // public for tests/github_mcp_spec.rs; wrapping a string grants nothing
    pub fn new(token: String) -> Self {
        Self(token)
    }

    /// The token itself, for the one place that sets it in the child.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretToken(<redacted>)")
    }
}

impl KeychainSubstitute {
    /// The variable to set in the sandbox and its value, if this substitute is
    /// an environment variable. An `EnvVar` whose value has since vanished from
    /// the parent environment yields `None`.
    pub fn env_value(&self) -> Option<(&'static str, String)> {
        match self {
            KeychainSubstitute::EnvVar(v) => std::env::var(v).ok().map(|val| (*v, val)),
            KeychainSubstitute::GhToken { var, token } => Some((var, token.expose().to_string())),
            KeychainSubstitute::SecretService(token) => {
                Some(("COPILOT_GITHUB_TOKEN", token.expose().to_string()))
            }
            KeychainSubstitute::File(_) => None,
        }
    }
}

impl std::fmt::Display for KeychainSubstitute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeychainSubstitute::EnvVar(v) => write!(f, "${v}"),
            KeychainSubstitute::File(p) => write!(f, "{}", p.display()),
            KeychainSubstitute::GhToken { var, .. } => write!(f, "gh's token as ${var}"),
            KeychainSubstitute::SecretService(_) => {
                write!(f, "Copilot's keyring login as $COPILOT_GITHUB_TOKEN")
            }
        }
    }
}

/// Verify that `~/.gemini/antigravity-cli/antigravity-oauth-token` is a regular
/// file holding a token `agy`'s `keyringAuth.TryAuth` will accept.
fn has_valid_antigravity_oauth_token(path: &Path) -> bool {
    let Ok(Some(raw)) = crate::untrusted::read_untrusted(path, 64 * 1024) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    let non_empty_in = |m: &serde_json::Map<String, serde_json::Value>, k: &str| {
        m.get(k)
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty())
    };
    let has_token = obj
        .get("token")
        .and_then(|v| v.as_object())
        .is_some_and(|m| non_empty_in(m, "access_token") || non_empty_in(m, "refresh_token"));
    // `oauthConfigFor` + `keyringAuth.TryAuth` (`keyring.go:51`): without
    // `wif_provider`, `getOauthParams` only accepts `"gcp"` or `"consumer"`,
    // and `"gcp"` additionally requires `project_id` or `user_tier`.
    let auth_valid = non_empty_in(obj, "wif_provider")
        || match obj.get("auth_method").and_then(|v| v.as_str()) {
            Some("gcp") => non_empty_in(obj, "project_id") || non_empty_in(obj, "user_tier"),
            Some("consumer") => true,
            _ => false,
        };
    has_token && auth_valid
}

/// Supported AI coding agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Agent {
    /// GitHub Copilot CLI (default).
    Copilot,
    /// OpenCode (anomalyco/opencode) — open source AI coding agent.
    OpenCode,
    /// Antigravity CLI (`antigravity` / `agy`).
    Antigravity,
    /// Pi coding agent (https://github.com/earendil-works/pi).
    Pi,
    /// Claude Code (Anthropic's `claude` CLI).
    Claude,
    /// goose — open-source AI agent (github.com/aaif-goose/goose).
    Goose,
    /// DeepSeek Harness (`dsh`) — the DeepSeek AI agent harness.
    Dsh,
    /// Plain sandboxed shell — no AI agent, just a secure shell session.
    Shell,
}

impl Agent {
    /// Every agent variant, for exhaustive iteration in tests and lookups.
    pub const ALL: &'static [Agent] = &[
        Agent::Copilot,
        Agent::OpenCode,
        Agent::Antigravity,
        Agent::Pi,
        Agent::Claude,
        Agent::Goose,
        Agent::Dsh,
        Agent::Shell,
    ];

    /// The binary name to search for in PATH.
    pub fn binary_name(&self) -> &'static str {
        match self {
            Agent::Copilot => "copilot",
            Agent::OpenCode => "opencode",
            Agent::Antigravity => "antigravity",
            Agent::Pi => "pi",
            Agent::Claude => "claude",
            Agent::Goose => "goose",
            Agent::Dsh => "dsh",
            Agent::Shell => "shell",
        }
    }

    /// Every binary name this agent can be invoked as in PATH.
    ///
    /// Antigravity ships both `antigravity` and `agy`. Anything that shadows an
    /// agent — PATH lookup, the shell alias — has to cover every name, or the
    /// uncovered one silently runs unsandboxed (#509).
    pub fn binary_names(&self) -> &'static [&'static str] {
        match self {
            Agent::Antigravity => &["antigravity", "agy"],
            Agent::Copilot => &["copilot"],
            Agent::OpenCode => &["opencode"],
            Agent::Pi => &["pi"],
            Agent::Claude => &["claude"],
            Agent::Goose => &["goose"],
            // `dsh` only. `deepseek` and `deepseek-harness` are cplt's own
            // spellings for `--agent`; neither is a command the harness
            // installs, so aliasing them would shadow nothing.
            Agent::Dsh => &["dsh"],
            Agent::Shell => &["shell"],
        }
    }

    /// Human-readable display name.
    pub fn display_name(&self) -> &'static str {
        match self {
            Agent::Copilot => "Copilot",
            Agent::OpenCode => "OpenCode",
            Agent::Antigravity => "Antigravity",
            Agent::Pi => "Pi",
            Agent::Claude => "Claude Code",
            Agent::Goose => "goose",
            Agent::Dsh => "DeepSeek Harness",
            Agent::Shell => "Shell",
        }
    }

    /// Whether this agent uses Node.js SEA extraction that needs pre-sandbox setup.
    /// Copilot uses SEA packaging which extracts to ~/Library/Caches/copilot/pkg/.
    /// OpenCode is distributed via npm or standalone binary — no SEA extraction needed.
    pub fn needs_sea_extraction(&self) -> bool {
        matches!(self, Agent::Copilot)
    }

    /// Extra arguments injected before the user's args.
    /// Copilot needs --no-auto-update to prevent writes to ~/.copilot/pkg inside sandbox.
    pub fn extra_args(&self) -> &'static [&'static str] {
        match self {
            Agent::Copilot => &["--no-auto-update"],
            Agent::OpenCode
            | Agent::Antigravity
            | Agent::Pi
            | Agent::Claude
            | Agent::Goose
            | Agent::Dsh
            | Agent::Shell => &[],
        }
    }

    /// Translate cplt's session-management convenience flags into this agent's
    /// native CLI flags.
    ///
    /// cplt exposes `--resume`, `--continue`, `--remote`, and `--name` for
    /// convenience. Each agent spells these differently (or not at all):
    /// - Copilot: `--resume[=ID]`, `--continue`, `--remote`, `--name NAME`
    /// - OpenCode: `--continue`, `--session ID` (no remote/name)
    /// - Antigravity (`agy`): `--continue`, `--conversation ID` (no remote/name)
    ///
    /// Flags an agent doesn't support are silently dropped (documented in the
    /// CLI help as "ignored for other agents"). A bare `--resume` (interactive
    /// session picker) maps to "continue last session" for agents that lack an
    /// interactive picker, which is the closest equivalent.
    pub fn session_args(
        &self,
        resume: Option<&str>,
        continue_session: bool,
        session_name: Option<&str>,
        remote: bool,
    ) -> Vec<String> {
        let mut args = Vec::new();
        match self {
            Agent::Copilot => {
                if remote {
                    args.push("--remote".to_string());
                }
                if let Some(session) = resume {
                    if session.is_empty() {
                        args.push("--resume".to_string());
                    } else {
                        args.push(format!("--resume={session}"));
                    }
                }
                if continue_session {
                    args.push("--continue".to_string());
                }
                if let Some(name) = session_name {
                    args.push("--name".to_string());
                    args.push(name.to_string());
                }
            }
            Agent::OpenCode => {
                // opencode: -c/--continue continues the last session;
                // -s/--session <id> resumes a specific session by id.
                if continue_session {
                    args.push("--continue".to_string());
                }
                if let Some(session) = resume {
                    if session.is_empty() {
                        args.push("--continue".to_string());
                    } else {
                        args.push("--session".to_string());
                        args.push(session.to_string());
                    }
                }
                // --remote and --name have no opencode equivalent; dropped.
            }
            Agent::Antigravity => {
                // agy: --continue continues the most recent conversation;
                // --conversation <id> resumes a specific conversation by id.
                if continue_session {
                    args.push("--continue".to_string());
                }
                if let Some(session) = resume {
                    if session.is_empty() {
                        args.push("--continue".to_string());
                    } else {
                        args.push("--conversation".to_string());
                        args.push(session.to_string());
                    }
                }
                // --remote and --name have no agy equivalent; dropped.
            }
            Agent::Claude => {
                // claude: -c/--continue continues the most recent session;
                // -r/--resume [id] resumes a session. Bare --resume opens an
                // interactive picker, so it maps directly (unlike opencode/agy).
                if continue_session {
                    args.push("--continue".to_string());
                }
                if let Some(session) = resume {
                    args.push("--resume".to_string());
                    if !session.is_empty() {
                        args.push(session.to_string());
                    }
                }
                // --remote and --name have no claude equivalent; dropped.
            }
            Agent::Goose => {
                // Verified against goose 1.48.0 (`goose --help`, `goose session
                // --help`): the session flags live on the `session` SUBCOMMAND,
                // not the top level — `goose --resume` is rejected with
                // "unexpected argument '--resume' found". Bare `goose` already
                // starts a session, so only emit the subcommand when there is
                // something to translate.
                //
                // `-r/--resume` continues the most recent session;
                // `--session-id ID` (requires `--resume`) selects one by id and
                // `-n/--name NAME` selects one by name. They are alternative
                // selectors, so at most one is emitted — cplt's explicit
                // `--resume=ID` wins over `--name`.
                let resuming = resume.is_some() || continue_session;
                let selector = resume.filter(|s| !s.is_empty());
                // Same emptiness filter as `selector` above: `--name ""` is not
                // a session goose can select, and emitting it would turn a bare
                // run into a rejected `session --name ""`.
                let session_name = session_name.filter(|s| !s.is_empty());
                if resuming || session_name.is_some() {
                    args.push("session".to_string());
                }
                if resuming {
                    args.push("--resume".to_string());
                }
                if let Some(id) = selector {
                    args.push("--session-id".to_string());
                    args.push(id.to_string());
                } else if let Some(name) = session_name {
                    args.push("--name".to_string());
                    args.push(name.to_string());
                }
                // --remote has no goose equivalent; dropped.
            }
            // Dsh, Pi and Shell have no recognized session flags, so they get
            // no explicit translation here. dsh forwards recognized app flags
            // after the launcher flags unchanged.
            Agent::Dsh | Agent::Pi | Agent::Shell => {}
        }
        args
    }

    /// Return the list of session-management flags passed by the user that are
    /// not supported (and therefore dropped) by this agent.
    pub fn dropped_session_flags(
        &self,
        resume: Option<&str>,
        continue_session: bool,
        session_name: Option<&str>,
        remote: bool,
    ) -> Vec<&'static str> {
        let mut dropped = Vec::new();
        match self {
            Agent::Copilot => {}
            Agent::OpenCode | Agent::Antigravity | Agent::Claude => {
                if remote {
                    dropped.push("--remote");
                }
                if session_name.is_some() {
                    dropped.push("--name");
                }
            }
            Agent::Goose => {
                if remote {
                    dropped.push("--remote");
                }
                // Mirrors `session_args`: `--resume=ID` wins over `--name`,
                // and `--name ""` is never emitted.
                let selector = resume.filter(|s| !s.is_empty());
                if session_name.is_some_and(|n| n.is_empty() || selector.is_some()) {
                    dropped.push("--name");
                }
            }
            Agent::Dsh | Agent::Pi | Agent::Shell => {
                if remote {
                    dropped.push("--remote");
                }
                if resume.is_some() {
                    dropped.push("--resume");
                }
                if continue_session {
                    dropped.push("--continue");
                }
                if session_name.is_some() {
                    dropped.push("--name");
                }
            }
        }
        dropped
    }

    /// Additional workspace roots (`--repo-dir` / `sandbox.repo_dirs`) translated
    /// into the agent's native multi-root workspace flags.
    ///
    /// Both Copilot CLI and Claude Code index only their launch directory for `@`
    /// file mentions and `AGENTS.md` / `CLAUDE.md` discovery unless additional
    /// directories are registered via `--add-dir <dir>` (with
    /// `CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD=1` set for Claude Code in
    /// [`crate::sandbox::build_sandbox_env`] so `CLAUDE.md` and `.claude/rules/`
    /// in added directories are loaded automatically). Passing `repo_dirs` here
    /// keeps the agent's workspace view aligned with the repositories `cplt`
    /// granted read/write/exec and guard scope to.
    pub fn repo_dir_args(&self, repo_dirs: &[PathBuf]) -> Vec<String> {
        match self {
            Agent::Copilot | Agent::Claude => {
                let mut args = Vec::with_capacity(repo_dirs.len() * 2);
                for dir in repo_dirs {
                    args.push("--add-dir".to_string());
                    args.push(dir.to_string_lossy().into_owned());
                }
                args
            }
            Agent::OpenCode
            | Agent::Antigravity
            | Agent::Goose
            | Agent::Dsh
            | Agent::Pi
            | Agent::Shell => Vec::new(),
        }
    }

    /// Whether this agent needs macOS Keychain access for auth tokens.
    ///
    /// Copilot stores GitHub auth tokens in the Keychain (`copilot-cli`).
    /// Gemini CLI bundles `@github/keytar` with the service name
    /// `gemini-cli-oauth` and refreshes that token in place.
    /// Antigravity's `agy` stores its Google OAuth token under
    /// `gemini`/`antigravity` and refreshes it there.
    /// Claude Code stores its OAuth token in the login Keychain on macOS
    /// ("Claude Code-credentials"); on Linux it uses ~/.claude/.credentials.json.
    /// With CLAUDE_CODE_OAUTH_TOKEN exported, cplt drops the Keychain grant.
    /// OpenCode authenticates via the `/connect` device flow by default;
    /// third-party providers use API keys from env vars or config files.
    /// goose stores provider API keys in the OS keyring by default (the macOS
    /// login Keychain); `GOOSE_DISABLE_KEYRING=1` switches it to a plaintext
    /// `secrets.yaml` in the config dir instead, which needs no grant.
    ///
    /// This is the *base* term only. Whether a given run actually gets the grant
    /// is decided at launch by [`crate::sandbox::keychain_substitute`] (#242).
    pub fn needs_keychain(&self) -> bool {
        matches!(
            self,
            Agent::Copilot | Agent::Antigravity | Agent::Claude | Agent::Goose
        )
    }

    /// Environment variables that fully replace this agent's Keychain
    /// credential, in the agent's own precedence order.
    ///
    /// Only variables carrying a credential that is **durable for a session**
    /// belong here. The Keychain items themselves are refresh blobs: Claude
    /// Code's `Claude Code-credentials` holds an access token that expires in
    /// hours and is rewritten in place, and Antigravity's `gemini`/`antigravity`
    /// item is likewise rewritten. Pre-extracting *those* would hand the agent a
    /// token that dies mid-session with no way to refresh and no Keychain left
    /// to re-authenticate against, so cplt does not do it.
    ///
    /// `ANTHROPIC_AUTH_TOKEN` is omitted deliberately: Claude Code treats it as a
    /// gateway token it may itself try to refresh, so it is not a safe stand-in.
    pub fn keychain_substitute_env_vars(&self) -> &'static [&'static str] {
        match self {
            // Probed (#277) against copilot 1.0.89 on macOS, `-p` under a
            // profile with no ~/Library/Keychains grant: a valid GH_TOKEN
            // authenticates, and a bogus one fails with 401 "Bad credentials"
            // rather than reaching the Keychain. `copilot help environment`
            // documents this order. These vars were already in ENV_ALLOWLIST
            // before the trade existed, so listing them here changes nothing
            // with `sandbox.keychain_substitute` off. A `gh` login with nothing
            // exported is handled by `KeychainSubstitute::GhToken`.
            Agent::Copilot => &["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"],
            // Antigravity has no env substitute — its credential lives in
            // a file instead, see `credential_outside_keychain_on`.
            Agent::Antigravity => &[],
            // `claude setup-token` mints a long-lived token for
            // CLAUDE_CODE_OAUTH_TOKEN. Verified against claude 2.1.258: with it
            // set, `claude auth status` reports `authMethod: oauth_token`
            // whether the Keychain is reachable or not — the Keychain item is
            // never consulted, so dropping the grant changes nothing.
            //
            // ANTHROPIC_API_KEY is deliberately NOT here. Claude Code *prefers*
            // the Keychain claude.ai login over it (`authMethod: claude.ai` with
            // the key merely listed as `apiKeySource`), so dropping the grant
            // would silently move a subscription user onto per-token API
            // billing. Users who want that can pass it explicitly with
            // `--pass-env ANTHROPIC_API_KEY`.
            Agent::Claude => &["CLAUDE_CODE_OAUTH_TOKEN"],
            // goose gets no substitute either, but this one is not "unprobed" —
            // it was read in goose's own source (aaif-goose/goose, `main`), and
            // the answer is that goose reaches its keyring *during* a session,
            // not only at startup:
            //
            // - `Config::get_secret` (crates/goose/src/config/base.rs) does
            //   check the uppercased env var before the keyring, so the
            //   precedence half is fine.
            // - `providers/githubcopilot.rs` re-reads `GITHUB_COPILOT_TOKEN`
            //   through that path every time its cached API info expires
            //   (`refresh_in`), which is mid-session, not at startup.
            // - `oauth/persist.rs::save_persisted` *writes* refreshed
            //   credentials back through `set_secret`, i.e. into the keyring,
            //   mid-session — reached by the gateway and declarative providers.
            //
            // So the right answer depends on which provider goose is configured
            // for, and goose embeds several hundred of them. A substitute would
            // have to match the *configured* provider's key rather than find any
            // var from `auth_env_hint()`: a developer with OPENAI_API_KEY
            // exported and goose pointed at Anthropic would otherwise lose the
            // keyring and the login with it. `GOOSE_DISABLE_KEYRING` is not the
            // escape hatch either — it redirects those same writes to
            // `secrets.yaml` in goose's config dir ($XDG_CONFIG_HOME/goose,
            // ~/.config/goose by default), which cplt grants read-only.
            Agent::Goose => &[],
            _ => &[],
        }
    }

    /// Where this agent's credential can be read from *without* the login
    /// Keychain, if anywhere. `Some(_)` means the whole-Keychain grant can be
    /// dropped for this run; `None` means the grant must stay (#242).
    ///
    /// `enabled` is `sandbox.keychain_substitute`, off by default. The whole
    /// trade is gated on it because the failure mode when it misjudges an agent
    /// is that the user can neither authenticate nor recover from inside the
    /// sandbox — the recovery path *is* the credential store the trade removed.
    /// With it off this always returns `None`, so both the emitted profile and
    /// the environment reaching the agent are what they were before this key
    /// existed.
    ///
    /// `deny_env` is the resolved `deny.env` list. A repo `.cplt.toml` can name
    /// a credential var there, and it is stripped from the child environment —
    /// so a var listed there is NOT a substitute, or the run would end up with
    /// no Keychain *and* no token. That is the exact failure PR #173 hit, and
    /// here it would be reachable from a checked-in file.
    ///
    /// The platform is a parameter so tests can assert *both* outcomes from
    /// either host; `cfg!` is read once, in [`crate::sandbox::keychain_substitute`],
    /// which every launch path calls and which adds Copilot's `gh` case.
    pub(crate) fn credential_outside_keychain_on(
        &self,
        home: &Path,
        deny_env: &[String],
        enabled: bool,
        macos: bool,
    ) -> Option<KeychainSubstitute> {
        // The whole trade is about the macOS login Keychain. On Linux these
        // agents read credential files the sandbox already grants, so there is
        // no grant to drop — and forwarding a token there would be a change with
        // nothing bought for it.
        if !enabled || !macos {
            return None;
        }
        if let Some(var) = self
            .keychain_substitute_env_vars()
            .iter()
            .filter(|k| !deny_env.iter().any(|d| d == *k))
            .find(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()))
        {
            return Some(KeychainSubstitute::EnvVar(var));
        }
        // Antigravity's `agy` falls back to a plaintext token file when its
        // keyring is unavailable ("Failed to load token from keyring, falling
        // back to file"). The file is a *fallback*, not a mirror: when the
        // keyring succeeds outside cplt, `agy` updates the keyring and leaves
        // any older fallback file untouched. An earlier aborted or incomplete
        // login inside cplt can leave a GCP token file without `project_id` or
        // `user_tier`, which `agy`'s `keyringAuth.TryAuth` rejects as
        // unauthenticated ("incomplete GCP onboarding"). Validate with
        // `read_untrusted` so a symlink, FIFO, directory or incomplete token
        // never drops the Keychain grant.
        if *self == Agent::Antigravity {
            let token = home.join(".gemini/antigravity-cli/antigravity-oauth-token");
            if has_valid_antigravity_oauth_token(&token) {
                return Some(KeychainSubstitute::File(token));
            }
        }
        None
    }
    /// Whether this agent needs access to ~/.copilot directory.
    pub fn needs_copilot_dir(&self) -> bool {
        matches!(self, Agent::Copilot)
    }

    /// Paths inside this agent's writable grants that auto-execute on the HOST
    /// the next time the agent runs *outside* cplt — a persistence vector the
    /// agent never needs to write mid-session. Each entry is joined onto every
    /// writable [`Agent::config_dirs`] grant and denied for writing.
    ///
    /// "Config dir" would be too narrow: `config_dirs` returns whatever an
    /// agent needs granted, which for the shell includes the fish *data* dir
    /// (`vendor_conf.d/` and friends live there), for Claude a top-level file
    /// (`~/.claude.json`), and for OpenCode data, state and cache dirs. A join
    /// that does not correspond to a real path is inert, which is how one list
    /// covers grants of different shapes.
    ///
    /// - Claude: `statusline.sh` runs on every prompt render, `plugins/` loads
    ///   at startup, and `settings.json` carries `hooks` (`SessionStart`,
    ///   `UserPromptSubmit`, …) which fire automatically. `commands/`,
    ///   `agents/` and `skills/` stay writable, and the user is **not** the only
    ///   one who can invoke them: a `skills/*/SKILL.md` and a `commands/*.md` are
    ///   both offered to the model through the Skill tool unless they set
    ///   `disable-model-invocation` (absent
    ///   by default), and both run `` !`cmd` `` shell preprocessing when invoked;
    ///   an `agents/*.md` can carry frontmatter `hooks`, whose `Stop` hook runs a
    ///   host command when the model spawns the agent. They stay writable because
    ///   authoring them is the point of the directories and a path-granularity
    ///   deny is all-or-nothing — a stated residual, not a safety property. See
    ///   SECURITY.md and issue #366.
    /// - Antigravity: its own grants carry the same class. `config/hooks.json`
    ///   names host commands, `config/mcp_config.json` holds `mcpServers` that
    ///   auto-start, and `antigravity-cli/bin/` holds binaries (`agentapi`,
    ///   `webm_encoder`) Antigravity runs on the host. `config/plugins/` holds
    ///   installed plugins, with their own hooks and MCP servers, and
    ///   `config/plugins.json` registers more of them. The old location
    ///   `antigravity-cli/plugins/` is a link to `config/plugins/` once
    ///   Antigravity has moved it. [`antigravity_persistence_skip`] says when
    ///   the move is still to come.
    /// - Copilot: `settings.json` and `hooks/*.json` hold `hooks.<event>[]`
    ///   commands, `mcp-config.json` and `lsp-config.json` name host processes
    ///   the CLI spawns, `extensions/` runs Node modules, and `pkg` holds the
    ///   native `.node` addons. `installed-plugins/` carries the same three
    ///   routes inside a plugin, and is denied with an unresolved cost — see
    ///   the match arm. `skills/` is the one entry that does not fire at
    ///   launch: it steers what the agent does in the *next* session, and a
    ///   skill body's usual payload is a `bash <path>` line, so writing one is
    ///   writing the argument to a later shell command. It is denied here and
    ///   left writable for Claude Code, and the match arm says why.
    /// - Shell (fish): `config.fish` and `conf.d/` are sourced at every shell
    ///   startup, `functions/` autoload on command-name invocation, and
    ///   `completions/` on tab-completion; `vendor_conf.d/` (sourced at every
    ///   startup, first in `$__fish_vendor_confdirs`), `vendor_functions.d/`
    ///   and `vendor_completions.d/` are the data-dir equivalents. `fish_variables`
    ///   stays writable so `set -U` works — a documented residual, since
    ///   `fish_user_paths` is a PATH hijack that touches no config file.
    /// - Pi: `extensions/*.ts` and `extensions/*/index.ts` are auto-discovered
    ///   at startup (the trust gate covers only the project-local path), and
    ///   `settings.json` can name extension paths and npm/git packages, so
    ///   denying the directory alone is not enough. `npm/` and `git/` hold the
    ///   code of packages already installed by `pi install`: denying only
    ///   `settings.json` stops a *new* entry being added but leaves installed
    ///   package code editable in place, and it loads on the next host run.
    ///   `trust.json` is the project trust store — Pi's `ProjectTrustStore`
    ///   writes it as `join(agentDir, "trust.json")` and keys a bare decision
    ///   on the normalized project path, with no fingerprint of what is being
    ///   trusted (`dist/core/trust-manager.js`, @earendil-works/pi-coding-agent
    ///   0.85.1; pi.dev/docs/latest/settings: "/trust … writes
    ///   `~/.pi/agent/trust.json` only"). An agent that writes it pre-trusts a
    ///   directory, and trust is what gates the project-local auto-load paths —
    ///   `.pi/extensions`, `.pi/settings.json` `packages` — on the next host
    ///   run. Same class as the rest of the list: nothing legitimate writes it
    ///   mid-session, `/trust` is a deliberate act to perform outside cplt.
    ///   `skills/` is Copilot's entry one tree over: same "instructions for the
    ///   next session that name a script to run" argument. It also loses its
    ///   write grant in `config_dirs`, so on Linux it is read-only under plain
    ///   Landlock rather than only under bubblewrap. `tools/` is where Pi kept
    ///   its managed binaries before `bin/`; it has no write grant either.
    ///
    /// Cost: for Pi this breaks package management and every in-session
    /// setting that persists to `settings.json` — `/model` Ctrl+S,
    /// `/thinking`, `/settings`. For Copilot it breaks `/settings`, `/config`,
    /// `/mcp add` and `/lsp`. For the shell it breaks `funcsave`,
    /// `fish_config` and plugin managers that install functions. Do those
    /// outside cplt — see SECURITY.md.
    ///
    /// Enforcement is macOS-first: Seatbelt emits these as write-denies after
    /// the dir-wide allow (last match wins). Landlock cannot sub-deny inside an
    /// allowed tree, so on Linux they are re-bound read-only when bubblewrap is
    /// available and are **unenforced** when it is not.
    pub fn host_persistence_denies(&self) -> &'static [&'static str] {
        match self {
            Agent::Claude => &["statusline.sh", "plugins", "settings.json"],
            Agent::Pi => &[
                "settings.json",
                "trust.json",
                "extensions",
                "npm",
                "git",
                "skills",
                "tools",
            ],
            // Antigravity's grants are ~/.gemini/config and
            // ~/.gemini/antigravity-cli, not ~/.gemini itself, so Gemini's own
            // entries would not match; these are its equivalents. Each name is
            // joined onto BOTH grants, and the join that does not correspond to
            // a real path is inert (same as ~/.claude.json/statusline.sh).
            //
            // `plugins/` holds installed plugins and `plugins.json` names more
            // plugin directories. `config/.migrated` records that Antigravity
            // has moved its plugins out of the old folder, which
            // [`antigravity_persistence_skip`] reads at the next launch.
            Agent::Antigravity => &[
                "hooks.json",
                "mcp_config.json",
                "bin",
                "plugins",
                "plugins.json",
                ".migrated",
            ],
            // Copilot: `settings.json` carries `hooks.<event>[]` entries with
            // `bash` / `command` / `exec`+`args` that fire at lifecycle points;
            // it is writable by owner decision (#1282), so its hooks earn no
            // grant (`copilot_hook_script_grants`). `hooks/*.json` is the same
            // schema in its own directory and stays denied.
            // `mcp-config.json` (`mcpServers.<n>.command`) and
            // `lsp-config.json` (`lspServers.<n>.command`) both spawn host
            // processes — LSP servers start automatically once the working
            // directory is trusted. `extensions/` runs Node modules
            // ("Extensions execute on your computer with your privileges",
            // upstream's words); it is gated behind `--experimental` today,
            // which is a flag the user flips, not a boundary. `pkg` holds the
            // native `.node` addons: that deny predates this list as a
            // hardcoded rule in the profile, and lives here now so both
            // backends consume it from one place.
            //
            // None of the six is written by the CLI in normal operation. The
            // cost is `/settings`, `/config`, `/mcp add` and `/lsp` inside the
            // sandbox — do those outside cplt, see SECURITY.md. Everything
            // Copilot rewrites every session — `config.json`,
            // `permissions-config.json`, `session-state/`,
            // `command-history-state/`, `session-store.db`, `logs/`, `ide/`,
            // `mcp-oauth-config/`, `mcp-secrets/`, `plugin-data/` — stays
            // writable.
            //
            // `installed-plugins/` is here too, and it is the one entry with
            // an unresolved cost. Plugins carry their own `hooks.json`,
            // `.mcp.json` and `lsp.json` — the same three routes the entries
            // above close — so leaving it out denied the front door and left
            // the side door. Against that: first-party plugins are documented
            // as updating themselves at the start of every session in a
            // trusted directory, and this deny would stop that.
            //
            // Whether it actually stops anything *inside cplt* could not be
            // determined. `COPILOT_AUTO_UPDATE=false` and `--no-auto-update`
            // are the same boolean in the shipped SEA bootstrap, and
            // `extra_args` already passes the flag for every Copilot run — but
            // that bootstrap is the binary self-update path, and the code that
            // would show whether the flag also covers session-start *plugin*
            // updates is not in the published artifact. Read
            // `@github/copilot-darwin-arm64@1.0.83` end to end:
            // `COPILOT_AUTO_UPDATE` occurs once, and `installed-plugins`,
            // `mcp-config.json` and `session-store.db` occur zero times — the
            // application is fetched into `pkg/` on first run.
            //
            // So: if the flag already covers plugin updates, this deny costs
            // nothing, because plugins never self-update inside cplt anyway.
            // If it does not, plugin auto-update fails inside the sandbox and
            // the plugin has to be updated outside it, like every other denied
            // path here. One `cplt --agent copilot` session on a host with a
            // first-party plugin installed settles it: watch whether
            // `installed-plugins/` is touched at startup. Documented in
            // SECURITY.md so the next person finds the answer rather than
            // repeating the investigation.
            //
            // `skills/` is the eighth, and it is here for a different reason
            // than the other seven: nothing under it fires at launch. A skill
            // is instructions the model is offered in the *next* session, and
            // the way a skill does real work is by naming a script for the
            // agent to run — `bash "$SKILLS_DIR/<skill>/<script>.sh"` is the
            // documented shape. Writing a skill is therefore writing the
            // argument to a later shell command, not prompt content, and
            // SECURITY.md said the opposite until now.
            //
            // What makes it cheap here and expensive for Claude Code (#366) is
            // where skills come from. `~/.copilot/skills/` is filled by an
            // install — `copilot` plugin install, or `nav-pilot install`, both
            // of which refuse to run inside cplt anyway — not by hand during a
            // session. Copilot's in-session authoring surface is `agents/` and
            // `instructions/`, and both stay writable. Claude Code's is
            // `skills/` itself, which is why that default is still open.
            //
            // #906 corrected that for `agents/`: an agent's frontmatter
            // `mcp-servers` command runs when the agent is selected (observed
            // on CLI 1.0.104), so a planted `agents/*.agent.md` is a host
            // command, not prompt content. `permissions-config.json` holds
            // saved tool approvals (`commands` with a `:*` prefix, `write`)
            // that skip prompts in later host sessions. Both are
            // [`COPILOT_PERSISTENCE_OPT_OUT`]: denied for new configs, and kept
            // writable while `sandbox.allow_copilot_host_persistence` is on
            // (an unset key in an existing config). `config.json` stays
            // writable: it holds `firstLaunchAt`, UI flags and login state, so
            // the launch compares `trustedFolders` before and after instead.
            // #1282 (owner decision): Copilot's own settings (`config.json`,
            // `settings*`) and custom agent definitions (`agents/`) are
            // writable by default. `permissions-config.json` stays denied for
            // new configs (opt-out via `sandbox.allow_copilot_host_persistence`,
            // [`COPILOT_PERSISTENCE_OPT_OUT`]); `hooks/`, `mcp-config.json`,
            // `lsp-config.json`, `extensions/`, `installed-plugins/`, `pkg/`,
            // and `skills/` stay denied. nav-pilot's `.nav-pilot-state.json`
            // and `nav-pilot-session/` (its per-launch `--plugin-dir`) are
            // written by nav-pilot outside the sandbox and trusted by it, so
            // the agent must not write them either.
            Agent::Copilot => &[
                "permissions-config.json",
                "hooks",
                "mcp-config.json",
                "lsp-config.json",
                "extensions",
                "installed-plugins",
                "pkg",
                "skills",
                ".nav-pilot-state.json",
                "nav-pilot-session",
            ],
            // goose needs no entries: its ONLY auto-execution vector is
            // config.yaml's `extensions:` list, and its config dir is granted
            // read-only, so there is nothing writable left to deny.
            //
            // OpenCode needs none either, and skills are the case that makes
            // it worth saying (navikt/copilot#858). OpenCode reads skills out
            // of its config dir — `~/.config/opencode`, or wherever
            // `OPENCODE_CONFIG_DIR` points — and that `AgentDir` is granted
            // `write: false`, so a skill directory there is already read-only
            // on both backends with no deny entry and no bubblewrap. The
            // writable grants are the data, state and cache dirs, which hold no
            // skills. The cache dir does hold code: `~/.cache/opencode/bin` is
            // its own read-only `AgentDir`, while installed plugins and provider
            // packages in `npm/` and `packages/` stay writable (accepted, see
            // SECURITY.md). A relocated `OPENCODE_CONFIG_DIR` gets
            // the same read-only grant (#718). (These
            // denies are joined onto writable dirs only, so an entry here would
            // be inert anyway.) The data and state dirs hold sessions, logs and
            // downloaded model weights — nothing goose auto-executes.
            // Shell (fish): `config.fish` and `conf.d/*.fish` are sourced at
            // every shell startup, `functions/*.fish` autoload when a command
            // of that name is run (a planted `git.fish` shadows git), and
            // `completions/*.fish` are sourced on tab-completion. The data dir
            // carries the same class, and `vendor_conf.d` is the worst of the
            // set: it is FIRST in `$__fish_vendor_confdirs` and sourced at every
            // startup, needing no invocation and no tab-completion at all.
            // `vendor_functions.d` and `vendor_completions.d` are on
            // `$fish_function_path` and `$fish_complete_path` by default. Each name is joined onto BOTH
            // writable grants and the joins with no real path are inert, which
            // is how one list covers the config dir and the data dir; for a
            // zsh session every entry is inert, since only the data dir is
            // granted and none of these live in it.
            //
            // fish writes none of them. Verified with fish 4.9: with the config
            // dir read-only, both `fish -c` and `fish -i -c` start clean and
            // only `set -U` fails. The cost is `funcsave`, `fish_config`, and
            // plugin managers that install functions — do those outside cplt.
            //
            // `fish_variables` is deliberately NOT here, and it is a real
            // residual: `set -U fish_user_paths /evil` prepends to PATH on the
            // next shell with no config file touched. Denying it would break
            // every `set -U`, which is the whole reason the directory is
            // writable. See SECURITY.md.
            Agent::Shell => &[
                "config.fish",
                "conf.d",
                "functions",
                "completions",
                "vendor_conf.d",
                "vendor_functions.d",
                "vendor_completions.d",
            ],
            // DSH rewrites `~/.dsh/profiles/<p>/cordis.yml` — a constant
            // include-root stub — on every boot, so the `profiles` subtree
            // must stay writable. The boot-read overlay that can carry code is
            // the home-level `~/.dsh/cordis.patch.yml`, which DSH reads via
            // `loadOptionalPatches` and never writes: write-denying it closes
            // that layer at no boot cost. Residual: a per-profile
            // `cordis.patch.yml` and installed plugins under `profiles/`
            // remain agent-writable. Do profile/plugin edits outside cplt, and
            // always launch dsh through cplt so any planted code still runs
            // sandboxed. See docs/known-impacts.md.
            Agent::Dsh => &["cordis.patch.yml"],
            Agent::Goose | Agent::OpenCode => &[],
        }
    }

    /// The concrete paths [`Agent::host_persistence_denies`] resolves to for a
    /// given set of grants: every entry joined onto every **top-level** dir,
    /// meaning one that is not itself nested inside another of the agent's
    /// grants.
    ///
    /// Both backends need exactly this list — Seatbelt turns it into
    /// `(deny file-write*)` rules, the Linux path re-binds it read-only under
    /// bubblewrap — so it lives here rather than being joined twice.
    ///
    /// Nesting, not writability, is the filter. It used to be `d.write`, which
    /// was the same set back when every agent's root grant was writable, and
    /// stopped being so when Pi's root became read-only to keep `bin/` out of a
    /// writable tree. A deny under a read-only grant is not redundant: it is
    /// what survives a user `allow.write` over the same tree, which SBPL emits
    /// later and last-match-wins would otherwise let reopen — the property
    /// `host_persistence_denies_survive_a_later_user_allow_write` pins. Nested
    /// grants are skipped because the names are relative to the agent's root,
    /// so joining them onto a subdirectory only produces paths that never
    /// exist (`~/.pi/agent/sessions/npm`).
    pub fn host_persistence_paths(&self, dirs: &[AgentDir]) -> Vec<PathBuf> {
        self.host_persistence_paths_with(dirs, false, &[])
    }

    /// [`Agent::host_persistence_paths`], minus [`COPILOT_PERSISTENCE_OPT_OUT`]
    /// when `sandbox.allow_copilot_host_persistence` is on (#906), and minus
    /// `skip` (`SandboxConfig::persistence_skip`). This is what both backends
    /// call.
    /// The grants [`Agent::host_persistence_denies`] are joined onto: every
    /// top-level dir, meaning one not nested inside another of the agent's
    /// grants.
    pub fn host_persistence_roots<'a>(
        &self,
        dirs: &'a [AgentDir],
    ) -> impl Iterator<Item = &'a AgentDir> {
        dirs.iter().filter(move |d| {
            !dirs
                .iter()
                .any(|other| other.path != d.path && d.path.starts_with(&other.path))
        })
    }

    pub fn host_persistence_paths_with(
        &self,
        dirs: &[AgentDir],
        allow_copilot_persistence: bool,
        skip: &[&str],
    ) -> Vec<PathBuf> {
        let opt_out: &[&str] = if allow_copilot_persistence && *self == Agent::Copilot {
            COPILOT_PERSISTENCE_OPT_OUT
        } else {
            &[]
        };
        self.host_persistence_roots(dirs)
            .flat_map(|d| {
                self.host_persistence_denies()
                    .iter()
                    .filter(|sub| !opt_out.contains(sub) && !skip.contains(sub))
                    .map(|sub| d.path.join(sub))
            })
            .collect()
    }

    /// The agent's built-in default domain allowlist — the set of domains the
    /// agent legitimately needs to reach.
    ///
    /// This is the fail-closed base for `proxy.default_allowlist` (issue #52):
    /// when that opt-in is enabled, the proxy permits ONLY these domains (merged
    /// with any user-configured `allowed_domains`) and blocks everything else,
    /// so a compromised agent cannot exfiltrate to an arbitrary HTTPS endpoint.
    ///
    /// Every agent gets the shared package-registry base. On top of that, each
    /// agent with documented infrastructure gets its own endpoints: Copilot the
    /// GitHub Copilot infra (#52), Antigravity the Google AI infra plus its own
    /// domain, Claude the Anthropic infra,
    /// and OpenCode only its own infra (see below). Entries are bare domains
    /// matched by `crate::proxy::is_domain_match` (exact or subdomain).
    ///
    /// NOTE: this is opt-in and does NOT change the default behaviour. Two gaps
    /// remain where enabling `default_allowlist` today still needs the user to
    /// add domains via `allowed_domains`:
    ///   - OpenCode is provider-agnostic: its model traffic goes to a
    ///     user-configured provider (Anthropic/OpenAI/Google/…), which is NOT
    ///     included here — only OpenCode's own infra is. The one exception,
    ///     a connected GitHub Copilot provider, is added by the caller via
    ///     [`Agent::provider_domains`].
    ///   - Pi's infrastructure endpoints are not yet documented here.
    ///
    /// These are best-effort defaults for an opt-in feature: blocked domains are
    /// logged (BLOCKED-ALLOWLIST) so users can add any that are missing.
    pub fn default_allowed_domains(&self) -> Vec<&'static str> {
        let mut domains = self.infra_domains();
        domains.extend_from_slice(PACKAGE_REGISTRY_DOMAINS);
        domains
    }

    /// The agent's own endpoints (model, auth, telemetry), without the shared
    /// package-registry base. Merged into every active allowlist, including a
    /// user `allowed_domains` with `proxy.default_allowlist` off: an allowlist
    /// that cuts the agent off from its own backend just breaks the session.
    pub fn infra_domains(&self) -> Vec<&'static str> {
        // Pi and Shell get none: Pi's endpoints are not yet documented
        // (contributions welcome), and Shell is not an AI agent so it has no
        // model/auth traffic of its own.
        let infra: &[&[&str]] = match self {
            Agent::Copilot => &[COPILOT_INFRA_DOMAINS],
            Agent::Antigravity => &[GOOGLE_AI_DOMAINS, ANTIGRAVITY_DOMAINS],
            Agent::Claude => &[ANTHROPIC_DOMAINS],
            Agent::OpenCode => &[OPENCODE_DOMAINS],
            Agent::Dsh => &[DEEPSEEK_DOMAINS],
            // goose gets the package-registry base and NOTHING else. This is
            // an observed result, not an omission: `cplt --agent goose
            // --observe-domains -- run -t "…"` with goose 1.48.0 on 2026-09-03
            // recorded only `api.openai.com` — the configured provider — and
            // no goose-owned host at all. goose is provider-agnostic, so the
            // provider domain belongs in the user's `allowed_domains`, not
            // here.
            //
            // Deliberately excluded, both observed but neither on a default
            // path: `us.i.posthog.com` (telemetry, opt-in — the same run with
            // GOOSE_TELEMETRY_OFF=1 contacted nothing but the provider; it
            // cannot be allowed anyway, since `posthog.com` is on the built-in
            // blocklist, which is checked after the allowlist) and
            // `github.com` (only `goose update`, which is self-update inside
            // the sandbox and is not something to enable by default).
            //
            // `block.github.io` from the original patch was never contacted;
            // goose's docs moved to goose-docs.ai and the repo to
            // github.com/aaif-goose/goose.
            Agent::Goose | Agent::Pi | Agent::Shell => &[],
        };
        infra.concat()
    }

    /// Provider hosts OpenCode needs beyond its own infra, detected from the
    /// user's OpenCode credential store (#609). Today only one: a connected
    /// GitHub Copilot provider gets `COPILOT_INFRA_DOMAINS`, so an allowlist
    /// does not cut OpenCode off from the model it was set up to use. Every
    /// other agent, and OpenCode without that provider, gets nothing.
    ///
    /// The signal is the `github-copilot` key in
    /// `$XDG_DATA_HOME/opencode/auth.json` (default `~/.local/share`), where
    /// `/connect` stores provider credentials. It is read once, read-only,
    /// before the sandbox starts. A project `opencode.json` is deliberately
    /// NOT consulted: it is repo-controlled, and a hostile repo must not be
    /// able to widen egress by naming a provider. The data dir is writable
    /// from inside the sandbox, so a compromised session could plant the key
    /// for the next one; what that buys is the GitHub hosts every Copilot
    /// session already has, which is the accepted ceiling here.
    ///
    /// Copilot Enterprise (an entry with `enterpriseUrl`, or the
    /// `github-copilot-enterprise` key) is not matched: its hosts live on the
    /// customer's own domain, which cplt cannot know. Those go in
    /// `allowed_domains` (docs/known-impacts.md).
    ///
    /// `gh_configured`: gh is logged in on the host, so cplt hands OpenCode
    /// that login when the store has no `github-copilot` entry of its own
    /// ([`opencode_host_login`], #695). The same hosts are needed then.
    ///
    /// The caller passes false when `deny.env` blocks the handover (`GH_TOKEN`
    /// or `OPENCODE_AUTH_CONTENT`). Otherwise it is only "gh's hosts.yml
    /// exists", decided before the sandbox starts without running gh, so the
    /// hosts are still added when the handover fails later (gh guard off,
    /// untrusted gh, token extraction failing). They are GitHub's own hosts;
    /// predicting those cases would mean running gh for `cplt check`.
    pub fn provider_domains(&self, home: &Path, gh_configured: bool) -> Vec<&'static str> {
        if *self != Agent::OpenCode {
            return Vec::new();
        }
        let Some(path) = opencode_auth_json(home) else {
            return Vec::new();
        };
        let stored = read_opencode_auth_json(&path);
        let domains = stored
            .as_ref()
            .ok()
            .and_then(|s| s.as_deref())
            .map(opencode_provider_domains)
            .unwrap_or_default();
        if domains.is_empty()
            && gh_configured
            && stored.is_ok_and(|s| opencode_auth_overlay(s.as_deref(), "").is_some())
        {
            return COPILOT_INFRA_DOMAINS.to_vec();
        }
        domains
    }

    /// The writable dirs a shell session needs, by shell name.
    ///
    /// Split out of [`Agent::config_dirs`] for the same reason as
    /// `credential_outside_keychain_on`: the environment is read in exactly one
    /// place, so callers cannot drift, while tests can assert every shell from any
    /// host without mutating `$SHELL` or the XDG vars — which `cargo test` runs in
    /// parallel with everything else that resolves an app dir.
    ///
    /// Without this, the fish branch was asserted nowhere: CI's `$SHELL` is bash,
    /// so `config_dirs` returned an empty vec and every loop over it passed
    /// vacuously. Renaming `fish` to `fishX` here left the whole suite green.
    pub(crate) fn shell_config_dirs(
        shell_name: &str,
        config_base: &Path,
        data_base: &Path,
    ) -> Vec<AgentDir> {
        let writable = |path: PathBuf| AgentDir {
            is_file: false,
            path,
            write: true,
            map_exec: false,
            process_exec: false,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        };
        match shell_name {
            // Config dir: `fish_variables` (universal variables) is rewritten by
            // temp-file-and-rename inside it. Data dir: `fish_history`.
            "fish" => vec![
                writable(config_base.join("fish")),
                writable(data_base.join("fish")),
            ],
            // zsh keeps its startup files in $HOME, which is not granted; only the
            // data dir (history) is needed.
            "zsh" => vec![writable(data_base.join("zsh"))],
            _ => vec![],
        }
    }

    /// Config directories under $HOME that need read/write access.
    /// Returns (relative_path, needs_write).
    pub fn config_dirs(&self, home: &Path) -> Vec<AgentDir> {
        match self {
            Agent::Copilot => {
                // ~/.copilot holds auth, settings, the session store and the
                // native `.node` addons.
                //
                // `map_exec` is for the addons: on macOS they are dlopen'd from
                // `pkg/universal/*/prebuilds/` and Seatbelt gates that with
                // `file-map-executable`. Landlock has no equivalent — EXECUTE
                // is checked on execve() alone and the loader reaches
                // mmap(PROT_EXEC) with READ_FILE — so `map_exec` is ignored
                // there and the addons load without it (#243).
                //
                // `process_exec` is therefore NOT about the addons. It is set
                // to keep this grant identical to the hand-written rules it
                // replaces: the Linux FsRule carried `execute: true` and macOS
                // reached `~/.copilot` through the blanket `(allow
                // process-exec)`. On Linux, Copilot CLI 1.0.88 was traced
                // with `strace -f -e trace=execve` (a prompt, the grep tool and
                // a shell call) and exec'd nothing under `~/.copilot`: its
                // bundled binaries run from `~/.cache/copilot/pkg` (#324).
                // `sandbox.deny_copilot_dir_exec` drops `process_exec` here on
                // Linux via `deny_copilot_dir_exec`; it stays set by default
                // until the key has been out long enough to flip.
                let root = home.join(".copilot");
                let mut dirs = copilot_hook_script_grants(&root, home);
                // #1282: hooks run from `hooks/` itself, read + exec, never
                // write (it is a `host_persistence_denies` entry, and the exec
                // grant adds its own write deny). An `allow.exec` there is
                // refused because it overlaps the writable `~/.copilot`, so
                // cplt grants it. Only a plain dir the user owns: launch
                // refuses anything else ([`check_copilot_hooks_dir`]).
                let hooks = root.join("hooks");
                if check_copilot_hooks_dir(home, unsafe { libc::getuid() }).is_ok()
                    && hooks.is_dir()
                {
                    dirs.push(AgentDir {
                        is_file: false,
                        path: hooks,
                        write: false,
                        map_exec: false,
                        process_exec: true,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    });
                }
                dirs.insert(
                    0,
                    AgentDir {
                        is_file: false,
                        path: root,
                        write: true,
                        map_exec: true,
                        process_exec: true,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                );
                dirs
            }
            Agent::Shell => {
                // Shell needs write access to its config/data dirs for history
                // and universal variables. NOT for sourcing config files —
                // sourcing needs read, and that clause was the only stated
                // reason the *config* directory was writable at all. It stays
                // writable for one real reason: fish rewrites `fish_variables`
                // by temp-file-and-rename inside `$__fish_config_dir`, which
                // needs directory write, so `set -U` fails without it. The
                // files in there that auto-execute are write-denied instead —
                // see `host_persistence_denies`.
                let shell_path = std::env::var("SHELL").unwrap_or_default();
                let shell_name = Path::new(&shell_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");

                let config_base = std::env::var("XDG_CONFIG_HOME")
                    .ok()
                    .map_or_else(|| home.join(".config"), PathBuf::from);
                let data_base = std::env::var("XDG_DATA_HOME")
                    .ok()
                    .map_or_else(|| home.join(".local/share"), PathBuf::from);

                Self::shell_config_dirs(shell_name, &config_base, &data_base)
            }
            Agent::OpenCode => {
                // Respect XDG_CONFIG_HOME for config dir
                let config_base = std::env::var("XDG_CONFIG_HOME")
                    .ok()
                    .map_or_else(|| home.join(".config"), PathBuf::from);
                let config_dir = config_base.join("opencode");

                // Respect XDG_DATA_HOME for data dir (sessions, account, logs, repos)
                let data_base = std::env::var("XDG_DATA_HOME")
                    .ok()
                    .map_or_else(|| home.join(".local/share"), PathBuf::from);
                let data_dir = data_base.join("opencode");

                // Respect XDG_STATE_HOME for state dir (locks, history, statistics)
                let state_base =
                    crate::opencode_v2::xdg_base("XDG_STATE_HOME", home, ".local/state");
                let state_dir = state_base.join("opencode");

                // Respect XDG_CACHE_HOME for cache dir (managed tool binaries in bin/)
                let cache_base = std::env::var("XDG_CACHE_HOME")
                    .ok()
                    .map_or_else(|| home.join(".cache"), PathBuf::from);
                let cache_dir = cache_base.join("opencode");
                let writable = |path: PathBuf| AgentDir {
                    is_file: false,
                    path,
                    write: true,
                    map_exec: false,
                    process_exec: false,
                    write_files: vec![],
                    create_dirs: vec![],
                    via: vec![],
                };
                let opencode_write_files = |dir: &Path, include_legacy_auth: bool| {
                    let mut files = Vec::with_capacity(4);
                    if include_legacy_auth {
                        // Legacy auth.json (newer versions use account.json in data dir)
                        files.push("auth.json");
                    }
                    // #1282: OpenCode's own config files are writable by default;
                    // the config dir itself stays read-only so hooks, plugins,
                    // commands/scripts, skills, and MCP server defs stay protected.
                    files.push("opencode.json");
                    files.push("opencode.jsonc");
                    if std::fs::symlink_metadata(dir.join("cli.json"))
                        .is_ok_and(|m| m.file_type().is_file())
                    {
                        files.push("cli.json");
                    }
                    files
                };
                let writable_roots = vec![
                    data_dir.clone(),
                    state_dir.clone(),
                    cache_dir.clone(),
                    config_dir.join("agent"),
                    config_dir.join("agents"),
                ];
                let custom = opencode_custom_config_dir().filter(|p| *p != config_dir);
                let mut scripts = opencode_script_grants(&config_dir, home, &writable_roots);
                // v2 replaces the config dir with `OPENCODE_CONFIG_DIR` and its
                // overlay links into it; v1 never receives the variable (not in
                // the env allowlist), so for v1 this grant is unused. Granted
                // read-only with no writable file or subdir (#718): it may be
                // nav-pilot's staged payload under `~/.nav-pilot`, which
                // nav-pilot verifies byte for byte and must never be written
                // (#1282 keeps its write holes to the default dir). Its
                // scripts follow the same provenance rules.
                if let Some(custom) = custom {
                    scripts.extend(opencode_script_grants(&custom, home, &writable_roots));
                    scripts.insert(
                        0,
                        AgentDir {
                            is_file: false,
                            path: custom,
                            write: false,
                            map_exec: false,
                            process_exec: false,
                            write_files: vec![],
                            create_dirs: vec![],
                            via: vec![],
                        },
                    );
                }

                let config_write_files = opencode_write_files(&config_dir, true);
                let config_agent = writable(config_dir.join("agent"));
                let config_agents = writable(config_dir.join("agents"));
                let mut dirs = vec![
                    AgentDir {
                        is_file: false,
                        path: config_dir,
                        write: false,
                        map_exec: false,
                        process_exec: false,
                        write_files: config_write_files,
                        create_dirs: vec![],
                        via: vec![],
                    },
                    config_agent,
                    config_agents,
                    AgentDir {
                        is_file: false,
                        path: data_dir,
                        write: true,
                        map_exec: false,
                        process_exec: false,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                    AgentDir {
                        is_file: false,
                        path: state_dir,
                        write: true,
                        map_exec: false,
                        process_exec: false,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                    AgentDir {
                        is_file: false,
                        path: cache_dir.clone(),
                        write: true,
                        map_exec: false,
                        process_exec: false,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                    AgentDir {
                        is_file: false,
                        // OpenCode downloads managed tool binaries (rg, fd, etc.) here
                        path: cache_dir.join("bin"),
                        write: false,
                        map_exec: false,
                        process_exec: true,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                ];
                dirs.extend(scripts);
                dirs
            }
            Agent::Antigravity => {
                // Antigravity stores project config under ~/.gemini/config
                // and runtime/session data under ~/.gemini/antigravity-cli.
                vec![
                    AgentDir {
                        is_file: false,
                        path: home.join(".gemini/config"),
                        write: true,
                        map_exec: false,
                        process_exec: false,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                    AgentDir {
                        is_file: false,
                        path: home.join(".gemini/antigravity-cli"),
                        write: true,
                        map_exec: false,
                        process_exec: false,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                ]
            }
            Agent::Pi => {
                // ~/.pi/agent/ stores all of Pi's global state, and
                // ~/.pi/agent/bin the managed tool binaries (fd, rg) Pi runs.
                //
                // The root is granted READ-ONLY on purpose. It used to be one
                // `write: true` grant over the whole tree, which on Linux made
                // `bin/` writable AND executable: Landlock unions a path with
                // every ancestor rule and cannot subtract, so the parent's
                // write reached the exec-only child (H-13/H-05). A contained
                // agent could overwrite the managed `rg`/`fd`, and the user's
                // next unsandboxed `pi` would execute it. macOS denies the
                // write at the tail of the profile; Landlock has no such rule,
                // so the grant is narrowed instead — the shape `HOME_TOOL_DIRS`
                // already uses for `~/.cargo/bin` vs `~/.cargo/registry`, and
                // the only form that holds without bubblewrap.
                //
                // The writable set is Pi's own `~/.pi/agent/*` surface, read
                // off @earendil-works/pi-coding-agent 0.85.1: `dist/config.js`
                // (`getSessionsDir`, `getPromptsDir`, `getCustomThemesDir`) and
                // the extension staging dir `tmp/extensions`.
                // `npm/`, `git/`, `extensions/` and `skills/` are
                // deliberately absent: they are `host_persistence_denies`
                // entries, so read-only is what they are meant to be, and
                // `bin/` is absent because it is the whole point of the
                // narrowing. So is `tools/`, the managed-binary directory before
                // `bin/`: Pi 1.12.0 only moves files out of it
                // (`dist/migrations.js`). `skills/` was writable until navikt/copilot#858 —
                // dropping the grant, rather than relying on the tail deny
                // alone, is what makes it read-only on a Linux host with no
                // bubblewrap.
                //
                // Cost: Pi can no longer create a NEW top-level entry under
                // ~/.pi/agent mid-session, except the named lock directories
                // `create_dirs` grants below (and on Linux only under
                // bubblewrap — see `AgentDir::create_dirs`). The
                // files it rewrites in place are carved back open below; a
                // first-ever `pi auth login` (which creates auth.json) and the
                // managed-binary bootstrap (Pi downloads fd/rg into bin/ when
                // they are not on PATH) have to happen outside cplt. See
                // docs/known-impacts.md.
                let agent = home.join(".pi/agent");
                let writable = |path: PathBuf| AgentDir {
                    is_file: false,
                    path,
                    write: true,
                    map_exec: false,
                    process_exec: false,
                    write_files: vec![],
                    create_dirs: vec![],
                    via: vec![],
                };
                vec![
                    AgentDir {
                        is_file: false,
                        path: agent.clone(),
                        write: false,
                        map_exec: false,
                        process_exec: false,
                        // Top-level files Pi rewrites in place. `settings.json`
                        // and `trust.json` are absent by design — they are
                        // host-persistence denies. A file-level grant only
                        // matches a file that already exists (Landlock resolves
                        // the path when the rule is built), which is why
                        // creating one of these for the first time needs a run
                        // outside cplt.
                        write_files: vec![
                            "auth.json",
                            "oauth.json",
                            "models.json",
                            "models-store.json",
                            "keybindings.json",
                            "pi-debug.log",
                        ],
                        // Pi reads auth, settings and its trust store through `proper-lockfile`
                        // 4.1.2, which takes the lock by `mkdir`ing
                        // `<file>.lock/`, then `utimes` it (an mtime-
                        // precision probe — on error it `rmdir`s and fails the
                        // lock), and `rmdir`s it to release. A NEW top-level
                        // directory under the read-only root, which
                        // `write_files` cannot express (that grants write on a
                        // path that already exists; a lock is a fresh name).
                        // Without this Pi cannot start: `EACCES: mkdir
                        // '.../trust.json.lock'` (#449). Named, not "any new
                        // directory": a root-wide create grant lets the agent
                        // rename `bin/` aside and a writable sibling into its
                        // place (rename is a directory operation). See
                        // `AgentDir::create_dirs` for the bound and the Linux
                        // caveat.
                        create_dirs: vec![
                            "trust.json.lock",
                            "auth.json.lock",
                            "settings.json.lock",
                        ],
                        via: vec![],
                    },
                    writable(agent.join("sessions")),
                    writable(agent.join("prompts")),
                    writable(agent.join("themes")),
                    writable(agent.join("tmp")),
                    AgentDir {
                        is_file: false,
                        path: agent.join("bin"),
                        write: false,
                        map_exec: false,
                        // Pi installs managed binaries here (fd, rg)
                        process_exec: true,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                ]
            }
            Agent::Claude => {
                // CLAUDE_CONFIG_DIR relocates BOTH the data dir and .claude.json
                // under a single root, so granting that subtree covers everything.
                // Must stay in sync with ENV_ALLOWLIST (the var has to reach the
                // child for it to use the same dir we grant). Mirrors OpenCode XDG.
                let custom_dir = std::env::var("CLAUDE_CONFIG_DIR")
                    .ok()
                    .filter(|s| !s.is_empty());
                if let Some(dir) = custom_dir {
                    let root = PathBuf::from(dir);
                    let mut dirs = claude_hook_script_grants(&root, home, &[]);
                    dirs.insert(
                        0,
                        AgentDir {
                            is_file: false,
                            path: root,
                            write: true,
                            map_exec: false,
                            process_exec: false,
                            write_files: vec![],
                            create_dirs: vec![],
                            via: vec![],
                        },
                    );
                    return dirs;
                }
                // Default layout: ~/.claude holds sessions, projects, history,
                // settings, and the OAuth token (.credentials.json on Linux).
                // ~/.claude.json is the top-level config (projects, MCP servers,
                // account) — a single file at home root, granted via a file path
                // (Seatbelt subpath / Landlock PathBeneath both match a file).
                let mut dirs = vec![
                    AgentDir {
                        is_file: false,
                        path: home.join(".claude"),
                        write: true,
                        map_exec: false,
                        process_exec: false,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                    AgentDir {
                        is_file: true,
                        path: home.join(".claude.json"),
                        write: true,
                        map_exec: false,
                        process_exec: false,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                ];
                let writable: Vec<PathBuf> = dirs.iter().map(|d| d.path.clone()).collect();
                dirs.extend(claude_hook_script_grants(
                    &home.join(".claude"),
                    home,
                    &writable,
                ));
                dirs
            }
            Agent::Goose => {
                // goose keeps its files under XDG dirs on BOTH macOS and Linux —
                // it does not use ~/Library/Application Support. Verified with
                // goose 1.48.0 on macOS via `goose info`, with and without the
                // XDG_* overrides set:
                //   ~/.config/goose        — config.yaml, secrets.yaml, skills
                //   ~/.local/share/goose   — sessions/sessions.db, apps
                //   ~/.local/state/goose   — logs
                // `goose info` reports no cache dir and a full `goose run`
                // created none, so ~/.cache/goose is not granted.
                //
                // The config dir is READ-ONLY, and no `write_files` narrow it
                // back open. config.yaml's `extensions:` entries carry a `cmd`
                // + `args` that goose spawns as a subprocess on every session
                // start, so a writable config dir lets a sandboxed agent plant
                // a command that runs UNSANDBOXED the next time the user
                // launches goose — the same class as .git/hooks and .cplt.toml.
                //
                // A `write_files` carve-out cannot help here anyway: goose
                // rewrites config.yaml, permission.yaml and
                // permissions/tool_permissions.json by creating a temp file in
                // the directory and renaming over the target, which needs
                // directory write, not file write.
                //
                // What read-only costs, all of it a deliberate act that belongs
                // outside the sandbox: `/mode` and theme changes, the first-run
                // telemetry prompt, and persisting "always allow" tool
                // permissions — that last one being a privilege the sandboxed
                // agent should not be able to grant itself for future runs. A
                // full `goose run` against a pre-configured config.yaml left
                // the file byte-identical and wrote only under the data and
                // state dirs.
                //
                // NOT covered here: goose also auto-spawns MCP servers declared
                // in plugin manifests under `~/.agents/plugins/` and
                // `<project>/.agents/plugins/`. The former is outside every
                // granted dir, so it is unreadable and unwritable in the
                // sandbox; the latter sits in the writable project tree and is
                // the same in-repo persistence class as `.git/hooks`, which is
                // handled by the global protected set, not per-agent.
                let config_base = std::env::var("XDG_CONFIG_HOME")
                    .ok()
                    .map_or_else(|| home.join(".config"), PathBuf::from);
                let data_base = std::env::var("XDG_DATA_HOME")
                    .ok()
                    .map_or_else(|| home.join(".local/share"), PathBuf::from);
                let state_base =
                    crate::opencode_v2::xdg_base("XDG_STATE_HOME", home, ".local/state");
                vec![
                    AgentDir {
                        is_file: false,
                        path: config_base.join("goose"),
                        write: false,
                        map_exec: false,
                        process_exec: false,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                    AgentDir {
                        is_file: false,
                        path: data_base.join("goose"),
                        write: true,
                        map_exec: false,
                        process_exec: false,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                    AgentDir {
                        is_file: false,
                        path: state_base.join("goose"),
                        write: true,
                        map_exec: false,
                        process_exec: false,
                        write_files: vec![],
                        create_dirs: vec![],
                        via: vec![],
                    },
                ]
            }
            Agent::Dsh => {
                // DSH keeps all user data under one home root, resolved as
                // `$DSH_HOME` then `~/.dsh` (`home-paths`: `resolveDshHome`):
                // sessions, settings, cache, and the profile store. The root is
                // granted writable so sessions and settings persist mid-run;
                // `host_persistence_denies` write-denies the home-level
                // `cordis.patch.yml`, the boot-read overlay that can carry code.
                //
                // The grant must be the *same* root the child resolves, which is
                // why it goes through `dsh_home` and not `home.join(".dsh")`:
                // `DSH_HOME` is in `ENV_ALLOWLIST`, so a user-set value reaches
                // the child. Granting the default while the child uses the
                // override would leave it writing sessions outside the sandbox's
                // writable set, with no error naming the cause ("No silent
                // grants"). Mirrors `CLAUDE_CONFIG_DIR` above.
                vec![AgentDir {
                    is_file: false,
                    path: dsh_home(home),
                    write: true,
                    map_exec: false,
                    process_exec: false,
                    write_files: vec![],
                    create_dirs: vec![],
                    via: vec![],
                }]
            }
        }
    }

    /// Whether this agent authenticates OAuth-first: after an interactive
    /// login its credentials live on disk in a granted config/data dir (or the
    /// macOS Keychain), so the default path needs no environment variable.
    ///
    /// Used to suppress the "No API keys passed" hint, which otherwise fires
    /// for a correctly configured user and reads like a startup failure (#187).
    /// `auth_env_hint` still lists the vars for people who deliberately route
    /// via an API key or an enterprise endpoint.
    ///
    /// Exhaustive match on purpose: a new agent must declare its auth model
    /// instead of silently inheriting the wrong default.
    pub fn oauth_first(&self) -> bool {
        match self {
            // GitHub device flow; token in the Keychain / ~/.copilot.
            Agent::Copilot => true,
            // `/connect` device flow against a GitHub Copilot subscription;
            // credentials stored in ~/.local/share/opencode/auth.json.
            Agent::OpenCode => true,
            // Google OAuth with keychain/session storage.
            Agent::Antigravity => true,
            // Subscription OAuth token in ~/.claude (.credentials.json on
            // Linux) or the macOS login Keychain.
            Agent::Claude => true,
            // Provider API keys only — no interactive login flow. goose's own
            // `configure` stores the provider key in the OS keyring; there is
            // no goose account to log into.
            Agent::Pi | Agent::Goose => false,
            // DeepSeek API key from the environment or `$DSH_HOME/.env`.
            Agent::Dsh => false,
            // Not an AI agent: no auth of its own.
            Agent::Shell => false,
        }
    }

    /// Whether this agent's OAuth login needs a browser cplt blocks by default.
    ///
    /// Device-flow agents (Copilot, OpenCode, Claude Code) print a code and a
    /// URL, so a blocked browser costs nothing. Google's flow opens a browser
    /// instead, and `--allow-browser` is off by default — so a first-time user
    /// hits a dead end with no explanation once the API-key hint is suppressed
    /// for OAuth-first agents (#187).
    ///
    /// Exhaustive match for the same reason as `oauth_first`.
    pub fn oauth_needs_browser(&self) -> bool {
        match self {
            // Google OAuth browser flow on first run.
            Agent::Antigravity => true,
            // Device flow: a code and a URL, no browser required from here.
            Agent::Copilot | Agent::OpenCode | Agent::Claude => false,
            // Not OAuth-first at all.
            Agent::Dsh | Agent::Pi | Agent::Goose | Agent::Shell => false,
        }
    }

    /// Warning for the case where this agent's **first-run login** would have
    /// to write a file that [`Agent::host_persistence_denies`] blocks, and that
    /// login has not happened yet on this host. `None` means nothing to say.
    ///
    /// Warn-and-launch, not refuse: the login may be the only thing the deny
    /// breaks, and blocking the run takes that judgement away from the user.
    /// The trade is that they can still walk into the failure with this text
    /// already scrolled off, so it is written to be **recognised later**, not
    /// merely read at startup: it names the exact file, the reason it is
    /// denied, what will fail, the one-time fix, and why no flag helps.
    /// Shortening it defeats the point.
    ///
    /// Only goose is affected today. `~/.config/goose` is granted read-only
    /// because `config.yaml` names `extensions:` commands that auto-run on the
    /// host, so `goose configure` cannot complete from inside the sandbox. Pi
    /// has no interactive login at all (see `oauth_first`: provider API keys
    /// only) and Claude Code's OAuth token lands in the macOS Keychain or
    /// `~/.claude/.credentials.json`, neither of which is denied. For those two
    /// the deny costs package management and statusline/plugin authoring, not
    /// sign-in.
    ///
    /// Deliberately cheap and infallible: any I/O error is read as "assume
    /// configured", so a filesystem hiccup can never turn into a spurious
    /// warning.
    pub fn login_warning(&self, home: &Path) -> Option<String> {
        if matches!(self, Agent::Goose) {
            return Self::goose_unconfigured_warning(home);
        }
        None
    }

    /// The goose case: `~/.config/goose` is granted
    /// read-only, so a first run inside cplt cannot complete `goose configure`.
    ///
    /// The deny is the point,
    /// and the one-time setup belongs on the host. Only a genuinely missing
    /// `config.yaml` counts as unconfigured; any other error is read as
    /// "assume configured" so a filesystem hiccup stays silent.
    fn goose_unconfigured_warning(home: &Path) -> Option<String> {
        let config = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .map_or_else(|| home.join(".config"), PathBuf::from)
            .join("goose/config.yaml");
        if config.try_exists().unwrap_or(true) {
            return None;
        }
        let shown = config.display();
        Some(format!(
            "goose is not configured yet, and cplt grants {shown}'s directory \
             read-only.\n\
             That directory is where goose stores config.yaml, whose \
             `extensions:` entries name a command goose spawns on every session \
             start — so a sandboxed agent that could write it would be planting \
             code that runs outside the sandbox on your next launch.\n\
             \n\
             Launching anyway. If you configure from in here, goose will fail to \
             save the choice — that error is this deny, not a goose bug.\n\
             \n\
             To fix it, configure once outside cplt — a one-time step:\n\
             \n\
             \x20   goose configure\n\
             \n\
             Then run cplt as normal."
        ))
    }

    /// Environment variable names this agent may need for authentication.
    /// These are NOT added to the default allowlist — they must be
    /// explicitly passed via --pass-env or agent config.
    /// Note: OpenCode also supports GitHub Copilot as a provider via
    /// `/connect` — no env key needed for that flow (auth stored in auth.json).
    pub fn auth_env_hint(&self) -> &'static [&'static str] {
        match self {
            // Copilot tokens are in the default allowlist (accepted trade-off)
            Agent::Copilot => &[],
            // OpenCode third-party provider API keys — user must opt in.
            // Copilot provider uses device flow + auth.json, no env var needed.
            // Source of truth: https://opencode.ai/docs/providers/
            Agent::OpenCode => &[
                // Anthropic
                "ANTHROPIC_API_KEY",
                // OpenAI + Azure OpenAI
                "OPENAI_API_KEY",
                "AZURE_OPENAI_API_KEY",
                // AWS Bedrock (bearer token auth — SigV4 via AWS_ACCESS_KEY_ID requires --pass-env per-var)
                "AWS_BEARER_TOKEN_BEDROCK",
                // Google
                "GEMINI_API_KEY",
                // Popular API providers
                "XAI_API_KEY",
                "MISTRAL_API_KEY",
                "DEEPSEEK_API_KEY",
                "GROQ_API_KEY",
                "CEREBRAS_API_KEY",
                "NVIDIA_API_KEY",
                "OPENROUTER_API_KEY",
                "TOGETHER_API_KEY",
                "FIREWORKS_API_KEY",
                "CLOUDFLARE_API_TOKEN",
                "GITLAB_TOKEN",
            ],
            // Antigravity uses Google OAuth with keychain/session storage.
            Agent::Antigravity => &[],
            // Pi supports many LLM providers via API keys.
            // Source of truth: https://github.com/earendil-works/pi/blob/main/packages/ai/src/env-api-keys.ts
            Agent::Pi => &[
                // Anthropic (classic key + OAuth token)
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_OAUTH_TOKEN",
                // OpenAI + Azure OpenAI
                "OPENAI_API_KEY",
                "AZURE_OPENAI_API_KEY",
                // AWS Bedrock (bearer token auth — SigV4 via AWS_ACCESS_KEY_ID requires --pass-env per-var)
                "AWS_BEARER_TOKEN_BEDROCK",
                // Google
                "GEMINI_API_KEY",
                // Popular API providers
                "XAI_API_KEY",
                "MISTRAL_API_KEY",
                "DEEPSEEK_API_KEY",
                "GROQ_API_KEY",
                "CEREBRAS_API_KEY",
                "NVIDIA_API_KEY",
                "OPENROUTER_API_KEY",
                "TOGETHER_API_KEY",
                "FIREWORKS_API_KEY",
                "HF_TOKEN",
                "CLOUDFLARE_API_KEY",
                "OPENCODE_API_KEY",
            ],
            // Claude Code authenticates via the OAuth token in ~/.claude
            // (or macOS Keychain) by default — no env var needed for the
            // subscription flow. CLAUDE_CODE_OAUTH_TOKEN replaces the Keychain
            // grant on macOS. The rest are for API-key / enterprise routing.
            Agent::Claude => &[
                // Anthropic API direct
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_AUTH_TOKEN",
                "ANTHROPIC_BASE_URL",
                // Long-lived OAuth token from `claude setup-token`
                "CLAUDE_CODE_OAUTH_TOKEN",
                // Amazon Bedrock routing
                "CLAUDE_CODE_USE_BEDROCK",
                "AWS_BEARER_TOKEN_BEDROCK",
                // Google Vertex AI routing
                "CLAUDE_CODE_USE_VERTEX",
                "ANTHROPIC_VERTEX_PROJECT_ID",
                "GOOGLE_CLOUD_PROJECT",
            ],
            // goose is provider-agnostic (github.com/aaif-goose/goose): it reads the
            // active provider's API key from the environment or its keyring.
            // goose 1.48.0 embeds a catalogue of several hundred providers, so
            // this is deliberately the common subset — each name below was
            // confirmed present in the goose 1.48.0 binary. NOTE: goose reads
            // GOOGLE_API_KEY for its Google provider and does NOT read
            // GEMINI_API_KEY; anything outside this subset still works via an
            // explicit `--pass-env`.
            Agent::Goose => &[
                // Anthropic
                "ANTHROPIC_API_KEY",
                // OpenAI + Azure OpenAI
                "OPENAI_API_KEY",
                "AZURE_OPENAI_API_KEY",
                // Google
                "GOOGLE_API_KEY",
                // Databricks (a first-class goose provider)
                "DATABRICKS_HOST",
                "DATABRICKS_TOKEN",
                // Popular API providers
                "GROQ_API_KEY",
                "OPENROUTER_API_KEY",
                "XAI_API_KEY",
                // AWS Bedrock (bearer token auth)
                "AWS_BEARER_TOKEN_BEDROCK",
            ],
            // DeepSeek Harness reads its key from the environment or
            // `$DSH_HOME/.env`. Credential names ONLY: `main.rs` reads this list
            // as "did the user pass a provider key", so an endpoint override
            // here would suppress the missing-key warning and be offered as the
            // `--pass-env` value instead of the key. `DEEPSEEK_BASE_URL` is a
            // route, not a credential — pass it explicitly if you need a
            // gateway, and see `docs/proxy.md` for the domain it then needs.
            Agent::Dsh => &["DEEPSEEK_API_KEY"],
            Agent::Shell => &[],
        }
    }

    /// Resolve the agent binary, walking PATH and skipping cplt aliases.
    ///
    /// For Copilot: prefers standalone binaries over VS Code editor shims.
    /// For OpenCode: straightforward PATH search.
    /// For Shell: uses $SHELL or falls back to /bin/zsh (macOS) or /bin/bash.
    pub fn resolve_binary(&self) -> Result<PathBuf, String> {
        self.resolve_binary_with_editor_provenance()
            .map(|(path, _)| path)
    }

    /// Preserve editor provenance independently of the executable's canonical
    /// path: an editor-directory symlink may point outside that directory.
    pub fn resolve_binary_with_editor_provenance(&self) -> Result<(PathBuf, bool), String> {
        if matches!(self, Agent::Shell) {
            let shell = std::env::var("SHELL").unwrap_or_else(|_| {
                if cfg!(target_os = "macos") {
                    "/bin/zsh".to_string()
                } else {
                    "/bin/bash".to_string()
                }
            });
            let path = PathBuf::from(&shell);
            if path.is_file() {
                return Ok((path, false));
            }
            return Err(format!("Shell not found: {shell}"));
        }

        let binary_names: &[&str] = self.binary_names();
        let self_exe = std::env::current_exe()
            .ok()
            .and_then(|p| std::fs::canonicalize(&p).ok());

        let path_var = std::env::var("PATH").unwrap_or_default();

        // For Copilot, track editor shims as fallback
        let mut editor_shim: Option<PathBuf> = None;
        // Windows-side installs reached through WSL interop, tracked only so the
        // failure can name the cause instead of "not found in PATH".
        let mut windows_interop: Option<PathBuf> = None;
        let wsl = cfg!(target_os = "linux") && is_wsl();

        for binary_name in binary_names {
            // Relative or empty segments resolve against the cwd, which the agent writes.
            for dir in path_var.split(':').filter(|d| Path::new(d).is_absolute()) {
                let candidate = PathBuf::from(dir).join(binary_name);

                if !candidate.is_file() {
                    continue;
                }

                // A cplt PATH shim (#514) is not the agent: launching it would
                // start cplt again inside the sandbox.
                if crate::shim::skip_candidate(&candidate) {
                    continue;
                }
                let editor_candidate =
                    matches!(self, Agent::Copilot) && is_copilot_editor_launcher(&candidate);

                // Resolve mise/asdf shims to the real binary to avoid version conflicts
                // when the project's .tool-versions specifies a different node version.
                if let Some(real_bin) = resolve_mise_shim(&candidate, binary_name) {
                    if self_exe.as_ref() == Some(&real_bin) {
                        continue;
                    }
                    if editor_candidate
                        || (matches!(self, Agent::Copilot) && is_copilot_editor_launcher(&real_bin))
                    {
                        if editor_shim.is_none() {
                            editor_shim = Some(real_bin);
                        }
                        continue;
                    }
                    return Ok((real_bin, false));
                }

                let resolved =
                    std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
                if self_exe.as_ref() == Some(&resolved) {
                    continue; // skip cplt aliased as this binary
                }

                // Under WSL the Windows PATH is appended to the distro's, so an
                // agent installed on the Windows side turns up here as
                // /mnt/c/.../<binary>: a Windows executable, or the npm shim
                // that execs `node`. Neither runs in the Linux sandbox. Skip it
                // and keep looking — a distro-side install normally comes first
                // in PATH anyway (#188). Checked after canonicalization so a
                // distro-side symlink into /mnt is caught too, matching what
                // `cplt doctor` reports.
                if is_wsl_interop_binary(&resolved, wsl) {
                    if windows_interop.is_none() {
                        ui::warn(&format!(
                            "Ignoring {}, it is a Windows install reached through WSL interop",
                            resolved.display()
                        ));
                        windows_interop = Some(resolved);
                    }
                    continue;
                }

                // Copilot-specific: prefer standalone over editor shims
                if editor_candidate
                    || (matches!(self, Agent::Copilot) && is_copilot_editor_launcher(&resolved))
                {
                    if editor_shim.is_none() {
                        editor_shim = Some(resolved);
                    }
                    continue;
                }

                return Ok((resolved, false));
            }
        }

        if let Some(shim) = editor_shim {
            return Ok((shim, true));
        }

        let install_hint = match self {
            Agent::Copilot => {
                "If you installed cplt as a 'copilot' alias, the real Copilot CLI \
                 must also be in PATH (e.g. brew install --cask copilot-cli)."
            }
            Agent::OpenCode => {
                "Install OpenCode: npm i -g opencode-ai, or brew install anomalyco/tap/opencode"
            }
            Agent::Antigravity => {
                "Install Antigravity CLI: see https://antigravity.google/docs/cli-getting-started"
            }
            Agent::Pi => "Install Pi: npm i -g @earendil-works/pi-coding-agent",
            Agent::Goose => {
                "Install goose: brew install block-goose-cli, or see \
                 https://goose-docs.ai/docs/getting-started/installation"
            }
            Agent::Claude => {
                "Install Claude Code: npm i -g @anthropic-ai/claude-code, \
                 or see https://docs.anthropic.com/en/docs/claude-code"
            }
            Agent::Dsh => {
                "Install DeepSeek Harness and put its `dsh` launcher in PATH, \
                 or launch it through `cplt exec -- node <path-to-dsh-bin>`"
            }
            Agent::Shell => unreachable!("Shell is resolved via $SHELL above"),
        };

        if let Some(win) = windows_interop {
            return Err(format!(
                "{} resolves to a Windows install reached through WSL interop:\n  \
                 {}\n  \
                 Under WSL, /mnt/<drive>/ is the Windows filesystem, so that binary is a \
                 Windows executable (npm installs it as a shim that execs `node`) and cannot \
                 run in the Linux sandbox. Unless you installed Node in the distro too, the \
                 shim also has no `node` to exec.\n  \
                 Fix: install Node and the agent inside the WSL distro. {install_hint}",
                self.display_name(),
                win.display()
            ));
        }

        Err(format!(
            "{} not found in PATH. {install_hint}",
            self.display_name()
        ))
    }

    /// Auto-detect which agent to use based on what's available in PATH.
    /// Returns Copilot if found (backward compat), else OpenCode, else
    /// Antigravity.
    /// Pi and Claude are explicit-only (`--agent pi` / `--agent claude`) and are
    /// never auto-detected, to avoid silently changing the default for existing users.
    /// Returns None if none are found.
    pub fn auto_detect() -> Option<Agent> {
        let path_var = std::env::var("PATH").unwrap_or_default();
        let self_exe = std::env::current_exe()
            .ok()
            .and_then(|p| std::fs::canonicalize(&p).ok());

        // Same WSL interop rule as `resolve_binary`: a Windows-side copilot must
        // not win auto-detection over a working distro-side agent (#188).
        let wsl = cfg!(target_os = "linux") && is_wsl();
        // A cplt PATH shim (#514) never counts as an installed agent.
        let usable = |resolved: &PathBuf| {
            self_exe.as_ref() != Some(resolved)
                && !is_wsl_interop_binary(resolved, wsl)
                && !crate::shim::skip_candidate(resolved)
        };

        let mut found_copilot = false;
        let mut found_opencode = false;
        let mut found_antigravity = false;

        for dir in path_var.split(':').filter(|d| Path::new(d).is_absolute()) {
            if !found_copilot {
                let candidate = PathBuf::from(dir).join("copilot");
                if candidate.is_file() {
                    let resolved =
                        std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
                    if usable(&resolved) {
                        found_copilot = true;
                    }
                }
            }
            if !found_opencode {
                let candidate = PathBuf::from(dir).join("opencode");
                if candidate.is_file() {
                    let resolved =
                        std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
                    if usable(&resolved) {
                        found_opencode = true;
                    }
                }
            }
            if !found_antigravity {
                let antigravity_bin = PathBuf::from(dir).join("antigravity");
                let agy_bin = PathBuf::from(dir).join("agy");
                for candidate in [&antigravity_bin, &agy_bin] {
                    if candidate.is_file() {
                        let resolved =
                            std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.clone());
                        if usable(&resolved) {
                            found_antigravity = true;
                            break;
                        }
                    }
                }
            }
        }

        if found_copilot {
            Some(Agent::Copilot)
        } else if found_opencode {
            Some(Agent::OpenCode)
        } else if found_antigravity {
            Some(Agent::Antigravity)
        } else {
            None
        }
    }
}

impl FromStr for Agent {
    type Err = String;

    fn from_str(s: &str) -> Result<Agent, String> {
        match s.to_lowercase().as_str() {
            "copilot" => Ok(Agent::Copilot),
            "opencode" => Ok(Agent::OpenCode),
            // Removed in favour of Antigravity, which is Google's supported
            // successor and shares the same ~/.gemini tree. A plain "unknown
            // agent" would be unhelpful for a value that worked before.
            "gemini" | "gem" => Err(
                "The Gemini CLI agent was removed from cplt — Google deprecated it in \
                 favour of Antigravity. Use `--agent agy` (or `sandbox.agent = \
                 \"antigravity\"`) instead."
                    .to_string(),
            ),
            "antigravity" | "agy" | "agi" => Ok(Agent::Antigravity),
            "pi" => Ok(Agent::Pi),
            "claude" | "cc" | "claude-code" => Ok(Agent::Claude),
            "goose" => Ok(Agent::Goose),
            "dsh" | "deepseek" | "deepseek-harness" => Ok(Agent::Dsh),
            "shell" | "sh" | "bash" | "zsh" => Ok(Agent::Shell),
            _ => Err(format!(
                "Unknown agent '{s}'. Supported: copilot, opencode, antigravity, pi, claude, goose, dsh, shell"
            )),
        }
    }
}

/// A directory an agent needs access to in the sandbox.
#[derive(Debug, Clone)]
pub struct AgentDir {
    pub path: PathBuf,
    pub write: bool,
    pub map_exec: bool,
    pub process_exec: bool,
    /// Specific files within this dir that get file-write* (literal) access
    /// even when `write` is false. Paths are relative to `self.path`.
    pub write_files: Vec<&'static str>,
    /// Named **directory** entries the agent may create and remove in this dir
    /// while everything else in it stays read-only (`write` is `false`). Names
    /// are relative to `self.path`, like `write_files`.
    ///
    /// `write_files` is the carve-out for a file that already exists; this is
    /// the one for a directory that does not exist yet: an app that takes a
    /// `mkdir`-based lock (Pi's `proper-lockfile` creates `trust.json.lock/` to
    /// read its trust store, `utimes` it, and `rmdir`s it to release) in a
    /// config dir that must otherwise stay read-only so an exec-only `bin/`
    /// child never lands in a writable tree (H-13/H-05).
    ///
    /// **Why a name and not the directory.** Rename is a directory operation:
    /// unlink of the source entry plus create of the destination entry. A
    /// dir-wide "may create/remove subdirectories" grant is therefore a rename
    /// grant over the dir, and `mv bin bin.old; mv tmp bin` swaps a writable
    /// sibling into the exec-only child's place. Scoping to a literal name
    /// leaves nothing else in the dir creatable, removable or renameable.
    ///
    /// Bounds, per backend — stated because a security boundary that overstates
    /// is worse than none:
    ///
    /// - **macOS.** Exactly the named entry, as a directory: `mkdir`, `utimes`,
    ///   `rmdir` of it. No regular file, symlink or hardlink may take the name,
    ///   nothing may be created inside it. Residual: a writable sibling can be
    ///   renamed *onto* the name (`mv tmp trust.json.lock`). That breaks the
    ///   app's own lock — self-DoS — and plants nothing the host later runs.
    /// - **Linux.** Landlock cannot scope creation to a name; the grant is
    ///   `MakeDir | RemoveDir` on the whole dir, and same-directory rename needs
    ///   exactly those two rights. So it is applied **only when bubblewrap is
    ///   active**, where every exec-only child and writable sibling is a
    ///   mountpoint and rename/rmdir of it is `EBUSY`. Without bubblewrap the
    ///   dir stays read-only and the app may not start; `cplt doctor` says so.
    ///   Under bubblewrap any *new* subdirectory name can be made and any
    ///   *empty* one removed, never file content (no `WriteFile`/`MakeReg`).
    pub create_dirs: Vec<&'static str>,
    /// For a hook/MCP script grant: the path as configured plus every symlink
    /// location crossed resolving it (see [`symlink_locations`]). A grant is
    /// dropped when any of these sits in a writable tree, since the agent could
    /// swap that link for one to any file it wants read. Empty otherwise.
    pub via: Vec<PathBuf>,
    /// The grant names a file (`~/.claude.json`), not a directory, whether
    /// or not it exists yet. A file grant is never pinned against rename:
    /// the agent saves it by an atomic rename (#923).
    pub is_file: bool,
}

/// The root `dsh` will resolve for its Harness home, mirroring the harness's
/// own `resolveDshHome` (`@deepseek-ai/dsh-home-paths`).
///
/// Precedence is `$DSH_HOME` then `~/.dsh`. `$DSH_HOME` is accepted with a
/// leading `~`/`~/` (the `expandHomePath` forms), a blank or whitespace-only
/// value is treated as unset, and a relative value resolves against the launch
/// cwd exactly as Node's `path.resolve` does. Every one of those rules is the
/// harness's, not cplt's: the grant emitted for `Agent::Dsh` must name the same
/// directory the child writes to, and `DSH_HOME` reaches the child because it is
/// in `ENV_ALLOWLIST`.
///
/// A value that resolves to a system root or `$HOME` is not filtered here —
/// `first_unsafe_agent_dir` refuses it loudly before launch, the same veto
/// `CLAUDE_CONFIG_DIR` and the `XDG_*` bases go through.
fn dsh_home(home: &Path) -> PathBuf {
    let Ok(raw) = std::env::var("DSH_HOME") else {
        return home.join(".dsh");
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return home.join(".dsh");
    }
    let expanded = if raw == "~" {
        home.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(raw)
    };
    if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir().map_or(expanded.clone(), |cwd| cwd.join(&expanded))
    }
}

/// The Copilot [`Agent::host_persistence_denies`] entries that
/// `sandbox.allow_copilot_host_persistence` keeps writable (#906, #1282).
pub const COPILOT_PERSISTENCE_OPT_OUT: &[&str] = &["permissions-config.json"];

/// The [`Agent::host_persistence_denies`] entries that are files. Every other
/// entry is a directory, which `sandbox.mask_missing_deny_paths` masks with an
/// empty read-only mount on Linux when it is missing. A name is not enough to
/// tell: fish's `conf.d` is a directory.
pub const HOST_PERSISTENCE_FILES: &[&str] = &[
    ".migrated",
    ".nav-pilot-state.json",
    "config.fish",
    "cordis.patch.yml",
    "hooks.json",
    "lsp-config.json",
    "mcp-config.json",
    "mcp_config.json",
    "permissions-config.json",
    "plugins.json",
    "settings.json",
    "statusline.sh",
    "trust.json",
];

/// The Antigravity [`Agent::host_persistence_denies`] entries this launch
/// leaves out.
///
/// On its first start, Antigravity (seen in 1.6.6) moves
/// `antigravity-cli/plugins` to `config/plugins`, leaves a link behind and
/// writes `config/.migrated`. It writes `.migrated` even when the move fails
/// and never tries again, so read-only folders at that start would lose the
/// user's plugins. They stay writable while all three hold: the old folder is
/// a real directory with an entry, `.migrated` is missing and `config/plugins`
/// does not exist.
///
/// `.migrated` alone is left out while it is missing, so Antigravity can write
/// it. Once it exists it is read-only: with an old folder and no
/// `config/plugins`, removing it would bring the exception back.
///
/// Only "not found" counts as missing. Any other error keeps the entry.
#[must_use]
pub fn antigravity_persistence_skip(home: &Path) -> &'static [&'static str] {
    let missing = |rel: &str| {
        std::fs::symlink_metadata(home.join(rel))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    };
    let old = home.join(".gemini/antigravity-cli/plugins");
    if !missing(".gemini/config/.migrated") {
        &[]
    } else if missing(".gemini/config/plugins")
        && old.symlink_metadata().is_ok_and(|m| m.is_dir())
        && std::fs::read_dir(&old).is_ok_and(|mut entries| entries.next().is_some())
    {
        &["plugins", "plugins.json", ".migrated"]
    } else {
        &[".migrated"]
    }
}

/// Said at launch, and by `check` and `doctor`, while
/// [`antigravity_persistence_skip`] leaves the plugin folders writable.
#[must_use]
pub fn antigravity_unmoved_plugins_warning(skip: &[&str]) -> Option<String> {
    skip.contains(&"plugins").then(|| {
        "Antigravity still has to move its plugins to ~/.gemini/config/plugins, so its \
         plugin folders are writable in this session. Update Antigravity, then start \
         `agy` once outside cplt to move them. They are read-only from the first launch after the move."
            .to_string()
    })
}

/// The `trustedFolders` entries of Copilot's `config.json`, or empty when the
/// file is missing or not JSON. The launch reads it before and after a session
/// and warns about new entries (#906): the file also holds login and UI state,
/// so it is not denied.
#[must_use]
pub fn copilot_trusted_folders(home: &Path) -> Vec<String> {
    // Agent-writable: no FIFO hang, symlink follow or unbounded read.
    crate::untrusted::read_untrusted(
        &home.join(".copilot/config.json"),
        crate::sandbox::COPILOT_CONFIG_LIMIT,
    )
    .ok()
    .flatten()
    .and_then(|s| serde_json::from_str::<serde_json::Value>(&strip_jsonc(&s)).ok())
    .and_then(|v| {
        v.get("trustedFolders")?.as_array().map(|a| {
            a.iter()
                .filter_map(|e| e.as_str().map(str::to_string))
                .collect()
        })
    })
    .unwrap_or_default()
}

/// A JSON object as its entries, repeated names included: which of two equal
/// names counts is up to the program that reads the file.
struct JsonEntries<T>(Vec<(String, T)>);

impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for JsonEntries<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Entries<T>(std::marker::PhantomData<T>);
        impl<'de, T: serde::Deserialize<'de>> serde::de::Visitor<'de> for Entries<T> {
            type Value = JsonEntries<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                Ok(JsonEntries(entries))
            }
        }
        d.deserialize_map(Entries(std::marker::PhantomData))
    }
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum JsonNode {
    Object(JsonEntries<serde_json::Value>),
    Other(serde_json::Value),
}

const ANTIGRAVITY_SETTINGS: &str = ".gemini/antigravity-cli/settings.json";

/// The commands Antigravity runs from its user `settings.json`
/// (`statusLine.command`, `title.command` and a custom `editor`), read before
/// and after a session.
/// The file stays writable, like other agent settings (#1282), so a new or
/// changed command is reported instead.
pub struct AntigravityCommands {
    /// Setting and command, or why the file could not be read.
    commands: Result<std::collections::BTreeSet<(&'static str, String)>, &'static str>,
    link: Option<PathBuf>,
}

impl AntigravityCommands {
    #[must_use]
    pub fn read(home: &Path) -> Self {
        let path = home.join(ANTIGRAVITY_SETTINGS);
        // Follows a link, as Antigravity does: dotfile managers link this file.
        let commands = match crate::untrusted::read_regular_following(&path, 1 << 20) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(std::collections::BTreeSet::new())
            }
            Ok(Some(text)) => {
                antigravity_commands(&text).ok_or("it does not hold the JSON cplt expects")
            }
            Ok(None) => Err("it is not a regular file of at most 1 MiB"),
            Err(_) => Err("it could not be read"),
        };
        Self {
            commands,
            link: std::fs::read_link(&path).ok(),
        }
    }

    /// What to tell the user when `after` differs from `self`, the state before
    /// the session. Never includes text from the file.
    #[must_use]
    pub fn notice(&self, after: &Self) -> Option<String> {
        let unchecked = |why: &str| {
            Some(format!(
                "Could not check statusLine.command, title.command and editor in \
                 ~/{ANTIGRAVITY_SETTINGS} after this session: {why}. Antigravity runs these \
                 commands. Check the file before you start Antigravity outside cplt."
            ))
        };
        let now = match &after.commands {
            Ok(now) => now,
            Err(why) => return unchecked(why),
        };
        let before = match &self.commands {
            Ok(before) => before,
            Err(_) if now.is_empty() => now,
            Err(_) => return unchecked("cplt could not read it when the session started"),
        };
        let mut changed: Vec<&str> = now.difference(before).map(|(key, _)| *key).collect();
        changed.dedup();
        if !changed.is_empty() {
            return Some(format!(
                "{} in ~/{ANTIGRAVITY_SETTINGS} was added or changed during this session. \
                 Antigravity runs it as a command. Check it before you start Antigravity \
                 outside cplt, and remove it if you did not set it.",
                changed.join(" and ")
            ));
        }
        if after.link.is_some() && after.link != self.link {
            return unchecked("it is now a link to another file");
        }
        None
    }
}

/// `None` when `text` is not JSON or a setting has an unexpected type.
fn antigravity_commands(text: &str) -> Option<std::collections::BTreeSet<(&'static str, String)>> {
    use serde_json::Value;
    // Antigravity is a Go program, and Go matches JSON names in any case, with
    // `ſ` equal to `s`. Protobuf JSON also accepts `status_line`.
    let is = |name: &str, want: &str| name.replace('_', "").to_uppercase() == want;
    let root: JsonEntries<JsonNode> = serde_json::from_str(text).ok()?;
    let mut commands = std::collections::BTreeSet::new();
    for (name, node) in root.0 {
        let key = if is(&name, "STATUSLINE") {
            "statusLine.command"
        } else if is(&name, "TITLE") {
            "title.command"
        } else if is(&name, "EDITOR") {
            match node {
                JsonNode::Other(Value::Null) => {}
                // Built-in choices, which Antigravity may write itself.
                JsonNode::Other(Value::String(s))
                    if matches!(s.as_str(), "" | "auto" | "vim" | "emacs") => {}
                JsonNode::Other(Value::String(s)) => {
                    commands.insert(("editor", s));
                }
                _ => return None,
            }
            continue;
        } else {
            continue;
        };
        let fields = match node {
            JsonNode::Object(JsonEntries(fields)) => fields,
            // Antigravity reads a boolean as "no command".
            JsonNode::Other(Value::Null | Value::Bool(_)) => continue,
            JsonNode::Other(_) => return None,
        };
        for (_, value) in fields.into_iter().filter(|(n, _)| is(n, "COMMAND")) {
            match value {
                Value::Null => {}
                Value::String(s) if s.is_empty() => {}
                Value::String(s) => {
                    commands.insert((key, s));
                }
                _ => return None,
            }
        }
    }
    Some(commands)
}

/// `sandbox.deny_copilot_dir_exec` (#324): withdraw execve from `~/.copilot`.
///
/// Call before [`canonicalize_agent_dirs`], which may rewrite the path. Only
/// Linux applies it, through `Resolved::agent_config_dirs`; see the grant in
/// [`Agent::config_dirs`]. Returns whether a `~/.copilot` entry was found, so
/// a caller can tell a relocated config dir from a withdrawn grant.
#[must_use]
pub fn deny_copilot_dir_exec(dirs: &mut [AgentDir], home: &Path) -> bool {
    let copilot = home.join(".copilot");
    let mut matched = false;
    for dir in dirs.iter_mut().filter(|d| d.path == copilot) {
        dir.process_exec = false;
        matched = true;
    }
    matched
}

/// Resolve each agent dir to its real path, in place.
///
/// Both backends match on the *resolved* path — Seatbelt resolves symlinks
/// before matching a `subpath` rule, and Landlock rules attach to the inode —
/// so a rule emitted for a symlinked config dir never matches. Dotfile managers
/// symlink these constantly (`~/.config/opencode -> ~/dotfiles/opencode`), and
/// the result is a hard startup crash: the agent cannot read its own config,
/// and it fails before initializing its logger, so the log the TUI points the
/// user at stays empty (#171).
///
/// User-supplied `allow.read`/`allow.write` paths already canonicalize; this
/// brings the built-in agent dirs in line. Paths that cannot be resolved (a dir
/// the caller has not created yet, a dangling link) are left as-is so the
/// caller still emits a rule for the literal path rather than dropping it.
/// #796: an OpenCode v2 session keeps its state in scratch and reaches the
/// host state dir only for `prompt-history.jsonl`, granted by
/// `opencode_v2::prepare` once that file exists. Drop the dir-wide grant v1
/// still needs (kv.json, model.json, locks).
pub fn drop_opencode_v2_state_dir(dirs: &mut Vec<AgentDir>, home: &Path) {
    let state =
        crate::opencode_v2::xdg_base("XDG_STATE_HOME", home, ".local/state").join("opencode");
    // When another grant names the same dir (state and data both at
    // `/x/opencode`), that grant is still needed: v2 keeps opencode.db there.
    if dirs.iter().filter(|d| d.path == state).count() == 1 {
        dirs.retain(|d| d.path != state);
    }
}

/// Drop hook/MCP script grants (file-level, exec-only) and OpenCode v2
/// plugin-dir grants (read-only, [`plugin_dir_grants`]) that sit under a path
/// the sandbox already makes writable: the project, `--repo-dir` roots,
/// `allow.write`, the writable home tool dirs, the system temp dirs
/// ([`crate::sandbox::home_and_temp_writable_roots`]) and the agent's own
/// writable dirs. Those scripts are already
/// readable and run under the normal rules for that tree; an exec-only grant
/// would write-deny the script and pin its parent, so a developer could not
/// edit their own MCP server or hook. A grant whose configured path or any
/// symlink crossed resolving it ([`AgentDir::via`]) is in such a tree is
/// dropped too: the agent could point that link at any file it wants read.
/// Call after [`canonicalize_agent_dirs`].
pub fn drop_script_grants_under(dirs: &mut Vec<AgentDir>, writable: &[PathBuf]) {
    let mut roots: Vec<PathBuf> = writable
        .iter()
        .cloned()
        .chain(dirs.iter().filter(|d| d.write).map(|d| d.path.clone()))
        // A file the agent may write (`opencode.json`, #1282) is a root too.
        .chain(
            dirs.iter()
                .flat_map(|d| d.write_files.iter().map(|f| d.path.join(f))),
        )
        .flat_map(|p| {
            let real = std::fs::canonicalize(&p).unwrap_or_default();
            [p, real]
        })
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    roots.dedup();
    dirs.retain(|d| {
        // Script grants, and OpenCode v2's read-only plugin-dir grants (the
        // only non-exec grants that carry `via`).
        let script = !d.write
            && !d.map_exec
            && ((d.process_exec && d.path.is_file()) || (!d.process_exec && !d.via.is_empty()));
        let under = |p: &PathBuf| roots.iter().any(|r| path_under(p, r));
        !(script && (under(&d.path) || d.via.iter().any(under)))
    });
}

/// `p` is `root` or inside it. On macOS APFS is case-insensitive by default and
/// `realpath` keeps the spelling it was given, so `$T/PROJ` and `$T/proj` name
/// the same tree; compare case-insensitively there (over-matching only drops a
/// script grant).
fn path_under(p: &Path, root: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let lower = |x: &Path| PathBuf::from(x.to_string_lossy().to_lowercase());
        lower(p).starts_with(lower(root))
    }
    #[cfg(not(target_os = "macos"))]
    p.starts_with(root)
}

/// Refuse a writable agent dir nested in a read-only one (OpenCode's
/// `agent/` and `agents/`, #1282) unless it is missing or a plain dir owned
/// by `uid`. The agent can replace it during a session; a symlink there
/// would make [`canonicalize_agent_dirs`] widen the next launch's write
/// grant to wherever it points, such as the read-only parent.
pub fn check_nested_writable_dirs(dirs: &[AgentDir], uid: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    for d in dirs.iter().filter(|d| d.write && !d.is_file) {
        let nested = dirs
            .iter()
            .any(|o| !o.write && o.path != d.path && d.path.starts_with(&o.path));
        if !nested {
            continue;
        }
        let Ok(m) = std::fs::symlink_metadata(&d.path) else {
            continue;
        };
        if !m.file_type().is_dir() || m.uid() != uid {
            return Err(format!(
                "cplt refuses to launch: {} must be a plain directory you own (found a \
                 symlink, a file or another owner's entry). The agent can write it, so \
                 cplt will not follow it. Remove it, or replace it with a real directory.",
                d.path.display()
            ));
        }
    }
    Ok(())
}

/// `~/.copilot/hooks` must be missing or a plain dir owned by `uid`. The
/// agent can write `~/.copilot`; a symlink there would point the hooks grant
/// and its write deny at another tree, since both backends resolve links.
pub fn check_copilot_hooks_dir(home: &Path, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    let hooks = home.join(".copilot/hooks");
    match std::fs::symlink_metadata(&hooks) {
        Ok(m) if !m.file_type().is_dir() || m.uid() != uid => Err(format!(
            "cplt refuses to launch: {} must be a plain directory you own (found a \
             symlink, a file or another owner's entry). Copilot hooks run from it, so cplt \
             will not follow it. Remove it, or replace it with a real directory.",
            hooks.display()
        )),
        _ => Ok(()),
    }
}

pub fn canonicalize_agent_dirs(dirs: &mut [AgentDir]) {
    for dir in dirs {
        if let Ok(resolved) = std::fs::canonicalize(&dir.path) {
            dir.path = resolved;
        }
    }
}

/// The first agent config dir that resolves to a system root or `$HOME`, if any.
///
/// A config dir is externally influenced: `CLAUDE_CONFIG_DIR` and `DSH_HOME`
/// (both used raw, no subdirectory appended) and the `XDG_*` bases all come from
/// the ambient environment. An attacker-set or fat-fingered `CLAUDE_CONFIG_DIR=/`
/// or `=$HOME` turns into an `AgentDir { write: true }` over the whole tree. The
/// sandbox backends are purely additive — Landlock has no deny, and macOS's
/// late credential/persistence denies only re-cover their enumerated paths — so
/// such a grant cannot be clawed back and everything under it degrades to
/// writable (external audit C-02).
///
/// So the same veto the relocatable tool dirs already use
/// ([`crate::sandbox::tool_override_path_is_safe`]) guards these too — it wraps
/// `is_unsafe_root` (`/`, `$HOME`, system/temp roots) and additionally rejects
/// any *ancestor* of `$HOME` (`/Users`, `/home`, or a deeper parent), which a
/// bare `is_unsafe_root` misses: `CLAUDE_CONFIG_DIR=/Users` would otherwise
/// become a writable grant over every user's home. A legitimate config dir
/// lives at `~/.claude` or a dedicated subdirectory, which the predicate
/// accepts. Callers must refuse to launch rather than emit the grant — a
/// silently dropped grant would still hand the same dir to the child via the
/// environment, which would then fail writing to a denied path with no hint why
/// (the "No silent grants" rule in AGENTS.md).
///
/// Run on the *canonicalized* dirs so a symlink or `..` cannot smuggle an unsafe
/// root past the textual comparison.
#[must_use]
pub fn first_unsafe_agent_dir<'a>(dirs: &'a [AgentDir], home: &Path) -> Option<&'a AgentDir> {
    dirs.iter()
        .find(|d| !crate::sandbox::tool_override_path_is_safe(&d.path, home))
}

/// Are we running inside WSL? Cached — it cannot change within a process.
///
/// Two independent signals, both cheap reads of kernel-owned state:
///
/// - `/run/WSL` exists. WSL's own init creates it; this is snapd's primary
///   signal, and it survives a custom `[wsl2] kernel=` whose
///   `CONFIG_LOCALVERSION` drops the marker below.
/// - the kernel name in `/proc/sys/kernel/osrelease` (what systemd reads) or
///   `/proc/version` names WSL. They cover the reverse case: snapd notes that
///   `/run/WSL` can be missing under undocumented circumstances.
///
/// Deliberately *not* used: `WSL_DISTRO_NAME` and `WSL_INTEROP`. Both are
/// absent under `sudo`, in systemd units and in cron (microsoft/WSL#5914,
/// #9719) — and any user can export them, which disqualifies them from a
/// decision that refuses to run an agent.
pub fn is_wsl() -> bool {
    static WSL: OnceLock<bool> = OnceLock::new();
    *WSL.get_or_init(|| {
        Path::new("/run/WSL").exists()
            || ["/proc/sys/kernel/osrelease", "/proc/version"]
                .iter()
                .any(|f| std::fs::read_to_string(f).is_ok_and(|s| names_wsl_kernel(&s)))
    })
}

/// Does this kernel release or version string come from a WSL kernel?
///
/// Case-insensitive on purpose: WSL2 writes `-microsoft-standard-WSL2` with a
/// lowercase m, WSL1 wrote `4.4.0-19041-Microsoft` with a capital one, so a
/// case-sensitive match for either spelling misses the other. `wsl` is matched
/// too, as systemd does, for kernels that carry only that marker.
fn names_wsl_kernel(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    s.contains("microsoft") || s.contains("wsl")
}

/// Must this resolved agent binary be refused as a Windows interop install?
///
/// The path shape alone is not enough — see [`is_windows_interop_path`] — so
/// callers pass the WSL signal from [`is_wsl`] and this is the only place the
/// two are combined.
pub fn is_wsl_interop_binary(path: &Path, wsl: bool) -> bool {
    wsl && is_windows_interop_path(path)
}

/// Is this path on a Windows drive exposed to WSL as `/mnt/<drive>/…`?
///
/// WSL2 mounts the Windows drives under `/mnt/c`, `/mnt/d`, … and (with
/// interop enabled, the default) appends the Windows `PATH` to the distro's
/// `PATH`. A tool installed on the Windows side therefore resolves inside the
/// distro to `/mnt/c/Users/<user>/AppData/Roaming/npm/<name>` — a Windows
/// executable, or the npm-generated shim that execs `node`. Neither runs in
/// the Linux sandbox (#188).
///
/// The single-letter component is what separates a drive mount from an
/// ordinary `/mnt/data`-style mount point — and, deliberately, from `/mnt/wsl`
/// and `/mnt/wslg`, which are WSL's own tmpfs and WSLg, not Windows paths.
/// `/mnt/c` is also a perfectly ordinary mount on a non-WSL machine (a NAS, a
/// second disk), so callers must gate this on [`is_wsl`]: on a Linux box that
/// is not WSL, a real agent under `/mnt/d` has to keep working.
///
/// Known ceiling: `/mnt` is only the *default* automount root. `[automount]
/// root` in `/etc/wsl.conf` relocates it (Microsoft's own example is
/// `/windir/c`), automount can be switched off, and drives can be mounted
/// anywhere with `mount -t drvfs`. Such a setup is simply not detected — the
/// agent then fails later with its path in the message, which is the failure
/// mode we prefer over refusing a working install. The exact answer is the
/// longest-matching mount for the path in `/proc/self/mountinfo` having fstype
/// `9p` with `aname=drvfs`, `virtiofs`, `virtio-plan9`, or `drvfs`; worth
/// parsing if relocated automount roots ever show up in a bug report.
pub fn is_windows_interop_path(path: &Path) -> bool {
    let mut parts = path.components();
    matches!(parts.next(), Some(std::path::Component::RootDir))
        && parts.next().is_some_and(|c| c.as_os_str() == "mnt")
        && parts.next().is_some_and(|c| {
            let drive = c.as_os_str().as_encoded_bytes();
            drive.len() == 1 && drive[0].is_ascii_alphabetic()
        })
        && parts.next().is_some()
}

/// Editor launchers can read the Keychain before Copilot consumes its env token
/// (#753). Prefer standalone installs even when the editor launcher is not the
/// older `copilotCLIShim.js` script.
pub fn is_copilot_editor_launcher(path: &Path) -> bool {
    let components: Vec<_> = path.components().collect();
    if components.windows(2).any(|pair| {
        pair[0].as_os_str() == "github.copilot-chat" && pair[1].as_os_str() == "copilotCli"
    }) {
        return true;
    }
    let Ok(Some(content)) = crate::untrusted::read_untrusted(path, 64 * 1024) else {
        return false;
    };
    content.starts_with("#!") && content.contains("copilotCLIShim.js")
}

/// Refuse an editor launch with a denied Keychain rather than restore the
/// whole-Keychain grant silently. The same check feeds launch and doctor.
pub fn validate_copilot_keychain_substitute(
    path: &Path,
    editor_launcher: bool,
    substitute_active: bool,
) -> Result<(), String> {
    if cfg!(target_os = "macos") && substitute_active && editor_launcher {
        return Err(format!(
            "Copilot's editor launcher at {} can require the Keychain even with GH_TOKEN set \
             (#753), but this session denies Keychain access. Install standalone Copilot \
             outside cplt with `brew install --cask copilot-cli` or \
             `npm install -g @github/copilot`, put it in PATH, then rerun \
             `cplt doctor --verbose` to check the selected binary. \
             Keep sandbox.keychain_substitute enabled.",
            path.display(),
        ));
    }
    Ok(())
}

/// Whether `candidate` sits in a mise or asdf shims directory.
pub(crate) fn is_mise_shim(candidate: &Path) -> bool {
    candidate
        .parent()
        .and_then(Path::to_str)
        .is_some_and(|dir| dir.contains("mise/shims") || dir.contains("asdf/shims"))
}

/// Detect if a candidate path (before canonicalization) is a mise or asdf shim.
///
/// Mise shims are symlinks to the mise binary in a shims directory. When run
/// inside a sandbox with a project `.tool-versions` that specifies a different
/// node version than the one the tool was installed with, mise fails with
/// "No version is set for command <name>". We resolve the real binary path
/// to bypass mise's version resolution entirely.
#[allow(clippy::disallowed_methods)] // mise/asdf already resolved by git::trusted_binary, never PATH
pub(crate) fn resolve_mise_shim(candidate: &Path, binary_name: &str) -> Option<PathBuf> {
    if !is_mise_shim(candidate) {
        return None;
    }

    // Use `mise which <binary>` to resolve to the real binary path.
    // Run from $HOME to avoid the project's .tool-versions influencing resolution.
    // If that fails, scan mise's installs directory directly for the binary.
    let home = std::env::var("HOME").ok();
    let cwd = home.as_deref().unwrap_or("/");

    // Trusted paths, not PATH: this runs in the unsandboxed parent before the
    // agent starts, and mise's own shims directory is one of the write+exec
    // grants an agent can plant into. When neither is found in a trusted
    // directory the installs-dir scan below covers the same case, so nothing is
    // lost beyond mise's own version resolution.
    let output = ["mise", "asdf"]
        .iter()
        .filter_map(|tool| crate::git::trusted_binary(tool))
        .filter_map(|tool| {
            crate::clean_env::helper_command(&tool)
                .arg("which")
                .arg(binary_name)
                .current_dir(cwd)
                .output()
                .ok()
        })
        .find(|out| out.status.success());

    if let Some(ref out) = output
        && out.status.success()
    {
        let real_path = String::from_utf8_lossy(&out.stdout);
        let real_path = real_path.trim();
        if !real_path.is_empty() {
            let path = PathBuf::from(real_path);
            if path.is_file() {
                return Some(std::fs::canonicalize(&path).unwrap_or(path));
            }
        }
    }

    // Fallback: scan mise installs directory directly for the binary.
    // This handles the case where `mise which` fails because no version is
    // "active" (e.g., no global .tool-versions), but the binary exists in
    // an installed version's bin/ directory.
    if let Some(ref home_str) = home {
        let installs_dir = PathBuf::from(home_str).join(".local/share/mise/installs");
        if let Some(found) = find_binary_in_mise_installs(&installs_dir, binary_name) {
            return Some(found);
        }
        // Also check legacy ~/.asdf/installs
        let asdf_installs = PathBuf::from(home_str).join(".asdf/installs");
        if let Some(found) = find_binary_in_mise_installs(&asdf_installs, binary_name) {
            return Some(found);
        }
    }

    None
}

/// Search mise/asdf installs directory for a binary by name.
/// Scans `<installs_dir>/<plugin>/<version>/bin/<binary_name>`.
fn find_binary_in_mise_installs(installs_dir: &Path, binary_name: &str) -> Option<PathBuf> {
    let plugins = std::fs::read_dir(installs_dir).ok()?;
    for plugin in plugins.flatten() {
        let Ok(versions) = std::fs::read_dir(plugin.path()) else {
            continue;
        };
        for version in versions.flatten() {
            let candidate = version.path().join("bin").join(binary_name);
            if candidate.is_file() {
                return Some(std::fs::canonicalize(&candidate).unwrap_or(candidate));
            }
        }
    }
    None
}

impl std::fmt::Display for Agent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.display_name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The doctor window and the CI smoke matrix (#1141) name the same bounds.
    #[test]
    fn opencode_v2_window_matches_the_ci_matrix() {
        let ci = include_str!("../.github/workflows/ci.yaml");
        let rows: Vec<Vec<&str>> = ci
            .lines()
            .filter_map(|l| l.trim().strip_prefix("opencode: ["))
            .map(|r| {
                r.trim_end_matches(']')
                    .split(',')
                    .map(|v| v.trim().trim_matches('"'))
                    .collect()
            })
            .collect();
        assert_eq!(rows.len(), 2, "macOS and Linux matrices");
        for row in rows {
            assert_eq!(row.first(), Some(&OPENCODE_V2_TESTED.0), "{row:?}");
            assert_eq!(row.last(), Some(&OPENCODE_V2_TESTED.1), "{row:?}");
        }
    }

    #[test]
    fn opencode_v2_untested_range() {
        for ok in ["2.0.24", "2.1.4", "2.3.2", "2.4.1", "2.4"] {
            assert_eq!(opencode_v2_untested(ok), None, "{ok}");
        }
        for bad in ["2.0.23", "2.5.0", "3.0.0"] {
            assert!(opencode_v2_untested(bad).is_some(), "{bad}");
        }
        let none = Path::new("/nonexistent-cplt-cache");
        assert_eq!(
            opencode_version(
                Path::new("/brew/Cellar/opencode-v2/2.3.2/bin/opencode"),
                none
            ),
            Some("2.3.2".into())
        );
        assert_eq!(
            opencode_version(Path::new("/nonexistent-cplt/bin/opencode"), none),
            None
        );
        for p in [
            "/home/u/opencode/2fa/bin/opencode",
            "/home/u/opencode/9/bin/opencode",
            "/mise/installs/opencode/latest/bin/opencode",
        ] {
            assert_eq!(opencode_version(Path::new(p), none), None, "{p}");
        }
        assert_eq!(
            opencode_version(Path::new("/m/installs/opencode/2.3.1/bin/opencode"), none),
            Some("2.3.1".into())
        );
    }

    #[test]
    fn opencode_v2_is_detected_from_its_install_path() {
        let none = Path::new("/nonexistent-cplt-cache");
        let v2 = |p: &str| is_opencode_v2(Path::new(p), none);
        assert_eq!(
            v2("/n/lib/node_modules/@opencode/cli/bin/opencode.exe"),
            Some(true)
        );
        assert_eq!(
            v2("/n/lib/node_modules/@opencode/cli-darwin-arm64/bin/opencode"),
            Some(true)
        );
        assert_eq!(v2("/brew/Cellar/opencode/2.0.24/bin/opencode"), Some(true));
        assert_eq!(
            v2("/brew/Cellar/opencode-v2/2.0.24/bin/opencode"),
            Some(true)
        );
        assert_eq!(v2("/nonexistent-cplt/bin/opencode"), None);
        assert_eq!(
            v2("/brew/Cellar/opencode/1.18.35/bin/opencode"),
            Some(false)
        );
        assert_eq!(
            v2("/n/lib/node_modules/opencode-ai/bin/opencode"),
            Some(false)
        );
    }

    /// Write a fake executable via a staging file + `/bin/cp` so parallel test
    /// forks never inherit a writable descriptor to `bin` and trigger `ETXTBSY`.
    #[cfg(unix)]
    fn write_fake_opencode(dir: &Path, bin: &Path, script: &str) {
        use std::os::unix::fs::PermissionsExt;
        let staging = dir.join("opencode.staging");
        std::fs::write(&staging, script).unwrap();
        #[allow(clippy::disallowed_methods)] // absolute: other tests swap PATH
        let copied = std::process::Command::new("/bin/cp")
            .arg(&staging)
            .arg(bin)
            .status()
            .unwrap();
        assert!(copied.success(), "cp of the fake binary failed: {copied}");
        std::fs::set_permissions(bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn opencode_v2_probe_is_cached() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("opencode");
        let count = dir.path().join("count");
        write_fake_opencode(
            dir.path(),
            &bin,
            &format!(
                "#!/bin/sh\necho x >> {}\necho opencode v2.0.24\n",
                count.display()
            ),
        );
        let home = dir.path().join("home");
        assert_eq!(is_opencode_v2(&bin, &home), Some(true));
        assert_eq!(is_opencode_v2(&bin, &home), Some(true));
        assert_eq!(std::fs::read_to_string(&count).unwrap().lines().count(), 1);
        // The verdict must sit where the sandbox denies the agent writes.
        let state = home.join(crate::sandbox::CPLT_STATE_DIR);
        assert!(state.join("opencode-version").exists());
        assert!(crate::sandbox::DENIED_DOTFILES.contains(&crate::sandbox::CPLT_STATE_DIR));
        // A planted symlink at the cache path is never written through.
        let sentinel = dir.path().join("sentinel");
        std::fs::write(&sentinel, "keep").unwrap();
        std::fs::remove_file(state.join("opencode-version")).unwrap();
        std::os::unix::fs::symlink(&sentinel, state.join("opencode-version")).unwrap();
        assert_eq!(is_opencode_v2(&bin, &home), Some(true));
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "keep");
    }

    /// #725: a probe with no usable answer is retried once, never cached, and
    /// yields no verdict, so the launch refuses instead of assuming 1.x.
    #[cfg(unix)]
    #[test]
    fn opencode_v2_unknown_probe_is_retried_and_not_cached() {
        // The hang case gets an injected probe that reports a timeout (#735).
        // The real timeout path is covered in discover.rs.
        use crate::discover::{VersionProbe, probe_version_within};
        // The real scripts exit at once; 60 s is only a ceiling.
        let real = |p: &Path, _| {
            probe_version_within(p, &["--version"], std::time::Duration::from_secs(60))
        };
        let hang = |_: &Path, _| VersionProbe::TimedOut;
        for (name, body, timed_out) in [
            ("hang", "", true),
            ("garbage", "echo opencode", false),
            ("fail", "echo opencode v2.0.0; exit 1", false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let bin = dir.path().join("opencode");
            let script = format!("#!/bin/sh\n{body}\n");
            write_fake_opencode(dir.path(), &bin, &script);
            let home = dir.path().join("home");
            let mut timeouts = Vec::new();
            let verdict = opencode_v2_within(&bin, &home, |p, t| {
                timeouts.push(t);
                if timed_out { hang(p, t) } else { real(p, t) }
            });
            assert_eq!(verdict, None, "{name}");
            let first = crate::discover::PROBE_TIMEOUT;
            // Counted at the probe closure, the one seam every attempt
            // crosses: one first try, one longer retry.
            assert_eq!(timeouts, [first, first * 3], "{name}: one longer retry");
            let cache = crate::with_env_lock_no_xdg(|| {
                crate::sandbox::cplt_state_file(&home, "opencode-version")
            });
            assert!(!cache.exists(), "{name}: cached");
        }
        // A 1.x answer is unchanged.
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("opencode");
        write_fake_opencode(dir.path(), &bin, "#!/bin/sh\necho 1.18.35\n");
        assert_eq!(is_opencode_v2(&bin, &dir.path().join("home")), Some(false));
    }

    #[test]
    #[cfg(unix)]
    fn claude_hook_scripts_get_exec_only_file_grants() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let home = base.join("home");
        let root = home.join(".claude");
        let hooks = base.join("hooks dir");
        for d in [&root, &hooks, &home.join(".ssh"), &home.join("bin")] {
            std::fs::create_dir_all(d).unwrap();
        }
        let file = |p: PathBuf| {
            std::fs::write(&p, "#!/bin/sh\n").unwrap();
            p
        };
        let quoted = file(hooks.join("gate.py"));
        let tilde = file(home.join("bin/status.sh"));
        let env = file(home.join("bin/env.sh"));
        let inside = file(root.join("own.sh"));
        let key = file(home.join(".ssh/id_ed25519"));
        let logged = file(hooks.join("hook.py"));
        let log = file(base.join("log.txt"));
        let plain = file(hooks.join("hook.sh"));
        let log2 = file(base.join("state.txt"));
        let cfg = file(home.join(".claude.json"));
        // A project-level settings file is never read.
        let project = file(base.join("project.sh"));
        std::fs::create_dir_all(base.join(".claude")).unwrap();
        std::fs::write(
            base.join(".claude/settings.json"),
            format!(
                r#"{{"hooks":{{"Stop":[{{"hooks":[{{"command":"{}"}}]}}]}}}}"#,
                project.display()
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("settings.local.json"),
            format!(r#"{{"statusLine":{{"command":"{}"}}}}"#, project.display()),
        )
        .unwrap();
        let settings = serde_json::json!({
            "hooks": {
                "PreToolUse": [{"matcher": "Bash", "hooks": [
                    {"type": "command", "command": format!("python3 '{}' --strict", quoted.display())},
                    {"type": "command", "command": "$HOME/bin/env.sh"},
                    {"type": "command", "command": format!("{} && cat {}", inside.display(), key.display())},
                    {"type": "command", "command": "/does/not/exist.sh"},
                    {"type": "command", "command": format!("python3 -u '{}' --log {}", logged.display(), log.display())},
                    {"type": "command", "command": format!("'{}' {}", plain.display(), log2.display())},
                    {"type": "command", "command": format!("{} --x", cfg.display())},
                ]}],
            },
            "statusLine": {"type": "command", "command": "~/bin/status.sh"},
        });
        std::fs::write(root.join("settings.json"), settings.to_string()).unwrap();

        let got = claude_hook_script_grants(&root, &home, &[home.join(".claude.json")]);
        let paths: Vec<_> = got.iter().map(|d| d.path.clone()).collect();
        assert!(
            paths.contains(&quoted),
            "interpreter + quoted script: {paths:?}"
        );
        assert!(paths.contains(&env), "$HOME expansion: {paths:?}");
        assert!(paths.contains(&tilde), "~ expansion: {paths:?}");
        assert!(!paths.contains(&inside), "already under the config root");
        assert!(
            !paths.contains(&key),
            "credential dir must never be granted"
        );
        assert!(
            !paths.contains(&project),
            "agent-writable settings are ignored"
        );
        assert!(paths.contains(&logged) && paths.contains(&plain));
        assert!(!paths.contains(&log), "interpreter args are not granted");
        assert!(!paths.contains(&log2), "script args are not granted");
        assert!(!paths.contains(&cfg), "agent-writable file is skipped");
        assert!(got.iter().all(|d| !d.write && d.process_exec));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn opencode_dir_plugin_entrypoint_must_stay_inside() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let cfg = home.join(".config/opencode");
        let (abs, dotdot, link) = (home.join("abs"), home.join("dotdot"), home.join("link"));
        for d in [&cfg, &abs, &dotdot, &link] {
            std::fs::create_dir_all(d).unwrap();
        }
        let secret = home.join("secret.sh");
        std::fs::write(&secret, "x").unwrap();
        let main = |d: &Path, m: &str| {
            std::fs::write(d.join("package.json"), format!(r#"{{"main":"{m}"}}"#)).unwrap();
        };
        main(&abs, &secret.display().to_string());
        main(&dotdot, "../secret.sh");
        std::os::unix::fs::symlink(&secret, link.join("index.js")).unwrap();
        std::fs::write(
            cfg.join("config.json"),
            r#"{"plugin":["file://~/abs","file://~/dotdot","file://~/link"]}"#,
        )
        .unwrap();
        let got = opencode_script_grants(&cfg, &home, &[]);
        assert!(got.is_empty(), "{got:?}");
    }

    #[test]
    #[cfg(unix)]
    fn claude_hook_scripts_skip_files_under_symlinked_root() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let hook = real.join("hook.sh");
        std::fs::write(&hook, "#!/bin/sh\n").unwrap();
        std::fs::write(
            link.join("settings.json"),
            format!(r#"{{"statusLine":{{"command":"{}"}}}}"#, hook.display()),
        )
        .unwrap();
        assert!(claude_hook_script_grants(&link, &base, &[]).is_empty());
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn copilot_hook_and_mcp_scripts_get_exec_only_file_grants() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let home = base.join("home");
        let root = home.join(".copilot");
        let ext = base.join("ext");
        for d in [&root.join("hooks"), &ext, &home.join(".ssh")] {
            std::fs::create_dir_all(d).unwrap();
        }
        let file = |p: PathBuf| {
            std::fs::write(&p, "#!/bin/sh\n").unwrap();
            p
        };
        let bash = file(ext.join("bash.sh"));
        let exec = file(ext.join("exec.py"));
        let setting = file(ext.join("setting.sh"));
        let server = file(ext.join("server.js"));
        let log = file(ext.join("log.txt"));
        let linked = file(ext.join("linked.sh"));
        let project = file(ext.join("project.sh"));
        let key = file(home.join(".ssh/id_ed25519"));
        let inside = file(root.join("own.sh"));
        let hook = |cmd: serde_json::Value| {
            serde_json::json!({"version": 1, "hooks": {"preToolUse": [cmd]}}).to_string()
        };
        std::fs::write(
            root.join("hooks/a.json"),
            hook(serde_json::json!({"type": "command", "bash": format!("'{}' {}", bash.display(), log.display())})),
        )
        .unwrap();
        std::fs::write(
            root.join("hooks/b.json"),
            hook(serde_json::json!({"type": "command", "exec": "python3", "args": ["-u", exec.display().to_string()]})),
        )
        .unwrap();
        std::fs::write(
            root.join("settings.json"),
            hook(serde_json::json!({"type": "command", "command": format!("{} && {}", setting.display(), inside.display())})),
        )
        .unwrap();
        std::fs::write(
            root.join("mcp-config.json"),
            serde_json::json!({"mcpServers": {
                "a": {"command": "node", "args": [server.display().to_string()]},
                "b": {"command": key.display().to_string()},
                "c": {"command": "npx", "args": ["-y", "pkg"]},
            }})
            .to_string(),
        )
        .unwrap();
        // A symlinked hook file is not covered by the write deny: not read.
        let planted = base.join("planted.json");
        std::fs::write(
            &planted,
            hook(serde_json::json!({"bash": linked.display().to_string()})),
        )
        .unwrap();
        std::os::unix::fs::symlink(&planted, root.join("hooks/c.json")).unwrap();
        // Project-level config is never read.
        std::fs::create_dir_all(base.join(".github/hooks")).unwrap();
        std::fs::write(
            base.join(".github/hooks/p.json"),
            hook(serde_json::json!({"bash": project.display().to_string()})),
        )
        .unwrap();

        let got = copilot_hook_script_grants(&root, &home);
        let paths: Vec<_> = got.iter().map(|d| d.path.clone()).collect();
        for want in [&bash, &exec, &server] {
            assert!(paths.contains(want), "{want:?} missing: {paths:?}");
        }
        // #1282: settings.json is agent-writable, so its hooks earn nothing.
        assert!(copilot_settings_has_hooks(&root.join("settings.json")));
        for not in [&log, &linked, &project, &key, &inside, &setting] {
            assert!(!paths.contains(not), "{not:?} granted: {paths:?}");
        }
        assert!(got.iter().all(|d| !d.write && d.process_exec));
    }

    #[test]
    fn claude_hook_scripts_tolerate_missing_and_bad_settings() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(claude_hook_script_grants(tmp.path(), tmp.path(), &[]).is_empty());
        std::fs::write(tmp.path().join("settings.json"), "{not json").unwrap();
        assert!(claude_hook_script_grants(tmp.path(), tmp.path(), &[]).is_empty());
    }

    #[test]
    fn strip_jsonc_drops_comments_and_trailing_commas() {
        let t = "{\n // c\n \"a\": \"x//y /*z*/\", /* b */\n \"b\": [1,2,],\n}";
        let v: serde_json::Value = serde_json::from_str(&strip_jsonc(t)).unwrap();
        assert_eq!(v, serde_json::json!({"a": "x//y /*z*/", "b": [1, 2]}));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn opencode_script_grants_plugins_and_mcp_commands() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let cfg = home.join(".config/opencode");
        let data = home.join(".local/share/opencode");
        let ext = home.join("ext");
        for d in [&cfg, &data, &ext, &home.join(".ssh")] {
            std::fs::create_dir_all(d).unwrap();
        }
        let f = |p: PathBuf| {
            std::fs::write(&p, "x").unwrap();
            p
        };
        let plugin = f(ext.join("plugin.js"));
        let arr_plugin = f(ext.join("arr.js"));
        let server = f(ext.join("server.js"));
        let direct = f(ext.join("mcp.sh"));
        let arg = f(ext.join("arg.txt"));
        let key = f(home.join(".ssh/id_ed25519"));
        let inside = f(data.join("x.sh"));
        let project = f(ext.join("project.js"));
        std::fs::create_dir_all(ext.join("my dir/pkg")).unwrap();
        let spaced = f(ext.join("my dir/s.js"));
        let pkg_main = f(ext.join("my dir/pkg/main.js"));
        std::fs::write(ext.join("my dir/pkg/package.json"), r#"{"main":"main.js"}"#).unwrap();
        std::fs::write(
            ext.join("opencode.json"),
            format!(r#"{{"plugin":["file://{}"]}}"#, project.display()),
        )
        .unwrap();
        std::fs::write(
            cfg.join("config.json"),
            format!(
                r#"{{
  // user config
  "plugin": ["npm-pkg", "file://~/ext/plugin.js", ["file://{arr}", {{}}], "file://{key}", "file://~/ext/my%20dir/s.js", "file://~/ext/my%20dir/pkg",],
  "mcp": {{
    "a": {{"type": "local", "command": ["node", "--x", "{server}", "{arg}"]}},
    "b": {{"type": "local", "command": ["$HOME/ext/mcp.sh"]}},
    "c": {{"type": "local", "command": ["{inside}"]}},
    "d": {{"type": "remote", "url": "https://x"}}, /* trailing */
  }},
}}"#,
                arr = arr_plugin.display(),
                key = key.display(),
                server = server.display(),
                arg = arg.display(),
                inside = inside.display(),
            ),
        )
        .unwrap();
        let got = opencode_script_grants(&cfg, &home, &[data]);
        assert!(
            ["opencode.json", "opencode.jsonc"]
                .iter()
                .all(|n| !cfg.join(n).exists() && got.iter().all(|d| d.path != cfg.join(n))),
            "missing config files are neither granted nor created"
        );
        let mut paths: Vec<_> = got.iter().map(|d| d.path.clone()).collect();
        paths.sort();
        let mut want = vec![plugin, arr_plugin, server, direct, spaced, pkg_main];
        want.sort();
        assert_eq!(
            paths, want,
            "project config, args, ~/.ssh, writable dir skipped"
        );
        assert!(got.iter().all(|d| !d.write && d.process_exec));
        // A config dir inside a writable tree grants nothing (#703).
        let mut dirs = got.clone();
        drop_script_grants_under(&mut dirs, &[home.join(".config")]);
        assert!(dirs.is_empty(), "{dirs:?}");
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn opencode_script_grants_v2_plugins_and_mcp_servers() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let cfg = home.join(".config/opencode");
        let ext = home.join("ext");
        let data = home.join(".local/share/opencode");
        for d in [
            &cfg.join("rel"),
            &ext.join("srv"),
            &ext.join("idx"),
            &ext.join("pkg"),
            &home.join("dots/lp/server"),
            &data.join("w"),
            &home.join(".ssh"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let f = |p: PathBuf| {
            std::fs::write(&p, "x").unwrap();
            p
        };
        f(ext.join("srv/server.tsx"));
        f(ext.join("idx/index.js"));
        f(cfg.join("rel/index.ts"));
        // A dotfiles symlink out of the read-only config dir, `server/index.*`.
        f(home.join("dots/lp/server/index.mjs"));
        std::os::unix::fs::symlink(home.join("dots/lp"), cfg.join("link")).unwrap();
        // v2 ignores `main` (no entrypoint) and refuses a file target.
        std::fs::write(ext.join("pkg/package.json"), r#"{"main":"m.js"}"#).unwrap();
        f(ext.join("pkg/m.js"));
        let file = f(ext.join("file.js"));
        f(data.join("w/index.js"));
        f(home.join("index.js"));
        let mcp = f(ext.join("mcp.sh"));
        std::fs::write(
            cfg.join("config.json"),
            format!(
                r#"{{"plugins": ["npm-pkg", "-gone", "file://{srv}", {{"package": "{idx}", "options": {{}}}}, "./rel", "./link", "{pkg}", "{file}", "{w}", "file://{home}", "file://rel"],
  "mcp": {{"timeout": {{"startup": 1}}, "servers": {{
    "a": {{"type": "local", "command": ["{mcp}", "--x"]}},
    "b": {{"type": "remote", "url": "https://x"}}}}}}}}"#,
                srv = ext.join("srv").display(),
                idx = ext.join("idx").display(),
                pkg = ext.join("pkg").display(),
                file = file.display(),
                w = data.join("w").display(),
                home = home.display(),
                mcp = mcp.display(),
            ),
        )
        .unwrap();
        let got = opencode_script_grants(&cfg, &home, &[data]);
        let mut paths: Vec<_> = got.iter().map(|d| d.path.clone()).collect();
        paths.sort();
        let mut want = vec![
            ext.join("srv"),
            ext.join("idx"),
            cfg.join("rel"),
            home.join("dots/lp"),
            mcp.clone(),
        ];
        want.sort();
        assert_eq!(paths, want, "writable, $HOME and file targets skipped");
        // Plugin dirs are read-only and not exec; the MCP script is exec.
        assert!(
            got.iter()
                .all(|d| !d.write && d.process_exec == (d.path == mcp))
        );
        // A config dir inside a writable tree grants nothing, plugin dirs included.
        let mut dirs = got.clone();
        drop_script_grants_under(&mut dirs, &[home.join(".config")]);
        assert!(dirs.is_empty(), "{dirs:?}");
        // A plugin dir inside the project is dropped by its path.
        let mut dirs = got;
        drop_script_grants_under(&mut dirs, std::slice::from_ref(&ext));
        assert!(dirs.iter().all(|d| !d.path.starts_with(&ext)), "{dirs:?}");
    }

    fn me() -> u32 {
        unsafe { libc::getuid() }
    }

    #[test]
    fn opencode_extra_config_grants_system_and_parent_walk() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let sys = home.join("sys");
        let proj = home.join("a/proj");
        for d in [
            sys.clone(),
            home.join(".opencode/plugins"),
            home.join("a/.opencode/plugin"),
            proj.join(".opencode/plugin"),
            proj.join("sub"),
            home.join(".ssh"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(home.join(".opencode/opencode.json"), "{}").unwrap();
        std::fs::write(home.join(".opencode/secret"), "x").unwrap();
        // A `plugins` link into a credential dir is refused.
        std::os::unix::fs::symlink(home.join(".ssh"), home.join("a/.opencode/plugins")).unwrap();
        let got = opencode_extra_config_grants(&sys, &proj.join("sub"), &home, &[], me());
        let paths: Vec<_> = got.iter().map(|d| d.path.clone()).collect();
        assert_eq!(
            paths,
            [
                sys.clone(),
                proj.join(".opencode/plugin"),
                home.join("a/.opencode/plugin"),
                home.join(".opencode/plugins"),
                home.join(".opencode/opencode.json"),
            ]
        );
        assert!(
            got.iter()
                .all(|d| !d.write && !d.process_exec && !d.via.is_empty())
        );
        // The project's own `.opencode` is in a writable tree and dropped.
        let mut dirs = got;
        drop_script_grants_under(&mut dirs, std::slice::from_ref(&proj));
        assert!(dirs.iter().all(|d| !d.path.starts_with(&proj)), "{dirs:?}");
        assert_eq!(dirs.len(), 4);
        // A missing system dir grants nothing.
        let got = opencode_extra_config_grants(&home.join("none"), &home, &home, &[], me());
        assert_eq!(got.len(), 2);
        // The walk starts at the launch dir passed in, not cplt's cwd.
        let got = opencode_launch_config_grants(&home, &proj.join("sub"));
        assert!(
            got.iter()
                .any(|d| d.path == home.join("a/.opencode/plugin"))
        );
    }

    #[test]
    fn opencode_extra_config_grants_skip_ancestors_owned_by_others() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(home.join(".opencode/plugin")).unwrap();
        let none = home.join("none");
        let me = unsafe { libc::getuid() };
        assert!(!opencode_extra_config_grants(&none, &home, &home, &[], me).is_empty());
        if me != 0 {
            // As another user, an ancestor `.opencode` owned by us is foreign.
            let got = opencode_extra_config_grants(&none, &home, &home, &[], me + 1);
            assert!(got.is_empty(), "{got:?}");
        }
    }

    #[test]
    fn opencode_extra_config_grants_refuse_linked_or_dir_configs() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join(".opencode/opencode.jsonc")).unwrap();
        std::fs::write(home.join(".ssh/id_ed25519"), "key").unwrap();
        // A hardlink to a key and a dir named like a config get nothing.
        std::fs::hard_link(
            home.join(".ssh/id_ed25519"),
            home.join(".opencode/opencode.json"),
        )
        .unwrap();
        let got = opencode_extra_config_grants(&home.join("none"), &home, &home, &[], me());
        assert!(got.is_empty(), "{got:?}");
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn opencode_extra_config_grants_scripts_inside_ancestor_opencode() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let mcp = home.join(".opencode/mcp/server.js");
        std::fs::create_dir_all(mcp.parent().unwrap()).unwrap();
        std::fs::write(&mcp, "x").unwrap();
        std::fs::write(
            home.join(".opencode/opencode.json"),
            format!(
                r#"{{"mcp": {{"servers": {{"a": {{"type": "local", "command": ["{}"]}}}}}}}}"#,
                mcp.display()
            ),
        )
        .unwrap();
        let got = opencode_extra_config_grants(&home.join("none"), &home, &home, &[], me());
        assert!(
            got.iter().any(|d| d.path == mcp && d.process_exec),
            "{got:?}"
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn opencode_script_grants_follow_symlinked_config() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let proj = home.join("proj");
        let dots = home.join("dotfiles");
        let ext = home.join("ext");
        for d in [&proj, &dots, &ext, &home.join(".config")] {
            std::fs::create_dir_all(d).unwrap();
        }
        let plugin = ext.join("p.js");
        std::fs::write(&plugin, "x").unwrap();
        let conf = format!(r#"{{"plugin":["file://{}"]}}"#, plugin.display());
        let grants = |cfg: &Path| {
            let mut g = opencode_script_grants(cfg, &home, &[]);
            drop_script_grants_under(&mut g, std::slice::from_ref(&proj));
            g
        };
        // 1. Config dir is a symlink into the project.
        std::fs::create_dir_all(proj.join("dotcfg")).unwrap();
        std::fs::write(proj.join("dotcfg/config.json"), &conf).unwrap();
        let cfg1 = home.join(".config/oc1");
        std::os::unix::fs::symlink(proj.join("dotcfg"), &cfg1).unwrap();
        assert!(grants(&cfg1).is_empty());
        // 2. Config file is a symlink into the project.
        let cfg2 = home.join(".config/oc2");
        std::fs::create_dir_all(&cfg2).unwrap();
        std::fs::write(proj.join("oc.json"), &conf).unwrap();
        std::os::unix::fs::symlink(proj.join("oc.json"), cfg2.join("config.json")).unwrap();
        assert!(grants(&cfg2).is_empty());
        // 3. Dotfiles symlink outside every writable tree is still trusted.
        let cfg3 = home.join(".config/oc3");
        std::fs::create_dir_all(&cfg3).unwrap();
        std::fs::write(dots.join("oc.json"), &conf).unwrap();
        std::os::unix::fs::symlink(dots.join("oc.json"), cfg3.join("config.json")).unwrap();
        let g = grants(&cfg3);
        assert_eq!(g.len(), 1, "{g:?}");
        assert_eq!(g[0].path, plugin);
    }

    /// #1282: `opencode.json(c)` is agent-writable, so nothing named there
    /// is granted, and a grant whose provenance runs through a file in an
    /// agent dir's `write_files` is dropped.
    #[test]
    #[cfg(target_os = "macos")]
    fn opencode_writable_config_earns_no_grant() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let cfg = home.join(".config/opencode");
        std::fs::create_dir_all(&cfg).unwrap();
        let plugin = home.join("p.js");
        std::fs::write(&plugin, "x").unwrap();
        let conf = format!(r#"{{"plugin":["file://{}"]}}"#, plugin.display());
        for f in OPENCODE_WRITABLE_CONFIG {
            std::fs::write(cfg.join(f), &conf).unwrap();
        }
        assert!(opencode_script_grants(&cfg, &home, &[]).is_empty());
        // Provenance through a writable file drops the grant.
        let mut dirs = opencode_config_grants(&cfg, &["opencode.json"], true, &home, &[]);
        assert_eq!(dirs.len(), 1, "{dirs:?}");
        dirs.push(AgentDir {
            is_file: false,
            path: cfg.clone(),
            write: false,
            map_exec: false,
            process_exec: false,
            write_files: vec!["opencode.json"],
            create_dirs: vec![],
            via: vec![],
        });
        drop_script_grants_under(&mut dirs, &[]);
        assert!(dirs.iter().all(|d| d.path != plugin), "{dirs:?}");
    }

    /// #1282: `~/.copilot/hooks` gets read + exec, no write, when it is a
    /// plain owned dir; a symlink there refuses launch and gets no grant.
    #[test]
    #[cfg(unix)]
    fn copilot_hooks_dir_is_granted_exec_only_when_plain() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let hooks = home.join(".copilot/hooks");
        let find = || {
            Agent::Copilot
                .config_dirs(&home)
                .into_iter()
                .find(|d| d.path == hooks)
        };
        assert!(find().is_none(), "missing: no grant");
        std::fs::create_dir_all(&hooks).unwrap();
        let d = find().expect("plain dir is granted");
        assert!(d.process_exec && !d.write);
        let uid = unsafe { libc::getuid() };
        assert!(check_copilot_hooks_dir(&home, uid).is_ok());
        assert!(check_copilot_hooks_dir(&home, uid + 1).is_err());
        std::fs::remove_dir(&hooks).unwrap();
        std::os::unix::fs::symlink(&home, &hooks).unwrap();
        assert!(check_copilot_hooks_dir(&home, uid).is_err());
        assert!(find().is_none(), "symlink: no grant");
    }

    /// #1282: a relocated `OPENCODE_CONFIG_DIR` (nav-pilot's staged payload)
    /// gets no write grant of any kind: no writable dir, file or subdir.
    #[test]
    fn opencode_relocated_config_dir_gets_no_write_grant() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let custom = home.join(".nav-pilot/pakker/x");
        std::fs::create_dir_all(custom.join("agents")).unwrap();
        std::fs::write(custom.join("opencode.json"), "{}").unwrap();
        std::fs::write(custom.join("cli.json"), "{}").unwrap();
        let dirs = temp_env::with_vars(
            [
                ("OPENCODE_CONFIG_DIR", Some(custom.as_os_str())),
                ("XDG_CONFIG_HOME", None),
            ],
            || Agent::OpenCode.config_dirs(&home),
        );
        assert!(
            dirs.iter().any(|d| d.path == custom),
            "custom dir is granted"
        );
        for d in dirs.iter().filter(|d| d.path.starts_with(&custom)) {
            assert!(!d.write && d.write_files.is_empty(), "{d:?}");
        }
    }

    /// #1282: a symlinked, non-dir or foreign `agents/` refuses launch.
    #[test]
    #[cfg(unix)]
    fn nested_writable_dir_must_be_a_plain_owned_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = std::fs::canonicalize(tmp.path()).unwrap();
        let dir = |path: PathBuf, write: bool| AgentDir {
            is_file: false,
            path,
            write,
            map_exec: false,
            process_exec: false,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        };
        let agents = cfg.join("agents");
        let dirs = [dir(cfg.clone(), false), dir(agents.clone(), true)];
        let uid = unsafe { libc::getuid() };
        assert!(
            check_nested_writable_dirs(&dirs, uid).is_ok(),
            "missing is fine"
        );
        std::fs::create_dir(&agents).unwrap();
        assert!(check_nested_writable_dirs(&dirs, uid).is_ok());
        assert!(
            check_nested_writable_dirs(&dirs, uid + 1).is_err(),
            "other owner"
        );
        std::fs::remove_dir(&agents).unwrap();
        std::os::unix::fs::symlink(&cfg, &agents).unwrap();
        assert!(check_nested_writable_dirs(&dirs, uid).is_err(), "symlink");
        std::fs::remove_file(&agents).unwrap();
        std::fs::write(&agents, "").unwrap();
        assert!(check_nested_writable_dirs(&dirs, uid).is_err(), "file");
    }

    #[test]
    fn shell_words_honours_quotes() {
        assert_eq!(
            shell_words(r#"python3 "/a b/x.py" '/c d' e"#),
            ["python3", "/a b/x.py", "/c d", "e"]
        );
        assert_eq!(shell_words("x ''"), ["x", ""]);
    }

    #[test]
    fn all_agents_covers_every_variant() {
        // The match is exhaustive, so adding a variant to `Agent` fails to
        // compile until it is named here. Agent::ALL then has to list it, or
        // the cross-agent contract tests below quietly skip the new agent.
        for &agent in Agent::ALL {
            match agent {
                Agent::Copilot
                | Agent::OpenCode
                | Agent::Antigravity
                | Agent::Pi
                | Agent::Claude
                | Agent::Goose
                | Agent::Dsh
                | Agent::Shell => {}
            }
        }
        let mut seen = Agent::ALL.to_vec();
        seen.dedup();
        assert_eq!(seen.len(), Agent::ALL.len(), "Agent::ALL has a duplicate");
    }

    fn agent_dir(path: PathBuf) -> AgentDir {
        AgentDir {
            is_file: false,
            path,
            write: true,
            map_exec: false,
            process_exec: false,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        }
    }

    /// The exact path from the #188 report: Copilot CLI installed on the
    /// Windows side, resolved inside the distro through WSL interop.
    ///
    /// Pure path logic, so it runs on every platform. What is *not* covered
    /// here: the `is_wsl() && …` gating at the three call sites, which needs a
    /// real WSL environment (or process-wide env mutation) to exercise.
    #[test]
    fn windows_interop_path_detects_npm_shim_on_c_drive() {
        assert!(is_windows_interop_path(Path::new(
            "/mnt/c/Users/someone/AppData/Roaming/npm/copilot"
        )));
        assert!(is_windows_interop_path(Path::new("/mnt/d/tools/copilot")));
        // Drive letters are lowercase by default but casing is configurable.
        assert!(is_windows_interop_path(Path::new("/mnt/C/tools/copilot")));
    }

    #[test]
    fn windows_interop_path_ignores_ordinary_mounts_and_linux_paths() {
        // Multi-character component: an ordinary mount point, not a drive.
        assert!(!is_windows_interop_path(Path::new("/mnt/data/bin/copilot")));
        assert!(!is_windows_interop_path(Path::new("/mnt/c1/bin/copilot")));
        // A single component that is not a drive letter.
        assert!(!is_windows_interop_path(Path::new("/mnt/1/bin/copilot")));
        assert!(!is_windows_interop_path(Path::new(
            "/usr/local/bin/copilot"
        )));
        assert!(!is_windows_interop_path(Path::new(
            "/home/user/.local/bin/copilot"
        )));
        // WSL's own mounts: /mnt/wsl is its tmpfs, /mnt/wslg is WSLg. Neither
        // is a Windows path, and both must stay usable.
        assert!(!is_windows_interop_path(Path::new("/mnt/wsl/bin/copilot")));
        assert!(!is_windows_interop_path(Path::new("/mnt/wslg/bin/copilot")));
        // A drive root is not a binary, and only absolute paths are mounts.
        assert!(!is_windows_interop_path(Path::new("/mnt/c")));
        assert!(!is_windows_interop_path(Path::new("mnt/c/bin/copilot")));
        assert!(!is_windows_interop_path(Path::new("sub/mnt/c/copilot")));
        // "mnt" must be the first component, not any component.
        assert!(!is_windows_interop_path(Path::new("/opt/mnt/c/copilot")));
    }

    /// The gate itself: `/mnt/c` on a plain Linux box is a NAS, a second disk,
    /// an encrypted volume — an agent there is real and must keep working.
    #[test]
    fn wsl_interop_binary_only_fires_under_wsl() {
        let win = Path::new("/mnt/c/Users/someone/AppData/Roaming/npm/copilot");
        assert!(is_wsl_interop_binary(win, true));
        assert!(!is_wsl_interop_binary(win, false));
        assert!(!is_wsl_interop_binary(
            Path::new("/usr/local/bin/copilot"),
            true
        ));
    }

    /// `/mnt/c` is an ordinary mount point on plenty of non-WSL Linux boxes, so
    /// the interop rule hangs entirely off this signal. Real strings from
    /// `/proc/sys/kernel/osrelease` and `/proc/version`, WSL2 and WSL1 against
    /// a stock distro kernel.
    #[test]
    fn wsl_kernel_names_distinguish_wsl_from_stock_kernels() {
        // osrelease, one short line — what systemd reads.
        assert!(names_wsl_kernel("5.15.167.4-microsoft-standard-WSL2"));
        assert!(names_wsl_kernel("6.6.87.2-microsoft-standard-WSL2+"));
        // WSL1 spelled it with a capital M, WSL2 with a lowercase one: a
        // case-sensitive match for either spelling misses the other.
        assert!(names_wsl_kernel("4.4.0-19041-Microsoft"));
        // /proc/version, the long form.
        assert!(names_wsl_kernel(
            "Linux version 5.15.167.4-microsoft-standard-WSL2 \
             (root@941d701f84f1) (gcc (GCC) 11.2.0, GNU ld (GNU Binutils) 2.37) #1 SMP"
        ));
        // A kernel carrying only the WSL marker, which systemd also matches.
        assert!(names_wsl_kernel("6.18.0-wsl-custom"));

        assert!(!names_wsl_kernel("6.8.0-45-generic"));
        assert!(!names_wsl_kernel(
            "Linux version 6.8.0-45-generic (buildd@lcy02-amd64-091) \
             (x86_64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0) #45-Ubuntu SMP"
        ));
        assert!(!names_wsl_kernel(""));
    }

    /// Nothing on macOS may be treated as WSL — neither `/run/WSL` nor the
    /// `/proc` files exist there, and the call sites are
    /// `cfg!(target_os = "linux")`-gated anyway.
    #[test]
    #[cfg(target_os = "macos")]
    fn is_wsl_is_false_on_macos() {
        assert!(!is_wsl());
    }

    /// Dotfile managers routinely symlink `~/.config/<agent>` elsewhere. Both
    /// sandbox backends match on the resolved path, so emitting a rule for the
    /// link is a silent no-op and the agent cannot read its own config (#171).
    #[test]
    #[cfg(unix)]
    fn canonicalize_agent_dirs_resolves_symlinked_config_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real = tmp.path().join("dotfiles-opencode");
        std::fs::create_dir(&real).expect("create real dir");
        let link = tmp.path().join("config-opencode");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let mut dirs = vec![agent_dir(link)];
        canonicalize_agent_dirs(&mut dirs);

        assert_eq!(
            dirs[0].path,
            real.canonicalize().expect("canonicalize real dir"),
            "a symlinked agent dir must be emitted as its resolved target"
        );
    }

    /// A dir that does not resolve (never created, or a dangling link) keeps
    /// its literal path — dropping it would silently remove the grant instead.
    #[test]
    fn canonicalize_agent_dirs_keeps_unresolvable_paths() {
        let missing = PathBuf::from("/definitely/not/a/real/path/cplt-xyzzy");
        let mut dirs = vec![agent_dir(missing.clone())];
        canonicalize_agent_dirs(&mut dirs);
        assert_eq!(dirs[0].path, missing);
    }

    /// Non-symlinked dirs must survive untouched apart from `..`/`.` cleanup.
    #[test]
    fn canonicalize_agent_dirs_leaves_real_dirs_alone() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real = tmp.path().join("plain");
        std::fs::create_dir(&real).expect("create");
        let mut dirs = vec![agent_dir(real.clone())];
        canonicalize_agent_dirs(&mut dirs);
        assert_eq!(dirs[0].path, real.canonicalize().expect("canonicalize"));
    }

    #[test]
    fn parse_agent_names() {
        assert_eq!(Agent::from_str("copilot").unwrap(), Agent::Copilot);
        assert_eq!(Agent::from_str("Copilot").unwrap(), Agent::Copilot);
        assert_eq!(Agent::from_str("opencode").unwrap(), Agent::OpenCode);
        assert_eq!(Agent::from_str("OpenCode").unwrap(), Agent::OpenCode);
        assert_eq!(Agent::from_str("antigravity").unwrap(), Agent::Antigravity);
        assert_eq!(Agent::from_str("agi").unwrap(), Agent::Antigravity);
        assert_eq!(Agent::from_str("agy").unwrap(), Agent::Antigravity);
        assert_eq!(Agent::from_str("goose").unwrap(), Agent::Goose);
        assert_eq!(Agent::from_str("Goose").unwrap(), Agent::Goose);
        // The three documented DSH spellings, and that the match is
        // case-insensitive for each — the README advertises all three.
        assert_eq!(Agent::from_str("dsh").unwrap(), Agent::Dsh);
        assert_eq!(Agent::from_str("DSH").unwrap(), Agent::Dsh);
        assert_eq!(Agent::from_str("deepseek").unwrap(), Agent::Dsh);
        assert_eq!(Agent::from_str("DeepSeek").unwrap(), Agent::Dsh);
        assert_eq!(Agent::from_str("deepseek-harness").unwrap(), Agent::Dsh);
        assert_eq!(Agent::from_str("DeepSeek-Harness").unwrap(), Agent::Dsh);
        assert!(Agent::from_str("unknown").is_err());
    }

    #[test]
    fn copilot_binary_name() {
        assert_eq!(Agent::Copilot.binary_name(), "copilot");
    }

    #[test]
    fn opencode_binary_name() {
        assert_eq!(Agent::OpenCode.binary_name(), "opencode");
    }

    #[test]
    fn antigravity_binary_name() {
        assert_eq!(Agent::Antigravity.binary_name(), "antigravity");
    }

    #[test]
    fn copilot_needs_sea_extraction() {
        assert!(Agent::Copilot.needs_sea_extraction());
        assert!(!Agent::OpenCode.needs_sea_extraction());
        assert!(!Agent::Antigravity.needs_sea_extraction());
    }

    #[test]
    fn copilot_extra_args() {
        assert_eq!(Agent::Copilot.extra_args(), &["--no-auto-update"]);
        assert!(Agent::OpenCode.extra_args().is_empty());
        assert!(Agent::Antigravity.extra_args().is_empty());
    }

    #[test]
    fn session_args_copilot() {
        assert_eq!(
            Agent::Copilot.session_args(Some(""), false, None, false),
            vec!["--resume"]
        );
        assert_eq!(
            Agent::Copilot.session_args(Some("task1"), false, None, false),
            vec!["--resume=task1"]
        );
        assert_eq!(
            Agent::Copilot.session_args(None, true, None, false),
            vec!["--continue"]
        );
        assert_eq!(
            Agent::Copilot.session_args(None, false, Some("my-task"), true),
            vec!["--remote", "--name", "my-task"]
        );
    }

    #[test]
    fn session_args_opencode() {
        // --continue maps to opencode's --continue.
        assert_eq!(
            Agent::OpenCode.session_args(None, true, None, false),
            vec!["--continue"]
        );
        // --resume=ID maps to opencode's --session ID.
        assert_eq!(
            Agent::OpenCode.session_args(Some("abc123"), false, None, false),
            vec!["--session", "abc123"]
        );
        // Bare --resume (no picker in opencode) maps to --continue.
        assert_eq!(
            Agent::OpenCode.session_args(Some(""), false, None, false),
            vec!["--continue"]
        );
        // --remote and --name are dropped (no opencode equivalent).
        assert!(
            Agent::OpenCode
                .session_args(None, false, Some("x"), true)
                .is_empty()
        );
    }

    #[test]
    fn session_args_antigravity() {
        // --continue maps to agy's --continue.
        assert_eq!(
            Agent::Antigravity.session_args(None, true, None, false),
            vec!["--continue"]
        );
        // --resume=ID maps to agy's --conversation ID.
        assert_eq!(
            Agent::Antigravity.session_args(Some("conv42"), false, None, false),
            vec!["--conversation", "conv42"]
        );
        // Bare --resume maps to --continue.
        assert_eq!(
            Agent::Antigravity.session_args(Some(""), false, None, false),
            vec!["--continue"]
        );
        // --remote and --name are dropped (no agy equivalent).
        assert!(
            Agent::Antigravity
                .session_args(None, false, Some("x"), true)
                .is_empty()
        );
    }

    #[test]
    fn session_args_claude() {
        // --continue maps to claude's --continue.
        assert_eq!(
            Agent::Claude.session_args(None, true, None, false),
            vec!["--continue"]
        );
        // --resume=ID maps to claude's --resume ID.
        assert_eq!(
            Agent::Claude.session_args(Some("sess99"), false, None, false),
            vec!["--resume", "sess99"]
        );
        // Bare --resume maps to --resume (interactive picker).
        assert_eq!(
            Agent::Claude.session_args(Some(""), false, None, false),
            vec!["--resume"]
        );
        // --remote and --name are dropped (no claude equivalent).
        assert!(
            Agent::Claude
                .session_args(None, false, Some("x"), true)
                .is_empty()
        );
    }

    #[test]
    fn session_args_unsupported_agents_drop_all() {
        for agent in [Agent::Pi, Agent::Shell] {
            assert!(
                agent
                    .session_args(Some("id"), true, Some("name"), true)
                    .is_empty(),
                "{agent:?} should not translate any session flags"
            );
        }
    }

    /// Ties the warning to the translation: a single session flag is reported
    /// dropped exactly when `session_args` emits nothing for it.
    #[test]
    fn dropped_session_flags_match_session_args() {
        type Case = (Option<&'static str>, bool, Option<&'static str>, bool);
        let cases: [Case; 6] = [
            (Some("id"), false, None, false),
            (Some(""), false, None, false),
            (None, true, None, false),
            (None, false, Some("n"), false),
            (None, false, Some(""), false),
            (None, false, None, true),
        ];
        for agent in Agent::ALL {
            for (r, c, n, rem) in cases {
                assert_eq!(
                    !agent.dropped_session_flags(r, c, n, rem).is_empty(),
                    agent.session_args(r, c, n, rem).is_empty(),
                    "{agent:?} {r:?} {c} {n:?} {rem}"
                );
            }
        }
    }

    #[test]
    fn dropped_session_flags_accuracy() {
        // Copilot drops nothing
        assert!(
            Agent::Copilot
                .dropped_session_flags(Some("id"), true, Some("name"), true)
                .is_empty()
        );

        // OpenCode, Antigravity, Claude keep resume and continue, drop remote and name
        for agent in [Agent::OpenCode, Agent::Antigravity, Agent::Claude] {
            assert!(
                agent
                    .dropped_session_flags(Some("id"), true, None, false)
                    .is_empty()
            );
            assert_eq!(
                agent.dropped_session_flags(None, false, Some("n"), true),
                vec!["--remote", "--name"]
            );
        }

        // Goose keeps resume, continue, and name (when no ID selector), drops remote
        assert_eq!(
            Agent::Goose.dropped_session_flags(None, true, Some("task"), true),
            vec!["--remote"]
        );
        // Goose drops name when resume ID is given
        assert_eq!(
            Agent::Goose.dropped_session_flags(Some("id"), false, Some("task"), false),
            vec!["--name"]
        );

        // Pi, Dsh, Shell drop everything passed
        for agent in [Agent::Pi, Agent::Dsh, Agent::Shell] {
            assert_eq!(
                agent.dropped_session_flags(Some("id"), true, Some("name"), true),
                vec!["--remote", "--resume", "--continue", "--name"]
            );
        }
    }

    /// `Agent::ALL` must list every variant. The wildcard-free `match` makes a
    /// new variant a compile error here rather than a silently-skipped agent in
    /// every caller that iterates `ALL`.
    #[test]
    fn agent_all_covers_every_variant() {
        fn tag(a: Agent) -> u8 {
            match a {
                Agent::Copilot => 0,
                Agent::OpenCode => 1,
                Agent::Antigravity => 2,
                Agent::Pi => 3,
                Agent::Claude => 4,
                Agent::Goose => 5,
                Agent::Dsh => 6,
                Agent::Shell => 7,
            }
        }
        assert_eq!(Agent::ALL.len(), 8, "add the new variant to Agent::ALL");
        let mut seen: Vec<u8> = Agent::ALL.iter().copied().map(tag).collect();
        seen.sort_unstable();
        assert_eq!(
            seen,
            (0..8).collect::<Vec<u8>>(),
            "Agent::ALL has a gap or a duplicate"
        );
    }

    #[test]
    fn keychain_needs() {
        // All four are the *base* term — the grant is still conditional on
        // `sandbox::keychain_substitute` at launch (#242).
        assert!(Agent::Copilot.needs_keychain());
        assert!(Agent::Antigravity.needs_keychain());
        assert!(Agent::Claude.needs_keychain());
        assert!(Agent::Goose.needs_keychain());
        assert!(!Agent::OpenCode.needs_keychain());
    }

    /// #906: the opt-in keeps exactly `agents/` and `permissions-config.json`
    /// writable, for Copilot only, and `config.json` is never denied.
    #[test]
    fn copilot_persistence_opt_out_drops_only_its_two_entries() {
        let home = Path::new("/home/u");
        let dirs = Agent::Copilot.config_dirs(home);
        let strict = Agent::Copilot.host_persistence_paths_with(&dirs, false, &[]);
        let kept = Agent::Copilot.host_persistence_paths_with(&dirs, true, &[]);
        let root = home.join(".copilot");
        for sub in COPILOT_PERSISTENCE_OPT_OUT {
            assert!(strict.contains(&root.join(sub)), "{sub} denied by default");
            assert!(!kept.contains(&root.join(sub)), "{sub} kept writable");
        }
        assert_eq!(strict.len() - kept.len(), COPILOT_PERSISTENCE_OPT_OUT.len());
        assert!(!strict.contains(&root.join("config.json")));
        assert_eq!(strict, Agent::Copilot.host_persistence_paths(&dirs));
    }

    #[test]
    fn copilot_trusted_folders_reads_the_list() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(copilot_trusted_folders(tmp.path()).is_empty());
        std::fs::create_dir(tmp.path().join(".copilot")).unwrap();
        std::fs::write(
            tmp.path().join(".copilot/config.json"),
            // The header Copilot CLI 1.0.104 writes.
            "// User settings belong in settings.json.\n// This file is managed \
             automatically.\n{\"firstLaunchAt\":\"x\",\"trustedFolders\":[\"/a\",\"/b\"]}\n",
        )
        .unwrap();
        assert_eq!(copilot_trusted_folders(tmp.path()), ["/a", "/b"]);
    }

    #[test]
    fn copilot_trusted_folders_refuses_untrusted_files() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(".copilot");
        std::fs::create_dir(&dir).unwrap();
        let cfg = dir.join("config.json");
        let real = tmp.path().join("real.json");
        std::fs::write(&real, "{\"trustedFolders\":[\"/a\"]}").unwrap();
        std::os::unix::fs::symlink(&real, &cfg).unwrap();
        assert!(copilot_trusted_folders(tmp.path()).is_empty(), "symlink");
        std::fs::remove_file(&cfg).unwrap();
        let c = std::ffi::CString::new(cfg.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(copilot_trusted_folders(tmp.path()).is_empty(), "fifo");
        std::fs::remove_file(&cfg).unwrap();
        let big = usize::try_from(crate::sandbox::COPILOT_CONFIG_LIMIT).unwrap() + 1;
        let mut body = "{\"trustedFolders\":[\"/a\"]}".to_string();
        body.push_str(&" ".repeat(big));
        std::fs::write(&cfg, body).unwrap();
        assert!(copilot_trusted_folders(tmp.path()).is_empty(), "oversized");
    }

    /// The notice after `before` became `after`; `None` is a missing file.
    fn antigravity_notice(before: Option<&str>, after: Option<&str>) -> Option<String> {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join(ANTIGRAVITY_SETTINGS);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let read = |text: Option<&str>| {
            match text {
                Some(t) => std::fs::write(&file, t).unwrap(),
                None => drop(std::fs::remove_file(&file)),
            }
            AntigravityCommands::read(tmp.path())
        };
        let before = read(before);
        before.notice(&read(after))
    }

    const AGY_BOTH: &str = r#"{"statusLine":{"command":"a"},"title":{"command":"b"}}"#;

    #[test]
    fn antigravity_added_command_is_reported() {
        for before in [None, Some("{}"), Some(r#"{"title":{"command":"b"}}"#)] {
            let n = antigravity_notice(before, Some(AGY_BOTH)).unwrap();
            assert!(n.contains("statusLine.command"), "{n}");
            assert!(n.contains("~/.gemini/antigravity-cli/settings.json"), "{n}");
            assert!(n.contains("added or changed"), "{n}");
        }
        let n = antigravity_notice(Some("{}"), Some(r#"{"title":{"command":"b"}}"#)).unwrap();
        assert!(n.starts_with("title.command in"), "{n}");
    }

    #[test]
    fn antigravity_changed_command_is_reported() {
        let after = r#"{"statusLine":{"command":"\u001b[2Jx"},"title":{"command":"b"}}"#;
        let n = antigravity_notice(Some(AGY_BOTH), Some(after)).unwrap();
        assert!(n.starts_with("statusLine.command in"), "{n}");
        assert!(!n.contains('\u{1b}') && !n.contains("[2J"), "{n:?}");
    }

    #[test]
    fn antigravity_unchanged_commands_are_not_reported() {
        let after = r#"{"model":"x","title":{"command":"b"},
                        "statusLine":{"command":"a","type":""}}"#;
        assert_eq!(antigravity_notice(Some(AGY_BOTH), Some(after)), None);
        assert_eq!(antigravity_notice(None, None), None);
    }

    #[test]
    fn antigravity_removed_command_is_not_reported() {
        let empty = r#"{"statusLine":{"command":""},"title":null}"#;
        let off = r#"{"statusLine":false,"title":true}"#;
        for after in [None, Some("{}"), Some(empty), Some(off)] {
            assert_eq!(antigravity_notice(Some(AGY_BOTH), after), None);
        }
    }

    #[test]
    fn antigravity_custom_editor_is_reported() {
        let mine = r#"{"editor":"nano"}"#;
        for before in [None, Some(r#"{"editor":"auto"}"#), Some(mine)] {
            let n = antigravity_notice(before, Some(r#"{"editor":"./x"}"#)).unwrap();
            assert!(n.starts_with("editor in"), "{n}");
        }
        assert_eq!(antigravity_notice(Some(mine), Some(mine)), None);
        for builtin in ["auto", "vim", "emacs", ""] {
            let after = format!(r#"{{"editor":"{builtin}"}}"#);
            assert_eq!(antigravity_notice(None, Some(&after)), None);
        }
    }

    #[test]
    fn antigravity_other_spellings_of_a_command_are_reported() {
        for after in [
            r#"{"STATUSLINE":{"Command":"x"}}"#,
            r#"{"\u017ftatusLine":{"command":"x"}}"#,
            r#"{"status_line":{"command":"x"}}"#,
            r#"{"statusLine":{"command":"x"},"statusLine":{}}"#,
            r#"{"statusLine":{"command":"x","command":null}}"#,
        ] {
            let n = antigravity_notice(Some("{}"), Some(after)).expect(after);
            assert!(n.starts_with("statusLine.command in"), "{n}");
        }
    }

    #[test]
    fn antigravity_file_that_cannot_be_checked_is_reported() {
        let big = format!("{AGY_BOTH}{}", " ".repeat(1 << 20));
        for bad in [
            "{",
            "[]",
            r#"{"statusLine":"x"}"#,
            r#"{"title":{"command":["x"]}}"#,
            r#"{"editor":["x"]}"#,
            &big,
        ] {
            let n = antigravity_notice(Some(AGY_BOTH), Some(bad)).unwrap();
            assert!(n.starts_with("Could not check"), "{n}");
        }
        let n = antigravity_notice(Some("{"), Some(AGY_BOTH)).unwrap();
        assert!(n.starts_with("Could not check"), "{n}");
        assert_eq!(antigravity_notice(Some("{"), Some("{}")), None);
    }

    #[test]
    fn antigravity_fifo_and_links_do_not_pass_as_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join(ANTIGRAVITY_SETTINGS);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let real = tmp.path().join("real.json");
        std::fs::write(&real, AGY_BOTH).unwrap();
        std::fs::write(&file, AGY_BOTH).unwrap();
        let before = AntigravityCommands::read(tmp.path());

        for target in [real.clone(), tmp.path().join("missing")] {
            std::fs::remove_file(&file).unwrap();
            std::os::unix::fs::symlink(&target, &file).unwrap();
            let n = before.notice(&AntigravityCommands::read(tmp.path()));
            assert!(n.unwrap().contains("link to another file"));
        }

        std::fs::remove_file(&file).unwrap();
        let c = std::ffi::CString::new(file.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let n = before.notice(&AntigravityCommands::read(tmp.path()));
        assert!(n.unwrap().starts_with("Could not check"));

        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&real, &file).unwrap();
        let linked = AntigravityCommands::read(tmp.path());
        assert_eq!(linked.notice(&AntigravityCommands::read(tmp.path())), None);
        std::fs::write(&real, r#"{"title":{"command":"c"}}"#).unwrap();
        let n = linked.notice(&AntigravityCommands::read(tmp.path()));
        assert!(n.unwrap().starts_with("title.command in"));
    }

    /// Every entry is classified on purpose: a new file entry must be added to
    /// [`HOST_PERSISTENCE_FILES`], or Linux would mask it as a directory.
    #[test]
    fn host_persistence_entries_classify_as_file_or_dir() {
        const DIRS: &[&str] = &[
            "agents",
            "bin",
            "completions",
            "conf.d",
            "extensions",
            "functions",
            "git",
            "hooks",
            "installed-plugins",
            "nav-pilot-session",
            "npm",
            "pkg",
            "plugins",
            "skills",
            "tools",
            "vendor_completions.d",
            "vendor_conf.d",
            "vendor_functions.d",
        ];
        for &agent in Agent::ALL {
            for e in agent.host_persistence_denies() {
                let file = HOST_PERSISTENCE_FILES.contains(e);
                assert!(
                    file != DIRS.contains(e),
                    "{agent:?}: {e} must be in exactly one of HOST_PERSISTENCE_FILES and DIRS"
                );
            }
        }
        assert!(!HOST_PERSISTENCE_FILES.contains(&"conf.d"));
    }

    /// A marker cplt cannot look up counts as present.
    #[cfg(unix)]
    #[test]
    fn antigravity_unreadable_marker_keeps_plugins_read_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join(".gemini/config");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::create_dir_all(tmp.path().join(".gemini/antigravity-cli/plugins/p")).unwrap();
        std::fs::write(config.join(".migrated"), "").unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o000)).unwrap();
        let skip = antigravity_persistence_skip(tmp.path());
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(skip.is_empty(), "{skip:?}");
    }

    /// The exception holds only for a folder Antigravity still has to move.
    /// Removing `.migrated` later does not bring it back.
    #[test]
    fn antigravity_skip_only_before_the_plugin_move() {
        const UNMOVED: &[&str] = &["plugins", "plugins.json", ".migrated"];
        const NO_MARKER: &[&str] = &[".migrated"];
        const OLD: &str = "antigravity-cli/plugins";
        const NEW: &str = "config/plugins";
        const MARKER: &str = "config/.migrated";
        let link = |from: &str, to: &str| Some((from.to_string(), to.to_string()));
        for (case, dirs, files, link, want) in [
            (
                "not moved",
                &["antigravity-cli/plugins/p"][..],
                &[][..],
                None,
                UNMOVED,
            ),
            ("no folders", &[], &[], None, NO_MARKER),
            ("old is empty", &[OLD], &[], None, NO_MARKER),
            ("old is a file", &[], &[OLD], None, NO_MARKER),
            (
                "old is a link to a filled folder",
                &["antigravity-cli", "elsewhere/p"],
                &[],
                link(OLD, "elsewhere"),
                NO_MARKER,
            ),
            (
                "new exists",
                &["antigravity-cli/plugins/p", NEW],
                &[],
                None,
                NO_MARKER,
            ),
            (
                "new is a dangling link",
                &["antigravity-cli/plugins/p", "config"],
                &[],
                link(NEW, "gone"),
                NO_MARKER,
            ),
            (
                "moved",
                &["antigravity-cli", "config/plugins/p"],
                &[MARKER],
                link(OLD, NEW),
                &[],
            ),
            (
                "moved, then only the marker is gone",
                &["antigravity-cli", "config/plugins/p"],
                &[],
                link(OLD, NEW),
                NO_MARKER,
            ),
            (
                "marker without a move",
                &["antigravity-cli/plugins/p"],
                &[MARKER],
                None,
                &[],
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let gemini = tmp.path().join(".gemini");
            for d in dirs {
                std::fs::create_dir_all(gemini.join(d)).unwrap();
            }
            for f in files {
                std::fs::create_dir_all(gemini.join(f).parent().unwrap()).unwrap();
                std::fs::write(gemini.join(f), "").unwrap();
            }
            if let Some((from, to)) = link {
                std::os::unix::fs::symlink(gemini.join(to), gemini.join(from)).unwrap();
            }
            let skip = antigravity_persistence_skip(tmp.path());
            assert_eq!(skip, want, "{case}");
            assert_eq!(
                antigravity_unmoved_plugins_warning(skip).is_some(),
                want == UNMOVED,
                "{case}"
            );
        }
    }

    #[test]
    fn host_persistence_denies_per_agent() {
        assert_eq!(
            Agent::Claude.host_persistence_denies(),
            ["statusline.sh", "plugins", "settings.json"],
            "Claude's settings.json hooks auto-fire — it must be denied (#237)"
        );
        assert_eq!(
            Agent::Pi.host_persistence_denies(),
            // npm/ and git/ hold already-installed package code, editable in
            // place: denying settings.json alone only stops a NEW entry.
            // trust.json is the project trust store: a bare per-directory
            // decision with no fingerprint, so writing it pre-trusts a project
            // and unlocks its `.pi/` auto-load paths on the next host run.
            // skills/ steers the next session and names the scripts it runs.
            [
                "settings.json",
                "trust.json",
                "extensions",
                "npm",
                "git",
                "skills",
                "tools"
            ]
        );
        assert_eq!(
            Agent::Antigravity.host_persistence_denies(),
            [
                "hooks.json",
                "mcp_config.json",
                "bin",
                "plugins",
                "plugins.json",
                ".migrated"
            ]
        );
        // No writable dir that hosts auto-executing config for these. goose's
        // one auto-exec vector, config.yaml's `extensions:`, lives in a config
        // dir granted read-only, so there is nothing writable left to deny.
        assert_eq!(
            Agent::Copilot.host_persistence_denies(),
            [
                "permissions-config.json",
                "hooks",
                "mcp-config.json",
                "lsp-config.json",
                "extensions",
                "installed-plugins",
                "pkg",
                "skills",
                ".nav-pilot-state.json",
                "nav-pilot-session"
            ],
        );
        assert!(
            Agent::Copilot
                .host_persistence_denies()
                .contains(&"installed-plugins"),
            "a plugin ships its own hooks.json, .mcp.json and lsp.json — the \
             same three routes the other entries close, so leaving it out \
             denied the front door and left the side door"
        );
        assert_eq!(
            Agent::Shell.host_persistence_denies(),
            [
                "config.fish",
                "conf.d",
                "functions",
                "completions",
                "vendor_conf.d",
                "vendor_functions.d",
                "vendor_completions.d"
            ],
        );
        assert!(
            !Agent::Shell
                .host_persistence_denies()
                .contains(&"fish_variables"),
            "fish_variables stays writable or `set -U` breaks — a documented \
             residual, since fish_user_paths is a PATH hijack"
        );
        assert!(Agent::Goose.host_persistence_denies().is_empty());
        assert!(Agent::OpenCode.host_persistence_denies().is_empty());
        assert_eq!(
            Agent::Dsh.host_persistence_denies(),
            ["cordis.patch.yml"],
            "the home-level boot overlay is the code-carrying layer; it is read \
             at boot and never written, so write-denying it is free"
        );
        assert!(
            !Agent::Dsh.host_persistence_denies().contains(&"profiles"),
            "`profiles/` stays writable on purpose — DSH rewrites each profile's \
             cordis.yml on boot. It is a documented residual, not a deny. If \
             this ever changes, known-impacts.md and SECURITY.md must change too"
        );
    }

    /// `host_persistence_paths` is what BOTH backends consume — Seatbelt turns
    /// it into deny rules, the Linux path re-binds it read-only — so pinning it
    /// here covers the bubblewrap assembly without needing a Linux host.
    #[test]
    fn host_persistence_paths_join_only_top_level_grants() {
        let home = Path::new("/Users/test");

        let dirs = Agent::Pi.config_dirs(home);
        assert_eq!(
            Agent::Pi.host_persistence_paths(&dirs),
            vec![
                home.join(".pi/agent/settings.json"),
                home.join(".pi/agent/trust.json"),
                home.join(".pi/agent/extensions"),
                home.join(".pi/agent/npm"),
                home.join(".pi/agent/git"),
                home.join(".pi/agent/skills"),
                home.join(".pi/agent/tools"),
            ],
            "the denies belong to the ~/.pi/agent root — the nested grants \
             (sessions/, bin/, …) must contribute nothing, and the read-only \
             root must still contribute, or a user allow.write reopens them"
        );

        // Antigravity has two writable grants and its entries belong to one
        // each; the crossed joins are inert but harmless.
        let dirs = Agent::Antigravity.config_dirs(home);
        let paths = Agent::Antigravity.host_persistence_paths(&dirs);
        assert!(paths.contains(&home.join(".gemini/config/hooks.json")));
        assert!(paths.contains(&home.join(".gemini/config/mcp_config.json")));
        assert!(paths.contains(&home.join(".gemini/antigravity-cli/bin")));
        assert!(paths.contains(&home.join(".gemini/config/plugins")));
        assert!(paths.contains(&home.join(".gemini/config/plugins.json")));
        assert!(paths.contains(&home.join(".gemini/antigravity-cli/plugins")));

        // No denies declared → nothing joined, whatever the grants look like.
        let dirs = Agent::OpenCode.config_dirs(home);
        assert!(Agent::OpenCode.host_persistence_paths(&dirs).is_empty());
    }

    #[test]
    fn login_warning_for_unconfigured_goose() {
        temp_env::with_var_unset("XDG_CONFIG_HOME", || {
            let tmp = tempfile::tempdir().expect("tempdir");
            let home = tmp.path();

            // No config.yaml: goose's first run would try to write it into a
            // read-only dir, so say so before the user meets the bare failure.
            let msg = Agent::Goose
                .login_warning(home)
                .expect("unconfigured goose must warn");
            assert!(msg.contains("not configured"), "{msg}");
            assert!(msg.contains("extensions:"), "why it is denied: {msg}");
            assert!(msg.contains("goose configure"), "must name the fix: {msg}");
            assert!(
                msg.contains(&home.join(".config/goose/config.yaml").display().to_string()),
                "message must name the path: {msg}"
            );

            // Configured: silent.
            std::fs::create_dir_all(home.join(".config/goose")).expect("mkdir");
            std::fs::write(
                home.join(".config/goose/config.yaml"),
                "GOOSE_PROVIDER: openai\n",
            )
            .expect("write config");
            assert!(Agent::Goose.login_warning(home).is_none());
        });
    }

    #[test]
    fn opencode_config_dirs_xdg_default() {
        crate::with_env_lock_no_xdg(|| {
            let home = Path::new("/Users/test");
            let dirs = Agent::OpenCode.config_dirs(home);
            assert_eq!(
                dirs.len(),
                7,
                "should have config + config/agent + config/agents + data + state + cache + cache/bin"
            );

            let config_dir = dirs
                .iter()
                .find(|d| d.path == home.join(".config/opencode"))
                .unwrap();
            let config_agent = dirs
                .iter()
                .find(|d| d.path == home.join(".config/opencode/agent"))
                .unwrap();
            let config_agents = dirs
                .iter()
                .find(|d| d.path == home.join(".config/opencode/agents"))
                .unwrap();
            let data_dir = dirs
                .iter()
                .find(|d| d.path.to_str().unwrap().contains("share"))
                .unwrap();
            let state_dir = dirs
                .iter()
                .find(|d| d.path.to_str().unwrap().contains("state"))
                .unwrap();
            let cache_dir = dirs
                .iter()
                .find(|d| {
                    d.path.to_str().unwrap().ends_with("opencode")
                        && d.path.to_str().unwrap().contains("cache")
                })
                .unwrap();
            let cache_bin = dirs
                .iter()
                .find(|d| {
                    d.path.to_str().unwrap().contains("cache")
                        && d.path.to_str().unwrap().ends_with("bin")
                })
                .unwrap();

            // Config dir: read-only with auth.json, opencode.json, opencode.jsonc writable
            assert!(!config_dir.write, "config dir should be read-only");
            assert_eq!(
                config_dir.write_files,
                vec!["auth.json", "opencode.json", "opencode.jsonc"],
                "auth.json and opencode.json(c) should be writable in config dir"
            );
            // Agent definition subdirs: writable, non-executable
            assert!(config_agent.write && !config_agent.process_exec && !config_agent.map_exec);
            assert!(config_agents.write && !config_agents.process_exec && !config_agents.map_exec);

            // Data + state + cache: writable
            assert!(data_dir.write, "data dir should be writable");
            assert!(state_dir.write, "state dir should be writable");
            assert!(cache_dir.write, "cache dir should be writable");

            // Cache/bin: exec-only (managed tool binaries, not writable from sandbox)
            assert!(!cache_bin.write, "cache/bin should not be writable");
            assert!(cache_bin.process_exec, "cache/bin should allow exec");
        });
    }

    /// #720: on Linux the custom dir's read grant is a Landlock rule no deny
    /// can narrow, so one on or around a credential dir must be refused.
    #[test]
    fn env_config_dir_on_credentials_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(home.join(".ssh/sub")).unwrap();
        std::fs::create_dir_all(home.join(".config/oc")).unwrap();
        std::os::unix::fs::symlink(home.join(".ssh"), home.join("link")).unwrap();
        for (dir, bad) in [
            (".ssh", true),
            (".ssh/sub", true),
            ("link", true),
            (".aws", true),
            (".config/oc", false),
        ] {
            for (agent, var) in [
                (Agent::OpenCode, "OPENCODE_CONFIG_DIR"),
                (Agent::Claude, "CLAUDE_CONFIG_DIR"),
                (Agent::Dsh, "DSH_HOME"),
            ] {
                let got = temp_env::with_var(var, Some(home.join(dir)), || {
                    env_config_dir_on_credentials(agent, &home)
                });
                assert_eq!(got.is_some(), bad, "{var}={dir}");
            }
        }
        // An agent dir under a relocated XDG base, such as `~/.ssh/opencode`.
        for (base, bad) in [(".ssh", true), (".config", false)] {
            let got = temp_env::with_vars(
                [
                    ("XDG_DATA_HOME", Some(home.join(base))),
                    ("OPENCODE_CONFIG_DIR", None),
                ],
                || env_config_dir_on_credentials(Agent::OpenCode, &home),
            );
            assert_eq!(got.is_some(), bad, "XDG_DATA_HOME={base}");
        }
    }

    #[test]
    fn antigravity_config_dirs() {
        let home = Path::new("/Users/test");
        let dirs = Agent::Antigravity.config_dirs(home);
        assert_eq!(
            dirs.len(),
            2,
            "should have ~/.gemini config + antigravity-cli"
        );
        assert_eq!(dirs[0].path, home.join(".gemini/config"));
        assert!(dirs[0].write);
        assert_eq!(dirs[1].path, home.join(".gemini/antigravity-cli"));
        assert!(dirs[1].write);
        assert!(!dirs[0].process_exec && !dirs[0].map_exec);
        assert!(!dirs[1].process_exec && !dirs[1].map_exec);
    }

    /// `~/.copilot` moved out of the hand-written `emit_home_access` block and
    /// into `config_dirs`, which is what makes `host_persistence_denies` reach
    /// it at all — the denies are joined onto writable `config_dirs` entries,
    /// so with an empty list every Copilot entry would have been inert.
    #[test]
    fn copilot_config_dir_is_the_writable_dot_copilot_grant() {
        let home = Path::new("/Users/test");
        let dirs = Agent::Copilot.config_dirs(home);
        assert_eq!(dirs.len(), 1, "Copilot has exactly one config dir");
        assert_eq!(dirs[0].path, home.join(".copilot"));
        assert!(
            dirs[0].write,
            "session store and config are written all session"
        );
        assert!(
            dirs[0].map_exec,
            "native .node addons are dlopen'd from pkg/universal/*/prebuilds, \
             which Seatbelt gates with file-map-executable (Landlock ignores \
             map_exec — its EXECUTE is execve-only, #243)"
        );
        assert!(
            dirs[0].process_exec,
            "keeps the execve grant the hand-written rules carried; whether \
             Copilot needs it is #324's question, not this refactor's"
        );
    }

    #[test]
    fn opencode_auth_env_hints() {
        let hints = Agent::OpenCode.auth_env_hint();
        assert!(hints.contains(&"ANTHROPIC_API_KEY"));
        assert!(hints.contains(&"OPENAI_API_KEY"));
        assert!(hints.contains(&"AWS_BEARER_TOKEN_BEDROCK"));
        assert!(hints.contains(&"XAI_API_KEY"));
        assert!(hints.contains(&"MISTRAL_API_KEY"));
        assert!(hints.contains(&"DEEPSEEK_API_KEY"));
        assert!(hints.contains(&"GROQ_API_KEY"));
        assert!(hints.contains(&"CLOUDFLARE_API_TOKEN"));
        assert!(hints.contains(&"GITLAB_TOKEN"));
    }

    #[test]
    fn every_agent_declares_its_auth_model() {
        // The expectation comes from an EXHAUSTIVE match, not a pinned list: a
        // new agent variant stops compiling here until someone states its auth
        // model, so it cannot slip in uncovered. OAuth-first agents get no
        // "No API keys passed" warning (#187) — their credentials land on disk
        // or in the Keychain after an interactive login.
        fn expected_oauth_first(agent: Agent) -> bool {
            match agent {
                Agent::Copilot => true,     // GitHub device flow + Keychain
                Agent::OpenCode => true,    // /connect device flow -> auth.json
                Agent::Antigravity => true, // Google OAuth + keychain
                Agent::Claude => true,      // subscription OAuth token
                Agent::Pi => false,         // provider API keys only
                Agent::Goose => false,      // provider API keys in the keyring
                Agent::Dsh => false,        // DeepSeek API key from env or ~/.dsh/.env
                Agent::Shell => false,      // not an AI agent, no auth
            }
        }
        for &agent in Agent::ALL {
            let (agent, expected) = (agent, expected_oauth_first(agent));
            assert_eq!(
                agent.oauth_first(),
                expected,
                "{agent:?} auth model changed — update the docs and the startup \
                 auth hint in main.rs deliberately"
            );
            // Only OAuth-first agents can need the browser hint; a
            // non-OAuth-first agent claiming to need one would print a
            // login pointer to a login flow it does not have.
            if !expected {
                assert!(
                    !agent.oauth_needs_browser(),
                    "{agent:?} is not OAuth-first, so it cannot need a browser login"
                );
            }
            // The startup warning only fires for a non-OAuth-first agent, and
            // it prints `hints[0]` — so such an agent needs a hint to offer
            // (Shell excepted: it has no auth at all).
            if !expected && agent != Agent::Shell {
                assert!(
                    !agent.auth_env_hint().is_empty(),
                    "{agent:?} is not OAuth-first, so it needs an env hint to suggest"
                );
            }
        }
    }

    /// Every agent that wants the Keychain must state whether it has a
    /// substitute credential, and an empty answer must be a decision.
    ///
    /// Same shape as `every_agent_declares_its_auth_model`, for the same reason:
    /// the expectation is an EXHAUSTIVE match, so a new agent variant stops
    /// compiling here until someone says where its credential can be read
    /// without the login Keychain (#242). The two empty answers are not the
    /// same kind of empty and the comments say which is which — Copilot's is
    /// unprobed (#277), goose's is probed and negative.
    #[test]
    fn every_keychain_agent_states_its_substitute() {
        fn expected_substitutes(agent: Agent) -> &'static [&'static str] {
            match agent {
                // Probed in #277: see the comment in `keychain_substitute_env_vars`.
                Agent::Copilot => &["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"],
                // Probed and negative: goose re-reads and rewrites its keyring
                // mid-session for some providers, so a one-shot substitute
                // cannot be safe for all of them.
                Agent::Goose => &[],
                // File-based substitute instead, in `credential_outside_keychain_on`.
                Agent::Antigravity => &[],
                Agent::Claude => &["CLAUDE_CODE_OAUTH_TOKEN"],
                // Agents that never wanted the grant have nothing to trade.
                Agent::OpenCode | Agent::Pi | Agent::Dsh | Agent::Shell => &[],
            }
        }
        for &agent in Agent::ALL {
            assert_eq!(
                agent.keychain_substitute_env_vars(),
                expected_substitutes(agent),
                "{agent:?}'s Keychain substitute changed — update SECURITY.md's \
                 per-agent table and say what verified it"
            );
            if !agent.needs_keychain() {
                assert!(
                    agent.keychain_substitute_env_vars().is_empty(),
                    "{agent:?} offers a substitute for a grant it never gets"
                );
            }
        }
    }

    /// The extracted gh token must never reach a log line or a summary.
    #[test]
    fn gh_token_substitute_never_prints_its_token() {
        let secret = "gho_do_not_print_me";
        let sub = KeychainSubstitute::GhToken {
            var: "GH_TOKEN",
            token: SecretToken::new(secret.into()),
        };
        for shown in [
            format!("{sub:?}"),
            format!("{sub:#?}"),
            format!("{sub}"),
            format!("{:?}", SecretToken::new(secret.into())),
        ] {
            assert!(!shown.contains(secret), "token leaked: {shown}");
        }
        assert_eq!(sub.env_value(), Some(("GH_TOKEN", secret.to_string())));
    }

    #[test]
    fn antigravity_auth_env_hints() {
        assert!(
            Agent::Antigravity.auth_env_hint().is_empty(),
            "antigravity uses oauth/keychain auth, no env hints"
        );
    }

    #[test]
    fn antigravity_keychain_substitute_requires_complete_untrusted_token() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let cli_dir = home.join(".gemini/antigravity-cli");
        std::fs::create_dir_all(&cli_dir).unwrap();
        let token = cli_dir.join("antigravity-oauth-token");

        let check = |enabled: bool, macos: bool| {
            Agent::Antigravity.credential_outside_keychain_on(home, &[], enabled, macos)
        };

        // Missing file -> keep Keychain.
        assert_eq!(check(true, true), None);

        // Incomplete or invalid token -> keep Keychain.
        for bad in [
            "",
            "not json",
            "{}",
            r#"{"token":{}}"#,
            r#"{"token":"ya29.tok","auth_method":"gcp","project_id":"my-proj"}"#,
            r#"{"token":{"access_token":"ya29.tok"}}"#,
            r#"{"token":{"access_token":"ya29.tok"},"auth_method":"GCP","project_id":"my-proj"}"#,
            r#"{"token":{"access_token":"ya29.tok"},"auth_method":"gcp"}"#,
            r#"{"token":{"access_token":"ya29.tok"},"auth_method":"gcp","project_id":"  ","user_tier":""}"#,
        ] {
            std::fs::write(&token, bad).unwrap();
            assert_eq!(check(true, true), None, "accepted incomplete token: {bad}");
        }

        // Complete token (GCP with project_id/user_tier, consumer, or WIF) -> drop Keychain on macOS when enabled.
        for good in [
            r#"{"token":{"access_token":"ya29.tok","refresh_token":"1//ref"},"auth_method":"gcp","project_id":"my-proj"}"#,
            r#"{"token":{"refresh_token":"1//ref"},"auth_method":"gcp","user_tier":"standard"}"#,
            r#"{"token":{"access_token":"ya29.tok"},"auth_method":"consumer"}"#,
            r#"{"token":{"access_token":"ya29.tok"},"wif_provider":"projects/1/locations/global/workloadIdentityPools/p/providers/pr"}"#,
        ] {
            std::fs::write(&token, good).unwrap();
            assert_eq!(
                check(true, true),
                Some(KeychainSubstitute::File(token.clone())),
                "rejected valid token: {good}"
            );
            assert_eq!(check(false, true), None);
            assert_eq!(check(true, false), None);
        }

        // Planted symlink pointing at a valid token -> refused.
        let real = home.join("real-token.json");
        std::fs::write(
            &real,
            r#"{"token":{"access_token":"ya29.tok"},"auth_method":"gcp","project_id":"my-proj"}"#,
        )
        .unwrap();
        std::fs::remove_file(&token).unwrap();
        std::os::unix::fs::symlink(&real, &token).unwrap();
        assert_eq!(check(true, true), None, "must refuse planted symlink");
        std::fs::remove_file(&token).unwrap();

        // Planted directory -> refused.
        std::fs::create_dir(&token).unwrap();
        assert_eq!(check(true, true), None, "must refuse directory");
        std::fs::remove_dir(&token).unwrap();

        // Planted FIFO -> refused without blocking.
        crate::untrusted::tests::mkfifo(&token);
        let home_owned = home.to_path_buf();
        assert_eq!(
            crate::untrusted::tests::bounded(move || {
                Agent::Antigravity.credential_outside_keychain_on(&home_owned, &[], true, true)
            }),
            None,
            "must refuse planted FIFO without blocking"
        );
    }

    #[test]
    fn display_names() {
        assert_eq!(format!("{}", Agent::Copilot), "Copilot");
        assert_eq!(format!("{}", Agent::OpenCode), "OpenCode");
        assert_eq!(format!("{}", Agent::Antigravity), "Antigravity");
        assert_eq!(format!("{}", Agent::Pi), "Pi");
    }

    #[test]
    fn parse_pi_agent() {
        assert_eq!(Agent::from_str("pi").unwrap(), Agent::Pi);
        assert_eq!(Agent::from_str("Pi").unwrap(), Agent::Pi);
        assert_eq!(Agent::from_str("PI").unwrap(), Agent::Pi);
    }

    #[test]
    fn pi_binary_name() {
        assert_eq!(Agent::Pi.binary_name(), "pi");
    }

    #[test]
    fn pi_no_sea_extraction() {
        assert!(!Agent::Pi.needs_sea_extraction());
    }

    #[test]
    fn pi_no_extra_args() {
        assert!(Agent::Pi.extra_args().is_empty());
    }

    #[test]
    fn pi_no_keychain() {
        assert!(!Agent::Pi.needs_keychain());
    }

    #[test]
    fn pi_no_copilot_dir() {
        assert!(!Agent::Pi.needs_copilot_dir());
    }

    /// Pi's managed-binary dir must not sit inside a writable grant.
    ///
    /// H-13/H-05: `~/.pi/agent` used to be one `write: true` grant containing
    /// the exec-only `bin/`. Landlock unions a path with its ancestors and
    /// cannot subtract, so `bin/` came out writable AND executable — a
    /// contained agent overwrites the managed `rg`, and the user's next
    /// unsandboxed `pi` runs it. The root is read-only now and the write grants
    /// are the subdirectories Pi writes.
    #[test]
    fn pi_config_dirs_keep_bin_out_of_every_writable_grant() {
        let home = Path::new("/Users/test");
        let dirs = Agent::Pi.config_dirs(home);

        let root = &dirs[0];
        assert_eq!(root.path, home.join(".pi/agent"));
        assert!(!root.write, "the root grant must not be writable");
        assert!(!root.process_exec);
        assert!(
            root.write_files.contains(&"auth.json"),
            "files Pi rewrites in place stay writable: {:?}",
            root.write_files
        );

        let bin = dirs
            .iter()
            .find(|d| d.path == home.join(".pi/agent/bin"))
            .expect("~/.pi/agent/bin must still be granted");
        assert!(!bin.write);
        assert!(bin.process_exec, "managed fd/rg must still execute");

        // The property, not the list: nothing writable may contain bin/.
        for dir in dirs.iter().filter(|d| d.write) {
            assert!(
                !bin.path.starts_with(&dir.path),
                "{} is writable and contains the exec-only bin/ — Landlock \
                 unions the two into write+execute",
                dir.path.display()
            );
        }
        // Sessions still writable, or Pi cannot record a conversation.
        assert!(
            dirs.iter()
                .any(|d| d.write && d.path == home.join(".pi/agent/sessions")),
            "{dirs:?}"
        );
    }

    /// `~/.pi/agent/skills/` is inside no writable grant (navikt/copilot#858).
    ///
    /// It used to have one. A skill is what the agent is offered in the next
    /// session and it names the scripts that session runs, so it belongs with
    /// `extensions/`, `npm/` and `git/`: absent from the writable set *and* a
    /// `host_persistence_denies` entry. The grant is what matters on Linux —
    /// the deny needs bubblewrap, the missing grant does not.
    #[test]
    fn pi_skills_dir_is_inside_no_writable_grant() {
        let home = Path::new("/Users/test");
        let dirs = Agent::Pi.config_dirs(home);
        let skills = home.join(".pi/agent/skills");

        for dir in dirs.iter().filter(|d| d.write) {
            assert!(
                !skills.starts_with(&dir.path),
                "{} is writable and contains skills/ — an agent could rewrite                  the instructions its own next session is offered",
                dir.path.display()
            );
        }
        assert!(
            Agent::Pi.host_persistence_denies().contains(&"skills"),
            "the tail deny must hold too, so a user allow.write on              ~/.pi/agent cannot reopen it on macOS"
        );
    }

    /// Pi takes managed binaries from `tools/`, so it is held like `bin/`.
    #[test]
    fn pi_tools_dir_is_inside_no_writable_grant() {
        let home = Path::new("/Users/test");
        let tools = home.join(".pi/agent/tools");
        for dir in Agent::Pi.config_dirs(home).iter().filter(|d| d.write) {
            assert!(!tools.starts_with(&dir.path), "{}", dir.path.display());
        }
        assert!(Agent::Pi.host_persistence_denies().contains(&"tools"));
    }

    /// The load-bearing precondition for `create_dirs`: it grants `mkdir` of any
    /// new name, so where a create_dirs tree also holds an exec-only child, that
    /// child's name must already exist at launch — otherwise the agent could
    /// `mkdir` the name itself and turn it into an exec-only dir it controls.
    ///
    /// This runs `main.rs`'s exact pre-creation loop (`create_dir_all` over
    /// every `config_dirs` entry) against a temp home and asserts the exec-only
    /// child then exists on disk — its name is taken before the agent starts.
    /// Driven from the agent table so a future agent that pairs create_dirs with
    /// an exec-only child is covered. If this fails, pre-creation does NOT cover
    /// the child and the create_dirs design has a hole — do not relax the test.
    #[test]
    fn create_dirs_exec_only_children_are_pre_created() {
        crate::with_env_lock_no_xdg(|| {
            let tmp = tempfile::tempdir().expect("tempdir");
            let home = tmp.path();
            let mut checked = 0;
            for &agent in Agent::ALL {
                let dirs = agent.config_dirs(home);
                let create_roots: Vec<&AgentDir> =
                    dirs.iter().filter(|d| !d.create_dirs.is_empty()).collect();
                let exec_children: Vec<&AgentDir> = dirs
                    .iter()
                    .filter(|d| d.process_exec && !d.write)
                    .filter(|d| {
                        create_roots
                            .iter()
                            .any(|r| d.path != r.path && d.path.starts_with(&r.path))
                    })
                    .collect();
                if exec_children.is_empty() {
                    continue;
                }
                // main.rs's pre-creation loop, verbatim.
                for dir in &dirs {
                    if !dir.path.exists() {
                        let _ = std::fs::create_dir_all(&dir.path);
                    }
                }
                for child in exec_children {
                    checked += 1;
                    assert!(
                        child.path.is_dir(),
                        "{agent:?}: pre-creation did not create the exec-only child {} \
                     inside a create_dirs tree — the agent could mkdir the name \
                     itself",
                        child.path.display()
                    );
                }
            }
            // Pi is the current case; guard against the filter silently matching none.
            assert!(
                checked > 0,
                "expected at least Pi's ~/.pi/agent/bin to be an exec-only child of a \
             create_dirs tree"
            );
        });
    }

    #[test]
    fn pi_auth_env_hints() {
        let hints = Agent::Pi.auth_env_hint();
        assert!(hints.contains(&"ANTHROPIC_API_KEY"));
        assert!(hints.contains(&"ANTHROPIC_OAUTH_TOKEN"));
        assert!(hints.contains(&"OPENAI_API_KEY"));
        assert!(hints.contains(&"AWS_BEARER_TOKEN_BEDROCK"));
        assert!(hints.contains(&"GEMINI_API_KEY"));
        assert!(hints.contains(&"XAI_API_KEY"));
        assert!(hints.contains(&"MISTRAL_API_KEY"));
        assert!(hints.contains(&"DEEPSEEK_API_KEY"));
        assert!(hints.contains(&"GROQ_API_KEY"));
        assert!(hints.contains(&"HF_TOKEN"));
        assert!(hints.contains(&"OPENROUTER_API_KEY"));
    }

    #[test]
    fn unknown_agent_error_lists_antigravity_and_pi() {
        let err = Agent::from_str("nope").unwrap_err();
        assert!(
            err.contains("antigravity"),
            "error should mention antigravity: {err}"
        );
        assert!(err.contains("pi"), "error should mention pi: {err}");
        assert!(err.contains("claude"), "error should mention claude: {err}");
        assert!(err.contains("goose"), "error should mention goose: {err}");
    }

    /// `--agent gemini` / `sandbox.agent = "gemini"` worked until the agent was
    /// removed, so the error has to say that rather than "unknown agent".
    #[test]
    fn removed_gemini_agent_points_at_antigravity() {
        for name in ["gemini", "Gemini", "gem"] {
            let err = Agent::from_str(name).unwrap_err();
            assert!(err.contains("removed"), "{name}: {err}");
            assert!(err.contains("agy"), "{name}: {err}");
            assert!(err.contains("antigravity"), "{name}: {err}");
        }
    }

    #[test]
    fn parse_claude_agent() {
        assert_eq!(Agent::from_str("claude").unwrap(), Agent::Claude);
        assert_eq!(Agent::from_str("Claude").unwrap(), Agent::Claude);
        assert_eq!(Agent::from_str("cc").unwrap(), Agent::Claude);
        assert_eq!(Agent::from_str("claude-code").unwrap(), Agent::Claude);
    }

    #[test]
    fn claude_binary_name() {
        assert_eq!(Agent::Claude.binary_name(), "claude");
    }

    #[test]
    fn claude_display_name() {
        assert_eq!(format!("{}", Agent::Claude), "Claude Code");
    }

    #[test]
    fn claude_no_sea_extraction() {
        assert!(!Agent::Claude.needs_sea_extraction());
    }

    #[test]
    fn claude_no_extra_args() {
        assert!(Agent::Claude.extra_args().is_empty());
    }

    #[test]
    fn claude_needs_keychain() {
        // macOS stores the Claude Code OAuth token in the login Keychain
        assert!(Agent::Claude.needs_keychain());
    }

    #[test]
    fn claude_no_copilot_dir() {
        assert!(!Agent::Claude.needs_copilot_dir());
    }

    #[test]
    fn claude_config_dirs() {
        temp_env::with_var_unset("CLAUDE_CONFIG_DIR", || {
            let home = Path::new("/Users/test");
            let dirs = Agent::Claude.config_dirs(home);
            assert_eq!(dirs.len(), 2, "should have ~/.claude and ~/.claude.json");
            assert_eq!(dirs[0].path, home.join(".claude"));
            assert!(dirs[0].write, "~/.claude should be writable");
            assert!(!dirs[0].process_exec && !dirs[0].map_exec);
            assert_eq!(dirs[1].path, home.join(".claude.json"));
            assert!(dirs[1].write, "~/.claude.json should be writable");
        });
    }

    #[test]
    fn claude_config_dir_override() {
        temp_env::with_var("CLAUDE_CONFIG_DIR", Some("/custom/claude"), || {
            let home = Path::new("/Users/test");
            let dirs = Agent::Claude.config_dirs(home);
            assert_eq!(
                dirs.len(),
                1,
                "override collapses to the single custom root"
            );
            assert_eq!(dirs[0].path, PathBuf::from("/custom/claude"));
            assert!(dirs[0].write, "custom config dir should be writable");
            assert!(!dirs[0].process_exec && !dirs[0].map_exec);
        });
    }

    #[test]
    fn claude_config_dir_empty_falls_back_to_default() {
        temp_env::with_var("CLAUDE_CONFIG_DIR", Some(""), || {
            let home = Path::new("/Users/test");
            let dirs = Agent::Claude.config_dirs(home);
            assert_eq!(dirs.len(), 2, "empty override is ignored");
            assert_eq!(dirs[0].path, home.join(".claude"));
        });
    }

    // Audit C-02: CLAUDE_CONFIG_DIR is turned into a writable AgentDir with no
    // validation. `first_unsafe_agent_dir` is the veto that stops the grant from
    // reaching Landlock/Seatbelt. These assert against the resolved AgentDir set
    // config_dirs actually produces, not just the helper in isolation.

    #[test]
    fn claude_config_dir_at_filesystem_root_is_vetoed() {
        temp_env::with_var("CLAUDE_CONFIG_DIR", Some("/"), || {
            let home = Path::new("/Users/test");
            let dirs = Agent::Claude.config_dirs(home);
            // The vulnerable grant: a writable AgentDir over "/".
            assert_eq!(dirs.len(), 1);
            assert_eq!(dirs[0].path, PathBuf::from("/"));
            assert!(dirs[0].write, "the grant that C-02 is about is writable");
            // The veto catches it before it becomes an FsRule / subpath rule.
            let bad = first_unsafe_agent_dir(&dirs, home).expect("filesystem root must be vetoed");
            assert_eq!(bad.path, PathBuf::from("/"));
        });
    }

    #[test]
    fn claude_config_dir_at_home_is_vetoed() {
        temp_env::with_var("CLAUDE_CONFIG_DIR", Some("/Users/test"), || {
            let home = Path::new("/Users/test");
            let dirs = Agent::Claude.config_dirs(home);
            assert_eq!(dirs[0].path, PathBuf::from("/Users/test"));
            assert!(
                first_unsafe_agent_dir(&dirs, home).is_some(),
                "$HOME itself must be vetoed"
            );
        });
    }

    #[test]
    fn claude_config_dir_dedicated_subdir_is_allowed() {
        temp_env::with_var(
            "CLAUDE_CONFIG_DIR",
            Some("/Users/test/.config/claude-work"),
            || {
                let home = Path::new("/Users/test");
                let dirs = Agent::Claude.config_dirs(home);
                assert_eq!(
                    dirs[0].path,
                    PathBuf::from("/Users/test/.config/claude-work")
                );
                assert!(dirs[0].write);
                assert!(
                    first_unsafe_agent_dir(&dirs, home).is_none(),
                    "a dedicated subdirectory is a legitimate config dir"
                );
            },
        );
    }

    #[test]
    fn claude_config_dir_at_ancestor_of_home_is_vetoed() {
        // A parent of $HOME that is NOT in is_unsafe_root's enumerated root
        // list. Bare is_unsafe_root misses it; the ancestor check that
        // tool_override_path_is_safe adds is what catches it. Granting write
        // here would reach every sibling home under the ancestor.
        let home = Path::new("/Users/alice/sandbox/home");
        temp_env::with_var("CLAUDE_CONFIG_DIR", Some("/Users/alice/sandbox"), || {
            let dirs = Agent::Claude.config_dirs(home);
            assert_eq!(dirs[0].path, PathBuf::from("/Users/alice/sandbox"));
            assert!(
                !crate::is_unsafe_root(&dirs[0].path, home),
                "precondition: bare is_unsafe_root does NOT catch this ancestor"
            );
            assert!(
                first_unsafe_agent_dir(&dirs, home).is_some(),
                "an ancestor of $HOME must be vetoed even when not an enumerated root"
            );
        });
    }

    #[test]
    fn default_claude_config_dirs_pass_the_veto() {
        temp_env::with_var_unset("CLAUDE_CONFIG_DIR", || {
            let home = Path::new("/Users/test");
            let dirs = Agent::Claude.config_dirs(home);
            assert!(
                first_unsafe_agent_dir(&dirs, home).is_none(),
                "~/.claude and ~/.claude.json must never be vetoed"
            );
        });
    }

    // ── DeepSeek Harness home (DSH_HOME) ──────────────────────
    //
    // `DSH_HOME` is in `ENV_ALLOWLIST`, so the child resolves the override. The
    // grant must follow it: handing dsh a root the sandbox never opened leaves
    // it writing sessions and settings outside its writable set, with no error
    // naming the cause. `dsh_home` is the single resolver both sides use.

    #[test]
    fn dsh_config_dirs_default_root() {
        temp_env::with_var_unset("DSH_HOME", || {
            let home = Path::new("/Users/test");
            let dirs = Agent::Dsh.config_dirs(home);
            assert_eq!(dirs.len(), 1, "DSH keeps all user data under one root");
            assert_eq!(dirs[0].path, home.join(".dsh"));
            assert!(dirs[0].write, "the home root must stay writable");
            assert!(!dirs[0].process_exec && !dirs[0].map_exec);
        });
    }

    #[test]
    fn dsh_config_dirs_follow_the_override() {
        temp_env::with_var("DSH_HOME", Some("/custom/dsh"), || {
            let home = Path::new("/Users/test");
            let dirs = Agent::Dsh.config_dirs(home);
            assert_eq!(dirs.len(), 1);
            assert_eq!(dirs[0].path, PathBuf::from("/custom/dsh"));
            assert!(dirs[0].write);
        });
    }

    /// DSH's `expandHomePath` accepts `~` and `~/…`; the grant must expand the
    /// same way or it names a literal `~/…` directory that never exists.
    #[test]
    fn dsh_config_dirs_expand_tilde() {
        temp_env::with_var("DSH_HOME", Some("~/custom-dsh"), || {
            let home = Path::new("/Users/test");
            assert_eq!(
                Agent::Dsh.config_dirs(home)[0].path,
                home.join("custom-dsh")
            );
        });
        temp_env::with_var("DSH_HOME", Some("~"), || {
            let home = Path::new("/Users/test");
            assert_eq!(Agent::Dsh.config_dirs(home)[0].path, home);
        });
    }

    /// A blank override is "unset" to both DSH and cplt — never the cwd.
    #[test]
    fn dsh_config_dirs_blank_override_falls_back() {
        temp_env::with_var("DSH_HOME", Some("   "), || {
            let home = Path::new("/Users/test");
            assert_eq!(Agent::Dsh.config_dirs(home)[0].path, home.join(".dsh"));
        });
    }

    /// A relative value resolves against the cwd, matching Node's `path.resolve`
    /// in the harness. The grant is then absolute, not the literal relative path.
    #[test]
    fn dsh_config_dirs_resolve_relative_against_cwd() {
        temp_env::with_var("DSH_HOME", Some("relative-dsh"), || {
            let home = Path::new("/Users/test");
            let path = Agent::Dsh.config_dirs(home)[0].path.clone();
            assert!(path.is_absolute(), "got {path:?}");
            assert!(path.ends_with("relative-dsh"), "got {path:?}");
        });
    }

    /// Same C-02 veto as `CLAUDE_CONFIG_DIR`: a `DSH_HOME` at a system root or
    /// `$HOME` must be refused before it becomes a writable grant over the tree.
    #[test]
    fn dsh_config_dir_at_filesystem_root_is_vetoed() {
        temp_env::with_var("DSH_HOME", Some("/"), || {
            let home = Path::new("/Users/test");
            let dirs = Agent::Dsh.config_dirs(home);
            assert_eq!(dirs[0].path, PathBuf::from("/"));
            assert!(dirs[0].write, "the grant first_unsafe_agent_dir must veto");
            assert!(
                first_unsafe_agent_dir(&dirs, home).is_some(),
                "DSH_HOME=/ must be vetoed"
            );
        });
    }

    #[test]
    fn dsh_config_dir_at_home_is_vetoed() {
        temp_env::with_var("DSH_HOME", Some("/Users/test"), || {
            let home = Path::new("/Users/test");
            let dirs = Agent::Dsh.config_dirs(home);
            assert!(
                first_unsafe_agent_dir(&dirs, home).is_some(),
                "$HOME itself must be vetoed"
            );
        });
    }

    #[test]
    fn default_dsh_config_dir_passes_the_veto() {
        temp_env::with_var_unset("DSH_HOME", || {
            let home = Path::new("/Users/test");
            let dirs = Agent::Dsh.config_dirs(home);
            assert!(first_unsafe_agent_dir(&dirs, home).is_none());
        });
    }

    /// The grant above is only the same root the child resolves because
    /// `DSH_HOME` reaches it. Drop it from the allowlist and the override
    /// silently vanishes inside the sandbox again.
    #[test]
    fn dsh_home_reaches_the_sandbox_environment() {
        assert!(
            crate::sandbox::ENV_ALLOWLIST.contains(&"DSH_HOME"),
            "DSH_HOME must reach the child so dsh resolves the root cplt grants"
        );
    }

    /// The fish branch of `config_dirs`, asserted without touching `$SHELL`.
    ///
    /// It was asserted nowhere before: CI's `$SHELL` is bash, so
    /// `Agent::Shell.config_dirs()` returned an empty vec and
    /// `profile_denies_host_persistence_paths_for_every_agent` iterated it
    /// zero times. Renaming `fish` to `fishX` in the match left the whole
    /// suite green — the fish grants and every deny joined onto them were
    /// covered by nothing.
    #[test]
    fn shell_config_dirs_grants_both_fish_dirs() {
        let cfg = Path::new("/Users/test/.config");
        let data = Path::new("/Users/test/.local/share");

        let dirs = Agent::shell_config_dirs("fish", cfg, data);
        assert_eq!(
            dirs.iter().map(|d| d.path.clone()).collect::<Vec<_>>(),
            vec![cfg.join("fish"), data.join("fish")],
            "both fish dirs are granted, and the denies are joined onto both"
        );
        assert!(
            dirs.iter().all(|d| d.write),
            "fish needs write for fish_variables (config) and fish_history (data)"
        );
        assert!(
            dirs.iter().all(|d| !d.process_exec && !d.map_exec),
            "a shell config dir is never an exec grant"
        );

        // zsh keeps its startup files in $HOME, which is not granted at all.
        assert_eq!(
            Agent::shell_config_dirs("zsh", cfg, data)
                .iter()
                .map(|d| d.path.clone())
                .collect::<Vec<_>>(),
            vec![data.join("zsh")]
        );
        assert!(
            Agent::shell_config_dirs("bash", cfg, data).is_empty(),
            "an unhandled shell gets no grant rather than a guessed one"
        );
    }

    /// Every fish deny must land in a directory that is actually granted, or
    /// it is a string nothing enforces.
    #[test]
    fn every_fish_deny_lands_in_a_granted_fish_dir() {
        let cfg = Path::new("/Users/test/.config");
        let data = Path::new("/Users/test/.local/share");
        let dirs = Agent::shell_config_dirs("fish", cfg, data);
        let paths = Agent::Shell.host_persistence_paths(&dirs);

        for sub in Agent::Shell.host_persistence_denies() {
            assert!(
                paths.iter().any(|p| p.ends_with(sub)),
                "{sub} is denied but reaches no granted dir"
            );
        }
        // vendor_conf.d is sourced at every startup and is first in
        // $__fish_vendor_confdirs — the one that needs no user action at all.
        assert!(
            paths.contains(&data.join("fish/vendor_conf.d")),
            "the data dir's vendor_conf.d must be denied, got {paths:?}"
        );
    }

    #[test]
    fn claude_auth_env_hints() {
        let hints = Agent::Claude.auth_env_hint();
        assert!(hints.contains(&"ANTHROPIC_API_KEY"));
        assert!(hints.contains(&"ANTHROPIC_AUTH_TOKEN"));
        assert!(hints.contains(&"CLAUDE_CODE_OAUTH_TOKEN"));
        assert!(hints.contains(&"CLAUDE_CODE_USE_BEDROCK"));
        assert!(hints.contains(&"CLAUDE_CODE_USE_VERTEX"));
    }

    #[test]
    fn claude_not_auto_detected() {
        // Claude is explicit-only; auto_detect must never return it.
        // (We can't easily fake PATH here, but the detection loop has no
        // claude branch — this guards against a regression in intent.)
        assert_ne!(Agent::auto_detect(), Some(Agent::Claude));
    }

    #[test]
    fn parse_goose_agent() {
        assert_eq!(Agent::from_str("goose").unwrap(), Agent::Goose);
        assert_eq!(Agent::from_str("Goose").unwrap(), Agent::Goose);
        assert_eq!(Agent::from_str("GOOSE").unwrap(), Agent::Goose);
    }

    #[test]
    fn goose_binary_and_display_name() {
        assert_eq!(Agent::Goose.binary_name(), "goose");
        assert_eq!(format!("{}", Agent::Goose), "goose");
    }

    #[test]
    fn goose_no_sea_extraction_or_extra_args() {
        assert!(!Agent::Goose.needs_sea_extraction());
        assert!(Agent::Goose.extra_args().is_empty());
    }

    #[test]
    fn goose_needs_keychain() {
        // goose stores provider secrets in the login Keychain by default.
        assert!(Agent::Goose.needs_keychain());
    }

    #[test]
    fn goose_no_copilot_dir() {
        assert!(!Agent::Goose.needs_copilot_dir());
    }

    #[test]
    fn goose_not_auto_detected() {
        // goose is explicit-only; auto_detect must never return it.
        assert_ne!(Agent::auto_detect(), Some(Agent::Goose));
    }

    #[test]
    fn goose_config_dirs_xdg_default() {
        // Wrapped: config_dirs reads XDG_*, so an unwrapped test fails on a
        // machine that sets them.
        temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", None::<&str>),
                ("XDG_DATA_HOME", None),
                ("XDG_STATE_HOME", None),
            ],
            || {
                let home = Path::new("/Users/test");
                let dirs = Agent::Goose.config_dirs(home);
                assert_eq!(dirs.len(), 3, "config + data + state, no cache dir");
                let config_dir = dirs
                    .iter()
                    .find(|d| d.path == home.join(".config/goose"))
                    .expect("~/.config/goose");
                let data_dir = dirs
                    .iter()
                    .find(|d| d.path == home.join(".local/share/goose"))
                    .expect("~/.local/share/goose");
                let state_dir = dirs
                    .iter()
                    .find(|d| d.path == home.join(".local/state/goose"))
                    .expect("~/.local/state/goose");
                for d in [data_dir, state_dir] {
                    assert!(d.write, "{:?} should be writable", d.path);
                }
                for d in [config_dir, data_dir, state_dir] {
                    assert!(!d.process_exec && !d.map_exec);
                }
            },
        );
    }

    /// `--name ""` is not a session goose can select. Without the emptiness
    /// filter it emits `session --name ""`, turning a bare run into one goose
    /// rejects. `--resume=""` is already filtered the same way.
    #[test]
    fn goose_ignores_an_empty_session_name() {
        assert!(
            Agent::Goose
                .session_args(None, false, Some(""), false)
                .is_empty(),
            "an empty --name must not produce a session subcommand"
        );
        assert_eq!(
            Agent::Goose.session_args(None, false, Some("work"), false),
            vec!["session", "--name", "work"],
            "a real name still selects by name"
        );
    }

    #[test]
    fn goose_config_dir_is_not_writable() {
        // config.yaml's `extensions:` entries name a `cmd` goose spawns on every
        // session start, so a writable ~/.config/goose is a host-persistence
        // vector: the sandboxed agent plants an extension, it runs unsandboxed
        // on the user's next launch. No write_files carve-out either — goose
        // rewrites those files by rename, which needs directory write.
        // Guarded: `config_dirs` reads XDG_CONFIG_HOME, and `temp_env` mutates
        // the real process environment, so an unguarded read here races every
        // other test in this binary that sets it. On a runner with
        // XDG_CONFIG_HOME pointing somewhere without "config" in the path, the
        // `find` returns None and this panics — which is how it failed CI once
        // there were enough tests to change the scheduling.
        temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", None::<&str>),
                ("XDG_DATA_HOME", None),
                ("XDG_STATE_HOME", None),
            ],
            || {
                let dirs = Agent::Goose.config_dirs(Path::new("/Users/test"));
                let config_dir = dirs
                    .iter()
                    .find(|d| {
                        d.path.ends_with("goose") && d.path.to_string_lossy().contains("config")
                    })
                    .expect("goose config dir");
                assert!(!config_dir.write, "goose config dir must stay read-only");
                assert!(
                    config_dir.write_files.is_empty(),
                    "no write_files carve-out: goose writes config.yaml by rename, \
                     which needs directory write and would reopen the vector"
                );
            },
        );
    }

    #[test]
    fn goose_config_dirs_respect_xdg() {
        temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", Some("/xdg/cfg")),
                ("XDG_DATA_HOME", Some("/xdg/data")),
                ("XDG_STATE_HOME", Some("/xdg/state")),
            ],
            || {
                let dirs = Agent::Goose.config_dirs(Path::new("/Users/test"));
                let paths: Vec<_> = dirs.iter().map(|d| d.path.clone()).collect();
                assert!(paths.contains(&PathBuf::from("/xdg/cfg/goose")));
                assert!(paths.contains(&PathBuf::from("/xdg/data/goose")));
                assert!(paths.contains(&PathBuf::from("/xdg/state/goose")));
            },
        );
    }

    /// #796: v1 keeps the whole host state dir writable; v2 loses it (its
    /// history file is granted by `opencode_v2::prepare`).
    #[test]
    fn opencode_state_dir_grant_is_v1_only() {
        temp_env::with_vars(
            [
                ("XDG_STATE_HOME", Some("/xdg/state")),
                ("OPENCODE_CONFIG_DIR", None),
            ],
            || {
                let state = PathBuf::from("/xdg/state/opencode");
                let mut dirs = Agent::OpenCode.config_dirs(Path::new("/Users/test"));
                assert!(dirs.iter().any(|d| d.path == state && d.write), "v1");
                let before = dirs.len();
                drop_opencode_v2_state_dir(&mut dirs, Path::new("/Users/test"));
                assert!(!dirs.iter().any(|d| d.path.starts_with(&state)), "v2");
                assert_eq!(dirs.len(), before - 1, "nothing else dropped");
            },
        );
        // State and data in one dir: the data grant v2 needs stays.
        temp_env::with_vars(
            [
                ("XDG_STATE_HOME", Some("/xdg/same")),
                ("XDG_DATA_HOME", Some("/xdg/same")),
                ("OPENCODE_CONFIG_DIR", None),
            ],
            || {
                let mut dirs = Agent::OpenCode.config_dirs(Path::new("/Users/test"));
                let before = dirs.len();
                drop_opencode_v2_state_dir(&mut dirs, Path::new("/Users/test"));
                assert_eq!(dirs.len(), before);
                let same = Path::new("/xdg/same/opencode");
                assert!(dirs.iter().any(|d| d.path == same && d.write));
            },
        );
    }

    #[test]
    fn goose_auth_env_hints() {
        let hints = Agent::Goose.auth_env_hint();
        assert!(hints.contains(&"ANTHROPIC_API_KEY"));
        assert!(hints.contains(&"OPENAI_API_KEY"));
        assert!(hints.contains(&"DATABRICKS_HOST"));
        assert!(hints.contains(&"DATABRICKS_TOKEN"));
        assert!(hints.contains(&"OPENROUTER_API_KEY"));
    }

    #[test]
    fn session_args_goose() {
        // Verified against goose 1.48.0: the flags belong to the `session`
        // SUBCOMMAND — top-level `goose --resume` is rejected by clap — so
        // every translation has to lead with `session`.

        // --resume=ID selects a session by id; --session-id requires --resume.
        assert_eq!(
            Agent::Goose.session_args(Some("sess1"), false, None, false),
            vec!["session", "--resume", "--session-id", "sess1"]
        );
        // Bare --resume resumes the most recent session.
        assert_eq!(
            Agent::Goose.session_args(Some(""), false, None, false),
            vec!["session", "--resume"]
        );
        // --continue is the same thing: goose has no separate continue flag.
        assert_eq!(
            Agent::Goose.session_args(None, true, None, false),
            vec!["session", "--resume"]
        );
        // --name alone starts (or reuses) a named session; --remote is dropped.
        assert_eq!(
            Agent::Goose.session_args(None, false, Some("x"), true),
            vec!["session", "--name", "x"]
        );
        // --name and --session-id are in the same mutually exclusive clap
        // group, so an explicit id wins and --name is never emitted twice.
        assert_eq!(
            Agent::Goose.session_args(Some("sess1"), false, Some("x"), false),
            vec!["session", "--resume", "--session-id", "sess1"]
        );
        // Nothing to translate: bare `goose` already starts a session, so no
        // subcommand is injected and `-- <args>` reach goose unprefixed.
        assert!(
            Agent::Goose
                .session_args(None, false, None, false)
                .is_empty()
        );
    }

    /// The hosts Claude Code needs must survive the matcher the proxy
    /// actually uses, not merely appear in the const (#218).
    #[test]
    fn claude_allowlist_admits_the_hosts_claude_code_needs() {
        let domains: Vec<String> = Agent::Claude
            .default_allowed_domains()
            .iter()
            .map(ToString::to_string)
            .collect();
        for host in [
            "api.anthropic.com",
            "claude.ai",
            "claude.com",
            // Covered by the bare `claude.com` entry through the matcher's
            // subdomain rule; this is the host OAuth token refresh needs.
            "platform.claude.com",
            "code.claude.com",
            "downloads.claude.ai",
            "mcp-proxy.anthropic.com",
        ] {
            assert!(
                crate::proxy::is_domain_match(host, &domains),
                "claude allowlist must admit {host}"
            );
        }
        // Still fail-closed: the list is not a blanket grant of anthropic.com,
        // and the hosts deliberately left out stay out.
        for host in [
            "evil.com",
            "storage.googleapis.com",
            "browser-intake-us5-datadoghq.com",
        ] {
            assert!(
                !crate::proxy::is_domain_match(host, &domains),
                "claude allowlist must not admit {host}"
            );
        }
        // Bare domains only — the matcher does the subdomain work, a literal
        // `*.` entry would never match.
        assert!(domains.iter().all(|d| !d.contains('*')));
    }

    #[test]
    fn copilot_default_allowed_domains_matches_issue_52() {
        let domains = Agent::Copilot.default_allowed_domains();
        // 6 GitHub Copilot infra domains + 26 package registries = 32.
        assert_eq!(domains.len(), 32, "copilot list: infra + registries");
        // GitHub Copilot infrastructure (bare forms of the issue's wildcards).
        for d in [
            "githubcopilot.com",
            "api.github.com",
            "github.com",
            "copilot-proxy.githubusercontent.com",
            "actions.githubusercontent.com",
            "default.exp2.cds.s9ch.io",
        ] {
            assert!(domains.contains(&d), "copilot infra must include {d}");
        }
        // Package registries.
        for d in [
            "registry.npmjs.org",
            "registry.yarnpkg.com",
            "repo.maven.apache.org",
            "plugins.gradle.org",
            "plugins-artifacts.gradle.org",
            "services.gradle.org",
            "crates.io",
            "static.crates.io",
            "pypi.org",
            "files.pythonhosted.org",
            "packages.confluent.io",
            "jitpack.io",
            "npm.pkg.github.com",
            "maven.pkg.github.com",
            "proxy.golang.org",
            "sum.golang.org",
            "pkg-npm.githubusercontent.com",
            "github-registry-files.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "codeload.github.com",
            "raw.githubusercontent.com",
            "nodejs.org",
            "ghcr.io",
            "pkg-containers.githubusercontent.com",
            "maven.google.com",
            "dl.google.com",
        ] {
            assert!(domains.contains(&d), "copilot list must include {d}");
        }
        // No glob syntax — the proxy matcher does exact/subdomain matching only.
        assert!(
            domains.iter().all(|d| !d.contains('*')),
            "default domains must be bare (no wildcard syntax)"
        );
    }

    #[test]
    fn copilot_default_domains_cover_subdomains_via_matcher() {
        // The bare `githubcopilot.com` entry must cover `*.githubcopilot.com`
        // through the proxy's subdomain matcher — this is the contract that lets
        // us drop the issue's `*.` prefix.
        let domains: Vec<String> = Agent::Copilot
            .default_allowed_domains()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(crate::proxy::is_domain_match(
            "api.githubcopilot.com",
            &domains
        ));
        assert!(crate::proxy::is_domain_match(
            "run.actions.githubusercontent.com",
            &domains
        ));
        assert!(crate::proxy::is_domain_match("github.com", &domains));
        assert!(!crate::proxy::is_domain_match("evil.com", &domains));

        // Copilot's MCP hosts, read out of the shipped CLI 1.0.83. The registry
        // is verified at startup and the built-in `github-mcp-server` is a
        // remote server, so both are on the path to a working session — and
        // both ride existing entries rather than entries of their own. Narrowing
        // the bare `github.com` entry to `api.github.com` would silently take
        // the registry away, which is what these pin.
        for host in [
            "api.mcp.github.com",
            "api.githubcopilot.com",
            "api.enterprise.githubcopilot.com",
        ] {
            assert!(
                crate::proxy::is_domain_match(host, &domains),
                "Copilot reaches {host} for MCP; the default allowlist must cover it"
            );
        }
    }

    #[test]
    fn antigravity_default_domains_include_google_and_own_domain() {
        let domains = Agent::Antigravity.default_allowed_domains();
        // Google AI infra...
        assert!(domains.contains(&"generativelanguage.googleapis.com"));
        assert!(domains.contains(&"accounts.google.com"));
        // ...plus Antigravity's own domain.
        assert!(
            domains.contains(&"antigravity.google"),
            "Antigravity must include its own domain"
        );
        assert!(domains.contains(&"registry.npmjs.org"));
    }

    #[test]
    fn claude_default_domains_include_anthropic_and_registry() {
        let domains = Agent::Claude.default_allowed_domains();
        assert!(
            domains.contains(&"api.anthropic.com"),
            "Claude must include the Anthropic API endpoint"
        );
        assert!(domains.contains(&"claude.ai"));
        assert!(domains.contains(&"statsig.anthropic.com"));
        assert!(domains.contains(&"registry.npmjs.org"));
    }

    #[test]
    fn opencode_default_domains_include_own_infra_only() {
        let domains = Agent::OpenCode.default_allowed_domains();
        assert!(
            domains.contains(&"opencode.ai"),
            "OpenCode must include its own infra"
        );
        assert!(domains.contains(&"models.dev"));
        assert!(domains.contains(&"registry.npmjs.org"));
        // OpenCode is provider-agnostic: no provider LLM domain is baked in.
        assert!(
            !domains.contains(&"api.anthropic.com")
                && !domains.contains(&"generativelanguage.googleapis.com"),
            "OpenCode must not assume a specific model provider"
        );
    }

    /// #609: only a `github-copilot` entry in OpenCode's credential store adds
    /// the Copilot hosts. Other providers, a malformed file or a value that
    /// merely mentions Copilot add nothing.
    #[test]
    fn opencode_provider_domains_only_for_connected_copilot() {
        let copilot = opencode_provider_domains(
            r#"{"github-copilot":{"type":"oauth","refresh":"gho_x","access":"tid=x","expires":0}}"#,
        );
        assert_eq!(copilot, COPILOT_INFRA_DOMAINS.to_vec());
        for body in [
            r#"{"github-copilot":{"type":"oauth","refresh":"gho_x","access":"tid=x","expires":0,"enterpriseUrl":"github.example.com"}}"#,
            r#"{"anthropic":{"type":"api"}}"#,
            r#"{"anthropic":{"note":"github-copilot"}}"#,
            r#"{"github-copilot-enterprise":{"type":"oauth"}}"#,
            "not json",
            "",
        ] {
            assert!(opencode_provider_domains(body).is_empty(), "{body}");
        }
    }

    /// #695: the host login is added only where the user has no Copilot login
    /// of their own, and every other provider survives the swap.
    #[test]
    fn opencode_auth_overlay_keeps_other_providers_and_existing_logins() {
        let fresh = opencode_auth_overlay(None, "tok").expect("no store");
        let v: serde_json::Value = serde_json::from_str(&fresh).expect("json");
        assert_eq!(v["github-copilot"]["access"], "tok");
        assert_eq!(v["github-copilot"]["refresh"], "tok");
        assert_eq!(v["github-copilot"]["expires"], 0);

        let merged =
            opencode_auth_overlay(Some(r#"{"anthropic":{"type":"api","key":"k"}}"#), "tok")
                .expect("other provider");
        let v: serde_json::Value = serde_json::from_str(&merged).expect("json");
        assert_eq!(v["anthropic"]["key"], "k");
        assert_eq!(v["github-copilot"]["type"], "oauth");

        for body in [
            r#"{"github-copilot":{"type":"oauth","access":"own"}}"#,
            r#"{"github-copilot":{"enterpriseUrl":"ghe.example.com"}}"#,
            "not json",
            "[]",
            "",
        ] {
            assert!(opencode_auth_overlay(Some(body), "tok").is_none(), "{body}");
        }
    }

    /// #710: v2's login lives in opencode.db's credential table.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn opencode_db_copilot_login_is_detected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("opencode.db");
        assert!(!opencode_db_has_copilot(&db));
        let sql = |q: &str| {
            assert!(
                std::process::Command::new("/usr/bin/sqlite3")
                    .arg(&db)
                    .arg(q)
                    .status()
                    .expect("sqlite3")
                    .success()
            );
        };
        sql("CREATE TABLE credential (integration_id TEXT, value TEXT)");
        sql(r#"INSERT INTO credential VALUES ('anthropic', '{"type":"key"}')"#);
        assert!(!opencode_db_has_copilot(&db));
        sql(
            r#"INSERT INTO credential VALUES ('github-copilot', '{"type":"oauth","metadata":{"enterpriseUrl":"x"}}')"#,
        );
        assert!(!opencode_db_has_copilot(&db));
        sql(r#"INSERT INTO credential VALUES ('github-copilot', '{"type":"oauth"}')"#);
        assert!(opencode_db_has_copilot(&db));
        // Agent-writable: a symlink to a real db is not followed (#716).
        let link = tmp.path().join("link.db");
        std::os::unix::fs::symlink(&db, &link).unwrap();
        assert!(!opencode_db_has_copilot(&link));
    }

    /// #695: a configured gh adds the Copilot hosts only when the overlay
    /// would apply.
    #[test]
    fn provider_domains_follow_the_host_login() {
        let tmp = tempfile::tempdir().expect("tempdir");
        temp_env::with_var("XDG_DATA_HOME", None::<&str>, || {
            assert!(
                Agent::OpenCode
                    .provider_domains(tmp.path(), true)
                    .contains(&"githubcopilot.com")
            );
            assert!(
                Agent::OpenCode
                    .provider_domains(tmp.path(), false)
                    .is_empty()
            );
            let dir = tmp.path().join(".local/share/opencode");
            std::fs::create_dir_all(&dir).expect("mkdir");
            std::fs::write(
                dir.join("auth.json"),
                r#"{"github-copilot":{"enterpriseUrl":"x"}}"#,
            )
            .expect("write");
            assert!(
                Agent::OpenCode
                    .provider_domains(tmp.path(), true)
                    .is_empty()
            );
        });
    }

    /// #609: the file is found in the XDG data dir, and only OpenCode reads it.
    #[test]
    fn provider_domains_reads_opencode_auth_json_from_data_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join(".local/share/opencode");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("auth.json"), r#"{"github-copilot":{}}"#).expect("write");
        temp_env::with_var("XDG_DATA_HOME", None::<&str>, || {
            assert!(
                Agent::OpenCode
                    .provider_domains(tmp.path(), false)
                    .contains(&"githubcopilot.com")
            );
            assert!(
                Agent::Copilot
                    .provider_domains(tmp.path(), false)
                    .is_empty()
            );
            assert!(Agent::Pi.provider_domains(tmp.path(), false).is_empty());
        });
        temp_env::with_var("XDG_DATA_HOME", Some("/nonexistent-cplt-609"), || {
            assert!(
                Agent::OpenCode
                    .provider_domains(tmp.path(), false)
                    .is_empty()
            );
        });
        // Relative and empty values are ignored, not resolved against the cwd.
        for bad in ["", "relative-data"] {
            temp_env::with_var("XDG_DATA_HOME", Some(bad), || {
                assert!(
                    Agent::OpenCode
                        .provider_domains(tmp.path(), false)
                        .contains(&"githubcopilot.com"),
                    "{bad:?}"
                );
            });
        }
        // No usable HOME and no XDG_DATA_HOME: nothing, not a cwd-relative
        // path. The relative home below resolves to `tmp` from the cwd, so a
        // missing guard would find the file.
        let cwd = std::env::current_dir().expect("cwd");
        let mut relative_home = PathBuf::new();
        for _ in cwd.components().skip(1) {
            relative_home.push("..");
        }
        relative_home.push(tmp.path().strip_prefix("/").expect("absolute tmp"));
        temp_env::with_var("XDG_DATA_HOME", None::<&str>, || {
            assert!(
                Agent::OpenCode
                    .provider_domains(Path::new(""), false)
                    .is_empty()
            );
            assert!(
                Agent::OpenCode
                    .provider_domains(&relative_home, false)
                    .is_empty()
            );
        });
    }

    /// #609: the auth file sits in a dir the sandboxed agent can write, so a
    /// planted FIFO, device symlink or huge file must not hang or bloat the
    /// next launch; each is skipped.
    /// Pre-existing leak: a symlinked auth.json (agent-writable data dir)
    /// pointing at another host JSON must not reach OPENCODE_AUTH_CONTENT.
    #[test]
    fn opencode_host_login_refuses_symlinked_auth_json() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join(".local/share/opencode");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let secret = tmp.path().join("adc.json");
        std::fs::write(&secret, r#"{"client_secret":"s3cret"}"#).unwrap();
        std::os::unix::fs::symlink(&secret, dir.join("auth.json")).unwrap();
        let got = temp_env::with_var("XDG_DATA_HOME", None::<&str>, || {
            opencode_host_login(tmp.path(), "tok", None)
        });
        assert!(got.is_none(), "handed over through a symlink: {got:?}");
        std::fs::remove_file(dir.join("auth.json")).unwrap();
        std::fs::hard_link(&secret, dir.join("auth.json")).unwrap();
        let got = temp_env::with_var("XDG_DATA_HOME", None::<&str>, || {
            opencode_host_login(tmp.path(), "tok", None)
        });
        assert!(got.is_none(), "handed over through a hard link: {got:?}");
    }

    /// #1057: the store's parent must not be agent-writable, and the store
    /// dir must not be a link. Judged by the real policy predicate.
    #[test]
    fn opencode_auth_store_refuses_writable_parent_and_symlinked_store() {
        use crate::sandbox::{FsAccess, FsRule, LandlockPolicy};
        let tmp = tempfile::tempdir().expect("tempdir");
        let t = std::fs::canonicalize(tmp.path()).unwrap();
        let (home, proj) = (t.join("home"), t.join("proj"));
        let data = proj.join("data");
        std::fs::create_dir_all(data.join("opencode")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(data.join("opencode/auth.json"), "{}").unwrap();
        let policy = |grant: &Path| LandlockPolicy {
            fs_rules: vec![FsRule {
                nofollow: false,
                path: grant.to_path_buf(),
                access: FsAccess {
                    read: true,
                    write: true,
                    execute: false,
                    ioctl: false,
                    create_dirs: false,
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
        let refusal = |grant: &Path, xdg: &Path| {
            let p = policy(grant);
            temp_env::with_var("XDG_DATA_HOME", Some(xdg), || {
                opencode_auth_store_refusal(&home, |q| {
                    crate::check::writable_tree_on_path(&p, &home, q).map(|(_, t)| t)
                })
            })
        };
        // Only the store dir writable (the default): fine.
        assert_eq!(refusal(&data.join("opencode"), &data), None);
        // The XDG base inside a writable project: refused, names the grant.
        let why = refusal(&proj, &data).expect("writable parent refused");
        assert!(why.contains(proj.to_str().unwrap()), "{why}");

        // A symlinked store dir, nothing writable on the way.
        let elsewhere = t.join("xdg");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(data.join("opencode"), elsewhere.join("opencode")).unwrap();
        let why = refusal(&t.join("unrelated"), &elsewhere).expect("symlinked store refused");
        assert!(why.contains("symlink"), "{why}");

        // A symlinked parent planted under a writable grant: data_link -> data.
        let link = proj.join("data_link");
        std::os::unix::fs::symlink(&data, &link).unwrap();
        assert!(
            refusal(&proj, &link).is_some(),
            "symlinked parent under a grant accepted"
        );

        // A refusal skips the read entirely.
        assert!(opencode_host_login(&home, "tok", Some("x")).is_none());
    }

    #[test]
    fn provider_domains_skips_non_regular_and_oversize_auth_json() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join(".local/share/opencode");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let auth = dir.join("auth.json");
        let read = || {
            temp_env::with_var("XDG_DATA_HOME", None::<&str>, || {
                Agent::OpenCode.provider_domains(tmp.path(), false)
            })
        };

        let fifo = std::ffi::CString::new(auth.as_os_str().as_encoded_bytes()).expect("cstr");
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0, "mkfifo");
        assert!(read().is_empty(), "FIFO, no writer");
        // A FIFO with valid JSON waiting in it is refused too: hold a reader
        // open so the data stays buffered after the writer closes.
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            let _reader = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&auth)
                .expect("open fifo reader");
            let mut writer = std::fs::OpenOptions::new()
                .write(true)
                .open(&auth)
                .expect("open fifo writer");
            writer
                .write_all(br#"{"github-copilot":{}}"#)
                .expect("write fifo");
            drop(writer);
            assert!(read().is_empty(), "FIFO with data");
        }
        std::fs::remove_file(&auth).expect("rm fifo");

        std::os::unix::fs::symlink("/dev/zero", &auth).expect("symlink");
        assert!(read().is_empty(), "/dev/zero symlink");
        std::fs::remove_file(&auth).expect("rm symlink");

        let body = r#"{"github-copilot":{}}"#;
        let pad = " ".repeat(SMALL_FILE_LIMIT as usize + 1 - body.len());
        std::fs::write(&auth, format!("{body}{pad}")).expect("write big");
        assert!(read().is_empty(), "oversize");

        std::fs::write(&auth, body).expect("write small");
        assert!(read().contains(&"githubcopilot.com"), "regular");
    }

    /// DSH ships one adapter, `dsh-llm-deepseek`, whose default `PUBLIC_BASE_URL`
    /// is `https://api.deepseek.com`. The generic all-agent test only checks that
    /// the list is non-empty and glob-free, so it would pass with the entry
    /// misspelled or dropped; this pins the domain and that it reaches the
    /// proxy's decision, the way the Copilot registry test does.
    #[test]
    fn dsh_default_domains_include_deepseek_and_nothing_else() {
        let domains = Agent::Dsh.default_allowed_domains();
        assert!(
            domains.contains(&"deepseek.com"),
            "DSH must include the DeepSeek API domain"
        );
        assert!(domains.contains(&"registry.npmjs.org"));
        assert!(
            !domains.contains(&"api.anthropic.com") && !domains.contains(&"api.openai.com"),
            "DSH must not assume another provider's endpoint"
        );

        let policy = crate::proxy::NetPolicy {
            allowed_ports: vec![443],
            allowed_domains: domains.iter().map(|d| (*d).to_string()).collect(),
            allowlist_active: true,
            ..Default::default()
        };
        assert_eq!(
            crate::proxy::classify_connect(&policy, "api.deepseek.com", 443),
            crate::proxy::NetVerdict::Allowed,
            "the adapter's default host must be reachable under the allowlist"
        );
        assert_eq!(
            crate::proxy::classify_connect(&policy, "evil.example.com", 443),
            crate::proxy::NetVerdict::BlockedAllowlist,
            "an unrelated host must stay blocked"
        );
    }

    /// The two registries added for JVM builds must be on every agent's base
    /// list AND survive the proxy's own gate order, not merely appear in a Vec.
    #[test]
    fn confluent_and_jitpack_reach_the_proxy_decision() {
        for agent in [Agent::Copilot, Agent::Claude, Agent::Goose] {
            let domains = agent.default_allowed_domains();
            let policy = crate::proxy::NetPolicy {
                allowed_ports: vec![443],
                allowed_domains: domains.iter().map(|d| (*d).to_string()).collect(),
                allowlist_active: true,
                ..Default::default()
            };
            for host in [
                "packages.confluent.io",
                "jitpack.io",
                "repo.maven.apache.org",
            ] {
                assert!(
                    domains.contains(&host),
                    "{agent:?} default allowlist must contain {host}"
                );
                assert_eq!(
                    crate::proxy::classify_connect(&policy, host, 443),
                    crate::proxy::NetVerdict::Allowed,
                    "{agent:?}: {host} must be allowed under --default-allowlist"
                );
            }
            assert_eq!(
                crate::proxy::classify_connect(&policy, "repo.adeo.no", 443),
                crate::proxy::NetVerdict::BlockedAllowlist,
                "NAV's internal Nexus must stay off the shared base list"
            );
            assert_eq!(
                crate::proxy::classify_connect(
                    &policy,
                    "github-package-registry-mirror.gc.nav.no",
                    443
                ),
                crate::proxy::NetVerdict::BlockedAllowlist,
                "the NAV mirror is documented configuration, not a default"
            );
        }
    }

    #[test]
    fn goose_gets_registry_base_only() {
        // Observed with goose 1.48.0 on 2026-09-03 via `--observe-domains`: a
        // full session contacted only the configured provider, no goose-owned
        // host. Keep the list at the registry base until someone observes one.
        let domains = Agent::Goose.default_allowed_domains();
        assert_eq!(
            domains.len(),
            PACKAGE_REGISTRY_DOMAINS.len(),
            "goose has no observed own-infra domain; do not fabricate one"
        );
        assert!(domains.contains(&"registry.npmjs.org"));
        // Never contacted by goose 1.48.0; its docs moved to goose-docs.ai.
        assert!(!domains.contains(&"block.github.io"));
        // goose is provider-agnostic: no provider LLM domain is baked in.
        assert!(
            !domains.contains(&"api.anthropic.com")
                && !domains.contains(&"generativelanguage.googleapis.com"),
            "goose must not assume a specific model provider"
        );
    }

    #[test]
    fn pi_and_shell_get_registry_base_only() {
        // Pi's infra is not yet documented; Shell is not an AI agent. Both get
        // only the shared package-registry base (26 domains).
        for agent in [Agent::Pi, Agent::Shell] {
            let domains = agent.default_allowed_domains();
            assert_eq!(domains.len(), 26, "{agent:?} gets registry base only");
            assert!(domains.contains(&"registry.npmjs.org"));
            assert!(
                !domains.contains(&"githubcopilot.com"),
                "{agent:?} must not get Copilot infra"
            );
        }
    }

    #[test]
    fn every_agent_default_domains_nonempty_bare_and_registry_backed() {
        // Contract across ALL agents: non-empty, registry base present, and no
        // glob syntax (the proxy matcher does exact/subdomain matching only).
        for &agent in Agent::ALL {
            let domains = agent.default_allowed_domains();
            assert!(!domains.is_empty(), "{agent:?} list must not be empty");
            assert!(
                domains.contains(&"registry.npmjs.org"),
                "{agent:?} must include the package-registry base"
            );
            assert!(
                domains.iter().all(|d| !d.starts_with("*.")),
                "{agent:?} domains must be bare (no `*.` glob prefix)"
            );
            assert!(
                domains.iter().all(|d| !d.contains('*')),
                "{agent:?} domains must be bare (no wildcard syntax)"
            );
        }
    }

    /// #514: a cplt PATH shim ahead of the real agent is skipped by both
    /// resolvers. Without the skip cplt launches its own shim as the agent.
    #[test]
    fn resolvers_skip_the_cplt_path_shim_dir() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonical home");
        let shims = home.join(crate::shim::SHIM_DIR);
        let real_dir = home.join("real");
        for (dir, body) in [
            (&shims, crate::shim::script(Agent::OpenCode)),
            (&real_dir, "#!/bin/sh\n".to_string()),
        ] {
            std::fs::create_dir_all(dir).expect("mkdir");
            let f = dir.join("opencode");
            std::fs::write(&f, body).expect("write");
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let path = format!("{}:{}", shims.display(), real_dir.display());
        temp_env::with_vars(
            [
                ("HOME", Some(home.as_os_str())),
                ("PATH", Some(path.as_ref())),
            ],
            || {
                assert_eq!(
                    Agent::OpenCode.resolve_binary(),
                    Ok(real_dir.join("opencode"))
                );
                assert_eq!(Agent::auto_detect(), Some(Agent::OpenCode));
            },
        );
        // Only the shim: nothing is installed, and nothing may be detected.
        temp_env::with_vars(
            [
                ("HOME", Some(home.as_os_str())),
                ("PATH", Some(shims.as_os_str())),
            ],
            || {
                assert!(Agent::OpenCode.resolve_binary().is_err());
                assert_eq!(Agent::auto_detect(), None);
            },
        );
    }

    #[test]
    fn resolve_binary_skips_relative_path_segments() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path()).expect("canonical home");
        let f = home.join("opencode");
        std::fs::write(&f, "#!/bin/sh\n").expect("write");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        // The same directory, reached relative to the cwd.
        let depth = std::env::current_dir().unwrap().components().count();
        let rel = format!(
            "{}{}",
            "../".repeat(depth),
            home.strip_prefix("/").unwrap().display()
        );
        assert!(Path::new(&rel).join("opencode").is_file());
        temp_env::with_vars(
            [
                ("HOME", Some(home.as_os_str())),
                ("PATH", Some(std::ffi::OsStr::new(&rel))),
            ],
            || {
                assert!(Agent::OpenCode.resolve_binary().is_err());
                assert_eq!(Agent::auto_detect(), None);
            },
        );
    }

    #[test]
    fn copilot_prefers_standalone_over_editor_launchers() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let editor = home.join(
            "Library/Application Support/Code/User/globalStorage/github.copilot-chat/copilotCli",
        );
        let old_editor = home.join("old-editor");
        let standalone = home.join("standalone");
        let linked_editor = home.join("linked/github.copilot-chat/copilotCli");
        for (dir, body) in [
            (&editor, "#!/bin/sh\nexit 0\n"),
            (&old_editor, "#!/bin/sh\n# copilotCLIShim.js\n"),
            (&standalone, "#!/bin/sh\nexit 0\n"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("copilot"), body).unwrap();
        }
        std::fs::create_dir_all(&linked_editor).unwrap();
        std::os::unix::fs::symlink(standalone.join("copilot"), linked_editor.join("copilot"))
            .unwrap();
        for launcher in [&editor, &old_editor, &linked_editor] {
            let path = std::env::join_paths([launcher, &standalone]).unwrap();
            temp_env::with_vars(
                [
                    ("HOME", Some(home.as_os_str())),
                    ("PATH", Some(path.as_os_str())),
                ],
                || {
                    assert_eq!(
                        Agent::Copilot.resolve_binary_with_editor_provenance(),
                        Ok((standalone.join("copilot"), false))
                    );
                },
            );
            temp_env::with_vars(
                [
                    ("HOME", Some(home.as_os_str())),
                    ("PATH", Some(launcher.as_os_str())),
                ],
                || {
                    let (bin, editor) = Agent::Copilot
                        .resolve_binary_with_editor_provenance()
                        .unwrap();
                    assert_eq!(bin, launcher.join("copilot").canonicalize().unwrap());
                    assert!(editor);
                    assert!(validate_copilot_keychain_substitute(&bin, editor, false).is_ok());
                    let result = validate_copilot_keychain_substitute(&bin, editor, true);
                    if cfg!(target_os = "macos") {
                        assert!(
                            result
                                .unwrap_err()
                                .contains("brew install --cask copilot-cli")
                        );
                    } else {
                        assert!(result.is_ok());
                    }
                },
            );
        }
        assert!(
            validate_copilot_keychain_substitute(&standalone.join("copilot"), false, true).is_ok()
        );
    }

    #[test]
    fn resolve_mise_shim_non_shim_dir_returns_none() {
        // A path not in a shims directory should return None immediately
        let candidate = Path::new("/usr/local/bin/copilot");
        assert!(resolve_mise_shim(candidate, "copilot").is_none());
    }

    #[test]
    fn is_mise_shim_matches_shim_dirs_only() {
        assert!(is_mise_shim(Path::new("/h/.local/share/mise/shims/gh")));
        assert!(is_mise_shim(Path::new("/h/.asdf/shims/gh")));
        assert!(is_mise_shim(Path::new("/h/.mise/shims/gh")));
        assert!(!is_mise_shim(Path::new("/opt/homebrew/bin/gh")));
    }

    #[test]
    fn resolve_mise_shim_detects_mise_shims_dir() {
        // A path in ~/.local/share/mise/shims/ should be detected
        let candidate = Path::new("/home/user/.local/share/mise/shims/copilot");
        // Will return None because `mise which` won't find the binary,
        // but verifies the directory detection logic
        let result = resolve_mise_shim(candidate, "copilot");
        // Either None (mise not available or binary not found) or Some (resolved)
        // The important thing is it didn't panic and tried to resolve
        let _ = result;
    }

    #[test]
    fn resolve_mise_shim_detects_asdf_shims_dir() {
        let candidate = Path::new("/home/user/.asdf/shims/copilot");
        let result = resolve_mise_shim(candidate, "copilot");
        let _ = result;
    }

    /// A script inside a writable tree (the project) keeps no exec-only grant,
    /// so it is not write-denied; one outside keeps its grant.
    #[test]
    fn script_grants_under_writable_paths_are_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let proj = base.join("proj");
        std::fs::create_dir_all(proj.join("mcp")).unwrap();
        let inside = proj.join("mcp/server.js");
        let outside = base.join("hook.sh");
        let bin = base.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for f in [&inside, &outside] {
            std::fs::write(f, "").unwrap();
        }
        let grant = |p: &Path| AgentDir {
            is_file: false,
            path: p.to_path_buf(),
            write: false,
            map_exec: false,
            process_exec: true,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        };
        let mut dirs = vec![grant(&inside), grant(&outside), grant(&bin)];
        drop_script_grants_under(&mut dirs, &[proj]);
        let paths: Vec<_> = dirs.iter().map(|d| d.path.clone()).collect();
        // `bin` is a directory grant (OpenCode's shape), never dropped here.
        assert_eq!(paths, vec![outside, bin]);
    }

    /// A configured script path that is a symlink in a writable tree gets no
    /// grant, wherever it points: the agent could repoint it at a secret. A
    /// symlink outside writable trees still resolves and is granted.
    #[test]
    fn script_grant_through_writable_symlink_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (proj, out) = (base.join("proj"), base.join("out"));
        std::fs::create_dir_all(proj.join("sub")).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        let secret = out.join("secret");
        let hook = out.join("hook.sh");
        std::fs::write(&secret, "").unwrap();
        std::fs::write(&hook, "").unwrap();
        // Direct link in the project; link outside via a dir link in the project.
        std::os::unix::fs::symlink(&secret, proj.join("evil.sh")).unwrap();
        std::os::unix::fs::symlink(proj.join("sub"), out.join("d")).unwrap();
        std::os::unix::fs::symlink(&secret, proj.join("sub/x")).unwrap();
        std::os::unix::fs::symlink(&hook, out.join("ok.sh")).unwrap();
        let paths = vec![proj.join("evil.sh"), out.join("d/x"), out.join("ok.sh")];
        let mut dirs = script_grants(paths, &base.join("root"), &base.join("home"), &[]);
        drop_script_grants_under(&mut dirs, &[proj]);
        let got: Vec<_> = dirs.iter().map(|d| d.path.clone()).collect();
        assert_eq!(got, vec![hook]);
    }

    /// Links in writable home tool dirs (`~/.cache`, `~/.npm/_cacache/bin`) are
    /// agent-rewritable too, so scripts reached through them lose their grant;
    /// a plain script elsewhere in home keeps it (#714).
    #[test]
    fn script_grant_through_home_tool_dir_symlink_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let tools = home.join("tools");
        std::fs::create_dir_all(home.join(".cache")).unwrap();
        std::fs::create_dir_all(home.join(".npm/_cacache/bin")).unwrap();
        std::fs::create_dir_all(&tools).unwrap();
        let (a, b, ok) = (tools.join("a.sh"), tools.join("b.js"), tools.join("ok.sh"));
        for f in [&a, &b, &ok] {
            std::fs::write(f, "").unwrap();
        }
        std::os::unix::fs::symlink(&a, home.join(".cache/hook.sh")).unwrap();
        std::os::unix::fs::symlink(&b, home.join(".npm/_cacache/bin/mcp")).unwrap();
        let paths = vec![
            home.join(".cache/hook.sh"),
            home.join(".npm/_cacache/bin/mcp"),
            ok.clone(),
        ];
        let mut dirs = script_grants(paths, &home.join("root"), &home, &[]);
        assert_eq!(dirs.len(), 3);
        // The tempdir itself sits under a system temp root; keep only home roots.
        let tool_dirs: Vec<_> = crate::sandbox::HOME_TOOL_DIRS
            .iter()
            .map(|d| d.resolve(&home, &[]))
            .collect();
        let mut roots = crate::sandbox::home_and_temp_writable_roots(&home, &tool_dirs, None);
        roots.retain(|r| r.starts_with(&home));
        drop_script_grants_under(&mut dirs, &roots);
        let got: Vec<_> = dirs.iter().map(|d| d.path.clone()).collect();
        assert_eq!(got, vec![ok]);
    }

    /// `CARGO_HOME` relocated outside home and a worktree's git common dir are
    /// writable trees too; a script linked from either loses its grant.
    #[test]
    fn script_grant_through_relocated_tool_dir_or_git_common_dir_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (home, cargo, git, tools) = (
            base.join("home"),
            base.join("cargo"),
            base.join("repo.git"),
            base.join("tools"),
        );
        for d in [&home, &cargo.join("registry"), &git.join("hooks"), &tools] {
            std::fs::create_dir_all(d).unwrap();
        }
        let (a, b, ok) = (tools.join("a.sh"), tools.join("b.sh"), tools.join("ok.sh"));
        for f in [&a, &b, &ok] {
            std::fs::write(f, "").unwrap();
        }
        std::os::unix::fs::symlink(&a, cargo.join("registry/hook")).unwrap();
        std::os::unix::fs::symlink(&b, git.join("hooks/mcp")).unwrap();
        let paths = vec![
            cargo.join("registry/hook"),
            git.join("hooks/mcp"),
            ok.clone(),
        ];
        let mut dirs = script_grants(paths, &base.join("root"), &home, &[]);
        assert_eq!(dirs.len(), 3);
        let relocate = [crate::sandbox::ToolRoot {
            default: ".cargo",
            root: cargo.clone(),
        }];
        let tool_dirs: Vec<_> = crate::sandbox::HOME_TOOL_DIRS
            .iter()
            .map(|d| d.resolve(&home, &relocate))
            .collect();
        let mut roots = crate::sandbox::home_and_temp_writable_roots(&home, &tool_dirs, Some(&git));
        roots.retain(|r| r.starts_with(&base));
        assert!(roots.iter().any(|r| r.starts_with(&cargo)), "{roots:?}");
        drop_script_grants_under(&mut dirs, &roots);
        let got: Vec<_> = dirs.iter().map(|d| d.path.clone()).collect();
        assert_eq!(got, vec![ok]);
    }

    /// A tool dir whose symlink target is refused (`~/.cache -> $HOME`) is
    /// vetted out, so home itself never becomes a writable root.
    #[test]
    fn refused_tool_dir_target_is_not_a_writable_root() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        std::os::unix::fs::symlink(&home, home.join(".cache")).unwrap();
        let tool_dirs: Vec<_> = crate::sandbox::HOME_TOOL_DIRS
            .iter()
            .map(|d| d.resolve(&home, &[]))
            .collect();
        let roots = crate::sandbox::home_and_temp_writable_roots(&home, &tool_dirs, None);
        assert!(!roots.contains(&home), "{roots:?}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn path_under_ignores_case_on_macos() {
        assert!(path_under(
            Path::new("/t/PROJ/xdg/hook.sh"),
            Path::new("/t/proj")
        ));
        assert!(!path_under(
            Path::new("/t/projx/hook.sh"),
            Path::new("/t/proj")
        ));
    }

    /// `/dev/shm` is always writable off macOS, like `/tmp` (#714).
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn home_and_temp_writable_roots_include_dev_shm() {
        let roots = crate::sandbox::home_and_temp_writable_roots(Path::new("/h"), &[], None);
        assert!(roots.contains(&PathBuf::from("/dev/shm")));
    }
}
