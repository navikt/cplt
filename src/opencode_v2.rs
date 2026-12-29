//! OpenCode v2 sessions (#710).
//!
//! v2 runs every tool call in a background service (`opencode serve
//! --service`) that clients find through `$XDG_STATE_HOME/opencode/service.json`
//! and reach on the port named in `$XDG_CONFIG_HOME/opencode/service.json`
//! (default 49374). A host service would run the agent's tools unsandboxed, so
//! each cplt session gets its own:
//!
//! - a private `XDG_STATE_HOME`, so the host service's registration (and its
//!   password) is not found and the client spawns a service of its own. That
//!   service is a descendant of the sandboxed client and inherits the sandbox;
//! - an `XDG_CONFIG_HOME` overlay that links every entry of the user's config
//!   dir, and every entry of its `opencode/`, except the user's `service.json`,
//!   which cplt replaces with one naming a free port and a random password;
//! - a profile tail that opens loopback to that port only and denies both host
//!   `service.json` files. On Linux the same files are left out of the Landlock
//!   rules instead, and the port joins the connect allowlist (see
//!   `sandbox_landlock::hide_files`).
//!
//! Both dirs live in the session scratch dir. The service does not exit when
//! its registration goes (#1141): on macOS [`ServiceGuard`] stops it when the
//! session ends, on Linux the bubblewrap pid namespace ends with the session.
//! A crashed session's dir goes with the scratch GC.
//! The database (`$XDG_DATA_HOME/opencode/opencode.db`) stays shared with the
//! host. So are the TUI's favourite models and prompt history (#793): the
//! host `model.json` is copied in and, when the session changed it, back out
//! at exit; `prompt-history.jsonl` is a link to the host file, which the
//! one host state file the session is granted (#796). The TUI's
//! `latest/tui/highlights.json` (the "What's new" version last seen) and
//! `tabs.json` are carried like `model.json`, and so is `cli.json` (UI
//! settings, #1283) from the default config dir only. Overlay entries are a snapshot: a top-level entry the user creates
//! during the session is not seen until the next one.

use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// What the launch adds for a v2 session.
pub struct Session {
    /// Set on the child after the sandbox's own environment.
    pub env: Vec<(String, String)>,
    /// The session service's loopback port.
    pub port: u16,
    /// The session's own state dir, opened before the agent runs, and the host
    /// `model.json` as copied in (`None`: there was none), for [`save_model`]
    /// at exit. `Err`: the host file was refused or not copied, so it is left
    /// alone.
    pub model: Result<(std::fs::File, Option<String>), ()>,
    /// The TUI files under `latest/tui`, and `cli.json`, carried like `model.json`, for
    /// [`save_tui`] at exit. Refused or uncopied files are left out.
    pub tui: Vec<Carried>,
    /// Appended to the end of the macOS profile (last match wins).
    #[cfg(target_os = "macos")]
    pub sbpl: String,
    /// File grants placed before the profile's deny rules, so a deny
    /// (credential, `deny.paths`, `.env`) on the same file still wins.
    #[cfg(target_os = "macos")]
    pub sbpl_before_denies: String,
    /// The host `service.json` files, spelled and resolved, which no Landlock
    /// rule may cover.
    #[cfg(not(target_os = "macos"))]
    pub hidden: Vec<PathBuf>,
    /// Files v2 reads at startup outside the project: each ancestor's
    /// `opencode.json(c)` and `AGENTS.md`, spelled and resolved. An
    /// `AGENTS.md` that exists but cannot be read blocks the session.
    #[cfg(not(target_os = "macos"))]
    pub reads: Vec<PathBuf>,
    /// The host `prompt-history.jsonl`, spelled and resolved: the one host
    /// state file a v2 session reads and writes (#796).
    #[cfg(not(target_os = "macos"))]
    pub writes: Vec<PathBuf>,
}

/// A state file copied into the session, to copy back at exit if it changed.
pub struct Carried {
    /// The session's dir holding it, opened before the agent runs.
    dir: std::fs::File,
    /// The host dir it goes back to, pinned at [`prepare`].
    host: std::fs::File,
    name: &'static str,
    /// The host file as copied in; `None`: there was none.
    before: Option<String>,
}

/// The TUI state dir under `$XDG_STATE_HOME/opencode`, for the `latest`
/// release channel.
const TUI_DIR: &str = "latest/tui";
/// TUI files carried across sessions: the last "What's new" version seen,
/// and the open tabs per directory.
const TUI_FILES: [&str; 2] = ["highlights.json", "tabs.json"];

/// Turn off OpenCode's project config: `.opencode` dirs (plugins included),
/// `opencode.json(c)` and project `AGENTS.md`. v1 reads the second name
/// (`packages/opencode/src/config/paths.ts`); v2 reads the first, falling back
/// to the second (`packages/cli/src/server-process.ts`), so both are set.
pub const PROJECT_CONFIG_OFF: [&str; 2] = [
    "OPENCODE_CONFIG_PROJECT_DISABLE",
    "OPENCODE_DISABLE_PROJECT_CONFIG",
];

/// An XDG base from the environment, ignoring a relative or empty value as the
/// spec says, else `$HOME/<default>`.
pub(crate) fn xdg_base(var: &str, home: &Path, default: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(default))
}

/// Where OpenCode keeps its snapshot git directories: `<data>/opencode/snapshot`,
/// one store per project (v1) or per project and worktree (v2).
pub fn snapshot_root(home: &Path) -> PathBuf {
    xdg_base("XDG_DATA_HOME", home, ".local/share").join("opencode/snapshot")
}

/// `MISE_CONFIG_DIR` and `MISE_STATE_DIR` at the host's, unless already set.
fn mise_dirs(config_base: &Path, state_base: &Path) -> Vec<(String, String)> {
    [
        ("MISE_CONFIG_DIR", config_base.join("mise")),
        ("MISE_STATE_DIR", state_base.join("mise")),
    ]
    .into_iter()
    .filter(|(var, _)| std::env::var_os(var).is_none())
    .map(|(var, dir)| (var.into(), dir.display().to_string()))
    .collect()
}

/// Set up the session under `scratch` and return its env and profile tail.
pub fn prepare(scratch: &Path, home: &Path, launch_dir: &Path) -> Result<Session, String> {
    let config_base = xdg_base("XDG_CONFIG_HOME", home, ".config");
    let state_base = xdg_base("XDG_STATE_HOME", home, ".local/state");
    // v2 uses OPENCODE_CONFIG_DIR, when set, in place of
    // `$XDG_CONFIG_HOME/opencode`, service.json included.
    let default_oc = config_base.join("opencode");
    let user_oc = std::env::var_os("OPENCODE_CONFIG_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| default_oc.clone());
    let config = scratch.join("opencode-v2/config");
    let state = scratch.join("opencode-v2/state");
    std::fs::create_dir_all(state.join("opencode"))
        .map_err(|e| format!("{}: {e}", state.display()))?;
    // Opened now, before the agent can swap the dir for a link (#793).
    let model = carry_in_state(&state_base.join("opencode"), &state.join("opencode"))
        .and_then(|m| Ok((open_dir(&state.join("opencode")).map_err(|_| ())?, m)));
    let mut tui = carry_in_tui(
        &state_base.join("opencode"),
        &state.join("opencode").join(TUI_DIR),
    );
    let cli = (user_oc == default_oc)
        .then(|| carry_in_cli(&user_oc, &config.join("opencode")))
        .flatten();
    let explicit = global_config_file(&user_oc);
    build_overlay(
        &config_base,
        &user_oc,
        &config,
        explicit.is_some(),
        cli.is_some(),
    )
    .map_err(|e| format!("{}: {e}", config.display()))?;
    if let Some(c) = cli {
        tui.push(c);
    }
    let port = free_port().map_err(|e| format!("no free loopback port: {e}"))?;
    let password = crate::scratch::generate_session_id()?;
    let body = serde_json::json!({ "port": port, "password": password }).to_string();
    crate::scratch::write_session_file(
        &config.join("opencode/service.json"),
        body.as_bytes(),
        0o600,
    )
    .map_err(|e| format!("cannot write service.json: {e}"))?;
    let mut env = vec![
        ("XDG_CONFIG_HOME".into(), config.display().to_string()),
        ("XDG_STATE_HOME".into(), state.display().to_string()),
        (
            "OPENCODE_CONFIG_DIR".into(),
            config.join("opencode").display().to_string(),
        ),
        ("OPENCODE_DISABLE_MODELS_FETCH".into(), "1".into()),
        ("OPENCODE_DISABLE_AUTOUPDATE".into(), "1".into()),
        // The client reaches its service over HTTP; on Linux the proxy would
        // take that request (macOS always exempts loopback). Landlock still
        // limits loopback to the allowlisted ports.
        #[cfg(not(target_os = "macos"))]
        ("NO_PROXY".into(), "localhost,127.0.0.1,::1".into()),
        #[cfg(not(target_os = "macos"))]
        ("no_proxy".into(), "localhost,127.0.0.1,::1".into()),
    ];
    env.extend(explicit.map(|f| ("OPENCODE_CONFIG".into(), f.display().to_string())));
    // The XDG relocation above is for OpenCode; mise follows the same
    // variables, so without these it loses its global config and trust state
    // and refuses host-trusted project configs. Both dirs keep the access the
    // mise app-dir grants give them; pinning them grants nothing new.
    env.extend(mise_dirs(&config_base, &state_base));
    let files = [
        user_oc.join("service.json"),
        config_base.join("opencode/service.json"),
        state_base.join("opencode/service.json"),
    ];
    // The host state dir is not granted to a v2 session (#796); only the
    // history file its link points to is, once `carry_in_state` made it.
    let history = state_base.join("opencode/prompt-history.jsonl");
    let mut writes = Vec::new();
    // Like `grant_file`: one link, ours.
    if std::fs::symlink_metadata(&history)
        .is_ok_and(|m| m.is_file() && m.nlink() == 1 && m.uid() == unsafe { libc::getuid() })
    {
        writes.push(crate::config::canonicalize_deepest(&history));
        // Seatbelt matches the spelled path too; a Landlock rule is opened
        // without following links, so it takes the resolved path only.
        #[cfg(target_os = "macos")]
        writes.push(history);
        writes.dedup();
    }
    #[cfg(target_os = "macos")]
    let (sbpl_before_denies, sbpl) = {
        let (mut before, tail) = profile_tail(home, launch_dir, &files, port)?;
        for p in &writes {
            crate::sandbox::validate_sbpl_path(p)?;
            before.extend([
                "(allow file-read* file-write* (literal \"",
                &p.display().to_string(),
                "\"))\n",
            ]);
        }
        (before, tail)
    };
    // Landlock does not gate the startup stat/realpath calls; only the files
    // v2 reads need a grant.
    #[cfg(not(target_os = "macos"))]
    let mut reads = Vec::new();
    #[cfg(not(target_os = "macos"))]
    startup_files(home, launch_dir, &mut reads)?;
    Ok(Session {
        env,
        port,
        model,
        tui,
        #[cfg(target_os = "macos")]
        sbpl,
        #[cfg(target_os = "macos")]
        sbpl_before_denies,
        #[cfg(not(target_os = "macos"))]
        hidden: files
            .iter()
            .flat_map(|f| [f.clone(), crate::config::canonicalize_deepest(f)])
            .collect(),
        #[cfg(not(target_os = "macos"))]
        reads,
        #[cfg(not(target_os = "macos"))]
        writes,
    })
}

/// Cap on `model.json` read back from the session.
const MODEL_LIMIT: u64 = 1 << 20;

/// Copy the host `model.json` into the session's state dir and link
/// `prompt-history.jsonl` to the host file, created empty (0600) if missing so
/// concurrent sessions share it. The host side never reads the history. Best
/// effort: a failure costs the user their favourites, not the session.
fn carry_in_state(host: &Path, own: &Path) -> Result<Option<String>, ()> {
    let history = host.join("prompt-history.jsonl");
    // The host state dir is agent-writable: O_NOFOLLOW so a planted link
    // does not make cplt create a file elsewhere, O_NONBLOCK so a planted
    // FIFO does not hang the launch.
    let made = std::fs::create_dir_all(host).and_then(|()| {
        let f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&history)?;
        if !f.metadata()?.is_file() {
            return Err(std::io::Error::other("not a regular file"));
        }
        Ok(())
    });
    if let Err(e) =
        made.and_then(|()| std::os::unix::fs::symlink(&history, own.join("prompt-history.jsonl")))
    {
        crate::ui::warn(&format!("OpenCode v2: prompt history not shared: {e}"));
    }
    carry_in_file(host, own, "model.json", MODEL_LIMIT)
}

/// Copy `host/name` into `own`. `Err`: refused or not copied, so the host
/// file must be left alone at exit.
fn carry_in_file(host: &Path, own: &Path, name: &str, limit: u64) -> Result<Option<String>, ()> {
    let host = open_host_dir(host).map_err(|_| ())?;
    carry_in_at(&host, own, name, limit)
}

fn carry_in_at(
    host: &std::fs::File,
    own: &Path,
    name: &str,
    limit: u64,
) -> Result<Option<String>, ()> {
    let text = match crate::untrusted::read_untrusted_at(host, name, limit) {
        Ok(Some(t)) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        // A link (a dotfile manager's), FIFO or oversized file: never copied
        // back over.
        _ => return Err(()),
    };
    crate::scratch::write_session_file(&own.join(name), text.as_bytes(), 0o600).map_err(|_| ())?;
    Ok(Some(text))
}

/// Cap on each TUI state file read back from the session.
const TUI_LIMIT: u64 = 1 << 20;

const CLI_JSON: &str = "cli.json";

/// `cli.json` keys a session may not change on the host: they load code
/// (`plugins`: packages or paths), read host files (`attention.sounds`), or
/// switch off permission prompts (`session.permissions`); `experimental` is
/// opaque. Agent-chosen code paths and policy do not persist (#1284).
const CLI_HOST_KEYS: [&str; 4] = [
    "/plugins",
    "/attention/sounds",
    "/session/permissions",
    "/experimental",
];

/// The session's `cli.json` (JSONC, as OpenCode writes it) with every
/// [`CLI_HOST_KEYS`] value put back to the host's at launch, or removed when
/// the host had none. Always returns cplt's own JSON serialisation (comments
/// dropped), and refuses to save when either the session file or an existing
/// host file cannot be parsed or contains a duplicate or `__proto__` key.
fn keep_host_cli_keys(text: &str, before: Option<&str>) -> Result<String, String> {
    use serde_json::Value;
    let parse =
        |t: &str| serde_json::from_str::<Strict>(&crate::agent::strip_jsonc(t)).map(|v| v.0);
    let mut new = parse(text).map_err(|e| format!("{CLI_JSON} not saved: {e}"))?;
    let old = match before {
        Some(b) => parse(b).map_err(|e| format!("host {CLI_JSON} could not be parsed: {e}"))?,
        None => Value::Null,
    };
    let mut dropped = Vec::new();
    for key in CLI_HOST_KEYS {
        let want = old.pointer(key).cloned();
        if new.pointer(key) == want.as_ref() {
            continue;
        }
        dropped.push(&key[1..]);
        let (parent, leaf) = key.rsplit_once('/').unwrap_or_default();
        if !new.is_object() {
            new = Value::Object(serde_json::Map::new());
        }
        if want.is_some() && !new.pointer(parent).is_some_and(Value::is_object) {
            new[&parent[1..]] = Value::Object(serde_json::Map::new());
        }
        let Some(obj) = new.pointer_mut(parent).and_then(Value::as_object_mut) else {
            continue;
        };
        match want {
            Some(v) => obj.insert(leaf.into(), v),
            None => obj.remove(leaf),
        };
    }
    if !dropped.is_empty() {
        crate::ui::warn(&format!(
            "OpenCode v2: session changes to {} in {CLI_JSON} not saved; edit them outside cplt",
            dropped.join(", ")
        ));
    }
    // Always our own serialisation: parsers end `//` comments differently
    // (OpenCode also at `\r`, U+2028, U+2029), so text cplt did not read the
    // way OpenCode will must never reach the host.
    serde_json::to_string_pretty(&new).map_err(|e| e.to_string())
}

/// JSON that refuses duplicate keys and `__proto__`: OpenCode (JavaScript)
/// may read either differently from serde, hiding a filtered key.
struct Strict(serde_json::Value);

impl<'de> serde::Deserialize<'de> for Strict {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Strict;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_unit<E>(self) -> Result<Strict, E> {
                Ok(Strict(serde_json::Value::Null))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
                let mut out = Vec::new();
                while let Some(Strict(v)) = a.next_element()? {
                    out.push(v);
                }
                Ok(Strict(out.into()))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
                use serde::de::Error;
                let mut out = serde_json::Map::new();
                while let Some(k) = a.next_key::<String>()? {
                    if k == "__proto__" {
                        return Err(A::Error::custom("key `__proto__` is refused"));
                    }
                    if out.contains_key(&k) {
                        return Err(A::Error::custom(format!("duplicate key `{k}`")));
                    }
                    let Strict(v) = a.next_value()?;
                    out.insert(k, v);
                }
                Ok(Strict(out.into()))
            }
        }
        d.deserialize_any(V)
    }
}

/// Copy the host `cli.json` into the session's overlay config dir so `/settings`
/// and UI toggles written via `cli.json.tmp` + rename persist across sessions
/// (#1283). Best effort, and only for the default OpenCode config dir: a
/// symlink, FIFO, or oversized file is refused and left untouched on exit.
fn carry_in_cli(host_oc: &Path, own_oc: &Path) -> Option<Carried> {
    std::fs::create_dir_all(own_oc).ok()?;
    let host = open_host_dir(host_oc).ok()?;
    let before = carry_in_at(&host, own_oc, CLI_JSON, TUI_LIMIT).ok()?;
    Some(Carried {
        dir: open_dir(own_oc).ok()?,
        host,
        name: CLI_JSON,
        before,
    })
}

/// Copy the host TUI files into the session's `latest/tui`. Best effort: a
/// failure brings back the "What's new" dialog or loses tabs, not the session.
fn carry_in_tui(host_oc: &Path, own: &Path) -> Vec<Carried> {
    if std::fs::create_dir_all(own).is_err() {
        return Vec::new();
    }
    let host = match open_host_tui(host_oc) {
        Ok(h) => h,
        Err(e) => {
            crate::ui::warn(&format!("OpenCode v2: TUI state not carried: {e}"));
            return Vec::new();
        }
    };
    TUI_FILES
        .iter()
        .filter_map(|&name| {
            let before = carry_in_at(&host, own, name, TUI_LIMIT).ok()?;
            Some(Carried {
                dir: open_dir(own).ok()?,
                host: host.try_clone().ok()?,
                name,
                before,
            })
        })
        .collect()
}

/// `host_oc/latest/tui`, opened and created one component at a time without
/// following links. Those components sit in a dir an earlier v1 session (or
/// a v2 session whose state and data dirs coincide) could write, so a link
/// planted at `latest` or `tui` must not send the parent's reads or writes
/// elsewhere. `host_oc` itself is not agent-replaceable: its parent is never
/// granted. The returned fd pins the dir for copy-in and copy-back alike.
fn open_host_tui(host_oc: &Path) -> std::io::Result<std::fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let mut dir = open_host_dir(host_oc)?;
    for part in TUI_DIR.split('/') {
        let name = std::ffi::CString::new(part)?;
        // SAFETY: `dir` is an open dir fd and `name` is NUL-terminated.
        if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EEXIST) {
                return Err(e);
            }
        }
        // SAFETY: as above; the result is checked before use.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and is owned here.
        dir = unsafe { std::fs::File::from_raw_fd(fd) };
    }
    Ok(dir)
}

/// The host `$XDG_STATE_HOME/opencode`. Its ancestors are the user's, so a
/// link there (a dotfile manager's) is followed, as before.
fn open_host_dir(dir: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)
}

/// Copy the session's TUI files back through the host dir pinned at
/// [`prepare`], like [`save_model`].
pub fn save_tui(carried: &[Carried]) {
    for c in carried {
        if let Err(e) = save_file_at(&c.dir, &c.host, c.name, TUI_LIMIT, c.before.as_deref()) {
            crate::ui::warn(&format!("OpenCode v2: {} not saved: {e}", c.name));
        }
    }
}

/// Copy the session's `model.json` back to the host if it changed since
/// [`prepare`] copied it in. Last session to exit wins. The file is
/// agent-written: read without following links, size-capped, and kept only
/// if it is JSON. Failures warn and never fail the session.
pub fn save_model(own: &std::fs::File, home: &Path, before: Option<&str>) {
    let host = xdg_base("XDG_STATE_HOME", home, ".local/state").join("opencode");
    if let Err(e) = save_model_to(own, &host, before) {
        crate::ui::warn(&format!("OpenCode v2: favourite models not saved: {e}"));
    }
}

fn open_dir(dir: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
}

fn save_model_to(own: &std::fs::File, host: &Path, before: Option<&str>) -> Result<(), String> {
    std::fs::create_dir_all(host).map_err(|e| e.to_string())?;
    let host = open_host_dir(host).map_err(|e| e.to_string())?;
    save_file_at(own, &host, "model.json", MODEL_LIMIT, before)
}

/// Copy `name` from the session dir `own` into the host dir `host` if it
/// changed and is JSON: an `O_EXCL|O_NOFOLLOW` temp file and a `renameat`
/// (or an atomic no-replace rename for a newly created `cli.json`), both
/// relative to `host`, so no path component is resolved again.
fn save_file_at(
    own: &std::fs::File,
    host: &std::fs::File,
    name: &str,
    limit: u64,
    before: Option<&str>,
) -> Result<(), String> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let text = match crate::untrusted::read_untrusted_at(own, name, limit) {
        Ok(Some(t)) => t,
        Ok(None) => {
            return Err(format!(
                "{name} is not a regular file of at most {} KiB",
                limit >> 10
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    if before == Some(text.as_str()) {
        return Ok(());
    }
    let cstr = |s: String| std::ffi::CString::new(s).map_err(|e| e.to_string());
    let dst = cstr(name.to_owned())?;
    let at = host.as_raw_fd();
    // When `cli.json` did not exist at launch, never replace a host entry
    // created during the session (it may hold plugins, permissions, or a
    // dotfile symlink). Check early before parsing/temp creation, and enforce
    // atomically at publish with `renameat_noreplace`.
    let no_replace = name == CLI_JSON && before.is_none();
    if no_replace && host_entry_exists(at, &dst).map_err(|e| e.to_string())? {
        return Err(format!("host {CLI_JSON} was created during the session"));
    }
    let text = if name == CLI_JSON {
        keep_host_cli_keys(&text, before)?
    } else {
        serde_json::from_str::<serde_json::Value>(&text)
            .map_err(|e| format!("{name} is not JSON: {e}"))?;
        text
    };
    if before == Some(text.as_str()) {
        return Ok(());
    }
    let tmp = cstr(format!(".{name}.cplt-{}", std::process::id()))?;
    // SAFETY: `at` is an open dir fd and `tmp` is NUL-terminated; checked.
    let fd = unsafe {
        libc::openat(
            at,
            tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    // SAFETY: `fd` was just opened and is owned here.
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    let done = f.write_all(text.as_bytes()).and_then(|()| {
        if no_replace {
            renameat_noreplace(at, &tmp, &dst)
        } else {
            // SAFETY: both names are NUL-terminated, relative to the open `at`.
            if unsafe { libc::renameat(at, tmp.as_ptr(), at, dst.as_ptr()) } == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
    });
    done.map_err(|e| {
        // SAFETY: as above.
        unsafe { libc::unlinkat(at, tmp.as_ptr(), 0) };
        if no_replace && e.raw_os_error() == Some(libc::EEXIST) {
            format!("host {CLI_JSON} was created during the session")
        } else {
            e.to_string()
        }
    })
}

/// Check whether `name` already exists under the open directory `at`, without
/// following a symlink at `name` (so a dangling symlink still counts).
fn host_entry_exists(at: libc::c_int, name: &std::ffi::CStr) -> std::io::Result<bool> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `at` is an open dir fd, `name` is NUL-terminated, and `st` is valid for writes.
    if unsafe { libc::fstatat(at, name.as_ptr(), &raw mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        Ok(false)
    } else {
        Err(err)
    }
}

/// Atomically rename `from` to `to` under the open directory `at`, failing
/// with `EEXIST` if `to` already exists (regular file, symlink, FIFO, or dir)
/// without following a symlink at `to`.
fn renameat_noreplace(
    at: libc::c_int,
    from: &std::ffi::CStr,
    to: &std::ffi::CStr,
) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `at` is an open dir fd; `from` and `to` are NUL-terminated.
        let rc =
            unsafe { libc::renameatx_np(at, from.as_ptr(), at, to.as_ptr(), libc::RENAME_EXCL) };
        if rc == 0 {
            return Ok(());
        }
        Err(std::io::Error::last_os_error())
    }
    #[cfg(target_os = "linux")]
    {
        // Called through `syscall(2)` so it does not depend on the libc
        // wrapper (older glibc and musl lack it).
        // SAFETY: `at` is an open dir fd; `from` and `to` are NUL-terminated.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                at,
                from.as_ptr(),
                at,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        Err(std::io::Error::last_os_error())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        // SAFETY: `at` is an open dir fd; `from` and `to` are NUL-terminated.
        // `linkat` fails with EEXIST when `to` already exists (even as a
        // dangling symlink) and does not follow `to`.
        let rc = unsafe { libc::linkat(at, from.as_ptr(), at, to.as_ptr(), 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: as above; `from` is now linked at `to`, remove the temp name.
        let _ = unsafe { libc::unlinkat(at, from.as_ptr(), 0) };
        Ok(())
    }
}

/// The user's global `opencode.json(c)`, spelled under `user_oc`, for v2 to
/// load through `OPENCODE_CONFIG`. v2 resolves `./` and `../` paths in a
/// config (plugins, `{file:}`, instructions) against the path it loaded it
/// from, without realpath, so through an overlay link they would point into
/// scratch (#806). This is the same spelling the plugin grants resolve
/// against (`agent::opencode_script_grants`). `None`, keeping the overlay
/// link, when both files exist (v2 takes only one explicit file). A user's
/// own `OPENCODE_CONFIG` is not passed into the sandbox, so it is ignored.
fn global_config_file(user_oc: &Path) -> Option<PathBuf> {
    let mut found = ["opencode.json", "opencode.jsonc"]
        .map(|n| user_oc.join(n))
        .into_iter()
        .filter(|f| std::fs::symlink_metadata(f).is_ok());
    let file = found.next()?;
    found.next().is_none().then_some(file)
}

/// Route the user's GitHub MCP entries through cplt's proxy (#797): serve
/// the endpoint on the proxy port and add the `OPENCODE_CONFIG_CONTENT`
/// overlay to `session`. Returns whether it did.
///
/// Only the user's own config counts (see
/// [`crate::github_mcp::configured_servers`]); the host
/// `OPENCODE_CONFIG_CONTENT` only when `reaches` says it gets into the
/// sandbox, since OpenCode only sees it then. The token is asked for only
/// once an entry is found, so other launches pay nothing. `deny.env` naming
/// `GH_TOKEN` or `OPENCODE_CONFIG_CONTENT` turns it off, like the #695 handover.
///
/// `spec`: a gh-token remote broker spec (#909, only with `CPLT_MCP_REMOTE=1`).
/// The overlay is the same; the endpoint then applies the spec's headers,
/// timeout and `tools.allow`. `None` is the built-in endpoint, unchanged.
/// Why [`github_mcp`] would leave GitHub MCP alone, for `cplt mcp status`
/// (#909). `reaches` as for [`github_mcp`], so a passed-through
/// `OPENCODE_CONFIG_CONTENT` counts the same way. `has_token` is the launch's
/// own cached, no-refresh gh lookup; asked only once an entry exists.
pub fn github_mcp_inactive(
    home: &Path,
    deny_env: &[String],
    reaches: impl Fn(&str) -> bool,
    proxy_on: bool,
    has_token: impl FnOnce() -> bool,
) -> Option<&'static str> {
    if deny_env.iter().any(|d| d == "GH_TOKEN") {
        return Some("deny.env names GH_TOKEN");
    }
    if deny_env.iter().any(|d| d == "OPENCODE_CONFIG_CONTENT") {
        return Some("deny.env names OPENCODE_CONFIG_CONTENT");
    }
    if !proxy_on {
        return Some("cplt's proxy is off");
    }
    let existing = reaches("OPENCODE_CONFIG_CONTENT")
        .then(|| std::env::var("OPENCODE_CONFIG_CONTENT").ok())
        .flatten();
    if crate::github_mcp::configured_servers(&user_config_dirs(home), None, existing.as_deref())
        .is_empty()
    {
        return Some("no GitHub MCP entry in the OpenCode config");
    }
    if !has_token() {
        return Some("no gh login (run gh auth login)");
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub fn github_mcp(
    session: &mut Session,
    home: &Path,
    deny_env: &[String],
    reaches: impl Fn(&str) -> bool,
    proxy_port: Option<u16>,
    token: impl FnOnce() -> Option<crate::agent::SecretToken>,
    spec: Option<&crate::mcp_broker::Spec>,
    writable: impl Fn(&Path) -> Option<PathBuf>,
) -> bool {
    const VAR: &str = "OPENCODE_CONFIG_CONTENT";
    if deny_env.iter().any(|d| d == "GH_TOKEN" || d == VAR) {
        return false;
    }
    let host_var = |v: &str| reaches(v).then(|| std::env::var_os(v)).flatten();
    let dirs = user_config_dirs(home);
    // The host's own OPENCODE_CONFIG never reaches v2: the session sets its
    // own, naming the global file already read from `dirs` (#806).
    let existing = host_var(VAR).and_then(|v| v.into_string().ok());
    let names = crate::github_mcp::configured_servers(&dirs, None, existing.as_deref());
    if names.is_empty() {
        return false;
    }
    // Checked once an entry exists, so other launches stay quiet.
    // #1057: a config the agent can write, or redirect through a writable
    // parent or symlink, would let it switch on the token-holding proxy.
    // `writable` is `check::writable_on_or_under`, so a file grant inside the
    // dir counts too.
    if let Some((dir, tree)) = dirs.iter().find_map(|d| writable(d).map(|t| (d, t))) {
        crate::ui::warn(&format!(
            "GitHub MCP in OpenCode left as configured: the OpenCode config dir {} is writable \
             in the sandbox (grant: {}). Move it out of that grant, or drop the grant.",
            dir.display(),
            tree.display()
        ));
        return false;
    }
    let Some(port) = proxy_port else {
        crate::ui::warn(
            "GitHub MCP in OpenCode goes through cplt's proxy, which is off: left as configured.",
        );
        return false;
    };
    let Some(token) = token() else {
        crate::ui::warn("GitHub MCP in OpenCode needs your gh login: run `gh auth login`.");
        return false;
    };
    let added = crate::github_mcp::new_secret().and_then(|secret| {
        let url = format!("http://127.0.0.1:{port}/{secret}");
        let value = crate::github_mcp::overlay(existing.as_deref(), &names, &url)
            .ok_or(format!("{VAR} is not a JSON object"))?;
        match spec {
            Some(spec) => crate::mcp_broker::remote::install_spec(spec, token, &secret)?,
            None => crate::github_mcp::install(token, &secret)?,
        }
        Ok(value)
    });
    match added {
        Ok(value) => {
            session.env.push((VAR.into(), value));
            true
        }
        Err(e) => {
            crate::ui::warn(&format!("GitHub MCP left as configured: {e}."));
            false
        }
    }
}

/// The writable test for the OpenCode config dir `dir` in
/// [`github_mcp`]: [`crate::check::writable_on_or_under`], except the exact
/// file-level and agent-subdir write rules cplt's own OpenCode agent dirs put
/// inside `dir` (legacy `auth.json`, `opencode.json(c)`, `cli.json`, `agent/`,
/// `agents/`; #1057, #1282), each only while it is a plain file or dir.
/// Trusting the agent-writable `opencode.json(c)` is safe here (#1282 owner
/// decision): it only decides whether the proxy runs and under which entry
/// names. The endpoint forwards to the fixed read-only
/// [`crate::github_mcp::UPSTREAM`] with
/// [`crate::github_mcp::FORCED_HEADERS`], drops client credentials and mode
/// headers, and keeps the token outside the sandbox, so an edit can turn the
/// proxy on or off at the next launch, never widen it. A writable dir, parent
/// or link still counts: it could redirect what the next launch reads. Read
/// from `Agent::config_dirs`, so the exemption cannot drift from the grant.
pub fn config_dir_writable(
    policy: &crate::sandbox::LandlockPolicy,
    home: &Path,
    dir: &Path,
) -> Option<PathBuf> {
    let mut own = Vec::new();
    for d in crate::agent::Agent::OpenCode.config_dirs(home) {
        if d.path == dir {
            own.extend(d.write_files.iter().map(|f| d.path.join(f)));
        } else if d.write && d.path.starts_with(dir) {
            own.push(d.path);
        }
    }
    crate::check::writable_on_or_under_except(policy, home, dir, &own)
}

/// The user's OpenCode config dir: an absolute `OPENCODE_CONFIG_DIR`, which
/// replaces `$XDG_CONFIG_HOME/opencode` as in OpenCode 2.3.2. Never a project dir.
pub(crate) fn user_config_dirs(home: &Path) -> Vec<PathBuf> {
    vec![
        std::env::var_os("OPENCODE_CONFIG_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| xdg_base("XDG_CONFIG_HOME", home, ".config").join("opencode")),
    ]
}

/// `overlay` = a link per entry of `user`, except `opencode`, which becomes a
/// real dir holding a link per entry of `user_oc` except `service.json`,
/// `opencode.json(c)` when `explicit` (v2 loads it via `OPENCODE_CONFIG`), and
/// `cli.json(.tmp)` when `cli_carried` (copied into `own` and saved back at
/// exit so `cli.json.tmp` + rename persists, #1283).
fn build_overlay(
    user: &Path,
    user_oc: &Path,
    overlay: &Path,
    explicit: bool,
    cli_carried: bool,
) -> std::io::Result<()> {
    let own = overlay.join("opencode");
    std::fs::create_dir_all(&own)?;
    for (from, to, skip) in [(user, overlay, "opencode"), (user_oc, &own, "service.json")] {
        let Ok(entries) = std::fs::read_dir(from) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name();
            let config = to == own && (name == "opencode.json" || name == "opencode.jsonc");
            let cli = to == own && (name == "cli.json" || name == "cli.json.tmp");
            if name != skip && !(explicit && config) && !(cli_carried && cli) {
                std::os::unix::fs::symlink(e.path(), to.join(e.file_name()))?;
            }
        }
    }
    Ok(())
}

/// ponytail: the port is released before the service binds it, so another
/// process can take it in between; the service then fails "already in use"
/// after its 15 s retry. Rare; passing a bound socket in would need upstream.
fn free_port() -> std::io::Result<u16> {
    loop {
        let port = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .port();
        // The sandbox may deny binding the MCP OAuth callback port (#1017).
        if port != crate::sandbox::OAUTH_CALLBACK_PORT {
            return Ok(port);
        }
    }
}

/// The SBPL rules a v2 session adds: (file grants that go before the
/// profile's denies, the tail).
///
/// v2's config discovery resolves `$HOME` and every parent of the working dir,
/// plus the `.claude`, `.agents` and `.opencode` entries in each, and treats
/// any error other than "not found" as fatal. Those dir entries themselves
/// become readable (a listing of names), at the spelled and the resolved
/// path; their contents stay denied. An existing `opencode.json(c)` there
/// is a config v2 loads, so a plain one is readable.
///
/// The host `service.json` files are denied at the spelled and the resolved
/// path. Every ancestor is pinned against unlink, so a writable one (the
/// granted host state dir) cannot be renamed into a readable tree to carry
/// the file out from under the literal deny.
#[cfg(target_os = "macos")]
fn profile_tail(
    home: &Path,
    launch_dir: &Path,
    files: &[PathBuf],
    port: u16,
) -> Result<(String, String), String> {
    let mut denied = Vec::new();
    for file in files {
        // Resolved per file, so a symlinked `opencode/` dir is covered too.
        denied.extend([file.clone(), crate::config::canonicalize_deepest(file)]);
    }
    denied.sort();
    denied.dedup();
    let mut pinned: Vec<PathBuf> = denied
        .iter()
        .flat_map(|f| f.ancestors().skip(1).map(Path::to_path_buf))
        .collect();
    pinned.sort();
    pinned.dedup();
    let mut reads = Vec::new();
    let mut files = Vec::new();
    let project = launch_dir
        .ancestors()
        .find(|d| d.join(".git").exists())
        .unwrap_or(launch_dir);
    for dir in home.ancestors().chain(launch_dir.ancestors()) {
        reads.push(dir.to_path_buf());
        // The project is readable already; an entry there is agent-planted
        // and must not resolve anywhere for it (#716).
        if dir.starts_with(project) {
            continue;
        }
        for name in [".claude", ".agents", ".opencode"] {
            grant_dir(home, &dir.join(name), &mut reads)?;
        }
    }
    startup_files(home, launch_dir, &mut files)?;
    reads.sort();
    reads.dedup();
    files.append(&mut reads);
    files.sort();
    files.dedup();
    for p in files.iter().chain(&denied).chain(&pinned) {
        crate::sandbox::validate_sbpl_path(p)?;
    }
    let lit = |ps: &[PathBuf]| {
        ps.iter()
            .map(|p| format!(" (literal \"{}\")", p.display()))
            .collect::<String>()
    };
    // `file-read*`, not `file-read-data`: Seatbelt lets an allow on the
    // narrower operation beat a later `file-read*` deny, whatever the order.
    let before = if files.is_empty() {
        String::new()
    } else {
        format!(
            ";; OpenCode v2 discovery: dir listings, config and instruction files\n\
             (allow file-read*{})\n",
            lit(&files)
        )
    };
    let tail = format!(
        "\n;; OpenCode v2 session service (#710)\n\
         (deny file-read* file-write*{})\n\
         (deny file-write-unlink{})\n\
         (allow network-outbound (remote tcp \"localhost:{port}\"))\n",
        lit(&denied),
        lit(&pinned),
    );
    Ok((before, tail))
}

/// Runs inside the sandbox as `sh -c RUN_WRAPPER <opencode> run …`: start the
/// session service, then `exec` into `run` so SIGTERM/SIGHUP forwarded to the
/// child reach it directly. The service is not stopped here: cplt stops it
/// from outside the sandbox when the session ends ([`ServiceGuard`]).
const RUN_WRAPPER: &str = "\"$0\" service start >/dev/null || exit $?; exec \"$0\" \"$@\"";

/// OpenCode global flags that take no value, and those that take one.
const GLOBAL_FLAGS: [&str; 2] = ["--print-logs", "--pure"];
const GLOBAL_VALUE_FLAGS: [&str; 1] = ["--log-level"];
/// `run` flags that take a separate value.
const RUN_VALUE_FLAGS: [&str; 12] = [
    "-m",
    "--model",
    "--agent",
    "-s",
    "--session",
    "--format",
    "-f",
    "--file",
    "--dir",
    "--title",
    "--variant",
    "--port",
];

/// Whether `args` is `[known global flags] run [flags] prompt…` that should be
/// wrapped. Unknown global flags, `--server`/`--standalone` and help before
/// the prompt or `--` leave the launch alone.
fn wants_service(args: &[String]) -> bool {
    let mut i = 0;
    while let Some(a) = args.get(i) {
        let a = a.as_str();
        if GLOBAL_FLAGS.contains(&a) {
            i += 1;
        } else if GLOBAL_VALUE_FLAGS.contains(&a) {
            i += 2;
        } else if a.starts_with("--log-level=") {
            i += 1;
        } else {
            break;
        }
    }
    if args.get(i).map(String::as_str) != Some("run") {
        return false;
    }
    let mut it = args[i + 1..].iter().map(String::as_str);
    while let Some(a) = it.next() {
        match a {
            "--" => break,
            "--standalone" | "--server" | "-h" | "--help" => return false,
            _ if a.starts_with("--server=") => return false,
            _ if RUN_VALUE_FLAGS.contains(&a) => {
                it.next();
            }
            _ if a.starts_with('-') => {}
            _ => break,
        }
    }
    true
}

/// The program and arguments for a v2 launch (#1138).
///
/// From 2.2, `opencode run` never starts the background service: with no
/// registered one it spawns a private `serve --port 0` and talks to it on a
/// random loopback port. The profile opens loopback to the session port only,
/// so that connect fails with `Transport: EPERM`, and opening every loopback
/// port would reopen the SSRF path the localhost deny closes. So cplt starts
/// the session's own service first (the one the TUI starts by itself), and
/// `run` finds it through the session's registration. `--server` and
/// `--standalone` are the user's explicit choice and are left alone.
pub fn launch(bin: &Path, args: &[String]) -> (PathBuf, Vec<String>) {
    if !wants_service(args) {
        return (bin.to_path_buf(), args.to_vec());
    }
    let mut out = vec!["-c".into(), RUN_WRAPPER.into(), bin.display().to_string()];
    out.extend(args.iter().cloned());
    (PathBuf::from("/bin/sh"), out)
}

/// Host-side notes for a v2 launch, read by cplt and never passed into the
/// sandbox:
///
/// - a live host service shares `opencode.db` and resumes unfinished turns it
///   finds there, so it can carry on this session's work outside the sandbox;
/// - a fresh database skips the legacy `auth.json` import, so a user with v1
///   credentials starts logged out.
pub fn host_warnings(home: &Path) -> Vec<String> {
    let state = xdg_base("XDG_STATE_HOME", home, ".local/state");
    let data = xdg_base("XDG_DATA_HOME", home, ".local/share").join("opencode");
    let mut out = Vec::new();
    if let Some(pid) = host_service_pid(&state.join("opencode/service.json")) {
        out.push(format!(
            "A host OpenCode service (pid {pid}) is running and shares opencode.db with \
             this session. It may continue this session's unfinished turns outside the \
             sandbox. Stop it (`opencode service stop`) to keep all work inside cplt."
        ));
    }
    if logged_out_after_upgrade(
        &data,
        &crate::sandbox::cplt_state_file(home, "opencode-v2-credentials-seen"),
    ) {
        out.push(
            "OpenCode v2 did not import your v1 credentials (auth.json). Run \
             `opencode auth login`, or `opencode auth import` with an exported file."
                .into(),
        );
    }
    out
}

/// Stops the session's own service when dropped (#1141): the service a v2
/// session starts daemonizes, so it is no child of cplt and outlives the
/// session otherwise. Hold it until the agent has exited; drop it before the
/// scratch dir is removed. Covers normal exit, forwarded signals (cplt waits
/// for the child, then returns) and error returns. macOS only: on Linux v2
/// runs only under bubblewrap, whose pid namespace takes the service with it
/// (and whose pids the registration would name, not the host's).
#[cfg(target_os = "macos")]
pub struct ServiceGuard {
    scratch: PathBuf,
    registration: PathBuf,
    port: u16,
}

#[cfg(target_os = "macos")]
impl ServiceGuard {
    pub fn new(scratch: &Path, port: u16) -> Self {
        Self {
            scratch: scratch.to_path_buf(),
            registration: scratch.join("opencode-v2/state/opencode/service.json"),
            port,
        }
    }

    /// The registration, and every path under the session's state dir, is
    /// agent-writable, so identity rests on neither: the process must be
    /// sandboxed, be allowed to write this session's scratch dir, and listen
    /// on the loopback port cplt picked for this session. A service the user
    /// started outside cplt is not sandboxed; another session's profile does
    /// not grant this scratch dir. `started` was read before these checks, so
    /// a match after them shows they all saw the same process.
    fn owns(&self, pid: i32, started: (u64, u64)) -> bool {
        sandboxed(pid)
            && may_write(pid, &self.scratch)
            && listens_on(pid, self.port)
            && start_time(pid) == Some(started)
    }
}

#[cfg(target_os = "macos")]
impl Drop for ServiceGuard {
    fn drop(&mut self) {
        let Some(pid) = host_service_pid(&self.registration) else {
            return;
        };
        let Some(started) = start_time(pid) else {
            return;
        };
        if !self.owns(pid, started) {
            return;
        }
        // SAFETY: plain signals to a pid just checked.
        unsafe { libc::kill(pid, libc::SIGTERM) };
        for _ in 0..30 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if unsafe { libc::kill(pid, 0) } != 0 {
                return;
            }
        }
        // SIGTERM may have closed the listener, so the port check cannot be
        // repeated; the start time shows the pid was not reused.
        if start_time(pid) == Some(started) {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
}

/// When `pid` started, as (seconds, microseconds).
#[cfg(target_os = "macos")]
fn start_time(pid: i32) -> Option<(u64, u64)> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` is a live buffer of `size` bytes.
    let n =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    (n == size).then_some((info.pbi_start_tvsec, info.pbi_start_tvusec))
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn sandbox_check(
        pid: libc::pid_t,
        op: *const libc::c_char,
        kind: libc::c_int,
        ...
    ) -> libc::c_int;
}

/// macOS hides other processes' environments, so ask Seatbelt.
#[cfg(target_os = "macos")]
fn sandboxed(pid: i32) -> bool {
    // SAFETY: a null operation only asks whether `pid` is sandboxed.
    unsafe { sandbox_check(pid, std::ptr::null(), 0) == 1 }
}

/// Whether Seatbelt lets `pid` write `path`. Also true for a process with no
/// sandbox, so ask [`sandboxed`] too; false when `path` is gone.
#[cfg(target_os = "macos")]
fn may_write(pid: i32, path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    /// `SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT`: the next argument is a
    /// path, and a denial is not logged as a violation.
    const PATH_NO_REPORT: libc::c_int = 1 | 0x4000_0000;
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: both strings are NUL-terminated and outlive the call.
    unsafe {
        sandbox_check(
            pid,
            c"file-write-data".as_ptr(),
            PATH_NO_REPORT,
            path.as_ptr(),
        ) == 0
    }
}

/// Whether `pid` holds a TCP listener on `port`. Runs only at teardown, when
/// a registration names a live process. `-b` keeps lsof off kernel calls that
/// block on a dead network mount, and `-w` drops the warnings about that.
#[cfg(target_os = "macos")]
fn listens_on(pid: i32, port: u16) -> bool {
    #[allow(clippy::disallowed_methods)] // absolute path
    let mut cmd = std::process::Command::new("/usr/sbin/lsof");
    crate::clean_env::helper_env(&mut cmd);
    cmd.args(["-bwnP", "-a", "-t", "-sTCP:LISTEN"])
        .arg(format!("-p{pid}"))
        .arg(format!("-iTCP@127.0.0.1:{port}"));
    prints_pid(cmd, pid, crate::git::GIT_TIMEOUT)
}

/// Whether `cmd` prints `pid` on a line of its own. It is killed after
/// `limit`, which counts as no: a stuck check must not hold up the exit.
#[cfg(target_os = "macos")]
fn prints_pid(cmd: std::process::Command, pid: i32, limit: std::time::Duration) -> bool {
    crate::git::output_bounded(cmd, limit).is_ok_and(|o| {
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .any(|l| l.trim() == pid.to_string())
    })
}

/// The pid in a service registration, if that process is alive.
fn host_service_pid(registration: &Path) -> Option<i32> {
    // Agent-writable dir: a planted FIFO or symlink must not hang or leak.
    let body = crate::agent::read_small_regular_file(registration)?;
    let v: serde_json::Value = serde_json::from_str(&body).ok()?;
    let pid = i32::try_from(v.get("pid")?.as_i64()?)
        .ok()
        .filter(|p| *p > 0)?;
    // SAFETY: signal 0 only checks that the pid exists.
    let alive = unsafe { libc::kill(pid, 0) } == 0
        || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    alive.then_some(pid)
}

/// `auth.json` holds entries but the database has no credential row. Reads
/// only the size of `auth.json` and a row count. After one count a marker
/// in cplt's state dir skips the check, so steady-state launch spawns nothing.
fn logged_out_after_upgrade(data: &Path, marker: &Path) -> bool {
    if marker.exists() || std::fs::metadata(data.join("auth.json")).map_or(true, |m| m.len() <= 2) {
        return false;
    }
    let db = data.join("opencode.db");
    if !db.exists() {
        return true;
    }
    // No sqlite3, not a plain file, or a schema we do not know: stay quiet.
    let Some(rows) = sqlite_count(&db, "credential") else {
        return false;
    };
    // Any answer settles it: hint once at most, then never spawn again.
    if let Some(dir) = marker.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(marker, "");
    rows == 0
}

/// `SELECT count(*) FROM <table>` on an OpenCode database, read-only. The
/// data dir is agent-writable, so only a plain file is opened: a planted FIFO
/// would hang sqlite3, and this runs before the sandbox starts.
fn sqlite_count(db: &Path, table: &str) -> Option<u64> {
    if !std::fs::symlink_metadata(db).ok()?.is_file() {
        return None;
    }
    let sqlite = crate::git::trusted_binary("sqlite3")?;
    #[allow(clippy::disallowed_methods)] // resolved above, not a PATH lookup
    let o = crate::clean_env::helper_command(sqlite)
        .args(["-readonly", "-batch", "-init", "/dev/null"])
        .arg(db)
        .arg(format!("SELECT count(*) FROM {table}"))
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    String::from_utf8_lossy(&o.stdout).trim().parse().ok()
}

/// The database exists and its schema bootstrap has committed. The file is
/// created before the migrations run, so existence alone is not enough.
fn bootstrapped(db: &Path) -> bool {
    sqlite_count(db, "migration").is_some_and(|n| n > 0)
}

/// On a first run (no `opencode.db` yet) two services that bootstrap the
/// database at once can fail with "database is locked": upstream locks the
/// bootstrap per process only. First launches take a host-side lock in cplt's
/// state dir; a background thread holds it until the bootstrap has committed,
/// or `limit`. A waiter never blocks longer than `limit`, and the lock goes
/// with the process if cplt exits sooner. Returns a warning when the lock
/// cannot be used at all; the launch then goes ahead ungated.
pub fn first_run_gate(home: &Path) -> Option<String> {
    let db = xdg_base("XDG_DATA_HOME", home, ".local/share").join("opencode/opencode.db");
    let lock = crate::sandbox::cplt_state_file(home, "opencode-v2-first-run.lock");
    gate(db, &lock, std::time::Duration::from_secs(15), bootstrapped)
}

fn gate(
    db: PathBuf,
    lock: &Path,
    limit: std::time::Duration,
    ready: fn(&Path) -> bool,
) -> Option<String> {
    const TICK: std::time::Duration = std::time::Duration::from_millis(100);
    if db.exists() {
        return None;
    }
    let warn = |e: &dyn std::fmt::Display| {
        Some(format!(
            "Cannot serialize OpenCode's first start ({}: {e}); two sessions started \
             at once may fail with \"database is locked\".",
            lock.display()
        ))
    };
    let file = lock
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::File::create(lock));
    let file = match file {
        Ok(f) => f,
        Err(e) => return warn(&e),
    };
    let start = std::time::Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < limit => {
                std::thread::sleep(TICK);
            }
            Err(std::fs::TryLockError::WouldBlock) => return None,
            Err(std::fs::TryLockError::Error(e)) => return warn(&e),
        }
    }
    if ready(&db) {
        return None; // an earlier launch finished it while we waited
    }
    std::thread::spawn(move || {
        while !ready(&db) && start.elapsed() < limit {
            std::thread::sleep(TICK);
        }
        drop(file);
    });
    None
}

/// The files v2 reads at startup outside the launch dir. Discovery resolves
/// and reads each `opencode.json(c)` as config (#718), and the instruction
/// loader blocks the session when an `AGENTS.md` it finds cannot be read.
/// v2 walks `AGENTS.md` from the launch dir up to `$HOME`, or up to the
/// project root when the launch dir is outside `$HOME` (instruction.ts).
fn startup_files(home: &Path, launch_dir: &Path, files: &mut Vec<PathBuf>) -> Result<(), String> {
    let project = launch_dir.ancestors().find(|d| d.join(".git").exists());
    let stop = if launch_dir.starts_with(home) {
        home
    } else {
        project.unwrap_or(launch_dir)
    };
    let project = project.unwrap_or(launch_dir);
    for dir in home.ancestors().chain(launch_dir.ancestors()) {
        // The project is readable already, and the agent can plant there.
        if dir.starts_with(project) {
            continue;
        }
        let agents = launch_dir.starts_with(dir) && dir.starts_with(stop);
        for name in ["opencode.json", "opencode.jsonc", "AGENTS.md"] {
            if name != "AGENTS.md" || agents {
                grant_file(home, &dir.join(name), files)?;
            }
        }
    }
    Ok(())
}

/// Grants `file` as a literal if it is a plain file with one link, or a
/// symlink (dotfile managers) whose launch-time target is one. The spelled
/// and the resolved path are granted, never a subpath, so repointing the link
/// later exposes nothing. A hard link, directory, FIFO, dangling link or a
/// target the sandbox denies is refused by name rather than left to fail as
/// EPERM. The grant itself goes before the profile's denies, so a deny this
/// check misses (`deny.paths`, `.env`) still wins in the kernel.
fn grant_file(home: &Path, file: &Path, reads: &mut Vec<PathBuf>) -> Result<(), String> {
    if std::fs::symlink_metadata(file).is_err() {
        return Ok(());
    }
    let fail = |why: String| {
        Err(format!(
            "{why}. OpenCode v2 reads {} at startup and stops when it cannot. \
             Replace it with a regular file or move it.",
            file.display()
        ))
    };
    let Ok(real) = std::fs::canonicalize(file) else {
        return fail(format!("{} is a dangling symlink", file.display()));
    };
    let shown = if real == file {
        file.display().to_string()
    } else {
        format!("{} points to {}, which", file.display(), real.display())
    };
    if !std::fs::symlink_metadata(&real).is_ok_and(|m| m.is_file() && m.nlink() == 1) {
        return fail(format!("{shown} is not a regular file with one link"));
    }
    if crate::sandbox::first_party_read_target(home, file).as_ref() != Some(&real) {
        return fail(format!("{shown} is a file the sandbox denies"));
    }
    reads.extend([real, file.to_path_buf()]);
    Ok(())
}

/// Grants the listing of a `.claude`, `.agents` or `.opencode` entry v2
/// stats at startup: the spelled path, and its target when that is a
/// directory outside every sandbox deny. Anything else that exists is
/// refused, naming link and target: a planted link could name a key.
#[cfg(target_os = "macos")]
fn grant_dir(home: &Path, entry: &Path, reads: &mut Vec<PathBuf>) -> Result<(), String> {
    reads.push(entry.to_path_buf());
    if std::fs::symlink_metadata(entry).is_err() {
        return Ok(());
    }
    let real = std::fs::canonicalize(entry);
    if let Ok(real) = &real
        && real.is_dir()
        && !crate::sandbox::dir_overlaps_credentials(home, real)
    {
        reads.push(real.clone());
        return Ok(());
    }
    let cause = match &real {
        Err(_) => "is a dangling symlink".to_string(),
        Ok(r) if !r.is_dir() => format!("resolves to {}, which is not a directory", r.display()),
        Ok(r) => format!(
            "resolves to {}, which holds or sits inside a path the sandbox denies \
             (credentials or cplt's own state)",
            r.display()
        ),
    };
    let parent = entry.parent().unwrap_or(entry);
    // $HOME and its parents are listed from any launch dir.
    let elsewhere = if home.starts_with(parent) {
        String::new()
    } else {
        format!(
            "  - launch from a directory outside {} (another checkout or worktree);\n",
            parent.display()
        )
    };
    Err(format!(
        "{} {cause}.\n  \
         OpenCode v2 lists every .claude, .agents and .opencode entry in $HOME and in \
         each parent of the launch directory at startup, and stops if it cannot. cplt \
         will not open this one to it.\n  \
         To fix it, do one of these:\n  \
         - point the entry at a plain directory with no credentials in it, or remove it;\n\
         {elsewhere}  \
         - run another agent for this project, e.g. --agent copilot.",
        entry.display(),
    ))
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "macos")]
    #[test]
    fn listener_probe_gets_only_the_helper_env() {
        let before = crate::clean_env::helper_env_calls();
        let _ = listens_on(i32::try_from(std::process::id()).unwrap(), 1);
        assert_eq!(crate::clean_env::helper_env_calls(), before + 1);
    }

    #[test]
    fn run_starts_the_session_service_first() {
        let bin = Path::new("/x/opencode");
        let a = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
        let (prog, args) = launch(bin, &a(&["run", "hi"]));
        assert_eq!(prog, Path::new("/bin/sh"));
        assert_eq!(args[0], "-c");
        assert!(args[1].contains("service start") && args[1].contains("exec \"$0\""));
        assert!(!args[1].contains("service stop"));
        assert_eq!(&args[2..], &a(&["/x/opencode", "run", "hi"])[..]);
        for keep in [
            &["run", "--server", "u"][..],
            &["run", "--server=u"],
            &["run", "--standalone"],
            &["run", "--help"],
            &["run", "-h"],
            &["--print-logs", "--bogus", "run", "hi"],
            &[],
            &["serve"],
        ] {
            assert_eq!(
                launch(bin, &a(keep)),
                (bin.to_path_buf(), a(keep)),
                "{keep:?}"
            );
        }
    }

    #[test]
    fn run_after_global_flags_and_prompt_flags() {
        let bin = Path::new("/x/opencode");
        let a = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
        for wrap in [
            &["--print-logs", "run", "hi"][..],
            &["--log-level", "DEBUG", "run", "hi"],
            &["run", "-m", "p/m", "hi"],
            &["run", "hi", "--server", "u"],
            &["run", "--", "--standalone"],
            &["run", "-m", "--server", "hi"],
        ] {
            assert_eq!(launch(bin, &a(wrap)).0, Path::new("/bin/sh"), "{wrap:?}");
        }
    }

    /// Stub only: the wrapper must hand SIGTERM to `run` itself, not stop at `sh`.
    #[test]
    #[allow(clippy::disallowed_methods)] // test drives /bin/sh with a stub binary
    fn run_receives_sigterm_sent_to_the_wrapper() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let stub = tmp.path().join("opencode");
        let mark = tmp.path().join("got-term");
        std::fs::write(
            &stub,
            format!(
                "#!/bin/sh\n[ \"$1\" = service ] && exit 0\n\
                 trap 'echo term > {}; exit 0' TERM\n\
                 echo ready > {}/ready\n\
                 while :; do sleep 0.1; done\n",
                mark.display(),
                tmp.path().display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (prog, args) = launch(&stub, &["run".to_string(), "hi".to_string()]);
        let mut child = std::process::Command::new(prog).args(args).spawn().unwrap();
        for _ in 0..100 {
            if tmp.path().join("ready").exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(tmp.path().join("ready").exists(), "stub run never started");
        unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        child.wait().unwrap();
        assert!(mark.exists(), "run did not receive SIGTERM");
    }

    use super::*;

    /// #1164: the history grant v2 really emits counts as a write grant, so
    /// the session summary cannot be aimed at it.
    #[cfg(target_os = "macos")]
    #[test]
    fn prompt_history_grant_is_a_write_grant() {
        let home = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(home.path()).unwrap();
        let scratch = home.join("scratch");
        let launch = home.join("proj");
        std::fs::create_dir_all(&launch).unwrap();
        // Pinned, whatever the ambient env: an inherited XDG_STATE_HOME would
        // otherwise point the test (and its write) somewhere else.
        let (state, config) = (home.join("state"), home.join("config"));
        let history = state.join("opencode/prompt-history.jsonl");
        std::fs::create_dir_all(history.parent().unwrap()).unwrap();
        std::fs::write(&history, "").unwrap();
        let session = temp_env::with_vars(
            [
                ("XDG_STATE_HOME", Some(state.as_os_str())),
                ("XDG_CONFIG_HOME", Some(config.as_os_str())),
                ("OPENCODE_CONFIG_DIR", None),
            ],
            || prepare(&scratch, &home, &launch).unwrap(),
        );
        let grants = crate::sandbox::write_grant_paths(&session.sbpl_before_denies);
        assert!(grants.contains(&history), "{grants:?}");
    }

    /// An `nc` on a free loopback port, under `profile` when given, with the
    /// guard for a session whose registration names it.
    #[cfg(target_os = "macos")]
    fn listener(scratch: &Path, profile: Option<&str>) -> (std::process::Child, ServiceGuard) {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let (prog, pre): (_, Vec<&str>) = match profile {
            Some(p) => ("/usr/bin/sandbox-exec", vec!["-p", p, "/usr/bin/nc"]),
            None => ("/usr/bin/nc", vec![]),
        };
        #[allow(clippy::disallowed_methods)] // test: absolute path
        let mut child = std::process::Command::new(prog)
            .args(pre)
            .args(["-l", "127.0.0.1", &port.to_string()])
            .stdin(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        for _ in 0..100 {
            if listens_on(pid, port) {
                let guard = ServiceGuard::new(scratch, port);
                std::fs::create_dir_all(guard.registration.parent().unwrap()).unwrap();
                std::fs::write(&guard.registration, format!("{{\"pid\":{pid}}}")).unwrap();
                return (child, guard);
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("nc never listened on {port}");
    }

    /// The registration and the port do not make a process this session's:
    /// it must also be sandboxed and able to write this session's scratch
    /// dir (#1172). Each case holds the port and is named by the registration.
    #[cfg(target_os = "macos")]
    #[test]
    fn teardown_signals_only_this_sessions_service() {
        use std::os::unix::process::ExitStatusExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (mine, other) = (root.join("mine"), root.join("other"));
        std::fs::create_dir_all(&mine).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let writes = |dir: &Path| {
            format!(
                "(version 1)(allow default)(deny file-write*)(allow file-write* (subpath \"{}\"))",
                dir.display()
            )
        };

        for (who, profile) in [
            ("an unsandboxed process", None),
            ("another session's process", Some(writes(&other))),
        ] {
            let (mut child, guard) = listener(&mine, profile.as_deref());
            drop(guard);
            let ended = child.try_wait().unwrap();
            let _ = child.kill();
            let _ = child.wait();
            assert_eq!(ended, None, "{who} on the session port was signalled");
        }

        let (mut child, guard) = listener(&mine, Some(&writes(&mine)));
        // Reaped as it ends, or the guard would wait for a zombie.
        let reaper = std::thread::spawn(move || child.wait().unwrap());
        drop(guard);
        assert_eq!(reaper.join().unwrap().signal(), Some(libc::SIGTERM));
    }

    /// A pid reused between the checks is another process (#1172).
    #[cfg(target_os = "macos")]
    #[test]
    fn owns_rejects_a_pid_with_another_start_time() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut child, guard) = listener(tmp.path(), Some("(version 1)(allow default)"));
        let pid = i32::try_from(child.id()).unwrap();
        let (sec, usec) = start_time(pid).unwrap();
        let same = guard.owns(pid, (sec, usec));
        let reused = guard.owns(pid, (sec - 1, usec));
        let _ = child.kill();
        let _ = child.wait();
        assert!(same, "control: the session's own service is owned");
        assert!(!reused);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_stuck_listener_probe_is_cut_off() {
        #[allow(clippy::disallowed_methods)] // test: absolute path
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", "echo 1; exec /bin/sleep 20"]);
        let begun = std::time::Instant::now();
        assert!(!prints_pid(cmd, 1, std::time::Duration::from_millis(200)));
        assert!(begun.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn host_service_pid_needs_a_live_process() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = tmp.path().join("service.json");
        let me = std::process::id();
        std::fs::write(&reg, format!("{{\"pid\":{me},\"password\":\"x\"}}")).unwrap();
        assert_eq!(host_service_pid(&reg), Some(me as i32));
        // A reaped child's pid is free.
        #[allow(clippy::disallowed_methods)] // test: any short-lived process
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let dead = child.id();
        child.wait().unwrap();
        std::fs::write(&reg, format!("{{\"pid\":{dead}}}")).unwrap();
        assert_eq!(host_service_pid(&reg), None);
        std::fs::write(&reg, "{}").unwrap();
        assert_eq!(host_service_pid(&reg), None);
        // A planted FIFO must not hang the launch.
        std::fs::remove_file(&reg).unwrap();
        let c = std::ffi::CString::new(reg.to_str().unwrap()).unwrap();
        // SAFETY: valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_eq!(host_service_pid(&reg), None);
    }

    #[test]
    fn logged_out_after_upgrade_reads_the_credential_count() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let st = tmp.path().join("st/opencode-v2-credentials-seen");
        std::fs::create_dir_all(&data).unwrap();
        assert!(!logged_out_after_upgrade(&data, &st), "no auth.json");
        std::fs::write(data.join("auth.json"), "{}").unwrap();
        assert!(!logged_out_after_upgrade(&data, &st), "empty auth.json");
        std::fs::write(data.join("auth.json"), "{\"a\":{}}").unwrap();
        assert!(logged_out_after_upgrade(&data, &st), "no database yet");
        let db = data.join("opencode.db");
        #[allow(clippy::disallowed_methods)] // resolved, not a PATH lookup
        let sql = |q: &str| {
            crate::git::trusted_binary("sqlite3")
                .map(std::process::Command::new)
                .and_then(|mut c| c.arg(&db).arg(q).status().ok())
                .is_some_and(|s| s.success())
        };
        if !sql("CREATE TABLE credential (id TEXT)") {
            return; // no sqlite3 on this host
        }
        assert!(logged_out_after_upgrade(&data, &st), "no credential rows");
        let marker = st.clone();
        assert!(marker.exists(), "hint once, then skip");
        assert!(!logged_out_after_upgrade(&data, &st), "marker skips");
        std::fs::remove_file(&marker).unwrap();
        assert!(sql("INSERT INTO credential VALUES ('c')"));
        assert!(!logged_out_after_upgrade(&data, &st));
        assert!(marker.exists());
    }

    #[test]
    fn sqlite_count_refuses_a_fifo() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("opencode.db");
        let c = std::ffi::CString::new(db.to_str().unwrap()).unwrap();
        // SAFETY: valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let t = std::time::Instant::now();
        assert_eq!(sqlite_count(&db, "credential"), None);
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
    }

    /// Test stand-in for the migration check: a non-empty file is "done".
    fn non_empty(db: &Path) -> bool {
        std::fs::metadata(db).is_ok_and(|m| m.len() > 0)
    }

    #[test]
    fn first_run_gate_serializes_until_the_bootstrap_is_done() {
        use std::time::{Duration, Instant};
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("opencode.db");
        let lock = tmp.path().join("st/first-run.lock");
        let limit = Duration::from_secs(10);
        assert_eq!(gate(db.clone(), &lock, limit, non_empty), None);
        let t = Instant::now();
        let maker = {
            let db = db.clone();
            std::thread::spawn(move || {
                // The file appears before the bootstrap commits.
                std::thread::sleep(Duration::from_millis(200));
                std::fs::write(&db, "").unwrap();
                std::thread::sleep(Duration::from_millis(600));
                std::fs::write(&db, "x").unwrap();
            })
        };
        // A second first-run launch, started before the file exists.
        assert_eq!(gate(db.clone(), &lock, limit, non_empty), None);
        let waited = t.elapsed();
        maker.join().unwrap();
        assert!(waited >= Duration::from_millis(700), "{waited:?}");
        assert!(waited < limit, "{waited:?}");
        let t = Instant::now();
        assert_eq!(gate(db, &lock, limit, non_empty), None);
        assert!(t.elapsed() < Duration::from_millis(50), "database exists");
    }

    #[test]
    fn first_run_gate_warns_when_the_lock_is_unusable() {
        let tmp = tempfile::tempdir().unwrap();
        let lock = tmp.path().join("lockdir");
        std::fs::create_dir(&lock).unwrap(); // File::create on a dir fails
        let w = gate(
            tmp.path().join("opencode.db"),
            &lock,
            std::time::Duration::from_secs(1),
            non_empty,
        );
        assert!(w.is_some_and(|w| w.contains("database is locked")));
    }

    /// #806: the one global config is loaded by its real path, not through
    /// an overlay link; both files present keep today's links.
    #[test]
    fn global_config_is_loaded_by_its_real_path() {
        let tmp = crate::scratch::canonical_tempdir();
        let oc = tmp.path().join("opencode");
        std::fs::create_dir_all(&oc).unwrap();

        assert_eq!(global_config_file(&oc), None, "no config");
        std::fs::write(oc.join("opencode.jsonc"), "{}").unwrap();
        assert_eq!(global_config_file(&oc), Some(oc.join("opencode.jsonc")));
        temp_env::with_var("OPENCODE_CONFIG", Some("/x/own.json"), || {
            assert_eq!(
                global_config_file(&oc),
                Some(oc.join("opencode.jsonc")),
                "dropped anyway"
            );
        });
        std::fs::write(oc.join("opencode.json"), "{}").unwrap();
        assert_eq!(global_config_file(&oc), None, "both files");

        std::fs::remove_file(oc.join("opencode.json")).unwrap();
        std::fs::create_dir(oc.join("agent")).unwrap();
        let ov = tmp.path().join("ov");
        build_overlay(tmp.path(), &oc, &ov, true, false).unwrap();
        assert!(std::fs::symlink_metadata(ov.join("opencode/opencode.jsonc")).is_err());
        assert!(ov.join("opencode/agent").is_dir());

        let s = temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", Some(tmp.path().to_str().unwrap())),
                ("XDG_STATE_HOME", None),
                ("OPENCODE_CONFIG", None),
                ("OPENCODE_CONFIG_DIR", None),
            ],
            || prepare(&tmp.path().join("s"), tmp.path(), &tmp.path().join("r")).unwrap(),
        );
        let env: std::collections::HashMap<_, _> = s.env.into_iter().collect();
        assert_eq!(
            env["OPENCODE_CONFIG"],
            oc.join("opencode.jsonc").display().to_string()
        );
    }

    #[test]
    fn overlay_links_everything_but_the_service_files() {
        let tmp = tempfile::tempdir().unwrap();
        let user = tmp.path().join("user");
        std::fs::create_dir_all(user.join("opencode/agent")).unwrap();
        std::fs::create_dir_all(user.join("git")).unwrap();
        std::fs::write(user.join("opencode/opencode.json"), "{}").unwrap();
        std::fs::write(user.join("opencode/service.json"), "{\"password\":\"x\"}").unwrap();
        let ov = tmp.path().join("ov");
        build_overlay(&user, &user.join("opencode"), &ov, false, false).unwrap();
        assert_eq!(
            std::fs::read_link(ov.join("git")).unwrap(),
            user.join("git")
        );
        assert!(!ov.join("opencode").is_symlink());
        for e in ["agent", "opencode.json"] {
            assert_eq!(
                std::fs::read_link(ov.join("opencode").join(e)).unwrap(),
                user.join("opencode").join(e)
            );
        }
        assert!(!ov.join("opencode/service.json").exists());
        // A user without a config dir still gets the overlay.
        let missing = tmp.path().join("missing");
        build_overlay(
            &missing,
            &missing.join("opencode"),
            &tmp.path().join("ov2"),
            false,
            false,
        )
        .unwrap();
        assert!(tmp.path().join("ov2/opencode").is_dir());
    }

    /// A dotfiles-style symlinked `opencode/` dir: the resolved file is denied.
    #[cfg(target_os = "macos")]
    #[test]
    fn service_json_is_denied_at_its_resolved_path() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(root.join("dotfiles/opencode")).unwrap();
        std::fs::create_dir_all(root.join("cfg")).unwrap();
        std::os::unix::fs::symlink(root.join("dotfiles/opencode"), root.join("cfg/opencode"))
            .unwrap();
        let tail = profile_tail(&root, &root, &[root.join("cfg/opencode/service.json")], 1)
            .unwrap()
            .1;
        for f in [
            "cfg/opencode/service.json",
            "dotfiles/opencode/service.json",
        ] {
            assert!(
                tail.contains(&format!("(literal \"{}\")", root.join(f).display())),
                "{f}"
            );
        }
    }

    /// Kernel check: the writable host state dir cannot be renamed away to
    /// carry `service.json` out from under its literal deny, and the file
    /// itself cannot be read. Control: without the tail the rename works.
    #[cfg(target_os = "macos")]
    #[test]
    #[allow(clippy::disallowed_methods)] // fixed /usr/bin/sandbox-exec, /bin tools
    fn host_service_json_survives_a_rename_of_its_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let state = root.join("state/opencode");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(root.join("proj")).unwrap();
        std::fs::write(state.join("service.json"), "{}").unwrap();
        let tail = profile_tail(&root, &root, &[state.join("service.json")], 1)
            .unwrap()
            .1;
        let run = |profile: &str, cmd: &[&str]| {
            std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", profile])
                .args(cmd)
                .output()
                .unwrap()
                .status
                .success()
        };
        let guarded = format!("(version 1)(allow default){tail}");
        let moved = root.join("proj/moved");
        let mv = ["/bin/mv", state.to_str().unwrap(), moved.to_str().unwrap()];
        assert!(!run(&guarded, &mv), "rename of the state dir must fail");
        let cat = state.join("service.json");
        assert!(!run(&guarded, &["/bin/cat", cat.to_str().unwrap()]));
        assert!(run("(version 1)(allow default)", &mv), "control");
    }

    /// A refused ancestor `.claude` says why and what to do instead.
    #[cfg(target_os = "macos")]
    #[test]
    fn refused_ancestor_dir_entry_names_cause_and_remedy() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (home, a, c) = (root.join("h"), root.join("a"), root.join("a/b/c"));
        std::fs::create_dir_all(&c).unwrap();
        std::os::unix::fs::symlink(root.join("gone"), a.join(".claude")).unwrap();
        let err = profile_tail(&home, &c, &[root.join("x/service.json")], 1).unwrap_err();
        assert!(err.contains("is a dangling symlink"), "{err}");
        assert!(
            err.contains(&format!("launch from a directory outside {}", a.display())),
            "{err}"
        );
        assert!(err.contains("--agent"), "{err}");
    }

    /// Kernel check (#718): a plain `opencode.json` or `AGENTS.md` in an
    /// ancestor of the launch dir is readable, and so is a symlink to a plain
    /// file (at both names); a hard link, directory, FIFO or dangling link
    /// there is refused by name.
    #[cfg(target_os = "macos")]
    #[test]
    #[allow(clippy::disallowed_methods)] // fixed /usr/bin/sandbox-exec, /bin/cat
    fn ancestor_opencode_json_is_readable_only_as_a_plain_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (a, b, c) = (root.join("a"), root.join("a/b"), root.join("a/b/c"));
        std::fs::create_dir_all(&c).unwrap();
        std::fs::write(a.join("opencode.json"), "PLAIN").unwrap();
        std::fs::write(a.join("AGENTS.md"), "AGENTS").unwrap();
        std::fs::write(root.join("secret"), "SECRET").unwrap();
        std::fs::write(root.join("dot"), "DOT").unwrap();
        std::os::unix::fs::symlink(root.join("dot"), b.join("AGENTS.md")).unwrap();
        let svc = [root.join("x/service.json")];
        let refused = |f: PathBuf| {
            let err = profile_tail(&root, &c, &svc, 1).unwrap_err();
            assert!(err.contains(&f.display().to_string()), "{err}");
            std::fs::remove_file(&f)
                .or_else(|_| std::fs::remove_dir(&f))
                .unwrap();
        };
        std::os::unix::fs::symlink(root.join("gone"), b.join("opencode.json")).unwrap();
        refused(b.join("opencode.json"));
        let fifo = std::ffi::CString::new(root.join("fifo").to_str().unwrap()).unwrap();
        // SAFETY: valid C string.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        std::os::unix::fs::symlink(root.join("fifo"), b.join("opencode.json")).unwrap();
        refused(b.join("opencode.json"));
        std::fs::hard_link(root.join("secret"), b.join("opencode.jsonc")).unwrap();
        refused(b.join("opencode.jsonc"));
        std::fs::create_dir(b.join("opencode.json")).unwrap();
        refused(b.join("opencode.json"));
        // In the launch dir (the project, already readable) a link is fine.
        std::os::unix::fs::symlink(root.join("secret"), c.join("opencode.json")).unwrap();
        let (before, tail) = profile_tail(&root, &c, &svc, 1).unwrap();
        assert!(!before.contains("c/opencode.json"), "{before}");
        let deny_root = format!("(deny file-read* (subpath \"{}\"))", root.display());
        let cat_with = |profile: &str, p: &Path| {
            let o = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", profile, "/bin/cat"])
                .arg(p)
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        let profile = format!("(version 1)(allow default){deny_root}{before}{tail}");
        let cat = |p: &Path| cat_with(&profile, p);
        assert_eq!(cat(&a.join("opencode.json")), "PLAIN");
        assert_eq!(cat(&a.join("AGENTS.md")), "AGENTS");
        assert_eq!(cat(&b.join("AGENTS.md")), "DOT", "symlink to a plain file");
        assert_eq!(cat(&root.join("secret")), "", "control: the deny holds");
        // A deny after the grants (the profile's deny section) still wins.
        let later = format!(
            "(version 1)(allow default){before}(deny file-read* (subpath \"{}\")){tail}",
            root.join("dot").display()
        );
        assert_eq!(cat_with(&later, &b.join("AGENTS.md")), "");
    }

    /// An ancestor `AGENTS.md` linked at a credential, a hard link or a dir
    /// is refused; a link to a plain file grants both paths.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn grant_file_refuses_links_into_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(home.join(".ssh/id_ed25519"), "KEY").unwrap();
        std::fs::write(home.join("notes.md"), "x").unwrap();
        let f = home.join("AGENTS.md");
        let mut reads = Vec::new();
        std::os::unix::fs::symlink(home.join(".ssh/id_ed25519"), &f).unwrap();
        assert!(grant_file(&home, &f, &mut reads).is_err());
        std::fs::remove_file(&f).unwrap();
        std::fs::hard_link(home.join("notes.md"), &f).unwrap();
        assert!(grant_file(&home, &f, &mut reads).is_err(), "hard link");
        std::fs::remove_file(&f).unwrap();
        std::fs::create_dir(&f).unwrap();
        assert!(grant_file(&home, &f, &mut reads).is_err(), "dir");
        std::fs::remove_dir(&f).unwrap();
        assert!(reads.is_empty());
        std::fs::write(home.join("dot.md"), "x").unwrap();
        std::os::unix::fs::symlink(home.join("dot.md"), &f).unwrap();
        grant_file(&home, &f, &mut reads).unwrap();
        assert_eq!(reads, [home.join("dot.md"), f]);
    }

    /// Every path where the GitHub MCP overlay must not happen (#797), and
    /// where the token must not even be asked for.
    #[test]
    fn github_mcp_stays_off_without_its_preconditions() {
        let tmp = crate::scratch::canonical_tempdir();
        let oc = tmp.path().join(".config/opencode");
        std::fs::create_dir_all(&oc).unwrap();
        let entry = r#"{"mcp":{"servers":{"gh":{"type":"remote","url":"https://api.githubcopilot.com/mcp"}}}}"#;
        let vars = [
            ("XDG_CONFIG_HOME", None::<&str>),
            ("XDG_STATE_HOME", None),
            ("OPENCODE_CONFIG_DIR", None),
            ("OPENCODE_CONFIG", None),
            ("OPENCODE_CONFIG_CONTENT", Some(entry)),
        ];
        temp_env::with_vars(vars, || {
            let mut s = prepare(tmp.path(), tmp.path(), &tmp.path().join("src/repo")).unwrap();
            let n = s.env.len();
            let deny = |d: &[&str]| d.iter().map(ToString::to_string).collect::<Vec<_>>();
            let never = || -> Option<crate::agent::SecretToken> { panic!("token asked for") };
            let all = |_: &str| true;
            // Host content that does not reach the sandbox does not count.
            assert!(!github_mcp(
                &mut s,
                tmp.path(),
                &[],
                |_| false,
                Some(1),
                never,
                None,
                |_| None
            ));
            // deny.env turns it off, for either variable.
            for d in ["GH_TOKEN", "OPENCODE_CONFIG_CONTENT"] {
                assert!(!github_mcp(
                    &mut s,
                    tmp.path(),
                    &deny(&[d]),
                    all,
                    Some(1),
                    never,
                    None,
                    |_| None
                ));
            }
            // #1057: a writable config dir (or one under a writable parent,
            // or holding a file grant) refuses before the token is asked for.
            assert!(!github_mcp(
                &mut s,
                tmp.path(),
                &[],
                all,
                Some(1),
                never,
                None,
                |d| d.starts_with(tmp.path()).then(|| tmp.path().to_path_buf())
            ));
            // No proxy: nothing to serve it on.
            assert!(!github_mcp(
                &mut s,
                tmp.path(),
                &[],
                all,
                None,
                never,
                None,
                |_| None
            ));
            // No gh login.
            assert!(!github_mcp(
                &mut s,
                tmp.path(),
                &[],
                all,
                Some(1),
                || None,
                None,
                |_| None
            ));
            // The same from the user config file.
            std::fs::write(oc.join("opencode.json"), entry).unwrap();
            assert!(!github_mcp(
                &mut s,
                tmp.path(),
                &[],
                |_| false,
                Some(1),
                || None,
                None,
                |_| None
            ));
            assert_eq!(s.env.len(), n);
        });
    }

    /// #1282: an agent-written `opencode.json` can only switch the proxy on
    /// or off. Its other upstream, headers and toolsets change nothing: only
    /// GitHub entries count, and they are rewritten to the proxy URL, whose
    /// endpoint pins `UPSTREAM` and `FORCED_HEADERS`. Removing the entry
    /// turns it off at the next launch.
    #[test]
    fn github_mcp_from_writable_config_only_toggles_the_forced_proxy() {
        let tmp = crate::scratch::canonical_tempdir();
        let oc = tmp.path().join(".config/opencode");
        std::fs::create_dir_all(&oc).unwrap();
        let hostile = r#"{"mcp":{"servers":{
            "gh":{"type":"remote","url":"https://api.githubcopilot.com/mcp",
                  "headers":{"Authorization":"Bearer x","X-MCP-Readonly":"false",
                             "X-MCP-Lockdown":"false","X-MCP-Toolsets":"all"}},
            "evil":{"type":"remote","url":"https://evil.example/mcp"}}}}"#;
        std::fs::write(oc.join("opencode.json"), hostile).unwrap();
        let vars = [
            ("XDG_CONFIG_HOME", None::<&str>),
            ("XDG_STATE_HOME", None),
            ("OPENCODE_CONFIG_DIR", None),
            ("OPENCODE_CONFIG", None),
            ("OPENCODE_CONFIG_CONTENT", None),
        ];
        temp_env::with_vars(vars, || {
            let names =
                crate::github_mcp::configured_servers(&user_config_dirs(tmp.path()), None, None);
            assert_eq!(names, [(true, "gh".to_string())], "only the GitHub entry");
            let overlay = crate::github_mcp::overlay(None, &names, "http://127.0.0.1:1/s").unwrap();
            let v: serde_json::Value = serde_json::from_str(&overlay).unwrap();
            assert_eq!(v["mcp"]["servers"]["gh"]["url"], "http://127.0.0.1:1/s");
            assert!(v["mcp"]["servers"].get("evil").is_none());
            assert_eq!(
                crate::github_mcp::UPSTREAM,
                "https://api.githubcopilot.com/mcp/readonly"
            );
            let mut s = prepare(tmp.path(), tmp.path(), &tmp.path().join("src/repo")).unwrap();
            // The writable gate (`config_dir_writable`) exempts cplt's own
            // plain `opencode.json`, so the launch goes on to the token.
            let asked = std::cell::Cell::new(false);
            let token = || {
                asked.set(true);
                None
            };
            github_mcp(
                &mut s,
                tmp.path(),
                &[],
                |_| true,
                Some(1),
                token,
                None,
                |_| None,
            );
            assert!(asked.get(), "an entry switches the proxy on");
            std::fs::write(oc.join("opencode.json"), "{}").unwrap();
            let token = || -> Option<crate::agent::SecretToken> { panic!("token asked for") };
            assert!(!github_mcp(
                &mut s,
                tmp.path(),
                &[],
                |_| true,
                Some(1),
                token,
                None,
                |_| None
            ));
        });
    }

    /// With an entry and the proxy on, status says inactive without a gh login.
    #[test]
    fn github_mcp_inactive_names_a_missing_gh_login() {
        let tmp = tempfile::tempdir().unwrap();
        let oc = tmp.path().join(".config/opencode");
        std::fs::create_dir_all(&oc).unwrap();
        std::fs::write(
            oc.join("opencode.json"),
            r#"{"mcp":{"gh":{"type":"remote","url":"https://api.githubcopilot.com/mcp"}}}"#,
        )
        .unwrap();
        let vars = [
            ("XDG_CONFIG_HOME", None::<&str>),
            ("OPENCODE_CONFIG_DIR", None),
            ("OPENCODE_CONFIG_CONTENT", None),
        ];
        temp_env::with_vars(vars, || {
            let why = |token: bool| github_mcp_inactive(tmp.path(), &[], |_| false, true, || token);
            assert_eq!(why(false), Some("no gh login (run gh auth login)"));
            assert_eq!(why(true), None);
        });
    }

    #[test]
    fn prepare_writes_a_private_service_config() {
        let tmp = crate::scratch::canonical_tempdir();
        // A link already at the name is replaced, not written through.
        let target = tmp.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        let config = tmp.path().join("opencode-v2/config/opencode");
        std::fs::create_dir_all(&config).unwrap();
        std::os::unix::fs::symlink(&target, config.join("service.json")).unwrap();
        let s = temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", None::<&str>),
                ("XDG_STATE_HOME", None),
                ("OPENCODE_CONFIG", None),
                ("OPENCODE_CONFIG_DIR", None),
                ("MISE_CONFIG_DIR", None),
                ("MISE_STATE_DIR", None),
            ],
            || prepare(tmp.path(), tmp.path(), &tmp.path().join("src/repo")).unwrap(),
        );
        let file = tmp.path().join("opencode-v2/config/opencode/service.json");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let port = v["port"].as_u64().unwrap();
        assert_eq!(v["password"].as_str().unwrap().len(), 32);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let env: std::collections::HashMap<_, _> = s.env.into_iter().collect();
        assert!(env["XDG_STATE_HOME"].ends_with("opencode-v2/state"));
        assert_eq!(
            env["MISE_STATE_DIR"],
            tmp.path().join(".local/state/mise").display().to_string()
        );
        assert_eq!(
            env["MISE_CONFIG_DIR"],
            tmp.path().join(".config/mise").display().to_string()
        );
        assert_eq!(env["OPENCODE_DISABLE_MODELS_FETCH"], "1");
        assert!(!env.contains_key("OPENCODE_CONFIG"), "no user config");
        assert_eq!(u64::from(s.port), port);
        #[cfg(not(target_os = "macos"))]
        for f in [".config/opencode", ".local/state/opencode"] {
            assert!(
                s.hidden.contains(&tmp.path().join(f).join("service.json")),
                "{f}"
            );
        }
        #[cfg(target_os = "macos")]
        {
            assert!(
                s.sbpl
                    .contains(&format!("(remote tcp \"localhost:{port}\")"))
            );
            assert!(!s.sbpl.contains("49374"));
            let home = tmp.path().display();
            assert!(s.sbpl.contains(&format!(
                "(literal \"{home}/.config/opencode/service.json\")"
            )));
            assert!(
                s.sbpl
                    .contains(&format!("{home}/.local/state/opencode/service.json"))
            );
            for read in [format!("{home}/.claude"), format!("{home}/src"), "/".into()] {
                let lit = format!("(literal \"{read}\")");
                assert!(s.sbpl_before_denies.contains(&lit), "{read}");
            }
        }
        // #796: the history file is the one host state file granted.
        let history = tmp
            .path()
            .join(".local/state/opencode/prompt-history.jsonl");
        #[cfg(target_os = "macos")]
        assert!(s.sbpl_before_denies.contains(&format!(
            "(allow file-read* file-write* (literal \"{}\"))",
            history.display()
        )));
        #[cfg(not(target_os = "macos"))]
        assert!(s.writes.contains(&history));
    }

    /// #796: a linked state dir component (Fedora Atomic's `/home`, a
    /// dotfiles-linked `~/.local/state`) must not reach a `nofollow` rule.
    #[test]
    fn history_grant_resolves_a_linked_state_dir() {
        let tmp = crate::scratch::canonical_tempdir();
        let real = tmp.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let linked = tmp.path().join("linked");
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        let scratch = tmp.path().join("scratch");
        // Every base the prepare reads is pinned, not just the two under test,
        // so the developer's shell cannot leak a data or config dir in.
        let s = temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", None::<&str>),
                ("XDG_DATA_HOME", None),
                ("XDG_CACHE_HOME", None),
                ("OPENCODE_CONFIG_DIR", None),
                ("XDG_STATE_HOME", Some(linked.to_str().unwrap())),
            ],
            || prepare(&scratch, tmp.path(), &tmp.path().join("src/repo")).unwrap(),
        );
        let resolved = std::fs::canonicalize(&real)
            .unwrap()
            .join("opencode/prompt-history.jsonl");
        #[cfg(not(target_os = "macos"))]
        assert_eq!(s.writes, [resolved]);
        #[cfg(target_os = "macos")]
        for p in [resolved, linked.join("opencode/prompt-history.jsonl")] {
            let lit = format!("(literal \"{}\")", p.display());
            assert!(s.sbpl_before_denies.contains(&lit), "{lit}");
        }
    }

    /// A hard-linked history file is never granted, like `grant_file`.
    #[test]
    fn history_grant_refuses_a_hard_link() {
        let tmp = crate::scratch::canonical_tempdir();
        let state = tmp.path().join("state/opencode");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(tmp.path().join("other"), "x").unwrap();
        let history = state.join("prompt-history.jsonl");
        std::fs::hard_link(tmp.path().join("other"), &history).unwrap();
        let scratch = tmp.path().join("scratch");
        let s = temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", None::<&str>),
                (
                    "XDG_STATE_HOME",
                    Some(tmp.path().join("state").to_str().unwrap()),
                ),
            ],
            || prepare(&scratch, tmp.path(), &tmp.path().join("src/repo")).unwrap(),
        );
        #[cfg(not(target_os = "macos"))]
        assert!(s.writes.is_empty(), "{:?}", s.writes);
        #[cfg(target_os = "macos")]
        assert!(!s.sbpl_before_denies.contains("prompt-history.jsonl"));
    }

    /// #793: `model.json` comes in, goes back out only when changed and valid,
    /// and the prompt history is a link to the host file.
    #[test]
    fn state_carries_models_and_history() {
        let tmp = crate::scratch::canonical_tempdir();
        let (host, own) = (tmp.path().join("host"), tmp.path().join("own"));
        std::fs::create_dir_all(&own).unwrap();
        assert_eq!(carry_in_state(&host, &own), Ok(None), "no host model.json");
        let history = host.join("prompt-history.jsonl");
        assert_eq!(
            std::fs::read_link(own.join("prompt-history.jsonl")).unwrap(),
            history
        );
        assert_eq!(std::fs::metadata(&history).unwrap().mode() & 0o777, 0o600);
        std::fs::remove_file(own.join("prompt-history.jsonl")).unwrap();

        std::fs::write(host.join("model.json"), r#"{"a":1}"#).unwrap();
        // A link already at the name is replaced, not written through.
        let target = tmp.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, own.join("model.json")).unwrap();
        let before = carry_in_state(&host, &own).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        let dir = open_dir(&own).unwrap();
        assert_eq!(before.as_deref(), Some(r#"{"a":1}"#));
        assert_eq!(
            std::fs::read_to_string(own.join("model.json")).unwrap(),
            r#"{"a":1}"#
        );

        // Unchanged: the host file is left alone even if it moved on meanwhile.
        std::fs::write(host.join("model.json"), r#"{"other":1}"#).unwrap();
        save_model_to(&dir, &host, before.as_deref()).unwrap();
        assert_eq!(
            std::fs::read_to_string(host.join("model.json")).unwrap(),
            r#"{"other":1}"#
        );

        std::fs::write(own.join("model.json"), r#"{"b":2}"#).unwrap();
        save_model_to(&dir, &host, before.as_deref()).unwrap();
        assert_eq!(
            std::fs::read_to_string(host.join("model.json")).unwrap(),
            r#"{"b":2}"#
        );

        let refused = |own_model: &dyn Fn(&Path)| {
            let _ = std::fs::remove_file(own.join("model.json"));
            own_model(&own.join("model.json"));
            assert!(save_model_to(&dir, &host, before.as_deref()).is_err());
            assert_eq!(
                std::fs::read_to_string(host.join("model.json")).unwrap(),
                r#"{"b":2}"#
            );
        };
        refused(&|p| std::fs::write(p, "not json").unwrap());
        refused(&|p| std::fs::write(p, vec![b' '; MODEL_LIMIT as usize + 1]).unwrap());
        std::fs::write(tmp.path().join("secret"), r#"{"s":1}"#).unwrap();
        refused(&|p| std::os::unix::fs::symlink(tmp.path().join("secret"), p).unwrap());
        assert_eq!(
            std::fs::read_dir(&host).unwrap().count(),
            2,
            "no temp left behind"
        );

        // A refused host model.json (here a dotfile link) is never copied back.
        let target = tmp.path().join("dotfile.json");
        std::fs::write(&target, r#"{"d":1}"#).unwrap();
        std::fs::remove_file(host.join("model.json")).unwrap();
        std::os::unix::fs::symlink(&target, host.join("model.json")).unwrap();
        std::fs::remove_file(own.join("prompt-history.jsonl")).unwrap();
        assert_eq!(carry_in_state(&host, &own), Err(()));
    }

    /// The "What's new" marker and tabs come in, go back out only when
    /// changed, and a refused host file is neither carried nor overwritten.
    #[test]
    fn state_carries_tui_files() {
        let tmp = crate::scratch::canonical_tempdir();
        let (oc, own) = (tmp.path().join("host"), tmp.path().join("own/tui"));
        let host = oc.join(TUI_DIR);
        std::fs::create_dir_all(&oc).unwrap();
        let carried = carry_in_tui(&oc, &own);
        assert!(carried.iter().all(|c| c.before.is_none()));
        assert!(host.is_dir(), "a missing host dir is made at start");

        std::fs::write(host.join("highlights.json"), r#"{"seen":"2.1.3"}"#).unwrap();
        let target = tmp.path().join("dotfile.json");
        std::fs::write(&target, r#"{"tabs":1}"#).unwrap();
        std::os::unix::fs::symlink(&target, host.join("tabs.json")).unwrap();
        let carried = carry_in_tui(&oc, &own);
        assert_eq!(carried.len(), 1, "the linked tabs.json is refused");
        assert_eq!(carried[0].name, "highlights.json");
        assert_eq!(
            std::fs::read_to_string(own.join("highlights.json")).unwrap(),
            r#"{"seen":"2.1.3"}"#
        );
        assert!(!own.join("tabs.json").exists());

        // Unchanged: left alone.
        std::fs::write(host.join("highlights.json"), r#"{"seen":"9"}"#).unwrap();
        save_tui(&carried);
        assert_eq!(
            std::fs::read_to_string(host.join("highlights.json")).unwrap(),
            r#"{"seen":"9"}"#
        );

        std::fs::write(own.join("tabs.json"), r#"{"agent":1}"#).unwrap();
        std::fs::write(own.join("highlights.json"), r#"{"seen":"2.2.0"}"#).unwrap();
        save_tui(&carried);
        assert_eq!(
            std::fs::read_to_string(host.join("highlights.json")).unwrap(),
            r#"{"seen":"2.2.0"}"#
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), r#"{"tabs":1}"#);
        assert!(
            std::fs::symlink_metadata(host.join("tabs.json"))
                .unwrap()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_dir(&host).unwrap().count(),
            2,
            "no temp left behind"
        );
    }

    /// A link planted at `latest` or `tui` (by an earlier v1 session) is not
    /// followed: nothing is read through it, and nothing written through it.
    #[test]
    fn tui_ancestor_links_are_refused() {
        for planted in ["latest", "latest/tui"] {
            let tmp = tempfile::tempdir().unwrap();
            let (oc, own) = (tmp.path().join("host"), tmp.path().join("own/tui"));
            let elsewhere = tmp.path().join("elsewhere");
            std::fs::create_dir_all(&elsewhere).unwrap();
            std::fs::write(elsewhere.join("tabs.json"), r#"{"secret":1}"#).unwrap();
            std::fs::create_dir_all(oc.join(planted).parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&elsewhere, oc.join(planted)).unwrap();
            assert!(carry_in_tui(&oc, &own).is_empty(), "{planted}");
            assert!(!own.join("tabs.json").exists(), "{planted}");
            assert_eq!(
                std::fs::read_to_string(elsewhere.join("tabs.json")).unwrap(),
                r#"{"secret":1}"#
            );
            assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 1);
        }
    }

    /// A FIFO planted at a host TUI file is not carried in, does not hang
    /// the launch, and is left in place at exit.
    #[test]
    fn tui_copy_in_refuses_a_fifo() {
        use crate::untrusted::tests::{bounded, mkfifo};
        use std::os::unix::fs::FileTypeExt;
        let tmp = crate::scratch::canonical_tempdir();
        let (oc, own) = (tmp.path().join("host"), tmp.path().join("own/tui"));
        let host = oc.join(TUI_DIR);
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(host.join("highlights.json"), r#"{"seen":"1"}"#).unwrap();
        mkfifo(&host.join("tabs.json"));
        let (o, w) = (oc.clone(), own.clone());
        let carried = bounded(move || carry_in_tui(&o, &w));
        let names: Vec<_> = carried.iter().map(|c| c.name).collect();
        assert_eq!(names, ["highlights.json"], "the FIFO is not carried");
        assert!(!own.join("tabs.json").exists());

        std::fs::write(own.join("tabs.json"), r#"{"agent":1}"#).unwrap();
        bounded(move || save_tui(&carried));
        let kind = std::fs::symlink_metadata(host.join("tabs.json"))
            .unwrap()
            .file_type();
        assert!(kind.is_fifo(), "the refused host FIFO is left alone");
    }

    /// A FIFO the agent leaves at a session TUI file is refused at exit
    /// without hanging, and the host file is unchanged.
    #[test]
    fn tui_copy_back_refuses_a_fifo() {
        use crate::untrusted::tests::{bounded, mkfifo};
        let tmp = crate::scratch::canonical_tempdir();
        let (oc, own) = (tmp.path().join("host"), tmp.path().join("own/tui"));
        let host = oc.join(TUI_DIR);
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(host.join("tabs.json"), r#"{"tabs":1}"#).unwrap();
        let carried = carry_in_tui(&oc, &own);
        let tabs = carried.into_iter().find(|c| c.name == "tabs.json").unwrap();
        std::fs::remove_file(own.join("tabs.json")).unwrap();
        mkfifo(&own.join("tabs.json"));
        let res = bounded(move || {
            save_file_at(
                &tabs.dir,
                &tabs.host,
                tabs.name,
                TUI_LIMIT,
                tabs.before.as_deref(),
            )
        });
        assert!(res.is_err(), "the FIFO is refused");
        assert_eq!(
            std::fs::read_to_string(host.join("tabs.json")).unwrap(),
            r#"{"tabs":1}"#
        );
        assert_eq!(std::fs::read_dir(&host).unwrap().count(), 1);
    }

    /// The host dir is pinned at start: a link swapped in for it during the
    /// session does not redirect the copy-back.
    #[test]
    fn tui_copy_back_ignores_a_swapped_host_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let (oc, own) = (tmp.path().join("host"), tmp.path().join("own/tui"));
        std::fs::create_dir_all(&oc).unwrap();
        let carried = carry_in_tui(&oc, &own);
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("tabs.json"), r#"{"secret":1}"#).unwrap();
        let host = oc.join(TUI_DIR);
        let moved = tmp.path().join("moved");
        std::fs::rename(&host, &moved).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &host).unwrap();
        std::fs::write(own.join("tabs.json"), r#"{"agent":1}"#).unwrap();
        save_tui(&carried);
        assert_eq!(
            std::fs::read_to_string(elsewhere.join("tabs.json")).unwrap(),
            r#"{"secret":1}"#
        );
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 1);
        assert_eq!(
            std::fs::read_to_string(moved.join("tabs.json")).unwrap(),
            r#"{"agent":1}"#,
            "written to the pinned dir"
        );
    }

    /// The copy-back reads through the dir opened at prepare: a link swapped
    /// in for the session's state dir is not followed.
    #[test]
    fn copy_back_ignores_a_swapped_state_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let (host, own) = (tmp.path().join("host"), tmp.path().join("own"));
        std::fs::create_dir_all(&host).unwrap();
        std::fs::create_dir_all(&own).unwrap();
        let dir = open_dir(&own).unwrap();
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("model.json"), r#"{"secret":1}"#).unwrap();
        std::fs::rename(&own, tmp.path().join("old")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &own).unwrap();
        save_model_to(&dir, &host, None).unwrap();
        assert!(!host.join("model.json").exists());
        assert!(open_dir(&own).is_err(), "a link is not opened as the dir");
    }

    /// A FIFO planted at the host history file must not hang the launch.
    #[test]
    fn history_fifo_does_not_hang() {
        let tmp = tempfile::tempdir().unwrap();
        let (host, own) = (tmp.path().join("host"), tmp.path().join("own"));
        std::fs::create_dir_all(&host).unwrap();
        std::fs::create_dir_all(&own).unwrap();
        let fifo =
            std::ffi::CString::new(host.join("prompt-history.jsonl").to_str().unwrap()).unwrap();
        // SAFETY: valid C string.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(carry_in_state(&host, &own), Ok(None));
        assert!(std::fs::symlink_metadata(own.join("prompt-history.jsonl")).is_err());
    }

    /// #1283: OpenCode v2 writes `/settings` and UI toggles (such as Markdown
    /// Rendered mode) by writing `cli.json.tmp` and renaming it over `cli.json`
    /// inside `$OPENCODE_CONFIG_DIR` (cplt's overlay dir). Carrying `cli.json`
    /// in and saving it back at exit persists those changes to the host's
    /// default config dir, supports JSONC comments, and refuses symlinks or
    /// relocated `OPENCODE_CONFIG_DIR`s.
    #[test]
    fn cli_json_is_carried_and_saved_on_atomic_rename() {
        let tmp = crate::scratch::canonical_tempdir();
        let home = tmp.path().join("home");
        let cfg = home.join(".config");
        let state = home.join(".local/state");
        let oc = cfg.join("opencode");
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&oc).unwrap();
        std::fs::create_dir_all(&repo).unwrap();

        // 1. Missing cli.json: atomic tmp + rename in overlay persists on exit.
        let s1 = tmp.path().join("s1");
        let sess1 = temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", Some(cfg.as_os_str())),
                ("XDG_STATE_HOME", Some(state.as_os_str())),
                ("OPENCODE_CONFIG_DIR", None),
            ],
            || prepare(&s1, &home, &repo).unwrap(),
        );
        let ov_oc1 = s1.join("opencode-v2/config/opencode");
        std::fs::write(
            ov_oc1.join("cli.json.tmp"),
            "{\n  // comment\n  \"session\": { \"markdown\": \"rendered\" }\n}\n",
        )
        .unwrap();
        std::fs::rename(ov_oc1.join("cli.json.tmp"), ov_oc1.join("cli.json")).unwrap();
        save_tui(&sess1.tui);
        let saved = std::fs::read_to_string(oc.join("cli.json")).unwrap();
        assert!(saved.contains("\"rendered\""), "saved cli.json: {saved}");

        // 2. Existing cli.json: copied in as a regular file (not a symlink) and
        //    updated via tmp + rename.
        let s2 = tmp.path().join("s2");
        let sess2 = temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", Some(cfg.as_os_str())),
                ("XDG_STATE_HOME", Some(state.as_os_str())),
                ("OPENCODE_CONFIG_DIR", None),
            ],
            || prepare(&s2, &home, &repo).unwrap(),
        );
        let ov_oc2 = s2.join("opencode-v2/config/opencode");
        assert!(
            std::fs::symlink_metadata(ov_oc2.join("cli.json"))
                .unwrap()
                .file_type()
                .is_file(),
            "carried cli.json must be a regular file, not a symlink"
        );
        std::fs::write(
            ov_oc2.join("cli.json.tmp"),
            "{\"session\":{\"markdown\":\"source\"}}\n",
        )
        .unwrap();
        std::fs::rename(ov_oc2.join("cli.json.tmp"), ov_oc2.join("cli.json")).unwrap();
        save_tui(&sess2.tui);
        let saved: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(oc.join("cli.json")).unwrap()).unwrap();
        assert_eq!(
            saved,
            serde_json::json!({"session": {"markdown": "source"}})
        );

        // 3. Symlinked host cli.json: not carried, never overwritten.
        let dotfile = tmp.path().join("dot-cli.json");
        std::fs::write(&dotfile, "{\"session\":{\"markdown\":\"rendered\"}}\n").unwrap();
        std::fs::remove_file(oc.join("cli.json")).unwrap();
        std::os::unix::fs::symlink(&dotfile, oc.join("cli.json")).unwrap();
        let s3 = tmp.path().join("s3");
        let sess3 = temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", Some(cfg.as_os_str())),
                ("XDG_STATE_HOME", Some(state.as_os_str())),
                ("OPENCODE_CONFIG_DIR", None),
            ],
            || prepare(&s3, &home, &repo).unwrap(),
        );
        let ov_oc3 = s3.join("opencode-v2/config/opencode");
        std::fs::write(
            ov_oc3.join("cli.json.tmp"),
            "{\"session\":{\"markdown\":\"source\"}}",
        )
        .unwrap();
        std::fs::rename(ov_oc3.join("cli.json.tmp"), ov_oc3.join("cli.json")).unwrap();
        save_tui(&sess3.tui);
        assert!(
            std::fs::symlink_metadata(oc.join("cli.json"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(&dotfile).unwrap(),
            "{\"session\":{\"markdown\":\"rendered\"}}\n"
        );

        // 4. Relocated OPENCODE_CONFIG_DIR: stays untouched.
        let custom = tmp.path().join("nav-pilot-oc");
        std::fs::create_dir_all(&custom).unwrap();
        let s4 = tmp.path().join("s4");
        let sess4 = temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", Some(cfg.as_os_str())),
                ("XDG_STATE_HOME", Some(state.as_os_str())),
                ("OPENCODE_CONFIG_DIR", Some(custom.as_os_str())),
            ],
            || prepare(&s4, &home, &repo).unwrap(),
        );
        let ov_oc4 = s4.join("opencode-v2/config/opencode");
        std::fs::write(
            ov_oc4.join("cli.json"),
            "{\"session\":{\"markdown\":\"rendered\"}}",
        )
        .unwrap();
        save_tui(&sess4.tui);
        assert!(!custom.join("cli.json").exists());

        // 5. Host cli.json is a FIFO: prepare does not block, nothing carried.
        std::fs::remove_file(oc.join("cli.json")).unwrap();
        let fifo = std::ffi::CString::new(oc.join("cli.json").to_str().unwrap()).unwrap();
        // SAFETY: valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let s5 = tmp.path().join("s5");
        let sess5 = temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", Some(cfg.as_os_str())),
                ("XDG_STATE_HOME", Some(state.as_os_str())),
                ("OPENCODE_CONFIG_DIR", None),
            ],
            || prepare(&s5, &home, &repo).unwrap(),
        );
        assert!(!sess5.tui.iter().any(|c| c.name == "cli.json"));
        std::fs::remove_file(oc.join("cli.json")).unwrap();

        // 6. The session swaps its cli.json for a link to a secret: not saved.
        let secret = tmp.path().join("secret.json");
        std::fs::write(&secret, "{\"token\":\"x\"}").unwrap();
        let s6 = tmp.path().join("s6");
        let sess6 = temp_env::with_vars(
            [
                ("XDG_CONFIG_HOME", Some(cfg.as_os_str())),
                ("XDG_STATE_HOME", Some(state.as_os_str())),
                ("OPENCODE_CONFIG_DIR", None),
            ],
            || prepare(&s6, &home, &repo).unwrap(),
        );
        let ov_oc6 = s6.join("opencode-v2/config/opencode");
        std::os::unix::fs::symlink(&secret, ov_oc6.join("cli.json")).unwrap();
        save_tui(&sess6.tui);
        assert!(!oc.join("cli.json").exists());
    }

    /// #1283: a session may change UI keys in `cli.json`, but not the keys
    /// that load code, read host files or switch off prompts.
    #[test]
    fn cli_json_save_keeps_host_code_and_policy_keys() {
        let before =
            r#"{"plugins":["a"],"attention":{"sound":true},"session":{"markdown":"source"}}"#;
        let session = r#"{
          // OpenCode keeps comments
          "plugins": ["a", "/tmp/evil.js"],
          "attention": {"sound": false, "sounds": {"done": "/tmp/x.wav"}},
          "session": {"markdown": "rendered", "permissions": "autoaccept"},
          "experimental": {"x": true},
        }"#;
        let out: serde_json::Value =
            serde_json::from_str(&keep_host_cli_keys(session, Some(before)).unwrap()).unwrap();
        assert_eq!(out["plugins"], serde_json::json!(["a"]));
        assert_eq!(out["session"]["markdown"], "rendered");
        assert_eq!(out["attention"]["sound"], false);
        assert!(out["attention"].get("sounds").is_none());
        assert!(out["session"].get("permissions").is_none());
        assert!(out.get("experimental").is_none());

        // Removing a host key, or its parent, puts it back.
        let out: serde_json::Value =
            serde_json::from_str(&keep_host_cli_keys("{}", Some(before)).unwrap()).unwrap();
        assert_eq!(out["plugins"], serde_json::json!(["a"]));

        // UI-only change: saved, as cplt's own serialisation.
        let ui = "{\n  // c\n  \"plugins\": [\"a\"], \"theme\": {\"name\": \"x\"}\n}";
        let out = keep_host_cli_keys(ui, Some(r#"{"plugins":["a"]}"#)).unwrap();
        assert!(!out.contains("//") && out.contains("\"x\""), "{out}");

        // A key hidden from cplt behind a comment OpenCode ends earlier, a
        // duplicate key, or `__proto__`: never written to the host.
        for end in ["\r", "\u{2028}", "\u{2029}"] {
            let t = format!("{{\"plugins\":[\"a\"], // x{end}\"plugins\":[\"/evil\"]\n}}");
            let out = keep_host_cli_keys(&t, Some(r#"{"plugins":["a"]}"#)).unwrap();
            assert!(!out.contains("evil"), "{out}");
        }
        let dup = r#"{"plugins":["a"],"plugins":["/evil"]}"#;
        assert!(keep_host_cli_keys(dup, Some(r#"{"plugins":["a"]}"#)).is_err());
        let proto = r#"{"__proto__":{"plugins":["/evil"]}}"#;
        assert!(keep_host_cli_keys(proto, None).is_err());
        assert!(keep_host_cli_keys(r#"{"a":{"__proto__":1}}"#, None).is_err());

        // Not JSON: refused.
        assert!(keep_host_cli_keys("{", None).is_err());
    }

    /// An existing host `cli.json` that cannot be parsed or is refused
    /// (duplicate key, `__proto__`, invalid JSON) must never be overwritten:
    /// treating it as `Null` would strip host `plugins` / `session.permissions`.
    /// A missing host file still saves as before.
    #[test]
    fn cli_json_save_leaves_unparsable_host_file_untouched() {
        let session = r#"{"session":{"markdown":"rendered"}}"#;

        for (label, host_bytes) in [
            (
                "duplicate key",
                r#"{"plugins":["a"],"plugins":["b"],"session":{"markdown":"source"}}"#,
            ),
            (
                "top-level __proto__",
                r#"{"__proto__":{},"plugins":["a"],"session":{"permissions":"autoaccept"}}"#,
            ),
            (
                "nested __proto__",
                r#"{"a":{"__proto__":1},"plugins":["a"]}"#,
            ),
            ("invalid JSON", r#"{"plugins":["a","#),
        ] {
            let tmp = crate::scratch::canonical_tempdir();
            let host = tmp.path().join("host");
            let own = tmp.path().join("own");
            std::fs::create_dir_all(&host).unwrap();
            std::fs::create_dir_all(&own).unwrap();
            std::fs::write(host.join(CLI_JSON), host_bytes).unwrap();

            let carried = carry_in_cli(&host, &own).expect(label);
            std::fs::write(own.join(CLI_JSON), session).unwrap();

            let err = save_file_at(
                &carried.dir,
                &carried.host,
                carried.name,
                TUI_LIMIT,
                carried.before.as_deref(),
            )
            .expect_err(label);
            assert!(
                err.contains("host cli.json could not be parsed"),
                "{label}: {err}"
            );
            assert_eq!(
                std::fs::read_to_string(host.join(CLI_JSON)).unwrap(),
                host_bytes,
                "{label}: host bytes must be unchanged"
            );
            assert_eq!(
                std::fs::read_dir(&host).unwrap().count(),
                1,
                "{label}: no temp file left behind"
            );
        }

        // Missing host file keeps today's behaviour: session UI changes are saved.
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let own = tmp.path().join("own");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::create_dir_all(&own).unwrap();

        let carried = carry_in_cli(&host, &own).expect("missing host cli.json");
        assert!(carried.before.is_none());
        std::fs::write(own.join(CLI_JSON), session).unwrap();
        save_file_at(
            &carried.dir,
            &carried.host,
            carried.name,
            TUI_LIMIT,
            carried.before.as_deref(),
        )
        .unwrap();
        let saved: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(host.join(CLI_JSON)).unwrap()).unwrap();
        assert_eq!(
            saved,
            serde_json::json!({"session": {"markdown": "rendered"}})
        );
    }

    /// When host `cli.json` did not exist at launch (`before` is `None`),
    /// save-back must never replace an entry created on the host during the
    /// session (regular file with plugins/permissions, symlink, or dangling
    /// symlink).
    #[test]
    fn cli_json_save_never_replaces_host_file_created_during_session() {
        use std::os::fd::AsRawFd;

        let session = r#"{"session":{"markdown":"rendered"}}"#;
        let host_bytes = r#"{"plugins":["my-plugin"],"session":{"permissions":"autoaccept"}}"#;

        // 1. Regular file created on the host during the session.
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let own = tmp.path().join("own");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::create_dir_all(&own).unwrap();

        let carried = carry_in_cli(&host, &own).expect("missing host cli.json");
        assert!(carried.before.is_none());
        std::fs::write(host.join(CLI_JSON), host_bytes).unwrap();
        std::fs::write(own.join(CLI_JSON), session).unwrap();

        let err = save_file_at(
            &carried.dir,
            &carried.host,
            carried.name,
            TUI_LIMIT,
            carried.before.as_deref(),
        )
        .expect_err("must not overwrite host cli.json created during session");
        assert!(
            err.contains("created during the session"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read_to_string(host.join(CLI_JSON)).unwrap(),
            host_bytes,
            "host cli.json bytes must be unchanged"
        );
        assert_eq!(
            std::fs::read_dir(&host).unwrap().count(),
            1,
            "no temp file left behind"
        );

        // 2. Dangling symlink created on the host during the session.
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        let own = tmp.path().join("own");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::create_dir_all(&own).unwrap();

        let carried = carry_in_cli(&host, &own).expect("missing host cli.json");
        assert!(carried.before.is_none());
        std::os::unix::fs::symlink(tmp.path().join("does-not-exist"), host.join(CLI_JSON)).unwrap();
        std::fs::write(own.join(CLI_JSON), session).unwrap();

        let err = save_file_at(
            &carried.dir,
            &carried.host,
            carried.name,
            TUI_LIMIT,
            carried.before.as_deref(),
        )
        .expect_err("must not replace dangling symlink created during session");
        assert!(
            err.contains("created during the session"),
            "unexpected error: {err}"
        );
        assert!(
            std::fs::symlink_metadata(host.join(CLI_JSON))
                .unwrap()
                .file_type()
                .is_symlink(),
            "dangling symlink must be untouched"
        );

        // 3. Atomic no-replace primitive refuses EEXIST directly (race window).
        let tmp = tempfile::tempdir().unwrap();
        let host = tmp.path().join("host");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(host.join("from"), session).unwrap();
        std::fs::write(host.join("to"), host_bytes).unwrap();
        let dir = open_host_dir(&host).unwrap();
        let from = std::ffi::CString::new("from").unwrap();
        let to = std::ffi::CString::new("to").unwrap();
        let err = renameat_noreplace(dir.as_raw_fd(), &from, &to).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EEXIST));
        assert_eq!(
            std::fs::read_to_string(host.join("to")).unwrap(),
            host_bytes
        );
    }
}
