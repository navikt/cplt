//! Sandbox policy constants, deny lists, and environment allowlists.
//!
//! Defines the security policy shared by macOS Seatbelt and Linux Landlock:
//! path validation, tool directory permissions, and hardening env vars.

use crate::agent::Agent;
use crate::config;
use directories::ProjectDirs;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

/// Characters that would break SBPL profile string interpolation.
const SBPL_UNSAFE_CHARS: &[char] = &['"', ')', '(', ';', '\\', '\n', '\r', '\0'];

/// Fixed loopback port reserved for the MCP host broker's OAuth callback
/// (`http://127.0.0.1:62471/callback`, `docs/design/mcp-host-broker.md` §14.3).
///
/// The sandboxed agent must never bind this port (#1017): otherwise an agent
/// could claim it after another holder releases it mid-session and intercept
/// authorization codes for Nav's CIMD client.
pub const OAUTH_CALLBACK_PORT: u16 = 62471;

/// Sensitive directories under $HOME that are always denied.
pub const DENIED_DOTFILES: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".nais",
    ".password-store",
    ".config/gcloud",
    ".config/op",
    ".terraform.d",
    // cplt's own state: the trust store, blocklist caches, and the self-update
    // staging area. An agent that can write here can tamper with the sandbox
    // that contains it, or swap the binary `cplt update` is about to install.
    // Unlike every other entry, no per-file override is allowed either — see
    // [`cplt_state_dir_grant`].
    CPLT_STATE_DIR,
    // nav-pilot's state, same class as the entry above and not a credential
    // directory: `config.toml`, the pinned agentpakke revisions under `pakker/`,
    // and the consent record for the sandbox waivers a pakke asks for
    // (navikt/copilot#858). An agent that can write the consent record approves
    // its own waiver for the next launch, which is the whole point of asking.
    // The pinned trees are the same argument one level down — they are what the
    // next launch runs.
    //
    // Unlike `CPLT_STATE_DIR` this is an ordinary entry, so a grant *inside* it
    // still works. That is deliberate and load-bearing: a Tier 2 launch hands
    // cplt `--allow-read ~/.nav-pilot/pakker/<owner>-<repo>/<sha>/<client>/<ctx>`
    // for the payload it is about to run, and that grant has to survive. A grant
    // on the directory itself is refused, as for every entry here.
    NAV_PILOT_STATE_DIR,
];

/// cplt's legacy state directory, relative to `$HOME`. Still denied: state
/// written before #830 lives here, and [`cplt_state_file`] still reads it.
pub const CPLT_STATE_DIR: &str = ".config/cplt";

/// cplt's state directory: `$XDG_CONFIG_HOME/cplt` when `XDG_CONFIG_HOME` is
/// absolute, else `~/.config/cplt` — the root the MCP broker spec reader uses
/// (#830). `config.toml` does not move: it stays at `CPLT_CONFIG` or
/// `~/.config/cplt/config.toml`, which nav-pilot mirrors.
///
/// The legacy directory is used instead when the XDG path is not UTF-8 or has
/// a character the Seatbelt profile cannot hold (named or resolved), and for
/// the rest of the process once [`pin_legacy_state_dir_if_inside`] pinned it.
#[must_use]
pub fn cplt_state_dir(home: &Path) -> PathBuf {
    if LEGACY_STATE_PINNED.load(std::sync::atomic::Ordering::Relaxed) {
        return home.join(CPLT_STATE_DIR);
    }
    xdg_state_dir(home).unwrap_or_else(|| home.join(CPLT_STATE_DIR))
}

/// `$XDG_CONFIG_HOME/cplt` when `XDG_CONFIG_HOME` moves the state root to a
/// usable path, before any pin. The profile denies it even when pinned.
#[must_use]
pub fn xdg_state_dir(home: &Path) -> Option<PathBuf> {
    let dir = crate::opencode_v2::xdg_base("XDG_CONFIG_HOME", home, ".config").join("cplt");
    let usable = |p: &Path| p.to_str().is_some() && validate_sbpl_path(p).is_ok();
    (dir != home.join(CPLT_STATE_DIR)
        && usable(&dir)
        && usable(&config::canonicalize_deepest(&dir)))
    .then_some(dir)
}

/// Written to `~/.config/cplt` when a launch pins state out of a grant. From
/// then on config and approvals are never read from `$XDG_CONFIG_HOME/cplt`
/// (#851): the agent could have written them. Delete it once
/// `XDG_CONFIG_HOME` points outside the grant.
pub const XDG_PINNED_MARKER: &str = "xdg-pinned";

static LEGACY_STATE_PINNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// `$XDG_CONFIG_HOME/cplt` and the first of `trees` it lies inside, compared
/// as spelled and resolved. `None` when state is not moved or is outside.
#[must_use]
pub fn xdg_state_dir_inside(home: &Path, trees: &[PathBuf]) -> Option<(PathBuf, PathBuf)> {
    let dir = xdg_state_dir(home)?;
    let canon = config::canonicalize_deepest;
    let resolved = canon(&dir);
    trees
        .iter()
        .find(|t| dir.starts_with(t) || resolved.starts_with(canon(t)))
        .map(|t| (dir.clone(), t.clone()))
}

/// Keep state in `~/.config/cplt` for the rest of this process when
/// `$XDG_CONFIG_HOME/cplt` lies inside one of `trees`, the sandbox's grants:
/// there the agent could forge it. Returns the pair to report, once; `None`
/// when nothing moved or it was pinned already.
pub fn pin_legacy_state_dir_if_inside(
    home: &Path,
    trees: &[PathBuf],
) -> Option<(PathBuf, PathBuf)> {
    if LEGACY_STATE_PINNED.load(std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    let found = xdg_state_dir_inside(home, trees)?;
    LEGACY_STATE_PINNED.store(true, std::sync::atomic::Ordering::Relaxed);
    Some(found)
}

/// The one line printed when state stays in `~/.config/cplt`, with control
/// characters in the paths replaced.
#[must_use]
pub fn state_pinned_message(dir: &Path, tree: &Path) -> String {
    format!(
        "cplt state stays in ~/.config/cplt: {} is inside the sandbox's grant on {}. \
         Point XDG_CONFIG_HOME elsewhere to move it.",
        dir.display(),
        tree.display()
    )
    .chars()
    .map(|c| if c.is_control() { '\u{fffd}' } else { c })
    .collect()
}

static STATE_PINNED_LINE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Hold [`state_pinned_message`] until [`flush_state_pinned`]: the legacy
/// state dir is not validated yet, so nothing may read or write it here.
pub fn report_state_pinned(dir: &Path, tree: &Path) {
    if let Ok(mut held) = STATE_PINNED_LINE.lock() {
        *held = Some(state_pinned_message(dir, tree));
    }
}

/// After the state dir passed validation: print the held line when it
/// differs from the last launch in this project (output policy, "changed"
/// tier); otherwise only in `--verbose`.
///
/// # Errors
/// When the [`XDG_PINNED_MARKER`] cannot be written: without it the next
/// launch would read config and approvals the agent could forge, so the
/// launch is refused.
pub fn flush_state_pinned(home: &Path, project: &Path) -> Result<(), String> {
    let Some(line) = STATE_PINNED_LINE.lock().ok().and_then(|mut h| h.take()) else {
        return Ok(());
    };
    let legacy = home.join(CPLT_STATE_DIR);
    let marker = legacy.join(XDG_PINNED_MARKER);
    std::fs::create_dir_all(&legacy)
        .and_then(|()| std::fs::write(&marker, format!("{line}\n")))
        .map_err(|e| format!("cannot write {}: {e}. {line}", marker.display()))?;
    if crate::launch_state::changed(home, project, "state-pinned", &line) {
        crate::ui::warn(&line);
    } else if crate::ui::verbose() {
        crate::ui::info(&line);
    }
    Ok(())
}

/// `name` in [`cplt_state_dir`], or in the legacy `~/.config/cplt` when only
/// that copy exists, so state from before #830 keeps working.
#[must_use]
pub fn cplt_state_file(home: &Path, name: &str) -> PathBuf {
    let new = cplt_state_dir(home).join(name);
    let old = home.join(CPLT_STATE_DIR).join(name);
    if !new.exists() && old.exists() {
        old
    } else {
        new
    }
}

/// Every directory holding cplt state: the config dir (`CPLT_CONFIG` can move
/// it), the resolved state root, and the legacy root.
pub(crate) fn cplt_state_dirs(home: &Path) -> [Option<PathBuf>; 4] {
    [
        config::config_dir(),
        // The XDG root even when this launch pinned state away from it.
        xdg_state_dir(home),
        Some(home.join(CPLT_STATE_DIR)),
        passwd_state_dir(home),
    ]
}

/// `~/.config/cplt` in the passwd home, when `$HOME` is elsewhere. The managed
/// layer (#1095) trusts `managed.d` there whatever `$HOME` says, so a session
/// with a relocated `$HOME` must not reach it either.
#[must_use]
pub fn passwd_state_dir(home: &Path) -> Option<PathBuf> {
    let dir = config::account_home()?.join(CPLT_STATE_DIR);
    (dir != home.join(CPLT_STATE_DIR)).then_some(dir)
}

/// The legacy state dir (`$HOME`'s or the passwd home's) that a write grant on
/// `path` would cover: `path` is that dir or one of its ancestors. Landlock has
/// no deny under a granted tree, so such a grant hands the agent `managed.d`
/// (#1095); on macOS `--allow-write $HOME` lets it rename `~/.config` away.
#[must_use]
pub fn cplt_state_ancestor_grant(home: &Path, path: &Path) -> Option<PathBuf> {
    let canon = resolver(home);
    let resolved = canon(path);
    [Some(home.join(CPLT_STATE_DIR)), passwd_state_dir(home)]
        .into_iter()
        .flatten()
        .find(|dir| canon(dir).starts_with(&resolved) || dir.starts_with(path))
}

/// The scratch base, when `path` is that directory or inside it. Links and
/// `..` are resolved first. Every session's scratch directory is in there, so
/// no session may be granted access to it.
#[must_use]
pub fn scratch_base_grant(home: &Path, path: &Path) -> Option<PathBuf> {
    let base = crate::scratch::ScratchDir::base(home);
    let canon = resolver(home);
    (canon(path).starts_with(canon(&base)) || path.starts_with(&base)).then_some(base)
}

/// Whether a write grant on `path` covers the scratch base from above.
#[must_use]
pub fn covers_scratch_base(home: &Path, path: &Path) -> bool {
    let canon = resolver(home);
    canon(&crate::scratch::ScratchDir::base(home)).starts_with(canon(path))
}

/// nav-pilot's state directory, relative to `$HOME`.
pub const NAV_PILOT_STATE_DIR: &str = ".nav-pilot";

/// Sensitive files under $HOME that are always denied.
pub const DENIED_FILES: &[&str] = &[
    ".netrc",
    // `credential.helper = store` writes host/user/token in cleartext here.
    // `~/.gitconfig` is readable so git works at all (#515), and the config
    // *names* this file — so the read grant would tell an agent exactly where
    // the token lives. Denying it keeps that a signpost rather than a leak, and
    // it lines up with `.netrc`, git's other cleartext credential store, which
    // has been on this list from the start.
    ".git-credentials",
    // The same store at git's XDG location: git reads it alongside
    // `~/.git-credentials` and writes to it when only it exists. Listed so an
    // `allow.read ~/.config/git` cannot re-open it on macOS.
    ".config/git/credentials",
    ".pypirc",
    ".gem/credentials",
    ".vault-token",
];

/// Known host login and autostart paths, relative to `$HOME`: files and
/// directories the user's own shell, session manager or tools run from
/// outside the sandbox. One list for macOS and Linux, like
/// [`HOME_TOOL_DIRS`]; a missing path costs nothing.
///
/// Best effort, not a guarantee: these are the well-known places, and a
/// shell or tool can be configured to run code from anywhere else under a
/// broad grant. The list only constrains a *broader* `allow.write` (`~`,
/// `~/.config`, `~/Library`, a parent of `$HOME`): macOS emits a write deny
/// after every user allow and pins the directories between grant and entry,
/// and Linux binds the paths read-only through bubblewrap. An explicit grant
/// equal to or inside an entry is the user's choice and is honoured on both
/// backends, with a launch warning. `.config/...` entries also apply under a
/// relocated `XDG_CONFIG_HOME`, and the zsh rc files under `$ZDOTDIR`.
///
/// Not listed: `~/.npmrc` and `~/.ssh` are already denied as credentials;
/// `~/.gitconfig` is read-only through [`HOME_CONFIG_FILES`];
/// `~/Library/LaunchDaemons` and the crontab spool are root-owned.
pub const HOST_PERSISTENCE_PATHS: &[&str] = &[
    // Shell startup files, run by every new interactive or login shell.
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".bash_aliases",
    ".bashrc.d",
    ".profile",
    ".profile.d",
    ".config/zsh",
    ".config/fish",
    ".config/nushell",
    "Library/Application Support/nushell",
    // X session and PAM login environment.
    ".xprofile",
    ".xsessionrc",
    ".pam_environment",
    ".config/environment.d",
    // macOS per-user launchd jobs, loaded at login.
    "Library/LaunchAgents",
    // XDG autostart entries and systemd user units, started with the session.
    ".config/autostart",
    ".config/systemd/user",
    ".local/share/systemd/user",
    // Commonly first on PATH: a binary dropped here shadows a system command.
    ".local/bin",
    "bin",
    // sshd runs `~/.ssh/rc` at login and trusts `authorized_keys`. `~/.ssh` is
    // denied already; these stay closed even if a grant reopens it.
    ".ssh/rc",
    ".ssh/authorized_keys",
    // Global git hooks (`core.hooksPath`) and included config live here.
    ".config/git",
];

/// zsh rc files, which also live under `$ZDOTDIR` and have compiled `.zwc`
/// siblings zsh prefers when newer.
pub const ZSH_RC_FILES: &[&str] = &[".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout"];

/// The [`HOST_PERSISTENCE_PATHS`] files that bubblewrap masks with an empty
/// read-only file when they are missing. An empty file here changes nothing
/// for the program that reads it. `.bash_profile` and `.bash_login` are left
/// out: an empty one would stop bash reading `~/.profile`. So is `~/.ssh`,
/// which is masked as a credential directory already, and where an empty
/// `rc` would stop sshd running xauth.
#[cfg(any(target_os = "linux", test))]
pub const HOST_PERSISTENCE_MASKABLE_FILES: &[&str] = &[
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".bashrc",
    ".bash_logout",
    ".bash_aliases",
    ".profile",
    ".xprofile",
    ".xsessionrc",
    ".pam_environment",
];

/// The [`HOST_PERSISTENCE_PATHS`] entries that are directories.
#[cfg(any(target_os = "linux", test))]
pub fn host_persistence_is_dir(entry: &str) -> bool {
    entry.starts_with(".config/")
        || entry.ends_with(".d")
        || matches!(
            entry,
            "Library/LaunchAgents"
                | "Library/Application Support/nushell"
                | ".local/bin"
                | ".local/share/systemd/user"
                | "bin"
        )
}

/// Every known persistence path as an absolute path, with its table entry:
/// the `$HOME` spelling, the `XDG_CONFIG_HOME` one for `.config/...`, and the
/// `$ZDOTDIR` one for zsh rc files. Read from the launching environment,
/// which is what the host's shell sees too.
pub fn host_persistence_candidates(home: &Path) -> Vec<(PathBuf, &'static str)> {
    let env_dir = |k: &str| {
        std::env::var_os(k)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let xdg = env_dir("XDG_CONFIG_HOME");
    let zdot = env_dir("ZDOTDIR");
    let mut out = Vec::new();
    for e in HOST_PERSISTENCE_PATHS {
        out.push((home.join(e), *e));
        if let (Some(x), Some(rest)) = (&xdg, e.strip_prefix(".config/")) {
            out.push((x.join(rest), *e));
        }
        if let Some(z) = zdot.as_ref().filter(|_| ZSH_RC_FILES.contains(e)) {
            out.push((z.join(e), *e));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// A zsh compiled rc file (`.zshrc.zwc`) or completion dump (`.zcompdump*`).
pub fn is_zsh_sibling(p: &Path) -> bool {
    let Some(n) = p.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    n.starts_with(".zcompdump")
        || n.strip_suffix(".zwc")
            .is_some_and(|rc| ZSH_RC_FILES.contains(&rc))
}

/// A zsh sibling ([`is_zsh_sibling`]) in a dir that holds a zsh rc entry:
/// `$HOME` or `$ZDOTDIR`, as spelled or canonical.
pub fn is_zsh_sibling_of_home(home: &Path, path: &Path) -> bool {
    let canon = |p: &Path| crate::config::canonicalize_deepest(p);
    let dirs: Vec<PathBuf> = host_persistence_candidates(home)
        .into_iter()
        .filter(|(_, e)| *e == ".zshrc")
        .filter_map(|(p, _)| p.parent().map(Path::to_path_buf))
        .flat_map(|d| [canon(&d), d])
        .collect();
    [path.to_path_buf(), canon(path)]
        .iter()
        .any(|p| is_zsh_sibling(p) && p.parent().is_some_and(|d| dirs.iter().any(|z| z == d)))
}

/// How a write grant on `path` relates to the known persistence paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistenceGrant {
    /// `$HOME`, a parent of it, or a parent of an entry: the entries under it
    /// stay read-only.
    Broader,
    /// Equal to or inside an entry (or its link target): honoured as written.
    Explicit,
}

/// Classify a write grant against [`host_persistence_candidates`], comparing
/// as spelled and canonically, so a symlinked spelling of `~` and a grant on
/// an entry's link target both count. Used to mark grants as dangerous.
pub fn host_persistence_grant(home: &Path, path: &Path) -> Option<PersistenceGrant> {
    let canon = |p: &Path| crate::config::canonicalize_deepest(p);
    let paths = [path.to_path_buf(), canon(path)];
    let mut entries: Vec<PathBuf> = Vec::new();
    for (e, _) in host_persistence_candidates(home) {
        entries.push(canon(&e));
        entries.push(e);
    }
    if paths
        .iter()
        .any(|p| entries.iter().any(|e| p.starts_with(e)))
    {
        return Some(PersistenceGrant::Explicit);
    }
    let homes = [home.to_path_buf(), canon(home)];
    paths
        .iter()
        .any(|p| homes.iter().any(|h| h.starts_with(p)) || entries.iter().any(|e| e.starts_with(p)))
        .then_some(PersistenceGrant::Broader)
}

/// Home config files granted read-only on both backends, relative to `$HOME`.
///
/// One list so the backends cannot drift apart (#522): a config that works on
/// Linux and fails on macOS, or the reverse, with nothing to say the platform
/// is the difference. Each backend follows a dotfiles symlink to its target
/// through [`first_party_read_target`], which refuses a target that is
/// hard-denied, lies inside a [`DENIED_DOTFILES`] directory, or is a
/// [`DENIED_HOME_SUBPATHS`] entry, so a link into `~/.ssh` or onto
/// `~/.git-credentials` never becomes a grant.
///
/// Exact files only. Linux used to grant the whole `~/.config/git` tree, which
/// also holds `credentials`, git's XDG cleartext credential store. `ignore`
/// and `attributes` are git's XDG defaults for `core.excludesFile` and
/// `core.attributesFile`; an unreadable default ignore file only makes git warn
/// and carry on without it, so `git add -A` would stage what the user ignores
/// globally. They hold patterns, not secrets. The shell
/// rc files (`~/.zshrc` and friends) and `~/.node_repl_history` were
/// Linux-only and routinely hold exported tokens. Neither backend grants them
/// now. The mise `AppDir` grants `~/.config/mise` only while `XDG_CONFIG_HOME`
/// is unset; `~/.config/mise/config.toml` is listed for when it is not.
pub const HOME_CONFIG_FILES: &[&str] = &[
    ".gitconfig",
    ".gitconfig.local",
    ".gitignore_global",
    ".config/git/config",
    ".config/git/ignore",
    ".config/git/attributes",
    // GitHub CLI auth: Copilot and OpenCode spawn `gh auth token`.
    ".config/gh/hosts.yml",
    ".config/gh/config.yml",
    // mise/asdf global tool versions.
    ".tool-versions",
    // mise looks for `.config/mise/config.toml` in every ancestor of the
    // working directory, `$HOME` included, whatever `XDG_CONFIG_HOME` says.
    // With `XDG_CONFIG_HOME` pointed elsewhere the mise AppDir grant follows
    // it, this read gets EPERM, and mise stops. One file, read-only: it is
    // what mise already reads with `XDG_CONFIG_HOME` unset. Read-only like
    // git's config, because the host's mise runs its `[hooks]` and `[tasks]`.
    ".config/mise/config.toml",
    // yarn 1's rc files (#881): it stops on EPERM from any of them, as from
    // [`YARN_CONFIG_DIR`]. `~/.yarnrc` exists for nearly every yarn 1 user,
    // since yarn writes `lastUpdateCheck` there; it also reads a Berry
    // `.yarnrc.yml` next to it. Each can hold a registry token, which the
    // agent can then read; `~/.npmrc`, where yarn 1 also looks for tokens,
    // stays denied.
    ".yarnrc",
    ".yarnrc.yml",
    ".config/yarn/config",
    // pnpm's global settings on macOS. The pnpm AppDir entry resolves to the
    // XDG spelling (~/.config/pnpm) only, so the native config dir needs its
    // own grant. One file, not the dir: `pnpm login` and `pnpm config set
    // --global` keep registry tokens next to it (`auth.ini`, `rc` before
    // pnpm 11). Read-only, so the agent cannot change settings the host's
    // pnpm trusts outside the sandbox.
    "Library/Preferences/pnpm/config.yaml",
];

/// yarn 1's config dir, relative to `$HOME` (yarn hardcodes it, ignoring
/// `XDG_CONFIG_HOME`). yarn tries the directory itself as an rc file and skips
/// only ENOENT and EISDIR, so a denied read (EPERM) stops it (#881). macOS
/// grants the directory node alone, which turns that into EISDIR. Landlock
/// cannot grant a directory without what is below it, which adds `global/`
/// (packages from `yarn global add`); a link onto or around a credential
/// directory gets no grant there. yarn 1 writes
/// its own settings to `~/.yarnrc`, not here.
pub const YARN_CONFIG_DIR: &str = ".config/yarn";

/// The [`DENIED_FILES`] entry `path` names, if any.
///
/// Hard denies are absolute: unlike [`DENIED_HOME_SUBPATHS`], no `allow.read`
/// (or `allow.write`, or `allow.socket`) grant may re-open them. Both backends
/// consult this — macOS to keep the SBPL deny authoritative, Linux to keep the
/// path out of the grant-only Landlock ruleset, where an added grant would
/// simply win.
///
/// Exact paths only. A grant on an *ancestor* (`~/.gem`, or `$HOME` itself)
/// still exposes the file on Linux: Landlock cannot deny a subpath inside an
/// allowed directory, the same limitation [`DENIED_HOME_SUBPATHS`] documents.
///
/// Both sides are canonicalized because grants arrive canonicalized
/// (`--allow-read` through `canonicalize_paths`, config `allow.read` through
/// `resolve_config_path`) while `$HOME/.netrc` may be a symlink into a
/// dotfiles repo — comparing the unresolved forms would miss the match.
pub fn hard_denied_file(home: &Path, path: &Path) -> Option<&'static str> {
    denied_entry(DENIED_FILES, home, path, None)
}

/// The [`DENIED_DOTFILES`] directory `path` names, if any.
///
/// Exact directory match only. A path *inside* one of these directories is a
/// supported override on both backends — macOS re-allows it after the blanket
/// deny (`emit_denied_dotfile_overrides`), Linux emits it as a plain rule — and
/// must not match here.
///
/// The directory itself is refused (#291). macOS could never honour it: the
/// generic `allow.read` is emitted before the subpath deny and loses to it, so
/// the grant sat in config looking effective and did nothing. Linux did honour
/// it, handing an agent every key in `~/.ssh` on the strength of one config
/// line. Refusing is the only answer both backends give alike, and it leaves
/// the per-file grant — which works on both — as the way in.
///
/// Canonicalized on both sides for the same reason [`hard_denied_file`] is:
/// grants arrive canonicalized while `~/.ssh` may be a symlink into a dotfiles
/// repo, and comparing the unresolved forms would miss the match.
///
/// `--allow-docker`'s read-only `~/.docker` grant is unaffected: it is a
/// first-party rule emitted by the backends, never a user grant on this path.
pub fn denied_dotfile_dir(home: &Path, path: &Path) -> Option<&'static str> {
    denied_entry(DENIED_DOTFILES, home, path, None)
}

/// The cplt state directory containing `path`, if a grant names anything
/// inside it.
///
/// A *subtree* test, unlike [`denied_dotfile_dir`]: for every other
/// [`DENIED_DOTFILES`] entry a per-file grant is a supported and useful
/// override (`~/.ssh/known_hosts`), but nothing inside cplt's own state
/// directory is ever a legitimate grant. It holds the config, the trust store,
/// the blocklist subscription cache and the per-repo local files — an agent
/// that can write any of them approves its own next launch, and the widening
/// perpetuates itself.
///
/// All three locations in [`cplt_state_dirs`] are checked: the config
/// directory (wherever `CPLT_CONFIG` relocates it, since the override moves
/// the real files), the XDG state root even when this launch pinned state
/// elsewhere, and `$HOME/.config/cplt`.
/// The grant is resolved with [`config::canonicalize_deepest`] so a path that
/// does not exist yet still matches — otherwise the check is sidestepped by
/// naming a file before creating it — and the lexical form is compared too, so
/// a symlink out of the directory is refused as well.
#[must_use]
pub fn cplt_state_dir_grant(home: &Path, path: &Path) -> Option<PathBuf> {
    let canon = resolver(home);
    let resolved = canon(path);
    cplt_state_dirs(home)
        .into_iter()
        .flatten()
        .find(|dir| resolved.starts_with(canon(dir)) || path.starts_with(dir))
}

/// [`config::canonicalize_deepest`], with `home` resolved once.
///
/// A `$HOME` that does not exist has nothing under it, so a path below it
/// resolves to the resolved `$HOME` plus the rest as spelled, with no lookup
/// of its own. That is the case for the fake homes in tests, and on macOS
/// `/home` is automounted: each lookup of a missing name there costs tens of
/// milliseconds, and the deny lists are resolved for every grant.
fn resolver(home: &Path) -> impl Fn(&Path) -> PathBuf {
    let missing =
        matches!(std::fs::canonicalize(home), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            .then(|| config::canonicalize_deepest(home));
    move |path| match (&missing, path.strip_prefix(home)) {
        // `join("")` would add a trailing separator; `..` is not lexical.
        (Some(resolved), Ok(rest))
            if rest.components().all(|c| matches!(c, Component::Normal(_))) =>
        {
            if rest.as_os_str().is_empty() {
                resolved.clone()
            } else {
                resolved.join(rest)
            }
        }
        _ => config::canonicalize_deepest(path),
    }
}

/// Whether a grant on `path` must never reach a backend ruleset.
///
/// `sandbox::prepare` refuses both classes before a run starts; the backends
/// consult this too, so the invariant holds for every caller of
/// `generate_policy` and not only the ones that went through `prepare`.
#[must_use]
pub fn grant_is_refused(home: &Path, path: &Path) -> bool {
    hard_denied_file(home, path).is_some()
        || denied_dotfile_dir(home, path).is_some()
        // Subtree, unlike the two above: nothing inside cplt's own state
        // directory may be granted, so a backend reached without going through
        // `sandbox::prepare` refuses the same paths that `prepare` does.
        || cplt_state_dir_grant(home, path).is_some()
}

/// gh's config dir, located the way gh does: `GH_CONFIG_DIR`, then
/// `$XDG_CONFIG_HOME/gh`, then `~/.config/gh`. `None` for a relative value,
/// matching [`AppDirKind::resolve`]: it would resolve against the cwd.
#[must_use]
pub fn gh_config_dir(home: &Path) -> Option<PathBuf> {
    let env = |k| std::env::var_os(k).filter(|v| !v.is_empty());
    let dir = match (env("GH_CONFIG_DIR"), env("XDG_CONFIG_HOME")) {
        (Some(d), _) => PathBuf::from(d),
        (None, Some(x)) => PathBuf::from(x).join("gh"),
        (None, None) => home.join(".config/gh"),
    };
    dir.is_absolute().then_some(dir)
}

/// gh's data dir, where extensions live, located the way gh does
/// (`DataDir` in go-gh `pkg/config`): `$XDG_DATA_HOME/gh`, then
/// `~/.local/share/gh`. gh has no variable of its own for it (the
/// `LocalAppData` branch is Windows-only). `None` for a relative value.
#[must_use]
pub fn gh_data_dir(home: &Path) -> Option<PathBuf> {
    let dir = match std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        Some(x) => PathBuf::from(x).join("gh"),
        None => home.join(".local/share/gh"),
    };
    dir.is_absolute().then_some(dir)
}

/// gh's `hosts.yml` and `config.yml` when gh reads them from somewhere other
/// than the `~/.config/gh` that [`HOME_CONFIG_FILES`] already grants.
#[must_use]
///
/// On macOS a path SBPL cannot name is left out rather than refusing the
/// launch: gh then runs without its config, as it did before the grant.
pub fn gh_config_files_elsewhere(home: &Path) -> Vec<PathBuf> {
    let Some(dir) = gh_config_dir(home) else {
        return Vec::new();
    };
    if dir == home.join(".config/gh")
        || (cfg!(target_os = "macos") && validate_sbpl_path(&dir).is_err())
    {
        return Vec::new();
    }
    vec![dir.join("hosts.yml"), dir.join("config.yml")]
}

/// Where a first-party read grant on the file `path` really lands, or `None`
/// when it must not be emitted.
///
/// Stricter than [`grant_is_refused`], which lets a user grant a single file
/// inside a [`DENIED_DOTFILES`] directory on purpose. A rule cplt adds on its
/// own has no such intent behind it, and a symlink such as
/// `~/.testcontainers.properties -> ~/.ssh/id_ed25519` would turn it into a
/// grant on the key: Landlock follows the link. So the resolved target is
/// refused when it lies anywhere inside a denied dotfile directory or is a
/// [`DENIED_HOME_SUBPATHS`] entry. A path that does not resolve is returned as
/// spelled, since there is nothing behind it to expose.
///
/// Every caller names a file, so an existing target must be a regular file.
/// `~/.gitconfig -> ~/.config` would otherwise make Landlock grant the whole
/// tree, cplt's own state directory included; a Landlock rule is recursive.
/// A target the user owns with more than one link is refused too: a hardlink
/// `~/.gitconfig` onto `~/.ssh/id_ed25519` canonicalizes to itself and passes
/// every path check while exposing the key's inode. Dotfile managers link
/// with symlinks. A root-owned file is exempt, as in a Nix store deduplicated
/// by `auto-optimise-store`: the user cannot plant that link, and their
/// credentials are their own files.
#[must_use]
pub fn first_party_read_target(home: &Path, path: &Path) -> Option<PathBuf> {
    read_target(home, path, None)
}

/// [`first_party_read_target`], except that the [`DENIED_HOME_SUBPATHS`]
/// entry `own` may be the target: the grant is for that file on purpose.
fn read_target(home: &Path, path: &Path, own: Option<&str>) -> Option<PathBuf> {
    if grant_is_refused(home, path) {
        return None;
    }
    let deepest = crate::config::canonicalize_deepest(path);
    if !is_plain_file_or_absent(&deepest) {
        return None;
    }
    let in_denied_dir = DENIED_DOTFILES.iter().any(|d| {
        let dir = home.join(d);
        deepest.starts_with(&dir) || deepest.starts_with(crate::config::canonicalize_deepest(&dir))
    });
    let other_entry = denied_entry(DENIED_HOME_SUBPATHS, home, &deepest, own).is_some();
    if in_denied_dir || other_entry {
        return None;
    }
    Some(std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()))
}

/// The files `sandbox.allow_build_credentials` grants read-only (#463),
/// relative to `$HOME`: the credentials of the three build hosts a Node or
/// JVM project cannot avoid. Each is a [`DENIED_HOME_SUBPATHS`] entry, so the
/// grant is the ordinary per-file `allow.read` override of that deny.
///
/// Read-only holds on macOS only. On Linux, `.m2/settings.xml` and
/// `.gradle/gradle.properties` sit inside the read-only `~/.m2` and
/// `~/.gradle` [`HOME_TOOL_DIRS`] grants, and Landlock cannot deny a file
/// inside a granted directory. Those two stay readable (never writable)
/// whether this grant is made, omitted, or denied, unless Bubblewrap masks a
/// user deny on them. Only `.npmrc` is governed by this grant there.
pub const BUILD_CREDENTIAL_FILES: &[&str] =
    &[".npmrc", ".gradle/gradle.properties", ".m2/settings.xml"];

/// The [`BUILD_CREDENTIAL_FILES`] a user deny (`deny`, canonical) covers
/// that Landlock cannot withhold, for the Linux launch warning when
/// Bubblewrap is not active: a read [`HOME_TOOL_DIRS`] grant covers
/// their directory, so the deny does nothing for them.
#[must_use]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn unenforced_build_credential_denies(home: &Path, deny: &[PathBuf]) -> Vec<PathBuf> {
    [".gradle/gradle.properties", ".m2/settings.xml"]
        .iter()
        .map(|rel| home.join(rel))
        .filter(|named| named.parent().is_some_and(Path::exists))
        .filter(|named| {
            let canon = std::fs::canonicalize(named).ok();
            deny.iter()
                .any(|d| named.starts_with(d) || canon.as_ref().is_some_and(|c| c.starts_with(d)))
        })
        .collect()
}

/// What `sandbox.allow_build_credentials` adds to `allow.read`, one entry per
/// [`BUILD_CREDENTIAL_FILES`] file that exists.
///
/// `Ok` is the canonical target, the form an `allow.read` grant arrives in, so
/// both backends treat it exactly as the user typing the path. `Err` is the
/// `$HOME` path of a refused file and the reason, for the caller to warn
/// with. A file is refused when:
///
/// - it does not resolve to a plain file of its own: a symlink into a
///   credential directory or onto another credential file, a directory, or a
///   user-owned hardlink ([`first_party_read_target`]'s rules, with the file
///   itself exempt from the [`DENIED_HOME_SUBPATHS`] check it would otherwise
///   fail);
/// - its target is unsafe to interpolate into an SBPL profile
///   ([`validate_sbpl_path`]). `Config::merge` checks every `allow.read` entry
///   that way, but these are added after it ran;
/// - resolving it fails for any reason other than absence (a symlink loop,
///   an unreadable parent). Dropping it quietly would hide a grant the user
///   asked for.
///
/// A file covered by a user deny (`deny`, canonical like `deny.paths`) is left
/// out without a word: the deny is the user's narrower statement, and on
/// macOS the per-file override is emitted after the user denies, so it would
/// otherwise win. A file that does not exist (or a dangling link) is left out
/// too; there is nothing to read, and Landlock cannot open a rule on a
/// missing path.
#[must_use]
pub fn build_credential_grants(
    home: &Path,
    deny: &[PathBuf],
) -> Vec<Result<PathBuf, (PathBuf, String)>> {
    BUILD_CREDENTIAL_FILES
        .iter()
        .filter_map(|rel| {
            let named = home.join(rel);
            let canon = match std::fs::canonicalize(&named) {
                Ok(c) => c,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    return None;
                }
                Err(e) => return Some(Err((named, format!("it cannot be resolved ({e})")))),
            };
            if deny
                .iter()
                .any(|d| named.starts_with(d) || canon.starts_with(d))
            {
                return None;
            }
            let Some(target) = read_target(home, &named, Some(rel)) else {
                return Some(Err((
                    named,
                    "it is a link into a credential directory or onto another credential \
                     file, or not a plain file of its own"
                        .to_string(),
                )));
            };
            if let Err(e) = validate_sbpl_path(&target) {
                return Some(Err((named, e.replace('\n', " "))));
            }
            Some(Ok(target))
        })
        .collect()
}

/// Whether the (canonical) file target of a first-party grant is safe to
/// grant as a file: absent, or a regular file without a second hard link the
/// user could have planted. A directory would make the Landlock rule
/// recursive; a user-owned hardlink canonicalizes to itself while exposing
/// another name's inode. See [`first_party_read_target`].
fn is_plain_file_or_absent(target: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(target).map_or(true, |m| {
        m.is_file() && !(m.nlink() > 1 && m.uid() == current_uid())
    })
}

/// [`overlaps_credential_entry`] for a whole directory grant at `dir`.
pub fn dir_overlaps_credentials(home: &Path, dir: &Path) -> bool {
    overlaps_credential_entry(home, &config::canonicalize_deepest(dir), dir)
}

/// Whether the canonical `target` lies inside or contains a
/// [`DENIED_DOTFILES`] or [`DENIED_FILES`] entry, or cplt's state directory
/// wherever `CPLT_CONFIG` puts it, or contains a [`DENIED_HOME_SUBPATHS`] file
/// not spelled under `own` (the grant's own `$HOME` path: `~/.m2/settings.xml`
/// under a linked `~/.m2` is the documented Landlock limit, not a link leak).
/// Compared canonicalized: a Landlock rule on `target` follows links and is
/// recursive, so containment is a leak too.
fn overlaps_credential_entry(home: &Path, target: &Path, own: &Path) -> bool {
    let canon = config::canonicalize_deepest;
    let overlaps = |denied: PathBuf| denied.starts_with(target) || target.starts_with(&denied);
    DENIED_DOTFILES
        .iter()
        .chain(DENIED_FILES)
        .any(|d| overlaps(canon(&home.join(d))))
        || cplt_state_dirs(home)
            .into_iter()
            .flatten()
            .any(|dir| overlaps(canon(&dir)))
        || DENIED_HOME_SUBPATHS.iter().any(|f| {
            let named = home.join(f);
            !named.starts_with(own) && canon(&named).starts_with(target)
        })
}

/// Whether `path` enters the credential entry `named` (its `$HOME` spelling,
/// parent canonical) or its resolved `entry` by one of those two names, and
/// every symlink it follows below that lies inside the entry (#551).
///
/// `~/.ssh/known_hosts` and `~/dotfiles/ssh/known_hosts` do, for `~/.ssh ->
/// ~/dotfiles/ssh`, and so does `~/.kube/config -> clusters/prod.yaml`: a link
/// inside the entry is the user's, since the entry is masked under Bubblewrap
/// and never granted otherwise. `~/dotfiles/docs/hosts -> ../ssh/id_ed25519`
/// does not: the hop is a link the agent can plant or repoint inside a
/// writable tree, and the spelling that was approved names neither the entry
/// nor the key. Neither does `~/.ssh/l` when `l` leads through such a link.
///
/// Links above the entry name are resolved, not vetted: see SECURITY.md.
#[must_use]
pub fn reaches_entry_directly(path: &Path, named: &Path, entry: &Path) -> bool {
    let canon = config::canonicalize_deepest;
    path.ancestors().any(|a| {
        let (Some(parent), Some(name)) = (a.parent(), a.file_name()) else {
            return false;
        };
        let at = canon(parent).join(name);
        (at == named || at == entry)
            && path
                .strip_prefix(a)
                .is_ok_and(|rest| links_stay_inside(rest, named, entry))
    })
}

/// Whether walking `rest` from `entry` follows only symlinks that lie inside
/// `entry`, or the entry's own `named` link. A missing component ends the
/// lookups; the rest is lexical, as in [`config::canonicalize_deepest`].
fn links_stay_inside(rest: &Path, named: &Path, entry: &Path) -> bool {
    use std::path::Component;
    let mut cur = entry.to_path_buf();
    let mut todo: Vec<PathBuf> = rest.iter().rev().map(PathBuf::from).collect();
    let mut hops = 0;
    while let Some(part) = todo.pop() {
        match part.components().next() {
            Some(Component::RootDir) => cur = PathBuf::from("/"),
            Some(Component::ParentDir) => {
                cur.pop();
            }
            Some(Component::Normal(n)) => {
                let next = cur.join(n);
                let Ok(target) = std::fs::read_link(&next) else {
                    cur = next;
                    continue;
                };
                // Past the kernel's own limit (40 on Linux) is refused, not walked.
                hops += 1;
                if !(next.starts_with(entry) || next == named) || hops > 40 {
                    return false;
                }
                todo.extend(target.iter().rev().map(PathBuf::from));
            }
            _ => {}
        }
    }
    true
}

/// Every credential entry as `(rel, named, entry)`: the list entry, its
/// `$HOME` spelling with the parent resolved, and where it resolves.
#[must_use]
pub fn credential_entries(home: &Path) -> Vec<(&'static str, PathBuf, PathBuf)> {
    let canon = config::canonicalize_deepest;
    DENIED_DOTFILES
        .iter()
        .chain(DENIED_FILES)
        .chain(DENIED_HOME_SUBPATHS)
        .map(|&rel| {
            let spelled = home.join(rel);
            let named = match (spelled.parent(), spelled.file_name()) {
                (Some(p), Some(n)) => canon(p).join(n),
                _ => spelled.clone(),
            };
            (rel, named, canon(&spelled))
        })
        .collect()
}

/// Where the grant `spelled` (absolute, before canonicalizing) lands when it
/// resolves into a credential entry through a symlink other than the entry's
/// own ([`reaches_entry_directly`]), or `None`.
///
/// Allow paths are canonicalized at load, so this is the last point that sees
/// the spelling. Without it, a repo-approved `allow.read docs/hosts` the agent
/// repoints to `../ssh/id_ed25519` (with `~/.ssh -> ~/dotfiles/ssh`) would
/// arrive as a grant naming the key, and Bubblewrap binds such a grant back
/// over the credential mask (#551).
#[must_use]
pub fn credential_link_hop(home: &Path, spelled: &Path) -> Option<PathBuf> {
    let resolved = config::canonicalize_deepest(spelled);
    credential_entries(home)
        .iter()
        .any(|(_, named, entry)| {
            resolved.starts_with(entry) && !reaches_entry_directly(spelled, named, entry)
        })
        .then_some(resolved)
}

/// Where a first-party grant on `path` lands when a symlink moves it onto,
/// into or around a credential entry, or `None` when it may be emitted.
///
/// The directory counterpart of [`first_party_read_target`], for the AppDir
/// and agent-dir grants (#551). Landlock follows the link and a rule is
/// recursive, so `~/.claude -> ~/.aws`, or `~/.claude -> ~/dotfiles` with
/// `~/.ssh -> ~/dotfiles/ssh` or `~/.npmrc -> ~/dotfiles/npmrc`, would grant
/// the credentials. Only a path a
/// symlink moves is vetted, as in [`ResolvedToolDir::refused_target`].
#[must_use]
pub fn refused_first_party_dir(home: &Path, path: &Path) -> Option<PathBuf> {
    let canon = config::canonicalize_deepest;
    let target = canon(path);
    let unmoved = match path.strip_prefix(home) {
        Ok(rel) => canon(home).join(rel) == target,
        Err(_) => target == path,
    };
    (!unmoved && overlaps_credential_entry(home, &target, path)).then_some(target)
}

/// Where a writable [`APP_DIRS`] root lands when a symlink moves it, or
/// `None` when it may be granted.
///
/// The AppDir counterpart of the writable-root rule in
/// [`ResolvedToolDir::refused_target`]: a session can remove the root and link
/// its name elsewhere, and Landlock or a bwrap bind would then grant write at
/// the target on the next launch. Below `$HOME` every component is checked;
/// outside it (a relocated `XDG_*_HOME`) only the root's own name, since the
/// user chose that path. Recovery: replace the link with a real directory;
/// a tool's `*_DIR` variable pointed at the target is not granted.
#[must_use]
pub fn refused_writable_app_root(home: &Path, path: &Path) -> Option<PathBuf> {
    let canon = config::canonicalize_deepest;
    let target = canon(path);
    let moved = match path.strip_prefix(home) {
        Ok(rel) => canon(home).join(rel) != target,
        Err(_) => path.symlink_metadata().is_ok_and(|m| m.is_symlink()),
    };
    moved.then_some(target)
}

/// The path a writable [`APP_DIRS`] rule names: `$HOME` (or, outside it,
/// the root's parent) resolved, the writable components below it spelled
/// as-is. Resolving the whole path again after [`refused_writable_app_root`]
/// accepted it would follow a link swapped in since; spelled as-is, the
/// no-symlink open refuses such a link instead.
#[must_use]
pub fn writable_app_root_rule_path(home: &Path, path: &Path) -> PathBuf {
    let canon = config::canonicalize_deepest;
    match path.strip_prefix(home) {
        Ok(rel) => canon(home).join(rel),
        Err(_) => match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => canon(parent).join(name),
            _ => path.to_path_buf(),
        },
    }
}

/// The refused writable [`APP_DIRS`] root `path` sits in, if any. A grant
/// derived from such a root (an `allow_cache_exec` entry below
/// `~/.cache/pnpm`) would follow the same link, so it is dropped too.
#[must_use]
pub fn under_refused_app_root(home: &Path, path: &Path) -> Option<PathBuf> {
    APP_DIRS
        .iter()
        .flat_map(|d| d.write_paths(home))
        .find(|root| path.starts_with(root) && refused_writable_app_root(home, root).is_some())
}

/// The warning for a root [`refused_writable_app_root`] refuses.
#[must_use]
pub fn app_root_warning(path: &Path, target: &Path) -> String {
    format!(
        "Not granting {}: it resolves through a symlink to {}, and a writable \
         application directory is never granted through a symlink (a sandboxed \
         session could have planted it). If you made the link, replace it with a real \
         directory (move the contents back from {}); cplt does not grant a tool's \
         *_DIR variable pointed at the target either.",
        path.display(),
        target.display(),
        target.display()
    )
}

/// Where `~/.gnupg/{file}` resolves, or `None` when `--allow-gpg-signing`
/// must not grant it (#551).
///
/// These files live inside `~/.gnupg` by design, so a link that stays inside
/// its resolved directory is fine, `~/.gnupg -> ~/dotfiles/gnupg` included. A
/// target outside it, under GnuPG's private keys, or inside another
/// credential entry is refused: Landlock follows the link, so
/// `pubring.kbx -> ~/.ssh/id_ed25519` would be a read grant on the key. So is
/// a target that is not a regular file, as in [`first_party_read_target`]:
/// `common.conf -> .` resolves inside `~/.gnupg` and would grant all of it,
/// private keys included.
#[must_use]
pub fn gpg_signing_file_target(home: &Path, file: &str) -> Option<PathBuf> {
    let canon = config::canonicalize_deepest;
    let gnupg = canon(&home.join(".gnupg"));
    let target = canon(&home.join(".gnupg").join(file));
    let private = ["private-keys-v1.d", "secring.gpg"]
        .iter()
        .any(|p| target.starts_with(gnupg.join(p)));
    let other = DENIED_DOTFILES
        .iter()
        .chain(DENIED_FILES)
        .chain(DENIED_HOME_SUBPATHS)
        .filter(|d| **d != ".gnupg")
        .any(|d| target.starts_with(canon(&home.join(d))));
    (target.starts_with(&gnupg) && !private && !other && is_plain_file_or_absent(&target))
        .then_some(target)
}

/// Exact-path membership of `path` in a `$HOME`-relative deny list, comparing
/// the literal and the resolved form.
///
/// Resolved with [`config::canonicalize_deepest`], as the macOS deny is, so a
/// dangling `~/.ssh -> ~/dotfiles/ssh` still refuses a grant on the
/// `~/dotfiles/ssh` it will become.
///
/// `own`, when given, is excluded from the search rather than filtered from
/// its result: a grant's own entry resolves through its own symlink to the
/// same canonical target it names, so it matches `path` exactly like a
/// genuinely different entry that happens to sit at the same target would.
/// Filtering the single match `find` returns is not enough — if `own` sorts
/// before that other entry in `list`, `find` returns `own` first and the
/// other entry is never reached.
fn denied_entry(
    list: &[&'static str],
    home: &Path,
    path: &Path,
    own: Option<&str>,
) -> Option<&'static str> {
    let canon = resolver(home);
    let resolved = canon(path);
    list.iter().copied().filter(|f| Some(*f) != own).find(|f| {
        let denied = home.join(f);
        path == denied || resolved == canon(&denied)
    })
}

/// Package-manager caches, relative to `$HOME`, that may be the source of a
/// directory clone on macOS. Downloaded packages only: none may contain, or be
/// inside, a read-denied path.
pub const CLONE_CACHE_DIRS: &[&str] = &[
    ".bun/install/cache",
    ".cache/.bun/install/cache",
    "Library/pnpm/store",
    ".local/share/pnpm/store",
    "Library/Caches/pnpm",
    ".cache/pnpm",
    "Library/Caches/Yarn",
    ".cache/yarn",
    ".npm/_cacache",
    "Library/Caches/uv",
    ".cache/uv",
];

/// Credential files inside otherwise-allowed HOME_TOOL_DIRS.
/// These are denied by default because they typically contain registry
/// credentials (Nexus/Artifactory passwords, API tokens, master passwords).
/// Unlike DENIED_FILES, these can be overridden with `--allow-read` or
/// `allow.read` in config.toml for developers using private registries.
///
/// On Linux (Landlock), this deny is NOT enforceable — Landlock cannot deny
/// subpaths within allowed directories. See SECURITY.md for details.
pub const DENIED_HOME_SUBPATHS: &[&str] = &[
    ".m2/settings.xml",
    ".m2/settings-security.xml",
    ".gradle/gradle.properties",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    // NuGet.Config can contain <packageSourceCredentials> with plaintext registry passwords.
    // Same threat model as .m2/settings.xml — override with allow.read if private registry needed.
    ".nuget/NuGet.Config",
    // .npmrc is a top-level file, but belongs here so it can be overridden via --allow-read
    // if the user needs to access a private npm registry (unlike hard-denied dotfiles).
    ".npmrc",
];

/// Real UID of this process.
///
/// Used only to spell per-user runtime paths (`/run/user/<uid>/…`) in the
/// policy. `getuid(2)` has no failure mode.
pub fn current_uid() -> u32 {
    // SAFETY: getuid() takes no arguments, touches no memory, and always
    // succeeds.
    unsafe { libc::getuid() }
}

/// Pathname UNIX-socket paths that must be mount-masked on Linux.
///
/// # Why this exists
///
/// Landlock cannot gate `connect(2)` to a **pathname** UNIX socket before ABI
/// v9 (kernel 7.1) — `AccessFs::ResolveUnix` simply does not exist below that,
/// and a read-only bind mount does not stop `connect()` either (the `MS_RDONLY`
/// check runs in `mnt_want_write()`, which UNIX-socket connect never calls; it
/// only needs inode write permission via DAC). seccomp cannot help: the socket
/// path lives behind a pointer argument, which BPF cannot dereference.
///
/// So on every kernel below 7.1 — i.e. essentially every deployed kernel today
/// (Ubuntu 24.04 = 6.8, Debian 13 = 6.12, Fedora 42 ≈ 6.15) — the only thing
/// that can take these sockets away from the agent is making them *not present
/// in its mount namespace*. That is Bubblewrap's job, and **only** Bubblewrap's:
/// when bwrap is absent, disabled, or falls back at spawn time, none of this
/// applies and the sockets are reachable.
///
/// # Why these paths
///
/// Each one hands out arbitrary code execution **outside** the sandbox, because
/// the service on the other end is not a descendant of the sandboxed process
/// and therefore inherits neither the Landlock domain, the seccomp filter, nor
/// the namespaces:
///
/// - `/run/user/<uid>/bus`, `/run/dbus/system_bus_socket` — the D-Bus session
///   and system buses. `systemd-run --user` (or hand-rolled D-Bus) starts a
///   unit as the user, unsandboxed.
/// - `/run/user/<uid>/systemd` — systemd's private socket
///   (`.../systemd/private`), same escape without going through D-Bus.
/// - Docker/Podman daemon sockets — socket access is effectively host root.
/// - `/run/WSL` — WSL2's interop sockets (#1349). The kernel hands every PE
///   binary to `/init`, which asks the server behind `/run/WSL/<pid>_interop`
///   to start it as a Windows process. The whole directory is masked, since
///   WSL adds a socket per session and any of them will do. WSL creates it at
///   boot, and the call site drops it on hosts that do not have it.
///
/// `allow_docker` punches through the container-runtime entries only (#155):
/// the D-Bus, systemd and WSL masks are never lifted. On Linux `--allow-docker` was
/// previously a documented no-op; it now means three things — *do not mask
/// the daemon sockets*, *grant Landlock read+write on them* (see
/// [`linux_docker_socket_paths`]) so `connect(2)` still works once the kernel
/// gates it at ABI v9, and *grant `~/.docker` read-only* so the CLI finds its
/// contexts and registry auth. It grants nothing else.
///
/// `DockerAccess::Rootless` (`--allow-rootless-docker`, #782) lifts only the
/// rootless entries ([`linux_rootless_socket_paths`]); the rootful daemon
/// sockets, Docker Desktop and Colima stay masked.
///
/// Abstract-namespace sockets have no path and cannot be masked this way; they
/// are covered (kernel ≥ 6.12 only) by `Scope::AbstractUnixSocket`.
///
/// The runtime-dir entries are produced for every directory
/// [`linux_runtime_dirs`] returns, so a host whose `$XDG_RUNTIME_DIR` is not
/// `/run/user/<uid>` gets its real bus masked rather than a path nobody uses.
pub fn socket_mask_paths(
    home: &Path,
    uid: u32,
    xdg_runtime_dir: Option<&Path>,
    docker: DockerAccess,
) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = linux_runtime_dirs(uid, xdg_runtime_dir)
        .iter()
        .flat_map(|d| [d.join("bus"), d.join("systemd")])
        .collect();
    paths.push(PathBuf::from("/run/dbus/system_bus_socket"));
    paths.push(PathBuf::from("/run/WSL"));
    match docker {
        DockerAccess::Off => paths.extend(linux_docker_socket_paths(home, uid, xdg_runtime_dir)),
        DockerAccess::Rootless => {
            let rootless = linux_rootless_socket_paths(home, uid, xdg_runtime_dir);
            paths.extend(
                linux_docker_socket_paths(home, uid, xdg_runtime_dir)
                    .into_iter()
                    .filter(|p| !rootless.contains(&crate::config::canonicalize_deepest(p))),
            );
        }
        DockerAccess::All => {}
    }
    paths
}

/// Which container-runtime sockets the Linux sandbox leaves reachable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DockerAccess {
    /// Mask every daemon socket (the default).
    Off,
    /// `--allow-rootless-docker`: only the sockets under the runtime dirs.
    Rootless,
    /// `--allow-docker`: every daemon socket.
    All,
}

impl DockerAccess {
    /// `allow_docker` wins when both keys are set.
    pub fn from_flags(allow_docker: bool, allow_rootless_docker: bool) -> Self {
        if allow_docker {
            Self::All
        } else if allow_rootless_docker {
            Self::Rootless
        } else {
            Self::Off
        }
    }
}

/// One line naming the container sockets that exist on this host and whether
/// the agent can reach them, for the launch banner and `cplt doctor` (#782).
/// `None` when neither docker key is on.
///
/// `rootful_blocked` must be true only when something actually takes the
/// rootful sockets away (active bubblewrap masks, or Landlock ABI v9): below
/// kernel 7.1 without bubblewrap they stay reachable whatever key is set, and
/// the line must say so rather than claim a mask that is not there.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn container_socket_line(
    home: &Path,
    uid: u32,
    xdg_runtime_dir: Option<&Path>,
    docker: DockerAccess,
    blocked: &dyn Fn(&Path) -> bool,
) -> Option<String> {
    let rootless: Vec<PathBuf> = linux_rootless_socket_paths(home, uid, xdg_runtime_dir);
    let (mut exposed, mut masked, mut open) = (Vec::new(), Vec::new(), Vec::new());
    for p in linux_docker_socket_paths(home, uid, xdg_runtime_dir) {
        if !p.exists() {
            continue;
        }
        if rootless.contains(&crate::config::canonicalize_deepest(&p)) {
            exposed.push(p.display().to_string());
        } else if blocked(&p) {
            masked.push(p.display().to_string());
        } else {
            open.push(p.display().to_string());
        }
    }
    let list = |v: &[String]| {
        if v.is_empty() {
            "none found".to_string()
        } else {
            v.join(", ")
        }
    };
    match docker {
        DockerAccess::Off => None,
        DockerAccess::All => {
            exposed.extend(masked);
            exposed.extend(open);
            Some(format!(
                "container sockets: all exposed (--allow-docker): {}",
                list(&exposed)
            ))
        }
        DockerAccess::Rootless => {
            let mut parts = vec![format!(
                "container sockets: rootless exposed (runs as you, outside the sandbox): {}",
                list(&exposed)
            )];
            if !masked.is_empty() {
                parts.push(format!("rootful masked: {}", masked.join(", ")));
            }
            if !open.is_empty() {
                parts.push(format!(
                    "rootful NOT masked (no bubblewrap mask, Landlock below ABI v9): {}",
                    open.join(", ")
                ));
            }
            if masked.is_empty() && open.is_empty() {
                parts.push("rootful: none found".to_string());
            }
            Some(parts.join("; "))
        }
    }
}

/// The rootless Docker/Podman endpoints: `docker.sock` and `podman/` in each
/// runtime dir. Both daemons run as the user, so a container started through
/// them has the user's rights and no more (#782).
///
/// `$XDG_RUNTIME_DIR` comes from the environment, so `XDG_RUNTIME_DIR=/run`
/// would otherwise make `/run/docker.sock` "rootless". Any entry that equals,
/// contains or sits under a rootful, Docker Desktop or Colima endpoint is
/// dropped, compared both lexically (with `..` resolved) and through
/// symlinks (`/var/run -> /run`). A dropped entry stays masked.
pub fn linux_rootless_socket_paths(
    home: &Path,
    uid: u32,
    xdg_runtime_dir: Option<&Path>,
) -> Vec<PathBuf> {
    drop_rootful_overlaps(
        home,
        uid,
        &[],
        runtime_dir_socket_paths(uid, xdg_runtime_dir),
    )
}

/// `libpod/` in every runtime dir: Podman writes its tmp and lock files there
/// even with `--remote` (#790). Granted read-write under either docker key;
/// the agent already drives Podman through the socket, so this adds nothing.
/// Filtered like [`linux_rootless_socket_paths`], so `XDG_RUNTIME_DIR=/run/podman`
/// cannot turn it into a grant inside the rootful Podman endpoint, nor
/// `XDG_RUNTIME_DIR=/run` into one on rootful Podman's `/run/libpod`.
pub fn linux_podman_state_dirs(
    home: &Path,
    uid: u32,
    xdg_runtime_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let dirs = linux_runtime_dirs(uid, xdg_runtime_dir)
        .iter()
        .map(|d| d.join("libpod"))
        .collect();
    // Rootful Podman's state dir: `XDG_RUNTIME_DIR=/run` must not grant it.
    let rootful = [
        PathBuf::from("/run/libpod"),
        PathBuf::from("/var/run/libpod"),
    ];
    drop_rootful_overlaps(home, uid, &rootful, dirs)
}

/// The store lock directory pnpm 12 keeps in `$XDG_RUNTIME_DIR` (#1347), or
/// nothing.
///
/// Only that one. pnpm's `pnpm-dir-locks-<uid>` next to it also guards host
/// resources outside the store, such as the global bin directory, and pnpm
/// works without it.
///
/// Granted rather than redirected: host pnpm uses the same store, and the two
/// exclude each other only through the same lock files. Nothing when pnpm
/// itself would not use the runtime dir (its `secure_user_lock_dir` then takes
/// `/tmp`), so `XDG_RUNTIME_DIR=/run` or a shared dir grants nothing.
///
/// Resolved, because the rule is opened without following symlinks. An entry
/// that is not the user's own real directory is left out: an earlier session
/// may have put it there.
pub fn linux_pnpm_lock_dirs(uid: u32, xdg_runtime_dir: Option<&Path>) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    let Some(root) = xdg_runtime_dir
        .filter(|p| p.is_absolute())
        .and_then(|p| p.canonicalize().ok())
    else {
        return Vec::new();
    };
    let usable = root
        .metadata()
        .is_ok_and(|m| m.uid() == uid && m.mode() & 0o300 == 0o300 && m.mode() & 0o022 == 0);
    if !usable {
        return Vec::new();
    }
    let dir = root.join(format!("pnpm-store-operation-locks-{uid}"));
    let ours = match dir.symlink_metadata() {
        Ok(m) => m.is_dir() && m.uid() == uid,
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    };
    if ours { vec![dir] } else { Vec::new() }
}

/// Drop every candidate that equals, contains or sits under a rootful, Docker
/// Desktop or Colima endpoint, lexically and through symlinks; return the rest
/// resolved.
fn drop_rootful_overlaps(
    home: &Path,
    uid: u32,
    also_rootful: &[PathBuf],
    candidates: Vec<PathBuf>,
) -> Vec<PathBuf> {
    // `resolved` is taken from the raw path, so a `..` after a symlink is
    // walked the way the kernel walks it; `lexical` catches what a dangling
    // tail hides from it.
    let forms = |p: &Path| {
        let resolved = crate::config::canonicalize_deepest(p);
        let mut lexical = PathBuf::new();
        for c in p.components() {
            match c {
                std::path::Component::ParentDir => {
                    lexical.pop();
                }
                std::path::Component::CurDir => {}
                c => lexical.push(c),
            }
        }
        [lexical, resolved]
    };
    // The Colima dirs themselves, not just their live sockets: a profile
    // started after launch must not land inside a rootless grant (#785).
    let fixed: Vec<PathBuf> = linux_fixed_docker_socket_paths(home, uid)
        .iter()
        .chain(&colima_dirs(home))
        .chain(also_rootful)
        .flat_map(|p| forms(p))
        .collect();
    // Returned resolved, so the Landlock rule (opened with no symlink
    // following) names a link-free path, and a link swapped in later fails
    // the launch instead of moving the grant.
    candidates
        .into_iter()
        .filter_map(|r| {
            let [lexical, resolved] = forms(&r);
            let overlaps = |r: &PathBuf| fixed.iter().any(|f| r.starts_with(f) || f.starts_with(r));
            (!overlaps(&lexical) && !overlaps(&resolved)).then_some(resolved)
        })
        .collect()
}

/// `docker.sock` and `podman/` in every runtime dir, unfiltered: the mask list
/// takes all of them, whatever `$XDG_RUNTIME_DIR` says.
fn runtime_dir_socket_paths(uid: u32, xdg_runtime_dir: Option<&Path>) -> Vec<PathBuf> {
    linux_runtime_dirs(uid, xdg_runtime_dir)
        .iter()
        .flat_map(|d| [d.join("docker.sock"), d.join("podman")])
        .collect()
}

/// The endpoints that never count as rootless: the system daemons, Docker
/// Desktop and Colima.
fn linux_fixed_docker_socket_paths(home: &Path, uid: u32) -> Vec<PathBuf> {
    let mut paths = vec![
        PathBuf::from("/run/docker.sock"),
        PathBuf::from("/var/run/docker.sock"),
        PathBuf::from("/run/podman"),
        home.join(".docker").join("desktop").join("docker.sock"),
    ];
    paths.extend(colima_socket_paths(home, uid));
    paths
}

/// The runtime directories a session socket can live in: systemd's
/// `/run/user/<uid>` plus `$XDG_RUNTIME_DIR` when it points somewhere else.
///
/// # Why the environment is consulted at all
///
/// Everything that finds a session socket — D-Bus, systemd, rootless Podman,
/// modern GnuPG — reads `$XDG_RUNTIME_DIR`, and cplt passes that variable
/// through to the agent (`ENV_ALLOWLIST`). A mask list or an ABI-v9 grant
/// keyed only on `/run/user/<uid>` therefore covers a path the agent may not
/// be using: the mask is dropped as non-existent, the launch banner still says
/// the escape sockets are masked, and the real bus stays reachable. That is a
/// control that looks present and is absent, which is the whole subject of
/// #240.
///
/// # Why it is safe to consult
///
/// The list is **additive**: `/run/user/<uid>` is always first and is never
/// dropped, so a poisoned `XDG_RUNTIME_DIR` can only add a mask, never remove
/// one. Relative values are rejected, matching [`AppDirKind::resolve`] — a
/// relative path here would produce a relative mask or grant.
///
/// The value is read from cplt's own (parent) environment, before the agent
/// exists. An attacker who can set it already controls the invocation.
pub fn linux_runtime_dirs(uid: u32, xdg_runtime_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from(format!("/run/user/{uid}"))];
    match xdg_runtime_dir {
        Some(p) if p.is_absolute() && !dirs.iter().any(|d| d == p) => dirs.push(p.to_path_buf()),
        _ => {}
    }
    dirs
}

/// `$XDG_RUNTIME_DIR` from cplt's own environment, for the call sites that
/// feed [`linux_runtime_dirs`]. Read once at the top of policy construction so
/// the path functions below stay pure and testable.
pub fn xdg_runtime_dir_env() -> Option<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.as_encoded_bytes().trim_ascii().is_empty())
        .map(PathBuf::from)
}

/// Docker/Podman daemon endpoints on Linux.
///
/// Two uses, deliberately sharing one list so they cannot drift: they are
/// mount-masked when `--allow-docker` is off (see [`socket_mask_paths`]), and
/// granted as Landlock read+write rules when it is on — which is what makes
/// `--allow-docker` mean something on Linux for the first time (#155).
///
/// The grant is not a widening on kernels below 7.1: there, `connect(2)` to a
/// pathname socket needs no Landlock right at all, so an ungranted socket was
/// already reachable. It matters from ABI v9 up, where an ungranted socket
/// would otherwise be refused.
///
/// Directory entries (`.../podman`) are intentional: Podman's socket sits at
/// `<dir>/podman.sock`, and a `PathBeneath` rule covers the subtree.
///
/// `~/.docker/desktop/docker.sock` is Docker Desktop for Linux's daemon
/// endpoint (the `desktop-linux` context), and it is why this function takes
/// `$HOME` at all (#279). It needs the same read+write grant as the sockets
/// under `/run`: `create_path_beneath_rule` adds `ResolveUnix` on the write
/// branch only, so the read-only `~/.docker` grant that #155 introduced does
/// not make it connectable — on ABI v9 a Docker Desktop user would get a
/// readable `config.json` and a refused `connect(2)`. The path is derived from
/// `$HOME` rather than `$DOCKER_CONFIG`: Desktop places the socket relative to
/// the home directory, and the `~/.docker` grant next to it is keyed on `$HOME`
/// too, so a relocated `DOCKER_CONFIG` is an existing unhandled case and not a
/// new one.
///
/// `~/.docker` itself is not a socket and not in this list; it is in
/// [`DENIED_DOTFILES`] and gets its own read-only Landlock rule under
/// `--allow-docker` (see `sandbox_landlock.rs`), mirroring the macOS profile.
/// The socket rule is more specific and additive — Landlock unions the rights
/// of every rule covering a path — so read+write on the socket coexists with
/// read-only on its parent.
pub fn linux_docker_socket_paths(
    home: &Path,
    uid: u32,
    xdg_runtime_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut paths = vec![
        PathBuf::from("/run/docker.sock"),
        PathBuf::from("/var/run/docker.sock"),
    ];
    paths.extend(runtime_dir_socket_paths(uid, xdg_runtime_dir));
    paths.push(PathBuf::from("/run/podman"));
    paths.push(home.join(".docker").join("desktop").join("docker.sock"));
    paths.extend(colima_socket_paths(home, uid));
    paths
}

/// The colima dirs: `$COLIMA_HOME`, `~/.colima` and `$XDG_CONFIG_HOME/colima`
/// (default `~/.config/colima`). See [`colima_socket_paths`].
fn colima_dirs(home: &Path) -> Vec<PathBuf> {
    let env_dir = |var: &str| {
        std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let mut dirs: Vec<PathBuf> = env_dir("COLIMA_HOME").into_iter().collect();
    dirs.push(home.join(".colima"));
    dirs.push(
        env_dir("XDG_CONFIG_HOME")
            .unwrap_or_else(|| home.join(".config"))
            .join("colima"),
    );
    dirs
}

/// Colima daemon sockets that exist right now, in every profile (#209).
///
/// `colima start --profile foo` serves Docker at `<colima dir>/foo/docker.sock`,
/// so a fixed list can only ever name the default profile. The profile names
/// are read from disk instead: each direct subdirectory of a colima dir, plus
/// the root-level `<colima dir>/docker.sock`.
///
/// The colima dir is `$COLIMA_HOME` when set, else `~/.colima`, else the XDG
/// location `$XDG_CONFIG_HOME/colima` (default `~/.config/colima`). All of them
/// are scanned rather than guessing which one colima picked. That costs
/// nothing, because only entries that `lstat` as a **socket** named
/// `docker.sock` are returned: never a directory, a config file such as
/// `colima.yaml`, or a symlink. A path carrying a character unsafe in SBPL is
/// dropped as well. The symlink exclusion matters on Linux, where a
/// Landlock rule follows links and would otherwise grant read+write to
/// whatever the link names.
///
/// Ownership is checked too: the colima dir, the socket's own directory and
/// the socket must all belong to `uid`, and the socket must have a single
/// link. `$COLIMA_HOME` or `$XDG_CONFIG_HOME` may name a world-writable
/// directory, where another user could plant a `docker.sock` that the next
/// launch would grant. The project dir, scratch dir and `allow.write` grants
/// are not excluded by path, because nothing planted there gains anything: a
/// socket the agent binds is its own process, a hardlink to someone else's
/// socket has a link count above one, and a foreign socket fails the owner
/// check.
///
/// A profile started after cplt launched is not covered; the default-profile
/// literals in the macOS profile still are.
pub fn colima_socket_paths(home: &Path, uid: u32) -> Vec<PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let dirs = colima_dirs(home);

    // Checked with lstat here and opened later by the sandbox. The window
    // closes before the agent runs, and swapping the file needs write access
    // to the colima dir, which no default grant gives.
    let owned_socket = |p: &Path| {
        std::fs::symlink_metadata(p)
            .is_ok_and(|m| m.file_type().is_socket() && socket_owned_by(m.uid(), m.nlink(), uid))
            && p.parent()
                .is_some_and(|d| std::fs::metadata(d).is_ok_and(|m| m.uid() == uid))
    };
    let mut socks = Vec::new();
    for dir in dirs {
        if !std::fs::metadata(&dir).is_ok_and(|m| m.uid() == uid) {
            continue;
        }
        let profiles = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path().join("docker.sock"));
        for sock in std::iter::once(dir.join("docker.sock")).chain(profiles) {
            // Profile names come from disk and end up in SBPL on macOS, so a
            // name that could break out of a string literal is dropped.
            if owned_socket(&sock) && validate_sbpl_path(&sock).is_ok() && !socks.contains(&sock) {
                socks.push(sock);
            }
        }
    }
    socks
}

/// A colima socket is trusted only when `uid` owns it and it has a single
/// link, so a hardlink to another socket planted in the dir is refused.
fn socket_owned_by(owner: u32, nlink: u64, uid: u32) -> bool {
    owner == uid && nlink == 1
}

/// Sensitive file patterns denied by default. These often contain secrets (API
/// keys, database passwords, private keys), which a rogue agent could read and
/// exfiltrate over HTTPS. Override with `--allow-env-files`.
///
/// **Emitted as unanchored regexes, so they apply EVERYWHERE the sandbox can
/// reach, not only in the project directory** — see `emit_sensitive_project_denies`.
/// The name says "project" because that is the threat these were written for;
/// the rule is wider, and the difference is not academic. Dependency caches
/// carry package content matching these patterns: `gotenv` ships a `.env`
/// fixture, so `go mod verify` — which hashes every file in the module cache —
/// aborts on a read it cannot make. That is collateral, not protection: the
/// content is public, content-addressed and came from a registry rather than
/// from the user.
///
/// [`DEPENDENCY_SOURCE_TREES`] carves the read side back out for the two
/// extracted stores, which is as far as this is narrowed: scoping the whole
/// rule to writable roots would let a broad `allow.read` expose real `.env`
/// files. Documented in `docs/known-impacts.md`.
pub const SENSITIVE_PROJECT_PATTERNS: &[&str] = &[
    // .env files — the #1 source of leaked secrets in project dirs
    r"\.env$",
    r"\.env\..*",
    // Private key files
    r"\.pem$",
    r"\.key$",
    r"\.p12$",
    r"\.pfx$",
    r"\.jks$",
    // SSH private keys by their default names (#595). Only ever private keys
    // (the public halves end in `.pub`), so unlike `*.pem` they are safe as a
    // global default.
    r"id_(rsa|dsa|ecdsa|ed25519)$",
];

/// The SSH private key names [`SENSITIVE_PROJECT_PATTERNS`] denies (#595).
pub const SSH_PRIVATE_KEY_NAMES: &[&str] = &["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];

/// Private key file patterns that match by extension, added with
/// `sandbox.deny_key_files_by_extension`.
///
/// The key-file entries of [`SENSITIVE_PROJECT_PATTERNS`] are emitted behind a
/// `/`, so `\.pem$` becomes `/\.pem$`. That matches only a file named exactly
/// `.pem`: `server.pem`, `tls.key` and `keystore.jks` stay readable, although
/// the docs and `is_sensitive_basename` treat them as sensitive. The `.env`
/// entries are not affected, because `.env` really is the whole file name.
///
/// `[^/]*` lets any file name come before the extension. The pattern matches a
/// path that ends in the extension, so a directory named `certs.pem` is itself
/// denied (it cannot be listed), while the files inside it are not.
///
/// Unlike the default patterns these are emitted per granted tree (project,
/// named roots, `allow.write`, `allow.read`), never globally: `*.pem` would
/// otherwise hit every CA bundle on the system. These are added next to the
/// default patterns, not in place of them, so with the key unset the profile
/// is unchanged. Off by default because it can break a working setup, such as
/// a dev server that reads a TLS certificate from the project (staged rollout,
/// AGENTS.md).
pub const SENSITIVE_KEY_FILE_EXTENSION_PATTERNS: &[&str] = &[
    r"[^/]*\.pem$",
    r"[^/]*\.key$",
    r"[^/]*\.p12$",
    r"[^/]*\.pfx$",
    r"[^/]*\.jks$",
    r"[^/]*\.p8$",
    r"[^/]*\.ppk$",
    r"[^/]*\.keystore$",
];

/// Dependency trees where [`SENSITIVE_PROJECT_PATTERNS`] is collateral rather
/// than protection.
///
/// Each entry is a [`HOME_TOOL_DIRS`] path plus the subpath under it that holds
/// **extracted** sources, because the two do not coincide: `go/pkg` is the tool
/// dir and the module cache is `go/pkg/mod` beneath it. Naming the tool dir is
/// what makes a relocated `CARGO_HOME` / `GOPATH` / `GOMODCACHE` resolve with
/// the rest of the policy — matching on `go/pkg/mod` directly finds no entry
/// and silently falls back to the default location.
///
/// These are the stores that hold **extracted** package sources: a `.env` under
/// one of them is a file some library shipped, not a secret of the user's.
/// `gotenv` ships one as a test fixture, and `go mod verify` hashes every file
/// in the module cache, so a read it cannot make aborts the whole command
/// (#477). The same is true of a `.pem` test fixture in any dependency.
///
/// Read is re-allowed here, never write. The properties that make this safe are
/// the ones these trees have and a user directory does not: the content is
/// content-addressed, verified against a checksum, and came from a registry
/// rather than from the person running cplt. Anything without all three stays
/// denied — which is why this is a short explicit list and not a heuristic.
/// A user `--deny-path` in or above a tree still wins over the re-allow (#597).
///
/// macOS only, like the denies themselves: Landlock cannot express either side.
pub const DEPENDENCY_SOURCE_TREES: &[(&str, &str)] = &[(".cargo/registry", ""), ("go/pkg", "mod")];

/// Prefixes of ~/Library/Caches/ subdirectories to deny (non-dev caches).
/// Uses reverse-domain bundle IDs which are stable across app versions.
/// Dev tool caches (go-build, pip, Homebrew, etc.) are NOT prefixed this way,
/// so they pass through automatically — no allowlist maintenance needed.
pub(super) const DENIED_CACHE_PREFIXES: &[&str] = &[
    // macOS system apps (Xcode dev tools exempted via com.apple.dt.)
    "com.apple.",
    // Browsers and personal apps
    "com.google.",
    "com.hnc.", // Discord
    "com.figma.",
    "com.electron.", // Electron app auto-updaters
    "org.mozilla.",  // Firefox
    "org.gpgtools.",
    "org.whispersystems.", // Signal
    "us.zoom.",
    "at.obdev.", // Little Snitch
    // Non-prefixed personal apps
    "Firefox",
    "Google",
    "Mozilla",
    "Chrome",
    "Safari",
];

/// `sandbox.strict_macos_reads`: further personal-app caches denied only with
/// the key on, so the default profile stays byte-identical (staged rollout,
/// #264). With the key off an explicit grant on one of these still works.
pub(super) const STRICT_CACHE_PREFIXES: &[&str] = &[
    "com.microsoft.edgemac",
    "com.brave.",
    "com.tinyspeck.",      // Slack
    "company.thebrowser.", // Arc
    "com.1password.",
    "Microsoft Edge",
    "BraveSoftware",
];

/// `sandbox.strict_macos_reads`: the preference domains `user-preference-read`
/// stays open for. The global domain carries locale and keyboard settings every
/// process reads; the Security and CFNetwork domains back keychain lookups and
/// TLS/proxy settings. Any other application's domain is denied, so cfprefsd
/// does not hand out another app's settings past the file denies.
pub(super) const STRICT_PREFERENCE_DOMAINS: &[&str] = &[
    "kCFPreferencesAnyApplication",
    "com.apple.security",
    "com.apple.CFNetwork",
];

/// The [`DENIED_CACHE_PREFIXES`] entry a path under `~/Library/Caches` falls
/// in, if any. Compared case-insensitively, as Seatbelt matches the regex.
#[cfg(target_os = "macos")]
pub fn denied_cache_prefix(home: &Path, p: &Path) -> Option<&'static str> {
    let rest = p.strip_prefix(home.join("Library/Caches")).ok()?;
    let first = rest
        .components()
        .next()?
        .as_os_str()
        .to_string_lossy()
        .to_lowercase();
    if first.starts_with("com.apple.dt.") {
        return None;
    }
    DENIED_CACHE_PREFIXES
        .iter()
        .chain(STRICT_CACHE_PREFIXES)
        .copied()
        .find(|pre| first.starts_with(&pre.to_lowercase()))
}

/// System files that tools commonly need (SSL certs, resolv.conf, etc.)
pub(super) const SYSTEM_READ_FILES: &[&str] = &[
    "/private/etc/ssl",
    "/private/etc/resolv.conf",
    "/private/etc/hosts",
    "/private/etc/shells",
    "/private/etc/passwd",
    "/private/etc/localtime",
    "/private/etc/zshrc",
    "/private/etc/bashrc",
    "/private/etc/profile",
];

/// Tool directories commonly needed by developers.
pub const TOOL_READ_DIRS: &[&str] = &[
    "/bin",
    "/usr/bin",
    "/usr/lib",
    "/usr/local",
    "/opt/homebrew",
    "/Library/Developer/CommandLineTools",
    // Xcode.app developer tools — needed when xcode-select points to the full
    // Xcode install instead of standalone CommandLineTools. /usr/bin/git and
    // other shims load libxcrun.dylib from this path. Only the *default*
    // install location; the directory actually selected is resolved at profile
    // generation by [`xcode_developer_dir_from`], and this literal is the
    // fallback for when that resolution finds nothing.
    "/Applications/Xcode.app/Contents/Developer",
    "/Library/Java/JavaVirtualMachines",
];

/// Symlink macOS maintains pointing at the directory `xcode-select` selected.
///
/// It is a symlink, not a file containing a path, on every macOS version cplt
/// supports — so `read_link` answers the question with no subprocess. Shelling
/// out to `xcode-select -p` would put an unbounded child process on the profile
/// generation path in the parent, which is what made `cplt doctor` hang (#298).
pub const XCODE_SELECT_LINK: &str = "/var/db/xcode_select_link";

/// The developer directory `xcode-select` currently points at, if it is safe
/// to grant read access to.
///
/// `/usr/bin/git`, `/usr/bin/clang`, `/usr/bin/make` and `/usr/bin/python3` on
/// macOS are xcrun shims: each one `dlopen`s `libxcrun.dylib` from under the
/// selected developer directory and exits 1 if that open is denied. Granting
/// only the default `/Applications/Xcode.app/Contents/Developer` breaks all of
/// them on any machine with a versioned or relocated Xcode — a user whose only
/// git is `/usr/bin/git` then has no git inside the sandbox at all (#342).
///
/// Returns `None` when the link is absent, when it is not a symlink, when its
/// target does not exist, when it names a path that would widen the sandbox
/// ([`tool_override_path_is_safe`] — the link is root-owned, but a grant that
/// follows a symlink still gets the same sanity check every other resolved path
/// in this codebase gets), or when the target cannot be safely interpolated
/// into SBPL.
///
/// The target is canonicalized before it is checked and before it is granted.
/// `tool_override_path_is_safe` compares paths textually and documents that its
/// argument is already canonical, so a link target carrying `..` — or one whose
/// own parents are symlinks — would otherwise slip past it and be emitted as a
/// grant on whatever it really resolves to.
///
/// The caller is responsible for skipping a target already covered by
/// [`TOOL_READ_DIRS`] — the Command Line Tools case, where the selected
/// directory is `/Library/Developer/CommandLineTools` and is already granted.
pub fn xcode_developer_dir_from(link: &Path, home: &Path) -> Option<PathBuf> {
    // `read_link` rather than `canonicalize` alone: it fails on a regular file,
    // so a `/var/db/xcode_select_link` that is not a symlink falls back to the
    // literal instead of granting a subpath on the file itself.
    let target = std::fs::canonicalize(std::fs::read_link(link).ok()?).ok()?;
    if !target.is_absolute()
        || !tool_override_path_is_safe(&target, home)
        || validate_sbpl_path(&target).is_err()
    {
        return None;
    }
    Some(target)
}

/// Suffixes of env var names that indicate secrets/credentials.
/// Vars matching a prefix allowlist entry BUT also matching one of these
/// suffixes are stripped — deny wins. Prevents `YARN_NPM_AUTH_TOKEN`,
/// `COPILOT_SECRET_KEY`, etc. from leaking through broad prefix rules.
///
/// `_IDENT` is included because Yarn Berry's `YARN_NPM_AUTH_IDENT` holds a
/// base64-encoded `user:password` registry credential; without this suffix it
/// would pass through the `YARN_` prefix allowlist and leak to the sandboxed
/// agent in default sanitized mode.
const ENV_PREFIX_DENY_SUFFIXES: &[&str] = &[
    "_TOKEN",
    "_AUTH",
    "_SECRET",
    "_SECRET_KEY",
    "_KEY",
    "_PASSWORD",
    "_CREDENTIALS",
    "_IDENT",
];

/// Check if a var name looks like a secret based on its suffix.
/// Vars in the explicit `ENV_ALLOWLIST` (e.g. `GH_TOKEN`) bypass this check
/// because they are intentionally allowed.
pub(super) fn is_secret_suffix(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ENV_PREFIX_DENY_SUFFIXES
        .iter()
        .any(|suffix| upper.ends_with(suffix))
}

/// Fixed macOS parent for cplt-owned Playwright control sockets.
pub const PLAYWRIGHT_SOCKET_ROOT: &str = "/private/tmp";
/// Prefix followed by a 128-bit lowercase hexadecimal session ID.
pub const PLAYWRIGHT_SOCKET_DIR_PREFIX: &str = "cplt-pw-";
/// Conservative budget for the cplt-controlled portion of a Playwright socket path.
///
/// Playwright core 1.63.0-alpha-2026-08-31 appends a domain directory and,
/// in its longest fallback form, `/dashboard/<16 lowercase hex>.sock` (32
/// bytes). Keeping the base at 64 bytes or less leaves at least six spare bytes
/// under Playwright's strict 103-byte Unix-socket limit.
pub const PLAYWRIGHT_SOCKET_BASE_MAX_BYTES: usize = 64;
pub const PLAYWRIGHT_SOCKET_PATH_LIMIT: usize = 103;
pub const PLAYWRIGHT_SOCKET_WORST_CASE_SUFFIX: &str = "/dashboard/0123456789abcdef.sock";

fn cache_exec_first_component_matches(allow_cache_exec: &[String], component: &str) -> bool {
    allow_cache_exec.iter().any(|entry| {
        entry == component
            || entry
                .strip_prefix(component)
                .is_some_and(|suffix| suffix.starts_with('/'))
    })
}

/// Whether a cache-exec entry is a non-empty relative path of normal components.
///
/// Load-bearing for the Linux cache-exec carve-out: the joined path is opened
/// with `O_PATH`, and the kernel resolves `..` at open() time. Without this
/// filter a crafted value like `../../bin` would grant execute *outside*
/// `~/.cache`. (macOS SBPL is immune because `subpath` does literal prefix
/// matching on already-canonicalized paths, where `..` never appears.)
#[must_use]
pub fn cache_exec_subdir_is_safe(subdir: &str) -> bool {
    use std::path::Component;

    let mut saw_component = false;
    for component in Path::new(subdir).components() {
        match component {
            Component::Normal(_) => saw_component = true,
            _ => return false,
        }
    }
    saw_component
}

/// Whether cache execution explicitly opts into the Playwright browser runtime.
///
/// This intent gates both Chromium's additional macOS runtime permissions and
/// Playwright-specific child environment setup. `allow_cache_exec_any` is
/// deliberately ignored: broad cache execution must not imply browser runtime
/// intent.
pub fn playwright_runtime_intent(allow_cache_exec: &[String], _allow_cache_exec_any: bool) -> bool {
    cache_exec_first_component_matches(allow_cache_exec, "ms-playwright")
}

/// Whether cache execution explicitly opts into Cypress's Electron runtime.
///
/// The opt-in gates Cypress's macOS Mach registration and power-monitor IOKit
/// access. Broad cache execution is deliberately insufficient because it must
/// not grant additional Electron system permissions.
pub fn cypress_runtime_intent(allow_cache_exec: &[String], _allow_cache_exec_any: bool) -> bool {
    cache_exec_first_component_matches(allow_cache_exec, "Cypress")
}

/// Cypress's writable Electron state, kept separate from its executable cache.
#[must_use]
pub fn cypress_app_data_dir(home: &Path) -> PathBuf {
    cypress_app_data_dir_with_env(home, &process_env)
}

/// Cypress's writable Electron state resolved from a caller-supplied environment.
#[must_use]
pub fn cypress_app_data_dir_with_env(home: &Path, env: &CacheEnv<'_>) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let _ = env;
        home.join("Library/Application Support/Cypress")
    }
    #[cfg(target_os = "linux")]
    {
        env("XDG_CONFIG_HOME")
            .filter(|value| !value.as_encoded_bytes().trim_ascii().is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| home.join(".config"))
            .join("Cypress")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = env;
        home.join(".config/Cypress")
    }
}

/// Validate the exact shape of a cplt-owned Playwright socket directory.
///
/// This is the authorization boundary for SBPL interpolation: callers cannot
/// turn the dedicated capability into a grant for a parent, sibling, project,
/// scratch, or caller-selected path.
pub fn validate_playwright_socket_dir(path: &Path) -> Result<(), String> {
    validate_sbpl_path(path)?;

    let Some(path_str) = path.to_str() else {
        return Err("Playwright socket dir must be valid UTF-8".to_string());
    };
    if path.as_os_str().len() > PLAYWRIGHT_SOCKET_BASE_MAX_BYTES {
        return Err(format!(
            "Playwright socket dir exceeds the {PLAYWRIGHT_SOCKET_BASE_MAX_BYTES}-byte safety budget"
        ));
    }
    if path.parent() != Some(Path::new(PLAYWRIGHT_SOCKET_ROOT)) {
        return Err(format!(
            "Playwright socket dir must be directly under {PLAYWRIGHT_SOCKET_ROOT}"
        ));
    }

    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Err("Playwright socket dir must have an ASCII file name".to_string());
    };
    let Some(session_id) = name.strip_prefix(PLAYWRIGHT_SOCKET_DIR_PREFIX) else {
        return Err("Playwright socket dir has an invalid prefix".to_string());
    };
    if session_id.len() != 32
        || !session_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(
            "Playwright socket dir must end in exactly 32 lowercase hexadecimal characters"
                .to_string(),
        );
    }

    let worst_case_len = path_str.len() + PLAYWRIGHT_SOCKET_WORST_CASE_SUFFIX.len();
    if worst_case_len >= PLAYWRIGHT_SOCKET_PATH_LIMIT {
        return Err(format!(
            "Playwright socket path would reach {worst_case_len} bytes, but must stay below {PLAYWRIGHT_SOCKET_PATH_LIMIT}"
        ));
    }
    Ok(())
}

/// Environment variables safe to pass through to the sandboxed process.
/// Deliberately excludes cloud credentials (AWS_*, AZURE_*), CI tokens,
/// npm/pip tokens, database URLs, and other secrets.
pub const ENV_ALLOWLIST: &[&str] = &[
    // Core system
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TMPDIR",
    // Terminal — base capabilities
    "TERM",
    "COLORTERM",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "COLUMNS",
    "LINES",
    // Terminal multiplexers — without these, Copilot (Node.js/ink) doesn't know it's
    // inside a multiplexer and sends bare OSC 10/11 color queries. The multiplexer
    // intercepts the queries but can't deliver the response back to the process,
    // so the raw response bytes appear on screen and the process hangs.
    "TMUX",                // tmux: socket path (e.g. /tmp/tmux-1000/default,1234,0)
    "TMUX_PANE",           // tmux: pane identifier (e.g. %0)
    "STY",                 // GNU screen: session name
    "ZELLIJ",              // Zellij: present when running inside Zellij
    "ZELLIJ_SESSION_NAME", // Zellij: session name
    // Terminal emulator identification — lets Copilot/Node.js detect color/feature
    // support without falling back to OSC color queries.
    "VTE_VERSION",           // GNOME Terminal, Tilix, Terminator (VTE-based)
    "KITTY_WINDOW_ID",       // Kitty terminal
    "WEZTERM_PANE",          // WezTerm
    "GHOSTTY_RESOURCES_DIR", // Ghostty terminal (shell integration resources)
    // OSC 8 hyperlink support — allows terminals to render clickable links.
    // Without this, tools like ink/supports-hyperlinks can't detect hyperlink
    // capability when their bundled detection doesn't know the terminal.
    "FORCE_HYPERLINK",
    // Path
    "PATH",
    // Copilot auth — accepted trade-off: Copilot needs a GitHub token to function.
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "COPILOT_GITHUB_TOKEN",
    // XDG directories
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    // gh's config location (a path, not a secret): the profile grants
    // hosts.yml/config.yml there, so gh inside must look there too.
    "GH_CONFIG_DIR",
    // Node.js
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_ENV",
    "NODE_EXTRA_CA_CERTS",
    "NPM_CONFIG_CACHE",
    "npm_config_cache",  // npm's canonical lowercase spelling of the cache path
    "YARN_CACHE_FOLDER", // Yarn global cache location (also matches YARN_ prefix)
    "NPM_CONFIG_PREFIX",
    // Go
    "GOPATH",
    "GOROOT",
    "GOBIN",
    "GOCACHE",
    "GOMODCACHE",
    "GOPROXY",
    "GOPRIVATE",
    // GOFLAGS carries user build flags such as `-buildvcs=false`, which a Go
    // build in a git worktree needs when $HOME is a git repo (#617). It can hold
    // `-toolexec`, which runs a program, but the value comes from the invoking
    // shell, which already runs unsandboxed, so it opens no new attacker path.
    // Same trust level as JAVA_TOOL_OPTIONS and MAVEN_OPTS (both inherited unsanitized).
    "GOFLAGS",
    // Java/JVM
    "JAVA_HOME",
    "GRADLE_HOME",
    "GRADLE_USER_HOME",
    "MAVEN_HOME",
    "M2_HOME",
    "MAVEN_OPTS",        // JVM flags for Maven (e.g. -Xmx, -Djava.io.tmpdir)
    "JAVA_TOOL_OPTIONS", // JVM-wide options picked up by all Java processes
    // Docker/Podman/Testcontainers
    "DOCKER_HOST",                  // Socket URL (e.g. unix:///var/run/docker.sock)
    "CONTAINER_HOST",               // Podman equivalent of DOCKER_HOST
    "TESTCONTAINERS_RYUK_DISABLED", // Testcontainers config
    // Rust
    "CARGO_HOME",
    "RUSTUP_HOME",
    // Python
    "VIRTUAL_ENV",
    "PYTHONPATH",
    "PYENV_ROOT",              // pyenv install location
    "ASDF_DIR",                // asdf install directory
    "ASDF_DATA_DIR",           // asdf data directory (installs, shims)
    "PYTHONDONTWRITEBYTECODE", // Prevent .pyc writes (common in CI/sandboxed envs)
    "PIP_CACHE_DIR",           // pip download/wheel cache location
    // pnpm
    "PNPM_HOME",             // pnpm binary location
    "NPM_CONFIG_USERCONFIG", // path to a custom .npmrc file (not the file itself — no auth tokens)
    // .NET / dotnet CLI
    "DOTNET_CLI_HOME", // override dotnet CLI state dir (default ~/.dotnet)
    // override SDK install location (e.g. Homebrew /usr/local/share/dotnet, or
    // ~/hostedtoolcache via actions/setup-dotnet — the same path also grants
    // sandbox read/dylib access, see sandbox_profile.rs's emit_dotnet_root).
    "DOTNET_ROOT",
    // Locale
    "LANG",
    "LANGUAGE",
    // Editor
    "EDITOR",
    "VISUAL",
    "PAGER",
    // GPG — terminal device path for pinentry (not sensitive, e.g. "/dev/ttys001")
    "GPG_TTY",
    // Claude Code — config root override (path, not a secret). Must reach the
    // child so it uses the same dir Agent::Claude.config_dirs() grants.
    "CLAUDE_CONFIG_DIR",
    // Claude Code — opt-in flag instructing Claude Code to load `CLAUDE.md`
    // and `.claude/rules/` from `--add-dir` directories.
    "CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD",
    // DeepSeek Harness — harness-home override (path, not a secret). Same
    // contract as CLAUDE_CONFIG_DIR: it must reach the child so dsh resolves the
    // root Agent::Dsh.config_dirs() grants, and `first_unsafe_agent_dir` refuses
    // a value that is too broad. `dsh` itself treats `$DSH_HOME` as
    // bootstrap-only, so the launching environment is the only place it reads.
    "DSH_HOME",
];

/// Environment variable prefixes safe to pass through.
pub const ENV_PREFIX_ALLOWLIST: &[&str] = &[
    "LC_",             // Locale
    "COPILOT_",        // Copilot-specific config
    "COREPACK_",       // Node.js Corepack (package manager manager)
    "JENV_",           // jenv (Java version manager)
    "ASDF_",           // asdf version manager
    "MISE_",           // mise tool manager
    "FNM_",            // fnm (Fast Node Manager)
    "NVM_",            // nvm
    "PYENV_",          // pyenv (Python version manager)
    "SDKMAN_",         // SDKMAN (Java version manager)
    "TESTCONTAINERS_", // Testcontainers configuration
    "YARN_",           // Yarn Berry config (hardening injection overrides YARN_ENABLE_SCRIPTS)
    "AGY_",            // Antigravity CLI runtime configuration
    // OpenTelemetry vendor-neutral configuration (OTEL_SERVICE_NAME, OTEL_EXPORTER_OTLP_ENDPOINT,
    // OTEL_EXPORTER_OTLP_PROTOCOL, OTEL_RESOURCE_ATTRIBUTES, OTEL_LOG_LEVEL, etc.).
    // OTEL_EXPORTER_OTLP_HEADERS (and its _TRACES/_METRICS/_LOGS variants) pass with the
    // Authorization pair removed (redact_otlp_auth in sandbox_env.rs, #878); vendor headers
    // (x-honeycomb-team, api-key, x-api-key, dd-api-key) too unless
    // sandbox.strip_otlp_vendor_auth is off. Sanitized mode only. The is_secret_suffix deny-list
    // still strips any OTEL_*_TOKEN / _AUTH / _SECRET / _KEY / _PASSWORD / _CREDENTIALS vars.
    "OTEL_",
];

/// Environment variables always stripped, even with --inherit-env.
pub(super) const ENV_ALWAYS_DENY: &[&str] = &[
    "NO_COLOR",      // Color suppression from parent runtime
    "FORCE_COLOR",   // Color suppression from parent runtime
    "SSH_AUTH_SOCK", // SSH agent — intentionally blocked in sandbox
    "SSH_AGENT_PID", // SSH agent PID
];

/// Environment variables redirected to the scratch directory.
/// These control where tools write temporary files and compiled binaries.
pub(crate) const SCRATCH_DIR_ENV_VARS: &[&str] = &[
    "TMPDIR",   // Standard Unix temp dir
    "TMP",      // Used by some tools (Node.js, Python)
    "TEMP",     // Used by some tools (cross-platform)
    "GOCACHE",  // Go build cache (compiled test binaries need exec)
    "GOTMPDIR", // Go test binary compilation target
];

// ── Security environment hardening ─────────────────────────────

/// Categories of security-hardening environment variables.
/// Opt-outs are per-category, not per-variable — users accept a *risk*,
/// not toggle a specific tool's knob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HardeningCategory {
    /// Block npm/yarn/pnpm `postinstall` hooks — the #1 supply chain entry point.
    LifecycleScripts,
    /// Prevent git from prompting or leaking credentials interactively.
    GitHardening,
    /// Disable commit/tag signing inside the sandbox. Separated from GitHardening
    /// so `--allow-gpg-signing` can re-enable signing without removing
    /// `GIT_TERMINAL_PROMPT=0`.
    GitSigning,
    /// Always-on markers that signal "you're inside the sandbox". Never disabled.
    SandboxMarker,
    /// Opt-out signals for developer tooling telemetry (build tools, CLIs, editors).
    /// These prevent analytics beacons from reaching external services. Tools still
    /// function normally — only non-essential telemetry collection is disabled.
    TelemetryOptOut,
    /// Strip vendor auth headers from OTLP headers (#878). Disabled while
    /// `sandbox.strip_otlp_vendor_auth` is off (unset in older configs).
    OtlpVendorAuth,
}

/// A security-hardening environment variable injected into the sandbox.
pub struct HardeningEnvVar {
    pub name: &'static str,
    pub value: &'static str,
    pub category: HardeningCategory,
    pub description: &'static str,
}

/// Declarative list of security-hardening env vars.
/// Adding a new entry is a one-line addition — no plumbing needed.
pub const HARDENING_ENV_VARS: &[HardeningEnvVar] = &[
    // Lifecycle scripts — blocks the postinstall attack vector
    HardeningEnvVar {
        name: "npm_config_ignore_scripts",
        value: "true",
        category: HardeningCategory::LifecycleScripts,
        description: "Block npm and pnpm 10 postinstall hooks",
    },
    // pnpm 11+ reads only `pnpm_config_*` from the environment and ignores
    // `npm_config_*`, so the entry above no longer reaches it.
    HardeningEnvVar {
        name: "pnpm_config_ignore_scripts",
        value: "true",
        category: HardeningCategory::LifecycleScripts,
        description: "Block pnpm 11+ postinstall hooks",
    },
    HardeningEnvVar {
        name: "YARN_ENABLE_SCRIPTS",
        value: "false",
        category: HardeningCategory::LifecycleScripts,
        description: "Block Yarn Berry lifecycle scripts",
    },
    // Git hardening — prevent interactive prompts in a non-interactive sandbox
    HardeningEnvVar {
        name: "GIT_TERMINAL_PROMPT",
        value: "0",
        category: HardeningCategory::GitHardening,
        description: "Prevent git from prompting for credentials",
    },
    // The system git config (/etc/gitconfig) is not in the Landlock read
    // allowlist. When it exists — as on Debian/Ubuntu and every GitHub Actions
    // runner — git hits EACCES (not ENOENT) and aborts every command with
    // "fatal: unknown error occurred while reading the configuration files".
    // Skipping system config keeps git working and prevents system-level
    // settings (url rewrites, hooks) from reaching the sandboxed agent.
    HardeningEnvVar {
        name: "GIT_CONFIG_NOSYSTEM",
        value: "1",
        category: HardeningCategory::GitHardening,
        description: "Skip /etc/gitconfig (denied by Landlock; would abort git)",
    },
    // Git signing — ~/.ssh and ~/.gnupg are denied by the sandbox, so commit/tag
    // signing would fail with EPERM. Disable it via config override rather than
    // opening private key directories. Re-enabled by --allow-gpg-signing.
    HardeningEnvVar {
        name: "GIT_CONFIG_COUNT",
        value: "2",
        category: HardeningCategory::GitSigning,
        description: "Number of git config overrides (commit + tag signing)",
    },
    HardeningEnvVar {
        name: "GIT_CONFIG_KEY_0",
        value: "commit.gpgsign",
        category: HardeningCategory::GitSigning,
        description: "Override commit signing config key",
    },
    HardeningEnvVar {
        name: "GIT_CONFIG_VALUE_0",
        value: "false",
        category: HardeningCategory::GitSigning,
        description: "Disable commit signing (private keys inaccessible)",
    },
    HardeningEnvVar {
        name: "GIT_CONFIG_KEY_1",
        value: "tag.gpgsign",
        category: HardeningCategory::GitSigning,
        description: "Override tag signing config key",
    },
    HardeningEnvVar {
        name: "GIT_CONFIG_VALUE_1",
        value: "false",
        category: HardeningCategory::GitSigning,
        description: "Disable tag signing (private keys inaccessible)",
    },
    // Trust lock — prevents `cplt trust` from running inside the sandbox.
    // The agent cannot approve its own proposals.
    HardeningEnvVar {
        name: "__CPLT_TRUST_LOCKED",
        value: "1",
        category: HardeningCategory::SandboxMarker,
        description: "Block cplt trust commands inside sandbox",
    },
    // Self-update lock — agents that auto-update would write to (and execute
    // from) their install dir inside the sandbox, which is a persistence vector
    // and fails against read-only install paths. Copilot uses --no-auto-update;
    // tools without such a flag (e.g. Claude Code) honour DISABLE_AUTOUPDATER.
    // Injected for all agents like the rest of this list — a no-op for tools
    // that don't recognise it.
    HardeningEnvVar {
        name: "DISABLE_AUTOUPDATER",
        value: "1",
        category: HardeningCategory::SandboxMarker,
        description: "Disable agent auto-updaters inside sandbox (e.g. Claude Code)",
    },
    // Telemetry opt-out — many build tools and CLIs send default-on usage analytics.
    // These env vars instruct tools to disable telemetry collection. They have no
    // effect on tools that don't recognise them and do not affect functionality.
    //
    // DO_NOT_TRACK is a cross-tool standard (https://consoledonottrack.com/).
    // Tool-specific vars cover frameworks that predate or ignore the standard.
    HardeningEnvVar {
        name: "DO_NOT_TRACK",
        value: "1",
        category: HardeningCategory::TelemetryOptOut,
        description: "Cross-tool telemetry disable signal (consoledonottrack.com)",
    },
    HardeningEnvVar {
        name: "NEXT_TELEMETRY_DISABLED",
        value: "1",
        category: HardeningCategory::TelemetryOptOut,
        description: "Disable Next.js build telemetry (telemetry.nextjs.org)",
    },
    HardeningEnvVar {
        name: "TURBO_TELEMETRY_DISABLED",
        value: "1",
        category: HardeningCategory::TelemetryOptOut,
        description: "Disable Turborepo usage telemetry",
    },
    HardeningEnvVar {
        name: "CHECKPOINT_DISABLE",
        value: "1",
        category: HardeningCategory::TelemetryOptOut,
        description: "Disable HashiCorp checkpoint (terraform, vault, packer, nomad)",
    },
    HardeningEnvVar {
        name: "GATSBY_TELEMETRY_DISABLED",
        value: "1",
        category: HardeningCategory::TelemetryOptOut,
        description: "Disable Gatsby build telemetry",
    },
    HardeningEnvVar {
        name: "OMO_DISABLE_POSTHOG",
        value: "1",
        category: HardeningCategory::TelemetryOptOut,
        description: "Disable oh-my-openagent PostHog telemetry (OpenCode plugin)",
    },
];

/// Files within `~/.gnupg/` that are safe to expose read-only for GPG signing.
/// These contain public key material and configuration — no secrets.
/// Private keys (`private-keys-v1.d/`) are never exposed.
pub const GPG_SIGNING_ALLOW_FILES: &[&str] = &[
    "pubring.kbx", // Public key database (GnuPG 2.x)
    "pubring.gpg", // Public key database (GnuPG 1.x legacy)
    "trustdb.gpg", // Trust metadata (who signed what)
    "gpg.conf",    // User GPG configuration
    "common.conf", // Shared config (GnuPG 2.3+)
];

/// Application directory kinds according to relevant platform specifications.
/// See https://docs.rs/directories for more details
///
/// The macOS paths below apply only with a non-empty qualifier. Every
/// [`APP_DIRS`] entry has an empty one, which selects XDG on macOS too, so a
/// native macOS path (`~/Library/Preferences/<app>`, ...) needs its own grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppDirKind {
    /// macOS: `~/Library/Caches/<app>` · Linux/macOS when using XDG: `~/.cache/<app>`
    Cache,
    /// macOS: `~/Library/Application Support/<app>` · Linux/macOS when using XDG: `~/.config/<app>`
    Config,
    /// macOS: `~/Library/Application Support/<app>` · Linux/macOS when using XDG: `~/.config/<app>`
    ConfigLocal,
    /// macOS: `~/Library/Application Support/<app>` · Linux/macOS when using XDG: `~/.local/share/<app>`
    Data,
    /// macOS: `~/Library/Application Support/<app>` · Linux/macOS when using XDG: `~/.local/share/<app>`
    DataLocal,
    /// macOS: `~/Library/Preferences/<app>` · Linux/macOS when using XDG: `~/.config/<app>`
    Preference,
    /// macOS: None · Linux: `/run/user/<uid>/<app>` (via `XDG_RUNTIME_DIR`)
    Runtime,
    /// macOS: None · Linux/macOS when using XDG: `~/.local/state/<app>`
    State,
}

impl AppDirKind {
    pub fn resolve(
        &self,
        qualifier: &str,
        organization: &str,
        application: &str,
        home_dir: &std::path::Path,
    ) -> Option<PathBuf> {
        let project_dir = ProjectDirs::from(qualifier, organization, application)?;
        let use_xdg = qualifier.is_empty();
        type Lookup = (
            &'static str,
            &'static str,
            fn(project_dir: ProjectDirs) -> Option<PathBuf>,
        );
        let lookup: Lookup = match self {
            AppDirKind::Cache => ("XDG_CACHE_HOME", ".cache", |project_dir| {
                Some(project_dir.cache_dir().to_owned())
            }),
            AppDirKind::Config => ("XDG_CONFIG_HOME", ".config", |project_dir| {
                Some(project_dir.config_dir().to_owned())
            }),
            AppDirKind::ConfigLocal => ("XDG_CONFIG_HOME", ".config", |project_dir| {
                Some(project_dir.config_local_dir().to_owned())
            }),
            AppDirKind::Data => ("XDG_DATA_HOME", ".local/share", |project_dir| {
                Some(project_dir.data_dir().to_owned())
            }),
            AppDirKind::DataLocal => ("XDG_DATA_HOME", ".local/share", |project_dir| {
                Some(project_dir.data_local_dir().to_owned())
            }),
            AppDirKind::Preference => ("XDG_CONFIG_HOME", ".config", |project_dir| {
                Some(project_dir.preference_dir().to_owned())
            }),
            AppDirKind::Runtime => ("XDG_RUNTIME_DIR", "", |project_dir| {
                project_dir.runtime_dir().map(ToOwned::to_owned)
            }),
            AppDirKind::State => ("XDG_STATE_HOME", ".local/state", |project_dir| {
                project_dir.state_dir().map(ToOwned::to_owned)
            }),
        };
        if use_xdg {
            let xdg_dir = std::env::var_os(lookup.0)
                .filter(|v| !v.as_encoded_bytes().trim_ascii().is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    if lookup.1.is_empty() {
                        None
                    } else {
                        Some(home_dir.join(lookup.1))
                    }
                })?
                .join(application);
            // Security: reject relative XDG paths. A relative value would produce a
            // relative sandbox path, potentially widening access beyond the intended
            // directory (e.g. path traversal via a malicious XDG env var).
            if !xdg_dir.is_absolute() {
                eprintln!(
                    "Ignoring relative XDG-directory {} from env-variable {:?}",
                    xdg_dir.display(),
                    lookup.0
                );
                return None;
            }
            Some(xdg_dir)
        } else {
            lookup.2(project_dir)
        }
    }
}

/// Application directories with granular sandbox permissions.
///
/// The fields control permissions given to each application directory kind:
/// - `process_exec`: allow direct binary execution (`process-exec`)
/// - `map_exec`: allow shared library loading (`file-map-executable`) for native addons
/// - `write`: allow file writes (`file-write*`) for build caches, dependency stores, etc.
/// - `read`: allow file reads (`file-read*`) for configuration, etc.
///
/// Security principle: every writable+executable directory is a potential
/// binary-drop staging path (see SECURITY.md axios case study). Grant exec
/// only where tools genuinely install executables.
pub struct AppDir {
    pub qualifier: &'static str,
    pub organization: &'static str,
    pub application: &'static str,
    pub process_exec: &'static [AppDirKind],
    pub map_exec: &'static [AppDirKind],
    pub write: &'static [AppDirKind],
    pub read: &'static [AppDirKind],
}

impl AppDir {
    /// Resolve `kinds` to paths, deduplicating while preserving order.
    fn resolve_dedup(&self, kinds: &[AppDirKind], home_dir: &Path) -> Vec<PathBuf> {
        let mut seen = std::collections::HashSet::new();
        kinds
            .iter()
            .filter_map(|k| {
                k.resolve(
                    self.qualifier,
                    self.organization,
                    self.application,
                    home_dir,
                )
            })
            .filter(|p| seen.insert(p.clone()))
            .collect()
    }

    pub fn process_exec_paths(&self, home_dir: &Path) -> Vec<PathBuf> {
        self.resolve_dedup(self.process_exec, home_dir)
    }

    pub fn map_exec_paths(&self, home_dir: &Path) -> Vec<PathBuf> {
        self.resolve_dedup(self.map_exec, home_dir)
    }

    pub fn write_paths(&self, home_dir: &Path) -> Vec<PathBuf> {
        self.resolve_dedup(self.write, home_dir)
    }

    pub fn read_paths(&self, home_dir: &Path) -> Vec<PathBuf> {
        self.resolve_dedup(self.read, home_dir)
    }

    /// Union of all category paths, deduplicated.
    pub fn all_paths(&self, home_dir: &std::path::Path) -> Vec<PathBuf> {
        let mut seen = std::collections::HashSet::new();
        let mut paths = Vec::new();
        for p in self
            .process_exec_paths(home_dir)
            .into_iter()
            .chain(self.map_exec_paths(home_dir))
            .chain(self.write_paths(home_dir))
            .chain(self.read_paths(home_dir))
        {
            if seen.insert(p.clone()) {
                paths.push(p);
            }
        }
        paths
    }
}

pub const DEFAULT_WRITE_APP_DIRS: &[AppDirKind] = &[
    AppDirKind::Cache,
    AppDirKind::Data,
    AppDirKind::DataLocal,
    AppDirKind::Runtime,
    AppDirKind::State,
];

pub const DEFAULT_READ_APP_DIRS: &[AppDirKind] = &[
    AppDirKind::Cache,
    AppDirKind::Config,
    AppDirKind::ConfigLocal,
    AppDirKind::Data,
    AppDirKind::DataLocal,
    AppDirKind::Preference,
    AppDirKind::Runtime,
    AppDirKind::State,
];

pub const APP_DIRS: &[AppDir] = &[
    AppDir {
        qualifier: "",
        organization: "",
        application: "mise",
        process_exec: &[AppDirKind::Data, AppDirKind::DataLocal],
        map_exec: &[AppDirKind::Data, AppDirKind::DataLocal],
        write: DEFAULT_WRITE_APP_DIRS,
        read: DEFAULT_READ_APP_DIRS,
    },
    AppDir {
        qualifier: "",
        organization: "",
        application: "pnpm",
        // A recursive execute grant here would also make the writable `store/`
        // executable under Landlock. The resolved pnpm binary gets an exact
        // file grant, or a read-only shadow when it is hardlinked into store
        // or is the target of a `bin/pnpm` launcher.
        process_exec: &[],
        map_exec: &[],
        // Config/Preference resolve to ~/.config/pnpm (or $XDG_CONFIG_HOME/pnpm)
        // only: an empty qualifier means XDG on every platform. pnpm writes
        // there only for `pnpm config set --global`, `pnpm login`/`logout` and
        // (pnpm 12) `pnpm shim`; `pnpm install` just reads config.yaml. The dir
        // also holds registry tokens: `auth.ini` (pnpm 11+), `rc` (pnpm <= 10).
        // `sandbox.protect_pnpm_config` makes it read-only and denies those two
        // files ([`pnpm_config_dirs`], [`PNPM_CREDENTIAL_FILES`]).
        // macOS's native ~/Library/Preferences/pnpm is not covered by this
        // entry; its config.yaml is a read-only HOME_CONFIG_FILES grant.
        //
        // Data/DataLocal (~/.local/share/pnpm) is deliberately NOT writable: it
        // is $PNPM_HOME on Linux, so the global shims `pnpm setup` puts on PATH
        // live directly in it. Its `store/` subdirectory is granted write by the
        // matching HOME_TOOL_DIRS entry, which is what keeps ordinary
        // `pnpm install` working. Removing write here rather than denying the
        // shims afterwards is what makes the rule hold on Landlock too, which
        // cannot subtract from an allowed tree.
        write: &[
            AppDirKind::Cache,
            AppDirKind::Config,
            AppDirKind::ConfigLocal,
            AppDirKind::Preference,
            AppDirKind::Runtime,
            AppDirKind::State,
        ],
        read: DEFAULT_READ_APP_DIRS,
    },
    AppDir {
        qualifier: "",
        organization: "",
        application: "kubebuilder-envtest",
        process_exec: &[AppDirKind::Data, AppDirKind::DataLocal],
        map_exec: &[AppDirKind::Data, AppDirKind::DataLocal],
        write: &[AppDirKind::Cache, AppDirKind::Data, AppDirKind::DataLocal],
        read: &[AppDirKind::Cache, AppDirKind::Data, AppDirKind::DataLocal],
    },
    AppDir {
        qualifier: "",
        organization: "",
        application: "uv",
        process_exec: &[AppDirKind::Cache, AppDirKind::Data, AppDirKind::DataLocal],
        map_exec: &[AppDirKind::Cache, AppDirKind::Data, AppDirKind::DataLocal],
        // Data (~/.local/share/uv) holds `uv tool` venvs and uv-managed
        // Pythons the host runs later, so it is read-only: run `uv tool
        // install` / `uv python install` on the host (HOST_EXEC_APP_DIRS).
        write: &[AppDirKind::Cache],
        read: &[AppDirKind::Cache, AppDirKind::Data, AppDirKind::DataLocal],
    },
    // rtk (token-optimized CLI proxy) stores its tracking database at
    // ~/Library/Application Support/rtk/history.db (macOS) or
    // ~/.local/share/rtk/ (Linux/XDG). No executables or native libs — write
    // access to Data/DataLocal is sufficient.
    AppDir {
        qualifier: "",
        organization: "",
        application: "rtk",
        process_exec: &[],
        map_exec: &[],
        write: &[AppDirKind::Data, AppDirKind::DataLocal],
        read: &[AppDirKind::Data, AppDirKind::DataLocal],
    },
    // fnm (Fast Node Manager) stores Node.js versions at ~/.local/share/fnm/node-versions/.
    // Node binaries and their bundled JS modules (corepack, yarn, npm) must be readable
    // and executable from inside the sandbox.
    // No write: fnm installs are managed outside the sandbox; write access would allow a
    // rogue agent to overwrite node-versions/ binaries that run unsandboxed on the user's
    // PATH — same trojan-persistence risk that drives write:false on the .nvm HomeToolDir.
    AppDir {
        qualifier: "",
        organization: "",
        application: "fnm",
        process_exec: &[AppDirKind::Data, AppDirKind::DataLocal],
        map_exec: &[AppDirKind::Data, AppDirKind::DataLocal],
        write: &[],
        read: DEFAULT_READ_APP_DIRS,
    },
];

/// pnpm's registry-token files inside its config dir: `auth.ini` (pnpm 11+,
/// written by `pnpm login` and `pnpm config set --global //host/:_authToken`)
/// and `rc` (the same, pnpm 10 and older). Denied, and re-allowable with an
/// exact `allow.read`, when `sandbox.protect_pnpm_config` is on.
pub const PNPM_CREDENTIAL_FILES: &[&str] = &["auth.ini", "rc"];

/// pnpm's settings file inside its config dir. The one file the Landlock
/// backend still grants (read-only) there with `sandbox.protect_pnpm_config`.
pub const PNPM_CONFIG_YAML: &str = "config.yaml";

/// The config dirs the pnpm [`APP_DIRS`] entry grants (`~/.config/pnpm`, or
/// `$XDG_CONFIG_HOME/pnpm`). `sandbox.protect_pnpm_config` takes write away
/// from these and withholds [`PNPM_CREDENTIAL_FILES`] in them.
pub fn pnpm_config_dirs(home_dir: &Path) -> Vec<PathBuf> {
    APP_DIRS
        .iter()
        .find(|d| d.application == "pnpm")
        .map(|d| {
            d.resolve_dedup(
                &[
                    AppDirKind::Config,
                    AppDirKind::ConfigLocal,
                    AppDirKind::Preference,
                ],
                home_dir,
            )
        })
        .unwrap_or_default()
}

/// [`PNPM_CREDENTIAL_FILES`] in every [`pnpm_config_dirs`] entry.
pub fn pnpm_credential_files(home_dir: &Path) -> Vec<PathBuf> {
    pnpm_config_dirs(home_dir)
        .iter()
        .flat_map(|d| PNPM_CREDENTIAL_FILES.iter().map(move |f| d.join(f)))
        .collect()
}

/// Return the application directory list.
///
/// A single unified list covers both macOS and Linux paths. Some entries may
/// not exist on a given platform or system, but they remain in the shared list
/// and are handled by the platform-specific sandbox implementations at runtime.
pub fn app_dirs() -> &'static [AppDir] {
    APP_DIRS
}

/// Tool directory under $HOME with granular sandbox permissions.
///
/// Each directory gets `file-read*` unconditionally. The flags control
/// additional permissions:
/// - `process_exec`: allow direct binary execution (`process-exec`)
/// - `map_exec`: allow shared library loading (`file-map-executable`) for native addons
/// - `write`: allow file writes (`file-write*`) for build caches and dependency stores
///
/// Security principle: every writable+executable directory is a potential
/// binary-drop staging path (see SECURITY.md axios case study). Grant exec
/// only where tools genuinely install executables.
#[derive(Debug, PartialEq, Eq)]
pub struct HomeToolDir {
    pub path: &'static str,
    pub process_exec: bool,
    pub map_exec: bool,
    pub write: bool,
}

/// Tool directories under $HOME with per-directory permissions.
///
/// **IMPORTANT: This is the single source of truth for both macOS (SBPL) and
/// Linux (Landlock) sandboxes.** Do NOT create platform-specific lists.
/// Include both macOS paths (e.g. `Library/Caches`) and XDG paths (e.g. `.cache`)
/// in this one list — entries for paths that don't exist on a given platform
/// are harmlessly skipped at runtime (the profile generator checks existence).
///
/// NOTE: Only tool/binary dirs, never source code dirs.
/// ~/go/src is intentionally excluded — it contains other repos.
pub const HOME_TOOL_DIRS: &[HomeToolDir] = &[
    // ── Version managers & runtimes: exec only, no write ──────────────────
    // Pre-installed toolchains managed outside the sandbox (mise, nvm, rustup, etc.).
    // Agent needs to run their binaries but should not modify installations.
    // XDG user bin directory — standard location for user-installed executables
    // (pip install --user, pipx, manually installed tools). Only the bin dir
    // needs exec; other .local subdirs are covered by AppDirs or don't need exec.
    HomeToolDir {
        path: ".local/bin",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    // Legacy mise location — many users still have ~/.mise from before the XDG
    // migration. The AppDir entry covers ~/.local/share/mise (XDG), but this
    // legacy path must remain to avoid breaking existing installations.
    HomeToolDir {
        path: ".mise",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    HomeToolDir {
        path: ".asdf",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    HomeToolDir {
        path: ".nvm",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    HomeToolDir {
        path: ".pyenv",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    // volta and nodenv both put a shim in one directory and the real binary in
    // another, and Landlock checks the *target* of the exec, not the shim (#390).
    // Granting the whole root covers both halves: volta's `bin/` shims resolve
    // into `tools/image/node/<version>/bin/`, nodenv's `shims/` into
    // `versions/<version>/bin/`. Same shape, and same reason, as .nvm and .asdf.
    HomeToolDir {
        path: ".volta",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    HomeToolDir {
        path: ".nodenv",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    HomeToolDir {
        path: ".cargo/bin",
        process_exec: true,
        map_exec: true,
        // Installed tools (cargo-fmt, cargo-clippy, etc.) managed by rustup.
        // Read-only: prevents a rogue agent from trojaning binaries that persist
        // across sandbox sessions.
        write: false,
    },
    HomeToolDir {
        path: ".cargo/registry",
        process_exec: false,
        map_exec: true,
        // Crate registry cache — cargo build downloads and extracts crates here.
        // map-exec needed for proc-macro dylibs and -sys crate native libs.
        write: true,
    },
    HomeToolDir {
        path: ".cargo/git",
        process_exec: false,
        map_exec: true,
        // Git dependency checkouts — cargo build clones git deps here.
        write: true,
    },
    HomeToolDir {
        path: ".rustup",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    HomeToolDir {
        path: ".sdkman",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    HomeToolDir {
        path: ".jenv",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    // Per-user macOS JDK directory consulted by `/usr/libexec/java_home`
    // alongside `/Library/Java/JavaVirtualMachines` (IntelliJ JDK downloader,
    // user-scoped `.pkg` installs; #694). Read-only so a sandboxed session
    // cannot plant a JDK binary that runs unsandboxed on the host.
    HomeToolDir {
        path: "Library/Java/JavaVirtualMachines",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    // `deno install` and `deno upgrade` write executables into ~/.deno/bin,
    // which the Deno installer prepends to PATH. Read-only for the same reason
    // as .cargo/bin: a binary dropped there runs unsandboxed on the user's next
    // shell command. Nothing else lives under ~/.deno — DENO_DIR (the module
    // cache) defaults to ~/Library/Caches/deno or ~/.cache/deno, both of which
    // stay writable through the cache entries below.
    HomeToolDir {
        path: ".deno",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    // ~/.bun holds bin/ (on PATH, `bun install -g` links here) next to
    // install/ (the global module cache every `bun install` populates). Only
    // the tree as a whole was writable, so the split is what keeps project
    // installs working while bin/ goes read-only.
    HomeToolDir {
        path: ".bun",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    // Must follow `.bun`: SBPL is last-match-wins and Landlock unions a path's
    // ancestors, so the narrower grant has to come second to take effect.
    // Keeps the exec posture ~/.bun had before the split — bunx resolves
    // packages out of this cache.
    HomeToolDir {
        path: ".bun/install",
        process_exec: true,
        map_exec: true,
        write: true,
    },
    HomeToolDir {
        path: "go/bin",
        process_exec: true,
        map_exec: true,
        write: false,
    },
    // ── Dependency stores: write + map-exec, no direct exec ────────────────
    // Downloaded packages (JARs, native libs, compiled modules) that build tools
    // write during dependency resolution. Write is required; map-exec is needed
    // for JNI/cgo native libraries. No process-exec (deps aren't standalone bins).
    // Sensitive files within these dirs are blocked via DENIED_HOME_SUBPATHS.
    // ~/.gradle and ~/.m2 also hold files the *host* build obeys or runs on
    // every later invocation (init.d, init.gradle*, gradle.properties, jdks;
    // settings.xml, toolchains.xml, extensions.xml). So the roots are
    // read-only and only the download/state subdirs a sandboxed build writes
    // are writable (see HOST_EXEC_TOOL_PATHS). Children must follow their
    // root: SBPL is last-match-wins and Landlock unions ancestors.
    HomeToolDir {
        path: ".gradle",
        process_exec: false,
        map_exec: true,
        write: false,
    },
    HomeToolDir {
        path: ".gradle/caches",
        process_exec: false,
        map_exec: true,
        write: true,
    },
    HomeToolDir {
        path: ".gradle/wrapper",
        process_exec: false,
        map_exec: true,
        write: true,
    },
    HomeToolDir {
        path: ".gradle/native",
        process_exec: false,
        map_exec: true,
        write: true,
    },
    HomeToolDir {
        path: ".gradle/.tmp",
        process_exec: false,
        map_exec: true,
        write: true,
    },
    // Measured with Gradle 8.14.8, `gradle build test` with forked javac and
    // test workers in a fresh GRADLE_USER_HOME: these two, the four above, and
    // `daemon/`, which `gradle_daemon_dirs` keeps for the host.
    HomeToolDir {
        path: ".gradle/notifications",
        process_exec: false,
        map_exec: false,
        write: true,
    },
    HomeToolDir {
        path: ".gradle/workers",
        process_exec: false,
        map_exec: true,
        write: true,
    },
    HomeToolDir {
        path: ".m2",
        process_exec: false,
        map_exec: true,
        write: false,
    },
    HomeToolDir {
        path: ".m2/repository",
        process_exec: false,
        map_exec: true,
        write: true,
    },
    HomeToolDir {
        path: ".m2/wrapper",
        process_exec: false,
        map_exec: true,
        write: true,
    },
    HomeToolDir {
        path: ".konan",
        process_exec: false,
        map_exec: true,
        write: true,
    },
    // NuGet package cache: contains .nupkg archives + extracted native libs.
    // map_exec needed for packages that ship native shared libraries (.so/.dylib).
    HomeToolDir {
        path: ".nuget",
        process_exec: false,
        map_exec: true,
        write: true,
    },
    // dotnet CLI home: stores first-run state, telemetry opt-out flags, tool manifests.
    // write needed for CLI state files dotnet writes on every invocation.
    // process_exec intentionally false: dotnet SDK executables live in system paths
    // (Homebrew: /usr/local/share/dotnet, Linux packages: /usr/share/dotnet) — not here.
    // Granting write + process_exec would let a rogue agent trojan dotnet tools that
    // persist after the sandbox (same pattern as .cargo/bin which is also write: false).
    // map_exec true for JIT-compiled native images the runtime memory-maps.
    // Users who install the SDK via dotnet-install.sh into ~/.dotnet may need to add
    // allow.read = ["~/.dotnet"] and set DOTNET_ROOT explicitly.
    HomeToolDir {
        path: ".dotnet",
        process_exec: false,
        map_exec: true,
        write: true,
    },
    HomeToolDir {
        path: "go/pkg",
        process_exec: false,
        map_exec: true,
        // Go module cache — `go test`, `go get`, etc. need to download/extract
        // modules and update the sum DB cache here.
        write: true,
    },
    // Yarn Berry global folder (cache + metadata) is ~/.yarn/berry. The rest
    // of ~/.yarn is read-only: Yarn classic's `yarn global add` links
    // binaries into ~/.yarn/bin, which is on the host PATH.
    HomeToolDir {
        path: ".yarn",
        process_exec: false,
        map_exec: false,
        write: false,
    },
    HomeToolDir {
        path: ".yarn/berry",
        process_exec: false,
        map_exec: false,
        write: true,
    },
    // npm global cache: packages only, no executables. The root is read-only
    // and only the subdirs npm writes are writable: `_npx` holds packages the
    // host's next `npx` runs, but npx needs it writable even for a cached
    // package (see HOST_EXEC_TOOL_PATHS). npm ignores a failed write of
    // `_update-notifier-last-checked` in the root.
    HomeToolDir {
        path: ".npm",
        process_exec: false,
        map_exec: false,
        write: false,
    },
    HomeToolDir {
        path: ".npm/_cacache",
        process_exec: false,
        map_exec: false,
        write: true,
    },
    HomeToolDir {
        path: ".npm/_logs",
        process_exec: false,
        map_exec: false,
        write: true,
    },
    HomeToolDir {
        path: ".npm/_npx",
        process_exec: false,
        map_exec: false,
        write: true,
    },
    // Build caches: broad access with deny rules for non-dev caches.
    // Non-dev cache dirs (browsers, system apps) are denied in the generated
    // profile using DENIED_CACHE_PREFIXES regex patterns. NO exec (RAT staging risk).
    HomeToolDir {
        path: "Library/Caches",
        process_exec: false,
        map_exec: false,
        write: true,
    },
    // XDG cache (Linux equivalent of Library/Caches)
    HomeToolDir {
        path: ".cache",
        process_exec: false,
        map_exec: false,
        write: true,
    },
    // pnpm global dir ($PNPM_HOME): read-only and non-executable as a tree.
    // The resolved pnpm executable gets an exact file grant, or a read-only
    // shadow when it is hardlinked into store or a launcher target. The store
    // one level down stays writable for ordinary `pnpm install`.
    // macOS-native path not following conventions set out by AppDirs.
    HomeToolDir {
        path: "Library/pnpm",
        process_exec: false,
        map_exec: false,
        write: false,
    },
    // Must follow `Library/pnpm` (last-match-wins / ancestor union).
    HomeToolDir {
        path: "Library/pnpm/store",
        process_exec: false,
        map_exec: true,
        write: true,
    },
    // pnpm v10+ downloads and runs packageManager-pinned versions here. This
    // deliberate write+exec cache is distinct from the content-addressable
    // store, whose hardlinked pnpm executable is copied to a read-only shadow.
    HomeToolDir {
        path: "Library/pnpm/package-manager-store",
        process_exec: true,
        map_exec: true,
        write: true,
    },
    // XDG spelling of the same store. The parent (~/.local/share/pnpm) is
    // readable but non-executable; exact executable grants and the
    // package-manager-store carve-out are emitted separately.
    HomeToolDir {
        path: ".local/share/pnpm/store",
        process_exec: false,
        map_exec: true,
        write: true,
    },
    HomeToolDir {
        path: ".local/share/pnpm/package-manager-store",
        process_exec: true,
        map_exec: true,
        write: true,
    },
    // Note: ~/.config/pnpm is handled by the pnpm AppDir entry. macOS's
    // ~/Library/Preferences/pnpm gets only config.yaml, read-only, via
    // HOME_CONFIG_FILES.
    // Kotlin compiler daemon: client marker files and run files.
    // The Kotlin Maven/Gradle plugin uses this for daemon lifecycle management.
    // XDG path (Linux, some macOS setups)
    HomeToolDir {
        path: ".local/share/kotlin",
        process_exec: false,
        map_exec: false,
        write: true,
    },
    // macOS-native path
    HomeToolDir {
        path: "Library/Application Support/kotlin",
        process_exec: false,
        map_exec: false,
        write: true,
    },
    // rtk (token-optimized CLI proxy): tracking database on macOS-native path.
    // XDG path (~/.local/share/rtk) is covered by the AppDir entry above.
    HomeToolDir {
        path: "Library/Application Support/rtk",
        process_exec: false,
        map_exec: false,
        write: true,
    },
];

/// Create the read-only [`HOME_TOOL_DIRS`] roots that have writable children
/// (`~/.gradle`, `~/.m2`, `~/.npm`, ...) and those children.
///
/// Runs in the parent before launch. A sandboxed build cannot create them
/// itself any more, and the backends skip grants for missing paths. A symlink
/// at any component stops creation.
///
/// With `sandbox.readonly_host_tool_paths` on, the [`HOST_TOOL_RO_OVERLAYS`]
/// are created the same way, because Bubblewrap can only bind a path that
/// exists. Their roots are created too, although writable: a missing root
/// gets no pin, so a staged directory renamed into its place would bring the
/// read-only children with it.
pub fn ensure_split_tool_dirs(home: &Path, readonly_host_tool_paths: bool) {
    split_tool_dirs(home, readonly_host_tool_paths, None);
}

/// `daemon/` in the Gradle user home: `~/.gradle`, and `$GRADLE_USER_HOME`
/// when it is somewhere else.
///
/// It is state of the Gradle daemons started outside the sandbox, so the
/// sandbox gets neither read nor write there, whatever the user grants around
/// it. Gradle in the sandbox keeps its own registry (`sandbox_env`).
#[must_use]
pub fn gradle_daemon_dirs(home: &Path) -> Vec<PathBuf> {
    gradle_daemon_dirs_in(home, &crate::gradle_init::gradle_user_home(home))
}

fn gradle_daemon_dirs_in(home: &Path, user_home: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![home.join(".gradle/daemon")];
    if let Ok(user_home) = std::path::absolute(user_home) {
        // Resolved: directory setup refuses a symlink on the way.
        let dir = crate::config::canonicalize_deepest(&user_home).join("daemon");
        if dir != crate::config::canonicalize_deepest(&home.join(".gradle")).join("daemon") {
            dirs.push(dir);
        }
    }
    dirs
}

/// The launch warning for a `GRADLE_USER_HOME` in a folder the session can
/// write: the project, a named root or an `allow.write` grant (`writable`), or
/// a home folder that is writable by default (`tool_dirs`). Silent for
/// `~/.gradle`, set or not, and for a folder in `deny`.
#[must_use]
pub fn gradle_home_writable_warning<'a>(
    home: &Path,
    writable: impl IntoIterator<Item = &'a PathBuf>,
    tool_dirs: &[ResolvedToolDir],
    deny: &[PathBuf],
) -> Option<String> {
    let tool_dirs: Vec<PathBuf> = active_tool_dirs(home, Some(tool_dirs))
        .into_iter()
        .filter(|d| d.dir.write)
        .flat_map(|d| std::iter::once(d.path).chain(d.target))
        .collect();
    let user_home = crate::gradle_init::gradle_user_home(home);
    let mut roots: Vec<&PathBuf> = writable.into_iter().collect();
    roots.extend(&tool_dirs);
    gradle_home_writable_warning_in(home, &user_home, roots, deny)
}

fn gradle_home_writable_warning_in<'a>(
    home: &Path,
    user_home: &Path,
    writable: impl IntoIterator<Item = &'a PathBuf>,
    deny: &[PathBuf],
) -> Option<String> {
    let canon = crate::config::canonicalize_deepest;
    let location = |p: &Path| Some(canon(p.parent()?).join(p.file_name()?));
    let user_home = std::path::absolute(user_home).ok()?;
    if location(&user_home) == location(&home.join(".gradle")) {
        return None;
    }
    // The target, and every link on the way: a link in a writable folder counts
    // even when it points out of it.
    let mut places = vec![canon(&user_home)];
    let mut at = user_home;
    for _ in 0..crate::config::MAXSYMLINKS {
        // `components` drops a trailing slash, which would hide a link.
        at = at.components().collect();
        let Some(link) = at.ancestors().filter(|p| p.is_symlink()).last() else {
            break;
        };
        places.extend(location(link));
        let target = link.parent()?.join(std::fs::read_link(link).ok()?);
        at = target.join(at.strip_prefix(link).ok()?);
    }
    let roots: Vec<PathBuf> = writable.into_iter().map(|r| canon(r)).collect();
    let deny: Vec<PathBuf> = deny.iter().map(|d| canon(d)).collect();
    let under = |p: &Path, dirs: &[PathBuf]| dirs.iter().any(|d| p.starts_with(d));
    let place = places
        .iter()
        .find(|p| under(p, &roots) && !under(p, &deny))?;
    let shown: String = place
        .to_string_lossy()
        .chars()
        .map(|c| {
            if crate::config::is_display_unsafe(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect();
    Some(format!(
        "GRADLE_USER_HOME uses {shown}, which the agent can write to, and Gradle outside \
         cplt reads the same folder. Unset it to use ~/.gradle, where the agent can write \
         only cache and download folders."
    ))
}

/// The dirs [`ensure_split_tool_dirs`] would create, without creating any.
/// `cplt check` reports them: it must not write the host, and a launch
/// grants them only once they exist (#1227).
pub fn missing_split_tool_dirs(home: &Path, readonly_host_tool_paths: bool) -> Vec<PathBuf> {
    let mut missing = Vec::new();
    split_tool_dirs(home, readonly_host_tool_paths, Some(&mut missing));
    missing
}

fn split_tool_dirs(
    home: &Path,
    readonly_host_tool_paths: bool,
    mut missing: Option<&mut Vec<PathBuf>>,
) {
    let mut warned = std::collections::HashSet::new();
    let mut visit = |path: &Path, create_levels| {
        let dry_run = missing.is_some();
        let mut at = PathBuf::from("/");
        if let Err(e) = walk_split_tool_dir(path, create_levels, missing.as_deref_mut(), &mut at)
            && !dry_run
            && warned.insert(at.clone())
        {
            crate::ui::warn(&format!(
                "Skipping tool directory setup at {}: {e}",
                at.to_string_lossy().escape_debug()
            ));
        }
    };
    for child in HOME_TOOL_DIRS.iter().filter(|d| d.write) {
        let Some((parent, _)) = child.path.rsplit_once('/') else {
            continue;
        };
        let Some(root) = HOME_TOOL_DIRS.iter().find(|d| d.path == parent) else {
            continue;
        };
        // A read-only root is created too: the sandbox can no longer create
        // it, and a first `npm install` on a fresh machine would fail.
        visit(&home.join(child.path), if root.write { 1 } else { 2 });
    }
    // Bubblewrap can only mask a directory that exists at launch.
    for dir in gradle_daemon_dirs(home) {
        let ours = dir.starts_with(home.join(".gradle"));
        if ours || dir.parent().is_some_and(Path::is_dir) {
            visit(&dir, if ours { 2 } else { 1 });
        }
    }
    // Bubblewrap skips a missing path, so every keyed overlay must exist.
    if readonly_host_tool_paths {
        for path in host_tool_ro_overlay_paths(home) {
            // For an external XDG path, only create the last level.
            let create_levels = path.strip_prefix(home).map_or(1, |rel| {
                rel.components()
                    .rev()
                    .take_while(|c| matches!(c, Component::Normal(_)))
                    .count()
            });
            visit(&path, create_levels);
        }
    }
}

/// Walk from `/` without following symlinks. Create relative to the open parent
/// so replacing a checked path with a symlink cannot redirect the write.
fn walk_split_tool_dir(
    path: &Path,
    create_levels: usize,
    missing: Option<&mut Vec<PathBuf>>,
    at: &mut PathBuf,
) -> std::io::Result<()> {
    use std::io::ErrorKind;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    let mut parts = path.components();
    if parts.next() != Some(Component::RootDir) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let create_from = parts.clone().count().saturating_sub(create_levels);
    let mut dir = open_split_tool_dir(libc::AT_FDCWD, c"/")?;
    let mut parts = parts.enumerate();
    while let Some((i, part)) = parts.next() {
        at.push(part);
        let name = std::ffi::CString::new(part.as_os_str().as_bytes())?;
        dir = match open_split_tool_dir(dir.as_raw_fd(), &name) {
            Ok(next) => next,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if i < create_from {
                    return Ok(());
                }
                if let Some(missing) = missing {
                    for path in std::iter::once(at.clone()).chain(parts.map(|(_, part)| {
                        at.push(part);
                        at.clone()
                    })) {
                        if !missing.contains(&path) {
                            missing.push(path);
                        }
                    }
                    return Ok(());
                }
                // SAFETY: `dir` is live and `name` is a single C string component.
                if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o777) } != 0 {
                    let e = std::io::Error::last_os_error();
                    if e.kind() != ErrorKind::AlreadyExists {
                        return Err(e);
                    }
                }
                // Another launch may have created it; only a plain directory counts.
                open_split_tool_dir(dir.as_raw_fd(), &name)?
            }
            Err(e) => return Err(e),
        };
    }
    Ok(())
}

fn open_split_tool_dir(
    dirfd: libc::c_int,
    name: &std::ffi::CStr,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;

    // Traversing a directory needs search permission, not read permission.
    #[cfg(target_os = "linux")]
    let search = libc::O_PATH;
    #[cfg(target_os = "macos")]
    let search = libc::O_SEARCH;
    // SAFETY: `name` is NUL-terminated and the caller holds `dirfd` (or uses AT_FDCWD).
    let fd = unsafe {
        libc::openat(
            dirfd,
            name.as_ptr(),
            search | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `openat` returned a fresh descriptor owned by this function.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// Read-only twins of the writable [`HOME_TOOL_DIRS`] entries that
/// `sandbox.readonly_host_tool_paths` (default off, #264) takes write from.
/// Each holds a tool or distribution a sandboxed command downloads and the
/// host runs later: `./gradlew` and `./mvnw` distributions and Kotlin/Native
/// toolchains. With the key on, a sandboxed first download
/// fails; running the command once outside cplt fills the cache.
pub const READONLY_HOST_TOOL_TWINS: &[HomeToolDir] = &[
    HomeToolDir {
        path: ".gradle/wrapper",
        process_exec: false,
        map_exec: true,
        write: false,
    },
    HomeToolDir {
        path: ".m2/wrapper",
        process_exec: false,
        map_exec: true,
        write: false,
    },
    HomeToolDir {
        path: ".konan",
        process_exec: false,
        map_exec: true,
        write: false,
    },
];

/// Subtrees of writable tool dirs that host tools run or obey, made read-only
/// by `sandbox.readonly_host_tool_paths`: pre-commit hook environments (run by
/// the host's `git commit`), .NET global tools (on PATH), the NuGet user
/// config and credential-provider plugins.
///
/// Their parent must stay writable, so this is a deny, not a narrower grant:
/// an SBPL write-deny on macOS and a Bubblewrap read-only bind on Linux.
/// Landlock alone cannot subtract from a granted tree, so without Bubblewrap
/// they stay writable on Linux, like every other `ro_protect` entry.
pub const HOST_TOOL_RO_OVERLAYS: &[&str] = &[
    ".cache/pre-commit",
    ".dotnet/tools",
    ".nuget/NuGet",
    ".nuget/plugins",
];

/// Swap the [`READONLY_HOST_TOOL_TWINS`] in for their writable entries.
pub fn apply_readonly_host_tool_paths(dirs: &mut [ResolvedToolDir]) {
    for d in dirs {
        if let Some(twin) = READONLY_HOST_TOOL_TWINS
            .iter()
            .find(|t| t.path == d.dir.path)
        {
            d.dir = twin;
        }
    }
}

/// The existing `<dists>/<name>/<hash>/*.lck` files of a read-only wrapper
/// tree. `./gradlew` opens its distribution's lock file for writing on every
/// run, even when the distribution is unpacked, so with
/// `sandbox.readonly_host_tool_paths` on each one gets a per-file write grant.
/// A lock file holds nothing that runs. The tree was writable in earlier
/// sessions, so only plain files count: `symlink_metadata`, never `is_file`.
#[must_use]
pub fn wrapper_lock_files(dists: &Path) -> Vec<PathBuf> {
    let dirs = |p: &Path| -> Vec<PathBuf> {
        std::fs::read_dir(p)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.symlink_metadata().is_ok_and(|m| m.is_dir()))
            .collect()
    };
    let mut out = Vec::new();
    for hash_dir in dirs(dists).iter().flat_map(|d| dirs(d)) {
        for entry in std::fs::read_dir(&hash_dir).into_iter().flatten().flatten() {
            let path = entry.path();
            // A second hard link would let the grant reach another name's inode.
            if path.extension().is_some_and(|e| e == "lck")
                && path
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file() && std::os::unix::fs::MetadataExt::nlink(&m) == 1)
            {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// Whether `path` has the shape of a [`wrapper_lock_files`] entry of a
/// read-only wrapper twin in `dirs`: `<twin>/dists/<name>/<hash>/*.lck`. By
/// path alone, so a lock swapped for a directory after the probe is still
/// granted as a file, never as a tree.
#[must_use]
pub fn is_readonly_wrapper_lock_path(dirs: &[ResolvedToolDir], path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "lck")
        && dirs
            .iter()
            .filter(|d| !d.dir.write && matches!(d.dir.path, ".gradle/wrapper" | ".m2/wrapper"))
            .any(|d| {
                path.strip_prefix(d.path.join("dists"))
                    .is_ok_and(|r| r.components().count() == 3)
            })
}

/// [`wrapper_lock_files`] of every read-only wrapper twin in `dirs`. Callers
/// apply it only with `sandbox.readonly_host_tool_paths` on.
#[must_use]
pub fn readonly_wrapper_lock_files(dirs: &[ResolvedToolDir]) -> Vec<PathBuf> {
    dirs.iter()
        .filter(|d| !d.dir.write && matches!(d.dir.path, ".gradle/wrapper" | ".m2/wrapper"))
        .flat_map(|d| wrapper_lock_files(&d.path.join("dists")))
        .collect()
}

/// The [`HOST_TOOL_RO_OVERLAYS`] and the `Keyed` [`HOST_EXEC_APP_DIRS`] under `home`,
/// or none with the key off. An overlay reached through a symlink below
/// `home` is followed by its resolved target as well: a deny on the link's
/// own spelling does not cover writes through the target's (#1161). The
/// launch warns about each one ([`host_tool_ro_overlay_links`]).
#[must_use]
pub fn host_tool_ro_overlays(home: &Path, readonly_host_tool_paths: bool) -> Vec<PathBuf> {
    if !readonly_host_tool_paths {
        return Vec::new();
    }
    let mut out = host_tool_ro_overlay_paths(home);
    for (_, target) in host_tool_ro_overlay_links(home) {
        if !out.contains(&target) {
            out.push(target);
        }
    }
    out
}

/// The launch warning for keyed overlays that stay writable because
/// Bubblewrap is not wrapping the session, or `None` when there are none.
///
/// Stated gap (Linux): Landlock rules only add access, so a deny inside a
/// tree that is granted write cannot be expressed; only Bubblewrap's
/// read-only bind takes the write back. Warn rather than drop it silently.
#[must_use]
pub fn host_tool_ro_overlays_unenforced_warning(overlays: &[PathBuf]) -> Option<String> {
    if overlays.is_empty() {
        return None;
    }
    let names: Vec<String> = overlays
        .iter()
        .map(|p| p.to_string_lossy().escape_debug().to_string())
        .collect();
    Some(format!(
        "sandbox.readonly_host_tool_paths is on, but Bubblewrap is not in use, so these paths \
         stay writable this session (Landlock cannot make part of a writable tree read-only): \
         {}. Install bubblewrap or run `cplt doctor` to see why it is not used.",
        names.join(", ")
    ))
}

/// Each keyed overlay whose path goes through a symlink below `home`, or
/// whose own entry is a symlink under an external `XDG_*` dir, with its
/// resolved target.
#[must_use]
pub fn host_tool_ro_overlay_links(home: &Path) -> Vec<(PathBuf, PathBuf)> {
    let canon_home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    host_tool_ro_overlay_paths(home)
        .into_iter()
        .filter_map(|p| {
            // An app-dir overlay under an external `XDG_*` dir is checked too.
            let expected = match p.strip_prefix(home) {
                Ok(rel) => canon_home.join(rel),
                Err(_) => config::canonicalize_deepest(p.parent()?).join(p.file_name()?),
            };
            let target = config::canonicalize_deepest(&p);
            (target != expected).then_some((p, target))
        })
        .collect()
}

fn host_tool_ro_overlay_paths(home: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = HOST_TOOL_RO_OVERLAYS.iter().map(|p| home.join(p)).collect();
    // The `Keyed` rows of HOST_EXEC_APP_DIRS: mise data, kubebuilder-envtest
    // cache and data, uv cache.
    for r in HOST_EXEC_APP_DIRS
        .iter()
        .filter(|r| matches!(r.handling, HostExec::Keyed(_)))
    {
        for p in r
            .kinds
            .iter()
            .filter_map(|k| k.resolve("", "", r.application, home))
        {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// A wrapper distribution the project pins but the Gradle or Maven user home
/// lacks, as the line to print at launch: with `sandbox.readonly_host_tool_paths`
/// on, a sandboxed `./gradlew` or `./mvnw` cannot download it.
///
/// The properties file is in the project, which the agent can write, so it is
/// read with [`crate::untrusted::read_untrusted`].
#[must_use]
pub fn missing_wrapper_dist_hint(project: &Path, gradle_home: &Path, m2: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for (props, dists, cmd, tool) in [
        (
            "gradle/wrapper/gradle-wrapper.properties",
            gradle_home.join("wrapper/dists"),
            "./gradlew",
            "Gradle",
        ),
        (
            ".mvn/wrapper/maven-wrapper.properties",
            m2.join("wrapper/dists"),
            "./mvnw",
            "Maven",
        ),
    ] {
        let Ok(Some(text)) = crate::untrusted::read_untrusted(&project.join(props), 64 * 1024)
        else {
            continue;
        };
        let Some(url) = text.lines().find_map(|l| {
            l.trim()
                .strip_prefix("distributionUrl")
                .and_then(|r| r.trim_start().strip_prefix('='))
        }) else {
            continue;
        };
        // `.../gradle-8.14-bin.zip` unpacks to `dists/gradle-8.14-bin/<hash>`.
        let file = url.trim().rsplit(['/', '\\']).next().unwrap_or("");
        let Some(name) = file.strip_suffix(".zip") else {
            continue;
        };
        if name.is_empty() || name.contains("..") || dists.join(name).is_dir() {
            continue;
        }
        let version = name
            .trim_start_matches("gradle-")
            .trim_start_matches("apache-maven-")
            .trim_end_matches("-bin")
            .trim_end_matches("-all");
        out.push(format!(
            "run {cmd} --version once outside cplt to download {tool} {version}"
        ));
    }
    out
}

/// The launch hint for a Gradle project whose loopback is closed (#1098).
///
/// The Gradle client, daemon and test workers talk over 127.0.0.1 on ports the
/// OS picks at run time, so `allow.localhost` cannot list them, and neither
/// Seatbelt nor Landlock can scope a connect to "ports this sandbox listens
/// on". No narrower default is enforceable, so cplt grants nothing and says
/// which line to add instead. `decided` is true when the key is open or was set
/// at any layer (CLI, local, global, approved repo proposal): an explicit
/// `false` is the user's answer, so the hint stays quiet. Only names are
/// checked: nothing in the agent-writable project is read.
#[must_use]
pub fn gradle_loopback_hint(project: &Path, decided: bool, proxy_forced: bool) -> Option<String> {
    let gradle = [
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "gradlew",
    ]
    .iter()
    .any(|f| project.join(f).symlink_metadata().is_ok());
    if !gradle || (decided && !proxy_forced) {
        return None;
    }
    Some(if proxy_forced {
        "Gradle project: the Gradle daemon and test workers need loopback ports, \
         which proxy.forced keeps closed, so gradle builds will fail in this session"
            .to_string()
    } else {
        "Gradle project: the Gradle daemon and test workers need loopback ports cplt \
         blocks by default. For the team, add `allow_localhost_any = true` under \
         [propose] in .cplt.toml; for yourself in this repo, run \
         `cplt config set --local sandbox.allow_localhost_any true` (or `false` to \
         keep it closed and silence this); for one run, pass --allow-localhost-any"
            .to_string()
    })
}

/// How cplt handles a path under a tool dir that a host tool obeys or runs
/// later, outside the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostExec {
    /// Not under any writable [`HOME_TOOL_DIRS`] entry, so read-only on every
    /// backend (SBPL, Landlock, bubblewrap) by construction.
    ReadOnly,
    /// Writable because a sandboxed build needs it. The payload says why, so
    /// the gap is reviewable here rather than an absence.
    Gap(&'static str),
    /// Writable by default; read-only with `sandbox.readonly_host_tool_paths`
    /// (default off, #264) because it breaks a sandboxed first download. The
    /// payload says what breaks.
    Keyed(&'static str),
}

/// A home-relative path a host tool executes or obeys on a later, unsandboxed
/// run. See [`HOST_EXEC_TOOL_PATHS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostExecPath {
    pub path: &'static str,
    /// What the host does with it.
    pub host_use: &'static str,
    pub handling: HostExec,
}

/// An [`APP_DIRS`] entry's kinds and what the host does with them: the
/// AppDir half of [`HOST_EXEC_TOOL_PATHS`]. Every writable kind needs a
/// non-`ReadOnly` row and no `ReadOnly` kind may be writable (unit test).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostExecAppDir {
    pub application: &'static str,
    pub kinds: &'static [AppDirKind],
    pub host_use: &'static str,
    pub handling: HostExec,
}

pub const HOST_EXEC_APP_DIRS: &[HostExecAppDir] = &[
    HostExecAppDir {
        application: "mise",
        kinds: &[AppDirKind::Data, AppDirKind::DataLocal],
        host_use: "host shims and `mise exec` run the installed tool versions",
        handling: HostExec::Keyed("`mise install` and `mise upgrade` in the sandbox fail"),
    },
    HostExecAppDir {
        application: "mise",
        kinds: &[AppDirKind::Cache, AppDirKind::Runtime, AppDirKind::State],
        host_use: "download cache and state, not executed directly",
        handling: HostExec::Gap("mise caches and tracks state here"),
    },
    HostExecAppDir {
        application: "pnpm",
        kinds: &[AppDirKind::Data, AppDirKind::DataLocal],
        host_use: "$PNPM_HOME: global shims on the host PATH",
        handling: HostExec::ReadOnly,
    },
    HostExecAppDir {
        application: "pnpm",
        kinds: &[
            AppDirKind::Cache,
            AppDirKind::Config,
            AppDirKind::ConfigLocal,
            AppDirKind::Preference,
            AppDirKind::Runtime,
            AppDirKind::State,
        ],
        host_use: "config obeyed by host pnpm",
        handling: HostExec::Gap("read-only with sandbox.protect_pnpm_config"),
    },
    HostExecAppDir {
        application: "kubebuilder-envtest",
        kinds: &[AppDirKind::Cache, AppDirKind::Data, AppDirKind::DataLocal],
        host_use: "host tests run the control-plane binaries setup-envtest stores",
        handling: HostExec::Keyed("setup-envtest in the sandbox cannot download binaries"),
    },
    HostExecAppDir {
        application: "uv",
        kinds: &[AppDirKind::Cache],
        host_use: "host `uv run`/`uvx` reuse cached environments and wheels",
        handling: HostExec::Keyed("every uv command that fills its cache fails in the sandbox"),
    },
    HostExecAppDir {
        application: "uv",
        kinds: &[AppDirKind::Data, AppDirKind::DataLocal],
        host_use: "`uv tool` venvs and uv-managed Pythons the host runs",
        handling: HostExec::ReadOnly,
    },
    HostExecAppDir {
        application: "rtk",
        kinds: &[AppDirKind::Data, AppDirKind::DataLocal],
        host_use: "tracking database read by host rtk, not executed",
        handling: HostExec::Gap("rtk records history here"),
    },
    HostExecAppDir {
        application: "fnm",
        kinds: &[AppDirKind::Data, AppDirKind::DataLocal],
        host_use: "Node versions on the host PATH",
        handling: HostExec::ReadOnly,
    },
];

/// Paths inside writable [`HOME_TOOL_DIRS`] trees that host tools execute or
/// obey later. Agent-config dirs have the same class in
/// `Agent::host_persistence_denies`; this is the tool-dir half.
///
/// Running a build in the sandbox keeps *that* build sandboxed, but a file the
/// agent leaves in a tool dir outlives the session, and the next build is a
/// host build. Landlock cannot deny inside a granted tree, so the fix is to
/// narrow the grant: every [`HostExec::ReadOnly`] row must sit outside every
/// writable entry (enforced by a unit test), and every writable entry must be
/// covered by at least one row, even if only to record a gap.
pub const HOST_EXEC_TOOL_PATHS: &[HostExecPath] = &[
    // ── Gradle ── docs.gradle.org: init scripts, build environment, toolchains
    HostExecPath {
        path: ".gradle/init.d",
        host_use: "every *.gradle(.kts) runs on every host build",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".gradle/init.gradle",
        host_use: "runs on every host build",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".gradle/init.gradle.kts",
        host_use: "runs on every host build",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".gradle/gradle.properties",
        host_use: "org.gradle.java.home, jvmargs and proxy settings obeyed",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".gradle/jdks",
        host_use: "toolchain JDKs Gradle selects and runs",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".gradle/caches",
        host_use: "plugin and dependency jars loaded by host builds, unverified unless dependency verification is on",
        handling: HostExec::Gap("the dependency cache every build writes"),
    },
    HostExecPath {
        path: ".gradle/wrapper",
        host_use: "host ./gradlew runs the unpacked distribution",
        handling: HostExec::Keyed("a sandboxed ./gradlew cannot download a missing distribution"),
    },
    HostExecPath {
        path: ".gradle/native",
        host_use: "native-platform JNI libraries a host Gradle loads into its JVM",
        handling: HostExec::Gap("Gradle extracts them on first run"),
    },
    HostExecPath {
        path: ".gradle/.tmp",
        host_use: "scratch only",
        handling: HostExec::Gap("Gradle's temp dir"),
    },
    HostExecPath {
        path: ".gradle/notifications",
        host_use: "per-version welcome-message marker",
        handling: HostExec::Gap("every Gradle version writes its marker on first run"),
    },
    HostExecPath {
        path: ".gradle/workers",
        host_use: "worker process scratch for forked compile and test",
        handling: HostExec::Gap("forked workers write here on every build"),
    },
    // ── Maven ── maven.apache.org: settings, toolchains, core extensions, wrapper
    HostExecPath {
        path: ".m2/settings.xml",
        host_use: "mirrors, proxies, profiles obeyed",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".m2/settings-security.xml",
        host_use: "master password",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".m2/toolchains.xml",
        host_use: "JDK paths maven-toolchains runs",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".m2/extensions.xml",
        host_use: "user-level core extensions loaded (Maven 4)",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".m2/repository",
        host_use: "plugin and dependency jars loaded by host builds",
        handling: HostExec::Gap("the local repository every build writes"),
    },
    HostExecPath {
        path: ".m2/wrapper",
        host_use: "host ./mvnw runs the unpacked distribution",
        handling: HostExec::Keyed("a sandboxed ./mvnw cannot download a missing distribution"),
    },
    // ── Cargo ── doc.rust-lang.org/cargo: config, registry
    HostExecPath {
        path: ".cargo/config.toml",
        host_use: "build.rustc-wrapper, target runners obeyed",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".cargo/bin",
        host_use: "on PATH",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".cargo/registry",
        host_use: "extracted sources (build.rs) compiled and run by host builds without re-verification",
        handling: HostExec::Gap("cargo build downloads and extracts crates here"),
    },
    HostExecPath {
        path: ".cargo/git",
        host_use: "git dependency checkouts built by host builds",
        handling: HostExec::Gap("cargo build clones git deps here"),
    },
    // ── Go ── go.dev/ref/mod: module cache
    HostExecPath {
        path: "go/pkg",
        host_use: "module sources built by host builds; checked against go.sum at download, not on use",
        handling: HostExec::Gap("go build downloads modules here"),
    },
    // ── Bun ──
    HostExecPath {
        path: ".bun/bin",
        host_use: "on PATH",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".bun/install",
        host_use: "host bunx runs cached packages",
        handling: HostExec::Gap("bun install and bunx write the global cache"),
    },
    // ── npm / Yarn / pnpm ──
    HostExecPath {
        path: ".npm/_npx",
        host_use: "host npx reuses the packages installed here",
        handling: HostExec::Gap(
            "npx writes here even for a cached package: read-only, a cached `npx cowsay` spun until node ran out of heap (npm 11, node 24), and MCP servers start through npx",
        ),
    },
    HostExecPath {
        path: ".npm/_cacache",
        host_use: "tarball cache; integrity-checked on read only when a lockfile pins the hash",
        handling: HostExec::Gap("npm install writes the cache"),
    },
    HostExecPath {
        path: ".npm/_logs",
        host_use: "debug logs only",
        handling: HostExec::Gap("every npm command writes a log"),
    },
    HostExecPath {
        path: ".yarn/bin",
        host_use: "Yarn classic global binaries, on PATH",
        handling: HostExec::ReadOnly,
    },
    HostExecPath {
        path: ".yarn/berry",
        host_use: "content-addressed cache, checksum-verified against yarn.lock",
        handling: HostExec::Gap("yarn install writes the global cache"),
    },
    HostExecPath {
        path: "Library/pnpm/store",
        host_use: "content-addressed store, hardlinked into node_modules",
        handling: HostExec::Gap("pnpm install writes the store"),
    },
    HostExecPath {
        path: "Library/pnpm/package-manager-store",
        host_use: "host pnpm runs packageManager-pinned versions",
        handling: HostExec::Gap("pnpm self-management downloads here"),
    },
    HostExecPath {
        path: ".local/share/pnpm/store",
        host_use: "as Library/pnpm/store",
        handling: HostExec::Gap("pnpm install writes the store"),
    },
    HostExecPath {
        path: ".local/share/pnpm/package-manager-store",
        host_use: "as Library/pnpm/package-manager-store",
        handling: HostExec::Gap("pnpm self-management downloads here"),
    },
    // ── Kotlin/Native ──
    HostExecPath {
        path: ".konan",
        host_use: "prebuilt compilers and dependencies host Kotlin/Native builds run",
        handling: HostExec::Keyed(
            "a sandboxed first Kotlin/Native build cannot download its toolchain; not measured with a real Kotlin/Native build",
        ),
    },
    // ── .NET ── learn.microsoft.com: NuGet config, credential providers, global tools
    HostExecPath {
        path: ".nuget",
        host_use: "packages/: restored packages, hash-checked on extract",
        handling: HostExec::Gap("restore writes packages/; NuGet/ and plugins/ are keyed below"),
    },
    HostExecPath {
        path: ".nuget/NuGet",
        host_use: "NuGet.Config package sources obeyed by host restores",
        handling: HostExec::Keyed(
            "a sandboxed first restore cannot create the default NuGet.Config; not measured with a real dotnet",
        ),
    },
    HostExecPath {
        path: ".nuget/plugins",
        host_use: "credential providers run by host restores",
        handling: HostExec::Keyed("a sandboxed credential-provider install fails"),
    },
    HostExecPath {
        path: ".dotnet",
        host_use: "first-run sentinels and telemetry state",
        handling: HostExec::Gap(
            "dotnet writes first-run sentinels in the root on every invocation",
        ),
    },
    HostExecPath {
        path: ".dotnet/tools",
        host_use: "global tools, on PATH",
        handling: HostExec::Keyed("a sandboxed `dotnet tool install -g` fails"),
    },
    // ── Generic caches ──
    HostExecPath {
        path: "Library/Caches",
        host_use: "per-tool caches, some holding executables and native libraries",
        handling: HostExec::Gap("every build tool caches here"),
    },
    HostExecPath {
        path: ".cache",
        host_use: "pip, go-build, node-gyp caches, some holding executables and built objects",
        handling: HostExec::Gap("every build tool caches here"),
    },
    HostExecPath {
        path: ".cache/pre-commit",
        host_use: "hook environments the host's git commit runs",
        handling: HostExec::Keyed(
            "pre-commit takes a lock here on every run, so a sandboxed git commit with pre-commit hooks fails",
        ),
    },
    HostExecPath {
        path: ".local/share/kotlin",
        host_use: "daemon run files",
        handling: HostExec::Gap("the Kotlin daemon client writes them"),
    },
    HostExecPath {
        path: "Library/Application Support/kotlin",
        host_use: "daemon run files",
        handling: HostExec::Gap("the Kotlin daemon client writes them"),
    },
    HostExecPath {
        path: "Library/Application Support/rtk",
        host_use: "tracking database only; nothing executed",
        handling: HostExec::Gap("rtk records usage here"),
    },
];

/// Toolchain homes a relocated `CARGO_HOME` or `GOPATH` may use outside a
/// cache, each paired with the only variable that may claim it for write.
/// Under `~/.cache` their `bin` loses exec, so these are the documented
/// alternative. Only these two names, never `~/.local/share` itself. Another
/// writable var (`PIP_CACHE_DIR=~/.local/share/cargo/bin`) must not get write
/// over the toolchain's binaries.
pub const ENV_TOOL_HOME_ROOTS: &[(&str, &str)] = &[
    ("CARGO_HOME", "~/.local/share/cargo"),
    ("GOPATH", "~/.local/share/go"),
];

/// Read-only SDK roots an env-named toolchain (`JAVA_HOME`, `DOTNET_ROOT`,
/// `RUSTUP_HOME`, `NODE_PATH`) may live under, beyond [`HOME_TOOL_DIRS`] and
/// [`TOOL_READ_DIRS`]. Entries starting with `~/` are home-relative.
pub const ENV_SDK_READ_ROOTS: &[&str] = &[
    "/usr/lib/jvm",
    "/usr/share/dotnet",
    "/usr/lib/dotnet",
    "/usr/local/share/dotnet",
    "/opt/hostedtoolcache",
    // setup-java/setup-dotnet on macOS runners, and the dotnet-install default.
    "~/hostedtoolcache",
    "~/.dotnet",
    "~/.jdks",
    "~/.local/share/mise",
];

/// Whether an env-derived tool dir may be granted: the positive rule (#1067).
///
/// `GOCACHE`, `CARGO_HOME`, `JAVA_HOME` and the rest come from the
/// environment, which a project `.envrc` or mise `[env]` can set, and their
/// grants are automatic. A deny list cannot name every persistence path
/// (`~/Library/LaunchAgents`, `~/.zshrc`, `~/.local/bin`, ...), so a grant is
/// allowed only when `path` (canonical, all hops resolved) is a directory,
/// is not `$HOME`, and lies at or under a safe root, compared by identity
/// (dev, ino) so case variants and links match:
/// - write: a writable [`HOME_TOOL_DIRS`] entry (`~/.cache`,
///   `~/Library/Caches`, `~/.npm`, `~/.gradle`, the pnpm stores, ...) or one of
///   `extra` (the project, the session scratch, the system temp dir), or
///   the [`ENV_TOOL_HOME_ROOTS`] entry paired with `var`;
/// - read: any of those, any [`HOME_TOOL_DIRS`] entry, [`TOOL_READ_DIRS`] or
///   [`ENV_SDK_READ_ROOTS`].
///
/// `~/Library/Caches` itself and any personal-app cache in it
/// ([`DENIED_CACHE_PREFIXES`], minus `com.apple.dt.`) is refused: an automatic
/// grant there would override the deny that protects browser and app state.
#[must_use]
pub fn env_tool_dir_allowed(
    var: &str,
    path: &Path,
    home: &Path,
    write: bool,
    extra: &[&Path],
) -> bool {
    use std::os::unix::fs::MetadataExt;
    let id = |p: &Path| std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    if !path.is_dir() || id(path).is_none() || id(path) == id(home) {
        return false;
    }
    let canon_home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    // Lowercased: APFS is case-insensitive, so `com.Google.Chrome` is the same dir.
    let caches = canon_home.join("Library/Caches");
    let lower = |p: &Path| p.to_string_lossy().to_ascii_lowercase();
    if let Some(rel) = lower(path).strip_prefix(&lower(&caches)) {
        let first = rel.trim_start_matches('/').split('/').next().unwrap_or("");
        if (rel.is_empty() || rel.starts_with('/'))
            && (first.is_empty()
                || (!first.starts_with("com.apple.dt.")
                    && DENIED_CACHE_PREFIXES
                        .iter()
                        .any(|d| first.starts_with(&d.to_ascii_lowercase()))))
        {
            return false;
        }
    }
    let mut roots: Vec<PathBuf> = HOME_TOOL_DIRS
        .iter()
        .filter(|d| d.write || !write)
        .map(|d| home.join(d.path))
        .chain(extra.iter().map(|p| p.to_path_buf()))
        .collect();
    let home_rel = |r: &&str| match r.strip_prefix("~/") {
        Some(rel) => home.join(rel),
        None => PathBuf::from(r),
    };
    roots.extend(
        ENV_TOOL_HOME_ROOTS
            .iter()
            .filter(|(v, _)| !write || *v == var)
            .map(|(_, r)| home_rel(r)),
    );
    if !write {
        roots.extend(TOOL_READ_DIRS.iter().map(PathBuf::from));
        roots.extend(
            ENV_SDK_READ_ROOTS
                .iter()
                .map(|r| match r.strip_prefix("~/") {
                    Some(rel) => home.join(rel),
                    None => PathBuf::from(r),
                }),
        );
    }
    // A home root reached through a symlink is skipped: the agent can plant
    // `~/.local/share/go -> ~/Library/LaunchAgents` and so turn any target
    // into a "safe root".
    let ids: Vec<_> = roots
        .iter()
        .filter(|r| match r.strip_prefix(home) {
            Ok(rel) => std::fs::canonicalize(r).is_ok_and(|c| c == canon_home.join(rel)),
            Err(_) => true,
        })
        .filter_map(|r| id(r))
        .collect();
    path.ancestors()
        .any(|a| id(a).is_some_and(|i| ids.contains(&i)))
}

/// The system temp roots an env-set tool dir may live under (#1067).
///
/// Fixed paths only: `/private/tmp` on macOS, `/tmp` elsewhere. The per-user
/// temp dir is deliberately absent. `confstr(_CS_DARWIN_USER_TEMP_DIR)` falls
/// back to `TMPDIR` verbatim when `DIRHELPER_USER_DIR_SUFFIX` is invalid, and a
/// valid suffix can name a symlink an earlier session planted under `T/`, so
/// both are steered by a project `.envrc`. A root that is `home` or an
/// ancestor of it is dropped.
#[must_use]
pub fn env_tool_temp_roots(home: &Path) -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    let raw = vec![PathBuf::from("/private/tmp")];
    #[cfg(not(target_os = "macos"))]
    let raw = vec![PathBuf::from("/tmp")];
    let home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    raw.into_iter()
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .filter(|r| !home.starts_with(r))
        .collect()
}

/// Return the home tool directory list.
///
/// A single unified list covers both macOS and Linux paths. Entries for
/// paths that don't exist on a given platform are harmlessly skipped because
/// `discover.rs` filters them via `existing_home_tool_dirs` before they reach
/// the profile generator.
pub fn home_tool_dirs() -> &'static [HomeToolDir] {
    HOME_TOOL_DIRS
}

// ── PATH-resolved bin and shim directories ─────────────────────────────────

/// A directory that lands on the user's `PATH` ahead of `/usr/bin`, together
/// with the shape of the write-deny that protects it.
///
/// These are the drop points for a trojan that outlives the sandbox: a file
/// written to one of them is what the user's *next* unsandboxed `git`, `node`
/// or `python` resolves to. `.cargo/bin` has been read-only for exactly this
/// reason since long before the rest of the class was noticed.
///
/// Most of them are handled structurally instead — [`HOME_TOOL_DIRS`] grants
/// write to the sibling cache rather than the parent, which is the only shape
/// Landlock can express. This list is what remains: the same paths re-denied so
/// a user `allow.write` cannot reopen them, plus the two mise directories that
/// sit inside a tree which has to stay writable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathBinDir {
    /// The directory and everything under it.
    Subtree(PathBuf),
    /// Only the entries directly inside it; subdirectories stay writable.
    ///
    /// The `$PNPM_HOME` shape — the global shims sit at the top level, while
    /// `store/` below it must keep taking writes for ordinary `pnpm install`.
    TopLevel(PathBuf),
}

/// Resolve the PATH-resolved bin/shim directories for `home`.
///
/// mise and pnpm are resolved through [`AppDirKind`] rather than spelled
/// home-relative, so `XDG_DATA_HOME` relocations are followed.
pub fn path_bin_dirs(home: &Path) -> Vec<PathBinDir> {
    let mut dirs = vec![
        PathBinDir::Subtree(home.join(".bun/bin")),
        PathBinDir::Subtree(home.join(".deno/bin")),
        PathBinDir::TopLevel(home.join("Library/pnpm")),
    ];
    for data in app_data_dirs("pnpm", home) {
        dirs.push(PathBinDir::TopLevel(data));
    }
    for data in app_data_dirs("mise", home) {
        // Shims are what `mise activate` puts on PATH.
        dirs.push(PathBinDir::Subtree(data.join("shims")));
        // The whole of `installs/`, not each `<tool>/<version>/bin`. mise only
        // creates a `bin/` for tools that ship one — on a machine with 207
        // installed version directories, 55 did. Everything else lands flat at
        // `installs/<tool>/<version>/<name>` (`installs/actionlint/1.7.12/actionlint`),
        // and in non-shim mode mise puts *that* directory on PATH, so a
        // `bin`-anchored rule leaves the majority of tools writable. Denying
        // the tree costs only `mise install` and `mise upgrade` from inside the
        // sandbox, which is already the accepted cost for the shimmed ones.
        dirs.push(PathBinDir::Subtree(data.join("installs")));
    }
    dirs
}

/// Data and data-local dirs of an XDG-resolved application, deduplicated.
fn app_data_dirs(application: &str, home: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for kind in [AppDirKind::Data, AppDirKind::DataLocal] {
        if let Some(p) = kind.resolve("", "", application, home)
            && !out.contains(&p)
        {
            out.push(p);
        }
    }
    out
}

/// The mise directories that must be re-bound read-only by Bubblewrap on Linux.
///
/// Landlock cannot subtract from an allowed tree, and the mise data dir has to
/// stay writable for the rest of mise's state, so `shims/` and `installs/` are
/// carried by the same read-only overlay that already backs the git- and
/// agent-persistence denies. The whole `installs/` tree is bound rather than
/// each `installs/<tool>/<version>/bin`: bwrap takes no globs, and denying
/// writes across all of `installs/` only widens the already-accepted breakage
/// of `mise install` inside the sandbox.
pub fn mise_ro_protect_paths(home: &Path) -> Vec<PathBuf> {
    app_data_dirs("mise", home)
        .into_iter()
        .flat_map(|d| [d.join("shims"), d.join("installs")])
        .collect()
}

/// cplt's PATH shim directory, when the user has opted in (#514), for the
/// Bubblewrap read-only overlay on Linux.
///
/// The shims are what the user's next `copilot` runs, outside any sandbox, so
/// one an agent rewrites is an escape at the next launch. Nothing grants
/// `~/.local/share/cplt` write by default; this is what survives an
/// `allow.write` on an ancestor. Empty when the directory does not exist, so a
/// user who never opted in gets the policy they had. Same caveats as every
/// other `ro_protect` entry: without bubblewrap, Landlock cannot subtract the
/// write from an ancestor grant.
pub fn shim_ro_protect_paths(home: &Path) -> Vec<PathBuf> {
    let d = crate::shim::dir(home);
    if d.is_dir() { vec![d] } else { Vec::new() }
}

/// The [`HOME_CONFIG_FILES`] SECURITY.md documents as read-only: git's own
/// config, ignore and attributes files, which git on the host trusts, and
/// pnpm's macOS `config.yaml` (`registry`, `ignoreScripts`). They are
/// write-denied on macOS, at `$HOME` and at a symlink target, and a symlink
/// target is bound read-only by Bubblewrap on Linux
/// (see [`home_config_link_targets`]).
///
/// Every entry except the ones named here, so a file added to
/// [`HOME_CONFIG_FILES`] gets the write deny unless someone decides otherwise.
/// The `gh` files and `.tool-versions` are readable but carry no read-only
/// claim: they never had a `$HOME` write deny.
pub fn read_only_home_config() -> impl Iterator<Item = &'static str> {
    HOME_CONFIG_FILES.iter().copied().filter(|f| {
        !matches!(
            *f,
            ".config/gh/hosts.yml" | ".config/gh/config.yml" | ".tool-versions"
        )
    })
}

/// Where each [`read_only_home_config`] file really lives, for the ones that
/// resolve somewhere other than `$HOME/<name>` — a dotfiles symlink (#524).
///
/// The read grant follows the link (#515), so the write deny has to as well:
/// a deny naming only `$HOME/.gitconfig` says nothing about
/// `~/dotfiles/gitconfig`, and when the dotfiles repo is the project (or sits
/// under an `allow.write` grant) the "read-only" config was writable through
/// that grant.
///
/// Resolved once, at launch. A link whose target does not exist yet resolves
/// to nothing here; [`missing_home_config_link_targets`] covers it.
pub fn home_config_link_targets(home: &Path) -> Vec<PathBuf> {
    read_only_home_config()
        .filter_map(|rel| {
            let named = home.join(rel);
            if !links_inside_home(home, &named) {
                return None;
            }
            std::fs::canonicalize(&named).ok()
        })
        .collect()
}

/// The [`read_only_home_config`] files behind a link that do not exist yet:
/// `config`, `ignore` or `attributes` in a linked `~/.config/git`, or the
/// target of a dangling `~/.gitconfig`. Git on the host reads each of them
/// whenever it exists, so if the agent could create one in a writable tree it
/// could set `core.fsmonitor` or `core.hooksPath` and run code in the next
/// unsandboxed git command. `ignore` is the default `core.excludesFile` and
/// would hide paths from `git status`. Existing ones are already in
/// [`home_config_link_targets`].
///
/// Each entry is the first missing component on the file's resolved path: the
/// file itself, or `git` when `~/.config` is the link and has no `git`
/// directory yet. A deny on the file inside a missing directory would not
/// hold: the agent could create `git` as a symlink into another writable tree
/// and write `config` there.
///
/// macOS denies these writes in the profile. Linux cannot bind a file that
/// does not exist, so under Bubblewrap cplt creates them empty at launch
/// (`plan_missing_home_config_targets`, #553), resolving the links itself
/// rather than through this function.
pub fn missing_home_config_link_targets(home: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = read_only_home_config()
        .filter_map(|rel| {
            let named = home.join(rel);
            if !links_inside_home(home, &named) || std::fs::canonicalize(&named).is_ok() {
                return None;
            }
            // Follows a dangling link to where its target would be created.
            let leaf = config::canonicalize_deepest(&named);
            leaf.ancestors()
                .take_while(|a| a.symlink_metadata().is_err())
                .last()
                .map(Path::to_path_buf)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Whether `named`, or a directory between it and `home`, is a symlink.
///
/// Comparing `canonicalize(named)` with `named` would also flag a `$HOME` that
/// is only spelled non-canonically (`/var/folders/…` on macOS, `/home ->
/// /var/home` on Fedora Atomic) and treat every file in it as a link.
fn links_inside_home(home: &Path, named: &Path) -> bool {
    named
        .ancestors()
        .take_while(|a| *a != home)
        .any(|a| a.symlink_metadata().is_ok_and(|m| m.is_symlink()))
}

/// Copilot's two package directories, which must be re-bound read-only by
/// Bubblewrap on Linux.
///
/// macOS write-denies both in the SBPL profile — `~/.copilot/pkg` (native
/// modules: `keytar.node`, `pty.node`) and `~/Library/Caches/copilot/pkg` (the
/// SEA runtime). Landlock can express neither:
///
/// - `~/.copilot` is granted read+write+execute wholesale for Copilot, and
///   Landlock cannot subtract `pkg` from an allowed tree.
/// - `~/.cache/copilot/pkg` carries an execute rule so Node can spawn the
///   extracted helpers, and Landlock unions that with the read+write grant
///   `HOME_TOOL_DIRS` gives all of `~/.cache`. The result is writable **and**
///   executable — the binary-drop pair, in the one tree whose whole purpose is
///   holding code Copilot later runs on the host.
///
/// Both are the persistence class SECURITY.md's native-module write protection
/// claims to cover, so the bwrap read-only overlay carries them for parity.
/// Read-only rather than a deny mask: the runtime must stay readable and
/// executable, and the SEA extraction that writes it happens outside the
/// sandbox in `copilot_extract` by design.
///
/// The cache half comes from [`copilot_pkg_dirs`], so it follows
/// `COPILOT_PKG_CACHE_HOME`, `COPILOT_CACHE_HOME` and `XDG_CACHE_HOME` the way
/// Copilot's loader does, and still carries `~/.cache/copilot/pkg` when they
/// point elsewhere (#374). Always resolved with Linux rules: bubblewrap is the
/// only consumer.
///
/// Same caveats as every other `ro_protect` entry: without bubblewrap this is
/// unenforced, and bwrap skips a path that does not exist at launch.
///
/// NOTE: `~/.copilot/pkg` also arrives from `Agent::host_persistence_denies`
/// once Copilot's config dir is an `AgentDir`, so the set holds it twice — once
/// as spelled here and once canonicalized by `canonicalize_agent_dirs`. The
/// caller sorts and dedups, which collapses them only when the two strings
/// match, so a symlinked `$HOME` leaves both. That is harmless (two identical
/// read-only binds of the same path), but do not delete either believing the
/// other covers it: this one still carries `~/.cache/copilot/pkg`, which is not
/// in any agent config dir and has no other source.
///
/// Returns nothing for an agent that is not Copilot: the agent check lives here
/// rather than at the call site so the whole decision is one unit-testable
/// function on both platforms, instead of a Linux-only `if` no test can reach.
pub fn copilot_ro_protect_paths(
    agent: Agent,
    home: &Path,
    env: &CacheEnv,
    writable: &[(PathBuf, &str)],
) -> Vec<PathBuf> {
    if !agent.needs_copilot_dir() {
        return Vec::new();
    }
    let mut paths = vec![home.join(".copilot/pkg")];
    paths.extend(granted_copilot_pkg_dirs(env, home, "linux", writable));
    paths
}

/// The writable, non-executable `HOME_TOOL_DIRS` entry a project root sits
/// under, if any (#675).
///
/// On macOS the tool-dir `(deny process-exec ...)` follows the project grant
/// in the last-match-wins profile, so a checkout under `~/.cache` cannot run
/// its own `node_modules/.bin`. Landlock grants are additive and the project
/// rule carries execute, so Linux is unaffected and the caller only warns on
/// macOS. Not fixed by re-granting execute: that makes part of a shared cache
/// write+exec. `allow_cache_exec`, which only covers `~/Library/Caches`, is
/// the one carve-out honoured here; the toolchain exec carve-outs inside
/// `~/.gradle` and `~/.konan` are not, since no checkout lives there.
pub fn no_exec_tool_dir_over(
    root: &Path,
    home: &Path,
    allow_cache_exec: &[String],
    allow_cache_exec_any: bool,
) -> Option<PathBuf> {
    let caches = home.join("Library/Caches");
    if root.starts_with(&caches)
        && (allow_cache_exec_any
            || allow_cache_exec
                .iter()
                .any(|s| root.starts_with(caches.join(s))))
    {
        return None;
    }
    HOME_TOOL_DIRS
        .iter()
        .filter(|d| d.write && !d.process_exec)
        .map(|d| home.join(d.path))
        // The root is canonical; a symlinked `~/.cache` only matches by target.
        .find(|dir| {
            root.starts_with(dir) || std::fs::canonicalize(dir).is_ok_and(|t| root.starts_with(t))
        })
}

/// The macOS temp root a project root sits under when `allow_tmp_exec` is off
/// (#666). `emit_temp_rules` denies execute there, after the project grant, so
/// the checkout hits the same wall as one under `~/.cache` (#675). The root is
/// canonical, so `/tmp` arrives as `/private/tmp`.
pub fn no_exec_temp_dir_over(root: &Path, allow_tmp_exec: bool) -> Option<PathBuf> {
    if allow_tmp_exec {
        return None;
    }
    ["/private/tmp", "/private/var/folders"]
        .into_iter()
        .map(PathBuf::from)
        .find(|dir| root.starts_with(dir))
}

/// Toolchains a build tool downloads into its own writable, exec-denied store
/// and then execs. Each gets `process-exec` back and loses `file-write*`.
///
/// - `~/.gradle/jdks`: JDKs provisioned by Gradle's toolchain support (#191).
/// - `~/.konan/dependencies`: the LLVM toolchain Kotlin/Native downloads on
///   first use; a native link execs `clang++` from it (#323).
pub const PROVISIONED_TOOLCHAINS: &[&str] = &[".gradle/jdks", ".konan/dependencies"];

/// The no-exec dir `exe` (the cplt binary) sits under, if any (#1158). The
/// gh/git guard wrappers and the `open` shim exec it from inside the sandbox,
/// so under such a dir they would die in `exec`. Same data as the checkout
/// warning above; macOS only, like `no_exec_temp_dir_over`.
pub fn cplt_exe_no_exec_dir(
    exe: &Path,
    home: &Path,
    allow_cache_exec: &[String],
    allow_cache_exec_any: bool,
    allow_tmp_exec: bool,
) -> Option<PathBuf> {
    // The profile re-allows exec in these subtrees of exec-denied tool dirs.
    // shortcut: other narrow carve-outs (DOTNET_ROOT, pnpm store) are not
    // mirrored; a cplt there gets the explaining wrapper. Upgrade if one is reported.
    if PROVISIONED_TOOLCHAINS
        .iter()
        .any(|d| exe.starts_with(home.join(d)))
    {
        return None;
    }
    no_exec_tool_dir_over(exe, home, allow_cache_exec, allow_cache_exec_any)
        .or_else(|| no_exec_temp_dir_over(exe, allow_tmp_exec))
}

/// Environment lookup for the Copilot cache resolver: `&|k| std::env::var_os(k)`
/// in production, a fixed map in tests.
pub type CacheEnv<'a> = dyn Fn(&str) -> Option<OsString> + 'a;

/// The launching process's environment, as a [`CacheEnv`].
pub fn process_env(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

/// A [`CacheEnv`] with nothing set.
pub fn no_cache_env(_: &str) -> Option<OsString> {
    None
}

/// Where Copilot's SEA loader extracts its runtime: the `pkg` directory whose
/// `<os>-<arch>/<version>` children Copilot later executes on the host.
///
/// Mirrors the loader's precedence, read from the SEA loader embedded in the
/// Copilot CLI 1.0.88 binary (`af`, `Wi` and `xs` in its minified source):
///
/// 1. `$COPILOT_PKG_CACHE_HOME/pkg`
/// 2. `$COPILOT_CACHE_HOME/pkg`
/// 3. macOS: `~/Library/Caches/copilot/pkg` (`XDG_CACHE_HOME` is not read)
/// 4. Linux: `${XDG_CACHE_HOME:-~/.cache}/copilot/pkg`
///
/// An empty value counts as unset, as JavaScript's `||` does. The first value
/// set decides, as it does for Copilot.
///
/// The values come from the launching environment, which a project can shape
/// (direnv, mise), and the result becomes an exec grant. A value that is not
/// absolute, contains `..`, is a system root or an ancestor of `$HOME`, is
/// refused by [`grant_is_refused`], lies inside a credential directory, or
/// cannot be written into an SBPL string is an `Err` naming the variable, its
/// value and the reason. Copilot would still extract into that directory and
/// run it on the host, so the launch stops rather than fall back. An accepted
/// value is returned where it resolves, since Seatbelt matches resolved paths.
///
/// This is the preflight's view, without the writable trees: `prepare` has
/// already stopped the launch on a value in one of them (through
/// [`copilot_pkg_dirs`]) before the preflight runs.
pub fn copilot_pkg_dir(env: &CacheEnv, home: &Path, os: &str) -> Result<PathBuf, String> {
    resolve_copilot_pkg_dir(env, home, os, &[])
}

/// Copilot's `pkg` directory for `os` with none of its cache variables set.
pub fn copilot_default_pkg_dir(home: &Path, os: &str) -> PathBuf {
    if os == "macos" {
        home.join("Library/Caches/copilot/pkg")
    } else {
        home.join(".cache/copilot/pkg")
    }
}

/// [`copilot_pkg_dir`], also refusing an override that overlaps one of the
/// `writable` trees.
fn resolve_copilot_pkg_dir(
    env: &CacheEnv,
    home: &Path,
    os: &str,
    writable: &[(PathBuf, &str)],
) -> Result<PathBuf, String> {
    let default = copilot_default_pkg_dir(home, os);
    let mut vars = vec![
        ("COPILOT_PKG_CACHE_HOME", "pkg"),
        ("COPILOT_CACHE_HOME", "pkg"),
    ];
    if os != "macos" {
        vars.push(("XDG_CACHE_HOME", "copilot/pkg"));
    }
    for (name, sub) in vars {
        if let Some(value) = env(name).filter(|v| !v.is_empty()) {
            let root = PathBuf::from(value);
            let pkg = root.join(sub);
            return copilot_cache_override(name, &root, &pkg, &default, home, writable);
        }
    }
    Ok(default)
}

/// The `pkg` directory an env-supplied cache root may be granted at, or the
/// error that stops the launch.
///
/// `writable` holds the canonical trees the sandbox can write. A `pkg`
/// directory overlapping one of them would be writable by the agent and run
/// by the host: the preflight executes Copilot from it outside the sandbox on
/// the next launch. Refusing it is the one answer that holds on every backend.
fn copilot_cache_override(
    name: &str,
    root: &Path,
    pkg: &Path,
    default: &Path,
    home: &Path,
    writable: &[(PathBuf, &str)],
) -> Result<PathBuf, String> {
    let reject = |why: String| {
        Err(format!(
            "cplt refuses {name}={}: {why}. Copilot would extract its runtime there \
             and run it on the host, outside the sandbox. Unset {name}, or point it \
             at an absolute directory outside the project and every writable path.",
            root.display()
        ))
    };
    if !copilot_cache_root_is_usable(root, home) {
        return reject("not a safe absolute directory".into());
    }
    // The default is write-denied and pinned whatever the variables say, so
    // spelling it out (`XDG_CACHE_HOME=$HOME/.cache`) changes nothing, though
    // `~/.cache` and `~/Library/Caches` are themselves writable trees. `Path`
    // equality compares components, so a trailing slash still matches.
    if pkg == default {
        return Ok(default.to_path_buf());
    }
    // A symlink inside a writable tree, anywhere on the way, is one the agent
    // can re-point before extraction: `<project>/x -> ~/.cache` today can name
    // the project tomorrow. Refused even when it points at the default.
    if let Some((link, (tree, why))) = writable_link_on_path(pkg, writable) {
        return reject(format!(
            "it passes through the symlink {} in {why} {}, which the sandbox can write",
            link.display(),
            tree.display()
        ));
    }
    // With no such link, a value that resolves to the default is the default:
    // every link on the way sits where the agent cannot change it.
    let real = config::canonicalize_deepest(pkg);
    if real == config::canonicalize_deepest(default) {
        return Ok(default.to_path_buf());
    }
    // The path as spelled counts too, not only where it resolves: Copilot walks
    // it name by name, so a directory it names inside a writable tree could be
    // swapped for a link before extraction. Each name is placed under its
    // resolved parent, which catches that at any level without following it.
    let tree_on_path = pkg.ancestors().find_map(|a| {
        let spelled = match (a.parent(), a.file_name()) {
            (Some(parent), Some(name)) => config::canonicalize_deepest(parent).join(name),
            _ => a.to_path_buf(),
        };
        writable
            .iter()
            .find(|(t, _)| a.starts_with(t) || spelled.starts_with(t))
            .map(|found| (spelled, found))
    });
    if let Some((spelled, (tree, why))) = tree_on_path {
        return reject(format!(
            "{} overlaps {why} {}, which the sandbox can write",
            spelled.display(),
            tree.display()
        ));
    }
    // Granted where it resolves, like `ResolvedToolDir::granted_at`: Seatbelt
    // matches the resolved path, so a rule on the link would never fire.
    if !copilot_cache_root_is_usable(&real, home) {
        return reject(format!("it resolves to {}", real.display()));
    }
    if let Some((tree, why)) = writable
        .iter()
        .find(|(t, _)| real.starts_with(t) || t.starts_with(&real))
    {
        return reject(format!(
            "{} overlaps {why} {}, which the sandbox can write",
            real.display(),
            tree.display()
        ));
    }
    Ok(real)
}

/// The first symlink inside one of the `writable` trees that resolving the
/// absolute `path` passes through, following each link the way the kernel
/// does, so a link reached through another link counts. A loop past 40 hops
/// resolves nowhere and is reported against the first tree, failing closed.
fn writable_link_on_path<'a>(
    path: &Path,
    writable: &'a [(PathBuf, &'a str)],
) -> Option<(PathBuf, &'a (PathBuf, &'a str))> {
    let mut todo: Vec<OsString> = path
        .components()
        .rev()
        .map(|c| c.as_os_str().to_owned())
        .collect();
    let mut at = PathBuf::from("/");
    let mut hops = 0;
    while let Some(name) = todo.pop() {
        if name == ".." {
            at.pop();
            continue;
        }
        if name == "." {
            continue;
        }
        let next = at.join(&name);
        let Ok(target) = std::fs::read_link(&next) else {
            at = next;
            continue;
        };
        if let Some(tree) = writable.iter().find(|(t, _)| next.starts_with(t)) {
            return Some((next, tree));
        }
        hops += 1;
        if hops > 40 {
            return writable.first().map(|tree| (next, tree));
        }
        if target.is_absolute() {
            at = PathBuf::from("/");
        }
        todo.extend(target.components().rev().map(|c| c.as_os_str().to_owned()));
    }
    None
}

/// Every Copilot cache `pkg` directory cplt grants execute on and protects
/// from writes: the default it has always covered, first, then the loader's
/// platform default under `XDG_CACHE_HOME` and the actual extraction target
/// when those differ. The loader also searches the defaults for a newer
/// runtime to run, so dropping them when an override is set would leave a
/// directory Copilot executes from writable. With none of the variables set
/// this is the one default directory, so the generated policy is unchanged.
///
/// `writable` is the sandbox's canonical writable trees. A variable that is
/// unsafe or overlaps one of them is an `Err` (see [`copilot_cache_override`]),
/// and so is a default reached through a symlink inside one; `prepare` stops
/// the launch on either.
pub fn copilot_pkg_dirs(
    env: &CacheEnv,
    home: &Path,
    os: &str,
    writable: &[(PathBuf, &str)],
) -> Result<Vec<PathBuf>, String> {
    let xdg_only = |k: &str| if k == "XDG_CACHE_HOME" { env(k) } else { None };
    let resolve = |env: &CacheEnv| resolve_copilot_pkg_dir(env, home, os, writable);
    let default = copilot_default_pkg_dir(home, os);
    // The default sits in a writable cache (`~/Library/Caches`, `~/.cache`),
    // so a symlink at `copilot` or `pkg` is one the agent could have planted
    // and can re-point: the rules follow the name, the host follows the link.
    // Refused the way #570 refuses an override through such a link, before the
    // preflight runs Copilot from it.
    if let Some((link, (tree, why))) = writable_link_on_path(&default, writable) {
        return Err(format!(
            "cplt refuses the Copilot cache {}: it passes through the symlink {} in \
             {why} {}, which the sandbox can write. Copilot runs its runtime from \
             there on the host, outside the sandbox. This default is checked even \
             when a cache variable moves the cache, because Copilot's loader still \
             searches it for a newer runtime. Remove the link and let Copilot \
             recreate the directory.",
            default.display(),
            link.display(),
            tree.display()
        ));
    }
    // Seatbelt matches the resolved path, and a target the profile cannot
    // name gets no exec carve-out, write deny or pin: fail closed instead.
    let real = crate::config::canonicalize_deepest(&default);
    if os == "macos"
        && real != default
        && let Err(e) = validate_sbpl_path(&real)
    {
        return Err(format!(
            "cplt refuses the Copilot cache {}: it resolves through a symlink to {}, \
             which the sandbox profile cannot name, so cplt could not protect it. \
             Point the link at a path without quotes, semicolons, parentheses, \
             backslashes or line breaks.\n{e}",
            default.display(),
            real.display()
        ));
    }
    let mut dirs = vec![default];
    for dir in [resolve(&xdg_only)?, resolve(env)?] {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    Ok(dirs)
}

/// [`copilot_pkg_dirs`] for a policy: only the default when a variable is
/// refused, since `prepare` stops that launch before anything runs.
pub(crate) fn granted_copilot_pkg_dirs(
    env: &CacheEnv,
    home: &Path,
    os: &str,
    writable: &[(PathBuf, &str)],
) -> Vec<PathBuf> {
    copilot_pkg_dirs(env, home, os, writable)
        .unwrap_or_else(|_| vec![copilot_default_pkg_dir(home, os)])
}

/// Whether an env-supplied cache root may become a Copilot `pkg` grant.
fn copilot_cache_root_is_usable(root: &Path, home: &Path) -> bool {
    let ok = |p: &Path| {
        p.is_absolute()
            && !p.components().any(|c| c == Component::ParentDir)
            && validate_sbpl_path(p).is_ok()
            && tool_override_path_is_safe(p, home)
            && !grant_is_refused(home, p)
            && !DENIED_DOTFILES.iter().any(|d| p.starts_with(home.join(d)))
    };
    // A symlinked root is granted where it points (Landlock follows the link,
    // Seatbelt matches the resolved path), so the target must pass too.
    ok(root) && std::fs::canonicalize(root).map_or(true, |real| ok(&real))
}

/// A tool home relocated by an env var (`CARGO_HOME=~/.local/share/cargo`).
///
/// [`HOME_TOOL_DIRS`] entries under `default` (home-relative, e.g. `.cargo`)
/// are re-rooted under `root` (absolute, canonicalized, existence-checked by
/// the caller) and keep their own permission flags, so `$CARGO_HOME/bin` gets
/// the exec-only posture of `~/.cargo/bin` rather than one write grant over
/// the whole tree (#152).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolRoot {
    pub default: &'static str,
    pub root: PathBuf,
}

/// A [`HOME_TOOL_DIRS`] entry at its effective absolute path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedToolDir {
    pub path: PathBuf,
    /// Where `path` resolves when a symlink sits on it (`~/.cargo -> /opt/cargo`,
    /// a dotfiles-managed home), `None` when it resolves to itself.
    ///
    /// An SBPL `subpath` rule matches the path the kernel resolves, so a grant
    /// naming only `path` never reaches the tree the tool actually uses (#523,
    /// the tool-dir half of #515). macOS grants both; Landlock opens `path` and
    /// follows the link on its own. Either way the target is what gets granted,
    /// so [`ResolvedToolDir::refused_target`] vets it first.
    pub target: Option<PathBuf>,
    pub dir: &'static HomeToolDir,
}

impl ResolvedToolDir {
    /// The symlink target, when it is one no tool dir may be granted on.
    ///
    /// On Linux the grant follows the link whether the target is named or not,
    /// so a refused target drops the whole entry ([`active_tool_dirs`]) rather
    /// than only its target rule. Refused:
    ///
    /// - anything [`grant_is_refused`] refuses for a user grant: a hard-denied
    ///   file, a credential directory, cplt's own state;
    /// - a target containing cplt's state directory, wherever `CPLT_CONFIG`
    ///   puts it;
    /// - a target inside or containing a [`DENIED_DOTFILES`] or [`DENIED_FILES`]
    ///   entry, compared canonicalized — `~/.cargo -> ~/.ssh/x`, or
    ///   `~/.cache -> ~/dotfiles` with `~/.ssh -> ~/dotfiles/ssh`. Landlock
    ///   cannot deny a subpath of a granted tree, so containment is a leak there;
    /// - a target containing a [`DENIED_HOME_SUBPATHS`] file reached through
    ///   another name — `~/.cache -> ~/dotfiles` with `~/.npmrc ->
    ///   ~/dotfiles/npmrc`. One under the dir's own name (`~/.m2/settings.xml`
    ///   for a symlinked `~/.m2`) is not refused: that is the subpath deny the
    ///   list exists for, emitted at the resolved path on macOS and documented
    ///   as unenforceable on Linux, as for an unsymlinked `~/.m2`;
    /// - any target of a writable entry (see the body: never followed);
    /// - on macOS, a target the profile cannot name ([`validate_sbpl_path`]).
    ///   Seatbelt matches the resolved path, so the `$HOME` spelling alone
    ///   would grant nothing;
    /// - what a relocated `CARGO_HOME` is already held to,
    ///   [`tool_override_path_is_safe`]: not `/`, `$HOME`, an ancestor of
    ///   `$HOME`, or a platform system root.
    ///
    /// A target outside `$HOME` is otherwise allowed, as it is for `CARGO_HOME`.
    #[must_use]
    pub fn refused_target(&self, home: &Path) -> Option<&Path> {
        let target = self.target.as_deref()?;
        // Through the deepest existing ancestor: a denied entry that does not
        // exist, under a `$HOME` spelled through a symlink, must still compare
        // in canonical form against the canonical target.
        let canon = config::canonicalize_deepest;
        // Only `$HOME` itself is spelled through a symlink (`/home ->
        // /System/Volumes/Data/home`): the grant lands where an unsymlinked
        // dir's would, which is not vetted either. Also skips a few dozen
        // realpath calls per dir, slow under an automounted `/home`.
        if let Ok(rel) = self.path.strip_prefix(home)
            && canon(home).join(rel) == target
        {
            return None;
        }
        // A writable root is never followed through a symlink, at its own name
        // or any component below `$HOME`: a session could have planted it
        // (remove the root, link its name elsewhere), and following it would
        // grant write at the target. Recovery: point the tool's `*_HOME` at
        // the target, or grant it with `--allow-write`.
        // Outside `$HOME` (a relocated `*_HOME`) only the root's own name is
        // checked: the user chose that path, spelled however the system does.
        if self.dir.write
            && (self.path.starts_with(home)
                || self.path.symlink_metadata().is_ok_and(|m| m.is_symlink()))
        {
            return Some(target);
        }
        (overlaps_credential_entry(home, target, &self.path)
            || grant_is_refused(home, target)
            || (cfg!(target_os = "macos") && validate_sbpl_path(target).is_err())
            || !tool_override_path_is_safe(target, &canon(home)))
        .then_some(target)
    }

    /// Where the grant lands: the symlink target, else `path`.
    fn granted_at(&self) -> &Path {
        self.target.as_deref().unwrap_or(&self.path)
    }
}

/// Pairs `(exec, writable)` of indexes into `dirs` whose grants land on the
/// same tree, or one inside the other, where one entry is executable and the
/// other writable and neither is both — `~/.cargo/bin` and `~/.cargo/registry`
/// symlinked to one directory. Each passes [`ResolvedToolDir::refused_target`]
/// alone, but Landlock unions the rules on the shared inode, so the agent could
/// drop a binary and run it (macOS emits the exec deny last and holds). The
/// executable entry is the one dropped: that is what macOS already enforced,
/// and it keeps the writable store working.
#[must_use]
pub fn exec_write_conflicts(dirs: &[ResolvedToolDir]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (x, exec) in dirs.iter().enumerate() {
        for (w, writable) in dirs.iter().enumerate() {
            let (a, b) = (exec.granted_at(), writable.granted_at());
            if exec.dir.process_exec
                && !exec.dir.write
                && writable.dir.write
                && !writable.dir.process_exec
                && (a.starts_with(b) || b.starts_with(a))
            {
                out.push((x, w));
            }
        }
    }
    out
}

impl HomeToolDir {
    /// Absolute path of this entry: under the matching [`ToolRoot`] if one
    /// relocates its tree, else under `home`.
    pub fn resolve(&'static self, home: &Path, roots: &[ToolRoot]) -> ResolvedToolDir {
        let rel = Path::new(self.path);
        let path = roots
            .iter()
            .find_map(|r| {
                let rest = rel.strip_prefix(r.default).ok()?;
                // `join("")` would append a trailing separator, and Seatbelt
                // matches the literal string.
                Some(if rest.as_os_str().is_empty() {
                    r.root.clone()
                } else {
                    r.root.join(rest)
                })
            })
            .unwrap_or_else(|| home.join(rel));
        // Through the deepest existing ancestor: `~/.cargo -> /opt/cargo` with
        // no `registry` yet must still name `/opt/cargo/registry`, or the cache
        // stays denied until something outside the sandbox creates it. The
        // missing tail is vetted with the rest by `refused_target`.
        let target = Some(config::canonicalize_deepest(&path)).filter(|t| *t != path);
        ResolvedToolDir {
            path,
            target,
            dir: self,
        }
    }
}

/// The default subpath of tool-path env var `name` that has [`HOME_TOOL_DIRS`]
/// entries under it, if any. Such a var relocates those entries (see
/// [`ToolRoot`]) instead of granting its whole tree.
pub fn relocatable_tool_prefix(name: &str) -> Option<&'static str> {
    TOOL_PATH_ENV_VARS
        .iter()
        .find(|tv| tv.name == name)?
        .default_subpaths
        .iter()
        .copied()
        .find(|d| {
            HOME_TOOL_DIRS
                .iter()
                .any(|h| Path::new(h.path).starts_with(d))
        })
}

/// Home tool dirs to grant: the discovered subset when available, else every
/// entry at its default location under `home`.
///
/// An entry whose symlink target is refused
/// ([`ResolvedToolDir::refused_target`]) is dropped here, where every backend
/// reads the list, so no caller can grant one; so is the executable side of an
/// [`exec_write_conflicts`] pair. Discovery warns about both.
pub fn active_tool_dirs(
    home: &Path,
    discovered: Option<&[ResolvedToolDir]>,
) -> Vec<ResolvedToolDir> {
    let dirs = match discovered {
        Some(dirs) => dirs.to_vec(),
        None => HOME_TOOL_DIRS
            .iter()
            .map(|d| d.resolve(home, &[]))
            .collect(),
    };
    let dirs: Vec<_> = dirs
        .into_iter()
        .filter(|d| d.refused_target(home).is_none())
        .collect();
    let dropped: Vec<usize> = exec_write_conflicts(&dirs)
        .into_iter()
        .map(|(x, _)| x)
        .collect();
    dirs.into_iter()
        .enumerate()
        .filter(|(i, _)| !dropped.contains(i))
        .map(|(_, d)| d)
        .collect()
}

// ── Tool-path environment variable overrides ───────────────────────────────

/// A development tool environment variable that relocates where the tool reads
/// or writes files (e.g. `GOPATH`, `CARGO_HOME`, `NODE_PATH`).
///
/// [`HOME_TOOL_DIRS`] allowlists each tool's *default* location under `$HOME`.
/// When a user points one of these env vars at a **non-default** path and that
/// value is passed into the sandbox, builds fail because the custom path is not
/// in the allow set (e.g. `GOPATH=/custom` → `go build` cannot write there).
/// [`tool_path_env_overrides`] closes that gap by granting the resolved path.
///
/// Security note: an env var value is user-controlled configuration, so honoring
/// it is consistent with how cplt already trusts `pass-env` — the same user who
/// launches cplt set the variable. We only ever *add* access (never remove), and
/// grant write only for the tools that genuinely write to the path.
pub struct ToolPathEnvVar {
    /// Environment variable name (looked up in the parent process env).
    pub name: &'static str,
    /// `true` → grant read+write (build caches / dependency stores the tool
    /// writes to). `false` → grant read-only (lookup paths the tool only reads).
    pub write: bool,
    /// Home-relative default locations already covered by [`HOME_TOOL_DIRS`] (or
    /// redirected elsewhere, e.g. `GOCACHE` → scratch dir). If the env var
    /// resolves to one of these, no extra rule is added — the base policy already
    /// grants it, so adding it again would only widen or duplicate the grant.
    /// Multiple entries cover per-platform defaults (macOS `Library/...` vs XDG).
    pub default_subpaths: &'static [&'static str],
    /// `true` → the value is an OS path list (colon-separated on Unix, e.g.
    /// `GOPATH=/a:/b` or `NODE_PATH=/x:/y`), so each segment is a separate path
    /// and must be resolved and granted independently. `false` → the whole value
    /// is a single path, even if it happens to contain a `:`, so it is never
    /// split.
    pub list: bool,
}

/// Recognized tool-path env vars and how their target path is granted.
///
/// Covers the common Go, Node/npm/yarn/pnpm, Rust/cargo and Python/pip knobs.
/// Write is granted for caches and dependency stores the tool populates; read
/// for pure lookup paths (`NODE_PATH`). All of these vars reach the sandbox via
/// [`ENV_ALLOWLIST`] (or a prefix in [`ENV_PREFIX_ALLOWLIST`]), so the granted
/// path is actually nameable by the sandboxed process.
/// Separator between entries in a list-valued tool-path env var. cplt targets
/// Unix (macOS/Linux) where the OS path-list separator is `:` (as used by
/// `PATH`, `GOPATH`, `NODE_PATH`, …).
const TOOL_PATH_LIST_SEPARATOR: char = ':';

pub const TOOL_PATH_ENV_VARS: &[ToolPathEnvVar] = &[
    // ── Go ──────────────────────────────────────────────────────────────────
    // GOPATH holds go/bin, go/pkg (module cache) and go/src; builds write here.
    ToolPathEnvVar {
        name: "GOPATH",
        write: true,
        default_subpaths: &["go"],
        // GOPATH is a colon-separated list on Unix; each entry is its own root.
        list: true,
    },
    // Module cache — `go build`/`go test`/`go get` download & extract modules.
    ToolPathEnvVar {
        name: "GOMODCACHE",
        write: true,
        default_subpaths: &["go/pkg/mod"],
        list: false,
    },
    // Build cache. Default is redirected to the scratch dir (SCRATCH_DIR_ENV_VARS),
    // so honor only an explicit non-default override.
    ToolPathEnvVar {
        name: "GOCACHE",
        write: true,
        default_subpaths: &["Library/Caches/go-build", ".cache/go-build"],
        list: false,
    },
    // ── Rust / cargo ─────────────────────────────────────────────────────────
    // CARGO_HOME holds bin/, registry/ and git/ — cargo writes to registry & git.
    ToolPathEnvVar {
        name: "CARGO_HOME",
        write: true,
        default_subpaths: &[".cargo"],
        list: false,
    },
    // RUSTUP_HOME holds the toolchains that the `$CARGO_HOME/bin` proxies
    // exec into. Read-only, like the default `.rustup` entry.
    ToolPathEnvVar {
        name: "RUSTUP_HOME",
        write: false,
        default_subpaths: &[".rustup"],
        list: false,
    },
    // ── Node / npm / yarn / pnpm ─────────────────────────────────────────────
    // npm cache (uppercase and npm's canonical lowercase spelling).
    ToolPathEnvVar {
        name: "NPM_CONFIG_CACHE",
        write: true,
        default_subpaths: &[".npm"],
        list: false,
    },
    ToolPathEnvVar {
        name: "npm_config_cache",
        write: true,
        default_subpaths: &[".npm"],
        list: false,
    },
    // Yarn (Classic & Berry) global cache folder.
    ToolPathEnvVar {
        name: "YARN_CACHE_FOLDER",
        write: true,
        default_subpaths: &[".cache/yarn", "Library/Caches/Yarn"],
        list: false,
    },
    // pnpm home (global store + shims).
    ToolPathEnvVar {
        name: "PNPM_HOME",
        write: true,
        default_subpaths: &["Library/pnpm", ".local/share/pnpm"],
        list: false,
    },
    // NODE_PATH is a module *lookup* path — read-only is sufficient. Like the
    // shell PATH, it is a colon-separated list of directories on Unix.
    ToolPathEnvVar {
        name: "NODE_PATH",
        write: false,
        default_subpaths: &[],
        list: true,
    },
    // ── Python / pip ─────────────────────────────────────────────────────────
    // pip download/wheel cache.
    ToolPathEnvVar {
        name: "PIP_CACHE_DIR",
        write: true,
        default_subpaths: &[".cache/pip", "Library/Caches/pip"],
        list: false,
    },
];

/// A single resolved tool-path override to add to the sandbox allow set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolPathOverride {
    /// Name of the env var this override came from (e.g. `GOPATH`). Used for
    /// diagnostics when the override is dropped by the safety guard.
    pub name: &'static str,
    /// Resolved path (leading `~/` expanded, relative paths joined onto `$HOME`).
    /// Not yet canonicalized or existence-checked — the caller does that so the
    /// backend only receives paths that actually exist (Landlock requires it).
    pub path: PathBuf,
    /// `true` → read+write, `false` → read-only.
    pub write: bool,
}

/// Expand a raw env var path value into an absolute path.
///
/// - Leading `~/` (or a bare `~`) expands to `home`.
/// - Absolute paths are kept as-is.
/// - Relative paths are joined onto `home` (env-var paths are almost always
///   absolute) rather than resolved against an unknown cwd. This is *not* a
///   containment guarantee: a value like `../../etc` still escapes HOME once the
///   caller's `canonicalize()` collapses the `..` components. Final safety is
///   enforced downstream by [`tool_override_path_is_safe`] at the merge site,
///   which drops any override that resolves to an unsafe root or to HOME/above.
///
/// Does not canonicalize or check existence — kept pure for cross-platform tests.
fn resolve_tool_path(raw: &str, home: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else if raw == "~" {
        home.to_path_buf()
    } else {
        let p = Path::new(raw);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            home.join(p)
        }
    }
}

/// Compute the extra read/write paths implied by tool-path env vars.
///
/// For each variable in [`TOOL_PATH_ENV_VARS`] present in `env`, resolve its
/// value (see [`resolve_tool_path`]) and, if it points at a **non-default**
/// location, emit a [`ToolPathOverride`]. Default locations are skipped because
/// [`HOME_TOOL_DIRS`] already grants them. Unset/empty vars contribute nothing.
///
/// List-valued vars ([`ToolPathEnvVar::list`], e.g. `GOPATH`, `NODE_PATH`) hold a
/// colon-separated list of directories on Unix (`GOPATH=/a:/b`); each segment is
/// resolved and granted independently, and empty segments (from `/a::/b` or a
/// trailing `:`) are skipped. Single-path vars are never split, so a `:` inside a
/// genuine directory name is preserved verbatim.
///
/// `env` is the *parent* process environment as `(name, value)` pairs. Duplicate
/// resolved paths are collapsed; if the same path is requested read-only and
/// read+write, the write grant wins.
///
/// The downstream safety guard ([`tool_override_path_is_safe`]) runs per emitted
/// override at the merge site, so it is applied per segment for list vars.
///
/// Pure function (env passed in, no `std::env` / filesystem access) so rule
/// generation is testable on any platform.
pub fn tool_path_env_overrides(env: &[(String, String)], home: &Path) -> Vec<ToolPathOverride> {
    let mut out: Vec<ToolPathOverride> = Vec::new();
    for tv in TOOL_PATH_ENV_VARS {
        let Some((_, raw)) = env.iter().find(|(k, _)| k == tv.name) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        // List vars are colon-separated path lists on Unix; single-path vars are
        // treated as one value even if they contain a `:`.
        let segments: Vec<&str> = if tv.list {
            raw.split(TOOL_PATH_LIST_SEPARATOR)
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            vec![raw.as_str()]
        };
        for seg in segments {
            let resolved = resolve_tool_path(seg, home);
            // Skip values that resolve to a default location already in the base policy.
            if tv.default_subpaths.iter().any(|d| resolved == home.join(d)) {
                continue;
            }
            // Deduplicate; upgrade an existing read-only grant to write if needed.
            if let Some(existing) = out.iter_mut().find(|o| o.path == resolved) {
                existing.write = existing.write || tv.write;
            } else {
                out.push(ToolPathOverride {
                    name: tv.name,
                    path: resolved,
                    write: tv.write,
                });
            }
        }
    }
    out
}

/// Whether a canonicalized tool-path override is safe to add to the sandbox
/// allow set.
///
/// A tool-path env var (`GOPATH`, `CARGO_HOME`, …) is attacker-influenceable: it
/// may have been exported long ago for unrelated reasons, or injected via a repo
/// config or `--pass-env`. Legitimate tool directories are always
/// *subdirectories* of `$HOME` (e.g. `~/go`, `~/.cargo`) or of a custom project
/// root, so an override that resolves to an unsafe root ([`crate::is_unsafe_root`]:
/// `/`, `$HOME`, `/tmp`, platform system dirs) or to `$HOME` itself or any
/// ancestor of it can only *widen* the sandbox and defeat its purpose. Such
/// overrides must be dropped.
///
/// This is the single choke point where a canonicalized override becomes an
/// allow rule; `canonicalize()` has already collapsed any `..`, so the path
/// passed here is the effective grant. Applies to read grants too — read access
/// to `/` or `$HOME` is also an over-grant.
///
/// `path` must already be canonicalized; `home` is the (canonical) home dir.
pub fn tool_override_path_is_safe(path: &Path, home: &Path) -> bool {
    // `/`, `$HOME`, `/tmp`, and platform system roots — mirrors every other
    // path-widening guard in the codebase (project_dir, tool-dir discovery).
    if crate::is_unsafe_root(path, home) {
        return false;
    }
    // Any ancestor of HOME (e.g. `/Users` on macOS, `/home` on Linux, or a
    // deeper parent). `starts_with` also matches HOME itself, which
    // `is_unsafe_root` already covers — kept as defense in depth.
    if home.starts_with(path) {
        return false;
    }
    true
}

/// The protected path an env-derived tool grant on `path` would reach, if any.
///
/// `GOCACHE`, `PIP_CACHE_DIR`, `CARGO_HOME` and the rest come from the
/// environment, which a project `.envrc` or mise `[env]` can set. Their grants
/// are automatic, not typed by the user, so they must never open a path the
/// deny lists close: the macOS profile emits them after the denies, and Linux
/// is grant-only, so either backend would honour them. Refused when `path`
/// lies in, equals, or contains a [`DENIED_DOTFILES`] dir, a [`DENIED_FILES`]
/// or [`DENIED_HOME_SUBPATHS`] entry, or a cplt state dir.
///
/// Compared by identity (dev, ino), not spelling, so a symlink into a
/// protected dir or a case variant on case-insensitive APFS still matches.
/// `path` must exist and be canonical; a missing protected entry is resolved
/// to its deepest existing ancestor, so a grant above it is still refused.
#[must_use]
pub fn env_tool_path_protected(home: &Path, path: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let id = |p: &Path| std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    let me = id(path)?;
    let canon = resolver(home);
    DENIED_DOTFILES
        .iter()
        .chain(DENIED_FILES)
        .chain(DENIED_HOME_SUBPATHS)
        .map(|rel| home.join(rel))
        .chain(cplt_state_dirs(home).into_iter().flatten())
        // `CPLT_CONFIG=~/cplt.toml` makes the config dir `$HOME`: that would
        // refuse every dir under it with a confusing message, and `$HOME`
        // itself is never granted by the positive rule anyway.
        .filter(|d| id(&canon(d)) != id(home))
        .find(|d| {
            let real = canon(d);
            // `path` above or equal to the protected entry.
            real.ancestors().any(|a| id(a) == Some(me))
                // `path` inside the protected entry.
                || id(&real).is_some_and(|did| path.ancestors().any(|a| id(a) == Some(did)))
        })
}

/// The [`READONLY_HOST_TOOL_TWINS`] or [`host_tool_ro_overlays`] path an
/// env-derived write grant on `path` would reopen, if any.
///
/// With `sandbox.readonly_host_tool_paths` on, `PIP_CACHE_DIR=~/.gradle/wrapper`
/// would otherwise pass [`env_tool_dir_allowed`], which consults the static
/// [`HOME_TOOL_DIRS`] write flags, and grant write to a tree host tools run.
/// Refused when `path` equals, lies in, or contains one. Compared by identity
/// (dev, ino); `path` must exist and be canonical. A missing entry is matched
/// through its deepest existing ancestor for containment only, so a grant
/// above where it will be created is refused, a sibling is not.
#[must_use]
pub fn env_tool_path_readonly_host(home: &Path, path: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let id = |p: &Path| std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    let me = id(path)?;
    let canon = resolver(home);
    READONLY_HOST_TOOL_TWINS
        .iter()
        .map(|t| home.join(t.path))
        .chain(host_tool_ro_overlays(home, true))
        .find(|d| {
            canon(d).ancestors().any(|a| id(a) == Some(me))
                || id(d).is_some_and(|did| path.ancestors().any(|a| id(a) == Some(did)))
        })
}

/// First components under `$HOME` whose subtrees never get a paste-ready
/// grant: personal data, app state and persistence points (`~/Library`).
const ENV_TOOL_HINT_DENIED_TOP: &[&str] = &[
    "library",
    "applications",
    "documents",
    "desktop",
    "downloads",
    "pictures",
    "music",
    "movies",
    "public",
    "dropbox",
    "icloud drive",
    "onedrive",
    "google drive",
    "sites",
];

/// Path components that mark an exec, hook or autoload point anywhere below.
const ENV_TOOL_HINT_DENIED_COMPONENTS: &[&str] = &[
    "bin",
    "sbin",
    "shims",
    "hooks",
    ".git",
    "launchagents",
    "site-packages",
    "startup",
    "autostart",
    "extensions",
    "plugins",
    "functions",
    "completions",
    "node_modules",
    "conf.d",
    "site-functions",
    "pack",
];

/// The shell line to paste when an env-set tool dir must move. PNPM_HOME gets
/// pnpm's own platform default; any other variable is removed where it is set,
/// so the tool falls back to its default directory, which the sandbox already knows. Never names
/// a path, so it cannot point into `~/.config/cplt` or echo an env value.
#[must_use]
pub fn env_dir_move_fix(var: &str) -> String {
    match var {
        "PNPM_HOME" if cfg!(target_os = "macos") => {
            "export PNPM_HOME=\"$HOME/Library/pnpm\"".to_string()
        }
        "PNPM_HOME" => "export PNPM_HOME=\"$HOME/.local/share/pnpm\"".to_string(),
        _ => format!(
            "remove {var} from wherever it is set (shell rc, .envrc, mise.toml); in bash or zsh: unset {var}"
        ),
    }
}

/// Whether an env-set tool dir that failed only the positive rule may be
/// offered back as a one-step `cplt config set allow.write <dir>` fix.
///
/// An allow-list, because a deny-list of persistence points never ends
/// (`~/.cargo/bin`, shims, shell plugin dirs, `/opt/homebrew`, ...). A path
/// is offered only when, both as spelled and resolved, it is strictly inside
/// `$HOME`, its first component is a non-hidden dir outside the personal-data
/// and `Library` set, no component is an exec/hook name, neither it nor an
/// ancestor under `$HOME` is on `PATH`, it is not protected or cplt state,
/// and it neither is, contains, nor is an ancestor of `roots` (the resolved
/// project dir and every named repo root).
///
/// The component-name list is a deny list layered on that structure, so the
/// residual is names it does not know: `lua`, `systemd` or a `node_modules`
/// variant in a non-git app dir may still get a hint. Anything refused gets a
/// grant hint without a path.
#[must_use]
pub fn env_tool_dir_hint_ok(home: &Path, path: &Path, roots: &[&Path]) -> bool {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let real = config::canonicalize_deepest(path);
    env_tool_dir_hint_ok_with(home, path, &path_var)
        && !roots.iter().any(|r| {
            let r = config::canonicalize_deepest(r);
            r.starts_with(&real) || real.starts_with(&r)
        })
}

/// Entries scanned, and depth searched, for repos below a candidate dir.
const REPO_SCAN_MAX_ENTRIES: usize = 2000;
const REPO_SCAN_MAX_DEPTH: usize = 4;

/// A repo, a bare repo, or a dir holding repos within `REPO_SCAN_MAX_DEPTH`:
/// a write grant there reaches hooks and config of code the sandbox was not
/// asked to touch. Fails closed: an unreadable dir or a hit scan bound counts
/// as a repo area. Symlinks are never followed.
fn looks_like_repo_area(dir: &Path) -> bool {
    let mut budget = REPO_SCAN_MAX_ENTRIES;
    repo_area_walk(dir, REPO_SCAN_MAX_DEPTH, &mut budget)
}

fn repo_area_walk(dir: &Path, depth: usize, budget: &mut usize) -> bool {
    if dir.join(".git").symlink_metadata().is_ok()
        || (dir.join("HEAD").exists() && dir.join("objects").is_dir() && dir.join("refs").is_dir())
    {
        return true;
    }
    if depth == 0 {
        return false;
    }
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        // Nothing there yet, so no repo either.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    for e in rd {
        let Ok(e) = e else { return true };
        if *budget == 0 {
            return true;
        }
        *budget -= 1;
        // `DirEntry::file_type` does not follow symlinks.
        let Ok(ft) = e.file_type() else { return true };
        if ft.is_dir() && repo_area_walk(&e.path(), depth - 1, budget) {
            return true;
        }
    }
    false
}

fn env_tool_dir_hint_ok_with(home: &Path, path: &Path, path_var: &std::ffi::OsStr) -> bool {
    // Lossy conversion would print a different path than the one refused.
    let Some(text) = path.to_str() else {
        return false;
    };
    // The printed command must survive `Config::merge`, which refuses these.
    if text.escape_debug().to_string() != text
        || validate_sbpl_path(path).is_err()
        || !tool_override_path_is_safe(path, home)
        || env_tool_path_protected(home, path).is_some()
    {
        return false;
    }
    let Ok(home_real) = std::fs::canonicalize(home) else {
        return false;
    };
    // `HOME=/` or `HOME=/Users` would make every system dir "inside home".
    if home_real.components().count() < 3 {
        return false;
    }
    let real = config::canonicalize_deepest(path);
    let rel_ok = |p: &Path, h: &Path| {
        let Ok(rel) = p.strip_prefix(h) else {
            return false;
        };
        let comps: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
            .collect();
        let Some(first) = comps.first() else {
            return false; // `$HOME` itself
        };
        !first.starts_with("onedrive - ")
            && !ENV_TOOL_HINT_DENIED_TOP.contains(&first.as_str())
            && comps.iter().all(|c| {
                c != ".."
                    && !c.starts_with('.')
                    && !ENV_TOOL_HINT_DENIED_COMPONENTS.contains(&c.as_str())
            })
    };
    if !rel_ok(&real, &home_real) {
        return false;
    }
    // The spelling, too: `~/go/bin -> ~/tools/x` still reads as a bin dir.
    let spelled_home = if path.starts_with(home) {
        home
    } else {
        &home_real
    };
    if !rel_ok(path, spelled_home) {
        return false;
    }
    use std::os::unix::fs::MetadataExt;
    let id = |p: &Path| std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    let on_path: Vec<PathBuf> = std::env::split_paths(path_var)
        .filter(|p| p.is_absolute())
        .map(|p| config::canonicalize_deepest(&p))
        .collect();
    let ids: Vec<_> = on_path.iter().filter_map(|p| id(p)).collect();
    // Inside a work tree, or a repo area itself.
    if looks_like_repo_area(&real)
        || real
            .ancestors()
            .take_while(|a| *a != home_real)
            .any(|a| a.join(".git").symlink_metadata().is_ok())
    {
        return false;
    }
    // A PATH dir inside the grant is as bad as the grant inside a PATH dir.
    !on_path.iter().any(|p| p.starts_with(&real))
        && !real
            .ancestors()
            .take_while(|a| *a != home_real)
            .any(|a| on_path.iter().any(|p| p == a) || id(a).is_some_and(|i| ids.contains(&i)))
}

/// Validate that a path is safe for interpolation into SBPL profile strings.
/// Returns an error if the path contains characters that could break or inject SBPL rules.
pub fn validate_sbpl_path(path: &Path) -> Result<(), String> {
    let s = path.to_string_lossy();
    for c in SBPL_UNSAFE_CHARS {
        if s.contains(*c) {
            return Err(format!(
                "Path contains unsafe character '{}' for sandbox profile: {s}\n\
                 This could be used for SBPL injection.",
                c.escape_default()
            ));
        }
    }
    Ok(())
}

// ── Protected paths inside writable roots ──────────────────────
//
// One list, three backends. Every backend reads the two tables below and
// chooses only how to enforce them; none of them decides *what* is on the
// list. Before this existed the same question — "which paths under a writable
// root must stay unwritable?" — was answered independently in the SBPL
// generator, in the bubblewrap ro-protect set, and (by omission) in Landlock,
// and they disagreed: #276 had to add `.agents/plugins` to two backends by
// hand, #240 found a bubblewrap mask naming a path that did not exist, and
// #207 found a deny list silently effective on macOS and silently ineffective
// on Linux. All three are the same defect.

/// How Linux enforces a [`Protected`] entry.
///
/// Landlock never enforces any of them: it is purely additive, so a write rule
/// on a tree cannot have a sub-path subtracted from it. Anything Linux does
/// enforce is enforced by the bubblewrap read-only overlay, which is only
/// present on hosts with user namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxCoverage {
    /// Bubblewrap re-binds the path read-only, restoring macOS parity when
    /// bubblewrap is available.
    Bwrap,
    /// Not enforced on Linux at all. The payload is the reason, so the gap is
    /// reviewable in one place rather than being an absence nobody can see.
    Gap(&'static str),
}

/// A path that must stay unwritable even though it sits inside a tree the
/// sandbox deliberately makes writable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protected {
    /// Path relative to the writable root ([`PROTECTED_IN_ROOT`]) or to the git
    /// directory ([`PROTECTED_IN_GITDIR`]) the entry hangs off.
    pub rel: &'static str,
    /// `true` → the whole subtree is protected; `false` → a single file.
    pub tree: bool,
    /// Also protect the same relative path under repositories nested *beneath*
    /// a writable root (#247). macOS expresses this with a regex; no other
    /// backend can express it at all.
    pub nested: bool,
    /// One-line rationale. macOS emits it as the SBPL section comment for
    /// [`PROTECTED_IN_ROOT`]; for [`PROTECTED_IN_GITDIR`] it is documentation
    /// only, since those share one section header per git directory.
    pub why: &'static str,
    pub linux: LinuxCoverage,
}

/// Protected paths relative to every writable root — the project directory and
/// every `allow.write` grant (#212). A granted sibling repo is a future
/// `--project-dir`, so it needs everything the project needs.
///
/// Paths *inside* a git directory live in [`PROTECTED_IN_GITDIR`] instead;
/// `<root>/.git` is one of the git directories every root contributes.
pub const PROTECTED_IN_ROOT: &[Protected] = &[
    // Submodule URLs are a supply-chain vector: `git submodule update` clones
    // whatever this file names.
    //
    // Nested since #313. The earlier rationale for stopping at the root — that a
    // nested repo's `.gitmodules` is only reachable through its own `.git/config`,
    // which is denied at every depth — does not hold: `git submodule update
    // --init` reads `.gitmodules` directly to seed that config. The nested flag is
    // macOS-only (no other backend can express "any depth"), so this costs nothing
    // on Linux, and on macOS it costs nothing new either: `git submodule add` in a
    // nested repo already fails on its `<gitdir>/config` write. The Linux position
    // is unchanged and stated below.
    Protected {
        rel: ".gitmodules",
        tree: false,
        nested: true,
        why: "Git submodule config — URLs are a supply-chain vector",
        linux: LinuxCoverage::Gap(
            "not in the bubblewrap ro-protect set. Exploiting a rewritten URL needs \
             a later `git submodule update`, and the bind would also have to skip \
             repos that have no `.gitmodules` yet, which is where `git submodule add` \
             writes it. Adding it would break that command on Linux, so the parity \
             gap is recorded rather than closed silently.",
        ),
    },
    // cplt's own config controls how relaxed the *next* session's sandbox is.
    // Writing it would let the agent prepare a permissive profile for itself.
    //
    // Nested since #313: with `allow.write = ["~/code"]`, `~/code/other-repo/
    // .cplt.toml` was writable, and a later `--project-dir ~/code/other-repo`
    // reads it. Repo config can only tighten, so this is not a route to a wider
    // sandbox — it is an agent steering a *later* run in a repository this run
    // was never pointed at. Same argument that made `.git/hooks` (#247) and
    // `.agents/plugins` (#276) nested.
    Protected {
        rel: ".cplt.toml",
        tree: false,
        nested: true,
        why: "Repo config — deny write to prevent sandbox tampering",
        linux: LinuxCoverage::Bwrap,
    },
    // #267: goose auto-spawns the MCP servers declared under `.agents/plugins/`,
    // so a manifest the agent writes in one session runs on the HOST the next
    // time the user starts an agent in this repo. Same class as `.git/hooks`,
    // and cross-agent: the payload fires whichever agent reads it.
    //
    // Scoped to `plugins/` rather than all of `.agents/` — the rest of that tree
    // is ordinary agent state with no auto-execution.
    Protected {
        rel: ".agents/plugins",
        tree: true,
        nested: true,
        why: "Plugin manifests — auto-spawned on the host next session",
        linux: LinuxCoverage::Bwrap,
    },
    // #339: `.github/hooks/*.json` is a documented Copilot CLI hook load path.
    // Same class as `.git/hooks` — a file the agent writes now that executes
    // later, outside the sandbox, in whichever repo the user opens next — but
    // strictly worse in three ways. It needs no grant at all, because it lives
    // in the project directory the sandbox makes writable by definition; a file
    // appearing under `.github/` is less conspicuous than one under `.git/`,
    // which most people never open; and it survives being committed and pushed,
    // so it can reach other people's checkouts rather than only the author's.
    //
    // Scoped to `hooks/`, not all of `.github/`: workflows, instruction files
    // and agent prompts there are ordinary repo content people edit routinely,
    // and CI execution is a different trust boundary. `hooks/` is the only
    // project-directory path Copilot loads and runs on the host.
    Protected {
        rel: ".github/hooks",
        tree: true,
        nested: true,
        why: "Copilot hook load path — runs unsandboxed on the next session in this repo",
        linux: LinuxCoverage::Bwrap,
    },
    // ── H-11: three more agents auto-execute from the project directory ──
    //
    // Same class as `.agents/plugins` (#267) and `.github/hooks` (#339): a file
    // or dir the agent writes now that runs unsandboxed on the HOST the next
    // time an agent opens this repo. Each path below was verified against the
    // upstream loader/config source, not a doc summary; where a claim could not
    // be confirmed the path was left out rather than protected on a guess.
    //
    // `nested`/Linux reminder (see the module header and `sandbox_landlock`):
    // Landlock enforces NONE of `PROTECTED_IN_ROOT` — on Linux the whole set is
    // carried by the bubblewrap read-only overlay alone, and only for `Bwrap`
    // entries. The `nested` regex ("this path at any depth") is macOS-only, and
    // bubblewrap binds only paths that EXIST at launch, so a not-yet-created one
    // is unprotected on Linux until it exists. Both are pre-existing properties
    // of this table, restated because two of these entries lean on `nested` to
    // reach a sub-path (`.claude/skills/*/.claude-plugin`, `.opencode/opencode.json`).

    // OpenCode. `config/plugin.ts` globs `{plugin,plugins}/*.{ts,js}` and
    // imports each, and `tool/registry.ts` globs `{tool,tools}/*.{js,ts}` and
    // `import()`s each at registry init (top-level module code runs), both under
    // every `.opencode` scan root (`config/paths.ts::directories`). So four
    // subdirs auto-execute at startup.
    //
    // SURGICAL, not a whole-`.opencode/` deny: `config.ts` writes into
    // `.opencode/` every run — `ensureGitignore` creates `.opencode/.gitignore`
    // and the background `npm install @opencode-ai/plugin` writes
    // `.opencode/{node_modules,package.json,*.lock}`. Denying the tree would
    // break OpenCode's own startup. The exec content lives only in these four
    // subdirs; the generated state at `.opencode/` root stays writable.
    Protected {
        rel: ".opencode/plugins",
        tree: true,
        nested: true,
        why: "OpenCode plugin dir (plural) — auto-loaded on the host next session",
        linux: LinuxCoverage::Bwrap,
    },
    Protected {
        rel: ".opencode/plugin",
        tree: true,
        nested: true,
        why: "OpenCode plugin dir (singular) — same `{plugin,plugins}` glob",
        linux: LinuxCoverage::Bwrap,
    },
    Protected {
        rel: ".opencode/tools",
        tree: true,
        nested: true,
        why: "OpenCode custom-tool dir (plural) — import()ed at registry init",
        linux: LinuxCoverage::Bwrap,
    },
    Protected {
        rel: ".opencode/tool",
        tree: true,
        nested: true,
        why: "OpenCode custom-tool dir (singular) — same `{tool,tools}` glob",
        linux: LinuxCoverage::Bwrap,
    },
    // `ConfigPaths.files` walks up from cwd loading a project-root
    // `opencode.json`/`opencode.jsonc`; both carry a `plugin` array (npm-installed
    // at startup), an `mcp` entry whose local `command` is spawned, and remote
    // `instructions` URLs — all with no trust prompt. Files, and the `nested`
    // regex also reaches the copy inside `.opencode/` (loaded by `config.ts`).
    Protected {
        rel: "opencode.json",
        tree: false,
        nested: true,
        why: "OpenCode root config — plugin array / mcp command / remote instructions",
        linux: LinuxCoverage::Bwrap,
    },
    Protected {
        rel: "opencode.jsonc",
        tree: false,
        nested: true,
        why: "OpenCode root config (jsonc) — same startup-exec surface",
        linux: LinuxCoverage::Bwrap,
    },
    // Claude Code runs the hooks declared in `<project>/.claude/settings.json`,
    // including `SessionStart`, which fires the moment a session opens in this
    // repo (code.claude.com/docs/en/hooks). A hook the agent plants there runs
    // unsandboxed on the next Claude session — same class as `.github/hooks`.
    //
    // A FILE, not a subtree: `.claude/` also holds session state Claude writes
    // every run (projects/, history, todos), so denying the directory would
    // break legitimate writes. Hooks live in `settings.json`, so that one file
    // is what is denied — the same precise scoping the HOST-side `~/.claude`
    // deny already uses (`Agent::host_persistence_denies`).
    Protected {
        rel: ".claude/settings.json",
        tree: false,
        nested: true,
        why: "Claude hook carrier — SessionStart etc. run unsandboxed next session",
        linux: LinuxCoverage::Bwrap,
    },
    // The project-local settings file is the same schema layered over
    // `settings.json` (code.claude.com/docs/en/settings: it is a full settings
    // file at the "project local" precedence level, and the hooks live-reload
    // covers "user, project, local, and managed settings"), so it carries the
    // same `hooks` and the same auto-exec. Denied as its own file for the same
    // reason `settings.json` is — `.claude/` stays writable for state.
    Protected {
        rel: ".claude/settings.local.json",
        tree: false,
        nested: true,
        why: "Claude local hook carrier — same auto-exec as settings.json",
        linux: LinuxCoverage::Bwrap,
    },
    // A `.claude-plugin/plugin.json` dropped in a `.claude/skills/<name>/` folder
    // promotes it to a plugin `<name>@skills-dir` that auto-loads next session
    // with no install step (code.claude.com/docs/en/plugins-reference), bundling
    // hooks/, .mcp.json, agents/, monitors/ and bin/ — all auto-run on load.
    // The manifest dir is the promotion gate and holds ONLY `plugin.json` (docs:
    // "Only plugin.json goes inside .claude-plugin/"), so denying it blocks the
    // plant without touching SKILL.md or any skill component authoring. Denied
    // wherever it appears, since it is a pure-manifest dir with no session state;
    // the `.claude/skills/*/.claude-plugin` case is reached by the `nested`
    // regex (macOS-only, per the reminder above). Project-scope skills-dir
    // plugins also gate on the workspace-trust dialog, which a `-p`/SDK session
    // does not show — the same headless-trust gap as `.mcp.json` below.
    Protected {
        rel: ".claude-plugin",
        tree: true,
        nested: true,
        why: "Claude skills-dir plugin manifest — promotes a skill to an auto-loaded plugin",
        linux: LinuxCoverage::Bwrap,
    },
    // `<project>/.mcp.json` auto-connects its MCP servers — spawning each local
    // `command` — with no prompt in `-p`/SDK/cloud sessions
    // (code.claude.com/docs/en/mcp); interactive sessions prompt first. A file
    // the agent plants that spawns a host process on the next headless run in
    // this repo. Protected (not merely documented like the writable `~/.claude.json`
    // residual): unlike that home file Claude rewrites constantly, project
    // `.mcp.json` is static, user/team-authored config Claude does not touch
    // mid-session — `claude mcp add --scope project` is the only writer, an
    // explicit command to run outside cplt like the other denied config here.
    Protected {
        rel: ".mcp.json",
        tree: false,
        nested: true,
        why: "Claude project MCP config — spawns server commands unprompted in headless sessions",
        linux: LinuxCoverage::Bwrap,
    },
    // Pi auto-discovers `<project>/.pi/extensions/` at startup and runs them
    // with full user permissions (pi.dev/docs/latest/security). A SUBTREE, not a
    // file: the loader takes `.ts` and `.js`, any `*/package.json` carrying a
    // `pi` field, and followed symlinks, so no single file shape covers it. The
    // rest of `.pi/` (skills, prompts, themes) is ordinary content and stays
    // writable. Pi is open source (MIT, github.com/earendil-works/pi; the npm
    // package ships readable `dist/` JS), so the loader can be checked rather
    // than guessed. This mirrors the decision this repo already made HOST-side,
    // where `~/.pi/agent` denies `extensions` and `settings.json` for exactly
    // these reasons (`Agent::host_persistence_denies`).
    Protected {
        rel: ".pi/extensions",
        tree: true,
        nested: true,
        why: "Pi extension dir — auto-discovered and run unsandboxed next session",
        linux: LinuxCoverage::Bwrap,
    },
    // `.pi/settings.json` names `packages` (npm/git-installed at startup once the
    // project is trusted) and `extensions` paths that can point anywhere, so the
    // file itself steers auto-execution even when `.pi/extensions/` is empty. A
    // file — the rest of `.pi/` stays writable. The HOST-side `~/.pi/agent/settings.json`
    // is already denied for this same reason; the project-side file was not.
    Protected {
        rel: ".pi/settings.json",
        tree: false,
        nested: true,
        why: "Pi project settings — packages install and extensions load on trust",
        linux: LinuxCoverage::Bwrap,
    },
];

/// Protected paths relative to a git directory.
///
/// The git directories are `<root>/.git` for every writable root (emitted even
/// for a root that is not a repo today, so a mid-session `git init` is covered),
/// plus a worktree's shared common dir and the resolved gitdir of any grant
/// whose repo data does not live at `<root>/.git` — a worktree, a bare repo, or
/// a grant pointing inside a repo (see `discover::git_dir_of`).
///
/// Pinning the git directory *itself* against rename and unlink is a mechanism,
/// not a path, so it stays with the backend that can express it (macOS
/// `file-write-unlink` / `file-write-data` on the directory entry).
pub const PROTECTED_IN_GITDIR: &[Protected] = &[
    // The primary persistence escape: a planted hook runs *unsandboxed* on the
    // user's next git operation, including one run outside cplt entirely.
    Protected {
        rel: "hooks",
        tree: true,
        nested: true,
        why: "hooks run unsandboxed on the user's next git operation",
        linux: LinuxCoverage::Bwrap,
    },
    // `core.hooksPath` redirects hooks to a writable directory, `url.*.insteadOf`
    // hijacks remotes, `include.path` loads arbitrary config.
    Protected {
        rel: "config",
        tree: false,
        nested: true,
        why: "core.hooksPath / url.insteadOf / include.path all redirect trust",
        linux: LinuxCoverage::Gap(
            "opt-in, not in this table. `sandbox.allow_git_config_write = false` \
             (written by `cplt config init`) adds a read-only bind in \
             `ro_protect_paths`; a config without the key keeps it writable so \
             in-session `git config` and `git remote` work. git removes its \
             `config.lock` when the rename fails, so no stale lock is left. \
             RESIDUAL where writable: `core.hooksPath` can redirect hooks away \
             from the read-only `hooks` bind. See SECURITY.md.",
        ),
    },
    // git reads `commondir` for ANY gitdir, not just worktrees, and its contents
    // become `git rev-parse --git-common-dir` — a value cplt feeds back into its
    // own profile as a read+write grant. A planted one points the next run's
    // grant at another repository. `discover::git_common_dir` rejects a steered
    // value at the source; this stops it being planted in the first place.
    Protected {
        rel: "commondir",
        tree: false,
        nested: true,
        why: "steers `git rev-parse --git-common-dir`, an input to cplt's own policy",
        linux: LinuxCoverage::Gap(
            "opt-in like `config`, not in this table: with \
             `sandbox.allow_git_config_write = false`, `host_run_paths` binds it \
             read-only and `create_missing_commondir` creates a missing one first, \
             except where the file would change the repository. \
             Otherwise it is writable, as `config` is. `discover::git_common_dir` \
             rejects a steered value at the source on every platform.",
        ),
    },
    // `modules/<name>/` is a full gitdir per submodule, with the same hooks and
    // config vectors one level down. The whole subtree is denied rather than
    // those two names: submodule gitdirs nest arbitrarily deep
    // (`modules/a/modules/b/...`) and SBPL subpaths have no wildcard. Nothing is
    // lost by being broad — `git submodule add` and `update --init` already fail
    // inside the sandbox, because both write `<gitdir>/config`.
    Protected {
        rel: "modules",
        tree: true,
        nested: true,
        why: "a full gitdir per submodule, same hooks and config vectors one level down",
        linux: LinuxCoverage::Gap(
            "not in the bubblewrap ro-protect set, and reaching it needs the same \
             `<gitdir>/config` write that is itself only denied on macOS.",
        ),
    },
    // GHSA-cm6f-3wjh-x9qx: `refs/remotes/<remote>/HEAD` is the symref that names
    // the branch `protect_default_branch_only` refuses pushes to. The gate bakes
    // that value in the parent at launch, so a rewrite cannot retarget the guard
    // *within* a session — but `cplt exec` is one launch per command, so a
    // rewrite that persists on disk retargets the guard on the NEXT launch, and
    // the push to the real default branch then sails through. Making the file
    // unwritable is what closes it across launches — but ONLY on the `files` ref
    // backend. On a repository created with `--ref-format=reftable` (git 2.45+)
    // this ref is not a file: it lives in the binary tables under
    // `.git/reftable/`, which has to stay writable, so this deny matches nothing
    // there. `gate_git` blocks the write form of `git symbolic-ref` on that ref
    // for exactly that reason; the two controls together are what close it on
    // both backends. (Note `packed-refs` is not a hole here: symbolic refs are
    // never packed, so on the files backend the loose `HEAD` always exists.)
    //
    // `refs/remotes` as a tree is not an option: `git fetch` has to keep writing
    // `refs/remotes/<remote>/<branch>`. Only the `HEAD` file inside each remote's
    // directory is denied, and the remote name is not known when the profile is
    // generated — hence the `*` component (see `rel_regex`).
    //
    // The deny on the leaf is not sufficient on its own: every ancestor of it
    // has to be unrenameable too, or the file is written at a path no rule names
    // and renamed back into place. See [`rel_ancestors`] for the exact sequence
    // and the two mechanisms that close it.
    //
    // Nothing legitimate writes it from inside a session: `git clone` and
    // `git remote set-head` write it, and neither runs against an existing
    // sandboxed repo. `git fetch` since 2.48 sets it when it is *missing*: that
    // write is denied, so the fetch prints `error: couldn't set
    // 'refs/remotes/origin/HEAD'` and then succeeds anyway — every
    // remote-tracking branch still updates, exit status still 0 (verified on git
    // 2.55). A repo in that state already refuses every push, because the guard
    // cannot tell the default branch from a feature one without that symref.
    Protected {
        rel: "refs/remotes/*/HEAD",
        tree: false,
        nested: true,
        why: "remote HEAD symref — names the branch the push guard protects, re-read at every launch",
        linux: LinuxCoverage::Bwrap,
    },
    // #341: a local, uncommitted gitignore. Nothing here executes, so this is a
    // lower bracket than `hooks` — what it is, is a *concealment* vector. Every
    // path `info/exclude` names disappears from `git status`, for the user and
    // for any tooling that shells out to git, and `git status` is the review
    // step people actually perform. It composes with `.github/hooks` (#339): a
    // hook planted in the working tree and hidden from `git status` is one the
    // user never sees appear.
    //
    // Nothing legitimate writes it from inside a session — git creates it once
    // from the template at `git init` and never touches it again — so the deny
    // is free. `.gitignore` in the working tree is deliberately not protected:
    // it is committed, so it shows up in a diff.
    //
    // The other route to the same concealment, `core.excludesFile`, is closed
    // by paths already denied: `<gitdir>/config` (denied at every depth on
    // macOS), and the user-level `~/.gitconfig` / `~/.gitconfig.local` /
    // `~/.config/git`, which are read-only exceptions in a home that is
    // write-denied by default.
    Protected {
        rel: "info/exclude",
        tree: false,
        nested: true,
        why: "local gitignore — hides whatever the agent plants from `git status`",
        linux: LinuxCoverage::Bwrap,
    },
    // #743, #747: the legacy remote formats. git still resolves a remote name
    // through `remotes/<name>` and `branches/<name>` when `.git/config` does not
    // define it, so a file planted here defines a remote with an agent-chosen URL
    // without touching the denied `config`, and host-side git picks it up after
    // the session. Nothing current writes either directory. On Linux with
    // Bubblewrap, existing directories are re-bound read-only (`--ro-bind`) and
    // missing ones inside an existing gitdir are shadowed with a read-only empty
    // tmpfs (`--tmpfs <dir> --remount-ro <dir>`).
    Protected {
        rel: "remotes",
        tree: true,
        nested: true,
        why: "legacy remote definitions — git resolves remote names through them",
        linux: LinuxCoverage::Bwrap,
    },
    Protected {
        rel: "branches",
        tree: true,
        nested: true,
        why: "legacy remote definitions — git resolves remote names through them",
        linux: LinuxCoverage::Bwrap,
    },
];

/// Escape the regex metacharacters that can still appear in a path.
///
/// `validate_sbpl_path` already rejects `"`, `(`, `)`, `;`, `\` and newlines, so
/// what is left is the set below. Without this a project directory like
/// `~/code/v1.0+rc` would compile to a rule matching more than it names.
pub fn escape_regex(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if matches!(
            c,
            '.' | '*' | '+' | '?' | '[' | ']' | '{' | '}' | '^' | '$' | '|'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The `nested: true` entries of a table, as a regex alternation.
///
/// macOS is the only backend that can protect repositories nested at unknown
/// depth beneath a writable root, and it does so with one regex per table. The
/// alternation is derived here rather than written out next to the regex, so it
/// cannot drift from the table the way it did before #247's comment had to
/// promise it "mirrors `emit_gitdir_denies` exactly".
///
/// Each name is passed through [`escape_regex`] first. Today's gitdir names are
/// all bare words, so the escaping is a no-op for them — but `.agents/plugins`
/// in [`PROTECTED_IN_ROOT`] is not, and an entry added later need not be. The
/// helper says "alternation", so it owes the caller a *regex*, not a list of
/// names that happens to look like one.
pub fn nested_alternation(set: &[Protected]) -> String {
    set.iter()
        .filter(|p| p.nested)
        .map(|p| rel_regex(p.rel))
        .collect::<Vec<_>>()
        .join("|")
}

/// A [`Protected::rel`] as a regex fragment, with `*` meaning "one path
/// component".
///
/// Every entry but one is a literal path, for which this is [`escape_regex`].
/// `refs/remotes/*/HEAD` is the exception: the remote's name is not known when
/// the profile is generated and cannot be, since `git remote add` can create one
/// mid-session. A wildcard component is the only shape that covers all of them,
/// and macOS is the only backend that can express it — bubblewrap binds the
/// concrete paths that exist at launch instead (`git_persistence_paths`), and
/// Landlock expresses nothing here at all.
pub fn rel_regex(rel: &str) -> String {
    rel.split('/')
        .map(|c| {
            if c == "*" {
                "[^/]+".to_string()
            } else {
                escape_regex(c)
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// True if `rel` needs [`rel_regex`] rather than a literal path rule.
pub fn rel_is_glob(rel: &str) -> bool {
    rel.split('/').any(|c| c == "*")
}

/// Every *proper ancestor* of a [`Protected::rel`], outermost first —
/// `refs`, `refs/remotes`, `refs/remotes/*` for `refs/remotes/*/HEAD`.
///
/// A path-shaped deny only holds while the path keeps denoting the object it
/// protects. `emit_gitdir_denies` already says that about the gitdir itself;
/// the same argument runs one level down and was missed. With
/// `refs/remotes/*/HEAD` denied but `refs/remotes` renameable, the deny is
/// walked around without ever touching a denied path (verified on macOS,
/// git 2.55):
///
/// ```text
/// mv .git/refs/remotes .git/x                       # no rule names it
/// > .git/x/origin/HEAD                              # not a denied path
/// mv .git/x .git/refs/remotes                       # the file is now live
/// ```
///
/// So every ancestor of a protected path is itself protected against rename
/// and unlink — on macOS with `file-write-unlink`, on Linux by making it a
/// bind mountpoint (`rename`/`rmdir` of a mountpoint is `EBUSY`).
pub fn rel_ancestors(rel: &str) -> Vec<&str> {
    rel.match_indices('/').map(|(i, _)| &rel[..i]).collect()
}

/// The proper ancestors of every entry in `set`, deduplicated, as a regex
/// alternation — the companion to [`nested_alternation`] for the rename half.
///
/// Not filtered by [`Protected::nested`]: every entry that has an ancestor
/// today is nested, and an extra alternative in the nested regex would only
/// deny a rename we did not need to allow.
pub fn ancestor_alternation(set: &[Protected]) -> String {
    let mut anc: Vec<&str> = set.iter().flat_map(|p| rel_ancestors(p.rel)).collect();
    anc.sort_unstable();
    anc.dedup();
    anc.iter()
        .map(|a| rel_regex(a))
        .collect::<Vec<_>>()
        .join("|")
}

// ── Execute rights inside a writable tree ──────────────────────────────────
//
// [`PROTECTED_IN_ROOT`] and [`PROTECTED_IN_GITDIR`] cover the other direction:
// persistence-vector paths that must stay unwritable inside a tree the sandbox
// makes writable. This table covers execute rights that overlap a writable
// tree — the write-then-exec pair `validate_exec_grants` refuses for
// `allow.exec` (#295) and that cplt itself creates in a handful of places.

/// A tree that is executable *and* writable, and the reason it stays that way.
///
/// Two rules keep the rest of the policy free of such pairs. On macOS every
/// `HOME_TOOL_DIRS` entry with `write && !process_exec` gets a compensating
/// `(deny process-exec)`, and since #243 so does every `allow.write` tree. On
/// Linux, Landlock's `EXECUTE` follows `process_exec` alone: it is checked only
/// on `execve()` (`file_open` with `FMODE_EXEC`) and has no hook for
/// `mmap(PROT_EXEC)`, which a dynamic loader reaches with `READ_FILE` alone —
/// so honouring `map_exec` as an `EXECUTE` right granted full execve to every
/// `write: true, map_exec: true` dependency store (`.cargo/registry`,
/// `.cargo/git`, `.m2`, `.nuget`, `go/pkg`, the pnpm stores) for a right none
/// of them needed.
///
/// What is left is this table: trees that really do run binaries out of
/// themselves. Each entry says why, and its [`LinuxCoverage`] says what
/// contains the write side there — for all of them, nothing does, because
/// Landlock cannot subtract a write grant from an ancestor and the bubblewrap
/// read-only bind that could is absent on hosts without user namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecInWritable {
    /// Home-relative tree.
    pub path: &'static str,
    /// macOS grants `process-exec` here too, so an `allow.write` covering the
    /// tree must not silently take it away. `false` means the execute right
    /// exists only on Linux, where it cannot be expressed more narrowly.
    pub macos: bool,
    pub why: &'static str,
    pub linux: LinuxCoverage,
}

/// The trees whose execute right survives sitting inside a writable one.
///
/// The Linux entries with `macos: false` are the ones #243 could not settle:
/// the fix was written and verified on macOS, where the tree is already
/// `process-exec`-denied, and neither Gradle nor .NET nor Kotlin/Native could
/// be run on a Linux host to show whether dropping `EXECUTE` breaks them. The
/// pre-existing right is kept rather than guessed away — a wrong carve-out
/// either reopens the hole or breaks every user of the tool, and the second is
/// invisible from a macOS checkout.
pub const EXEC_IN_WRITABLE: &[ExecInWritable] = &[
    // Gradle provisions toolchain JDKs into `~/.gradle/jdks` and execs them.
    // macOS emits the matching `(allow process-exec)` in
    // `emit_toolchain_exec` and takes the write back at the tail of the
    // profile in `emit_toolchain_write_deny`; Landlock has no way to do
    // the second half.
    ExecInWritable {
        path: ".gradle/jdks",
        macos: true,
        why: "Gradle toolchain JDKs — auto-provisioned and exec'd by the daemon",
        linux: LinuxCoverage::Gap(
            "none for write any more: ~/.gradle itself is read-only and only its cache \
             subdirs are writable (HOST_EXEC_TOOL_PATHS), so Landlock never grants write \
             here. Kept for the EXECUTE carve-out.",
        ),
    },
    // `bunx` resolves and runs packages straight out of the global install
    // cache that `bun install` writes, so the pair is the feature.
    ExecInWritable {
        path: ".bun/install",
        macos: true,
        why: "bunx runs packages out of the global install cache bun writes",
        linux: LinuxCoverage::Gap(
            "write+execute by design on both backends; recorded here so the pair is \
             reviewable rather than an absence. `.bun/bin`, the PATH-resolved half, is \
             write-denied separately.",
        ),
    },
    // pnpm downloads and runs packageManager-pinned versions from this cache.
    // Unlike `store/`, this unavoidable write+exec pair applies on macOS too.
    ExecInWritable {
        path: "Library/pnpm/package-manager-store",
        macos: true,
        why: "pnpm self-management downloads and runs packageManager-pinned versions",
        linux: LinuxCoverage::Gap(
            "write+execute is required for pnpm self-management on both backends; \
             it is an explicit, reviewable exception rather than an inherited parent grant.",
        ),
    },
    ExecInWritable {
        path: ".local/share/pnpm/package-manager-store",
        macos: true,
        why: "pnpm self-management downloads and runs packageManager-pinned versions",
        linux: LinuxCoverage::Gap(
            "write+execute is required for pnpm self-management on both backends; \
             it is an explicit, reviewable exception rather than an inherited parent grant.",
        ),
    },
    // The `.dotnet` HOME_TOOL_DIRS entry is `process_exec: false` because the
    // SDK normally lives in a system path. When it does not — `dotnet-install.sh`
    // puts it here — macOS re-grants execute through the configured
    // `dotnet_root`, and Landlock has no counterpart to that rule.
    ExecInWritable {
        path: ".dotnet",
        macos: false,
        why: "DOTNET_ROOT for dotnet-install.sh installs; macOS re-grants exec via \
              `dotnet_root`, Landlock has no equivalent rule",
        linux: LinuxCoverage::Gap(
            "not verified against a real .NET run (#243). Dropping EXECUTE here would \
             break every user who installed the SDK with dotnet-install.sh, and that \
             failure is not visible from a macOS checkout, so the pre-existing right is \
             kept until a Linux host can settle it.",
        ),
    },
    // Kotlin/Native downloads an LLVM toolchain into `~/.konan/dependencies`
    // and execs `clang++` from it at link time. Observed on macOS with K/N
    // 2.2.21 (#323): the link failed with EPERM until this was granted. Same
    // shape as `.gradle/jdks`: macOS grants exec and takes the write back.
    ExecInWritable {
        path: ".konan/dependencies",
        macos: true,
        why: "Kotlin/Native execs the LLVM toolchain it downloads into ~/.konan/dependencies",
        linux: LinuxCoverage::Gap(
            "Landlock cannot subtract the ~/.konan write grant from this subtree, so \
             it stays write+execute on Linux. macOS denies the write at the tail of \
             the profile instead.",
        ),
    },
    // Linux still keeps EXECUTE on the whole of `~/.konan`, as before #323.
    // macOS showed the toolchain runs from `dependencies/` only, so narrowing
    // Linux to that is the likely follow-up, but no Linux K/N build has been
    // run to confirm nothing else under `~/.konan` is exec'd there.
    ExecInWritable {
        path: ".konan",
        macos: false,
        why: "pre-#323 Linux grant, kept until a Linux K/N build confirms \
              ~/.konan/dependencies is the only subtree K/N execs from",
        linux: LinuxCoverage::Gap(
            "not verified against a real Kotlin/Native build on Linux (#243, #323). \
             Dropping EXECUTE outside dependencies/ could break K/N there, and that \
             failure is not visible from a macOS checkout.",
        ),
    },
];

/// Directories examined in total by [`repo_walk`], across all roots.
///
/// Public because the launch warning names it: a message with its own copy of
/// the number is a message that will one day be wrong.
pub(crate) const NESTED_SCAN_LIMIT: usize = 20_000;

/// What the session-end `.git` check (`audit::NestedGit`, #576) needs from
/// [`repo_walk`] beyond the repositories. Passing one also changes the walk;
/// see there.
#[derive(Default)]
pub(crate) struct WalkExtras {
    /// Every symlink met below the roots that leads to a directory or
    /// dangles. Not followed. A link to a file is left out: git does not run
    /// in one.
    pub(crate) links: Vec<PathBuf>,
    /// Directories the walk was not permitted to list: nothing below them was
    /// looked at, and `chmod` is how a session would hide something there.
    pub(crate) unreadable: Vec<PathBuf>,
    /// Directories whose listing failed for any other reason than
    /// `PermissionDenied` or `NotFound`.
    pub(crate) failed: Vec<PathBuf>,
}

/// Repositories nested below `roots`: the walk behind bubblewrap's `nested_repo_roots` (#498), with the depth left to the caller.
///
/// The session-end `.git` check (`audit::NestedGit`, #576) passes no depth
/// limit: a depth cut-off is a place to hide that nobody is told about, while
/// the directory budget is reported when it is hit.
///
/// `extras: None` is the bubblewrap walk, unchanged since #498: real
/// directories only, `SKIP` compared exactly, unreadable directories passed
/// over. It binds what it finds, and a bind onto a symlink fails the whole
/// wrapper (see `nested_repo_roots`).
///
/// `extras: Some` is the session-end check's walk. It also
/// - records every symlink that leads to a directory or dangles (and counts
///   it against the budget), and tests one that leads to a directory with
///   `is_repo`, following the link for that
///   test only, never descending: git run in `<root>/tools` obeys the config
///   of the repository `tools` points at, wherever that is;
/// - records directories it could not list, since `chmod` hides what is below;
/// - skips `.git` in any letter case (on a case-insensitive volume `.GIT` is
///   the gitdir), and `.tox`, `.nox` and `.direnv` too.
pub(crate) fn repo_walk(
    roots: &[&Path],
    max_depth: usize,
    is_repo: fn(&Path) -> bool,
    mut extras: Option<&mut WalkExtras>,
) -> (Vec<PathBuf>, bool) {
    /// Not descended into: thousands of entries, and a `.git` inside one is
    /// vendored rather than worked in. They are still *tested* for being a
    /// repository — `~/src/build` may well be a checkout — only not walked.
    const SKIP: &[&str] = &[
        ".git",
        "node_modules",
        "target",
        "vendor",
        "dist",
        ".venv",
        "venv",
        "__pycache__",
        ".gradle",
        ".terraform",
        ".next",
        ".cache",
    ];
    /// The audit walk's own additions, left out of the bubblewrap walk so
    /// that one stays as it was: tool-managed virtualenvs, full of symlinks
    /// out of the project that would each be reported.
    const AUDIT_SKIP: &[&str] = &[".tox", ".nox", ".direnv"];
    let audit = extras.is_some();

    let mut found: Vec<PathBuf> = Vec::new();
    let mut budget = NESTED_SCAN_LIMIT;
    let mut queue: std::collections::VecDeque<(PathBuf, usize)> =
        roots.iter().map(|r| ((*r).to_path_buf(), 0usize)).collect();

    while let Some((dir, depth)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                if let Some(x) = extras.as_deref_mut() {
                    match e.kind() {
                        std::io::ErrorKind::NotFound => {}
                        std::io::ErrorKind::PermissionDenied => x.unreadable.push(dir),
                        _ => x.failed.push(dir),
                    }
                }
                continue;
            }
        };
        // Sorted, so a truncated walk truncates the same way twice. An
        // unsorted `read_dir` would protect different repositories on different
        // launches of the same tree.
        // `(path, is a real directory)`; the other kind is a symlink.
        let mut dirs: Vec<(PathBuf, bool)> = entries
            .flatten()
            .filter_map(|e| {
                let t = e.file_type().ok()?;
                if t.is_dir() {
                    Some((e.path(), true))
                } else if audit
                    && t.is_symlink()
                    && std::fs::metadata(e.path()).map_or(true, |m| m.is_dir())
                {
                    Some((e.path(), false))
                } else {
                    None
                }
            })
            .collect();
        dirs.sort();

        for (path, real_dir) in dirs {
            if budget == 0 {
                return (dedup(found), true);
            }
            budget -= 1;
            if !real_dir {
                // A symlink: only reached with `extras`. Recorded, tested if it
                // leads to a directory, never descended into.
                if path.is_dir() && is_repo(&path) {
                    found.push(path.clone());
                }
                if let Some(x) = extras.as_deref_mut() {
                    x.links.push(path);
                }
                continue;
            }
            // `.git` as a directory or as a file both mean a repository is
            // here — but only the directory case is actually protected. A
            // worktree or submodule keeps its hooks in the shared gitdir
            // (`<super>/.git/modules/<name>/hooks`), which nothing resolves for
            // a NESTED repository, so `<repo>/.git/hooks` does not exist and
            // the bind is dropped downstream. A bare repository has no `.git`
            // at all and is not found by `dot_git_exists`. Both are recorded
            // as uncovered in SECURITY.md rather than claimed (#498 review).
            if is_repo(&path) {
                found.push(path.clone());
            }
            let skipped = path.file_name().is_some_and(|n| {
                let n = n.to_string_lossy();
                SKIP.contains(&n.as_ref())
                    || (audit
                        && (n.eq_ignore_ascii_case(".git") || AUDIT_SKIP.contains(&n.as_ref())))
            });
            if !skipped {
                queue.push_back((path, depth + 1));
            }
        }
    }
    (dedup(found), false)
}

/// `dir/.git` exists, following a symlink: bubblewrap's repository test,
/// exactly as #498 wrote it.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn dot_git_exists(dir: &Path) -> bool {
    dir.join(".git").exists()
}

/// `dir/.git` exists as a directory, file or symlink (not followed).
///
/// A lookup rather than a name comparison on purpose: it resolves `.git` the
/// way git itself does, so on a case-insensitive volume a `.GIT` is found
/// exactly when git would open it, and on a case-sensitive one it is not
/// (#576).
pub(crate) fn has_dot_git(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(".git")).is_ok()
}

/// [`has_dot_git`], or `dir` itself looks like a git directory: git's
/// discovery accepts one with no `.git` anywhere (`safe.bareRepository`
/// defaults to `all`) and obeys its `config` (#576).
///
/// Broader than git's own test (`is_git_directory` in `setup.c`), never
/// narrower: a `HEAD` of any kind — a dangling symlink to `refs/heads/main`
/// counts, which `Path::exists` would miss — plus either `objects` and `refs`
/// beside it, or a `commondir` file, which moves `objects`, `refs` and
/// `config` to another directory that need not be below the root at all.
///
/// A directory named `.git` (any case) is not counted as bare: it is reached
/// through its parent already, and counting it too would report the project's
/// own `.git` every time its config changes.
pub(crate) fn has_dot_git_or_is_bare(dir: &Path) -> bool {
    let is_dot_git = dir
        .file_name()
        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(".git"));
    has_dot_git(dir)
        || (!is_dot_git
            && std::fs::symlink_metadata(dir.join("HEAD")).is_ok()
            && ((dir.join("objects").exists() && dir.join("refs").exists())
                || std::fs::symlink_metadata(dir.join("commondir")).is_ok()))
}

/// Sort and deduplicate, so overlapping roots (a project inside an
/// `allow.write` grant) contribute one entry rather than two.
fn dedup(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    paths.sort();
    paths.dedup();
    paths
}

#[cfg(test)]
mod tests {
    /// The move hint is a pasteable shell line, names no path under cplt's
    /// state dir, and never echoes the variable's current value.
    #[test]
    fn env_dir_move_fix_is_a_pasteable_line() {
        let pnpm = super::env_dir_move_fix("PNPM_HOME");
        let want = if cfg!(target_os = "macos") {
            "export PNPM_HOME=\"$HOME/Library/pnpm\""
        } else {
            "export PNPM_HOME=\"$HOME/.local/share/pnpm\""
        };
        assert_eq!(pnpm, want);
        let home = std::path::Path::new("/Users/someone");
        let target = pnpm
            .split('"')
            .nth(1)
            .unwrap()
            .replace("$HOME", "/Users/someone");
        assert!(super::cplt_state_dir_grant(home, std::path::Path::new(&target)).is_none());
        assert!(!target.contains(".config"));
        let go = super::env_dir_move_fix("GOCACHE");
        assert!(
            go.contains("mise.toml") && go.ends_with("unset GOCACHE"),
            "{go}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn env_tool_dir_hint_refuses_dangling_persistence_link() {
        let home = tempfile::tempdir().unwrap();
        let h = std::fs::canonicalize(home.path()).unwrap();
        std::fs::create_dir_all(h.join("tools")).unwrap();
        std::os::unix::fs::symlink(h.join("tools/future-bin"), h.join("bin")).unwrap();
        let path_var = std::ffi::OsString::from(h.join("bin"));
        assert!(!env_tool_dir_hint_ok_with(&h, &h.join("tools"), &path_var));
        assert!(!env_tool_dir_hint_ok_with(
            &h,
            &h.join("tools/future-bin"),
            &path_var
        ));
        assert!(env_tool_dir_hint_ok_with(
            &h,
            &h.join("elsewhere"),
            &path_var
        ));
    }

    /// Every persistence or exec point the review found under the old
    /// deny-list (#1125) gets no paste-ready path; plain tool dirs do.
    #[cfg(unix)]
    #[test]
    fn env_tool_dir_hint_is_an_allow_list() {
        let home = tempfile::tempdir().unwrap();
        let h = std::fs::canonicalize(home.path()).unwrap();
        let none = std::ffi::OsString::new();
        for rel in [
            ".cargo/bin",
            "go/bin",
            ".npm-global/bin",
            ".bun/bin",
            ".deno/bin",
            ".volta/bin",
            ".krew/bin",
            ".pyenv/shims",
            ".rbenv/shims",
            ".asdf/shims",
            ".oh-my-zsh/custom",
            ".zsh",
            ".zfunc",
            ".vscode",
            ".vscode/extensions",
            ".cursor",
            ".claude",
            ".copilot",
            ".codex",
            ".githooks",
            ".git-templates/hooks",
            ".ipython/profile_default/startup",
            ".local/lib/python3.12/site-packages",
            "Library/Python/3.12/lib/python/site-packages",
            "Library/Keychains",
            "Library/Services",
            "Library/Scripts",
            "Library/Application Scripts",
            "Library/Mail",
            "Library/Mail/Messages",
            "Library/Safari",
            "Library/LaunchAgents",
            "Library/Mobile Documents",
            "Applications",
            "Documents",
            "Desktop/x",
            "Downloads",
            "iCloud Drive",
            "Dropbox/x",
            "bin",
            ".local/bin",
            ".config/x",
            "tools/autostart",
            "src/repo/.git",
            "Projects/x/.husky",
            "src/repo/.githooks",
            "code/node_modules/.bin",
            "work/.vscode",
            "src/repo/.github/workflows",
            "src/repo/.devcontainer",
            "tools/plugins",
            "tools/functions",
            "tools/completions",
            "tools/node_modules",
            "tools/conf.d",
            "tools/site-functions",
            "tools/pack",
            "OneDrive",
            "OneDrive - Nav/x",
            "Google Drive/x",
            "Sites",
            "src/repo",
            "src/repo/sub",
            "src/bare.git",
            "src",
            "",
        ] {
            if rel.starts_with("src/") || rel == "src" {
                std::fs::create_dir_all(h.join("src/repo/sub")).unwrap();
                std::fs::create_dir_all(h.join("src/repo/.git")).unwrap();
                let b = h.join("src/bare.git");
                std::fs::create_dir_all(b.join("objects")).unwrap();
                std::fs::create_dir_all(b.join("refs")).unwrap();
                std::fs::write(b.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            }
            assert!(
                !env_tool_dir_hint_ok_with(&h, &h.join(rel), &none),
                "~/{rel}"
            );
        }
        for abs in [
            "/opt/homebrew",
            "/opt/homebrew/bin",
            "/usr/local",
            "/usr/local/bin",
            "/Library/LaunchAgents",
            "/private/etc",
            "/Users/Shared",
            "/",
        ] {
            assert!(
                !env_tool_dir_hint_ok_with(&h, Path::new(abs), &none),
                "{abs}"
            );
        }
        // On PATH, or under a dir on PATH.
        std::fs::create_dir_all(h.join("tools/gobin/sub")).unwrap();
        let p = std::ffi::OsString::from(h.join("tools/gobin"));
        assert!(!env_tool_dir_hint_ok_with(&h, &h.join("tools/gobin"), &p));
        assert!(!env_tool_dir_hint_ok_with(
            &h,
            &h.join("tools/gobin/sub"),
            &p
        ));
        for rel in ["pnpm", "tools/gocache", "sdk/jdk-21"] {
            assert!(env_tool_dir_hint_ok_with(&h, &h.join(rel), &p), "~/{rel}");
        }
    }

    #[test]
    fn env_tool_dir_hint_refuses_project_repo_roots_and_their_ancestors() {
        let h = std::fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
        for d in ["work/proj/sub", "other/tool", "repos/r1", "pnpm"] {
            std::fs::create_dir_all(h.join(d)).unwrap();
        }
        let proj = h.join("work/proj");
        let repo = h.join("repos/r1");
        let roots: [&Path; 2] = [&proj, &repo];
        // Equal, ancestor, descendant of a root.
        for rel in ["work/proj", "work", "work/proj/sub", "repos/r1", "repos"] {
            assert!(!env_tool_dir_hint_ok(&h, &h.join(rel), &roots), "~/{rel}");
        }
        // Unrelated dirs still hint, whatever the cwd is.
        for rel in ["pnpm", "other/tool"] {
            assert!(env_tool_dir_hint_ok(&h, &h.join(rel), &roots), "~/{rel}");
        }
    }

    #[test]
    fn env_tool_dir_hint_refuses_deep_repo_layout_and_hit_bound() {
        let h = std::fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
        std::fs::create_dir_all(h.join("deep/github.com/org/repo/.git")).unwrap();
        std::fs::create_dir_all(h.join("clean/a/b/c")).unwrap();
        let none = std::ffi::OsString::new();
        assert!(!env_tool_dir_hint_ok_with(&h, &h.join("deep"), &none));
        assert!(env_tool_dir_hint_ok_with(&h, &h.join("clean"), &none));
        // A symlink to a repo is not followed, so it is no repo area.
        std::os::unix::fs::symlink(h.join("deep"), h.join("clean/a/link")).unwrap();
        assert!(env_tool_dir_hint_ok_with(&h, &h.join("clean"), &none));
        // Over the entry cap: fail closed.
        let big = h.join("big");
        std::fs::create_dir_all(&big).unwrap();
        for i in 0..=REPO_SCAN_MAX_ENTRIES {
            std::fs::create_dir(big.join(format!("d{i}"))).unwrap();
        }
        assert!(!env_tool_dir_hint_ok_with(&h, &big, &none));
    }

    #[test]
    fn env_tool_dir_hint_refuses_unreadable_dir() {
        use std::os::unix::fs::PermissionsExt;
        let h = std::fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
        let d = h.join("locked");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o000)).unwrap();
        let denied = std::fs::read_dir(&d).is_err(); // false when running as root
        let none = std::ffi::OsString::new();
        let ok = env_tool_dir_hint_ok_with(&h, &d, &none);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!denied || !ok);
    }

    #[cfg(unix)]
    #[test]
    fn env_tool_dir_hint_refuses_non_utf8_path() {
        use std::os::unix::ffi::OsStrExt;
        let h = std::fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
        let bad = h.join(std::ffi::OsStr::from_bytes(b"t\xffools"));
        assert!(!env_tool_dir_hint_ok(&h, &bad, &[]));
    }

    #[test]
    fn writable_app_dir_roots_refuse_symlinks() {
        let home = std::fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
        let elsewhere = home.join(".config/othertool");
        std::fs::create_dir_all(&elsewhere).unwrap();
        for root in APP_DIRS.iter().flat_map(|d| d.write_paths(&home)) {
            if !root.starts_with(&home) {
                continue;
            }
            assert_eq!(
                refused_writable_app_root(&home, &root),
                None,
                "{}",
                root.display()
            );
            std::fs::create_dir_all(root.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&elsewhere, &root).unwrap();
            assert_eq!(
                refused_writable_app_root(&home, &root),
                Some(elsewhere.clone()),
                "{}",
                root.display()
            );
        }
        // A symlinked parent below $HOME moves the root just the same.
        let h2 = std::fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
        std::fs::create_dir_all(h2.join("real")).unwrap();
        std::os::unix::fs::symlink(h2.join("real"), h2.join(".cache")).unwrap();
        assert!(refused_writable_app_root(&h2, &h2.join(".cache/uv")).is_some());
    }

    #[test]
    fn writable_app_root_rule_path_does_not_follow_a_swapped_link() {
        let home = std::fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
        let root = home.join(".cache/uv");
        std::fs::create_dir_all(&root).unwrap();
        assert_eq!(writable_app_root_rule_path(&home, &root), root);
        // Swapped for a link after the check: the rule still names the link,
        // which the no-symlink open then refuses.
        std::fs::remove_dir(&root).unwrap();
        std::fs::create_dir_all(home.join(".config/autostart")).unwrap();
        std::os::unix::fs::symlink(home.join(".config/autostart"), &root).unwrap();
        assert_eq!(writable_app_root_rule_path(&home, &root), root);
    }

    #[test]
    fn uv_data_dir_is_read_only_cache_writable() {
        crate::with_env_lock_no_xdg(|| {
            let home = Path::new("/h");
            let uv = APP_DIRS.iter().find(|d| d.application == "uv").unwrap();
            let w = uv.write_paths(home);
            assert!(w.contains(&home.join(".cache/uv")));
            assert!(!w.iter().any(|p| p.ends_with("share/uv")), "{w:?}");
        });
    }

    #[test]
    fn host_exec_tool_paths_cover_every_writable_tool_dir() {
        // The APP_DIRS rows resolve through XDG_*.
        crate::with_env_lock_no_xdg(host_exec_tool_paths_cover_every_writable_tool_dir_inner);
    }

    fn host_exec_tool_paths_cover_every_writable_tool_dir_inner() {
        let under = |p: &str, root: &str| p == root || p.starts_with(&format!("{root}/"));
        let writable: Vec<&str> = HOME_TOOL_DIRS
            .iter()
            .filter(|d| d.write)
            .map(|d| d.path)
            .collect();
        for w in &writable {
            assert!(
                HOST_EXEC_TOOL_PATHS
                    .iter()
                    .any(|r| under(r.path, w) || under(w, r.path)),
                "writable tool dir {w} has no HOST_EXEC_TOOL_PATHS row"
            );
        }
        for r in HOST_EXEC_TOOL_PATHS {
            let granted = writable.iter().any(|w| under(r.path, w));
            match r.handling {
                HostExec::ReadOnly => assert!(!granted, "{} is host-executed but writable", r.path),
                HostExec::Gap(_) => assert!(granted, "{} is a stale gap: not writable", r.path),
                HostExec::Keyed(_) => {
                    assert!(granted, "{} is keyed but not writable", r.path);
                    let twin = READONLY_HOST_TOOL_TWINS.iter().any(|t| t.path == r.path);
                    let overlay = HOST_TOOL_RO_OVERLAYS.contains(&r.path);
                    assert!(
                        twin ^ overlay,
                        "{} keyed but the key does not cover it",
                        r.path
                    );
                }
            }
        }
        for t in READONLY_HOST_TOOL_TWINS {
            let orig = HOME_TOOL_DIRS.iter().find(|d| d.path == t.path).unwrap();
            assert!(orig.write && !t.write, "{}", t.path);
            assert_eq!(
                (orig.map_exec, orig.process_exec),
                (t.map_exec, t.process_exec)
            );
        }
        for a in APP_DIRS {
            for k in a.write {
                assert!(
                    HOST_EXEC_APP_DIRS
                        .iter()
                        .any(|r| r.application == a.application
                            && r.kinds.contains(k)
                            && !matches!(r.handling, HostExec::ReadOnly)),
                    "writable app dir {} {k:?} has no HOST_EXEC_APP_DIRS row",
                    a.application
                );
            }
        }
        let home = tempfile::tempdir().unwrap();
        let overlays = host_tool_ro_overlays(home.path(), true);
        for r in HOST_EXEC_APP_DIRS {
            let a = APP_DIRS
                .iter()
                .find(|a| a.application == r.application)
                .unwrap();
            match r.handling {
                HostExec::ReadOnly => {
                    for k in r.kinds {
                        assert!(
                            !a.write.contains(k),
                            "{} {k:?} is host-executed but writable",
                            r.application
                        );
                    }
                }
                HostExec::Keyed(_) => {
                    let paths: Vec<PathBuf> = r
                        .kinds
                        .iter()
                        .filter_map(|k| {
                            k.resolve(a.qualifier, a.organization, a.application, home.path())
                        })
                        .collect();
                    assert!(
                        !paths.is_empty(),
                        "{} {:?} is keyed but resolves to no overlay path",
                        r.application,
                        r.kinds
                    );
                    for p in &paths {
                        assert!(
                            overlays.contains(p),
                            "{} overlay {} missing from host_tool_ro_overlays",
                            r.application,
                            p.display()
                        );
                    }
                }
                HostExec::Gap(_) => {}
            }
        }
        for o in HOST_TOOL_RO_OVERLAYS {
            assert!(
                HOST_EXEC_TOOL_PATHS
                    .iter()
                    .any(|r| r.path == *o && matches!(r.handling, HostExec::Keyed(_))),
                "{o} has no Keyed row"
            );
        }
    }

    #[test]
    fn readonly_host_tool_paths_swaps_only_the_twins() {
        let home = Path::new("/h");
        let mut dirs: Vec<ResolvedToolDir> = HOME_TOOL_DIRS
            .iter()
            .map(|d| d.resolve(home, &[]))
            .collect();
        apply_readonly_host_tool_paths(&mut dirs);
        for (d, orig) in dirs.iter().zip(HOME_TOOL_DIRS) {
            let twin = READONLY_HOST_TOOL_TWINS.iter().any(|t| t.path == orig.path);
            assert_eq!(d.dir.write, orig.write && !twin, "{}", orig.path);
        }
        assert!(host_tool_ro_overlays(home, false).is_empty());
        let on = host_tool_ro_overlays(home, true);
        assert!(
            HOST_TOOL_RO_OVERLAYS
                .iter()
                .all(|p| on.contains(&home.join(p))),
            "{on:?}"
        );
    }

    #[test]
    fn wrapper_lock_files_takes_plain_lck_files_only() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("gradle-8.14-bin/abc");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("gradle-8.14-bin.zip.lck"), "").unwrap();
        std::fs::write(d.join("gradle-8.14-bin.zip.ok"), "").unwrap();
        std::fs::write(tmp.path().join("x"), "").unwrap();
        std::os::unix::fs::symlink(tmp.path().join("x"), d.join("link.lck")).unwrap();
        crate::untrusted::tests::mkfifo(&d.join("fifo.lck"));
        // A hard link to a file elsewhere is not a lock file of this tree.
        std::fs::hard_link(tmp.path().join("x"), d.join("hard.lck")).unwrap();
        assert_eq!(
            wrapper_lock_files(tmp.path()),
            [d.join("gradle-8.14-bin.zip.lck")]
        );
    }

    /// Lock grants are classified by path shape, so a lock replaced by a
    /// directory after the probe is still a file grant.
    #[test]
    fn readonly_wrapper_lock_path_is_shape_only() {
        let home = Path::new("/h");
        let mut dirs: Vec<ResolvedToolDir> = HOME_TOOL_DIRS
            .iter()
            .map(|d| d.resolve(home, &[]))
            .collect();
        let lock = Path::new("/h/.gradle/wrapper/dists/gradle-8/abc/gradle-8.zip.lck");
        assert!(
            !is_readonly_wrapper_lock_path(&dirs, lock),
            "key off: twin writable"
        );
        apply_readonly_host_tool_paths(&mut dirs);
        assert!(is_readonly_wrapper_lock_path(&dirs, lock));
        for other in [
            "/h/.gradle/wrapper/dists/gradle-8/abc/x.zip",
            "/h/.gradle/wrapper/dists/gradle-8/x.lck",
            "/h/.gradle/caches/a/b/x.lck",
        ] {
            assert!(
                !is_readonly_wrapper_lock_path(&dirs, Path::new(other)),
                "{other}"
            );
        }
    }

    /// An app-dir overlay under an external `XDG_CACHE_HOME` that is a
    /// symlink is reported with its target, so its target is denied too.
    #[test]
    fn host_tool_ro_overlay_links_follow_external_xdg_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (home, xdg) = (root.join("home"), root.join("work/cache"));
        std::fs::create_dir_all(home.join(".cache/uv-real")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::os::unix::fs::symlink(home.join(".cache/uv-real"), xdg.join("uv")).unwrap();
        crate::with_env_lock_no_xdg(|| {
            temp_env::with_var("XDG_CACHE_HOME", Some(&xdg), || {
                assert!(
                    host_tool_ro_overlay_links(&home)
                        .contains(&(xdg.join("uv"), home.join(".cache/uv-real"))),
                    "{:?}",
                    host_tool_ro_overlay_links(&home)
                );
                assert!(host_tool_ro_overlays(&home, true).contains(&home.join(".cache/uv-real")));
            });
        });
    }

    /// With `sandbox.readonly_host_tool_paths` on, an env tool dir at, under
    /// or above a read-only twin or overlay is refused; a sibling is not.
    #[test]
    fn env_tool_path_readonly_host_matches_twins_and_overlays() {
        let tmp = tempfile::tempdir().unwrap();
        let h = std::fs::canonicalize(tmp.path()).unwrap();
        for d in [
            ".gradle/wrapper/dists",
            ".gradle/caches",
            ".konan",
            ".cache/pre-commit",
            ".cache/pip",
            ".nuget",
        ] {
            std::fs::create_dir_all(h.join(d)).unwrap();
        }
        let hit = |rel: &str| env_tool_path_readonly_host(&h, &h.join(rel));
        assert_eq!(hit(".gradle/wrapper"), Some(h.join(".gradle/wrapper")));
        assert_eq!(
            hit(".gradle/wrapper/dists"),
            Some(h.join(".gradle/wrapper"))
        );
        assert_eq!(hit(".konan"), Some(h.join(".konan")));
        assert_eq!(hit(".cache/pre-commit"), Some(h.join(".cache/pre-commit")));
        assert_eq!(hit(".cache"), Some(h.join(".cache/pre-commit")));
        // `~/.nuget/NuGet` is absent: `~/.nuget` would contain it once created.
        assert!(hit(".nuget").is_some());
        assert_eq!(hit(".gradle/caches"), None);
        assert_eq!(hit(".cache/pip"), None);
    }

    #[test]
    fn gradle_loopback_hint_fires_only_for_gradle_without_localhost() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        assert_eq!(gradle_loopback_hint(p, false, false), None);
        // A dangling symlink still marks the project: names only, no read.
        std::os::unix::fs::symlink(p.join("missing"), p.join("gradlew")).unwrap();
        let hint = gradle_loopback_hint(p, false, false).unwrap();
        assert!(hint.contains("cplt config set --local sandbox.allow_localhost_any true"));
        assert!(hint.contains("allow_localhost_any = true"));
        assert!(hint.contains("--allow-localhost-any"));
        assert_eq!(gradle_loopback_hint(p, true, false), None);
        assert!(
            gradle_loopback_hint(p, false, true)
                .unwrap()
                .contains("proxy.forced")
        );
    }

    #[test]
    fn missing_wrapper_dist_hint_names_the_version_only_when_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let (p, g, m) = (
            tmp.path().join("p"),
            tmp.path().join("g"),
            tmp.path().join("m"),
        );
        std::fs::create_dir_all(p.join("gradle/wrapper")).unwrap();
        std::fs::create_dir_all(p.join(".mvn/wrapper")).unwrap();
        std::fs::write(
            p.join("gradle/wrapper/gradle-wrapper.properties"),
            "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.14-bin.zip\n",
        )
        .unwrap();
        // A FIFO must not block the launch.
        let fifo = p.join(".mvn/wrapper/maven-wrapper.properties");
        crate::untrusted::tests::mkfifo(&fifo);
        assert_eq!(
            missing_wrapper_dist_hint(&p, &g, &m),
            ["run ./gradlew --version once outside cplt to download Gradle 8.14"]
        );
        std::fs::remove_file(&fifo).unwrap();
        std::fs::write(
            &fifo,
            "distributionUrl = https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip",
        )
        .unwrap();
        std::fs::create_dir_all(g.join("wrapper/dists/gradle-8.14-bin")).unwrap();
        assert_eq!(
            missing_wrapper_dist_hint(&p, &g, &m),
            ["run ./mvnw --version once outside cplt to download Maven 3.9.9"]
        );
        // A symlinked properties file is not followed.
        std::fs::remove_file(&fifo).unwrap();
        std::os::unix::fs::symlink(p.join("gradle/wrapper/gradle-wrapper.properties"), &fifo)
            .unwrap();
        assert!(missing_wrapper_dist_hint(&p, &g, &m).is_empty());
    }

    #[test]
    fn gradle_and_maven_write_grants_are_cache_subdirs_only() {
        let writable = |prefix: &str| -> Vec<&str> {
            HOME_TOOL_DIRS
                .iter()
                .filter(|d| {
                    d.write && (d.path == prefix || d.path.starts_with(&format!("{prefix}/")))
                })
                .map(|d| d.path)
                .collect()
        };
        assert_eq!(
            writable(".gradle"),
            [
                ".gradle/caches",
                ".gradle/wrapper",
                ".gradle/native",
                ".gradle/.tmp",
                ".gradle/notifications",
                ".gradle/workers"
            ]
        );
        assert_eq!(writable(".m2"), [".m2/repository", ".m2/wrapper"]);
        assert_eq!(writable(".yarn"), [".yarn/berry"]);
    }

    #[test]
    fn gradle_daemon_dirs_cover_a_relocated_user_home() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let default = home.join(".gradle/daemon");
        assert_eq!(
            gradle_daemon_dirs_in(&home, &home.join(".gradle")),
            std::slice::from_ref(&default)
        );
        // A link back to the default is not a second directory.
        std::fs::create_dir(home.join(".gradle")).unwrap();
        std::os::unix::fs::symlink(home.join(".gradle"), home.join("link")).unwrap();
        assert_eq!(
            gradle_daemon_dirs_in(&home, &home.join("link")),
            std::slice::from_ref(&default)
        );
        assert_eq!(
            gradle_daemon_dirs_in(&home, &home.join("other")),
            [default, home.join("other/daemon")]
        );
    }

    #[test]
    fn gradle_home_warning_covers_every_writable_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        for d in ["project", "repo", "granted", "outside", ".gradle"] {
            std::fs::create_dir(home.join(d)).unwrap();
        }
        let link = |to: &str, at: &str| {
            std::os::unix::fs::symlink(home.join(to), home.join(at)).unwrap();
        };
        link("project", "into-project");
        link("outside", "project/out");
        link("project/out", "via-project");
        let roots = ["project", "repo", "granted"].map(|d| home.join(d));
        let warn = |p: &Path| gradle_home_writable_warning_in(&home, p, &roots, &[]);
        for (value, named) in [
            ("project/.gradle-home", "project/.gradle-home"),
            ("project", "project"),
            ("repo/g", "repo/g"),
            ("granted/g", "granted/g"),
            ("into-project/g", "project/g"),
            ("project/out", "project/out"),
            ("project/out/g", "project/out"),
            ("project/out/", "project/out"),
            ("via-project", "project/out"),
            ("via-project/g", "project/out"),
        ] {
            let line = warn(&home.join(value)).unwrap_or_else(|| panic!("{value}: no warning"));
            let named = format!("uses {},", home.join(named).display());
            assert!(line.contains(&named), "{value}: {line}");
            assert!(line.contains("Unset it to use ~/.gradle"), "{line}");
        }
        for value in [
            "outside/g",
            "project/../outside/g",
            "project-2/g",
            ".gradle",
        ] {
            assert_eq!(warn(&home.join(value)), None, "{value}");
        }
        // The default stays silent under a grant on it.
        let grant = [home.join(".gradle")];
        assert_eq!(
            gradle_home_writable_warning_in(&home, &home.join(".gradle"), &grant, &[]),
            None
        );
        // A linked spelling of the writable folder is the same folder.
        let linked = [home.join("into-project")];
        assert!(
            gradle_home_writable_warning_in(&home, &home.join("project/g"), &linked, &[]).is_some()
        );
        // Control characters in a folder name do not reach the terminal.
        assert!(
            !warn(&home.join("project/\u{1b}[2J"))
                .unwrap()
                .contains('\u{1b}')
        );
    }

    /// A deny on the folder, or on a parent, means the agent cannot write there.
    /// A deny inside it leaves the rest writable, and a link in the project can
    /// be replaced whatever its target is.
    #[test]
    fn gradle_home_warning_is_silent_under_a_deny() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(home.join("project/g/init.d")).unwrap();
        std::fs::create_dir(home.join("outside")).unwrap();
        std::os::unix::fs::symlink(home.join("outside"), home.join("project/out")).unwrap();
        for (value, deny, warns) in [
            ("project/g", "project/g", false),
            ("project/g/sub", "project/g", false),
            ("project/g", "project/g/init.d", true),
            ("project/g", "project/other", true),
            ("project/out", "outside", true),
        ] {
            let line = gradle_home_writable_warning_in(
                &home,
                &home.join(value),
                &[home.join("project")],
                &[home.join(deny)],
            );
            assert_eq!(line.is_some(), warns, "{value}, deny {deny}: {line:?}");
        }
    }

    #[test]
    fn gradle_home_warning_covers_default_writable_home_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let tool_dirs: Vec<ResolvedToolDir> = HOME_TOOL_DIRS
            .iter()
            .filter(|d| [".cache", ".gradle", ".gradle/caches"].contains(&d.path))
            .map(|d| d.resolve(&home, &[]))
            .collect();
        assert_eq!(tool_dirs.len(), 3);
        crate::with_env_lock_no_xdg(|| {
            for (value, warns) in [(".cache/gradle", true), (".gradle/other", false)] {
                temp_env::with_var("GRADLE_USER_HOME", Some(home.join(value)), || {
                    let line = gradle_home_writable_warning(&home, &[], &tool_dirs, &[]);
                    assert_eq!(line.is_some(), warns, "{value}: {line:?}");
                });
            }
            // The system temp dir is not one of them.
            temp_env::with_var("GRADLE_USER_HOME", Some("/tmp/gradle-home"), || {
                assert_eq!(
                    gradle_home_writable_warning(&home, &[], &tool_dirs, &[]),
                    None
                );
            });
        });
    }

    #[test]
    fn gradle_home_warning_reads_the_environment() {
        let home = tempfile::tempdir().unwrap();
        // A relative value counts from the launch directory.
        let cwd = [std::env::current_dir().unwrap()];
        crate::with_env_lock_no_xdg(|| {
            for (value, warns) in [
                (Some("gradle-home"), true),
                (Some(""), false),
                (None, false),
            ] {
                temp_env::with_var("GRADLE_USER_HOME", value, || {
                    let line = gradle_home_writable_warning(home.path(), &cwd, &[], &[]);
                    assert_eq!(line.is_some(), warns, "{value:?}: {line:?}");
                });
            }
        });
    }

    /// Bubblewrap masks only what exists, so a launch makes the directory, but
    /// never the relocated user home itself.
    #[test]
    fn ensure_split_tool_dirs_creates_the_gradle_daemon_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let guh = home.join("guh");
        crate::with_env_lock_no_xdg(|| {
            temp_env::with_var("GRADLE_USER_HOME", Some(&guh), || {
                ensure_split_tool_dirs(&home, false);
                assert!(home.join(".gradle/daemon").is_dir());
                assert!(!guh.exists());
                std::fs::create_dir(&guh).unwrap();
                ensure_split_tool_dirs(&home, false);
                assert!(guh.join("daemon").is_dir());
            });
        });
    }

    /// `cplt check` lists what a launch would create, writing nothing (#1227).
    #[test]
    fn missing_split_tool_dirs_lists_what_ensure_creates_without_creating() {
        crate::with_env_lock_no_xdg(|| {
            for ro in [false, true] {
                let tmp = tempfile::tempdir().unwrap();
                let home = tmp.path().canonicalize().unwrap();
                let h = home.as_path();
                std::fs::create_dir(h.join(".gradle")).unwrap();
                let missing = missing_split_tool_dirs(h, ro);
                assert!(missing.iter().any(|p| p == &h.join(".m2/repository")));
                assert!(missing.iter().all(|p| !p.exists()), "dry run created a dir");
                ensure_split_tool_dirs(h, ro);
                for p in &missing {
                    assert!(p.is_dir(), "listed but not created: {}", p.display());
                }
                assert!(missing_split_tool_dirs(h, ro).is_empty());
            }
        });
    }

    #[test]
    fn host_tool_ro_overlays_unenforced_warning_names_every_path() {
        assert!(host_tool_ro_overlays_unenforced_warning(&[]).is_none());
        let home = Path::new("/home/u");
        let paths = host_tool_ro_overlays(home, true);
        assert!(!paths.is_empty());
        let w = host_tool_ro_overlays_unenforced_warning(&paths).expect("warns");
        for p in &paths {
            assert!(w.contains(&*p.to_string_lossy()), "{} missing", p.display());
        }
        assert!(host_tool_ro_overlays(home, false).is_empty());
    }

    #[test]
    fn ensure_split_tool_dirs_does_not_follow_symlinked_parents() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let home = root.join("home");
        let target = root.join("target");
        let xdg = root.join("linked-xdg");
        std::fs::create_dir(&home).unwrap();
        std::fs::create_dir_all(target.join("share")).unwrap();
        for link in [home.join(".nuget"), home.join(".gradle"), xdg.clone()] {
            std::os::unix::fs::symlink(&target, link).unwrap();
        }
        let data = xdg.join("share");
        temp_env::with_vars(
            [
                ("HOME", Some(home.as_os_str())),
                ("XDG_CACHE_HOME", Some(home.join(".cache").as_os_str())),
                ("XDG_DATA_HOME", Some(data.as_os_str())),
            ],
            || {
                let missing = missing_split_tool_dirs(&home, true);
                ensure_split_tool_dirs(&home, true);
                let mut entries = std::fs::read_dir(&target).unwrap();
                assert_eq!(entries.next().unwrap().unwrap().file_name(), "share");
                assert!(entries.next().is_none());
                assert!(
                    std::fs::read_dir(target.join("share"))
                        .unwrap()
                        .next()
                        .is_none()
                );
                for dir in [home.join(".gradle"), home.join(".nuget"), data.clone()] {
                    assert!(
                        !missing.iter().any(|p| p.starts_with(&dir)),
                        "{}",
                        dir.display()
                    );
                }
            },
        );
    }

    #[test]
    fn ensure_split_tool_dirs_creates_children_of_existing_roots_only() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let h = home.as_path();
        std::fs::create_dir(h.join(".gradle")).unwrap();
        // A symlink planted where a child goes is left alone, not followed.
        std::fs::create_dir(h.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(h.join("elsewhere/x"), h.join(".gradle/daemon")).unwrap();
        ensure_split_tool_dirs(h, false);
        assert!(h.join(".gradle/caches").is_dir());
        assert!(h.join(".gradle/wrapper").is_dir());
        assert!(!h.join("elsewhere/x").exists());
        // A read-only root with writable children is created; a writable
        // root without them is not.
        assert!(h.join(".m2/repository").is_dir());
        assert!(!h.join(".nuget").exists());
        // With the key on, overlay roots are created so they get pinned.
        crate::with_env_lock_no_xdg(|| {
            ensure_split_tool_dirs(h, true);
            for p in host_tool_ro_overlay_paths(h) {
                assert!(p.is_dir(), "{}", p.display());
            }
        });
    }
    /// The pinned-state line touches no state file before validation: a
    /// planted symlink or FIFO there must not be written to or block.
    #[test]
    fn state_pinned_report_defers_all_state_access() {
        let home = tempfile::tempdir().unwrap();
        report_state_pinned(Path::new("/x/cplt"), Path::new("/x"));
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
        crate::with_env_lock_no_xdg(|| flush_state_pinned(home.path(), Path::new("/p"))).unwrap();
        assert!(STATE_PINNED_LINE.lock().unwrap().is_none(), "flushed once");
    }

    /// `--allow-rootless-docker` (#782) lifts the runtime-dir sockets only;
    /// every rootful, Desktop and colima mask stays. Off and All are unchanged.
    #[test]
    fn rootless_docker_lifts_only_the_rootless_masks() {
        let home = Path::new("/fake/user");
        let xdg = Path::new("/run/xdg/1000");
        let masks = |d| socket_mask_paths(home, 1000, Some(xdg), d);
        let rootless = masks(DockerAccess::Rootless);
        for kept in [
            "/run/docker.sock",
            "/var/run/docker.sock",
            "/run/podman",
            "/fake/user/.docker/desktop/docker.sock",
            "/run/user/1000/bus",
            "/run/WSL",
        ] {
            assert!(
                rootless.contains(&PathBuf::from(kept)),
                "{kept} must stay masked"
            );
        }
        for lifted in linux_rootless_socket_paths(home, 1000, Some(xdg)) {
            assert!(
                !rootless.contains(&lifted),
                "{} must be lifted",
                lifted.display()
            );
        }
        let off = masks(DockerAccess::Off);
        let all = masks(DockerAccess::All);
        assert_eq!(off.len(), rootless.len() + 4);
        assert_eq!(
            all.len(),
            off.len() - linux_docker_socket_paths(home, 1000, Some(xdg)).len()
        );
        assert_eq!(DockerAccess::from_flags(true, true), DockerAccess::All);
        assert_eq!(
            DockerAccess::from_flags(false, true),
            DockerAccess::Rootless
        );
        assert_eq!(DockerAccess::from_flags(false, false), DockerAccess::Off);
    }

    /// #790: Podman's `libpod/` state dir in each runtime dir, never one
    /// inside a rootful endpoint.
    #[test]
    fn podman_state_dirs_follow_the_rootless_filter() {
        let home = Path::new("/fake/user");
        assert_eq!(
            linux_podman_state_dirs(home, 1000, Some(Path::new("/run/xdg/1000"))),
            [
                PathBuf::from("/run/user/1000/libpod"),
                PathBuf::from("/run/xdg/1000/libpod")
            ]
        );
        assert_eq!(
            linux_podman_state_dirs(home, 1000, Some(Path::new("/run/podman"))),
            [PathBuf::from("/run/user/1000/libpod")]
        );
        for xdg in ["/run", "/var/run"] {
            assert_eq!(
                linux_podman_state_dirs(home, 1000, Some(Path::new(xdg))),
                [PathBuf::from("/run/user/1000/libpod")],
                "{xdg}/libpod is rootful Podman's"
            );
        }
    }

    /// #1347: only the store lock dir, never `pnpm-dir-locks`, and only where
    /// pnpm itself would use the runtime dir; anywhere else it takes `/tmp`.
    #[test]
    fn pnpm_lock_dirs_need_a_runtime_dir_pnpm_accepts() {
        use std::os::unix::fs::PermissionsExt as _;
        let uid = current_uid();
        let base = tempfile::tempdir().unwrap();
        let root = base.path().canonicalize().unwrap().join("run");
        std::fs::create_dir(&root).unwrap();
        let mode = |m| {
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(0o700);
        let expected = [root.join(format!("pnpm-store-operation-locks-{uid}"))];
        assert_eq!(linux_pnpm_lock_dirs(uid, Some(&root)), expected);
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        assert_eq!(
            linux_pnpm_lock_dirs(uid, Some(&link)),
            expected,
            "a linked runtime dir is granted at its real path"
        );

        let none = |xdg: Option<&Path>, why: &str| {
            assert!(linux_pnpm_lock_dirs(uid, xdg).is_empty(), "{why}");
        };
        none(None, "unset");
        none(Some(Path::new("src")), "relative");
        none(Some(&root.join("missing")), "missing");
        assert!(
            linux_pnpm_lock_dirs(uid + 1, Some(&root)).is_empty(),
            "owned by another user"
        );
        let file = base.path().join("file");
        std::fs::write(&file, "").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
        none(Some(&file), "a file");
        for m in [0o720, 0o702, 0o500, 0o600] {
            mode(m);
            none(Some(&root), &format!("mode {m:o}"));
        }
        mode(0o700);
    }

    /// An earlier session can write to the lock dir's name only if something
    /// else granted it, but whatever sits there must not carry the grant away.
    #[test]
    fn pnpm_lock_dirs_skip_an_entry_that_is_not_a_real_dir() {
        let uid = current_uid();
        let base = tempfile::tempdir().unwrap();
        let root = base.path().canonicalize().unwrap();
        let store = root.join(format!("pnpm-store-operation-locks-{uid}"));
        let target = root.join("target");
        std::fs::create_dir(&target).unwrap();
        let none = |why: &str| {
            assert!(linux_pnpm_lock_dirs(uid, Some(&root)).is_empty(), "{why}");
        };

        std::os::unix::fs::symlink(&target, &store).unwrap();
        none("symlink to a dir");
        std::fs::remove_file(&store).unwrap();
        std::os::unix::fs::symlink(root.join("gone"), &store).unwrap();
        none("dangling symlink");
        std::fs::remove_file(&store).unwrap();
        std::fs::write(&store, "").unwrap();
        none("file");
        std::fs::remove_file(&store).unwrap();
        let c = std::ffi::CString::new(store.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        none("FIFO");
        std::fs::remove_file(&store).unwrap();
        std::fs::create_dir(&store).unwrap();
        assert_eq!(linux_pnpm_lock_dirs(uid, Some(&root)), [store]);
    }

    /// The banner must not claim rootful sockets are masked when nothing
    /// masks them (bubblewrap inactive, Landlock below ABI v9).
    /// A hostile or odd `$XDG_RUNTIME_DIR` must not turn a rootful endpoint
    /// into a "rootless" one: it stays masked and is never granted.
    #[test]
    fn rootless_sockets_never_include_a_rootful_endpoint() {
        let home = tempfile::tempdir().unwrap();
        let desktop = home.path().join(".docker/desktop");
        let fixed = linux_fixed_docker_socket_paths(home.path(), 1000);
        let link_dir = tempfile::tempdir().unwrap();
        let link = link_dir.path().join("run");
        std::os::unix::fs::symlink("/run", &link).unwrap();
        let mut cases = vec![
            Path::new("/run"),
            Path::new("/var/run"),
            Path::new("/run/user/../"),
            desktop.as_path(),
        ];
        // Through a symlink: only resolvable where /run exists.
        if Path::new("/run").exists() {
            cases.push(link.as_path());
        }
        for xdg in cases {
            let rootless = linux_rootless_socket_paths(home.path(), 1000, Some(xdg));
            for f in &fixed {
                assert!(!rootless.contains(f), "{xdg:?}: {f:?} granted as rootless");
            }
            let masks = socket_mask_paths(home.path(), 1000, Some(xdg), DockerAccess::Rootless);
            for f in &fixed {
                assert!(masks.contains(f), "{xdg:?}: {f:?} must stay masked");
            }
        }
    }

    /// `link/..` names the link target's parent, not the link's: a Colima dir
    /// spelled that way still drops a rootless entry under it (review on #804).
    #[test]
    fn rootful_overlap_follows_a_symlink_before_dotdot() {
        let home = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
        std::fs::create_dir_all(base.join("actual/nested")).unwrap();
        std::fs::create_dir_all(base.join("actual/colima/work")).unwrap();
        std::os::unix::fs::symlink(base.join("actual/nested"), base.join("link")).unwrap();
        let spelled = base.join("link/../colima");
        let xdg = base.join("actual/colima/work");
        let rootless = temp_env::with_vars(
            [
                ("COLIMA_HOME", Some(spelled.as_os_str())),
                ("XDG_CONFIG_HOME", None),
            ],
            || linux_rootless_socket_paths(home.path(), 1000, Some(&xdg)),
        );
        assert!(
            !rootless.iter().any(|p| p.starts_with(&xdg)),
            "{rootless:?}"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// `$XDG_RUNTIME_DIR` under a Colima dir grants nothing, even before any
    /// Colima socket exists: a profile started later would land in it (#785).
    #[test]
    fn rootless_under_a_colima_dir_without_a_socket_is_dropped() {
        let home = tempfile::tempdir().unwrap();
        let colima_home = tempfile::tempdir().unwrap();
        let xdg_config = tempfile::tempdir().unwrap();
        for dir in [
            home.path().join(".colima/work"),
            colima_home.path().join("work"),
            xdg_config.path().join("colima/work"),
        ] {
            std::fs::create_dir_all(&dir).unwrap();
            let (rootless, podman) = temp_env::with_vars(
                [
                    ("COLIMA_HOME", Some(colima_home.path().as_os_str())),
                    ("XDG_CONFIG_HOME", Some(xdg_config.path().as_os_str())),
                ],
                || {
                    (
                        linux_rootless_socket_paths(home.path(), 1000, Some(&dir)),
                        linux_podman_state_dirs(home.path(), 1000, Some(&dir)),
                    )
                },
            );
            let resolved = crate::config::canonicalize_deepest(&dir);
            for p in rootless.iter().chain(&podman) {
                assert!(!p.starts_with(&resolved), "{dir:?}: {p:?} granted");
            }
        }
    }

    /// `$XDG_RUNTIME_DIR/docker.sock` as a link to a rootful endpoint is not
    /// rootless: it is dropped from the grant list (review on #784).
    #[test]
    fn rootless_socket_linked_to_a_rootful_endpoint_is_dropped() {
        let home = tempfile::tempdir().unwrap();
        let desktop = home.path().join(".docker/desktop");
        std::fs::create_dir_all(&desktop).unwrap();
        std::fs::write(desktop.join("docker.sock"), "").unwrap();
        let xdg = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(desktop.join("docker.sock"), xdg.path().join("docker.sock"))
            .unwrap();
        let rootless = linux_rootless_socket_paths(home.path(), 1000, Some(xdg.path()));
        assert!(
            !rootless
                .iter()
                .any(|p| p.starts_with(xdg.path()) && p.ends_with("docker.sock")
                    || p.ends_with(".docker/desktop/docker.sock")),
            "a link to a rootful socket must not be granted: {rootless:?}"
        );
        // The podman entry next to it is still rootless, resolved.
        let podman = crate::config::canonicalize_deepest(&xdg.path().join("podman"));
        assert!(rootless.contains(&podman), "{rootless:?}");
    }

    #[test]
    fn container_socket_line_never_claims_an_absent_mask() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let desktop = home.join(".docker/desktop");
        std::fs::create_dir_all(&desktop).unwrap();
        std::fs::write(desktop.join("docker.sock"), "").unwrap();
        let line = |d, b: bool| container_socket_line(home, 1000, None, d, &move |_: &Path| b);
        assert_eq!(line(DockerAccess::Off, true), None);
        let masked = line(DockerAccess::Rootless, true).unwrap();
        assert!(
            masked.contains("rootless exposed") && masked.contains("rootful masked"),
            "{masked}"
        );
        let open = line(DockerAccess::Rootless, false).unwrap();
        assert!(open.contains("rootful NOT masked"), "{open}");
        assert!(
            line(DockerAccess::All, false)
                .unwrap()
                .contains("all exposed")
        );
    }

    #[test]
    fn project_under_a_no_exec_temp_dir_is_named() {
        let p = |s: &str| no_exec_temp_dir_over(Path::new(s), false);
        assert_eq!(p("/private/tmp/proj"), Some(PathBuf::from("/private/tmp")));
        assert_eq!(
            p("/private/var/folders/xy/T/proj"),
            Some(PathBuf::from("/private/var/folders"))
        );
        assert_eq!(p("/private/tmpfoo/proj"), None);
        assert_eq!(p("/Users/u/src/proj"), None);
        assert_eq!(
            no_exec_temp_dir_over(Path::new("/private/tmp/proj"), true),
            None
        );
    }

    #[test]
    fn project_under_a_symlinked_cache_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let target = tmp.path().join("vol");
        std::fs::create_dir_all(target.join("p")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::os::unix::fs::symlink(&target, home.join(".cache")).unwrap();
        let root = std::fs::canonicalize(target.join("p")).unwrap();
        assert_eq!(
            no_exec_tool_dir_over(&root, &home, &[], false),
            Some(home.join(".cache"))
        );
    }

    #[test]
    fn project_under_a_no_exec_cache_is_named() {
        let home = Path::new("/Users/u");
        let under = |p: &str, exec: &[&str], any: bool| {
            let exec: Vec<String> = exec.iter().map(ToString::to_string).collect();
            no_exec_tool_dir_over(&home.join(p), home, &exec, any)
        };
        assert_eq!(under(".cache/proj", &[], false), Some(home.join(".cache")));
        assert_eq!(
            under("Library/Caches/proj", &[], false),
            Some(home.join("Library/Caches"))
        );
        assert_eq!(under("Library/Caches/proj", &["proj"], false), None);
        assert_eq!(under("Library/Caches/proj", &[], true), None);
        // allow_cache_exec is Library/Caches only; it does not cover ~/.cache.
        assert_eq!(
            under(".cache/proj", &["proj"], true),
            Some(home.join(".cache"))
        );
        assert_eq!(under("src/proj", &[], false), None);
        // Component match, not string prefix.
        assert_eq!(under(".cachet/proj", &[], false), None);
    }

    use super::*;

    /// #830: the state root follows an absolute `XDG_CONFIG_HOME`, falls
    /// back to `~/.config/cplt`, and reads a legacy file when only it exists.
    #[test]
    fn cplt_state_dir_follows_xdg_with_legacy_fallback() {
        let home = tempfile::tempdir().unwrap();
        let xdg = tempfile::tempdir().unwrap();
        let h = home.path();
        let legacy = h.join(CPLT_STATE_DIR);
        temp_env::with_var_unset("XDG_CONFIG_HOME", || {
            assert_eq!(cplt_state_dir(h), legacy);
        });
        temp_env::with_var("XDG_CONFIG_HOME", Some("relative"), || {
            assert_eq!(cplt_state_dir(h), legacy);
        });
        temp_env::with_vars(
            [("XDG_CONFIG_HOME", Some(xdg.path())), ("CPLT_CONFIG", None)],
            || {
                let new = xdg.path().join("cplt");
                assert_eq!(cplt_state_dir(h), new);
                assert_eq!(cplt_state_file(h, "f"), new.join("f"));
                std::fs::create_dir_all(&legacy).unwrap();
                std::fs::write(legacy.join("f"), "").unwrap();
                assert_eq!(cplt_state_file(h, "f"), legacy.join("f"));
                std::fs::create_dir_all(&new).unwrap();
                std::fs::write(new.join("f"), "").unwrap();
                assert_eq!(cplt_state_file(h, "f"), new.join("f"));
                // Never-grant covers both roots.
                assert!(cplt_state_dir_grant(h, &new.join("x")).is_some());
                assert!(cplt_state_dir_grant(h, &legacy.join("x")).is_some());
            },
        );
    }

    /// #830: an `XDG_CONFIG_HOME` the Seatbelt profile cannot hold, or that is
    /// not UTF-8, leaves state in `~/.config/cplt`.
    #[test]
    fn unusable_xdg_config_home_keeps_the_legacy_state_dir() {
        use std::os::unix::ffi::OsStrExt;
        let home = Path::new("/fake/home");
        let legacy = home.join(CPLT_STATE_DIR);
        let bad = [
            std::ffi::OsString::from("/x/q\"uote"),
            std::ffi::OsString::from("/x/pa)ren"),
            std::ffi::OsStr::from_bytes(b"/x/\xff").to_os_string(),
        ];
        for v in bad {
            temp_env::with_var("XDG_CONFIG_HOME", Some(&v), || {
                assert_eq!(xdg_state_dir(home), None, "{v:?}");
                assert_eq!(cplt_state_dir(home), legacy, "{v:?}");
            });
        }
    }

    /// The pure half of the pin: inside a granted tree is detected, outside not.
    #[test]
    fn xdg_state_dir_inside_a_grant_is_detected() {
        let home = Path::new("/fake/home");
        let tree = PathBuf::from("/granted/tree");
        temp_env::with_var("XDG_CONFIG_HOME", Some("/granted/tree/cfg"), || {
            assert_eq!(
                xdg_state_dir_inside(home, std::slice::from_ref(&tree)),
                Some((PathBuf::from("/granted/tree/cfg/cplt"), tree.clone()))
            );
            assert_eq!(xdg_state_dir_inside(home, &[PathBuf::from("/other")]), None);
        });
    }

    /// The read grant follows gh's own lookup order, not a fixed ~/.config/gh.
    #[test]
    fn gh_config_files_follow_gh_lookup() {
        let home = Path::new("/fake/home");
        let files = |gh: Option<&str>, xdg: Option<&str>| {
            temp_env::with_vars([("GH_CONFIG_DIR", gh), ("XDG_CONFIG_HOME", xdg)], || {
                gh_config_files_elsewhere(home)
            })
        };
        assert!(files(None, None).is_empty());
        assert!(files(None, Some("/fake/home/.config")).is_empty());
        assert_eq!(files(None, Some("/x"))[0], Path::new("/x/gh/hosts.yml"));
        assert_eq!(files(Some("/g"), Some("/x"))[1], Path::new("/g/config.yml"));
        assert!(
            files(Some("rel/gh"), None).is_empty(),
            "relative is ignored"
        );
    }

    /// #551 review: an allow path that reaches a credential through a link of
    /// its own (`docs/hosts -> ../ssh/id_ed25519` in the repo holding the
    /// linked `~/.ssh`) is refused at load; one spelled through `~/.ssh`, or
    /// naming the resolved file, is not.
    #[test]
    fn an_allow_path_reaching_a_credential_through_its_own_link_is_refused() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let ssh = home.join("dotfiles/ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::create_dir_all(home.join("dotfiles/docs")).unwrap();
        std::fs::write(ssh.join("id_ed25519"), "key").unwrap();
        std::fs::write(ssh.join("known_hosts"), "hosts").unwrap();
        symlink(&ssh, home.join(".ssh")).unwrap();
        symlink("../ssh/id_ed25519", home.join("dotfiles/docs/hosts")).unwrap();
        symlink("../ssh", home.join("dotfiles/docs/sshdir")).unwrap();

        for bad in ["dotfiles/docs/hosts", "dotfiles/docs/sshdir/known_hosts"] {
            assert!(
                credential_link_hop(&home, &home.join(bad)).is_some(),
                "{bad} must be refused"
            );
        }
        for ok in [
            ".ssh/known_hosts",
            "dotfiles/ssh/known_hosts",
            "dotfiles/docs",
        ] {
            assert_eq!(credential_link_hop(&home, &home.join(ok)), None, "{ok}");
        }
    }

    /// #551 review: a link inside the credential entry is the user's (the
    /// agent cannot write there), so the per-file route through it stands:
    /// `~/.kube/config -> clusters/prod.yaml`, `~/.aws/credentials ->
    /// creds/work`, and the same inside a linked `~/.ssh`. A link inside the
    /// entry that leads on through a planted link outside it does not.
    #[test]
    fn an_allow_path_following_a_link_inside_the_credential_is_kept() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let ssh = home.join("dotfiles/ssh");
        for d in [
            ".kube/clusters",
            ".aws/creds",
            "dotfiles/ssh/conf.d",
            "dotfiles/docs",
        ] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        std::fs::write(home.join(".kube/clusters/prod.yaml"), "k").unwrap();
        std::fs::write(home.join(".aws/creds/work"), "a").unwrap();
        std::fs::write(ssh.join("conf.d/work"), "c").unwrap();
        std::fs::write(ssh.join("id_ed25519"), "key").unwrap();
        symlink("clusters/prod.yaml", home.join(".kube/config")).unwrap();
        symlink("creds/work", home.join(".aws/credentials")).unwrap();
        symlink(&ssh, home.join(".ssh")).unwrap();
        symlink("conf.d/work", ssh.join("config")).unwrap();
        // Absolute, back in through the entry's own `~/.ssh` link.
        symlink(home.join(".ssh/conf.d/work"), ssh.join("abs")).unwrap();
        symlink("../ssh/id_ed25519", home.join("dotfiles/docs/hosts")).unwrap();
        symlink("../docs/hosts", ssh.join("out")).unwrap();

        for ok in [
            ".kube/config",
            ".aws/credentials",
            ".ssh/config",
            "dotfiles/ssh/config",
            ".ssh/abs",
        ] {
            assert_eq!(credential_link_hop(&home, &home.join(ok)), None, "{ok}");
        }
        for bad in [".ssh/out", "dotfiles/ssh/out"] {
            assert!(
                credential_link_hop(&home, &home.join(bad)).is_some(),
                "{bad} leaves the entry through a planted link"
            );
        }
    }

    /// Only live `docker.sock` sockets are returned, from every profile and from
    /// `$COLIMA_HOME` -- never the profile's config, and never a symlink, which a
    /// Landlock rule would follow to wherever it points (#209).
    #[test]
    fn colima_socket_paths_returns_only_real_sockets() {
        use std::os::unix::net::UnixListener;
        let home = tempfile::tempdir().unwrap();
        let colima_home = tempfile::tempdir().unwrap();
        let work = home.path().join(".colima/work");
        let evil = home.path().join(".colima/evil");
        let custom = colima_home.path().join("custom");
        for d in [&work, &evil, &custom] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(work.join("colima.yaml"), "").unwrap();
        let _a = UnixListener::bind(work.join("docker.sock")).unwrap();
        let _b = UnixListener::bind(custom.join("docker.sock")).unwrap();
        std::os::unix::fs::symlink(work.join("colima.yaml"), evil.join("docker.sock")).unwrap();

        let got = temp_env::with_vars(
            [
                ("COLIMA_HOME", Some(colima_home.path().as_os_str())),
                ("XDG_CONFIG_HOME", None),
            ],
            || colima_socket_paths(home.path(), current_uid()),
        );
        assert_eq!(
            got,
            vec![custom.join("docker.sock"), work.join("docker.sock")],
            "expected exactly the two live sockets"
        );
    }

    /// A socket in a dir owned by someone else is never returned: a
    /// world-writable `$COLIMA_HOME` must not let another user plant one (#209).
    /// Creating a foreign-owned dir needs root, so the scan runs as a uid that
    /// owns nothing in the tempdir instead.
    #[test]
    fn colima_socket_paths_skips_sockets_owned_by_another_uid() {
        let colima_home = tempfile::tempdir().unwrap();
        let _l =
            std::os::unix::net::UnixListener::bind(colima_home.path().join("docker.sock")).unwrap();
        let home = tempfile::tempdir().unwrap();
        let scan = |uid| {
            temp_env::with_vars(
                [
                    ("COLIMA_HOME", Some(colima_home.path().as_os_str())),
                    ("XDG_CONFIG_HOME", None),
                ],
                || colima_socket_paths(home.path(), uid),
            )
        };
        assert_eq!(scan(current_uid()).len(), 1, "own socket is returned");
        assert!(
            scan(current_uid().wrapping_add(1)).is_empty(),
            "a socket owned by another uid must not be returned"
        );
    }

    /// A first-party read grant follows symlinks, so its resolved target is
    /// refused anywhere inside a denied dotfile dir or on a
    /// DENIED_HOME_SUBPATHS entry, and returned otherwise (#209).
    #[test]
    fn first_party_read_target_refuses_links_into_secrets() {
        use std::os::unix::fs::symlink;
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        std::fs::create_dir_all(h.join(".ssh")).unwrap();
        std::fs::create_dir_all(h.join(".m2")).unwrap();
        std::fs::create_dir_all(h.join("dotfiles")).unwrap();
        std::fs::write(h.join(".ssh/id_ed25519"), "key").unwrap();
        std::fs::write(h.join(".m2/settings.xml"), "pw").unwrap();
        std::fs::write(h.join("dotfiles/tc.properties"), "docker.host=x").unwrap();
        let link = h.join(".testcontainers.properties");

        symlink(h.join(".ssh/id_ed25519"), &link).unwrap();
        assert_eq!(first_party_read_target(h, &link), None, "link into ~/.ssh");

        std::fs::remove_file(&link).unwrap();
        symlink(h.join(".ssh/id_rsa_future"), &link).unwrap();
        assert_eq!(
            first_party_read_target(h, &link),
            None,
            "dangling link into ~/.ssh"
        );

        std::fs::remove_file(&link).unwrap();
        symlink(h.join(".m2/settings.xml"), &link).unwrap();
        assert_eq!(
            first_party_read_target(h, &link),
            None,
            "link to settings.xml"
        );

        std::fs::remove_file(&link).unwrap();
        symlink(h.join("dotfiles/tc.properties"), &link).unwrap();
        assert_eq!(
            first_party_read_target(h, &link),
            Some(std::fs::canonicalize(h.join("dotfiles/tc.properties")).unwrap()),
            "a harmless dotfiles target is returned resolved"
        );

        let absent = h.join(".nothing-here");
        assert_eq!(first_party_read_target(h, &absent), Some(absent.clone()));

        // A directory target would become a recursive Landlock grant.
        std::fs::remove_file(&link).unwrap();
        std::fs::create_dir_all(h.join(".config/cplt")).unwrap();
        symlink(h.join(".config"), &link).unwrap();
        assert_eq!(first_party_read_target(h, &link), None, "link to a dir");
        std::fs::remove_file(&link).unwrap();
        std::fs::create_dir(&link).unwrap();
        assert_eq!(first_party_read_target(h, &link), None, "a plain dir");
        std::fs::remove_dir(&link).unwrap();

        // A hardlink onto the key canonicalizes to itself.
        std::fs::hard_link(h.join(".ssh/id_ed25519"), &link).unwrap();
        assert_eq!(first_party_read_target(h, &link), None, "hardlink to key");
    }

    /// `sandbox.allow_build_credentials` (#463): the three files, as exact
    /// canonical file grants, and only when each is a plain file of its own.
    #[test]
    fn build_credential_grants_are_exact_files_and_refuse_links() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let h = &std::fs::canonicalize(tmp.path()).unwrap();
        for d in [".ssh", ".m2", ".gradle", "dotfiles"] {
            std::fs::create_dir_all(h.join(d)).unwrap();
        }
        std::fs::write(h.join(".ssh/id_ed25519"), "key").unwrap();
        std::fs::write(h.join("dotfiles/npmrc"), "//r/:_authToken=t").unwrap();
        std::fs::write(h.join(".gradle/gradle.properties"), "gpr.key=t").unwrap();
        std::fs::write(h.join(".m2/settings.xml"), "<settings/>").unwrap();
        let npmrc = h.join(".npmrc");
        let grants = |deny: &[PathBuf]| -> Vec<Result<PathBuf, PathBuf>> {
            build_credential_grants(h, deny)
                .into_iter()
                .map(|g| g.map_err(|(named, _)| named))
                .collect()
        };

        // Absent: nothing to grant, nothing to warn about.
        let all_but_npmrc = vec![
            Ok(h.join(".gradle/gradle.properties")),
            Ok(h.join(".m2/settings.xml")),
        ];
        assert_eq!(grants(&[]), all_but_npmrc, "absent ~/.npmrc");

        // A dotfiles link is granted at its target, like `allow.read` would.
        symlink(h.join("dotfiles/npmrc"), &npmrc).unwrap();
        let mut want = vec![Ok(h.join("dotfiles/npmrc"))];
        want.extend(all_but_npmrc.clone());
        assert_eq!(grants(&[]), want, "dotfiles link");

        // A user deny on the file, or on the tree its target sits in, wins.
        assert_eq!(grants(std::slice::from_ref(&npmrc)), all_but_npmrc);
        assert_eq!(grants(&[h.join("dotfiles")]), all_but_npmrc);

        // Refused, loudly: a link into a credential dir, onto another
        // credential file, a directory, and a hardlink onto the key.
        for target in [h.join(".ssh/id_ed25519"), h.join(".m2/settings.xml")] {
            std::fs::remove_file(&npmrc).unwrap();
            symlink(&target, &npmrc).unwrap();
            assert_eq!(grants(&[])[0], Err(npmrc.clone()), "{}", target.display());
        }
        std::fs::remove_file(&npmrc).unwrap();
        symlink(h.join("dotfiles"), &npmrc).unwrap();
        assert_eq!(grants(&[])[0], Err(npmrc.clone()), "link to a dir");
        std::fs::remove_file(&npmrc).unwrap();
        std::fs::hard_link(h.join(".ssh/id_ed25519"), &npmrc).unwrap();
        assert_eq!(grants(&[])[0], Err(npmrc.clone()), "hardlink to key");

        // A dangling link has nothing behind it.
        std::fs::remove_file(&npmrc).unwrap();
        symlink(h.join("gone"), &npmrc).unwrap();
        assert_eq!(grants(&[]), all_but_npmrc, "dangling link");

        // A target whose name would break out of an SBPL string literal is
        // refused, not interpolated: these grants skip `Config::merge`.
        std::fs::remove_file(&npmrc).unwrap();
        let quoted = h.join("dotfiles/token\"file");
        std::fs::write(&quoted, "t").unwrap();
        symlink(&quoted, &npmrc).unwrap();
        let (named, why) = build_credential_grants(h, &[]).remove(0).unwrap_err();
        assert_eq!(named, npmrc);
        assert!(why.contains("unsafe character"), "{why}");

        // A resolution error other than absence is reported, not dropped.
        std::fs::remove_file(&npmrc).unwrap();
        symlink(&npmrc, &npmrc).unwrap();
        let (named, why) = build_credential_grants(h, &[]).remove(0).unwrap_err();
        assert_eq!(named, npmrc);
        assert!(why.contains("cannot be resolved"), "{why}");
    }

    /// Linux without Bubblewrap: a deny on a credential file inside a
    /// read/write tool dir is named for the launch warning, `~/.npmrc` is not
    /// (Landlock withholds it by omission), and neither is a file whose tool
    /// dir does not exist.
    #[test]
    fn unenforced_build_credential_denies_names_only_tool_dir_files() {
        let tmp = tempfile::tempdir().unwrap();
        let h = &std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(h.join(".m2")).unwrap();
        let deny = [
            h.join(".npmrc"),
            h.join(".m2/settings.xml"),
            h.join(".gradle/gradle.properties"),
        ];
        assert_eq!(
            unenforced_build_credential_denies(h, &deny),
            vec![h.join(".m2/settings.xml")]
        );
        assert_eq!(
            unenforced_build_credential_denies(h, &[h.join(".m2")]),
            vec![h.join(".m2/settings.xml")]
        );
        assert!(unenforced_build_credential_denies(h, &[h.join(".npmrc")]).is_empty());
    }

    /// The exemption is for the grant's own file only: without it every one
    /// of the three would fail the `DENIED_HOME_SUBPATHS` check, and
    /// `first_party_read_target` must keep refusing them.
    #[test]
    fn first_party_read_target_still_refuses_the_credential_files() {
        let tmp = tempfile::tempdir().unwrap();
        let h = tmp.path();
        std::fs::write(h.join(".npmrc"), "t").unwrap();
        assert_eq!(first_party_read_target(h, &h.join(".npmrc")), None);
        assert_eq!(
            read_target(h, &h.join(".npmrc"), Some(".npmrc")),
            Some(std::fs::canonicalize(h.join(".npmrc")).unwrap())
        );
        assert_eq!(
            read_target(h, &h.join(".npmrc"), Some(".m2/settings.xml")),
            None
        );
    }

    /// A grant whose file links onto a DIFFERENT `DENIED_HOME_SUBPATHS` entry
    /// is refused no matter where the two entries sit in the list.
    ///
    /// `own`'s own path resolves through the symlink to the very same
    /// canonical target as the other entry, so both match. The old
    /// `denied_entry` returned the *first* match in list order and the caller
    /// only compared that single result against `own`; whenever `own` came
    /// first (as in all three cases below) the check saw `e == own` and waved
    /// the link through without ever looking at the other entry.
    #[test]
    fn read_target_refuses_a_link_onto_another_credential_entry_regardless_of_list_order() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let h = &std::fs::canonicalize(tmp.path()).unwrap();
        for d in [".m2", ".gradle", ".cargo", ".nuget"] {
            std::fs::create_dir_all(h.join(d)).unwrap();
        }
        std::fs::write(h.join(".m2/settings-security.xml"), "s").unwrap();
        std::fs::write(h.join(".cargo/credentials.toml"), "c").unwrap();
        std::fs::write(h.join(".nuget/NuGet.Config"), "n").unwrap();

        for (own, other) in [
            (".m2/settings.xml", ".m2/settings-security.xml"),
            (".gradle/gradle.properties", ".cargo/credentials.toml"),
            (".m2/settings.xml", ".nuget/NuGet.Config"),
        ] {
            let named = h.join(own);
            let _ = std::fs::remove_file(&named);
            symlink(h.join(other), &named).unwrap();
            assert_eq!(read_target(h, &named, Some(own)), None, "{own} -> {other}");
        }
    }

    /// A hardlink to some other socket, planted in a colima dir, is refused.
    #[test]
    fn colima_socket_ownership_predicate() {
        assert!(socket_owned_by(501, 1, 501));
        assert!(!socket_owned_by(0, 1, 501), "foreign owner");
        assert!(!socket_owned_by(501, 2, 501), "hardlinked socket");
    }

    /// A dangling `~/.ssh` / `~/.netrc` link: a grant naming the target it will
    /// become is refused like one on the link itself.
    #[test]
    fn grant_on_the_future_target_of_a_dangling_credential_link_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(home.join("dots")).unwrap();
        std::os::unix::fs::symlink("dots/ssh", home.join(".ssh")).unwrap();
        std::os::unix::fs::symlink("dots/netrc", home.join(".netrc")).unwrap();
        assert_eq!(
            denied_dotfile_dir(&home, &home.join("dots/ssh")),
            Some(".ssh")
        );
        assert_eq!(
            hard_denied_file(&home, &home.join("dots/netrc")),
            Some(".netrc")
        );
    }

    /// A `$HOME` that does not exist yet takes the shortcut in [`resolver`]:
    /// a dangling `$HOME` link still refuses grants at its future target.
    #[test]
    fn a_missing_home_resolves_its_deny_entries_through_its_link() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let home = root.join("home");
        std::os::unix::fs::symlink("real", &home).unwrap();
        let target = root.join("real");
        assert_eq!(
            denied_dotfile_dir(&home, &target.join(".ssh")),
            Some(".ssh")
        );
        assert_eq!(
            hard_denied_file(&home, &target.join(".netrc")),
            Some(".netrc")
        );
        assert_eq!(denied_dotfile_dir(&home, &target.join("src")), None);
        assert!(cplt_state_dir_grant(&home, &target.join(".config/cplt/x")).is_some());
    }

    /// The read-only files are git's, mise's, yarn 1's and pnpm's macOS
    /// config, drawn from the shared read list (#524, #547, #887, #881).
    /// Pinning the exact set makes a new entry a deliberate choice: `gh` and
    /// `.tool-versions` stay out. mise's `config.toml` and yarn's rc files are
    /// in: the host's mise runs hooks and tasks from it, and `yarn-path` is
    /// code the host's yarn runs.
    #[test]
    fn read_only_home_config_is_the_protected_subset_of_home_config_files() {
        let ro: Vec<&str> = read_only_home_config().collect();
        assert!(ro.iter().all(|f| HOME_CONFIG_FILES.contains(f)), "{ro:?}");
        assert_eq!(
            ro,
            [
                ".gitconfig",
                ".gitconfig.local",
                ".gitignore_global",
                ".config/git/config",
                ".config/git/ignore",
                ".config/git/attributes",
                ".config/mise/config.toml",
                ".yarnrc",
                ".yarnrc.yml",
                ".config/yarn/config",
                "Library/Preferences/pnpm/config.yaml",
            ]
        );
    }

    #[test]
    fn resolve_rejects_relative_xdg_cache_home() {
        // A relative XDG_CACHE_HOME must be rejected to prevent sandbox path widening.
        let home = std::path::Path::new("/tmp/fakehome");
        temp_env::with_var("XDG_CACHE_HOME", Some("relative/path"), || {
            let result = AppDirKind::Cache.resolve("", "", "myapp", home);
            assert!(
                result.is_none(),
                "resolve() must return None for a relative XDG path, got: {result:?}"
            );
        });
    }

    #[test]
    fn resolve_falls_back_when_xdg_cache_home_is_empty() {
        // An empty XDG_CACHE_HOME must be treated as unset so the home-dir default fires.
        let home = std::path::Path::new("/tmp/fakehome");
        temp_env::with_var("XDG_CACHE_HOME", Some(""), || {
            let result = AppDirKind::Cache.resolve("", "", "myapp", home);
            assert_eq!(
                result,
                Some(home.join(".cache/myapp")),
                "resolve() must fall back to home/.cache/<app> when XDG_CACHE_HOME is empty"
            );
        });
    }

    #[test]
    fn write_paths_deduplicates_when_data_and_data_local_resolve_identically() {
        // On Linux with XDG defaults, Data and DataLocal both resolve to
        // ~/.local/share/<app>. write_paths() must return the path only once.
        let home = std::path::Path::new("/tmp/fakehome");
        temp_env::with_vars(
            [
                ("XDG_DATA_HOME", None::<&str>),
                ("XDG_CACHE_HOME", None),
                ("XDG_STATE_HOME", None),
                ("XDG_RUNTIME_DIR", None),
            ],
            || {
                let app_dir = AppDir {
                    qualifier: "",
                    organization: "",
                    application: "testapp",
                    process_exec: &[],
                    map_exec: &[],
                    write: &[AppDirKind::Data, AppDirKind::DataLocal],
                    read: &[],
                };
                let paths = app_dir.write_paths(home);
                assert_eq!(
                    paths.len(),
                    1,
                    "write_paths() must deduplicate identical Data/DataLocal paths, got: {paths:?}"
                );
                assert_eq!(paths[0], home.join(".local/share/testapp"));
            },
        );
    }

    #[test]
    fn resolve_accepts_absolute_xdg_cache_home() {
        let home = std::path::Path::new("/tmp/fakehome");
        temp_env::with_var("XDG_CACHE_HOME", Some("/tmp/test-cache"), || {
            let result = AppDirKind::Cache.resolve("", "", "myapp", home);
            assert!(
                result.is_some(),
                "resolve() must return Some for an absolute XDG path"
            );
            assert!(result.unwrap().is_absolute());
        });
    }

    /// The protected-path set is the one place three backends agree, so a new
    /// entry must not slip in with its Linux story unstated. Pinning the whole
    /// table here makes any addition a visible diff on this test, where the
    /// reviewer has to say which side of the platform line it falls on.
    ///
    /// This is also the only cross-platform check of what bubblewrap binds:
    /// `sandbox::bubblewrap` is `cfg(target_os = "linux")`, so its own tests
    /// cannot run on a macOS host, but it consumes exactly this subset.
    #[test]
    fn protected_paths_state_their_linux_coverage() {
        let bwrap = |set: &[Protected]| {
            set.iter()
                .filter(|p| p.linux == LinuxCoverage::Bwrap)
                .map(|p| p.rel)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            bwrap(PROTECTED_IN_ROOT),
            [
                ".cplt.toml",
                ".agents/plugins",
                ".github/hooks",
                ".opencode/plugins",
                ".opencode/plugin",
                ".opencode/tools",
                ".opencode/tool",
                "opencode.json",
                "opencode.jsonc",
                ".claude/settings.json",
                ".claude/settings.local.json",
                ".claude-plugin",
                ".mcp.json",
                ".pi/extensions",
                ".pi/settings.json",
            ],
            "bubblewrap re-binds these read-only under every writable root"
        );
        assert_eq!(
            bwrap(PROTECTED_IN_GITDIR),
            [
                "hooks",
                "refs/remotes/*/HEAD",
                "info/exclude",
                "remotes",
                "branches"
            ],
            "`config` and `commondir` are opt-in on Linux and `modules` is \
             macOS-only; each entry carries the reason in its LinuxCoverage::Gap"
        );
        // Every entry says something either way — a Gap with an empty reason is
        // an undocumented gap, which is the failure this table exists to stop.
        for p in PROTECTED_IN_ROOT.iter().chain(PROTECTED_IN_GITDIR) {
            assert!(!p.why.is_empty(), "{} has no rationale", p.rel);
            if let LinuxCoverage::Gap(reason) = p.linux {
                assert!(
                    reason.len() > 40,
                    "{} is unenforced on Linux with no stated reason",
                    p.rel
                );
            }
        }
    }

    #[test]
    fn nested_alternation_covers_the_nested_entries() {
        assert_eq!(
            nested_alternation(PROTECTED_IN_GITDIR),
            "hooks|config|commondir|modules|refs/remotes/[^/]+/HEAD|info/exclude|remotes|branches"
        );
        assert_eq!(
            nested_alternation(PROTECTED_IN_ROOT),
            r"\.gitmodules|\.cplt\.toml|\.agents/plugins|\.github/hooks|\.opencode/plugins|\.opencode/plugin|\.opencode/tools|\.opencode/tool|opencode\.json|opencode\.jsonc|\.claude/settings\.json|\.claude/settings\.local\.json|\.claude-plugin|\.mcp\.json|\.pi/extensions|\.pi/settings\.json",
            "a `.` in a rel path must reach the regex escaped, not as `any char`"
        );
    }

    /// The walk `nested_repo_roots` ran on origin/main before #576, verbatim
    /// apart from the depth parameter: the reference the bubblewrap walk must
    /// still match (#576 review, N1).
    fn main_nested_repo_roots(roots: &[&Path], max_depth: usize) -> (Vec<PathBuf>, bool) {
        const SKIP: &[&str] = &[
            ".git",
            "node_modules",
            "target",
            "vendor",
            "dist",
            ".venv",
            "venv",
            "__pycache__",
            ".gradle",
            ".terraform",
            ".next",
            ".cache",
        ];
        let mut found: Vec<PathBuf> = Vec::new();
        let mut budget = NESTED_SCAN_LIMIT;
        let mut queue: std::collections::VecDeque<(PathBuf, usize)> =
            roots.iter().map(|r| ((*r).to_path_buf(), 0usize)).collect();
        while let Some((dir, depth)) = queue.pop_front() {
            if depth >= max_depth {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut dirs: Vec<PathBuf> = entries
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| e.path())
                .collect();
            dirs.sort();
            for path in dirs {
                if budget == 0 {
                    return (dedup(found), true);
                }
                budget -= 1;
                if path.join(".git").exists() {
                    found.push(path.clone());
                }
                let skipped = path
                    .file_name()
                    .is_some_and(|n| SKIP.contains(&n.to_string_lossy().as_ref()));
                if !skipped {
                    queue.push_back((path, depth + 1));
                }
            }
        }
        (dedup(found), false)
    }

    /// #576 review (N1): the bubblewrap walk (`extras: None`, `dot_git_exists`)
    /// gives exactly what origin/main's did on a tree built to tell them
    /// apart, and the audit walk differs where it is meant to.
    #[test]
    fn the_bubblewrap_walk_matches_main() {
        let outside = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(outside.path().join(".git")).unwrap();
        let root = tempfile::tempdir().expect("tempdir");
        let r = root.path();
        let mk = |rel: &str| {
            let p = r.join(rel);
            std::fs::create_dir_all(p.join(".git")).expect("repo");
            p
        };
        let in_capital_target = mk("Target/x");
        mk("node_modules/y");
        let in_upper_git = mk(".GIT/z");
        let in_tox = mk(".tox/t");
        mk("a/b/c/four");
        mk("one");
        // A dangling `.git` symlink, and a symlinked directory to a repository.
        std::fs::create_dir_all(r.join("dangle")).unwrap();
        std::os::unix::fs::symlink("/nonexistent-cplt", r.join("dangle/.git")).unwrap();
        std::os::unix::fs::symlink(outside.path(), r.join("tools")).unwrap();

        for depth in [3, usize::MAX] {
            assert_eq!(
                repo_walk(&[r], depth, dot_git_exists, None),
                main_nested_repo_roots(&[r], depth),
                "depth {depth}"
            );
        }
        let (bwrap, _) = repo_walk(&[r], usize::MAX, dot_git_exists, None);
        assert!(bwrap.contains(&in_capital_target) && bwrap.contains(&in_upper_git));
        let mut x = WalkExtras::default();
        let (audit, _) = repo_walk(&[r], usize::MAX, has_dot_git, Some(&mut x));
        assert!(audit.contains(&in_capital_target), "{audit:?}");
        assert!(
            !audit.contains(&in_upper_git),
            "audit skips .GIT: {audit:?}"
        );
        // R5: `.tox` is skipped by the audit walk only.
        assert!(
            bwrap.contains(&in_tox) && !audit.contains(&in_tox),
            "{audit:?}"
        );
    }

    /// #576 review: git directory layouts git accepts: a `commondir` split, a
    /// `HEAD` that is a dangling symlink to `refs/heads/main`, and `objects`
    /// and `refs` as regular files (git only `access`es them).
    #[test]
    fn git_dir_layouts_git_accepts_are_recognised() {
        let root = tempfile::tempdir().expect("tempdir");
        let split = root.path().join("split");
        std::fs::create_dir_all(&split).unwrap();
        std::fs::write(split.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(split.join("commondir"), "../common\n").unwrap();
        assert!(has_dot_git_or_is_bare(&split), "commondir split");

        let dangling = root.path().join("dangling");
        std::fs::create_dir_all(dangling.join("objects")).unwrap();
        std::fs::create_dir_all(dangling.join("refs")).unwrap();
        std::os::unix::fs::symlink("refs/heads/main", dangling.join("HEAD")).unwrap();
        assert!(has_dot_git_or_is_bare(&dangling), "dangling HEAD symlink");

        let files = root.path().join("files");
        std::fs::create_dir_all(&files).unwrap();
        for name in ["HEAD", "objects", "refs"] {
            std::fs::write(files.join(name), "ref: refs/heads/main\n").unwrap();
        }
        assert!(has_dot_git_or_is_bare(&files), "objects and refs as files");

        let head_only = root.path().join("head_only");
        std::fs::create_dir_all(&head_only).unwrap();
        std::fs::write(head_only.join("HEAD"), "x").unwrap();
        assert!(
            !has_dot_git_or_is_bare(&head_only),
            "HEAD alone is not a gitdir"
        );
    }

    /// #576 review: with `extras`, a symlink to a repository outside the root
    /// is tested and never descended into, and every symlink is recorded,
    /// dangling ones too. Without, symlinks are invisible (bubblewrap).
    #[test]
    fn the_audit_walk_tests_and_records_symlinks() {
        let outside = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(outside.path().join(".git")).unwrap();
        std::fs::create_dir_all(outside.path().join("inner/.git")).unwrap();
        let root = tempfile::tempdir().expect("tempdir");
        let link = root.path().join("tools");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        let dangling = root.path().join("later");
        std::os::unix::fs::symlink("/nonexistent-cplt", &dangling).unwrap();

        let mut x = WalkExtras::default();
        let (repos, _) = repo_walk(&[root.path()], usize::MAX, has_dot_git, Some(&mut x));
        assert_eq!(repos, vec![link.clone()], "tested, not descended into");
        x.links.sort();
        assert_eq!(x.links, vec![dangling, link]);
        let (repos, _) = repo_walk(&[root.path()], usize::MAX, has_dot_git, None);
        assert!(repos.is_empty(), "{repos:?}");
    }

    /// #576 review (B2): a directory the walk cannot list is recorded with
    /// `extras`, so `chmod 311` cannot hide what is below it.
    #[test]
    fn the_audit_walk_records_unreadable_directories() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().expect("tempdir");
        let l2 = root.path().join("l2");
        std::fs::create_dir_all(l2.join("in/.git")).unwrap();
        std::fs::set_permissions(&l2, std::fs::Permissions::from_mode(0o311)).unwrap();
        let mut x = WalkExtras::default();
        let (repos, _) = repo_walk(&[root.path()], usize::MAX, has_dot_git, Some(&mut x));
        std::fs::set_permissions(&l2, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(repos.is_empty(), "{repos:?}");
        assert_eq!(x.unreadable, vec![l2]);
    }

    /// R7: only `PermissionDenied` is recorded as unreadable; any other
    /// listing failure (here, a root that is a file) goes to `failed`.
    #[test]
    fn the_audit_walk_separates_permission_from_other_failures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("f");
        std::fs::write(&file, "x").unwrap();
        let mut x = WalkExtras::default();
        repo_walk(&[&file], usize::MAX, has_dot_git, Some(&mut x));
        assert!(x.unreadable.is_empty(), "{:?}", x.unreadable);
        assert_eq!(x.failed, vec![file]);
    }

    /// #1269: the canonical-path arm of `is_zsh_sibling_of_home` catches both
    /// a symlinked `$HOME` spelling and a symlink pointing at a zsh cache file.
    #[test]
    fn is_zsh_sibling_of_home_matches_symlinked_spellings() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("real-home");
        let other = root.path().join("other");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let zcomp = home.join(".zcompdump");
        std::fs::write(&zcomp, "").unwrap();

        let home_link = root.path().join("home-link");
        std::os::unix::fs::symlink(&home, &home_link).unwrap();
        let file_link = other.join("cache-link");
        std::os::unix::fs::symlink(&zcomp, &file_link).unwrap();
        let unrelated = other.join("plain");
        std::fs::write(&unrelated, "").unwrap();
        let unrelated_link = other.join("plain-link");
        std::os::unix::fs::symlink(&unrelated, &unrelated_link).unwrap();

        temp_env::with_var_unset("ZDOTDIR", || {
            assert!(
                is_zsh_sibling_of_home(&home, &home_link.join(".zcompdump")),
                "symlinked HOME spelling must match"
            );
            assert!(
                is_zsh_sibling_of_home(&home, &file_link),
                "symlink pointing at ~/.zcompdump must match"
            );
            assert!(
                !is_zsh_sibling_of_home(&home, &unrelated_link),
                "unrelated symlink must not match"
            );
        });
    }
}
