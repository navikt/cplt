//! Trust store for per-repo config approval.
//!
//! When a `.cplt.toml` file proposes expansive permissions (relaxing the sandbox),
//! the user must explicitly approve them. Approval decisions are stored in
//! `~/.config/cplt/trust/<repo-fingerprint>.toml`.
//!
//! The trust store is protected by the sandbox (write access to `~/.config/cplt/`
//! is denied inside the sandbox), so the agent cannot approve its own proposals.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Subdirectory within the cplt config dir for trust entries.
const TRUST_DIR: &str = "trust";

/// A trust entry recording which proposals have been approved for a repo.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct TrustEntry {
    /// [`DENY_RECORD`] for an entry the launch wrote on its own to keep a
    /// repository's committed `[deny]` (#1306): it approves nothing, and
    /// [`load_trust`] hides it from every approval reader. Empty for an
    /// approval written by `cplt trust accept`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    /// Repository identification.
    pub repo: RepoIdentity,
    /// Approved proposal keys.
    pub accepted: AcceptedProposals,
}

/// Identifies the repository this trust entry applies to.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct RepoIdentity {
    /// Canonical remote URL (e.g. "github.com/navikt/spleis").
    #[serde(default)]
    pub remote: String,
    /// Absolute path on disk (for repos without remotes).
    #[serde(default)]
    pub path: String,
    /// Canonical shared git directory of the checkout the approval was granted
    /// at — `<repo>/.git`, which every `git worktree` of that repository
    /// reports as its own (#516).
    ///
    /// This is what binds an approval to a repository rather than to one
    /// working tree. Empty for a legacy entry, or for a project directory that
    /// is not a git repository; [`approved_path_matches`] then falls back to
    /// [`RepoIdentity::path`].
    #[serde(default)]
    pub git_dir: String,
}

/// Record where an approval is being granted: the checkout path, the shared git
/// dir behind it, and the normalized origin.
///
/// One place, so the launch gate and `cplt trust accept` can never disagree
/// about what an approval is bound to.
#[must_use]
pub fn approved_identity(project_dir: &Path, remote: &str) -> RepoIdentity {
    RepoIdentity {
        remote: remote.to_string(),
        path: project_dir.to_string_lossy().into_owned(),
        git_dir: crate::discover::verified_git_dir_of(project_dir)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
    }
}

/// Which proposal keys have been approved.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct AcceptedProposals {
    /// List of approved key names (e.g. `["allow_localhost_any", "allow_jvm_attach"]`).
    #[serde(default)]
    pub keys: Vec<String>,
    /// When approval was last updated (ISO 8601).
    #[serde(default)]
    pub approved_at: String,
    /// Repositories linked by approving `[propose] repos`, with the path each
    /// identity resolved to at approval time (#491).
    ///
    /// Recorded so `cplt trust revoke repos` can remove exactly the roots this
    /// approval created and leave the ones the user added by hand. Without it,
    /// `repos` would be the only proposal key whose grant survives its own
    /// revocation — the launch reads `sandbox.repo_dirs` and never consults the
    /// trust store.
    #[serde(default)]
    pub linked: Vec<LinkedRepo>,

    /// The `[propose] repos` list as it stood when `repos` was last approved
    /// (#982), so `cplt trust` can show which repository a later commit added.
    /// `None` for entries written before this was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repos: Option<Vec<String>>,

    /// SHA-256 hash of the proposal values at approval time.
    /// If the .cplt.toml proposals change, this hash won't match and
    /// approvals are invalidated (user must re-approve).
    #[serde(default)]
    pub content_hash: String,

    /// SHA-256 of each approved key's own normalized value (#1002), so a
    /// change to one key re-asks for that key only. A key applies only while
    /// its hash here matches its current value ([`approved_for`]).
    ///
    /// Empty means a legacy entry: [`approved_for`] then falls back to
    /// `content_hash` over the whole proposal, as before. `content_hash` is
    /// still written, and `keys` only ever holds keys whose value matched at
    /// write time, so a cplt that predates this field (and ignores it) grants
    /// `keys` exactly when nothing changed since, and nothing otherwise: never
    /// more than this version would.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub key_hashes: std::collections::BTreeMap<String, String>,

    /// For each approved path key (`allow.read`, `allow.write`,
    /// `allow.socket`), a hash of where its entries resolved when it was
    /// approved: the targets `cplt trust` showed as "resolves to". The value
    /// hash pins the text only, and a later commit can retarget a symlink the
    /// text names. A key whose targets moved is pending again
    /// ([`approved_for`]).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub key_targets: std::collections::BTreeMap<String, String>,

    /// The `[deny]` section as it stood at the last approval. `[deny]` needs
    /// no approval to tighten, but a commit that drops an entry must not
    /// relax the sandbox silently: the launch keeps enforcing what was here
    /// until `cplt trust accept` records the smaller set ([`lapsed_deny`]).
    /// `None` for entries written before this was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny: Option<ApprovedDeny>,

    /// Where each recorded `deny.paths` entry resolved when it was first
    /// recorded (#1306): `rel:<path>` inside the checkout, so worktrees share
    /// it, `abs:<path>` otherwise. A later symlink retarget cannot move a
    /// recorded restriction away from what it protected: the launch enforces
    /// the pinned target as well as the current one. Never re-pinned. A path
    /// two records pinned differently keeps every pin.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub deny_targets: DenyPins,
}

/// The pins ([`deny_pin`]) of each `deny.paths` entry, by its spelling.
pub type DenyPins = std::collections::BTreeMap<String, std::collections::BTreeSet<String>>;

/// [`TrustEntry::origin`] of an entry that only records `[deny]` (#1306).
pub const DENY_RECORD: &str = "deny-record";

/// Most `[deny]` entries one record holds. Past it, new entries are not
/// recorded (and the launch says so); recorded ones are never evicted.
pub const MAX_RECORDED_DENY: usize = 512;

impl TrustEntry {
    /// Whether this entry only records `[deny]` and approves nothing.
    #[must_use]
    pub fn is_deny_record(&self) -> bool {
        self.origin == DENY_RECORD
    }

    /// Every recorded `[deny]` entry the launch enforces from this entry.
    #[must_use]
    pub fn recorded_deny(&self) -> ApprovedDeny {
        let mut d = self.accepted.deny.clone().unwrap_or_default();
        d.env.retain(|v| deny_env_recordable(v));
        d
    }

    /// The entries `deny` names, with the pins this entry holds for them.
    #[must_use]
    pub fn pinned(&self, deny: ApprovedDeny) -> PinnedDeny {
        let mut pins = self.accepted.deny_targets.clone();
        pins.retain(|p, _| deny.paths.contains(p));
        PinnedDeny { deny, pins }
    }
}

/// `[deny]` entries with the targets their paths protect. What `cplt trust`
/// shows is held as one of these while the user decides, so the answer covers
/// the targets that were reviewed, not where the paths point by then (#1306).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PinnedDeny {
    pub deny: ApprovedDeny,
    pub pins: DenyPins,
}

/// Whether `deny.env` may name `var` in a record. A variable cplt sets is
/// recorded only to keep the user's own value out ([`RecordedDeny::apply`]).
/// The hardening variables are refused, and so are the ones the sandbox rules
/// follow. An older cplt may have recorded one, so every reader of a record
/// filters with this too.
#[must_use]
pub fn deny_env_recordable(var: &str) -> bool {
    use crate::repo_config::{drops_user_value, is_cplt_set_env};
    !is_cplt_set_env(var)
        || drops_user_value(var)
            // yarn 1's counterpart of the hardening variables.
            && var != "YARN_IGNORE_SCRIPTS"
            && !var.starts_with("__CPLT_")
            && !crate::sandbox::HARDENING_ENV_VARS.iter().any(|h| h.name == var)
}

/// The pin [`AcceptedProposals::deny_targets`] stores for a deny path that
/// resolves to `target` with the checkout at `root`. `None` for a target
/// that is not valid UTF-8: it stays recorded, unpinned.
#[must_use]
pub fn deny_pin(entry: &str, target: &Path, root: &Path) -> Option<String> {
    let relative = !entry.starts_with('~') && !Path::new(entry).is_absolute();
    match target.strip_prefix(root) {
        Ok(rel) if relative => rel.to_str().map(|r| format!("rel:{r}")),
        _ => target.to_str().map(|t| format!("abs:{t}")),
    }
}

/// The target a pin from [`deny_pin`] names, for the checkout at `root`.
#[must_use]
pub fn pinned_target(pin: &str, root: &Path) -> Option<PathBuf> {
    if let Some(rel) = pin.strip_prefix("rel:") {
        Some(root.join(rel))
    } else {
        pin.strip_prefix("abs:").map(PathBuf::from)
    }
}

/// Every target `pins` holds for the deny path `entry`.
fn pinned_targets<'a>(
    pins: &'a DenyPins,
    entry: &str,
    root: &'a Path,
) -> impl Iterator<Item = PathBuf> + 'a {
    pins.get(entry)
        .into_iter()
        .flatten()
        .filter_map(|pin| pinned_target(pin, root))
}

/// Hash binding a release of recorded `[deny]` entries to exactly `released`,
/// for `cplt trust revoke --all --hash` (#1306).
#[must_use]
pub fn release_hash(released: &ApprovedDeny) -> String {
    sha256_hex(&format!(
        "cplt-release-v1\0{}",
        serde_json::to_string(released).unwrap_or_default()
    ))
}

/// `[deny]` entries as recorded in an approval, sorted and deduplicated.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct ApprovedDeny {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
}

impl ApprovedDeny {
    #[must_use]
    pub fn of(deny: &crate::repo_config::DenySection) -> Self {
        let mut d = Self {
            paths: deny.paths.clone(),
            env: deny.env.clone(),
        };
        for v in [&mut d.paths, &mut d.env] {
            v.sort_unstable();
            v.dedup();
        }
        d
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.env.is_empty()
    }

    /// Every entry of `a` and of `b`, sorted and deduplicated.
    #[must_use]
    pub fn union(a: &Self, b: &Self) -> Self {
        let mut d = a.clone();
        d.paths.extend(b.paths.iter().cloned());
        d.env.extend(b.env.iter().cloned());
        for v in [&mut d.paths, &mut d.env] {
            v.sort_unstable();
            v.dedup();
        }
        d
    }

    /// The entries of `self` that `other` does not have.
    #[must_use]
    pub fn minus(&self, other: &Self) -> Self {
        let not_in = |a: &[String], b: &[String]| -> Vec<String> {
            a.iter().filter(|v| !b.contains(v)).cloned().collect()
        };
        Self {
            paths: not_in(&self.paths, &other.paths),
            env: not_in(&self.env, &other.env),
        }
    }
}

/// What recorded deny entries protect now: where each path resolves, and the
/// target pinned when it was recorded if that is another one (#1306).
#[derive(Debug)]
pub struct DenyTargets {
    pub paths: Vec<(String, PathBuf)>,
    pub env: Vec<String>,
}

impl DenyTargets {
    /// Hardening variables are left out here too, not only when recording: one
    /// is never cleared on a record's say-so.
    pub fn take(deny: &ApprovedDeny, pins: &DenyPins, dir: &Path) -> Self {
        let mut paths = Vec::new();
        for p in &deny.paths {
            let now = crate::config::resolve_repo_path(p, dir);
            let mut targets = vec![now];
            for t in pinned_targets(pins, p, dir) {
                if !targets.contains(&t) {
                    targets.push(t);
                }
            }
            paths.extend(targets.into_iter().map(|t| (p.clone(), t)));
        }
        Self {
            paths,
            env: deny
                .env
                .iter()
                .filter(|v| deny_env_recordable(v))
                .cloned()
                .collect(),
        }
    }

    /// Each spelling once, in order.
    #[must_use]
    pub fn spellings(&self) -> Vec<String> {
        let mut v: Vec<String> = self.paths.iter().map(|(p, _)| p.clone()).collect();
        v.dedup();
        v
    }

    /// Entries that resolve somewhere else than when they were recorded.
    #[must_use]
    pub fn retargeted(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .paths
            .windows(2)
            .filter(|w| w[0].0 == w[1].0)
            .map(|w| w[0].0.clone())
            .collect();
        v.dedup();
        v
    }

    #[must_use]
    pub fn missing(&self, paths: &[PathBuf], env: &[String]) -> Self {
        Self {
            paths: self
                .paths
                .iter()
                .filter(|(_, target)| !paths.contains(target))
                .cloned()
                .collect(),
            env: self
                .env
                .iter()
                .filter(|v| !env.contains(v))
                .cloned()
                .collect(),
        }
    }
}

/// The recorded deny and its checkout binding, read independently of the
/// current `.cplt.toml` so removing the file cannot hide a retained restriction.
#[derive(Debug)]
pub struct RecordedDeny {
    pub approval_path: String,
    pub bound_here: bool,
    /// Only a `[deny]` record, not an approval.
    pub is_record: bool,
    targets: DenyTargets,
}

impl RecordedDeny {
    pub fn load(project_dir: &Path) -> Option<Self> {
        match load_trust_checked(project_dir) {
            Ok(Some(t)) => {
                let deny = t.accepted.deny.as_ref()?;
                Some(Self {
                    bound_here: deny_applies(&t, project_dir),
                    is_record: t.is_deny_record(),
                    targets: DenyTargets::take(
                        deny,
                        &t.accepted.deny_targets,
                        &crate::repo_config::config_anchor(project_dir),
                    ),
                    approval_path: t.repo.path,
                })
            }
            Ok(None) => None,
            Err(e) => {
                crate::ui::warn(&format!(
                    "The trust entry for this repository cannot be read ({e}), so any [deny] \
                     entries it recorded are not applied."
                ));
                None
            }
        }
    }

    /// Compare against the actual policy and apply the same targets we checked.
    /// For a variable cplt sets, only the user's own value is dropped.
    pub fn apply(&self, resolved: &mut crate::config::Resolved) -> ApprovedDeny {
        let missing = self.targets.missing(
            &resolved.deny_paths,
            &[&resolved.deny_env[..], &resolved.drop_user_env].concat(),
        );
        let lapsed = ApprovedDeny {
            paths: missing.spellings(),
            env: missing.env.clone(),
        };
        if self.bound_here && !lapsed.is_empty() {
            resolved
                .deny_paths
                .extend(missing.paths.into_iter().map(|(_, target)| target));
            let (own, denied): (Vec<_>, Vec<_>) = missing
                .env
                .into_iter()
                .partition(|v| crate::repo_config::is_cplt_set_env(v));
            resolved.drop_user_env.extend(own);
            resolved.deny_env.extend(denied);
            resolved.deny_env.sort_unstable();
            resolved.deny_env.dedup();
        }
        lapsed
    }

    /// The recorded paths that resolve somewhere else than when recorded.
    #[must_use]
    pub fn retargeted(&self) -> Vec<String> {
        self.targets.retargeted()
    }
}

/// The `[deny]` entries `entry` recorded that `deny` no longer has: removed
/// by a commit since the last approval. The launch keeps enforcing them, so a
/// restriction never lapses without a `cplt trust accept` that names it.
///
/// Paths compare by where they point, not by text: a recorded entry anchors
/// at the repository root (`root`), the current one at `deny_dir`, which is
/// a subdirectory when only a working-tree file under `--project-dir` loaded.
#[must_use]
pub fn lapsed_deny(
    entry: &TrustEntry,
    deny: &crate::repo_config::DenySection,
    deny_dir: &Path,
    root: &Path,
) -> ApprovedDeny {
    let Some(approved) = &entry.accepted.deny else {
        return ApprovedDeny::default();
    };
    let current: Vec<PathBuf> = deny
        .paths
        .iter()
        .map(|p| crate::config::resolve_repo_path(p, deny_dir))
        .collect();
    ApprovedDeny {
        // Also an entry still listed whose pinned target it no longer
        // resolves to (#1306): recording the current set releases that target.
        paths: approved
            .paths
            .iter()
            .filter(|p| {
                let now = crate::config::resolve_repo_path(p, root);
                !current.contains(&now)
                    || pinned_targets(&entry.accepted.deny_targets, p, root).any(|t| t != now)
            })
            .cloned()
            .collect(),
        // A hardening variable is never enforced from a record, so dropping
        // it releases nothing.
        env: approved
            .env
            .iter()
            .filter(|v| !deny.env.contains(v) && deny_env_recordable(v))
            .cloned()
            .collect(),
    }
}

/// What `cplt trust accept` at `project_dir` records once the user confirms:
/// the committed `deny`, pinned to where it points now. An entry bound to
/// another checkout is taken over without releasing anything, so it keeps what
/// it recorded, with its pins. Taken before any prompt (#1306).
#[must_use]
pub fn next_deny(
    entry: Option<&TrustEntry>,
    deny: ApprovedDeny,
    project_dir: &Path,
    root: &Path,
) -> PinnedDeny {
    let mut next = match entry {
        Some(t) if !deny_applies(t, project_dir) => {
            t.pinned(ApprovedDeny::union(&t.recorded_deny(), &deny))
        }
        _ => PinnedDeny {
            deny,
            pins: DenyPins::new(),
        },
    };
    pin_unpinned(&mut next.pins, &next.deny.paths, root);
    next
}

/// Pin each of `paths` that has no pin yet to where it resolves now.
fn pin_unpinned(pins: &mut DenyPins, paths: &[String], root: &Path) {
    for p in paths {
        if !pins.contains_key(p)
            && let Some(pin) = deny_pin(p, &crate::config::resolve_repo_path(p, root), root)
        {
            pins.insert(p.clone(), [pin].into());
        }
    }
}

/// Store `deny` as the whole `[deny]` of `a`.
pub fn set_deny(a: &mut AcceptedProposals, deny: PinnedDeny) {
    a.deny = Some(deny.deny);
    a.deny_targets = deny.pins;
}

/// One repository linked by an approval: the identity that was approved, and
/// the path it resolved to on this machine.
///
/// The path is what the grant is. It is re-validated on every launch like any
/// other named root, and never re-resolved from the identity — otherwise a
/// later directory rename would silently redirect a grant the user approved for
/// a specific tree.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct LinkedRepo {
    pub identity: String,
    pub path: String,
    /// The canonical checkout whose local config the approval wrote the root
    /// into, so `cplt trust revoke repos` from another worktree removes it
    /// there and nowhere else. Empty for records written before this field:
    /// revoke then uses the entry's `repo.path`, the checkout that approved
    /// last.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub checkout: String,
}

/// Compute a stable fingerprint for a repository.
///
/// Uses the canonical remote URL (preferred) or the canonicalized absolute
/// project path as fallback. Returns a hex-encoded SHA-256 (full 64 chars)
/// for use as a filename. This ensures collision resistance and stability
/// across Rust versions/platforms.
///
/// # Security — the fingerprint is NOT an authenticity signal
///
/// The remote URL is attacker-controllable (`git remote set-url origin
/// <victim>`), so the fingerprint alone cannot prove that a repo is the one an
/// approval was granted for. Consumers MUST additionally verify the local
/// checkout path with [`approved_path_matches`] before applying a trust
/// entry's approved keys. See that function's docs for the confused-deputy
/// attack this defends against.
pub fn repo_fingerprint(project_dir: &Path) -> String {
    fingerprint(canonical_remote(project_dir), project_dir)
}

/// The file name of the trust entry for `project_dir`. `Err` when git did not
/// answer: the fallback to the path would then name another file, so a record
/// would be missed or written twice without a word (#1306).
fn entry_name(project_dir: &Path) -> Result<String, String> {
    let remote = try_canonical_remote(project_dir)?;
    Ok(format!("{}.toml", fingerprint(remote, project_dir)))
}

fn fingerprint(remote: Option<String>, project_dir: &Path) -> String {
    let identity = remote.unwrap_or_else(|| {
        // Canonicalize to handle symlinks/relative paths consistently
        std::fs::canonicalize(project_dir).map_or_else(
            |_| project_dir.to_string_lossy().into_owned(),
            |p| p.to_string_lossy().into_owned(),
        )
    });

    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(identity.as_bytes());
    // Full SHA-256 hex (64 chars) — collision-resistant
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// Get the canonical remote URL for the git repo at `project_dir`.
///
/// Normalizes: strips `.git` suffix, lowercases host, converts SSH to HTTPS style.
pub(crate) fn canonical_remote(project_dir: &Path) -> Option<String> {
    try_canonical_remote(project_dir).ok().flatten()
}

/// [`canonical_remote`] that tells "no origin" (`Ok(None)`) from a git that
/// was refused, timed out or failed to run.
fn try_canonical_remote(project_dir: &Path) -> Result<Option<String>, String> {
    use crate::git::GitOutputError::Refused;
    let output = match crate::git::try_output(project_dir, &["remote", "get-url", "origin"]) {
        Ok(o) => o,
        Err(Refused) if !crate::sandbox::has_dot_git_or_is_bare(project_dir) => return Ok(None),
        // A directory that does not exist has no origin.
        Err(_) if !project_dir.is_dir() => return Ok(None),
        Err(e) => return Err(format!("git did not say what its origin is: {e}")),
    };
    if !output.status.success() {
        return Ok(None);
    }
    Ok(String::from_utf8(output.stdout)
        .ok()
        .map(|url| normalize_remote_url(url.trim())))
}

/// Split `[user@]host[:port]/path` (a URL with its scheme already stripped)
/// into a lowercased host plus the path, dropping a trailing `.git` or `/`.
///
/// The authority ends at the FIRST `/`, and `user@` is stripped from *that
/// segment only*. Splitting the whole remainder on the first `@` — what both
/// the `ssh://` and the HTTPS branch used to do — let an `@` anywhere in the
/// path discard the real host: `https://evil.example/x@github.com/me/fork`
/// normalized to `github.com/me/fork` while git connected to `evil.example`,
/// which defeated `allow_push` URL pinning, the trust store and the gh
/// repo-scope comparison alike (GHSA-xcvh-hxfg-f4cg).
fn host_and_path(rest: &str) -> String {
    // Trailing slash first: `repo.git/` does not end in `.git`, so trimming the
    // suffix before the slash left it in place and an otherwise identical URL
    // normalized differently.
    let rest = rest
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .trim_end_matches('/');
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };
    // `rsplit_once`: the host is what follows the LAST `@` of the authority,
    // so a `user:pass@` containing an `@` cannot smuggle a host in either.
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = host.split(':').next().unwrap_or(host).to_lowercase();
    match path {
        Some(path) => format!("{host}/{path}"),
        None => host,
    }
}

/// Normalize a git remote URL to a canonical form.
///
/// - `git@github.com:org/repo.git` → `github.com/org/repo`
/// - `https://github.com/org/repo.git` → `github.com/org/repo`
/// - Lowercases the host portion.
pub fn normalize_remote_url(url: &str) -> String {
    let url = url.trim();

    // SSH scheme: ssh://[user@]host[:port]/org/repo.git
    if let Some(rest) = url.strip_prefix("ssh://") {
        return host_and_path(rest);
    }

    // SSH shorthand: git@host:org/repo.git (also handles user@host:path)
    if let Some((user_host, path)) = url.split_once(':')
        && !path.starts_with("//")
        && user_host.contains('@')
    {
        let host = user_host.rsplit_once('@').map_or(user_host, |(_, h)| h);
        let path = path
            .trim_end_matches('/')
            .trim_end_matches(".git")
            .trim_end_matches('/');
        return format!("{}/{}", host.to_lowercase(), path);
    }

    // HTTPS/HTTP: https://[user@]host[:port]/org/repo.git
    if let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    {
        return host_and_path(rest);
    }

    // Fallback: use as-is
    url.to_string()
}

/// Resolve the trust store directory path.
///
/// Returns `~/.config/cplt/trust/` by default, or `<parent of $CPLT_CONFIG>/trust/`
/// if the `CPLT_CONFIG` env var overrides the config file location.
pub fn trust_dir() -> Option<PathBuf> {
    let config_dir = crate::config::config_dir()?;
    Some(config_dir.join(TRUST_DIR))
}

/// Largest trust entry read. The store is outside the sandbox, but a bounded,
/// no-follow read keeps a stray symlink or FIFO in it from hanging the launch.
const MAX_ENTRY_BYTES: u64 = 1 << 20;

/// Load the approval for a repository.
///
/// Returns `None` if no approval exists. A [`DENY_RECORD`] entry is not an
/// approval and reads as `None` here: every reader that asks "what is
/// approved" goes through this, so none can mistake a record for one (#1306).
/// [`load_trust_checked`] returns records too.
pub fn load_trust(project_dir: &Path) -> Option<TrustEntry> {
    read_entry(&entry_name(project_dir).ok()?)
        .ok()
        .flatten()
        .filter(|t| !t.is_deny_record())
}

/// The trust entry for a repository, approval or [`DENY_RECORD`], telling an
/// absent file from one that cannot be looked up, read or parsed. For
/// `cplt trust revoke` and the recorded-`[deny]` replay, which must not treat
/// an entry they could not read as absent. A symlink, FIFO or oversized file
/// is refused, not followed.
///
/// Includes the `[deny]` this checkout has in entries stored under another
/// origin ([`other_records`]), so changing `origin` does not lose it (#1306).
pub fn load_trust_checked(project_dir: &Path) -> Result<Option<TrustEntry>, String> {
    let name = entry_name(project_dir)?;
    let own = read_entry(&name)?;
    let others = other_records(project_dir, &name);
    if others.is_empty() {
        return Ok(own);
    }
    let mut entry = match own {
        Some(t) if deny_applies(&t, project_dir) => t,
        _ => new_deny_record(project_dir),
    };
    for (_, other) in others {
        let deny = other.accepted.deny.unwrap_or_default();
        entry.accepted.deny = Some(ApprovedDeny::union(
            entry.accepted.deny.as_ref().unwrap_or(&deny),
            &deny,
        ));
        for (p, pins) in other.accepted.deny_targets {
            entry
                .accepted
                .deny_targets
                .entry(p)
                .or_default()
                .extend(pins);
        }
    }
    Ok(Some(entry))
}

fn new_deny_record(project_dir: &Path) -> TrustEntry {
    TrustEntry {
        origin: DENY_RECORD.to_string(),
        repo: approved_identity(
            project_dir,
            &canonical_remote(project_dir).unwrap_or_default(),
        ),
        accepted: AcceptedProposals::default(),
    }
}

/// Entry files other than `own` that recorded `[deny]` for this checkout: its
/// origin changed since. One that cannot be read is skipped, since nothing
/// says it belongs here.
fn other_records(project_dir: &Path, own: &str) -> Vec<(PathBuf, TrustEntry)> {
    let here = std::cell::OnceCell::new();
    let mut found = Vec::new();
    for dir in crate::config::approval_dirs() {
        let Ok(files) = std::fs::read_dir(dir.join(TRUST_DIR)) else {
            continue;
        };
        for file in files.flatten() {
            let name = file.file_name();
            let Some(name) = name.to_str() else { continue };
            // A name that starts with `.` is a temporary or lock file.
            if name == own || name.starts_with('.') || !name.ends_with(".toml") {
                continue;
            }
            let Ok(Some(t)) = read_file(&file.path()) else {
                continue;
            };
            if t.recorded_deny().is_empty() {
                continue;
            }
            let same_repo = || {
                !t.repo.git_dir.is_empty()
                    && std::fs::canonicalize(&t.repo.git_dir).ok().as_ref()
                        == here
                            .get_or_init(|| crate::discover::verified_git_dir_of(project_dir))
                            .as_ref()
                    && here.get().is_some_and(Option::is_some)
            };
            if record_at(&t, project_dir) || same_repo() {
                found.push((file.path(), t));
            }
        }
    }
    found
}

fn read_entry(name: &str) -> Result<Option<TrustEntry>, String> {
    let file = crate::config::find_approval_file(TRUST_DIR, name)
        .map_err(|e| format!("cannot look up the trust file {name}: {e}"))?;
    file.map_or(Ok(None), |f| read_file(&f))
}

fn read_file(file: &Path) -> Result<Option<TrustEntry>, String> {
    let content = crate::untrusted::read_untrusted(file, MAX_ENTRY_BYTES)
        .map_err(|e| format!("cannot read {}: {e}", file.display()))?
        .ok_or_else(|| {
            format!(
                "cannot read {}: not a regular file of at most {MAX_ENTRY_BYTES} bytes",
                file.display()
            )
        })?;
    toml::from_str(&content)
        .map(Some)
        .map_err(|e| format!("cannot parse {}: {e}", file.display()))
}

/// Holds the lock on the trust store until dropped.
///
/// Every write of an entry takes it, so the launch's automatic `[deny]`
/// record (a read-modify-write) can never interleave with `accept` or
/// `revoke`: a stale copy cannot put back revoked keys, and two launches
/// cannot lose each other's additions.
struct StoreLock(#[allow(dead_code)] std::fs::File);

/// Longest wait for [`StoreLock`]. It is held for a few file operations, so a
/// longer wait means a stuck holder, which must not hang the launch.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

fn lock_store() -> Result<StoreLock, String> {
    let dir = trust_dir().ok_or("Cannot determine trust store directory")?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("Cannot create trust directory: {e}"))?;
    lock_at(&dir.join(".lock"), LOCK_WAIT)
}

fn lock_at(path: &Path, wait: std::time::Duration) -> Result<StoreLock, String> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let deadline = std::time::Instant::now() + wait;
    loop {
        // SAFETY: `file` is an open descriptor for the duration of the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(StoreLock(file));
        }
        let e = std::io::Error::last_os_error();
        let busy = matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
        );
        if !busy || std::time::Instant::now() >= deadline {
            return Err(format!("Cannot lock {}: {e}", path.display()));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Save a trust entry for a repository.
///
/// Creates the trust directory if it doesn't exist.
/// Uses atomic write (temp file + rename) to prevent corruption on crash.
///
/// `released` is what the user confirmed cplt may stop enforcing. If anything
/// else recorded would be lost, because a launch added it or a path moved
/// since, nothing is saved (#1306).
pub fn save_trust(
    project_dir: &Path,
    entry: &TrustEntry,
    released: &PinnedDeny,
) -> Result<(), String> {
    let _lock = lock_store()?;
    refuse_unreviewed(project_dir, Some(entry), released)?;
    save_locked(project_dir, entry, released)
}

/// Fail unless every recorded `[deny]` entry, and every target pinned for one,
/// is in `next` or in `released`.
fn refuse_unreviewed(
    project_dir: &Path,
    next: Option<&TrustEntry>,
    released: &PinnedDeny,
) -> Result<(), String> {
    let name = entry_name(project_dir)?;
    // With a record of its own under another origin, this checkout does not
    // see the entry another checkout holds in this slot, so it cannot have
    // reviewed what that one protects.
    if let Some(t) = read_entry(&name)?
        && !deny_applies(&t, project_dir)
        && !other_records(project_dir, &name).is_empty()
    {
        let at = crate::audit::escape_path(&t.repo.path);
        // Nobody can revoke in a checkout that is gone, and its entry may
        // still hold restrictions, so removing it stays the user's decision.
        if approval_is_orphaned(&t)
            && let Ok(Some(file)) = crate::config::find_approval_file(TRUST_DIR, &name)
        {
            let deny = t.recorded_deny();
            let holds: Vec<String> = deny
                .paths
                .iter()
                .chain(&deny.env)
                .map(|v| crate::audit::escape_path(v))
                .collect();
            return Err(format!(
                "the entry for this origin belongs to the checkout at {at}, which no longer \
                 exists. It records these [deny] entries: {}. If that checkout is not coming \
                 back, remove {} and run this again",
                if holds.is_empty() {
                    "none".to_string()
                } else {
                    holds.join(", ")
                },
                file.display()
            ));
        }
        return Err(format!(
            "the entry for this origin ({name}) belongs to the checkout at {at}. Run `cplt trust \
             revoke --all` there first"
        ));
    }
    let Some(stored) = load_trust_checked(project_dir)? else {
        return Ok(());
    };
    let recorded = stored.recorded_deny();
    let kept = next.map(TrustEntry::recorded_deny).unwrap_or_default();
    let root = crate::repo_config::config_anchor(project_dir);
    let kept_targets: Vec<PathBuf> = next
        .into_iter()
        .flat_map(|e| {
            kept.paths
                .iter()
                .flat_map(|p| pinned_targets(&e.accepted.deny_targets, p, &root))
        })
        .collect();
    let lost_env = recorded.minus(&kept).minus(&released.deny).env.len();
    // By target, not by name: a respelled entry still protects the same path,
    // and an unchanged name that now resolves elsewhere does not.
    let lost_paths = recorded
        .paths
        .iter()
        .filter(|p| match stored.accepted.deny_targets.get(*p) {
            Some(pins) => pins.iter().any(|pin| {
                !released.pins.get(*p).is_some_and(|r| r.contains(pin))
                    && pinned_target(pin, &root).is_some_and(|t| !kept_targets.contains(&t))
            }),
            None => {
                !kept.paths.contains(p)
                    && !released.deny.paths.contains(p)
                    && !kept_targets.contains(&crate::config::resolve_repo_path(p, &root))
            }
        })
        .count();
    if lost_env + lost_paths == 0 {
        return Ok(());
    }
    Err(format!(
        "{} [deny] entries were recorded for this repository meanwhile, or now resolve somewhere \
         else. Run `cplt trust` again and review what it shows now",
        lost_env + lost_paths
    ))
}

fn save_locked(
    project_dir: &Path,
    entry: &TrustEntry,
    released: &PinnedDeny,
) -> Result<(), String> {
    let dir = trust_dir().ok_or("Cannot determine trust store directory")?;
    let name = entry_name(project_dir)?;
    write_atomic(&dir, &name, &serialized(entry)?)?;
    clear_other_records(project_dir, &name, Some(entry), released)
}

/// `entry` as written. Never more than a read accepts: a larger file would
/// make every entry in it unreadable.
fn serialized(entry: &TrustEntry) -> Result<String, String> {
    let content =
        toml::to_string_pretty(entry).map_err(|e| format!("Cannot serialize trust entry: {e}"))?;
    if content.len() as u64 > MAX_ENTRY_BYTES {
        return Err(format!(
            "the trust entry would be larger than {MAX_ENTRY_BYTES} bytes"
        ));
    }
    Ok(content)
}

/// Drop the `[deny]` part of [`other_records`], which the entry just written
/// (or, without one, the confirmed release) replaces. Approvals in them are
/// kept.
///
/// An entry found only by its path is bound to another repository, and may
/// cover worktrees that `written` does not: it loses only what was released.
fn clear_other_records(
    project_dir: &Path,
    own: &str,
    written: Option<&TrustEntry>,
    released: &PinnedDeny,
) -> Result<(), String> {
    for (file, mut t) in other_records(project_dir, own) {
        let elsewhere =
            |e: &TrustEntry| !t.repo.git_dir.is_empty() && t.repo.git_dir != e.repo.git_dir;
        let rest = if written.is_some_and(elsewhere) {
            t.recorded_deny().minus(&released.deny)
        } else {
            ApprovedDeny::default()
        };
        let rest = t.pinned(rest);
        if rest.deny == t.recorded_deny() {
            continue;
        }
        if rest.deny.is_empty() {
            t.accepted.deny = None;
            t.accepted.deny_targets.clear();
        } else {
            set_deny(&mut t.accepted, rest);
        }
        if t.is_deny_record() && t.accepted.linked.is_empty() && t.accepted.deny.is_none() {
            std::fs::remove_file(&file)
                .map_err(|e| format!("Cannot remove {}: {e}", file.display()))?;
        } else if let (Some(dir), Some(name)) =
            (file.parent(), file.file_name().and_then(|n| n.to_str()))
        {
            write_atomic(dir, name, &serialized(&t)?)?;
        }
    }
    Ok(())
}

/// Write `dir/name` through a fresh temp file (never an existing one, never
/// through a symlink), then rename it into place.
fn write_atomic(dir: &Path, name: &str, content: &str) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .and_then(|mut f| f.write_all(content.as_bytes()));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Cannot write temp trust file: {e}"));
    }
    if let Err(e) = std::fs::rename(&tmp, dir.join(name)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Cannot rename trust file: {e}"));
    }
    Ok(())
}

/// What [`record_deny`] did with a launch's committed `[deny]`.
#[derive(Debug, Default, PartialEq)]
pub struct Recorded {
    /// The entry for this origin belongs to the checkout at this path, so
    /// nothing was written and its restrictions do not apply here.
    pub foreign: Option<String>,
    /// Entries not recorded because the record is full.
    pub over_limit: usize,
}

/// Record the committed `[deny]` of the launch repository (#1306): the record
/// becomes its union with `deny`, so an entry a later commit drops stays
/// enforced until `cplt trust accept` releases it by name.
///
/// `deny` must come from `HEAD`, never the working tree, which the agent can
/// write. `root` anchors its relative paths. Only an entry bound to this
/// repository is changed, and only its `[deny]` part: never its keys, linked
/// repositories or binding. With no entry, a [`DENY_RECORD`] is created.
pub fn record_deny(
    project_dir: &Path,
    deny: &crate::repo_config::DenySection,
    root: &Path,
) -> Result<Recorded, String> {
    let mut out = Recorded::default();
    let mut add = ApprovedDeny::of(deny);
    add.env.retain(|v| deny_env_recordable(v));
    // Union with nothing changes nothing: no lock, no write.
    if add.is_empty() {
        return Ok(out);
    }
    // Without the lock first: most launches add nothing, and those must not
    // write, wait or warn about a store they cannot write to.
    if add_deny(project_dir, &add, root, &mut out)?.is_none() {
        return Ok(out);
    }
    let _lock = lock_store()?;
    if let Some(entry) = add_deny(project_dir, &add, root, &mut out)? {
        save_locked(project_dir, &entry, &PinnedDeny::default())?;
    }
    Ok(out)
}

/// The entry for this checkout with `add` recorded, or `None` when that
/// changes nothing or the entry is another checkout's.
fn add_deny(
    project_dir: &Path,
    add: &ApprovedDeny,
    root: &Path,
    out: &mut Recorded,
) -> Result<Option<TrustEntry>, String> {
    if let Some(t) = read_entry(&entry_name(project_dir)?)?
        && !deny_applies(&t, project_dir)
    {
        out.foreign = Some(t.repo.path);
        return Ok(None);
    }
    let stored = load_trust_checked(project_dir)?;
    let mut entry = stored
        .clone()
        .unwrap_or_else(|| new_deny_record(project_dir));
    let a = &mut entry.accepted;
    let mut record = a.deny.take().unwrap_or_default();
    let mut room = MAX_RECORDED_DENY.saturating_sub(record.paths.len() + record.env.len());
    out.over_limit = 0;
    for (list, new) in [(&mut record.paths, &add.paths), (&mut record.env, &add.env)] {
        for v in new {
            if list.contains(v) {
                continue;
            }
            if room == 0 {
                out.over_limit += 1;
                continue;
            }
            room -= 1;
            list.push(v.clone());
        }
        list.sort_unstable();
    }
    pin_unpinned(&mut a.deny_targets, &record.paths, root);
    a.deny_targets.retain(|p, _| record.paths.contains(p));
    a.deny = Some(record);
    Ok((stored.as_ref() != Some(&entry)).then_some(entry))
}

/// Subdirectory of the trust dir holding host-opener disclosure markers.
const OPENER_SEEN_DIR: &str = "opener-seen";

/// `true` the first time `line` is shown for this repository, recording it
/// (#1091). The marker sits in the trust dir, which the sandbox cannot write,
/// and its name holds a hash of `line`, so a changed list is disclosed again
/// even if an old marker exists. An unwritable store fails open: the line is
/// shown again next launch.
pub fn first_disclosure(project_dir: &Path, line: &str) -> bool {
    let Some(dir) = trust_dir().map(|d| d.join(OPENER_SEEN_DIR)) else {
        return true;
    };
    let name = format!(
        "{}-{}",
        repo_fingerprint(project_dir),
        &sha256_hex(&format!("cplt-opener-v1\0{line}"))[..32]
    );
    let marker = dir.join(name);
    if marker.symlink_metadata().is_ok() {
        return false;
    }
    let _ = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&marker, b""));
    true
}

/// Remove the trust entry for a repository. `released` as for [`save_trust`].
pub fn revoke_trust(project_dir: &Path, released: &PinnedDeny) -> Result<(), String> {
    let _lock = lock_store()?;
    refuse_unreviewed(project_dir, None, released)?;
    let name = entry_name(project_dir)?;
    // From every root it is read from, or the other copy would keep it trusted.
    remove_in_dirs(&crate::config::approval_dirs(), &name)?;
    clear_other_records(project_dir, &name, None, released)
}

/// Replace the entry in every config root with `entry`: written atomically to
/// the resolved root first, and only then removed from the others. If the
/// write fails, every existing copy stays, so a retry still finds it.
pub fn replace_trust(project_dir: &Path, entry: &TrustEntry) -> Result<(), String> {
    let _lock = lock_store()?;
    let released = PinnedDeny::default();
    refuse_unreviewed(project_dir, Some(entry), &released)?;
    let name = entry_name(project_dir)?;
    write_then_clear(&crate::config::approval_dirs(), &name, &serialized(entry)?)?;
    clear_other_records(project_dir, &name, Some(entry), &released)
}

fn write_then_clear(dirs: &[PathBuf], name: &str, content: &str) -> Result<(), String> {
    let (first, rest) = dirs
        .split_first()
        .ok_or("Cannot determine trust store directory")?;
    let dir = first.join(TRUST_DIR);
    std::fs::create_dir_all(&dir).map_err(|e| format!("Cannot create trust directory: {e}"))?;
    write_atomic(&dir, name, content)?;
    // A root whose `trust/` is the destination itself (a symlinked root) holds
    // the entry just written, not a stale copy.
    use std::os::unix::fs::MetadataExt;
    let id = |d: &Path| {
        std::fs::metadata(d.join(TRUST_DIR))
            .ok()
            .map(|m| (m.dev(), m.ino()))
    };
    let dest = id(first);
    let others: Vec<PathBuf> = rest
        .iter()
        .filter(|d| dest.is_none() || id(d) != dest)
        .cloned()
        .collect();
    remove_in_dirs(&others, name)
}

/// Remove `<dir>/trust/<name>` from every root. Only a confirmed absence is
/// skipped: any other error leaves a copy that may still apply, so it fails.
fn remove_in_dirs(dirs: &[PathBuf], name: &str) -> Result<(), String> {
    for dir in dirs {
        let trust_file = dir.join(TRUST_DIR).join(name);
        match std::fs::remove_file(&trust_file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {}
            Err(e) => {
                return Err(format!(
                    "Cannot remove trust file {}: {e}. Its approvals may still apply",
                    trust_file.display()
                ));
            }
        }
    }
    Ok(())
}

/// Check if a specific key is approved for a repository.
pub fn is_key_approved(trust: &TrustEntry, key: &str) -> bool {
    trust.accepted.keys.iter().any(|k| k == key)
}

/// Filter a list of proposed keys to only those that are approved.
pub fn filter_approved<'a>(proposed: &[&'a str], trust: &TrustEntry) -> Vec<&'a str> {
    proposed
        .iter()
        .filter(|&&key| is_key_approved(trust, key))
        .copied()
        .collect()
}

/// Filter a list of proposed keys to only those NOT yet approved.
pub fn filter_unapproved<'a>(proposed: &[&'a str], trust: &TrustEntry) -> Vec<&'a str> {
    proposed
        .iter()
        .filter(|&&key| !is_key_approved(trust, key))
        .copied()
        .collect()
}

/// Get the current timestamp in ISO 8601 format (UTC).
///
/// Uses `std::time::SystemTime` — no external dependencies or shell-outs.
pub fn now_iso8601() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = duration.as_secs();

    // Convert unix timestamp to UTC date components
    let days = secs / 86400;
    let time_of_day = secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    // Civil date from days since epoch (algorithm from Howard Hinnant)
    let z = days as i64 + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    format!("{y:04}-{m:02}-{d:02}T{hours:02}:{minutes:02}:{seconds:02}Z")
}

/// Hash of everything a repository proposes, pinning an approval to the exact
/// values the user reviewed.
///
/// A stored hash that no longer matches makes the approval stale
/// ([`approval_is_stale`]), so the approved keys stop applying until the user
/// reviews the file again. That is the whole defence against a repository being
/// approved for one thing and later committing another.
///
/// The full SHA-256 hex (64 chars) is stored, not a prefix: this pins content
/// an adversary chooses, so collision resistance is the property being paid
/// for.
///
/// Two behaviours worth knowing:
///
/// - **Arrays are sorted first**, so reordering a proposal is not a change and
///   costs nobody a re-approval.
/// - **Unknown keys are hashed** (see [`crate::repo_config::RepoConfig::unknown`]),
///   which is a change from the hand-written hash this replaced. A key this
///   version cannot see grants nothing, so hashing it means an inert addition
///   costs one re-approval. The trade is deliberate: the alternative is a hash
///   that ignores part of the file it is supposed to pin, and it was exactly
///   that shape of exception — a field the hash did not cover — that let an
///   approval for `pass_env = ["TZ"]` survive into
///   `pass_env = ["AWS_SECRET_ACCESS_KEY"]` (#492).
pub fn proposal_content_hash(propose: &crate::repo_config::ProposeSection) -> String {
    let normalized = normalized(propose);
    // The fallback cannot collide with a real serialization: it is tagged, and
    // it carries the error. `ProposeSection` is plain data, so this is not
    // reachable today — but a hash that silently changed format would be a
    // security boundary failing quietly, which is the one thing it must not do.
    let canonical = serde_json::to_string(&normalized)
        .unwrap_or_else(|e| format!("cplt-proposal-hash-fallback:{e}:{normalized:?}"));
    sha256_hex(&canonical)
}

fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(s.as_bytes());
    // Full SHA-256 hex (64 chars) — collision-resistant content pinning
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hash of one proposed key's normalized value (#1002), pinning the approval
/// of that key to the exact value reviewed. Same normalization as
/// [`proposal_content_hash`]; the key name is part of the input so two keys
/// with equal values never share a hash.
#[must_use]
pub fn key_value_hash(propose: &crate::repo_config::ProposeSection, key: &str) -> Option<String> {
    // Fail closed: a value that cannot be serialized or found at its path
    // (null, e.g. a lost name-to-path mapping) has no hash, and a key with no
    // hash is never approved. Hashing null instead would let any later value
    // match.
    let v = key_value_json(propose, key)?;
    Some(sha256_hex(&format!("cplt-key-v1\0{key}\0{v}")))
}

/// The normalized value of one proposed key, exactly as [`key_value_hash`]
/// hashes it. `None` when absent or null.
#[must_use]
pub fn key_value_json(
    propose: &crate::repo_config::ProposeSection,
    key: &str,
) -> Option<serde_json::Value> {
    let value = serde_json::to_value(normalized(propose)).ok()?;
    // `sandbox.pass_env` is the one key not spelled as its `[propose]` path.
    let field = if key == "sandbox.pass_env" {
        "pass_env"
    } else {
        key
    };
    let pointer = format!("/{}", field.replace('.', "/"));
    value.pointer(&pointer).filter(|v| !v.is_null()).cloned()
}

/// The keys of `entry` that apply to `propose` as it stands now.
///
/// Per-key entry: a key applies only while it is proposed and its stored
/// hash equals the hash of its current value. A key in `keys` with no stored
/// hash never applies. Legacy entry (no per-key hashes): all of `keys`, but
/// only while the whole-proposal hash matches, as before #1002.
///
/// Does not check which repository the entry is bound to; callers do that
/// ([`verdict`], [`approved_path_matches`]).
#[must_use]
pub fn approved_for(
    entry: &TrustEntry,
    propose: &crate::repo_config::ProposeSection,
    dir: &Path,
) -> Vec<String> {
    approved_for_targets(entry, propose, &Targets::take(propose, dir))
}

/// [`approved_for`] against an already-resolved snapshot, so a caller that
/// goes on to show or grant the targets uses the values that were checked.
#[must_use]
pub fn approved_for_targets(
    entry: &TrustEntry,
    propose: &crate::repo_config::ProposeSection,
    targets: &Targets,
) -> Vec<String> {
    let a = &entry.accepted;
    if a.key_hashes.is_empty() {
        return if approval_is_stale(&a.content_hash, &proposal_content_hash(propose)) {
            Vec::new()
        } else {
            a.keys
                .iter()
                .filter(|k| targets.pinned(a, k))
                .cloned()
                .collect()
        };
    }
    let proposed = crate::repo_config::proposed_keys(propose);
    a.keys
        .iter()
        .filter(|k| {
            proposed.contains(&k.as_str())
                && key_value_hash(propose, k).is_some_and(|h| a.key_hashes.get(*k) == Some(&h))
                && targets.pinned(a, k)
        })
        .cloned()
        .collect()
}

/// The proposal keys whose values are paths the launch resolves.
pub const PATH_KEYS: [&str; 3] = ["allow.read", "allow.write", "allow.socket"];

fn path_entries<'a>(propose: &'a crate::repo_config::ProposeSection, key: &str) -> &'a [String] {
    match key {
        "allow.read" => &propose.allow.read,
        "allow.write" => &propose.allow.write,
        "allow.socket" => &propose.allow.socket,
        _ => &[],
    }
}

/// One resolution of every proposed path, taken once and then used for the
/// check, the display, the printed hash, the pin and the grant, so none of
/// them can see a different target than another (a symlink retargeted in
/// between).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Targets {
    dir: PathBuf,
    /// Per path key: `(entry as written, lexical spelling, resolved target)`.
    by_key: std::collections::BTreeMap<&'static str, Vec<(String, PathBuf, PathBuf)>>,
}

impl Targets {
    /// Resolve every path entry the way the launch does
    /// ([`crate::config::resolve_repo_path`]).
    #[must_use]
    pub fn take(propose: &crate::repo_config::ProposeSection, dir: &Path) -> Self {
        let by_key = PATH_KEYS
            .iter()
            .map(|&k| {
                let v = path_entries(propose, k)
                    .iter()
                    .map(|p| {
                        (
                            p.clone(),
                            crate::config::repo_path_spelled(p, dir),
                            crate::config::resolve_repo_path(p, dir),
                        )
                    })
                    .collect();
                (k, v)
            })
            .collect();
        Self {
            dir: dir.to_path_buf(),
            by_key,
        }
    }

    /// The directory relative entries were anchored to.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// `(entry, resolved target)` for `key`, in written order.
    pub fn entries(&self, key: &str) -> impl Iterator<Item = (&str, &Path)> {
        self.by_key
            .get(key)
            .into_iter()
            .flatten()
            .map(|(e, _, t)| (e.as_str(), t.as_path()))
    }

    /// One display line per entry of `key`, from this snapshot: the entry
    /// as written, plus where it resolves when that differs. Repo-controlled
    /// text, escaped.
    #[must_use]
    pub fn display(&self, key: &str) -> Vec<String> {
        self.by_key
            .get(key)
            .into_iter()
            .flatten()
            .map(|(e, s, t)| {
                let shown = e.escape_debug();
                if s == t {
                    shown.to_string()
                } else {
                    format!(
                        "{shown}  (resolves to {})",
                        t.to_string_lossy().escape_debug()
                    )
                }
            })
            .collect()
    }

    /// Whether some entry of `key` resolves somewhere other than its
    /// spelling, through a symlink (or a macOS firmlink or `/.nofollow`).
    fn hash(&self, key: &str) -> String {
        self.hash_with(key, true)
    }

    /// The checkout-relative pin of `key` (the one an approval stores), so
    /// worktrees of one repository agree on it. For change detection of the
    /// lapse notice (#1314).
    #[must_use]
    pub fn shared_pin(&self, key: &str) -> String {
        self.hash(key)
    }

    fn elsewhere(&self, key: &str) -> bool {
        self.by_key
            .get(key)
            .is_some_and(|v| v.iter().any(|(_, s, t)| s != t))
    }

    /// Hash of `key`'s targets. Raw path bytes, never a lossy string, so two
    /// distinct targets never share a pin.
    ///
    /// `shared`: the stored pin, where a relative entry whose target is inside
    /// the checkout is hashed relative to it, so worktrees of one repository
    /// share the pin (the launch binds the approval to the repository
    /// separately). An absolute or `~` entry always hashes its absolute
    /// target. Without `shared` (the printed review hash, which accept can
    /// check with no stored approval) every target is absolute, so the same
    /// text in another repository never matches.
    fn hash_with(&self, key: &str, shared: bool) -> String {
        use sha2::{Digest, Sha256};
        let mut parts: Vec<Vec<u8>> = self
            .entries(key)
            .map(|(e, t)| {
                // Classified by the written entry: `~` stays home-relative
                // even when HOME is unset and expansion leaves it relative.
                let relative_entry = shared && !e.starts_with('~') && !Path::new(e).is_absolute();
                let (tag, p): (&[u8], &Path) = match t.strip_prefix(&self.dir) {
                    Ok(rel) if relative_entry => (b"rel:", rel),
                    _ => (b"abs:", t),
                };
                [tag, p.as_os_str().as_encoded_bytes()].concat()
            })
            .collect();
        parts.sort_unstable();
        let mut h = Sha256::new();
        h.update(b"cplt-targets-v2\0");
        h.update(key.as_bytes());
        for part in parts {
            h.update(b"\0");
            h.update(&part);
        }
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Whether `key` still resolves where it did when approved. An entry
    /// written before targets were recorded has no hash to compare, so it
    /// keeps applying only while no entry goes through a symlink; otherwise
    /// the key is pending until one `cplt trust accept` records its targets.
    #[must_use]
    pub fn pinned(&self, a: &AcceptedProposals, key: &str) -> bool {
        if !PATH_KEYS.contains(&key) {
            return true;
        }
        match a.key_targets.get(key) {
            Some(h) => *h == self.hash(key),
            None => !self.elsewhere(key),
        }
    }
}

/// The hash `cplt trust` prints and `cplt trust accept --hash` checks: the
/// proposal text, plus where its paths resolve whenever one goes through a
/// symlink. A commit that retargets a symlink keeps the text, and so the
/// content hash, but changes this. Equal to [`proposal_content_hash`] when no
/// path resolves elsewhere, so a hash printed for such a proposal is unchanged.
#[must_use]
pub fn reviewed_hash(
    propose: &crate::repo_config::ProposeSection,
    deny: &crate::repo_config::DenySection,
    targets: &Targets,
    released: &ApprovedDeny,
) -> String {
    let content = proposal_content_hash(propose);
    // Recorded `[deny]` entries this accept stops enforcing (#1306): a
    // hash-bound accept confirms exactly that set. Left out while empty, so
    // every hash printed before is unchanged.
    let content = if released.is_empty() {
        content
    } else {
        sha256_hex(&format!(
            "cplt-release-v1\0{content}\0{}",
            serde_json::to_string(released).unwrap_or_default()
        ))
    };
    // Accept records the current `[deny]`, which can release a restriction,
    // so a hash-bound accept must cover it too. Left out while empty, so the
    // printed hash of a proposal with no `[deny]` and no symlink is unchanged.
    let deny = ApprovedDeny::of(deny);
    if deny.is_empty() && !PATH_KEYS.iter().any(|k| targets.elsewhere(k)) {
        return content;
    }
    let content = format!(
        "{content}\0{}",
        serde_json::to_string(&deny).unwrap_or_default()
    );
    let hashes: Vec<String> = PATH_KEYS
        .iter()
        .map(|k| targets.hash_with(k, false))
        .collect();
    sha256_hex(&format!(
        "cplt-reviewed-v4\0{content}\0{}",
        hashes.join("\0")
    ))
}

/// Record `keys` as approved for `propose` as it stands now: per-key hashes
/// for exactly these keys, target pins from `targets`, plus the
/// whole-proposal hash for older cplt.
pub fn pin_keys(
    accepted: &mut AcceptedProposals,
    keys: Vec<String>,
    propose: &crate::repo_config::ProposeSection,
    targets: &Targets,
) {
    // A key with no hash is not recorded at all, so it stays pending.
    accepted.key_hashes = keys
        .iter()
        .filter_map(|k| Some((k.clone(), key_value_hash(propose, k)?)))
        .collect();
    accepted.keys = keys;
    accepted
        .keys
        .retain(|k| accepted.key_hashes.contains_key(k));
    accepted.keys.sort_unstable();
    accepted.keys.dedup();
    accepted.key_targets = accepted
        .keys
        .iter()
        .filter(|k| PATH_KEYS.contains(&k.as_str()))
        .map(|k| (k.clone(), targets.hash(k)))
        .collect();
    accepted.content_hash = proposal_content_hash(propose);
}

fn normalized(propose: &crate::repo_config::ProposeSection) -> crate::repo_config::ProposeSection {
    // Serialized whole, never field by field. The hand-written version listed
    // the fields it knew about, and `pass_env` was added to `[propose]` in #443
    // and never added here: an approval granted for `pass_env = ["TZ"]` went on
    // covering `pass_env = ["AWS_SECRET_ACCESS_KEY"]` with no re-prompt, because
    // the hash did not change. `gradle_init` was missing the same way. A list
    // that has to be updated in a second file every time a proposal is added is
    // a list that will be out of date again.
    //
    // JSON rather than TOML: `unknown` is a flattened map, and TOML refuses a
    // value emitted after a table, so a future key would make this fail to
    // serialize. Serialization order is the struct's declaration order and, for
    // `unknown`, the `BTreeMap`'s — both stable across runs and builds.
    //
    // `unknown` is included deliberately. A key this version cannot see grants
    // nothing, but the next version may understand it, and an approval given
    // when it was inert must not survive into a cplt that acts on it.
    // Lists are sorted first, so reordering a proposal is not a change and does
    // not cost the user a re-approval. A future list field that is not sorted
    // here simply hashes in its written order — stricter, never looser.
    let mut normalized = propose.clone();
    normalized.pass_env.sort_unstable();
    normalized.repos.sort_unstable();
    normalized.allow.read.sort_unstable();
    normalized.allow.write.sort_unstable();
    normalized.allow.socket.sort_unstable();
    normalized.allow.ports.sort_unstable();
    normalized.allow.localhost.sort_unstable();
    normalized.allow.domains.sort_unstable();
    normalized.proxy.allow_private_domains.sort_unstable();
    normalized
}

/// Decide whether a stored approval is stale relative to the current proposal
/// content hash and must be re-approved before its keys can be applied.
///
/// Security: an EMPTY `stored_hash` is a legacy trust file written before content
/// pinning existed. It pins nothing, so it MUST be treated as stale — never as a
/// match. If it were treated as "matches", the previously-approved keys would be
/// applied against arbitrary (possibly malicious) proposal *values* with no
/// re-prompt. Any mismatch — including empty-vs-current — invalidates, forcing a
/// one-time re-approval that writes a real hash.
pub fn approval_is_stale(stored_hash: &str, current_hash: &str) -> bool {
    stored_hash != current_hash
}

/// How a stored approval relates to the proposal in front of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalStatus {
    /// The whole proposal is unchanged since the last accept.
    Current,
    /// The proposal changed since the last accept. Keys whose own value is
    /// unchanged still apply ([`approved_for`]); the rest are pending.
    Changed,
    /// Stale, and there is nothing left to approve: the proposal the entry was
    /// granted for no longer exists (#560). Reporting this as "changed" sent
    /// the user to `cplt trust accept`, which then said there was nothing to do.
    Outlived,
}

/// Classify `entry` against the current proposal.
///
/// `nothing_proposed` must mean "the committed file proposes nothing", not
/// "nothing reached us": a `[propose]` stripped from an uncommitted file is a
/// proposal waiting for a commit, not one that is gone.
///
/// `Outlived` never applies keys. What `Current` and `Changed` apply is
/// decided per key by [`granted_keys`].
#[must_use]
pub fn approval_status(
    entry: &TrustEntry,
    current_hash: &str,
    nothing_proposed: bool,
) -> ApprovalStatus {
    if !approval_is_stale(&entry.accepted.content_hash, current_hash) {
        ApprovalStatus::Current
    } else if nothing_proposed {
        ApprovalStatus::Outlived
    } else {
        ApprovalStatus::Changed
    }
}

/// What the launch gate concludes about a stored approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No trust entry for this repository.
    NoEntry,
    /// An entry exists, but it was granted in a different repository.
    Foreign,
    /// Any [`ApprovalStatus`] of an entry bound to this repository.
    Status(ApprovalStatus),
}

/// The launch gate's rule, in one place: `cplt trust show --json` and
/// `cplt config show` call this too, so none of them can say "approved" about
/// a proposal the launch refuses.
#[must_use]
pub fn verdict(
    entry: Option<&TrustEntry>,
    project_dir: &Path,
    loaded: &crate::repo_config::LoadedRepoConfig,
) -> Verdict {
    let Some(t) = entry else {
        return Verdict::NoEntry;
    };
    if !approved_path_matches(t, project_dir) {
        return Verdict::Foreign;
    }
    let current_hash = proposal_content_hash(&loaded.config.propose);
    let nothing_proposed = !loaded.propose_dropped
        && crate::repo_config::proposed_keys(&loaded.config.propose).is_empty();
    Verdict::Status(approval_status(t, &current_hash, nothing_proposed))
}

/// The keys the launch applies under `verdict`: only an approval bound to
/// this repository grants anything, and only for keys whose value is unchanged
/// since they were approved ([`approved_for`]).
#[must_use]
pub fn granted_keys(
    entry: Option<&TrustEntry>,
    verdict: Verdict,
    propose: &crate::repo_config::ProposeSection,
    dir: &Path,
) -> Vec<String> {
    granted_keys_targets(entry, verdict, propose, &Targets::take(propose, dir))
}

/// [`granted_keys`] against a snapshot the caller then grants from.
#[must_use]
pub fn granted_keys_targets(
    entry: Option<&TrustEntry>,
    verdict: Verdict,
    propose: &crate::repo_config::ProposeSection,
    targets: &Targets,
) -> Vec<String> {
    match (entry, verdict) {
        (Some(t), Verdict::Status(ApprovalStatus::Current | ApprovalStatus::Changed)) => {
            approved_for_targets(t, propose, targets)
        }
        _ => Vec::new(),
    }
}

/// What `cplt trust accept` saves after linking repositories. Normally
/// `candidate`. If a proposed path moved meanwhile, nothing is approved: the
/// prior entry (keys, pins, recorded `[deny]`) is kept as it was, and only
/// the candidate's new `linked` records are added, so `cplt trust revoke` can
/// find the roots just created. `prior` is the stored entry, whether bound
/// here or orphaned (the takeover case), never a default in its place.
#[must_use]
pub fn entry_after_link(
    prior: Option<&TrustEntry>,
    candidate: TrustEntry,
    moved: bool,
) -> TrustEntry {
    if !moved {
        return candidate;
    }
    let mut kept = prior.cloned().unwrap_or_else(|| TrustEntry {
        repo: candidate.repo.clone(),
        ..Default::default()
    });
    // Merged, never replaced: the stored records are how revoke finds roots
    // made earlier, including an orphaned entry's.
    for repo in candidate.accepted.linked {
        if !kept
            .accepted
            .linked
            .iter()
            .any(|l| l.path == repo.path && l.checkout == repo.checkout)
        {
            kept.accepted.linked.push(repo);
        }
    }
    kept
}

/// What `cplt trust accept` leaves behind for an [`ApprovalStatus::Outlived`]
/// entry: `None` to delete it, or an entry that approves nothing.
///
/// The entry is kept only when it records linked repositories. That record is
/// the only way `cplt trust revoke --all` can find the roots an approval
/// created, and accept never unlinks (see `trust_accept`), so dropping it would
/// strand a read/write/execute grant no command could withdraw. What is kept
/// approves no key and is pinned to the current (empty) proposal, so a
/// proposal that comes back later is new and needs a fresh approval.
#[must_use]
pub fn retire_outlived(entry: TrustEntry, current_hash: &str) -> Option<TrustEntry> {
    if entry.accepted.linked.is_empty() {
        return None;
    }
    Some(TrustEntry {
        origin: String::new(),
        repo: entry.repo,
        accepted: AcceptedProposals {
            keys: Vec::new(),
            approved_at: now_iso8601(),
            linked: entry.accepted.linked,
            repos: entry.accepted.repos,
            content_hash: current_hash.to_string(),
            key_hashes: std::collections::BTreeMap::new(),
            key_targets: std::collections::BTreeMap::new(),
            // Cleared by the accept that retires it; that accept names what lapses.
            deny: None,
            deny_targets: DenyPins::new(),
        },
    })
}

/// A checkout named after `identity` beside the project, found with one `stat`
/// and no git spawn so launch can call it (#977). Not verified:
/// `cplt trust accept repos` checks the origin before linking.
pub fn sibling_checkout(project_dir: &Path, identity: &str) -> Option<PathBuf> {
    let name = identity.rsplit('/').next().unwrap_or(identity);
    let dir = project_dir.parent()?.join(name);
    // `symlink_metadata`, not `exists`: a symlinked sibling or `.git` would
    // point the report at a tree somewhere else (#993).
    let real = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_symlink());
    (dir != project_dir && real(&dir) && real(&dir.join(".git"))).then_some(dir)
}

/// Repositories in `now` but not in `before`, and the reverse (#982).
pub fn repos_diff<'a>(before: &'a [String], now: &'a [String]) -> (Vec<&'a str>, Vec<&'a str>) {
    let added = now
        .iter()
        .filter(|r| !before.contains(r))
        .map(String::as_str);
    let removed = before
        .iter()
        .filter(|r| !now.contains(r))
        .map(String::as_str);
    (added.collect(), removed.collect())
}

/// Check whether a trust entry applies to the repository at `project_dir`.
///
/// # Why (Finding 4 — trust identity is a spoofable git origin URL)
///
/// [`repo_fingerprint`] keys the trust store on the normalized git remote URL,
/// which the repo can forge: a malicious checkout can `git remote set-url
/// origin <victim>` and copy the victim's approved `[propose]` block verbatim
/// (so the pinned content hash matches too) to inherit the victim's approved
/// dangerous permissions with no re-prompt — a classic confused-deputy
/// escalation. An origin-URL match is therefore NOT sufficient authentication.
///
/// To defeat this, every approval is also bound to the **repository** it was
/// granted in: the shared git directory behind the checkout, recorded in
/// `repo.git_dir`. Presenting a trusted fingerprint from a different repository
/// does not auto-apply, and the user must re-approve. An attacker's clone is a
/// different repository whatever it names as `origin`, and it cannot become the
/// victim's without already controlling that repository.
///
/// # Why the repository and not the checkout (#516)
///
/// The bind used to be the absolute checkout path. `git worktree` gives one
/// repository several checkouts, and one entry per origin can record only one
/// path — so the second worktree was refused ("already trusted for a different
/// checkout") and, once approved, took the entry from the first. Trust
/// ping-ponged between worktrees for as long as the workflow lasted.
///
/// Every worktree of a repository reports the main checkout's `.git`, which is
/// what [`crate::discover::git_dir_of`] returns and already how the git push
/// gate decides that a worktree is the launch repository. One approval
/// therefore covers them all, and a separate clone still has to approve.
///
/// The repository is the one [`crate::discover::verified_git_dir_of`]
/// confirms, not merely the one git reports. A `.git` pointer file or a
/// `commondir` file sits in the checkout and can name any repository; it counts
/// only when the named repository points back (a linked worktree git created)
/// or the git dir lies inside the checkout. Otherwise the directory has no
/// repository identity here, and an approval recorded with one never applies.
/// A checkout whose own layout is not confirmed (a submodule, or a separate
/// git dir outside the checkout) is approved by path instead: `cplt trust
/// accept` there records no git dir.
///
/// The value pinning is untouched and does the per-branch work the worktree
/// workflow needs: a worktree on a branch that *changed* `[propose]` has a
/// different content hash, so it is stale and prompts, approval or not.
///
/// A repository with no `origin` is fingerprinted by its checkout path, so its
/// worktrees land in separate trust files and each approves once. Nothing
/// overwrites anything there, which is why it is left alone.
///
/// # Legacy entries
///
/// An entry written before `repo.git_dir` existed has only `repo.path`, so the
/// repository is resolved from that path instead — same property, and an
/// existing approval covers its worktrees without a re-approval. When the path
/// is not in a repository (or the entry predates path binding and is empty),
/// the comparison falls back to the recorded path itself, canonicalized on both
/// sides so cosmetic differences don't force a spurious re-approval.
///
/// A recorded git dir is **authoritative**: it never falls back to the path.
/// The path record churns — it is whichever checkout approved last, and a
/// worktree workflow deletes those routinely — so a fallback would let a
/// different clone dropped at a since-removed worktree's path inherit the
/// approval.
///
/// # Fail-closed
///
/// This is a security gate, so a failure to resolve either side MUST be treated
/// as a mismatch, never as a match. A recorded git dir that no longer
/// canonicalizes, a project directory that is in no repository, a stored path
/// that is missing or unreadable: each returns `false` (not trusted →
/// re-approval required) rather than falling back to a lexical comparison,
/// which could pass on non-normalized or spoofed input.
pub fn approved_path_matches(entry: &TrustEntry, project_dir: &Path) -> bool {
    // A recorded repository is the whole answer, match or not: falling back to
    // the churning path record would re-open what the binding closes.
    if !entry.repo.git_dir.is_empty() {
        let Ok(approved_repo) = std::fs::canonicalize(Path::new(&entry.repo.git_dir)) else {
            return false;
        };
        return crate::discover::verified_git_dir_of(project_dir) == Some(approved_repo);
    }
    if entry.repo.path.is_empty() {
        return false;
    }
    // Legacy entry: resolve the repository from the recorded checkout path.
    if let Some(approved_repo) = crate::discover::verified_git_dir_of(Path::new(&entry.repo.path))
        && crate::discover::verified_git_dir_of(project_dir) == Some(approved_repo)
    {
        return true;
    }
    // Fail closed: a canonicalize error on either side means "not trusted".
    let (Ok(stored), Ok(current)) = (
        std::fs::canonicalize(Path::new(&entry.repo.path)),
        std::fs::canonicalize(project_dir),
    ) else {
        return false;
    };
    stored == current
}

/// Whether the `[deny]` recorded in `entry` applies at `project_dir`: the
/// repository it was recorded in, or the same checkout path. Wider than
/// [`approved_path_matches`] on purpose, since it only ever tightens: a
/// rewritten `.git` must not turn the record off (#1306). That holds for the
/// `[deny]` of an approval too; what the approval grants stays bound to its
/// repository, so never decide a grant with this.
#[must_use]
pub fn deny_applies(entry: &TrustEntry, project_dir: &Path) -> bool {
    record_at(entry, project_dir) || approved_path_matches(entry, project_dir)
}

fn record_at(entry: &TrustEntry, project_dir: &Path) -> bool {
    std::fs::canonicalize(&entry.repo.path)
        .is_ok_and(|p| std::fs::canonicalize(project_dir).is_ok_and(|q| p == q))
}

/// Whether `cplt trust accept` or `revoke` run at `project_dir` may change
/// `entry`: it covers this repository, its repository is gone, or this is the
/// exact checkout path that approved it while git still reports the recorded
/// repository there. The last case lets a checkout whose
/// layout no longer verifies (a submodule, a separate git dir outside the
/// checkout) rebind its own approval by path. `accept` still carries no stored
/// key unless [`approved_path_matches`] holds, so that case grants nothing the
/// user does not approve again.
#[must_use]
pub fn may_change(entry: &TrustEntry, project_dir: &Path) -> bool {
    approved_path_matches(entry, project_dir)
        || approval_is_orphaned(entry)
        || (!entry.repo.path.is_empty()
            && std::fs::canonicalize(&entry.repo.path)
                .is_ok_and(|p| std::fs::canonicalize(project_dir).is_ok_and(|q| p == q))
            // Still the repository that approved, as git reports it: another
            // repository placed at a removed worktree's path is not.
            && (entry.repo.git_dir.is_empty()
                || std::fs::canonicalize(&entry.repo.git_dir).ok()
                    == crate::discover::git_dir_of(project_dir)))
}

/// Whether the repository an approval was granted in can no longer be resolved
/// on disk, so the entry is orphaned and another checkout may take it over.
///
/// The counterpart to [`approved_path_matches`] on the write side, and it has
/// to ask the same question: a worktree workflow deletes checkouts, so the
/// recorded *path* going missing says nothing about whether the approval is
/// still live. Only the recorded repository does. Judging by the path would let
/// a foreign clone claiming the same origin overwrite an entry that still
/// covers the main checkout and every other worktree of it.
///
/// Fails closed in the direction that matters here: an entry that still
/// resolves is never treated as orphaned, so a live approval cannot be taken
/// over. The other direction is deliberate — an unresolvable repository (moved,
/// deleted, unmounted, unreadable ancestor) leaves the owner to re-approve,
/// which is denial of service, never an inherited grant.
#[must_use]
pub fn approval_is_orphaned(entry: &TrustEntry) -> bool {
    let recorded = if entry.repo.git_dir.is_empty() {
        &entry.repo.path
    } else {
        &entry.repo.git_dir
    };
    std::fs::canonicalize(Path::new(recorded)).is_err()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1306: the entry lock serializes writers, even within one process.
    #[test]
    fn entry_lock_serializes_writers() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(".x.lock");
        let held = lock_at(&path, LOCK_WAIT).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.clone();
        let t = std::thread::spawn(move || {
            let _l = lock_at(&p, LOCK_WAIT).unwrap();
            tx.send(()).unwrap();
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "a second writer got the lock while it was held"
        );
        // Checked from another thread, so a wait without an end fails here.
        let (tx, short) = std::sync::mpsc::channel();
        let p = path.clone();
        std::thread::spawn(move || {
            let r = lock_at(&p, std::time::Duration::from_millis(50));
            tx.send(r.is_err()).unwrap();
        });
        assert_eq!(
            short.recv_timeout(std::time::Duration::from_secs(2)),
            Ok(true),
            "a held lock must give up with an error, not hang the launch"
        );
        drop(held);
        rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        t.join().unwrap();
    }

    /// #1306: a record's marker keeps it out of every approval reader, and
    /// pins round-trip relative to the checkout.
    #[test]
    fn deny_pins_are_checkout_relative() {
        let root = Path::new("/r");
        assert_eq!(
            deny_pin("a", Path::new("/r/a"), root).as_deref(),
            Some("rel:a")
        );
        assert_eq!(
            deny_pin("/r/a", Path::new("/r/a"), root).as_deref(),
            Some("abs:/r/a")
        );
        assert_eq!(
            pinned_target("rel:a", Path::new("/w")),
            Some(PathBuf::from("/w/a"))
        );
        assert!(!deny_env_recordable("npm_config_ignore_scripts"));
        assert!(!deny_env_recordable("YARN_IGNORE_SCRIPTS"));
        assert!(deny_env_recordable("MY_SECRET"));
    }

    /// A variable cplt sets is recorded only where the launch would drop the
    /// user's own value of it, and never when it is a hardening variable.
    #[test]
    fn a_record_holds_the_cplt_variables_whose_user_value_is_dropped() {
        for v in ["JAVA_TOOL_OPTIONS", "GRADLE_OPTS", "TMPDIR"] {
            assert!(deny_env_recordable(v), "{v}");
        }
        for v in ["CLAUDE_CONFIG_DIR", "GOCACHE", "__CPLT_X"] {
            assert!(!deny_env_recordable(v), "{v}");
        }
        for h in crate::sandbox::HARDENING_ENV_VARS {
            assert!(!deny_env_recordable(h.name), "{}", h.name);
        }
    }

    /// #977: a sibling checkout is found by name; the project is not its own.
    #[test]
    fn sibling_checkout_needs_a_git_dir_beside_the_project() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("app");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::create_dir_all(tmp.path().join("libc/.git")).unwrap();
        std::fs::create_dir_all(tmp.path().join("plain")).unwrap();
        assert_eq!(
            sibling_checkout(&project, "acme/libc"),
            Some(tmp.path().join("libc"))
        );
        assert_eq!(sibling_checkout(&project, "acme/plain"), None, "no .git");
        assert_eq!(sibling_checkout(&project, "acme/libb"), None);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(tmp.path().join("libc"), tmp.path().join("linked")).unwrap();
            assert_eq!(
                sibling_checkout(&project, "acme/linked"),
                None,
                "symlinked dir"
            );
            std::fs::create_dir_all(tmp.path().join("fake")).unwrap();
            std::os::unix::fs::symlink(tmp.path().join("libc/.git"), tmp.path().join("fake/.git"))
                .unwrap();
            assert_eq!(
                sibling_checkout(&project, "acme/fake"),
                None,
                "symlinked .git"
            );
        }
        assert_eq!(
            sibling_checkout(&project, "acme/app"),
            None,
            "not its own sibling"
        );
    }

    /// A repo with `link -> a` and a proposal reading `link`.
    fn symlinked_read() -> (
        tempfile::TempDir,
        PathBuf,
        crate::repo_config::ProposeSection,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(dir.join("a")).unwrap();
        std::fs::create_dir(dir.join("b")).unwrap();
        std::os::unix::fs::symlink("a", dir.join("link")).unwrap();
        let propose = toml::from_str::<crate::repo_config::RepoConfig>(
            "[propose.allow]\nread = [\"link\", \"plain\"]\n",
        )
        .unwrap()
        .propose;
        (tmp, dir, propose)
    }

    fn retarget(dir: &Path) {
        std::fs::remove_file(dir.join("link")).unwrap();
        std::os::unix::fs::symlink("b", dir.join("link")).unwrap();
    }

    /// Approval pins where a path resolved, not only its text: retargeting a
    /// symlink after approval leaves the key pending.
    #[test]
    fn a_retargeted_symlink_makes_its_key_pending() {
        let (_tmp, dir, propose) = symlinked_read();
        let mut entry = TrustEntry::default();
        pin_keys(
            &mut entry.accepted,
            vec!["allow.read".into()],
            &propose,
            &Targets::take(&propose, &dir),
        );
        assert_eq!(approved_for(&entry, &propose, &dir), ["allow.read"]);
        retarget(&dir);
        assert!(approved_for(&entry, &propose, &dir).is_empty());
        // Re-approval records the new target.
        pin_keys(
            &mut entry.accepted,
            vec!["allow.read".into()],
            &propose,
            &Targets::take(&propose, &dir),
        );
        assert_eq!(approved_for(&entry, &propose, &dir), ["allow.read"]);
    }

    /// An entry from before targets were recorded keeps working while no path
    /// goes through a symlink, and is pending (one accept) when one does.
    #[test]
    fn legacy_entry_without_targets_applies_only_without_symlinks() {
        let (_tmp, dir, propose) = symlinked_read();
        let mut entry = TrustEntry::default();
        pin_keys(
            &mut entry.accepted,
            vec!["allow.read".into()],
            &propose,
            &Targets::take(&propose, &dir),
        );
        entry.accepted.key_targets.clear();
        assert!(approved_for(&entry, &propose, &dir).is_empty());

        let plain = toml::from_str::<crate::repo_config::RepoConfig>(
            "[propose.allow]\nread = [\"plain\"]\n",
        )
        .unwrap()
        .propose;
        pin_keys(
            &mut entry.accepted,
            vec!["allow.read".into()],
            &plain,
            &Targets::take(&plain, &dir),
        );
        entry.accepted.key_targets.clear();
        assert_eq!(approved_for(&entry, &plain, &dir), ["allow.read"]);
    }

    /// The hash `--hash` checks moves with a retargeted symlink, and stays the
    /// content hash when nothing resolves elsewhere.
    #[test]
    fn reviewed_hash_covers_resolved_targets() {
        let (_tmp, dir, propose) = symlinked_read();
        let before = reviewed_hash(
            &propose,
            &crate::repo_config::DenySection::default(),
            &Targets::take(&propose, &dir),
            &ApprovedDeny::default(),
        );
        assert_ne!(before, proposal_content_hash(&propose));
        retarget(&dir);
        assert_ne!(
            reviewed_hash(
                &propose,
                &crate::repo_config::DenySection::default(),
                &Targets::take(&propose, &dir),
                &ApprovedDeny::default(),
            ),
            before
        );

        // No tilde: a concurrent test may move HOME between two reads.
        let plain = toml::from_str::<crate::repo_config::RepoConfig>(
            "[propose]\nallow_docker = true\n[propose.allow]\nread = [\"docs\"]\n",
        )
        .unwrap()
        .propose;
        assert_eq!(
            reviewed_hash(
                &plain,
                &crate::repo_config::DenySection::default(),
                &Targets::take(&plain, Path::new("/nonexistent")),
                &ApprovedDeny::default(),
            ),
            proposal_content_hash(&plain)
        );
    }

    /// A `~` entry is home-relative by how it is written: with HOME unset,
    /// expansion leaves it relative and its target lands in the checkout, but
    /// it must not get a worktree-shared pin.
    #[test]
    fn tilde_entries_never_pin_checkout_relative() {
        let propose =
            toml::from_str::<crate::repo_config::RepoConfig>("[propose.allow]\nread = [\"~/a\"]\n")
                .unwrap()
                .propose;
        let (one, two) = (Path::new("/nonexistent/one"), Path::new("/nonexistent/two"));
        temp_env::with_var_unset("HOME", || {
            assert_ne!(
                Targets::take(&propose, one).hash("allow.read"),
                Targets::take(&propose, two).hash("allow.read")
            );
        });
    }

    /// A path that moves during linking leaves the stored approval and its
    /// recorded `[deny]` byte-identical; only the links are recorded.
    #[test]
    fn a_move_during_linking_keeps_the_prior_approval() {
        let mut prior = pinned(&smoke_proposal(&["acme/lib"]));
        prior.accepted.deny = Some(ApprovedDeny {
            paths: vec!["secrets".into()],
            env: Vec::new(),
        });
        let mut candidate = pinned(&smoke_proposal(&["acme/lib", "acme/other"]));
        candidate.accepted.deny = Some(ApprovedDeny::default());
        candidate.accepted.linked = vec![LinkedRepo {
            identity: "acme/other".into(),
            path: "/nonexistent/other".into(),
            checkout: String::new(),
        }];
        let saved = entry_after_link(Some(&prior), candidate.clone(), true);
        let mut want = prior.clone();
        want.accepted.linked = candidate.accepted.linked.clone();
        assert_eq!(
            toml::to_string(&saved).unwrap(),
            toml::to_string(&want).unwrap()
        );
        assert_eq!(
            entry_after_link(Some(&prior), candidate.clone(), false),
            candidate
        );
    }

    /// An orphaned stored entry (bound elsewhere, its repository gone) is
    /// kept as it was, with its own link records, when a path moves during
    /// linking; the new link is added.
    #[test]
    fn a_move_during_linking_keeps_an_orphaned_entry() {
        let mut prior = pinned(&smoke_proposal(&["acme/lib"]));
        prior.repo.path = "/nonexistent/gone".into();
        prior.repo.git_dir = "/nonexistent/gone/.git".into();
        prior.accepted.deny = Some(ApprovedDeny {
            paths: vec!["secrets".into()],
            env: Vec::new(),
        });
        let old = LinkedRepo {
            identity: "acme/lib".into(),
            path: "/nonexistent/lib".into(),
            checkout: "/nonexistent/gone".into(),
        };
        prior.accepted.linked = vec![old.clone()];
        let new = LinkedRepo {
            identity: "acme/other".into(),
            path: "/nonexistent/other".into(),
            checkout: String::new(),
        };
        let mut candidate = TrustEntry::default();
        candidate.accepted.linked = vec![new.clone()];
        let saved = entry_after_link(Some(&prior), candidate, true);
        let mut want = prior.clone();
        want.accepted.linked = vec![old, new];
        assert_eq!(saved, want);
    }

    /// The review hash covers `[deny]`: removing an entry changes it, so a
    /// `--hash` accept cannot release a restriction that was not reviewed.
    #[test]
    fn review_hash_covers_deny() {
        let cfg = |t: &str| toml::from_str::<crate::repo_config::RepoConfig>(t).unwrap();
        let with = cfg("[propose]\nallow_docker = true\n[deny]\nenv = [\"TOKEN\"]\n");
        let without = cfg("[propose]\nallow_docker = true\n");
        let t = Targets::take(&with.propose, Path::new("/nonexistent"));
        assert_ne!(
            reviewed_hash(&with.propose, &with.deny, &t, &ApprovedDeny::default()),
            reviewed_hash(
                &without.propose,
                &without.deny,
                &t,
                &ApprovedDeny::default()
            )
        );
        assert_eq!(
            reviewed_hash(
                &without.propose,
                &without.deny,
                &t,
                &ApprovedDeny::default()
            ),
            proposal_content_hash(&without.propose)
        );
    }

    /// A recorded root-relative deny is not satisfied by the same text in a
    /// config anchored at a subdirectory.
    #[test]
    fn lapsed_deny_compares_anchored_paths() {
        let deny = |t: &str| {
            toml::from_str::<crate::repo_config::RepoConfig>(t)
                .unwrap()
                .deny
        };
        let mut entry = TrustEntry::default();
        entry.accepted.deny = Some(ApprovedDeny::of(&deny("[deny]\npaths = [\"secrets\"]\n")));
        let now = deny("[deny]\npaths = [\"secrets\"]\n");
        let root = Path::new("/nonexistent/repo");
        assert!(lapsed_deny(&entry, &now, root, root).is_empty());
        assert_eq!(
            lapsed_deny(&entry, &now, &root.join("sub"), root).paths,
            ["secrets"]
        );
    }

    /// The printed review hash names absolute targets: the same text and the
    /// same relative symlink in another repository hash differently. Stored
    /// pins of an absolute entry stay absolute too.
    #[test]
    fn review_hash_and_absolute_entries_are_not_checkout_relative() {
        let make = || {
            let (tmp, dir, _) = symlinked_read();
            (tmp, dir)
        };
        let ((_t1, d1), (_t2, d2)) = (make(), make());
        let propose = toml::from_str::<crate::repo_config::RepoConfig>(
            "[propose.allow]\nread = [\"link\"]\n",
        )
        .unwrap()
        .propose;
        assert_ne!(
            reviewed_hash(
                &propose,
                &crate::repo_config::DenySection::default(),
                &Targets::take(&propose, &d1),
                &ApprovedDeny::default(),
            ),
            reviewed_hash(
                &propose,
                &crate::repo_config::DenySection::default(),
                &Targets::take(&propose, &d2),
                &ApprovedDeny::default(),
            )
        );
        let abs = |d: &Path| {
            let p = toml::from_str::<crate::repo_config::RepoConfig>(&format!(
                "[propose.allow]\nread = [{:?}]\n",
                d.join("a").to_str().unwrap()
            ))
            .unwrap()
            .propose;
            Targets::take(&p, d).hash("allow.read")
        };
        // Same relative suffix, different absolute targets: distinct pins.
        assert_ne!(abs(&d1), abs(&d2));
    }

    /// Two worktrees with the same plain relative entry share the pin: a
    /// target inside the checkout is hashed relative to it.
    #[test]
    fn checkout_relative_targets_are_shared_between_worktrees() {
        let propose = toml::from_str::<crate::repo_config::RepoConfig>(
            "[propose.allow]\nread = [\"docs\"]\n",
        )
        .unwrap()
        .propose;
        let (one, two) = (Path::new("/nonexistent/one"), Path::new("/nonexistent/two"));
        let mut entry = TrustEntry::default();
        pin_keys(
            &mut entry.accepted,
            vec!["allow.read".into()],
            &propose,
            &Targets::take(&propose, one),
        );
        assert_eq!(approved_for(&entry, &propose, two), ["allow.read"]);
    }

    /// Targets are pinned by their raw bytes: two symlink targets that differ
    /// only in bytes a lossy string conversion would merge get distinct pins.
    #[test]
    fn target_pins_use_raw_path_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let (_tmp, dir, propose) = symlinked_read();
        let point = |b: &[u8]| {
            std::fs::remove_file(dir.join("link")).unwrap();
            std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(b), dir.join("link")).unwrap();
            Targets::take(&propose, &dir).hash("allow.read")
        };
        assert_ne!(point(b"x\xff"), point(b"x\xfe"));
    }

    /// `[deny]` entries removed since approval are reported as lapsed; an
    /// entry that never recorded `[deny]` reports nothing.
    #[test]
    fn lapsed_deny_names_removed_entries() {
        let deny = |t: &str| {
            toml::from_str::<crate::repo_config::RepoConfig>(t)
                .unwrap()
                .deny
        };
        let mut entry = TrustEntry::default();
        assert!(lapsed_deny(&entry, &deny(""), Path::new("/r"), Path::new("/r")).is_empty());
        entry.accepted.deny = Some(ApprovedDeny::of(&deny(
            "[deny]\npaths = [\"secrets\", \"keep\"]\nenv = [\"TOKEN\"]\n",
        )));
        let lapsed = lapsed_deny(
            &entry,
            &deny("[deny]\npaths = [\"keep\"]\n"),
            Path::new("/r"),
            Path::new("/r"),
        );
        assert_eq!(lapsed.paths, ["secrets"]);
        assert_eq!(lapsed.env, ["TOKEN"]);
        assert!(
            lapsed_deny(
                &entry,
                &deny("[deny]\npaths = [\"keep\", \"secrets\"]\nenv = [\"TOKEN\"]\n"),
                Path::new("/r"),
                Path::new("/r"),
            )
            .is_empty()
        );
    }

    fn smoke_proposal(repos: &[&str]) -> crate::repo_config::ProposeSection {
        toml::from_str::<crate::repo_config::RepoConfig>(&format!(
            "[propose]\nallow_localhost_any = true\nallow_jvm_attach = true\nrepos = {repos:?}\n\
             [propose.allow]\nlocalhost = [8080]\nread = [\"~/.gradle\"]\n"
        ))
        .unwrap()
        .propose
    }

    fn pinned(propose: &crate::repo_config::ProposeSection) -> TrustEntry {
        let mut entry = TrustEntry::default();
        let keys = crate::repo_config::proposed_keys(propose)
            .iter()
            .map(ToString::to_string)
            .collect();
        pin_keys(
            &mut entry.accepted,
            keys,
            propose,
            &Targets::take(propose, Path::new("/nonexistent")),
        );
        entry
    }

    /// What a cplt that predates `key_hashes` grants: `keys` while the whole
    /// hash matches, nothing otherwise.
    fn old_cplt_grants(
        entry: &TrustEntry,
        propose: &crate::repo_config::ProposeSection,
    ) -> Vec<String> {
        if approval_is_stale(
            &entry.accepted.content_hash,
            &proposal_content_hash(propose),
        ) {
            Vec::new()
        } else {
            entry.accepted.keys.clone()
        }
    }

    /// Every proposable key resolves to its own value: its hash exists, and
    /// changes when the value does. A lost name-to-path mapping must fail
    /// closed, never hash null and match any later value.
    #[test]
    fn every_proposed_key_hashes_its_own_value() {
        let parse = |body: &str| {
            toml::from_str::<crate::repo_config::RepoConfig>(body)
                .unwrap()
                .propose
        };
        let bools: String = crate::config::PROPOSE_BOOLS
            .iter()
            .filter(|r| !r.tighten_only)
            .map(|r| format!("{} = true\n", r.key))
            .collect();
        let lists = |v: &str, n: u16| {
            format!(
                "[propose]\n{bools}pass_env = [\"{v}\"]\nrepos = [\"o/{v}\"]\n\
                 [propose.allow]\nread = [\"~/{v}\"]\nwrite = [\"~/{v}\"]\n\
                 socket = [\"/tmp/{v}\"]\nports = [{n}]\nlocalhost = [{n}]\n\
                 domains = [\"{v}.example\"]\n\
                 [propose.proxy]\nallow_private_domains = [\"{v}.internal\"]\n"
            )
        };
        let a = parse(&lists("a", 1001));
        let b = parse(&lists("b", 1002));
        let keys = crate::repo_config::proposed_keys(&a);
        assert!(keys.contains(&"sandbox.pass_env"), "{keys:?}");
        assert_eq!(keys.len(), crate::repo_config::proposed_keys(&b).len());
        for key in keys {
            let ha = key_value_hash(&a, key).unwrap_or_else(|| panic!("{key} has no hash"));
            if !key.contains('.') && key != "repos" {
                continue; // booleans: the only proposable value is `true`
            }
            let hb = key_value_hash(&b, key).unwrap();
            assert_ne!(ha, hb, "{key}: hash ignores its value");
        }
        // A key whose path resolves to nothing is unhashable, so never approved.
        assert_eq!(key_value_hash(&a, "allow.nonexistent"), None);
        let mut entry = TrustEntry::default();
        pin_keys(
            &mut entry.accepted,
            vec!["allow.nonexistent".into()],
            &a,
            &Targets::take(&a, Path::new("/nonexistent")),
        );
        assert!(entry.accepted.keys.is_empty());
    }

    #[test]
    fn changing_repos_leaves_other_keys_approved() {
        let entry = pinned(&smoke_proposal(&["navikt/tbd-libs"]));
        let now = smoke_proposal(&["navikt/tbd-libs", "navikt/rapids-and-rivers"]);
        assert_eq!(
            approved_for(&entry, &now, Path::new("/nonexistent")),
            [
                "allow.localhost",
                "allow.read",
                "allow_jvm_attach",
                "allow_localhost_any"
            ]
        );
    }

    #[test]
    fn changing_one_value_makes_only_that_key_pending() {
        let before = smoke_proposal(&["a/b"]);
        let entry = pinned(&before);
        let mut now = before.clone();
        now.allow.read = vec!["~/.ssh".into()];
        let granted = approved_for(&entry, &now, Path::new("/nonexistent"));
        assert!(!granted.iter().any(|k| k == "allow.read"), "{granted:?}");
        assert_eq!(granted.len(), entry.accepted.keys.len() - 1, "{granted:?}");
        // Reordering is not a change.
        let mut reordered = before.clone();
        reordered.allow.read = vec!["~/.gradle".into()];
        reordered.repos.reverse();
        assert_eq!(
            approved_for(&entry, &reordered, Path::new("/nonexistent")),
            entry.accepted.keys
        );
    }

    #[test]
    fn a_removed_key_drops_out() {
        let before = smoke_proposal(&["a/b"]);
        let entry = pinned(&before);
        let mut now = before;
        now.allow_jvm_attach = None;
        assert!(
            !approved_for(&entry, &now, Path::new("/nonexistent"))
                .iter()
                .any(|k| k == "allow_jvm_attach")
        );
    }

    #[test]
    fn legacy_whole_hash_entry_keeps_working_and_migrates() {
        let before = smoke_proposal(&["a/b"]);
        let mut legacy = pinned(&before);
        legacy.accepted.key_hashes.clear();
        // Unchanged: every key approved, as before.
        assert_eq!(
            approved_for(&legacy, &before, Path::new("/nonexistent")),
            legacy.accepted.keys
        );
        // Any change: nothing approved, as before.
        let now = smoke_proposal(&["a/b", "c/d"]);
        assert!(approved_for(&legacy, &now, Path::new("/nonexistent")).is_empty());
        // The next accept (here: of `repos`) migrates to per-key hashes.
        let mut migrated = legacy.clone();
        pin_keys(
            &mut migrated.accepted,
            vec!["repos".into()],
            &now,
            &Targets::take(&now, Path::new("/nonexistent")),
        );
        assert_eq!(migrated.accepted.key_hashes.len(), 1);
        assert_eq!(
            approved_for(&migrated, &now, Path::new("/nonexistent")),
            ["repos"]
        );
    }

    /// Never approved: a value that differs from the pinned one, a key listed
    /// without a hash, a hash someone edited, or a key no longer proposed.
    /// And an older cplt reading a per-key entry never grants more than this one.
    #[test]
    fn a_changed_or_tampered_value_is_never_approved() {
        let before = smoke_proposal(&["a/b"]);
        let mut entry = pinned(&before);
        let mut now = before.clone();
        now.allow.read = vec!["~/.ssh".into()];
        now.allow.localhost = vec![1];
        let granted = approved_for(&entry, &now, Path::new("/nonexistent"));
        assert!(
            !granted
                .iter()
                .any(|k| k == "allow.read" || k == "allow.localhost")
        );

        entry.accepted.key_hashes.remove("allow_jvm_attach");
        entry
            .accepted
            .key_hashes
            .insert("allow_localhost_any".into(), "0".repeat(64));
        entry.accepted.keys.push("allow_docker".into());
        let granted = approved_for(&entry, &before, Path::new("/nonexistent"));
        for k in ["allow_jvm_attach", "allow_localhost_any", "allow_docker"] {
            assert!(!granted.iter().any(|g| g == k), "{k}: {granted:?}");
        }

        // Accepting one key after a change leaves only matching keys in
        // `keys`, so an older cplt (whole hash + keys) grants no stale value.
        let mut accepted = pinned(&before);
        let keep = approved_for(&accepted, &now, Path::new("/nonexistent"));
        pin_keys(
            &mut accepted.accepted,
            keep,
            &now,
            &Targets::take(&now, Path::new("/nonexistent")),
        );
        assert_eq!(
            old_cplt_grants(&accepted, &now),
            approved_for(&accepted, &now, Path::new("/nonexistent"))
        );
        let mut later = now.clone();
        later.repos.push("x/y".into());
        assert!(old_cplt_grants(&accepted, &later).is_empty());
    }

    #[test]
    fn repos_diff_names_added_and_removed() {
        let before = vec!["a/old".to_string(), "a/libb".to_string()];
        let now = vec!["a/libb".to_string(), "a/libc".to_string()];
        assert_eq!(repos_diff(&before, &now), (vec!["a/libc"], vec!["a/old"]));
    }

    /// An entry approved for `[propose.allow] read = ["~/Desktop"]` (#560).
    fn approved_for_desktop() -> (TrustEntry, String) {
        let propose = crate::repo_config::ProposeSection {
            allow: crate::repo_config::ProposeAllowSection {
                read: vec!["~/Desktop".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        let entry = TrustEntry {
            accepted: AcceptedProposals {
                keys: vec!["allow.read".to_string()],
                approved_at: "2026-01-01T00:00:00Z".to_string(),
                content_hash: proposal_content_hash(&propose),
                ..Default::default()
            },
            ..Default::default()
        };
        let empty = proposal_content_hash(&crate::repo_config::ProposeSection::default());
        (entry, empty)
    }

    /// #560: the proposal is gone, so the entry is outlived — not "changed",
    /// which sent the user to a `trust accept` that did nothing.
    #[test]
    fn approval_for_a_vanished_proposal_is_outlived() {
        let (entry, empty) = approved_for_desktop();
        assert_eq!(
            approval_status(&entry, &empty, true),
            ApprovalStatus::Outlived
        );
        // Something still proposed: a real change.
        assert_eq!(
            approval_status(&entry, &empty, false),
            ApprovalStatus::Changed
        );
        let same = entry.accepted.content_hash.clone();
        assert_eq!(
            approval_status(&entry, &same, false),
            ApprovalStatus::Current
        );
    }

    /// A legacy entry pins nothing, so it can never be Current — including
    /// against an empty proposal.
    #[test]
    fn legacy_entry_with_nothing_proposed_is_outlived_not_current() {
        let (mut entry, empty) = approved_for_desktop();
        entry.accepted.content_hash.clear();
        assert_eq!(
            approval_status(&entry, &empty, true),
            ApprovalStatus::Outlived
        );
    }

    #[test]
    fn retiring_an_outlived_entry_deletes_it() {
        let (entry, empty) = approved_for_desktop();
        assert_eq!(retire_outlived(entry, &empty), None);
    }

    /// Linked roots keep their record, so `trust revoke --all` can still find
    /// them. What is kept approves nothing and is pinned to the empty proposal.
    #[test]
    fn retiring_an_outlived_entry_keeps_only_the_linked_record() {
        let (mut entry, empty) = approved_for_desktop();
        entry.accepted.keys.push("repos".to_string());
        entry.accepted.linked = vec![LinkedRepo {
            checkout: String::new(),
            identity: "github.com/o/sib".to_string(),
            path: "/src/sib".to_string(),
        }];
        let kept = retire_outlived(entry.clone(), &empty).expect("linked record must be kept");
        assert!(kept.accepted.keys.is_empty(), "no key may stay approved");
        assert_eq!(kept.accepted.linked, entry.accepted.linked);
        assert_eq!(kept.accepted.content_hash, empty);
        assert_eq!(kept.repo, entry.repo);
        // The old proposal, re-added verbatim, is new and needs approving.
        assert_eq!(
            approval_status(&kept, &entry.accepted.content_hash, false),
            ApprovalStatus::Changed
        );
    }

    #[test]
    fn normalize_ssh_url() {
        assert_eq!(
            normalize_remote_url("git@github.com:navikt/spleis.git"),
            "github.com/navikt/spleis"
        );
    }

    #[test]
    fn normalize_https_url() {
        assert_eq!(
            normalize_remote_url("https://github.com/navikt/spleis.git"),
            "github.com/navikt/spleis"
        );
    }

    #[test]
    fn normalize_https_no_git_suffix() {
        assert_eq!(
            normalize_remote_url("https://github.com/navikt/spleis"),
            "github.com/navikt/spleis"
        );
    }

    #[test]
    fn normalize_trailing_slash() {
        assert_eq!(
            normalize_remote_url("https://github.com/navikt/spleis/"),
            "github.com/navikt/spleis"
        );
    }

    #[test]
    fn normalize_lowercases_host() {
        assert_eq!(
            normalize_remote_url("https://GitHub.COM/navikt/spleis.git"),
            "github.com/navikt/spleis"
        );
    }

    #[test]
    fn normalize_ssh_scheme_url() {
        assert_eq!(
            normalize_remote_url("ssh://git@github.com/navikt/spleis.git"),
            "github.com/navikt/spleis"
        );
    }

    #[test]
    fn normalize_ssh_scheme_with_port() {
        assert_eq!(
            normalize_remote_url("ssh://git@github.com:22/navikt/spleis.git"),
            "github.com/navikt/spleis"
        );
    }

    #[test]
    fn normalize_ssh_deploy_user() {
        // deploy@ instead of git@
        assert_eq!(
            normalize_remote_url("deploy@github.com:navikt/spleis.git"),
            "github.com/navikt/spleis"
        );
    }

    #[test]
    fn normalize_https_with_token() {
        // CI often uses https://x-access-token:TOKEN@github.com/org/repo
        assert_eq!(
            normalize_remote_url("https://x-access-token:ghp_abc@github.com/navikt/spleis.git"),
            "github.com/navikt/spleis"
        );
    }

    /// GHSA-xcvh-hxfg-f4cg: an `@` in the *path* must not be mistaken for the
    /// userinfo delimiter, or a crafted remote normalizes to a host git never
    /// contacts — and every URL comparison built on this (allow_push pinning,
    /// the trust store, the gh repo scope) authorizes the wrong repository.
    #[test]
    fn normalize_ignores_a_trailing_slash_after_dot_git() {
        // `repo.git/` does not end in `.git`, so trimming the suffix first left
        // it in place and two spellings of one remote compared unequal.
        for url in [
            "https://github.com/org/repo.git/",
            "https://github.com/org/repo.git",
            "https://github.com/org/repo/",
            "https://github.com/org/repo",
            "ssh://git@github.com/org/repo.git/",
            "git@github.com:org/repo.git/",
        ] {
            assert_eq!(
                normalize_remote_url(url),
                "github.com/org/repo",
                "{url} should normalize to the same remote"
            );
        }
    }

    #[test]
    fn normalize_keeps_the_host_when_the_path_contains_an_at_sign() {
        for url in [
            "https://evil.example/x@github.com/me/fork.git",
            "http://evil.example/x@github.com/me/fork.git",
            "ssh://git@evil.example/x@github.com/me/fork.git",
            // Several `@`: the host is still the authority's last segment.
            "https://a@b@evil.example/x@github.com/me/fork.git",
        ] {
            let normalized = normalize_remote_url(url);
            assert!(
                normalized.starts_with("evil.example/"),
                "{url} normalized to {normalized}, which names a host it does not contact"
            );
        }
    }

    /// Degenerate `@` placements stay inside the authority/path split rather
    /// than reshuffling the two.
    #[test]
    fn normalize_handles_degenerate_at_signs() {
        // Empty userinfo, and userinfo with nothing after the `@`.
        assert_eq!(
            normalize_remote_url("https://@github.com/navikt/spleis.git"),
            "github.com/navikt/spleis"
        );
        assert_eq!(
            normalize_remote_url("https://user@/navikt/spleis.git"),
            "/navikt/spleis"
        );
        // A path segment that merely *begins* with `@` is path, not userinfo.
        assert_eq!(
            normalize_remote_url("https://github.com/@navikt/spleis.git"),
            "github.com/@navikt/spleis"
        );
    }

    #[test]
    fn normalize_all_variants_same_fingerprint() {
        let variants = [
            "git@github.com:navikt/spleis.git",
            "https://github.com/navikt/spleis.git",
            "ssh://git@github.com/navikt/spleis.git",
            "ssh://git@github.com:22/navikt/spleis.git",
            "https://github.com/navikt/spleis",
            "deploy@github.com:navikt/spleis.git",
            "https://x-token:abc@github.com/navikt/spleis.git",
        ];
        let normalized: Vec<_> = variants.iter().map(|u| normalize_remote_url(u)).collect();
        for n in &normalized {
            assert_eq!(n, "github.com/navikt/spleis", "failed for variant");
        }
    }

    #[test]
    fn fingerprint_is_stable() {
        let fp1 = repo_fingerprint(Path::new("/home/user/project"));
        let fp2 = repo_fingerprint(Path::new("/home/user/project"));
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 64); // Full SHA-256 hex
    }

    #[test]
    fn fingerprint_differs_for_different_paths() {
        let fp1 = repo_fingerprint(Path::new("/home/user/project-a"));
        let fp2 = repo_fingerprint(Path::new("/home/user/project-b"));
        assert_ne!(fp1, fp2);
    }

    #[test]
    fn is_key_approved_works() {
        let entry = TrustEntry {
            accepted: AcceptedProposals {
                keys: vec![
                    "allow_localhost_any".to_string(),
                    "allow_jvm_attach".to_string(),
                ],
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(is_key_approved(&entry, "allow_localhost_any"));
        assert!(is_key_approved(&entry, "allow_jvm_attach"));
        assert!(!is_key_approved(&entry, "allow_docker"));
    }

    /// An existing `allow_docker` approval does not cover the new rootless key,
    /// and the other way round (#782).
    #[test]
    fn allow_docker_approval_does_not_cover_rootless_docker() {
        let entry = TrustEntry {
            accepted: AcceptedProposals {
                keys: vec!["allow_docker".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(is_key_approved(&entry, "allow_docker"));
        assert!(!is_key_approved(&entry, "allow_rootless_docker"));
    }

    #[test]
    fn filter_approved_returns_intersection() {
        let entry = TrustEntry {
            accepted: AcceptedProposals {
                keys: vec!["allow_localhost_any".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        let proposed = vec!["allow_localhost_any", "allow_jvm_attach", "allow_docker"];
        let approved = filter_approved(&proposed, &entry);
        assert_eq!(approved, vec!["allow_localhost_any"]);
    }

    #[test]
    fn filter_unapproved_returns_difference() {
        let entry = TrustEntry {
            accepted: AcceptedProposals {
                keys: vec!["allow_localhost_any".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        let proposed = vec!["allow_localhost_any", "allow_jvm_attach"];
        let unapproved = filter_unapproved(&proposed, &entry);
        assert_eq!(unapproved, vec!["allow_jvm_attach"]);
    }

    #[test]
    fn trust_entry_roundtrip_serialization() {
        let entry = TrustEntry {
            origin: DENY_RECORD.to_string(),
            repo: RepoIdentity {
                remote: "github.com/navikt/spleis".to_string(),
                path: "/home/user/spleis".to_string(),
                git_dir: String::new(),
            },
            accepted: AcceptedProposals {
                keys: vec![
                    "allow_localhost_any".to_string(),
                    "allow_jvm_attach".to_string(),
                ],
                approved_at: "2026-05-07T12:00:00Z".to_string(),
                linked: Vec::new(),
                repos: None,
                key_hashes: [("allow_jvm_attach".to_string(), "ab".to_string())].into(),
                content_hash: "a1b2c3d4e5f6a7b8".to_string(),
                key_targets: [("allow.read".to_string(), "cd".to_string())].into(),
                deny: Some(ApprovedDeny {
                    paths: vec!["secrets".to_string()],
                    env: Vec::new(),
                }),
                deny_targets: [("secrets".to_string(), ["rel:secrets".to_string()].into())].into(),
            },
        };

        let serialized = toml::to_string_pretty(&entry).unwrap();
        let deserialized: TrustEntry = toml::from_str(&serialized).unwrap();
        assert_eq!(entry, deserialized);
    }

    #[test]
    fn old_trust_file_without_content_hash_deserializes() {
        // Backward compat: trust files from before content pinning have no content_hash
        let toml_str = r#"
[repo]
remote = "github.com/navikt/spleis"
path = "/home/user/spleis"

[accepted]
keys = ["allow_localhost_any"]
approved_at = "2026-05-01T12:00:00Z"
"#;
        let entry: TrustEntry = toml::from_str(toml_str).unwrap();
        assert_eq!(entry.accepted.content_hash, ""); // empty = legacy, accepted
        assert_eq!(entry.accepted.keys, vec!["allow_localhost_any"]);
    }

    #[test]
    fn empty_stored_hash_is_stale() {
        // Legacy trust files have an empty content_hash. It must NOT be treated
        // as "matches" — it should invalidate and force re-approval. A non-empty
        // matching hash stays fresh; a non-empty differing hash is stale.
        let current = "a".repeat(64);
        assert!(
            approval_is_stale("", &current),
            "empty (legacy) stored hash must be treated as stale"
        );
        assert!(
            approval_is_stale("deadbeef", &current),
            "differing stored hash must be stale"
        );
        assert!(
            !approval_is_stale(&current, &current),
            "matching non-empty stored hash must stay fresh (no false re-prompt)"
        );
    }

    #[test]
    fn approved_path_matches_same_path() {
        // Same remote + same local checkout path → still trusted (no false re-prompt).
        let dir = tempfile::env::temp_dir();
        let entry = TrustEntry {
            repo: RepoIdentity {
                remote: "github.com/navikt/spleis".to_string(),
                path: dir.to_string_lossy().into_owned(),
                git_dir: String::new(),
            },
            ..Default::default()
        };
        assert!(approved_path_matches(&entry, &dir));
    }

    #[test]
    fn approved_path_mismatch_is_not_trusted() {
        // Finding 4: a malicious repo with the victim's remote (same fingerprint,
        // same copied content hash) presented from a DIFFERENT local path must
        // NOT inherit the victim's approval — origin match alone is insufficient.
        let entry = TrustEntry {
            repo: RepoIdentity {
                remote: "github.com/navikt/spleis".to_string(),
                path: "/home/victim/spleis".to_string(),
                git_dir: String::new(),
            },
            ..Default::default()
        };
        assert!(!approved_path_matches(
            &entry,
            Path::new("/home/attacker/evil-clone")
        ));
    }

    #[test]
    fn approved_path_empty_legacy_is_not_trusted() {
        // A legacy entry (empty path, pre path-binding) pins no location, so it
        // must force a one-time re-approval rather than auto-trusting anywhere.
        let entry = TrustEntry {
            repo: RepoIdentity {
                remote: "github.com/navikt/spleis".to_string(),
                path: String::new(),
                git_dir: String::new(),
            },
            ..Default::default()
        };
        assert!(!approved_path_matches(
            &entry,
            Path::new("/home/user/spleis")
        ));
    }

    #[test]
    fn approved_path_noncanonicalizable_is_not_trusted() {
        // Fail-closed: if the stored approved path cannot be canonicalized (here,
        // a nonexistent path that is byte-for-byte identical to the current one),
        // the gate must NOT trust it. A lexical fallback would return `true` for
        // two identical raw strings even though neither resolves on disk, which
        // would let a spoofed/non-normalized path inherit an approval — so the
        // gate returns `false` and forces a re-approval instead.
        let missing = "/nonexistent-cplt-test-path/attacker/spleis";
        let entry = TrustEntry {
            repo: RepoIdentity {
                remote: "github.com/navikt/spleis".to_string(),
                path: missing.to_string(),
                git_dir: String::new(),
            },
            ..Default::default()
        };
        assert!(!approved_path_matches(&entry, Path::new(missing)));
    }

    /// The bug this hash exists to prevent, in the shape it actually shipped:
    /// `pass_env` was added to `[propose]` in #443 and never added to the
    /// hand-written hash, so an approval for `["TZ"]` covered a later
    /// `["AWS_SECRET_ACCESS_KEY"]` with no re-prompt. Verified end to end
    /// before the fix: the variable reached the agent.
    #[test]
    fn every_proposed_field_is_pinned() {
        use crate::repo_config::{ProposeAllowSection, ProposeProxySection, ProposeSection};

        // Destructured exhaustively: a new field added to `[propose]` breaks
        // this test to compile, which is the moment to check it is covered.
        let ProposeSection {
            allow_localhost_any: _,
            allow_jvm_attach: _,
            allow_msbuild: _,
            gradle_init: _,
            allow_docker: _,
            allow_rootless_docker: _,
            allow_tmp_exec: _,
            allow_gpg_signing: _,
            allow_lifecycle_scripts: _,
            allow_browser: _,
            allow_env_files: _,
            gh_guard: _,
            git_push_prevention: _,
            pass_env: _,
            repos: _,
            allow: _,
            proxy: _,
            unknown: _,
        } = ProposeSection::default();

        let base = ProposeSection::default();
        let variants: Vec<(&str, ProposeSection)> = vec![
            (
                "allow_localhost_any",
                ProposeSection {
                    allow_localhost_any: Some(true),
                    ..Default::default()
                },
            ),
            (
                "allow_jvm_attach",
                ProposeSection {
                    allow_jvm_attach: Some(true),
                    ..Default::default()
                },
            ),
            (
                "allow_msbuild",
                ProposeSection {
                    allow_msbuild: Some(true),
                    ..Default::default()
                },
            ),
            (
                "gradle_init",
                ProposeSection {
                    gradle_init: Some(true),
                    ..Default::default()
                },
            ),
            (
                "allow_docker",
                ProposeSection {
                    allow_docker: Some(true),
                    ..Default::default()
                },
            ),
            (
                "allow_rootless_docker",
                ProposeSection {
                    allow_rootless_docker: Some(true),
                    ..Default::default()
                },
            ),
            (
                "allow_tmp_exec",
                ProposeSection {
                    allow_tmp_exec: Some(true),
                    ..Default::default()
                },
            ),
            (
                "allow_gpg_signing",
                ProposeSection {
                    allow_gpg_signing: Some(true),
                    ..Default::default()
                },
            ),
            (
                "allow_lifecycle_scripts",
                ProposeSection {
                    allow_lifecycle_scripts: Some(true),
                    ..Default::default()
                },
            ),
            (
                "allow_browser",
                ProposeSection {
                    allow_browser: Some(true),
                    ..Default::default()
                },
            ),
            (
                "allow_env_files",
                ProposeSection {
                    allow_env_files: Some(true),
                    ..Default::default()
                },
            ),
            (
                "gh_guard",
                ProposeSection {
                    gh_guard: Some(false),
                    ..Default::default()
                },
            ),
            (
                "git_push_prevention",
                ProposeSection {
                    git_push_prevention: Some(false),
                    ..Default::default()
                },
            ),
            (
                "pass_env",
                ProposeSection {
                    pass_env: vec!["AWS_SECRET_ACCESS_KEY".to_string()],
                    ..Default::default()
                },
            ),
            (
                "allow.read",
                ProposeSection {
                    allow: ProposeAllowSection {
                        read: vec!["/etc".to_string()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "allow.write",
                ProposeSection {
                    allow: ProposeAllowSection {
                        write: vec!["/etc".to_string()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "allow.socket",
                ProposeSection {
                    allow: ProposeAllowSection {
                        socket: vec!["/var/run/docker.sock".to_string()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "allow.ports",
                ProposeSection {
                    allow: ProposeAllowSection {
                        ports: vec![8080],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "allow.localhost",
                ProposeSection {
                    allow: ProposeAllowSection {
                        localhost: vec![8080],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "allow.domains",
                ProposeSection {
                    allow: ProposeAllowSection {
                        domains: vec!["evil.example".to_string()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "proxy.allow_private_domains",
                ProposeSection {
                    proxy: ProposeProxySection {
                        allow_private_domains: vec!["evil.internal".to_string()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "unknown",
                ProposeSection {
                    unknown: [("future_key".to_string(), toml::Value::Boolean(true))]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
            ),
        ];

        let base_hash = proposal_content_hash(&base);
        let mut seen = std::collections::BTreeSet::new();
        for (name, variant) in &variants {
            let hash = proposal_content_hash(variant);
            assert_ne!(
                base_hash, hash,
                "{name} is not pinned: an approval survives a change to it"
            );
            assert!(
                seen.insert(hash),
                "{name} collides with another field's change"
            );
        }
    }

    /// Changing one entry of a list must invalidate, not just adding one.
    #[test]
    fn a_changed_pass_env_value_invalidates_the_approval() {
        use crate::repo_config::ProposeSection;

        let approved = ProposeSection {
            pass_env: vec!["TZ".to_string()],
            ..Default::default()
        };
        let later = ProposeSection {
            pass_env: vec!["AWS_SECRET_ACCESS_KEY".to_string()],
            ..Default::default()
        };

        assert!(approval_is_stale(
            &proposal_content_hash(&approved),
            &proposal_content_hash(&later)
        ));
    }

    #[test]
    fn proposal_content_hash_is_stable() {
        use crate::repo_config::{ProposeAllowSection, ProposeSection};

        let propose = ProposeSection {
            allow_docker: Some(true),
            allow: ProposeAllowSection {
                read: vec!["~/.gradle/gradle.properties".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        let hash1 = proposal_content_hash(&propose);
        let hash2 = proposal_content_hash(&propose);
        assert_eq!(hash1, hash2);
        assert_eq!(hash1.len(), 64); // Full SHA-256 hex
    }

    #[test]
    fn proposal_content_hash_changes_on_path_change() {
        use crate::repo_config::{ProposeAllowSection, ProposeSection};

        let propose1 = ProposeSection {
            allow: ProposeAllowSection {
                read: vec!["~/.gradle/gradle.properties".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        let propose2 = ProposeSection {
            allow: ProposeAllowSection {
                read: vec!["/etc/shadow".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        assert_ne!(
            proposal_content_hash(&propose1),
            proposal_content_hash(&propose2)
        );
    }

    #[test]
    fn proposal_content_hash_changes_on_socket_change() {
        // Security: `propose.allow.socket` is applied by apply_repo_config and a
        // socket like /var/run/docker.sock is a host-escape vector. Changing it
        // must invalidate an existing approval, so it must alter the content hash.
        use crate::repo_config::{ProposeAllowSection, ProposeSection};

        let base = ProposeSection {
            allow: ProposeAllowSection {
                read: vec!["~/.gradle/gradle.properties".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        let with_socket = ProposeSection {
            allow: ProposeAllowSection {
                read: vec!["~/.gradle/gradle.properties".to_string()],
                socket: vec!["/var/run/docker.sock".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        assert_ne!(
            proposal_content_hash(&base),
            proposal_content_hash(&with_socket),
            "adding a proposed socket must change the content hash"
        );

        // Changing the socket path must also change the hash.
        let with_other_socket = ProposeSection {
            allow: ProposeAllowSection {
                read: vec!["~/.gradle/gradle.properties".to_string()],
                socket: vec!["/tmp/other.sock".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        assert_ne!(
            proposal_content_hash(&with_socket),
            proposal_content_hash(&with_other_socket),
            "changing a proposed socket path must change the content hash"
        );
    }

    #[test]
    fn proposal_content_hash_order_independent() {
        use crate::repo_config::{ProposeAllowSection, ProposeSection};

        let propose1 = ProposeSection {
            allow: ProposeAllowSection {
                read: vec!["b.txt".to_string(), "a.txt".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        let propose2 = ProposeSection {
            allow: ProposeAllowSection {
                read: vec!["a.txt".to_string(), "b.txt".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        assert_eq!(
            proposal_content_hash(&propose1),
            proposal_content_hash(&propose2)
        );
    }

    /// #516: `git worktree` gives one repository several checkouts, and each
    /// one used to need its own approval — which the single stored path could
    /// not hold, so approving in the second worktree took the entry from the
    /// first and trust ping-ponged between them.
    ///
    /// The bind is to the repository, so every worktree of it matches, and a
    /// separate clone still does not.
    #[test]
    #[allow(clippy::disallowed_methods)] // test code: no unsandboxed parent to protect (#239)
    fn approval_covers_every_worktree_of_the_approved_repository() {
        let base = tempfile::tempdir().expect("tempdir");
        let git = |args: &[&str], cwd: &Path| {
            let ok = std::process::Command::new(crate::git::trusted_git().expect("trusted git"))
                .args(args)
                .current_dir(cwd)
                // The machine's own git config must not decide whether the
                // fixture builds: `commit.gpgsign` and `core.hooksPath` both
                // can (tests/common/mod.rs, issue #245).
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@e")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@e")
                .output()
                .expect("run git")
                .status
                .success();
            assert!(ok, "git {args:?} should succeed");
        };

        let repo = base.path().join("repo");
        std::fs::create_dir(&repo).expect("mkdir");
        git(&["init", "--quiet"], &repo);
        git(&["commit", "--quiet", "--allow-empty", "-m", "x"], &repo);

        let entry = TrustEntry {
            repo: approved_identity(&repo, "github.com/navikt/repo"),
            ..Default::default()
        };
        assert!(
            approved_path_matches(&entry, &repo),
            "the checkout the approval was granted at still matches"
        );

        let wt = base.path().join("wt");
        git(
            &[
                "worktree",
                "add",
                "--quiet",
                "-b",
                "b2",
                wt.to_str().expect("utf-8"),
            ],
            &repo,
        );
        assert!(
            approved_path_matches(&entry, &wt),
            "a worktree of the approved repository is the approved repository"
        );

        // A separate clone with the same (forgeable) origin is a different
        // repository, and must still be re-approved.
        let other = base.path().join("other");
        std::fs::create_dir(&other).expect("mkdir");
        git(&["init", "--quiet"], &other);
        git(&["commit", "--quiet", "--allow-empty", "-m", "x"], &other);
        assert!(
            !approved_path_matches(&entry, &other),
            "a different repository must never inherit the approval"
        );

        // An entry written before the git dir was recorded has only the
        // checkout path, and must cover that repository's worktrees too rather
        // than make every existing approval re-run the ping-pong once.
        let legacy = TrustEntry {
            repo: RepoIdentity {
                remote: "github.com/navikt/repo".to_string(),
                path: repo.to_string_lossy().into_owned(),
                git_dir: String::new(),
            },
            ..Default::default()
        };
        assert!(
            approved_path_matches(&legacy, &wt),
            "a legacy approval resolves its repository from the recorded path"
        );
        assert!(
            !approved_path_matches(&legacy, &other),
            "and still does not reach a different repository"
        );

        // A recorded repository is authoritative. The path record churns — it
        // is whichever checkout approved last, and a worktree workflow deletes
        // those — so a different clone dropped where a removed worktree stood
        // must not inherit the approval through the path fallback.
        let churned = TrustEntry {
            repo: RepoIdentity {
                path: other.to_string_lossy().into_owned(),
                ..entry.repo.clone()
            },
            ..Default::default()
        };
        assert!(
            !approved_path_matches(&churned, &other),
            "a recorded repository never falls back to the recorded path"
        );
        assert!(
            approved_path_matches(&churned, &wt),
            "and still covers the repository it names"
        );
        // Which also means the entry is not up for grabs just because the
        // checkout it was approved at is gone.
        assert!(
            !approval_is_orphaned(&entry),
            "an approval whose repository still resolves is not orphaned"
        );
        assert!(
            approval_is_orphaned(&TrustEntry {
                repo: RepoIdentity {
                    git_dir: base.path().join("gone/.git").to_string_lossy().into_owned(),
                    ..entry.repo.clone()
                },
                ..Default::default()
            }),
            "an approval whose repository is gone is"
        );

        // A `.git` pointer file naming the approved repository, written by
        // hand rather than by `git worktree add`, is not confirmed by that
        // repository and must not inherit its approval.
        let pointer = base.path().join("pointer");
        std::fs::create_dir(&pointer).expect("mkdir");
        std::fs::write(
            pointer.join(".git"),
            format!("gitdir: {}\n", repo.join(".git").display()),
        )
        .expect("write pointer");
        assert!(
            !approved_path_matches(&entry, &pointer),
            "an unconfirmed .git pointer must not bind to the approved repository"
        );
        assert!(
            approved_identity(&pointer, "github.com/navikt/repo")
                .git_dir
                .is_empty(),
            "and approving there records no repository"
        );

        // A `.git` symlink to the approved repository's `.git` directory.
        let linked = base.path().join("linked");
        std::fs::create_dir(&linked).expect("mkdir");
        std::os::unix::fs::symlink(repo.join(".git"), linked.join(".git")).expect("symlink");
        assert!(
            !approved_path_matches(&entry, &linked),
            "a symlinked .git must not bind to the approved repository"
        );
        assert!(
            may_change(&entry, &repo) && !may_change(&entry, &linked),
            "only the approving repository may change the entry"
        );

        // A plain repository whose `commondir` file names the approved one.
        let steered = base.path().join("steered");
        std::fs::create_dir(&steered).expect("mkdir");
        git(&["init", "--quiet"], &steered);
        std::fs::write(
            steered.join(".git/commondir"),
            format!("{}\n", repo.join(".git").display()),
        )
        .expect("write commondir");
        assert!(
            !approved_path_matches(&entry, &steered),
            "a steered commondir must not bind to the approved repository"
        );

        // A directory that is not a repository at all resolves to nothing, and
        // the gate has to fail closed on that.
        let plain = base.path().join("plain");
        std::fs::create_dir(&plain).expect("mkdir");
        assert!(
            !approved_path_matches(&entry, &plain),
            "an unresolvable repository must fail closed"
        );
    }

    #[test]
    fn revoke_fails_when_a_root_cannot_be_cleared() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        std::fs::create_dir_all(a.join(TRUST_DIR)).unwrap();
        // A directory where the file should be: `remove_file` fails whatever
        // the process's privileges.
        std::fs::create_dir_all(b.join(TRUST_DIR).join("x.toml")).unwrap();
        let dirs = [a.clone(), b.clone(), tmp.path().join("missing")];
        let r = remove_in_dirs(&dirs, "x.toml");
        assert!(
            r.is_err(),
            "a copy that could not be removed must fail: {r:?}"
        );
        std::fs::remove_dir(b.join(TRUST_DIR).join("x.toml")).unwrap();
        std::fs::write(b.join(TRUST_DIR).join("x.toml"), "").unwrap();
        assert!(remove_in_dirs(&dirs, "x.toml").is_ok());
        assert!(!b.join(TRUST_DIR).join("x.toml").exists());
        assert!(
            remove_in_dirs(&dirs, "x.toml").is_ok(),
            "absent everywhere is fine"
        );
    }

    #[test]
    fn a_failed_replacement_keeps_every_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        std::fs::create_dir_all(a.join(TRUST_DIR).join("x.toml")).unwrap();
        std::fs::create_dir_all(b.join(TRUST_DIR)).unwrap();
        std::fs::write(b.join(TRUST_DIR).join("x.toml"), "old").unwrap();
        let dirs = [a.clone(), b.clone()];
        assert!(write_then_clear(&dirs, "x.toml", "new").is_err());
        assert_eq!(
            std::fs::read_to_string(b.join(TRUST_DIR).join("x.toml")).unwrap(),
            "old",
            "the other copy stays for a retry"
        );
        std::fs::remove_dir(a.join(TRUST_DIR).join("x.toml")).unwrap();
        write_then_clear(&dirs, "x.toml", "new").unwrap();
        assert_eq!(
            std::fs::read_to_string(a.join(TRUST_DIR).join("x.toml")).unwrap(),
            "new"
        );
        assert!(!b.join(TRUST_DIR).join("x.toml").exists(), "and then goes");
    }

    #[test]
    fn a_replacement_survives_a_root_that_is_a_symlink_to_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        std::fs::create_dir_all(a.join(TRUST_DIR)).unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();
        write_then_clear(&[a.clone(), b], "x.toml", "new").unwrap();
        assert_eq!(
            std::fs::read_to_string(a.join(TRUST_DIR).join("x.toml")).unwrap(),
            "new",
            "the entry just written must survive"
        );
    }

    #[test]
    fn now_iso8601_format_valid() {
        let ts = now_iso8601();
        // Should match YYYY-MM-DDTHH:MM:SSZ
        assert_eq!(ts.len(), 20);
        assert!(ts.ends_with('Z'));
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[7..8], "-");
        assert_eq!(&ts[10..11], "T");
        assert_eq!(&ts[13..14], ":");
        assert_eq!(&ts[16..17], ":");
    }

    #[test]
    fn canonical_remote_refuses_fifo_git_config() {
        let dir = tempfile::tempdir().unwrap();
        crate::untrusted::tests::plant_fifo_git_config(dir.path());
        let p = dir.path().to_path_buf();
        assert!(crate::untrusted::tests::bounded(move || canonical_remote(&p)).is_none());
    }
}
