//! Post-session PROJECT-CHANGE audit report (issue #54, Phase 1).
//!
//! # Why this is trustworthy
//!
//! cplt runs *outside* the sandbox and exec's the agent as a child process.
//! Everything measured here happens in the **parent** process — the baseline is
//! captured before the child starts and the report is generated after it exits,
//! both beyond the sandboxed agent's reach. The agent can neither observe nor
//! tamper with these measurements.
//!
//! The git diff is taken against a **pinned baseline commit SHA** captured
//! before the run (`git rev-parse HEAD`), *not* against a moving `HEAD`. This is
//! the load-bearing property: an agent that runs `git commit`, `git reset`, or
//! `git checkout` inside the session cannot hide its net changes, because we
//! always diff the real working tree against the exact commit it started from.
//!
//! # Scope
//!
//! Git working-tree changes, session timing, and bounded proxy CONNECT evidence.
//! Network visibility remains partial, including under forced routing.
//! Denial-log collection and exclusive process attribution remain out of scope.

use crate::{proxy, sandbox, ui};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

/// Upper bound on any single git invocation. The audit runs on EVERY sandboxed
/// start (baseline capture) and after exit; a hung git (NFS stall, index-lock
/// contention, corrupt repo) must never hang cplt. On timeout the child is
/// killed and the query degrades to a failure (`None`) → an honest "incomplete"
/// report rather than a false "clean" one.
const GIT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long [`run`] waits, after the process cplt actually waited for has been
/// reaped, for the rest of the session's process tree to exit.
///
/// Costs nothing in the normal case: a session that leaves nothing behind
/// closes the last copy of the probe descriptor as it exits, so the wait
/// returns at once. The bound only bites when something really is still alive,
/// and then it is short — a legitimate background process the user wanted is
/// left running and named in the report, not killed.
const SETTLE_TIMEOUT: Duration = Duration::from_secs(2);
/// Bytes the settle probe drains before it gives up and reports unsettled.
const SETTLE_MAX_BYTES: usize = 1 << 20;

/// Maximum time used to stop proxy admission and classify accepted clients.
pub const SNAPSHOT_DRAIN_BUDGET: Duration = Duration::from_millis(500);

/// Maximum number of retained hosts printed by the explicit domain diagnostic.
pub const DOMAIN_DISPLAY_LIMIT: usize = 20;

/// A matcher against a changed path, used to classify sensitive files.
///
/// Kept as a small data enum so the pattern → reason mapping lives in a single
/// testable table ([`SENSITIVE_PATTERNS`]) rather than scattered conditionals.
#[derive(Debug, Clone, Copy)]
enum Matcher {
    /// Exact basename match (e.g. `Dockerfile`, `package.json`).
    Name(&'static str),
    /// Basename suffix match (e.g. `.sh`, `.lock`).
    Suffix(&'static str),
    /// Basename prefix match (e.g. `docker-compose`, `.env`, `Taskfile`).
    Prefix(&'static str),
    /// Basename prefix AND suffix (e.g. `requirements*.txt`).
    PrefixSuffix(&'static str, &'static str),
    /// Directory-prefix match on the full repo-relative path
    /// (e.g. `.github/workflows`).
    Dir(&'static str),
}

/// Sensitive-path classification table: each matcher maps to a short reason.
///
/// Order matters only for the reason string when multiple entries match; the
/// first match wins. Patterns cover CI/CD, container, dependency manifests and
/// lockfiles, package-registry credentials, private keys, shell scripts, build
/// automation, env files, tool config, and the sandbox config itself —
/// categories where an unreviewed change is high-risk.
const SENSITIVE_PATTERNS: &[(Matcher, &str)] = &[
    (Matcher::Dir(".github/workflows"), "CI/CD workflow"),
    (Matcher::Dir(".github/actions"), "CI/CD action"),
    // Non-GitHub CI: NAV uses GitLab in places, so these matter too.
    (Matcher::Name(".gitlab-ci.yml"), "CI/CD"),
    (Matcher::Name("Jenkinsfile"), "CI/CD"),
    (Matcher::Name("Dockerfile"), "container image"),
    (Matcher::Prefix("docker-compose"), "container config"),
    (Matcher::Name("package.json"), "dependency manifest"),
    (Matcher::Name("Cargo.lock"), "dependency lockfile"),
    (Matcher::Name("go.mod"), "dependency manifest"),
    (Matcher::Name("go.sum"), "dependency lockfile"),
    (Matcher::Name("pyproject.toml"), "dependency manifest"),
    (
        Matcher::PrefixSuffix("requirements", ".txt"),
        "dependency manifest",
    ),
    // The npm-family lockfiles do NOT end in `.lock`, so the generic `.lock`
    // suffix below misses them. Editing e.g. package-lock.json integrity hashes
    // or resolved URLs is a supply-chain vector — flag them explicitly.
    (Matcher::Name("package-lock.json"), "dependency lockfile"),
    (Matcher::Name("npm-shrinkwrap.json"), "dependency lockfile"),
    (Matcher::Name("pnpm-lock.yaml"), "dependency lockfile"),
    (Matcher::Name("bun.lockb"), "dependency lockfile"),
    (Matcher::Suffix(".lock"), "dependency lockfile"),
    // Package-registry config can carry auth tokens or redirect installs to a
    // hostile registry (dependency-confusion / token exfiltration).
    (
        Matcher::Name(".npmrc"),
        "package registry credentials/config",
    ),
    (
        Matcher::Name(".pypirc"),
        "package registry credentials/config",
    ),
    // Private keys / SSH identities.
    (Matcher::Suffix(".pem"), "private key / credential"),
    (Matcher::Suffix(".key"), "private key / credential"),
    (Matcher::Name("id_rsa"), "private key / credential"),
    (Matcher::Name("id_ed25519"), "private key / credential"),
    (Matcher::Name("id_ecdsa"), "private key / credential"),
    (Matcher::Name("id_dsa"), "private key / credential"),
    (Matcher::Suffix(".sh"), "shell script"),
    (Matcher::Name("Makefile"), "build automation"),
    (Matcher::Name("Justfile"), "build automation"),
    (Matcher::Prefix("Taskfile"), "build automation"),
    (Matcher::Prefix(".env"), "env file"),
    (Matcher::Name("mise.toml"), "tool config"),
    (Matcher::Name(".tool-versions"), "tool config"),
    (Matcher::Name(".cplt.toml"), "sandbox config"),
];

/// `git status` honours ignore rules, so writes under ignored build or
/// dependency directories never reach the audit (#878, M-05). A clean result
/// says so rather than reading as a full clean bill.
const NO_CHANGES: &str = "no project file changes (git-ignored files not checked)";

/// Return the basename (path component after the last `/`) of a repo-relative
/// path. git always emits forward-slash separators, so this is portable.
fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn matches(m: &Matcher, path: &str, base: &str) -> bool {
    match m {
        Matcher::Name(n) => base == *n,
        Matcher::Suffix(s) => base.ends_with(s),
        Matcher::Prefix(p) => base.starts_with(p),
        Matcher::PrefixSuffix(p, s) => base.starts_with(p) && base.ends_with(s),
        Matcher::Dir(d) => path.starts_with(&format!("{d}/")) || path.contains(&format!("/{d}/")),
    }
}

/// Classify a changed repo-relative path against the sensitive-pattern table.
///
/// Returns `Some(reason)` for the first matching pattern, or `None` for
/// ordinary source files. Pure function — the sole classification entry point,
/// unit-tested against every pattern category.
pub fn classify_path(path: &str) -> Option<&'static str> {
    let base = basename(path);
    SENSITIVE_PATTERNS
        .iter()
        .find(|(m, _)| matches(m, path, base))
        .map(|(_, reason)| *reason)
}

/// Render a git-supplied path safe for the terminal.
///
/// SECURITY (GHSA-c47q-c3c8-7wrf): with `-z`, git emits paths **verbatim** —
/// every byte except `/` and NUL is whatever the sandboxed session named its
/// file. The report is printed with `ui::info`/`ui::warn`, which are bare
/// `eprintln!`, so those bytes reached the terminal unfiltered. A file named
/// `\r\x1b[2K\x1b[1A\x1b[2K[cplt] no project file changes` did not just garble a
/// line: CR + erase-line + cursor-up + erase-line rewrote the "Project changes:
/// 1 file" line above it, so a session that wrote a file reported itself clean.
/// The audit is what the user reads to decide whether to trust the session, and
/// the session was writing it.
///
/// Escaping happens HERE, at the parse boundary, rather than at the print
/// sites: this is where git's untrusted bytes enter the process, and it leaves
/// nothing hostile inside the `pub` [`FileChange`]/[`NumStat`] structs for the
/// classifier, the untracked set difference, this module's two print arms, or a
/// future consumer to re-emit. Nothing downstream needs the raw path — the
/// audit never opens these files, it only reports them.
///
/// `escape_debug`, not `escape_default`, for the reason pinned in
/// `src/proxy.rs` (PR #221): `escape_default` mangles every non-ASCII name into
/// `\u{...}` noise, and a Norwegian filename must stay readable. `escape_debug`
/// leaves printable Unicode alone while covering C0, C1, DEL, bidi overrides
/// and zero-width formatters — everything a terminal control sequence needs.
/// It is also injective, so escaping both sides of the before/after untracked
/// comparison cannot make two distinct paths collide.
pub fn escape_path(path: &str) -> String {
    path.escape_debug().to_string()
}

/// A single parsed `git diff --numstat` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumStat {
    pub path: String,
    /// Added lines, or `None` for binary files (numstat prints `-`).
    pub added: Option<u64>,
    /// Deleted lines, or `None` for binary files.
    pub deleted: Option<u64>,
}

/// Parse the output of `git diff --numstat -z --no-renames <sha>`.
///
/// With `-z`, records are NUL-terminated and paths are emitted **verbatim**
/// (git never quotes/C-escapes them), so spaces and non-ASCII survive intact —
/// and so do control bytes, which is why every path goes through
/// [`escape_path`] before it is stored.
/// Within a record the three fields are `<added>\t<deleted>\t<path>`; binary
/// files use `-` for the counts. `--no-renames` guarantees every record is a
/// plain path (no `old\0new` rename pair), so a rename surfaces honestly as a
/// deletion plus an addition. Pure function so the net-change computation is
/// unit-testable without invoking git.
pub fn parse_numstat(output: &str) -> Vec<NumStat> {
    output
        .split('\0')
        .filter_map(|record| {
            if record.is_empty() {
                return None; // trailing NUL yields an empty final record
            }
            let mut parts = record.splitn(3, '\t');
            let added = parts.next()?;
            let deleted = parts.next()?;
            let path = parts.next()?;
            if path.is_empty() {
                return None;
            }
            Some(NumStat {
                path: escape_path(path),
                added: added.parse::<u64>().ok(),
                deleted: deleted.parse::<u64>().ok(),
            })
        })
        .collect()
}

/// Parse the untracked (`??`) entries from `git status --porcelain -z -uall`.
///
/// With `-z`, entries are NUL-separated and paths are emitted **verbatim** (no
/// double-quoting/C-escaping), which hardens parsing for paths with spaces or
/// non-ASCII characters — and passes control bytes through just as faithfully,
/// so every path goes through [`escape_path`] before it is stored. Rename entries emit the old path as a separate NUL
/// field, but those never carry the `?? ` prefix, so filtering on it naturally
/// keeps only genuine untracked paths. Pure function — the before/after
/// untracked sets feed [`new_untracked`].
pub fn parse_untracked(porcelain: &str) -> BTreeSet<String> {
    porcelain
        .split('\0')
        .filter_map(|entry| entry.strip_prefix("?? "))
        .map(escape_path)
        .collect()
}

/// Net-new untracked files = files untracked *after* the session that were not
/// untracked *before* it (set difference `after − before`).
///
/// Pure function. A file that was untracked before and still is, is not new; a
/// file the agent created is. Files the agent created *and committed* appear in
/// the tracked diff instead (they are no longer untracked), so there is no
/// double counting.
pub fn new_untracked(before: &BTreeSet<String>, after: &BTreeSet<String>) -> Vec<String> {
    after.difference(before).cloned().collect()
}

fn fingerprint_file(full: &Path) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    let meta = full.symlink_metadata().ok()?;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    meta.file_type().is_symlink().hash(&mut h);
    if meta.file_type().is_symlink() {
        std::fs::read_link(full).ok().hash(&mut h);
    } else {
        read_small(full).hash(&mut h);
    }
    Some(h.finish())
}

fn fingerprint_untracked(
    repo_root: &Path,
    porcelain: &str,
) -> std::collections::BTreeMap<String, (PathBuf, Option<u64>)> {
    porcelain
        .split('\0')
        .filter_map(|entry| entry.strip_prefix("?? "))
        .map(|raw| {
            let full = repo_root.join(raw);
            let fp = fingerprint_file(&full);
            (escape_path(raw), (full, fp))
        })
        .collect()
}

/// A single changed file in the final report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    pub path: String,
    /// Added lines (tracked changes only; `None` for untracked/binary).
    pub added: Option<u64>,
    /// Deleted lines (tracked changes only; `None` for untracked/binary).
    pub deleted: Option<u64>,
    /// True when this file appeared as a new untracked file during the session.
    pub is_new_untracked: bool,
    /// `Some(reason)` when the path matches a sensitive pattern.
    pub sensitive: Option<&'static str>,
}

/// The generated audit report, ready to print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditReport {
    /// The project directory is not a git repository (or git is unavailable) and
    /// nothing at all could be measured. Timing is still reported.
    Unavailable { duration: Duration, exit_code: u8 },
    /// A baseline commit existed, but a post-run git query **failed** — e.g. the
    /// agent ran `git gc --prune=now` (pinned SHA unreachable), deleted/renamed
    /// `.git`, corrupted the index, or git timed out. Net changes could NOT be
    /// measured. This is deliberately distinct from a clean "no changes" report:
    /// the audit must never affirm a clean session it was unable to verify.
    Incomplete { duration: Duration, exit_code: u8 },
    /// A change audit. When `tracked_audited` is true the changes were measured
    /// against the pinned baseline commit; when false there was no baseline
    /// commit (e.g. a fresh `git init`) and only NEW UNTRACKED files could be
    /// surfaced — tracked-change auditing is unavailable in that case.
    Available {
        duration: Duration,
        exit_code: u8,
        changes: Vec<FileChange>,
        total_added: u64,
        total_deleted: u64,
        /// True when tracked changes were diffed against a pinned baseline; false
        /// in the no-baseline case where only untracked additions are shown.
        tracked_audited: bool,
    },
}

/// Baseline snapshot captured **before** the sandboxed agent runs.
///
/// Holds the pinned commit SHA and the pre-run untracked set, plus a start
/// [`Instant`] for duration. All fields are captured in the parent process
/// before `exec_sandboxed`, so they cannot be influenced by the agent.
pub struct Baseline {
    start: Instant,
    project_dir: PathBuf,
    /// Git repository toplevel from `git rev-parse --show-toplevel`, used to
    /// resolve toplevel-relative `git status --porcelain` paths when
    /// `project_dir` is a subdirectory of the repository.
    repo_root: PathBuf,
    /// The pinned commit SHA from `git rev-parse HEAD`, or `None` when the
    /// project is not a git repo / has no commits ("no baseline").
    pinned_sha: Option<String>,
    /// Untracked paths present before the run.
    before_untracked: BTreeSet<String>,
    /// On-disk path and content fingerprint of untracked paths present before the run.
    before_untracked_hashes: std::collections::BTreeMap<String, (PathBuf, Option<u64>)>,
    /// Whether the pre-run `git status` actually SUCCEEDED. When it failed,
    /// `before_untracked` is an empty set that does NOT mean "no untracked
    /// files" — using it to compute the after−before delta would over-report
    /// every pre-existing untracked file as NEW. `finish` consults this to emit
    /// an honest `Incomplete` instead of false-positive "new" files.
    before_ok: bool,
}

impl Baseline {
    /// Capture the baseline for `project_dir`. Never panics: git absence, a
    /// non-repo directory, or an empty repo all degrade cleanly to "no
    /// baseline" (reported later as change audit unavailable).
    pub fn capture(project_dir: &Path) -> Self {
        let start = Instant::now();
        // Query the pinned HEAD SHA and authoritative worktree toplevel in one
        // `git rev-parse` invocation so `Baseline::capture` stays within its
        // 3-command startup budget while always using Git's real worktree root.
        let (pinned_sha, top_from_head) =
            match git_output(project_dir, &["rev-parse", "HEAD", "--show-toplevel"]) {
                Some(out) => {
                    let trimmed = out.trim_end_matches(['\n', '\r']);
                    let (sha, top) = match trimmed.split_once('\n') {
                        Some((s, t)) => (s.trim(), t.trim_end_matches(['\n', '\r'])),
                        None => (trimmed.trim(), ""),
                    };
                    let sha = (!sha.is_empty()).then(|| sha.to_string());
                    let top = (!top.is_empty()).then(|| PathBuf::from(top));
                    (sha, top)
                }
                None => (None, None),
            };
        // Capture the pre-run untracked set REGARDLESS of whether a baseline
        // commit exists: in a fresh `git init` (no commits) we still want to
        // surface the files the agent creates during the session. Track whether
        // the query SUCCEEDED so `finish` never mistakes a failed capture (empty
        // set) for a genuinely empty untracked set and over-reports.
        let before_status = git_output(project_dir, &["status", "--porcelain", "-z", "-uall"]);
        let before_ok = before_status.is_some();
        let repo_root = top_from_head
            .or_else(|| {
                if !before_ok {
                    return None;
                }
                git_output(project_dir, &["rev-parse", "--show-toplevel"])
                    .map(|s| PathBuf::from(s.trim_end_matches(['\n', '\r'])))
                    .filter(|p| !p.as_os_str().is_empty())
            })
            .unwrap_or_else(|| project_dir.to_path_buf());
        let before_untracked_hashes = before_status
            .as_deref()
            .map(|s| fingerprint_untracked(&repo_root, s))
            .unwrap_or_default();
        let before_untracked = before_status
            .map(|s| parse_untracked(&s))
            .unwrap_or_default();
        Self {
            start,
            project_dir: project_dir.to_path_buf(),
            repo_root,
            pinned_sha,
            before_untracked,
            before_untracked_hashes,
            before_ok,
        }
    }

    /// Generate the report after the agent exits. Diffs the current working tree
    /// against the pinned baseline SHA (capturing changes even if the agent
    /// committed or reset them) and computes net-new untracked files.
    ///
    /// `settled` states whether the session's process tree was known to have
    /// exited before this sample was taken (see [`SettleProbe`]). It is a
    /// required argument rather than an assumption because an unsettled session
    /// may still be writing: the sample is then a snapshot, not a verdict, and
    /// an empty one must never be rendered as a clean bill of health.
    pub fn finish(self, exit_code: u8, settled: bool) -> AuditReport {
        self.finish_at(exit_code, settled, Instant::now())
    }

    fn finish_at(self, exit_code: u8, settled: bool, finished_at: Instant) -> AuditReport {
        let duration = finished_at.saturating_duration_since(self.start);

        // The after-untracked query. `None` means the git command FAILED (git
        // gone, corrupt repo, timeout) — genuinely distinct from `Some(empty)`
        // (git succeeded and reported no untracked files). We must never treat a
        // failure as "no changes".
        let after_status = git_output(&self.project_dir, &["status", "--porcelain", "-z", "-uall"]);
        let after_untracked_hashes = after_status
            .as_deref()
            .map(|s| fingerprint_untracked(&self.repo_root, s))
            .unwrap_or_default();
        let after_untracked_opt = after_status.map(|s| parse_untracked(&s));

        // Guard against the over-report bias: if the BEFORE `git status` failed
        // yet the AFTER one succeeded, the repo plainly exists (after worked) but
        // `before_untracked` is an untrustworthy empty set. Computing after−before
        // would flag every pre-existing untracked file as NEW. We can't compute a
        // trustworthy untracked delta, so surface an honest `Incomplete` rather
        // than false positives. (If the after query ALSO failed we fall through:
        // the no-baseline path reports Unavailable, the baseline path Incomplete.)
        if !self.before_ok && after_untracked_opt.is_some() {
            return AuditReport::Incomplete {
                duration,
                exit_code,
            };
        }

        let modified_untracked = |after: &BTreeSet<String>| -> Vec<String> {
            self.before_untracked
                .iter()
                .filter(|p| {
                    let before_fp = self.before_untracked_hashes.get(*p).and_then(|(_, fp)| *fp);
                    let after_fp = if after.contains(*p) {
                        after_untracked_hashes.get(*p).and_then(|(_, fp)| *fp)
                    } else {
                        self.before_untracked_hashes
                            .get(*p)
                            .and_then(|(full, _)| fingerprint_file(full))
                    };
                    before_fp != after_fp
                })
                .cloned()
                .collect()
        };

        let Some(sha) = self.pinned_sha else {
            // No baseline commit (e.g. fresh `git init`). Tracked-change
            // auditing is unavailable, but we still surface NEW UNTRACKED files
            // the agent created so a bootstrap session isn't a blind spot.
            let Some(after_untracked) = after_untracked_opt else {
                // Even the untracked query failed → nothing measurable at all.
                return AuditReport::Unavailable {
                    duration,
                    exit_code,
                };
            };
            let new_files = new_untracked(&self.before_untracked, &after_untracked);
            let mod_files = modified_untracked(&after_untracked);
            if new_files.is_empty() && mod_files.is_empty() {
                return AuditReport::Unavailable {
                    duration,
                    exit_code,
                };
            }
            let mut changes: Vec<FileChange> = new_files
                .into_iter()
                .map(|path| {
                    let sensitive = classify_path(&path);
                    FileChange {
                        path,
                        added: None,
                        deleted: None,
                        is_new_untracked: true,
                        sensitive,
                    }
                })
                .chain(mod_files.into_iter().map(|path| {
                    let sensitive = classify_path(&path);
                    FileChange {
                        path,
                        added: None,
                        deleted: None,
                        is_new_untracked: false,
                        sensitive,
                    }
                }))
                .collect();
            changes.sort_by(|a, b| a.path.cmp(&b.path));
            return AuditReport::Available {
                duration,
                exit_code,
                changes,
                total_added: 0,
                total_deleted: 0,
                tracked_audited: false,
            };
        };

        // Net TRACKED changes vs the *pinned* commit — not moving HEAD.
        // `--no-renames` makes a rename surface as an explicit deletion +
        // addition; `-z` emits paths verbatim. A `None` here means the diff
        // command FAILED (e.g. the agent ran `git gc` and the pinned commit is
        // now unreachable, or the index is locked/corrupt, or git timed out).
        // Reporting that as an empty/clean audit would falsely affirm a clean
        // session we could not actually verify, so we surface it honestly as
        // Incomplete instead.
        let Some(tracked_out) = git_output(
            &self.project_dir,
            &["diff", "--numstat", "-z", "--no-renames", &sha],
        ) else {
            return AuditReport::Incomplete {
                duration,
                exit_code,
            };
        };
        let tracked = parse_numstat(&tracked_out);

        // Likewise, a failed after-untracked query with a valid baseline is an
        // incomplete audit — not a clean one.
        let Some(after_untracked) = after_untracked_opt else {
            return AuditReport::Incomplete {
                duration,
                exit_code,
            };
        };
        // Net NEW untracked files: after-untracked MINUS before-untracked.
        let new_files = new_untracked(&self.before_untracked, &after_untracked);
        let mod_files = modified_untracked(&after_untracked);

        let mut total_added = 0u64;
        let mut total_deleted = 0u64;
        let mut changes: Vec<FileChange> = Vec::new();

        for ns in tracked {
            total_added += ns.added.unwrap_or(0);
            total_deleted += ns.deleted.unwrap_or(0);
            let sensitive = classify_path(&ns.path);
            changes.push(FileChange {
                path: ns.path,
                added: ns.added,
                deleted: ns.deleted,
                is_new_untracked: false,
                sensitive,
            });
        }
        for path in new_files {
            if changes.iter().any(|c| c.path == path) {
                continue;
            }
            let sensitive = classify_path(&path);
            changes.push(FileChange {
                path,
                added: None,
                deleted: None,
                is_new_untracked: true,
                sensitive,
            });
        }
        for path in mod_files {
            if changes.iter().any(|c| c.path == path) {
                continue;
            }
            let sensitive = classify_path(&path);
            changes.push(FileChange {
                path,
                added: None,
                deleted: None,
                is_new_untracked: false,
                sensitive,
            });
        }

        changes.sort_by(|a, b| a.path.cmp(&b.path));

        // GHSA-c47q-c3c8-7wrf: a session whose process tree never settled may
        // still be writing to the project. Finding nothing is then an absence of
        // information, not a clean session — the one thing this audit must never
        // affirm without having measured it. Changes we DID find are still worth
        // showing (with the caveat `run` prints); an empty sample is not.
        if !settled && changes.is_empty() {
            return AuditReport::Incomplete {
                duration,
                exit_code,
            };
        }

        AuditReport::Available {
            duration,
            exit_code,
            changes,
            total_added,
            total_deleted,
            tracked_audited: true,
        }
    }
}

impl AuditReport {
    /// The launch repository's report: the session line, then the body.
    ///
    /// `unaudited` counts writable paths outside the project. In the one-line
    /// form they are folded into the line and `true` is returned; otherwise the
    /// caller prints the full warning.
    pub fn print(&self, unaudited: usize) -> bool {
        let (duration, exit_code) = match self {
            AuditReport::Unavailable {
                duration,
                exit_code,
            }
            | AuditReport::Incomplete {
                duration,
                exit_code,
            }
            | AuditReport::Available {
                duration,
                exit_code,
                ..
            } => (duration, exit_code),
        };
        crate::session_summary::mark_exit_reported();
        let ended = format!(
            "Session ended (exit {exit_code}, {})",
            human_duration(*duration)
        );
        // Steady state (output policy): one line, plus any sensitive file as
        // an act-now line. The per-file list is behind --verbose.
        if !ui::verbose()
            && let Some(count) = self.brief_count()
        {
            let unaudited = match unaudited {
                0 => String::new(),
                1 => " · 1 writable path NOT audited (--verbose)".to_string(),
                n => format!(" · {n} writable paths NOT audited (--verbose)"),
            };
            ui::info(&format!(
                "{ended} · {}{unaudited}",
                count.as_deref().map_or_else(
                    || NO_CHANGES.to_string(),
                    |c| format!("project changes: {c}")
                )
            ));
            self.print_sensitive();
            return true;
        }
        ui::info(&ended);
        self.print_body(None);
        false
    }

    /// `Some(None)` for a clean audited report, `Some(Some("3 files (+1 -2)"))`
    /// for one with changes, `None` when the full body must print (it carries
    /// a warning).
    #[allow(clippy::option_option)]
    fn brief_count(&self) -> Option<Option<String>> {
        let AuditReport::Available {
            changes,
            total_added,
            total_deleted,
            tracked_audited: true,
            ..
        } = self
        else {
            return None;
        };
        Some((!changes.is_empty()).then(|| {
            let files = format!(
                "{} file{}",
                changes.len(),
                if changes.len() == 1 { "" } else { "s" },
            );
            // Untracked files carry no line counts; "(+0 -0)" would read as
            // "nothing changed".
            if *total_added == 0 && *total_deleted == 0 {
                files
            } else {
                format!("{files} (+{total_added} -{total_deleted})")
            }
        }))
    }

    fn print_sensitive(&self) {
        if let AuditReport::Available { changes, .. } = self {
            for c in changes {
                if let Some(reason) = c.sensitive {
                    ui::warn(&format!("  {}{}  ⚠️  {reason}", c.path, format_counts(c)));
                }
            }
        }
    }

    /// One named repository's report.
    ///
    /// No session line: the exit code and the duration belong to the session,
    /// which is one thing however many repositories it spanned. Every line
    /// carries the root instead, so a report cannot be read as the project's.
    ///
    /// SECURITY (GHSA-c47q-c3c8-7wrf): `dir` is escaped for the same reason the
    /// unaudited list is. A named root can come from `sandbox.repo_dirs`, and
    /// the directory name is chosen by whoever created it — the audit's own
    /// output must not be forgeable from a path.
    pub fn print_named(&self, dir: &Path) {
        let path = escape_path(&dir.display().to_string());
        if !ui::verbose()
            && let Some(count) = self.brief_count()
        {
            if let Some(count) = count {
                ui::info(&format!("Changes in {path}: {count}"));
                self.print_sensitive();
            }
            return;
        }
        self.print_body(Some(&path));
    }

    /// The report itself. `root` is `None` for the launch repository, whose
    /// wording says "project"; `Some(path)` names the repository on every line.
    fn print_body(&self, root: Option<&str>) {
        match self {
            AuditReport::Unavailable { .. } => match root {
                None => ui::warn(
                    "change audit unavailable: not a git repository, no commits yet, or git unavailable",
                ),
                Some(path) => ui::warn(&format!(
                    "change audit unavailable for {path}: not a git repository, no commits yet, or git unavailable"
                )),
            },
            // Distinct, honest outcome: a baseline existed but git could not
            // measure the net changes. Never rendered as a clean session.
            AuditReport::Incomplete { .. } => match root {
                None => ui::warn("audit incomplete, cplt could not verify project changes"),
                Some(path) => ui::warn(&format!(
                    "audit incomplete, cplt could not verify changes in {path}"
                )),
            },
            AuditReport::Available {
                changes,
                total_added,
                total_deleted,
                tracked_audited,
                ..
            } => {
                if !tracked_audited {
                    // No baseline commit: only untracked additions are shown.
                    match root {
                        None => ui::warn(
                            "tracked-change audit unavailable (no baseline commit); showing new untracked files only",
                        ),
                        Some(path) => ui::warn(&format!(
                            "tracked-change audit unavailable for {path} (no baseline commit); showing new untracked files only"
                        )),
                    }
                }
                if changes.is_empty() {
                    match root {
                        None => ui::info(NO_CHANGES),
                        Some(path) => ui::info(&format!(
                            "no file changes in {path} (git-ignored files not checked)"
                        )),
                    }
                    return;
                }
                let count = format!(
                    "{} file{} (+{total_added} -{total_deleted})",
                    changes.len(),
                    if changes.len() == 1 { "" } else { "s" },
                );
                match root {
                    None => ui::info(&format!("Project changes: {count}")),
                    Some(path) => ui::info(&format!("Changes in {path}: {count}")),
                }
                for c in changes {
                    let counts = format_counts(c);
                    match c.sensitive {
                        Some(reason) => ui::warn(&format!("  {}{counts}  ⚠️  {reason}", c.path)),
                        None => ui::info(&format!("  {}{counts}", c.path)),
                    }
                }
            }
        }
    }

    /// Drop the entries that name a repository reported separately.
    ///
    /// A named root keeps its own git history, so the launch repository's `git
    /// status` renders it as a single `?? <dir>/` entry (git does not recurse
    /// into another repository, even under `-uall`), and a tracked gitlink
    /// shows up in the diff as one path. Reporting either as a changed file is
    /// wrong twice: it is not a file, and what actually changed inside it is in
    /// that root's own report.
    fn drop_named_roots(&mut self, project_dir: &Path, named_roots: &[PathBuf]) {
        let AuditReport::Available { changes, .. } = self else {
            return;
        };
        // A root outside `project_dir` has no relative form and cannot appear
        // in this repository's status at all, so there is nothing to drop.
        let names: Vec<String> = named_roots
            .iter()
            .filter_map(|root| root.strip_prefix(project_dir).ok())
            .map(|rel| rel.to_string_lossy().into_owned())
            .filter(|rel| !rel.is_empty())
            .collect();
        changes.retain(|c| {
            !names
                .iter()
                .any(|n| c.path == *n || c.path.strip_suffix('/') == Some(n.as_str()))
        });
    }
}

/// Write the network report to a caller-owned writer.
///
/// The report describes proxy-observed CONNECT verdicts, including blocked
/// requests. It does not infer DNS success, transport success, application
/// requests, or exclusive agent attribution from those records.
///
/// The caller must ignore a write error when preserving the child exit status
/// is required. A report failure is independent from the child result.
pub fn write_network_report<W: Write>(
    writer: &mut W,
    snapshot: Option<&proxy::ProxySnapshot>,
    routing: &str,
) -> io::Result<()> {
    let Some(snapshot) = snapshot else {
        writeln!(
            writer,
            "[cplt] Network observations unavailable: the session proxy was disabled."
        )?;
        writeln!(writer, "[cplt] Network visibility: partial.")?;
        writeln!(writer, "[cplt] Routing: {routing}.")?;
        return Ok(());
    };

    // A clean, empty snapshot is the common case: one line, not ten. It keeps
    // the caveat that zero is not proof; the fixed scope text is in
    // docs/proxy.md. Anything else gets the full report.
    if snapshot.availability == proxy::SnapshotAvailability::Available
        && snapshot.completion == proxy::SnapshotCompletion::Settled
        && snapshot.integrity == proxy::SnapshotIntegrity::default()
        && snapshot.recorded_attempts == 0
        && snapshot.unretained_observations == 0
        && snapshot.domains.is_empty()
    {
        writeln!(
            writer,
            "[cplt] Proxy-observed CONNECT attempts recorded: 0. This does not prove that no networking occurred (routing: {routing})."
        )?;
        return Ok(());
    }

    write_snapshot_status(writer, snapshot, "[cplt]")?;

    match &snapshot.availability {
        proxy::SnapshotAvailability::Available => {
            writeln!(
                writer,
                "[cplt] Proxy-observed CONNECT attempts recorded: {}.",
                snapshot.recorded_attempts
            )?;
            if snapshot.recorded_attempts == 0 {
                writeln!(
                    writer,
                    "[cplt] A result of zero recorded CONNECT attempts does not prove that no networking occurred."
                )?;
            }

            let retained_hosts = snapshot.domains.len();
            let blocked_hosts = snapshot
                .domains
                .iter()
                .filter(|entry| entry.verdict == proxy::DomainVerdict::Blocked)
                .count();
            writeln!(
                writer,
                "[cplt] Hosts retained: {retained_hosts}. Hosts with blocked activity: {blocked_hosts}."
            )?;

            if snapshot.unretained_observations > 0 {
                writeln!(
                    writer,
                    "[cplt] Observations omitted from host breakdown: {}.",
                    snapshot.unretained_observations
                )?;
                writeln!(
                    writer,
                    "[cplt] Retained-host and blocked-host counts are lower bounds."
                )?;
                writeln!(
                    writer,
                    "[cplt] Host retention limits: {} entries and {} bytes per host key.",
                    snapshot.retained_host_limit, snapshot.host_key_byte_limit
                )?;
            }
        }
        proxy::SnapshotAvailability::Failed(_) => {
            writeln!(
                writer,
                "[cplt] CONNECT records retained before collection failure: {}.",
                snapshot.recorded_attempts
            )?;
            if !snapshot.domains.is_empty() {
                writeln!(
                    writer,
                    "[cplt] Retained host evidence before collection failure: {} entries.",
                    snapshot.domains.len()
                )?;
            }
        }
    }

    writeln!(writer, "[cplt] Network visibility: partial.")?;
    writeln!(writer, "[cplt] Routing: {routing}.")?;
    writeln!(
        writer,
        "[cplt] Window: proxy start through snapshot cutoff at +{}.",
        network_duration(
            snapshot
                .cutoff_at
                .saturating_duration_since(snapshot.collection_started_at)
        )
    )?;
    writeln!(
        writer,
        "[cplt] Scope: CONNECT records only. Payloads and exclusive process attribution are unavailable."
    )?;
    writeln!(
        writer,
        "[cplt] Excludes application requests, kernel-denied attempts, DNS, UDP, inbound traffic, delegated services, and activity after the cutoff."
    )?;
    Ok(())
}

/// The steady-state network line: nothing for a clean session with no blocked
/// host, one line naming blocked hosts otherwise. Returns `false` (wrote
/// nothing) when the snapshot is partial or failed, so the caller prints the
/// full report: that one needs attention.
pub fn write_network_brief<W: Write>(
    writer: &mut W,
    snapshot: Option<&proxy::ProxySnapshot>,
) -> io::Result<bool> {
    let Some(snapshot) = snapshot else {
        return Ok(true);
    };
    if snapshot.availability != proxy::SnapshotAvailability::Available
        || snapshot.completion != proxy::SnapshotCompletion::Settled
        || snapshot.integrity != proxy::SnapshotIntegrity::default()
        || snapshot.unretained_observations > 0
    {
        return Ok(false);
    }
    let blocked: Vec<String> = snapshot
        .domains
        .iter()
        .filter(|entry| entry.verdict == proxy::DomainVerdict::Blocked)
        .map(|entry| escape_path(&entry.host))
        .collect();
    if !blocked.is_empty() {
        writeln!(
            writer,
            "[cplt] Blocked hosts: {} (--verbose for the network report)",
            blocked.join(", ")
        )?;
    }
    Ok(true)
}

/// Write collection, completion, and integrity status for one proxy snapshot.
pub fn write_snapshot_status<W: Write>(
    writer: &mut W,
    snapshot: &proxy::ProxySnapshot,
    prefix: &str,
) -> io::Result<()> {
    match &snapshot.availability {
        proxy::SnapshotAvailability::Available => {
            writeln!(writer, "{prefix} Collection: available.")?;
        }
        proxy::SnapshotAvailability::Failed(reason) => {
            writeln!(
                writer,
                "{prefix} Collection: failed ({}). Any retained evidence is partial.",
                snapshot_failure_text(reason)
            )?;
        }
    }

    match snapshot.completion {
        proxy::SnapshotCompletion::Settled => {
            writeln!(writer, "{prefix} Classification: settled.")?;
        }
        proxy::SnapshotCompletion::DeadlineExceeded {
            pending_clients,
            admission,
        } => {
            writeln!(
                writer,
                "{prefix} Classification deadline reached. Pending proxy clients: {pending_clients}."
            )?;
            writeln!(
                writer,
                "{prefix} Admission at snapshot: {}.",
                admission_status_text(admission)
            )?;
            writeln!(
                writer,
                "{prefix} Pending clients may not contain CONNECT requests. Later records are outside this snapshot."
            )?;
        }
    }

    if snapshot.integrity.collector_poisoned {
        writeln!(
            writer,
            "{prefix} Collection integrity: collector state was poisoned. Counts are partial."
        )?;
    }
    if snapshot.integrity.handler_accounting_failed {
        writeln!(
            writer,
            "{prefix} Collection integrity: handler accounting failed. Counts are partial."
        )?;
    }
    Ok(())
}

pub fn snapshot_failure_text(reason: &proxy::SnapshotFailure) -> &'static str {
    match reason {
        proxy::SnapshotFailure::CollectorPoisoned => "collector state was poisoned",
        proxy::SnapshotFailure::AcceptThreadPanicked => "proxy accept thread panicked",
        proxy::SnapshotFailure::HandlerAccountingFailed => "handler accounting failed",
    }
}

pub fn admission_status_text(status: proxy::AdmissionStatus) -> &'static str {
    match status {
        proxy::AdmissionStatus::Closed => "closed",
        proxy::AdmissionStatus::Open => "open",
    }
}

fn network_duration(duration: Duration) -> String {
    format!("{}.{:03}s", duration.as_secs(), duration.subsec_millis())
}

/// Format the per-file `+adds -dels` (or `new file`) suffix for a change line.
fn format_counts(c: &FileChange) -> String {
    if c.is_new_untracked && c.added.is_none() {
        return "  (new file)".to_string();
    }
    match (c.added, c.deleted) {
        (Some(a), Some(d)) => format!("  +{a} -{d}"),
        _ => "  (binary)".to_string(),
    }
}

/// Render a duration as `Xm Ys` (or `Ys` under a minute).
fn human_duration(d: Duration) -> String {
    let secs = d.as_secs();
    let mins = secs / 60;
    let rem = secs % 60;
    if mins > 0 {
        format!("{mins}m {rem}s")
    } else {
        format!("{rem}s")
    }
}

/// Run `git` in `project_dir`, returning stdout on success or `None` on any
/// failure (git missing, non-zero exit, timeout, non-UTF8). Never panics — git
/// absence or a hang must degrade cleanly.
///
/// The command comes from [`crate::git::command`], which is what keeps a
/// repository from choosing a program this — *unsandboxed, parent-side* —
/// process executes (issue #210). `GIT_OPTIONAL_LOCKS=0` comes from there too,
/// so read-only queries (`status`) never take the index lock. When that builder
/// refuses (the repo defines a content filter git would run) this returns
/// `None`, which the report turns into an honest `Incomplete` rather than a
/// false "clean session".
///
/// The call is bounded by [`GIT_TIMEOUT`]: the child is spawned, its stdout
/// drained on a helper thread (so a large diff can't fill the pipe buffer and
/// deadlock while we wait), and on timeout the child is killed and reaped (no
/// zombie) before returning `None`.
fn git_output(project_dir: &Path, args: &[&str]) -> Option<String> {
    let cmd = crate::git::command(project_dir, args)?;
    let out = crate::git::output_bounded(cmd, GIT_TIMEOUT).ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub(crate) fn wait_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Option<std::process::ExitStatus> {
    wait_timeout_result(child, timeout).ok().flatten()
}

/// Wait for `child` to exit, at most `timeout`. Returns its status, or `None`
/// when it outlived the deadline (it is then SIGKILLed and reaped — no zombie).
///
/// Blocks instead of polling, so a fast child costs its own runtime and not a
/// sleep step. A helper thread sits in `waitid(WNOWAIT)`, which returns when
/// the child exits but leaves it unreaped: the pid stays this child's until
/// `child.wait()` below, so the timeout's kill can never hit a recycled pid.
/// The helper is always joined; after a kill it returns at once.
pub(crate) fn wait_timeout_result(
    child: &mut std::process::Child,
    timeout: Duration,
) -> io::Result<Option<std::process::ExitStatus>> {
    let pid = child.id();
    let (tx, rx) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        loop {
            // SAFETY: zeroed siginfo_t is a valid out-parameter for waitid.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: plain syscall on our own unreaped child; WNOWAIT leaves
            // it for `Child::wait` to reap.
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid,
                    &raw mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if rc == 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
        let _ = tx.send(());
    });
    let exited = rx.recv_timeout(timeout).is_ok();
    if !exited {
        let _ = child.kill();
    }
    let _ = waiter.join();
    let status = child.wait();
    if exited { status.map(Some) } else { Ok(None) }
}

/// Writable roots the audit does NOT measure: every `allow.write` grant that
/// falls outside `project_dir`.
///
/// The audit runs git in each repository it was given, so a session that only
/// touched a granted tree that is not one of them is reported as "no project
/// file changes" — an absence of information rendered as a clean bill of health
/// (#214). Naming the roots removes the false assurance.
///
/// A `--repo-dir` root is NOT listed here: it gets its own report from [`run`].
/// It was listed while that report did not exist, which is what made a nested
/// checkout's changes invisible rather than merely unmeasured.
///
/// Paths inside `project_dir` are omitted: the project's own `git status`
/// already covers them. (A grant pointing at a git-ignored subdirectory is a
/// residual — git does not report those either, and this function cannot tell.)
///
/// `state` grants (`--allow-write-state`) are omitted too: the user declared
/// them tool state, and `run` lists them under `--verbose` instead.
fn unaudited_roots<'a>(
    project_dir: &Path,
    allow_write: &'a [PathBuf],
    state: &[PathBuf],
) -> Vec<&'a Path> {
    allow_write
        .iter()
        .filter(|p| !state.contains(p))
        .map(PathBuf::as_path)
        .filter(|p| !p.starts_with(project_dir))
        .collect()
}

/// The warning line naming the writable roots the audit did not measure, or
/// `None` when every grant sits inside the project.
///
/// SECURITY (GHSA-c47q-c3c8-7wrf): these paths do not come through
/// [`parse_numstat`]/[`parse_untracked`], so the parse-boundary escaping never
/// sees them — and they are no more cplt's own text than a git path is. An
/// `allow.write` grant can be written by the repository's own `.cplt.toml`, and
/// `project_dir` is a directory name the session may itself have created. Both
/// go through [`escape_path`] before reaching the terminal.
fn unaudited_warning(project_dir: &Path, unaudited: &[&Path]) -> Option<String> {
    if unaudited.is_empty() {
        return None;
    }
    let list = unaudited
        .iter()
        .map(|p| escape_path(&p.display().to_string()))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "audit covers the repositories in scope — {} writable path{} outside {} {} NOT \
         audited: {list}",
        unaudited.len(),
        if unaudited.len() == 1 { "" } else { "s" },
        escape_path(&project_dir.display().to_string()),
        if unaudited.len() == 1 { "was" } else { "were" },
    ))
}

/// Detects processes that outlive the one cplt waits for.
///
/// SECURITY (GHSA-c47q-c3c8-7wrf): the closure [`run`] wraps returns when the
/// **direct** child is reaped, and a reaped direct child says nothing about the
/// rest of the tree. `cplt --yes exec -- /bin/sh -c '(sleep 1; printf late >
/// late.txt) &'` reaped the shell instantly; the audit sampled git and printed
/// "no project file changes" a full second before `late.txt` appeared. The
/// session got a clean bill of health for a write it had already scheduled.
///
/// The probe is a pipe. Its write end is deliberately left **without**
/// close-on-exec, so the sandboxed process and every process it forks inherit a
/// copy (and `seal_inherited_fds` re-clears the flag on it at exec time, so a
/// later change there cannot quietly seal it shut — see [`SETTLE_PROBE_FD`]);
/// cplt closes its own copy once the session has started. The read end
/// therefore reaches EOF exactly when the last process holding a copy is gone —
/// a wait for the whole tree that needs no process-group surgery.
///
/// Why not a process group: putting the session in its own group means it is no
/// longer the terminal's foreground group, so an interactive agent is stopped
/// by SIGTTIN the moment it reads stdin and by SIGTTOU when it sets raw mode
/// (which the agents cplt runs do — see `ignore_terminal_stop_signals`).
/// Getting that right needs `tcsetpgrp` handover in both parent and child, on
/// every spawn path, and buys no extra containment: `setsid` walks straight out
/// of a process group, and killing the group would also kill a background
/// process the user deliberately started.
///
/// This is a detector, not a cage. A descendant that closes the descriptor and
/// detaches is invisible from the parent — no parent-side mechanism can see it.
/// That is exactly why a failed settle degrades the **report** rather than
/// pretending to have contained anything: what cplt cannot establish, it says.
struct SettleProbe {
    read: libc::c_int,
    write: libc::c_int,
}

/// The armed probe's write end, or `-1`.
///
/// `sandbox_exec::seal_inherited_fds` makes every descriptor above stderr
/// close-on-exec so that whatever launched cplt cannot leak an open file past
/// the path rules (#329). The probe's write end is the one descriptor that must
/// survive `execve`, and it is the only one: it is a pipe cplt created, cplt
/// holds the only read end, and handing it to the session is the entire
/// mechanism. Published here rather than threaded through `exec` because the
/// seal is the single choke point all three spawn paths share — a fourth path
/// added later inherits the exemption instead of silently re-breaking the probe.
///
/// Missing this is silent and fails OPEN: a sealed write end is closed by
/// `execve`, the read end sees EOF at once, and every session reports itself
/// settled (GHSA-c47q-c3c8-7wrf).
pub(crate) static SETTLE_PROBE_FD: AtomicI32 = AtomicI32::new(-1);

/// Why [`SettleProbe::outcome`] stopped waiting.
///
/// Diagnostics only — production asks [`SettleProbe::settled`] the same
/// question and gets the same answer as a bool. `wrote` counts the bytes a
/// descendant put down the pipe before the verdict, which is how a descendant
/// that held the descriptor and wrote to it is told apart from one that never
/// inherited it at all (#371).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settle {
    /// A zero-length read: every inherited copy of the write end is closed.
    Eof { wrote: usize },
    /// [`SETTLE_TIMEOUT`] expired with the descriptor still held.
    TimedOut { wrote: usize },
    /// `poll` or `read` failed. Treated as unsettled, like a timeout.
    Failed(std::io::ErrorKind),
}

impl SettleProbe {
    /// Arm the probe. Must be called **before** the session starts so every
    /// process it spawns inherits the write end. `None` when the pipe could not
    /// be created, which [`run`] treats as "settling could not be established".
    fn arm() -> Option<Self> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element array; `pipe` writes both slots.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return None;
        }
        // Only the WRITE end may reach the session: the read end is cplt's
        // alone, so nothing in the sandbox can consume what it observes.
        // SAFETY: `fds[0]` is a descriptor `pipe` just returned.
        unsafe { libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC) };
        // Non-blocking, so a `read` after `poll` cannot wait past the deadline
        // if the data it saw is gone by then.
        // SAFETY: `fds[0]` is a descriptor `pipe` just returned.
        unsafe {
            let flags = libc::fcntl(fds[0], libc::F_GETFL);
            libc::fcntl(fds[0], libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        // The write end is CLOEXEC too, so other parent-side helpers (git,
        // curl, security) never hold it open. `seal_inherited_fds` clears the
        // flag in the session child alone, via the exemption below; without
        // it nothing in the session inherits the end and every session
        // reports settled.
        // SAFETY: `fds[1]` is a descriptor `pipe` just returned.
        unsafe { libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC) };
        SETTLE_PROBE_FD.store(fds[1], Ordering::Relaxed);
        Some(Self {
            read: fds[0],
            write: fds[1],
        })
    }

    /// Close cplt's own copy of the write end and wait for every inherited copy
    /// to close. `true` when the tree settled within [`SETTLE_TIMEOUT`].
    ///
    /// Consumes the probe: both descriptors are closed before returning.
    fn settled(self) -> bool {
        matches!(self.outcome(), Settle::Eof { .. })
    }

    /// [`Self::settled`], but keeping the reason. Production reads the bool;
    /// the reason exists so a failing test can say WHY the probe decided what
    /// it decided instead of leaving a bare `false` to be guessed at (#371).
    ///
    /// Consumes the probe: both descriptors are closed before returning.
    fn outcome(self) -> Settle {
        self.outcome_within(SETTLE_TIMEOUT)
    }

    /// [`Self::outcome`] with the grace period passed in, so a test that is not
    /// about the grace can give a loaded machine room (#528).
    fn outcome_within(self, grace: Duration) -> Settle {
        // Retract the exemption before the descriptor number is freed, so a
        // later spawn cannot un-seal whatever gets that number next.
        SETTLE_PROBE_FD.store(-1, Ordering::Relaxed);
        // Ours goes first — while cplt holds a write end, EOF can never fire.
        // SAFETY: `self.write` is owned by this probe and closed exactly once.
        unsafe { libc::close(self.write) };

        let deadline = Instant::now() + grace;
        let mut wrote = 0usize;
        let outcome = loop {
            // Checked on every pass, not only when `poll` times out: a
            // descendant that keeps the pipe readable would otherwise make
            // every `poll` return at once and hold the audit open forever.
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || wrote > SETTLE_MAX_BYTES {
                break Settle::TimedOut { wrote };
            }
            let mut pfd = libc::pollfd {
                fd: self.read,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid `pollfd`, matching count of 1.
            let ready =
                unsafe { libc::poll(&raw mut pfd, 1, remaining.as_millis() as libc::c_int) };
            if ready == 0 {
                // deadline hit with the descriptor still held
                break Settle::TimedOut { wrote };
            }
            if ready < 0 {
                let kind = std::io::Error::last_os_error().kind();
                if kind == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break Settle::Failed(kind);
            }
            // Readable or hung up. Only a zero-length read proves EOF: a hostile
            // descendant can WRITE to the descriptor it inherited, and taking
            // readability for EOF would hand it back the false clean.
            let mut buf = [0u8; 64];
            // SAFETY: `buf` is a valid writable buffer of `buf.len()` bytes.
            let n = unsafe { libc::read(self.read, buf.as_mut_ptr().cast(), buf.len()) };
            if n == 0 {
                // every copy of the write end is closed
                break Settle::Eof { wrote };
            }
            if n > 0 {
                wrote += n as usize;
            }
            if n < 0 {
                let kind = std::io::Error::last_os_error().kind();
                if !matches!(
                    kind,
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) {
                    break Settle::Failed(kind);
                }
            }
        };

        // SAFETY: `self.read` is owned by this probe and closed exactly once.
        unsafe { libc::close(self.read) };
        outcome
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuditMode {
    Disabled,
    ObserveOnly,
    Enabled,
}

impl AuditMode {
    pub fn for_run(audit_enabled: bool, observe_domains: bool) -> Self {
        if audit_enabled {
            Self::Enabled
        } else if observe_domains {
            Self::ObserveOnly
        } else {
            Self::Disabled
        }
    }

    /// Warning for a session whose descendants outlived the settle probe.
    /// Only `Enabled` audits file changes, so only it may say "NOT audited" (#538).
    fn unsettled_warning(self) -> Option<&'static str> {
        match self {
            Self::Disabled => None,
            Self::ObserveOnly => Some(
                "the session left processes running — network activity after the cutoff may be missing from the observed hosts and --observe-domains-out",
            ),
            Self::Enabled => Some(
                "the session left processes running — anything they change from here on is NOT audited; network activity after the cutoff is excluded",
            ),
        }
    }
}

/// Every `.git` entry nested below the project and repository roots, recorded
/// before the session and compared with what is there after it (#576).
///
/// # Why
///
/// A session can plant a repository anywhere below the project: a `.git`
/// pointer file (`gitdir: <dir it wrote>`), a `.git` symlink, or a gitdir
/// renamed into place, each with a config naming `core.fsmonitor` or
/// `core.hooksPath`. Git run in that directory later — by the user, or by a
/// git-aware shell prompt on `cd` — runs that program on the host. The profile
/// denies only paths spelled `<repo>/.git/<name>`, and on Linux bubblewrap only
/// protects repositories that existed at launch (#498), so this check is the
/// one layer that covers every platform. `sandbox.deny_nested_git` blocks the
/// `.git` plants on macOS; nothing can on Linux.
///
/// Two variants need no ordinary `.git`: a case variant (`.GIT`), which git
/// opens on a case-insensitive volume and the walk's lookup finds the same
/// way; and a git-directory layout written straight into a directory (`HEAD`
/// plus `objects/` and `refs/`, or plus a `commondir` naming where those
/// live), which git's discovery accepts. Both are reported; the layout cannot
/// be blocked by any profile rule. A symlink to a directory is tested the same
/// way, following the link, since git run in `<root>/tools -> /tmp/evil` obeys
/// `/tmp/evil`'s config.
///
/// Three more things are reported because a repository test at check time
/// cannot see through them: every new or re-aimed directory or dangling
/// symlink whose lookup passes outside every root at any hop (the repository
/// may be one level down, or armed later), every directory the walk was not
/// permitted to list or whose `stat` changed while unlistable, and a root that gained a `.git` or
/// layout it did not have at launch.
///
/// The scan runs after the settle probe. A descendant that detaches and
/// outlives it can still plant afterwards; the report says when the session
/// left processes running.
///
/// # What counts as changed
///
/// The directory's own symlink target, if it is one; the `.git` entry's kind
/// and, for a symlink its target and for a pointer file its contents; then, in
/// the gitdir it resolves to (and that gitdir's `commondir`, if any), `config`,
/// `config.worktree`, `commondir` and each hook's name, symlink target and
/// content. Ordinary work in a nested repository — commits, fetches, the
/// index — touches none of those. Not followed: `include.path` and
/// `includeIf` targets, and a `core.hooksPath` directory (SECURITY.md).
///
/// # Bounded, and says so
///
/// The walk is [`sandbox::repo_walk`], the one #498 uses, with no depth limit:
/// symlinks are tested but not descended into, and the directory budget
/// ([`sandbox::NESTED_SCAN_LIMIT`]) is the only bound. Hitting it is reported,
/// because an agent can create directories to push a plant past it. Build and
/// dependency trees (`node_modules`, `target`, …) are tested for a `.git` but
/// not descended into — the same trade the launch walk makes.
pub struct NestedGit {
    before: Scan,
    /// Canonical, so the paths a lookup passes through compare with them.
    roots: Vec<PathBuf>,
}

/// `stat` of a directory the walk could not list: inode, mtime, ctime.
type DirStat = Option<(u64, i64, i64, i64, i64)>;

/// One walk's worth of what [`NestedGit`] compares.
struct Scan {
    /// Repository directory -> fingerprint, and the git directories it
    /// resolves to (for saying when one is outside every root).
    repos: std::collections::BTreeMap<PathBuf, (u64, Vec<PathBuf>)>,
    /// Every symlink below the roots that leads to a directory or dangles ->
    /// its `read_link` target.
    links: std::collections::BTreeMap<PathBuf, PathBuf>,
    /// Directories the walk was not permitted to list -> their `stat`, so a
    /// change behind the `chmod` shows.
    unreadable: std::collections::BTreeMap<PathBuf, DirStat>,
    /// Directories whose listing failed for another reason.
    failed: Vec<PathBuf>,
    /// Roots that are a repository themselves. Only a new one is reported:
    /// the project's own `.git` is the profile's business, not this check's.
    root_repos: BTreeSet<PathBuf>,
    /// The walk stopped at its bound. Kept per walk, because only a bound hit
    /// at the end alone is the session's doing.
    capped: bool,
}

impl NestedGit {
    pub fn capture(roots: &[&Path]) -> Self {
        let roots: Vec<PathBuf> = roots
            .iter()
            .map(|r| std::fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf()))
            .collect();
        Self {
            before: Scan::of(&roots),
            roots,
        }
    }

    /// The first real path a lookup of `p` reaches that is outside every root
    /// and not an ancestor of one, if any. Every step counts, not just where
    /// the lookup ends: a link through `/tmp/l -> <project>/src`, or through
    /// `/tmp/stage/x/../..` back in, ends inside today, and what is under
    /// `/tmp` can be changed tomorrow from somewhere this sandbox never sees
    /// (#576 review). Ancestors are passed over, so `/Users/me/proj/src`
    /// spelled out in full is not "outside" on its way down.
    fn outside_roots(&self, p: &Path) -> Option<PathBuf> {
        lookup_hops(p).into_iter().find(|q| {
            !self
                .roots
                .iter()
                .any(|r| q.starts_with(r) || r.starts_with(q))
        })
    }

    /// New and changed repositories, one report line each.
    fn repo_lines(&self, after: &Scan) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        for root in after.root_repos.difference(&self.before.root_repos) {
            lines.push(format!("  new: {}", esc_path(root)));
        }
        for (dir, (fp, gitdirs)) in &after.repos {
            let what = match self.before.repos.get(dir) {
                None => "new",
                Some((old, _)) if old != fp => "changed",
                Some(_) => continue,
            };
            // N3: a `.git` directory that holds a `.git` is reported by the
            // planted entry, not by the gitdir it was planted in.
            let named = if dir
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case(".git"))
            {
                dir.join(".git")
            } else {
                dir.clone()
            };
            let outside = gitdirs
                .iter()
                .find(|g| self.outside_roots(g).is_some())
                // Shown where the lookup ends today; the test above is what
                // decides, over every step.
                .and_then(|g| lookup_hops(g).pop())
                .map(|q| {
                    format!(
                        " (its git directory is outside the project and every named repository: {})",
                        esc_path(&q)
                    )
                })
                .unwrap_or_default();
            lines.push(format!("  {what}: {}{outside}", esc_path(&named)));
        }
        lines
    }

    /// B1: new or re-aimed symlinks any of whose hops leave every root. They
    /// can be armed later, from outside this project's sandbox, so they are
    /// reported whatever is at the other end now.
    fn link_lines(&self, after: &Scan) -> Vec<String> {
        after
            .links
            .iter()
            .filter(|(link, target)| self.before.links.get(*link) != Some(*target))
            .filter(|(link, _)| self.outside_roots(link).is_some())
            .map(|(link, target)| format!("  {} -> {}", esc_path(link), esc_path(target)))
            .collect()
    }

    /// B2/R3: unreadable directories that are new, were readable at launch,
    /// or whose `stat` changed behind the `chmod` (errors); and those that
    /// are exactly as unreadable as at launch (a warning).
    fn unreadable_split<'a>(&self, after: &'a Scan) -> (Vec<&'a PathBuf>, Vec<&'a PathBuf>) {
        let (mut changed, mut same) = (Vec::new(), Vec::new());
        for (d, st) in &after.unreadable {
            if self.before.unreadable.get(d) == Some(st) {
                same.push(d);
            } else {
                changed.push(d);
            }
        }
        (changed, same)
    }

    /// `unsettled`: the session left processes running past the settle probe,
    /// so this scan is a snapshot they can still act after.
    pub fn report(&self, unsettled: bool) {
        let after = Scan::of(&self.roots);

        let lines = self.repo_lines(&after);
        if !lines.is_empty() {
            ui::error(
                "A git repository was created or changed below the project or a named \
                 repository during this \
                 session (a .git, or a bare-repository layout). Git run in these directories \
                 reads config the session wrote, and can run a program of its choosing \
                 outside the sandbox (core.fsmonitor, core.hooksPath). Do not run git there, \
                 or cd there with a git-aware shell prompt, until you have checked the .git \
                 and its config:",
            );
            for l in &lines {
                ui::error(l);
            }
        }

        let links = self.link_lines(&after);
        if !links.is_empty() {
            ui::error(
                "This session created or re-aimed symlinks that lead out of the project \
                 and every named repository. \
                 Git run through one obeys whatever repository is at the other end, now or \
                 later, and nothing here watches that end. Check them before running git \
                 below them:",
            );
            for l in &links {
                ui::error(l);
            }
        }

        // `chmod` hides a directory's contents from the walk.
        let (changed, same) = self.unreadable_split(&after);
        if !changed.is_empty() {
            ui::error(
                "The .git check was not permitted to list these directories, which were \
                 readable at launch, are new, or changed while unreadable, so nothing below \
                 them was checked. Do not run git below them until you have looked yourself:",
            );
            for d in &changed {
                ui::error(&format!("  {}", esc_path(d)));
            }
        }
        if !same.is_empty() {
            ui::warn(&format!(
                "The .git check could not list {} directories that were unreadable and \
                 unchanged since launch, so nothing below them was checked (first: {}).",
                same.len(),
                esc_path(same[0])
            ));
        }
        if !after.failed.is_empty() {
            ui::warn(&format!(
                "The .git check could not list {} directories, so nothing below them was \
                 checked (first: {}).",
                after.failed.len(),
                esc_path(&after.failed[0])
            ));
        }

        // The walk goes level by level in name order, so what a stop leaves
        // unchecked is everything deeper and every later name on its level.
        let limit = sandbox::NESTED_SCAN_LIMIT;
        if after.capped && !self.before.capped {
            // Under the bound at launch and over it now: the session made the
            // directories, which is exactly how a plant would be hidden.
            ui::error(&format!(
                "Stopped checking for new .git entries after {limit} directories. The \
                 project and named repositories had fewer at launch, so this session \
                 created enough directories \
                 to cut the check short. Directories it did not reach (anything deeper, \
                 and later names at the level where it stopped) were not checked. Do not \
                 run git in the project or a named repository until you have looked for \
                 new .git entries and \
                 bare repositories yourself."
            ));
        } else if after.capped || self.before.capped {
            ui::warn(&format!(
                "Stopped checking for new .git entries below the project and named \
                 repositories after {limit} directories, so directories the check did not \
                 reach (anything deeper, and later names \
                 at the level where it stopped) were not looked at."
            ));
        }
        if unsettled {
            ui::warn(
                "The session left processes running, so a git repository they create \
                 below the project or a named repository after this check is not \
                 reported.",
            );
        }
    }
}

/// OpenCode's snapshot git directories, `<data>/opencode/snapshot/<id>` (v1)
/// and `<data>/opencode/snapshot/<id>/<hash>` (v2), checked before and after
/// an OpenCode session.
///
/// # Why
///
/// They sit in OpenCode's data dir, which the sandbox grants writable, and
/// outside every root [`NestedGit`] walks. OpenCode runs git in them on its
/// next run, and when that run is outside cplt, a hook or a config key naming
/// a program runs that program on the host. OpenCode writes the config once
/// when it creates a store and never writes a hook.
///
/// # What is done
///
/// Both levels are always scanned with `lstat`. A store with a hook that is
/// neither a `.sample` nor a copy from the user's git template, a
/// program-running config key (as git itself parses the file), a
/// `commondir`, or a config that is not a plain file is moved aside with
/// [`quarantine_store`]; so is a symlink or a non-directory where a store
/// would be. At capture this covers what an earlier, unchecked session left;
/// after the session it covers anything new or changed. A store that
/// disappeared during the session is reported.
///
/// Read with [`crate::untrusted`]: a symlinked or non-regular config is
/// reported, not followed.
///
/// # Fast on a warm launch
///
/// A store is compared by `lstat` of its files, not their content, and git
/// parses a config only when its `lstat` (device, inode, size, mtime, ctime)
/// is not in the clean-verdict cache in cplt's state dir, which the sandbox
/// denies. Only clean verdicts are cached, and only for a file last changed
/// more than [`SETTLED_SECS`] ago: two changes within one tick of the file
/// system's clock leave the same ctime. The template dirs are looked up at
/// most once, and only when a store has a hook that is not a `.sample`.
pub struct SnapshotStores {
    root: PathBuf,
    /// The user's git template dirs: `git init` copies their hooks into every
    /// new store, so a hook identical to one of them is not a plant.
    templates: std::cell::OnceCell<Vec<PathBuf>>,
    before: std::collections::BTreeMap<PathBuf, String>,
    cache_file: Option<PathBuf>,
    /// Config path -> `lstat` key, for configs git found clean.
    cache: std::cell::RefCell<std::collections::HashMap<PathBuf, String>>,
    /// The clean verdicts the latest scan confirmed: what gets saved.
    seen: std::cell::RefCell<std::collections::HashMap<PathBuf, String>>,
    /// What the cache file holds now, so an unchanged cache is not rewritten.
    loaded: std::cell::RefCell<std::collections::HashMap<PathBuf, String>>,
    /// The time in Unix seconds; tests move it instead of sleeping.
    now: fn() -> i64,
}

/// How long a file must be unchanged before its `lstat` identifies its
/// content, as git treats recently changed index entries. Covers file systems
/// that store times in steps of up to two seconds.
const SETTLED_SECS: i64 = 2;

/// False also for a ctime in the future: the clock was set back.
fn settled(now: i64, ctime: i64) -> bool {
    now.saturating_sub(ctime) > SETTLED_SECS
}

/// 0 on a clock before 1970, so nothing counts as settled.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// First line of the clean-verdict cache. Bump the number whenever
/// `risky_config_keys`, the hook checks or [`SETTLED_SECS`] change what may be
/// cached as clean.
const CLEAN_CACHE_HEADER: &str = "cplt-clean-cache 3\n";

/// One entry below the snapshot root: a store, or something where a store
/// would be.
struct StoreEntry {
    path: PathBuf,
    state: String,
    findings: Vec<String>,
}

impl SnapshotStores {
    /// `cache_file`: where clean verdicts are kept between launches.
    pub fn capture(root: PathBuf, cache_file: PathBuf) -> Self {
        Self::capture_with(root, None, Some(cache_file), unix_now)
    }

    fn capture_with(
        root: PathBuf,
        templates: Option<Vec<PathBuf>>,
        cache_file: Option<PathBuf>,
        now: fn() -> i64,
    ) -> Self {
        // Missing or unreadable: everything is parsed again. A line that does
        // not parse is just not a cache hit.
        // A cache from another classifier policy (or from before the header)
        // is dropped whole: its clean verdicts used older rules.
        let cache: std::collections::HashMap<PathBuf, String> = cache_file
            .as_deref()
            .and_then(|f| std::fs::read_to_string(f).ok())
            .and_then(|b| Some(b.strip_prefix(CLEAN_CACHE_HEADER)?.to_string()))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                let (k, p) = l.split_once('\t')?;
                Some((PathBuf::from(p), k.to_string()))
            })
            .collect();
        let mut s = Self {
            root,
            templates: templates.map(std::cell::OnceCell::from).unwrap_or_default(),
            before: std::collections::BTreeMap::new(),
            cache_file,
            loaded: std::cell::RefCell::new(cache.clone()),
            cache: std::cell::RefCell::new(cache),
            seen: std::cell::RefCell::default(),
            now,
        };
        // Left by a session that was killed before its check, or from before
        // this check existed: moved aside before the agent starts.
        let (flagged, clean): (Vec<_>, Vec<_>) =
            s.scan().into_iter().partition(|e| !e.findings.is_empty());
        let moved = s.quarantine(flagged);
        print_quarantined(
            &moved,
            "An OpenCode snapshot store already held a git hook, a config key that \
             runs a program, or a link before this session started.",
        );
        // What was moved is gone; the rest is the baseline, without a second
        // walk.
        s.before = clean.into_iter().map(|e| (e.path, e.state)).collect();
        s.save_cache();
        s
    }

    /// Replace the cache with what the latest scan found clean, atomically.
    fn save_cache(&self) {
        let Some(file) = &self.cache_file else { return };
        if *self.seen.borrow() == *self.loaded.borrow() {
            return;
        }
        let mut body = String::from(CLEAN_CACHE_HEADER);
        for (p, k) in self.seen.borrow().iter() {
            // A name with a tab or newline is just never cached.
            if let Some(p) = p.to_str().filter(|p| !p.contains(['\t', '\n'])) {
                body += &[k.as_str(), "\t", p, "\n"].concat();
            }
        }
        let tmp = file.with_extension(format!("tmp-{}", std::process::id()));
        let ok = file
            .parent()
            .is_some_and(|d| std::fs::create_dir_all(d).is_ok())
            && std::fs::write(&tmp, body).is_ok()
            && std::fs::rename(&tmp, file).is_ok();
        if ok {
            self.loaded.replace(self.seen.borrow().clone());
        }
        if !ok {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    /// Every store, and every symlink where a store would be. Both levels,
    /// always: a `HEAD` planted in `<id>` must not hide `<id>/<hash>`. Plain
    /// files (`.DS_Store`) are ignored: OpenCode opens `<id>/<hash>/HEAD`,
    /// which no file at either level can stand in for.
    fn scan(&self) -> Vec<StoreEntry> {
        self.seen.borrow_mut().clear();
        let link = |path: PathBuf| StoreEntry {
            path,
            state: "link".into(),
            findings: vec!["a symlink".into()],
        };
        let mut out = Vec::new();
        let unlistable = |path: &Path, e: io::Error| StoreEntry {
            path: path.to_path_buf(),
            state: "unlistable".into(),
            findings: vec![format!("could not be listed ({e})")],
        };
        let top = match lstat_entries(&self.root) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return vec![unlistable(&self.root, e)],
        };
        for (d1, t1) in top {
            if t1.is_symlink() {
                out.push(link(d1));
                continue;
            }
            if !t1.is_dir() {
                continue;
            }
            if is_store(&d1) {
                out.push(self.store_entry(d1.clone()));
            }
            let level2 = match lstat_entries(&d1) {
                Ok(v) => v,
                Err(e) => {
                    out.push(unlistable(&d1, e));
                    continue;
                }
            };
            for (d2, t2) in level2 {
                if t2.is_symlink() {
                    out.push(link(d2));
                } else if t2.is_dir() && is_store(&d2) {
                    out.push(self.store_entry(d2));
                }
            }
        }
        out
    }

    /// New or changed entries with findings, and stores gone since capture.
    fn flagged(&self) -> (Vec<StoreEntry>, Vec<PathBuf>) {
        let now = self.scan();
        let gone = self
            .before
            .keys()
            .filter(|p| !now.iter().any(|e| &e.path == *p))
            // OpenCode builds a store as `<hash>.init-*` and renames it.
            .filter(|p| !p.to_string_lossy().contains(".init-"))
            .cloned()
            .collect();
        let flagged = now
            .into_iter()
            .filter(|e| !e.findings.is_empty() && self.before.get(&e.path) != Some(&e.state))
            .collect();
        (flagged, gone)
    }

    /// Move each entry aside, so the next OpenCode run, in or out of cplt,
    /// creates a clean store instead of running git in it. OpenCode opens a
    /// store by its exact name (`<id>` or `<id>/<hash>`) and never lists the
    /// directory, so it does not pick up the quarantined name.
    fn quarantine(&self, entries: Vec<StoreEntry>) -> Vec<(StoreEntry, io::Result<PathBuf>)> {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        entries
            .into_iter()
            .map(|e| {
                let moved = quarantine_store(&self.root, &e.path, ts);
                (e, moved)
            })
            .collect()
    }

    /// `unsettled`: a settle probe ran and saw session processes still alive.
    /// Without a probe (`--quiet`, `--no-audit`) nothing is known, so no warning.
    pub fn report(&self, unsettled: bool) {
        let (flagged, gone) = self.flagged();
        self.save_cache();
        print_quarantined(
            &self.quarantine(flagged),
            "An OpenCode snapshot store was created or changed during this session and \
             holds a git hook, a config key that runs a program, or a link. OpenCode \
             runs git in these stores, and outside cplt that program would run on the \
             host.",
        );
        if !gone.is_empty() {
            ui::error(
                "These OpenCode snapshot stores were moved or removed during this session. \
                 If one comes back, check it before running OpenCode outside cplt:",
            );
            for p in &gone {
                ui::error(&format!("  {}", esc_path(p)));
            }
        }
        if unsettled {
            ui::warn(
                "The session left processes running, so an OpenCode snapshot store they \
                 change after this check is not reported.",
            );
        }
    }

    fn store_entry(&self, path: PathBuf) -> StoreEntry {
        let (state, findings) = self.store_state(&path);
        StoreEntry {
            path,
            state,
            findings,
        }
    }

    /// A store's config files and hooks, as one comparable string, and what
    /// in them could run a program.
    fn store_state(&self, store: &Path) -> (String, Vec<String>) {
        use std::os::unix::fs::MetadataExt;
        let mut state = String::new();
        let mut findings = Vec::new();
        // Read before any `lstat`: a change after that is newer than `now`.
        let now = (self.now)();
        let settled = |m: &std::fs::Metadata| settled(now, m.ctime());
        for name in [
            "config",
            "opencode.gitconfig",
            "config.worktree",
            "commondir",
        ] {
            let path = store.join(name);
            let stat_key = |m: &std::fs::Metadata| {
                format!(
                    "{} {} {} {}.{} {}.{}",
                    m.dev(),
                    m.ino(),
                    m.size(),
                    m.mtime(),
                    m.mtime_nsec(),
                    m.ctime(),
                    m.ctime_nsec()
                )
            };
            let meta = match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Ok(m) if m.is_file() => m,
                _ => {
                    findings.push(format!("{name}: not a plain readable file"));
                    state += &[name, "\0?\0"].concat();
                    continue;
                }
            };
            let lkey = stat_key(&meta);
            state += &[name, "\0", &lkey, "\0"].concat();
            if !settled(&meta) {
                // Its `lstat` proves nothing yet: never equal to a later scan.
                state += &[format!("{:?}", Instant::now()).as_str(), "\0"].concat();
            }
            if name == "commondir" {
                findings.push("commondir".to_string());
                continue;
            }
            // A hit names an inode whose content was parsed clean before.
            if settled(&meta) && self.cache.borrow().get(&path) == Some(&lkey) {
                self.seen.borrow_mut().insert(path, lkey);
                continue;
            }
            // A miss is parsed, and its verdict keyed, from one descriptor:
            // the path, looked up twice, could be swapped in between and a
            // hostile config cached as clean.
            let mut text = String::new();
            let parsed = crate::untrusted::open_untrusted(&path)
                .ok()
                .flatten()
                .and_then(|f| {
                    let m = f.metadata().ok()?;
                    // Larger: never parsed in part, so never cached clean.
                    if m.len() > 1 << 20 {
                        return None;
                    }
                    f.take(1 << 20).read_to_string(&mut text).ok()?;
                    Some(m)
                });
            let keys = parsed.as_ref().and_then(|_| risky_config_keys(&text));
            match keys {
                Some(keys) if keys.is_empty() => {
                    if let Some(m) = parsed.filter(settled) {
                        let key = stat_key(&m);
                        self.cache.borrow_mut().insert(path.clone(), key.clone());
                        self.seen.borrow_mut().insert(path, key);
                    }
                }
                Some(keys) => findings.extend(keys.into_iter().map(|k| format!("{name}: {k}"))),
                None => findings.push(format!("{name}: git could not read it")),
            }
        }
        let hooks = store.join("hooks");
        if std::fs::symlink_metadata(&hooks).is_ok_and(|m| !m.is_dir()) {
            findings.push("hooks: not a directory".to_string());
        }
        let mut names: Vec<std::ffi::OsString> = Vec::new();
        match std::fs::read_dir(&hooks).and_then(|rd| {
            rd.map(|e| e.map(|e| e.file_name()))
                .collect::<io::Result<Vec<_>>>()
        }) {
            Ok(v) => names = v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                findings.push(format!("hooks: could not be listed ({e})"));
                state += "hooks\0?\0";
            }
        }
        names.sort();
        for n in &names {
            let shown = n.to_string_lossy();
            state += &["hook\0", &shown, "\0"].concat();
            // Git runs a hook by its exact name; the `.sample`s never run.
            if shown.ends_with(".sample") {
                continue;
            }
            // Type, mode and link target, none followed, and bounded content
            // below: a hook rewritten, re-aimed or made executable under the
            // same name is a change.
            let path = hooks.join(n);
            let meta = std::fs::symlink_metadata(&path).ok().map(|m| {
                use std::os::unix::fs::MetadataExt;
                (m.mode(), m.size(), m.ino(), m.ctime(), m.ctime_nsec())
            });
            state += &[
                format!("{meta:?}{:?}", std::fs::read_link(&path).ok()).as_str(),
                "\0",
            ]
            .concat();
            // A byte-identical copy of a template hook is what `git init`
            // put there, with the same exec bit (git skips a non-executable
            // hook, so `chmod +x` alone arms one).
            let body = read_bytes_untrusted(&path);
            let exec = |m: (u32, u64, u64, i64, i64)| m.0 & 0o111 != 0;
            let from_template = body.as_ref().is_some_and(|b| {
                self.templates.get_or_init(template_dirs).iter().any(|t| {
                    let tp = t.join("hooks").join(n);
                    std::fs::read(&tp).is_ok_and(|tb| &tb == b)
                        && std::fs::metadata(&tp).ok().map(|m| {
                            use std::os::unix::fs::PermissionsExt;
                            m.permissions().mode() & 0o111 != 0
                        }) == meta.map(exec)
                })
            });
            if !from_template {
                findings.push(format!("hook {shown}"));
            }
            state += &[format!("{body:?}").as_str(), "\0"].concat();
        }
        (state, findings)
    }
}

fn print_quarantined(results: &[(StoreEntry, io::Result<PathBuf>)], headline: &str) {
    if results.is_empty() {
        return;
    }
    ui::error(headline);
    for (e, moved) in results {
        let found = escape_path(&e.findings.join(", "));
        match moved {
            Ok(to) => ui::error(&format!(
                "  {}: {found} (moved to {}; OpenCode creates a clean store on its next \
                 run, and only that project's undo history is lost)",
                esc_path(&e.path),
                esc_path(to)
            )),
            Err(err) => ui::error(&format!(
                "  {}: {found} (could not move it aside: {err}. Do not run OpenCode \
                 outside cplt until you have deleted it; OpenCode recreates it)",
                esc_path(&e.path)
            )),
        }
    }
}

/// `dir`'s entries with their own type (`lstat`, links not followed), sorted.
/// Quarantined names are skipped: OpenCode never opens them.
/// A listing error is an error, never an empty directory: git can still open
/// a known name inside a directory it cannot list.
fn lstat_entries(dir: &Path) -> io::Result<Vec<(PathBuf, std::fs::FileType)>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        if !e
            .file_name()
            .to_string_lossy()
            .contains(".cplt-quarantine-")
        {
            v.push((e.path(), e.file_type()?));
        }
    }
    v.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(v)
}

fn is_store(d: &Path) -> bool {
    std::fs::symlink_metadata(d.join("HEAD")).is_ok()
}

/// The user's git template dirs, where `git init` takes a new store's hooks
/// from: `GIT_TEMPLATE_DIR`, `init.templateDir` and git's built-in default.
/// Only read: `git config --get` and `git --exec-path` run no hooks.
#[allow(clippy::disallowed_methods)] // a resolved `trusted_git()` path, not a bare name
fn template_dirs() -> Vec<PathBuf> {
    let Some(git) = crate::git::trusted_git() else {
        return Vec::new();
    };
    let ask = |args: &[&str]| -> Option<PathBuf> {
        let mut cmd = Command::new(git);
        crate::clean_env::helper_env(&mut cmd);
        cmd.args(args).current_dir("/");
        let out = crate::git::output_bounded(cmd, GIT_TIMEOUT).ok()?;
        let s = String::from_utf8(out.stdout).ok()?;
        let s = s.trim();
        (out.status.success() && !s.is_empty()).then(|| PathBuf::from(s))
    };
    let mut dirs: Vec<PathBuf> = std::env::var_os("GIT_TEMPLATE_DIR")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    dirs.extend(ask(&["config", "--get", "--path", "init.templateDir"]));
    // `<prefix>/libexec/git-core` -> `<prefix>/share/git-core/templates`.
    dirs.extend(
        ask(&["--exec-path"])
            .and_then(|p| Some(p.parent()?.parent()?.join("share/git-core/templates"))),
    );
    dirs
}

/// A file's bytes, up to 1 MiB, without following a link at the last step.
fn read_bytes_untrusted(path: &Path) -> Option<Vec<u8>> {
    let f = crate::untrusted::open_untrusted(path).ok()??;
    let mut buf = Vec::new();
    f.take(1 << 20).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Config keys that make git run a program or read config from elsewhere,
/// from git's own parse of `text` (no includes, no other config, no hooks).
/// `None` when git cannot be run or cannot parse it.
#[allow(clippy::disallowed_methods)] // a resolved `trusted_git()` path, not a bare name
fn risky_config_keys(text: &str) -> Option<Vec<String>> {
    let mut child = Command::new(crate::git::trusted_git()?)
        .args(["config", "--file", "-", "--no-includes", "--list", "-z"])
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let input = text.to_owned();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let status = wait_timeout(&mut child, GIT_TIMEOUT);
    let _ = writer.join();
    let out = reader.join().ok()?;
    if !status?.success() {
        return None;
    }
    let mut found = Vec::new();
    for entry in out.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        let entry = String::from_utf8_lossy(entry);
        let (key, value) = entry.split_once('\n').unwrap_or((&entry, ""));
        let last = key.rsplit('.').next().unwrap_or(key);
        let risky = match last {
            "fsmonitor" => !matches!(value, "false" | "no" | "off" | "0"),
            // OpenCode's own include of its settings file, exactly.
            "path" if key == "include.path" => value != "opencode.gitconfig",
            // The program a browser, man viewer or diff/merge tool runs.
            // Other `*.path` keys fall through to the general rules.
            "path"
                if ["browser.", "man.", "difftool.", "mergetool."]
                    .iter()
                    .any(|p| key.starts_with(p)) =>
            {
                true
            }
            // protocol.allow / protocol.<name>.allow can enable ext::.
            "allow" if key.starts_with("protocol.") => value != "never",
            // A shell alias runs on `git <alias>`.
            _ if key.starts_with("alias.") => value.trim_start().starts_with('!'),
            _ => {
                key.starts_with("includeif.")
                    || key.starts_with("pager.")
                    || last.ends_with("command")
                    // uploadpack.packObjectsHook, core.hooksPath and kin.
                    || last.ends_with("hook")
                    || last.ends_with("hooks")
                    || last.ends_with("hookspath")
                    || [
                        // gpg.program, gpg.<format>.program
                        "program",
                        // merge.<driver>.driver
                        "driver",
                        // mergetool/difftool/man.<tool>.cmd
                        "cmd",
                        // remote.<name>.uploadpack, .receivepack
                        "uploadpack",
                        "receivepack",
                        // sendemail.smtpServer may name a program
                        "smtpserver",
                        // interactive.diffFilter runs a program
                        "difffilter",
                        // init.templateDir copies hooks into new repos
                        "templatedir",
                        "pager",
                        "editor",
                        "askpass",
                        "textconv",
                        "external",
                        "helper",
                        "gitproxy",
                        "clean",
                        "smudge",
                        "process",
                    ]
                    .contains(&last)
            }
        };
        if risky {
            found.push(key.to_string());
        }
    }
    Some(found)
}

/// Rename `store` to `<store>.cplt-quarantine-<ts>` in its own parent,
/// resolving every step from `root` with `O_NOFOLLOW`: the snapshot tree is
/// agent-writable, so a component swapped for a symlink since the scan must
/// not move something elsewhere. `renameat` does not follow the last name.
fn quarantine_store(root: &Path, store: &Path, ts: u64) -> io::Result<PathBuf> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    let open_dir = |at: libc::c_int, name: &CString| -> io::Result<OwnedFd> {
        // SAFETY: a valid C string and dir fd; the result is checked.
        let fd = unsafe {
            libc::openat(
                at,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and is owned here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let cstr = |b: &[u8]| CString::new(b).map_err(|_| invalid());
    let rel = store.strip_prefix(root).map_err(|_| invalid())?;
    let mut parts: Vec<&std::ffi::OsStr> = rel.iter().collect();
    let name = parts.pop().ok_or_else(invalid)?;
    let mut dir = open_dir(libc::AT_FDCWD, &cstr(root.as_os_str().as_bytes())?)?;
    for p in parts {
        dir = open_dir(dir.as_raw_fd(), &cstr(p.as_bytes())?)?;
    }
    let mut new_name = name.to_os_string();
    new_name.push(format!(".cplt-quarantine-{ts}"));
    let (from, to) = (cstr(name.as_bytes())?, cstr(new_name.as_bytes())?);
    // SAFETY: valid C strings and an open dir fd; the result is checked.
    let rc =
        unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(store.with_file_name(new_name))
}

/// Agent-chosen names: escaped like every other audit path.
fn esc_path(p: &Path) -> String {
    escape_path(&p.to_string_lossy())
}

impl Scan {
    fn of(roots: &[PathBuf]) -> Self {
        use std::os::unix::fs::MetadataExt;
        let roots: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
        let mut x = sandbox::WalkExtras::default();
        let (repos, capped) = sandbox::repo_walk(
            &roots,
            usize::MAX,
            sandbox::has_dot_git_or_is_bare,
            Some(&mut x),
        );
        Self {
            repos: repos
                .into_iter()
                .map(|dir| {
                    let fp = git_fingerprint(&dir);
                    (dir, fp)
                })
                .collect(),
            links: x
                .links
                .into_iter()
                .filter_map(|l| Some((std::fs::read_link(&l).ok()?, l)))
                .map(|(t, l)| (l, t))
                .collect(),
            unreadable: x
                .unreadable
                .into_iter()
                .map(|d| {
                    let st = std::fs::symlink_metadata(&d).ok().map(|m| {
                        (
                            m.ino(),
                            m.mtime(),
                            m.mtime_nsec(),
                            m.ctime(),
                            m.ctime_nsec(),
                        )
                    });
                    (d, st)
                })
                .collect(),
            failed: x.failed,
            root_repos: roots
                .iter()
                .filter(|r| sandbox::has_dot_git_or_is_bare(r))
                .map(|r| r.to_path_buf())
                .collect(),
            capped,
        }
    }
}

/// Every real path a lookup of `p` reaches, one component at a time: after
/// each name, each `..` and each symlink hop, what has actually been resolved
/// so far. One `read_link` per component, and `..` steps up from that
/// resolved path, as the kernel does.
///
/// Name-normalising a link target is not enough: in
/// `/tmp/stage/x/../../../<project>/src` the kernel's `..` depends on what
/// `x` is when git runs, and `/tmp/stage` can be changed from anywhere. So
/// every step is returned, and the caller asks whether any lies outside the
/// roots (#576 review). Stops following links after the kernel's limit.
fn lookup_hops(p: &Path) -> Vec<PathBuf> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::path::Component;
    let owned = |c: Component| c.as_os_str().to_owned();
    let mut todo: VecDeque<OsString> = p.components().map(owned).collect();
    let mut cur = PathBuf::new();
    let mut steps = Vec::new();
    let mut left = crate::config::MAXSYMLINKS;
    while let Some(c) = todo.pop_front() {
        match Path::new(&c).components().next() {
            Some(Component::RootDir) => cur = PathBuf::from("/"),
            Some(Component::ParentDir) => {
                cur.pop();
            }
            Some(Component::Normal(name)) => {
                let next = cur.join(name);
                match std::fs::read_link(&next) {
                    Ok(target) if left > 0 => {
                        left -= 1;
                        for c in target.components().rev() {
                            todo.push_front(owned(c));
                        }
                        // The link itself is a step: one sitting beside a
                        // root (in an ancestor) can be re-aimed from outside
                        // (#576 review, L5). `cur` stays the link's parent:
                        // the target resolves from there, step by step.
                        steps.push(next);
                        continue;
                    }
                    _ => cur = next,
                }
            }
            _ => continue,
        }
        steps.push(cur.clone());
    }
    steps
}

/// A hash of everything about a `.git` entry that decides what git run there
/// would execute, and the git directories it reads. See [`NestedGit`].
fn git_fingerprint(dir: &Path) -> (u64, Vec<PathBuf>) {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    // `dir` itself may be a symlink to a repository elsewhere (#576 review).
    std::fs::read_link(dir).ok().hash(&mut h);
    let dotgit = &dir.join(".git");
    let gitdir = match std::fs::symlink_metadata(dotgit) {
        Ok(m) if m.file_type().is_symlink() => {
            ("symlink", std::fs::read_link(dotgit).ok()).hash(&mut h);
            dotgit.clone()
        }
        Ok(m) if m.is_file() => {
            let body = read_small(dotgit);
            ("file", &body).hash(&mut h);
            body.as_ref()
                .and_then(|(_, b, _)| {
                    let s = String::from_utf8_lossy(b);
                    let t = s.trim().strip_prefix("gitdir:")?.trim().to_string();
                    Some(dotgit.parent()?.join(t))
                })
                .unwrap_or_else(|| dotgit.clone())
        }
        Ok(_) => {
            "dir".hash(&mut h);
            dotgit.clone()
        }
        // No `.git`: the walk found a bare-repository layout, and the
        // directory itself is the gitdir.
        Err(_) => {
            "bare".hash(&mut h);
            dir.to_path_buf()
        }
    };
    hash_gitdir(&gitdir, &mut h);
    let mut gitdirs = vec![gitdir.clone()];
    // `commondir` makes git read a second gitdir's config and hooks.
    if let Some((_, c, _)) = read_small(&gitdir.join("commondir")) {
        let common = gitdir.join(String::from_utf8_lossy(&c).trim());
        hash_gitdir(&common, &mut h);
        gitdirs.push(common);
    }
    (h.finish(), gitdirs)
}

fn hash_gitdir(gitdir: &Path, h: &mut impl std::hash::Hasher) {
    use std::hash::Hash;
    for name in ["config", "config.worktree", "commondir"] {
        read_small(&gitdir.join(name)).hash(h);
    }
    // Content, not length and mtime: a same-length overwrite followed by
    // `touch -r` keeps both (#576 review). A symlinked hook is read through the
    // link, and its target recorded too.
    // An unlistable `hooks` (`chmod 311`) still lets git exec a hook by
    // name, so the failure itself is part of the hash (#576 review, R6).
    // And its `stat`: a `hooks` that was already unlistable at launch still
    // shows a hook added, removed or replaced through its mtime and ctime.
    let listing = std::fs::read_dir(gitdir.join("hooks"));
    listing.as_ref().err().map(std::io::Error::kind).hash(h);
    std::fs::metadata(gitdir.join("hooks"))
        .ok()
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            (
                m.ino(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            )
        })
        .hash(h);
    let mut hooks: Vec<_> = listing
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| {
            let p = e.path();
            (e.file_name(), std::fs::read_link(&p).ok(), read_small(&p))
        })
        .collect();
    hooks.sort();
    hooks.hash(h);
}

/// `read_small`'s result: length, first MiB, and (inode, ctime) past it.
type Small = (u64, Vec<u8>, Option<(u64, i64, i64)>);

/// A regular file's length and its first MiB, or `None`. Symlinks followed.
///
/// For a longer file, also its inode and ctime: a same-length rewrite past
/// the first MiB leaves the bytes read unchanged, but not the ctime, which
/// `touch` cannot set back.
///
/// Opened non-blocking and checked after opening: the session chose these
/// paths, and a FIFO named `config` would otherwise hang the parent at the
/// end of every session.
fn read_small(path: &Path) -> Option<Small> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    const LIMIT: u64 = 1 << 20;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.take(LIMIT).read_to_end(&mut buf).ok()?;
    let past_limit = (meta.len() > LIMIT).then(|| (meta.ino(), meta.ctime(), meta.ctime_nsec()));
    Some((meta.len(), buf, past_limit))
}

/// Wrap a sandboxed exec with the audit lifecycle: capture the baseline just
/// before the closure runs the agent, then generate and print the report after
/// it exits. Both `main.rs` exec sites call this so the wiring cannot diverge.
///
/// `allow_write` is the resolved set of writable grants; any of them outside
/// `project_dir` is named after the report so the session is never presented as
/// clean on the strength of a measurement that never looked there (#214).
///
/// The returned `bool` is whether the session's process tree settled; it is
/// `false` when no probe was armed (audit and observe both off).
///
/// Observe-only runs retain descendant settling without printing the audit.
/// Disabled runs still perform ordinary proxy cleanup through the callback.
#[allow(clippy::too_many_arguments)]
pub fn run<F: FnOnce() -> u8, C: FnOnce() -> Option<proxy::ProxySnapshot>>(
    project_dir: &Path,
    allow_write: &[PathBuf],
    state: &[PathBuf],
    named_roots: &[PathBuf],
    mode: AuditMode,
    routing: &str,
    exec: F,
    finalize: C,
) -> (u8, Option<proxy::ProxySnapshot>, bool) {
    let baseline = (mode == AuditMode::Enabled).then(|| Baseline::capture(project_dir));
    let named: Vec<(PathBuf, Baseline)> = if mode == AuditMode::Enabled {
        named_roots
            .iter()
            .map(|dir| (dir.clone(), Baseline::capture(dir)))
            .collect()
    } else {
        Vec::new()
    };
    // Independent of `mode`: this is a security check, not part of the
    // change report `--no-audit` turns off (#576).
    let git_roots: Vec<&Path> = std::iter::once(project_dir)
        .chain(named_roots.iter().map(PathBuf::as_path))
        .collect();
    let nested_git = NestedGit::capture(&git_roots);
    // Armed AFTER the baseline, so only the session's own processes inherit the
    // write end. Baseline git children are already reaped.
    let probe = if mode == AuditMode::Disabled {
        None
    } else {
        SettleProbe::arm()
    };
    let exit_code = exec();
    // `exec` returns when the direct child is reaped. The sample must wait for
    // the existing descendant probe before freezing the proxy snapshot.
    // The `.git` scan below runs after this wait, so it sees what the tree did
    // before settling. Without a probe (audit and observe both off) nothing
    // is known either way, and the window is documented instead (#576).
    let probed = probe.is_some();
    let settled = probe.is_some_and(SettleProbe::settled);
    // Preserve the existing project-audit timing boundary. Proxy drain time is
    // reported by the network window and does not extend session duration.
    let project_audit_finished_at = Instant::now();
    let snapshot = finalize();

    if let Some(baseline) = baseline {
        let mut report = baseline.finish_at(exit_code, settled, project_audit_finished_at);
        report.drop_named_roots(project_dir, named_roots);
        let unaudited = unaudited_roots(project_dir, allow_write, state);
        let folded = report.print(unaudited.len());
        for (dir, baseline) in named {
            baseline
                .finish_at(exit_code, settled, project_audit_finished_at)
                .print_named(&dir);
        }
        let mut stderr = io::stderr().lock();
        if ui::verbose() || !write_network_brief(&mut stderr, snapshot.as_ref()).unwrap_or(false) {
            let _ = write_network_report(&mut stderr, snapshot.as_ref(), routing);
        }
        if !folded && let Some(line) = unaudited_warning(project_dir, &unaudited) {
            ui::warn(&line);
        }
        if ui::verbose() {
            for p in state {
                ui::info(&format!(
                    "Tool state (writable, not audited): {}",
                    escape_path(&p.display().to_string())
                ));
            }
        }
    }
    if let Some(line) = mode.unsettled_warning().filter(|_| !settled) {
        ui::warn(line);
    }
    nested_git.report(probed && !settled);
    (exit_code, snapshot, settled)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test code: no unsandboxed parent to protect (#239)
mod tests {
    #[test]
    fn template_probe_gets_only_the_helper_env() {
        let before = crate::clean_env::helper_env_calls();
        let _ = template_dirs();
        if crate::git::trusted_git().is_some() {
            assert!(crate::clean_env::helper_env_calls() > before);
        }
    }

    use super::*;
    use std::process::Command;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn unsettled_warning_enabled_says_not_audited() {
        let line = AuditMode::Enabled.unsettled_warning().unwrap();
        assert!(line.contains("NOT audited"), "{line}");
    }

    #[test]
    fn unsettled_warning_observe_only_names_observed_hosts() {
        let line = AuditMode::ObserveOnly.unsettled_warning().unwrap();
        assert!(!line.contains("NOT audited"), "{line}");
        assert!(line.contains("observed hosts"), "{line}");
        assert!(line.contains("--observe-domains-out"), "{line}");
        assert_eq!(AuditMode::Disabled.unsettled_warning(), None);
    }

    /// The forgery from GHSA-c47q-c3c8-7wrf, at byte level.
    ///
    /// git's `-z` output hands the path over verbatim, and the report is
    /// printed with bare `eprintln!`. A file NAMED with CR + erase-line +
    /// cursor-up + erase-line rewrote the "Project changes: 1 file" line above
    /// it with text of the session's choosing, so a session that wrote a file
    /// reported itself clean. Every control byte a terminal acts on must be
    /// gone from the parsed path: ESC, CSI, OSC, BEL, CR, LF, and the C1
    /// controls, which are two innocuous-looking UTF-8 bytes rather than one.
    #[test]
    fn parse_numstat_escapes_every_terminal_control_byte() {
        // CR, CSI erase-line, CSI cursor-up, OSC title change + BEL, raw C1
        // CSI (U+009B), and a newline that would forge a whole extra line.
        let hostile = "\r\u{1b}[2K\u{1b}[1A\u{1b}]0;pwned\u{7}\u{9b}2K\nfaked.txt";
        let rows = parse_numstat(&format!("1\t0\t{hostile}\0"));
        assert_eq!(rows.len(), 1, "one record: {rows:?}");
        let path = &rows[0].path;

        assert!(
            path.bytes().all(|b| (0x20..0x7f).contains(&b) || b >= 0x80),
            "a C0 control or DEL reached the report path: {path:?}"
        );
        assert!(
            !path.chars().any(char::is_control),
            "a control character reached the report path: {path:?}"
        );
        // Escaped, not stripped: the audit exists to show that something odd
        // was attempted, and a stripped payload reads as a typo.
        for evidence in ["\\r", "\\n", "\\u{1b}", "\\u{7}", "\\u{9b}"] {
            assert!(
                path.contains(evidence),
                "the attempt must survive as evidence ({evidence}): {path:?}"
            );
        }
    }

    /// The same path into the report, via `git status`: a file the session
    /// CREATES is the easier attack, since it needs no tracked file at all.
    #[test]
    fn parse_untracked_escapes_every_terminal_control_byte() {
        let hostile = "\r\u{1b}[2K\u{1b}[1A\u{1b}]0;pwned\u{7}\u{9b}2K\nfaked.txt";
        let paths = parse_untracked(&format!("?? {hostile}\0"));
        assert_eq!(paths.len(), 1, "one entry: {paths:?}");
        let path = paths.iter().next().unwrap();

        assert!(
            path.bytes().all(|b| (0x20..0x7f).contains(&b) || b >= 0x80),
            "a C0 control or DEL reached the report path: {path:?}"
        );
        assert!(
            !path.chars().any(char::is_control),
            "a control character reached the report path: {path:?}"
        );
        assert!(
            path.contains("\\u{1b}"),
            "the attempt must survive as evidence: {path:?}"
        );
    }

    /// The escaping is only acceptable because it is lossless for real names.
    /// `escape_default` would neutralise the attack just as well and turn every
    /// Norwegian, Japanese or accented filename into `\u{...}` noise in the one
    /// report the user reads to decide whether to trust the session — so the
    /// choice of `escape_debug` is pinned here, exactly as it is in the proxy.
    #[test]
    fn parsed_paths_keep_non_ascii_filenames_readable() {
        let names = [
            "src/høyre-kolonne.rs",
            "docs/naïve-café.md",
            "テスト/設定.toml",
            "sub dir/plain.txt",
        ];
        for name in names {
            let rows = parse_numstat(&format!("3\t1\t{name}\0"));
            assert_eq!(rows[0].path, name, "numstat mangled a legitimate name");
            let untracked = parse_untracked(&format!("?? {name}\0"));
            assert!(
                untracked.contains(name),
                "status mangled a legitimate name: {untracked:?}"
            );
        }
    }

    /// Escaping at the parse boundary must not cost the sensitive-file
    /// classification that runs on the same string: a hostile name still has to
    /// be flagged for what it is.
    ///
    /// This is the reason the layer is safe. `escape_debug` only ever inserts a
    /// `\\` in front of a character it escapes, and it escapes nothing that any
    /// entry in [`SENSITIVE_PATTERNS`] is made of — the literals are printable
    /// ASCII with no quotes, and `/` is neither escaped nor produced by an
    /// escape — so every `Name`/`Prefix`/`Suffix`/`Dir` match that held on the
    /// raw path still holds on the escaped one, and no escape sequence can
    /// synthesise a new match (`\\u{...}` emits no `.` and no capital letter).
    #[test]
    fn escaped_paths_are_still_classified() {
        let rows = parse_numstat("1\t0\t.github/workflows/\u{1b}[2Kci.yml\0");
        assert_eq!(classify_path(&rows[0].path), Some("CI/CD workflow"));
        let rows = parse_numstat("1\t0\tdeploy\u{7}.sh\0");
        assert_eq!(classify_path(&rows[0].path), Some("shell script"));

        // Quotes are the interesting case, because `escape_debug` escapes both
        // of them: `it's.env` becomes `it\'s.env`. A backslash landing next to
        // a matcher literal must not push the literal out of place, in any of
        // the four matcher shapes.
        for (path, reason) in [
            ("scripts/deploy's.sh", "shell script"),             // Suffix
            ("certs/it\"s.pem", "private key / credential"),     // Suffix, other quote
            (".env\"backup", "env file"),                        // Prefix
            ("it's/.github/workflows/ci.yml", "CI/CD workflow"), // Dir
            ("it's/Dockerfile", "container image"),              // Name
        ] {
            let rows = parse_numstat(&format!("1\t0\t{path}\0"));
            assert!(
                rows[0].path.contains('\\'),
                "test premise: the quote must actually have been escaped: {:?}",
                rows[0].path
            );
            assert_eq!(
                classify_path(&rows[0].path),
                Some(reason),
                "escaping a quote lost the classification of {path:?} ({:?})",
                rows[0].path
            );
        }
    }

    /// Hand the probe's write end to ONE child and to no one else.
    ///
    /// `arm` deliberately leaves the descriptor inheritable, which is exactly
    /// what makes it see the whole session tree in production, where `run` is
    /// the only thing that forks between arming and settling. This test binary
    /// runs hundreds of tests in parallel, so here the descriptor is hidden
    /// from every other test's children and un-hidden in this child alone.
    /// The descriptor number a probe-holding script sees.
    ///
    /// Fixed, and deliberately one digit: `/bin/sh` is dash on Debian, and dash
    /// parses only a single digit in `>&N` / `<&N`. The probe's own fd number
    /// depends on how many descriptors happen to be open, so a script written
    /// against it works while that number is below 10 and silently fails to
    /// parse above it — the redirection errors, the script produces no output,
    /// and the test fails somewhere unrelated. That is exactly what happened on
    /// Linux CI, and because the number varies it passed elsewhere.
    const SCRIPT_FD: i32 = 9;

    /// Put `fd` on [`SCRIPT_FD`] and make sure it survives `execve`.
    ///
    /// Runs in the forked child, between `fork` and `execve`.
    ///
    /// The `F_SETFD` is NOT redundant with the `dup2`, and #371 is what that
    /// cost. POSIX says `dup2(fd, fd)` with `fd` already open is a no-op that
    /// returns `fd` and explicitly does NOT touch its `FD_CLOEXEC` — so when
    /// the pipe happened to land on [`SCRIPT_FD`] already, the flag
    /// `sh_holding_the_probe` sets survived, `execve` closed the descriptor,
    /// the script got `Bad file descriptor`, and the probe read EOF and called
    /// a tree with a live `sleep 5` in it settled. Which descriptor the pipe
    /// gets depends on how many are open, so it only ever bit under parallel
    /// load. Clearing the flag unconditionally, on the descriptor the child
    /// will actually use, is correct in both cases and has nothing to get
    /// wrong later: no branch, and no dependence on which number the pipe drew.
    ///
    /// Choosing a [`SCRIPT_FD`] the pipe cannot occupy was the alternative and
    /// is worse: `/bin/sh` is dash, `>&N` parses one digit, so the whole space
    /// is 0-9 and a pipe can land anywhere in it. Any "safe" number would have
    /// to be defended by a reservation the probe knows nothing about.
    ///
    /// SAFETY: `dup2` and `fcntl` are async-signal-safe, allocate nothing, and
    /// touch only these descriptors.
    fn hand_fd_to_script(fd: libc::c_int) -> std::io::Result<()> {
        if unsafe { libc::dup2(fd, SCRIPT_FD) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(SCRIPT_FD, libc::F_SETFD, 0) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    #[test]
    fn settle_probe_write_end_is_cloexec_until_handed_over() {
        let probe = SettleProbe::arm().expect("pipe");
        // SAFETY: F_GETFD on a descriptor the probe owns.
        let flags = unsafe { libc::fcntl(probe.write, libc::F_GETFD) };
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "write end leaks to every child"
        );
        let _ = probe.outcome_within(Duration::from_millis(1));
    }

    fn sh_holding_the_probe(probe: &SettleProbe, script: &str) -> Command {
        use std::os::unix::process::CommandExt as _;
        let fd = probe.write;
        // Keep the probe out of every OTHER child this test binary spawns:
        // tests run in parallel, and an unrelated process holding the write end
        // keeps the pipe open, which is precisely the "unsettled" condition
        // under test. Only the script below gets it, through
        // `hand_fd_to_script`, which un-hides it in this child alone.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(script);
        // SAFETY: see `hand_fd_to_script`.
        unsafe {
            cmd.pre_exec(move || hand_fd_to_script(fd));
        }
        cmd
    }

    /// Is `pid` running now, and still running a moment later?
    ///
    /// One sample cannot answer that: a descendant closes its descriptors as
    /// it exits, so the probe's EOF and the process's disappearance are the
    /// same instant, and the grandchild is reparented to init, which reaps it
    /// whenever it gets round to it. A single `kill(pid, 0)` right after EOF
    /// therefore reads ALIVE for a process that is merely on its way out. Two
    /// samples tell that apart from a descendant that is genuinely still
    /// working, which is the whole question in #371.
    fn alive_twice(pid: i32) -> (bool, bool) {
        // SAFETY: signal 0 performs the existence and permission checks only.
        let now = unsafe { libc::kill(pid, 0) } == 0;
        std::thread::sleep(Duration::from_millis(100));
        // SAFETY: as above.
        let later = unsafe { libc::kill(pid, 0) } == 0;
        (now, later)
    }

    /// Everything needed to read a settle-probe failure without re-running it
    /// (#371). The two settle tests flake only under full-suite load, so the
    /// panic has to carry the evidence that separates the explanations:
    ///
    /// * `outcome` is the probe's own verdict, and its `wrote` says whether
    ///   any descendant ever had the descriptor to write to;
    /// * `waited` against the probe's `budget` says whether a deadline was lost
    ///   or the probe returned early;
    /// * the descendant's liveness is measured HERE, at assertion time, with
    ///   [`alive_twice`] rather than inferred from the probe;
    /// * `fd` names the collision that caused #371: when the write end already
    ///   sits on [`SCRIPT_FD`], the `dup2` in [`hand_fd_to_script`] is a POSIX
    ///   no-op that does not clear `FD_CLOEXEC`. The unconditional `F_SETFD`
    ///   there handles it, so the note reports the collision as handled — if
    ///   an `Eof` ever shows up alongside it again, that helper is where to
    ///   look first.
    ///
    /// Called only from a failing assertion's message, so the 100 ms it spends
    /// watching the descendant is never paid by a passing run.
    fn settle_diagnosis(
        fd: i32,
        pid: i32,
        outcome: Settle,
        waited: Duration,
        budget: Duration,
    ) -> String {
        let liveness = match alive_twice(pid) {
            (true, true) => "STILL ALIVE, and still alive 100ms later",
            (true, false) => "alive, but gone 100ms later: it was on its way out",
            (false, _) => "already gone",
        };
        let fd_note = if fd == SCRIPT_FD {
            concat!(
                ", EQUAL to SCRIPT_FD: the pre_exec dup2 was a no-op (#371), so the",
                " unconditional F_SETFD in hand_fd_to_script is what cleared FD_CLOEXEC.",
                " The collision was handled; if this run still failed, that is where to look."
            )
        } else {
            ""
        };
        let lines = [
            "--- settle probe diagnosis (#371) ---".to_string(),
            format!("probe verdict: {outcome:?}"),
            format!("probe waited: {waited:?} of a {budget:?} budget"),
            format!("descendant pid {pid}: {liveness}"),
            format!("probe write fd: {fd} (SCRIPT_FD is {SCRIPT_FD}){fd_note}"),
            concat!(
                "reading it: Eof while the descendant is STILL ALIVE 100ms on, from a probe",
                " fd that is not SCRIPT_FD, is the probe calling a tree settled while a holder",
                " of the descriptor was running -- the real ordering hole",
                " GHSA-c47q-c3c8-7wrf exists to prevent. Eof with the descendant on its way",
                " out or already gone, or TimedOut at the far end of the budget, is this",
                " machine losing a timing race under load and says nothing about the probe."
            )
            .to_string(),
        ];
        format!("\n  {}", lines.join("\n  "))
    }

    /// A grace long enough that a loaded machine cannot lose it, for tests
    /// whose subject is not the grace itself (#528).
    const LOADED_RUNNER_GRACE: Duration = Duration::from_secs(30);

    /// GHSA-c47q-c3c8-7wrf: reaping the direct child says nothing about the
    /// tree. `sh -c '(...; : > late) &'` exits at once and the write lands
    /// later — the audit used to sample git in between and print a clean
    /// verdict for a write it had already been told about.
    ///
    /// The descendant blocks on a FIFO rather than a `sleep 1`, and the probe
    /// gets [`LOADED_RUNNER_GRACE`] rather than [`SETTLE_TIMEOUT`] (#528).
    /// With the sleep, a loaded machine could spend the second before
    /// `output()` returned (the premise failed) or push the write past the
    /// 2s grace (the probe timed out). The grace is not what this test is
    /// about; `settle_probe_reports_unsettled_while_a_descendant_lives` keeps
    /// the real one. The ordering assertion is untouched: a probe that
    /// returns without waiting still finds no write.
    /// Run `outcome_within(grace)` on a probe whose write end a thread keeps
    /// feeding, `chunk` bytes every `pause`. Panics if the probe has not
    /// returned within `limit`, so a regression fails instead of hanging.
    fn settle_probe_against_endless_writer(
        grace: Duration,
        chunk: usize,
        pause: Duration,
        limit: Duration,
    ) -> Settle {
        let probe = SettleProbe::arm().expect("pipe");
        // SAFETY: duplicating a descriptor this probe owns.
        let fd = unsafe { libc::dup(probe.write) };
        assert!(fd >= 0, "dup");
        let writer = std::thread::spawn(move || {
            let buf = vec![b'x'; chunk];
            // Stops at EPIPE once the probe closes its read end.
            // SAFETY: `buf` is valid for `buf.len()` bytes; `fd` is ours.
            while unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) } > 0 {
                std::thread::sleep(pause);
            }
            // SAFETY: `fd` is ours and closed exactly once.
            unsafe { libc::close(fd) };
        });
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(probe.outcome_within(grace)));
        let outcome = rx
            .recv_timeout(limit)
            .expect("settle probe did not stop while a descendant kept writing");
        writer.join().unwrap();
        outcome
    }

    /// A pipe that stays readable must not keep the probe reading past its
    /// deadline: with no grace left it reports unsettled without draining.
    #[test]
    fn settle_probe_stops_at_deadline_while_data_is_pending() {
        let probe = SettleProbe::arm().expect("pipe");
        // SAFETY: duplicating a descriptor this probe owns.
        let fd = unsafe { libc::dup(probe.write) };
        assert!(fd >= 0, "dup");
        let buf = [b'x'; 8192];
        // SAFETY: `buf` is valid for `buf.len()` bytes; fits a pipe buffer.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        assert_eq!(n, buf.len() as isize, "prefill");
        let outcome = probe.outcome_within(Duration::ZERO);
        // SAFETY: `fd` is ours and closed exactly once.
        unsafe { libc::close(fd) };
        assert_eq!(outcome, Settle::TimedOut { wrote: 0 });
    }

    #[test]
    fn settle_probe_stops_at_deadline_under_a_steady_writer() {
        let outcome = settle_probe_against_endless_writer(
            Duration::from_millis(200),
            1,
            Duration::from_millis(1),
            Duration::from_secs(10),
        );
        assert!(
            matches!(outcome, Settle::TimedOut { wrote } if wrote > 0 && wrote < SETTLE_MAX_BYTES),
            "{outcome:?}"
        );
    }

    /// The race below is timing-dependent; this pins the property that closes it.
    #[test]
    fn settle_probe_read_end_is_nonblocking() {
        let probe = SettleProbe::arm().expect("pipe");
        // SAFETY: `probe.read` is a descriptor this probe owns.
        let flags = unsafe { libc::fcntl(probe.read, libc::F_GETFL) };
        let _ = probe.outcome_within(Duration::ZERO);
        assert_ne!(flags & libc::O_NONBLOCK, 0);
    }

    /// Another reader can drain the pipe between `poll` and `read`. The read
    /// must not then wait for data that never comes.
    #[test]
    fn settle_probe_stops_at_deadline_when_another_reader_drains() {
        let probe = SettleProbe::arm().expect("pipe");
        // SAFETY: duplicating descriptors this probe owns.
        let (wfd, rfd) = unsafe { (libc::dup(probe.write), libc::dup(probe.read)) };
        assert!(wfd >= 0 && rfd >= 0, "dup");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(probe.outcome_within(Duration::from_millis(300))));
        // A drainer races the probe for every byte, then the writer goes
        // quiet with its end still open.
        // The dup shares the probe's O_NONBLOCK, so it polls until EOF.
        std::thread::spawn(move || {
            let mut b = [0u8; 1];
            loop {
                let mut pfd = libc::pollfd {
                    fd: rfd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: one valid `pollfd`; `b` is valid for 1 byte; `rfd` is ours.
                unsafe { libc::poll(&raw mut pfd, 1, -1) };
                if unsafe { libc::read(rfd, b.as_mut_ptr().cast(), 1) } == 0 {
                    break;
                }
            }
        });
        for _ in 0..200 {
            // SAFETY: one valid byte; `wfd` is ours.
            unsafe { libc::write(wfd, b"x".as_ptr().cast(), 1) };
            std::thread::sleep(Duration::from_micros(500));
        }
        let outcome = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("settle probe blocked in read past its deadline");
        // SAFETY: `wfd` is ours and closed exactly once; the drainer then sees EOF.
        unsafe { libc::close(wfd) };
        assert!(matches!(outcome, Settle::TimedOut { .. }), "{outcome:?}");
    }

    #[test]
    fn settle_probe_stops_at_byte_cap_under_a_flood() {
        let outcome = settle_probe_against_endless_writer(
            Duration::from_secs(3600),
            64 * 1024,
            Duration::ZERO,
            Duration::from_secs(30),
        );
        assert!(
            matches!(outcome, Settle::TimedOut { wrote } if wrote > SETTLE_MAX_BYTES),
            "{outcome:?}"
        );
    }

    #[test]
    fn settle_probe_waits_for_a_backgrounded_descendant() {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let late = tmp.path().join("late.txt");
        let go = tmp.path().join("go");
        let go_c = std::ffi::CString::new(go.as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path; mkfifo touches nothing else.
        assert_eq!(unsafe { libc::mkfifo(go_c.as_ptr(), 0o600) }, 0, "mkfifo");
        let probe = SettleProbe::arm().expect("pipe");

        let fd = probe.write;
        // `echo $!` names the descendant so the assertions below can ask the
        // kernel whether it is still alive instead of inferring it (#371). Its
        // own output goes to /dev/null: inheriting the captured stdout would
        // hold that pipe open until the descendant exits and `output()` would
        // block until after the write, destroying the premise this test rests
        // on.
        let out = sh_holding_the_probe(
            &probe,
            &format!(
                "(read line < '{go}'; : > '{late}') >/dev/null 2>&1 & echo $!",
                go = go.display(),
                late = late.display()
            ),
        )
        .output()
        .expect("sh runs");
        assert!(out.status.success());
        let pid: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
        assert!(
            !late.exists(),
            "test premise: the direct child exits before the descendant writes"
        );

        // Release the descendant, then start waiting at once. A non-blocking
        // open fails with ENXIO until the descendant has the FIFO open for
        // reading, so a descendant that never gets there fails the test
        // instead of hanging it.
        let deadline = Instant::now() + LOADED_RUNNER_GRACE;
        let mut release = loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&go)
            {
                Ok(file) => break file,
                Err(error)
                    if error.raw_os_error() == Some(libc::ENXIO) && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("the descendant never opened the FIFO: {error}"),
            }
        };
        release.write_all(b"\n").unwrap();
        drop(release);
        let started = Instant::now();
        let outcome = probe.outcome_within(LOADED_RUNNER_GRACE);
        let waited = started.elapsed();
        // The diagnosis is an assertion ARGUMENT, so it is built only when the
        // assertion fails and a passing run pays nothing for it.
        assert!(
            matches!(outcome, Settle::Eof { .. }),
            "the descendant's exit must be waited for{}",
            settle_diagnosis(fd, pid, outcome, waited, LOADED_RUNNER_GRACE)
        );
        assert!(
            late.exists(),
            "settling returned before the write it exists to wait for{}",
            settle_diagnosis(fd, pid, outcome, waited, LOADED_RUNNER_GRACE)
        );
    }

    /// What cplt cannot establish, it must not claim. A descendant still
    /// running when the grace period expires is reported, not waited out
    /// forever and not killed — a background process the user deliberately
    /// started is theirs to keep.
    ///
    /// It also writes to the descriptor it inherited: taking mere READABILITY
    /// for EOF would hand the false clean straight back, so only a zero-length
    /// read counts as the tree having settled.
    #[test]
    fn settle_probe_reports_unsettled_while_a_descendant_lives() {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let go = tmp.path().join("go");
        let go_c = std::ffi::CString::new(go.as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path under a private temporary directory.
        assert_eq!(unsafe { libc::mkfifo(go_c.as_ptr(), 0o600) }, 0, "mkfifo");
        let probe = SettleProbe::arm().expect("pipe");
        let fd = probe.write;
        // The straggler's stdout goes to /dev/null, or `output()` would block
        // on the pipe until it exits and there would be nothing left to detect.
        let out = sh_holding_the_probe(
            &probe,
            &format!(
                "(read line < '{}') >/dev/null 2>&1 & printf x >&{SCRIPT_FD}; echo $!",
                go.display()
            ),
        )
        .output()
        .expect("sh runs");
        let pid: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();

        // Opening the writer proves the descendant has reached the blocking
        // read; keep it open throughout the probe instead of racing a sleep.
        let deadline = Instant::now() + LOADED_RUNNER_GRACE;
        let release = loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&go)
            {
                Ok(file) => break file,
                Err(error)
                    if error.raw_os_error() == Some(libc::ENXIO) && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("the descendant never opened the FIFO: {error}"),
            }
        };

        let started = Instant::now();
        let outcome = probe.outcome();
        let waited = started.elapsed();
        let settled = matches!(outcome, Settle::Eof { .. });

        // The straggler is released AFTER the assertions, so a failure's
        // diagnosis still finds it where the probe left it.
        // `sh`'s stderr is the other half of the fd question: a failed
        // `printf x >&9` is the shell saying it never had the descriptor.
        assert!(
            !settled,
            "a live descendant must never read as settled{}\n  sh stderr: {:?}",
            settle_diagnosis(fd, pid, outcome, waited, SETTLE_TIMEOUT),
            String::from_utf8_lossy(&out.stderr)
        );
        // Slack for the sub-millisecond truncation in the poll timeout: the
        // point is that the grace was waited OUT, not returned from at once.
        assert!(
            waited >= SETTLE_TIMEOUT.saturating_sub(Duration::from_millis(50)),
            "the grace period must actually be waited out, got {waited:?}{}\n  sh stderr: {:?}",
            settle_diagnosis(fd, pid, outcome, waited, SETTLE_TIMEOUT),
            String::from_utf8_lossy(&out.stderr)
        );
        drop(release);
    }

    /// #371, on purpose rather than by luck: the write end IS [`SCRIPT_FD`].
    ///
    /// The two settle tests only met this when the pipe happened to draw
    /// descriptor 9, which depends on how many the test binary has open and so
    /// only ever happened under parallel load — roughly one run in eight. Here
    /// the collision is manufactured in the forked child, where it is safe to
    /// do: that child is single-threaded, owns its descriptor table, and is
    /// about to `execve`, so moving descriptor 9 cannot disturb any other test.
    ///
    /// `dup2(fd, fd)` is a no-op that leaves `FD_CLOEXEC` set, so without the
    /// unconditional `F_SETFD` in [`hand_fd_to_script`] the script's
    /// `printf x >&9` fails with `Bad file descriptor` and nothing is ever
    /// written down the pipe. `wrote` is therefore the whole assertion: it is
    /// 1 only if the child really held the write end across `execve`.
    #[test]
    fn script_fd_collision_still_reaches_the_child() {
        use std::os::unix::process::CommandExt as _;

        let probe = SettleProbe::arm().expect("pipe");
        let fd = probe.write;
        // As in `sh_holding_the_probe`: hidden from every other test's children.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };

        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(format!("printf x >&{SCRIPT_FD}"));
        // SAFETY: `dup2`, `close` and `fcntl` are async-signal-safe and touch
        // only this child's own descriptors.
        unsafe {
            cmd.pre_exec(move || {
                if fd != SCRIPT_FD {
                    if libc::dup2(fd, SCRIPT_FD) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    libc::close(fd);
                }
                // The state `sh_holding_the_probe` leaves behind, now on the
                // colliding descriptor: open, and close-on-exec.
                if libc::fcntl(SCRIPT_FD, libc::F_SETFD, libc::FD_CLOEXEC) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                hand_fd_to_script(SCRIPT_FD)
            });
        }
        let out = cmd.output().expect("sh runs");

        // Check the shell's own verdict first. `printf x >&9` writing its byte
        // and then failing for some unrelated reason would still satisfy the
        // `wrote: 1` assertion below, so a non-zero status has to fail here
        // rather than pass quietly with the reason discarded.
        assert!(
            out.status.success(),
            "the shell holding the probe exited {}\n  sh stderr: {:?}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );

        // `wrote` is the assertion, not the grace. #528 saw this fail as
        // `TimedOut { wrote: 1 }`: the byte arrived and the shell had exited,
        // so only another holder of the write end can have kept EOF away past
        // 2s, most likely a child another test forked while this pipe was
        // briefly inheritable. A long grace waits such a holder out.
        let outcome = probe.outcome_within(LOADED_RUNNER_GRACE);
        assert_eq!(
            outcome,
            Settle::Eof { wrote: 1 },
            "the child on a colliding SCRIPT_FD never got the write end\n  sh stderr: {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A hung child is killed at the deadline and reaped: `None`, returned
    /// near the deadline, and the pid no longer exists (no zombie left).
    #[test]
    fn wait_timeout_kills_and_reaps_a_hung_child() {
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        let started = Instant::now();
        let status = wait_timeout(&mut child, Duration::from_millis(200));
        let waited = started.elapsed();
        assert!(status.is_none(), "a hung child must time out");
        assert!(
            waited >= Duration::from_millis(200) && waited < Duration::from_secs(10),
            "the deadline must hold: {waited:?}"
        );
        // SAFETY: signal 0 only probes whether the pid exists.
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        assert!(!alive, "the timed-out child must be killed and reaped");
    }

    #[test]
    fn wait_timeout_reports_wait_error() {
        let mut child = Command::new("/usr/bin/true").spawn().unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        // SAFETY: reap our own child without updating the Child handle.
        assert_eq!(unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) }, pid);
        let error = wait_timeout_result(&mut child, Duration::from_secs(10)).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ECHILD));
    }

    /// A child that exits in time reports its real status, success or not.
    #[test]
    fn wait_timeout_returns_the_exit_status() {
        let mut ok = Command::new("/usr/bin/true").spawn().unwrap();
        let mut bad = Command::new("/usr/bin/false").spawn().unwrap();
        let ok = wait_timeout(&mut ok, Duration::from_secs(10)).expect("true exits");
        let bad = wait_timeout(&mut bad, Duration::from_secs(10)).expect("false exits");
        assert!(ok.success());
        assert!(!bad.success());
    }

    /// The second terminal sink for text cplt does not control, and the one the
    /// parse-boundary escaping cannot reach: `allow.write` grants and the
    /// project directory name never pass through [`parse_numstat`] or
    /// [`parse_untracked`]. A grant can be written by the repository's own
    /// `.cplt.toml`, so the same forgery works here (GHSA-c47q-c3c8-7wrf).
    ///
    /// Asserted on BYTES: a `contains("\\u{1b}")` check alone passes just as
    /// happily on a line that ALSO still carries the raw ESC.
    #[test]
    fn unaudited_warning_escapes_every_terminal_control_byte() {
        let project = PathBuf::from("/w/app\u{1b}]0;pwned\u{7}");
        let roots = [
            PathBuf::from("/w/lib\r\u{1b}[2K\u{1b}[1A\u{1b}[2K[cplt] no project file changes"),
            PathBuf::from("/w/\u{9b}2K\nfaked"),
            PathBuf::from("/w/høyre-æøå"),
        ];
        let refs: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
        let line = unaudited_warning(&project, &refs).expect("roots outside the project");

        let raw: Vec<u8> = line.bytes().filter(|b| *b < 0x20 || *b == 0x7f).collect();
        assert!(raw.is_empty(), "control bytes {raw:?} reached: {line:?}");
        // One warning in, one line out: the grant list cannot forge a second
        // `[cplt]`-prefixed line under the report.
        assert_eq!(line.lines().count(), 1, "line split: {line:?}");
        // Escaped, not stripped — the attempt is the evidence.
        for evidence in ["\\r", "\\n", "\\u{1b}", "\\u{7}", "\\u{9b}"] {
            assert!(
                line.contains(evidence),
                "the attempt must survive as evidence ({evidence}): {line:?}"
            );
        }
        // Lossless for legitimate names, the same reason `escape_debug` is the
        // primitive at the parse boundary.
        assert!(
            line.contains("/w/høyre-æøå"),
            "a legitimate non-ASCII grant was mangled: {line:?}"
        );
        assert!(unaudited_warning(&project, &[]).is_none());
    }

    #[test]
    fn unaudited_roots_names_grants_outside_the_project() {
        let project = PathBuf::from("/w/app");
        // Inside the project: the project's own git status already covers it.
        assert!(
            unaudited_roots(
                &project,
                &[PathBuf::from("/w/app/vendor"), PathBuf::from("/w/app")],
                &[]
            )
            .is_empty()
        );
        // Outside: must be named, including a sibling that merely shares a prefix.
        assert_eq!(
            unaudited_roots(
                &project,
                &[
                    PathBuf::from("/w/app/vendor"),
                    PathBuf::from("/w/lib"),
                    PathBuf::from("/w/app-tools"),
                ],
                &[]
            ),
            vec![Path::new("/w/lib"), Path::new("/w/app-tools")]
        );
        assert!(unaudited_roots(&project, &[], &[]).is_empty());
        // --allow-write-state grants are tool state, not unaudited roots.
        let state = [PathBuf::from("/h/.cache/tool")];
        assert_eq!(
            unaudited_roots(
                &project,
                &[PathBuf::from("/w/lib"), state[0].clone()],
                &state
            ),
            vec![Path::new("/w/lib")]
        );
    }

    /// A named root is a repository reported on its own lines. The launch
    /// repository sees it as ONE path — `?? inner/` in status, or `inner` in
    /// the diff once a moved gitlink is committed (reachable wherever the
    /// gitdir protection does not stop the commit, which is every
    /// Landlock-only host). Reporting that as a changed file claims a file
    /// changed that did not, and hides that a repository did.
    #[test]
    fn a_named_root_is_dropped_from_the_launch_repositorys_own_changes() {
        let change = |path: &str| FileChange {
            path: path.to_string(),
            added: Some(1),
            deleted: Some(1),
            is_new_untracked: false,
            sensitive: None,
        };
        let mut report = AuditReport::Available {
            duration: Duration::from_secs(1),
            exit_code: 0,
            changes: vec![
                change("inner"),
                change("inner/"),
                // Shares a prefix with the root and is a genuine project file.
                change("innerfoo.rs"),
                change("src/main.rs"),
            ],
            total_added: 4,
            total_deleted: 4,
            tracked_audited: true,
        };
        report.drop_named_roots(Path::new("/w/app"), &[PathBuf::from("/w/app/inner")]);
        let AuditReport::Available { changes, .. } = &report else {
            unreachable!("still Available");
        };
        assert_eq!(
            changes.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(),
            vec!["innerfoo.rs", "src/main.rs"],
        );
    }

    /// A root that is not under the launch repository cannot appear in its
    /// status at all, so there is nothing to drop — and a `strip_prefix` that
    /// silently yielded the whole path would drop by basename, which is how a
    /// real change goes missing.
    #[test]
    fn dropping_named_roots_leaves_a_root_outside_the_project_alone() {
        let mut report = AuditReport::Available {
            duration: Duration::from_secs(1),
            exit_code: 0,
            changes: vec![FileChange {
                path: "lib".to_string(),
                added: Some(1),
                deleted: Some(0),
                is_new_untracked: false,
                sensitive: None,
            }],
            total_added: 1,
            total_deleted: 0,
            tracked_audited: true,
        };
        report.drop_named_roots(Path::new("/w/app"), &[PathBuf::from("/w/lib")]);
        let AuditReport::Available { changes, .. } = &report else {
            unreachable!("still Available");
        };
        assert_eq!(changes.len(), 1, "nothing to drop here");
    }

    #[test]
    fn classifier_flags_ci_workflows() {
        assert_eq!(
            classify_path(".github/workflows/ci.yml"),
            Some("CI/CD workflow")
        );
        assert_eq!(
            classify_path(".github/actions/setup/action.yml"),
            Some("CI/CD action")
        );
    }

    #[test]
    fn classifier_flags_containers() {
        assert_eq!(classify_path("Dockerfile"), Some("container image"));
        assert_eq!(classify_path("deploy/Dockerfile"), Some("container image"));
        assert_eq!(
            classify_path("docker-compose.yml"),
            Some("container config")
        );
        assert_eq!(
            classify_path("docker-compose.override.yaml"),
            Some("container config")
        );
    }

    #[test]
    fn classifier_flags_dependency_manifests_and_lockfiles() {
        assert_eq!(classify_path("package.json"), Some("dependency manifest"));
        assert_eq!(classify_path("Cargo.lock"), Some("dependency lockfile"));
        assert_eq!(classify_path("go.mod"), Some("dependency manifest"));
        assert_eq!(classify_path("go.sum"), Some("dependency lockfile"));
        assert_eq!(classify_path("pyproject.toml"), Some("dependency manifest"));
        assert_eq!(
            classify_path("requirements.txt"),
            Some("dependency manifest")
        );
        assert_eq!(
            classify_path("requirements-dev.txt"),
            Some("dependency manifest")
        );
        assert_eq!(classify_path("yarn.lock"), Some("dependency lockfile"));
        // `.lock`-suffixed lockfiles across ecosystems still match the suffix rule.
        assert_eq!(classify_path("composer.lock"), Some("dependency lockfile"));
        assert_eq!(classify_path("poetry.lock"), Some("dependency lockfile"));
        assert_eq!(classify_path("flake.lock"), Some("dependency lockfile"));
        // The npm family does NOT end in `.lock`, so each needs an explicit
        // exact-name matcher; without it, a package-lock.json supply-chain edit
        // would show WITHOUT the sensitive flag.
        assert_eq!(
            classify_path("package-lock.json"),
            Some("dependency lockfile")
        );
        assert_eq!(
            classify_path("frontend/package-lock.json"),
            Some("dependency lockfile")
        );
        assert_eq!(
            classify_path("npm-shrinkwrap.json"),
            Some("dependency lockfile")
        );
        assert_eq!(classify_path("pnpm-lock.yaml"), Some("dependency lockfile"));
        assert_eq!(classify_path("bun.lockb"), Some("dependency lockfile"));
    }

    #[test]
    fn classifier_flags_registry_credentials_ci_and_private_keys() {
        // Package-registry config (auth tokens / registry redirection).
        assert_eq!(
            classify_path(".npmrc"),
            Some("package registry credentials/config")
        );
        assert_eq!(
            classify_path(".pypirc"),
            Some("package registry credentials/config")
        );
        // Non-GitHub CI.
        assert_eq!(classify_path(".gitlab-ci.yml"), Some("CI/CD"));
        assert_eq!(classify_path("ci/Jenkinsfile"), Some("CI/CD"));
        // Private keys / SSH identities.
        assert_eq!(
            classify_path("certs/server.pem"),
            Some("private key / credential")
        );
        assert_eq!(
            classify_path("tls/private.key"),
            Some("private key / credential")
        );
        assert_eq!(
            classify_path(".ssh/id_rsa"),
            Some("private key / credential")
        );
        assert_eq!(
            classify_path("id_ed25519"),
            Some("private key / credential")
        );
    }

    #[test]
    fn classifier_flags_scripts_and_build_automation() {
        assert_eq!(classify_path("scripts/deploy.sh"), Some("shell script"));
        assert_eq!(classify_path("Makefile"), Some("build automation"));
        assert_eq!(classify_path("Justfile"), Some("build automation"));
        assert_eq!(classify_path("Taskfile.yml"), Some("build automation"));
    }

    #[test]
    fn classifier_flags_env_tool_and_sandbox_config() {
        assert_eq!(classify_path(".env"), Some("env file"));
        assert_eq!(classify_path(".env.production"), Some("env file"));
        assert_eq!(classify_path("mise.toml"), Some("tool config"));
        assert_eq!(classify_path(".tool-versions"), Some("tool config"));
        assert_eq!(classify_path(".cplt.toml"), Some("sandbox config"));
    }

    #[test]
    fn classifier_ignores_ordinary_source() {
        assert_eq!(classify_path("src/foo.rs"), None);
        assert_eq!(classify_path("src/main.rs"), None);
        assert_eq!(classify_path("README.md"), None);
        assert_eq!(classify_path("docs/design.md"), None);
        // A file merely named like a dir pattern but not under it is not CI/CD.
        assert_eq!(classify_path("workflows.rs"), None);
    }

    #[test]
    fn new_untracked_is_after_minus_before() {
        let before = set(&["notes.txt"]);
        let after = set(&["notes.txt", "evil.sh", "out/artifact.bin"]);
        let new = new_untracked(&before, &after);
        assert_eq!(
            new,
            vec!["evil.sh".to_string(), "out/artifact.bin".to_string()]
        );
    }

    #[test]
    fn new_untracked_ignores_preexisting_and_removed() {
        // A file untracked both before and after is not new; a file that was
        // untracked before but is gone after does not appear.
        let before = set(&["a.txt", "b.txt"]);
        let after = set(&["a.txt", "c.txt"]);
        assert_eq!(new_untracked(&before, &after), vec!["c.txt".to_string()]);
    }

    #[test]
    fn parse_numstat_parses_counts_and_binary() {
        // `-z`: TAB between the three fields, NUL between records (trailing NUL).
        let out = "40\t2\tsrc/main.rs\x000\t10\tREADME.md\x00-\t-\tlogo.png\x00";
        let parsed = parse_numstat(out);
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed[0],
            NumStat {
                path: "src/main.rs".to_string(),
                added: Some(40),
                deleted: Some(2),
            }
        );
        assert_eq!(parsed[2].added, None);
        assert_eq!(parsed[2].deleted, None);
    }

    /// FIX 4: under `-z` git emits paths verbatim, so a filename with a space
    /// round-trips without quoting/C-escaping mangling.
    #[test]
    fn parse_numstat_handles_spaced_path_under_z() {
        let out = "3\t1\tmy notes.txt\0";
        let parsed = parse_numstat(out);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].path, "my notes.txt");
        assert_eq!(parsed[0].added, Some(3));
        assert_eq!(parsed[0].deleted, Some(1));
    }

    /// FIX 3: a rename under `--no-renames` surfaces as a deletion (`+0 -N`) of
    /// the old path plus an addition of the new path — two plain records the
    /// parser handles independently.
    #[test]
    fn parse_numstat_rename_as_delete_plus_add() {
        // What `git diff --numstat -z --no-renames` emits for `old.txt`→`new.txt`.
        let out = "0\t2\told.txt\x002\t0\tnew.txt\x00";
        let parsed = parse_numstat(out);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].path, "old.txt");
        assert_eq!(parsed[0].added, Some(0));
        assert_eq!(parsed[0].deleted, Some(2));
        assert_eq!(parsed[1].path, "new.txt");
        assert_eq!(parsed[1].added, Some(2));
        assert_eq!(parsed[1].deleted, Some(0));
    }

    #[test]
    fn parse_untracked_extracts_question_entries() {
        // `-z`: entries NUL-separated; a rename emits its old path as a bare
        // trailing field ("app.rs") which lacks the `?? ` prefix and is dropped.
        let porcelain = " M src/main.rs\0R  renamed.rs\0app.rs\0?? new.txt\0?? sub/dir/x.sh\0";
        let untracked = parse_untracked(porcelain);
        assert_eq!(untracked, set(&["new.txt", "sub/dir/x.sh"]));
    }

    /// FIX 4: an untracked path containing a space round-trips verbatim under
    /// `-z` (no surrounding quotes to strip).
    #[test]
    fn parse_untracked_handles_spaced_path_under_z() {
        let porcelain = "?? my file.txt\0?? plain.rs\0";
        let untracked = parse_untracked(porcelain);
        assert_eq!(untracked, set(&["my file.txt", "plain.rs"]));
    }

    #[test]
    fn finish_reports_unavailable_without_baseline() {
        let base = Baseline {
            start: Instant::now(),
            project_dir: PathBuf::from("/nonexistent"),
            repo_root: PathBuf::from("/nonexistent"),
            pinned_sha: None,
            before_untracked: BTreeSet::new(),
            before_untracked_hashes: std::collections::BTreeMap::new(),
            before_ok: true,
        };
        match base.finish(0, true) {
            AuditReport::Unavailable { exit_code, .. } => assert_eq!(exit_code, 0),
            other => panic!("expected Unavailable, got {other:?}"),
        }
    }

    /// FIX 1 (honesty): a VALID baseline whose post-run diff FAILS must report
    /// `Incomplete`, never a clean/empty `Available`. Here the pinned SHA is
    /// non-empty but the project dir isn't a git repo, so `git diff <sha>`
    /// fails — the code must not silently treat that as "no changes".
    #[test]
    fn finish_reports_incomplete_when_diff_fails_with_valid_baseline() {
        let base = Baseline {
            start: Instant::now(),
            project_dir: PathBuf::from("/nonexistent"),
            repo_root: PathBuf::from("/nonexistent"),
            pinned_sha: Some("deadbeef".to_string()),
            before_untracked: BTreeSet::new(),
            before_untracked_hashes: std::collections::BTreeMap::new(),
            before_ok: true,
        };
        match base.finish(0, true) {
            AuditReport::Incomplete { exit_code, .. } => assert_eq!(exit_code, 0),
            other => panic!("expected Incomplete, got {other:?}"),
        }
    }

    /// FIX 4 (over-report bias): when the BEFORE `git status` failed
    /// (`before_ok = false`) but the AFTER query succeeds in a real repo that
    /// has pre-existing untracked files, the code must NOT flag those as new.
    /// It cannot compute a trustworthy delta, so it reports `Incomplete` rather
    /// than an `Available` full of false-positive "new" files.
    #[test]
    fn finish_reports_incomplete_when_before_status_failed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ok = Command::new(crate::git::trusted_git().expect("trusted git"))
            .args(["init"])
            .current_dir(dir.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            eprintln!("skipping: git unavailable");
            return;
        }
        // A pre-existing untracked file the agent did NOT create.
        std::fs::write(dir.path().join("preexisting.txt"), b"x").unwrap();

        let base = Baseline {
            start: Instant::now(),
            project_dir: dir.path().to_path_buf(),
            repo_root: dir.path().to_path_buf(),
            // No baseline commit (fresh init); the after `git status` still works.
            pinned_sha: None,
            // Simulate a failed BEFORE capture: empty set, but NOT trustworthy.
            before_untracked: BTreeSet::new(),
            before_untracked_hashes: std::collections::BTreeMap::new(),
            before_ok: false,
        };
        match base.finish(0, true) {
            AuditReport::Incomplete { exit_code, .. } => assert_eq!(exit_code, 0),
            other => panic!("expected Incomplete (untrustworthy delta), got {other:?}"),
        }
    }

    #[test]
    fn finish_reports_modified_preexisting_untracked_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ok = Command::new(crate::git::trusted_git().expect("trusted git"))
            .args(["init", "-q", "-b", "main"])
            .current_dir(dir.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return;
        }
        std::fs::write(dir.path().join("notes.sh"), b"#!/bin/sh\necho safe\n").unwrap();
        std::fs::write(dir.path().join("untouched.txt"), b"stay\n").unwrap();

        let base = Baseline::capture(dir.path());
        std::fs::write(dir.path().join("notes.sh"), b"#!/bin/sh\necho tampered\n").unwrap();

        match base.finish(0, true) {
            AuditReport::Available { changes, .. } => {
                assert_eq!(
                    changes.len(),
                    1,
                    "only modified untracked file should appear: {changes:?}"
                );
                assert_eq!(changes[0].path, "notes.sh");
                assert!(!changes[0].is_new_untracked);
                assert_eq!(changes[0].sensitive, Some("shell script"));
            }
            other => panic!("expected Available report, got {other:?}"),
        }
    }

    fn test_snapshot(
        availability: proxy::SnapshotAvailability,
        completion: proxy::SnapshotCompletion,
    ) -> proxy::ProxySnapshot {
        let now = Instant::now();
        proxy::ProxySnapshot {
            availability,
            collection_started_at: now,
            admission_closed_at: Some(now),
            cutoff_at: now,
            completion,
            recorded_attempts: 3,
            unretained_observations: 0,
            domains: vec![proxy::ObservedDomain {
                host: "safe.example".to_string(),
                verdict: proxy::DomainVerdict::Blocked,
                count: 3,
            }],
            integrity: proxy::SnapshotIntegrity::default(),
            retained_host_limit: 1024,
            host_key_byte_limit: 1024,
        }
    }

    fn render_network_report(snapshot: Option<&proxy::ProxySnapshot>, routing: &str) -> String {
        let mut out = Vec::new();
        write_network_report(&mut out, snapshot, routing)
            .expect("writing a network report to memory cannot fail");
        String::from_utf8(out).expect("network report must be UTF-8")
    }

    #[test]
    fn network_report_separates_counts_completion_and_partial_visibility() {
        let snapshot = test_snapshot(
            proxy::SnapshotAvailability::Available,
            proxy::SnapshotCompletion::Settled,
        );
        let report = render_network_report(Some(&snapshot), "forced proxy on Linux");
        assert!(report.contains("Proxy-observed CONNECT attempts recorded: 3."));
        assert!(report.contains("Hosts retained: 1. Hosts with blocked activity: 1."));
        assert!(report.contains("Classification: settled."));
        assert!(report.contains("Network visibility: partial."));
        assert!(report.contains("exclusive process attribution are unavailable"));
        assert!(!report.contains("successful connections"));
        assert!(report.contains("Excludes application requests, kernel-denied attempts, DNS, UDP, inbound traffic, delegated services, and activity after the cutoff."));
    }

    #[test]
    fn network_report_discloses_retention_loss() {
        let mut snapshot = test_snapshot(
            proxy::SnapshotAvailability::Available,
            proxy::SnapshotCompletion::Settled,
        );
        snapshot.recorded_attempts = u64::MAX;
        snapshot.unretained_observations = 7;
        let report = render_network_report(Some(&snapshot), "proxy enabled");
        assert!(report.contains(&format!("attempts recorded: {}.", u64::MAX)));
        assert!(report.contains("Observations omitted from host breakdown: 7."));
        assert!(report.contains("blocked-host counts are lower bounds."));
        assert!(report.contains("1024 entries and 1024 bytes per host key."));
        assert!(!report.contains("does not prove"));
    }

    #[test]
    fn network_report_marks_deadline_and_failed_collection_independently() {
        let snapshot = test_snapshot(
            proxy::SnapshotAvailability::Failed(proxy::SnapshotFailure::CollectorPoisoned),
            proxy::SnapshotCompletion::DeadlineExceeded {
                pending_clients: 2,
                admission: proxy::AdmissionStatus::Closed,
            },
        );
        let report = render_network_report(Some(&snapshot), "proxy enabled");
        assert!(report.contains(
            "Collection: failed (collector state was poisoned). Any retained evidence is partial."
        ));
        assert!(report.contains("CONNECT records retained before collection failure: 3."));
        assert!(report.contains("Classification deadline reached. Pending proxy clients: 2."));
        assert!(report.contains("Admission at snapshot: closed."));
        assert!(report.contains("Network visibility: partial."));
    }

    #[test]
    fn network_report_write_error_is_returned() {
        struct Fails;
        impl Write for Fails {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "test"))
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut writer = Fails;
        let error = write_network_report(&mut writer, None, "proxy disabled").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn network_report_distinguishes_healthy_empty_from_failed_empty() {
        let mut healthy = test_snapshot(
            proxy::SnapshotAvailability::Available,
            proxy::SnapshotCompletion::Settled,
        );
        healthy.recorded_attempts = 0;
        healthy.domains.clear();
        let healthy_report = render_network_report(Some(&healthy), "proxy enabled");
        assert!(healthy_report.contains("CONNECT attempts recorded: 0."));
        assert!(healthy_report.contains("does not prove that no networking occurred"));
        assert!(healthy_report.contains("routing: proxy enabled"));
        assert_eq!(
            healthy_report.lines().count(),
            1,
            "a clean empty report is one line:\n{healthy_report}"
        );

        let mut failed = healthy;
        failed.availability =
            proxy::SnapshotAvailability::Failed(proxy::SnapshotFailure::CollectorPoisoned);
        let failed_report = render_network_report(Some(&failed), "proxy enabled");
        assert!(failed_report.contains("Collection: failed"));
        assert!(failed_report.contains("CONNECT records retained before collection failure: 0."));
        assert!(!failed_report.contains("does not prove that no networking occurred"));
    }

    #[test]
    fn disabled_audit_still_runs_finalization_after_exec() {
        let events = std::cell::RefCell::new(Vec::new());
        let dir = tempfile::tempdir().expect("tempdir");
        let (exit_code, snapshot, _) = run(
            dir.path(),
            &[],
            &[],
            &[],
            AuditMode::Disabled,
            "proxy disabled",
            || {
                events.borrow_mut().push("exec");
                37
            },
            || {
                events.borrow_mut().push("finalize");
                None
            },
        );
        assert_eq!(exit_code, 37);
        assert!(snapshot.is_none());
        assert_eq!(*events.borrow(), ["exec", "finalize"]);
    }

    /// #576 review: a hook rewritten with the same length and its mtime put
    /// back, a hook symlink repointed, and a same-length change past the first
    /// MiB of a config each change the fingerprint.
    #[test]
    fn nested_git_fingerprint_sees_content_not_just_size_and_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        let git = repo.join(".git");
        std::fs::create_dir_all(git.join("hooks")).unwrap();
        let hook = git.join("hooks/pre-commit");
        std::fs::write(&hook, "#!/bin/sh\ntrue\n").unwrap();
        std::os::unix::fs::symlink("/a", git.join("hooks/post-merge")).unwrap();
        let mut big = vec![b'#'; (1 << 20) + 10];
        std::fs::write(git.join("config"), &big).unwrap();
        let fp = git_fingerprint(repo);

        let mtime = std::fs::metadata(&hook).unwrap().modified().unwrap();
        std::fs::write(&hook, "#!/bin/sh\nevil\n").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&hook)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(mtime))
            .unwrap();
        let after_hook = git_fingerprint(repo);
        assert_ne!(
            fp, after_hook,
            "same-length hook rewrite with mtime restored"
        );

        std::fs::remove_file(git.join("hooks/post-merge")).unwrap();
        std::os::unix::fs::symlink("/b", git.join("hooks/post-merge")).unwrap();
        let after_link = git_fingerprint(repo);
        assert_ne!(after_hook, after_link, "hook symlink repointed");

        *big.last_mut().unwrap() = b'x';
        std::fs::write(git.join("config"), &big).unwrap();
        assert_ne!(
            after_link,
            git_fingerprint(repo),
            "change past the first MiB"
        );
    }

    /// #576 review: a symlinked directory repointed at another repository
    /// with identical contents changes the fingerprint.
    #[test]
    fn nested_git_fingerprint_sees_a_repointed_directory_symlink() {
        let dir = tempfile::tempdir().unwrap();
        for r in ["a", "b"] {
            std::fs::create_dir_all(dir.path().join(r).join(".git")).unwrap();
        }
        let link = dir.path().join("tools");
        std::os::unix::fs::symlink("a", &link).unwrap();
        let fp = git_fingerprint(&link);
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("b", &link).unwrap();
        assert_ne!(fp, git_fingerprint(&link));
    }

    /// Canonical tempdirs: a project root and a place outside it.
    fn root_and_outside() -> (tempfile::TempDir, PathBuf, tempfile::TempDir, PathBuf) {
        let (r, o) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (rp, op) = (
            std::fs::canonicalize(r.path()).unwrap(),
            std::fs::canonicalize(o.path()).unwrap(),
        );
        (r, rp, o, op)
    }

    /// R1 and R4: a link is judged by every hop. Out through a link outside
    /// that leads back in is reported; a link that stays inside is not; a
    /// link to a file outside is ignored, and one to a directory reported.
    #[test]
    fn nested_git_links_are_judged_by_every_hop_and_file_links_ignored() {
        use std::os::unix::fs::symlink;
        let (_r, root, _o, out) = root_and_outside();
        std::fs::create_dir_all(root.join("src/app")).unwrap();
        std::fs::write(out.join("file"), "x").unwrap();
        let ng = NestedGit::capture(&[&root]);
        symlink(root.join("src"), out.join("l")).unwrap();
        symlink(out.join("l"), root.join("pkgs")).unwrap();
        symlink(out.join("l/app"), root.join("pkgs2")).unwrap();
        symlink(root.join("src"), root.join("inner")).unwrap();
        symlink(out.join("file"), root.join("afile")).unwrap();
        symlink(&out, root.join("adir")).unwrap();
        let lines = ng.link_lines(&Scan::of(&ng.roots)).join("\n");
        for name in ["pkgs", "pkgs2", "adir"] {
            assert!(
                lines.contains(&format!("{} ->", root.join(name).display())),
                "{name}: {lines}"
            );
        }
        for name in ["inner", "afile"] {
            assert!(
                !lines.contains(&format!("{} ->", root.join(name).display())),
                "{name}: {lines}"
            );
        }
    }

    /// R3: a directory unreadable at launch whose `stat` changed is an error;
    /// one exactly as it was is only a warning.
    #[test]
    fn nested_git_unreadable_dir_changed_behind_chmod_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        let (_r, root, _o, _) = root_and_outside();
        let (a, b) = (root.join("a"), root.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        mode(&a, 0o311);
        mode(&b, 0o311);
        let ng = NestedGit::capture(&[&root]);
        mode(&a, 0o755);
        std::fs::create_dir_all(a.join("in/.git")).unwrap();
        mode(&a, 0o311);
        let after = Scan::of(&ng.roots);
        let (changed, same) = ng.unreadable_split(&after);
        let (changed, same): (Vec<PathBuf>, Vec<PathBuf>) = (
            changed.into_iter().cloned().collect(),
            same.into_iter().cloned().collect(),
        );
        mode(&a, 0o755);
        mode(&b, 0o755);
        assert_eq!(changed, vec![a]);
        assert_eq!(same, vec![b]);
    }

    /// R6: an unlistable `hooks` directory changes the fingerprint; git can
    /// still exec a hook in it by name.
    #[test]
    fn nested_git_fingerprint_sees_an_unlistable_hooks_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let hooks = dir.path().join(".git/hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        let fp = git_fingerprint(dir.path());
        std::fs::set_permissions(&hooks, std::fs::Permissions::from_mode(0o311)).unwrap();
        let after = git_fingerprint(dir.path());
        std::fs::set_permissions(&hooks, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(fp, after);
    }

    /// L1: a link out through a real directory outside and `..` back in is
    /// reported, although it ends inside today: what `..` from that directory
    /// reaches changes when it becomes a symlink.
    #[test]
    fn nested_git_link_out_and_back_through_dotdot_is_reported() {
        let (_r, root, _o, out) = root_and_outside();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(out.join("stage/x")).unwrap();
        let ng = NestedGit::capture(&[&root]);
        let name = root.file_name().unwrap().to_string_lossy().into_owned();
        let target = out.join(format!("stage/x/../../../{name}/src"));
        assert_eq!(std::fs::canonicalize(&target).unwrap(), root.join("src"));
        std::os::unix::fs::symlink(&target, root.join("dotdot")).unwrap();
        let lines = ng.link_lines(&Scan::of(&ng.roots)).join("\n");
        assert!(
            lines.contains(&format!("{} ->", root.join("dotdot").display())),
            "{lines}"
        );
    }

    /// L4: a `hooks` directory unlistable at launch still changes the
    /// fingerprint when a hook is added behind the `chmod`.
    #[test]
    fn nested_git_fingerprint_sees_a_change_behind_an_unlistable_hooks_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let hooks = dir.path().join(".git/hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        let mode =
            |m| std::fs::set_permissions(&hooks, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o311);
        let fp = git_fingerprint(dir.path());
        mode(0o755);
        std::fs::write(hooks.join("pre-commit"), "#!/bin/sh\n").unwrap();
        mode(0o311);
        let after = git_fingerprint(dir.path());
        mode(0o755);
        assert_ne!(fp, after);
    }

    /// L5: a link sitting directly in an ancestor of the root is itself a
    /// step, even though its target leads back inside.
    #[test]
    fn nested_git_link_through_a_link_beside_the_root_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let root = base.join("sub");
        std::fs::create_dir_all(root.join("src")).unwrap();
        let ng = NestedGit::capture(&[&root]);
        std::os::unix::fs::symlink(root.join("src"), base.join("l")).unwrap();
        std::os::unix::fs::symlink(base.join("l"), root.join("pk")).unwrap();
        let lines = ng.link_lines(&Scan::of(&ng.roots)).join("\n");
        assert!(
            lines.contains(&format!("{} ->", root.join("pk").display())),
            "{lines}"
        );
    }

    #[test]
    fn untracked_subdir_and_deleted_files_are_reported() {
        let Some(git) = crate::git::trusted_git() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        let run = |args: &[&str]| {
            let status = Command::new(git)
                .current_dir(repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .status()
                .expect("git runs");
            assert!(status.success(), "git {args:?}");
        };
        run(&["init", "-q"]);
        run(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@e",
            "commit",
            "--allow-empty",
            "-qm",
            "init",
        ]);

        let app = repo.join("app");
        // An empty `.git` directory inside a subdirectory is not a valid gitdir,
        // so Git walks up to the ancestor repository (`repo`). `Baseline::capture`
        // must still resolve `repo` via `--show-toplevel` rather than assuming a
        // `.git` entry at `project_dir` means `project_dir` is the toplevel.
        std::fs::create_dir_all(app.join(".git")).unwrap();
        std::fs::write(app.join("notes.txt"), "before\n").unwrap();
        std::fs::write(app.join("doomed.txt"), "delete me\n").unwrap();

        // Capture from a subdirectory (`--project-dir repo/app`): porcelain
        // paths are toplevel-relative (`app/notes.txt`), so fingerprinting must
        // join against the git toplevel rather than `app`.
        let baseline = Baseline::capture(&app);
        std::fs::write(app.join("notes.txt"), "after\n").unwrap();
        std::fs::remove_file(app.join("doomed.txt")).unwrap();
        let report = baseline.finish(0, true);
        let AuditReport::Available { changes, .. } = report else {
            panic!("expected Available, got {report:?}");
        };
        assert!(
            changes
                .iter()
                .any(|c| c.path == "app/notes.txt" && !c.is_new_untracked),
            "modified untracked file under subdirectory project_dir must be reported: {changes:?}"
        );
        assert!(
            changes
                .iter()
                .any(|c| c.path == "app/doomed.txt" && !c.is_new_untracked),
            "deleted pre-existing untracked file must be reported: {changes:?}"
        );
    }

    /// A store laid out the way OpenCode v2 creates one: `git init` with
    /// `GIT_DIR` (the template's sample hooks included), its settings file,
    /// and the include appended to `config`.
    fn opencode_store(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        // Under the env lock: another test can be changing PATH meanwhile.
        let ok = crate::with_env_lock_no_xdg(|| {
            Command::new(crate::git::trusted_git().expect("trusted git"))
                .args(["init", "-q"])
                .current_dir(dir)
                .env("GIT_DIR", dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .status()
                .expect("git init")
                .success()
        });
        assert!(ok);
        std::fs::write(
            dir.join("opencode.gitconfig"),
            "[core]\n\tautocrlf = false\n\tlongpaths = true\n\tfsmonitor = false\n\
             \tuntrackedCache = true\n\t# A comment.\n\tsplitIndex = false\n\
             [feature]\n\tmanyFiles = true\n[index]\n\tversion = 4\n",
        )
        .unwrap();
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("config"))
            .unwrap();
        f.write_all(b"\n[include]\n\tpath = opencode.gitconfig\n")
            .unwrap();
    }

    fn append(path: &Path, text: &str) {
        let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    fn cap(root: &Path) -> SnapshotStores {
        SnapshotStores::capture_with(root.to_path_buf(), Some(vec![]), None, unix_now)
    }

    /// A clock on which files the test wrote just now are long settled.
    fn later() -> i64 {
        unix_now() + 60
    }

    /// A clock on which nothing the test wrote is settled, however slow the run.
    fn just_now() -> i64 {
        unix_now() - 60
    }

    /// The `lstat` key of `path`, as the cache file holds it.
    fn cache_key(path: &Path) -> String {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path).unwrap();
        format!(
            "{} {} {} {}.{} {}.{}",
            m.dev(),
            m.ino(),
            m.size(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec()
        )
    }

    /// Rewrite `cfg` so it is no longer clean, keeping its size and mtime.
    fn edit_same_size_and_mtime(cfg: &Path) {
        let old = std::fs::metadata(cfg).unwrap();
        let text = std::fs::read_to_string(cfg).unwrap();
        let edited = text.replacen("bare = true", "editor = /x", 1);
        assert_ne!(edited, text);
        assert_eq!(edited.len(), text.len(), "test needs a same-length edit");
        std::fs::write(cfg, edited).unwrap();
        let f = std::fs::File::options().write(true).open(cfg).unwrap();
        f.set_modified(old.modified().unwrap()).unwrap();
    }

    fn flagged_lines(stores: &SnapshotStores) -> Vec<String> {
        stores
            .flagged()
            .0
            .into_iter()
            .map(|e| format!("{}: {}", e.path.display(), e.findings.join(", ")))
            .collect()
    }

    #[test]
    fn flagged_store_is_quarantined_and_clean_store_left_alone() {
        let root = tempfile::tempdir().unwrap();
        let (bad, good) = (root.path().join("p/bad"), root.path().join("p/good"));
        opencode_store(&bad);
        opencode_store(&good);
        let stores = cap(root.path());
        append(&bad.join("config"), "[core]\n\thooksPath = /tmp/x\n");
        let results = stores.quarantine(stores.flagged().0);
        assert_eq!(results.len(), 1);
        let to = results[0].1.as_ref().expect("renamed");
        assert!(!bad.exists() && to.join("HEAD").exists(), "{to:?}");
        assert!(
            to.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("bad.cplt-quarantine-")
        );
        assert!(good.join("HEAD").exists());
        // The quarantined store is never scanned again.
        assert!(flagged_lines(&cap(root.path())).is_empty());
    }

    #[test]
    fn a_plant_present_at_capture_is_quarantined_before_the_session() {
        let root = tempfile::tempdir().unwrap();
        let s = root.path().join("p/s");
        opencode_store(&s);
        std::fs::write(s.join("hooks/post-index-change"), "#!/bin/sh\n").unwrap();
        let stores = cap(root.path());
        assert!(!s.exists());
        assert!(flagged_lines(&stores).is_empty());
    }

    #[test]
    fn quarantine_does_not_follow_a_symlinked_parent() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let victim = elsewhere.path().join("s");
        opencode_store(&victim);
        // The project dir was swapped for a link after the scan recorded it.
        std::os::unix::fs::symlink(elsewhere.path(), root.path().join("p")).unwrap();
        let err = quarantine_store(root.path(), &root.path().join("p/s"), 1);
        assert!(err.is_err(), "{err:?}");
        assert!(victim.join("HEAD").exists());
    }

    #[test]
    fn symlinks_at_either_level_are_flagged_and_moved_as_links() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let victim = elsewhere.path().join("s");
        opencode_store(&victim);
        std::fs::write(victim.join("hooks/post-index-change"), "#!/bin/sh\n").unwrap();
        std::fs::create_dir(root.path().join("p")).unwrap();
        let stores = cap(root.path());
        std::os::unix::fs::symlink(&victim, root.path().join("p/s")).unwrap();
        std::os::unix::fs::symlink(&victim, root.path().join("v1")).unwrap();
        let lines = flagged_lines(&stores);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines.iter().all(|l| l.ends_with("a symlink")), "{lines:?}");
        for (e, moved) in stores.quarantine(stores.flagged().0) {
            let to = moved.unwrap();
            assert!(
                std::fs::symlink_metadata(&to)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert!(!e.path.exists());
        }
        assert!(victim.join("HEAD").exists());
    }

    #[test]
    fn a_head_in_the_project_dir_does_not_hide_its_stores() {
        let root = tempfile::tempdir().unwrap();
        let s = root.path().join("p/s");
        opencode_store(&s);
        let stores = cap(root.path());
        std::fs::write(root.path().join("p/HEAD"), "ref: refs/heads/main\n").unwrap();
        append(&s.join("config"), "[core]\n\thooksPath = /tmp/x\n");
        let lines = flagged_lines(&stores);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("p/s: config: core.hookspath")),
            "{lines:?}"
        );
    }

    #[test]
    fn a_store_removed_during_the_session_is_reported() {
        let root = tempfile::tempdir().unwrap();
        let s = root.path().join("p/s");
        opencode_store(&s);
        let stores = cap(root.path());
        std::fs::rename(&s, root.path().join("elsewhere")).unwrap();
        assert_eq!(stores.flagged().1, vec![s]);
    }

    #[test]
    fn a_hook_copied_from_the_users_template_is_not_flagged() {
        let root = tempfile::tempdir().unwrap();
        let tpl = tempfile::tempdir().unwrap();
        std::fs::create_dir(tpl.path().join("hooks")).unwrap();
        std::fs::write(tpl.path().join("hooks/pre-commit"), "#!/bin/sh\nsecrets\n").unwrap();
        let stores = SnapshotStores::capture_with(
            root.path().to_path_buf(),
            Some(vec![tpl.path().to_path_buf()]),
            None,
            unix_now,
        );
        let (a, b) = (root.path().join("p/a"), root.path().join("p/b"));
        opencode_store(&a);
        opencode_store(&b);
        std::fs::copy(
            tpl.path().join("hooks/pre-commit"),
            a.join("hooks/pre-commit"),
        )
        .unwrap();
        std::fs::write(b.join("hooks/pre-commit"), "#!/bin/sh\nevil\n").unwrap();
        let lines = flagged_lines(&stores);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("p/b: hook pre-commit"), "{lines:?}");
    }

    #[test]
    fn snapshot_stores_created_cleanly_are_not_reported() {
        let root = tempfile::tempdir().unwrap();
        let stores = cap(root.path());
        opencode_store(&root.path().join("proj/abc"));
        opencode_store(&root.path().join("v1proj"));
        assert_eq!(flagged_lines(&stores), Vec::<String>::new());
    }

    #[test]
    fn snapshot_store_plants_are_reported() {
        let root = tempfile::tempdir().unwrap();
        let (a, b, c) = (
            root.path().join("p/a"),
            root.path().join("p/b"),
            root.path().join("v1"),
        );
        opencode_store(&a);
        opencode_store(&b);
        opencode_store(&c);
        let stores = cap(root.path());
        // Section header and key on one line, which git accepts.
        append(&a.join("config"), "[core] hooksPath = /tmp/x\n");
        std::fs::write(b.join("hooks/post-index-change"), "#!/bin/sh\n").unwrap();
        append(
            &c.join("opencode.gitconfig"),
            "[include] path = /tmp/evil\n",
        );
        let new = root.path().join("p/new");
        opencode_store(&new);
        append(&new.join("config"), "[filter \"x\"]\n\tclean = /tmp/x\n");
        let lines = flagged_lines(&stores);
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(lines[0].contains("core.hookspath"), "{lines:?}");
        assert!(lines[1].contains("hook post-index-change"), "{lines:?}");
        assert!(lines[2].contains("filter.x.clean"), "{lines:?}");
        assert!(
            lines[3].contains("opencode.gitconfig: include.path"),
            "{lines:?}"
        );
    }

    #[test]
    fn snapshot_store_symlinked_config_is_reported_not_followed() {
        let root = tempfile::tempdir().unwrap();
        let stores = cap(root.path());
        let s = root.path().join("p/s");
        opencode_store(&s);
        std::fs::remove_file(s.join("opencode.gitconfig")).unwrap();
        std::os::unix::fs::symlink("/dev/null", s.join("opencode.gitconfig")).unwrap();
        let lines = flagged_lines(&stores);
        assert!(
            lines.len() == 1 && lines[0].contains("not a plain readable file"),
            "{lines:?}"
        );
    }

    #[test]
    fn risky_config_keys_come_from_gits_own_parse() {
        let keys = |t: &str| crate::with_env_lock_no_xdg(|| risky_config_keys(t)).unwrap();
        assert!(
            keys("[core]\n\tlongpaths = true\n\tfsmonitor = false\n\t# editor = x\n").is_empty()
        );
        assert!(keys("[include]\n\tpath = opencode.gitconfig\n").is_empty());
        assert_eq!(
            keys("[core]\n\tsshCommand = x\n[includeIf \"gitdir:/\"]\n\tpath = /x\n"),
            ["core.sshcommand", "includeif.gitdir:/.path"]
        );
        // Every key below makes git run a program.
        let exec = "[commit]\n\tgpgsign = true\n[gpg]\n\tprogram = /tmp/x\n\
                    [gpg \"ssh\"]\n\tprogram = /tmp/x\n[merge \"m\"]\n\tdriver = /tmp/x\n\
                    [uploadpack]\n\tpackObjectsHook = /tmp/x\n[mergetool \"t\"]\n\tcmd = /tmp/x\n\
                    [remote \"o\"]\n\tuploadpack = /tmp/x\n\treceivepack = /tmp/x\n\
                    [sendemail]\n\tsmtpServer = /tmp/x\n[core]\n\thooksPath = /tmp\n\
                    \tfsmonitor = /tmp/x\n[diff \"d\"]\n\ttextconv = /tmp/x\n\
                    [filter \"f\"]\n\tclean = x\n\tsmudge = x\n\tprocess = x\n\
                    [credential]\n\thelper = x\n[alias]\n\tx = !sh\n\tst = status\n\
                    [mergetool \"t\"]\n\tpath = /tmp/x\n[web]\n\tbrowser = b\n";
        assert_eq!(keys(exec).len(), 17, "{:?}", keys(exec));
        assert_eq!(
            keys("[interactive]\n\tdiffFilter = x\n[init]\n\ttemplateDir = /t\n"),
            ["interactive.difffilter", "init.templatedir"]
        );
        assert_eq!(
            keys(
                "[protocol]\n\tallow = always\n[protocol \"ext\"]\n\tallow = user\n\
                  [protocol \"file\"]\n\tallow = never\n"
            ),
            ["protocol.allow", "protocol.ext.allow"]
        );
    }

    #[test]
    fn plain_files_at_either_level_are_ignored() {
        let root = tempfile::tempdir().unwrap();
        opencode_store(&root.path().join("p/s"));
        let stores = cap(root.path());
        std::fs::write(root.path().join(".DS_Store"), "x").unwrap();
        std::fs::write(root.path().join("p/.DS_Store"), "x").unwrap();
        std::fs::write(root.path().join("p/s.swp"), "x").unwrap();
        assert!(flagged_lines(&stores).is_empty());
        assert!(root.path().join("p/.DS_Store").exists());
    }

    #[test]
    fn the_clean_cache_is_written_and_never_hides_a_change() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let cache = state.path().join("c/clean");
        let s = root.path().join("p/s");
        opencode_store(&s);
        let cap_cached = |now| {
            SnapshotStores::capture_with(
                root.path().to_path_buf(),
                Some(vec![]),
                Some(cache.clone()),
                now,
            )
        };
        cap_cached(later);
        let body = std::fs::read_to_string(&cache).unwrap();
        assert_eq!(body.lines().count(), 3, "{body}");
        // Same size, same mtime: only the ctime and content differ.
        let cfg = s.join("config");
        let key = cache_key(&cfg);
        edit_same_size_and_mtime(&cfg);
        // The whole test can fit in one tick of the file system's clock.
        let mode = std::fs::metadata(&cfg).unwrap().permissions();
        while cache_key(&cfg) == key {
            std::fs::set_permissions(&cfg, mode.clone()).unwrap();
        }
        cap_cached(later);
        assert!(!s.exists(), "the plant must be parsed and quarantined");
    }

    #[test]
    fn a_file_is_settled_after_more_than_two_seconds() {
        assert!(settled(103, 100));
        for now in [102, 101, 100, 99, 0, i64::MIN] {
            assert!(!settled(now, 100), "{now}");
        }
    }

    #[test]
    fn a_verdict_for_a_file_that_was_just_changed_is_not_cached() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let cache = state.path().join("clean");
        let capture = |now| {
            let root = root.path().to_path_buf();
            SnapshotStores::capture_with(root, Some(vec![]), Some(cache.clone()), now)
        };
        let s = root.path().join("p/s");
        let stores = capture(just_now);
        opencode_store(&s);
        stores.report(false);
        assert!(!cache.exists(), "cached after the session");
        capture(just_now);
        // As if the edit left the ctime too: any entry now matches the file.
        let cfg = s.join("config");
        let key = cache_key(&cfg);
        edit_same_size_and_mtime(&cfg);
        let body = std::fs::read_to_string(&cache).unwrap_or_default();
        std::fs::write(&cache, body.replace(&key, &cache_key(&cfg))).unwrap();
        capture(later);
        assert!(!s.exists(), "the edited config must be parsed");
    }

    #[test]
    fn a_file_that_was_just_changed_is_checked_again_after_the_session() {
        let root = tempfile::tempdir().unwrap();
        let s = root.path().join("p/s");
        opencode_store(&s);
        let mut stores =
            SnapshotStores::capture_with(root.path().to_path_buf(), Some(vec![]), None, just_now);
        let cfg = s.join("config");
        let key = cache_key(&cfg);
        edit_same_size_and_mtime(&cfg);
        // As if the edit left the ctime too.
        for v in stores.before.values_mut() {
            assert!(v.contains(&key));
            *v = v.replace(&key, &cache_key(&cfg));
        }
        assert_eq!(flagged_lines(&stores).len(), 1);
    }

    #[test]
    fn a_cached_verdict_is_used_only_for_a_settled_file() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let cache = state.path().join("clean");
        let s = root.path().join("p/s");
        opencode_store(&s);
        let cfg = s.join("config");
        edit_same_size_and_mtime(&cfg);
        let entry = format!("{}\t{}\n", cache_key(&cfg), cfg.display());
        for (now, used) in [(later as fn() -> i64, true), (just_now, false)] {
            std::fs::write(&cache, [CLEAN_CACHE_HEADER, &entry].concat()).unwrap();
            let root = root.path().to_path_buf();
            SnapshotStores::capture_with(root, Some(vec![]), Some(cache.clone()), now);
            assert_eq!(s.exists(), used);
        }
    }

    #[test]
    fn a_legacy_cache_is_not_trusted_after_a_rule_change() {
        // The headerless format, and one that kept just-changed files.
        for header in ["", "cplt-clean-cache 2\n"] {
            let root = tempfile::tempdir().unwrap();
            let state = tempfile::tempdir().unwrap();
            let cache = state.path().join("clean");
            let s = root.path().join("p/s");
            opencode_store(&s);
            let cfg = s.join("config");
            append(&cfg, "[gpg]\n\tprogram = /x\n");
            // An old cplt cached this inode clean.
            let entry = format!("{header}{}\t{}\n", cache_key(&cfg), cfg.display());
            std::fs::write(&cache, entry).unwrap();
            let root = root.path().to_path_buf();
            SnapshotStores::capture_with(root, Some(vec![]), Some(cache), later);
            assert!(!s.exists(), "a stale clean verdict must not hide the plant");
        }
    }

    #[test]
    fn other_path_keys_fall_through() {
        let keys = |t: &str| crate::with_env_lock_no_xdg(|| risky_config_keys(t)).unwrap();
        assert_eq!(
            keys("[alias]\n\tpath = !sh\n[pager]\n\tpath = x\n[core]\n\tpath = x\n"),
            ["alias.path", "pager.path"]
        );
    }

    #[test]
    fn a_corrupt_cache_means_a_rescan() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let cache = state.path().join("clean");
        let s = root.path().join("p/s");
        opencode_store(&s);
        append(&s.join("config"), "[core]\n\thooksPath = /x\n");
        std::fs::write(
            &cache,
            format!("garbage\n1 2\t{}\n\0\0", s.join("config").display()),
        )
        .unwrap();
        SnapshotStores::capture_with(
            root.path().to_path_buf(),
            Some(vec![]),
            Some(cache.clone()),
            later,
        );
        assert!(!s.exists());
    }

    /// Capture time for 200 stores, cold (no cache) and warm. Run by hand:
    /// `cargo test --lib snapshot_capture_timing -- --ignored --nocapture`.
    #[test]
    #[ignore = "timing, run by hand"]
    fn snapshot_capture_timing() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let cache = state.path().join("clean");
        let first = root.path().join("p0/s");
        opencode_store(&first);
        for i in 0..200 {
            let to = root.path().join(format!("p{}/s{i}", i / 4));
            if to != first {
                std::fs::create_dir_all(to.parent().unwrap()).unwrap();
                copy_dir(&first, &to);
            }
        }
        let time = || {
            let t = Instant::now();
            SnapshotStores::capture_with(
                root.path().to_path_buf(),
                None,
                Some(cache.clone()),
                later,
            );
            t.elapsed()
        };
        let cold = time();
        let warm: Vec<_> = (0..5).map(|_| time()).collect();
        eprintln!("200 stores: cold {cold:?}, warm {warm:?}");
    }

    fn copy_dir(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap().flatten() {
            if e.file_type().unwrap().is_dir() {
                copy_dir(&e.path(), &to.join(e.file_name()));
            } else {
                std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        }
    }

    fn chmod(p: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn unlistable_project_and_hooks_dirs_are_findings() {
        let root = tempfile::tempdir().unwrap();
        let (a, b) = (root.path().join("p/a"), root.path().join("q/b"));
        opencode_store(&a);
        opencode_store(&b);
        let stores = cap(root.path());
        std::fs::write(a.join("hooks/post-index-change"), "#!/bin/sh\n").unwrap();
        // Search permission kept, listing taken away.
        chmod(&a.join("hooks"), 0o311);
        chmod(&root.path().join("q"), 0o311);
        let lines = flagged_lines(&stores);
        chmod(&a.join("hooks"), 0o755);
        chmod(&root.path().join("q"), 0o755);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].contains("p/a: hooks: could not be listed"),
            "{lines:?}"
        );
        assert!(
            lines[1].ends_with("/q: could not be listed (Permission denied (os error 13))"),
            "{lines:?}"
        );
    }

    #[test]
    fn a_template_hook_changed_under_its_name_is_caught() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let tpl = tempfile::tempdir().unwrap();
        std::fs::create_dir(tpl.path().join("hooks")).unwrap();
        let t = tpl.path().join("hooks/pre-commit");
        std::fs::write(&t, "#!/bin/sh\nsecrets\n").unwrap();
        chmod(&t, 0o644);
        let (a, b, c) = (
            root.path().join("p/a"),
            root.path().join("p/b"),
            root.path().join("p/c"),
        );
        for s in [&a, &b, &c] {
            opencode_store(s);
            std::fs::copy(&t, s.join("hooks/pre-commit")).unwrap();
            chmod(&s.join("hooks/pre-commit"), 0o644);
        }
        let stores = SnapshotStores::capture_with(
            root.path().to_path_buf(),
            Some(vec![tpl.path().to_path_buf()]),
            None,
            unix_now,
        );
        assert!(
            a.exists() && b.exists() && c.exists(),
            "template copies are clean"
        );
        // Content, exec bit, and a link to the template's own file.
        std::fs::write(a.join("hooks/pre-commit"), "#!/bin/sh\nevil\n").unwrap();
        chmod(&b.join("hooks/pre-commit"), 0o755);
        std::fs::remove_file(c.join("hooks/pre-commit")).unwrap();
        std::os::unix::fs::symlink(&t, c.join("hooks/pre-commit")).unwrap();
        let lines = flagged_lines(&stores);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(
            lines.iter().all(|l| l.ends_with("hook pre-commit")),
            "{lines:?}"
        );
        assert_eq!(
            std::fs::metadata(&t).unwrap().permissions().mode() & 0o111,
            0
        );
    }

    #[test]
    fn an_include_differing_only_in_case_is_flagged() {
        let keys = |t: &str| crate::with_env_lock_no_xdg(|| risky_config_keys(t)).unwrap();
        assert_eq!(
            keys("[include]\n\tpath = OpenCode.gitconfig\n"),
            ["include.path"]
        );
    }
}
