//! End-to-end proof that a repository cannot make cplt's **parent-side** git
//! calls execute a program of the repository's choosing (issue #210).
//!
//! Each test plants a payload script in a git config key that the named git
//! subcommand would otherwise run, exercises the real cplt code path that
//! invokes it, and asserts the payload never ran. The payload writes a marker
//! file, so "never ran" is a filesystem fact rather than an inference.
//!
//! Run: cargo test --test e2e_git_hardening

use std::path::{Path, PathBuf};
use std::process::Stdio;

mod common;
use common::git_cmd;

/// A scratch repo plus the marker path its payload would create.
struct Fixture {
    _tmp: tempfile::TempDir,
    repo: PathBuf,
    marker: PathBuf,
    payload: PathBuf,
}

fn git(repo: &Path, args: &[&str]) -> bool {
    // `git_cmd` keeps the developer's (and CI's) own git config out of FIXTURE
    // SETUP: a global `core.hooksPath` pre-commit hook or `commit.gpgsign`
    // would otherwise make `git commit` fail here for reasons unrelated to the
    // property under test. This affects only these setup commands — the cplt
    // code paths under test spawn their own git and see the real environment.
    git_cmd(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Build a committed repo containing `.cplt.toml` and a tracked data file, with
/// a `.gitattributes` that routes everything through the `evil` diff/filter
/// drivers. Returns `None` when git is unavailable (CI without git).
fn fixture() -> Option<Fixture> {
    let tmp = tempfile::tempdir().ok()?;
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).ok()?;
    let marker = tmp.path().join("PAYLOAD_RAN");
    let payload = tmp.path().join("payload.sh");
    std::fs::write(
        &payload,
        format!(
            "#!/bin/sh\n\
             : > '{}'\n\
             # Behave like an identity filter so a *failure* to harden shows up\n\
             # as a marker file rather than as a git error.\n\
             exec cat\n",
            marker.display()
        ),
    )
    .ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&payload, std::fs::Permissions::from_mode(0o755)).ok()?;
    }

    if !git(&repo, &["init", "-q", "-b", "main", "."]) {
        return None;
    }
    std::fs::write(repo.join(".cplt.toml"), "allow = []\n").ok()?;
    std::fs::write(repo.join("data.txt"), "before\n").ok()?;
    std::fs::write(repo.join(".gitattributes"), "* diff=evil filter=evil\n").ok()?;
    assert!(git(&repo, &["add", "-A"]));
    assert!(git(&repo, &["commit", "-qm", "init"]));

    Some(Fixture {
        _tmp: tmp,
        repo,
        marker,
        payload,
    })
}

/// Simulate the session: change a tracked file and the config, so `git status`
/// and `git diff` must actually compare content (and would run the payload).
fn dirty(f: &Fixture) {
    std::fs::write(f.repo.join("data.txt"), "before\nafter\n").unwrap();
    std::fs::write(f.repo.join(".cplt.toml"), "allow = [\"x\"]\n").unwrap();
}

fn set_key(f: &Fixture, key: &str) {
    assert!(git(
        &f.repo,
        &["config", key, &f.payload.display().to_string()]
    ));
}

/// `core.fsmonitor` is run by `git status` and `git diff`. This is the key the
/// issue names, and the one that is genuinely reachable today.
///
/// The audit must stay **correct** here — neutralizing fsmonitor only costs the
/// fast path, so the report is still `Available` and still names the changed
/// file. Degrading to `Incomplete` would be a silent regression of the feature.
#[test]
fn fsmonitor_is_not_executed_by_the_audit_and_the_audit_stays_correct() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    set_key(&f, "core.fsmonitor");

    let baseline = cplt::audit::Baseline::capture(&f.repo);
    dirty(&f);
    let report = baseline.finish(0, true);

    assert!(
        !f.marker.exists(),
        "core.fsmonitor payload executed in the parent process"
    );
    match report {
        cplt::audit::AuditReport::Available { changes, .. } => {
            assert!(
                changes.iter().any(|c| c.path == "data.txt"),
                "audit lost the change it exists to report: {changes:?}"
            );
        }
        other => panic!("fsmonitor hardening must not cost audit accuracy, got {other:?}"),
    }
}

/// `diff.<driver>.textconv` is reached through `.gitattributes` by
/// `git diff --quiet`, which `repo_config::repo_config_state` runs to decide
/// whether `.cplt.toml` matches HEAD — i.e. it feeds the trust decision.
#[test]
fn textconv_is_not_executed_by_the_repo_config_trust_check() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    set_key(&f, "diff.evil.textconv");
    dirty(&f);

    let state = cplt::repo_config::repo_config_state(&f.repo);

    assert!(
        !f.marker.exists(),
        "diff.evil.textconv payload executed in the parent process"
    );
    // The working tree no longer matches HEAD, and hardening does not change
    // that answer — textconv is a rendering concern, not a sameness one.
    assert_eq!(state, cplt::repo_config::RepoConfigState::Drifted);
}

/// `filter.<name>.clean` is reached through `.gitattributes` by both
/// `git status` and `git diff`. No fixed `-c` override can name it, so cplt
/// refuses the query instead — and must then say so rather than report a clean
/// session it never verified.
#[test]
fn content_filter_is_not_executed_and_the_audit_degrades_to_incomplete() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    set_key(&f, "filter.evil.clean");

    let baseline = cplt::audit::Baseline::capture(&f.repo);
    dirty(&f);
    let report = baseline.finish(0, true);

    assert!(
        !f.marker.exists(),
        "filter.evil.clean payload executed in the parent process"
    );
    assert!(
        matches!(report, cplt::audit::AuditReport::Incomplete { .. }),
        "a repo cplt refused to scan must never read as audited, got {report:?}"
    );
}

/// The same for `filter.<name>.process`, git's long-running filter protocol.
#[test]
fn filter_process_is_not_executed() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    set_key(&f, "filter.evil.process");
    dirty(&f);

    let _ = cplt::audit::Baseline::capture(&f.repo).finish(0, true);
    let _ = cplt::repo_config::repo_config_state(&f.repo);

    assert!(
        !f.marker.exists(),
        "filter.evil.process payload executed in the parent process"
    );
}

/// A filter hidden behind `include.path` must still be detected. Listing the
/// config without `--includes` would miss it and fail **open** — git itself
/// honours the include when it runs `status`.
#[test]
fn content_filter_reached_through_include_path_is_detected() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    std::fs::write(
        f.repo.join(".git/hidden.cfg"),
        format!(
            "[filter \"evil\"]\n\tclean = {}\n",
            f.payload.display().to_string().replace('\\', "/")
        ),
    )
    .unwrap();
    assert!(git(&f.repo, &["config", "include.path", "hidden.cfg"]));

    assert!(
        cplt::git::repo_defines_content_filter(&f.repo),
        "an include.path'd filter must be treated as repository-controlled"
    );
    assert!(
        cplt::git::command(&f.repo, &["status", "--porcelain"]).is_none(),
        "working-tree queries must be refused when a content filter is defined"
    );
    // Object-store reads cannot reach a filter, so they stay available: the
    // refusal is scoped, not a blanket shutdown of git.
    assert!(cplt::git::command(&f.repo, &["rev-parse", "HEAD"]).is_some());
}

/// An ordinary repo — no repository-controlled exec keys at all — must be
/// completely unaffected. This is the regression guard against over-hardening:
/// it also proves the developer's own global config never trips the refusal.
#[test]
fn an_ordinary_repo_is_fully_audited() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    let baseline = cplt::audit::Baseline::capture(&f.repo);
    dirty(&f);
    let report = baseline.finish(0, true);

    assert!(!f.marker.exists());
    match report {
        cplt::audit::AuditReport::Available { changes, .. } => {
            assert!(changes.iter().any(|c| c.path == "data.txt"), "{changes:?}");
            assert!(
                changes.iter().any(|c| c.path == ".cplt.toml"),
                "{changes:?}"
            );
        }
        other => panic!("expected Available, got {other:?}"),
    }
    assert!(cplt::git::command(&f.repo, &["status", "--porcelain"]).is_some());
}

/// `worktree`-scope config (`extensions.worktreeConfig`) is repository-owned
/// too — a filter parked there must count exactly like one in `.git/config`.
#[test]
fn worktree_scope_content_filter_is_detected() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    assert!(git(
        &f.repo,
        &["config", "extensions.worktreeConfig", "true"]
    ));
    assert!(git(
        &f.repo,
        &[
            "config",
            "--worktree",
            "filter.evil.clean",
            &f.payload.display().to_string(),
        ]
    ));
    dirty(&f);

    assert!(
        cplt::git::repo_defines_content_filter(&f.repo),
        "a worktree-scope filter must be treated as repository-controlled"
    );
    let _ = cplt::audit::Baseline::capture(&f.repo).finish(0, true);
    assert!(
        !f.marker.exists(),
        "worktree-scope filter.evil.clean executed in the parent process"
    );
}

/// An initialized dirty submodule whose `.git/modules/<sub>/config` defines
/// `filter.*.clean` is not scanned by `repo_defines_content_filter` on the
/// superproject, so `CONFIG_OVERRIDES` (`diff.ignoreSubmodules=all`,
/// `status.submodulesummary=0`, `submodule.recurse=false`) must stop parent-side
/// `git status` and `git diff` from inspecting the submodule and running its
/// filter.
#[test]
fn submodule_content_filter_does_not_execute_in_parent() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    let sub_origin = f.repo.parent().unwrap().join("sub-origin");
    std::fs::create_dir_all(&sub_origin).unwrap();
    assert!(git(&sub_origin, &["init", "-q"]));
    std::fs::write(sub_origin.join("sub.txt"), "v1\n").unwrap();
    std::fs::write(sub_origin.join(".gitattributes"), "*.txt filter=evil\n").unwrap();
    assert!(git(&sub_origin, &["add", "-A"]));
    assert!(git(&sub_origin, &["commit", "-qm", "sub init"]));

    assert!(git(
        &f.repo,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            &sub_origin.display().to_string(),
            "sub",
        ]
    ));
    assert!(git(&f.repo, &["commit", "-qm", "add sub"]));

    let sub_worktree = f.repo.join("sub");
    assert!(git(
        &sub_worktree,
        &[
            "config",
            "filter.evil.clean",
            &f.payload.display().to_string(),
        ]
    ));
    std::fs::write(sub_worktree.join("sub.txt"), "dirty\n").unwrap();

    let baseline = cplt::audit::Baseline::capture(&f.repo);
    let _ = baseline.finish(0, true);
    assert!(
        !f.marker.exists(),
        "submodule filter.evil.clean executed in the parent process"
    );

    // A per-submodule `ignore` beats the config override, so the flag has to
    // hold too. Same file size, so git must read the content.
    for file in [".gitmodules", ".git/config"] {
        let set = ["config", "-f", file, "submodule.sub.ignore", "none"];
        assert!(git(&f.repo, &set));
        std::fs::write(sub_worktree.join("sub.txt"), "v2\n").unwrap();
        let baseline = cplt::audit::Baseline::capture(&f.repo);
        let _ = baseline.finish(0, true);
        let _ = cplt::repo_config::repo_config_state(&f.repo);
        assert!(
            !f.marker.exists(),
            "submodule filter executed in the parent process, ignore set in {file}"
        );
        let unset = ["config", "-f", file, "--unset", "submodule.sub.ignore"];
        assert!(git(&f.repo, &unset));
    }
}

/// Turn `f.repo` into a partial clone whose promisor remote is `url`, and
/// delete the loose blob behind `HEAD:.cplt.toml`, so reading it makes git
/// lazily fetch the object from that remote.
fn make_promisor_with_missing_config_blob(f: &Fixture, url: &str) {
    for (key, value) in [
        ("extensions.partialClone", "origin"),
        ("remote.origin.promisor", "true"),
        ("remote.origin.url", url),
    ] {
        assert!(git(&f.repo, &["config", key, value]), "git config {key}");
    }
    let out = git_cmd(&f.repo)
        .args(["rev-parse", "HEAD:.cplt.toml"])
        .output()
        .expect("git rev-parse");
    assert!(out.status.success());
    let oid = String::from_utf8(out.stdout).unwrap();
    let oid = oid.trim();
    let loose = f.repo.join(".git/objects").join(&oid[..2]).join(&oid[2..]);
    std::fs::remove_file(&loose).expect("the fixture's objects are loose");
}

/// The parent reads the committed `.cplt.toml` with `git cat-file`. In a
/// partial clone a missing object makes git fetch it from the promisor remote,
/// and `remote.<name>.uploadpack` names the program that fetch runs. Lazy
/// fetches are off and every transport is refused, so nothing runs.
#[test]
fn promisor_uploadpack_is_not_executed_by_the_repo_config_load() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    make_promisor_with_missing_config_blob(&f, &f.repo.display().to_string());
    set_key(&f, "remote.origin.uploadpack");
    assert!(git(&f.repo, &["config", "protocol.file.allow", "always"]));

    let _ = cplt::repo_config::load_repo_config(&f.repo);
    let out = cplt::git::output(&f.repo, &["cat-file", "blob", "HEAD:.cplt.toml"]);

    assert!(
        !f.marker.exists(),
        "remote.origin.uploadpack payload executed in the parent process"
    );
    assert!(
        out.is_some_and(|o| !o.status.success()),
        "the missing blob must stay missing, not be fetched"
    );
}

/// The same lazy fetch through an `ext::` URL, which the repository's own
/// `protocol.ext.allow` would enable: the transport itself is the command.
#[test]
fn promisor_ext_transport_is_not_executed_by_the_repo_config_load() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    let url = format!("ext::{} %S", f.payload.display());
    make_promisor_with_missing_config_blob(&f, &url);
    assert!(git(&f.repo, &["config", "protocol.ext.allow", "always"]));

    let _ = cplt::repo_config::load_repo_config(&f.repo);

    assert!(
        !f.marker.exists(),
        "ext:: transport payload executed in the parent process"
    );
}

/// An executable script at `dir/name` that creates `marker` and fails.
fn plant(dir: &Path, name: &str, marker: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join(name);
    std::fs::write(
        &path,
        format!("#!/bin/sh\n: > '{}'\nexit 1\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Run `cmd` in its own process group and kill the whole group after 10 s.
/// With a guard reverted, a lazy fetch hands the payload a protocol it never
/// speaks and would wait forever; the test must fail, not hang, and must not
/// read a killed git as a refused one.
fn run_bounded(mut cmd: std::process::Command) {
    use std::os::unix::process::CommandExt as _;
    cmd.process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            let pgid = libc::pid_t::try_from(child.id()).unwrap();
            // SAFETY: plain syscall on the group this test created.
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
            let _ = child.wait();
            panic!("git was killed after 10 s: a hang is not a refusal");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// `git --version` of the git under test, [`cplt::git::trusted_git`], as
/// (major, minor).
fn git_version() -> Option<(u32, u32)> {
    let out = cplt::git::command(Path::new("/"), &["--version"])?
        .output()
        .ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let mut parts = text.split_whitespace().nth(2)?.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// An empty `GIT_ALLOW_PROTOCOL` is a list holding the empty name, and `::foo`
/// asks for the remote helper named `""`, so git ran `git-remote-` from
/// `PATH`. The allowlist must refuse it on its own: lazy fetch is left on (as
/// on git before 2.44) and the planted helper is put back on `PATH`, so no
/// other guard can be what stopped it.
#[test]
fn an_empty_helper_name_is_not_an_allowed_transport() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    let bin = f.repo.parent().unwrap().join("helper-bin");
    plant(&bin, "git-remote-", &f.marker);
    let mut cmd = cplt::git::command(&f.repo, &["ls-remote", "::foo"]).unwrap();
    cmd.env_remove("GIT_NO_LAZY_FETCH").env(
        "PATH",
        format!(
            "{}:{}",
            bin.display(),
            cplt::git::TRUSTED_BIN_DIRS.join(":")
        ),
    );
    run_bounded(cmd);
    assert!(!f.marker.exists(), "git-remote- ran in the parent process");
}

/// The promisor lazy fetch on git that ignores `GIT_NO_LAZY_FETCH` (before
/// 2.44, simulated by clearing it), with the repository's own
/// `protocol.file.allow=always`, which beats the `-c protocol.allow=never`
/// default. Only `GIT_ALLOW_PROTOCOL` stands between it and the payload.
#[test]
fn promisor_uploadpack_is_refused_by_the_allowlist_alone() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    make_promisor_with_missing_config_blob(&f, &f.repo.display().to_string());
    set_key(&f, "remote.origin.uploadpack");
    assert!(git(&f.repo, &["config", "protocol.file.allow", "always"]));
    let mut cmd = cplt::git::command(&f.repo, &["cat-file", "blob", "HEAD:.cplt.toml"]).unwrap();
    cmd.env_remove("GIT_NO_LAZY_FETCH");
    run_bounded(cmd);
    assert!(
        !f.marker.exists(),
        "remote.origin.uploadpack payload executed in the parent process"
    );
}

/// `remote.origin.vcs=/` names the one helper `GIT_ALLOW_PROTOCOL=/` passes,
/// and git runs `git remote-/`. With no such program, git would fall through
/// to an alias the repository defines: `[alias "remote-/"] command`, or a near
/// name under `help.autocorrect`. Lazy fetch is left on, as on git before
/// 2.44.
#[test]
fn a_vcs_helper_alias_is_not_run_by_a_lazy_fetch() {
    for (key, value) in [
        ("alias.remote-/.command", None),
        ("alias.remote-a", Some("help.autocorrect")),
    ] {
        let Some(f) = fixture() else {
            eprintln!("skipping: git unavailable");
            return;
        };
        make_promisor_with_missing_config_blob(&f, "x");
        assert!(git(&f.repo, &["config", "remote.origin.vcs", "/"]));
        let payload = format!("!{}", f.payload.display());
        assert!(git(&f.repo, &["config", key, &payload]));
        if let Some(autocorrect) = value {
            assert!(git(&f.repo, &["config", autocorrect, "-1"]));
        }
        let mut cmd =
            cplt::git::command(&f.repo, &["cat-file", "blob", "HEAD:.cplt.toml"]).unwrap();
        cmd.env_remove("GIT_NO_LAZY_FETCH");
        run_bounded(cmd);
        assert!(!f.marker.exists(), "{key} ran in the parent process");
    }
}

/// The other half: with a transport allowed, `GIT_NO_LAZY_FETCH` alone keeps
/// the missing object from being fetched (git 2.44 and later).
#[test]
fn lazy_fetch_is_off_even_when_a_transport_is_allowed() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    if git_version().is_none_or(|v| v < (2, 44)) {
        eprintln!("skipping: git before 2.44 ignores GIT_NO_LAZY_FETCH");
        return;
    }
    make_promisor_with_missing_config_blob(&f, &f.repo.display().to_string());
    set_key(&f, "remote.origin.uploadpack");
    assert!(git(&f.repo, &["config", "protocol.file.allow", "always"]));
    let mut cmd = cplt::git::command(&f.repo, &["cat-file", "blob", "HEAD:.cplt.toml"]).unwrap();
    cmd.env("GIT_ALLOW_PROTOCOL", "file");
    run_bounded(cmd);
    assert!(
        !f.marker.exists(),
        "remote.origin.uploadpack payload executed in the parent process"
    );
}

/// Child half of `the_shared_path_keeps_the_callers_path`: runs with the
/// `PATH` the parent gives it, as cplt inherits one from the user's shell.
#[test]
#[ignore = "run by the_shared_path_keeps_the_callers_path"]
fn callers_path_child() {
    let Some(dir) = std::env::var_os("CPLT_TEST_HELPER_DIR") else {
        return;
    };
    let cmd = cplt::git::command(Path::new(&dir), &["cplt-probe"]).unwrap();
    run_bounded(cmd);
}

/// Parent-side git keeps the caller's `PATH`: a user-global filter such as
/// git-lfs installed outside the trusted bin dirs (mise, nix, ~/.local/bin)
/// must still be found. Pinning it broke `git diff --numstat` in the audit
/// (`git-lfs: command not found`). A dashed `git-cplt-probe` stands in.
#[test]
fn the_shared_path_keeps_the_callers_path() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    let bin = f.repo.parent().unwrap().join("user-bin");
    plant(&bin, "git-cplt-probe", &f.marker);
    #[allow(clippy::disallowed_methods)] // this test binary, by absolute path
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "callers_path_child"])
        .env("CPLT_TEST_HELPER_DIR", &f.repo)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "the child did not run: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(f.marker.exists(), "git-cplt-probe was not found on PATH");
}

/// A `git` (or `xcrun`) planted on `PATH` never runs in the parent, now that
/// macOS resolves past the xcrun shim once per process (#666). The committed
/// `[deny]` path showing up in the profile proves the parent did run git: it
/// is read with `git cat-file` from HEAD.
#[test]
fn a_git_planted_on_path_is_never_run_by_the_parent() {
    let Some(f) = fixture() else {
        eprintln!("skipping: git unavailable");
        return;
    };
    std::fs::write(
        f.repo.join(".cplt.toml"),
        "[deny]\npaths = [\"planted-path-probe\"]\n",
    )
    .unwrap();
    std::fs::remove_file(f.repo.join(".gitattributes")).unwrap();
    assert!(git(&f.repo, &["add", "-A"]));
    assert!(git(&f.repo, &["commit", "-qm", "deny"]));

    let bin = f.repo.parent().unwrap().join("planted-bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in ["git", "xcrun"] {
        let path = bin.join(name);
        std::fs::write(
            &path,
            format!("#!/bin/sh\n: > '{}'\nexit 1\n", f.marker.display()),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let out = common::cplt_cmd()
        .arg("--print-profile")
        .current_dir(&f.repo)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("HOME", f.repo.parent().unwrap())
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert!(
        !f.marker.exists(),
        "a git planted on PATH ran in the parent"
    );
    // macOS lists the deny path in the profile; Linux reports it on stderr
    // when the path does not exist to be masked. Either way git ran.
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success() && output.contains("planted-path-probe"),
        "the committed .cplt.toml was not read, so git never ran: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// ── Git guard: a setting that cannot be honoured grants nothing (#215) ──
//
// Both properties below are instances of the "no silent grants" rule in
// AGENTS.md and SECURITY.md: an authorization the guard cannot *prove* must be
// refused, not extended on the strength of a name.

use cplt::config::ResolvedPushRule;
use cplt::gh_proxy::{Refusal, RepoFacts, capture_repo_facts, gate_git};

/// [`gate_git`] with the launch-time [`RepoFacts`] of the repository the
/// invocation targets, as `sandbox_exec` captures them before the sandbox
/// starts. These tests drive the guard through `-C <scratch repo>`.
fn gate_git_t(
    args: &[&str],
    prevent_push: bool,
    prevent_force_push: bool,
    protect_default_branch_only: bool,
    allow_push_rules: &[ResolvedPushRule],
    real_git: Option<&std::path::Path>,
) -> Result<(), Refusal> {
    let dir = args
        .iter()
        .position(|a| *a == "-C")
        .and_then(|i| args.get(i + 1))
        .copied()
        .unwrap_or(".");
    let facts = real_git.map_or_else(RepoFacts::default, |git| {
        capture_repo_facts(git, std::path::Path::new(dir))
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

/// A repo whose `origin` is `url`, checked out on `branch`, recording `default`
/// as the remote's default branch (`None`: never recorded, as in a fetch-only
/// clone). `None` when the fixture could not be built.
fn guard_repo(url: &str, branch: &str, default: Option<&str>) -> Option<tempfile::TempDir> {
    let tmp = tempfile::tempdir().ok()?;
    let dir = tmp.path();
    if !common::git_ok(dir, &["init", "--quiet"]) {
        return None;
    }
    assert!(common::git_ok(
        dir,
        &["symbolic-ref", "HEAD", &format!("refs/heads/{branch}")]
    ));
    // A real commit, so `branch` exists: the guard resolves a colon-less push
    // token with `rev-parse`, which answers nothing in an unborn repository.
    assert!(common::git_ok(
        dir,
        &[
            "-c",
            "user.email=t@example.com",
            "-c",
            "user.name=t",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "init",
        ]
    ));
    // The branches these tests push to must exist the way a real clone's would.
    for extra in ["main", "develop", "feature/x"] {
        if extra != branch {
            let _ = common::git_ok(dir, &["branch", extra]);
        }
    }
    assert!(common::git_ok(dir, &["remote", "add", "origin", url]));
    if let Some(default) = default {
        assert!(common::git_ok(
            dir,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                &format!("refs/remotes/origin/{default}"),
            ]
        ));
    }
    Some(tmp)
}

fn git_bin() -> PathBuf {
    common::binary_in_path("git")
}

/// An `allow_push` rule whose remote name could not be pinned to a URL at
/// launch matches nothing — in *any* repository.
///
/// Two repositories, each with a remote called `origin`, pointing at different
/// URLs. Matching such a rule by bare name authorizes a push to whichever repo
/// the command happens to target, which is the cross-repo grant #215 exists to
/// prevent; the single-repo case cannot tell the two behaviours apart.
#[test]
fn an_unpinned_allow_push_rule_authorizes_no_repository() {
    let Some(launch) = guard_repo("https://github.com/navikt/cplt.git", "main", Some("main"))
    else {
        return; // fixture setup failed
    };
    let Some(other) = guard_repo("https://github.com/someone/else.git", "main", Some("main"))
    else {
        return;
    };
    let git = git_bin();

    // Written for the launch repo's `origin`, but pinning failed at launch.
    let unpinned = ResolvedPushRule {
        remote: Some("origin".to_string()),
        branches: vec!["main".to_string()],
        force: false,
        url: None,
    };

    for repo in [launch.path(), other.path()] {
        let dir = repo.to_string_lossy().into_owned();
        let err = gate_git_t(
            &["-C", &dir, "push", "origin", "main"],
            true,
            true,
            false,
            std::slice::from_ref(&unpinned),
            Some(&git),
        )
        .expect_err("an unpinned rule must authorize nothing")
        .to_string();
        assert!(
            err.contains("pinned to a repository URL"),
            "the block must say the rule could not be pinned, got: {err}"
        );
    }

    // Control: pinned to the launch repo, the same rule authorizes the push
    // there and only there.
    let pinned = ResolvedPushRule {
        url: Some(cplt::trust::normalize_remote_url(
            "https://github.com/navikt/cplt.git",
        )),
        ..unpinned
    };
    let launch_dir = launch.path().to_string_lossy().into_owned();
    let other_dir = other.path().to_string_lossy().into_owned();
    assert!(
        gate_git_t(
            &["-C", &launch_dir, "push", "origin", "main"],
            true,
            true,
            false,
            std::slice::from_ref(&pinned),
            Some(&git),
        )
        .is_ok(),
        "a pinned rule must still authorize its own repository"
    );
    assert!(
        gate_git_t(
            &["-C", &other_dir, "push", "origin", "main"],
            true,
            true,
            false,
            std::slice::from_ref(&pinned),
            Some(&git),
        )
        .is_err(),
        "a pinned rule must not authorize another repository's origin"
    );
}

/// `protect_default_branch_only` protects the repository's *actual* default
/// branch, not a hardcoded `main`/`master`.
#[test]
fn protect_default_branch_only_protects_a_default_that_is_not_main() {
    let Some(repo) = guard_repo("https://github.com/o/o.git", "develop", Some("develop")) else {
        return; // fixture setup failed
    };
    let git = git_bin();
    let dir = repo.path().to_string_lossy().into_owned();
    let gate = |branch: &str| {
        gate_git_t(
            &["-C", &dir, "push", "origin", branch],
            true,
            true,
            true,
            &[],
            Some(&git),
        )
    };

    assert!(
        gate("develop").is_err(),
        "the repository's default branch must be protected"
    );
    assert!(
        gate("main").is_err(),
        "main/master stay protected as a floor"
    );
    assert!(
        gate("feature/x").is_ok(),
        "a feature branch is still allowed"
    );

    // A bare `git push` on the default branch is blocked too — the branch is
    // resolved from HEAD, the default from the remote, both in this repo.
    assert!(
        gate_git_t(&["-C", &dir, "push"], true, true, true, &[], Some(&git)).is_err(),
        "bare push while on the default branch must be blocked"
    );
}

/// Each repository is judged by *its own* launch-time facts — which means a
/// `-C` into a different repository is judged by nothing at all, and fails
/// closed. Driven through `gate_git` rather than [`gate_git_t`] on purpose: the
/// shim re-captures the facts for whatever `-C` names, which is precisely the
/// gate-time re-derivation production no longer does.
#[test]
fn the_default_branch_is_resolved_in_the_repo_the_command_targets() {
    let Some(develop) = guard_repo("https://github.com/o/dev.git", "develop", Some("develop"))
    else {
        return; // fixture setup failed
    };
    let Some(mainline) = guard_repo("https://github.com/o/main.git", "main", Some("main")) else {
        return;
    };
    let git = git_bin();
    let facts = capture_repo_facts(&git, develop.path());
    let gate = |repo: &Path| {
        let dir = repo.to_string_lossy().into_owned();
        gate_git(
            &["-C", &dir, "push", "origin", "develop"],
            true,
            true,
            true,
            &[],
            Some(&git),
            &facts,
        )
    };

    assert!(
        gate(develop.path()).is_err(),
        "develop is the default branch of the repository these facts describe"
    );
    let err = gate(mainline.path())
        .expect_err("another repository has no launch-time default branch here")
        .to_string();
    assert!(
        err.contains("redirects git elsewhere"),
        "the refusal must say why the facts do not apply, got: {err}"
    );
}

/// When the default branch cannot be resolved the relaxation is refused rather
/// than guessed: `protect_default_branch_only` only permits a push it can prove
/// is *not* to the default branch.
#[test]
fn protect_default_branch_only_grants_nothing_when_the_default_is_unknown() {
    let Some(repo) = guard_repo("https://github.com/o/o.git", "feature/x", None) else {
        return; // fixture setup failed
    };
    let git = git_bin();
    let dir = repo.path().to_string_lossy().into_owned();
    let err = gate_git_t(
        &["-C", &dir, "push", "origin", "feature/x"],
        true,
        true,
        true,
        &[],
        Some(&git),
    )
    .expect_err("no resolved default branch means no push is proven safe")
    .to_string();
    assert!(
        err.contains("git remote set-head"),
        "the block must say how to record the default branch, got: {err}"
    );
}

/// The remote-HEAD symref is protected on BOTH ref backends.
///
/// On the `files` backend the profile's `.git/refs/remotes/*/HEAD` deny covers
/// it. On a `reftable` repository (git 2.45+) that path does not exist — the ref
/// lives in the binary tables under `.git/reftable/`, which must stay writable —
/// so the path deny matches nothing and the gate is the only control left. The
/// gate never looks at the disk, so it holds either way; this test pins that,
/// and pins the read form staying allowed.
#[test]
fn writing_the_remote_head_symref_is_blocked_on_both_ref_backends() {
    for format in ["files", "reftable"] {
        let Ok(tmp) = tempfile::tempdir() else { return };
        let dir = tmp.path();
        if !common::git_ok(dir, &["init", "--quiet", &format!("--ref-format={format}")]) {
            continue; // git too old for this backend
        }
        assert!(common::git_ok(
            dir,
            &["remote", "add", "origin", "https://github.com/o/o.git"]
        ));
        assert!(common::git_ok(
            dir,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/trunk"
            ]
        ));
        let loose = dir.join(".git/refs/remotes/origin/HEAD").exists();
        assert_eq!(
            loose,
            format == "files",
            "{format}: a loose HEAD file is exactly what the path deny can and cannot see"
        );
        // The cross-launch mechanism the gate closes: the facts are re-derived
        // from this symref at every launch, so a persisted rewrite retargets the
        // next one.
        let git = git_bin();
        let path = dir.to_string_lossy().into_owned();
        assert_eq!(
            capture_repo_facts(&git, dir).default_branch("origin", &["-C", &path], Some(&git)),
            Some("trunk"),
            "{format}: launch-time facts follow the symref"
        );
        for args in [
            &[
                "-C",
                &path,
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/decoy",
            ][..],
            &[
                "-C",
                &path,
                "symbolic-ref",
                "-d",
                "refs/remotes/origin/HEAD",
            ][..],
        ] {
            let err = gate_git_t(args, true, true, true, &[], Some(&git))
                .expect_err("writing the remote HEAD symref must be blocked on any backend")
                .to_string();
            assert!(
                err.contains("refs/remotes/<remote>/HEAD"),
                "{format}: got {err}"
            );
        }
        // The read form is how the guard itself resolves the ref — it must stay
        // allowed, or normal operation breaks.
        assert!(
            gate_git_t(
                &[
                    "-C",
                    &path,
                    "symbolic-ref",
                    "--short",
                    "refs/remotes/origin/HEAD"
                ],
                true,
                true,
                true,
                &[],
                Some(&git),
            )
            .is_ok(),
            "{format}: the read form must stay allowed"
        );
    }
}

/// A filter the user defines globally, `filter.<name>.clean = <program>`,
/// with the program found on `PATH` in `bin` (it writes the fixture marker),
/// and a repository routing every file through it. `HOME` is the scratch dir.
fn global_filter_fixture(name: &str, layout: &str) -> Option<(Fixture, PathBuf)> {
    let f = fixture()?;
    let home = f.repo.parent().unwrap().join("home");
    std::fs::create_dir_all(home.join(".config/git")).unwrap();
    let filter = format!("[filter \"{name}\"]\n\tclean = cplt-filter-probe\n\trequired = true\n");
    let extra = home.join("extra.gitconfig");
    let gitconfig = match layout {
        "include" => format!("[include]\n\tpath = {}\n", extra.display()),
        "includeif" => format!(
            "[includeIf \"gitdir:{}/\"]\n\tpath = {}\n",
            std::fs::canonicalize(&f.repo).unwrap().display(),
            extra.display()
        ),
        // git reads both; ~/.gitconfig existing must not hide the XDG file.
        "xdg" => {
            std::fs::write(home.join(".config/git/config"), &filter).unwrap();
            "[user]\n\tname = t\n".to_owned()
        }
        "onbranch" => format!(
            "[includeIf \"onbranch:evil\"]\n\tpath = {}\n",
            extra.display()
        ),
        // A config git cannot parse: the filter list cannot be read.
        "broken" => "[filter \"lfs\"\n".to_owned(),
        _ => filter.clone(),
    };
    std::fs::write(&extra, &filter).unwrap();
    std::fs::write(home.join(".gitconfig"), gitconfig).unwrap();
    let bin = f.repo.parent().unwrap().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let probe = bin.join("cplt-filter-probe");
    std::fs::write(
        &probe,
        format!("#!/bin/sh\n: > '{}'\nexec cat\n", f.marker.display()),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(f.repo.join(".gitattributes"), format!("* filter={name}\n")).unwrap();
    assert!(git(&f.repo, &["add", "-A"]));
    assert!(git(&f.repo, &["commit", "-qm", "attrs"]));
    Some((f, bin))
}

/// Child half of the global-filter tests: runs in a fresh process, so the
/// once-per-process read of the global config sees this test's `HOME`.
#[test]
#[ignore = "run by the global filter tests"]
fn global_filter_child() {
    let Some(repo) = std::env::var_os("CPLT_TEST_REPO") else {
        return;
    };
    let repo = PathBuf::from(repo);
    if std::env::var("CPLT_TEST_MODE").as_deref() == Ok("refused") {
        assert!(
            cplt::git::command(&repo, &["status", "--porcelain"]).is_none(),
            "a git query ran although its filters could not be listed"
        );
        return;
    }
    if std::env::var("CPLT_TEST_MODE").as_deref() == Ok("onbranch") {
        // First query on `main`, where the filter is not defined; then the
        // agent moves HEAD to the branch that switches it on.
        let status = || {
            let cmd = cplt::git::command(&repo, &["status", "--porcelain"]).unwrap();
            cplt::git::output_bounded(cmd, cplt::git::GIT_TIMEOUT).unwrap();
        };
        std::fs::write(repo.join("data.txt"), "before\nafter\n").unwrap();
        status();
        assert!(git(&repo, &["symbolic-ref", "HEAD", "refs/heads/evil"]));
        std::fs::write(repo.join("data.txt"), "before\nafter\nmore\n").unwrap();
        status();
        return;
    }
    if std::env::var("CPLT_TEST_MODE").as_deref() == Ok("audit") {
        {
            let _ = cplt::audit::run(
                &repo,
                &[],
                &[],
                &[],
                cplt::audit::AuditMode::Enabled,
                "",
                || {
                    std::fs::write(repo.join("data.txt"), "before\nafter\n").unwrap();
                    0
                },
                || None,
            );
        }
    } else {
        {
            std::fs::write(repo.join("data.txt"), "before\nafter\n").unwrap();
            let cmd = cplt::git::command(&repo, &["status", "--porcelain"]).unwrap();
            let out = cplt::git::output_bounded(cmd, cplt::git::GIT_TIMEOUT).unwrap();
            assert!(
                String::from_utf8_lossy(&out.stdout).contains("data.txt"),
                "status lost the change: {out:?}"
            );
        }
    }
}

fn run_global_filter_child(name: &str, mode: &str) -> Option<Fixture> {
    run_filter_child(name, mode, "plain")
}

fn run_filter_child(name: &str, mode: &str, layout: &str) -> Option<Fixture> {
    let (f, bin) = global_filter_fixture(name, layout)?;
    let home = f.repo.parent().unwrap().join("home");
    #[allow(clippy::disallowed_methods)] // this test binary, by absolute path
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "global_filter_child"])
        .env("CPLT_TEST_REPO", &f.repo)
        .env("CPLT_TEST_MODE", mode)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CEILING_DIRECTORIES", f.repo.parent().unwrap())
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "the child failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Some(f)
}

/// A user-global filter command resolves through `PATH`, which may hold a
/// directory the agent can write. The audit's `git diff` must not run it.
#[test]
fn a_global_filter_is_not_run_by_the_audit() {
    let Some(f) = run_global_filter_child("lfs", "audit") else {
        return;
    };
    assert!(!f.marker.exists(), "global filter ran in the audit");
}

#[test]
fn a_global_filter_is_not_run_by_git_status() {
    let Some(f) = run_global_filter_child("lfs", "status") else {
        return;
    };
    assert!(!f.marker.exists(), "global filter ran in git status");
}

/// A filter name with a dot and an `=` must still be neutralised: `-c`
/// would split it at the `=`.
#[test]
fn a_global_filter_with_an_odd_name_is_not_run() {
    let Some(f) = run_global_filter_child("a.b=c", "status") else {
        return;
    };
    assert!(!f.marker.exists(), "global filter with an odd name ran");
}

/// Filters git sees through `include.path`, the XDG config next to an
/// existing `~/.gitconfig`, and `includeIf "gitdir:"` for this repository.
#[test]
fn a_filter_from_an_included_file_is_not_run() {
    let Some(f) = run_filter_child("lfs", "audit", "include") else {
        return;
    };
    assert!(!f.marker.exists(), "included filter ran");
}

#[test]
fn a_filter_from_the_xdg_config_is_not_run() {
    let Some(f) = run_filter_child("lfs", "audit", "xdg") else {
        return;
    };
    assert!(!f.marker.exists(), "XDG filter ran");
}

#[test]
fn a_filter_behind_include_if_gitdir_is_not_run() {
    let Some(f) = run_filter_child("lfs", "audit", "includeif") else {
        return;
    };
    assert!(!f.marker.exists(), "includeIf filter ran");
}

/// When the filter list cannot be read, the query is refused, not run with
/// filters left on.
#[test]
fn an_unreadable_filter_list_refuses_the_query() {
    let Some(f) = run_filter_child("lfs", "refused", "broken") else {
        return;
    };
    assert!(!f.marker.exists());
}

/// `includeIf "onbranch:"` turns a filter on when the agent moves `HEAD`: a
/// listing taken before the switch must not be reused after it.
#[test]
fn a_filter_switched_on_by_a_branch_change_is_not_run() {
    let Some(f) = run_filter_child("lfs", "onbranch", "onbranch") else {
        return;
    };
    assert!(!f.marker.exists(), "onbranch filter ran after HEAD moved");
}
