//! Golden-path tests: the **operator's** view of cplt (#431).
//!
//! The rest of the e2e suite asserts on the agent's view of the sandbox — that
//! `~/.ssh` is unreadable, that a push is refused. Five defects in one week
//! passed every one of those tests because the values were right and the
//! visible surface was wrong or missing: `config show` reported both guards
//! disabled while they were enforcing (#410), an applied per-repo local file
//! left no trace anywhere, `config set --local sandbox.repo_dirs /nonexistent`
//! succeeded and bricked every later launch.
//!
//! Every test here runs the real binary against a scratch `HOME` and asserts on
//! what a human would have read: the launch summary on stderr, `config show`,
//! `config get`. The agent is `/usr/bin/true`, so there is no network, no
//! Docker, no browser and no timing budget — this file is meant to be a
//! required check.

// This turns off the #239 *security* lint only: a test binary is not the
// unsandboxed parent around an agent session, so the PATH-hijack hazard
// `disallowed_methods` guards against does not apply here. It grants no
// licence to spawn ad hoc: the #245 isolation rule stands unchanged, and every
// `Command` a test spawns is still built through the `tests/common` helpers,
// which no lint can enforce and review does.
#![allow(clippy::disallowed_methods)]
mod common;

use common::{bare_origin_repo, launch, make_config_home, temp_repo};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The agent every launch here runs: present on macOS and Linux, exits 0, and
/// does nothing observable, so the only thing under test is what cplt printed
/// on the way in.
const TRUE_BIN: &str = "/usr/bin/true";

/// `cplt exec` with the summary on: `--no-quiet` is what makes the guard lines
/// and the `Local:` line appear at all.
const LAUNCH: &[&str] = &["--no-quiet", "--yes", "--no-validate", "exec", "--"];

fn launch_agent(home: &Path, repo: &Path) -> (String, String, bool) {
    let mut args = LAUNCH.to_vec();
    args.push(TRUE_BIN);
    // The host's CA variables are not part of the config under test: an
    // unloadable `SSL_CERT_FILE` on a runner would make
    // `proxy.inject_github_token` refuse, on purpose, for a reason this suite
    // does not check. The system bundle is used instead.
    let mut cmd = common::cplt_local(home, repo);
    for var in cplt::token_inject::USER_CA_VARS {
        cmd.env_remove(var);
    }
    let out = cmd.args(&args).output().expect("cplt should run");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.success(),
    )
}

/// When `CPLT_TEST_REQUIRE_SANDBOX=1` is set (CI), a missing sandbox capability
/// must FAIL rather than silently skip — same contract as `require_sandbox!` in
/// `e2e.rs` and `require_landlock!` in `integration_linux.rs`.
fn require_sandbox_enforced() -> bool {
    std::env::var("CPLT_TEST_REQUIRE_SANDBOX").as_deref() == Ok("1")
}

/// Can a launch run here at all?
///
/// Probed by doing one, rather than by asking the platform: these tests care
/// about the whole path from config to summary, and a probe of `sandbox-exec`
/// or the Landlock ABI would answer a different question on each OS. Probed
/// once per test binary — the result cannot change mid-run.
fn launchable() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        let home_dir = make_config_home("golden-probe");
        let home = home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/probe");
        let (_, stderr, ok) = launch_agent(&home, repo.path());
        if !ok {
            eprintln!("golden-path probe launch failed:\n{stderr}");
        }
        ok
    })
}

macro_rules! require_launch {
    () => {
        if !launchable() {
            assert!(
                !require_sandbox_enforced(),
                "a launch is required by CPLT_TEST_REQUIRE_SANDBOX but `cplt exec` failed here"
            );
            eprintln!("SKIPPED: `cplt exec` cannot run in this environment");
            return;
        }
    };
}

// ── Reading `config show` ────────────────────────────────────────────

/// The value `config show` prints for `section.key`, with the `[cplt]` prefix
/// and the column padding stripped, e.g. `true (default)` or `8443 (local)`.
///
/// Section-scoped on purpose: `enabled` and `mode` appear under both guards,
/// and #410 was precisely a case of one section's truth being read for the
/// other's.
fn shown(show: &str, section: &str, key: &str) -> String {
    let mut in_section = false;
    for raw in show.lines() {
        let line = raw.strip_prefix("[cplt]").unwrap_or(raw).trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == format!("[{section}]");
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        if name.trim() == key {
            return value.trim().to_string();
        }
    }
    panic!("`config show` printed no {section}.{key}:\n{show}");
}

/// `cplt config show`, as the operator sees it (both streams: the header and
/// the values are `ui::info`, which writes to stderr).
fn config_show(home: &Path, repo: &Path) -> String {
    let (stdout, stderr, status) = launch(home, repo, &["config", "show"]);
    assert!(status.success(), "config show should succeed:\n{stderr}");
    format!("{stdout}{stderr}")
}

// ════════════════════════════════════════════════════════════════════
// Path 1 — the truth table: what the launch says, `config show` must say
// ════════════════════════════════════════════════════════════════════

/// #410: `config show` reported `gh_guard.enabled = false` and
/// `git_guard.enabled = false` while both guards were enforcing, and the git
/// guard's default was `warn` in one place and `block` in another. Nothing in
/// the suite compared the two surfaces, because nothing read either.
#[test]
fn golden_empty_config_launch_and_show_agree_the_guards_are_on() {
    require_launch!();
    let home_dir = make_config_home("golden-truth-default");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/spleis");

    let (_, stderr, ok) = launch_agent(&home, repo.path());
    assert!(ok, "a default launch must succeed:\n{stderr}");

    assert!(
        stderr.contains("Command guards:"),
        "the summary must have a guard block when the guards are on:\n{stderr}"
    );
    assert!(
        stderr.contains("gh guard:      on"),
        "the summary must say the gh guard is on:\n{stderr}"
    );
    assert!(
        stderr.contains("git guard:     on"),
        "the summary must say the git guard is on:\n{stderr}"
    );
    // The warn/block drift: a guard running in warn mode is a guard that stops
    // nothing, and the marker is the only thing on this surface that says so.
    assert!(
        !stderr.contains("WARN MODE") && !stderr.contains("AUDIT MODE"),
        "the default is block mode, so no degraded-mode marker may appear:\n{stderr}"
    );

    let show = config_show(&home, repo.path());
    for section in ["gh_guard", "git_guard"] {
        assert_eq!(
            shown(&show, section, "enabled"),
            "true (default)",
            "`config show` must agree with the launch about {section}.enabled:\n{show}"
        );
        assert_eq!(
            shown(&show, section, "mode"),
            "block (default)",
            "`config show` must agree with the launch about {section}.mode:\n{show}"
        );
    }
}

/// The other half of the table. A preset that turns the guards off must turn
/// them off on *both* surfaces — the inverse of #410 is just as bad: an
/// operator who reads "on" and is not protected.
#[test]
fn golden_permissive_preset_launch_and_show_agree_the_guards_are_off() {
    require_launch!();
    let home_dir = make_config_home("golden-truth-permissive");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/spleis");

    let (_, stderr, status) = launch(
        &home,
        repo.path(),
        &["config", "set", "sandbox.preset", "permissive", "--force"],
    );
    assert!(
        status.success(),
        "setting the preset should succeed:\n{stderr}"
    );

    let (_, stderr, ok) = launch_agent(&home, repo.path());
    assert!(ok, "a permissive launch must succeed:\n{stderr}");
    assert!(
        stderr.contains("Preset:        permissive"),
        "the summary must name the preset in force:\n{stderr}"
    );
    assert!(
        !stderr.contains("gh guard:") && !stderr.contains("git guard:"),
        "no guard may be reported on when the preset turned both off:\n{stderr}"
    );

    let show = config_show(&home, repo.path());
    for section in ["gh_guard", "git_guard"] {
        assert!(
            shown(&show, section, "enabled").starts_with("false"),
            "`config show` must agree with the launch that {section} is off:\n{show}"
        );
    }
}

/// The negative assertion in the default test — "no degraded-mode marker" —
/// protects nothing on its own: delete the marker from the summary and it
/// still passes, and the gate would then be pinning the absence of a string
/// that no longer exists. This is the positive half. It is also the surface
/// the git-guard drift lived on: a guard in warn mode stops nothing, and this
/// line is the only place the operator is told.
#[test]
fn golden_warn_mode_is_marked_on_the_summary() {
    require_launch!();
    let home_dir = make_config_home("golden-warn");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/spleis");

    for guard in ["gh_guard", "git_guard"] {
        let (_, stderr, status) = launch(
            &home,
            repo.path(),
            &["config", "set", &format!("{guard}.mode"), "warn", "--force"],
        );
        assert!(
            status.success(),
            "setting {guard}.mode should succeed:\n{stderr}"
        );
    }

    let (_, stderr, ok) = launch_agent(&home, repo.path());
    assert!(ok, "a warn-mode launch must succeed:\n{stderr}");
    assert_eq!(
        stderr.matches("[WARN MODE]").count(),
        2,
        "both guards are in warn mode, so both summary rows must say so:\n{stderr}"
    );

    let show = config_show(&home, repo.path());
    for guard in ["gh_guard", "git_guard"] {
        // Bare `warn`, no source suffix: a value read from the global config
        // file prints unlabelled, because the header names that file. The
        // suffix marks the layers the header does not — `(default)`,
        // `(preset)`, `(local)`.
        assert_eq!(
            shown(&show, guard, "mode"),
            "warn",
            "`config show` must agree with the launch about {guard}.mode:\n{show}"
        );
    }
}

// ════════════════════════════════════════════════════════════════════
// Path 2 — the local layer is visible everywhere it is in force
// ════════════════════════════════════════════════════════════════════

/// A port nothing is listening on, from the kernel rather than from a guess.
///
/// The proxy binds before the summary prints, so a launch in a test that hard
/// codes 8080 or 8443 fails with `Address already in use` on the developer
/// machines most likely to have something on them. Racy in principle — the
/// port is free when asked for and bound a moment later — and still strictly
/// better than the two most-occupied ports in the industry.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("the loopback should be bindable")
        .local_addr()
        .expect("a bound listener should have an address")
        .port()
}

/// The single `.toml` under the scratch HOME's `local/` directory.
fn local_file(home: &Path) -> PathBuf {
    std::fs::read_dir(home.join(".config/cplt/local"))
        .expect("a local config directory should exist")
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|ext| ext == "toml"))
        .expect("a local config file should have been written")
}

/// An applied per-repo local file left no trace on any surface while its values
/// were in effect. `proxy.port` rather than `sandbox.repo_dirs`: repo_dirs got
/// its own summary row, and that one row was mistaken for the layer being
/// visible.
#[test]
fn golden_local_layer_is_named_by_launch_show_and_get() {
    require_launch!();
    let home_dir = make_config_home("golden-local");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/spleis");

    let port = free_port().to_string();
    let (_, stderr, status) = launch(
        &home,
        repo.path(),
        &["config", "set", "--local", "proxy.port", &port],
    );
    assert!(status.success(), "set --local should succeed:\n{stderr}");
    let local_str = local_file(&home).to_string_lossy().into_owned();

    // 1. The launch says a local layer applied (#1007: not the hashed path).
    let (_, stderr, ok) = launch_agent(&home, repo.path());
    assert!(ok, "a launch with a local layer must succeed:\n{stderr}");
    assert!(
        stderr.contains("Local:    per-project config applied (cplt config path --local)"),
        "the launch must report the local layer on its own summary row:\n{stderr}"
    );
    // ...and the value is in force, not merely mentioned.
    assert!(
        stderr.contains(&format!("localhost:{port}")),
        "the local proxy.port must actually be the port the proxy binds:\n{stderr}"
    );

    // 2. `config show` names the file and labels the value.
    let show = config_show(&home, repo.path());
    assert!(
        show.contains(&local_str),
        "`config show` must name the local file:\n{show}"
    );
    assert_eq!(
        shown(&show, "proxy", "port"),
        format!("{port} (local)"),
        "`config show` must label the value as coming from the local layer:\n{show}"
    );

    // 3. `config get` says which layer answered.
    let (stdout, stderr, status) = launch(&home, repo.path(), &["config", "get", "proxy.port"]);
    assert!(status.success(), "config get should succeed:\n{stderr}");
    assert_eq!(stdout.trim(), port, "config get must return the value");
    assert!(
        stderr.contains("(local, this project only)"),
        "`config get` must say the answer came from the local layer:\n{stderr}"
    );
}

// ════════════════════════════════════════════════════════════════════
// Path 4 — the summary's claim about push matches what push does
// ════════════════════════════════════════════════════════════════════

/// Paths 1 and 2 assert that two of cplt's own surfaces agree with each other.
/// That is the shape of #410, but it is not enforcement: both could read a
/// correct `Resolved` while the PATH shim was never installed, and both tests
/// would pass. This one closes the loop — the summary line and the ref in the
/// remote have to tell the same story.
///
/// Both halves matter. The negative half exists elsewhere in the suite; the
/// positive half — that under the default policy a feature-branch push
/// actually *works* through a real launch — did not, and a guard that blocks
/// everything would have passed every test in the tree.
#[test]
fn golden_default_policy_pushes_a_feature_branch_and_refuses_the_default_one() {
    require_launch!();
    let home_dir = make_config_home("golden-push");
    let home = home_dir.path().to_path_buf();
    // Inside the checkout: the sandbox denies process-exec under /private/tmp,
    // so the git that runs in the sandbox cannot live there.
    let (_tmp, work, origin) = bare_origin_repo(Path::new(env!("CARGO_TARGET_TMPDIR")));

    // What `protect_default_branch_only` protects is the *remote's* default
    // branch, which the guard reads from this ref — a repo built by `git init`
    // has none.
    let run = |args: &[&str]| {
        let out = common::git_cmd(&work)
            .args(args)
            .output()
            .expect("git should run");
        assert!(
            out.status.success(),
            "git {args:?} should succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["push", "--quiet", "origin", "main"]);
    run(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
    ]);
    run(&["checkout", "--quiet", "-b", "feature/golden"]);
    run(&["commit", "--quiet", "--allow-empty", "-m", "work"]);

    // The bare origin is outside the project dir, so the sandbox would deny the
    // write on its own. Grant it: otherwise the refused half would be refused
    // by the sandbox rather than by the guard, and the allowed half could not
    // succeed at all — the test would pass for entirely the wrong reasons.
    let allow = origin.to_string_lossy().into_owned();
    let push = |branch: &str| {
        let mut args = vec![
            "--no-quiet",
            "--yes",
            "--no-validate",
            "--allow-write",
            &allow,
        ];
        args.extend_from_slice(&["exec", "--", "git", "push", "origin", branch]);
        launch(&home, &work, &args)
    };

    // The summary must say what it is about to do, precisely: the default
    // preset protects the default branch only, and a line reading "blocks git
    // push" while feature-branch pushes go through is the #410 shape again.
    let (_, stderr, status) = push("feature/golden");
    assert!(
        stderr.contains("git guard:     on"),
        "the guard must be on for this test to mean anything:\n{stderr}"
    );
    assert!(
        stderr.contains("blocks git push to the default branch"),
        "the summary must scope its claim to what the policy actually blocks:\n{stderr}"
    );
    assert!(
        status.success(),
        "a feature-branch push must succeed under the default policy:\n{stderr}"
    );
    assert!(
        common::git_ok(
            &origin,
            &["rev-parse", "--verify", "refs/heads/feature/golden"]
        ),
        "the feature branch must have reached the remote — a summary that says the push \
         was allowed and a remote with no ref is the same lie as #410, told the other \
         way round:\n{stderr}"
    );

    // And the half the summary claims to block.
    let (_, stderr, status) = push("main");
    assert!(
        !status.success(),
        "a push to the default branch must fail:\n{stderr}"
    );
    common::assert_refused(&stderr, status.success(), "default branch");
    // The refusal has to leave the operator somewhere. A block with no way
    // forward is how an agent session ends in a support request.
    assert!(
        stderr.contains("branch") && (stderr.contains("feature") || stderr.contains("allow_push")),
        "the refusal must name a way forward, not only the rule:\n{stderr}"
    );

    let head_before = common::git_cmd(&origin)
        .args(["rev-parse", "refs/heads/main"])
        .output()
        .expect("git should run");
    assert_eq!(
        String::from_utf8_lossy(&head_before.stdout).trim(),
        String::from_utf8_lossy(
            &common::git_cmd(&work)
                .args(["rev-parse", "origin/main"])
                .output()
                .expect("git should run")
                .stdout
        )
        .trim(),
        "the refused push must not have moved the remote's default branch"
    );
}

/// `git push -u` printed `error: could not write config file .git/config:
/// Operation not permitted` after a push that worked, because the upstream
/// write is denied on macOS (navikt/copilot#1348). The guard now runs the push
/// without `-u`, says so in one line, and the parent records the upstream
/// after the session.
#[test]
fn golden_push_with_upstream_flag_succeeds_quietly() {
    require_launch!();
    if !cfg!(target_os = "macos") {
        return; // .git/config is writable on Linux; -u works there as is
    }
    let home_dir = make_config_home("golden-push-u");
    let home = home_dir.path().to_path_buf();
    let (_tmp, work, origin) = bare_origin_repo(Path::new(env!("CARGO_TARGET_TMPDIR")));
    let run = |args: &[&str]| assert!(common::git_ok(&work, args), "git {args:?}");
    run(&["push", "--quiet", "origin", "main"]);
    run(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
    ]);
    run(&["checkout", "--quiet", "-b", "feature/push-u"]);
    run(&["commit", "--quiet", "--allow-empty", "-m", "work"]);

    let allow = origin.to_string_lossy().into_owned();
    let (_, stderr, status) = launch(
        &home,
        &work,
        &[
            "--yes",
            "--no-validate",
            "--no-quiet",
            "--allow-write",
            &allow,
            "exec",
            "--",
            "git",
            "push",
            "-u",
            "origin",
            "feature/push-u",
        ],
    );
    assert!(status.success(), "the push must succeed:\n{stderr}");
    assert!(common::git_ok(
        &origin,
        &["rev-parse", "--verify", "refs/heads/feature/push-u"]
    ));
    assert!(
        !stderr.contains("could not write config file") && !stderr.contains("set up to track"),
        "no config-write error and no false tracking line:\n{stderr}"
    );
    assert!(
        stderr.contains("pushing without -u"),
        "the dropped flag must be named:\n{stderr}"
    );
    // The parent records the upstream once the session has settled (#402).
    let merge = common::git_cmd(&work)
        .args(["config", "--local", "branch.feature/push-u.merge"])
        .output()
        .expect("git should run");
    assert_eq!(
        String::from_utf8_lossy(&merge.stdout).trim(),
        "refs/heads/feature/push-u",
        "the upstream must be recorded after the session:\n{stderr}"
    );
}

/// A `git push -u` the remote rejects leaves no upstream behind (#1143).
#[test]
fn golden_failed_push_with_upstream_flag_records_nothing() {
    require_launch!();
    if !cfg!(target_os = "macos") {
        return; // .git/config is writable on Linux; -u works there as is
    }
    let home_dir = make_config_home("golden-push-u-fail");
    let home = home_dir.path().to_path_buf();
    let (_tmp, work, origin) = bare_origin_repo(Path::new(env!("CARGO_TARGET_TMPDIR")));
    let run = |args: &[&str]| assert!(common::git_ok(&work, args), "git {args:?}");
    run(&["push", "--quiet", "origin", "main"]);
    run(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
    ]);
    run(&["checkout", "--quiet", "-b", "feature/push-u"]);
    run(&["commit", "--quiet", "--allow-empty", "-m", "work"]);
    // No write grant on the origin, so git itself fails the push.
    let (_, stderr, status) = launch(
        &home,
        &work,
        &[
            "--yes",
            "--no-validate",
            "--no-quiet",
            "exec",
            "--",
            "git",
            "push",
            "-u",
            "origin",
            "feature/push-u",
        ],
    );
    assert!(!status.success(), "the push must fail:\n{stderr}");
    assert!(
        stderr.contains("pushing without -u"),
        "the gate must have run the push:\n{stderr}"
    );
    assert!(
        !common::git_ok(
            &origin,
            &["rev-parse", "--verify", "refs/heads/feature/push-u"]
        ),
        "the branch must not exist on the remote:\n{stderr}"
    );
    assert!(!stderr.contains("Recorded upstream"), "{stderr}");
    let config = common::git_cmd(&work)
        .args(["config", "--local", "--get-regexp", "^branch\\.feature"])
        .output()
        .expect("git should run");
    assert!(
        config.stdout.is_empty(),
        "no tracking may be written: {}",
        String::from_utf8_lossy(&config.stdout)
    );
}

/// A repository with no `refs/remotes/origin/HEAD` (`git init` + `git remote
/// add`) and a local-path remote: the launch asks only http(s) remotes, so
/// every push fails closed and names the recovery. After `git remote set-head
/// origin --auto` outside the sandbox, a feature branch pushes and the default
/// branch is still refused.
#[test]
fn golden_missing_origin_head_on_local_remote_needs_set_head() {
    require_launch!();
    let home_dir = make_config_home("golden-no-origin-head");
    let home = home_dir.path().to_path_buf();
    let (_tmp, work, origin) = bare_origin_repo(Path::new(env!("CARGO_TARGET_TMPDIR")));
    let run = |args: &[&str]| assert!(common::git_ok(&work, args), "git {args:?}");
    run(&["push", "--quiet", "origin", "main"]);
    run(&["checkout", "--quiet", "-b", "feature/no-head"]);
    run(&["commit", "--quiet", "--allow-empty", "-m", "work"]);
    assert!(
        !common::git_ok(
            &work,
            &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"]
        ),
        "premise: no recorded origin/HEAD"
    );

    let allow = origin.to_string_lossy().into_owned();
    let push = |branch: &str| {
        let mut args = vec![
            "--no-quiet",
            "--yes",
            "--no-validate",
            "--allow-write",
            &allow,
        ];
        args.extend_from_slice(&["exec", "--", "git", "push", "origin", branch]);
        launch(&home, &work, &args)
    };
    let (_, stderr, status) = push("feature/no-head");
    common::assert_refused(&stderr, status.success(), "could not be determined");
    assert!(
        stderr.contains("git remote set-head origin --auto"),
        "the refusal must name the recovery:\n{stderr}"
    );
    assert!(
        !common::git_ok(
            &work,
            &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"]
        ),
        "a local remote must not be asked for its HEAD"
    );

    run(&["remote", "set-head", "origin", "--auto"]);
    let (_, stderr, status) = push("feature/no-head");
    assert!(
        status.success(),
        "a feature-branch push must work:\n{stderr}"
    );
    assert!(common::git_ok(
        &origin,
        &["rev-parse", "--verify", "refs/heads/feature/no-head"]
    ));

    let (_, stderr, status) = push("main");
    common::assert_refused(&stderr, status.success(), "default branch");
}

// ════════════════════════════════════════════════════════════════════
// Path 3 — every `config set` leaves a launchable config
// ════════════════════════════════════════════════════════════════════

/// Files and directories a representative value can point at.
#[derive(Clone)]
struct Scratch {
    dir: String,
    file: String,
}

/// Candidate values for one key: everything `cplt config set` might plausibly
/// be handed for it. The contract is per value, not per key — a `set` that
/// refuses is a pass.
/// Stand-in for "a git repository inside the launch repo", swapped for a real
/// path once the iteration has one.
const NESTED_REPO: &str = "<nested-repo>";

fn candidates(dotted: &str, ty: cplt::config::ConfigValueType, s: &Scratch) -> Vec<String> {
    use cplt::config::ConfigValueType as T;
    // Paths get two candidates. The bug this path generalises was a value that
    // `set` accepted and the launch then rejected forever — a path that does
    // not exist is the cheapest instance of that shape.
    let missing = "/nonexistent/cplt-golden-path";
    match dotted {
        "sandbox.preset" => vec!["standard".into()],
        "sandbox.agent" => vec!["shell".into()],
        "proxy.log_level" => vec!["error".into()],
        "gh_guard.mode" | "git_guard.mode" => vec!["block".into()],
        "gh_guard.unknown_command" => vec!["block".into()],
        "proxy.upstream" => vec!["http://127.0.0.1:9".into()],
        "proxy.allow_private_domains" | "proxy.upstream_no_proxy" => vec!["example.invalid".into()],
        "proxy.blocked_domains" | "proxy.allowed_domains" | "proxy.log_file" => {
            vec![s.file.clone(), missing.into()]
        }
        // A repository inside the launch repository. A sibling is equally
        // valid since #344's second stage, but this one is created relative to
        // each iteration's launch repo, so it needs no second scratch tree —
        // and this is the key the bricking defect was found on.
        "sandbox.repo_dirs" => vec![NESTED_REPO.into(), missing.into()],
        "allow.read" | "allow.write" | "allow.exec" | "allow.socket" | "deny.paths" => {
            vec![s.dir.clone(), missing.into()]
        }
        "allow.localhost" => vec!["3000".into()],
        // An environment variable name, not the generic string: `deny.env`
        // validates the spelling, and the fallback candidate's hyphen is not
        // in `[A-Za-z0-9_]`.
        "deny.env" => vec!["CPLT_GOLDEN".into()],
        // Agent names: `shell.skip` refuses anything cplt does not shim.
        "shell.skip" => vec!["goose".into()],
        // Bare hostnames only.
        "gh_guard.hosts" => vec!["example.ghe.com".into()],
        _ => match ty {
            // Both sides. `sandbox.scratch_dir = false` takes both guards to
            // `inactive` and `proxy.enabled = false` removes the proxy — the
            // "set accepts it, the launch never starts" shape is at least as
            // likely there as on the `true` side.
            T::Bool => vec!["true".into(), "false".into()],
            T::U16 | T::U16Array => vec![free_port().to_string()],
            T::U64 => vec!["30".into()],
            // A string key with no representative value of its own, and every
            // array of tables: `set` has no spelling for these, so the only
            // outcome under test is that it refuses rather than writing
            // something the launch cannot read.
            // `_` rather than the remaining variants by name: a value type
            // added to the registry must fall through to "set it and see", not
            // to a compile error in a test.
            _ => vec!["cplt-golden".into()],
        },
    }
}

/// A git repository inside `parent`, returned as a string path.
fn nested_repo(parent: &Path) -> String {
    let nested = parent.join("vendored-lib");
    std::fs::create_dir_all(&nested).expect("nested repo dir should be creatable");
    for args in [
        &["init", "-b", "main"][..],
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/navikt/vendored-lib.git",
        ][..],
    ] {
        let out = common::git_cmd(&nested)
            .args(args)
            .output()
            .expect("git should run");
        assert!(out.status.success(), "git {args:?} should succeed");
    }
    nested.to_string_lossy().into_owned()
}

/// Keys no launch in a test can exercise, with the reason. Kept explicit and
/// printed by the test, so a skip is a stated exception rather than a silent
/// hole.
const SKIPPED: &[(&str, &str)] = &[
    (
        "git_guard.allow_push",
        "an array of tables, which `config set` has no spelling for at all — it \
         is edited by hand. The refusal is asserted below instead of a launch.",
    ),
    (
        "allow.exec",
        "every directory a test can create is under the system temp dir or the \
     project dir, both of which the sandbox makes writable, and cplt refuses a \
     tree that is both writable and executable. Since #306 `config set` refuses \
     it too, so the invariant this suite checks — what `set` accepts must \
     launch — holds with nothing left to launch. `e2e.rs` covers the grant \
     itself.",
    ),
];

/// Keys where a value `config set` accepts can still stop the launch, and that
/// is the deliberate behaviour: an allowlist file that is not there fails
/// closed rather than coming up allowing every domain, and a log file cplt
/// cannot open is not the audited run the operator asked for. Both refusals
/// name the value and the remedy, which is what this test then requires of
/// them. Both would be better still if `config set` warned about the missing
/// path the way the `allow.*` keys do; that gap is a finding, not a fix here.
const FAIL_CLOSED_AT_LAUNCH: &[&str] = &["proxy.allowed_domains", "proxy.log_file"];

/// The generic form of the `sandbox.repo_dirs /nonexistent` defect: a `config
/// set` that succeeds must leave a config the next launch can start from —
/// unless it warned about the value on the way in.
///
/// Three outcomes are a pass: `set` refuses the value; the launch succeeds; or
/// `set` warned about that exact value *and* the launch's refusal names it too,
/// which is the fail-closed path (a missing allowlist file) told to the
/// operator at both moments. The failure this catches is the fourth: a `set`
/// that says nothing and a launch that then never starts again.
///
/// Driven from the registry, so a key added tomorrow is covered without anyone
/// remembering to add it here.
#[test]
fn golden_every_config_set_leaves_a_launchable_config() {
    require_launch!();
    for (key, why) in SKIPPED {
        eprintln!("SKIPPED {key}: {why}");
    }
    let keys = cplt::config::all_config_keys();
    assert!(keys.len() > 20, "the registry should be non-trivial");

    let threads = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let chunk = keys.len().div_ceil(threads);
    let (failures, launched): (Vec<String>, Vec<String>) = std::thread::scope(|scope| {
        let handles: Vec<_> = keys
            .chunks(chunk)
            .map(|chunk| scope.spawn(move || check_keys(chunk)))
            .collect();
        let mut failures = Vec::new();
        let mut launched = Vec::new();
        for handle in handles {
            let (f, l) = handle.join().expect("worker should not panic");
            failures.extend(f);
            launched.extend(l);
        }
        (failures, launched)
    });

    assert!(
        failures.is_empty(),
        "a `config set` that succeeded left a config no launch can start from:\n{}",
        failures.join("\n")
    );

    // The claim this test makes is "a key added tomorrow is covered". It is
    // only true if every key reached a launch: a key whose every candidate
    // `set` refuses is tested for nothing, and passes in silence. A new
    // validated string key gets `"cplt-golden"`, which `set` rejects — so
    // without this assertion the key would be added, the gate would stay green,
    // and no launch would ever have run with it.
    let uncovered: Vec<String> = keys
        .iter()
        .map(|info| format!("{}.{}", info.section, info.key))
        .filter(|dotted| !launched.contains(dotted) && !SKIPPED.iter().any(|(k, _)| k == dotted))
        .collect();
    assert!(
        uncovered.is_empty(),
        "no candidate value was accepted for these keys, so no launch ever ran with one \
         set. Give each a representative value in `candidates`, or add it to `SKIPPED` \
         with the reason:\n  {}",
        uncovered.join("\n  ")
    );

    // A skip naming a key that no longer exists is a hole that reads as a
    // decision.
    for (key, _) in SKIPPED {
        assert!(
            keys.iter()
                .any(|info| format!("{}.{}", info.section, info.key) == *key),
            "SKIPPED names `{key}`, which is not in the registry — renamed or removed?"
        );
    }
}

/// `(failures, keys that reached a launch)`.
fn check_keys(keys: &[cplt::config::ConfigKeyInfo]) -> (Vec<String>, Vec<String>) {
    let mut failures = Vec::new();
    let mut launched = Vec::new();
    for info in keys {
        let dotted = format!("{}.{}", info.section, info.key);
        if SKIPPED.iter().any(|(k, _)| *k == dotted) {
            continue;
        }
        for value in candidates(&dotted, info.value_type, &scratch()) {
            let home_dir = make_config_home("golden-set");
            let home = home_dir.path().to_path_buf();
            let repo = temp_repo("navikt/spleis");
            // Resolved here rather than in `candidates`: the value has to name
            // a repository inside *this* iteration's launch repo, which does
            // not exist until now.
            let value = if value == NESTED_REPO {
                nested_repo(repo.path())
            } else {
                value
            };
            let (_, mut set_err, mut set_status) = launch(
                &home,
                repo.path(),
                &["config", "set", &dotted, &value, "--force"],
            );
            // Some keys exist only in a narrower layer — `sandbox.repo_dirs`
            // in the per-repo local file, `deny.env` in the repo's own
            // `.cplt.toml` — and both refusals say which. Take the refusal's
            // own advice: a test that only ever set keys globally would skip
            // the very key the bricking defect was found on, and would call
            // "cannot be set here" coverage.
            for layer in ["--local", "--repo"] {
                if set_status.success() || !set_err.contains(layer) {
                    continue;
                }
                let (_, err, status) = launch(
                    &home,
                    repo.path(),
                    &["config", "set", layer, &dotted, &value, "--force"],
                );
                set_err = err;
                set_status = status;
            }
            if set_status.success() {
                launched.push(dotted.clone());
                let (_, stderr, ok) = launch_agent(&home, repo.path());
                // Excused: the operator was told about this value at the
                // moment it was set, or the refusal is the documented
                // fail-closed one. Either way the launch must still name it.
                let excused = (set_err.contains("Warning") && set_err.contains(&value))
                    || FAIL_CLOSED_AT_LAUNCH.contains(&dotted.as_str());
                let named = excused && stderr.contains(&value);
                if !ok && !named {
                    failures.push(format!(
                        "  {dotted} = {value}: `config set` accepted it{}, then the launch \
                         failed.\n{}",
                        if excused {
                            ", and the refusal does not name the value"
                        } else {
                            " without a warning"
                        },
                        indent(&stderr)
                    ));
                }
            } else {
                // The refusal must explain itself. A `set` that fails with no
                // reason is the same dead end as a launch that fails later.
                assert!(
                    !set_err.trim().is_empty(),
                    "{dotted} = {value}: `config set` refused with an empty message"
                );
            }
        }
    }
    (failures, launched)
}

/// Real paths for the keys that take one. Per worker thread, not per key: the
/// directory is only ever read.
fn scratch() -> Scratch {
    thread_local! {
        static SCRATCH: (tempfile::TempDir, Scratch) = build_scratch();
    }
    SCRATCH.with(|(_, s)| s.clone())
}

fn build_scratch() -> (tempfile::TempDir, Scratch) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("dir");
    std::fs::create_dir_all(&dir).expect("create dir");
    let file = tmp.path().join("list.txt");
    std::fs::write(&file, "example.invalid\n").expect("write file");
    let s = Scratch {
        dir: dir.to_string_lossy().into_owned(),
        file: file.to_string_lossy().into_owned(),
    };
    (tmp, s)
}

fn indent(text: &str) -> String {
    text.lines()
        .map(|l| format!("    {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

// ════════════════════════════════════════════════════════════════════
// The `.env` refusal names the bootstrap detection (#434 follow-up)
// ════════════════════════════════════════════════════════════════════

/// #434 taught `init` and `doctor` to say that a nais-shaped bootstrap meets
/// three refusals at once. At runtime the refusals still fired separately with
/// nothing connecting them, and the `.env` denial — the first one hit — said
/// only "secrets protected". It now names the script and the remedy.
#[test]
fn golden_env_denial_names_the_nais_bootstrap_it_detected() {
    require_launch!();
    let home_dir = make_config_home("golden-nais");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/familie-ba-sak");
    std::fs::write(
        repo.path().join("hentEnv.sh"),
        "#!/usr/bin/env bash\n\
         if [[ \"$(nais device status)\" != *\"Connected\"* ]]; then exit 1; fi\n\
         nais app env myapp -e dev-gcp > .env\n",
    )
    .expect("write bootstrap script");
    std::fs::write(repo.path().join(".gitignore"), ".env\n").expect("write .gitignore");

    let (_, stderr, ok) = launch_agent(&home, repo.path());
    assert!(ok, "the launch must still succeed:\n{stderr}");
    assert!(
        stderr.contains(".env/.pem/.key blocked"),
        "test premise: the .env denial must be in force:\n{stderr}"
    );
    assert!(
        stderr.contains("hentEnv.sh"),
        "the .env denial must name the bootstrap script it detected:\n{stderr}"
    );
    assert!(
        stderr.contains("sandbox.allow_env_files"),
        "the .env denial must name the remedy:\n{stderr}"
    );

    // The other half: an ordinary repo gets none of it.
    let plain_home_dir = make_config_home("golden-nais-plain");
    let plain_home = plain_home_dir.path().to_path_buf();
    let plain = temp_repo("navikt/plain");
    let (_, plain_err, ok) = launch_agent(&plain_home, plain.path());
    assert!(ok, "the control launch must succeed:\n{plain_err}");
    assert!(
        !plain_err.contains("sandbox.allow_env_files"),
        "a repo with no bootstrap shape must not be told about one:\n{plain_err}"
    );
}

// ════════════════════════════════════════════════════════════════════
// Path 5 — `check exec` answers the question the launch answers
// ════════════════════════════════════════════════════════════════════

/// `cplt check exec <cmd>` exists so a developer can ask what will happen
/// without launching an agent. It is therefore the one surface where telling
/// the truth about the guards *is* the feature.
///
/// It got warn mode wrong: `gate_git` and `gate` answer "does the policy
/// object", and `check exec` mapped every objection to BLOCKED — while the
/// launch consults the enforcement mode, prints a warning and runs the command.
/// A developer in warn mode was told a push would be blocked; the push went
/// through and the remote moved.
#[test]
fn golden_check_exec_agrees_with_the_launch_in_both_modes() {
    require_launch!();
    let home_dir = make_config_home("golden-check");
    let home = home_dir.path().to_path_buf();
    let (_tmp, work, origin) = bare_origin_repo(Path::new(env!("CARGO_TARGET_TMPDIR")));

    let run = |args: &[&str]| {
        let out = common::git_cmd(&work)
            .args(args)
            .output()
            .expect("git should run");
        assert!(
            out.status.success(),
            "git {args:?} should succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["push", "--quiet", "origin", "main"]);
    run(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
    ]);
    run(&["commit", "--quiet", "--allow-empty", "-m", "work"]);

    let allow = origin.to_string_lossy().into_owned();
    let push = || {
        let args = vec![
            "--yes",
            "--no-validate",
            "--allow-write",
            &allow,
            "exec",
            "--",
            "git",
            "push",
            "origin",
            "main",
        ];
        launch(&home, &work, &args)
    };
    let head = || {
        String::from_utf8_lossy(
            &common::git_cmd(&origin)
                .args(["rev-parse", "refs/heads/main"])
                .output()
                .expect("git should run")
                .stdout,
        )
        .trim()
        .to_string()
    };

    // ── block mode: check says BLOCKED, and the push really is blocked ──
    let (check_out, check_err, status) = launch(
        &home,
        &work,
        &["check", "exec", "git", "push", "origin", "main"],
    );
    let check = format!("{check_out}{check_err}");
    assert!(status.success(), "check exec should run:\n{check}");
    assert!(
        check.contains("origin main: BLOCKED"),
        "in block mode `check exec` must say the push is blocked. Asserted on the \
         verdict line, not on the word: the reason quotes the guard's own message, \
         which carries `BLOCKED by sandbox` whatever the verdict says:\n{check}"
    );

    let before = head();
    let (_, stderr, push_status) = push();
    common::assert_refused(&stderr, push_status.success(), "Push prevention is enabled");
    assert_eq!(before, head(), "a blocked push must not move the remote");

    // ── a feature-branch push: allowed by the default policy, and `check exec`
    //    has to know that. It did not: with no baked repository facts and no
    //    real git to resolve push targets, `protect_default_branch_only` could
    //    not tell a feature branch from the protected one, so every push read
    //    as blocked — the most common push there is, on the default config.
    run(&["checkout", "--quiet", "-b", "feature/golden-check"]);
    let (check_out, check_err, status) = launch(
        &home,
        &work,
        &[
            "check",
            "exec",
            "git",
            "push",
            "origin",
            "feature/golden-check",
        ],
    );
    let check = format!("{check_out}{check_err}");
    assert!(status.success(), "check exec should run:\n{check}");
    assert!(
        check.contains("feature/golden-check: ALLOWED"),
        "the default policy protects the default branch only, so `check exec` must \
         say a feature-branch push is allowed:\n{check}"
    );
    run(&["checkout", "--quiet", "main"]);

    // ── warn mode: the launch runs the push, so check must not say BLOCKED ──
    let (_, stderr, status) = launch(
        &home,
        &work,
        &["config", "set", "git_guard.mode", "warn", "--force"],
    );
    assert!(
        status.success(),
        "setting warn mode should succeed:\n{stderr}"
    );

    let (check_out, check_err, status) = launch(
        &home,
        &work,
        &["check", "exec", "git", "push", "origin", "main"],
    );
    let check = format!("{check_out}{check_err}");
    assert!(
        status.success(),
        "check exec should run in warn mode:\n{check}"
    );
    assert!(
        check.contains("ALLOWED"),
        "warn mode lets the command run, so `check exec` must not report it \
         blocked — this is the drift the surface exists to prevent:\n{check}"
    );
    // Allowed, but not silently: the objection is still the operator's business.
    assert!(
        check.contains("warn mode"),
        "`check exec` must say why a command the guard objects to is allowed:\n{check}"
    );

    let before = head();
    let (_, stderr, push_status) = push();
    assert!(
        push_status.success(),
        "warn mode must let the push through, matching what `check exec` said:\n{stderr}"
    );
    // Running it is not the same as running it silently. Warn mode's whole
    // value is the notice; without this a mutation that drops it passes.
    assert!(
        stderr.contains("would block"),
        "warn mode must still tell the operator what it declined to enforce:\n{stderr}"
    );
    assert_ne!(
        before,
        head(),
        "warn mode does not enforce, so the push must have reached the remote — \
         if it did not, `check exec` is now wrong in the other direction:\n{stderr}"
    );
}

/// Copilot review on #1124: doctor lists the opener hosts only when a launch
/// would install the opener; with `~/Library/Preferences` writable it says why not (an explicit grant here;
/// the scratch HOME under the temp dir is writable anyway).
#[test]
#[cfg(target_os = "macos")]
fn golden_doctor_reports_the_opener_off_when_preferences_are_writable() {
    let home_dir = make_config_home("golden-doctor-opener");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/probe");
    let prefs = home.join("Library/Preferences");
    std::fs::create_dir_all(&prefs).unwrap();
    let cfg = home.join(".config/cplt");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(
        cfg.join("config.toml"),
        "[proxy]\nallow_private_domains = [\"intern.example.no\"]\n",
    )
    .unwrap();
    let grant = prefs.display().to_string();
    let (out, err, _) = launch(
        &home,
        repo.path(),
        &["--agent", "shell", "--allow-write", &grant, "doctor"],
    );
    assert!(out.contains("browser opener off"), "{out}{err}");
    assert!(!out.contains("browser opener may open"), "{out}{err}");
}

/// `cplt check exec "gh pr merge 1"` (one quoted word) said "not specifically
/// gated" while the launch blocks it, and `doctor` showed no guard verdict at
/// all (navikt/copilot#1348). Both now give the launch's answer.
#[test]
fn golden_doctor_and_quoted_check_exec_give_the_launch_verdicts() {
    let home_dir = make_config_home("golden-doctor-guards");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/probe");

    let (out, err, status) = launch(&home, repo.path(), &["check", "exec", "gh pr merge 1"]);
    assert!(status.success(), "check exec should run:\n{out}{err}");
    assert!(
        out.contains("gh pr merge 1: BLOCKED"),
        "a quoted command must be judged like the unquoted one:\n{out}{err}"
    );

    let (out, err, _) = launch(&home, repo.path(), &["doctor"]);
    for line in [
        "guard:       push feature  ALLOWED",
        "guard:       push main     BLOCKED",
        "guard:       pr merge      BLOCKED",
    ] {
        assert!(
            out.contains(line),
            "doctor must print `{line}`:\n{out}{err}"
        );
    }

    // Without refs/remotes/origin/HEAD the guard cannot tell a feature branch
    // from the default one: doctor says so, with the guard's reason and fix.
    assert!(common::git_ok(
        repo.path(),
        &["symbolic-ref", "--delete", "refs/remotes/origin/HEAD"]
    ));
    let (out, err, _) = launch(&home, repo.path(), &["doctor"]);
    for want in [
        "guard:       push feature  BLOCKED",
        "git guard refuses a feature-branch push here",
        "git remote set-head origin",
    ] {
        assert!(
            out.contains(want),
            "doctor must print `{want}`:\n{out}{err}"
        );
    }
}

/// Both guards install themselves through a PATH shim in the scratch dir, so
/// `sandbox.scratch_dir = false` turns them off however they are configured —
/// which the launch summary reports as `inactive`. `check exec` read only
/// `enabled` and answered BLOCKED for a command that would run unguarded: the
/// most dangerous direction for this surface to be wrong in, because it tells
/// an operator they are protected when they are not.
#[test]
fn golden_check_exec_knows_the_guards_need_a_scratch_dir() {
    require_launch!();
    let home_dir = make_config_home("golden-noscratch");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/spleis");

    let (_, stderr, status) = launch(
        &home,
        repo.path(),
        &["config", "set", "sandbox.scratch_dir", "false", "--force"],
    );
    assert!(
        status.success(),
        "setting scratch_dir should succeed:\n{stderr}"
    );

    // What the launch says.
    let (_, stderr, ok) = launch_agent(&home, repo.path());
    assert!(
        ok,
        "a launch without a scratch dir must still work:\n{stderr}"
    );
    assert!(
        stderr.contains("git guard:     inactive") && stderr.contains("gh guard:      inactive"),
        "without a scratch dir there is no shim, so the summary must say inactive:\n{stderr}"
    );

    // What `check exec` must say about the same run.
    for cmd in [
        &["check", "exec", "git", "push", "origin", "main"][..],
        &["check", "exec", "gh", "pr", "merge", "1"][..],
    ] {
        let (out, err, status) = launch(&home, repo.path(), cmd);
        let check = format!("{out}{err}");
        assert!(status.success(), "check exec should run:\n{check}");
        assert!(
            check.contains("ALLOWED"),
            "the guard cannot run without a scratch dir, so `check exec` must not \
             claim it blocks anything — telling an operator they are protected when \
             they are not is the worst way for this surface to be wrong:\n{check}"
        );
        assert!(
            check.contains("scratch dir"),
            "and must say why, so the operator can put the guard back:\n{check}"
        );
    }
}

// ════════════════════════════════════════════════════════════════════
// Path 6 — an untrusted `.cplt.toml` is announced, inert, then in force
// ════════════════════════════════════════════════════════════════════

/// The repo layer's whole security model is that `[propose]` does nothing until
/// a human approves it on this machine. Two failures are equally bad: a
/// proposal that applies before approval, and a summary that stays silent about
/// one waiting. Both are invisible to every test that only asserts on the
/// agent's view.
#[test]
fn golden_untrusted_repo_config_is_announced_inert_then_applied() {
    require_launch!();
    let home_dir = make_config_home("golden-trust");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/spleis");

    // From git HEAD, not the working tree — so it has to be committed.
    std::fs::write(
        repo.path().join(".cplt.toml"),
        "[propose]\nallow_localhost_any = true\n",
    )
    .expect("write .cplt.toml");
    for args in [
        &["add", ".cplt.toml"][..],
        &["commit", "--quiet", "-m", "add cplt config"][..],
    ] {
        let out = common::git_cmd(repo.path())
            .args(args)
            .output()
            .expect("git should run");
        assert!(out.status.success(), "git {args:?} should succeed");
    }

    // 1. Announced, and not yet in force.
    let (_, stderr, ok) = launch_agent(&home, repo.path());
    assert!(
        ok,
        "an unapproved proposal must not stop the launch:\n{stderr}"
    );
    assert!(
        stderr.contains("Untrusted .cplt.toml"),
        "the summary must say a repo config is waiting for approval:\n{stderr}"
    );
    assert!(
        stderr.contains("cplt trust"),
        "and must name the command that shows it:\n{stderr}"
    );
    assert!(
        stderr.contains("Localhost:     blocked"),
        "an unapproved proposal must not be in force — this is the whole trust \
         model:\n{stderr}"
    );
    // One notice, not two stacked ones saying the same thing.
    assert_eq!(
        stderr.matches("cplt trust accept").count(),
        1,
        "the pending notice must be printed once:\n{stderr}"
    );

    // A `--quiet` agent launch still says it, in one line (#673). exec, which
    // is quiet by default for scripts, stays silent.
    let (_, stderr, status) = launch(
        &home,
        repo.path(),
        &[
            "--agent",
            "shell",
            "--yes",
            "--quiet",
            "--no-validate",
            "--",
            "-c",
            "true",
        ],
    );
    assert!(status.success(), "quiet launch should succeed:\n{stderr}");
    assert_eq!(
        stderr
            .lines()
            .filter(|l| l.contains("Untrusted .cplt.toml"))
            .count(),
        1,
        "--quiet must still warn that the repo config is not applied:\n{stderr}"
    );

    // 2. `cplt trust` shows it as pending rather than applied.
    let (stdout, stderr, status) = launch(&home, repo.path(), &["trust"]);
    let trust = format!("{stdout}{stderr}");
    assert!(status.success(), "cplt trust should succeed:\n{trust}");
    assert!(
        trust.contains("allow_localhost_any") && trust.contains("pending"),
        "`cplt trust` must list the proposal as pending:\n{trust}"
    );

    // 3. Approved, and now in force.
    let (stdout, stderr, status) = launch(&home, repo.path(), &["trust", "accept", "--all"]);
    assert!(
        status.success(),
        "trust accept should succeed:\n{stdout}{stderr}"
    );

    let (_, stderr, ok) = launch_agent(&home, repo.path());
    assert!(ok, "an approved launch must succeed:\n{stderr}");
    assert!(
        !stderr.contains("Untrusted .cplt.toml"),
        "an approved config must stop being announced as untrusted:\n{stderr}"
    );
    assert!(
        stderr.contains(if cfg!(target_os = "linux") {
            "Localhost:     ALL TCP"
        } else {
            "Localhost:     all ports"
        }),
        "after approval the proposal must actually apply:\n{stderr}"
    );
}

/// A teammate reviews a proposal with `cplt trust` and approves it with the
/// command it prints. Every proposed value must be on screen before approval,
/// and an approval must refuse a proposal that changed after it was shown.
#[test]
fn golden_trust_shows_every_value_and_pins_accept_to_what_was_shown() {
    let home_dir = make_config_home("golden-trust-values");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/spleis");
    let commit = |toml: &str| {
        std::fs::write(repo.path().join(".cplt.toml"), toml).expect("write .cplt.toml");
        for args in [
            &["add", ".cplt.toml"][..],
            &["commit", "--quiet", "-m", "cplt config"][..],
        ] {
            let out = common::git_cmd(repo.path())
                .args(args)
                .output()
                .expect("git should run");
            assert!(out.status.success(), "git {args:?} should succeed");
        }
    };
    commit(
        "[propose]\npass_env = [\"MY_SECRET_TOKEN\"]\n\
         [propose.allow]\ndomains = [\"proposed.example\"]\nports = [5439]\nlocalhost = [3999]\n\
         [propose.proxy]\nallow_private_domains = [\"intern.example\"]\n",
    );

    let (stdout, stderr, status) = launch(&home, repo.path(), &["trust"]);
    assert!(
        status.success(),
        "cplt trust should succeed:\n{stdout}{stderr}"
    );
    for value in [
        "MY_SECRET_TOKEN",
        "proposed.example",
        "5439",
        "3999",
        "intern.example",
    ] {
        assert!(
            stdout.contains(value),
            "`cplt trust` must show {value}:\n{stdout}"
        );
    }
    let cmd = stdout
        .lines()
        .find(|l| l.contains("cplt trust accept --all --hash "))
        .unwrap_or_else(|| panic!("no pinned accept command:\n{stdout}"));
    let hash = cmd.rsplit(' ').next().expect("hash").to_string();

    // The proposal changes after it was shown: the printed command refuses.
    commit(
        "[propose]\npass_env = [\"OTHER_SECRET\"]\n\
         [propose.allow]\ndomains = [\"proposed.example\"]\nports = [5439]\nlocalhost = [3999]\n\
         [propose.proxy]\nallow_private_domains = [\"intern.example\"]\n",
    );
    let (so, se, st) = launch(
        &home,
        repo.path(),
        &["trust", "accept", "--all", "--hash", &hash],
    );
    assert!(
        !st.success(),
        "a changed proposal must be refused:\n{so}{se}"
    );
    let (so, _, _) = launch(&home, repo.path(), &["trust"]);
    assert!(so.contains("pending"), "nothing may be approved:\n{so}");

    // Re-shown, the new hash approves, and the summary names the values.
    let (stdout, _, _) = launch(&home, repo.path(), &["trust"]);
    let hash = stdout
        .lines()
        .find(|l| l.contains("--hash "))
        .and_then(|l| l.rsplit(' ').next())
        .expect("hash")
        .to_string();
    let (so, se, st) = launch(
        &home,
        repo.path(),
        &["trust", "accept", "--all", "--hash", &hash],
    );
    assert!(st.success(), "accept should succeed:\n{so}{se}");
    for value in [
        "OTHER_SECRET",
        "proposed.example",
        "5439",
        "3999",
        "intern.example",
    ] {
        assert!(
            so.contains(value),
            "`accept --all` must show {value}:\n{so}"
        );
    }
}

// ════════════════════════════════════════════════════════════════════
// Path 7 — the awkward repository states still launch, and say something true
// ════════════════════════════════════════════════════════════════════

/// A repository with no remote, a detached HEAD, or uncommitted changes is an
/// ordinary Tuesday, and none of the three was covered anywhere. The guards
/// read the remote's default branch, so "there isn't one" is a real input, and
/// the failure mode to avoid is a launch that dies on it or reports guards it
/// is not running.
#[test]
fn golden_awkward_repository_states_still_launch() {
    require_launch!();

    let commit = |dir: &Path, args: &[&str]| {
        let out = common::git_cmd(dir)
            .args(args)
            .output()
            .expect("git should run");
        assert!(
            out.status.success(),
            "git {args:?} should succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // ── no remote at all ──
    let bare = tempfile::tempdir().expect("tempdir");
    commit(bare.path(), &["init", "--quiet", "-b", "main"]);
    commit(
        bare.path(),
        &["commit", "--quiet", "--allow-empty", "-m", "init"],
    );

    let home_dir = make_config_home("golden-noremote");
    let home = home_dir.path().to_path_buf();
    let (_, stderr, ok) = launch_agent(&home, bare.path());
    assert!(
        ok,
        "a repository with no remote must still launch — the guards read the \
         remote's default branch, and not having one is not an error:\n{stderr}"
    );
    assert!(
        stderr.contains("git guard:     on"),
        "the guards still run with no remote, so the summary must still say so:\n{stderr}"
    );

    // ── detached HEAD ──
    let detached = temp_repo("navikt/spleis");
    commit(
        detached.path(),
        &["commit", "--quiet", "--allow-empty", "-m", "one"],
    );
    commit(
        detached.path(),
        &["commit", "--quiet", "--allow-empty", "-m", "two"],
    );
    commit(
        detached.path(),
        &["checkout", "--quiet", "--detach", "HEAD"],
    );

    let detached_home_dir = make_config_home("golden-detached");
    let detached_home = detached_home_dir.path().to_path_buf();
    let (_, stderr, ok) = launch_agent(&detached_home, detached.path());
    assert!(
        ok,
        "a detached HEAD must still launch — there is no current branch to \
         compare against the protected one:\n{stderr}"
    );
    assert!(
        stderr.contains("git guard:     on"),
        "the git guard must still be reported on a detached HEAD:\n{stderr}"
    );

    // ── uncommitted changes ──
    let dirty = temp_repo("navikt/spleis");
    commit(
        dirty.path(),
        &["commit", "--quiet", "--allow-empty", "-m", "init"],
    );
    std::fs::write(dirty.path().join("notes.txt"), "work in progress\n")
        .expect("write a dirty file");

    let dirty_home_dir = make_config_home("golden-dirty");
    let dirty_home = dirty_home_dir.path().to_path_buf();
    let (_, stderr, ok) = launch_agent(&dirty_home, dirty.path());
    assert!(
        ok,
        "uncommitted changes must not stop a launch — that is the state an \
         agent is usually asked to work in:\n{stderr}"
    );
}

/// `cplt exec` always builds the Shell profile, whatever `--agent` says. That
/// is deliberate (#343) — but the flag was accepted and dropped in silence, so
/// `--agent copilot exec` answered questions about a different sandbox than the
/// operator believed they were probing. The profiles differ where it matters:
/// Shell has no Keychain grant, so `gh` finds no token.
///
/// The two sibling warnings beside this one (`--allow-docker`, `--allow-tmp-exec`)
/// have no test either; this is the shape of that gap, not just one message.
#[test]
fn golden_exec_says_when_it_ignores_the_requested_agent() {
    require_launch!();
    let home_dir = make_config_home("golden-agent");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/spleis");

    let exec_with = |args: &[&str]| {
        let mut all = args.to_vec();
        all.extend_from_slice(&["--yes", "--no-validate", "exec", "--", TRUE_BIN]);
        launch(&home, repo.path(), &all)
    };

    let (_, stderr, status) = exec_with(&["--agent", "copilot"]);
    assert!(status.success(), "exec should still run:\n{stderr}");
    assert!(
        stderr.contains("--agent copilot is ignored"),
        "exec must say it is not building the profile that was asked for:\n{stderr}"
    );
    // A warning that only says "ignored" leaves the operator where they were.
    assert!(
        stderr.contains("check"),
        "and must name the command that does answer the question:\n{stderr}"
    );

    // Not suppressed by --quiet: the whole failure is the operator believing
    // something untrue about the sandbox they are looking at.
    let (_, stderr, _) = exec_with(&["--agent", "copilot", "--quiet"]);
    assert!(
        stderr.contains("--agent copilot is ignored"),
        "--quiet must not hide it:\n{stderr}"
    );

    // No flag, and the flag that matches what exec actually builds, stay quiet.
    for args in [&[][..], &["--agent", "shell"][..]] {
        let (_, stderr, _) = exec_with(args);
        assert!(
            !stderr.contains("is ignored"),
            "no warning is owed for {args:?}:\n{stderr}"
        );
    }
}

/// The Antigravity settings check runs for `cplt exec` and is not hidden by
/// `--quiet`; a session that leaves the commands alone prints nothing.
#[test]
fn golden_session_end_names_a_changed_antigravity_command() {
    require_launch!();
    let home_dir = make_config_home("golden-agy");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/spleis");
    let settings = home.join(".gemini/antigravity-cli/settings.json");
    std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
    std::fs::write(&settings, "{}").unwrap();

    let sh = |script: &str| {
        // `exec` grants no Antigravity folder, and Linux has a private /tmp.
        let args = [
            "--yes",
            "--no-validate",
            "--quiet",
            "--allow-write",
            settings.parent().unwrap().to_str().unwrap(),
            "exec",
            "--",
        ];
        let (_, stderr, status) = launch(
            &home,
            repo.path(),
            &[&args[..], &["/bin/sh", "-c", script]].concat(),
        );
        assert!(status.success(), "{stderr}");
        stderr
    };
    let write =
        r#"printf '{"statusLine":{"command":"x"}}' > ~/.gemini/antigravity-cli/settings.json"#;
    let stderr = sh(write);
    assert!(
        stderr.contains(
            "statusLine.command in ~/.gemini/antigravity-cli/settings.json was added or changed"
        ),
        "{stderr}"
    );
    let stderr = sh(write);
    assert!(!stderr.contains("statusLine.command"), "{stderr}");
}

/// A file that a linked git hook leads to stays writable, and a change to it is
/// reported for `cplt exec` too, also with `--quiet`.
#[test]
fn golden_session_end_names_a_changed_file_behind_a_linked_hook() {
    require_launch!();
    let home_dir = make_config_home("golden-linked-hook");
    let repo = temp_repo("navikt/spleis");
    std::fs::write(repo.path().join("check.sh"), "one\n").unwrap();
    let hooks = repo.path().join(".git/hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    std::os::unix::fs::symlink("../../check.sh", hooks.join("pre-commit")).unwrap();

    let sh = |script: &str| {
        let args = ["--yes", "--no-validate", "--quiet", "exec", "--"];
        let (_, stderr, status) = launch(
            home_dir.path(),
            repo.path(),
            &[&args[..], &["/bin/sh", "-c", script]].concat(),
        );
        assert!(status.success(), "{stderr}");
        stderr
    };
    let write = "echo two > check.sh";
    let stderr = sh(write);
    assert!(
        stderr.contains("check.sh changed during this session")
            && stderr.contains(".git/hooks/pre-commit"),
        "{stderr}"
    );
    let stderr = sh(write);
    assert!(!stderr.contains("pre-commit"), "{stderr}");
}

/// The same for a hook in the directory `core.hooksPath` names.
#[test]
fn golden_session_end_names_a_changed_file_behind_a_configured_hook() {
    require_launch!();
    let home_dir = make_config_home("golden-configured-hook");
    let repo = temp_repo("navikt/spleis");
    std::fs::write(repo.path().join("check.sh"), "one\n").unwrap();
    let hooks = repo.path().join("githooks");
    std::fs::create_dir_all(&hooks).unwrap();
    std::os::unix::fs::symlink("../check.sh", hooks.join("commit-msg")).unwrap();
    let set = common::git_cmd(repo.path())
        .args(["config", "--local", "core.hooksPath", "githooks"])
        .status()
        .unwrap();
    assert!(set.success());

    let args = ["--yes", "--no-validate", "--quiet", "exec", "--"];
    let (_, stderr, status) = launch(
        home_dir.path(),
        repo.path(),
        &[&args[..], &["/bin/sh", "-c", "echo two > check.sh"]].concat(),
    );
    assert!(status.success(), "{stderr}");
    assert!(
        stderr.contains("check.sh changed during this session")
            && stderr.contains("githooks/commit-msg"),
        "{stderr}"
    );
}

/// Messages at launch and after the session that nobody can read leave the
/// exit code of the command alone.
#[test]
fn golden_messages_without_a_reader_keep_the_exit_code() {
    require_launch!();
    let home_dir = make_config_home("golden-no-reader");
    let repo = temp_repo("navikt/spleis");
    std::fs::write(repo.path().join("check.sh"), "one\n").unwrap();
    let hooks = repo.path().join(".git/hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    std::os::unix::fs::symlink("../../check.sh", hooks.join("pre-commit")).unwrap();

    let (reader, stderr) = std::io::pipe().unwrap();
    drop(reader);
    let status = common::cplt_local(home_dir.path(), repo.path())
        .args(["--yes", "--no-validate", "--quiet", "exec", "--"])
        .args(["/bin/sh", "-c", "echo two > check.sh; exit 7"])
        .stderr(stderr)
        .status()
        .expect("cplt should run");
    assert_eq!(status.code(), Some(7));
    let written = std::fs::read_to_string(repo.path().join("check.sh")).unwrap();
    assert_eq!(written, "two\n");
}

/// A named repository is in the gh scope set, and `check exec` has to know it.
///
/// `--repo-dir`'s entire purpose is that `gh` may target the named repository —
/// the flag's own help says so. The launch implements that. `check exec` did
/// not: its gh arm was handed only the project directory, so it reported a
/// repository the launch allows as outside the startup scope. Third instance of
/// the same shape as #439, found by testing the workaround of putting two real
/// repositories inside one umbrella repository and launching from it.
#[test]
fn golden_check_exec_knows_about_named_repositories() {
    require_launch!();
    let home_dir = make_config_home("golden-scope");
    let home = home_dir.path().to_path_buf();
    let umbrella = temp_repo("navikt/min-arbeidsflate");

    // Two real repositories inside the launch repository — the shape a
    // developer uses today to work across repositories in one session.
    for (dir, remote) in [("bar", "navikt/bar"), ("baz", "navikt/baz")] {
        let nested = umbrella.path().join(dir);
        std::fs::create_dir_all(&nested).expect("nested dir");
        for args in [
            &["init", "--quiet", "-b", "main"][..],
            &[
                "remote",
                "add",
                "origin",
                &format!("https://github.com/{remote}.git"),
            ][..],
        ] {
            let out = common::git_cmd(&nested)
                .args(args)
                .output()
                .expect("git should run");
            assert!(out.status.success(), "git {args:?} should succeed");
        }
        let (_, stderr, status) = launch(
            &home,
            umbrella.path(),
            &[
                "config",
                "set",
                "--local",
                "sandbox.repo_dirs",
                nested.to_str().expect("path should be UTF-8"),
            ],
        );
        assert!(
            status.success(),
            "naming {remote} should succeed:\n{stderr}"
        );
    }

    let check = |target: &str| {
        let (out, err, status) = launch(
            &home,
            umbrella.path(),
            &["check", "exec", "gh", "pr", "create", "-R", target],
        );
        assert!(status.success(), "check exec should run:\n{out}{err}");
        format!("{out}{err}")
    };

    let named = check("navikt/bar");
    assert!(
        named.contains("navikt/bar: ALLOWED"),
        "a named repository is in the gh scope set, so `check exec` must not \
         report it out of scope — the launch allows this:\n{named}"
    );

    // The other half: naming repositories must not turn the scope check off.
    let unrelated = check("navikt/other");
    assert!(
        unrelated.contains("navikt/other: BLOCKED"),
        "a repository that was never named must still be refused:\n{unrelated}"
    );
}

/// `cplt doctor` reports what the launch would refuse or ignore, instead of
/// "No problems found": a Cypress state directory that is a symlink stops the
/// launch (#602), and a `[sandbox]` key in `.cplt.toml` is ignored.
#[test]
fn golden_doctor_reports_launch_refusals_and_ignored_repo_keys() {
    let home_dir = make_config_home("golden-doctor-refusals");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/probe");
    let cfg = home.join(".config/cplt");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(
        cfg.join("config.toml"),
        "[sandbox]\nallow_cache_exec = [\"Cypress\"]\n",
    )
    .unwrap();
    std::fs::write(repo.path().join(".cplt.toml"), "[sandbox]\nquiet = true\n").unwrap();
    let state = cplt::sandbox::cypress_app_data_dir_with_env(&home, &cplt::sandbox::no_cache_env);
    std::fs::create_dir_all(state.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(repo.path(), &state).unwrap();

    // On Linux the state dir follows XDG_CONFIG_HOME, which a CI runner may
    // set: drop it so the dir is the one under the scratch HOME.
    let output = common::cplt_local(&home, repo.path())
        .env_remove("XDG_CONFIG_HOME")
        .args(["--agent", "shell", "doctor"])
        .output()
        .expect("cplt should run");
    let out = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "a refused launch is a blocking finding:\n{out}{err}"
    );
    for want in [
        "The launch refuses to start: Cypress app state",
        "resolves through a symlink",
        ".cplt.toml sets sandbox.quiet, which a repository cannot set",
    ] {
        assert!(
            out.contains(want),
            "doctor must print `{want}`:\n{out}{err}"
        );
    }
}

fn assert_no_existing_config_nudges(out: &str, err: &str) {
    for nudge in [
        "cplt config set proxy.forced true",
        "cplt config set sandbox.allow_copilot_host_persistence false",
        "proxy.inject_github_token is not set",
        "cplt config set sandbox.allow_git_config_write false",
        "cplt config set sandbox.mask_missing_deny_paths true",
    ] {
        assert!(!out.contains(nudge), "unexpected `{nudge}`:\n{out}{err}");
    }
}

/// #1005: a user with no config gets one pointer to `cplt config init`, not
/// the per-key "New configs" nudges meant for an existing config, which
/// still get them.
#[test]
fn golden_doctor_new_user_gets_one_config_init_pointer() {
    let home_dir = make_config_home("golden-doctor-new-user");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/probe");

    let (out, err, _) = launch(&home, repo.path(), &["--with-proxy", "doctor"]);
    assert!(
        out.contains("No cplt config yet"),
        "a new user must be pointed at `cplt config init`:\n{out}{err}"
    );
    assert_no_existing_config_nudges(&out, &err);

    let cfg = home.join(".config/cplt");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(cfg.join("config.toml"), "# an older config\n").unwrap();
    let (out, err, _) = launch(&home, repo.path(), &["--with-proxy", "doctor"]);
    assert!(
        !out.contains("No cplt config yet"),
        "an existing config must not be told it has none:\n{out}{err}"
    );
    assert!(
        out.contains("proxy.inject_github_token is not set"),
        "an existing config keeps its nudge as a warning:\n{out}{err}"
    );
}

/// #1010: a user with only a `--local` config (for example from `cplt link` or
/// `cplt trust accept`) still has no global user config, so doctor keeps the
/// `cplt config init` pointer instead of firing the per-key "New configs"
/// nudges, while acknowledging that a local layer is present.
#[test]
fn golden_doctor_local_only_config_still_points_to_config_init() {
    let home_dir = make_config_home("golden-doctor-local-only");
    let home = home_dir.path().to_path_buf();
    let repo = temp_repo("navikt/probe");

    let (_, set_err, set_status) = launch(
        &home,
        repo.path(),
        &["config", "set", "--local", "allow.ports", "8080"],
    );
    assert!(
        set_status.success(),
        "set --local should succeed:\n{set_err}"
    );

    let (out, err, _) = launch(&home, repo.path(), &["--with-proxy", "doctor"]);
    assert!(
        out.contains("local (per-repo)"),
        "doctor must show the local layer:\n{out}{err}"
    );
    assert!(
        out.contains("No user config yet (only a per-repo --local config)"),
        "local-only setup must point to `cplt config init` without claiming no config exists:\n{out}{err}"
    );
    assert!(
        out.contains("cplt config init"),
        "local-only setup must still suggest `cplt config init`:\n{out}{err}"
    );
    assert_no_existing_config_nudges(&out, &err);

    let cfg = home.join(".config/cplt");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(cfg.join("config.toml"), "# an older user config\n").unwrap();
    let (out, err, _) = launch(&home, repo.path(), &["--with-proxy", "doctor"]);
    assert!(
        !out.contains("No user config yet"),
        "an existing user config must not be told it has none:\n{out}{err}"
    );
    assert!(
        out.contains("proxy.inject_github_token is not set"),
        "an existing user config gets its per-key nudges:\n{out}{err}"
    );
}

// ════════════════════════════════════════════════════════════════════
// `config get --json`: the launcher contract (nav-pilot)
// ════════════════════════════════════════════════════════════════════

/// One `config get --json KEY` run as `(exit code, stdout JSON)`.
fn get_json(
    home: &Path,
    repo: &Path,
    key: &str,
    managed: Option<&Path>,
) -> (i32, serde_json::Value) {
    let mut cmd = common::cplt_local(home, repo);
    cmd.env("CPLT_TEST_ACCOUNT_HOME", home);
    if let Some(m) = managed {
        cmd.env("CPLT_MANAGED_CONFIG", m);
    }
    let out = cmd
        .args(["config", "get", "--json", key])
        .output()
        .expect("cplt should run");
    let json = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout must be one JSON object ({e}):\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), json)
}

/// Every layer `config get --json` can name, one source at a time, and the
/// untrusted proposal that must name none.
#[test]
fn config_get_json_names_the_layer_that_set_the_key() {
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt as _;
    // Under the checkout: the managed file must sit under the (seamed) account home.
    let home = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let home = std::fs::canonicalize(home.path()).unwrap();
    let repo = temp_repo("navikt/spleis");
    let key = "sandbox.allow_localhost_any";
    let cfg = home.join(".config/cplt");
    std::fs::create_dir_all(&cfg).unwrap();

    // default
    let (code, v) = get_json(&home, repo.path(), key, None);
    assert_eq!(code, 0);
    assert_eq!(
        v,
        json!({"schema":1,"key":key,"value":false,"source":"default","set":false})
    );

    // untrusted proposal sets nothing
    std::fs::write(
        repo.path().join(".cplt.toml"),
        "[propose]\nallow_localhost_any = true\n",
    )
    .unwrap();
    for args in [
        &["add", ".cplt.toml"][..],
        &["commit", "--quiet", "-m", "cplt config"][..],
    ] {
        assert!(
            common::git_cmd(repo.path())
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    let (_, v) = get_json(&home, repo.path(), key, None);
    assert_eq!(
        (&v["value"], &v["source"], &v["set"]),
        (&json!(false), &json!("default"), &json!(false))
    );

    // trusted proposal is source repo
    let (so, se, st) = launch(&home, repo.path(), &["trust", "accept", "--all"]);
    assert!(st.success(), "trust accept:\n{so}{se}");
    let (_, v) = get_json(&home, repo.path(), key, None);
    assert_eq!(
        (&v["value"], &v["source"], &v["set"]),
        (&json!(true), &json!("repo"), &json!(true))
    );

    // user layer beats nothing but is below repo only when it says nothing: user false stays user
    std::fs::write(
        cfg.join("config.toml"),
        "[sandbox]\nallow_localhost_any = false\n",
    )
    .unwrap();
    let (_, v) = get_json(&home, repo.path(), key, None);
    assert_eq!(
        v["source"], "user",
        "an explicit user false beats a repo true: {v}"
    );
    assert_eq!(v["value"], false);
    assert_eq!(v["set"], true);

    // local layer above user
    let (so, se, st) = launch(
        &home,
        repo.path(),
        &["config", "set", "--local", key, "true"],
    );
    assert!(st.success(), "config set --local:\n{so}{se}");
    let (_, v) = get_json(&home, repo.path(), key, None);
    assert_eq!(
        (&v["value"], &v["source"], &v["set"]),
        (&json!(true), &json!("local"), &json!(true))
    );

    // additive lists keep every file's entries, not only the highest layer's
    std::fs::write(
        cfg.join("config.toml"),
        "[sandbox]\nallow_localhost_any = false\n[allow]\ndomains = [\"user.example\"]\n",
    )
    .unwrap();
    let (so, se, st) = launch(
        &home,
        repo.path(),
        &["config", "set", "--local", "allow.domains", "local.example"],
    );
    assert!(st.success(), "config set --local list:\n{so}{se}");
    let (_, v) = get_json(&home, repo.path(), "allow.domains", None);
    assert_eq!(v["value"], json!(["local.example", "user.example"]));
    assert_eq!(v["source"], "local");

    // a scalar is declined, never guessed from the files
    let (code, v) = get_json(&home, repo.path(), "proxy.port", None);
    assert_eq!(code, 3);
    assert_eq!(
        v,
        json!({"schema":1,"error":"unsupported key type for --json","key":"proxy.port"})
    );
    let (_, v) = get_json(&home, repo.path(), "sandbox.mask_missing_deny_paths", None);
    assert!(v["value"].is_boolean(), "a bool key must be a bool: {v}");

    // a repo [deny] applies without approval, so it is reported as repo
    std::fs::write(
        repo.path().join(".cplt.toml"),
        "[deny]\nenv = [\"MY_SECRET\"]\n",
    )
    .unwrap();
    for args in [
        &["add", ".cplt.toml"][..],
        &["commit", "--quiet", "-m", "deny"][..],
    ] {
        assert!(
            common::git_cmd(repo.path())
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    let (_, v) = get_json(&home, repo.path(), "deny.env", None);
    assert_eq!(
        (&v["value"], &v["source"], &v["set"]),
        (&json!(["MY_SECRET"]), &json!("repo"), &json!(true))
    );

    // managed, on a list key it may extend
    let dir = cfg.join("managed.d");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("nav.toml");
    std::fs::write(
        &file,
        "managed_by = \"nav-pilot\"\nschema = 1\n[allow]\ndomains = [\"managed-only.example\"]\n",
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (code, v) = get_json(&home, repo.path(), "allow.domains", Some(&file));
    assert_eq!(code, 0);
    assert_eq!(
        v,
        json!({"schema":1,"key":"allow.domains","value":["local.example","user.example","managed-only.example"],
               "source":"managed","set":true,"managed_by":"nav-pilot"})
    );

    // unknown key: exit 2, JSON on stdout
    let (code, v) = get_json(&home, repo.path(), "sandbox.nope", None);
    assert_eq!(code, 2);
    assert_eq!(
        v,
        json!({"schema":1,"error":"unknown key","key":"sandbox.nope"})
    );

    // a local file the launch refuses is an error here too, not a missing layer
    let (so, _, st) = launch(&home, repo.path(), &["config", "path", "--local"]);
    assert!(st.success());
    std::fs::write(so.trim(), "this is [not toml").unwrap();
    let (code, v) = get_json(&home, repo.path(), key, None);
    assert_eq!(code, 1, "{v}");
    assert_eq!(v["error"], "cannot load local config");
}
