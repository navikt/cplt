//! Shared test isolation helpers.
//!
//! Tests must not inherit the machine they run on. Two failures traced to the
//! same root (issue #245): one test asserted a property of one developer's
//! `~/.config/cplt/config.toml` while exercising nothing, and six e2e tests
//! only passed when the checkout's `origin` happened to be `navikt/cplt`.
//!
//! The cure is structural. Every `Command` a test spawns is built here with
//! the ambient state already neutralised, so a test has to opt *out* of
//! isolation (`cplt_cmd_with_ambient_config`) rather than remember to opt in.
//! Do not reach for `Command::new` directly in a test — a convention that
//! depends on memory has already failed twice.

// This turns off the #239 *security* lint only: a test binary is not the
// unsandboxed parent around an agent session, so the PATH-hijack hazard
// `disallowed_methods` guards against does not apply here. It grants no
// licence to spawn ad hoc: the #245 isolation rule stands unchanged, and every
// `Command` a test spawns is still built through the `tests/common` helpers,
// which no lint can enforce and review does.
#![allow(clippy::disallowed_methods)]
#![allow(dead_code)] // not every test binary uses every helper

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

/// A `CPLT_CONFIG` value that can never name a real file: `/dev/null` is a
/// character device, so nothing can exist beneath it. Config resolution falls
/// through to the built-in defaults instead of the developer's dotfiles.
pub const NO_CONFIG: &str = "/dev/null/nonexistent";

/// Path to the `cplt` binary built for this test run.
#[must_use]
pub fn binary_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cplt"))
}

/// A `cplt` `Command` isolated from the developer's config file.
///
/// `gh_guard.enabled`, `sandbox.preset`, `allow_localhost_any` and every other
/// key resolve as CLI flag > config > default. Without this the "default"
/// under test is whatever the machine happens to have configured.
#[must_use]
pub fn cplt_cmd() -> Command {
    cplt_cmd_at(&binary_path())
}

/// [`cplt_cmd`] for a copy of the binary at `bin`.
#[must_use]
pub fn cplt_cmd_at(bin: &std::path::Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env("CPLT_CONFIG", NO_CONFIG);
    with_scratch_home(&mut cmd);
    // Greppable stderr. The summary pads its columns and colours them, so a
    // test that reads it either matches the escape codes or settles for a
    // case-insensitive substring — which is what the one test reading the
    // summary did. NO_COLOR is a documented cplt input (see `ui::no_color`),
    // not a test-only backdoor.
    cmd.env("NO_COLOR", "1");
    // `FORCE_COLOR` outranks `NO_COLOR` in `ui::no_color`, and npm and a good
    // many CI jobs export it — so without this, colour codes land between
    // `gh guard:` and `on` on exactly the machines least likely to be watched.
    cmd.env_remove("FORCE_COLOR");
    // A developer's OpenCode overrides would leak their GitHub MCP entry in.
    for v in [
        "OPENCODE_CONFIG_CONTENT",
        "OPENCODE_CONFIG_DIR",
        "OPENCODE_CONFIG",
    ] {
        cmd.env_remove(v);
    }
    // Ambient NO_PROXY merges into proxy.upstream_no_proxy, so a developer's
    // value would decide which hosts skip a test's upstream.
    cmd.env_remove("NO_PROXY").env_remove("no_proxy");
    // Keep doctor off the network; tests of the probe remove this.
    cmd.env("CPLT_TEST_SKIP_NET_PROBE", "1");
    cmd
}

/// The developer's real `HOME`. A test that needs it opts in explicitly with
/// `.env("HOME", real_home())`; everything else gets [`scratch_home`].
///
/// # Panics
/// If `HOME` is unset.
#[must_use]
pub fn real_home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").expect("HOME should be set"))
}

/// One scratch `HOME` per test process, the default for every [`cplt_cmd`].
///
/// Since #831 every launch writes `~/.config/cplt/launch/*`, and the suites
/// left thousands of files in the developer's real HOME. The scratch HOME
/// lives *under* the real HOME rather than in `/tmp`: the sandbox makes `/tmp`
/// writable wholesale, so a `/tmp` HOME is not the deny-by-default tree the
/// suites assert on.
///
/// Statics are never dropped, so cleanup happens on the next run: creating
/// one removes every sibling whose pid is no longer alive. So the last run
/// always leaves one `~/.cplt-test-home-<pid>` dir behind until the next.
///
/// # Panics
/// If the directory cannot be created.
#[must_use]
pub fn scratch_home() -> &'static Path {
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    HOME.get_or_init(|| {
        let real = real_home();
        let prefix = ".cplt-test-home-";
        for e in std::fs::read_dir(&real).into_iter().flatten().flatten() {
            let name = e.file_name();
            let Some(pid) = name.to_str().and_then(|n| n.strip_prefix(prefix)) else {
                continue;
            };
            let alive = Command::new("/bin/kill")
                .args(["-0", pid])
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if !alive {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
        let name = format!("{prefix}{}", std::process::id());
        let home = real.join(&name);
        if std::fs::create_dir_all(&home).is_ok() {
            return home;
        }
        // Inside a cplt session the HOME root is not writable: fall back to
        // the temp dir, and say so, since that tree is not deny-by-default.
        let tmp = std::env::temp_dir().join(name);
        eprintln!(
            "NOTE: {} is not writable; scratch HOME is {} instead",
            real.display(),
            tmp.display()
        );
        std::fs::create_dir_all(&tmp).expect("scratch HOME should be creatable");
        tmp
    })
}

/// Point `HOME` at [`scratch_home`] and drop the XDG base directories, so
/// they derive from whatever `HOME` the test ends up setting rather than from
/// the developer's shell. A test that sets `HOME` itself afterwards wins.
pub fn with_scratch_home(cmd: &mut Command) {
    cmd.env("HOME", scratch_home())
        // Placeholder dirs stay after a launch; a test launching in the
        // checkout would leave them there. Tests about them remove this.
        .env("CPLT_TEST_NO_PLACEHOLDERS", "1")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("GH_CONFIG_DIR");
    // The developer's own GOPATH, PNPM_HOME, ... point outside the scratch
    // HOME, so cplt would warn that it ignores them (#1128).
    for tv in cplt::sandbox::TOOL_PATH_ENV_VARS {
        cmd.env_remove(tv.name);
    }
    // Read-only SDK dirs are checked separately from TOOL_PATH_ENV_VARS, and a
    // CI runner's JAVA_HOME lies outside the scratch HOME, so cplt would warn.
    cmd.env_remove("JAVA_HOME").env_remove("DOTNET_ROOT");
}

/// The checkout, canonicalized: the tree the suites build fixtures in when
/// the sandbox must execute them (exec is denied under `/tmp`).
///
/// It is also why a test that launches *in* the checkout can see warnings a
/// fresh project would not: when the checkout is a linked worktree whose
/// shared `.git` lies outside the [`scratch_home`] HOME, cplt says so on
/// stderr. A test asserting clean stderr builds its project under
/// [`scratch_home`] instead (see `e2e_exec_no_output_contamination`).
///
/// # Panics
/// If the working directory cannot be resolved.
#[must_use]
pub fn project_dir() -> PathBuf {
    std::fs::canonicalize(".").unwrap()
}

/// Whether this host can launch the sandbox: Seatbelt on macOS, Bubblewrap
/// elsewhere. Under `CPLT_TEST_REQUIRE_SANDBOX=1` (CI) a missing one fails
/// the test instead of skipping it.
///
/// # Panics
/// If the sandbox is required but unavailable.
#[must_use]
pub fn sandbox_usable() -> bool {
    let ok = if cfg!(target_os = "macos") {
        Command::new("sandbox-exec")
            .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
            .output()
    } else {
        Command::new("bwrap")
            .args(["--unshare-user", "--ro-bind", "/", "/", "--proc", "/proc"])
            .args(["--dev", "/dev", "/bin/true"])
            .output()
    }
    .is_ok_and(|o| o.status.success());
    if !ok {
        assert!(
            std::env::var("CPLT_TEST_REQUIRE_SANDBOX").as_deref() != Ok("1"),
            "sandbox required by CPLT_TEST_REQUIRE_SANDBOX but unavailable"
        );
        eprintln!("SKIPPED: sandbox not available (likely already sandboxed)");
    }
    ok
}

/// A dir under the checkout (exec is denied under `/tmp`) holding an
/// executable `name` that runs `body` under `/bin/sh`. Removed on drop,
/// panics included; the `.cplt-e2e-` prefix keeps the defensive
/// `.gitignore` pattern effective if a run is killed.
///
/// # Panics
/// If the directory or script cannot be created.
#[must_use]
pub fn fake_agent(name: &str, body: &str) -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new()
        .prefix(".cplt-e2e-fake-copilot-")
        .tempdir_in(project_dir())
        .expect("create fake agent dir");
    let script = dir.path().join(name);
    std::fs::write(&script, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// The opt-in to the real `HOME`, for tests that need what lives there (real
/// toolchains, paths under the checkout's HOME). `XDG_CONFIG_HOME` is the
/// cplt state root, so pointing it at [`scratch_home`] keeps launch state
/// out of the real `~/.config/cplt`.
///
/// The launch dir is created up front: cplt falls back to the legacy
/// `~/.config/cplt/launch` while the new one does not exist yet.
pub fn with_real_home(cmd: &mut Command) {
    let xdg = scratch_home().join(".config");
    std::fs::create_dir_all(xdg.join("cplt/launch")).expect("scratch launch dir");
    cmd.env("HOME", real_home()).env("XDG_CONFIG_HOME", xdg);
    // Real toolchains need their real SDK dirs: undo the scratch-HOME removal.
    for var in ["JAVA_HOME", "DOTNET_ROOT"] {
        if let Some(v) = std::env::var_os(var) {
            cmd.env(var, v);
        }
    }
}

/// A cplt PATH shim (#514) run directly, isolated the way [`cplt_cmd`] is: the
/// shim execs `cplt`, which then reads no ambient config unless the test
/// points `CPLT_CONFIG` somewhere itself. The environment is cleared, so the
/// test supplies `HOME` and `PATH` and nothing else leaks in.
#[must_use]
pub fn shim_cmd(shim: &Path) -> Command {
    let mut cmd = Command::new(shim);
    cmd.env_clear()
        .env("CPLT_TEST_NO_PLACEHOLDERS", "1")
        .env("CPLT_CONFIG", NO_CONFIG)
        .env("NO_COLOR", "1");
    cmd
}

/// A `cplt` `Command` that reads the ambient `~/.config/cplt/config.toml`.
///
/// Deliberately verbose: a test using this asserts something about config
/// *discovery*, and its assertions must hold for any config the reader's
/// machine might have. If that is not what you meant, use [`cplt_cmd`].
#[must_use]
pub fn cplt_cmd_with_ambient_config() -> Command {
    let mut cmd = Command::new(binary_path());
    cmd.env("CPLT_TEST_NO_PLACEHOLDERS", "1");
    cmd
}

/// Resolve a binary by name, preferring `/usr/bin` so the developer's PATH
/// cannot substitute a different implementation.
///
/// # Panics
/// If the binary is not found in `/usr/bin` or on `PATH`.
#[must_use]
pub fn binary_in_path(name: &str) -> PathBuf {
    let system = PathBuf::from("/usr/bin").join(name);
    if system.is_file() {
        return system;
    }
    std::env::split_paths(&std::env::var_os("PATH").expect("PATH should be set"))
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("{name} should be available in PATH"))
}

/// A `python3` that runs inside the sandbox, or `None` after saying why the
/// test is skipped.
///
/// The first `python3` on a developer's PATH is often a version-manager shim
/// (mise, asdf, pyenv) that reads its config from HOME and fails under the
/// sandbox; the interpreter it points at lives under HOME too, which the
/// sandbox denies. So: the first PATH entry that is neither a shim nor under
/// HOME, then `/usr/bin/python3`, and only one that starts inside a real cplt
/// sandbox: one that runs on the host but not in the sandbox skips the test.
#[must_use]
///
/// The path comes back shell-quoted, ready to splice into a `sh -c` line.
pub fn sandbox_python3() -> Option<String> {
    let in_sandbox = |p: &Path| {
        let Ok(proj) = tempfile::tempdir_in(scratch_home()) else {
            return false;
        };
        cplt_cmd()
            .args(["--yes", "--no-validate", "--quiet", "--agent", "shell"])
            .arg("--project-dir")
            .arg(proj.path())
            .args(["--", "-c", "\"$0\" -c pass"])
            .arg(p)
            .output()
            .is_ok_and(|o| o.status.success())
    };
    let home = real_home();
    let found = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|dir| {
            !dir.starts_with(&home) && !dir.components().any(|c| c.as_os_str() == "shims")
        })
        .map(|dir| dir.join("python3"))
        .chain(std::iter::once(PathBuf::from("/usr/bin/python3")))
        .find(|p| {
            p.is_file()
                && Command::new(p)
                    .args(["-c", "pass"])
                    // The xcrun stub caches under $HOME/Library/Caches (#1273).
                    .env("HOME", scratch_home())
                    .output()
                    .is_ok_and(|o| o.status.success())
                && in_sandbox(p)
        });
    if found.is_none() {
        eprintln!(
            "SKIP: no python3 that runs inside the sandbox (non-shim, outside HOME, or /usr/bin/python3)"
        );
    }
    found.map(|p| format!("'{}'", p.display().to_string().replace('\'', "'\\''")))
}

/// A native test command with no developer configuration or environment.
#[cfg(target_os = "macos")]
pub fn native_cmd(program: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("CPLT_TEST_NO_PLACEHOLDERS", "1")
        .env("PATH", "/usr/bin:/bin")
        .env("CPLT_CONFIG", NO_CONFIG)
        .env("NO_COLOR", "1");
    cmd
}

/// Build the power-monitor startup call used by Cypress's Chromium runtime.
///
/// A null notification port must be detected before querying its run-loop
/// source, where Chromium otherwise crashes when Seatbelt denies the open.
#[cfg(target_os = "macos")]
pub fn cypress_power_monitor_probe(project: &Path) -> PathBuf {
    let source = project.join("power-monitor.c");
    let binary = project.join("power-monitor");
    std::fs::write(
        &source,
        r#"#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <stdio.h>

static void power_changed(void *context, io_service_t service,
                          natural_t type, void *argument) {
    (void)context;
    (void)service;
    (void)type;
    (void)argument;
}

int main(void) {
    IONotificationPortRef port = NULL;
    io_object_t notifier = IO_OBJECT_NULL;
    io_connect_t root = IORegisterForSystemPower(NULL, &port, power_changed, &notifier);
    if (root == IO_OBJECT_NULL || port == NULL) {
        fprintf(stderr, "IORegisterForSystemPower denied\n");
        return 1;
    }
    int has_source = IONotificationPortGetRunLoopSource(port) != NULL;
    IODeregisterForSystemPower(&notifier);
    IOServiceClose(root);
    IONotificationPortDestroy(port);
    if (!has_source) {
        fprintf(stderr, "power monitor has no run-loop source\n");
        return 2;
    }
    puts("power-monitor:OK");
    return 0;
}
"#,
    )
    .expect("write Cypress power monitor probe");
    let output = native_cmd(&binary_in_path("clang"))
        .arg(&source)
        .args(["-Wall", "-Wextra", "-Werror", "-framework", "IOKit"])
        .args(["-framework", "CoreFoundation", "-o"])
        .arg(&binary)
        .output()
        .expect("compile Cypress power monitor probe");
    assert!(
        output.status.success(),
        "power monitor probe must compile: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    binary
}

/// A `git` `Command` in `dir`, isolated from the developer's global and system
/// git config.
///
/// Global config reaches a fixture repo as `commit.gpgsign` (no signing key on
/// CI, or none on the developer's machine), `core.hooksPath` (arbitrary hooks
/// running inside the fixture), `init.defaultBranch` and aliases. All of it
/// turns fixture setup into a property of the machine.
#[must_use]
pub fn git_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new(binary_in_path("git"));
    cmd.current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        // The same isolation takes the identity with it, and `git commit` then
        // fails with "Author identity unknown" — on a bare CI runner, never on
        // a developer machine that has a global `user.email`. Callers that set
        // these themselves still win; the point is that forgetting to is no
        // longer a Linux-only failure discovered in the merge queue.
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@test.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@test.com");
    cmd
}

/// Run an isolated `git` command in `dir` and return whether it succeeded.
pub fn git_ok(dir: &Path, args: &[&str]) -> bool {
    git_cmd(dir)
        .args(args)
        .output()
        .expect("git should run")
        .status
        .success()
}

/// A throwaway git repository whose `origin` is `remote` ("owner/name").
///
/// Anything that resolves a repository from the cwd — the gh-guard's scope
/// check above all — must run here rather than in the checkout, whose `origin`
/// is `navikt/cplt` only for people who cloned it directly.
///
/// # Panics
/// If `git init` or `git remote add` fails.
#[must_use]
pub fn temp_repo(remote: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    assert!(git_ok(dir.path(), &["init", "--quiet"]));
    assert!(git_ok(
        dir.path(),
        &[
            "remote",
            "add",
            "origin",
            &format!("https://github.com/{remote}.git"),
        ]
    ));
    // `git clone` records the remote's default branch here, and the git guard
    // reads it to decide what `protect_default_branch_only` protects. A repo
    // built by `git init` has none, which is not what these fixtures stand in
    // for.
    assert!(git_ok(
        dir.path(),
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ]
    ));
    dir
}

/// Assert a gate refused a command *for the stated reason*.
///
/// `assert!(!ok, …)` on its own is a vacuous assertion: it passes when the
/// command failed for any reason at all — a renamed flag clap rejects, a
/// fixture that never got built, a panic in the harness. Tests of that shape
/// have shipped green over guards that were never running (issue #126).
/// Pinning the refusal text is what separates "the policy blocked it" from "it
/// fell over on the way to the policy".
///
/// `reason` should be the distinguishing part of the message — the `Reason:`
/// line, not the `BLOCKED by sandbox` banner every refusal carries.
///
/// # Panics
/// If the command succeeded, or failed without emitting the refusal banner and
/// `reason`.
pub fn assert_refused(stderr: &str, ok: bool, reason: &str) {
    assert!(
        !ok,
        "must be refused, but the gate let it through.\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("BLOCKED by sandbox"),
        "must fail as a policy refusal, not for some other reason.\nstderr: {stderr}"
    );
    assert!(
        stderr.contains(reason),
        "refusal must name {reason:?}.\nstderr: {stderr}"
    );
}

// ── Golden-path harness (#431) ───────────────────────────────────────
//
// The e2e suite asserted on the agent's view of the sandbox and almost never
// on the operator's view of cplt, because reaching the operator's surfaces
// cost 40–60 lines of boilerplate per test. These helpers make a golden-path
// test a few lines: a scratch HOME, a launch, and the two strings it produced.

static SCRATCH_HOME_COUNTER: AtomicU32 = AtomicU32::new(0);

/// A scratch `HOME` with no cplt config in it.
///
/// Every operator-surface assertion needs one: `config set` writes under
/// `$HOME/.config/cplt`, and the launch reads it back from there, so the two
/// only agree about the same file if both see the same HOME.
///
/// The caller owns the directory; `std::fs::remove_dir_all` it when done.
///
/// # Panics
/// If the directory cannot be created.
#[must_use]
pub fn make_config_home(label: &str) -> PathBuf {
    // The pid is in the name because the counter is not: it is per process, so
    // two concurrent runs of the same test binary — one in a terminal, one in
    // an editor — would otherwise pick the same directory, and the
    // `remove_dir_all` below would delete the other run's HOME mid-launch.
    let home = std::env::temp_dir().join(format!(
        ".cplt-e2e-{label}-{}-{}",
        std::process::id(),
        SCRATCH_HOME_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).expect("scratch HOME should be creatable");
    home
}

/// A `cplt` `Command` that reads `home`'s config from inside `repo`.
///
/// `CPLT_CONFIG` is removed, not repointed: the per-repo local layer lives
/// beside the config file, and the whole point is to exercise the paths
/// `$HOME/.config/cplt/{config.toml,local/}` that a real run uses.
#[must_use]
pub fn cplt_local(home: &Path, repo: &Path) -> Command {
    let mut cmd = cplt_cmd();
    cmd.current_dir(repo)
        .env("HOME", home.to_str().expect("HOME path should be UTF-8"))
        .env_remove("CPLT_CONFIG");
    cmd
}

/// Run `cplt <args>` against `home` from inside `repo`, returning
/// `(stdout, stderr, status)`.
///
/// stderr is where the launch summary, the `(local)` labels and the guard
/// lines live — the surfaces five defects hid on — so it is returned as a
/// `String` ready to grep rather than left in the `Output`.
///
/// # Panics
/// If the binary cannot be spawned.
#[must_use]
pub fn launch(
    home: &Path,
    repo: &Path,
    args: &[&str],
) -> (String, String, std::process::ExitStatus) {
    let output = cplt_local(home, repo)
        .args(args)
        .output()
        .expect("cplt should run");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status,
    )
}

/// A directory under `$HOME`, backed by a `tempfile::TempDir` so it
/// auto-deletes on drop — including when a test panics (Drop runs during
/// unwind).
///
/// Several e2e tests need a list/lock file in a tree the sandboxed session
/// cannot write, to prove the *parent* can still read it while the sandbox
/// denies the child. `$TMPDIR`/`tempfile::tempdir()` doesn't prove that: the
/// sandbox profile makes it wholesale-writable, so the test would pass
/// vacuously. `$HOME`, deny-by-default with nothing granted, is the tree that
/// makes the assertion mean something — see call sites for the full argument
/// (#426, #499).
///
/// # Panics
/// If `$HOME` is unset or the directory cannot be created.
#[must_use]
pub fn home_temp_dir(prefix: &str) -> tempfile::TempDir {
    let home = std::env::var("HOME").expect("HOME");
    tempfile::Builder::new()
        .prefix(&format!(".cplt-e2e-{prefix}-"))
        .tempdir_in(&home)
        .expect("create temp dir under HOME")
}

/// A work tree with one commit and an `origin` pointing at a bare repository
/// beside it: `(tempdir, work, origin)`.
///
/// The bare origin is what makes a push observable — a push that reaches it
/// leaves a ref behind, so "the guard refused it" can be told apart from "the
/// push failed on the way to the guard".
///
/// Built inside `dir_in` rather than `/tmp` when the caller passes the
/// checkout: the macOS sandbox denies process-exec under `/private/tmp`, so a
/// git that must run inside the sandbox cannot live there.
///
/// # Panics
/// If any git command fails.
#[must_use]
pub fn bare_origin_repo(dir_in: &Path) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let tmp = tempfile::Builder::new()
        .prefix(".cplt-e2e-origin-")
        .tempdir_in(dir_in)
        .expect("create temp dir");
    let origin = tmp.path().join("origin.git");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).expect("create work dir");

    let run = |dir: &Path, args: &[&str]| {
        let out = git_cmd(dir).args(args).output().expect("git should run");
        assert!(
            out.status.success(),
            "git {args:?} should succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(
        tmp.path(),
        &["init", "--bare", "-b", "main", origin.to_str().unwrap()],
    );
    run(&work, &["init", "-b", "main"]);
    run(&work, &["commit", "--allow-empty", "-m", "init"]);
    run(
        &work,
        &["remote", "add", "origin", origin.to_str().unwrap()],
    );
    (tmp, work, origin)
}

/// Send `signal` (e.g. `"INT"`) to the process group led by `pgid`, the way a
/// terminal Ctrl-C reaches every process in the foreground group.
///
/// # Panics
/// If `kill` cannot be run or fails.
pub fn signal_group(pgid: u32, signal: &str) {
    let ok = Command::new("/bin/kill")
        .args([&format!("-{signal}"), "--", &format!("-{pgid}")])
        .status()
        .expect("kill should run")
        .success();
    assert!(ok, "kill -{signal} -{pgid} failed");
}

/// Find processes by their session-unique executable path. macOS `ps`
/// cannot reliably show another process's environment.
///
/// # Panics
/// If `ps` cannot be run or fails: an empty list must mean no processes.
#[must_use]
pub fn processes_with_binary(binary: &Path) -> Vec<String> {
    let binary = binary.to_str().expect("test binary path must be UTF-8");
    let o = Command::new("/bin/ps")
        .args(["-ww", "-axo", "command="])
        .output()
        .expect("ps should run");
    assert!(o.status.success(), "ps failed: {o:?}");
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter(|line| {
            line.trim_start()
                .strip_prefix(binary)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
        })
        .map(str::to_owned)
        .collect()
}

/// Hold `127.0.0.1:<port>` for a test that needs a fixed port listening.
/// Tests holding the same port serialize on the returned guard. If another
/// process already holds it, that fails the test in CI; locally the listener
/// is `None`, after saying so (a real service is running there).
pub fn hold_port(
    port: u16,
) -> (
    std::sync::MutexGuard<'static, ()>,
    Option<std::net::TcpListener>,
) {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match std::net::TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => (guard, Some(l)),
        Err(e) if std::env::var_os("CI").is_some() => panic!("port {port} busy in CI: {e}"),
        Err(e) => {
            eprintln!("NOTE (port {port}): held by another process on this host ({e})");
            (guard, None)
        }
    }
}
