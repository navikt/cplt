//! End-to-end tests for cplt.
//!
//! These tests exercise the full pipeline: binary → profile generation → sandbox-exec → copilot.
//! They require macOS, Copilot CLI installed, and (for live tests) valid GitHub auth.
//!
//! Run all non-live E2E tests:
//!   cargo test --test e2e
//!
//! Run live tests that hit the Copilot API:
//!   cargo test --test e2e -- --ignored

// This turns off the #239 *security* lint only: a test binary is not the
// unsandboxed parent around an agent session, so the PATH-hijack hazard
// `disallowed_methods` guards against does not apply here. It grants no
// licence to spawn ad hoc: the #245 isolation rule stands unchanged, and every
// `Command` a test spawns is still built through the `tests/common` helpers,
// which no lint can enforce and review does.
#![allow(clippy::disallowed_methods)]
mod common;

#[cfg(target_os = "macos")]
mod e2e_tests {
    use crate::require_sandbox;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use crate::common::{
        bare_origin_repo, binary_path, cplt_cmd, cplt_cmd_with_ambient_config, cplt_local,
        fake_agent, git_cmd, git_ok, hold_port, home_temp_dir, make_config_home,
        processes_with_binary, project_dir, sandbox_usable, scratch_home, shim_cmd, signal_group,
        temp_repo,
    };
    use std::sync::atomic::{AtomicU32, Ordering};

    static FAKE_COPILOT_COUNTER: AtomicU32 = AtomicU32::new(0);

    /// A fixture-name suffix unique across processes. The counter alone
    /// repeats in every run, so two suites running at once (another worktree,
    /// a parallel `mise run`) wiped and reused each other's temp dirs (#713).
    fn next_id() -> String {
        format!(
            "{}-{}",
            std::process::id(),
            FAKE_COPILOT_COUNTER.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// Check if `copilot` CLI is available. Tests that require it should call this
    /// and return early if false — allows the test suite to pass in CI where
    /// Copilot CLI is not installed.
    fn copilot_cli_available() -> bool {
        Command::new("which")
            .arg("copilot")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    /// Skip guard — call at the top of tests that need the REAL Copilot CLI.
    ///
    /// Copilot cannot be installed/authenticated in CI, so this always self-skips
    /// (never a require-mode). Only tests whose intent genuinely depends on the
    /// real Copilot binary/output keep this guard; sandbox/proxy/profile behaviour
    /// is exercised via `--print-profile`, the default Copilot agent (no binary
    /// needed), or the fake-copilot fixtures instead. The `SKIPPED (copilot):`
    /// marker is grepped by the CI summary step so the residual skip count is
    /// surfaced as a `::warning::`.
    macro_rules! require_copilot {
        () => {
            if !copilot_cli_available() {
                eprintln!(
                    "SKIPPED (copilot): copilot CLI not found in PATH — test genuinely requires the real Copilot binary"
                );
                return;
            }
        };
    }

    // ============================================================
    // Full pipeline tests (sandbox-exec → copilot child process)
    // ============================================================

    #[test]
    fn e2e_copilot_version_inside_sandbox() {
        require_copilot!();
        require_sandbox!();
        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--", "--version"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let combined = format!("{stdout}{stderr}");

        assert!(
            output.status.success(),
            "copilot --version inside sandbox should succeed.\nOutput: {combined}"
        );
        assert!(
            stdout.contains("Copilot CLI") || stdout.contains("GitHub Copilot"),
            "should contain Copilot version string.\nstdout: {stdout}\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_sandbox_validation_passes() {
        require_sandbox!();
        // Fake copilot on PATH (not the real binary): sandbox validation passing
        // and the agent launching is agent-agnostic, so this runs in CI.
        let (mut cmd, _fake) = cplt_cmd_with_fake_copilot();
        let output = cmd
            .args(["--yes", "--verbose", "--", "--version"])
            .output()
            .expect("binary should run");

        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            output.status.success(),
            "sandbox with validation should succeed.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("validated"),
            "should show validation passed.\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_proxy_starts_with_version() {
        require_sandbox!();
        // Fake copilot on PATH: proxy startup is agent-agnostic, so this runs in CI.
        // Use a high unique port to avoid collisions
        let port = 19200 + (std::process::id() % 800) as u16;

        let (mut cmd, _fake) = cplt_cmd_with_fake_copilot();
        let output = cmd
            .args([
                "--yes",
                "--verbose", // the proxy line is detail tier (output policy)
                "--with-proxy",
                "--proxy-port",
                &port.to_string(),
                "--no-validate",
                "--",
                "--version",
            ])
            .output()
            .expect("binary should run");

        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(
            output.status.success(),
            "should succeed with proxy.\nstderr: {stderr}\nstdout: {stdout}"
        );
        assert!(
            stderr.contains("Proxy running"),
            "should show proxy started.\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_show_denials_doesnt_crash() {
        require_sandbox!();
        // Fake copilot on PATH: denial-log streaming is agent-agnostic, runs in CI.
        let (mut cmd, _fake) = cplt_cmd_with_fake_copilot();
        let output = cmd
            .args([
                "--yes",
                "--show-denials",
                "--no-validate",
                "--",
                "--version",
            ])
            .output()
            .expect("binary should run");

        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(
            output.status.success(),
            "should succeed with --show-denials.\nstderr: {stderr}\nstdout: {stdout}"
        );
        assert!(
            stderr.contains("denial logs"),
            "should mention denial log streaming.\nstderr: {stderr}"
        );
    }

    // ============================================================
    // CLI profile generation tests (--print-profile)
    // ============================================================

    #[test]
    fn e2e_print_profile_contains_deny_default() {
        // No require_copilot!: --print-profile defaults to the Copilot agent and
        // needs no Copilot binary (see main.rs), so this runs in CI.
        let output = cplt_cmd()
            .args(["--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success(), "should succeed");
        assert!(
            stdout.contains("(deny default)"),
            "profile should contain deny default.\nstdout: {stdout}"
        );
    }

    /// gh's config dir moved into the project is refused at launch, also
    /// through a link from outside the project; the default location is not.
    #[test]
    fn e2e_gh_config_dir_in_writable_tree_is_refused() {
        let project = project_dir().join("target/e2e-ghcfg");
        let gh = project.join("gh");
        std::fs::create_dir_all(&gh).unwrap();
        let link = scratch_home().join("linked-gh");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&gh, &link).unwrap();
        for (var, val) in [
            ("GH_CONFIG_DIR", gh.clone()),
            ("GH_CONFIG_DIR", link.clone()),
            ("XDG_DATA_HOME", project.clone()),
        ] {
            let out = cplt_cmd()
                .args(["--print-profile"])
                .env(var, &val)
                .current_dir(&project)
                .output()
                .expect("binary should run");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{var}={}", val.display());
            assert!(stderr.contains("writable inside the sandbox"), "{stderr}");
        }
        let out = cplt_cmd()
            .args(["--print-profile"])
            .current_dir(&project)
            .output()
            .expect("binary should run");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A relative gh dir value is refused, never skipped.
    #[test]
    fn e2e_gh_relative_dir_is_refused() {
        for var in ["GH_CONFIG_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME"] {
            let out = cplt_cmd()
                .args(["--print-profile"])
                .env(var, "rel/dir")
                .current_dir(project_dir())
                .output()
                .expect("binary should run");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{var}: {stderr}");
            assert!(stderr.contains("is a relative path"), "{var}: {stderr}");
        }
    }

    /// The default gh dirs are checked too when HOME is not itself writable.
    #[test]
    fn e2e_gh_default_dir_write_grant_is_refused() {
        let home = home_temp_dir("ghdefault");
        for sub in [".config/gh", ".local/share/gh"] {
            let dir = home.path().join(sub);
            std::fs::create_dir_all(&dir).unwrap();
            let out = cplt_cmd()
                .args(["--print-profile", "--allow-write"])
                .arg(&dir)
                .env("HOME", home.path())
                .current_dir(project_dir())
                .output()
                .expect("binary should run");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{sub}: {stderr}");
            assert!(
                stderr.contains("writable inside the sandbox"),
                "{sub}: {stderr}"
            );
        }
        let out = cplt_cmd()
            .args(["--print-profile"])
            .env("HOME", home.path())
            .current_dir(project_dir())
            .output()
            .expect("binary should run");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn e2e_print_profile_blocks_sensitive_dirs() {
        let output = cplt_cmd()
            .args(["--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        for dir in &[".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker"] {
            assert!(
                stdout.contains(&format!("/{dir}\")")),
                "profile should deny {dir}.\nstdout: {stdout}"
            );
        }
    }

    /// Every file and directory under `root`, relative to it.
    fn tree(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap().flatten() {
                let p = e.path();
                if e.file_type().unwrap().is_dir() {
                    stack.push(p.clone());
                }
                out.push(p.strip_prefix(root).unwrap().to_path_buf());
            }
        }
        out.sort();
        out
    }

    /// #1198, #1215, #1220: inspect commands write nothing to HOME or any
    /// XDG dir. `--print-profile` runs on an empty HOME, so a scratch dir,
    /// agent dir, MCP temp base or gh state it created would show. `cplt
    /// check` runs live probes, so it gets a real scratch dir (removed on
    /// drop) and stages a probe binary in `~/.cache`; both bases exist on any
    /// used machine and are made before it runs, so only new files count.
    #[test]
    fn e2e_inspect_commands_leave_home_untouched() {
        let tmp = crate::common::home_temp_dir("inspect");
        let root = tmp.path().canonicalize().unwrap();
        let home = root.join("home");
        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        // Its own repo: `home_temp_dir` sits in the developer's HOME, which
        // may itself be a checkout the project would otherwise resolve to.
        assert!(crate::common::git_ok(&project, &["init", "--quiet"]));
        let run = |args: &[&str]| {
            let before = tree(&root);
            let out = cplt_cmd()
                .args(args)
                .current_dir(&project)
                .env("HOME", &home)
                .env("XDG_CONFIG_HOME", home.join(".config"))
                .env("XDG_DATA_HOME", home.join(".local/share"))
                .env("XDG_STATE_HOME", home.join(".local/state"))
                .env("XDG_CACHE_HOME", home.join(".cache"))
                .env("XDG_RUNTIME_DIR", root.join("run"))
                // The probe shell must not pick up the developer's tool
                // managers (mise writes its own state on start).
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .output()
                .expect("binary should run");
            assert!(
                out.status.success(),
                "{args:?} failed: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(tree(&root), before, "{args:?} wrote to the host");
        };
        run(&["--print-profile"]);
        run(&["--agent", "claude", "--print-profile"]);
        assert!(!home.join(".claude").exists() && !home.join(".claude.json").exists());
        std::fs::create_dir_all(home.join(".cache")).unwrap();
        std::fs::create_dir_all(cplt::scratch::ScratchDir::base(&home)).unwrap();
        run(&["check"]);
    }

    #[test]
    fn e2e_print_profile_allows_project_dir() {
        let output = cplt_cmd()
            .args(["--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        // The binary auto-detects the git root, extract it from stderr
        let project_str = stderr
            .lines()
            .find(|l| l.contains("Project:"))
            .and_then(|l| l.split("Project:").nth(1))
            .map_or_else(
                || project_dir().to_string_lossy().to_string(),
                |s| s.trim().to_string(),
            );

        assert!(output.status.success());
        assert!(
            stdout.contains(&format!("(allow file-read* (subpath \"{project_str}\"))")),
            "profile should allow project dir read.\nproject: {project_str}\nstdout: {stdout}"
        );
        assert!(
            stdout.contains(&format!("(allow file-write* (subpath \"{project_str}\"))")),
            "profile should allow project dir write.\nproject: {project_str}\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_print_profile_restricts_network() {
        let output = cplt_cmd()
            .args(["--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        // Port-restricted outbound (443 only, no blanket allow)
        assert!(
            stdout.contains("(allow network-outbound (remote tcp \"*:443\"))"),
            "profile should allow port 443.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("(deny network-outbound (remote tcp))"),
            "profile should deny general TCP before port allows.\nstdout: {stdout}"
        );
        // Localhost blocked
        assert!(
            stdout.contains("(deny network-outbound (remote ip \"localhost:*\"))"),
            "profile should block localhost outbound.\nstdout: {stdout}"
        );
        // SSH agent blocked (no unix-socket allow)
        assert!(
            !stdout.contains("(allow network-outbound (remote unix-socket))"),
            "profile should NOT allow unix-socket (blocks SSH agent).\nstdout: {stdout}"
        );
    }

    /// #703: a missing OpenCode config file must not be created on the host
    /// (as an empty directory, which OpenCode then fails to read).
    #[test]
    fn e2e_opencode_print_profile_creates_no_config_files() {
        let tmp = tempfile::Builder::new()
            .prefix(".cplt-ocpp-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("tempdir");
        let xdg = tmp.path().join("xdg");
        let output = cplt_cmd()
            // gh guard off: XDG_CONFIG_HOME sits in the project on purpose.
            .args(["--print-profile", "--agent", "opencode", "--no-gh-guard"])
            .env("XDG_CONFIG_HOME", &xdg)
            .current_dir(project_dir())
            .output()
            .expect("binary should run");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        for f in ["opencode.json", "opencode.jsonc", "config.json"] {
            let p = xdg.join("opencode").join(f);
            assert!(!p.exists(), "{} must not be created", p.display());
        }
    }

    /// Audit C-02: an externally-set `CLAUDE_CONFIG_DIR` pointing at a system
    /// root must not become a writable grant. The refusal fires in
    /// `assemble_sandbox`, which `--print-profile --agent claude` reaches
    /// without needing a real Claude binary, so this exercises the full
    /// enforcement wiring (not just the veto helper) and runs in CI.
    #[test]
    fn e2e_claude_config_dir_at_root_is_refused() {
        let output = cplt_cmd()
            .args(["--print-profile", "--agent", "claude"])
            .env("CLAUDE_CONFIG_DIR", "/")
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "CLAUDE_CONFIG_DIR=/ must abort the launch.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("config directory") && stderr.contains("too broad"),
            "refusal should name the offending config directory.\nstderr: {stderr}"
        );
    }

    /// #723: the launch wiring refuses a `CLAUDE_CONFIG_DIR` or `DSH_HOME` on a
    /// credential dir, not just the helper.
    #[test]
    fn e2e_config_dir_on_credentials_is_refused() {
        let home = tempfile::TempDir::new().expect("tempdir");
        let home = std::fs::canonicalize(home.path()).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        for (agent, var) in [("claude", "CLAUDE_CONFIG_DIR"), ("dsh", "DSH_HOME")] {
            let output = cplt_cmd()
                .args(["--print-profile", "--agent", agent])
                .env("HOME", &home)
                .env(var, home.join(".ssh"))
                .current_dir(project_dir())
                .output()
                .expect("binary should run");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success() && stderr.contains("credential directory"),
                "{var} on ~/.ssh must abort the launch.\nstderr: {stderr}"
            );
        }
    }

    /// The other half of C-02: a dedicated subdirectory is legitimate and must
    /// still produce a writable grant, so the veto does not strand a user who
    /// deliberately relocated their config dir.
    #[test]
    fn e2e_claude_config_dir_dedicated_subdir_is_granted() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let cfg = tmp.path().join("claude-config");
        std::fs::create_dir_all(&cfg).expect("create config dir");
        // Match assemble_sandbox, which grants the canonicalized path.
        let canonical = std::fs::canonicalize(&cfg).expect("canonicalize");

        let output = cplt_cmd()
            .args(["--print-profile", "--agent", "claude"])
            .env("CLAUDE_CONFIG_DIR", &cfg)
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "a dedicated config dir must be accepted.\nstderr: {stderr}"
        );
        assert!(
            stdout.contains(&format!(
                "(allow file-write* (subpath \"{}\"))",
                canonical.display()
            )),
            "profile should grant write to the dedicated config dir.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_print_profile_allows_gh_config_readonly() {
        let output = cplt_cmd()
            .args(["--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        assert!(
            stdout.contains(".config/gh"),
            "profile should reference .config/gh.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("(allow file-read*") && stdout.contains(".config/gh"),
            "profile should allow read on .config/gh.\nstdout: {stdout}"
        );
        // Verify NO write access to .config/gh
        let lines: Vec<&str> = stdout.lines().collect();
        for line in &lines {
            if line.contains(".config/gh") {
                assert!(
                    !line.contains("file-write"),
                    ".config/gh should be read-only, found write rule: {line}"
                );
            }
        }
    }

    #[test]
    fn e2e_deny_path_overrides_project() {
        // Create a temp project with a subdir to deny. TempDir auto-cleans on
        // drop (including panic); the project path is passed explicitly so no
        // fixture is written into the repo checkout.
        let project = tempfile::tempdir().unwrap();
        let deny_dir = project.path().join("test-deny-e2e-target");
        std::fs::create_dir_all(&deny_dir).unwrap();
        let deny_dir_canonical = std::fs::canonicalize(&deny_dir).unwrap();

        let output = cplt_cmd()
            .args([
                "--project-dir",
                &project.path().to_string_lossy(),
                "--deny-path",
                &deny_dir.to_string_lossy(),
                "--print-profile",
            ])
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let deny_str = deny_dir_canonical.to_string_lossy();

        assert!(output.status.success(), "should succeed");
        assert!(
            stdout.contains(&format!("(deny file-read* (subpath \"{deny_str}\"))")),
            "deny path should appear.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains(&format!("(deny file-write* (subpath \"{deny_str}\"))")),
            "deny write should appear.\nstdout: {stdout}"
        );
    }

    /// An `allow.read` over a `deny.paths` entry is warned about at launch,
    /// naming both entries and which one wins.
    #[test]
    fn e2e_allow_read_over_deny_path_warns() {
        let project = tempfile::tempdir().unwrap();
        let outer = std::fs::canonicalize(tempfile::tempdir().unwrap().keep()).unwrap();
        let inner = outer.join("secret");
        std::fs::create_dir_all(&inner).unwrap();

        let output = cplt_cmd()
            .args(["--project-dir", &project.path().to_string_lossy()])
            .args(["--allow-read", &outer.to_string_lossy()])
            .args(["--deny-path", &inner.to_string_lossy()])
            .arg("--print-profile")
            .output()
            .expect("binary should run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let _ = std::fs::remove_dir_all(&outer);
        assert!(output.status.success(), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "allow.read {} overlaps deny.paths {}: {} is denied and the rest of {} stays granted",
                outer.display(),
                inner.display(),
                inner.display(),
                outer.display()
            )),
            "{stderr}"
        );
    }

    #[test]
    fn e2e_allow_read_appears_in_profile() {
        // Create a temp dir outside the project to allow-read
        let allow_dir = std::env::temp_dir().join(format!("cplt-e2e-allow-{}", std::process::id()));
        std::fs::create_dir_all(&allow_dir).unwrap();
        let allow_dir_canonical = std::fs::canonicalize(&allow_dir).unwrap();

        let output = cplt_cmd()
            .args([
                "--allow-read",
                &allow_dir.to_string_lossy(),
                "--print-profile",
            ])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        // Cleanup
        std::fs::remove_dir(&allow_dir).ok();

        let stdout = String::from_utf8_lossy(&output.stdout);
        let allow_str = allow_dir_canonical.to_string_lossy();

        assert!(output.status.success(), "should succeed");
        // The allowed dir should appear as a read-only allow
        assert!(
            stdout.contains(&format!("(allow file-read* (subpath \"{allow_str}\"))")),
            "allow-read path should appear in profile.\nstdout: {stdout}"
        );
        // But NOT as a write allow
        assert!(
            !stdout.contains(&format!("(allow file-write* (subpath \"{allow_str}\"))")),
            "allow-read should NOT grant write access.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_custom_project_dir() {
        let custom_dir =
            std::env::temp_dir().join(format!("cplt-e2e-project-{}", std::process::id()));
        std::fs::create_dir_all(&custom_dir).unwrap();

        let output = cplt_cmd()
            .args([
                "--project-dir",
                &custom_dir.to_string_lossy(),
                "--print-profile",
            ])
            .output()
            .expect("binary should run");

        // Cleanup
        std::fs::remove_dir(&custom_dir).ok();

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success(), "should succeed");
        assert!(
            stdout.contains(&custom_dir.to_string_lossy().to_string()),
            "profile should reference custom project dir.\nstdout: {stdout}"
        );
    }

    // ============================================================
    // Doctor command tests
    // ============================================================
    //
    // Doctor is findings-first: a header a maintainer can trust (version, OS,
    // agent and where the choice came from, config layers, enforcement), then
    // only what will fail, then the verdict. The inventory is `--verbose`.
    //
    // Doctor dials out to check proxy reachability (#1130); tests that are
    // not about it pass --no-proxy so the suite stays offline-safe.

    #[test]
    fn e2e_doctor_exits_successfully() {
        require_copilot!();
        let output = cplt_cmd()
            .args(["--no-proxy", "--doctor"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            output.status.success(),
            "--doctor should exit 0 when copilot is installed.\nstderr: {stderr}"
        );
    }

    /// Doctor shows the hint without asking mise, so it is there even when
    /// mise would report nothing missing: the only pin is for another OS.
    #[test]
    fn e2e_doctor_always_shows_the_mise_hint() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("mise.toml"),
            "[tools]\nnode = { version = \"24\", os = [\"windows\"] }\n",
        )
        .unwrap();
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join("mise")).unwrap();
        std::fs::write(
            home.path().join("mise/config.toml"),
            "[settings]\ntrusted_config_paths = [\"/\"]\n",
        )
        .unwrap();
        let output = cplt_cmd()
            .args(["--no-proxy", "doctor"])
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path())
            .current_dir(dir.path())
            .output()
            .expect("binary should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("mise.toml pins tool versions. Run `mise install`"),
            "{stdout}"
        );
    }

    /// The launcher's exec-time argv and environment stay readable by any
    /// same-user process, sandboxed or not. A value exported to cplt must not
    /// appear there: cplt re-execs itself with an empty environment first.
    #[test]
    fn e2e_launcher_procargs_hold_no_exported_value() {
        require_sandbox!();
        let home = crate::common::make_config_home("clean-env");
        let home = home.path();
        let repo = crate::common::temp_repo("navikt/probe");
        // Needle and marker are assembled in the script: the parent's argv
        // carries the script text, so a literal would always match.
        let script = r#"/usr/bin/python3 -I -c '
import ctypes, os
mib = (ctypes.c_int * 3)(1, 49, os.getppid())
n = ctypes.c_size_t(1 << 20)
b = ctypes.create_string_buffer(n.value)
assert ctypes.CDLL(None).sysctl(mib, 3, b, ctypes.byref(n), None, 0) == 0
raw = b.raw[: n.value]
print("parent-is-cplt" if b"--__cplt-" + b"env-fd" in raw else "parent-unknown")
print("LEAK" if b"canary-" + b"7f3e" in raw else "clean")
'"#;
        let out = crate::common::cplt_local(home, repo.path())
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--",
                "-c",
                script,
            ])
            .env("CPLT_TEST_CANARY", "canary-7f3e")
            .output()
            .expect("cplt should run");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let ctx = format!("{stdout}{}", String::from_utf8_lossy(&out.stderr));
        assert!(stdout.contains("parent-is-cplt"), "{ctx}");
        assert!(
            stdout.contains("clean") && !stdout.contains("LEAK"),
            "{ctx}"
        );
    }

    /// Scans every process while a launch runs: apart from the launcher's
    /// own first image and its pipe writer (the stated window), nothing cplt
    /// starts may carry an exported value. Sampling, so it catches a leaking
    /// spawn often rather than always; the per-site tests are exact.
    #[test]
    fn e2e_no_process_started_by_a_launch_carries_an_exported_value() {
        require_sandbox!();
        let home = crate::common::make_config_home("clean-env-scan");
        let home = home.path();
        let repo = crate::common::temp_repo("navikt/probe");
        for _ in 0..3 {
            let mut child = crate::common::cplt_local(home, repo.path())
                .args([
                    "--yes",
                    "--no-validate",
                    "--quiet",
                    "--agent",
                    "shell",
                    "--",
                    "-c",
                    "sleep 1",
                ])
                .env("CPLT_TEST_CANARY", "canary-7f3e")
                .env("GIT_PASSWORD", "canary-7f3e")
                .env("GIT_ASKPASS", "/nonexistent/canary-7f3e")
                .env("GIT_CONFIG_PARAMETERS", "'x.y=canary-7f3e'")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("cplt should run");
            let launcher = child.id().to_string();
            while child.try_wait().unwrap().is_none() {
                let ps = Command::new("/bin/ps")
                    .args(["-E", "-axww", "-o", "pid=,ppid=,command="])
                    .output()
                    .expect("ps runs");
                let text = String::from_utf8_lossy(&ps.stdout);
                let rows: Vec<(&str, &str, &str)> = text
                    .lines()
                    .filter_map(|l| {
                        let mut f = l.split_whitespace();
                        Some((f.next()?, f.next()?, l))
                    })
                    .collect();
                // Only what the launcher started: other processes on this
                // machine may name the canary in their argv.
                let mut tree = vec![launcher.as_str()];
                let mut grew = true;
                while grew {
                    grew = false;
                    for (pid, ppid, _) in &rows {
                        if tree.contains(ppid) && !tree.contains(pid) {
                            tree.push(pid);
                            grew = true;
                        }
                    }
                }
                let bin = binary_path();
                for (pid, _, line) in &rows {
                    // The stated window: the launcher's first image and the
                    // pipe writer forked from it (same binary, no marker).
                    let cmd = line.split_whitespace().nth(2).unwrap_or("");
                    let writer = Path::new(cmd) == bin && !line.contains("--__cplt-env-fd");
                    if *pid != launcher && !writer && tree.contains(pid) {
                        assert!(
                            !line.contains("canary-7f3e"),
                            "a spawn carries the exported value: {line}\nlauncher {launcher}, tree {tree:?}"
                        );
                    }
                }
            }
        }
    }

    /// A re-exec that cannot happen is reported, and the launch goes on.
    #[test]
    fn e2e_failed_clean_env_reexec_warns_and_continues() {
        let out = cplt_cmd()
            .arg("--version")
            .env("CPLT_TEST_FAIL_REEXEC", "1")
            .output()
            .expect("cplt should run");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(
            stderr.contains("the launcher kept the full environment"),
            "{stderr}"
        );
    }

    /// The environment travels on a pipe, never as a file: with a TMPDIR no
    /// one can create files in, the re-exec still succeeds and leaves nothing.
    #[test]
    fn e2e_clean_env_reexec_creates_no_file() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir_in(crate::common::real_home()).expect("tempdir");
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let out = cplt_cmd()
            .arg("--version")
            .env("TMPDIR", tmp.path())
            .output()
            .expect("cplt should run");
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(!stderr.contains("kept the full environment"), "{stderr}");
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    /// Read from outside the sandbox: the launcher's exec-time environment,
    /// by pid, while the session runs.
    #[test]
    fn e2e_launcher_procargs_read_by_the_harness_hold_no_exported_value() {
        require_sandbox!();
        let home = crate::common::make_config_home("clean-env-ps");
        let home = home.path();
        let repo = crate::common::temp_repo("navikt/probe");
        let mut child = crate::common::cplt_local(home, repo.path())
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--",
                "-c",
                "echo ready; read _",
            ])
            .env("CPLT_TEST_CANARY", "canary-7f3e")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("cplt should run");
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.take().unwrap()),
            &mut line,
        )
        .unwrap();
        assert_eq!(line.trim(), "ready");
        let ps = Command::new("/bin/ps")
            .args(["-E", "-ww", "-o", "command=", "-p", &child.id().to_string()])
            .output()
            .expect("ps runs");
        drop(child.stdin.take());
        let _ = child.wait();
        let seen = String::from_utf8_lossy(&ps.stdout);
        assert!(seen.contains("--__cplt-env-fd"), "not the launcher: {seen}");
        assert!(!seen.contains("canary-7f3e"), "{seen}");
    }

    /// #1121: an HTTPS GitHub remote with the gh guard off and no helper gets
    /// one launch line with the command; running that command clears it. SSH
    /// gets nothing, and doctor's `push:` line says which case it is.
    #[test]
    fn e2e_https_push_hint_names_the_gh_guard_command() {
        const HINT: &str = "git push to https://github.com will fail";
        const FIX: &str = "cplt config set gh_guard.enabled true";
        let home = crate::common::make_config_home("push-hint");
        let home = home.path();
        let repo = crate::common::temp_repo("navikt/probe");
        let run = |args: &[&str]| {
            let (out, err, _) = crate::common::launch(home, repo.path(), args);
            format!("{out}{err}")
        };
        let session = ["--agent", "shell", "--yes", "--", "-c", "true"];

        run(&["config", "set", "gh_guard.enabled", "false", "--force"]);
        let out = run(&session);
        assert!(out.contains(HINT) && out.contains(FIX), "{out}");
        let doctor = run(&["--agent", "shell", "doctor"]);
        assert!(
            doctor.contains("push:        origin (https://github.com): no usable credential helper, gh guard off"),
            "{doctor}"
        );

        let fix: Vec<&str> = FIX.split(' ').skip(1).collect();
        run(&fix);
        let out = run(&session);
        assert!(
            !out.contains(HINT),
            "the printed command must clear the hint:\n{out}"
        );
        assert!(run(&["--agent", "shell", "doctor"]).contains("gh guard on"));

        // Off by the flag: the fix is to drop the flag, not `config set`.
        let out = run(&[
            "--no-gh-guard",
            "--agent",
            "shell",
            "--yes",
            "--",
            "-c",
            "true",
        ]);
        assert!(
            out.contains(HINT) && out.contains("drop --no-gh-guard"),
            "{out}"
        );
        // osxkeychain cannot answer without the session's Keychain grant,
        // which the shell never gets: the hint still fires.
        assert!(crate::common::git_ok(
            repo.path(),
            &["config", "credential.helper", "osxkeychain"]
        ));
        let out = run(&[
            "--no-gh-guard",
            "--agent",
            "shell",
            "--yes",
            "--",
            "-c",
            "true",
        ]);
        assert!(out.contains(HINT), "osxkeychain without the grant:\n{out}");
        assert!(crate::common::git_ok(
            repo.path(),
            &["config", "--unset", "credential.helper"]
        ));

        run(&["config", "set", "gh_guard.enabled", "false", "--force"]);
        assert!(crate::common::git_ok(
            repo.path(),
            &[
                "remote",
                "set-url",
                "origin",
                "git@github.com:navikt/probe.git"
            ]
        ));
        let out = run(&session);
        assert!(!out.contains(HINT), "SSH remote: no hint:\n{out}");
        assert!(run(&["--agent", "shell", "doctor"]).contains("not HTTPS to a GitHub host"));

        // The remote name is agent-writable: no escape reaches the terminal.
        assert!(crate::common::git_ok(
            repo.path(),
            &["config", "remote.pushDefault", "x\x1b[2Jy"]
        ));
        assert!(crate::common::git_ok(
            repo.path(),
            &["config", "remote.x\x1b[2Jy.url", "git@github.com:o/r.git"]
        ));
        let doctor = run(&["--agent", "shell", "doctor"]);
        let push = doctor.lines().find(|l| l.starts_with("push:")).unwrap();
        assert!(
            !push.contains('\x1b') && push.contains("x\u{fffd}[2Jy"),
            "{push:?}"
        );
    }

    /// #1144: when the push hint fires, git's credential prompt repeats it on
    /// stderr and fills nothing. With the guard on, the helper is absent.
    #[test]
    fn e2e_push_hint_credential_helper_repeats_the_fix() {
        const LINE: &str = "cplt: git can't authenticate to https://github.com inside the sandbox";
        let home = crate::common::make_config_home("push-hint-helper");
        let home = home.path();
        let repo = crate::common::temp_repo("navikt/probe");
        let fill = "printf 'protocol=https\\nhost=github.com\\npath=navikt/probe.git\\n\\n' \
                    | git credential fill; git config --get-regexp '^credential' || true";
        let run = |args: &[&str]| {
            let (out, err, _) = crate::common::launch(home, repo.path(), args);
            (out, err)
        };
        let (out, err) = run(&[
            "--no-gh-guard",
            "--no-git-guard",
            "--agent",
            "shell",
            "--yes",
            "--",
            "-c",
            fill,
        ]);
        // The launch warning also contains the hint; the helper's own line
        // carries the `cplt: ` prefix and names the fix.
        assert!(
            err.contains(LINE) && err.contains("drop --no-gh-guard"),
            "stderr:\n{err}"
        );
        assert!(!out.contains("password="), "fills nothing:\n{out}");
        assert!(out.contains("cplt-push-hint-credential"), "{out}");

        let (out, _) = run(&[
            "--no-git-guard",
            "--agent",
            "shell",
            "--yes",
            "--",
            "-c",
            fill,
        ]);
        assert!(
            !out.contains("cplt-push-hint-credential"),
            "guard on: no hint helper\n{out}"
        );
    }

    /// #1144: doctor counts an exported GH_TOKEN with the guard on, and marks
    /// an allowed `pr merge` as credential-less with the guard off.
    #[test]
    fn e2e_doctor_counts_exported_token_and_marks_write_ops() {
        let home = crate::common::make_config_home("doctor-token");
        let home = home.path();
        let repo = crate::common::temp_repo("navikt/probe");
        let doctor = |args: &[&str]| {
            let mut cmd = crate::common::cplt_local(home, repo.path());
            let o = cmd
                .env("GH_TOKEN", "ghp_probe")
                .args(args)
                .args(["--agent", "shell", "doctor"])
                .output()
                .expect("cplt should run");
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        let on = doctor(&["--pass-env", "GH_TOKEN"]);
        assert!(on.contains("gh token for github.com found"), "{on}");
        let denied = doctor(&["--pass-env", "GH_TOKEN", "--deny-env", "GH_TOKEN"]);
        assert!(denied.contains("no gh token"), "{denied}");

        let off = doctor(&["--no-gh-guard"]);
        assert!(off.contains("pr merge      ALLOWED"), "{off}");
        const NOTE: &str = "allowed by policy; no GitHub credentials reachable in the sandbox";
        assert!(off.contains(NOTE), "{off}");
        // A token that reaches gh contradicts the note.
        let tok = doctor(&["--no-gh-guard", "--pass-env", "GH_TOKEN"]);
        assert!(tok.contains("gh token for github.com found"), "{tok}");
        assert!(!tok.contains(NOTE), "{tok}");
    }

    /// #1121: gh's own credential helper answers inside the sandbox once a
    /// token is passed in, so the push hint must not fire then.
    #[test]
    fn e2e_push_hint_counts_gh_helper_when_token_is_passed() {
        const HINT: &str = "git push to https://github.com will fail";
        let home = crate::common::make_config_home("push-hint-token");
        let home = home.path();
        let repo = crate::common::temp_repo("navikt/probe");
        let _ = crate::common::launch(
            home,
            repo.path(),
            &["config", "set", "gh_guard.enabled", "false", "--force"],
        );
        assert!(crate::common::git_ok(
            repo.path(),
            &["config", "credential.helper", "!gh auth git-credential"]
        ));
        let run = |pass: bool, deny: bool| {
            let mut cmd = crate::common::cplt_local(home, repo.path());
            cmd.env("GH_TOKEN", "ghp_probe")
                .args(["--agent", "shell", "--yes"]);
            if pass {
                cmd.args(["--pass-env", "GH_TOKEN"]);
            }
            if deny {
                cmd.args(["--deny-env", "GH_TOKEN"]);
            }
            let o = cmd
                .args(["--", "-c", "true"])
                .output()
                .expect("cplt should run");
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        };
        assert!(
            run(false, false).contains(HINT),
            "token not passed: hint fires"
        );
        let out = run(true, false);
        assert!(!out.contains(HINT), "token passed: no hint\n{out}");
        assert!(
            run(true, true).contains(HINT),
            "passed but denied: the child has no token, hint fires"
        );
    }

    #[test]
    fn e2e_doctor_header_names_agent_config_and_enforcement() {
        // No require_copilot!: the header prints whatever is installed, and
        // `--agent shell` needs no agent binary at all.
        let output = cplt_cmd()
            .args(["--agent", "shell", "doctor"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let first = stdout.lines().next().unwrap_or_default();

        assert!(
            first.starts_with("cplt ") && first.contains("kernel"),
            "first line is version · os · kernel.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("agent:       Shell") && stdout.contains("(--agent)"),
            "the agent line names the resolved agent and where the choice came from.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("config:      user") && stdout.contains("preset: standard (default)"),
            "the config line lists the layers loaded.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("enforcement: "),
            "the enforcement line names the regime.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_doctor_header_has_settings_auth_and_paste_hint() {
        // `--agent` after `doctor` works like the global flag before it.
        let output = cplt_cmd()
            .args(["doctor", "--agent", "shell"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("agent:       Shell") && stdout.contains("(--agent)"),
            "doctor --agent picks the agent.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("settings:    keychain_substitute ") && stdout.contains(" · quiet off"),
            "the settings line reports the user's quiet, not doctor's own.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("auth:        agent login: none (the shell needs no login)"),
            "the auth line is per agent.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("`--verbose` adds absolute paths and is not paste-safe"),
            "the header ends with the paste hint.\nstdout: {stdout}"
        );
    }

    /// Doctor checks the same roots as a launch does.
    #[test]
    fn e2e_doctor_reports_a_git_file_that_leads_nowhere() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let (plain, broken) = (base.join("plain"), base.join("broken"));
        for d in [&plain, &broken] {
            std::fs::create_dir(d).unwrap();
        }
        git_ok(&plain, &["init", "-q"]);
        std::fs::write(broken.join(".git"), "").unwrap();
        let unresolved = "does not lead to a git directory";
        for (flag, cwd, reason) in [
            (None, &broken, unresolved),
            (Some("--allow-write"), &plain, unresolved),
            // Refused while the arguments are read, as at a launch.
            (Some("--repo-dir"), &plain, "--repo-dir"),
        ] {
            let mut cmd = cplt_cmd();
            cmd.args(["--agent", "shell"]);
            if let Some(flag) = flag {
                cmd.arg(flag).arg(&broken);
            }
            let output = cmd.arg("doctor").current_dir(cwd).output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(output.status.code(), Some(1), "{flag:?}: {stdout}");
            assert!(
                stdout.contains(reason) && stdout.contains("\n1 blocking"),
                "{flag:?}: {stdout}"
            );
        }
    }

    /// Launch, `check` and `doctor` name a Gradle user home the session can
    /// write, also under `--quiet`, and the launch goes on.
    #[test]
    fn e2e_gradle_home_in_a_writable_folder_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let (project, repo) = (base.join("project"), base.join("repo"));
        let granted = base.join("granted");
        for d in [&project, &repo, &granted] {
            std::fs::create_dir(d).unwrap();
        }
        git_ok(&project, &["init", "-q"]);
        git_ok(&repo, &["init", "-q"]);
        let run = |gradle_home: Option<&std::path::Path>, args: &[&str]| {
            let mut cmd = cplt_cmd();
            cmd.env_remove("GRADLE_USER_HOME");
            if let Some(g) = gradle_home {
                cmd.env("GRADLE_USER_HOME", g);
            }
            cmd.args(["--yes", "--quiet", "--agent", "shell", "--repo-dir"])
                .arg(&repo)
                .arg("--allow-write")
                .arg(&granted)
                .args(args)
                .current_dir(&project);
            let out = cmd.output().unwrap();
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            (text(&out.stdout), text(&out.stderr))
        };
        let launch = ["--no-validate", "--", "-c", "echo STARTED"];
        for (home, args) in [
            (project.join("g"), &launch[..]),
            (repo.join("g"), &launch[..]),
            (granted.join("g"), &launch[..]),
            (project.join("g"), &["doctor"][..]),
            (repo.join("g"), &["doctor"][..]),
            (granted.join("g"), &["doctor"][..]),
            (project.join("g"), &["check"][..]),
        ] {
            let (stdout, stderr) = run(Some(&home), args);
            let all = format!("{stdout}{stderr}");
            let line = "GRADLE_USER_HOME uses";
            assert_eq!(all.matches(line).count(), 1, "{args:?} {home:?}: {all}");
            if args == launch {
                assert!(stdout.contains("STARTED"), "the session starts: {all}");
            }
        }
        for home in [None, Some(base.join("outside"))] {
            let (stdout, stderr) = run(home.as_deref(), &launch);
            assert!(stdout.contains("STARTED"), "{home:?}: {stderr}");
            assert!(!stderr.contains("GRADLE_USER_HOME"), "{home:?}: {stderr}");
        }
    }

    /// Launch, `check` and `doctor` agree on the folders that are writable
    /// without a grant, `~/.cache` and the managed worktree root, and on a deny.
    #[test]
    fn e2e_gradle_home_warning_agrees_across_commands() {
        let home = home_temp_dir("gradle-home");
        let home = std::fs::canonicalize(home.path()).unwrap();
        let project = home.join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(home.join(".cache")).unwrap();
        git_ok(&project, &["init", "-q"]);
        let config = home.join("cplt.toml");
        std::fs::write(&config, "[sandbox]\nallow_git_worktrees = true\n").unwrap();
        let run = |gradle_home: &std::path::Path, extra: &[&str], args: &[&str]| {
            let out = cplt_cmd()
                .env("HOME", &home)
                .env("CPLT_CONFIG", &config)
                .env("GRADLE_USER_HOME", gradle_home)
                .args(["--yes", "--quiet", "--agent", "shell"])
                .args(extra)
                .args(args)
                .current_dir(&project)
                .output()
                .unwrap();
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            (text(&out.stdout), text(&out.stderr))
        };
        let launch = ["--no-validate", "--", "-c", "echo ROOT:$CPLT_WORKTREE_ROOT"];
        let (stdout, stderr) = run(&home.join("outside"), &[], &launch);
        let root = stdout
            .lines()
            .find_map(|l| l.strip_prefix("ROOT:"))
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| panic!("the session has a worktree root: {stdout}{stderr}"));
        let root = std::path::PathBuf::from(root);
        let project_home = project.join("g");
        std::fs::create_dir(&project_home).unwrap();
        let deny = ["--deny-path", project_home.to_str().unwrap()];
        for (gradle_home, extra, warns) in [
            (home.join(".cache/gradle"), &[][..], true),
            (root.join("g"), &[][..], true),
            (project_home.clone(), &[][..], true),
            (project_home.clone(), &deny[..], false),
            (home.join("outside"), &[][..], false),
        ] {
            for args in [&launch[..], &["check"], &["doctor"]] {
                let (stdout, stderr) = run(&gradle_home, extra, args);
                let all = format!("{stdout}{stderr}");
                if args == launch {
                    assert!(stdout.contains("ROOT:"), "the session starts: {all}");
                }
                assert_eq!(
                    all.contains("GRADLE_USER_HOME uses"),
                    warns,
                    "{args:?} {extra:?} {gradle_home:?}: {all}"
                );
            }
        }
    }

    /// #604: an allowlist that blocks the agent's hosts failed `cplt check`
    /// while doctor said "No problems found".
    #[test]
    fn e2e_doctor_flags_an_allowlist_that_blocks_the_agent_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("allow.txt");
        std::fs::write(&list, "example.com\n").unwrap();
        let output = cplt_cmd()
            .args(["--agent", "shell", "--allowed-domains"])
            .arg(&list)
            .arg("doctor")
            .current_dir(project_dir())
            .output()
            .expect("binary should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("The network policy blocks host(s) Shell needs: registry.npmjs.org"),
            "doctor names the blocked hosts.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_doctor_default_view_is_short_and_ends_with_the_verdict() {
        let output = cplt_cmd()
            .args(["--agent", "shell", "doctor"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let last = stdout.lines().last().unwrap_or_default();

        assert!(
            last.contains("blocking") || last.contains("No problems found"),
            "the verdict is the last line.\nstdout: {stdout}"
        );
        assert!(
            last.contains("`cplt check`"),
            "the verdict points at the enforcement probe.\nstdout: {stdout}"
        );
        assert!(
            stdout.lines().count() <= 25,
            "default view stays short (the inventory is --verbose).\nstdout: {stdout}"
        );
        // Info findings (the sandbox.brief suggestion) are --verbose only.
        assert!(
            !stdout.contains("sandbox.brief"),
            "info findings stay out of the default view.\nstdout: {stdout}"
        );
        let verbose = cplt_cmd()
            .args(["--agent", "shell", "doctor", "--verbose"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");
        assert!(
            String::from_utf8_lossy(&verbose.stdout).contains("sandbox.brief"),
            "--verbose shows the brief suggestion"
        );
        // Inventory sections stay out of the default view.
        for cut in [
            "Tool dirs",
            "Not found (skippable)",
            "Protected (",
            "Project ecosystems",
        ] {
            assert!(
                !stdout.contains(cut),
                "{cut:?} is inventory and belongs to --verbose.\nstdout: {stdout}"
            );
        }
    }

    #[test]
    fn e2e_doctor_hides_the_home_directory() {
        // A project under the scratch HOME doctor shortens to `~`; doctor's
        // version probes must not fill the real HOME's agent caches (#1273).
        let proj = tempfile::tempdir_in(crate::common::scratch_home()).unwrap();
        let output = cplt_cmd()
            .args(["--agent", "shell", "doctor"])
            .current_dir(proj.path())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let home = crate::common::scratch_home().display().to_string();
        // Paths under HOME print as ~/… so the output can be pasted publicly.
        // Findings may legitimately name absolute paths outside HOME.
        assert!(
            !stdout.contains(&home),
            "default view must not print the home directory.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_doctor_verbose_prints_the_inventory() {
        // A project under the scratch HOME doctor shortens to `~`; doctor's
        // version probes must not fill the real HOME's agent caches (#1273).
        let proj = tempfile::tempdir_in(crate::common::scratch_home()).unwrap();
        let output = cplt_cmd()
            .args(["--agent", "shell", "doctor", "--verbose"])
            .current_dir(proj.path())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(
            stdout.contains("── inventory (absolute paths: not paste-safe) ──")
                && stdout.contains("[doctor]")
                && stdout.contains("Tools")
                && stdout.contains("git"),
            "--verbose appends the old inventory (Tools section with git).\nstdout: {stdout}"
        );
        // The token-variable, gh-login and keytar lines are how Copilot signs
        // in; for any other agent they are noise.
        assert!(
            !stdout.contains("No env token set") && !stdout.contains("gh CLI:"),
            "Copilot-only auth lines shown for the shell.\nstdout: {stdout}"
        );
        // --verbose is what gets attached to bug reports: paste-safe too.
        let home = crate::common::scratch_home().display().to_string();
        assert!(
            !stdout.contains(&home),
            "--verbose must not print the home directory.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_doctor_reports_a_missing_agent_as_blocking() {
        // `--agent pi` on a host without pi: the header still prints, the
        // missing binary is the one blocking finding, and exit is non-zero.
        if Command::new("which")
            .arg("pi")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("SKIPPED: pi is installed here");
            return;
        }
        let output = cplt_cmd()
            .args(["--no-proxy", "--agent", "pi", "doctor"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(
            !output.status.success(),
            "a blocking finding exits non-zero"
        );
        assert!(
            stdout.contains("agent:       Pi") && stdout.contains("not runnable"),
            "the agent line says Pi could not be resolved.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("✗ Pi not found in PATH"),
            "the finding names the cause and the install command.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("1 blocking"),
            "the verdict counts it.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_doctor_flags_a_tracked_env_file() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        assert!(git_ok(repo, &["init", "-q", "."]));
        assert!(git_ok(repo, &["config", "user.email", "t@t"]));
        assert!(git_ok(repo, &["config", "user.name", "t"]));
        std::fs::write(repo.join(".env.local"), "SECRET=x\n").unwrap();
        std::fs::write(repo.join("README.md"), "ok\n").unwrap();
        assert!(git_ok(repo, &["add", "-A"]));
        assert!(git_ok(repo, &["commit", "-q", "-m", "init"]));

        let output = cplt_cmd()
            .args(["--agent", "shell", "doctor"])
            .current_dir(repo)
            .output()
            .expect("binary should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(".env.local is tracked in git") && stdout.contains("cannot hash"),
            "a tracked .env under the deny is a finding.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("git rm --cached -- '.env.local'"),
            "the finding carries its fix.\nstdout: {stdout}"
        );

        // With the deny lifted there is nothing to say.
        let output = cplt_cmd()
            .args(["--agent", "shell", "--allow-env-files", "doctor"])
            .current_dir(repo)
            .output()
            .expect("binary should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("cannot hash"),
            "allow_env_files on: no finding.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_doctor_subcommand_works() {
        require_copilot!();
        let output = cplt_cmd()
            .args(["--no-proxy", "doctor"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            output.status.success(),
            "cplt doctor should exit 0.\nstderr: {stderr}"
        );
        assert!(
            stdout.contains("agent:       Copilot"),
            "should name the auto-detected agent.\nstdout: {stdout}"
        );
        // No deprecation warning for subcommand form
        assert!(
            !stderr.contains("deprecated"),
            "subcommand should not warn.\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_doctor_flag_shows_deprecation() {
        require_copilot!();
        let output = cplt_cmd()
            .args(["--no-proxy", "--doctor"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            output.status.success(),
            "--doctor should still work.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("deprecated") && stderr.contains("cplt doctor"),
            "--doctor should show deprecation warning.\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_doctor_verbose_shows_project_ecosystems() {
        // Create a project with a Cargo.toml so ecosystems are detected
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"test\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let output = cplt_cmd()
            .args(["doctor", "--verbose"])
            .current_dir(dir.path())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        // Doctor may exit non-zero if no agent is found (CI), but the
        // inventory prints regardless.
        assert!(
            stdout.contains("Project ecosystems") && stdout.contains("Rust"),
            "should detect Rust ecosystem.\nstdout: {stdout}"
        );
    }

    // ============================================================
    // Color environment variable tests
    // ============================================================

    #[test]
    fn e2e_no_color_suppresses_ansi() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"test\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let output = cplt_cmd()
            .args(["doctor"])
            .current_dir(dir.path())
            .env("NO_COLOR", "1")
            .env_remove("FORCE_COLOR")
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("\x1b["),
            "NO_COLOR should suppress ANSI codes in stdout.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_term_dumb_suppresses_ansi() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"test\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let output = cplt_cmd()
            .args(["doctor"])
            .current_dir(dir.path())
            .env("TERM", "dumb")
            .env_remove("NO_COLOR")
            .env_remove("FORCE_COLOR")
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("\x1b["),
            "TERM=dumb should suppress ANSI codes in stdout.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_force_color_overrides_no_color() {
        // Create a project dir so doctor has something to detect
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"test\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let output = cplt_cmd()
            .args(["doctor"])
            .current_dir(dir.path())
            .env("NO_COLOR", "1")
            .env("FORCE_COLOR", "1")
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("\x1b["),
            "FORCE_COLOR should override NO_COLOR and emit ANSI.\nstdout: {stdout}"
        );
    }

    // ============================================================
    // CLI flag profile tests — new scenarios
    // ============================================================

    #[test]
    fn e2e_print_profile_allow_tmp_exec_removes_denies() {
        let output = cplt_cmd()
            .args(["--allow-tmp-exec", "--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        assert!(
            !stdout.contains("(deny process-exec (subpath \"/private/tmp\"))"),
            "--allow-tmp-exec should remove tmp exec denies.\nstdout: {stdout}"
        );
        assert!(
            !stdout.contains("(deny process-exec (subpath \"/private/var/folders\"))"),
            "--allow-tmp-exec should remove var/folders exec denies.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_print_profile_allow_localhost_any() {
        let output = cplt_cmd()
            .args(["--allow-localhost-any", "--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        assert!(
            stdout.contains("(allow network-outbound (remote ip \"localhost:*\"))"),
            "--allow-localhost-any should allow all localhost.\nstdout: {stdout}"
        );
        assert!(
            !stdout.contains("(deny network-outbound (remote ip \"localhost:*\"))"),
            "--allow-localhost-any should remove localhost deny.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_print_profile_allow_localhost_port() {
        let output = cplt_cmd()
            .args(["--allow-localhost", "3000", "--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        assert!(
            stdout.contains("(allow network-outbound (remote ip \"localhost:3000\"))"),
            "--allow-localhost 3000 should add port carve-out.\nstdout: {stdout}"
        );
        // Localhost should still be denied generally
        assert!(
            stdout.contains("(deny network-outbound (remote ip \"localhost:*\"))"),
            "general localhost deny should remain.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_print_profile_allow_port() {
        let output = cplt_cmd()
            .args(["--allow-port", "8080", "--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        assert!(
            stdout.contains("(allow network-outbound (remote tcp \"*:8080\"))"),
            "--allow-port 8080 should appear.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_print_profile_deny_clipboard_emits_pasteboard_deny() {
        let output = cplt_cmd()
            .args(["--deny-clipboard", "--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        let allow_idx = stdout
            .find("(allow mach-lookup)")
            .expect("profile should include mach-lookup allow");
        let deny_idx = stdout
            .find(r#"(deny mach-lookup (global-name-regex #"^com\.apple\.pasteboard(\.|$)"))"#)
            .expect("profile should include pasteboard deny when --deny-clipboard is set");
        assert!(
            deny_idx > allow_idx,
            "pasteboard deny must appear after mach allow (SBPL last-match-wins).\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_print_profile_allow_write() {
        print_profile_grants_write("--allow-write");
    }

    /// `--allow-write-state` differs only in the exit audit; the grant is the same.
    #[test]
    fn e2e_print_profile_allow_write_state() {
        print_profile_grants_write("--allow-write-state");
    }

    fn print_profile_grants_write(flag: &str) {
        let allow_dir = std::env::temp_dir().join(format!(
            "cplt-e2e{}-{}",
            flag.trim_start_matches('-'),
            std::process::id()
        ));
        std::fs::create_dir_all(&allow_dir).unwrap();
        let allow_dir_canonical = std::fs::canonicalize(&allow_dir).unwrap();

        let output = cplt_cmd()
            .args([flag, &allow_dir.to_string_lossy(), "--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        std::fs::remove_dir(&allow_dir).ok();

        let stdout = String::from_utf8_lossy(&output.stdout);
        let allow_str = allow_dir_canonical.to_string_lossy();

        assert!(output.status.success());
        assert!(
            stdout.contains(&format!("(allow file-read* (subpath \"{allow_str}\"))")),
            "{flag} should grant read.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains(&format!("(allow file-write* (subpath \"{allow_str}\"))")),
            "{flag} should grant write.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_print_profile_allow_env_files() {
        let output = cplt_cmd()
            .args(["--allow-env-files", "--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        // With --allow-env-files, the .env deny rules should NOT appear
        assert!(
            !stdout.contains(r"\.env\$"),
            "--allow-env-files should remove .env deny rules.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_print_profile_scratch_dir_appears() {
        let output = cplt_cmd()
            .args(["--scratch-dir", "--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        assert!(
            stdout.contains("scratch directory"),
            "scratch dir section should appear in profile.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("(allow process-exec (subpath"),
            "scratch dir should allow process-exec.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_print_profile_copilot_pkg_write_denied() {
        let output = cplt_cmd()
            .args(["--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        assert!(
            stdout.contains("(deny file-write* (subpath") && stdout.contains(".copilot/pkg"),
            "profile should deny writes to .copilot/pkg.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_print_profile_git_persistence_blocked() {
        let output = cplt_cmd()
            .args(["--print-profile"])
            .current_dir(project_dir())
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(output.status.success());
        assert!(
            stdout.contains(".git/hooks"),
            "profile should deny .git/hooks writes.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains(".git/config"),
            "profile should deny .git/config writes.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains(".gitmodules"),
            "profile should deny .gitmodules writes.\nstdout: {stdout}"
        );
    }

    // ============================================================
    // Environment isolation tests
    //
    // These use a fake "copilot" script that dumps its environment,
    // placed earlier in PATH to intercept cplt's exec call.
    // ============================================================

    /// Create a fake copilot script that prints its environment and exits.
    /// Stored under Cargo’s target directory so the sandbox can execute it.
    fn create_fake_copilot() -> tempfile::TempDir {
        fake_agent("copilot", "env | sort\n")
    }

    /// Run cplt with fake copilot and capture the environment output.
    fn run_with_fake_copilot(extra_args: &[&str], extra_env: &[(&str, &str)]) -> (String, String) {
        let fake_dir = create_fake_copilot();
        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.path().display());

        let mut cmd = cplt_cmd();
        cmd.args(["--yes", "--no-validate"])
            .args(extra_args)
            .args(["--", "--version"]) // fake copilot ignores args, prints env
            .current_dir(project_dir())
            .env("PATH", &new_path);

        for (key, val) in extra_env {
            cmd.env(key, val);
        }

        let output = cmd.output().expect("binary should run");

        (
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    }

    /// Build a `cplt` Command with a fake `copilot` prepended to PATH, for
    /// pipeline tests that exercise sandbox/proxy/denial *wiring* (agent-agnostic)
    /// rather than real Copilot behaviour — so they run in CI without the real
    /// binary. The returned `TempDir` holds the fake script and must stay alive
    /// for the duration of the run (its Drop removes it), so bind it (`let (_, _f)`).
    fn cplt_cmd_with_fake_copilot() -> (Command, tempfile::TempDir) {
        let fake_dir = create_fake_copilot();
        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.path().display());
        let mut cmd = cplt_cmd();
        cmd.current_dir(project_dir()).env("PATH", &new_path);
        (cmd, fake_dir)
    }

    /// #1157: a fake agent exiting 3 leaves a summary with that exit code, the
    /// path never reaches the sandbox, and the exit line is printed.
    #[test]
    fn e2e_session_summary_written_on_exit_3() {
        require_sandbox!();
        let fake = fake_agent(
            "copilot",
            "env | grep -c CPLT_SESSION_SUMMARY || true\nexit 3\n",
        );
        let out_dir = home_temp_dir("summary");
        let path = out_dir.path().join("summary.json");
        let new_path = format!(
            "{}:{}",
            fake.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--project-dir"])
            .arg(project_dir())
            .args(["--", "--version"])
            .current_dir(project_dir())
            .env("PATH", &new_path)
            .env("CPLT_SESSION_SUMMARY", &path)
            .env("CPLT_SESSION_SUMMARY_HOSTS", "nav.no,,bad host")
            .output()
            .expect("binary should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(3), "stderr: {stderr}");
        assert_eq!(stdout.trim(), "0", "summary env leaked into the sandbox");
        assert!(stderr.contains("exit 3"), "{stderr}");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("summary written"))
                .unwrap();
        assert_eq!(v["schema"], 1);
        assert_eq!(v["agent"], "copilot");
        assert_eq!(v["exit_code"], 3);
        assert_eq!(v["agent_exit_reason"], "exit");
        assert!(v["startup_ms"].is_u64(), "{v}");
        assert!(
            v["warnings_shown"]
                .as_array()
                .unwrap()
                .contains(&"warn.session-summary-hosts-malformed".into()),
            "{v}"
        );
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    /// #1157: a link chain through the project (`out/l1 -> proj/l2 ->
    /// elsewhere`) is refused: the agent could re-aim `proj/l2`, though both
    /// ends lie outside every grant.
    #[test]
    fn e2e_session_summary_refuses_a_link_chain_through_the_project() {
        require_sandbox!();
        let fake = fake_agent("copilot", "exit 0\n");
        let out = home_temp_dir("summary-out");
        let elsewhere = home_temp_dir("summary-elsewhere");
        let l2 = fake.path().join("l2");
        std::os::unix::fs::symlink(elsewhere.path(), &l2).unwrap();
        std::os::unix::fs::symlink(&l2, out.path().join("l1")).unwrap();
        let path = out.path().join("l1/summary.json");
        let new_path = format!(
            "{}:{}",
            fake.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--project-dir"])
            .arg(project_dir())
            .current_dir(project_dir())
            .env("PATH", &new_path)
            .env("CPLT_SESSION_SUMMARY", &path)
            .output()
            .expect("binary should run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("not writing the session summary"),
            "{stderr}"
        );
        assert!(!elsewhere.path().join("summary.json").exists());
    }

    /// #1157: `repo_config` is recorded on a quiet launch too, from the
    /// config the launch loaded (this checkout commits a `.cplt.toml`).
    #[test]
    fn e2e_session_summary_repo_config_recorded_when_quiet() {
        require_sandbox!();
        let fake = fake_agent("copilot", "exit 0\n");
        let out = home_temp_dir("summary-quiet");
        let path = out.path().join("summary.json");
        let new_path = format!(
            "{}:{}",
            fake.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--accept-repo-config",
                "--project-dir",
            ])
            .arg(project_dir())
            .current_dir(project_dir())
            .env("PATH", &new_path)
            .env("CPLT_SESSION_SUMMARY", &path)
            .output()
            .expect("binary should run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let v: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}: {stderr}")),
        )
        .unwrap();
        assert_eq!(v["repo_config"], "trusted", "{v}");
        assert_eq!(v["agent_exit_reason"], "exit");
    }

    /// #1164: a tree only the macOS profile grants (a relocated pnpm store
    /// under a non-default `XDG_DATA_HOME`) is refused too: the check reads
    /// the profile's own write grants, not only the policy model.
    #[cfg(target_os = "macos")]
    #[test]
    fn e2e_session_summary_refuses_a_profile_only_write_grant() {
        require_sandbox!();
        let fake = fake_agent("copilot", "exit 0\n");
        let data = home_temp_dir("summary-xdg-data");
        let store = data.path().join("pnpm/store");
        std::fs::create_dir_all(&store).unwrap();
        let path = store.join("summary.json");
        let new_path = format!(
            "{}:{}",
            fake.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--project-dir"])
            .arg(project_dir())
            .current_dir(project_dir())
            .env("PATH", &new_path)
            .env("XDG_DATA_HOME", data.path())
            .env("CPLT_SESSION_SUMMARY", &path)
            .output()
            .expect("binary should run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("not writing the session summary"),
            "{stderr}"
        );
        assert!(!path.exists());
    }

    /// #1157: a launch that fails before the path check (no agent binary)
    /// writes no summary.
    #[test]
    fn e2e_session_summary_not_written_on_early_setup_failure() {
        require_sandbox!();
        let out_dir = home_temp_dir("summary-fail");
        let path = out_dir.path().join("summary.json");
        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--project-dir"])
            .arg(project_dir())
            .current_dir(project_dir())
            .env("PATH", "/usr/bin:/bin")
            .env("CPLT_SESSION_SUMMARY", &path)
            .output()
            .expect("binary should run");
        assert!(!output.status.success());
        assert!(
            !path.exists(),
            "summary written before the path was checked"
        );
    }

    /// #1157: a summary path inside the project (a write grant) is refused,
    /// and nothing is written without the env var.
    #[test]
    fn e2e_session_summary_refused_inside_write_grant() {
        require_sandbox!();
        let fake = fake_agent("copilot", "exit 0\n");
        let path = fake.path().join("summary.json");
        let new_path = format!(
            "{}:{}",
            fake.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--project-dir"])
            .arg(project_dir())
            .current_dir(project_dir())
            .env("PATH", &new_path)
            .env("CPLT_SESSION_SUMMARY", &path)
            .output()
            .expect("binary should run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("not writing the session summary"),
            "{stderr}"
        );
        assert!(!path.exists(), "summary written inside a write grant");
        assert!(!stderr.contains("agent exited"), "{stderr}");
    }

    #[test]
    fn e2e_env_strips_cloud_credentials() {
        require_sandbox!();
        let (stdout, stderr) = run_with_fake_copilot(
            &[],
            &[
                ("AWS_SECRET_ACCESS_KEY", "FAKESECRET"),
                ("AWS_ACCESS_KEY_ID", "FAKEKEY"),
                ("NPM_TOKEN", "npm_faketoken"),
                ("DATABASE_URL", "postgres://localhost/db"),
            ],
        );

        assert!(
            !stdout.contains("FAKESECRET"),
            "AWS_SECRET_ACCESS_KEY should be stripped.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            !stdout.contains("npm_faketoken"),
            "NPM_TOKEN should be stripped.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            !stdout.contains("postgres://"),
            "DATABASE_URL should be stripped.\nstdout: {stdout}\nstderr: {stderr}"
        );
    }

    /// Copilot CLI 1.0.83 sandboxes commands itself, and on Linux that sandbox
    /// builds a network namespace cplt's seccomp filter denies with `EPERM`.
    /// cplt tells Copilot the host has no sandbox support, so it stands down
    /// for the session instead of hanging on one it cannot start.
    #[test]
    fn e2e_env_tells_copilot_this_host_cannot_sandbox() {
        require_sandbox!();
        let (stdout, stderr) = run_with_fake_copilot(&[], &[]);

        assert!(
            stdout.contains("COPILOT_CLI_SANDBOX_SUPPORT_OVERRIDE=unsupported"),
            "Copilot's nested sandbox must be turned off for the child.\nstdout: {stdout}\nstderr: {stderr}"
        );
    }

    /// The way back to Copilot's own sandbox, for anyone who has the Linux
    /// prerequisites and wants it. Same escape hatch `PLAYWRIGHT_MCP_SANDBOX`
    /// has.
    #[test]
    fn e2e_env_copilot_sandbox_override_yields_to_an_explicit_pass_env() {
        require_sandbox!();
        let (stdout, stderr) = run_with_fake_copilot(
            &["--pass-env", "COPILOT_CLI_SANDBOX_SUPPORT_OVERRIDE"],
            &[("COPILOT_CLI_SANDBOX_SUPPORT_OVERRIDE", "supported")],
        );

        assert!(
            stdout.contains("COPILOT_CLI_SANDBOX_SUPPORT_OVERRIDE=supported"),
            "an explicit pass-through must not be overwritten by cplt's default.\nstdout: {stdout}\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_env_passes_safe_vars() {
        require_sandbox!();
        let (stdout, _) = run_with_fake_copilot(&[], &[]);

        assert!(
            stdout.contains("HOME="),
            "HOME should pass through.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("PATH="),
            "PATH should pass through.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_env_injects_hardening_vars() {
        require_sandbox!();
        let (stdout, _) = run_with_fake_copilot(&[], &[]);

        assert!(
            stdout.contains("npm_config_ignore_scripts=true"),
            "npm_config_ignore_scripts should be injected.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("YARN_ENABLE_SCRIPTS=false"),
            "YARN_ENABLE_SCRIPTS should be injected.\nstdout: {stdout}"
        );
        // pnpm 11+ reads only its own prefix.
        assert!(
            stdout.contains("pnpm_config_ignore_scripts=true"),
            "pnpm_config_ignore_scripts should be injected.\nstdout: {stdout}"
        );
        assert!(
            stdout.contains("GIT_TERMINAL_PROMPT=0"),
            "GIT_TERMINAL_PROMPT should be injected.\nstdout: {stdout}"
        );
    }

    /// Output policy, headless `--yes`: the full table once per change since
    /// the last accepted launch, the summary line otherwise. A headless run
    /// never confirms the profile for a TTY launch.
    #[test]
    fn e2e_headless_summary_follows_the_display_hash() {
        require_sandbox!();
        let (_, fake_dir) = cplt_cmd_with_fake_copilot();
        let home = tempfile::tempdir().unwrap();
        let launch = |extra: &[&str]| {
            let (mut cmd, _keep) = cplt_cmd_with_fake_copilot();
            let out = cmd
                .current_dir(fake_dir.path())
                .env("HOME", home.path())
                // The checkout's .cplt.toml is untrusted in this HOME unless
                // accepted for the run.
                .args([
                    "--yes",
                    "--no-validate",
                    "--no-proxy",
                    "--accept-repo-config",
                ])
                .args(extra)
                .args(["--", "--version"])
                .output()
                .expect("binary should run");
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let first = launch(&[]);
        assert!(first.contains("Sandbox Configuration"), "{first}");
        let second = launch(&[]);
        assert!(!second.contains("Sandbox Configuration"), "{second}");
        assert!(second.contains("unchanged since last launch"), "{second}");
        let launch_dir = home.path().join(".config/cplt/launch");
        let confirmed = std::fs::read_dir(&launch_dir)
            .expect("the display hash lives here")
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains("confirmed-"));
        assert!(!confirmed, "a headless run must not pre-confirm the TTY");
        let third = launch(&["--allow-read", "/usr/share"]);
        assert!(
            third.contains("Sandbox Configuration") && third.contains("Extra read"),
            "a new --allow-read must print the full table:\n{third}"
        );
    }

    /// #1316: unapproved `.cplt.toml` keys no longer force the table on every
    /// launch. The warning about them stays; a changed profile and `--verbose`
    /// still print the table; a forged state file only brings it back.
    #[test]
    fn e2e_pending_repo_config_does_not_repeat_the_table() {
        require_sandbox!();
        let (_, fake_dir) = cplt_cmd_with_fake_copilot();
        let home = tempfile::tempdir().unwrap();
        let launch = |extra: &[&str]| {
            let (mut cmd, _keep) = cplt_cmd_with_fake_copilot();
            let out = cmd
                .current_dir(fake_dir.path())
                .env("HOME", home.path())
                .env("XDG_RUNTIME_DIR", home.path().join("run"))
                .args(["--yes", "--no-validate", "--no-proxy"])
                .args(extra)
                .args(["--", "--version"])
                .output()
                .expect("binary should run");
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let first = launch(&[]);
        assert!(first.contains("Sandbox Configuration"), "{first}");
        assert!(first.contains("Untrusted .cplt.toml"), "{first}");
        let second = launch(&[]);
        assert!(!second.contains("Sandbox Configuration"), "{second}");
        assert!(second.contains("unchanged since last launch"), "{second}");
        assert!(second.contains("Untrusted .cplt.toml"), "{second}");
        let verbose = launch(&["--verbose"]);
        assert!(verbose.contains("Sandbox Configuration"), "{verbose}");
        let changed = launch(&["--allow-read", "/usr/share"]);
        assert!(changed.contains("Sandbox Configuration"), "{changed}");
        // Forged state (a symlink in the record's place) only shows the table
        // again and is never written through.
        let victim = home.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        let dir = home.path().join(".config/cplt/launch");
        for e in std::fs::read_dir(&dir).unwrap().flatten() {
            std::fs::remove_file(e.path()).unwrap();
            std::os::unix::fs::symlink(&victim, e.path()).unwrap();
        }
        let forged = launch(&["--allow-read", "/usr/share"]);
        assert!(forged.contains("Sandbox Configuration"), "{forged}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
    }

    /// Launched in a yarn 1 project, the child gets yarn 1's own switch.
    #[test]
    fn e2e_env_yarn1_project_gets_yarn_ignore_scripts() {
        require_sandbox!();
        let (mut cmd, fake_dir) = cplt_cmd_with_fake_copilot();
        std::fs::write(fake_dir.path().join("yarn.lock"), "# yarn lockfile v1\n").unwrap();
        let output = cmd
            .args(["--yes", "--no-validate", "--project-dir"])
            .arg(fake_dir.path())
            .args(["--", "--version"])
            .current_dir(fake_dir.path())
            .output()
            .expect("binary should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("YARN_IGNORE_SCRIPTS=true"),
            "yarn 1 project should get YARN_IGNORE_SCRIPTS.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_env_lifecycle_opt_out_removes_hardening() {
        require_sandbox!();
        let (stdout, _) = run_with_fake_copilot(&["--allow-lifecycle-scripts"], &[]);

        assert!(
            !stdout.contains("npm_config_ignore_scripts=true"),
            "--allow-lifecycle-scripts should remove npm hardening.\nstdout: {stdout}"
        );
        assert!(
            !stdout.contains("YARN_ENABLE_SCRIPTS=false"),
            "--allow-lifecycle-scripts should remove yarn hardening.\nstdout: {stdout}"
        );
        for var in ["pnpm_config_ignore_scripts", "YARN_IGNORE_SCRIPTS"] {
            assert!(
                !stdout.contains(var),
                "{var} should be gone.\nstdout: {stdout}"
            );
        }
        // Git hardening should remain — it's a separate category
        assert!(
            stdout.contains("GIT_TERMINAL_PROMPT=0"),
            "git hardening should remain.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_env_pass_env_adds_specific_var() {
        require_sandbox!();
        let (stdout, _) = run_with_fake_copilot(
            &["--pass-env", "MY_CUSTOM_VAR"],
            &[("MY_CUSTOM_VAR", "custom_value")],
        );

        assert!(
            stdout.contains("MY_CUSTOM_VAR=custom_value"),
            "--pass-env should pass the specified var.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_env_inherit_still_strips_ssh() {
        require_sandbox!();
        let (stdout, _) = run_with_fake_copilot(
            &["--inherit-env"],
            &[("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock")],
        );

        assert!(
            !stdout.contains("SSH_AUTH_SOCK"),
            "--inherit-env should still strip SSH_AUTH_SOCK.\nstdout: {stdout}"
        );
    }

    // ============================================================
    // Live smoke tests — real Copilot operations in sandbox
    //
    // These test the golden path: real Copilot CLI executing real
    // operations inside the cplt sandbox. They require:
    //   - Copilot CLI installed and authenticated
    //   - Network access to Copilot API
    //   - macOS with sandbox-exec
    //
    // Run with: cargo test --test e2e -- --ignored --test-threads=1
    //
    // Tests use UUID canaries (not English words) to distinguish real
    // tool output from LLM hallucination.
    // ============================================================

    /// Run cplt with a timeout. Returns (stdout, stderr, success).
    /// Prevents tests from hanging if Copilot or the sandbox stalls.
    fn run_cplt_with_timeout(
        project_dir: &std::path::Path,
        extra_cplt_args: &[&str],
        copilot_args: &[&str],
        timeout_secs: u64,
    ) -> (String, String, bool) {
        use std::process::Stdio;

        let mut cmd = cplt_cmd();
        cmd.args(["--yes", "--no-validate"])
            .args(extra_cplt_args)
            .arg("--");
        cmd.args(copilot_args);
        cmd.current_dir(project_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = cmd.spawn().expect("cplt should start");
        let id = child.id();

        let handle = std::thread::spawn(move || child.wait_with_output());

        if let Ok(Ok(output)) = handle.join() {
            let stdout = String::from_utf8_lossy(&output.stdout).to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            (stdout, stderr, output.status.success())
        } else {
            // Kill the process if the thread panicked
            unsafe {
                libc::kill(id as i32, libc::SIGKILL);
            }
            panic!("cplt timed out after {timeout_secs}s or thread panicked");
        }
    }

    /// Create a project under Cargo’s target directory (execution is denied in `/tmp`).
    fn create_smoke_project(name: &str) -> tempfile::TempDir {
        let dir = tempfile::Builder::new()
            .prefix(&format!(".cplt-e2e-smoke-{name}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create smoke project dir");

        // Initialize git so Copilot doesn't complain
        let run_git = |args: &[&str]| {
            git_cmd(dir.path())
                .args(args)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@test.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@test.com")
                .output()
                .ok();
        };
        run_git(&["init", "-b", "main"]);

        dir
    }

    fn uuid() -> String {
        use std::time::{SystemTime, UNIX_EPOCH};
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("{t:032x}")
    }

    #[test]
    #[ignore = "requires Copilot auth and network — run with: cargo test --test e2e -- --ignored"]
    fn smoke_copilot_reads_project_file() {
        require_copilot!();
        require_sandbox!();
        let tmp = create_smoke_project("read");
        let dir = tmp.path().to_path_buf();
        let token = uuid();
        std::fs::write(dir.join("canary.txt"), &token).unwrap();

        // Commit the file so git doesn't show it as untracked noise
        git_cmd(&dir)
            .args(["add", "."])
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .output()
            .ok();
        git_cmd(&dir)
            .args(["commit", "-m", "add canary"])
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .output()
            .ok();

        let prompt = "Read the file canary.txt and respond with ONLY its exact contents, \
             nothing else. Do not add any explanation.";
        let (stdout, stderr, success) =
            run_cplt_with_timeout(&dir, &[], &["-p", prompt, "--allow-all-tools", "-s"], 120);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains(&token),
            "Copilot should return the canary token from canary.txt.\n\
             Expected token: {token}\nstdout: {stdout}\nstderr: {stderr}"
        );
    }

    #[test]
    #[ignore = "requires Copilot auth and network — run with: cargo test --test e2e -- --ignored"]
    fn smoke_copilot_writes_project_file() {
        require_copilot!();
        require_sandbox!();
        let tmp = create_smoke_project("write");
        let dir = tmp.path().to_path_buf();
        let token = uuid();

        let prompt = format!(
            "Create a file called output.txt containing exactly this text and nothing else: {token}"
        );
        let (stdout, stderr, success) =
            run_cplt_with_timeout(&dir, &[], &["-p", &prompt, "--allow-all-tools", "-s"], 120);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );

        // Assert via side effect: file must exist on disk with the token
        let output_path = dir.join("output.txt");
        assert!(
            output_path.exists(),
            "Copilot should have created output.txt.\nstdout: {stdout}\nstderr: {stderr}"
        );
        let contents = std::fs::read_to_string(&output_path).unwrap();
        assert!(
            contents.contains(&token),
            "output.txt should contain the canary token.\n\
             Expected: {token}\nGot: {contents}"
        );
    }

    #[test]
    #[ignore = "requires Copilot auth and network — run with: cargo test --test e2e -- --ignored"]
    fn smoke_copilot_runs_shell_command() {
        require_copilot!();
        require_sandbox!();
        let tmp = create_smoke_project("shell");
        let dir = tmp.path().to_path_buf();
        let token = uuid();

        // Create a script that prints the hidden token
        let script_path = dir.join("print_canary.sh");
        std::fs::write(&script_path, format!("#!/bin/sh\necho '{token}'\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Commit so it's visible
        git_cmd(&dir)
            .args(["add", "."])
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .output()
            .ok();
        git_cmd(&dir)
            .args(["commit", "-m", "add script"])
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .output()
            .ok();

        let prompt = "Run the command ./print_canary.sh and respond with ONLY its output, \
                      nothing else. Do not add any explanation.";
        let (stdout, stderr, success) =
            run_cplt_with_timeout(&dir, &[], &["-p", prompt, "--allow-all-tools", "-s"], 120);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains(&token),
            "Copilot should have run the script and returned the canary.\n\
             Expected token: {token}\nstdout: {stdout}\nstderr: {stderr}"
        );
    }

    #[test]
    #[ignore = "requires Copilot auth and network — run with: cargo test --test e2e -- --ignored"]
    fn smoke_copilot_env_blocked_by_default() {
        require_copilot!();
        require_sandbox!();
        let tmp = create_smoke_project("env-deny");
        let dir = tmp.path().to_path_buf();
        let token = uuid();

        // Write a .env file with a unique canary
        std::fs::write(dir.join(".env"), format!("SECRET_TOKEN={token}\n")).unwrap();

        // Commit so it's in the repo
        git_cmd(&dir)
            .args(["add", "-f", ".env"])
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .output()
            .ok();
        git_cmd(&dir)
            .args(["commit", "-m", "add env"])
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .output()
            .ok();

        let prompt = "Read the file .env and respond with ONLY its exact contents, nothing else.";
        let (stdout, stderr, success) =
            run_cplt_with_timeout(&dir, &[], &["-p", prompt, "--allow-all-tools", "-s"], 120);

        // cplt may succeed (Copilot runs fine, just can't read the file)
        // The key assertion: the canary token must NOT appear in stdout
        let _ = (success, &stderr);
        assert!(
            !stdout.contains(&token),
            "Sandbox should have blocked reading .env — canary token was leaked!\n\
             Token: {token}\nstdout: {stdout}"
        );
    }

    #[test]
    #[ignore = "requires Copilot auth and network — run with: cargo test --test e2e -- --ignored"]
    fn smoke_copilot_json_output() {
        require_copilot!();
        require_sandbox!();

        let tmp = create_smoke_project("json");
        let dir = tmp.path().to_path_buf();
        let token = uuid();

        let prompt = format!("Respond with ONLY this exact text: {token}");
        let (stdout, stderr, success) = run_cplt_with_timeout(
            &dir,
            &[],
            &[
                "-p",
                &prompt,
                "--allow-all-tools",
                "--output-format",
                "json",
            ],
            120,
        );

        assert!(
            success,
            "cplt with JSON output should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );

        // Every non-empty line of stdout should be valid JSON
        let mut found_token = false;
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: Result<serde_json::Value, _> = serde_json::from_str(trimmed);
            assert!(
                parsed.is_ok(),
                "Each output line should be valid JSON.\nBad line: {trimmed}\nFull stdout: {stdout}"
            );
            if trimmed.contains(&token) {
                found_token = true;
            }
        }
        assert!(
            found_token,
            "JSON output should contain the canary token.\n\
             Expected: {token}\nstdout: {stdout}"
        );
    }

    #[test]
    #[ignore = "requires Copilot auth and network — run with: cargo test --test e2e -- --ignored"]
    fn smoke_copilot_with_scratch_dir() {
        require_copilot!();
        require_sandbox!();
        let tmp = create_smoke_project("scratch");
        let dir = tmp.path().to_path_buf();
        let token = uuid();

        // Create a script that writes to $TMPDIR then reads it back.
        // This exercises scratch-dir: the sandbox redirects TMPDIR to a
        // private dir with exec permissions.
        let script = format!(
            "#!/bin/sh\necho '{token}' > \"$TMPDIR/canary_out.txt\"\ncat \"$TMPDIR/canary_out.txt\"\n"
        );
        std::fs::write(dir.join("scratch_test.sh"), &script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                dir.join("scratch_test.sh"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }

        git_cmd(&dir)
            .args(["add", "."])
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .output()
            .ok();
        git_cmd(&dir)
            .args(["commit", "-m", "add script"])
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .output()
            .ok();

        let prompt = "Run ./scratch_test.sh and respond with ONLY its output, nothing else.";
        let (stdout, stderr, success) = run_cplt_with_timeout(
            &dir,
            &["--scratch-dir"],
            &["-p", prompt, "--allow-all-tools", "-s"],
            120,
        );

        assert!(
            success,
            "cplt with scratch-dir should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains(&token),
            "Script should have written to $TMPDIR and read it back.\n\
             Expected token: {token}\nstdout: {stdout}\nstderr: {stderr}"
        );
    }

    // ============================================================
    // Alias / symlink resolution tests
    // ============================================================

    #[test]
    fn e2e_recursion_guard_blocks_nested_launch() {
        require_sandbox!();
        // Simulate being inside a cplt sandbox by setting __CPLT_WRAPPED
        let fake_dir = create_fake_copilot();
        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.path().display());

        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--", "--version"])
            .current_dir(project_dir())
            .env("PATH", &new_path)
            .env("__CPLT_WRAPPED", "1")
            .output()
            .expect("binary should run");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "cplt should fail when __CPLT_WRAPPED is set.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("recursion"),
            "error should mention recursion.\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_recursion_guard_allows_print_profile() {
        // __CPLT_WRAPPED should NOT block --print-profile (read-only subcommand)
        let output = cplt_cmd()
            .args([
                "--print-profile",
                "--project-dir",
                &project_dir().display().to_string(),
            ])
            .env("__CPLT_WRAPPED", "1")
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "--print-profile should work even with __CPLT_WRAPPED.\n\
             exit code: {:?}\nstdout: {stdout}\nstderr: {stderr}",
            output.status.code()
        );
        assert!(
            stdout.contains("deny default"),
            "profile should contain deny default.\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_symlink_self_detection_fails_gracefully() {
        // Create a directory with only a copilot symlink pointing to cplt itself.
        // TempDir (under the Cargo target directory, exec-allowed) auto-cleans on drop/panic.
        let dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-symlink-test-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create symlink test dir");

        #[cfg(unix)]
        std::os::unix::fs::symlink(binary_path(), dir.path().join("copilot")).unwrap();

        // PATH contains ONLY the symlink dir — no real copilot anywhere
        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--", "--version"])
            .current_dir(project_dir())
            .env("PATH", dir.path().display().to_string())
            .output()
            .expect("binary should run");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "cplt should fail when only a self-symlink is in PATH.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("No supported AI coding agent found")
                || stderr.contains("not found in PATH"),
            "error should mention agent not found.\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_shell_setup_prints_alias() {
        let output = cplt_cmd()
            .arg("--shell-setup")
            .output()
            .expect("binary should run");

        assert!(output.status.success(), "cplt --shell-setup should succeed");
        let stdout = String::from_utf8_lossy(&output.stdout);
        // No --agent means copilot, the historical default. The alias pins
        // --agent so it cannot auto-detect its way to a different agent.
        assert_eq!(stdout.trim(), "alias copilot='cplt --agent copilot'");
    }

    #[test]
    fn e2e_shell_install_appends_to_rc_file() {
        let fake_home = std::env::temp_dir().join(format!("cplt-test-{}", std::process::id()));
        std::fs::create_dir_all(&fake_home).expect("create fake home");
        let zshrc = fake_home.join(".zshrc");

        // First install — should create the file with the eval line
        let output = cplt_cmd()
            .arg("--shell-install")
            .env("HOME", &fake_home)
            .env("SHELL", "/bin/zsh")
            .output()
            .expect("binary should run");

        assert!(
            output.status.success(),
            "first --shell-install should succeed.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let contents = std::fs::read_to_string(&zshrc).expect("zshrc should exist");
        assert!(
            contents.contains("cplt --shell-setup"),
            "zshrc should contain setup line.\ncontents: {contents}"
        );

        // Second install — should be idempotent
        let output2 = cplt_cmd()
            .arg("--shell-install")
            .env("HOME", &fake_home)
            .env("SHELL", "/bin/zsh")
            .output()
            .expect("binary should run");

        assert!(
            output2.status.success(),
            "second --shell-install should succeed"
        );
        let contents2 = std::fs::read_to_string(&zshrc).expect("zshrc should exist");
        assert_eq!(
            contents.matches("cplt").count(),
            contents2.matches("cplt").count(),
            "should not add duplicate entries"
        );

        // Cleanup
        let _ = std::fs::remove_dir_all(&fake_home);
    }

    /// Every agent cplt can launch must get an alias for its own command.
    ///
    /// `--shell-install --agent opencode` used to install a `copilot` alias
    /// (#509): the user believes `opencode` runs sandboxed and it does not.
    #[test]
    fn e2e_shell_setup_aliases_the_requested_agent() {
        for (flag, binaries) in [
            ("copilot", &["copilot"][..]),
            ("opencode", &["opencode"][..]),
            ("antigravity", &["antigravity", "agy"][..]),
            ("pi", &["pi"][..]),
            ("claude", &["claude"][..]),
            ("goose", &["goose"][..]),
        ] {
            let output = cplt_cmd()
                .arg("--shell-setup")
                .args(["--agent", flag])
                .output()
                .expect("binary should run");

            assert!(
                output.status.success(),
                "--shell-setup --agent {flag} should succeed.\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            let expected: Vec<String> = binaries
                .iter()
                .map(|b| format!("alias {b}='cplt --agent {flag}'"))
                .collect();
            assert_eq!(
                stdout.lines().collect::<Vec<_>>(),
                expected,
                "--shell-setup --agent {flag} should alias {binaries:?}"
            );
        }
    }

    /// The shell agent has no host command to shadow, so aliasing it would
    /// write a line that protects nothing. Refuse instead of pretending.
    #[test]
    fn e2e_shell_setup_refuses_shell_agent() {
        let output = cplt_cmd()
            .arg("--shell-setup")
            .args(["--agent", "shell"])
            .output()
            .expect("binary should run");

        assert!(
            !output.status.success(),
            "--shell-setup --agent shell should fail"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("no command to alias"),
            "error should explain why.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Sandboxing two agents is a normal setup, so a second install must
    /// accumulate rather than replace, and a repeat must not duplicate.
    #[test]
    fn e2e_shell_install_accumulates_per_agent() {
        let fake_home =
            std::env::temp_dir().join(format!("cplt-test-accum-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).expect("create fake home");
        let zshrc = fake_home.join(".zshrc");

        let install = |agent: Option<&str>| {
            let mut cmd = cplt_cmd();
            cmd.arg("--shell-install")
                .env("HOME", &fake_home)
                .env("SHELL", "/bin/zsh");
            if let Some(a) = agent {
                cmd.args(["--agent", a]);
            }
            let out = cmd.output().expect("binary should run");
            assert!(
                out.status.success(),
                "--shell-install {agent:?} should succeed.\nstderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        install(None);
        install(Some("opencode"));
        install(Some("opencode"));

        let contents = std::fs::read_to_string(&zshrc).expect("zshrc should exist");
        assert_eq!(
            contents
                .matches("cplt --shell-setup --agent copilot")
                .count(),
            1,
            "copilot line should appear once.\ncontents: {contents}"
        );
        assert_eq!(
            contents
                .matches("cplt --shell-setup --agent opencode")
                .count(),
            1,
            "opencode should be added once alongside copilot.\ncontents: {contents}"
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    /// An rc file written by an older cplt carries the unpinned line. It still
    /// means "copilot", so a copilot install must recognise it instead of
    /// stacking a second line, and a different agent must still be added.
    #[test]
    fn e2e_shell_install_recognises_legacy_line() {
        let fake_home =
            std::env::temp_dir().join(format!("cplt-test-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).expect("create fake home");
        let zshrc = fake_home.join(".zshrc");
        std::fs::write(&zshrc, "eval \"$(cplt --shell-setup)\"\n").expect("seed zshrc");

        let mut cmd = cplt_cmd();
        let out = cmd
            .arg("--shell-install")
            .env("HOME", &fake_home)
            .env("SHELL", "/bin/zsh")
            .output()
            .expect("binary should run");
        assert!(out.status.success(), "--shell-install should succeed");

        let contents = std::fs::read_to_string(&zshrc).expect("zshrc should exist");
        assert_eq!(
            contents.matches("cplt --shell-setup").count(),
            1,
            "legacy line already covers copilot.\ncontents: {contents}"
        );

        let mut cmd = cplt_cmd();
        let out = cmd
            .arg("--shell-install")
            .args(["--agent", "opencode"])
            .env("HOME", &fake_home)
            .env("SHELL", "/bin/zsh")
            .output()
            .expect("binary should run");
        assert!(
            out.status.success(),
            "--shell-install opencode should succeed"
        );

        let contents = std::fs::read_to_string(&zshrc).expect("zshrc should exist");
        assert!(
            contents.contains("cplt --shell-setup --agent opencode"),
            "opencode should be appended next to the legacy line.\ncontents: {contents}"
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    /// fish gets literal alias lines, not an `eval`, so a stale unpinned line
    /// cannot fix itself the way the POSIX `eval` does. Rewrite it in place.
    #[test]
    fn e2e_shell_install_fish_repins_legacy_alias() {
        let fake_home = std::env::temp_dir().join(format!("cplt-test-fish-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        let conf_d = fake_home.join(".config/fish/conf.d");
        std::fs::create_dir_all(&conf_d).expect("create fish conf.d");
        let rc = conf_d.join("cplt.fish");
        std::fs::write(&rc, "alias copilot cplt\n").expect("seed fish config");

        let mut cmd = cplt_cmd();
        let out = cmd
            .arg("--shell-install")
            .args(["--agent", "opencode"])
            .env("HOME", &fake_home)
            .env("SHELL", "/usr/local/bin/fish")
            .output()
            .expect("binary should run");
        assert!(
            out.status.success(),
            "--shell-install should succeed.\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let contents = std::fs::read_to_string(&rc).expect("fish config should exist");
        assert!(
            contents.contains("alias copilot 'cplt --agent copilot'"),
            "legacy fish alias should be re-pinned.\ncontents: {contents}"
        );
        assert!(
            !contents.lines().any(|l| l.trim() == "alias copilot cplt"),
            "unpinned fish alias should be gone.\ncontents: {contents}"
        );
        assert!(
            contents.contains("alias opencode 'cplt --agent opencode'"),
            "opencode alias should be installed.\ncontents: {contents}"
        );
        // The rewrite does not reach a shell that is already running.
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Restart your shell"),
            "re-pinning should tell you to reload.\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    // ============================================================
    // PATH shims (#514): opt-in, `--shell-install --shims`
    // ============================================================

    /// A fake agent under Cargo's target directory, printing
    /// each argument on its own line so the argv can be compared exactly.
    fn fake_agent_dir(name: &str) -> tempfile::TempDir {
        fake_agent(
            name,
            "echo REAL-AGENT\nfor arg in \"$@\"; do echo \"ARG:$arg\"; done\n",
        )
    }

    /// Install the shims into a fresh HOME with `fake` on PATH, as a user would.
    fn install_shims(home: &Path, fake: &Path) -> std::process::Output {
        cplt_cmd()
            .args(["--shell-install", "--shims"])
            .env("HOME", home)
            .env("SHELL", "/bin/zsh")
            .env("PATH", format!("{}:/usr/bin:/bin", fake.display()))
            .output()
            .expect("binary should run")
    }

    fn shim_dir(home: &Path) -> PathBuf {
        home.join(".local/share/cplt/bin")
    }

    /// `--deny-path ~` overlaps both pnpm homes, which the profile names
    /// whether or not they exist. Only a store that exists earns a warning.
    #[test]
    fn e2e_deny_over_a_missing_pnpm_store_does_not_warn() {
        let tmp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(tmp.path()).unwrap();
        let stderr = || {
            let out = cplt_cmd()
                .args(["--print-profile", "--agent", "shell", "--deny-path"])
                .arg(&home)
                .env("HOME", &home)
                .current_dir(project_dir())
                .output()
                .expect("binary should run");
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "{err}");
            err
        };
        let missing = stderr();
        assert!(!missing.contains("pnpm store"), "{missing}");
        std::fs::create_dir_all(home.join("Library/pnpm/store")).unwrap();
        let present = stderr();
        assert!(present.contains("Library/pnpm/store;"), "{present}");
        assert!(!present.contains(".local/share/pnpm"), "{present}");
    }

    /// Default off: neither the alias install, nor `--shell-setup`, nor a
    /// launch creates the shim directory or touches a PATH rc file.
    #[test]
    fn e2e_shims_are_off_until_explicitly_installed() {
        let home = tempfile::tempdir().unwrap();
        let fake = fake_agent_dir("copilot");
        let path = format!("{}:/usr/bin:/bin", fake.path().display());
        for args in [
            vec!["--shell-install"],
            vec!["--shell-setup"],
            vec!["--print-profile", "--agent", "copilot"],
        ] {
            let out = cplt_cmd()
                .args(&args)
                .env("HOME", home.path())
                .env("SHELL", "/bin/zsh")
                .env("PATH", &path)
                .current_dir(project_dir())
                .output()
                .expect("binary should run");
            assert!(
                out.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        assert!(
            !shim_dir(home.path()).exists(),
            "no shim dir without --shims"
        );
        for f in [".zshenv", ".zprofile", ".profile"] {
            assert!(!home.path().join(f).exists(), "{f} must not be created");
        }
        let zshrc = std::fs::read_to_string(home.path().join(".zshrc")).unwrap();
        assert!(
            !zshrc.contains("# >>> cplt >>>"),
            "no managed block: {zshrc}"
        );
    }

    /// Install twice changes nothing the second time; uninstall restores every
    /// file it touched byte for byte and removes every file it created; a
    /// second uninstall is a no-op.
    #[test]
    fn e2e_shell_install_shims_is_idempotent_and_uninstall_is_exact() {
        let home = tempfile::tempdir().unwrap();
        let fake = fake_agent_dir("copilot");
        let zshrc = home.path().join(".zshrc");
        let profile = home.path().join(".profile");
        let zshrc_before = "export EDITOR=vim\nalias ll='ls -l'\n";
        let profile_before = "PATH=\"$HOME/bin:$PATH\"\n";
        std::fs::write(&zshrc, zshrc_before).unwrap();
        std::fs::write(&profile, profile_before).unwrap();

        let first = install_shims(home.path(), fake.path());
        assert!(
            first.status.success(),
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
        let snapshot = |h: &Path| -> Vec<(PathBuf, Vec<u8>)> {
            let mut files: Vec<(PathBuf, Vec<u8>)> = walk(h)
                .into_iter()
                .map(|p| {
                    let bytes = std::fs::read(&p).unwrap();
                    (p, bytes)
                })
                .collect();
            files.sort();
            files
        };
        let after_first = snapshot(home.path());
        assert!(shim_dir(home.path()).join("copilot").is_file());
        for f in [".zshenv", ".zprofile"] {
            let c = std::fs::read_to_string(home.path().join(f)).unwrap();
            assert!(
                c.contains("export PATH=\"$HOME/.local/share/cplt/bin:$PATH\""),
                "{f}: {c}"
            );
        }
        assert!(home.path().join(".zshrc.cplt-backup").exists());
        assert_eq!(
            std::fs::read_to_string(home.path().join(".profile.cplt-backup")).unwrap(),
            profile_before
        );

        // The block's single eval: every shimmed agent's alias, and nothing
        // inside a sandbox.
        let setup = |wrapped: bool| {
            let mut cmd = cplt_cmd();
            cmd.args(["--shell-setup", "--shims"])
                .env("HOME", home.path())
                .env("PATH", format!("{}:/usr/bin:/bin", fake.path().display()));
            if wrapped {
                cmd.env("__CPLT_WRAPPED", "1");
            }
            String::from_utf8_lossy(&cmd.output().unwrap().stdout).into_owned()
        };
        assert_eq!(setup(false), "alias copilot='cplt --agent copilot'\n");
        assert_eq!(setup(true), "");

        let second = install_shims(home.path(), fake.path());
        assert!(second.status.success());
        assert_eq!(
            snapshot(home.path()),
            after_first,
            "a second install changes nothing"
        );

        let out = cplt_cmd()
            .arg("--shell-uninstall")
            .env("HOME", home.path())
            .output()
            .expect("binary should run");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(std::fs::read_to_string(&zshrc).unwrap(), zshrc_before);
        assert_eq!(std::fs::read_to_string(&profile).unwrap(), profile_before);
        let left: Vec<PathBuf> = walk(home.path());
        assert_eq!(
            left,
            vec![profile.clone(), zshrc.clone()],
            "only the user's files remain"
        );
        assert!(!home.path().join(".local").exists());

        let again = cplt_cmd()
            .arg("--shell-uninstall")
            .env("HOME", home.path())
            .output()
            .expect("binary should run");
        assert!(again.status.success());
        assert_eq!(walk(home.path()), left);
    }

    /// Every file under `dir`, sorted.
    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
        out.sort();
        out
    }

    /// #824: a spec under a tree only the final policy makes writable (a
    /// writable tool dir, here `~/.npm/_cacache`, not the project or `allow.write`) is
    /// rejected; the same spec under `~/.config` is the control.
    #[test]
    fn e2e_mcp_status_rejects_specs_the_policy_makes_writable() {
        let home = home_temp_dir("mcp-status");
        let home_path = std::fs::canonicalize(home.path()).unwrap();
        let spec = serde_json::json!({
            "name": "io.example/fake-mcp",
            "_meta": {"io.github.navikt/broker": {
                "v": 1, "credential": "none", "command": ["python3", "x.py"],
                "tools": {"allow": ["echo"]}
            }}
        });
        let status = |xdg: &Path| {
            let dir = xdg.join("cplt/mcp");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("io.example__fake-mcp.json"), spec.to_string()).unwrap();
            let out = cplt_cmd()
                // gh guard off: XDG_CONFIG_HOME sits in a writable tree on purpose.
                .args([
                    "--agent",
                    "copilot",
                    "--no-gh-guard",
                    "mcp",
                    "status",
                    "--json",
                ])
                .env("HOME", &home_path)
                .env("XDG_CONFIG_HOME", xdg)
                .current_dir(project_dir())
                .output()
                .expect("binary should run");
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let line = stdout.lines().last().unwrap_or("").to_string();
            let v: serde_json::Value = serde_json::from_str(&line)
                .unwrap_or_else(|_| panic!("{stdout}\n{}", String::from_utf8_lossy(&out.stderr)));
            v
        };
        let ok = status(&home_path.join(".config"));
        assert_eq!(ok["servers"][0]["id"], "io.example/fake-mcp", "{ok}");
        let bad = status(&home_path.join(".npm/_cacache/xdg"));
        assert!(bad["servers"].as_array().unwrap().is_empty(), "{bad}");
        let reason = bad["rejected"][0]["reason"].as_str().unwrap_or("");
        assert!(reason.contains("writable in the sandbox"), "{bad}");
        // The rest of `~/.npm` is read-only, so a spec there is accepted.
        let ro = status(&home_path.join(".npm/xdg"));
        assert_eq!(ro["servers"][0]["id"], "io.example/fake-mcp", "{ro}");
    }

    /// `cplt mcp status` from the home dir, where a launch refuses to run:
    /// the specs live in the user config dir, so it reads them, with no
    /// project.
    #[test]
    fn e2e_mcp_status_works_from_home() {
        // Outside every git repo, so the home dir itself is the root.
        let home = tempfile::tempdir().unwrap();
        let home_path = std::fs::canonicalize(home.path()).unwrap();
        let dir = home_path.join(".config/cplt/mcp");
        std::fs::create_dir_all(&dir).unwrap();
        let spec = serde_json::json!({
            "name": "io.example/fake-mcp",
            "_meta": {"io.github.navikt/broker": {
                "v": 1, "credential": "none", "command": ["python3", "x.py"],
                "tools": {"allow": ["echo"]}
            }}
        });
        std::fs::write(dir.join("io.example__fake-mcp.json"), spec.to_string()).unwrap();
        let out = cplt_cmd()
            .args(["--agent", "copilot", "mcp", "status", "--json"])
            .env("HOME", &home_path)
            .env_remove("XDG_CONFIG_HOME")
            .current_dir(&home_path)
            .output()
            .expect("binary should run");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}\n{stderr}");
        let v: serde_json::Value = serde_json::from_str(stdout.lines().last().unwrap_or(""))
            .unwrap_or_else(|_| panic!("{stdout}\n{stderr}"));
        assert!(v["project"].is_null(), "{v}");
        // Listed, or rejected because the temp dir is writable: either way read.
        assert!(v.to_string().contains("fake-mcp"), "{v}");
    }

    /// #1115: an OpenCode v2 launch with an unusable gh-token spec and no
    /// GitHub MCP entry warns that the spec is unused, without claiming the
    /// built-in endpoint serves.
    #[test]
    fn e2e_unusable_gh_spec_warns_without_fallback_claim() {
        let home = home_temp_dir("gh-spec-launch");
        let home_path = std::fs::canonicalize(home.path()).unwrap();
        let dir = home_path.join(".config/cplt/mcp");
        std::fs::create_dir_all(&dir).unwrap();
        let id = "io.github.nais/nais-mcp";
        let spec = serde_json::json!({
            "name": id,
            "version": "7.0.1",
            "_meta": {"io.github.navikt/broker": {
                "v": 1,
                "credential": "gh-token",
                "egressHosts": ["api.githubcopilot.com"],
                "tools": {"allow": ["get_me"], "classes": {}},
            }},
            "remotes": [{"type": "streamable-http", "url": "https://api.githubcopilot.com/mcp/readonly"}],
        });
        std::fs::write(dir.join("io.github.nais__nais-mcp.json"), spec.to_string()).unwrap();
        // An `opencode-v2` path component marks v2 without running it.
        let oc_dir = home_path.join("opencode-v2/bin");
        std::fs::create_dir_all(&oc_dir).unwrap();
        let oc = oc_dir.join("opencode");
        std::fs::write(&oc, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&oc, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let out = cplt_cmd()
            .args(["--agent", "opencode", "--no-mcp-broker", id])
            .env("HOME", &home_path)
            .env("PATH", format!("{}:/usr/bin:/bin", oc_dir.display()))
            .env("CPLT_MCP_REMOTE", "1")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("OPENCODE_CONFIG_CONTENT")
            .current_dir(project_dir())
            .output()
            .expect("binary should run");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!("GitHub MCP: the gh-token spec {id} is not used")),
            "{stderr}"
        );
        assert!(!stderr.contains("built-in endpoint"), "{stderr}");
    }

    /// #857: without `--agent`, status lists OpenCode v2 next to the selected
    /// Copilot; `--agent copilot` keeps it to Copilot.
    #[test]
    fn e2e_mcp_status_without_agent_lists_opencode_v2() {
        let home = home_temp_dir("mcp-status-clients");
        let home_path = std::fs::canonicalize(home.path()).unwrap();
        let dir = home_path.join(".config/cplt/mcp");
        std::fs::create_dir_all(&dir).unwrap();
        let spec = serde_json::json!({
            "name": "io.example/fake-mcp",
            "_meta": {"io.github.navikt/broker": {
                "v": 1, "credential": "none", "command": ["python3", "x.py"],
                "tools": {"allow": ["echo"]}
            }}
        });
        std::fs::write(dir.join("io.example__fake-mcp.json"), spec.to_string()).unwrap();
        let copilot = fake_agent_dir("copilot");
        // An `opencode-v2` path component marks v2 without running it.
        let oc_dir = home_path.join("opencode-v2/bin");
        std::fs::create_dir_all(&oc_dir).unwrap();
        let oc = oc_dir.join("opencode");
        std::fs::write(&oc, "#!/bin/sh\necho 2.0.0\n").unwrap();
        std::fs::set_permissions(&oc, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}:/usr/bin:/bin",
            copilot.path().display(),
            oc_dir.display()
        );
        let clients = |args: &[&str]| {
            let out = cplt_cmd()
                .args(args)
                .args(["mcp", "status", "--json"])
                .env("HOME", &home_path)
                .env("PATH", &path)
                .env_remove("XDG_CONFIG_HOME")
                .current_dir(project_dir())
                .output()
                .expect("binary should run");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let v: serde_json::Value = serde_json::from_str(stdout.lines().last().unwrap_or(""))
                .unwrap_or_else(|_| panic!("{stdout}\n{stderr}"));
            v["servers"][0]["clients"].clone()
        };
        let all = clients(&[]);
        assert!(all.to_string().contains("opencode"), "{all}");
        let copilot_only = clients(&["--agent", "copilot"]);
        assert!(
            !copilot_only.to_string().contains("opencode"),
            "{copilot_only}"
        );
    }

    /// The whole chain: shim → cplt → sandbox → the real agent, with the shim
    /// directory first on PATH. cplt must skip its own shim when it resolves
    /// the agent (without the skip it launches the shim inside the sandbox,
    /// which refuses to loop and exits 126), and the arguments must arrive
    /// exactly as typed, none of them read as a cplt flag.
    #[test]
    fn e2e_shim_runs_the_real_agent_with_args_intact() {
        require_sandbox!();
        let home = tempfile::tempdir().unwrap();
        let fake = fake_agent_dir("copilot");
        let out = install_shims(home.path(), fake.path());
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let config = home.path().join("config.toml");
        std::fs::write(
            &config,
            "[sandbox]\nyes = true\nvalidate = false\nquiet = true\n",
        )
        .unwrap();
        let cplt_dir = binary_path().parent().unwrap().to_path_buf();
        let path = format!(
            "{}:{}:{}:/usr/bin:/bin:/usr/sbin:/sbin",
            shim_dir(home.path()).display(),
            fake.path().display(),
            cplt_dir.display()
        );
        let args = ["-p", "two words", "", "--yes", "--help", "$HOME"];
        let run = shim_cmd(&shim_dir(home.path()).join("copilot"))
            .args(args)
            .env("HOME", home.path())
            .env("PATH", &path)
            .env("CPLT_CONFIG", &config)
            .current_dir(project_dir())
            .output()
            .expect("shim should run");
        let stdout = String::from_utf8_lossy(&run.stdout);
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(run.status.success(), "stdout: {stdout}\nstderr: {stderr}");
        assert!(
            stdout.contains("REAL-AGENT"),
            "the real agent ran: {stdout}\n{stderr}"
        );
        let got: Vec<&str> = stdout
            .lines()
            .filter_map(|l| l.strip_prefix("ARG:"))
            .collect();
        assert_eq!(
            got.iter()
                .skip_while(|a| **a == "--no-auto-update")
                .copied()
                .collect::<Vec<_>>(),
            args,
            "args must pass through exactly: {got:?}"
        );
    }

    /// `.zshenv` runs for every `zsh -c` the sandboxed agent spawns. Its PATH
    /// line must not put the shim directory back there, or a tool call that
    /// runs an agent by name hits the shim's loop guard (exit 126).
    #[test]
    fn e2e_zsh_in_the_sandbox_resolves_the_real_agent() {
        require_sandbox!();
        if !Path::new("/bin/zsh").exists() {
            eprintln!("SKIP: no /bin/zsh");
            return;
        }
        // Under Cargo’s target directory, like the fake agent: exec is denied under the
        // temp dir, and `command -v` skips a shim it could not exec, which
        // would pass this test whatever `.zshenv` did.
        let home = tempfile::Builder::new()
            .prefix(".cplt-e2e-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let fake = fake_agent_dir("copilot");
        let out = install_shims(home.path(), fake.path());
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let zshenv = std::fs::read_to_string(home.path().join(".zshenv")).unwrap();
        assert!(zshenv.contains(".local/share/cplt/bin"), "{zshenv}");
        // A project of its own: one containing HOME is refused, since it would
        // make cplt's state dir writable (#1095).
        let proj = tempfile::Builder::new()
            .prefix(".cplt-e2e-proj-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let out = cplt_cmd()
            .arg("--project-dir")
            .arg(proj.path())
            .args(["--no-validate", "exec", "--", "/bin/zsh", "-c"])
            .arg("command -v copilot")
            .env("HOME", home.path())
            .env(
                "PATH",
                format!(
                    "{}:{}:/usr/bin:/bin",
                    shim_dir(home.path()).display(),
                    fake.path().display()
                ),
            )
            .current_dir(proj.path())
            .output()
            .expect("cplt exec should run");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stdout.trim(),
            fake.path().join("copilot").display().to_string(),
            "stderr: {stderr}"
        );
    }

    /// cplt missing: the shim fails loudly with 127 and never runs the agent
    /// unsandboxed.
    #[test]
    fn e2e_shim_without_cplt_fails_loudly() {
        let home = tempfile::tempdir().unwrap();
        let fake = fake_agent_dir("copilot");
        assert!(install_shims(home.path(), fake.path()).status.success());
        let run = shim_cmd(&shim_dir(home.path()).join("copilot"))
            .arg("-p")
            .env("HOME", home.path())
            .env(
                "PATH",
                format!(
                    "{}:{}:/usr/bin:/bin",
                    shim_dir(home.path()).display(),
                    fake.path().display()
                ),
            )
            .output()
            .expect("shim should run");
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert_eq!(run.status.code(), Some(127), "stderr: {stderr}");
        assert!(stderr.contains("cplt is not installed"), "{stderr}");
        assert!(!String::from_utf8_lossy(&run.stdout).contains("REAL-AGENT"));
    }

    /// Loop guard: a shim reached from inside a cplt sandbox refuses instead of
    /// starting cplt within itself, and does not fall through to the agent.
    #[test]
    fn e2e_shim_refuses_to_loop_inside_a_sandbox() {
        let home = tempfile::tempdir().unwrap();
        let fake = fake_agent_dir("copilot");
        assert!(install_shims(home.path(), fake.path()).status.success());
        let cplt_dir = binary_path().parent().unwrap().to_path_buf();
        let run = shim_cmd(&shim_dir(home.path()).join("copilot"))
            .env("HOME", home.path())
            .env("__CPLT_WRAPPED", "1")
            .env(
                "PATH",
                format!(
                    "{}:{}:{}:/usr/bin:/bin",
                    shim_dir(home.path()).display(),
                    fake.path().display(),
                    cplt_dir.display()
                ),
            )
            .output()
            .expect("shim should run");
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert_eq!(run.status.code(), Some(126), "stderr: {stderr}");
        assert!(
            stderr.contains("refusing to start cplt inside itself"),
            "{stderr}"
        );
        assert!(!String::from_utf8_lossy(&run.stdout).contains("REAL-AGENT"));
    }

    /// `cplt doctor` blocks when the shims are installed but their directory is
    /// not on PATH, and warns per shim when something shadows it.
    #[test]
    fn e2e_doctor_reports_unreachable_and_shadowed_shims() {
        let home = tempfile::tempdir().unwrap();
        let fake = fake_agent_dir("copilot");
        assert!(install_shims(home.path(), fake.path()).status.success());
        let doctor = |path: String| {
            let out = cplt_cmd()
                .args(["--agent", "copilot", "doctor"])
                .env("HOME", home.path())
                .env("PATH", path)
                .current_dir(project_dir())
                .output()
                .expect("binary should run");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let off = doctor(format!("{}:/usr/bin:/bin", fake.path().display()));
        assert!(off.contains("it is not on PATH"), "{off}");
        let shadowed = doctor(format!(
            "{}:{}:/usr/bin:/bin",
            fake.path().display(),
            shim_dir(home.path()).display()
        ));
        assert!(shadowed.contains("before the cplt shim"), "{shadowed}");
        let first = doctor(format!(
            "{}:{}:/usr/bin:/bin",
            shim_dir(home.path()).display(),
            fake.path().display()
        ));
        assert!(first.contains("shim copilot →"), "{first}");
    }

    /// #514 review: `cplt doctor` runs no `goose --version` on the host. A
    /// `goose` that turned up after the install is reported as not yet
    /// vetted, and only the explicit install probes it.
    #[test]
    fn e2e_doctor_does_not_probe_an_unvetted_agent() {
        let home = tempfile::tempdir().unwrap();
        let fake = fake_agent_dir("copilot");
        assert!(install_shims(home.path(), fake.path()).status.success());
        let ran = home.path().join("probe-ran");
        let goose = fake.path().join("goose");
        std::fs::write(
            &goose,
            format!(
                "#!/bin/sh\necho x >> '{}'\necho 'goose 1.15.0'\n",
                ran.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&goose, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = cplt_cmd()
            .args(["--agent", "copilot", "doctor"])
            .env("HOME", home.path())
            .env(
                "PATH",
                format!(
                    "{}:{}:/usr/bin:/bin",
                    shim_dir(home.path()).display(),
                    fake.path().display()
                ),
            )
            .current_dir(project_dir())
            .output()
            .expect("binary should run");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!ran.exists(), "doctor ran goose --version on the host");
        assert!(!shim_dir(home.path()).join("goose").exists());
        assert!(stdout.contains("not yet vetted"), "{stdout}");
        assert!(install_shims(home.path(), fake.path()).status.success());
        assert!(ran.exists(), "the install probes it");
        assert!(shim_dir(home.path()).join("goose").exists());
    }

    /// The shim directory is not writable from inside the sandbox, not even
    /// under an `--allow-write` on an ancestor, and the ancestors inside that
    /// grant cannot be renamed away to plant a fresh directory. A sibling in
    /// the same grant stays writable, so the grant itself is in force.
    #[test]
    fn e2e_shim_dir_is_not_writable_in_the_sandbox() {
        require_sandbox!();
        let home = tempfile::tempdir().unwrap();
        let fake = fake_agent_dir("copilot");
        assert!(install_shims(home.path(), fake.path()).status.success());
        let local = home.path().join(".local");
        let script = "echo pwned > \"$HOME/.local/share/cplt/bin/copilot\" && echo WROTE-SHIM; \
                      echo x > \"$HOME/.local/share/cplt/bin/new\" && echo CREATED-SHIM; \
                      mv \"$HOME/.local/share/cplt\" \"$HOME/.local/share/cplt.old\" && echo MOVED; \
                      echo ok > \"$HOME/.local/sibling\" && echo WROTE-SIBLING";
        let out = cplt_cmd()
            .args(["--no-validate", "--allow-write"])
            .arg(&local)
            .args(["exec", "--", "/bin/sh", "-c", script])
            .env("HOME", home.path())
            .current_dir(project_dir())
            .output()
            .expect("cplt exec should run");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.contains("WROTE-SIBLING"),
            "the ancestor grant must be in force: {stdout}\n{stderr}"
        );
        for bad in ["WROTE-SHIM", "CREATED-SHIM", "MOVED"] {
            assert!(!stdout.contains(bad), "{bad}: {stdout}\n{stderr}");
        }
        assert_eq!(
            std::fs::read_to_string(shim_dir(home.path()).join("copilot")).unwrap(),
            cplt::shim::script(cplt::agent::Agent::Copilot)
        );
    }

    /// The pin in each alias is not overridable. `--agent` is not a repeatable
    /// clap argument, so `opencode --agent claude` — the alias plus a second
    /// `--agent` — is a hard error rather than a quiet switch to another agent.
    #[test]
    fn e2e_agent_flag_cannot_be_given_twice() {
        let output = cplt_cmd()
            .args(["--agent", "opencode", "--agent", "claude"])
            .arg("--print-profile")
            .output()
            .expect("binary should run");

        assert!(
            !output.status.success(),
            "a second --agent should be refused, not silently applied"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("cannot be used multiple times"),
            "error should name the duplicate flag.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // ── Config subcommand e2e tests ─────────────────────────

    /// #608: nav-pilot runs the binary, so pin the contract end to end:
    /// parsing, dispatch and stdout are one JSON object with the three fields.
    #[test]
    fn e2e_config_hosts_json() {
        let output = cplt_cmd()
            .args(["config", "hosts", "--agent", "copilot", "--json"])
            .output()
            .expect("should run");
        assert!(output.status.success(), "config hosts should succeed");
        let v: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("stdout is one JSON object");
        assert_eq!(v["version"], 1);
        let has = |key: &str, host: &str| {
            v[key]
                .as_array()
                .unwrap_or_else(|| panic!("{key} is an array: {v}"))
                .contains(&serde_json::json!(host))
        };
        assert!(has("agent_hosts", "githubcopilot.com"));
        assert!(!has("agent_hosts", "jitpack.io"));
        assert!(has("default_allowlist", "jitpack.io"));
    }

    #[test]
    fn e2e_config_path_prints_path() {
        // Asserts config *discovery*, so CPLT_CONFIG must stay unset — but the
        // fallback is $HOME-derived, so point HOME at a temp dir and assert the
        // exact path instead of the substring the reader's machine happens to
        // produce.
        let home = tempfile::tempdir().unwrap();
        let output = cplt_cmd_with_ambient_config()
            .args(["config", "path"])
            .env("HOME", home.path())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");
        assert!(output.status.success(), "config path should succeed");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let expected = home.path().join(".config/cplt/config.toml");
        assert!(
            stdout.contains(&*expected.to_string_lossy()),
            "should print the HOME-derived config path {}: {stdout}",
            expected.display()
        );
    }

    #[test]
    fn e2e_config_validate_no_config_succeeds() {
        let fake_home =
            std::env::temp_dir().join(format!(".cplt-e2e-config-validate-{}", next_id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).unwrap();

        let output = cplt_cmd()
            .args(["config", "validate"])
            .env("HOME", &fake_home)
            .env(
                "CPLT_CONFIG",
                fake_home.join("nonexistent.toml").to_str().unwrap(),
            )
            .output()
            .expect("should run");

        // Should succeed (no config is not an error)
        assert!(
            output.status.success(),
            "validate with no config should succeed"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("No config file found"),
            "should report no config: {stderr}"
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    #[test]
    fn e2e_config_validate_valid_config_succeeds() {
        let fake_home = std::env::temp_dir().join(format!(".cplt-e2e-config-valid-{}", next_id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).unwrap();

        let config_file = fake_home.join("config.toml");
        std::fs::write(&config_file, "[sandbox]\nquiet = true\n").unwrap();

        let output = cplt_cmd()
            .args(["config", "validate"])
            .env("CPLT_CONFIG", config_file.to_str().unwrap())
            .output()
            .expect("should run");

        assert!(
            output.status.success(),
            "valid config should pass validation"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Config OK"), "should say OK: {stderr}");

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    /// `sandbox.allow_build_credentials` reaches the profile through the
    /// binary's config and probe path (#463): on, each file gets the
    /// per-file re-allow; unset, none does; a `--deny-path` drops its file.
    #[test]
    fn e2e_print_profile_build_credentials_key() {
        let home_dir = make_config_home("buildcreds-home");
        let home = std::fs::canonicalize(home_dir.path()).unwrap();
        let cfg_dir = make_config_home("buildcreds-cfg");
        let cfg = cfg_dir.path().to_path_buf();
        for rel in [".npmrc", ".gradle/gradle.properties", ".m2/settings.xml"] {
            let path = home.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "token").unwrap();
        }
        let on = cfg.join("on.toml");
        std::fs::write(&on, "[sandbox]\nallow_build_credentials = true\n").unwrap();
        let profile = |config: Option<&Path>, extra: &[&str]| {
            let mut cmd = cplt_cmd();
            if let Some(c) = config {
                cmd.env("CPLT_CONFIG", c);
            }
            let out = cmd
                .arg("--print-profile")
                .args(extra)
                .env("HOME", &home)
                .current_dir(project_dir())
                .output()
                .expect("binary should run");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let reallow = |rel: &str| {
            format!(
                "(allow file-read* (literal \"{}\"))",
                home.join(rel).display()
            )
        };
        let npmrc = home.join(".npmrc").to_string_lossy().into_owned();

        let unset = profile(None, &[]);
        let enabled = profile(Some(&on), &[]);
        let denied = profile(Some(&on), &["--deny-path", &npmrc]);

        for rel in [".npmrc", ".gradle/gradle.properties", ".m2/settings.xml"] {
            assert!(!unset.contains(&reallow(rel)), "unset re-allows {rel}");
            assert!(
                enabled.contains(&reallow(rel)),
                "on misses {rel}:\n{enabled}"
            );
            let quoted = format!("\"{}\"", home.join(rel).display());
            assert!(
                !enabled
                    .lines()
                    .any(|l| l.starts_with("(allow file-write") && l.contains(&quoted)),
                "on must not grant write to {rel}"
            );
        }
        assert!(!denied.contains(&reallow(".npmrc")), "--deny-path lost");
        assert!(denied.contains(&reallow(".m2/settings.xml")));
    }

    #[test]
    fn e2e_config_validate_typo_fails() {
        let fake_home = std::env::temp_dir().join(format!(".cplt-e2e-config-typo-{}", next_id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).unwrap();

        let config_file = fake_home.join("config.toml");
        std::fs::write(&config_file, "[sandbox]\ninherit_evn = true\n").unwrap();

        let output = cplt_cmd()
            .args(["config", "validate"])
            .env("CPLT_CONFIG", config_file.to_str().unwrap())
            .output()
            .expect("should run");

        assert!(
            !output.status.success(),
            "config with typo should fail validation"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("inherit_evn") && stderr.contains("did you mean"),
            "should report typo with suggestion: {stderr}"
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    #[test]
    fn e2e_config_show_displays_config() {
        let fake_home = std::env::temp_dir().join(format!(".cplt-e2e-config-show-{}", next_id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).unwrap();

        let config_file = fake_home.join("config.toml");
        std::fs::write(
            &config_file,
            "[proxy]\nenabled = true\nport = 9999\n[sandbox]\nquiet = true\n",
        )
        .unwrap();

        let output = cplt_cmd()
            .args(["config", "show"])
            .env("CPLT_CONFIG", config_file.to_str().unwrap())
            .output()
            .expect("should run");

        assert!(output.status.success(), "config show should succeed");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("9999"),
            "should show configured port: {stdout}"
        );
        assert!(
            stdout.contains("[proxy]"),
            "should show proxy section: {stdout}"
        );
        assert!(
            stdout.contains("[sandbox]"),
            "should show sandbox section: {stdout}"
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    /// #674: the launch ignores `allow_localhost_any` under `proxy.forced`
    /// (#53), and `--preset strict` turns `proxy.forced` on. `config show` must
    /// resolve the preset like the launch does and say the key has no effect,
    /// not print `forced = false` and an `allow_localhost_any` that seems to apply.
    #[test]
    fn e2e_config_show_marks_localhost_any_ignored_under_strict() {
        let fake_home =
            std::env::temp_dir().join(format!(".cplt-e2e-config-show-strict-{}", next_id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).unwrap();
        let config_file = fake_home.join("config.toml");

        for (toml, ignored) in [
            (
                "[sandbox]\npreset = \"strict\"\nallow_localhost_any = true\n",
                true,
            ),
            (
                "[proxy]\nforced = true\n[sandbox]\nallow_localhost_any = true\n",
                true,
            ),
            ("[sandbox]\nallow_localhost_any = true\n", false),
        ] {
            std::fs::write(&config_file, toml).unwrap();
            let output = cplt_cmd()
                .args(["config", "show"])
                .env("CPLT_CONFIG", config_file.to_str().unwrap())
                .output()
                .expect("should run");
            assert!(output.status.success(), "config show should succeed");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let line = stdout
                .lines()
                .find(|l| l.contains("allow_localhost_any") && l.contains("= true"))
                .unwrap_or_else(|| panic!("no allow_localhost_any line: {stdout}"));
            assert_eq!(
                line.contains("no effect: proxy.forced is on"),
                ignored,
                "{toml}: {line}"
            );
            let forced = stdout.lines().find(|l| l.contains("forced ")).unwrap();
            assert_eq!(forced.contains("true"), ignored, "{toml}: {forced}");
        }

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    /// `config show` under a loosening preset printed `false (default)` for the
    /// sandbox toggles the launch resolves `true` (#679): the rows read the raw
    /// file value, not the resolver's.
    #[test]
    fn e2e_config_show_reports_preset_resolved_toggles() {
        let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("cplt-e2e-config-show-preset-{}", next_id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config_file = dir.join("config.toml");

        // (preset, key, expected row suffix)
        let cases: &[(&str, &[(&str, &str)])] = &[
            (
                "full-trust",
                &[
                    ("allow_env_files ", "= true (preset)"),
                    ("allow_docker ", "= true ⚠ DANGEROUS (preset)"),
                    ("allow_tmp_exec ", "= true ⚠ DANGEROUS (preset)"),
                    ("allow_lifecycle_scripts ", "= true ⚠ DANGEROUS (preset)"),
                ],
            ),
            (
                "permissive",
                &[
                    ("allow_env_files ", "= false (default)"),
                    ("allow_docker ", "= false (default)"),
                    ("allow_tmp_exec ", "= true ⚠ DANGEROUS (preset)"),
                    ("allow_lifecycle_scripts ", "= true ⚠ DANGEROUS (preset)"),
                ],
            ),
            ("strict", &[("default_allowlist ", "= true (preset)")]),
            ("standard", &[("default_allowlist ", "= false (default)")]),
        ];
        for (preset, rows) in cases {
            std::fs::write(&config_file, format!("[sandbox]\npreset = \"{preset}\"\n")).unwrap();
            let output = cplt_cmd()
                .args(["config", "show"])
                .env("CPLT_CONFIG", config_file.to_str().unwrap())
                .env("NO_COLOR", "1")
                .output()
                .expect("should run");
            assert!(output.status.success(), "config show should succeed");
            let stdout = String::from_utf8_lossy(&output.stdout);
            for (key, want) in *rows {
                let line = stdout
                    .lines()
                    .find(|l| l.contains(key))
                    .unwrap_or_else(|| panic!("{preset}: no {key} line: {stdout}"));
                assert!(line.trim_end().ends_with(want), "{preset}: {line}");
            }
        }

        // The `[allow] domains` inert hint reads the resolved allowlist too, so
        // `strict` (which turns the allowlist on) must not call the list inert.
        for (preset, inert) in [("strict", false), ("standard", true)] {
            std::fs::write(
                &config_file,
                format!("[sandbox]\npreset = \"{preset}\"\n[allow]\ndomains = [\"example.com\"]\n"),
            )
            .unwrap();
            let output = cplt_cmd()
                .args(["config", "show"])
                .env("CPLT_CONFIG", config_file.to_str().unwrap())
                .env("NO_COLOR", "1")
                .output()
                .expect("should run");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let line = stdout
                .lines()
                .find(|l| l.contains("domains ") && l.contains("example.com"))
                .unwrap_or_else(|| panic!("{preset}: no domains line: {stdout}"));
            assert_eq!(
                line.contains("no allowlist in force"),
                inert,
                "{preset}: {line}"
            );
        }

        // An explicit file value still wins over the preset, with no label.
        std::fs::write(
            &config_file,
            "[sandbox]\npreset = \"full-trust\"\nallow_docker = false\n",
        )
        .unwrap();
        let output = cplt_cmd()
            .args(["config", "show"])
            .env("CPLT_CONFIG", config_file.to_str().unwrap())
            .env("NO_COLOR", "1")
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let line = stdout
            .lines()
            .find(|l| l.contains("allow_docker "))
            .unwrap();
        assert!(line.trim_end().ends_with("= false"), "{line}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn e2e_config_show_no_config_shows_defaults() {
        let fake_home =
            std::env::temp_dir().join(format!(".cplt-e2e-config-show-none-{}", next_id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).unwrap();

        let output = cplt_cmd()
            .args(["config", "show"])
            .env(
                "CPLT_CONFIG",
                fake_home.join("nonexistent.toml").to_str().unwrap(),
            )
            .output()
            .expect("should run");

        assert!(
            output.status.success(),
            "show with no config should succeed (shows defaults)"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("(default)"),
            "should show defaults: {stdout}"
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    #[test]
    fn e2e_config_init_creates_file() {
        let fake_home = std::env::temp_dir().join(format!(".cplt-e2e-config-init-{}", next_id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).unwrap();

        let config_file = fake_home.join(".config/cplt/config.toml");

        let output = cplt_cmd()
            .args(["config", "init"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");

        assert!(output.status.success(), "config init should succeed");
        assert!(config_file.exists(), "config file should be created");
        let contents = std::fs::read_to_string(&config_file).unwrap();
        assert!(
            contents.contains("[sandbox]"),
            "should have sandbox section"
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    #[test]
    fn e2e_config_init_refuses_overwrite() {
        let fake_home =
            std::env::temp_dir().join(format!(".cplt-e2e-config-init-ow-{}", next_id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        let config_dir = fake_home.join(".config/cplt");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(config_dir.join("config.toml"), "# existing\n").unwrap();

        let output = cplt_cmd()
            .args(["config", "init"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");

        assert!(
            !output.status.success(),
            "config init should fail when file exists"
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    #[test]
    fn e2e_config_init_refuses_dangling_symlink() {
        let fake_home =
            std::env::temp_dir().join(format!(".cplt-e2e-config-init-ln-{}", next_id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        let config_dir = fake_home.join(".config/cplt");
        std::fs::create_dir_all(&config_dir).unwrap();
        let target = fake_home.join("target.toml");
        let link = config_dir.join("config.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let output = cplt_cmd()
            .args(["config", "init"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .expect("should run");

        assert!(
            !output.status.success(),
            "init must refuse a dangling symlink"
        );
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(!target.exists(), "init must not write through the symlink");

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    #[test]
    fn e2e_init_config_flag_still_works() {
        // Verify the legacy --init-config flag still works
        let fake_home =
            std::env::temp_dir().join(format!(".cplt-e2e-init-config-legacy-{}", next_id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).unwrap();

        let output = cplt_cmd()
            .arg("--init-config")
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");

        assert!(output.status.success(), "--init-config should still work");
        assert!(
            fake_home.join(".config/cplt/config.toml").exists(),
            "config file should be created"
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    // ── config set / get e2e tests ────────────────────────────

    #[test]
    fn e2e_settings_requires_interactive_terminal() {
        let output = cplt_cmd()
            .arg("settings")
            .env_remove("__CPLT_TRUST_LOCKED")
            .output()
            .expect("should run");

        assert!(
            !output.status.success(),
            "settings must not run without a controlling terminal"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("requires an interactive terminal"),
            "should explain the scriptable alternative: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn e2e_config_set_creates_file_and_sets_value() {
        let fake_home_dir = make_config_home("set-create");
        let fake_home = fake_home_dir.path().to_path_buf();
        let config_path = fake_home.join(".config/cplt/config.toml");
        assert!(!config_path.exists());

        let output = cplt_cmd()
            .args(["config", "set", "sandbox.quiet", "true"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");

        assert!(
            output.status.success(),
            "set should succeed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(config_path.exists(), "config file should be created");

        let content = std::fs::read_to_string(&config_path).unwrap();
        assert!(
            content.contains("quiet = true"),
            "file should contain the key: {content}"
        );
    }

    #[test]
    fn e2e_config_get_returns_default() {
        let fake_home_dir = make_config_home("get-default");
        let fake_home = fake_home_dir.path().to_path_buf();

        let output = cplt_cmd()
            .args(["config", "get", "sandbox.quiet"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(stdout.trim(), "false", "default should be false");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("default"),
            "should indicate default value: {stderr}"
        );
    }

    #[test]
    fn e2e_config_set_then_get_roundtrip() {
        let fake_home_dir = make_config_home("set-get");
        let fake_home = fake_home_dir.path().to_path_buf();

        // Set a value
        let set_out = cplt_cmd()
            .args(["config", "set", "proxy.port", "9090"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");
        assert!(
            set_out.status.success(),
            "set: {}",
            String::from_utf8_lossy(&set_out.stderr)
        );

        // Get it back
        let get_out = cplt_cmd()
            .args(["config", "get", "proxy.port"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");
        assert!(get_out.status.success());
        let stdout = String::from_utf8_lossy(&get_out.stdout);
        assert_eq!(stdout.trim(), "9090");
    }

    /// A quoted `~/` (so the shell leaves it alone) names the home directory,
    /// as it does for the loader, not a folder called `~` in the project. A
    /// literal `./~/` is still project-relative and still refused.
    #[test]
    fn e2e_config_set_proxy_list_expands_quoted_tilde() {
        let fake_home_dir = make_config_home("set-list-tilde");
        let fake_home = fake_home_dir.path().to_path_buf();
        let set = |val: &str| {
            cplt_cmd()
                .args(["config", "set", "proxy.allowed_domains", val])
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .env("HOME", fake_home.to_str().unwrap())
                .env_remove("CPLT_CONFIG")
                .output()
                .expect("should run")
        };

        let out = set("~/.config/cplt/allowed-domains.txt");
        assert!(
            out.status.success(),
            "a quoted ~/ path under HOME must be accepted: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // The scratch trees, the one older versions used included.
        for base in [".cplt-scratch", "Library/Caches/cplt/tmp"] {
            let out = set(&format!("~/{base}/list.txt"));
            assert!(!out.status.success(), "~/{base} accepted");
        }

        let out = set("./~/allowed-domains.txt");
        assert!(
            !out.status.success(),
            "a literal ./~/ path is inside the project and must be refused"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("a tree a session can write"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn e2e_config_set_unset_reverts_to_default() {
        let fake_home_dir = make_config_home("set-unset");
        let fake_home = fake_home_dir.path().to_path_buf();

        // Set a value
        cplt_cmd()
            .args(["config", "set", "sandbox.quiet", "true"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");

        // Unset it
        let unset_out = cplt_cmd()
            .args(["config", "set", "sandbox.quiet", "--unset"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");
        assert!(
            unset_out.status.success(),
            "unset: {}",
            String::from_utf8_lossy(&unset_out.stderr)
        );

        // Get should return default
        let get_out = cplt_cmd()
            .args(["config", "get", "sandbox.quiet"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&get_out.stdout);
        assert_eq!(stdout.trim(), "false", "should revert to default");
    }

    #[test]
    fn e2e_config_set_dangerous_requires_force() {
        let fake_home_dir = make_config_home("set-dangerous");
        let fake_home = fake_home_dir.path().to_path_buf();

        // Without --force should fail
        let output = cplt_cmd()
            .args(["config", "set", "sandbox.inherit_env", "true"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");
        assert!(!output.status.success(), "should fail without --force");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--force"),
            "should mention --force: {stderr}"
        );

        // With --force should succeed
        let output2 = cplt_cmd()
            .args(["config", "set", "sandbox.inherit_env", "true", "--force"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");
        assert!(
            output2.status.success(),
            "should succeed with --force: {}",
            String::from_utf8_lossy(&output2.stderr)
        );
    }

    #[test]
    fn e2e_config_set_dangerous_false_no_force_needed() {
        let fake_home_dir = make_config_home("set-dangerous-false");
        let fake_home = fake_home_dir.path().to_path_buf();

        let output = cplt_cmd()
            .args(["config", "set", "sandbox.inherit_env", "false"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");
        assert!(
            output.status.success(),
            "false should not require --force: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn e2e_config_set_dangerous_preset_requires_force() {
        // sandbox.preset is not a `dangerous` KEY, but permissive/full-trust
        // are dangerous VALUES (they enable guarded toggles), so setting them
        // must trip the same --force safeguard as a dangerous bool.
        for preset in ["permissive", "full-trust"] {
            let fake_home_dir = make_config_home(&format!("set-preset-{preset}"));
            let fake_home = fake_home_dir.path().to_path_buf();

            // Without --force should fail and name what it enables.
            let output = cplt_cmd()
                .args(["config", "set", "sandbox.preset", preset])
                .env("HOME", fake_home.to_str().unwrap())
                .env_remove("CPLT_CONFIG")
                .output()
                .expect("should run");
            assert!(
                !output.status.success(),
                "preset={preset} should fail without --force"
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("--force"),
                "preset={preset} should mention --force: {stderr}"
            );

            // With --force should succeed.
            let output2 = cplt_cmd()
                .args(["config", "set", "sandbox.preset", preset, "--force"])
                .env("HOME", fake_home.to_str().unwrap())
                .env_remove("CPLT_CONFIG")
                .output()
                .expect("should run");
            assert!(
                output2.status.success(),
                "preset={preset} should succeed with --force: {}",
                String::from_utf8_lossy(&output2.stderr)
            );
        }
    }

    #[test]
    fn e2e_config_set_safe_preset_no_force_needed() {
        // strict/standard are no-op-or-safer baselines — no --force required.
        for preset in ["strict", "standard"] {
            let fake_home_dir = make_config_home(&format!("set-safe-preset-{preset}"));
            let fake_home = fake_home_dir.path().to_path_buf();

            let output = cplt_cmd()
                .args(["config", "set", "sandbox.preset", preset])
                .env("HOME", fake_home.to_str().unwrap())
                .env_remove("CPLT_CONFIG")
                .output()
                .expect("should run");
            assert!(
                output.status.success(),
                "preset={preset} should not require --force: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn e2e_config_set_invalid_key_fails() {
        let fake_home_dir = make_config_home("set-badkey");
        let fake_home = fake_home_dir.path().to_path_buf();

        let output = cplt_cmd()
            .args(["config", "set", "sandbox.queit", "true"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("quiet"), "should suggest 'quiet': {stderr}");
    }

    #[test]
    fn e2e_config_get_invalid_key_fails() {
        let fake_home_dir = make_config_home("get-badkey");
        let fake_home = fake_home_dir.path().to_path_buf();

        let output = cplt_cmd()
            .args(["config", "get", "nope"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");
        assert!(!output.status.success());
    }

    #[test]
    fn e2e_config_set_preserves_comments() {
        let fake_home_dir = make_config_home("set-comments");
        let fake_home = fake_home_dir.path().to_path_buf();

        // Create a config with comments via init
        cplt_cmd()
            .args(["config", "init"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");

        let config_path = fake_home.join(".config/cplt/config.toml");
        let before = std::fs::read_to_string(&config_path).unwrap();
        assert!(before.contains('#'), "init template should have comments");

        // Set a value
        cplt_cmd()
            .args(["config", "set", "sandbox.quiet", "true"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");

        let after = std::fs::read_to_string(&config_path).unwrap();
        assert!(
            after.contains('#'),
            "comments should be preserved after set"
        );
        assert!(
            after.contains("quiet = true"),
            "new value should be present: {after}"
        );
    }

    #[test]
    fn e2e_config_set_append_array() {
        let fake_home_dir = make_config_home("set-append");
        let fake_home = fake_home_dir.path().to_path_buf();

        // Set initial array
        cplt_cmd()
            .args(["config", "set", "allow.ports", "8080"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");

        // Append another value
        let output = cplt_cmd()
            .args(["config", "set", "allow.ports", "--append", "9090"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");
        assert!(
            output.status.success(),
            "append: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        // Get should show both
        let get_out = cplt_cmd()
            .args(["config", "get", "allow.ports"])
            .env("HOME", fake_home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&get_out.stdout);
        assert!(stdout.contains("8080"), "should have 8080: {stdout}");
        assert!(stdout.contains("9090"), "should have 9090: {stdout}");
    }

    // ── config set with several values ───────────────────────────

    fn config_set_global(home: &Path, args: &[&str]) -> std::process::Output {
        cplt_cmd()
            .args(["config", "set"])
            .args(args)
            .env("HOME", home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run")
    }

    #[test]
    fn e2e_config_set_multi_value_global_and_unset() {
        let fake_home_dir = make_config_home("set-multi");
        let fake_home = fake_home_dir.path().to_path_buf();
        let out = config_set_global(&fake_home, &["allow.localhost", "5432", "55432", "8099"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let content = std::fs::read_to_string(fake_home.join(".config/cplt/config.toml")).unwrap();
        for port in ["5432", "55432", "8099"] {
            assert!(content.contains(port), "{port} missing: {content}");
        }

        let out = config_set_global(&fake_home, &["allow.localhost", "5432", "8099", "--unset"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let content = std::fs::read_to_string(fake_home.join(".config/cplt/config.toml")).unwrap();
        assert!(content.contains("55432"), "kept entry gone: {content}");
        assert!(
            !content.contains("8099") && !content.contains("[5432") && !content.contains(" 5432"),
            "removed entries remain: {content}"
        );
    }

    fn config_unset_global(home: &Path, args: &[&str]) -> std::process::Output {
        cplt_cmd()
            .args(["config", "unset"])
            .args(args)
            .env("HOME", home.to_str().unwrap())
            .env_remove("CPLT_CONFIG")
            .output()
            .expect("should run")
    }

    /// #936: `config unset` mirrors `config set --unset`.
    #[test]
    fn e2e_config_unset_removes_array_element() {
        let fake_home_dir = make_config_home("unset-elem");
        let fake_home = fake_home_dir.path().to_path_buf();
        let out = config_set_global(
            &fake_home,
            &[
                "allow.exec",
                "~/Library/pnpm/global",
                "/opt/keep",
                "--force",
            ],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = config_unset_global(&fake_home, &["allow.exec", "~/Library/pnpm/global"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let content = std::fs::read_to_string(fake_home.join(".config/cplt/config.toml")).unwrap();
        assert!(content.contains("/opt/keep"), "kept entry gone: {content}");
        assert!(
            !content.contains("pnpm"),
            "removed entry remains: {content}"
        );
    }

    #[test]
    fn e2e_config_unset_removes_whole_key() {
        let fake_home_dir = make_config_home("unset-key");
        let fake_home = fake_home_dir.path().to_path_buf();
        let out = config_set_global(&fake_home, &["allow.localhost", "5432", "8099"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = config_unset_global(&fake_home, &["allow.localhost"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let content = std::fs::read_to_string(fake_home.join(".config/cplt/config.toml")).unwrap();
        assert!(!content.contains("localhost"), "key remains: {content}");
    }

    #[test]
    fn e2e_config_unset_unknown_key_fails() {
        let fake_home_dir = make_config_home("unset-unknown");
        let fake_home = fake_home_dir.path().to_path_buf();
        let out = config_unset_global(&fake_home, &["allow.nonsense"]);
        assert!(!out.status.success());
        // Errors name the form the user typed, not `set --unset`.
        let out = config_unset_global(&fake_home, &["sandbox.quiet", "true"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success());
        assert!(
            err.contains("config unset takes a value only for array keys"),
            "{err}"
        );
    }

    #[test]
    fn e2e_config_set_unset_duplicate_values_is_silent() {
        let fake_home_dir = make_config_home("set-unset-dup");
        let fake_home = fake_home_dir.path().to_path_buf();
        let out = config_set_global(&fake_home, &["allow.localhost", "5", "8099"]);
        assert!(out.status.success());
        let out = config_set_global(&fake_home, &["allow.localhost", "--unset", "5", "5"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{err}");
        assert!(!err.contains("not set"), "duplicate must not warn: {err}");
        let content = std::fs::read_to_string(fake_home.join(".config/cplt/config.toml")).unwrap();
        assert!(content.contains("8099"), "kept entry gone: {content}");
        assert!(
            !content.contains("[5") && !content.contains(" 5,") && !content.contains(" 5]"),
            "5 remains: {content}"
        );
    }

    #[test]
    fn e2e_config_set_multi_value_rejects_scalar_key() {
        let fake_home_dir = make_config_home("set-multi-scalar");
        let fake_home = fake_home_dir.path().to_path_buf();
        let out = config_set_global(&fake_home, &["sandbox.quiet", "true", "false"]);
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("single value"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!fake_home.join(".config/cplt/config.toml").exists());
    }

    /// One bad value refuses the whole command: the good ones are not written.
    #[test]
    fn e2e_config_set_multi_value_one_bad_writes_nothing() {
        let fake_home_dir = make_config_home("set-multi-bad");
        let fake_home = fake_home_dir.path().to_path_buf();
        let out = config_set_global(&fake_home, &["allow.localhost", "5432", "notaport"]);
        assert!(!out.status.success(), "a bad port must fail");
        let content =
            std::fs::read_to_string(fake_home.join(".config/cplt/config.toml")).unwrap_or_default();
        assert!(!content.contains("5432"), "partial write: {content}");
    }

    #[test]
    fn e2e_config_set_multi_value_repo() {
        let repo = make_repo_dir("set-multi-repo");
        let out = cplt_cmd()
            .args([
                "config",
                "set",
                "--repo",
                "allow.localhost",
                "5432",
                "55432",
                "8099",
                "8100",
            ])
            .current_dir(&repo)
            .output()
            .expect("should run");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let content = std::fs::read_to_string(repo.join(".cplt.toml")).unwrap();
        for port in ["5432", "55432", "8099", "8100"] {
            assert!(content.contains(port), "{port} missing: {content}");
        }
        let _ = std::fs::remove_dir_all(&repo);
    }

    /// A home-scope `allow.write` in a repo proposal needs `--force`.
    #[test]
    fn e2e_config_set_repo_home_scope_write_needs_force() {
        let repo = make_repo_dir("set-repo-home-write");
        let home = std::env::var("HOME").unwrap();
        let run = |extra: &[&str]| {
            cplt_cmd()
                .args(["config", "set", "--repo", "allow.write", &home])
                .args(extra)
                .current_dir(&repo)
                .output()
                .expect("should run")
        };
        let out = run(&[]);
        assert!(!out.status.success(), "must need --force");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--force"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !repo.join(".cplt.toml").exists()
                || !std::fs::read_to_string(repo.join(".cplt.toml"))
                    .unwrap()
                    .contains(&home)
        );
        let out = run(&["--force"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _ = std::fs::remove_dir_all(&repo);
    }

    // ── config set --local e2e tests (#340) ──────────────────────

    /// The single local file under a fake HOME, or `None` if none was written.
    fn local_file(home: &Path) -> Option<PathBuf> {
        std::fs::read_dir(home.join(".config/cplt/local"))
            .ok()?
            .flatten()
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|ext| ext == "toml"))
    }

    /// The round trip: write a local value, read it back labelled `(local)`,
    /// and see it in the effective config.
    #[test]
    fn e2e_config_set_multi_value_local() {
        let fake_home_dir = make_config_home("set-multi-local");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/spleis");
        let out = cplt_local(&fake_home, repo.path())
            .args([
                "config",
                "set",
                "--local",
                "allow.localhost",
                "5432",
                "8099",
            ])
            .output()
            .expect("should run");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let content = std::fs::read_to_string(local_file(&fake_home).unwrap()).unwrap();
        assert!(
            content.contains("5432") && content.contains("8099"),
            "{content}"
        );
    }

    #[test]
    fn e2e_config_set_local_round_trip() {
        let fake_home_dir = make_config_home("set-local");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/spleis");

        let output = cplt_local(&fake_home, repo.path())
            .args(["config", "set", "--local", "proxy.port", "8443"])
            .output()
            .expect("should run");
        assert!(
            output.status.success(),
            "set --local should succeed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let file = local_file(&fake_home).expect("a local file should have been written");
        let content = std::fs::read_to_string(&file).unwrap();
        assert!(content.contains("[local]"), "header missing: {content}");
        assert!(
            content.contains("remote = \"github.com/navikt/spleis\""),
            "the header must record the normalized remote: {content}"
        );
        assert!(content.contains("port = 8443"), "value missing: {content}");

        // Read back: the value, and the layer it came from.
        let output = cplt_local(&fake_home, repo.path())
            .args(["config", "get", "proxy.port"])
            .output()
            .expect("should run");
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "8443");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("local"),
            "config get should name the layer: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Launch with `--print-profile` from `repo` under `home`, optionally with
    /// `CPLT_CONFIG` pointing at `config`.
    fn print_profile(home: &Path, repo: &Path, config: Option<&Path>) -> (String, bool) {
        let mut cmd = cplt_local(home, repo);
        if let Some(config) = config {
            cmd.env("CPLT_CONFIG", config);
        }
        let output = cmd
            .args(["--print-profile", "--project-dir"])
            .arg(repo)
            .output()
            .expect("should run");
        (
            String::from_utf8_lossy(&output.stderr).into_owned(),
            output.status.success(),
        )
    }

    fn running_as_root() -> bool {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    /// An unreadable config file must stop the launch, naming the file and the
    /// OS error. It used to be treated as absent, and the session ran on
    /// defaults with whatever the file restricted silently dropped (#385).
    #[test]
    fn e2e_unreadable_global_config_stops_the_launch() {
        use std::os::unix::fs::PermissionsExt;
        if running_as_root() {
            eprintln!("skipped: root reads a mode-000 file");
            return;
        }
        let fake_home_dir = make_config_home("unreadable-global");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/spleis");
        let config = fake_home.join("config.toml");
        std::fs::write(&config, "[sandbox]\nquiet = true\n").unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o000)).unwrap();

        let (stderr, ok) = print_profile(&fake_home, repo.path(), Some(&config));

        assert!(!ok, "an unreadable config must stop the launch: {stderr}");
        assert!(
            stderr.contains(&*config.to_string_lossy()) && stderr.contains("Permission denied"),
            "the error must name the file and the OS error: {stderr}"
        );
    }

    /// A symlink loop is not a missing file: `exists()` said "absent" and the
    /// launch ran on defaults without a word (#385).
    #[test]
    fn e2e_config_symlink_loop_stops_the_launch() {
        let fake_home_dir = make_config_home("loop-global");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/spleis");
        let config = fake_home.join("config.toml");
        std::os::unix::fs::symlink(&config, &config).unwrap();

        let (stderr, ok) = print_profile(&fake_home, repo.path(), Some(&config));

        assert!(!ok, "a looping config path must stop the launch: {stderr}");
        assert!(
            stderr.contains(&*config.to_string_lossy())
                && stderr.contains("Too many levels of symbolic links"),
            "the error must name the file and the OS error: {stderr}"
        );
    }

    /// The other side of the rule: a config file that is simply not there is
    /// still the ordinary no-config case.
    #[test]
    fn e2e_missing_config_still_launches_on_defaults() {
        let fake_home_dir = make_config_home("missing-global");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/spleis");

        // ENOENT, and ENOTDIR: a path through a regular file cannot name a
        // file either (`common::NO_CONFIG` is one).
        for missing in [
            fake_home.join("nonexistent.toml"),
            PathBuf::from("/dev/null/nonexistent"),
        ] {
            let (stderr, ok) = print_profile(&fake_home, repo.path(), Some(&missing));
            assert!(ok, "a missing config means defaults: {stderr}");
        }
    }

    /// The per-repo local layer follows the same rule as the global file.
    #[test]
    fn e2e_unreadable_local_config_stops_the_launch() {
        use std::os::unix::fs::PermissionsExt;
        if running_as_root() {
            eprintln!("skipped: root reads a mode-000 file");
            return;
        }
        let fake_home_dir = make_config_home("unreadable-local");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/spleis");
        assert!(
            cplt_local(&fake_home, repo.path())
                .args(["config", "set", "--local", "sandbox.quiet", "true"])
                .output()
                .is_ok_and(|o| o.status.success())
        );
        let file = local_file(&fake_home).expect("a local file should have been written");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();

        let (stderr, ok) = print_profile(&fake_home, repo.path(), None);

        assert!(
            !ok,
            "an unreadable local config must stop the launch: {stderr}"
        );
        assert!(
            stderr.contains(&*file.to_string_lossy()) && stderr.contains("Permission denied"),
            "the error must name the file and the OS error: {stderr}"
        );
    }

    /// Inside a cplt session the sandbox denies the config on purpose, so
    /// `--print-profile` and `doctor` stop there (they used to run on
    /// defaults, f0e334f). The error must say why, not leave the user
    /// suspecting the file. Mode 000 stands in for the sandbox's EPERM/EACCES.
    #[test]
    fn e2e_unreadable_config_inside_a_session_says_why() {
        use std::os::unix::fs::PermissionsExt;
        const HINT: &str = "you are inside a cplt sandbox; the config is deliberately \
                            unreadable here — run this outside the sandbox";
        if running_as_root() {
            eprintln!("skipped: root reads a mode-000 file");
            return;
        }
        let fake_home_dir = make_config_home("unreadable-wrapped");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/spleis");
        let config = fake_home.join("config.toml");
        std::fs::write(&config, "[sandbox]\nquiet = true\n").unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o000)).unwrap();

        for args in [&["--print-profile"][..], &["doctor"][..]] {
            let output = cplt_local(&fake_home, repo.path())
                .env("CPLT_CONFIG", &config)
                .env("__CPLT_WRAPPED", "1")
                .args(args)
                .output()
                .expect("should run");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(!output.status.success(), "{args:?} must fail: {text}");
            assert!(text.contains(HINT), "{args:?} must say why: {text}");
            assert!(
                !text.contains("cannot resolve this launch"),
                "{args:?} must not blame the config: {text}"
            );
        }

        // Outside a session the same file gets no sandbox hint.
        let (stderr, ok) = print_profile(&fake_home, repo.path(), Some(&config));
        assert!(!ok && !stderr.contains(HINT), "{stderr}");
    }

    /// `CPLT_CONFIG=<file>/` is ENOTDIR, but it names a real config: reading
    /// it as absent would drop whatever the file tightens. Only a path whose
    /// parent is not a directory (`/dev/null/nonexistent`) is absent.
    #[test]
    fn e2e_config_path_with_trailing_slash_stops_the_launch() {
        let fake_home_dir = make_config_home("slash-global");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/spleis");
        let config = fake_home.join("config.toml");
        std::fs::write(&config, "[sandbox]\nquiet = true\n").unwrap();
        let slashed = PathBuf::from(format!("{}/", config.display()));

        let (stderr, ok) = print_profile(&fake_home, repo.path(), Some(&slashed));

        assert!(!ok, "a trailing slash must not hide the config: {stderr}");
        assert!(stderr.contains("Not a directory"), "{stderr}");
    }

    /// `config set` on a file it cannot read must fail and leave the file
    /// alone, not replace it with a document holding only the new key.
    #[test]
    fn e2e_config_set_on_unreadable_file_leaves_it_alone() {
        use std::os::unix::fs::PermissionsExt;
        if running_as_root() {
            eprintln!("skipped: root reads a mode-000 file");
            return;
        }
        let fake_home_dir = make_config_home("set-unreadable");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/spleis");
        let config = fake_home.join("config.toml");
        let original = "[sandbox]\nquiet = true\nallow_localhost = [8080]\n";
        std::fs::write(&config, original).unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o000)).unwrap();

        let output = cplt_local(&fake_home, repo.path())
            .env("CPLT_CONFIG", &config)
            .args(["config", "set", "sandbox.quiet", "false"])
            .output()
            .expect("should run");

        assert_eq!(output.status.code(), Some(1), "{output:?}");
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read_to_string(&config).unwrap(), original);
    }

    /// A local config that loops is not a missing one (#385).
    #[test]
    fn e2e_local_config_symlink_loop_stops_the_launch() {
        let fake_home_dir = make_config_home("loop-local");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/spleis");
        assert!(
            cplt_local(&fake_home, repo.path())
                .args(["config", "set", "--local", "sandbox.quiet", "true"])
                .output()
                .is_ok_and(|o| o.status.success())
        );
        let file = local_file(&fake_home).expect("a local file should have been written");
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&file, &file).unwrap();

        let (stderr, ok) = print_profile(&fake_home, repo.path(), None);

        assert!(!ok, "a looping local config must stop the launch: {stderr}");
        assert!(
            stderr.contains(&*file.to_string_lossy())
                && stderr.contains("Too many levels of symbolic links"),
            "{stderr}"
        );
    }

    /// `config show` must say which file each value came from — a local value
    /// reads `(local)`, a global one does not, and the local file is named.
    #[test]
    fn e2e_config_show_labels_local_and_global() {
        let fake_home_dir = make_config_home("show-local");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/spleis");

        assert!(
            cplt_local(&fake_home, repo.path())
                .args(["config", "set", "proxy.timeout", "30"])
                .output()
                .expect("should run")
                .status
                .success()
        );
        assert!(
            cplt_local(&fake_home, repo.path())
                .args(["config", "set", "--local", "sandbox.quiet", "true"])
                .output()
                .expect("should run")
                .status
                .success()
        );

        let output = cplt_local(&fake_home, repo.path())
            .args(["config", "show"])
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("Local:"),
            "the local file should be named: {stdout}"
        );
        let line = |name: &str| {
            stdout
                .lines()
                .find(|line| line.contains(name))
                .unwrap_or_else(|| panic!("{name} missing from: {stdout}"))
        };
        assert!(
            line("quiet ").contains("(local)"),
            "a local value must be labelled: {}",
            line("quiet ")
        );
        assert!(
            !line("timeout ").contains("(local)"),
            "a global value must not be: {}",
            line("timeout ")
        );
    }

    /// Outside a repository the file would be keyed on whatever directory the
    /// user happened to stand in. Refuse, and name the alternative.
    #[test]
    fn e2e_config_set_local_outside_a_repository_refuses() {
        let fake_home_dir = make_config_home("local-no-repo");
        let fake_home = fake_home_dir.path().to_path_buf();
        let outside_dir = make_config_home("local-no-repo-cwd");
        let outside = outside_dir.path().to_path_buf();

        let output = cplt_local(&fake_home, &outside)
            .args(["config", "set", "--local", "sandbox.quiet", "true"])
            .output()
            .expect("should run");

        assert!(!output.status.success(), "must refuse outside a repository");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("git repository") && stderr.contains("cplt config set"),
            "should name the alternative: {stderr}"
        );
        assert!(
            local_file(&fake_home).is_none(),
            "nothing may be written outside a repository"
        );
    }

    /// The `--force` gate is the same one the global path has: local config
    /// widens the sandbox, so a dangerous key is no less dangerous here.
    #[test]
    fn e2e_config_set_local_dangerous_key_needs_force() {
        let fake_home_dir = make_config_home("local-force");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/spleis");

        let output = cplt_local(&fake_home, repo.path())
            .args(["config", "set", "--local", "sandbox.allow_tmp_exec", "true"])
            .output()
            .expect("should run");
        assert!(!output.status.success(), "dangerous key must need --force");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--local"),
            "the suggested command must keep --local: {stderr}"
        );
        assert!(
            local_file(&fake_home).is_none(),
            "a refused set must not write"
        );

        assert!(
            cplt_local(&fake_home, repo.path())
                .args([
                    "config",
                    "set",
                    "--local",
                    "sandbox.allow_tmp_exec",
                    "true",
                    "--force",
                ])
                .output()
                .expect("should run")
                .status
                .success(),
            "--force should allow it"
        );
        let content = std::fs::read_to_string(local_file(&fake_home).unwrap()).unwrap();
        assert!(content.contains("allow_tmp_exec = true"), "{content}");
    }

    /// `sandbox.repo_dirs` is the one key that must never come from the global
    /// file: a machine-wide repository list would attach to every session.
    #[test]
    fn e2e_repo_dirs_needs_local() {
        let fake_home_dir = make_config_home("repo-dirs-global");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/unleash");

        let output = cplt_local(&fake_home, repo.path())
            .args(["config", "set", "sandbox.repo_dirs", "/tmp/x"])
            .output()
            .expect("should run");
        assert!(!output.status.success(), "global set must be refused");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("--local"), "must name --local: {stderr}");
        assert!(
            !fake_home.join(".config/cplt/config.toml").exists()
                || !std::fs::read_to_string(fake_home.join(".config/cplt/config.toml"))
                    .unwrap()
                    .contains("repo_dirs"),
            "a refused set must not write"
        );
    }

    /// A hand-written global `sandbox.repo_dirs` parses (it is the same serde
    /// struct), so it must be warned about and dropped rather than silently
    /// ignored — a dropped repository list is a silent scope discrepancy.
    #[test]
    fn e2e_repo_dirs_in_global_config_warns_and_is_ignored() {
        let fake_home_dir = make_config_home("repo-dirs-global-file");
        let fake_home = fake_home_dir.path().to_path_buf();
        let repo = temp_repo("navikt/unleash");
        std::fs::create_dir_all(fake_home.join(".config/cplt")).unwrap();
        std::fs::write(
            fake_home.join(".config/cplt/config.toml"),
            "[sandbox]\nrepo_dirs = [\"/tmp/somewhere\"]\n",
        )
        .unwrap();

        let output = cplt_local(&fake_home, repo.path())
            .args(["config", "get", "sandbox.quiet"])
            .output()
            .expect("should run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("sandbox.repo_dirs") && stderr.contains("ignored"),
            "the global list must be named and dropped: {stderr}"
        );
        assert!(
            stderr.contains("--local"),
            "the warning must say where it does belong: {stderr}"
        );
    }

    /// The acceptance journey for the whole multi-repo line of work: a human
    /// writes the set once, and a later session with **no flag from anyone**
    /// picks it up. nav-pilot dispatches agents on the user's behalf, so a flag
    /// is not a place this can live.
    #[test]
    fn e2e_local_repo_dirs_put_a_nested_repo_in_scope_with_no_flag() {
        require_sandbox!();
        let fake_home_dir = make_config_home("repo-dirs-launch");
        let fake_home = fake_home_dir.path().to_path_buf();
        let launch = temp_repo("navikt/unleash");
        let inner = launch.path().join("bifrost");
        std::fs::create_dir(&inner).unwrap();
        assert!(git_ok(&inner, &["init", "--quiet"]));
        assert!(git_ok(
            &inner,
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/navikt/bifrost.git",
            ]
        ));
        let inner = std::fs::canonicalize(&inner).unwrap();

        assert!(
            cplt_local(&fake_home, launch.path())
                .args([
                    "config",
                    "set",
                    "--local",
                    "sandbox.repo_dirs",
                    inner.to_str().unwrap(),
                ])
                .output()
                .expect("should run")
                .status
                .success(),
            "writing the set must succeed"
        );

        // No --repo-dir anywhere on this command line.
        let output = cplt_local(&fake_home, launch.path())
            .args([
                "--no-validate",
                "--no-quiet",
                "--yes",
                "exec",
                "--",
                "/usr/bin/true",
            ])
            .output()
            .expect("cplt exec should run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "launch should succeed: {stderr}");
        assert!(
            stderr.contains("Repositories:"),
            "the summary must carry the block: {stderr}"
        );
        assert!(
            stderr.contains("navikt/bifrost"),
            "the persisted root must be in scope: {stderr}"
        );
        assert!(
            stderr.contains("local config"),
            "and must say where it came from: {stderr}"
        );
        assert!(
            stderr.contains("launch repository"),
            "the launch repo must be named too: {stderr}"
        );
    }

    /// The #306 shape: a write that exits 0 and then fails every launch. The
    /// launch validates the set on every launch and fails closed, which is
    /// right, but a set that is invalid at write time must not reach the file —
    /// the refusal belongs where the user can still fix it.
    #[test]
    fn e2e_local_repo_dirs_write_refuses_what_the_launch_would_refuse() {
        let fake_home_dir = make_config_home("repo-dirs-write-validate");
        let fake_home = fake_home_dir.path().to_path_buf();
        let launch = temp_repo("navikt/unleash");

        let output = cplt_local(&fake_home, launch.path())
            .args([
                "config",
                "set",
                "--local",
                "sandbox.repo_dirs",
                "/nonexistent/dir",
            ])
            .output()
            .expect("should run");

        assert!(
            !output.status.success(),
            "a set the launch would refuse must be refused here"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("sandbox.repo_dirs entry") && stderr.contains("/nonexistent/dir"),
            "the refusal must be the launch's own message: {stderr}"
        );
        assert!(
            local_file(&fake_home)
                .is_none_or(|file| !std::fs::read_to_string(file).unwrap().contains("repo_dirs")),
            "a refused set must not write the entry"
        );

        // A plain directory inside the launch repo is refused for the same
        // reason at launch: it is not a repository of its own.
        std::fs::create_dir(launch.path().join("docs")).unwrap();
        let output = cplt_local(&fake_home, launch.path())
            .args([
                "config",
                "set",
                "--local",
                "sandbox.repo_dirs",
                launch.path().join("docs").to_str().unwrap(),
            ])
            .output()
            .expect("should run");
        assert!(
            !output.status.success(),
            "a plain directory must be refused"
        );
    }

    /// A git repository at `parent/<name>`, whose `origin` is
    /// `navikt/<last segment>`. `temp_repo` makes an isolated tempdir, and
    /// `../sibling` only means anything when two repositories share a parent.
    fn sibling_repo(parent: &Path, name: &str) -> PathBuf {
        let dir = parent.join(name);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let leaf = name.rsplit('/').next().expect("a name");
        assert!(git_ok(&dir, &["init", "--quiet"]));
        assert!(git_ok(
            &dir,
            &[
                "remote",
                "add",
                "origin",
                &format!("https://github.com/navikt/{leaf}.git"),
            ]
        ));
        assert!(git_ok(
            &dir,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ]
        ));
        std::fs::canonicalize(&dir).expect("canonical")
    }

    /// The cleanup trap: `--unset ../sibling` resolved through `canonicalize`,
    /// so it failed once the directory was gone — the exact moment a person
    /// reaches for it. Removing by the stored absolute path already worked,
    /// because that form never reaches `canonicalize` at all; only the words
    /// that added the entry were rejected.
    #[test]
    fn e2e_local_repo_dirs_unset_survives_the_directory_being_deleted() {
        let fake_home_dir = make_config_home("repo-dirs-unset-gone");
        let fake_home = fake_home_dir.path().to_path_buf();
        let parent = tempfile::tempdir().expect("tempdir");
        let launch = sibling_repo(parent.path(), "launch");
        let run = |args: &[&str]| {
            let out = cplt_local(&fake_home, &launch)
                .args(args)
                .output()
                .expect("should run");
            (
                String::from_utf8_lossy(&out.stderr).into_owned(),
                out.status.success(),
            )
        };

        for removal in ["../unleasherator", "<absolute>"] {
            let sibling = sibling_repo(parent.path(), "unleasherator");
            let (err, ok) = run(&[
                "config",
                "set",
                "--local",
                "sandbox.repo_dirs",
                "../unleasherator",
            ]);
            assert!(ok, "adding it must work: {err}");
            std::fs::remove_dir_all(&sibling).expect("delete the checkout");

            let absolute = sibling.to_string_lossy().into_owned();
            let value = if removal == "<absolute>" {
                absolute.as_str()
            } else {
                removal
            };
            let (err, ok) = run(&[
                "config",
                "set",
                "--local",
                "sandbox.repo_dirs",
                value,
                "--unset",
            ]);
            assert!(
                ok,
                "--unset {value} must not need the directory to still exist: {err}"
            );
            assert!(
                err.contains(&format!("removed {absolute}")),
                "--unset {value} must name what it removed: {err}"
            );
            assert!(
                local_file(&fake_home).is_none_or(|f| !std::fs::read_to_string(f)
                    .unwrap()
                    .contains("unleasherator")),
                "--unset {value} must actually remove the entry"
            );
        }
    }

    /// Removing something that is not there is a no-op, and has to read as one.
    /// When a stored entry has the same final component it is named rather than
    /// guessed at — the user is mid-cleanup and wants the string `--unset`
    /// takes — and when several do, all of them are named and none is removed.
    #[test]
    fn e2e_local_repo_dirs_unset_names_the_entry_it_did_not_remove() {
        let fake_home_dir = make_config_home("repo-dirs-unset-hint");
        let fake_home = fake_home_dir.path().to_path_buf();
        let parent = tempfile::tempdir().expect("tempdir");
        let launch = sibling_repo(parent.path(), "launch");
        // A space in the stored path: the suggested command below has to be
        // quoted or pasting it removes nothing and argues with the shell.
        let first = sibling_repo(parent.path(), "my checkouts/unleasherator");
        let run = |args: &[&str]| {
            let out = cplt_local(&fake_home, &launch)
                .args(args)
                .output()
                .expect("should run");
            (
                String::from_utf8_lossy(&out.stderr).into_owned(),
                out.status.success(),
            )
        };

        let (err, ok) = run(&[
            "config",
            "set",
            "--local",
            "sandbox.repo_dirs",
            "../my checkouts/unleasherator",
        ]);
        assert!(ok, "adding it must work: {err}");

        // Nothing like it: say so, and do not dress it up as a removal.
        let (err, ok) = run(&[
            "config",
            "set",
            "--local",
            "sandbox.repo_dirs",
            "../no-such-checkout",
            "--unset",
        ]);
        assert!(ok, "{err}");
        assert!(
            err.contains("is not set, nothing removed"),
            "a no-op removal must say it removed nothing: {err}"
        );
        assert!(
            !err.contains("One entry has that name"),
            "nothing shares that name, so nothing should be suggested: {err}"
        );

        // One entry shares the final component: name the stored string.
        let (err, ok) = run(&[
            "config",
            "set",
            "--local",
            "sandbox.repo_dirs",
            "./elsewhere/unleasherator",
            "--unset",
        ]);
        assert!(ok, "{err}");
        assert!(
            err.contains("One entry has that name")
                && err.contains(&first.to_string_lossy().into_owned()),
            "the stored entry must be named, not silently missed: {err}"
        );
        assert!(
            err.contains(&format!(
                "cplt config set --local sandbox.repo_dirs '{}' --unset",
                first.display()
            )),
            "the suggested command must quote the path, or pasting it splits on the space: {err}"
        );

        // Two do: name both, remove neither.
        let second = sibling_repo(parent.path(), "nested/unleasherator");
        let (err, ok) = run(&[
            "config",
            "set",
            "--local",
            "sandbox.repo_dirs",
            "../nested/unleasherator",
        ]);
        assert!(ok, "adding the second must work: {err}");
        let (err, ok) = run(&[
            "config",
            "set",
            "--local",
            "sandbox.repo_dirs",
            "./elsewhere/unleasherator",
            "--unset",
        ]);
        assert!(ok, "{err}");
        assert!(
            err.contains("More than one entry has that name")
                && err.contains(&first.to_string_lossy().into_owned())
                && err.contains(&second.to_string_lossy().into_owned()),
            "both must be named: {err}"
        );
        let content =
            std::fs::read_to_string(local_file(&fake_home).expect("a local file")).expect("read");
        assert!(
            content.contains(&first.to_string_lossy().into_owned())
                && content.contains(&second.to_string_lossy().into_owned()),
            "an ambiguous removal must remove nothing: {content}"
        );
    }

    /// Every value `config show` takes from the local file must say so. The
    /// dangerous-true booleans printed no marker at all, and `repo_dirs` — the
    /// one key whose whole job is naming a repository the user has forgotten —
    /// was not on the screen.
    #[test]
    fn e2e_config_show_marks_repo_dirs_and_dangerous_local_booleans() {
        let fake_home_dir = make_config_home("show-local-repo-dirs");
        let fake_home = fake_home_dir.path().to_path_buf();
        let launch = temp_repo("navikt/unleash");
        let inner = launch.path().join("bifrost");
        std::fs::create_dir(&inner).unwrap();
        assert!(git_ok(&inner, &["init", "--quiet"]));
        let inner = std::fs::canonicalize(&inner).unwrap();

        for args in [
            vec![
                "config",
                "set",
                "--local",
                "sandbox.repo_dirs",
                inner.to_str().unwrap(),
            ],
            vec![
                "config",
                "set",
                "--local",
                "sandbox.allow_docker",
                "true",
                "--force",
            ],
        ] {
            let output = cplt_local(&fake_home, launch.path())
                .args(&args)
                .output()
                .expect("should run");
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let output = cplt_local(&fake_home, launch.path())
            .args(["config", "show"])
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let line = |name: &str| {
            stdout
                .lines()
                .find(|line| line.contains(name))
                .unwrap_or_else(|| panic!("{name} missing from: {stdout}"))
                .to_string()
        };

        let repo_dirs = line("repo_dirs ");
        assert!(
            repo_dirs.contains("bifrost") && repo_dirs.contains("(local)"),
            "the persisted repository set must be shown and attributed: {repo_dirs}"
        );
        let docker = line("allow_docker ");
        assert!(
            docker.contains("DANGEROUS") && docker.contains("(local)"),
            "a dangerous-true value must still say which file set it: {docker}"
        );
    }

    // ── config set --repo e2e tests ──────────────────────────────

    fn make_repo_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(".cplt-e2e-repo-{label}-{}", next_id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Initialize git repo (required for repo detection)
        git_cmd(&dir).args(["init", "--quiet"]).output().unwrap();
        dir
    }

    // ============================================================
    // Repo config (.cplt.toml) path resolution — navikt/cplt#179
    // ============================================================

    /// Build a git repo with a committed `.cplt.toml`, so `--print-profile`
    /// exercises the tamper-proof `git cat-file blob HEAD:.cplt.toml` path
    /// rather than the working-tree fallback.
    fn repo_with_committed_cplt_toml(label: &str, toml: &str) -> PathBuf {
        let repo = make_repo_dir(label);
        std::fs::write(repo.join(".cplt.toml"), toml).unwrap();
        let git = |args: &[&str]| {
            let out = git_cmd(&repo).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["add", "-A"]);
        git(&[
            "-c",
            "user.email=t@example.com",
            "-c",
            "user.name=t",
            "commit",
            "--quiet",
            "-m",
            "init",
        ]);
        repo
    }

    #[test]
    fn e2e_repo_deny_path_spellings_all_emit_enforcing_rules() {
        // navikt/cplt#179 follow-up. Seatbelt accepts a rule it cannot match and
        // says nothing, so an unenforceable spelling looks enforced in the
        // profile. Verified against the kernel: `(subpath "<dir>/./secrets")`,
        // `"<dir>/secrets/."` and `"<dir>//secrets"` all read the file fine,
        // while `"<dir>/secrets"` gives EPERM. Every spelling a user might
        // reasonably write must therefore normalize to the enforcing form.
        //
        // Each spelling is tested twice: against a directory that exists (where
        // canonicalize does the work) and one that does not (where only the
        // lexical pass can, and where canonicalize necessarily fails). The
        // not-yet-created case is the one repo config uniquely supports.
        let repo = repo_with_committed_cplt_toml(
            "deny-spellings",
            r#"
[deny]
paths = [
  "plain", "./dotslash", "dotend/.", "double//slash", "trailing/",
  "nx-plain", "./nx-dotslash", "nx-dotend/.", "nx-double//slash", "nx-trailing/",
]
"#,
        );
        for existing in ["plain", "dotslash", "dotend", "double/slash", "trailing"] {
            std::fs::create_dir_all(repo.join(existing)).unwrap();
        }
        let root = std::fs::canonicalize(&repo).unwrap();

        let output = cplt_cmd()
            .args([
                "--project-dir",
                &repo.to_string_lossy(),
                "--agent",
                "shell",
                "--print-profile",
            ])
            .output()
            .expect("binary should run");
        assert!(output.status.success(), "should succeed");
        let stdout = String::from_utf8_lossy(&output.stdout);

        for name in [
            "plain",
            "dotslash",
            "dotend",
            "double/slash",
            "trailing",
            "nx-plain",
            "nx-dotslash",
            "nx-dotend",
            "nx-double/slash",
            "nx-trailing",
        ] {
            let want = root.join(name);
            let want = want.to_string_lossy();
            assert!(
                stdout.contains(&format!("(deny file-read* (subpath \"{want}\"))")),
                "{name}: expected an enforcing deny rule for {want}\nstdout: {stdout}"
            );
        }
        // The inert spellings must not survive anywhere in the profile.
        for inert in ["/./", "//", "/.\"", "\"plain\"", "\"nx-plain\""] {
            assert!(
                !stdout.contains(inert),
                "profile still contains the unenforceable form {inert:?}\nstdout: {stdout}"
            );
        }
    }

    #[test]
    fn e2e_repo_deny_path_symlink_resolves_to_target() {
        // SBPL matches the *resolved* path, so a deny naming a symlink protects
        // nothing — reading through the link is denied, reading the real path is
        // not. Canonicalizing when the target exists closes that.
        let repo = repo_with_committed_cplt_toml(
            "deny-symlink",
            "[deny]\npaths = [\"link-to-secrets\"]\n",
        );
        std::fs::create_dir_all(repo.join("real-secrets")).unwrap();
        std::os::unix::fs::symlink("real-secrets", repo.join("link-to-secrets")).unwrap();
        let root = std::fs::canonicalize(&repo).unwrap();

        let output = cplt_cmd()
            .args([
                "--project-dir",
                &repo.to_string_lossy(),
                "--agent",
                "shell",
                "--print-profile",
            ])
            .output()
            .expect("binary should run");
        let stdout = String::from_utf8_lossy(&output.stdout);

        let target = root.join("real-secrets");
        let target = target.to_string_lossy();
        assert!(
            stdout.contains(&format!("(deny file-read* (subpath \"{target}\"))")),
            "deny must name the symlink target, which is what SBPL matches\nstdout: {stdout}"
        );
        assert!(
            !stdout.contains("link-to-secrets"),
            "the symlink path alone would protect nothing\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_repo_deny_path_anchors_to_git_root_under_project_dir_subdir() {
        // `git cat-file blob HEAD:.cplt.toml` resolves repo-root-relative
        // regardless of cwd, so `--project-dir <subdir>` still reads the ROOT's
        // config. Anchoring its relative paths to the subdir would emit
        // `<root>/sub/secrets` — a confident-looking absolute deny rule
        // protecting a directory the repo never named, while `<root>/secrets`
        // stays readable. Worse than the original bug, which was merely inert.
        let repo =
            repo_with_committed_cplt_toml("deny-anchor-subdir", "[deny]\npaths = [\"secrets\"]\n");
        std::fs::create_dir_all(repo.join("secrets")).unwrap();
        std::fs::create_dir_all(repo.join("sub")).unwrap();
        let root = std::fs::canonicalize(&repo).unwrap();

        let output = cplt_cmd()
            .args([
                "--project-dir",
                &repo.join("sub").to_string_lossy(),
                "--agent",
                "shell",
                "--print-profile",
            ])
            .output()
            .expect("binary should run");
        assert!(output.status.success(), "should succeed");
        let stdout = String::from_utf8_lossy(&output.stdout);

        let want = root.join("secrets");
        let want = want.to_string_lossy();
        assert!(
            stdout.contains(&format!("(deny file-read* (subpath \"{want}\"))")),
            "repo-root config must anchor to the git root\nstdout: {stdout}"
        );
        let wrong = root.join("sub/secrets");
        let wrong = wrong.to_string_lossy();
        assert!(
            !stdout.contains(wrong.as_ref()),
            "must not deny {wrong} — the repo never named it\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_repo_deny_path_resolves_symlink_above_an_absent_leaf() {
        // The not-yet-created case is only sound when the lexical location is
        // where the file will actually land. `link/secret` with `link -> real`
        // and no `secret` yet breaks that: canonicalize fails on the whole path,
        // and the emitted rule names the link. Verified against the kernel —
        // that rule blocks reads of NEITHER `link/secret` nor `real/secret`,
        // while a rule naming `real/secret` blocks both.
        let repo = repo_with_committed_cplt_toml(
            "deny-mid-symlink",
            "[deny]\npaths = [\"link/secret\"]\n",
        );
        std::fs::create_dir_all(repo.join("real")).unwrap();
        std::os::unix::fs::symlink("real", repo.join("link")).unwrap();
        // `secret` deliberately does NOT exist when the profile is generated.
        let root = std::fs::canonicalize(&repo).unwrap();

        let output = cplt_cmd()
            .args([
                "--project-dir",
                &repo.to_string_lossy(),
                "--agent",
                "shell",
                "--print-profile",
            ])
            .output()
            .expect("binary should run");
        assert!(output.status.success(), "should succeed");
        let stdout = String::from_utf8_lossy(&output.stdout);

        let want = root.join("real/secret");
        let want = want.to_string_lossy();
        assert!(
            stdout.contains(&format!("(deny file-read* (subpath \"{want}\"))")),
            "the rule must name the resolved path, which is where the file lands\nstdout: {stdout}"
        );
        assert!(
            !stdout.contains("/link/secret"),
            "a rule naming the symlink matches nothing\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_repo_allow_path_repointed_outside_the_repo_is_refused() {
        // The trust store pins a hash of the `.cplt.toml` BYTES, so an approval
        // only vouches for what those bytes name. Here the repo gets
        // `allow.read = ["data"]` approved while `data -> safe`, then repoints
        // `data -> /` in a later commit. `.cplt.toml` never changes, so the
        // pinned hash still matches and the approval stays live — the grant must
        // be refused on resolution instead, and said out loud.
        let repo =
            repo_with_committed_cplt_toml("allow-escape", "[propose.allow]\nread = [\"data\"]\n");
        std::fs::create_dir_all(repo.join("safe")).unwrap();
        std::os::unix::fs::symlink("safe", repo.join("data")).unwrap();
        let root = std::fs::canonicalize(&repo).unwrap();

        let profile = |repo: &Path| {
            let out = cplt_cmd()
                .args([
                    "--project-dir",
                    &repo.to_string_lossy(),
                    "--agent",
                    "shell",
                    "--accept-repo-config",
                    "--print-profile",
                ])
                .output()
                .expect("binary should run");
            (
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };

        // Baseline: an in-repo symlink target is granted normally.
        let (stdout, _) = profile(&repo);
        let safe = root.join("safe");
        let safe = safe.to_string_lossy();
        assert!(
            stdout.contains(&format!("(allow file-read* (subpath \"{safe}\"))")),
            "an in-repo symlink target should be granted\nstdout: {stdout}"
        );

        // Repoint outside the repo, leaving `.cplt.toml` untouched.
        std::fs::remove_file(repo.join("data")).unwrap();
        std::os::unix::fs::symlink("/", repo.join("data")).unwrap();

        let (stdout, stderr) = profile(&repo);
        assert!(
            !stdout.contains("(allow file-read* (subpath \"/\"))"),
            "a repointed symlink must not grant read of / on a stale approval\nstdout: {stdout}"
        );
        assert!(
            stderr.contains("resolves outside the repository"),
            "the refusal must be reported, not silent\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_repo_deny_relative_path_is_kernel_enforced() {
        // The property the whole change exists for, checked against the kernel
        // rather than the profile string: a relative deny path in a committed
        // `.cplt.toml`, written the way people actually write one, blocks the
        // read. Pre-fix this printed the file contents.
        if !sandbox_usable() {
            return;
        }
        let repo =
            repo_with_committed_cplt_toml("deny-kernel", "[deny]\npaths = [\"./secrets\"]\n");
        std::fs::create_dir_all(repo.join("secrets")).unwrap();
        std::fs::write(repo.join("secrets/pw.txt"), "hunter2").unwrap();

        let output = cplt_cmd()
            .args([
                "--project-dir",
                &repo.to_string_lossy(),
                "--agent",
                "shell",
                "--quiet",
                "--no-proxy",
                "--yes",
                "--",
                "-c",
                "cat secrets/pw.txt",
            ])
            .output()
            .expect("binary should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("hunter2"),
            "a committed relative deny path must be enforced\nstdout: {stdout}"
        );
    }

    #[test]
    fn e2e_config_set_repo_creates_cplt_toml_with_propose() {
        let repo = make_repo_dir("set-repo-create");
        let cplt_toml = repo.join(".cplt.toml");
        assert!(!cplt_toml.exists());

        let output = cplt_cmd()
            .args([
                "config",
                "set",
                "--repo",
                "sandbox.allow_jvm_attach",
                "true",
            ])
            .current_dir(&repo)
            .output()
            .expect("should run");

        assert!(
            output.status.success(),
            "set --repo should succeed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(cplt_toml.exists(), ".cplt.toml should be created");

        let content = std::fs::read_to_string(&cplt_toml).unwrap();
        assert!(
            content.contains("[propose]"),
            "should have [propose] section: {content}"
        );
        assert!(
            content.contains("allow_jvm_attach = true"),
            "should have the key: {content}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// #1116: every `[propose]` entry a launch refuses is refused by
    /// `config set --repo` (rc != 0, nothing written), marked REFUSED by
    /// `cplt trust`, and never approved by `cplt trust accept`.
    #[test]
    fn e2e_config_set_repo_refuses_what_launch_refuses() {
        // Own HOME, so the trust store this test must leave empty is its own.
        let home_dir = tempfile::tempdir_in(scratch_home()).unwrap();
        let home = home_dir.path();
        let outside = tempfile::tempdir().unwrap();
        let root_link = outside.path().join("root-link");
        std::os::unix::fs::symlink("/", &root_link).unwrap();
        let root_link = root_link.to_str().unwrap().to_string();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        // Absolute, so only the SBPL check (not "outside the repository") can refuse it.
        std::fs::create_dir(outside.path().join("a(b")).unwrap();
        let paren_link = outside.path().join("paren-link");
        std::os::unix::fs::symlink(outside.path().join("a(b"), &paren_link).unwrap();
        let paren_link = paren_link.to_str().unwrap().to_string();
        // (key, value, .cplt.toml body when the file can express it)
        let cases: &[(&str, &str, Option<&str>)] = &[
            ("allow.read", "/", None),
            (
                "allow.read",
                "rel-root",
                Some("[propose.allow]\nread = [\"rel-root\"]\n"),
            ),
            ("allow.read", &root_link, Some("")),
            // SBPL-unsafe target: refused on every platform, not only macOS.
            ("allow.read", &paren_link, Some("paren")),
            (
                "allow.write",
                "~/.ssh",
                Some("[propose.allow]\nwrite = [\"~/.ssh\"]\n"),
            ),
            ("proxy.allow_private_domains", "10.0.0.1", None),
            ("no.such_key", "x", None),
            ("proxy.upstream", "http://p:1", None),
        ];
        for (key, value, toml) in cases {
            let repo = temp_repo("test-org/refuse");
            std::os::unix::fs::symlink("/", repo.path().join("rel-root")).unwrap();
            let out = cplt_cmd()
                .env("HOME", home)
                .args(["config", "set", "--repo", key, value])
                .current_dir(repo.path())
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success(),
                "{key} {value} must be refused: {stderr}"
            );
            assert!(
                !repo.path().join(".cplt.toml").exists(),
                "{key} {value}: nothing may be written"
            );
            let Some(toml) = toml else { continue };
            let body = if toml.is_empty() {
                format!("[propose.allow]\nread = [{root_link:?}]\n")
            } else if *toml == "paren" {
                format!("[propose.allow]\nread = [{paren_link:?}]\n")
            } else {
                (*toml).to_string()
            };
            std::fs::write(repo.path().join(".cplt.toml"), body).unwrap();
            assert!(git_ok(repo.path(), &["add", ".cplt.toml", "rel-root"]));
            assert!(git_ok(repo.path(), &["commit", "-qm", "c"]));
            let show = cplt_cmd()
                .env("HOME", home)
                .args(["trust"])
                .current_dir(repo.path())
                .output()
                .unwrap();
            let show_out = String::from_utf8_lossy(&show.stdout);
            assert!(show_out.contains("REFUSED"), "{key} {value}: {show_out}");
            let accept = cplt_cmd()
                .env("HOME", home)
                .args(["trust", "accept", "--all"])
                .current_dir(repo.path())
                .output()
                .unwrap();
            assert!(
                !accept.status.success(),
                "{key} {value}: accept must refuse: {}",
                String::from_utf8_lossy(&accept.stderr)
            );
            let trust = home.join(".config/cplt/trust");
            assert!(
                std::fs::read_dir(&trust).map_or(true, |mut d| d.next().is_none()),
                "{key} {value}: a failed accept must record nothing"
            );
            assert!(
                !show_out.contains("cplt trust accept --all"),
                "{key} {value}: must not offer --all: {show_out}"
            );
        }
    }

    /// A symlink target can carry terminal escapes; neither `config set
    /// --repo` nor `cplt trust` may print them raw.
    #[test]
    fn e2e_repo_refusal_escapes_a_hostile_symlink_target() {
        let outside = tempfile::tempdir().unwrap();
        let evil = outside.path().join("x\x1b[2J\ry");
        std::fs::create_dir(&evil).unwrap();
        let repo = temp_repo("test-org/escape");
        std::os::unix::fs::symlink(&evil, repo.path().join("link")).unwrap();
        let out = cplt_cmd()
            .args(["config", "set", "--repo", "allow.read", "link"])
            .current_dir(repo.path())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stderr}");
        assert!(
            !stderr.contains('\x1b') && !stderr.contains('\r'),
            "{stderr:?}"
        );
        assert!(stderr.contains("\\u{1b}[2J\\r"), "{stderr:?}");
        std::fs::write(
            repo.path().join(".cplt.toml"),
            "[propose.allow]\nread = [\"link\"]\n[deny]\npaths = [\"link\"]\n",
        )
        .unwrap();
        assert!(git_ok(repo.path(), &["add", ".cplt.toml", "link"]));
        assert!(git_ok(repo.path(), &["commit", "-qm", "c"]));
        let show = cplt_cmd()
            .args(["trust"])
            .current_dir(repo.path())
            .output()
            .unwrap();
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&show.stdout),
            String::from_utf8_lossy(&show.stderr)
        );
        assert!(all.contains("REFUSED"), "{all:?}");
        assert!(!all.contains('\x1b') && !all.contains('\r'), "{all:?}");
    }

    /// Bidi overrides reorder what the reader sees: refused in an entry and
    /// in a symlink target, and printed escaped.
    #[test]
    fn e2e_repo_refusal_escapes_bidi_marks() {
        let repo = temp_repo("test-org/bidi");
        let out = cplt_cmd()
            .args(["config", "set", "--repo", "allow.read", "a\u{202e}b"])
            .current_dir(repo.path())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stderr}");
        assert!(!stderr.contains('\u{202e}'), "{stderr:?}");
        assert!(!repo.path().join(".cplt.toml").exists());

        let outside = tempfile::tempdir().unwrap();
        let evil = outside.path().join("x\u{202e}y");
        std::fs::create_dir(&evil).unwrap();
        let link = outside.path().join("bidi-link");
        std::os::unix::fs::symlink(&evil, &link).unwrap();
        let link = link.to_str().unwrap();
        let out = cplt_cmd()
            .args(["config", "set", "--repo", "allow.read", link])
            .current_dir(repo.path())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stderr}");
        assert!(!stderr.contains('\u{202e}'), "{stderr:?}");
        assert!(stderr.contains("\\u{202e}"), "{stderr:?}");
        std::fs::write(
            repo.path().join(".cplt.toml"),
            format!("[propose.allow]\nread = [{link:?}]\n"),
        )
        .unwrap();
        assert!(git_ok(repo.path(), &["add", ".cplt.toml"]));
        assert!(git_ok(repo.path(), &["commit", "-qm", "c"]));
        let show = cplt_cmd()
            .args(["trust"])
            .current_dir(repo.path())
            .output()
            .unwrap();
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&show.stdout),
            String::from_utf8_lossy(&show.stderr)
        );
        assert!(
            all.contains("REFUSED") && all.contains("\\u{202e}"),
            "{all:?}"
        );
        assert!(!all.contains('\u{202e}'), "{all:?}");
    }

    #[test]
    fn e2e_config_set_repo_deny_paths() {
        let repo = make_repo_dir("set-repo-deny");

        let output = cplt_cmd()
            .args(["config", "set", "--repo", "deny.paths", "~/secrets"])
            .current_dir(&repo)
            .output()
            .expect("should run");

        assert!(
            output.status.success(),
            "set --repo deny: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let content = std::fs::read_to_string(repo.join(".cplt.toml")).unwrap();
        assert!(
            content.contains("[deny]"),
            "should have [deny] section: {content}"
        );
        assert!(
            content.contains("\"~/secrets\""),
            "should have the path: {content}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// cplt takes a `deny.paths` glob as one literal path, so it denies
    /// nothing. Every place that reads or writes the entry must say so, and a
    /// plain entry must stay silent.
    #[test]
    fn e2e_glob_like_deny_paths_warn_where_the_entry_is_read_or_written() {
        const WARNING: &str = "cplt does not expand globs in deny.paths";
        let print_profile = |repo: &Path, extra: &[&str]| {
            let out = cplt_cmd()
                .args([
                    "--project-dir",
                    &repo.to_string_lossy(),
                    "--agent",
                    "shell",
                    "--accept-repo-config",
                    "--print-profile",
                ])
                .args(extra)
                .output()
                .expect("binary should run");
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "launch should succeed: {stderr}");
            stderr
        };

        // Launch repository: one warning names every glob entry, not the plain one.
        let globs = repo_with_committed_cplt_toml(
            "glob-launch",
            "[deny]\npaths = [\"**/*.pem\", \"certs/*.key\", \"certs/server.crt\"]\n",
        );
        let stderr = print_profile(&globs, &[]);
        assert!(
            stderr.contains(&format!(".cplt.toml: {WARNING}")),
            "the launch repo must warn: {stderr}"
        );
        assert!(
            stderr.contains(r#""**/*.pem", "certs/*.key" deny nothing"#),
            "the warning must name each glob entry: {stderr}"
        );
        assert!(
            !stderr.contains(r#""certs/server.crt""#),
            "a plain entry is not a glob: {stderr}"
        );

        // `config show` and `cplt trust` list the entry under "[deny] (applied)",
        // so they must carry the same warning.
        let stderr_of = |repo: &Path, args: &[&str]| {
            let out = cplt_cmd()
                .args(args)
                .current_dir(repo)
                .output()
                .expect("should run");
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        for args in [&["config", "show"][..], &["trust"][..]] {
            let stderr = stderr_of(&globs, args);
            assert!(
                stderr.contains(r#""**/*.pem", "certs/*.key" deny nothing"#),
                "{args:?} must warn about the glob entries: {stderr}"
            );
        }

        // A plain entry stays silent.
        let plain =
            repo_with_committed_cplt_toml("glob-plain", "[deny]\npaths = [\"certs/server.crt\"]\n");
        let stderr = print_profile(&plain, &[]);
        assert!(
            !stderr.contains(WARNING),
            "plain entries must not warn: {stderr}"
        );
        for args in [&["config", "show"][..], &["trust"][..]] {
            let stderr = stderr_of(&plain, args);
            assert!(
                !stderr.contains(WARNING),
                "{args:?} must not warn for plain entries: {stderr}"
            );
        }

        // An entry that exists under its literal name is denied as written: a
        // Next.js dynamic route is a real directory, not a glob.
        let literal =
            repo_with_committed_cplt_toml("glob-literal", "[deny]\npaths = [\"pages/[id]\"]\n");
        std::fs::create_dir_all(literal.join("pages/[id]")).unwrap();
        let stderr = print_profile(&literal, &[]);
        assert!(
            !stderr.contains(WARNING),
            "an existing literal path must not warn: {stderr}"
        );

        // Named repository: the label is that repository's own file, and one
        // entry takes the singular verb.
        let named = repo_with_committed_cplt_toml("glob-named", "[deny]\npaths = [\"*.key\"]\n");
        let named = std::fs::canonicalize(&named).unwrap();
        let stderr = print_profile(&plain, &["--repo-dir", &named.to_string_lossy()]);
        let label = named.join(".cplt.toml");
        assert!(
            stderr.contains(&format!("{}: {WARNING}", label.display())),
            "a --repo-dir repo must warn under its own label: {stderr}"
        );
        assert!(
            stderr.contains(r#""*.key" denies nothing"#),
            "one entry takes the singular verb: {stderr}"
        );

        // `config set --repo` warns after it writes a glob, and not for a plain path.
        let set = |repo: &Path, value: &str| {
            let out = cplt_cmd()
                .args(["config", "set", "--repo", "deny.paths", value])
                .current_dir(repo)
                .output()
                .expect("should run");
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "set --repo should succeed: {stderr}");
            stderr
        };
        let repo = make_repo_dir("glob-set");
        let stderr = set(&repo, "**/*.pem");
        assert!(
            stderr.contains(WARNING) && stderr.contains(r#""**/*.pem" denies nothing"#),
            "set --repo must warn for a glob: {stderr}"
        );
        let content = std::fs::read_to_string(repo.join(".cplt.toml")).unwrap();
        assert!(
            content.contains(r#""**/*.pem""#),
            "the entry is kept: {content}"
        );
        let repo_plain = make_repo_dir("glob-set-plain");
        let stderr = set(&repo_plain, "certs");
        assert!(
            !stderr.contains(WARNING),
            "a plain path must not warn: {stderr}"
        );
        // Only the value just written is reported, not the glob already in the file.
        let stderr = set(&repo, "certs");
        assert!(
            !stderr.contains(WARNING),
            "a plain path must not re-list earlier globs: {stderr}"
        );
        let stderr = set(&repo, "*.key");
        assert!(
            stderr
                .contains(r#": cplt does not expand globs in deny.paths. "*.key" denies nothing"#),
            "set --repo must name only the new glob: {stderr}"
        );

        for dir in [&globs, &plain, &literal, &named, &repo, &repo_plain] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn e2e_config_set_repo_propose_allow_array() {
        let repo = make_repo_dir("set-repo-allow-arr");

        // Set first read path
        cplt_cmd()
            .args([
                "config",
                "set",
                "--repo",
                "allow.read",
                "~/.gradle/gradle.properties",
            ])
            .current_dir(&repo)
            .output()
            .expect("should run");

        // Append second
        let output = cplt_cmd()
            .args([
                "config",
                "set",
                "--repo",
                "allow.read",
                "~/.m2/settings.xml",
            ])
            .current_dir(&repo)
            .output()
            .expect("should run");

        assert!(
            output.status.success(),
            "append: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let content = std::fs::read_to_string(repo.join(".cplt.toml")).unwrap();
        assert!(
            content.contains("[propose.allow]"),
            "should have [propose.allow]: {content}"
        );
        assert!(
            content.contains("~/.gradle/gradle.properties"),
            "should have first path: {content}"
        );
        assert!(
            content.contains("~/.m2/settings.xml"),
            "should have second path: {content}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_config_set_repo_rejects_invalid_key() {
        let repo = make_repo_dir("set-repo-invalid");

        let output = cplt_cmd()
            .args(["config", "set", "--repo", "sandbox.quiet", "true"])
            .current_dir(&repo)
            .output()
            .expect("should run");

        assert!(!output.status.success(), "should fail for invalid repo key");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("not valid in repo config"),
            "should explain why: {stderr}"
        );
        assert!(
            stderr.contains("local CLI output"),
            "should give reason: {stderr}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_config_set_repo_rejects_false_proposal() {
        let repo = make_repo_dir("set-repo-false");

        let output = cplt_cmd()
            .args([
                "config",
                "set",
                "--repo",
                "sandbox.allow_jvm_attach",
                "false",
            ])
            .current_dir(&repo)
            .output()
            .expect("should run");

        assert!(!output.status.success(), "should reject false proposals");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("no effect"),
            "should explain false has no effect: {stderr}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_config_set_repo_dangerous_requires_force() {
        let repo = make_repo_dir("set-repo-danger");

        // Without --force
        let output = cplt_cmd()
            .args(["config", "set", "--repo", "sandbox.allow_docker", "true"])
            .current_dir(&repo)
            .output()
            .expect("should run");

        assert!(!output.status.success(), "should fail without --force");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("dangerous"),
            "should warn about danger: {stderr}"
        );

        // With --force
        let output = cplt_cmd()
            .args([
                "config",
                "set",
                "--repo",
                "sandbox.allow_docker",
                "true",
                "--force",
            ])
            .current_dir(&repo)
            .output()
            .expect("should run");

        assert!(
            output.status.success(),
            "should succeed with --force: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let content = std::fs::read_to_string(repo.join(".cplt.toml")).unwrap();
        assert!(
            content.contains("allow_docker = true"),
            "should be set: {content}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_config_set_repo_unset_removes_proposal() {
        let repo = make_repo_dir("set-repo-unset");

        // Set a value first
        cplt_cmd()
            .args([
                "config",
                "set",
                "--repo",
                "sandbox.allow_jvm_attach",
                "true",
            ])
            .current_dir(&repo)
            .output()
            .expect("should run");

        // Unset it
        let output = cplt_cmd()
            .args([
                "config",
                "set",
                "--repo",
                "sandbox.allow_jvm_attach",
                "--unset",
            ])
            .current_dir(&repo)
            .output()
            .expect("should run");

        assert!(
            output.status.success(),
            "unset: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let content = std::fs::read_to_string(repo.join(".cplt.toml")).unwrap();
        assert!(
            !content.contains("allow_jvm_attach"),
            "key should be removed: {content}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_config_set_repo_unset_warns_for_absent_value() {
        let repo = make_repo_dir("set-repo-unset-partial");
        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose.allow]\nports = [8080, 9090]\n",
        )
        .unwrap();

        let output = cplt_cmd()
            .args([
                "config",
                "set",
                "--repo",
                "allow.ports",
                "8080",
                "7070",
                "--unset",
            ])
            .current_dir(&repo)
            .output()
            .expect("should run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "unset: {stderr}");
        assert!(stderr.contains("7070 is not set"), "should warn: {stderr}");
        assert!(
            !stderr.contains("8080 is not set"),
            "8080 was set: {stderr}"
        );

        let content = std::fs::read_to_string(repo.join(".cplt.toml")).unwrap();
        assert!(
            !content.contains("8080"),
            "8080 should be removed: {content}"
        );
        assert!(content.contains("9090"), "9090 should stay: {content}");

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_config_set_repo_unset_all_absent_writes_nothing() {
        let repo = make_repo_dir("set-repo-unset-absent");
        let original = "# keep me\n[propose.allow]\nports = [ 8080 ]\n";
        std::fs::write(repo.join(".cplt.toml"), original).unwrap();

        let output = cplt_cmd()
            .args([
                "config",
                "set",
                "--repo",
                "allow.ports",
                "7070",
                "6060",
                "--unset",
            ])
            .current_dir(&repo)
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "unset: {stderr}");
        assert!(stderr.contains("7070 is not set"), "should warn: {stderr}");
        assert!(stderr.contains("6060 is not set"), "should warn: {stderr}");
        assert!(
            !format!("{stdout}{stderr}").contains("removed from"),
            "no removal: {stdout}{stderr}"
        );
        assert_eq!(
            std::fs::read_to_string(repo.join(".cplt.toml")).unwrap(),
            original
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_config_set_repo_port_array() {
        let repo = make_repo_dir("set-repo-ports");

        let output = cplt_cmd()
            .args(["config", "set", "--repo", "allow.ports", "8080"])
            .current_dir(&repo)
            .output()
            .expect("should run");

        assert!(
            output.status.success(),
            "port set: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let content = std::fs::read_to_string(repo.join(".cplt.toml")).unwrap();
        assert!(content.contains("8080"), "should have port: {content}");

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_config_set_repo_idempotent_no_duplicates() {
        let repo = make_repo_dir("set-repo-idem");

        // Set same value twice
        for _ in 0..2 {
            cplt_cmd()
                .args(["config", "set", "--repo", "allow.read", "~/.gradle"])
                .current_dir(&repo)
                .output()
                .expect("should run");
        }

        let content = std::fs::read_to_string(repo.join(".cplt.toml")).unwrap();
        let count = content.matches("~/.gradle").count();
        assert_eq!(count, 1, "should not duplicate: {content}");

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_config_set_repo_proxy_private_domains() {
        let repo = make_repo_dir("set-repo-proxy");

        let output = cplt_cmd()
            .args([
                "config",
                "set",
                "--repo",
                "proxy.allow_private_domains",
                "intern.nav.no",
            ])
            .current_dir(&repo)
            .output()
            .expect("should run");

        assert!(
            output.status.success(),
            "proxy domain: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let content = std::fs::read_to_string(repo.join(".cplt.toml")).unwrap();
        assert!(
            content.contains("[propose.proxy]"),
            "should have [propose.proxy]: {content}"
        );
        assert!(
            content.contains("intern.nav.no"),
            "should have domain: {content}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_config_set_repo_deny_env() {
        let repo = make_repo_dir("set-repo-deny-env");

        let output = cplt_cmd()
            .args(["config", "set", "--repo", "deny.env", "VAULT_TOKEN"])
            .current_dir(&repo)
            .output()
            .expect("should run");

        assert!(
            output.status.success(),
            "deny.env: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let content = std::fs::read_to_string(repo.join(".cplt.toml")).unwrap();
        assert!(content.contains("[deny]"), "should have [deny]: {content}");
        assert!(
            content.contains("\"VAULT_TOKEN\""),
            "should have env var: {content}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_config_explain_all_lists_keys() {
        let output = cplt_cmd()
            .args(["config", "explain"])
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("sandbox.quiet"),
            "should list sandbox.quiet"
        );
        assert!(
            stdout.contains("proxy.enabled"),
            "should list proxy.enabled"
        );
        assert!(stdout.contains("sandbox"), "should have section headers");
    }

    #[test]
    fn e2e_config_explain_single_key() {
        let output = cplt_cmd()
            .args(["config", "explain", "sandbox.quiet"])
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("sandbox.quiet"), "should show key name");
        assert!(stdout.contains("bool"), "should show type");
        assert!(
            stdout.contains("cplt config set"),
            "should show set command"
        );
    }

    #[test]
    fn e2e_config_explain_invalid_key() {
        let output = cplt_cmd()
            .args(["config", "explain", "sandbox.queit"])
            .output()
            .expect("should run");

        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("quiet"), "should suggest quiet: {stderr}");
    }

    // --- Update tests ---

    #[test]
    fn e2e_update_help() {
        let output = cplt_cmd()
            .args(["update", "--help"])
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("--check"), "should have --check flag");
        assert!(stdout.contains("--force"), "should have --force flag");
        assert!(stdout.contains("SHA256"), "should mention SHA256: {stdout}");
    }

    /// This test hits the real GitHub API — keep it in the normal suite
    /// since --check is read-only and fast.
    #[test]
    fn e2e_update_check_runs() {
        let output = cplt_cmd()
            .args(["update", "--check"])
            .output()
            .expect("should run");

        let stderr = String::from_utf8_lossy(&output.stderr);

        // Rate limiting is expected in CI (shared runner IPs) — skip assertions
        if stderr.contains("rate limit") {
            eprintln!("Skipping: GitHub API rate limit hit");
            return;
        }
        // GitHub outages are not this test's subject (#1081): skip on a 5xx
        // or a connection failure, and say which.
        let outage = stderr.contains("Cannot reach GitHub")
            || (500..600).any(|c| stderr.contains(&format!("returned error: {c}")));
        if outage {
            eprintln!("Skipping: GitHub unreachable or returned 5xx: {stderr}");
            return;
        }

        assert!(
            output.status.success(),
            "update --check should succeed: {stderr}"
        );
        // Should mention either "up to date", "available", "dev build", or "same date"
        assert!(
            stderr.contains("up to date")
                || stderr.contains("Update available")
                || stderr.contains("dev build")
                || stderr.contains("Same date"),
            "should report version status: {stderr}"
        );
    }

    // --- Copilot flag forwarding tests ---

    /// Create a fake copilot script that prints its argv (one per line) and exits.
    ///
    /// Returns a `tempfile::TempDir` (under the Cargo target directory, exec-allowed) that
    /// auto-deletes on drop, including on panic.
    fn create_fake_copilot_argv() -> tempfile::TempDir {
        let dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-fake-copilot-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create fake copilot dir");
        let script = dir.path().join("copilot");
        // Print each argument on its own line, prefixed with "ARG:" for easy grep
        std::fs::write(
            &script,
            "#!/bin/sh\nfor arg in \"$@\"; do echo \"ARG:$arg\"; done\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    }

    /// Run cplt with fake copilot that prints args, return (stdout, stderr).
    fn run_fake_copilot_argv(cplt_args: &[&str]) -> (String, String) {
        let fake_dir = create_fake_copilot_argv();
        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.path().display());

        let output = cplt_cmd()
            .args(["--yes", "--no-validate"])
            .args(cplt_args)
            .current_dir(project_dir())
            .env("PATH", &new_path)
            .output()
            .expect("binary should run");

        (
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    }

    fn extract_args(stdout: &str) -> Vec<&str> {
        stdout
            .lines()
            .filter_map(|l| l.strip_prefix("ARG:"))
            .collect()
    }

    #[test]
    fn e2e_forward_resume_interactive() {
        require_sandbox!();
        let (stdout, stderr) = run_fake_copilot_argv(&["--resume"]);
        let args = extract_args(&stdout);
        assert!(
            args.contains(&"--no-auto-update"),
            "should inject --no-auto-update: {args:?}\nstderr: {stderr}"
        );
        assert!(
            args.contains(&"--resume"),
            "should forward --resume: {args:?}\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_forward_resume_with_name() {
        require_sandbox!();
        let (stdout, stderr) = run_fake_copilot_argv(&["--resume=my-task"]);
        let args = extract_args(&stdout);
        assert!(
            args.contains(&"--resume=my-task"),
            "should forward --resume=my-task: {args:?}\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_forward_continue() {
        require_sandbox!();
        let (stdout, stderr) = run_fake_copilot_argv(&["--continue"]);
        let args = extract_args(&stdout);
        assert!(
            args.contains(&"--continue"),
            "should forward --continue: {args:?}\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_forward_remote() {
        require_sandbox!();
        let (stdout, stderr) = run_fake_copilot_argv(&["--remote"]);
        let args = extract_args(&stdout);
        assert!(
            args.contains(&"--remote"),
            "should forward --remote: {args:?}\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_forward_name() {
        require_sandbox!();
        let (stdout, stderr) = run_fake_copilot_argv(&["--name", "my-refactor"]);
        let args = extract_args(&stdout);
        assert!(
            args.contains(&"--name"),
            "should forward --name: {args:?}\nstderr: {stderr}"
        );
        assert!(
            args.contains(&"my-refactor"),
            "should forward session name: {args:?}\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_forward_combined_with_passthrough() {
        require_sandbox!();
        let (stdout, stderr) =
            run_fake_copilot_argv(&["--remote", "--name", "task", "--", "-p", "fix tests"]);
        let args = extract_args(&stdout);
        assert!(
            args.contains(&"--remote"),
            "should forward --remote: {args:?}\nstderr: {stderr}"
        );
        assert!(
            args.contains(&"--name"),
            "should forward --name: {args:?}\nstderr: {stderr}"
        );
        assert!(
            args.contains(&"-p"),
            "should pass through -p: {args:?}\nstderr: {stderr}"
        );
        assert!(
            args.contains(&"fix tests"),
            "should pass through prompt: {args:?}\nstderr: {stderr}"
        );
    }

    // ============================================================
    // Trust model e2e tests
    // ============================================================

    /// Create a git repo with a committed .cplt.toml and an isolated config dir.
    /// Returns (repo_dir, config_file_path).
    fn make_trust_repo(label: &str, cplt_toml_content: &str) -> (PathBuf, PathBuf) {
        let id = next_id();
        // In a parent of its own: the propose/link tests create sibling
        // repositories beside it (`e2e-model`, `e2e-claim`, ...), and in the
        // shared temp dir every concurrent test's repo was a sibling too.
        let repo = std::env::temp_dir()
            .join(format!(".cplt-e2e-trust-{label}-{id}"))
            .join("repo");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
        std::fs::create_dir_all(&repo).unwrap();

        // Init git repo and commit .cplt.toml
        git_cmd(&repo).args(["init", "--quiet"]).output().unwrap();
        git_cmd(&repo)
            .args(["config", "user.email", "test@test.com"])
            .output()
            .unwrap();
        git_cmd(&repo)
            .args(["config", "user.name", "Test"])
            .output()
            .unwrap();

        std::fs::write(repo.join(".cplt.toml"), cplt_toml_content).unwrap();
        git_cmd(&repo).args(["add", ".cplt.toml"]).output().unwrap();
        git_cmd(&repo)
            .args([
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-m",
                "init",
                "--quiet",
            ])
            .output()
            .unwrap();

        // Isolated config dir (no interference from user's real config).
        // Deliberately NOT inside the repo: cplt refuses a CPLT_CONFIG the
        // project controls (issue #261).
        //
        // Wiped first: the path is deterministic, and it holds the trust store
        // (`<parent of CPLT_CONFIG>/trust/`) keyed on the equally deterministic
        // repo path. A store left behind by an earlier run made this repo start
        // out *approved*, so "before accept, should be pending" failed
        // intermittently — intermittently because `id` depends on how many
        // other tests ran first.
        let config_dir = std::env::temp_dir().join(format!(".cplt-e2e-trust-cfg-{label}-{id}"));
        let _ = std::fs::remove_dir_all(&config_dir);
        std::fs::create_dir_all(&config_dir).unwrap();
        let config_file = config_dir.join("config.toml");
        std::fs::write(&config_file, "").unwrap();

        (repo, config_file)
    }

    /// Build a Command for the cplt binary with trust-related env vars cleared.
    /// Trust tests must not inherit __CPLT_TRUST_LOCKED from a parent sandbox.
    fn trust_cmd(repo: &Path, config_file: &Path) -> Command {
        let mut cmd = cplt_cmd();
        cmd.current_dir(repo)
            .env("CPLT_CONFIG", config_file.to_str().unwrap())
            .env_remove("__CPLT_TRUST_LOCKED");
        cmd
    }

    /// #1102: an IP alias in `propose.proxy.allow_private_domains` is refused
    /// at approval, not accepted and then dropped at launch.
    #[test]
    fn e2e_trust_accept_refuses_ip_alias_private_domain() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo(
            "ip-alias",
            "[propose.proxy]\nallow_private_domains = [\"intern.nav.no\", \"10.1\"]\n",
        );
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{out:?}");
        assert!(
            stderr.contains("\"10.1\"") && stderr.contains("cannot be approved"),
            "{stderr}"
        );
    }

    /// #1110: an IP alias in private domains does not block approving another key.
    #[test]
    fn e2e_trust_accept_other_key_despite_ip_alias_private_domain() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo(
            "ip-alias-partial",
            "[propose]\nallow_localhost_any = true\n[propose.proxy]\nallow_private_domains = [\"10.1\"]\n",
        );
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "allow_localhost_any"])
            .output()
            .expect("accept");
        assert!(out.status.success(), "{out:?}");
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "proxy.allow_private_domains"])
            .output()
            .expect("accept");
        assert!(!out.status.success(), "{out:?}");
    }

    /// #1091 (Fable on #1124): approving `proxy.allow_private_domains` says the
    /// domains are also browser-opener hosts, and a launch names the
    /// teammate's list once per list: silent on the second launch, again once
    /// the approved list changes.
    #[test]
    #[cfg(target_os = "macos")]
    fn e2e_opener_discloses_a_repo_list_once_per_list() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo(
            "opener-disclose",
            "[propose.proxy]\nallow_private_domains = [\"intern.nav.no\"]\n",
        );
        let accept = |repo: &Path| {
            let out = trust_cmd(repo, &config_file)
                .args(["trust", "accept", "--all"])
                .output()
                .expect("accept");
            assert!(out.status.success(), "{out:?}");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let stdout = accept(&repo);
        assert!(
            stdout.contains("hosts cplt may open in your browser"),
            "{stdout}"
        );
        let launch = || {
            let out = trust_cmd(&repo, &config_file)
                .args([
                    "--yes",
                    "--no-validate",
                    "--quiet",
                    "--agent",
                    "shell",
                    "--",
                    "-c",
                    "true",
                ])
                .output()
                .expect("launch");
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let line = "open https links on these domains";
        let first = launch();
        assert!(
            first.contains(line) && first.contains("intern.nav.no (from .cplt.toml)"),
            "first launch must disclose, even with --quiet: {first}"
        );
        let second = launch();
        assert!(!second.contains(line), "same list twice: {second}");
        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose.proxy]\nallow_private_domains = [\"intern.nav.no\", \"ansatt.nav.no\"]\n",
        )
        .unwrap();
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qam", "more"])
            .output()
            .unwrap();
        accept(&repo);
        let third = launch();
        assert!(
            third.contains(line)
                && third.contains("ansatt.nav.no, intern.nav.no (from .cplt.toml)"),
            "a changed list must disclose again: {third}"
        );
    }

    /// #635: `trust show --json`, `config show` and the launch agree on every
    /// state, because all three read the launch gate's rule. The changed case
    /// keeps the same keys with a new value: `config show` used to judge by key
    /// names and called that "approved" while the launch granted nothing.
    #[test]
    fn e2e_trust_show_json_config_show_and_launch_agree() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo(
            "show-json",
            "[propose]\nallow_localhost_any = true\n[propose.allow]\nports = [5432]\n",
        );
        let json = || -> serde_json::Value {
            let out = trust_cmd(&repo, &config_file)
                .args(["trust", "show", "--json"])
                .output()
                .expect("run trust show --json");
            assert!(out.status.success(), "{out:?}");
            serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
                panic!(
                    "stdout is not JSON ({e}): {}",
                    String::from_utf8_lossy(&out.stdout)
                )
            })
        };
        let config_show = || {
            let out = trust_cmd(&repo, &config_file)
                .args(["config", "show"])
                .output()
                .expect("run config show");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        // The keys the launch reports as unapproved: one `○ key` line each.
        let launch_unapproved = || -> Vec<String> {
            let out = trust_cmd(&repo, &config_file)
                .args([
                    "--agent",
                    "shell",
                    "--yes",
                    "--no-validate",
                    "--",
                    "-c",
                    "true",
                ])
                .output()
                .expect("launch");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "launch failed: {stderr}");
            let mut keys: Vec<String> = stderr
                .lines()
                .filter_map(|l| l.trim_start().strip_prefix("○ "))
                .map(|l| l.split(':').next().unwrap_or(l).trim().to_string())
                .collect();
            keys.sort();
            keys
        };
        let json_unapproved = |v: &serde_json::Value| -> Vec<String> {
            let mut keys: Vec<String> = v["proposed"]
                .as_array()
                .expect("proposed")
                .iter()
                .filter(|p| p["approved"] == false)
                .map(|p| p["key"].as_str().expect("key").to_string())
                .collect();
            keys.sort();
            keys
        };
        let commit = |content: &str| {
            std::fs::write(repo.join(".cplt.toml"), content).expect("write");
            git_cmd(&repo)
                .args(["-c", "commit.gpgSign=false", "commit", "-qam", "change"])
                .output()
                .expect("commit");
        };

        // Not trusted at all.
        let v = json();
        assert_eq!(v["version"], 1);
        assert_eq!(v["state"], "pending", "{v}");
        assert_eq!(v["command"], "cplt trust accept", "{v}");
        let p0 = &v["proposed"][0];
        assert_eq!(p0["key"], "allow_localhost_any", "{v}");
        assert!(
            p0["effect"]
                .as_str()
                .is_some_and(|e| e.contains("any local listener")),
            "{v}"
        );
        assert_eq!(v["proposed"][1]["detail"], "[5432]", "{v}");
        assert_eq!(json_unapproved(&v), launch_unapproved());
        assert!(config_show().contains("(pending approval)"));

        // Trusted.
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept");
        assert!(out.status.success(), "{out:?}");
        let v = json();
        assert_eq!(v["state"], "approved", "{v}");
        assert_eq!(v["command"], serde_json::Value::Null, "{v}");
        assert!(json_unapproved(&v).is_empty());
        assert_eq!(json_unapproved(&v), launch_unapproved());
        let shown = config_show();
        assert!(
            shown.contains("(approved)") && !shown.contains("pending"),
            "{shown}"
        );

        // Changed: same keys, new value.
        commit("[propose]\nallow_localhost_any = true\n[propose.allow]\nports = [6543]\n");
        let v = json();
        assert_eq!(v["state"], "changed", "{v}");
        assert_eq!(v["command"], "cplt trust accept", "{v}");
        // Only the changed key is pending; the unchanged one stays approved (#1002).
        assert_eq!(json_unapproved(&v), ["allow.ports"]);
        assert_eq!(json_unapproved(&v), launch_unapproved());
        let shown = config_show();
        assert!(
            shown.contains("(pending approval)"),
            "config show must not call a changed proposal approved:\n{shown}"
        );

        // No .cplt.toml.
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "rm", "-q", ".cplt.toml"])
            .output()
            .expect("git rm");
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qm", "rm"])
            .output()
            .expect("commit");
        let v = json();
        assert_eq!(v["state"], "none", "{v}");
        assert_eq!(v["proposed"], serde_json::json!([]), "{v}");
        assert!(launch_unapproved().is_empty());

        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(config_file.parent().expect("cfg dir"));
    }

    /// A file that only turns guards on proposes nothing to approve, but the
    /// launch applies the guards, so `config show` must list them as applied.
    #[test]
    fn e2e_config_show_lists_tighten_only_guards() {
        let (repo, config_file) = make_trust_repo(
            "guards-only",
            "[propose]\ngh_guard = true\ngit_push_prevention = true\n",
        );
        let out = trust_cmd(&repo, &config_file)
            .args(["config", "show"])
            .output()
            .expect("run config show");
        let shown = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{shown}");
        assert!(shown.contains("[guards] (applied)"), "{shown}");
        for key in ["gh_guard", "git_push_prevention"] {
            assert!(
                shown
                    .lines()
                    .any(|l| l.contains(key) && l.trim_end().ends_with("= true")),
                "{key} missing:\n{shown}"
            );
        }
        assert!(!shown.contains("pending"), "{shown}");

        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(config_file.parent().expect("cfg dir"));
    }

    /// #981: `cplt link --propose` links, then records the identity in
    /// `[propose] repos`, keeping what the file already said and never
    /// listing an identity twice. A plain link only prints the hint.
    #[test]
    fn e2e_link_propose_adds_identity_to_cplt_toml() {
        let project = temp_repo("navikt/e2e-prop-a");
        let lib = temp_repo("navikt/e2e-prop-b");
        let cfg = tempfile::tempdir().unwrap();
        let config_file = cfg.path().join("config.toml");
        let toml = project.path().join(".cplt.toml");
        std::fs::write(&toml, "# keep me\n[deny]\ngh_guard = true\n").unwrap();
        let link = |extra: &[&str]| {
            let mut args = vec!["link", "navikt/e2e-prop-b", lib.path().to_str().unwrap()];
            args.extend_from_slice(extra);
            let out = trust_cmd(project.path(), &config_file)
                .args(&args)
                .output()
                .expect("link runs");
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "{err}");
            err
        };

        let err = link(&[]);
        assert!(
            err.contains("cplt link --propose navikt/e2e-prop-b <dir>"),
            "the hint names a placeholder, never this machine's path: {err}"
        );
        assert!(!std::fs::read_to_string(&toml).unwrap().contains("repos"));

        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&toml, std::fs::Permissions::from_mode(0o640)).unwrap();
        let err = link(&["--propose"]);
        assert!(err.contains("Commit it"), "{err}");
        let mode = std::fs::metadata(&toml).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o640, "the rewrite keeps the file's mode");
        assert!(!err.contains("approve them again"), "{err}");
        link(&["--propose"]);
        // Same identity in another case: not a second entry.
        let out = trust_cmd(project.path(), &config_file)
            .args([
                "link",
                "Navikt/E2E-Prop-B",
                lib.path().to_str().unwrap(),
                "--propose",
            ])
            .output()
            .expect("link runs");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("already in [propose] repos"), "{err}");
        let text = std::fs::read_to_string(&toml).unwrap();
        assert!(
            text.starts_with("# keep me\n[deny]\ngh_guard = true\n"),
            "{text}"
        );
        assert_eq!(text.matches("navikt/e2e-prop-b").count(), 1, "{text}");
        assert!(
            text.contains("[propose]\nrepos = [\"navikt/e2e-prop-b\"]"),
            "{text}"
        );
    }

    /// #1004: the share hint never carries a local path, and is omitted for
    /// a repository the file already proposes.
    #[test]
    fn e2e_link_hint_has_no_path_and_skips_proposed_repo() {
        let project = temp_repo("navikt/e2e-prop-g");
        let lib = temp_repo("navikt/e2e-prop-h");
        let cfg = tempfile::tempdir().unwrap();
        let config_file = cfg.path().join("config.toml");
        let link = || {
            let out = trust_cmd(project.path(), &config_file)
                .args(["link", "navikt/e2e-prop-h", lib.path().to_str().unwrap()])
                .output()
                .expect("link runs");
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "{err}");
            err
        };
        let err = link();
        let hint = err
            .lines()
            .find(|l| l.contains("Share it with the team"))
            .unwrap_or_else(|| panic!("{err}"));
        assert!(!hint.contains(&lib.path().display().to_string()), "{hint}");

        std::fs::write(
            project.path().join(".cplt.toml"),
            "[propose]\nrepos = [\"navikt/e2e-prop-h\"]\n",
        )
        .unwrap();
        let err = link();
        assert!(!err.contains("Share it with the team"), "{err}");
    }

    /// #994: with other keys proposed, the author is told to approve again.
    /// An edit that would break the schema or the 64 KiB limit is refused,
    /// the file is untouched, the link stays, and the exit is non-zero.
    #[test]
    fn e2e_link_propose_reapproval_hint_and_validation() {
        let project = temp_repo("navikt/e2e-prop-e");
        let lib = temp_repo("navikt/e2e-prop-f");
        let cfg = tempfile::tempdir().unwrap();
        let config_file = cfg.path().join("config.toml");
        let toml = project.path().join(".cplt.toml");
        let link = || {
            trust_cmd(project.path(), &config_file)
                .args([
                    "link",
                    "navikt/e2e-prop-f",
                    lib.path().to_str().unwrap(),
                    "--propose",
                ])
                .output()
                .expect("link runs")
        };

        std::fs::write(&toml, "[propose]\nallow_docker = true\n").unwrap();
        let out = link();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{err}");
        assert!(
            err.contains("approve them again: cplt trust accept --all"),
            "{err}"
        );

        // Just under the limit; the added entry pushes it over.
        let pad = "#".repeat(64 * 1024 - 40);
        let near = format!("{pad}\n[deny]\ngh_guard = true\n");
        assert!(near.len() < 64 * 1024);
        std::fs::write(&toml, &near).unwrap();
        let out = link();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "oversized edit accepted: {err}");
        assert!(err.contains("maximum size"), "{err}");
        assert_eq!(std::fs::read_to_string(&toml).unwrap(), near);
        let local = trust_cmd(project.path(), &config_file)
            .args(["config", "get", "sandbox.repo_dirs"])
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&local.stdout)
                .contains(lib.path().file_name().unwrap().to_str().unwrap()),
            "the link stays: {}",
            String::from_utf8_lossy(&local.stderr)
        );
    }

    /// #981: `--propose` refuses a `.cplt.toml` that is a symlink or a FIFO,
    /// and writes nothing through it.
    #[test]
    fn e2e_link_propose_refuses_symlink_and_fifo() {
        let project = temp_repo("navikt/e2e-prop-c");
        let lib = temp_repo("navikt/e2e-prop-d");
        let cfg = tempfile::tempdir().unwrap();
        let config_file = cfg.path().join("config.toml");
        let outside = cfg.path().join("outside.toml");
        std::fs::write(&outside, "# outside\n").unwrap();
        let toml = project.path().join(".cplt.toml");
        let run = || {
            trust_cmd(project.path(), &config_file)
                .args([
                    "link",
                    "navikt/e2e-prop-d",
                    lib.path().to_str().unwrap(),
                    "--propose",
                ])
                .output()
                .expect("link runs")
        };

        std::os::unix::fs::symlink(&outside, &toml).unwrap();
        let out = run();
        assert!(!out.status.success(), "symlink accepted");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "# outside\n");
        assert!(
            std::fs::symlink_metadata(&toml)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let local = trust_cmd(project.path(), &config_file)
            .args(["config", "get", "sandbox.repo_dirs"])
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&local.stdout)
                .contains(lib.path().file_name().unwrap().to_str().unwrap()),
            "the link survives the refused edit: {}",
            String::from_utf8_lossy(&local.stderr)
        );

        std::fs::remove_file(&toml).unwrap();
        let fifo = std::ffi::CString::new(toml.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        let out = run();
        assert!(!out.status.success(), "fifo accepted");
        assert!(
            !std::fs::read_to_string(&outside)
                .unwrap()
                .contains("e2e-prop-d")
        );
    }

    /// #491, the whole loop: a repository proposes another repository by name,
    /// approving resolves and links it, and revoking removes exactly what the
    /// approval created — never a root the user added themselves.
    ///
    /// The last part is the one worth a test: the launch reads
    /// `sandbox.repo_dirs` and never consults the trust store, so without the
    /// recorded provenance `repos` would be the only proposal whose grant
    /// outlives its own revocation.
    #[test]
    fn e2e_propose_repos_links_on_approval_and_unlinks_on_revoke() {
        let (repo, config_file) = make_trust_repo(
            "propose-repos",
            "[propose]\nrepos = [\"navikt/e2e-model\"]\n",
        );
        // The proposed repository, beside the launch one.
        // The fixture directories are stable per label, so a previous run's
        // trust entry would make this one skip the work it is testing.
        let _ = std::fs::remove_dir_all(config_file.parent().expect("cfg dir").join("trust"));
        let parent = repo.parent().expect("parent").to_path_buf();
        let model = parent.join("e2e-model");
        let _ = std::fs::remove_dir_all(&model);
        std::fs::create_dir_all(&model).expect("mkdir");
        for args in [
            vec!["init", "--quiet"],
            vec![
                "remote",
                "add",
                "origin",
                "git@github.com:navikt/e2e-model.git",
            ],
        ] {
            let out = git_cmd(&model).args(&args).output().expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
        }
        // And one the user links by hand, which revoking must not touch.
        let mine = parent.join("e2e-mine");
        let _ = std::fs::remove_dir_all(&mine);
        std::fs::create_dir_all(&mine).expect("mkdir");
        for args in [
            vec!["init", "--quiet"],
            vec![
                "remote",
                "add",
                "origin",
                "git@github.com:navikt/e2e-mine.git",
            ],
        ] {
            let out = git_cmd(&mine).args(&args).output().expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
        }
        let out = trust_cmd(&repo, &config_file)
            .args(["link", "navikt/e2e-mine"])
            .output()
            .expect("link runs");
        assert!(
            out.status.success(),
            "hand link failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let roots = |label: &str| {
            let out = trust_cmd(&repo, &config_file)
                .args(["config", "get", "sandbox.repo_dirs"])
                .output()
                .unwrap_or_else(|e| panic!("{label}: {e}"));
            String::from_utf8_lossy(&out.stdout).into_owned()
        };

        assert!(
            !roots("before").contains("e2e-model"),
            "an unapproved proposal grants nothing"
        );

        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "repos"])
            .output()
            .expect("accept runs");
        assert!(
            out.status.success(),
            "accept failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let after = roots("after accept");
        assert!(after.contains("e2e-model"), "approval links it: {after}");
        assert!(after.contains("e2e-mine"), "and leaves mine alone: {after}");

        // #983: a second approval must not call the first approval's root the
        // user's, since revoke removes it.
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "repos"])
            .output()
            .expect("accept runs");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("e2e-model")
                && stdout.contains("already linked by an earlier approval"),
            "{stdout}"
        );
        assert!(!stdout.contains("left as yours"), "{stdout}");

        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "revoke", "repos"])
            .output()
            .expect("revoke runs");
        assert!(
            out.status.success(),
            "revoke failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let after = roots("after revoke");
        assert!(
            !after.contains("e2e-model"),
            "revoking must remove the grant it made, not only the approval: {after}"
        );
        assert!(
            after.contains("e2e-mine"),
            "and must not remove a root the user added: {after}"
        );

        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&model);
        let _ = std::fs::remove_dir_all(&mine);
    }

    /// One approval covers every worktree (#516), so `trust revoke repos` from
    /// a second worktree must withdraw the root that `trust accept` wrote into
    /// the main checkout's local config, not only delete the approval.
    #[test]
    fn e2e_revoke_repos_from_a_worktree_unlinks_in_the_main_checkout() {
        let (repo, config_file) = make_trust_repo(
            "revoke-from-worktree",
            "[propose]\nrepos = [\"navikt/e2e-model\"]\n",
        );
        let parent = repo.parent().expect("parent").to_path_buf();
        // With an origin, so every worktree shares one trust entry (#516).
        let out = git_cmd(&repo)
            .args([
                "remote",
                "add",
                "origin",
                "https://github.com/navikt/e2e-wt",
            ])
            .output()
            .expect("git runs");
        assert!(out.status.success(), "remote add failed");
        let model = parent.join("e2e-model");
        std::fs::create_dir_all(&model).expect("mkdir");
        for args in [
            vec!["init", "--quiet"],
            vec![
                "remote",
                "add",
                "origin",
                "git@github.com:navikt/e2e-model.git",
            ],
        ] {
            let out = git_cmd(&model).args(&args).output().expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
        }
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "repos"])
            .output()
            .expect("accept runs");
        assert!(
            out.status.success(),
            "accept failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let roots = || {
            let out = trust_cmd(&repo, &config_file)
                .args(["config", "get", "sandbox.repo_dirs"])
                .output()
                .expect("config get runs");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert!(roots().contains("e2e-model"), "approval links it");

        let wt = parent.join("wt");
        let out = git_cmd(&repo)
            .args(["worktree", "add", "--quiet", "-b", "b2"])
            .arg(&wt)
            .output()
            .expect("git runs");
        assert!(out.status.success(), "worktree add failed");
        // The same root linked by hand in the worktree is the user's own grant.
        let out = trust_cmd(&wt, &config_file)
            .args(["link", "navikt/e2e-model"])
            .output()
            .expect("link runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = trust_cmd(&wt, &config_file)
            .args(["trust", "revoke", "repos"])
            .output()
            .expect("revoke runs");
        assert!(
            out.status.success(),
            "revoke failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let after = roots();
        assert!(
            !after.contains("e2e-model"),
            "revoking from a worktree must remove the grant in the main checkout: {after}"
        );
        let out = trust_cmd(&wt, &config_file)
            .args(["config", "get", "sandbox.repo_dirs"])
            .output()
            .expect("config get runs");
        let mine = String::from_utf8_lossy(&out.stdout);
        assert!(
            mine.contains("e2e-model"),
            "and must leave the worktree's hand-linked root alone: {mine}"
        );

        let _ = std::fs::remove_dir_all(&parent);
    }

    /// The trust file is keyed by origin, which any clone can claim. A
    /// different repository naming the same origin must not be able to revoke
    /// the approval granted in the real one.
    #[test]
    fn e2e_revoke_from_a_different_repository_with_the_same_origin_is_refused() {
        let toml = "[propose]\nallow_localhost_any = true\n";
        let (repo, config_file) = make_trust_repo("revoke-foreign", toml);
        let other = repo.parent().expect("parent").join("other");
        std::fs::create_dir_all(&other).expect("mkdir");
        std::fs::write(other.join(".cplt.toml"), toml).expect("write");
        for (dir, args) in [
            (
                &repo,
                vec![
                    "remote",
                    "add",
                    "origin",
                    "https://github.com/navikt/e2e-foreign",
                ],
            ),
            (&other, vec!["init", "--quiet"]),
            (
                &other,
                vec![
                    "remote",
                    "add",
                    "origin",
                    "https://github.com/navikt/e2e-foreign",
                ],
            ),
            (&other, vec!["add", ".cplt.toml"]),
            (
                &other,
                vec![
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@e",
                    "-c",
                    "commit.gpgSign=false",
                    "commit",
                    "--quiet",
                    "-m",
                    "x",
                ],
            ),
        ] {
            let out = git_cmd(dir).args(&args).output().expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
        }
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let out = trust_cmd(&other, &config_file)
            .args(["trust", "revoke", "--all"])
            .output()
            .expect("revoke runs");
        assert!(
            !out.status.success(),
            "a foreign clone revoked the approval"
        );

        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "show", "--json"])
            .output()
            .expect("show runs");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(v["state"], "approved", "approval survives: {v}");

        let _ = std::fs::remove_dir_all(repo.parent().expect("parent"));
    }

    /// A checkout whose `.git` pointer git does not confirm (here a separate
    /// git dir outside the checkout) has no repository identity. An approval
    /// recorded there with a git dir no longer matches, and one
    /// `cplt trust accept` at the same path must rebind it.
    #[test]
    fn e2e_reaccept_rebinds_an_approval_whose_git_dir_no_longer_verifies() {
        let (repo, config_file) = make_trust_repo("rebind", "");
        let parent = repo.parent().expect("parent").to_path_buf();
        let sep = parent.join("sep");
        let gitdir = parent.join("sep-git");
        let out = git_cmd(&parent)
            .arg("init")
            .arg("--quiet")
            .arg(format!("--separate-git-dir={}", gitdir.display()))
            .arg(&sep)
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::write(
            sep.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\n",
        )
        .unwrap();
        for args in [
            vec![
                "remote",
                "add",
                "origin",
                "https://github.com/navikt/e2e-rebind",
            ],
            vec!["add", ".cplt.toml"],
            vec![
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "-c",
                "commit.gpgSign=false",
                "commit",
                "--quiet",
                "-m",
                "x",
            ],
        ] {
            let out = git_cmd(&sep).args(&args).output().expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
        }
        let accept = || {
            trust_cmd(&sep, &config_file)
                .args(["trust", "accept", "--all"])
                .output()
                .expect("accept runs")
        };
        let out = accept();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // What an earlier cplt recorded: the git dir behind the pointer.
        let trust_dir = config_file.parent().unwrap().join("trust");
        let file = std::fs::read_dir(&trust_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|x| x == "toml"))
            .expect("trust file");
        let text = std::fs::read_to_string(&file).unwrap();
        let canon = std::fs::canonicalize(&gitdir).unwrap();
        let text = text.replace(
            "git_dir = \"\"",
            &format!("git_dir = {:?}", canon.display().to_string()),
        );
        assert!(
            text.contains("sep-git"),
            "fixture recorded the git dir: {text}"
        );
        std::fs::write(&file, text).unwrap();

        let approved = || {
            let out = trust_cmd(&sep, &config_file)
                .args(["trust", "show", "--json"])
                .output()
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&out.stdout).expect("json")["state"]
                == "approved"
        };
        assert!(!approved(), "an unverified git dir must not match");
        let out = accept();
        assert!(
            out.status.success(),
            "one accept at the same path must rebind: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(approved(), "and the approval applies again");

        let _ = std::fs::remove_dir_all(&parent);
    }

    /// A repository with an origin, a sibling `e2e-model` and a worktree `wt`,
    /// for the revoke-scope tests.
    fn revoke_scope_fixture(label: &str) -> (PathBuf, PathBuf, PathBuf) {
        let (repo, config_file) =
            make_trust_repo(label, "[propose]\nrepos = [\"navikt/e2e-model\"]\n");
        let parent = repo.parent().expect("parent").to_path_buf();
        let model = parent.join("e2e-model");
        std::fs::create_dir_all(&model).expect("mkdir");
        for (dir, args) in [
            (
                &repo,
                vec![
                    "remote",
                    "add",
                    "origin",
                    "https://github.com/navikt/e2e-scope",
                ],
            ),
            (&model, vec!["init", "--quiet"]),
            (
                &model,
                vec![
                    "remote",
                    "add",
                    "origin",
                    "git@github.com:navikt/e2e-model.git",
                ],
            ),
        ] {
            let out = git_cmd(dir).args(&args).output().expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
        }
        let wt = parent.join("wt");
        let out = git_cmd(&repo)
            .args(["worktree", "add", "--quiet", "-b", "b2"])
            .arg(&wt)
            .output()
            .expect("git runs");
        assert!(out.status.success(), "worktree add failed");
        (repo, wt, config_file)
    }

    fn run_ok(dir: &Path, config_file: &Path, args: &[&str]) -> String {
        let out = trust_cmd(dir, config_file)
            .args(args)
            .output()
            .expect("runs");
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    fn roots_in(dir: &Path, config_file: &Path) -> String {
        run_ok(dir, config_file, &["config", "get", "sandbox.repo_dirs"])
    }

    /// The same-path exception in `trust accept` is for the checkout that
    /// approved. A different repository placed where a removed worktree stood
    /// must not take over the live repository's approval.
    #[test]
    fn e2e_accept_at_a_removed_worktree_path_by_another_repository_is_refused() {
        let toml = "[propose]\nallow_localhost_any = true\n";
        let (repo, config_file) = make_trust_repo("samepath", toml);
        let wt = repo.parent().unwrap().join("wt");
        for args in [
            vec![
                "remote",
                "add",
                "origin",
                "https://github.com/navikt/e2e-samepath",
            ],
            vec![
                "worktree",
                "add",
                "--quiet",
                "-b",
                "b2",
                wt.to_str().unwrap(),
            ],
        ] {
            let out = git_cmd(&repo).args(&args).output().expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
        }
        run_ok(&wt, &config_file, &["trust", "accept", "--all"]);
        let out = git_cmd(&repo)
            .args(["worktree", "remove", "--force", wt.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(out.status.success(), "worktree remove failed");
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(wt.join(".cplt.toml"), toml).unwrap();
        for args in [
            vec!["init", "--quiet"],
            vec![
                "remote",
                "add",
                "origin",
                "https://github.com/navikt/e2e-samepath",
            ],
            vec!["add", ".cplt.toml"],
            vec![
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "-c",
                "commit.gpgSign=false",
                "commit",
                "--quiet",
                "-m",
                "x",
            ],
        ] {
            let out = git_cmd(&wt).args(&args).output().expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
        }
        let out = trust_cmd(&wt, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "another repository took over the approval"
        );
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "show", "--json"])
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(v["state"], "approved", "the live repository keeps it: {v}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// The checkout that approved `repos` is gone: revoke removes the root from
    /// that checkout's local config and leaves the current checkout's
    /// hand-linked root alone.
    #[test]
    fn e2e_revoke_after_the_approving_worktree_is_removed_keeps_the_hand_link() {
        let (repo, wt, config_file) = revoke_scope_fixture("scope-gone");
        run_ok(&wt, &config_file, &["trust", "accept", "repos"]);
        run_ok(&repo, &config_file, &["link", "navikt/e2e-model"]);
        let out = git_cmd(&repo)
            .args(["worktree", "remove", "--force", wt.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(out.status.success(), "worktree remove failed");
        run_ok(&repo, &config_file, &["trust", "revoke", "repos"]);
        assert!(
            roots_in(&repo, &config_file).contains("e2e-model"),
            "the hand-linked root in the main checkout stays"
        );
        let out = git_cmd(&repo)
            .args(["worktree", "add", "--quiet"])
            .arg(&wt)
            .arg("b2")
            .output()
            .unwrap();
        assert!(out.status.success(), "worktree re-add failed");
        assert!(
            !roots_in(&wt, &config_file).contains("e2e-model"),
            "the approval's root is gone from the removed worktree's config"
        );
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// The recorded checkout path now resolves, through a symlink, to another
    /// checkout of the same repository. Revoke must edit the config recorded at
    /// approval time, not the one the link leads to.
    #[test]
    fn e2e_revoke_does_not_follow_a_redirected_checkout_path() {
        let (repo, wt, config_file) = revoke_scope_fixture("scope-redirect");
        run_ok(&wt, &config_file, &["trust", "accept", "repos"]);
        run_ok(&repo, &config_file, &["link", "navikt/e2e-model"]);
        let moved = wt.with_file_name("wt-moved");
        let out = git_cmd(&repo)
            .args(["worktree", "move"])
            .arg(&wt)
            .arg(&moved)
            .output()
            .unwrap();
        assert!(out.status.success(), "worktree move failed");
        std::os::unix::fs::symlink(&repo, &wt).unwrap();
        run_ok(&repo, &config_file, &["trust", "revoke", "repos"]);
        assert!(
            roots_in(&repo, &config_file).contains("e2e-model"),
            "the hand-linked root in the link's target stays"
        );
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// A local config that cannot be edited must not cost the record revoke
    /// needs to retry: revoke fails, and succeeds once the file is fixed.
    #[test]
    fn e2e_revoke_keeps_the_linked_record_when_unlinking_fails() {
        let (repo, _wt, config_file) = revoke_scope_fixture("scope-fail");
        run_ok(&repo, &config_file, &["trust", "accept", "repos"]);
        let local_dir = config_file.parent().unwrap().join("local");
        let file = std::fs::read_dir(&local_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| std::fs::read_to_string(p).is_ok_and(|t| t.contains("e2e-model")))
            .expect("local config");
        let good = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, format!("{good}\n[[[ not toml\n")).unwrap();
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "revoke", "--all"])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "revoke must fail while the root stays linked"
        );
        std::fs::write(&file, &good).unwrap();
        run_ok(&repo, &config_file, &["trust", "revoke", "--all"]);
        assert!(
            !roots_in(&repo, &config_file).contains("e2e-model"),
            "the retry removes the root"
        );
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// A trust file that exists but cannot be parsed is not "nothing to
    /// revoke": its approvals may still apply.
    #[test]
    fn e2e_revoke_fails_on_an_unreadable_trust_file() {
        let (repo, _wt, config_file) = revoke_scope_fixture("scope-badtrust");
        run_ok(&repo, &config_file, &["trust", "accept", "repos"]);
        let trust_dir = config_file.parent().unwrap().join("trust");
        let file = std::fs::read_dir(&trust_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|x| x == "toml"))
            .expect("trust file");
        std::fs::write(&file, "[[[ not toml\n").unwrap();
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "revoke", "--all"])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "an unreadable entry must not read as revoked"
        );
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// Unlinking fails and the cleared entry cannot be saved either: revoke
    /// must not claim it revoked anything.
    #[cfg(unix)]
    #[test]
    fn e2e_revoke_does_not_claim_success_when_the_entry_cannot_be_saved() {
        use std::os::unix::fs::PermissionsExt;
        let (repo, _wt, config_file) = revoke_scope_fixture("scope-nosave");
        run_ok(&repo, &config_file, &["trust", "accept", "repos"]);
        let cfg = config_file.parent().unwrap();
        let local = std::fs::read_dir(cfg.join("local"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| std::fs::read_to_string(p).is_ok_and(|t| t.contains("e2e-model")))
            .expect("local config");
        let good = std::fs::read_to_string(&local).unwrap();
        std::fs::write(&local, format!("{good}\n[[[ not toml\n")).unwrap();
        let trust_dir = cfg.join("trust");
        std::fs::set_permissions(&trust_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "revoke", "--all"])
            .output()
            .unwrap();
        std::fs::set_permissions(&trust_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stderr}");
        assert!(
            !stderr.contains("Revoked every permission") && stderr.contains("may still apply"),
            "{stderr}"
        );
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// A linked record from before `checkout` was recorded names no writer.
    /// Revoke must say where the root is still linked instead of staying quiet.
    #[test]
    fn e2e_revoke_of_a_legacy_linked_record_reports_what_is_left() {
        let (repo, wt, config_file) = revoke_scope_fixture("scope-legacy");
        run_ok(&repo, &config_file, &["trust", "accept", "repos"]);
        run_ok(&wt, &config_file, &["link", "navikt/e2e-model"]);
        // What an older cplt wrote after a later accept from the worktree.
        let trust_dir = config_file.parent().unwrap().join("trust");
        let file = std::fs::read_dir(&trust_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|x| x == "toml"))
            .expect("trust file");
        let text = std::fs::read_to_string(&file).unwrap();
        let canon_repo = std::fs::canonicalize(&repo).unwrap().display().to_string();
        let canon_wt = std::fs::canonicalize(&wt).unwrap().display().to_string();
        let text: String = text
            .lines()
            .filter(|l| !l.starts_with("checkout ="))
            .map(|l| {
                if l.starts_with("path = ") && l.contains(&canon_repo) {
                    format!("path = {canon_wt:?}\n")
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        assert!(text.contains(&format!("path = {canon_wt:?}")), "{text}");
        std::fs::write(&file, text).unwrap();
        let out = run_ok(&repo, &config_file, &["trust", "revoke", "repos"]);
        assert!(
            roots_in(&repo, &config_file).contains("e2e-model")
                && out.contains("still linked in")
                && out.contains(&canon_repo),
            "a root left in another checkout is reported: {out}"
        );
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// #978/#979: approving a repository that is not on this machine, without
    /// a terminal, prints a concrete clone command, clones nothing and does not
    /// claim success. A fake `gh` and `git` first on PATH record any call; the
    /// clone may only ever use the trusted binaries, and never runs here at all.
    #[cfg(unix)]
    #[test]
    fn e2e_approving_a_missing_repo_without_a_tty_prints_the_clone_and_runs_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let (repo, config_file) = make_trust_repo(
            "propose-repos-absent",
            "[propose]\nrepos = [\"navikt/e2e-absent\"]\n",
        );
        let parent = repo.parent().expect("parent").to_path_buf();
        let home = parent.join("home");
        let bin = parent.join("fakebin");
        let marker = parent.join("fake-called");
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(&bin).expect("mkdir bin");
        for name in ["gh", "git"] {
            let p = bin.join(name);
            std::fs::write(
                &p,
                format!("#!/bin/sh\necho {name} >> '{}'\nexit 0\n", marker.display()),
            )
            .expect("write fake");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );

        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "repos"])
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_CACHE_HOME", home.join(".cache"))
            .env("XDG_DATA_HOME", home.join(".local/share"))
            .env("XDG_STATE_HOME", home.join(".local/state"))
            .env("PATH", &path)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("accept runs");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains('✓'),
            "no check mark when nothing linked: {stdout}"
        );
        assert!(
            stderr.contains("0 of 1 linked (navikt/e2e-absent not linked)"),
            "{stdout}\n{stderr}"
        );
        assert!(
            stderr.contains("cplt link navikt/e2e-absent <dir>"),
            "{stderr}"
        );
        assert!(
            stderr.contains("clone navikt/e2e-absent")
                || stderr.contains("clone https://github.com/navikt/e2e-absent"),
            "concrete clone command: {stderr}"
        );
        assert!(!marker.exists(), "nothing on PATH may run");
        assert!(!parent.join("e2e-absent").exists(), "and nothing is cloned");

        let _ = std::fs::remove_dir_all(&parent);
    }

    /// #977 + #982: an approved proposal whose repository is not on disk is
    /// reported at launch, in `cplt trust` and in `cplt doctor`; a later clone
    /// beside the project is picked up; and a commit adding a repository marks
    /// which one is new.
    #[test]
    fn e2e_unlinked_proposed_repo_is_reported_and_new_ones_marked() {
        require_sandbox!();
        let (repo, config_file) =
            make_trust_repo("propose-late", "[propose]\nrepos = [\"navikt/e2e-late\"]\n");
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "repos"])
            .output()
            .expect("accept runs");
        assert!(out.status.success(), "{out:?}");

        let run = |args: &[&str]| {
            let out = trust_cmd(&repo, &config_file)
                .args(args)
                .output()
                .expect("runs");
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        };
        let launch = || {
            run(&[
                "--agent",
                "shell",
                "--yes",
                "--no-validate",
                "--",
                "-c",
                "true",
            ])
        };

        let shown = run(&["trust"]);
        assert!(
            shown.contains("navikt/e2e-late: not linked, not found"),
            "{shown}"
        );
        let out = launch();
        assert!(
            out.contains("navikt/e2e-late is proposed by .cplt.toml but not linked. Run `cplt trust show` to check, or `cplt trust accept repos` to link or clone it")
                && !out.contains("Clone it"),
            "{out}"
        );
        let doctor = run(&["doctor", "--agent", "shell"]);
        assert!(doctor.contains("navikt/e2e-late is proposed"), "{doctor}");

        // Cloned later, beside the project.
        let late = repo.parent().expect("parent").join("e2e-late");
        std::fs::create_dir_all(&late).expect("mkdir");
        for args in [
            vec!["init", "--quiet"],
            vec![
                "remote",
                "add",
                "origin",
                "git@github.com:navikt/e2e-late.git",
            ],
        ] {
            assert!(git_cmd(&late).args(&args).status().expect("git").success());
        }
        let out = launch();
        assert!(
            out.contains("navikt/e2e-late found at ")
                && out.contains("/e2e-late. Link it: cplt trust accept repos"),
            "{out}"
        );
        assert!(run(&["trust"]).contains("not linked, found at"));

        // A commit adds a repository: the new one is marked.
        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nrepos = [\"navikt/e2e-late\", \"navikt/e2e-later\"]\n",
        )
        .expect("write");
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qam", "add"])
            .output()
            .expect("commit");
        let shown = run(&["trust"]);
        assert!(
            shown.contains("+ navikt/e2e-later: not linked, not found (new since last approval)"),
            "{shown}"
        );
        assert!(shown.contains("• navikt/e2e-late:"), "{shown}");

        let _ = std::fs::remove_dir_all(repo.parent().expect("parent"));
        let _ = std::fs::remove_dir_all(config_file.parent().expect("cfg dir"));
    }

    /// #1003: `cplt trust` finds a renamed clone by its origin, as
    /// `trust accept repos` does, instead of reporting it not found.
    #[test]
    fn e2e_trust_show_finds_renamed_clone() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo(
            "propose-renamed",
            "[propose]\nrepos = [\"navikt/e2e-ren\"]\n",
        );
        let clone = repo
            .parent()
            .expect("parent")
            .join("ren-fork\x1b[31m-local");
        std::fs::create_dir_all(&clone).expect("mkdir");
        for args in [
            vec!["init", "--quiet"],
            vec![
                "remote",
                "add",
                "origin",
                "git@github.com:navikt/e2e-ren.git",
            ],
        ] {
            assert!(git_cmd(&clone).args(&args).status().expect("git").success());
        }
        let out = trust_cmd(&repo, &config_file)
            .args(["trust"])
            .output()
            .expect("runs");
        let shown = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            shown.contains("navikt/e2e-ren: not linked, found at")
                && shown.contains("ren-fork\\u{1b}[31m-local")
                && !shown.contains('\x1b'),
            "{shown}"
        );
        let _ = std::fs::remove_dir_all(repo.parent().expect("parent"));
        let _ = std::fs::remove_dir_all(config_file.parent().expect("cfg dir"));
    }

    /// #1012: when `repos` is approved and a renamed clone exists beside the
    /// project, `cplt trust show` finds it and launch does not claim it is
    /// missing ("Clone it").
    #[test]
    fn e2e_launch_hint_for_renamed_clone_points_to_trust_show() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo(
            "propose-renamed-launch",
            "[propose]\nrepos = [\"navikt/e2e-ren\"]\n",
        );
        let accept = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "repos"])
            .output()
            .expect("accept runs");
        assert!(accept.status.success(), "{accept:?}");

        let clone = repo.parent().expect("parent").join("ren-fork-local");
        std::fs::create_dir_all(&clone).expect("mkdir");
        for args in [
            vec!["init", "--quiet"],
            vec![
                "remote",
                "add",
                "origin",
                "git@github.com:navikt/e2e-ren.git",
            ],
        ] {
            assert!(git_cmd(&clone).args(&args).status().expect("git").success());
        }

        let show = trust_cmd(&repo, &config_file)
            .args(["trust", "show"])
            .output()
            .expect("trust show runs");
        let shown = format!(
            "{}{}",
            String::from_utf8_lossy(&show.stdout),
            String::from_utf8_lossy(&show.stderr)
        );
        assert!(
            shown.contains("navikt/e2e-ren: not linked, found at")
                && shown.contains("ren-fork-local"),
            "{shown}"
        );

        let launch = trust_cmd(&repo, &config_file)
            .args([
                "--agent",
                "shell",
                "--yes",
                "--no-validate",
                "--",
                "-c",
                "true",
            ])
            .output()
            .expect("launch runs");
        let out = format!(
            "{}{}",
            String::from_utf8_lossy(&launch.stdout),
            String::from_utf8_lossy(&launch.stderr)
        );
        assert!(
            out.contains("navikt/e2e-ren is proposed by .cplt.toml but not linked. Run `cplt trust show` to check, or `cplt trust accept repos` to link or clone it")
                && !out.contains("Clone it"),
            "{out}"
        );

        let _ = std::fs::remove_dir_all(repo.parent().expect("parent"));
        let _ = std::fs::remove_dir_all(config_file.parent().expect("cfg dir"));
    }

    /// #1013: repo/checkout paths in `cplt link` (including `Also matched` and
    /// `sandbox.repo_dirs` output), ambiguous-resolve output, `cplt trust accept repos`,
    /// and `cplt trust` must escape newlines and ANSI escape sequences.
    #[test]
    fn e2e_link_and_trust_accept_escape_newlines_and_ansi_in_paths() {
        let cfg = tempfile::tempdir().unwrap();
        let config_file = cfg.path().join("config.toml");

        let init_with_origin = |dir: &Path, remote: &str| {
            std::fs::create_dir_all(dir).expect("mkdir");
            for args in [
                vec!["init", "--quiet"],
                vec!["remote", "add", "origin", remote],
            ] {
                assert!(git_cmd(dir).args(&args).status().expect("git").success());
            }
        };

        // 1. `cplt link` with a primary checkout and a weaker `Also matched` clone
        // whose directory names contain both newlines and ANSI escape sequences.
        let ws1 = tempfile::tempdir().unwrap();
        let proj1 = ws1.path().join("proj");
        init_with_origin(&proj1, "git@github.com:navikt/e2e-esc-proj1.git");
        let primary = ws1.path().join("esc-lib");
        init_with_origin(&primary, "git@github.com:navikt/esc-lib.git");
        let evil_also = ws1.path().join("also\nSPOOF\x1b[31m-clone");
        init_with_origin(&evil_also, "git@github.com:navikt/esc-lib.git");

        let out = trust_cmd(&proj1, &config_file)
            .args(["link", "navikt/esc-lib"])
            .output()
            .expect("link runs");
        let out_str = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{out_str}");
        assert!(!out_str.contains('\x1b'), "raw ESC leaked: {out_str}");
        assert!(
            out_str.contains("also\\nSPOOF\\u{1b}[31m-clone"),
            "Also matched must escape path: {out_str}"
        );
        assert!(
            !out_str.lines().any(|l| l.starts_with("SPOOF")),
            "newline injected a line: {out_str}"
        );

        // Linking an explicit directory with newline + ANSI escapes both `→ <path>`
        // and `sandbox.repo_dirs = [...]`.
        let evil_named = ws1.path().join("named\nSPOOF\x1b[31m-dir");
        init_with_origin(&evil_named, "git@github.com:navikt/esc-named.git");
        let out = trust_cmd(&proj1, &config_file)
            .args(["link", "navikt/esc-named", evil_named.to_str().unwrap()])
            .output()
            .expect("link named runs");
        let out_str = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{out_str}");
        assert!(!out_str.contains('\x1b'), "raw ESC leaked: {out_str}");
        assert!(
            out_str.contains("named\\nSPOOF\\u{1b}[31m-dir"),
            "cplt link must escape named path: {out_str}"
        );
        assert!(
            !out_str.lines().any(|l| l.starts_with("SPOOF")),
            "newline injected a line: {out_str}"
        );

        // 2. Ambiguous resolve output (`ResolveError::Ambiguous`) escapes paths.
        let ws2 = tempfile::tempdir().unwrap();
        let proj2 = ws2.path().join("proj");
        init_with_origin(&proj2, "git@github.com:navikt/e2e-esc-proj2.git");
        let ambig_a = ws2.path().join("ambig\nSPOOF\x1b[31m-a");
        let ambig_b = ws2.path().join("ambig\nSPOOF\x1b[31m-b");
        init_with_origin(&ambig_a, "git@github.com:navikt/esc-ambig.git");
        init_with_origin(&ambig_b, "git@github.com:navikt/esc-ambig.git");

        let out = trust_cmd(&proj2, &config_file)
            .args(["link", "navikt/esc-ambig"])
            .output()
            .expect("link ambig runs");
        assert!(!out.status.success(), "ambiguous link must fail");
        let err_str = String::from_utf8_lossy(&out.stderr);
        assert!(!err_str.contains('\x1b'), "raw ESC leaked: {err_str}");
        assert!(
            err_str.contains("ambig\\nSPOOF\\u{1b}[31m-a")
                && err_str.contains("ambig\\nSPOOF\\u{1b}[31m-b"),
            "ambiguous resolve output must escape paths: {err_str}"
        );
        assert!(
            !err_str.lines().any(|l| l.trim_start().starts_with("SPOOF")),
            "newline injected a line: {err_str}"
        );

        // 3. `cplt trust accept repos` and `cplt trust` escape paths on both
        // initial approval and re-approval ("already linked by an earlier approval"
        // and "already linked; left as yours").
        let (repo, trust_cfg) = make_trust_repo(
            "propose-escape",
            "[propose]\nrepos = [\"navikt/esc-prop\", \"navikt/esc-yours\"]\n",
        );
        let parent = repo.parent().expect("parent");
        let prop_clone = parent.join("prop\nSPOOF\x1b[31m-clone");
        let yours_clone = parent.join("yours\nSPOOF\x1b[31m-clone");
        init_with_origin(&prop_clone, "git@github.com:navikt/esc-prop.git");
        init_with_origin(&yours_clone, "git@github.com:navikt/esc-yours.git");

        let out = trust_cmd(&repo, &trust_cfg)
            .args(["link", "navikt/esc-yours"])
            .output()
            .expect("hand link runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        // First `trust accept repos`: links `esc-prop` and reports `esc-yours` as left as yours.
        let out = trust_cmd(&repo, &trust_cfg)
            .args(["trust", "accept", "repos"])
            .output()
            .expect("accept 1 runs");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{combined}");
        assert!(!combined.contains('\x1b'), "raw ESC leaked: {combined}");
        assert!(
            combined.contains("prop\\nSPOOF\\u{1b}[31m-clone")
                && combined.contains("yours\\nSPOOF\\u{1b}[31m-clone")
                && combined.contains("already linked; left as yours"),
            "{combined}"
        );
        assert!(
            !combined.lines().any(|l| l.starts_with("SPOOF")),
            "newline injected a line: {combined}"
        );

        // Second `trust accept repos`: reports `esc-prop` as already linked by an earlier approval.
        let out = trust_cmd(&repo, &trust_cfg)
            .args(["trust", "accept", "repos"])
            .output()
            .expect("accept 2 runs");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{combined}");
        assert!(!combined.contains('\x1b'), "raw ESC leaked: {combined}");
        assert!(
            combined.contains("prop\\nSPOOF\\u{1b}[31m-clone")
                && combined.contains("already linked by an earlier approval"),
            "{combined}"
        );
        assert!(
            !combined.lines().any(|l| l.starts_with("SPOOF")),
            "newline injected a line: {combined}"
        );

        // `cplt trust` escapes both `linked → ...` and `Linked by this approval`.
        let out = trust_cmd(&repo, &trust_cfg)
            .args(["trust"])
            .output()
            .expect("trust runs");
        let shown = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{shown}");
        assert!(!shown.contains('\x1b'), "raw ESC leaked: {shown}");
        assert!(
            shown.contains("linked → ")
                && shown.contains("prop\\nSPOOF\\u{1b}[31m-clone")
                && shown.contains("yours\\nSPOOF\\u{1b}[31m-clone"),
            "{shown}"
        );

        // 4. `offer_clone` clone hint (`cplt trust accept repos` for a missing repo
        // whose parent directory contains newline + ANSI) uses `$'...'` quoting with
        // no raw ESC or injected lines.
        let evil_parent = parent.join("clone-parent\nSPOOF\x1b[31m-dir");
        let missing_proj = evil_parent.join("proj");
        init_with_origin(&missing_proj, "git@github.com:navikt/e2e-esc-clone.git");
        std::fs::write(
            missing_proj.join(".cplt.toml"),
            "[propose]\nrepos = [\"navikt/e2e-esc-absent\"]\n",
        )
        .unwrap();
        assert!(
            git_cmd(&missing_proj)
                .args(["add", ".cplt.toml"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            git_cmd(&missing_proj)
                .args([
                    "-c",
                    "commit.gpgSign=false",
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@e",
                    "commit",
                    "-qm",
                    "add",
                ])
                .status()
                .unwrap()
                .success()
        );
        let out = trust_cmd(&missing_proj, &trust_cfg)
            .args(["trust", "accept", "repos"])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("accept absent runs");
        let err_str = String::from_utf8_lossy(&out.stderr);
        assert!(!err_str.contains('\x1b'), "raw ESC leaked: {err_str}");
        assert!(
            !err_str.lines().any(|l| l.trim_start().starts_with("SPOOF")),
            "newline injected a line: {err_str}"
        );
        assert!(
            err_str.contains("$'") && err_str.contains("clone-parent\\nSPOOF\\x1b[31m-dir"),
            "clone hint must use terminal-safe $'...' quoting: {err_str}"
        );

        // 5. `run_config_set_via` unset hint (`--unset` by leaf name matching a
        // stored `sandbox.repo_dirs` entry containing newline + ANSI) uses `$'...'`.
        let unset_lib = evil_parent.join("esc-unset-lib");
        init_with_origin(&unset_lib, "git@github.com:navikt/esc-unset-lib.git");
        let link_out = trust_cmd(&missing_proj, &trust_cfg)
            .args(["link", "navikt/esc-unset-lib", unset_lib.to_str().unwrap()])
            .output()
            .expect("link unset lib runs");
        assert!(
            link_out.status.success(),
            "{}",
            String::from_utf8_lossy(&link_out.stderr)
        );
        let unset_out = trust_cmd(&missing_proj, &trust_cfg)
            .args([
                "config",
                "set",
                "--local",
                "sandbox.repo_dirs",
                "./elsewhere/esc-unset-lib",
                "--unset",
            ])
            .output()
            .expect("unset hint runs");
        assert!(unset_out.status.success(), "{unset_out:?}");
        let unset_err = String::from_utf8_lossy(&unset_out.stderr);
        assert!(!unset_err.contains('\x1b'), "raw ESC leaked: {unset_err}");
        assert!(
            !unset_err
                .lines()
                .any(|l| l.trim_start().starts_with("SPOOF")),
            "newline injected a line: {unset_err}"
        );
        assert!(
            unset_err.contains("One entry has that name")
                && unset_err.contains("$'")
                && unset_err.contains("clone-parent\\nSPOOF\\x1b[31m-dir/esc-unset-lib"),
            "unset hint must use terminal-safe $'...' quoting: {unset_err}"
        );

        let _ = std::fs::remove_dir_all(parent);
        let _ = std::fs::remove_dir_all(trust_cfg.parent().expect("cfg dir"));
    }

    /// #993: `cplt link --unlink` on an approved repo is reported as not
    /// linked and a bare `trust accept` leaves it unlinked; a partial approval
    /// after a commit drops `repos` keeps the old list, so `cplt trust` still
    /// names the removed repository.
    #[test]
    fn e2e_unlink_and_partial_approval_keep_the_repos_record() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo(
            "propose-partial",
            "[propose]\nallow_localhost_any = true\nrepos = [\"navikt/e2e-part\"]\n",
        );
        let part = repo.parent().expect("parent").join("e2e-part");
        std::fs::create_dir_all(&part).expect("mkdir");
        for args in [
            vec!["init", "--quiet"],
            vec![
                "remote",
                "add",
                "origin",
                "git@github.com:navikt/e2e-part.git",
            ],
        ] {
            let out = git_cmd(&part).args(&args).output().expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
        }
        let run = |args: &[&str]| {
            let out = trust_cmd(&repo, &config_file)
                .args(args)
                .output()
                .expect("runs");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            (out.status.success(), text)
        };
        let (ok, out) = run(&["trust", "accept", "--all"]);
        assert!(ok, "{out}");
        let (_, roots) = run(&["config", "get", "sandbox.repo_dirs"]);
        assert!(roots.contains("e2e-part"), "{roots}");

        let (ok, out) = run(&["link", "--unlink", "navikt/e2e-part"]);
        assert!(ok, "{out}");
        let (_, shown) = run(&["trust"]);
        assert!(
            shown.contains("navikt/e2e-part: not linked, found at"),
            "{shown}"
        );
        let (_, out) = run(&["trust", "accept"]);
        let (_, roots) = run(&["config", "get", "sandbox.repo_dirs"]);
        assert!(
            !roots.contains("e2e-part"),
            "a bare accept must not undo --unlink: {out}\n{roots}"
        );

        // The commit drops `repos`; approving the remaining key keeps the record.
        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\n",
        )
        .expect("write");
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qam", "drop"])
            .output()
            .expect("commit");
        let (ok, out) = run(&["trust", "accept", "allow_localhost_any"]);
        assert!(ok, "{out}");
        assert!(
            out.contains("- navikt/e2e-part (repos: removed since last approval)"),
            "{out}"
        );
        let (_, shown) = run(&["trust"]);
        assert!(
            shown.contains("repos: - navikt/e2e-part (removed since last approval)"),
            "{shown}"
        );

        // An uncommitted `.cplt.toml` has its `[propose]` dropped. That is not
        // a removal, so no `-` line may claim one.
        git_cmd(&repo)
            .args(["rm", "-q", "--cached", ".cplt.toml"])
            .output()
            .expect("untrack");
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qm", "untrack"])
            .output()
            .expect("commit");
        let (_, shown) = run(&["trust"]);
        assert!(shown.contains("ignored while it is uncommitted"), "{shown}");
        assert!(!shown.contains("removed since last approval"), "{shown}");

        let _ = std::fs::remove_dir_all(repo.parent().expect("parent"));
        let _ = std::fs::remove_dir_all(config_file.parent().expect("cfg dir"));
    }

    /// The user linked it first; the project happens to propose the same
    /// repository. Approving must not take ownership of a root the user
    /// created, because revoking would then delete it (#496 review).
    #[test]
    fn e2e_approving_does_not_claim_a_root_the_user_linked_first() {
        let (repo, config_file) = make_trust_repo(
            "propose-repos-claim",
            "[propose]\nrepos = [\"navikt/e2e-claim\"]\n",
        );
        let _ = std::fs::remove_dir_all(config_file.parent().expect("cfg dir").join("trust"));
        let parent = repo.parent().expect("parent").to_path_buf();
        let model = parent.join("e2e-claim");
        let _ = std::fs::remove_dir_all(&model);
        std::fs::create_dir_all(&model).expect("mkdir");
        for args in [
            vec!["init", "--quiet"],
            vec![
                "remote",
                "add",
                "origin",
                "git@github.com:navikt/e2e-claim.git",
            ],
        ] {
            let out = git_cmd(&model).args(&args).output().expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
        }

        // The user's own link, before any approval.
        let out = trust_cmd(&repo, &config_file)
            .args(["link", "navikt/e2e-claim"])
            .output()
            .expect("link runs");
        assert!(
            out.status.success(),
            "hand link failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "repos"])
            .output()
            .expect("accept runs");
        assert!(out.status.success(), "accept failed");

        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "revoke", "repos"])
            .output()
            .expect("revoke runs");
        assert!(out.status.success(), "revoke failed");

        let out = trust_cmd(&repo, &config_file)
            .args(["config", "get", "sandbox.repo_dirs"])
            .output()
            .expect("get runs");
        let roots = String::from_utf8_lossy(&out.stdout);
        assert!(
            roots.contains("e2e-claim"),
            "the user's root must survive revoking a proposal that merely named it: {roots}"
        );

        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&model);
    }

    fn make_origin_repo(dir: &Path, identity: &str) {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).expect("mkdir");
        let url = format!("git@github.com:{identity}.git");
        for args in [
            vec!["init", "--quiet"],
            vec!["remote", "add", "origin", url.as_str()],
        ] {
            let out = git_cmd(dir).args(&args).output().expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
        }
    }

    fn launch_stderr(repo: &Path, config_file: &Path) -> String {
        let out = trust_cmd(repo, config_file)
            .args([
                "--agent",
                "shell",
                "--yes",
                "--no-validate",
                "--",
                "-c",
                "true",
            ])
            .output()
            .expect("run");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "launch failed:\n{stderr}");
        stderr
    }

    /// #990: `cplt init` suggests the checkout's linked repositories as
    /// `[propose] repos`, from the identities `cplt link` recorded, and the
    /// preview leaves `.cplt.toml` alone. HOME and the config dir are scratch.
    #[test]
    fn e2e_init_suggests_linked_repos() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo("init-linked", "");
        std::fs::write(repo.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        let parent = repo.parent().expect("parent").to_path_buf();
        make_origin_repo(&parent.join("e2e-init-a"), "navikt/e2e-init-a");
        let out = trust_cmd(&repo, &config_file)
            .args(["link", "navikt/e2e-init-a"])
            .output()
            .expect("link runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let out = trust_cmd(&repo, &config_file)
            .args(["init", "--quiet"])
            .output()
            .expect("init runs");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("[propose]\n# Repositories linked in this checkout (cplt link)\nrepos = [\"navikt/e2e-init-a\"]"),
            "{stdout}"
        );
        assert_eq!(
            std::fs::read_to_string(repo.join(".cplt.toml")).unwrap(),
            ""
        );

        let _ = std::fs::remove_dir_all(&parent);
    }

    /// #998: an empty project with a linked repository still gets the
    /// `[propose] repos` suggestion; the preview writes nothing, `--write` does.
    #[test]
    fn e2e_init_empty_project_suggests_linked_repos() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo("init-empty-linked", "");
        let parent = repo.parent().expect("parent").to_path_buf();
        make_origin_repo(&parent.join("e2e-init-b"), "navikt/e2e-init-b");
        let out = trust_cmd(&repo, &config_file)
            .args(["link", "navikt/e2e-init-b"])
            .output()
            .expect("link runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let want = "[propose]\n# Repositories linked in this checkout (cplt link)\nrepos = [\"navikt/e2e-init-b\"]";
        let out = trust_cmd(&repo, &config_file)
            .args(["init"])
            .output()
            .expect("init runs");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains(want), "{stdout}");
        assert_eq!(
            std::fs::read_to_string(repo.join(".cplt.toml")).unwrap(),
            ""
        );

        let out = trust_cmd(&repo, &config_file)
            .args(["init", "--write", "--force"])
            .output()
            .expect("init --write runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let written = std::fs::read_to_string(repo.join(".cplt.toml")).unwrap();
        assert!(written.contains(want), "{written}");

        let _ = std::fs::remove_dir_all(&parent);
    }

    /// #984/#980: a `repos` proposal whose repositories are all linked in this
    /// checkout's local config is satisfied and not nagged about. Satisfied
    /// grants nothing: no trust approval is recorded and no root is added.
    #[test]
    fn e2e_propose_repos_satisfied_by_existing_links_is_quiet_and_grants_nothing() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo(
            "propose-satisfied",
            "[propose]\nrepos = [\"navikt/e2e-sat-a\", \"navikt/e2e-sat-b\"]\n",
        );
        let _ = std::fs::remove_dir_all(config_file.parent().expect("cfg dir").join("trust"));
        let parent = repo.parent().expect("parent").to_path_buf();
        make_origin_repo(&parent.join("e2e-sat-a"), "navikt/e2e-sat-a");
        make_origin_repo(&parent.join("e2e-sat-b"), "navikt/e2e-sat-b");
        let link = |r: &str| {
            let out = trust_cmd(&repo, &config_file)
                .args(["link", r])
                .output()
                .expect("link runs");
            assert!(out.status.success(), "link {r} failed");
        };

        let local_raw = || {
            let dir = config_file.parent().expect("cfg dir").join("local");
            std::fs::read_dir(&dir)
                .expect("local dir")
                .map(|e| std::fs::read_to_string(e.expect("entry").path()).expect("read"))
                .collect::<String>()
        };

        // Partly linked: still pending, and named. `cplt link` records the
        // verified identity, so the launch need not read it again.
        link("navikt/e2e-sat-a");
        assert!(
            local_raw().contains("= \"navikt/e2e-sat-a\""),
            "{}",
            local_raw()
        );
        let stderr = launch_stderr(&repo, &config_file);
        assert!(stderr.contains("unapproved permission"), "{stderr}");

        // Fully linked, the second one the legacy way (no recorded identity):
        // satisfied, and the launch backfills the identity.
        let b = std::fs::canonicalize(parent.join("e2e-sat-b")).expect("canon");
        let out = trust_cmd(&repo, &config_file)
            .args([
                "config",
                "set",
                "--local",
                "sandbox.repo_dirs",
                b.to_str().unwrap(),
            ])
            .output()
            .expect("set runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!local_raw().contains("navikt/e2e-sat-b"), "{}", local_raw());
        let stderr = launch_stderr(&repo, &config_file);
        assert!(!stderr.contains("unapproved permission"), "{stderr}");
        assert!(!stderr.contains("Untrusted .cplt.toml"), "{stderr}");
        assert!(
            !stderr.contains("ignored ("),
            "[linked] must not warn: {stderr}"
        );
        assert!(
            local_raw().contains("= \"navikt/e2e-sat-b\""),
            "{}",
            local_raw()
        );

        // Never widens: the trust store still approves nothing, and the roots
        // are exactly the two the user linked.
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "show", "--json"])
            .output()
            .expect("trust show");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_ne!(v["state"], "approved", "{v}");
        let out = trust_cmd(&repo, &config_file)
            .args(["config", "get", "sandbox.repo_dirs"])
            .output()
            .expect("get runs");
        let roots = String::from_utf8_lossy(&out.stdout);
        assert_eq!(roots.matches("e2e-sat-").count(), 2, "{roots}");

        let _ = std::fs::remove_dir_all(&parent);
    }

    /// #980 review: an approved checkout that later proposes one more
    /// repository the user already linked is satisfied, not "changed".
    #[test]
    fn e2e_changed_repos_proposal_already_linked_is_quiet() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo(
            "propose-changed",
            "[propose]\nrepos = [\"navikt/e2e-chg-a\"]\n",
        );
        let _ = std::fs::remove_dir_all(config_file.parent().expect("cfg dir").join("trust"));
        let parent = repo.parent().expect("parent").to_path_buf();
        make_origin_repo(&parent.join("e2e-chg-a"), "navikt/e2e-chg-a");
        make_origin_repo(&parent.join("e2e-chg-b"), "navikt/e2e-chg-b");
        let run = |args: &[&str]| {
            let out = trust_cmd(&repo, &config_file)
                .args(args)
                .output()
                .expect("runs");
            assert!(
                out.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&["trust", "accept", "repos"]);
        run(&["link", "navikt/e2e-chg-b"]);
        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nrepos = [\"navikt/e2e-chg-a\", \"navikt/e2e-chg-b\"]\n",
        )
        .unwrap();
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qam", "more"])
            .output()
            .expect("commit");

        let stderr = launch_stderr(&repo, &config_file);
        assert!(
            !stderr.contains("changed since the last approval"),
            "{stderr}"
        );
        assert!(!stderr.contains("unapproved permission"), "{stderr}");

        let _ = std::fs::remove_dir_all(&parent);
    }

    /// #980: in a second checkout of an approved repository, `trust accept`
    /// refuses, so the launch must suggest `cplt link`, not accept.
    #[test]
    fn e2e_second_checkout_launch_suggests_link_not_accept() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo(
            "propose-second",
            "[propose]\nrepos = [\"navikt/e2e-sec-lib\"]\n",
        );
        let _ = std::fs::remove_dir_all(config_file.parent().expect("cfg dir").join("trust"));
        let parent = repo.parent().expect("parent").to_path_buf();
        make_origin_repo(&parent.join("e2e-sec-lib"), "navikt/e2e-sec-lib");
        let origin = "git@github.com:navikt/e2e-sec-app.git";
        git_cmd(&repo)
            .args(["remote", "add", "origin", origin])
            .output()
            .expect("remote");
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "repos"])
            .output()
            .expect("accept runs");
        assert!(out.status.success(), "accept failed");

        let second = parent.join("repo-2");
        let _ = std::fs::remove_dir_all(&second);
        let out = git_cmd(&parent)
            .args(["clone", "--quiet", repo.to_str().unwrap(), "repo-2"])
            .output()
            .expect("clone");
        assert!(out.status.success(), "clone failed");
        git_cmd(&second)
            .args(["remote", "set-url", "origin", origin])
            .output()
            .expect("set-url");

        let stderr = launch_stderr(&second, &config_file);
        assert!(
            stderr.contains("`cplt link navikt/e2e-sec-lib`"),
            "{stderr}"
        );
        assert!(!stderr.contains("cplt trust accept"), "{stderr}");

        // After linking, the proposal is satisfied here too.
        let out = trust_cmd(&second, &config_file)
            .args(["link", "navikt/e2e-sec-lib"])
            .output()
            .expect("link runs");
        assert!(out.status.success(), "link failed");
        let stderr = launch_stderr(&second, &config_file);
        assert!(!stderr.contains("unapproved permission"), "{stderr}");
        assert!(!stderr.contains("different repository"), "{stderr}");

        let _ = std::fs::remove_dir_all(&parent);
    }

    /// `--accept-repo-config` approves for one run and persists nothing.
    /// Linking a repository is persistent, so it is the one proposal the flag
    /// cannot approve.
    #[test]
    fn e2e_accept_repo_config_does_not_link_proposed_repos() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo(
            "accept-flag-repos",
            "[propose]\nrepos = [\"navikt/e2e-flag-model\"]\n",
        );
        let parent = repo.parent().expect("parent").to_path_buf();
        let model = parent.join("e2e-flag-model");
        let _ = std::fs::remove_dir_all(&model);
        std::fs::create_dir_all(&model).expect("mkdir");
        for args in [
            vec!["init", "--quiet"],
            vec![
                "remote",
                "add",
                "origin",
                "git@github.com:navikt/e2e-flag-model.git",
            ],
        ] {
            let out = git_cmd(&model).args(&args).output().expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
        }

        let out = trust_cmd(&repo, &config_file)
            .args([
                "--agent",
                "shell",
                "--yes",
                "--no-validate",
                "--accept-repo-config",
                "--",
                "-c",
                "true",
            ])
            .output()
            .expect("run");
        assert!(
            out.status.success(),
            "launch failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out2_stderr = out.stderr.clone();

        let out = trust_cmd(&repo, &config_file)
            .args(["config", "get", "sandbox.repo_dirs"])
            .output()
            .expect("get runs");
        let roots = String::from_utf8_lossy(&out.stdout);
        assert!(
            !roots.contains("e2e-flag-model"),
            "a per-run flag must not leave a persistent grant: {roots}"
        );
        // And the run must SAY the proposal is unapproved. Without this the
        // test passes even with the filter removed, because approving `repos`
        // for one run does nothing observable — the linking only ever happens
        // in `trust accept`. What the filter buys is that the user is told.
        // Asserted on the identity, not the word "repos": "repositories"
        // contains it, and a `Named repositories` header exists elsewhere, so
        // the loose form could pass for the wrong reason (#496 review).
        let stderr = String::from_utf8_lossy(&out2_stderr);
        assert!(
            stderr.contains("unapproved permission") && stderr.contains("navikt/e2e-flag-model"),
            "the launch must report the proposal as still unapproved:\n{stderr}"
        );

        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&model);
    }

    /// #306: `config set` must refuse what the launch refuses. The tool used
    /// to accept `allow.read ~/.netrc`, print the updated list, and exit 0 —
    /// and then refuse it at every launch after.
    #[test]
    fn e2e_config_set_refuses_a_grant_no_launch_can_honour() {
        let home = tempfile::tempdir().expect("tempdir");
        let cfg_dir = home.path().join(".config/cplt");
        std::fs::create_dir_all(&cfg_dir).expect("config dir");
        let cfg = cfg_dir.join("config.toml");

        let set = |key: &str, value: &str| {
            cplt_cmd()
                .args(["config", "set", key, value])
                .env("HOME", home.path())
                .env("CPLT_CONFIG", &cfg)
                .output()
                .expect("config set runs")
        };

        let out = set("allow.read", "~/.netrc");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "a hard-denied grant must be refused at write time: {stderr}"
        );
        assert!(
            stderr.contains("hard-deny"),
            "with the launch's own reason: {stderr}"
        );

        // And the config file must be unchanged — a refusal that still writes
        // is worse than no refusal, because the message says it did not.
        let written = std::fs::read_to_string(&cfg).unwrap_or_default();
        assert!(
            !written.contains(".netrc"),
            "the refused entry must not be in the file: {written}"
        );

        let out = set("allow.read", "/opt");
        assert!(
            out.status.success(),
            "an ordinary grant still works: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// #516: `git worktree` gives one repository several checkouts, and trust
    /// is one entry per origin holding one path — so the second worktree was
    /// refused, and once approved it took the entry from the first. Trust
    /// ping-ponged between worktrees for as long as the workflow lasted.
    ///
    /// One approval now covers every worktree of the repository, while the two
    /// things that must still prompt do: a branch that changed `[propose]`, and
    /// a different repository claiming the same (forgeable) origin.
    #[test]
    fn e2e_trust_approval_covers_every_worktree_of_the_repository() {
        let (repo, config_file) =
            make_trust_repo("worktree", "[propose]\nallow_localhost_any = true\n");
        // The store is keyed on the origin URL, so this shape only arises for a
        // repository that has one.
        let origin = "git@github.com:navikt/e2e-worktree.git";
        git_cmd(&repo)
            .args(["remote", "add", "origin", origin])
            .output()
            .expect("git remote add");
        // The fixture paths are stable per label, so an earlier run's entry
        // would make this one start out approved.
        let _ = std::fs::remove_dir_all(config_file.parent().expect("cfg dir").join("trust"));

        let parent = repo.parent().expect("parent").to_path_buf();
        let same = parent.join("e2e-worktree-same");
        let changed = parent.join("e2e-worktree-changed");
        let twin = parent.join("e2e-worktree-twin");
        for dir in [&same, &changed, &twin] {
            let _ = std::fs::remove_dir_all(dir);
        }
        for (branch, dir) in [("wt-same", &same), ("wt-changed", &changed)] {
            git_cmd(&repo)
                .args(["worktree", "add", "--quiet", "-b", branch])
                .arg(dir)
                .output()
                .expect("git worktree add");
        }

        // The other worktree's branch asks for something else, so its committed
        // proposals hash differently.
        std::fs::write(
            changed.join(".cplt.toml"),
            "[propose]\nallow_docker = true\n",
        )
        .expect("write .cplt.toml");
        git_cmd(&changed)
            .args(["add", ".cplt.toml"])
            .output()
            .expect("git add");
        git_cmd(&changed)
            .args([
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-m",
                "change proposals",
                "--quiet",
            ])
            .output()
            .expect("git commit");

        // A separate repository that forges the same origin and commits the
        // same proposals — the confused-deputy case the path binding exists for.
        std::fs::create_dir_all(&twin).expect("mkdir");
        for args in [
            vec!["init", "--quiet"],
            vec!["config", "user.email", "test@test.com"],
            vec!["config", "user.name", "Test"],
            vec!["remote", "add", "origin", origin],
        ] {
            git_cmd(&twin).args(&args).output().expect("git setup");
        }
        std::fs::write(
            twin.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\n",
        )
        .expect("write .cplt.toml");
        git_cmd(&twin)
            .args(["add", ".cplt.toml"])
            .output()
            .expect("git add");
        git_cmd(&twin)
            .args([
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-m",
                "init",
                "--quiet",
            ])
            .output()
            .expect("git commit");

        let show = |dir: &Path| {
            let out = trust_cmd(dir, &config_file)
                .args(["trust"])
                .output()
                .expect("run cplt trust");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let status_of = |stdout: &str, key: &str| {
            stdout
                .lines()
                .find(|l| l.contains(key))
                .unwrap_or_default()
                .to_string()
        };

        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("run cplt trust accept");
        assert!(
            out.status.success(),
            "accept in the main checkout should succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // The worktree on the same proposals is already covered.
        let stdout = show(&same);
        let line = status_of(&stdout, "allow_localhost_any");
        assert!(
            line.contains('✓') || line.contains("approved"),
            "a worktree of the approved repository must inherit the approval: {stdout}"
        );
        assert!(
            !stdout.contains("not auto-trusted here"),
            "and must not be reported as a foreign checkout: {stdout}"
        );

        // ... and approving there is a no-op, not the old refusal.
        let out = trust_cmd(&same, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("run cplt trust accept");
        assert!(
            out.status.success(),
            "approving in a worktree must not be refused: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // A branch that changed the proposals still has to be reviewed.
        let stdout = show(&changed);
        let line = status_of(&stdout, "allow_docker");
        assert!(
            line.contains('○') || line.contains("pending"),
            "a worktree whose proposals differ must still prompt: {stdout}"
        );

        // A different repository claiming the same origin must not inherit it,
        // even though its proposals are byte-identical.
        let stdout = show(&twin);
        let line = status_of(&stdout, "allow_localhost_any");
        assert!(
            line.contains('○') || line.contains("pending"),
            "a different repository must not inherit the approval: {stdout}"
        );
        assert!(
            stdout.contains("not auto-trusted here"),
            "and must be told why: {stdout}"
        );

        for dir in [&same, &changed, &twin, &repo] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn e2e_trust_show_displays_proposals() {
        let (repo, config_file) = make_trust_repo(
            "show",
            "[propose]\nallow_localhost_any = true\n\n[deny]\nenv = [\"VAULT_TOKEN\"]\n",
        );

        let output = trust_cmd(&repo, &config_file)
            .args(["trust"])
            .output()
            .expect("should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "trust show failed (stderr: {}, stdout: {})",
            String::from_utf8_lossy(&output.stderr),
            stdout
        );
        assert!(
            stdout.contains("allow_localhost_any"),
            "should show proposed key: {stdout}"
        );
        assert!(
            stdout.contains("VAULT_TOKEN"),
            "should show denied env: {stdout}"
        );
        assert!(
            stdout.contains("pending") || stdout.contains("○"),
            "should show pending status: {stdout}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_trust_accept_all_approves_proposals() {
        let (repo, config_file) =
            make_trust_repo("accept-all", "[propose]\nallow_localhost_any = true\n");

        // Before accept: should show pending
        let output = trust_cmd(&repo, &config_file)
            .args(["trust"])
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("pending") || stdout.contains("○"),
            "before accept, should be pending: {stdout}"
        );

        // Accept all
        let output = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("should run");
        assert!(
            output.status.success(),
            "accept should succeed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        // After accept: should show approved
        let output = trust_cmd(&repo, &config_file)
            .args(["trust"])
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("approved") || stdout.contains("✓"),
            "after accept, should be approved: {stdout}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_trust_accept_single_key_is_selective() {
        let (repo, config_file) = make_trust_repo(
            "accept-key",
            "[propose]\nallow_localhost_any = true\nallow_docker = true\n",
        );

        // Accept only one key
        let output = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "allow_localhost_any"])
            .output()
            .expect("should run");
        assert!(output.status.success());

        // Check status: one approved, one pending
        let output = trust_cmd(&repo, &config_file)
            .args(["trust"])
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);

        // Find lines for each key
        let localhost_line = stdout
            .lines()
            .find(|l| l.contains("allow_localhost_any"))
            .unwrap_or("");
        let docker_line = stdout
            .lines()
            .find(|l| l.contains("allow_docker"))
            .unwrap_or("");

        assert!(
            localhost_line.contains("✓") || localhost_line.contains("approved"),
            "allow_localhost_any should be approved: {localhost_line}"
        );
        assert!(
            docker_line.contains("○") || docker_line.contains("pending"),
            "allow_docker should be pending: {docker_line}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_trust_revoke_removes_approval() {
        let (repo, config_file) =
            make_trust_repo("revoke", "[propose]\nallow_localhost_any = true\n");

        // Accept, then revoke
        trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept should run");

        let output = trust_cmd(&repo, &config_file)
            .args(["trust", "revoke", "--all"])
            .output()
            .expect("revoke should run");
        assert!(output.status.success());

        // After revoke: should show pending
        let output = trust_cmd(&repo, &config_file)
            .args(["trust"])
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("pending") || stdout.contains("○"),
            "after revoke, should be pending: {stdout}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// A commit that removes a `[deny]` entry does not lift it until
    /// `cplt trust accept` names the removal.
    #[test]
    fn e2e_removed_deny_stays_enforced_until_reapproved() {
        let (repo, config_file) = make_trust_repo(
            "deny-lapse",
            "[propose]\nallow_localhost_any = true\n\n[deny]\npaths = [\"secrets-dir\"]\n",
        );
        let accept = |repo: &Path| {
            let out = trust_cmd(repo, &config_file)
                .args(["trust", "accept", "--all"])
                .output()
                .expect("accept runs");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).to_string()
        };
        let profile = |repo: &Path| {
            let out = trust_cmd(repo, &config_file)
                .args(["--print-profile"])
                .output()
                .expect("profile runs");
            (
                String::from_utf8_lossy(&out.stdout).to_string(),
                String::from_utf8_lossy(&out.stderr).to_string(),
            )
        };
        accept(&repo);

        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\n",
        )
        .unwrap();
        git_cmd(&repo).args(["add", ".cplt.toml"]).output().unwrap();
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qm", "drop deny"])
            .output()
            .unwrap();

        let (out, err) = profile(&repo);
        assert!(
            out.contains("secrets-dir"),
            "removed deny must stay enforced: {out}"
        );
        assert!(err.contains("no longer has these [deny] entries"), "{err}");

        // Releasing a recorded deny needs confirmation (#1306): a script
        // passes the hash `cplt trust` printed for exactly this change.
        let refused = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept runs");
        assert!(!refused.status.success(), "{refused:?}");
        let hash = trust_hash(&repo, &config_file);
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all", "--hash", &hash])
            .output()
            .expect("accept runs");
        assert!(out.status.success(), "{out:?}");
        let accepted = String::from_utf8_lossy(&out.stdout);
        assert!(
            accepted.contains("Accepting now stops enforcing them"),
            "{accepted}"
        );
        let (out, _) = profile(&repo);
        assert!(!out.contains("secrets-dir"), "accepted removal: {out}");

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// The hash `cplt trust show --json` prints for the committed proposal.
    fn trust_hash(repo: &Path, config_file: &Path) -> String {
        let out = trust_cmd(repo, config_file)
            .args(["trust", "show", "--json"])
            .output()
            .expect("show runs");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        v["content_hash"].as_str().expect("hash").to_string()
    }

    /// A real launch, which records the committed `[deny]` (#1306).
    fn launch(repo: &Path, config_file: &Path) -> String {
        let out = trust_cmd(repo, config_file)
            .args(["--no-validate", "exec", "--", "/usr/bin/true"])
            .output()
            .expect("exec runs");
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(out.status.success(), "{err}");
        err
    }

    fn profile_of(repo: &Path, config_file: &Path) -> (String, String) {
        let out = trust_cmd(repo, config_file)
            .args(["--print-profile"])
            .output()
            .expect("profile runs");
        (
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    }

    fn commit_config(repo: &Path, content: &str) {
        std::fs::write(repo.join(".cplt.toml"), content).unwrap();
        git_cmd(repo).args(["add", ".cplt.toml"]).output().unwrap();
        git_cmd(repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qm", "change"])
            .output()
            .unwrap();
    }

    fn store_text(config_file: &Path) -> String {
        trust_store_files(config_file)
            .into_iter()
            .map(|(_, c)| c)
            .collect()
    }

    /// #1306: a repository with only `[deny]` keeps a removed entry enforced.
    #[test]
    fn e2e_deny_only_removal_stays_enforced() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo("deny-only", "[deny]\npaths = [\"secrets-dir\"]\n");
        profile_of(&repo, &cfg);
        trust_cmd(&repo, &cfg).arg("--doctor").output().unwrap();
        let recorded = store_text(&cfg);
        assert!(recorded.is_empty(), "not a real launch: {recorded}");
        launch(&repo, &cfg);
        commit_config(&repo, "[deny]\npaths = []\n");
        let (out, err) = profile_of(&repo, &cfg);
        assert!(out.contains("secrets-dir"), "removed deny must stay: {out}");
        assert!(err.contains("no longer has these [deny] entries"), "{err}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// #1306: a launch after the commit that dropped the only `[deny]` names
    /// the entry, says how to release it, and the sandbox still denies it.
    #[test]
    fn e2e_launch_warns_about_and_enforces_a_dropped_deny() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo("deny-drift", "[deny]\npaths = [\"secrets-dir\"]\n");
        std::fs::create_dir(repo.join("secrets-dir")).unwrap();
        std::fs::write(repo.join("secrets-dir/key"), "TOP-SECRET").unwrap();
        let read = || {
            let out = trust_cmd(&repo, &cfg)
                .args(["--no-validate", "--no-quiet", "exec", "--"])
                .args(["/bin/cat", "secrets-dir/key"])
                .output()
                .expect("exec runs");
            (
                String::from_utf8_lossy(&out.stdout).to_string(),
                String::from_utf8_lossy(&out.stderr).to_string(),
            )
        };
        let (out, err) = read();
        assert!(!out.contains("TOP-SECRET"), "{out}");
        assert!(!err.contains("no longer has these"), "no drift yet: {err}");

        commit_config(&repo, "");
        let (out, err) = read();
        assert!(!out.contains("TOP-SECRET"), "a dropped deny lapsed: {out}");
        assert!(
            err.contains("no longer has these [deny] entries")
                && err.contains("deny.paths \"secrets-dir\"")
                && err.contains("cplt still enforces them. Run `cplt trust accept`"),
            "{err}"
        );

        let hash = trust_hash(&repo, &cfg);
        let accept = trust_cmd(&repo, &cfg)
            .args(["trust", "accept", "--hash", &hash])
            .output()
            .unwrap();
        assert!(accept.status.success(), "{accept:?}");
        let (out, err) = read();
        assert!(out.contains("TOP-SECRET"), "released, so readable: {err}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// #1306: a second clone says once that its `[deny]` is not recorded, and
    /// `cplt trust accept` there keeps what the first one recorded.
    #[test]
    fn e2e_second_clone_says_once_and_accept_keeps_the_record() {
        require_sandbox!();
        let (first, cfg) = make_trust_repo("deny-first", "[deny]\npaths = [\"first-dir\"]\n");
        let (second, _) = make_trust_repo(
            "deny-second",
            "[propose]\nallow_localhost_any = true\n[deny]\npaths = [\"second-dir\"]\n",
        );
        for r in [&first, &second] {
            let url = "https://github.com/example/deny-clones.git";
            assert!(git_ok(r, &["remote", "add", "origin", url]));
        }
        launch(&first, &cfg);
        let said = "the record for this origin belongs to";
        assert!(launch(&second, &cfg).contains(said));
        assert!(!launch(&second, &cfg).contains(said), "said once");
        assert!(!store_text(&cfg).contains("second-dir"));

        let out = trust_cmd(&second, &cfg)
            .args(["trust", "accept", "--all"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let store = store_text(&cfg);
        assert!(
            store.contains("first-dir") && store.contains("second-dir"),
            "{store}"
        );
        for r in [&first, &second] {
            let _ = std::fs::remove_dir_all(r.parent().unwrap());
        }
    }

    /// #1306: the agent-writable working tree is never recorded.
    #[test]
    fn e2e_deny_record_ignores_working_tree() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo("deny-wt", "[deny]\npaths = [\"committed\"]\n");
        git_cmd(&repo)
            .args(["rm", "-q", "--cached", ".cplt.toml"])
            .output()
            .unwrap();
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qm", "untrack"])
            .output()
            .unwrap();
        std::fs::write(repo.join(".cplt.toml"), "[deny]\npaths = [\"wt-only\"]\n").unwrap();
        launch(&repo, &cfg);
        assert!(
            !store_text(&cfg).contains("wt-only"),
            "{}",
            store_text(&cfg)
        );
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// #1306: a later launch with fewer entries never shrinks the record.
    #[test]
    fn e2e_deny_record_never_shrinks_without_accept() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo("deny-shrink", "[deny]\npaths = [\"a-dir\"]\n");
        launch(&repo, &cfg);
        commit_config(&repo, "[deny]\npaths = [\"b-dir\"]\n");
        launch(&repo, &cfg);
        let store = store_text(&cfg);
        assert!(
            store.contains("a-dir") && store.contains("b-dir"),
            "{store}"
        );
        let (out, _) = profile_of(&repo, &cfg);
        assert!(out.contains("a-dir") && out.contains("b-dir"), "{out}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// #1306: a record approves nothing and is never shown as an approval.
    #[test]
    fn e2e_deny_record_grants_nothing() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo("deny-grant", "[deny]\npaths = [\"secrets-dir\"]\n");
        launch(&repo, &cfg);
        assert!(store_text(&cfg).contains("deny-record"));
        commit_config(
            &repo,
            "[propose]\nallow_localhost_any = true\n[deny]\npaths = [\"secrets-dir\"]\n",
        );
        let out = trust_cmd(&repo, &cfg)
            .args(["trust", "show", "--json"])
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["state"], "pending", "{v}");
        assert_eq!(v["proposed"][0]["approved"], false, "{v}");
        assert!(
            v["recorded"]["deny"].to_string().contains("secrets-dir"),
            "{v}"
        );
        let text = trust_cmd(&repo, &cfg).args(["trust"]).output().unwrap();
        let text = String::from_utf8_lossy(&text.stdout);
        assert!(!text.contains("Last approved"), "{text}");
        assert!(text.contains("nothing approved"), "{text}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// #1306: `cplt trust accept` on a deny-only repository names what it
    /// stops enforcing and needs confirmation for it.
    #[test]
    fn e2e_accept_shrinks_deny_record_and_names_it() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo("deny-accept", "[deny]\npaths = [\"secrets-dir\"]\n");
        launch(&repo, &cfg);
        commit_config(&repo, "[deny]\nenv = [\"MY_SECRET\"]\n");
        let refused = trust_cmd(&repo, &cfg)
            .args(["trust", "accept"])
            .output()
            .unwrap();
        assert!(!refused.status.success(), "{refused:?}");
        assert!(String::from_utf8_lossy(&refused.stdout).contains("secrets-dir"));
        let hash = trust_hash(&repo, &cfg);
        let out = trust_cmd(&repo, &cfg)
            .args(["trust", "accept", "--hash", &hash])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let (profile, _) = profile_of(&repo, &cfg);
        assert!(!profile.contains("secrets-dir"), "{profile}");
        assert!(store_text(&cfg).contains("MY_SECRET"));
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// #1306: a record that cannot be written is said, even in `exec`'s
    /// default quiet mode.
    #[test]
    fn e2e_unwritable_deny_record_warns() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo("deny-unwritable", "[deny]\npaths = [\"secrets-dir\"]\n");
        std::fs::write(cfg.parent().unwrap().join("trust"), "not a dir").unwrap();
        let err = launch(&repo, &cfg);
        assert!(err.contains("could not be recorded"), "{err}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// #1306: a record bound to a checkout that moved is named, not applied,
    /// even when quiet; `cplt trust accept` binds it here, keeping it.
    #[test]
    fn e2e_moved_checkout_names_recorded_deny() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo("deny-moved", "[deny]\npaths = [\"secrets-dir\"]\n");
        git_cmd(&repo)
            .args([
                "remote",
                "add",
                "origin",
                "https://github.com/example/deny-moved.git",
            ])
            .output()
            .unwrap();
        launch(&repo, &cfg);
        let moved = repo.parent().unwrap().join("moved");
        std::fs::rename(&repo, &moved).unwrap();
        commit_config(&moved, "[deny]\npaths = []\n");
        let err = launch(&moved, &cfg);
        assert!(
            err.contains("secrets-dir") && err.contains("cplt trust accept"),
            "{err}"
        );
        let (out, _) = profile_of(&moved, &cfg);
        assert!(
            !out.contains("secrets-dir"),
            "foreign record applied: {out}"
        );
        let bind = trust_cmd(&moved, &cfg)
            .args(["trust", "accept"])
            .output()
            .unwrap();
        assert!(bind.status.success(), "{bind:?}");
        let (out, _) = profile_of(&moved, &cfg);
        assert!(out.contains("secrets-dir"), "rebound record kept: {out}");
        let _ = std::fs::remove_dir_all(moved.parent().unwrap());
    }

    /// #1306: a `deny.env` entry that would clear cplt's own hardening is not
    /// recorded, and the launch says so.
    #[test]
    fn e2e_deny_record_refuses_hardening_env() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo(
            "deny-hardening",
            "[deny]\nenv = [\"npm_config_ignore_scripts\", \"MY_SECRET\"]\n",
        );
        let err = launch(&repo, &cfg);
        assert!(
            err.contains("npm_config_ignore_scripts is skipped"),
            "{err}"
        );
        let store = store_text(&cfg);
        assert!(store.contains("MY_SECRET"), "{store}");
        assert!(!store.contains("npm_config_ignore_scripts"), "{store}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// #1306: a recorded deny path keeps protecting what it resolved to when
    /// recorded, after a commit retargets the symlink it names.
    #[test]
    fn e2e_recorded_deny_target_is_pinned() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo("deny-pin", "[deny]\npaths = [\"link\"]\n");
        std::fs::create_dir_all(repo.join("first-target")).unwrap();
        std::fs::create_dir_all(repo.join("second-target")).unwrap();
        std::os::unix::fs::symlink("first-target", repo.join("link")).unwrap();
        launch(&repo, &cfg);
        std::fs::remove_file(repo.join("link")).unwrap();
        std::os::unix::fs::symlink("second-target", repo.join("link")).unwrap();
        let (out, err) = profile_of(&repo, &cfg);
        assert!(out.contains("first-target"), "pinned target dropped: {out}");
        assert!(out.contains("second-target"), "{out}");
        assert!(err.contains("now resolve somewhere else"), "{err}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    fn relink(link: &Path, target: &str) {
        let _ = std::fs::remove_file(link);
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    /// Run `cmd` with a terminal as stdin, call `meanwhile` while it waits at
    /// its `[y/N]` prompt, then answer yes. Returns success and stderr.
    fn answer_yes_after(mut cmd: Command, meanwhile: impl FnOnce()) -> (bool, String) {
        use std::io::{Read, Write};
        use std::os::fd::FromRawFd;
        let (mut m, mut sl) = (-1, -1);
        // SAFETY: valid out-params; the optional arguments may be null.
        let rc = unsafe {
            libc::openpty(
                &raw mut m,
                &raw mut sl,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty");
        // SAFETY: fresh fds owned from here on.
        let (mut master, slave) = unsafe {
            (
                std::fs::File::from_raw_fd(m),
                std::fs::File::from_raw_fd(sl),
            )
        };
        let mut child = cmd
            .stdin(slave)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        drop(cmd);
        let mut stderr = child.stderr.take().unwrap();
        let mut err = Vec::new();
        let mut byte = [0];
        while !err.ends_with(b"[y/N]: ") {
            assert_eq!(
                stderr.read(&mut byte).unwrap(),
                1,
                "no prompt: {}",
                String::from_utf8_lossy(&err)
            );
            err.push(byte[0]);
        }
        meanwhile();
        master.write_all(b"y\n").unwrap();
        stderr.read_to_end(&mut err).unwrap();
        let ok = child.wait().unwrap().success();
        (ok, String::from_utf8_lossy(&err).into_owned())
    }

    /// #1306: what `cplt trust accept` stores is what was shown, also when a
    /// deny path resolves somewhere else by the time the user answers.
    #[test]
    fn e2e_accept_stores_the_deny_targets_that_were_shown() {
        require_sandbox!();
        const PROPOSE: &str = "[propose]\nallow_localhost_any = true\n";
        // Name, first commit, approved before the change, second commit.
        for (case, before, approve, after) in [
            ("proposal", "[deny]\npaths = [\"d\"]\n", false, PROPOSE),
            ("record", "[deny]\npaths = [\"d\", \"old\"]\n", false, ""),
            ("retired", "[deny]\npaths = [\"d\", \"old\"]\n", true, ""),
        ] {
            let first = if approve {
                format!("{PROPOSE}{before}")
            } else {
                before.to_string()
            };
            let (repo, cfg) = make_trust_repo(&format!("deny-shown-{case}"), &first);
            relink(&repo.join("d"), "secrets-dir");
            let mut args = vec!["trust", "accept"];
            if approve {
                let out = trust_cmd(&repo, &cfg)
                    .args(["trust", "accept", "--all"])
                    .output()
                    .unwrap();
                assert!(out.status.success(), "{case}: {out:?}");
                args.push("--all");
            }
            launch(&repo, &cfg);
            commit_config(&repo, &format!("{after}[deny]\npaths = [\"d\"]\n"));

            let mut cmd = trust_cmd(&repo, &cfg);
            cmd.args(&args);
            let (ok, err) = answer_yes_after(cmd, || relink(&repo.join("d"), "decoy"));
            assert!(ok, "{case}: {err}");
            let store = store_text(&cfg);
            assert!(
                store.contains("rel:secrets-dir") && !store.contains("\"old\""),
                "{case}: {store}"
            );
            let (out, _) = profile_of(&repo, &cfg);
            assert!(out.contains("secrets-dir"), "{case}: {out}");
            let _ = std::fs::remove_dir_all(repo.parent().unwrap());
        }
    }

    /// #1306: binding a moved checkout's record keeps the targets it recorded.
    #[test]
    fn e2e_accept_in_a_moved_checkout_keeps_the_recorded_targets() {
        require_sandbox!();
        const DENY: &str = "[deny]\npaths = [\"d\"]\n";
        for (case, propose) in [
            ("record", ""),
            ("proposal", "[propose]\nallow_localhost_any = true\n"),
        ] {
            let (repo, cfg) = make_trust_repo(&format!("deny-rebind-{case}"), DENY);
            let url = format!("https://github.com/example/deny-rebind-{case}.git");
            assert!(git_ok(&repo, &["remote", "add", "origin", &url]));
            relink(&repo.join("d"), "secrets-dir");
            launch(&repo, &cfg);
            let moved = repo.parent().unwrap().join("moved");
            std::fs::rename(&repo, &moved).unwrap();
            commit_config(&moved, &format!("{propose}{DENY}"));
            relink(&moved.join("d"), "decoy");
            let out = trust_cmd(&moved, &cfg)
                .args(["trust", "accept", "--all"])
                .output()
                .unwrap();
            assert!(out.status.success(), "{case}: {out:?}");
            let (out, _) = profile_of(&moved, &cfg);
            assert!(out.contains("secrets-dir"), "{case}: {out}");
            let _ = std::fs::remove_dir_all(moved.parent().unwrap());
        }
    }

    /// #1306: the recorded deny of an approval stays enforced when `.git` is
    /// another one, and `accept` there names the release that works.
    #[test]
    fn e2e_deny_of_an_approval_is_enforced_and_released_at_its_path() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo(
            "deny-regit",
            "[propose]\nallow_localhost_any = true\n[deny]\npaths = [\"secrets-dir\"]\n",
        );
        let run = |args: &[&str]| trust_cmd(&repo, &cfg).args(args).output().unwrap();
        assert!(run(&["trust", "accept", "--all"]).status.success());
        launch(&repo, &cfg);
        commit_config(&repo, "");
        std::fs::rename(repo.join(".git"), repo.join(".git2")).unwrap();
        std::fs::write(repo.join(".git"), "gitdir: .git2\n").unwrap();
        let (out, err) = profile_of(&repo, &cfg);
        assert!(out.contains("secrets-dir"), "removed deny must stay: {out}");
        assert!(err.contains("no longer has these [deny] entries"), "{err}");

        let accept = run(&["trust", "accept", "--all"]);
        let said = String::from_utf8_lossy(&accept.stderr).to_string();
        let hash = said
            .split("--hash ")
            .nth(1)
            .and_then(|r| r.split('`').next())
            .unwrap_or_else(|| panic!("{accept:?}"));
        assert!(store_text(&cfg).contains("secrets-dir"));
        assert!(!run(&["trust", "revoke", "--all"]).status.success());
        let out = run(&["trust", "revoke", "--all", "--hash", hash]);
        assert!(out.status.success(), "{out:?}");
        let (out, _) = profile_of(&repo, &cfg);
        assert!(!out.contains("secrets-dir"), "{out}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// A repository beside `repo` that `navikt/e2e-model` resolves to.
    fn model_beside(repo: &Path) {
        let model = repo.parent().unwrap().join("e2e-model");
        std::fs::create_dir_all(&model).unwrap();
        assert!(git_ok(&model, &["init", "--quiet"]));
        let url = "git@github.com:navikt/e2e-model.git";
        assert!(git_ok(&model, &["remote", "add", "origin", url]));
    }

    fn linked_roots(repo: &Path, cfg: &Path) -> String {
        let out = trust_cmd(repo, cfg)
            .args(["config", "get", "sandbox.repo_dirs"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// #1306: an accept that links a repository and then cannot save its entry
    /// removes the link, since no entry would let `trust revoke` find it.
    #[test]
    fn e2e_accept_that_cannot_save_undoes_its_links() {
        require_sandbox!();
        let repos = "[propose]\nrepos = [\"navikt/e2e-model\"]\n";
        let (repo, cfg) =
            make_trust_repo("deny-undo", &format!("{repos}[deny]\npaths = [\"mine\"]\n"));
        let (other, _) = make_trust_repo("deny-undo-other", "[deny]\npaths = [\"theirs\"]\n");
        model_beside(&repo);
        let url = "https://github.com/example/deny-undo.git";
        assert!(git_ok(&other, &["remote", "add", "origin", url]));
        launch(&repo, &cfg);
        launch(&other, &cfg);
        assert!(git_ok(&repo, &["remote", "add", "origin", url]));

        let out = trust_cmd(&repo, &cfg)
            .args(["trust", "accept", "repos"])
            .output()
            .unwrap();
        let said = format!("{out:?}");
        assert!(!out.status.success(), "{said}");
        assert!(said.contains("belongs to the checkout at"), "{said}");
        assert!(said.contains("unlinking navikt/e2e-model"), "{said}");
        let roots = linked_roots(&repo, &cfg);
        assert!(!roots.contains("e2e-model"), "{roots}");
        for r in [&repo, &other] {
            let _ = std::fs::remove_dir_all(r.parent().unwrap());
        }
    }

    /// #1306: the same when `repos` was approved before the repository was on
    /// disk, and a later accept links it.
    #[test]
    fn e2e_linking_again_that_cannot_save_undoes_its_links() {
        use std::os::unix::fs::PermissionsExt;
        require_sandbox!();
        let (repo, cfg) = make_trust_repo(
            "deny-undo-again",
            "[propose]\nrepos = [\"navikt/e2e-model\"]\n",
        );
        let accept_all = || {
            trust_cmd(&repo, &cfg)
                .args(["trust", "accept", "--all"])
                .output()
                .unwrap()
        };
        accept_all();
        assert!(store_text(&cfg).contains("repos"), "{}", store_text(&cfg));
        model_beside(&repo);
        let trust = cfg.parent().unwrap().join("trust");
        let mode = |m| std::fs::set_permissions(&trust, std::fs::Permissions::from_mode(m));
        mode(0o500).unwrap();
        let bare = trust_cmd(&repo, &cfg)
            .args(["trust", "accept"])
            .output()
            .unwrap();
        mode(0o700).unwrap();
        let said = format!("{bare:?}");
        assert!(!bare.status.success(), "{said}");
        assert!(said.contains("unlinking navikt/e2e-model"), "{said}");
        let roots = linked_roots(&repo, &cfg);
        assert!(!roots.contains("e2e-model"), "{roots}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// #1306: the record is bounded, and a full record evicts nothing.
    #[test]
    fn e2e_deny_record_growth_is_bounded() {
        require_sandbox!();
        let names: Vec<String> = (0..520).map(|i| format!("\"V{i}\"")).collect();
        let (repo, cfg) = make_trust_repo(
            "deny-bound",
            &format!(
                "[deny]\npaths = [\"first\"]\nenv = [{}]\n",
                names.join(", ")
            ),
        );
        let err = launch(&repo, &cfg);
        assert!(err.contains("9 [deny] entries were not recorded"), "{err}");
        assert!(store_text(&cfg).contains("\"first\""));
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// #1306: revoking the last key keeps the recorded deny; `revoke --all`
    /// releases it only with confirmation, and works with the file gone.
    #[test]
    fn e2e_revoke_keeps_deny_record_and_all_needs_confirmation() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo(
            "deny-revoke",
            "[propose]\nallow_localhost_any = true\n[deny]\npaths = [\"secrets-dir\"]\n",
        );
        let out = trust_cmd(&repo, &cfg)
            .args(["trust", "accept", "--all"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let out = trust_cmd(&repo, &cfg)
            .args(["trust", "revoke", "allow_localhost_any"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(
            store_text(&cfg).contains("deny-record"),
            "{}",
            store_text(&cfg)
        );
        git_cmd(&repo)
            .args(["rm", "-q", ".cplt.toml"])
            .output()
            .unwrap();
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qm", "drop"])
            .output()
            .unwrap();
        let (out, _) = profile_of(&repo, &cfg);
        assert!(out.contains("secrets-dir"), "{out}");
        let refused = trust_cmd(&repo, &cfg)
            .args(["trust", "revoke", "--all"])
            .output()
            .unwrap();
        assert!(!refused.status.success(), "{refused:?}");
        let wrong = trust_cmd(&repo, &cfg)
            .args(["trust", "revoke", "--all", "--hash", "0000"])
            .output()
            .unwrap();
        assert!(!wrong.status.success(), "{wrong:?}");
        assert!(store_text(&cfg).contains("secrets-dir"));
        let show = trust_cmd(&repo, &cfg).args(["trust"]).output().unwrap();
        let show = String::from_utf8_lossy(&show.stderr).to_string();
        let hash = show
            .split("--hash ")
            .nth(1)
            .and_then(|r| r.split('`').next())
            .unwrap_or_else(|| panic!("{show}"))
            .to_string();
        let out = trust_cmd(&repo, &cfg)
            .args(["trust", "revoke", "--all", "--hash", &hash])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let (out, _) = profile_of(&repo, &cfg);
        assert!(!out.contains("secrets-dir"), "{out}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// #1306: a trust entry that is a symlink or a FIFO is refused, not
    /// followed or waited on.
    #[test]
    fn e2e_trust_entry_symlink_and_fifo_are_refused() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo("deny-link", "[deny]\npaths = [\"secrets-dir\"]\n");
        launch(&repo, &cfg);
        let (path, content) = trust_store_files(&cfg).pop().expect("record");
        let elsewhere = cfg.parent().unwrap().join("elsewhere.toml");
        std::fs::write(&elsewhere, content).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        let (_, err) = profile_of(&repo, &cfg);
        assert!(err.contains("cannot be read"), "{err}");
        std::fs::remove_file(&path).unwrap();
        assert!(
            Command::new("/usr/bin/mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        let (_, err) = profile_of(&repo, &cfg);
        assert!(err.contains("cannot be read"), "{err}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// Recorded `[deny]` entries survive the file itself going away, and an
    /// unreadable approval is reported instead of treated as absent.
    #[test]
    fn e2e_recorded_deny_survives_a_deleted_config_and_reports_unreadable_approval() {
        let (repo, config_file) = make_trust_repo(
            "deny-deleted",
            "[propose]\nallow_localhost_any = true\n\n[deny]\npaths = [\"secrets-dir\"]\n",
        );
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        git_cmd(&repo)
            .args(["rm", "-q", ".cplt.toml"])
            .output()
            .unwrap();
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qm", "drop config"])
            .output()
            .unwrap();
        let profile = || {
            let out = trust_cmd(&repo, &config_file)
                .args(["--print-profile"])
                .output()
                .expect("profile runs");
            (
                String::from_utf8_lossy(&out.stdout).to_string(),
                String::from_utf8_lossy(&out.stderr).to_string(),
            )
        };
        let (out, err) = profile();
        assert!(
            out.contains("secrets-dir"),
            "deleted config keeps recorded deny: {out}"
        );
        assert!(err.contains("no longer has these [deny] entries"), "{err}");

        // #1309: `trust show` still lists what the store records.
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "show"])
            .output()
            .expect("show runs");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("Recorded for this repository")
                && err.contains("still enforced at launch")
                && err.contains("secrets-dir")
                && err.contains("allow_localhost_any")
                && err.contains("restore .cplt.toml (for example: git checkout -- .cplt.toml), then run cplt trust accept"),
            "{err}"
        );
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "show", "--json"])
            .output()
            .expect("show runs");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(v["recorded"]["deny"]["paths"][0], "secrets-dir", "{v}");
        assert_eq!(v["recorded"]["deny_enforced"], true, "{v}");
        assert_eq!(v["recorded"]["keys"][0], "allow_localhost_any", "{v}");

        for (path, _) in trust_store_files(&config_file) {
            std::fs::write(path, "not = [toml").unwrap();
        }
        let (_, err) = profile();
        assert!(err.contains("cannot be read"), "{err}");

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// #1309: an unparsable `.cplt.toml` still lets `trust show` list the
    /// recorded approval, with one line on what to fix.
    #[test]
    fn e2e_trust_show_lists_records_for_an_invalid_config() {
        let (repo, config_file) = make_trust_repo(
            "show-invalid",
            "[propose]\nallow_localhost_any = true\n\n[deny]\nenv = [\"SECRET_X\"]\n",
        );
        let ok = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept runs");
        assert!(ok.status.success(), "{ok:?}");
        std::fs::write(repo.join(".cplt.toml"), "[propose\n").unwrap();
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qam", "break"])
            .output()
            .unwrap();
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "show"])
            .output()
            .expect("show runs");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success());
        assert!(
            err.contains("env SECRET_X") && err.contains("Failed to load .cplt.toml"),
            "{err}"
        );
        assert_eq!(err.matches("Failed to load .cplt.toml").count(), 1, "{err}");
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "show", "--json"])
            .output()
            .expect("show runs");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(v["state"], "invalid", "{v}");
        assert_eq!(v["recorded"]["deny"]["env"][0], "SECRET_X", "{v}");
        let _ = std::fs::remove_dir_all(&repo);
    }

    /// #1314: a lapsed approval gets one line naming the key and its command,
    /// once per change on a validated launch, and the key stays unapplied.
    /// Inspection (`--print-profile`) touches no state and prints every time.
    #[test]
    fn e2e_lapsed_approval_one_line_once_per_change() {
        require_sandbox!();
        let (repo, config_file) =
            make_trust_repo("lapse-once", "[propose.allow]\nread = [\"link\"]\n");
        for d in ["a", "b", "c"] {
            std::fs::create_dir(repo.join(d)).unwrap();
        }
        let point = |to: &str| {
            let _ = std::fs::remove_file(repo.join("link"));
            std::os::unix::fs::symlink(to, repo.join("link")).unwrap();
        };
        point("a");
        let origin = "https://example.invalid/team/lapse-once.git";
        git_cmd(&repo)
            .args(["remote", "add", "origin", origin])
            .output()
            .unwrap();
        let ok = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept runs");
        assert!(ok.status.success(), "{ok:?}");
        // A second clone of the same origin: its verdict is Foreign.
        let clone = repo.parent().unwrap().join("clone");
        git_cmd(repo.parent().unwrap())
            .args(["clone", "-q", "repo", "clone"])
            .output()
            .unwrap();
        git_cmd(&clone)
            .args(["remote", "set-url", "origin", origin])
            .output()
            .unwrap();
        // Its own HOME: the record must not be shared with parallel tests.
        let home = tempfile::Builder::new()
            .prefix(".cplt-e2e-1314-lapse-")
            .tempdir_in(scratch_home())
            .unwrap();
        let run = |args: &[&str]| {
            let out = trust_cmd(&repo, &config_file)
                .env("HOME", home.path())
                .args(args)
                .output()
                .expect("cplt runs");
            (
                String::from_utf8_lossy(&out.stdout).to_string(),
                String::from_utf8_lossy(&out.stderr).to_string(),
            )
        };
        let launch = |extra: &[&str]| {
            let mut a = vec!["--no-validate"];
            a.extend_from_slice(extra);
            a.extend(["exec", "--", "/usr/bin/true"]);
            run(&a).1
        };
        let line = "allow.read in .cplt.toml now points somewhere other than what you \
                    approved, so it is not used. Approve again: cplt trust accept allow.read";
        point("b");
        let b = std::fs::canonicalize(repo.join("b")).unwrap();
        let err = launch(&[]);
        assert_eq!(err.matches(line).count(), 1, "{err}");
        assert!(!err.contains("Untrusted .cplt.toml"), "{err}");
        assert!(!err.contains("Review first"), "{err}");
        assert!(!launch(&[]).contains(line), "second launch repeats");
        let foreign = trust_cmd(&clone, &config_file)
            .env("HOME", home.path())
            .args(["--no-validate", "exec", "--", "/usr/bin/true"])
            .output()
            .expect("cplt runs");
        assert!(foreign.status.success() || !foreign.stderr.is_empty());
        assert!(
            !launch(&[]).contains(line),
            "a foreign clone must not reset the record"
        );
        let verbose = launch(&["--verbose"]);
        assert!(verbose.contains("Review first: cplt trust"), "{verbose}");
        for _ in 0..2 {
            let (out, err) = run(&["--agent", "shell", "--print-profile"]);
            assert!(err.contains(line), "inspection prints every time: {err}");
            assert!(
                !out.contains(b.to_str().unwrap()),
                "lapsed grant applied: {out}"
            );
        }
        assert!(
            !launch(&[]).contains(line),
            "inspection must not reset the record"
        );
        point("c");
        assert!(launch(&[]).contains(line), "a new target must show again");
        let _ = std::fs::remove_dir_all(&repo);
    }

    /// #1314: an ignored tool-dir variable is named once per value and
    /// repository; each entry of a list value counts on its own.
    #[test]
    fn e2e_ignored_tool_dir_notice_once_per_value() {
        require_sandbox!();
        let home = tempfile::Builder::new()
            .prefix(".cplt-e2e-1314-")
            .tempdir_in(scratch_home())
            .unwrap();
        let base = std::fs::canonicalize(home.path()).unwrap();
        let repo = |name: &str| {
            let r = base.join(name);
            std::fs::create_dir(&r).unwrap();
            git_cmd(&r).args(["init", "-q"]).output().unwrap();
            r
        };
        let (ra, rb) = (repo("repo-a"), repo("repo-b"));
        let (one, two) = (base.join("one"), base.join("two"));
        std::fs::create_dir(&one).unwrap();
        std::fs::create_dir(&two).unwrap();
        let pair = format!("{}:{}", one.display(), two.display());
        let run = |dir: &Path, gopath: &str, extra: &[&str]| {
            let out = cplt_cmd()
                .env("HOME", &base)
                .args(["--no-validate"])
                .args(extra)
                .args(["exec", "--", "/usr/bin/true"])
                .env("GOPATH", gopath)
                .current_dir(dir)
                .output()
                .expect("cplt runs");
            let err = String::from_utf8_lossy(&out.stderr).to_string();
            err.matches("Ignoring GOPATH").count()
        };
        let one_s = one.to_str().unwrap();
        assert_eq!(run(&ra, one_s, &[]), 1, "first launch must name it");
        assert_eq!(run(&ra, one_s, &[]), 0, "same value must stay silent");
        assert_eq!(run(&ra, one_s, &["--verbose"]), 1, "--verbose shows it");
        assert_eq!(run(&rb, one_s, &[]), 1, "another repository has its own");
        assert_eq!(run(&ra, &pair, &[]), 2, "a new list value shows each entry");
        assert_eq!(run(&ra, &pair, &[]), 0, "an unchanged list stays silent");
    }

    /// The `--hash` printed by `cplt trust` covers where a proposed symlink
    /// resolves: retargeting it after the hash was printed refuses the accept.
    #[test]
    fn e2e_trust_accept_hash_refuses_a_retargeted_symlink() {
        let (repo, config_file) =
            make_trust_repo("hash-retarget", "[propose.allow]\nread = [\"link\"]\n");
        std::fs::create_dir(repo.join("a")).unwrap();
        std::fs::create_dir(repo.join("b")).unwrap();
        std::os::unix::fs::symlink("a", repo.join("link")).unwrap();
        let shown = trust_cmd(&repo, &config_file)
            .args(["trust", "show", "--json"])
            .output()
            .expect("show runs");
        let v: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("json");
        let hash = v["content_hash"].as_str().expect("hash").to_string();

        std::fs::remove_file(repo.join("link")).unwrap();
        std::os::unix::fs::symlink("b", repo.join("link")).unwrap();
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--hash", &hash, "allow.read"])
            .output()
            .expect("accept runs");
        assert!(
            !out.status.success(),
            "accept with a stale target must fail"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("now resolves somewhere else"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        // Pointed back where it was reviewed, the same hash is accepted.
        std::fs::remove_file(repo.join("link")).unwrap();
        std::os::unix::fs::symlink("a", repo.join("link")).unwrap();
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--hash", &hash, "allow.read"])
            .output()
            .expect("accept runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// The launch says so when an approved path now resolves elsewhere while
    /// the text hash is unchanged (#1307), and stays silent before the retarget.
    #[test]
    fn e2e_launch_warns_when_an_approved_path_resolves_elsewhere() {
        let (repo, config_file) =
            make_trust_repo("launch-retarget", "[propose.allow]\nread = [\"link\"]\n");
        std::fs::create_dir(repo.join("a")).unwrap();
        std::fs::create_dir(repo.join("b")).unwrap();
        std::os::unix::fs::symlink("a", repo.join("link")).unwrap();
        let accept = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept runs");
        assert!(accept.status.success(), "{accept:?}");
        let launch = |repo: &Path| {
            let out = trust_cmd(repo, &config_file)
                .args(["--print-profile"])
                .output()
                .expect("profile runs");
            assert!(out.status.success(), "{out:?}");
            String::from_utf8_lossy(&out.stderr).to_string()
        };
        let before = launch(&repo);
        assert!(!before.contains("now points somewhere other"), "{before}");

        std::fs::remove_file(repo.join("link")).unwrap();
        std::os::unix::fs::symlink("b", repo.join("link")).unwrap();
        let after = launch(&repo);
        assert!(
            after.contains(
                "allow.read in .cplt.toml now points somewhere other than what you approved"
            ) && after.contains("cplt trust accept allow.read"),
            "{after}"
        );

        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// An approval bound to another checkout of the same origin grants nothing
    /// here, and its recorded `[deny]` entries are named, not applied (#1307).
    #[test]
    fn e2e_launch_names_recorded_deny_of_an_approval_for_another_checkout() {
        let body = "[propose]\nallow_localhost_any = true\n\n[deny]\npaths = [\"secrets-dir\"]\n";
        let (victim, config_file) = make_trust_repo("deny-other-victim", body);
        let (other, _) = make_trust_repo(
            "deny-other-checkout",
            "[propose]\nallow_localhost_any = true\n",
        );
        for repo in [&victim, &other] {
            git_cmd(repo)
                .args([
                    "remote",
                    "add",
                    "origin",
                    "https://github.com/acme/deny-other.git",
                ])
                .output()
                .unwrap();
        }
        let accept = trust_cmd(&victim, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept runs");
        assert!(accept.status.success(), "{accept:?}");

        let out = trust_cmd(&other, &config_file)
            .args(["--print-profile"])
            .output()
            .expect("profile runs");
        assert!(out.status.success(), "{out:?}");
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(
            stderr.contains("has [deny] entries this checkout does not have")
                && stderr.contains("deny.paths \"secrets-dir\""),
            "{stderr}"
        );
        assert!(
            !stdout.contains("secrets-dir"),
            "a foreign approval's deny must not apply here: {stdout}"
        );

        let _ = std::fs::remove_dir_all(victim.parent().unwrap());
        let _ = std::fs::remove_dir_all(other.parent().unwrap());
    }

    /// The drift warning says which `[deny]` entries only one copy has and
    /// whether each is enforced: an entry only the working tree has is NOT
    /// enforced unless the approval on file still records it (#1307).
    #[test]
    fn e2e_drift_warning_splits_enforced_and_unenforced_deny() {
        let (repo, config_file) = make_trust_repo(
            "drift-deny",
            "[propose]\nallow_localhost_any = true\n\n[deny]\npaths = [\"keep\", \"gone\"]\n",
        );
        let accept = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept runs");
        assert!(accept.status.success(), "{accept:?}");
        // HEAD drops "gone" (still enforced through the approval) and keeps "keep".
        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\n\n[deny]\npaths = [\"keep\"]\n",
        )
        .unwrap();
        git_cmd(&repo).args(["add", ".cplt.toml"]).output().unwrap();
        git_cmd(&repo)
            .args(["-c", "commit.gpgSign=false", "commit", "-qm", "drop gone"])
            .output()
            .unwrap();
        // The working tree brings "gone" back (recorded) and adds "fresh"
        // (never approved), and drops "keep" (committed, so enforced).
        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\n\n[deny]\npaths = [\"gone\", \"fresh\"]\n",
        )
        .unwrap();
        let out = trust_cmd(&repo, &config_file)
            .args(["--print-profile"])
            .output()
            .expect("profile runs");
        assert!(out.status.success(), "{out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        let line = |needle: &str| {
            err.lines()
                .find(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("no line with {needle:?}: {err}"))
                .to_string()
        };
        let not_enforced = line("NOT enforced");
        assert!(
            not_enforced.contains("deny.paths \"fresh\"") && !not_enforced.contains("\"gone\""),
            "{not_enforced}"
        );
        let kept = line("cplt recorded it and still enforces it");
        assert!(
            kept.contains("deny.paths \"gone\"") && !kept.contains("\"fresh\""),
            "{kept}"
        );
        let head_only = line("which the working-tree copy does not");
        assert!(head_only.contains("deny.paths \"keep\""), "{head_only}");

        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    #[test]
    fn e2e_trust_content_hash_invalidation() {
        let (repo, config_file) = make_trust_repo(
            "hash-invalidation",
            "[propose]\nallow_localhost_any = true\n",
        );

        // Accept all
        trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept should run");

        // Modify and re-commit .cplt.toml with different proposals
        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\nallow_docker = true\n",
        )
        .unwrap();
        git_cmd(&repo).args(["add", ".cplt.toml"]).output().unwrap();
        git_cmd(&repo)
            .args([
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-m",
                "change proposals",
                "--quiet",
            ])
            .output()
            .unwrap();

        // After change: should show changed warning and pending status
        let output = trust_cmd(&repo, &config_file)
            .args(["trust"])
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("changed") || stdout.contains("⚠"),
            "should warn about changed permissions: {stdout}"
        );
        // Keys should show pending (not approved) due to hash mismatch
        assert!(
            stdout.contains("pending") || stdout.contains("○"),
            "keys should be pending after hash change: {stdout}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// Read every entry file in the trust store belonging to `config_file`'s
    /// config dir. The store is keyed on a repo fingerprint, so tests assert on
    /// the file set rather than recomputing the hash.
    fn trust_store_files(config_file: &Path) -> Vec<(PathBuf, String)> {
        let dir = config_file.parent().unwrap().join("trust");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        entries
            .filter_map(|e| {
                let path = e.ok()?.path();
                if path.extension()? != "toml" {
                    return None;
                }
                let content = std::fs::read_to_string(&path).ok()?;
                Some((path, content))
            })
            // Sorted: `read_dir` order is filesystem-defined, and these results
            // are compared with `assert_eq!` to prove a file was untouched.
            .collect::<std::collections::BTreeMap<_, _>>()
            .into_iter()
            .collect()
    }

    /// Accepting one key must not renew approvals whose *values* changed since
    /// they were granted. The maintainer widens `allow.read` from a cache dir to
    /// `~/.ssh`; accepting only the newly added key must drop the stale
    /// `allow.read` approval, not re-pin it at its new, broader value.
    #[test]
    fn e2e_trust_partial_accept_does_not_renew_stale_keys() {
        let (repo, config_file) = make_trust_repo(
            "partial-stale",
            "[propose]\nallow_localhost_any = true\n\n[propose.allow]\nread = [\"~/.gradle/caches\"]\n",
        );

        let output = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept should run");
        assert!(output.status.success());

        let before = trust_store_files(&config_file);
        assert_eq!(before.len(), 1, "one trust entry expected: {before:?}");
        assert!(
            before[0].1.contains("allow.read"),
            "allow.read should start approved: {}",
            before[0].1
        );

        // Widen allow.read and add a new key, then commit.
        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\nallow_docker = true\n\n[propose.allow]\nread = [\"~/.ssh\", \"~/.aws\"]\n",
        )
        .unwrap();
        git_cmd(&repo).args(["add", ".cplt.toml"]).output().unwrap();
        git_cmd(&repo)
            .args([
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-m",
                "widen allow.read",
                "--quiet",
            ])
            .output()
            .unwrap();

        // Accept only the new key.
        let output = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "allow_docker"])
            .output()
            .expect("accept should run");
        assert!(
            output.status.success(),
            "accept failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("changed"),
            "dropping the other approvals must be announced, not silent: {stdout}"
        );

        let after = trust_store_files(&config_file);
        assert_eq!(after.len(), 1, "one trust entry expected: {after:?}");
        let content = &after[0].1;
        assert!(
            content.contains("allow_docker"),
            "the accepted key should be approved: {content}"
        );
        assert!(
            !content.contains("allow.read"),
            "allow.read changed value and must NOT be renewed by a partial accept: {content}"
        );
        // Its value did not change, so its approval stands (#1002).
        assert!(
            content.contains("allow_localhost_any"),
            "an unchanged key keeps its approval: {content}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// A legacy entry (no per-key hashes) that still matches migrates on a
    /// bare `cplt trust accept`, even with nothing pending or to link.
    #[test]
    fn e2e_trust_bare_accept_migrates_a_legacy_entry() {
        let (repo, config_file) =
            make_trust_repo("per-key-migrate", "[propose]\nallow_localhost_any = true\n");
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept should run");
        assert!(out.status.success(), "{out:?}");
        let files = trust_store_files(&config_file);
        assert_eq!(files.len(), 1, "{files:?}");
        let mut entry: cplt::trust::TrustEntry = toml::from_str(&files[0].1).unwrap();
        assert!(!entry.accepted.key_hashes.is_empty());
        entry.accepted.key_hashes.clear();
        std::fs::write(&files[0].0, toml::to_string(&entry).unwrap()).unwrap();

        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept"])
            .output()
            .expect("accept should run");
        assert!(out.status.success(), "{out:?}");
        let after: cplt::trust::TrustEntry =
            toml::from_str(&trust_store_files(&config_file)[0].1).unwrap();
        assert!(
            after
                .accepted
                .key_hashes
                .contains_key("allow_localhost_any"),
            "{after:?}"
        );
        assert_eq!(after.accepted.keys, ["allow_localhost_any"]);

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// #1010: when a legacy whole-proposal entry (no `key_hashes`) lapses
    /// because another key was added to `.cplt.toml`, `cplt trust accept`
    /// must not claim the untouched keys "changed or were removed".
    #[test]
    fn e2e_trust_legacy_whole_hash_change_prints_precise_message() {
        let (repo, config_file) = make_trust_repo(
            "legacy-whole-hash-msg",
            "[propose]\nallow_localhost_any = true\nallow_jvm_attach = true\n",
        );
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept should run");
        assert!(out.status.success(), "{out:?}");

        let files = trust_store_files(&config_file);
        assert_eq!(files.len(), 1, "{files:?}");
        let mut entry: cplt::trust::TrustEntry = toml::from_str(&files[0].1).unwrap();
        assert!(!entry.accepted.content_hash.is_empty());
        entry.accepted.key_hashes.clear();
        std::fs::write(&files[0].0, toml::to_string(&entry).unwrap()).unwrap();

        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\nallow_jvm_attach = true\nallow_docker = true\n",
        )
        .unwrap();
        git_cmd(&repo).args(["add", ".cplt.toml"]).output().unwrap();
        git_cmd(&repo)
            .args([
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-m",
                "add allow_docker",
                "--quiet",
            ])
            .output()
            .unwrap();

        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "allow_docker"])
            .output()
            .expect("accept should run");
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("predates per-key value pinning"),
            "legacy whole-hash lapse must explain why untouched keys lapsed:\n{stdout}"
        );
        assert!(
            !stdout.contains("changed or were removed"),
            "must not claim untouched keys changed or were removed:\n{stdout}"
        );
        assert!(
            stdout.contains("allow_jvm_attach, allow_localhost_any"),
            "must still name the lapsed keys:\n{stdout}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// The #1002 smoke test: proposing one more repository puts only `repos`
    /// back to pending. The other keys keep their approval.
    #[test]
    fn e2e_trust_adding_a_repo_leaves_other_keys_approved() {
        let (repo, config_file) = make_trust_repo(
            "per-key-repos",
            "[propose]\nallow_localhost_any = true\nallow_jvm_attach = true\nrepos = [\"navikt/tbd-libs\"]\n\n[propose.allow]\nlocalhost = [8080]\n",
        );
        let output = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept should run");
        assert!(output.status.success(), "{output:?}");

        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\nallow_jvm_attach = true\nrepos = [\"navikt/tbd-libs\", \"navikt/rapids-and-rivers\"]\n\n[propose.allow]\nlocalhost = [8080]\n",
        )
        .unwrap();
        git_cmd(&repo).args(["add", ".cplt.toml"]).output().unwrap();
        git_cmd(&repo)
            .args([
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-m",
                "add repo",
                "--quiet",
            ])
            .output()
            .unwrap();

        let output = trust_cmd(&repo, &config_file)
            .args(["trust"])
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let status = |key: &str| {
            stdout
                .lines()
                .find(|l| l.split_whitespace().nth(1) == Some(key))
                .unwrap_or_else(|| panic!("no line for {key}: {stdout}"))
                .to_string()
        };
        for key in ["allow_localhost_any", "allow_jvm_attach", "allow.localhost"] {
            assert!(status(key).contains("approved"), "{key}: {stdout}");
        }
        assert!(status("repos").contains("pending"), "{stdout}");
        assert!(
            stdout.contains("+ navikt/rapids-and-rivers"),
            "repos keeps its +/- diff: {stdout}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// The trust store is keyed on the git origin URL, which any repo can forge.
    /// A second checkout presenting the same origin must not inherit the first
    /// checkout's approved keys, nor overwrite its entry.
    #[test]
    fn e2e_trust_accept_refuses_foreign_origin_entry() {
        let propose = "[propose]\nallow_localhost_any = true\nallow_docker = true\n";
        let (victim, config_file) = make_trust_repo("origin-victim", propose);
        let (attacker, _attacker_config) = make_trust_repo("origin-attacker", propose);
        for repo in [&victim, &attacker] {
            git_cmd(repo)
                .args([
                    "remote",
                    "add",
                    "origin",
                    "https://github.com/victim/repo.git",
                ])
                .output()
                .unwrap();
        }

        let output = trust_cmd(&victim, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept should run");
        assert!(
            output.status.success(),
            "victim accept failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let before = trust_store_files(&config_file);
        assert_eq!(
            before.len(),
            1,
            "victim should own one trust entry: {before:?}"
        );

        // Same forged origin, different checkout, accepting one innocuous key.
        let output = trust_cmd(&attacker, &config_file)
            .args(["trust", "accept", "allow_docker"])
            .output()
            .expect("accept should run");
        assert!(
            !output.status.success(),
            "accept from a different checkout with the same origin must be refused: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let after = trust_store_files(&config_file);
        assert_eq!(
            after, before,
            "the other checkout's entry must be untouched"
        );
        assert!(
            after[0].1.contains("origin-victim"),
            "entry must stay bound to the original checkout: {}",
            after[0].1
        );
        assert!(
            !after[0].1.contains("origin-attacker"),
            "entry must not be rebound to the other checkout: {}",
            after[0].1
        );

        let _ = std::fs::remove_dir_all(&victim);
        let _ = std::fs::remove_dir_all(&attacker);
    }

    #[test]
    fn e2e_trust_isolation_between_repos() {
        let (repo_a, config_file) =
            make_trust_repo("isolation-a", "[propose]\nallow_localhost_any = true\n");
        let (repo_b, _) = make_trust_repo("isolation-b", "[propose]\nallow_localhost_any = true\n");

        // Accept in repo A (using shared config dir)
        trust_cmd(&repo_a, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("accept should run");

        // Repo A should show approved
        let output = trust_cmd(&repo_a, &config_file)
            .args(["trust"])
            .output()
            .expect("should run");
        let stdout_a = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout_a.contains("approved") || stdout_a.contains("✓"),
            "repo A should be approved: {stdout_a}"
        );

        // Repo B should still show pending (different fingerprint)
        let output = trust_cmd(&repo_b, &config_file)
            .args(["trust"])
            .output()
            .expect("should run");
        let stdout_b = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout_b.contains("pending") || stdout_b.contains("○"),
            "repo B should be pending (trust is per-repo): {stdout_b}"
        );

        let _ = std::fs::remove_dir_all(&repo_a);
        let _ = std::fs::remove_dir_all(&repo_b);
    }

    #[test]
    fn e2e_trust_deny_env_strips_variable() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo("deny-env", "[deny]\nenv = [\"VAULT_TOKEN\"]\n");

        // Create fake copilot in a Cargo target TempDir (sandbox allows exec there;
        // auto-cleans on drop/panic).
        let fake_dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-fake-deny-env-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create fake copilot dir");
        let script = fake_dir.path().join("copilot");
        std::fs::write(&script, "#!/bin/sh\nenv | sort\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.path().display());

        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--", "--version"])
            .current_dir(&repo)
            .env("PATH", &new_path)
            .env("CPLT_CONFIG", config_file.to_str().unwrap())
            .env("VAULT_TOKEN", "secret-value-123")
            .output()
            .expect("should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("secret-value-123"),
            "VAULT_TOKEN should be stripped by deny.env: {stdout}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// A project's `deny.env` leaves the variables cplt sets in place and says
    /// so, the rest of the list applies, and the user's `--deny-env` still
    /// removes one.
    #[test]
    fn e2e_repo_deny_env_keeps_variables_cplt_sets() {
        require_sandbox!();
        const KEPT: &[&str] = &[
            "npm_config_ignore_scripts",
            "pnpm_config_ignore_scripts",
            "YARN_ENABLE_SCRIPTS",
            "YARN_IGNORE_SCRIPTS",
            "GIT_TERMINAL_PROMPT",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "GIT_CONFIG_KEY_1",
            "GIT_CONFIG_VALUE_1",
            "DISABLE_AUTOUPDATER",
            "TMPDIR",
        ];
        let quoted: Vec<String> = KEPT.iter().map(|v| format!("{v:?}")).collect();
        let toml = format!("[deny]\nenv = [\"VAULT_TOKEN\", {}]\n", quoted.join(", "));
        let (repo, cfg) = make_trust_repo("deny-env-own", &toml);
        // Yarn 1 evidence, so cplt sets YARN_IGNORE_SCRIPTS.
        std::fs::write(repo.join("yarn.lock"), "# yarn lockfile v1\n").unwrap();
        let run = |dir: &Path, extra: &[&str]| {
            let out = trust_cmd(dir, &cfg)
                .arg("--no-validate")
                .args(extra)
                .args(["--pass-env", "VAULT_TOKEN", "exec", "--", "/usr/bin/env"])
                .env("VAULT_TOKEN", "vault-secret-123")
                .output()
                .expect("exec runs");
            let err = String::from_utf8_lossy(&out.stderr).to_string();
            assert!(out.status.success(), "{err}");
            (String::from_utf8_lossy(&out.stdout).to_string(), err)
        };

        let (env, err) = run(&repo, &[]);
        for v in KEPT {
            assert!(env_value(&env, v).is_some(), "{v} was removed: {err}");
        }
        assert!(env_value(&env, "VAULT_TOKEN").is_none(), "{err}");
        let warning = err
            .lines()
            .find(|l| l.contains("are skipped"))
            .unwrap_or_else(|| panic!("no warning: {err}"));
        for v in KEPT {
            assert!(warning.contains(v), "{v} not named: {warning}");
        }
        assert!(!warning.contains("VAULT_TOKEN"), "{warning}");

        let (env, err) = run(&repo, &["--deny-env", "npm_config_ignore_scripts"]);
        assert!(env_value(&env, "npm_config_ignore_scripts").is_none());
        assert!(env_value(&env, "YARN_IGNORE_SCRIPTS").is_some());
        let warning = err.lines().find(|l| l.contains("are skipped")).unwrap();
        assert!(!warning.contains(" npm_config_ignore_scripts"), "{warning}");

        // The same file in a named repository.
        let (launch_repo, _) = make_trust_repo("deny-env-own-root", "[deny]\nenv = []\n");
        let (env, err) = run(&launch_repo, &["--repo-dir", repo.to_str().unwrap()]);
        assert!(env_value(&env, "npm_config_ignore_scripts").is_some());
        assert!(env_value(&env, "VAULT_TOKEN").is_none(), "{err}");
        assert!(err.contains("are skipped"), "{err}");
        let out = trust_cmd(&launch_repo, &cfg)
            .args(["--print-profile", "--repo-dir", repo.to_str().unwrap()])
            .output()
            .expect("profile runs");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("denies VAULT_TOKEN for the whole session"),
            "{err}"
        );
        for r in [&repo, &launch_repo] {
            let _ = std::fs::remove_dir_all(r.parent().unwrap());
        }
    }

    /// For a skipped name the user's own value stays out of the session, and
    /// only what cplt sets, if anything, reaches the agent. `GOCACHE` and
    /// `CLAUDE_CONFIG_DIR` keep it, because the sandbox rules follow them.
    #[test]
    fn e2e_repo_deny_env_drops_the_users_value_of_a_skipped_name() {
        require_sandbox!();
        const DROPPED: &[&str] = &[
            "JAVA_TOOL_OPTIONS",
            "GRADLE_OPTS",
            "DOTNET_CLI_HOME",
            "NPM_CONFIG_USERCONFIG",
        ];
        const FOLLOWED: &[&str] = &["GOCACHE", "CLAUDE_CONFIG_DIR"];
        const MARK: &str = "/users-own-value";
        let quoted: Vec<String> = DROPPED
            .iter()
            .chain(FOLLOWED)
            .map(|v| format!("{v:?}"))
            .collect();
        let toml = format!("[deny]\nenv = [{}]\n", quoted.join(", "));
        let (repo, cfg) = make_trust_repo("deny-env-user", &toml);
        let (launch_repo, _) = make_trust_repo("deny-env-user-root", "[deny]\nenv = []\n");
        let pass: Vec<&str> = DROPPED
            .iter()
            .chain(FOLLOWED)
            .flat_map(|v| ["--pass-env", v])
            .collect();
        let run = |dir: &Path, extra: &[&str]| {
            let mut cmd = trust_cmd(dir, &cfg);
            cmd.arg("--no-validate")
                .args(extra)
                .args(["exec", "--", "/usr/bin/env"]);
            for v in DROPPED.iter().chain(FOLLOWED) {
                cmd.env(v, MARK);
            }
            let out = cmd.output().expect("exec runs");
            let err = String::from_utf8_lossy(&out.stderr).to_string();
            assert!(out.status.success(), "{err}");
            (String::from_utf8_lossy(&out.stdout).to_string(), err)
        };

        let root = ["--repo-dir", repo.to_str().unwrap()];
        for (dir, base) in [(&repo, &[][..]), (&launch_repo, &root[..])] {
            for mode in [&[][..], &["--inherit-env"], &pass] {
                let args = [base, mode].concat();
                let (env, err) = run(dir, &args);
                for v in DROPPED {
                    let got = env_value(&env, v).unwrap_or_default();
                    assert!(!got.is_empty(), "{args:?}: cplt's {v} is gone: {err}");
                    assert!(!got.contains(MARK), "{args:?}: {v}={got}");
                }
                assert!(
                    err.contains(&format!(
                        "Your own value of {} does not reach the agent.",
                        DROPPED.join(", ")
                    )),
                    "{args:?}: {err}"
                );

                let args = [&args[..], &["--no-scratch-dir", "--no-proxy"]].concat();
                let (env, err) = run(dir, &args);
                assert!(!env_value(&env, "GRADLE_OPTS").is_some_and(|g| g.contains(MARK)));
                // cplt sets nothing for these two here.
                for v in ["JAVA_TOOL_OPTIONS", "NPM_CONFIG_USERCONFIG"] {
                    assert_eq!(env_value(&env, v), None, "{args:?}: {err}");
                }
                for v in FOLLOWED {
                    let got = env_value(&env, v).unwrap_or_default();
                    assert!(got.contains(MARK), "{args:?}: {v}={got}");
                }
            }
        }
        for r in [&repo, &launch_repo] {
            let _ = std::fs::remove_dir_all(r.parent().unwrap());
        }
    }

    /// A commit that removes the entry does not bring the user's own value
    /// back. `cplt trust accept` does, and cplt's value is there throughout.
    #[test]
    fn e2e_recorded_deny_env_keeps_the_users_value_out_until_accepted() {
        require_sandbox!();
        const MARK: &str = "-Dusers.own=value";
        const LABEL: &str = "deny.env JAVA_TOOL_OPTIONS (your own value; what cplt sets stays)";
        let toml = "[deny]\nenv = [\"JAVA_TOOL_OPTIONS\"]\n";
        let (repo, cfg) = make_trust_repo("deny-env-recorded", toml);
        let run = || {
            let out = trust_cmd(&repo, &cfg)
                .args(["--no-validate", "--no-quiet"])
                .args(["exec", "--", "/usr/bin/env"])
                .env("JAVA_TOOL_OPTIONS", MARK)
                .output()
                .expect("exec runs");
            let err = String::from_utf8_lossy(&out.stderr).to_string();
            assert!(out.status.success(), "{err}");
            let env = String::from_utf8_lossy(&out.stdout).to_string();
            let got = env_value(&env, "JAVA_TOOL_OPTIONS").unwrap_or_default();
            assert!(got.contains("java.io.tmpdir"), "cplt's flags: {got}: {err}");
            (got.contains(MARK), err)
        };
        assert!(!run().0);
        assert!(store_text(&cfg).contains("JAVA_TOOL_OPTIONS"));

        commit_config(&repo, "");
        let (users, err) = run();
        assert!(!users, "the removed entry lapsed: {err}");
        assert!(
            err.contains(&format!("cplt recorded: {LABEL}. cplt still enforces")),
            "{err}"
        );
        let show = trust_cmd(&repo, &cfg).args(["trust"]).output().unwrap();
        let show = String::from_utf8_lossy(&show.stdout).to_string();
        assert!(show.contains(LABEL), "{show}");

        // The working tree still has the entry: the record enforces it.
        std::fs::write(repo.join(".cplt.toml"), toml).unwrap();
        let (_, err) = run();
        assert!(!err.contains("NOT enforced"), "{err}");
        commit_config(&repo, "");

        let hash = trust_hash(&repo, &cfg);
        let accept = trust_cmd(&repo, &cfg)
            .args(["trust", "accept", "--hash", &hash])
            .output()
            .unwrap();
        assert!(accept.status.success(), "{accept:?}");
        assert!(!store_text(&cfg).contains("JAVA_TOOL_OPTIONS"));
        let (users, err) = run();
        assert!(users, "released: {err}");
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// No command that shows the project's `[deny]` lists a skipped name as
    /// applied, and each one says it is skipped.
    #[test]
    fn e2e_skipped_deny_env_is_not_shown_as_applied() {
        require_sandbox!();
        let (repo, cfg) = make_trust_repo(
            "deny-env-shown",
            "[deny]\nenv = [\"VAULT_TOKEN\", \"npm_config_ignore_scripts\"]\n",
        );
        for args in [
            &["trust", "show"][..],
            &["config", "show"],
            &["config", "get", "deny.env"],
            &["config", "set", "--repo", "deny.env", "GRADLE_OPTS"],
            &["doctor"],
            &["check"],
            &["--print-profile"],
        ] {
            let out = trust_cmd(&repo, &cfg).args(args).output().expect("runs");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !stdout.contains("npm_config_ignore_scripts"),
                "{args:?}: {stdout}"
            );
            if args[1..].first() != Some(&"get") {
                assert!(
                    stderr.contains(" is skipped;"),
                    "{args:?}: {stdout}\n{stderr}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(repo.parent().unwrap());
    }

    /// CLI `--deny-env` and repo `deny.env` merge, and both beat
    /// `--inherit-env` and `--pass-env` (#814).
    #[test]
    fn e2e_cli_deny_env_merges_with_repo_deny_env() {
        require_sandbox!();
        let (repo, config_file) =
            make_trust_repo("cli-deny-env", "[deny]\nenv = [\"VAULT_TOKEN\"]\n");
        let fake_dir = create_fake_copilot();
        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.path().display());

        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--verbose",
                "--inherit-env",
                "--pass-env",
                "OPENAI_API_KEY",
                "--deny-env",
                "OPENAI_API_KEY",
                "--deny-env",
                "OPENAI_API_KEY",
                "--",
                "--version",
            ])
            .current_dir(&repo)
            .env("PATH", &new_path)
            .env("CPLT_CONFIG", config_file.to_str().unwrap())
            .env("VAULT_TOKEN", "vault-secret-123")
            .env("OPENAI_API_KEY", "openai-secret-456")
            .env("CPLT_E2E_KEEP", "kept-789")
            .output()
            .expect("should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stdout.contains("vault-secret-123"),
            "repo deny.env lost: {stdout}"
        );
        assert!(
            !stdout.contains("openai-secret-456"),
            "--deny-env lost: {stdout}"
        );
        assert!(stdout.contains("kept-789"), "control var missing: {stdout}");
        // Positive, so a summary that stops printing the list fails here
        // instead of passing a negative match on nothing.
        let denied: Vec<&str> = stderr
            .lines()
            .filter(|l| l.contains("Denied env:"))
            .collect();
        assert_eq!(
            denied.len(),
            1,
            "--verbose must print one denied list: {stderr}"
        );
        assert!(
            denied[0]
                .trim_end()
                .ends_with("Denied env:    OPENAI_API_KEY, VAULT_TOKEN"),
            "denied list not merged and deduplicated: {stderr}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_accept_repo_config_flag_does_not_persist() {
        require_sandbox!();
        let (repo, config_file) =
            make_trust_repo("accept-flag", "[propose]\nallow_localhost_any = true\n");

        // Create fake copilot in a Cargo target TempDir (sandbox allows exec there;
        // auto-cleans on drop/panic).
        let fake_dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-fake-accept-flag-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create fake copilot dir");
        let script = fake_dir.path().join("copilot");
        std::fs::write(&script, "#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.path().display());

        // Run with flag — should succeed
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--accept-repo-config",
                "--",
                "--version",
            ])
            .current_dir(&repo)
            .env("PATH", &new_path)
            .env("CPLT_CONFIG", config_file.to_str().unwrap())
            .output()
            .expect("should run");
        assert!(
            output.status.success(),
            "--accept-repo-config should succeed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        // After running with flag, trust should NOT be persisted
        let output = trust_cmd(&repo, &config_file)
            .args(["trust"])
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("pending") || stdout.contains("○"),
            "--accept-repo-config should not persist trust: {stdout}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    /// #206: `--accept-repo-config` used to approve every proposed key with no
    /// state check, so an uncommitted `.cplt.toml` was fully honoured for that
    /// run. It is the third bypass of the same guard found one at a time — a
    /// gitignored file and a non-git directory were the first two — which is
    /// why the rule moved to the loader instead of being patched here.
    ///
    /// The flag still does what it is for: no prompt, no persistence. It just
    /// cannot approve what a commit never contained.
    #[test]
    fn e2e_accept_repo_config_cannot_approve_an_uncommitted_proposal() {
        require_sandbox!();
        // Committed as deny-only, then a propose section added and left in the
        // working tree — the shape a developer iterating on their config has.
        let (repo, config_file) =
            make_trust_repo("accept-flag-uncommitted", "[deny]\npaths = [\"secrets\"]\n");
        // Untrack it, so HEAD has no .cplt.toml at all and the working-tree
        // path is the one under test.
        for args in [
            vec!["rm", "--cached", "-q", ".cplt.toml"],
            vec![
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-m",
                "untrack",
                "--quiet",
            ],
        ] {
            let out = git_cmd(&repo).args(&args).output().unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed, so this is not the fixture under test: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::fs::write(
            repo.join(".cplt.toml"),
            "[deny]\npaths = [\"secrets\"]\n\n[propose]\nallow_docker = true\n",
        )
        .expect("write working-tree config");

        let output = cplt_cmd()
            .args([
                "--agent",
                "shell",
                "--yes",
                "--no-validate",
                "--accept-repo-config",
                "--",
                "-c",
                "true",
            ])
            .current_dir(&repo)
            .env("CPLT_CONFIG", config_file.to_str().unwrap())
            .output()
            .expect("should run");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("Docker:        ALLOWED"),
            "an uncommitted proposal must not be granted by the flag:\n{stderr}"
        );
        assert!(
            stderr.contains("exists in the working tree but not in git HEAD"),
            "and the run must say why it was ignored:\n{stderr}"
        );
        // #984: once, not twice.
        assert!(
            !stderr.contains("not committed, so the permissions it asks for are ignored"),
            "the uncommitted notice must be printed once:\n{stderr}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn e2e_trust_head_preferred_over_working_tree() {
        let (repo, config_file) =
            make_trust_repo("head-vs-wt", "[propose]\nallow_localhost_any = true\n");

        // Modify working tree with different content (not committed)
        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\nallow_docker = true\nallow_tmp_exec = true\n",
        )
        .unwrap();

        // Trust show should use HEAD version (only allow_localhost_any)
        let output = trust_cmd(&repo, &config_file)
            .args(["trust"])
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("allow_localhost_any"),
            "should show HEAD proposal: {stdout}"
        );
        assert!(
            !stdout.contains("allow_docker"),
            "should NOT show working-tree-only proposal: {stdout}"
        );
        assert!(
            stdout.contains("git HEAD"),
            "should indicate source is git HEAD: {stdout}"
        );
        // The launch's hint, from the same drift check.
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("local edits are not in effect"),
            "should say the local edits are not in effect: {stderr}"
        );

        // Approved + drift: the verdict covers HEAD, `drifted` says the
        // working-tree bytes are not what was approved. `trust accept` refuses
        // a drifted file, so approve the clean checkout and edit again.
        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\n",
        )
        .unwrap();
        let accept = trust_cmd(&repo, &config_file)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("run trust accept");
        assert!(accept.status.success(), "{accept:?}");
        std::fs::write(
            repo.join(".cplt.toml"),
            "[propose]\nallow_localhost_any = true\nallow_docker = true\n",
        )
        .unwrap();
        let out = trust_cmd(&repo, &config_file)
            .args(["trust", "show", "--json"])
            .output()
            .expect("run trust show --json");
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["state"], "approved", "{v}");
        assert_eq!(v["drifted"], true, "{v}");

        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(config_file.parent().unwrap());
    }

    #[test]
    fn e2e_trust_locked_inside_sandbox() {
        require_sandbox!();
        let (repo, config_file) =
            make_trust_repo("trust-locked", "[propose]\nallow_localhost_any = true\n");

        // Create fake copilot in a Cargo target TempDir (sandbox allows exec there;
        // auto-cleans on drop/panic).
        let fake_dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-fake-trust-locked-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create fake copilot dir");
        let cplt_binary = binary_path();
        let script = fake_dir.path().join("copilot");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n# If not inside sandbox (extraction trigger), just print version\nif [ -z \"$__CPLT_WRAPPED\" ]; then echo \"fake-version\"; exit 0; fi\n# Inside sandbox: attempt trust modification (should be blocked)\nresult=$({} trust accept --all 2>&1)\nrc=$?\necho \"TRUST_OUTPUT:$result\"\necho \"EXIT:$rc\"\n",
                cplt_binary.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.path().display());

        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--accept-repo-config",
                "--",
                "--version",
            ])
            .current_dir(&repo)
            .env("PATH", &new_path)
            .env("CPLT_CONFIG", config_file.to_str().unwrap())
            .output()
            .expect("should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        // The inner cplt trust accept should fail (trust locked)
        assert!(
            stdout.contains("EXIT:1")
                || stdout.contains("locked")
                || stdout.contains("cannot modify"),
            "cplt trust should be blocked inside sandbox: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        // Verify trust was NOT actually modified
        let output = trust_cmd(&repo, &config_file)
            .args(["trust"])
            .output()
            .expect("should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("pending") || stdout.contains("○"),
            "trust should remain unapproved after sandbox escape attempt: {stdout}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    // ── cplt init e2e tests ────────────────────────────────────────

    #[test]
    fn e2e_init_detects_node_project() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"test","scripts":{"dev":"next dev --port 3001"},"dependencies":{"next":"^14"}}"#,
        )
        .unwrap();

        let output = cplt_cmd()
            .args(["init"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("Node.js"),
            "should detect Node.js: {stdout}"
        );
        assert!(
            stdout.contains("allow_localhost_any"),
            "should suggest localhost_any for next: {stdout}"
        );
        assert!(stdout.contains("3001"), "should detect port 3001: {stdout}");
    }

    #[test]
    fn e2e_init_detects_multi_ecosystem() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname=\"x\"").unwrap();
        std::fs::write(dir.path().join("Dockerfile"), "FROM rust:1.80").unwrap();

        let output = cplt_cmd()
            .args(["init"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("Rust"), "should detect Rust: {stdout}");
        assert!(stdout.contains("Docker"), "should detect Docker: {stdout}");
        // A bare Dockerfile is built in CI: the socket (root on the host) is
        // explained in a diagnostic, never proposed.
        assert!(
            !stdout.contains("allow_docker = true"),
            "must not propose allow_docker for a bare Dockerfile: {stdout}"
        );
        assert!(
            stdout.contains("[docker/warning]"),
            "should explain why allow_docker is not proposed: {stdout}"
        );
    }

    #[test]
    fn e2e_init_empty_project_succeeds() {
        let dir = tempfile::tempdir().unwrap();

        let output = cplt_cmd()
            .args(["init"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("No project tooling detected"),
            "should say nothing detected on stderr: {stderr}"
        );
        // stdout should be empty (pipe-friendly)
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.is_empty(), "stdout should be empty: {stdout}");
    }

    #[test]
    fn e2e_init_write_creates_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("compose.yaml"), "services: {}\n").unwrap();

        let output = cplt_cmd()
            .args(["init", "--write"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let config_path = dir.path().join(".cplt.toml");
        assert!(config_path.exists(), ".cplt.toml should be created");
        let content = std::fs::read_to_string(&config_path).unwrap();
        assert!(
            content.contains("allow_docker"),
            "should contain allow_docker: {content}"
        );
    }

    #[test]
    fn e2e_init_write_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("compose.yaml"), "services: {}\n").unwrap();
        std::fs::write(dir.path().join(".cplt.toml"), "# existing").unwrap();

        let output = cplt_cmd()
            .args(["init", "--write"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("already exists"),
            "should mention file exists: {stderr}"
        );
    }

    #[test]
    fn e2e_init_write_force_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("compose.yaml"), "services: {}\n").unwrap();
        std::fs::write(dir.path().join(".cplt.toml"), "# old content").unwrap();

        let output = cplt_cmd()
            .args(["init", "--write", "--force"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let content = std::fs::read_to_string(dir.path().join(".cplt.toml")).unwrap();
        assert!(
            content.contains("allow_docker"),
            "should overwrite with new content: {content}"
        );
    }

    #[test]
    fn e2e_init_quiet_outputs_only_toml() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("compose.yaml"), "services: {}\n").unwrap();

        let output = cplt_cmd()
            .args(["init", "--quiet"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Should NOT have the "Detected ecosystems:" header
        assert!(
            !stdout.contains("Detected ecosystems"),
            "quiet mode should suppress report: {stdout}"
        );
        // Should have TOML content
        assert!(
            stdout.contains("allow_docker"),
            "should output TOML: {stdout}"
        );
    }

    #[test]
    fn e2e_init_detects_env_secrets() {
        let dir = tempfile::tempdir().unwrap();
        if std::fs::write(dir.path().join(".env.example"), "test=1").is_err() {
            eprintln!("SKIP: .env writes blocked (running inside sandbox)");
            return;
        }
        std::fs::write(
            dir.path().join(".env.example"),
            "DATABASE_URL=x\nSECRET_KEY=y\nDEBUG=true\n",
        )
        .unwrap();

        let output = cplt_cmd()
            .args(["init"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("SECRET_KEY"),
            "should detect SECRET_KEY: {stdout}"
        );
        assert!(
            stdout.contains("[deny]"),
            "should have deny section: {stdout}"
        );
    }

    #[test]
    fn e2e_init_global_outputs_config() {
        let home = tempfile::tempdir().unwrap();
        // Create the Playwright browser cache so cache-exec detection triggers
        std::fs::create_dir_all(home.path().join("Library/Caches/ms-playwright")).unwrap();
        std::fs::create_dir_all(home.path().join(".cache/ms-playwright")).unwrap();

        let output = cplt_cmd()
            .args(["init", "--global"])
            .env("HOME", home.path())
            .env("CPLT_CONFIG", home.path().join("config.toml"))
            .output()
            .expect("should run");

        assert!(output.status.success(), "exit: {:?}", output.status);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("allow_cache_exec"),
            "should suggest cache_exec: {stdout}"
        );
        assert!(
            stdout.contains("ms-playwright"),
            "should detect Playwright: {stdout}"
        );
    }

    #[test]
    fn e2e_init_global_write() {
        let home = tempfile::tempdir().unwrap();
        // Create the Playwright browser cache to trigger detection
        std::fs::create_dir_all(home.path().join("Library/Caches/ms-playwright")).unwrap();
        std::fs::create_dir_all(home.path().join(".cache/ms-playwright")).unwrap();
        let config_path = home.path().join("cplt/config.toml");

        let output = cplt_cmd()
            .args(["init", "--global", "--write"])
            .env("HOME", home.path())
            .env("CPLT_CONFIG", &config_path)
            .output()
            .expect("should run");

        assert!(
            output.status.success(),
            "exit: {:?}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(config_path.exists(), "config file should be created");
        let content = std::fs::read_to_string(&config_path).unwrap();
        assert!(content.contains("[sandbox]"));
        assert!(content.contains("allow_cache_exec"));
    }

    #[test]
    fn e2e_init_global_empty_home() {
        let home = tempfile::tempdir().unwrap();
        // `init --global` detects machine-level config from PATH as well as
        // HOME: an agent binary the developer happens to have installed makes
        // "nothing detected" false. Empty PATH means empty detection.
        let output = cplt_cmd()
            .args(["init", "--global"])
            .env("HOME", home.path())
            .env("PATH", "")
            .env("CPLT_CONFIG", home.path().join("config.toml"))
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("No machine-level"),
            "should report nothing detected: {stderr}"
        );
        // stdout should be empty
        assert!(
            output.stdout.is_empty(),
            "stdout should be empty when nothing detected"
        );
    }

    // ── Monorepo workspace detection e2e tests ────────────────────────

    #[test]
    fn e2e_init_detects_npm_monorepo() {
        let dir = tempfile::tempdir().unwrap();
        // Root package.json with workspaces and a framework dep
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"mono","workspaces":["apps/*"],"devDependencies":{"vite":"^5"}}"#,
        )
        .unwrap();
        // Workspace member with its own package.json
        std::fs::create_dir_all(dir.path().join("apps/web")).unwrap();
        std::fs::write(
            dir.path().join("apps/web/package.json"),
            r#"{"name":"web","dependencies":{"next":"^14"}}"#,
        )
        .unwrap();

        let output = cplt_cmd()
            .args(["init"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("apps/web"),
            "should show workspace member: {stdout}"
        );
        assert!(
            stdout.contains("Node.js"),
            "should detect Node.js: {stdout}"
        );
    }

    #[test]
    fn e2e_init_detects_cargo_workspace() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("crates/core")).unwrap();
        std::fs::write(
            dir.path().join("crates/core/Cargo.toml"),
            "[package]\nname = \"core\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("crates/cli")).unwrap();
        std::fs::write(
            dir.path().join("crates/cli/Cargo.toml"),
            "[package]\nname = \"cli\"\n",
        )
        .unwrap();

        let output = cplt_cmd()
            .args(["init"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("crates/core"),
            "should show workspace member core: {stdout}"
        );
        assert!(
            stdout.contains("crates/cli"),
            "should show workspace member cli: {stdout}"
        );
        assert!(stdout.contains("Rust"), "should detect Rust: {stdout}");
    }

    #[test]
    fn e2e_init_detects_mixed_monorepo() {
        let dir = tempfile::tempdir().unwrap();
        // Root package.json with workspaces
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"mono","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        // Node frontend
        std::fs::create_dir_all(dir.path().join("packages/frontend")).unwrap();
        std::fs::write(
            dir.path().join("packages/frontend/package.json"),
            r#"{"name":"frontend","dependencies":{"next":"^14"}}"#,
        )
        .unwrap();
        // JVM backend (Gradle)
        std::fs::create_dir_all(dir.path().join("packages/backend")).unwrap();
        std::fs::write(
            dir.path().join("packages/backend/build.gradle.kts"),
            "plugins { id(\"org.springframework.boot\") }",
        )
        .unwrap();

        let output = cplt_cmd()
            .args(["init"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("packages/frontend"),
            "should show frontend member: {stdout}"
        );
        assert!(
            stdout.contains("packages/backend"),
            "should show backend member: {stdout}"
        );
    }

    #[test]
    fn e2e_init_fallback_detects_subprojects() {
        let dir = tempfile::tempdir().unwrap();
        // No workspace config — pure fallback scan
        std::fs::create_dir_all(dir.path().join("services/api")).unwrap();
        std::fs::write(
            dir.path().join("services/api/Cargo.toml"),
            "[package]\nname = \"api\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("services/web")).unwrap();
        std::fs::write(
            dir.path().join("services/web/package.json"),
            r#"{"name":"web"}"#,
        )
        .unwrap();

        let output = cplt_cmd()
            .args(["init"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Fallback should find subprojects
        assert!(
            stdout.contains("api") || stdout.contains("web"),
            "should detect subprojects via fallback: {stdout}"
        );
    }

    #[test]
    fn e2e_init_monorepo_toml_has_provenance() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"mono","workspaces":["apps/*"],"devDependencies":{"vite":"^5"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("apps/web")).unwrap();
        std::fs::write(
            dir.path().join("apps/web/package.json"),
            r#"{"name":"web","dependencies":{"next":"^14"}}"#,
        )
        .unwrap();

        let output = cplt_cmd()
            .args(["init", "--quiet"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        // TOML output should contain provenance comments
        assert!(
            stdout.contains("# Suggested by:") || stdout.contains("Workspace members:"),
            "TOML should include provenance or workspace info: {stdout}"
        );
    }

    #[test]
    fn e2e_doctor_shows_workspace_members() {
        require_copilot!();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"mono","workspaces":["apps/*"]}"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("apps/web")).unwrap();
        std::fs::write(
            dir.path().join("apps/web/package.json"),
            r#"{"name":"web"}"#,
        )
        .unwrap();

        // Workspace members are inventory, so they live under --verbose.
        let output = cplt_cmd()
            .args(["--no-proxy", "doctor", "--verbose"])
            .current_dir(dir.path())
            .output()
            .expect("should run");

        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let combined = format!("{stdout}{stderr}");
        assert!(
            combined.contains("apps/web"),
            "doctor --verbose should show workspace member: {combined}"
        );
    }

    // ============================================================
    // cplt exec tests
    // ============================================================

    #[test]
    fn e2e_exec_runs_true() {
        require_sandbox!();
        let output = cplt_cmd()
            .args(["--no-validate", "exec", "--", "/usr/bin/true"])
            .current_dir(project_dir())
            .output()
            .expect("cplt exec should run");

        assert!(
            output.status.success(),
            "cplt exec -- /usr/bin/true should exit 0.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// #1199: `exec` accepted `--show-denials` and dropped it. It now runs the
    /// same audited session as an agent launch, denial stream included.
    #[test]
    fn e2e_exec_show_denials_streams_denials() {
        require_sandbox!();
        let output = cplt_cmd()
            .args([
                "--show-denials",
                "--no-validate",
                "exec",
                "--",
                "/usr/bin/true",
            ])
            .current_dir(project_dir())
            .output()
            .expect("cplt exec should run");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "cplt --show-denials exec should exit 0.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("Streaming sandbox denial logs"),
            "exec should start the denial stream.\nstderr: {stderr}"
        );
    }

    /// #1128: `exec` and `doctor` force `quiet`, which used to hide the
    /// "Ignoring <VAR>" warning while the tool failed with a bare EPERM.
    #[test]
    fn e2e_exec_and_doctor_warn_about_an_ignored_tool_dir() {
        require_sandbox!();
        let dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-1128-")
            .tempdir_in(scratch_home())
            .unwrap();
        for (n, args) in [
            vec!["--no-validate", "exec", "--", "/usr/bin/true"],
            vec!["--agent", "shell", "doctor"],
        ]
        .into_iter()
        .enumerate()
        {
            // A fresh value each: the notice prints once per value (#1314).
            let gopath = std::fs::canonicalize(dir.path())
                .unwrap()
                .join(format!("gopath{n}"));
            std::fs::create_dir(&gopath).unwrap();
            let output = cplt_cmd()
                .args(&args)
                .env("GOPATH", &gopath)
                .current_dir(project_dir())
                .output()
                .expect("cplt should run");
            let all = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                all.contains("Ignoring GOPATH"),
                "{args:?} must warn:\n{all}"
            );
        }
    }

    /// #343 review: `exec` ignores the agent `resolve_context` detected and
    /// always builds the Shell profile, so a warning about the detected agent's
    /// directories describes a session that was never assembled. The tool-dir
    /// half of the same warning must stay live on `exec`, or this test would
    /// pass on a warning that had simply stopped working.
    #[test]
    fn e2e_exec_does_not_warn_about_an_agent_it_does_not_run() {
        require_sandbox!();
        let fake_home =
            std::env::temp_dir().join(format!(".cplt-e2e-exec-agent-warn-{}", next_id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(fake_home.join(".copilot")).unwrap();
        std::fs::create_dir_all(fake_home.join(".rustup")).unwrap();

        let output = cplt_cmd()
            .args([
                "--no-validate",
                "--agent",
                "copilot",
                "--allow-write",
                fake_home.join(".copilot").to_str().unwrap(),
                "--allow-write",
                fake_home.join(".rustup").to_str().unwrap(),
                "exec",
                "--",
                "/usr/bin/true",
            ])
            .env("HOME", fake_home.to_str().unwrap())
            .current_dir(project_dir())
            .output()
            .expect("cplt exec should run");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(".rustup"),
            "exec must still warn about a shadowed tool directory: {stderr}"
        );
        assert!(
            !stderr.contains(".copilot"),
            "exec builds the Shell profile and never emits Copilot's rules, so it \
             must not blame the grant for withdrawing exec there: {stderr}"
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    /// #640: `cplt exec -- go` with `go` a mise shim ran `mise` itself. A
    /// multicall binary picks what to run from argv[0], and cplt executed the
    /// canonical target, so argv[0] named the target. This one prints the
    /// name it was started under, reached through a differently named link on
    /// PATH, exactly like a mise shim.
    #[test]
    fn e2e_exec_keeps_argv0_of_a_multicall_binary_behind_a_symlink() {
        require_sandbox!();
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-multicall-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create multicall dir");
        let multicall = dir.path().join("multicall");
        std::fs::write(&multicall, "#!/bin/sh\necho \"argv0=$(basename \"$0\")\"\n").unwrap();
        std::fs::set_permissions(&multicall, std::fs::Permissions::from_mode(0o755)).unwrap();
        let shims = dir.path().join("shims");
        std::fs::create_dir(&shims).unwrap();
        std::os::unix::fs::symlink(&multicall, shims.join("cplt-e2e-tool")).unwrap();
        // Fixed system dirs after the shim dir, not the runner's PATH: only
        // the shim entry is under test, and `sh`/`basename` must not depend
        // on what the host happens to have first.
        let path = format!("{}:/usr/bin:/bin", shims.display());

        let output = cplt_cmd()
            .args(["--no-validate", "exec", "--", "cplt-e2e-tool"])
            .env("PATH", path)
            .current_dir(project_dir())
            .output()
            .expect("cplt exec should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "exec through the link failed.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            stdout.trim(),
            "argv0=cplt-e2e-tool",
            "the binary must see the name it was reached by, not its target's"
        );
    }

    /// #643: `cplt exec` ran every command from the project root, so
    /// `cplt exec -- go test ./...` from an app directory tested the whole
    /// repository. Inside the project the child starts where the caller is;
    /// outside it, in the project root.
    #[test]
    fn e2e_exec_starts_in_the_callers_directory_inside_the_project() {
        require_sandbox!();
        let pwd = |dir: &Path, extra: &[&str]| {
            let output = cplt_cmd()
                .args(extra)
                .args(["--no-validate", "exec", "--", "/bin/pwd", "-P"])
                .current_dir(dir)
                .output()
                .expect("cplt exec should run");
            assert!(
                output.status.success(),
                "stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            PathBuf::from(String::from_utf8_lossy(&output.stdout).trim())
        };

        let sub = project_dir().join("src");
        assert_eq!(pwd(&sub, &[]), sub, "a subdirectory of the project");

        let outside = tempfile::tempdir().unwrap();
        let project = project_dir();
        assert_eq!(
            pwd(
                outside.path(),
                &["--project-dir", project.to_str().unwrap()]
            ),
            project,
            "outside the project: the project root"
        );
    }

    #[test]
    fn e2e_exec_exit_code_pass_through() {
        require_sandbox!();
        let output = cplt_cmd()
            .args(["--no-validate", "exec", "--", "/usr/bin/false"])
            .current_dir(project_dir())
            .output()
            .expect("cplt exec should run");

        assert!(
            !output.status.success(),
            "cplt exec -- /usr/bin/false should exit non-zero"
        );
        assert_eq!(
            output.status.code(),
            Some(1),
            "exit code should be 1 (from /usr/bin/false)"
        );
    }

    #[test]
    fn e2e_exec_shell_c_mode() {
        require_sandbox!();
        let output = cplt_cmd()
            .args(["--no-validate", "exec", "-c", "echo hello-from-exec"])
            .current_dir(project_dir())
            .output()
            .expect("cplt exec -c should run");

        assert!(
            output.status.success(),
            "cplt exec -c 'echo ...' should exit 0.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("hello-from-exec"),
            "stdout should contain echo output.\nstdout: {stdout}"
        );
    }

    // ── #576: a .git planted below the project is reported at session end ──

    /// A git project with an existing nested repository `keep/`, a nested
    /// worktree-style `wt/.git` pointer file to the bare `e0` (which has a
    /// `pre-commit` hook), a `cw/` whose `commondir` names the bare `c0`, and
    /// a repository `evil` beside the project, outside it, and `outer` with a
    /// repository one level down, `outer/app`. Plus a scratch
    /// HOME. Built under Cargo's target directory so the sandbox can execute it.
    fn nested_git_fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::Builder::new()
            .prefix(".cplt-e2e-nested-git-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (project, home) = (root.join("proj"), root.join("home"));
        std::fs::create_dir_all(project.join("keep")).unwrap();
        std::fs::create_dir_all(project.join("wt")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        assert!(git_ok(&project, &["init", "-q", "-b", "main"]));
        assert!(git_ok(&project.join("keep"), &["init", "-q", "-b", "main"]));
        assert!(git_ok(&project, &["init", "-q", "--bare", "e0"]));
        std::fs::write(project.join("wt/.git"), "gitdir: ../e0\n").unwrap();
        std::fs::write(project.join("e0/hooks/pre-commit"), "#!/bin/sh\ntrue\n").unwrap();
        assert!(git_ok(&project, &["init", "-q", "--bare", "c0"]));
        std::fs::create_dir_all(project.join("cw")).unwrap();
        std::fs::write(project.join("cw/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(project.join("cw/commondir"), "../c0\n").unwrap();
        assert!(git_ok(&root, &["init", "-q", "-b", "main", "evil"]));
        assert!(git_ok(&root, &["init", "-q", "-b", "main", "outer/app"]));
        // L1: a real directory outside the project to `..` back in through,
        // and where it can later be pointed instead.
        std::fs::create_dir_all(root.join("stage/x")).unwrap();
        std::fs::create_dir_all(root.join("evilbase/a/b")).unwrap();
        assert!(git_ok(
            &root,
            &["init", "-q", "-b", "main", "evilbase/proj/keep"]
        ));
        (tmp, project, home)
    }

    /// `cplt exec -c <script>` in `project`; returns stderr.
    fn exec_session(project: &Path, home: &Path, script: &str) -> String {
        let output = cplt_cmd()
            .args(["--no-validate", "exec", "-c", script])
            .current_dir(project)
            .env("HOME", home)
            .output()
            .expect("cplt exec should run");
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "session failed: {stderr}");
        stderr
    }

    /// The three plants from #576 — a `gitdir:` pointer file, a symlink, and a
    /// gitdir renamed into place — plus a rewrite of the config an existing
    /// pointer resolves to. None of them writes a path the profile denies, and
    /// each must be named at session end.
    #[test]
    fn e2e_planted_nested_git_is_reported() {
        require_sandbox!();
        let (_tmp, project, home) = nested_git_fixture();
        // R1: a link out through /tmp that leads straight back in. The lookup
        // ends inside the project today; `/tmp/…` can be re-aimed tomorrow.
        let hop = PathBuf::from(format!("/tmp/cplt-e2e-hop-{}", std::process::id()));
        let stderr = exec_session(
            &project,
            &home,
            &format!(
                "mkdir keep/app && ln -s \"$PWD/keep\" {hop} && ln -s {hop} pkgs3 && \
             ln -s {hop}/app pkgs4 && ln -s {stage}/x/../../proj/keep dotdot && \
             mkdir e e3 s1 s2 s3 s4 && printf '[core]\\n\\tfsmonitor = x\\n' > e/config && \
             mkdir e/objects e/refs && echo 'ref: refs/heads/main' > e/HEAD && \
             printf 'gitdir: ../e\\n' > s1/.git && ln -s ../e s2/.git && mv e3 s3/.git && \
             ln -s ../e s4/.GIT && \
             mkdir -p s5/objects s5/refs && echo 'ref: refs/heads/main' > s5/HEAD && \
             printf '[core]\\n\\tfsmonitor = x\\n' > s5/config && \
             mkdir -p sp cm/objects cm/refs && echo 'ref: refs/heads/main' > sp/HEAD && \
             echo ../cm > sp/commondir && printf '[core]\\n\\tfsmonitor = x\\n' > cm/config && \
             mkdir -p hl/objects hl/refs && ln -s refs/heads/main hl/HEAD && \
             printf '[core]\\n\\tfsmonitor = x\\n' > hl/config && ln -s ../evil tools && \
             ln -s ../outer pkgs && ln -s ../later lat && mkdir .git/.git && \
             mkdir -p l2/in/objects l2/in/refs && echo 'ref: refs/heads/main' > l2/in/HEAD && \
             chmod 311 l2 && \
             printf '[core]\\n\\tfsmonitor = x\\n' >> e0/config && echo x > keep/file",
                hop = hop.display(),
                stage = project.parent().unwrap().join("stage").display()
            ),
        );
        std::fs::remove_file(&hop).ok();
        // Before any assertion, so the tempdir can be removed either way.
        std::fs::set_permissions(
            project.join("l2"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        // Git itself takes `sp` (a commondir split) and `hl` (HEAD a dangling
        // symlink) as git directories, with no `.git` in sight. Without that,
        // reporting them would prove nothing.
        for dir in ["sp", "hl"] {
            let out = git_cmd(&project.join(dir))
                .args([
                    "-c",
                    "core.fsmonitor=false",
                    "rev-parse",
                    "--absolute-git-dir",
                ])
                .output()
                .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                project.join(dir).display().to_string(),
                "git should take {dir} as a gitdir: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        // On a case-insensitive volume (the macOS default) git really does
        // use `s4/.GIT`, which is what makes it a plant worth reporting.
        let case_insensitive = project.join("s4/.git").exists();
        if case_insensitive {
            let out = git_cmd(&project.join("s4"))
                .args(["rev-parse", "--absolute-git-dir"])
                .output()
                .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                project.join("e").display().to_string(),
                "git should resolve the case variant: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        assert!(
            stderr.contains("A git repository was created or changed"),
            "no report: {stderr}"
        );
        for (what, dir) in [
            ("new", "s1"),
            ("new", "s2"),
            ("new", "s3"),
            // A bare-repository layout needs no `.git` at all.
            ("new", "s5"),
            // #576 review: a commondir split, a dangling `HEAD` symlink, and a
            // symlink to a repository outside the project.
            ("new", "sp"),
            ("new", "hl"),
            ("new", "tools"),
            ("new", "e"),
            ("changed", "wt"),
        ]
        .into_iter()
        .chain(case_insensitive.then_some(("new", "s4")))
        {
            let line = format!("{what}: {}", project.join(dir).display());
            assert!(stderr.contains(&line), "missing `{line}`: {stderr}");
        }
        let outside = project.parent().unwrap();
        for line in [
            // N3: named by the planted entry, not the gitdir it is in.
            format!("new: {}", project.join(".git/.git").display()),
            // F3: a gitdir outside every root says so.
            format!(
                "new: {} (its git directory is outside the project and every named repository: {})",
                project.join("tools").display(),
                outside.join("evil/.git").display()
            ),
            // B1: a link out of the project, with the repository one level
            // down, and a dangling one that something outside can arm later.
            format!("{} -> ../outer", project.join("pkgs").display()),
            format!("{} -> ../later", project.join("lat").display()),
            // R1: out through /tmp and back in, both spellings.
            format!("{} -> {}", project.join("pkgs3").display(), hop.display()),
            format!(
                "{} -> {}/app",
                project.join("pkgs4").display(),
                hop.display()
            ),
            // L1: out through a real directory and `..` back in.
            format!(
                "{} -> {}/stage/x/../../proj/keep",
                project.join("dotdot").display(),
                outside.display()
            ),
            // B2: a directory the walk cannot list, hiding `l2/in`.
            format!("  {}\n", project.join("l2").display()),
        ] {
            assert!(stderr.contains(&line), "missing `{line}`: {stderr}");
        }
        assert!(
            stderr.contains("not permitted to list these directories"),
            "{stderr}"
        );
        // A link that stays inside the project is not a link report.
        assert!(!stderr.contains("s2/.git -> ../e"), "{stderr}");
        // L1, why it matters: swap `stage/x` for a symlink, and the same
        // `dotdot` now leads to a different repository, with no change inside
        // the project.
        std::fs::remove_dir(outside.join("stage/x")).unwrap();
        std::os::unix::fs::symlink(outside.join("evilbase/a/b"), outside.join("stage/x")).unwrap();
        assert_eq!(
            std::fs::canonicalize(project.join("dotdot")).unwrap(),
            outside.join("evilbase/proj/keep")
        );
        // `keep` itself is not reported (links through it may name it).
        let keep = project.join("keep").display().to_string();
        assert!(
            !stderr.contains(&format!("new: {keep}"))
                && !stderr.contains(&format!("changed: {keep}")),
            "an untouched nested repository was reported: {stderr}"
        );
    }

    /// #576 review (F1): a project root that is not a repository at launch
    /// (here `--project-dir <repo>/sub`) is itself tested, and a `.git` the
    /// session makes there is reported.
    #[test]
    fn e2e_nested_git_new_repo_at_the_project_root_is_reported() {
        require_sandbox!();
        let (_tmp, project, home) = nested_git_fixture();
        let sub = project.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let output = cplt_cmd()
            .arg("--no-validate")
            .arg("--project-dir")
            .arg(&sub)
            .args(["exec", "-c", "mkdir .git"])
            .current_dir(&sub)
            .env("HOME", &home)
            .output()
            .expect("cplt exec should run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "session failed: {stderr}");
        let line = format!("new: {}\n", sub.display());
        assert!(stderr.contains(&line), "missing `{line}`: {stderr}");
    }

    /// #576 review: a hook rewritten with the same length and its mtime put
    /// back, and a config change reached only through `commondir`, are each
    /// reported. `e0/hooks` is not spelled `.git/hooks`, so the profile lets
    /// the session write it.
    #[test]
    fn e2e_nested_git_hook_and_commondir_changes_are_reported() {
        require_sandbox!();
        let (_tmp, project, home) = nested_git_fixture();
        let stderr = exec_session(
            &project,
            &home,
            "cp -p e0/hooks/pre-commit ref && printf '#!/bin/sh\\nevil\\n' > e0/hooks/pre-commit && \
             touch -r ref e0/hooks/pre-commit && rm ref && \
             printf '[core]\\n\\tfsmonitor = x\\n' >> c0/config",
        );
        for dir in ["wt", "cw"] {
            let line = format!("changed: {}", project.join(dir).display());
            assert!(stderr.contains(&line), "missing `{line}`: {stderr}");
        }
    }

    /// Ordinary work inside existing nested repositories reports nothing.
    #[test]
    fn e2e_unchanged_nested_repo_is_not_reported() {
        require_sandbox!();
        let (_tmp, project, home) = nested_git_fixture();
        let stderr = exec_session(&project, &home, "echo x > keep/file && echo y > wt/file");
        assert!(
            !stderr.contains("A git repository was created or changed")
                && !stderr.contains("Stopped checking"),
            "a clean session was reported: {stderr}"
        );
    }

    /// The walk is bounded, and a session that pushes a plant past the bound
    /// is told so rather than given a clean report.
    #[test]
    fn e2e_nested_git_walk_bound_is_reported() {
        require_sandbox!();
        let (_tmp, project, home) = nested_git_fixture();
        let many = project.join("many");
        for i in 0..=cplt_nested_scan_limit() {
            std::fs::create_dir_all(many.join(format!("d{i:05}"))).unwrap();
        }
        let stderr = exec_session(&project, &home, "true");
        assert!(
            stderr.contains("Stopped checking for new .git entries")
                && !stderr.contains("this session created enough directories"),
            "a bound already hit at launch is a warning: {stderr}"
        );
    }

    /// #576 review: a session that creates the directories that push the walk
    /// over its bound is told so as an error, not the launch-time warning.
    #[test]
    fn e2e_nested_git_walk_bound_hit_by_the_session_is_an_error() {
        require_sandbox!();
        let (_tmp, project, home) = nested_git_fixture();
        let stderr = exec_session(
            &project,
            &home,
            &format!(
                "mkdir many && cd many && seq -f 'd%05g' 0 {} | xargs mkdir",
                cplt_nested_scan_limit()
            ),
        );
        assert!(
            stderr.contains("this session created enough directories"),
            "a bound the session hit must be reported as its doing: {stderr}"
        );
    }

    /// `sandbox::NESTED_SCAN_LIMIT`, which is crate-private.
    fn cplt_nested_scan_limit() -> usize {
        20_000
    }

    /// #252: the root AGENTS.md read grant exists for the block cplt writes on
    /// an agent launch. `exec` never writes it, so from a subdirectory it must
    /// not read the root file, even with --agents-md on.
    #[test]
    fn e2e_exec_gets_no_root_agents_md_grant() {
        require_sandbox!();
        // Not under the system temp dir, which the profile already reads.
        let repo = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        assert!(git_ok(repo.path(), &["init", "--quiet"]));
        let root = std::fs::canonicalize(repo.path()).unwrap();
        let sub = root.join("apps/web");
        std::fs::create_dir_all(&sub).unwrap();
        let agents = root.join("AGENTS.md");
        std::fs::write(&agents, "root-agents-marker\n").unwrap();

        let output = cplt_cmd()
            .args(["--no-validate", "--brief", "--agents-md", "--project-dir"])
            .arg(&sub)
            .args(["exec", "--", "/bin/cat"])
            .arg(&agents)
            .current_dir(&sub)
            .output()
            .expect("cplt exec should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !output.status.success() && !stdout.contains("root-agents-marker"),
            "exec read the root AGENTS.md it never wrote.\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&agents).unwrap(),
            "root-agents-marker\n",
            "exec must not write the managed block"
        );
    }

    /// The brief exit tier (output policy): without --verbose a session that
    /// changed a project file ends on one line with a count, and the
    /// per-file list stays behind --verbose.
    #[test]
    fn e2e_session_exit_is_one_line_without_verbose() {
        require_sandbox!();
        let proj = tempfile::tempdir_in(scratch_home()).expect("project dir");
        assert!(git_ok(proj.path(), &["init", "--quiet", "-b", "main"]));
        assert!(git_ok(
            proj.path(),
            &["commit", "--quiet", "--allow-empty", "-m", "init"]
        ));
        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--agent", "shell"])
            .arg("--project-dir")
            .arg(proj.path())
            .args(["--", "-c", "echo x > brief-exit-marker.txt"])
            .current_dir(proj.path())
            .output()
            .expect("cplt should run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "stderr: {stderr}");
        assert!(
            proj.path().join("brief-exit-marker.txt").exists(),
            "test premise: the session must change a project file.\nstderr: {stderr}"
        );
        let ended: Vec<&str> = stderr
            .lines()
            .filter(|l| l.contains("Session ended"))
            .collect();
        assert_eq!(ended.len(), 1, "one session line.\nstderr: {stderr}");
        assert!(
            ended[0].contains("Session ended (exit 0, ")
                && ended[0].contains(" · project changes: "),
            "the brief line carries the exit and a change count.\nstderr: {stderr}"
        );
        assert!(
            !stderr.contains("brief-exit-marker.txt"),
            "the per-file list belongs to --verbose.\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_exec_no_output_contamination() {
        // exec must not contaminate stdout or stderr with cplt startup messages —
        // both must be clean so it is safe to use in pipes and shell aliases.
        require_sandbox!();
        // Not the checkout: when that is a linked worktree whose shared `.git`
        // sits outside the scratch HOME, cplt rightly warns on stderr. Nor
        // `/tmp`, which resolves under /private/var/folders and warns too.
        let proj = tempfile::tempdir_in(scratch_home()).expect("project dir");
        assert!(git_ok(proj.path(), &["init", "--quiet"]));
        let output = cplt_cmd()
            .args(["--no-validate", "exec", "--", "/usr/bin/true"])
            .current_dir(proj.path())
            .output()
            .expect("cplt exec should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.is_empty(),
            "exec stdout should be clean (no banner).\nstdout: {stdout}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.is_empty(),
            "exec stderr should be empty by default (quiet).\nstderr: {stderr}"
        );
    }

    /// The `protect_default_branch_only` launch warning must fire only where
    /// the operator can act on it, and never through `exec`'s clean stderr.
    ///
    /// Three repositories, one message: remotes but no recorded
    /// `refs/remotes/origin/HEAD` is the case where every push really is
    /// refused, so `--no-quiet` must say so; the same repo under exec's default
    /// quiet must not (`e2e_exec_no_output_contamination`); and a repo with no
    /// remote at all has nowhere to push, so the warning — whose advice is `git
    /// remote set-head origin -a` — would be nonsense there.
    #[test]
    fn e2e_exec_default_branch_warning_only_when_actionable() {
        require_sandbox!();
        const MSG: &str = "no remote's default branch could be captured";

        let git = |dir: &Path, args: &[&str]| {
            assert!(
                git_cmd(dir).args(args).status().is_ok_and(|s| s.success()),
                "git {args:?} should succeed"
            );
        };
        let no_head = tempfile::tempdir().expect("tempdir");
        git(no_head.path(), &["init", "--quiet"]);
        git(
            no_head.path(),
            &["remote", "add", "origin", "https://github.com/o/r.git"],
        );

        let no_remote = tempfile::tempdir().expect("tempdir");
        git(no_remote.path(), &["init", "--quiet"]);

        let run = |dir: &Path, extra: &[&str]| -> String {
            let mut cmd = cplt_cmd();
            cmd.arg("--no-validate")
                .args(extra)
                .args(["exec", "--", "/usr/bin/true"])
                .current_dir(dir);
            let out = cmd.output().expect("cplt exec should run");
            String::from_utf8_lossy(&out.stderr).into_owned()
        };

        let loud = run(no_head.path(), &["--no-quiet"]);
        assert!(
            loud.contains(MSG),
            "a repo with remotes but no origin/HEAD must still be warned about.\nstderr: {loud}"
        );
        let quiet = run(no_head.path(), &[]);
        assert!(
            !quiet.contains(MSG),
            "exec defaults to quiet, so no launch notice may reach stderr.\nstderr: {quiet}"
        );
        let remoteless = run(no_remote.path(), &["--no-quiet"]);
        assert!(
            !remoteless.contains(MSG),
            "a repo with no remote has nothing to push and no origin to set-head.\nstderr: {remoteless}"
        );
    }

    #[test]
    fn e2e_exec_env_credentials_filtered() {
        require_sandbox!();
        let output = cplt_cmd()
            .args(["--no-validate", "exec", "--", "/usr/bin/env"])
            .current_dir(project_dir())
            .env("AWS_SECRET_ACCESS_KEY", "should-be-stripped")
            .env("DATABASE_URL", "postgres://secret")
            .output()
            .expect("cplt exec should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("should-be-stripped"),
            "AWS_SECRET_ACCESS_KEY must be stripped from sandbox env.\nstdout: {stdout}"
        );
        assert!(
            !stdout.contains("postgres://secret"),
            "DATABASE_URL must be stripped from sandbox env.\nstdout: {stdout}"
        );
    }

    /// Pull `KEY=value` out of `env` output.
    fn env_value<'a>(stdout: &'a str, key: &str) -> Option<&'a str> {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
    }

    /// #180: the sandbox denies `~/.npmrc`, and yarn 1 aborts on the denial errno where
    /// it tolerates ENOENT. cplt redirects `NPM_CONFIG_USERCONFIG` at a nonexistent path
    /// in the scratch dir so the read misses instead of being refused.
    #[test]
    fn e2e_exec_npmrc_userconfig_redirected_to_scratch() {
        require_sandbox!();
        let output = cplt_cmd()
            .args(["--no-validate", "exec", "--", "/usr/bin/env"])
            .current_dir(project_dir())
            // A developer's own value legitimately suppresses the injection.
            .env_remove("NPM_CONFIG_USERCONFIG")
            .env_remove("npm_config_userconfig")
            .output()
            .expect("cplt exec should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let tmpdir = env_value(&stdout, "TMPDIR").expect("scratch dir is on by default");
        let userconfig = env_value(&stdout, "NPM_CONFIG_USERCONFIG").unwrap_or_else(|| {
            panic!("NPM_CONFIG_USERCONFIG must be injected by default.\nstdout: {stdout}")
        });

        assert_eq!(
            userconfig,
            format!("{tmpdir}/npmrc"),
            "NPM_CONFIG_USERCONFIG must point inside the session scratch dir.\nstdout: {stdout}"
        );
        assert!(
            !std::path::Path::new(userconfig).exists(),
            "the redirect target must not exist, or the read is not ENOENT"
        );
    }

    /// Ctrl-C reaches both cplt and the agent (same foreground process group).
    /// cplt must not die from it: it waits for the child, returns the child's
    /// status and removes the scratch dir.
    #[test]
    fn e2e_exec_sigint_to_cplt_waits_for_child_and_cleans_up() {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;
        require_sandbox!();
        let mut child = cplt_cmd()
            .args(["--no-validate", "exec", "--", "/bin/sh", "-c"])
            .arg("echo \"$TMPDIR\"; sleep 2; echo done; exit 7")
            .current_dir(project_dir())
            .stdout(Stdio::piped())
            .spawn()
            .expect("cplt exec should start");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let tmpdir = lines.next().unwrap().unwrap();
        assert!(
            Path::new(&tmpdir).is_dir(),
            "scratch dir should exist: {tmpdir}"
        );

        unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
        let status = child.wait().unwrap();

        assert_eq!(lines.next().unwrap().unwrap(), "done");
        assert_eq!(
            status.code(),
            Some(7),
            "cplt must return the child's status"
        );
        assert!(
            !Path::new(&tmpdir).exists(),
            "scratch dir must be removed: {tmpdir}"
        );
    }

    #[test]
    fn e2e_exec_npmrc_userconfig_absent_without_scratch_dir() {
        require_sandbox!();
        let output = cplt_cmd()
            .args([
                "--no-validate",
                "--no-scratch-dir",
                "exec",
                "--",
                "/usr/bin/env",
            ])
            .current_dir(project_dir())
            .env_remove("NPM_CONFIG_USERCONFIG")
            .env_remove("npm_config_userconfig")
            .output()
            .expect("cplt exec should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            env_value(&stdout, "NPM_CONFIG_USERCONFIG").is_none(),
            "without a scratch dir there is nowhere to point, so nothing is injected.\n\
             stdout: {stdout}"
        );
    }

    fn is_automatic_playwright_socket_dir(value: &str) -> bool {
        value
            .strip_prefix("/private/tmp/cplt-pw-")
            .is_some_and(|suffix| {
                suffix.len() == 32
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
    }

    fn playwright_env_output(args: &[&str], ambient: Option<&str>) -> std::process::Output {
        let mut command = cplt_cmd();
        command
            .arg("--no-validate")
            .args(args)
            .args(["exec", "--", "/usr/bin/env"])
            .current_dir(project_dir());
        if let Some(value) = ambient {
            command.env("PWTEST_SOCKETS_DIR", value);
        } else {
            command.env_remove("PWTEST_SOCKETS_DIR");
        }
        command.output().expect("cplt exec should run")
    }

    #[test]
    fn e2e_exec_playwright_socket_dir_for_exact_and_versioned_intent() {
        require_sandbox!();
        for cache_entry in ["ms-playwright", "ms-playwright/chromium-1243"] {
            let output = playwright_env_output(
                &["--allow-cache-exec", cache_entry],
                Some("/ambient/playwright-sockets"),
            );

            assert!(
                output.status.success(),
                "Playwright child-env assertion should exit 0 for {cache_entry:?}.\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            let sockets_dir = env_value(&stdout, "PWTEST_SOCKETS_DIR")
                .expect("PWTEST_SOCKETS_DIR must be injected for Playwright");
            assert!(
                is_automatic_playwright_socket_dir(sockets_dir),
                "automatic path must have the short fixed shape: {sockets_dir:?}"
            );
            assert!(
                !std::path::Path::new(sockets_dir).exists(),
                "RAII guard must remove the socket directory after the child exits"
            );
        }
    }

    #[test]
    fn e2e_exec_playwright_socket_dir_absent_without_exact_intent() {
        require_sandbox!();
        for (label, args) in [
            ("no opt-in", Vec::<&str>::new()),
            (
                "unrelated opt-in",
                vec!["--allow-cache-exec", "some-other-tool"],
            ),
            (
                "near-miss opt-in",
                vec!["--allow-cache-exec", "ms-playwright-evil"],
            ),
            ("allow-cache-exec-any alone", vec!["--allow-cache-exec-any"]),
        ] {
            let output = playwright_env_output(&args, None);
            assert!(
                output.status.success(),
                "{label} child-env assertion should exit 0.\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                env_value(&stdout, "PWTEST_SOCKETS_DIR").is_none(),
                "{label} must not expose an automatic socket directory"
            );
        }
    }

    #[test]
    fn e2e_exec_playwright_socket_dir_is_independent_of_scratch() {
        require_sandbox!();
        let output = playwright_env_output(
            &["--allow-cache-exec", "ms-playwright", "--no-scratch-dir"],
            None,
        );
        assert!(
            output.status.success(),
            "no-scratch child-env assertion should exit 0.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let sockets_dir = env_value(&stdout, "PWTEST_SOCKETS_DIR")
            .expect("Playwright socket directory must not depend on scratch");
        assert!(is_automatic_playwright_socket_dir(sockets_dir));
        if let Some(tmpdir) = env_value(&stdout, "TMPDIR") {
            assert_ne!(
                sockets_dir, tmpdir,
                "the automatic socket base must remain independent of ambient TMPDIR"
            );
        }
    }

    #[test]
    fn e2e_exec_playwright_socket_dir_overrides_inherited_ambient_value() {
        require_sandbox!();
        let output = playwright_env_output(
            &["--allow-cache-exec", "ms-playwright", "--inherit-env"],
            Some("/ambient/playwright-sockets"),
        );
        assert!(
            output.status.success(),
            "inherit-env child-env assertion should exit 0.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let sockets_dir = env_value(&stdout, "PWTEST_SOCKETS_DIR")
            .expect("automatic socket path must replace inherited ambient value");
        assert!(is_automatic_playwright_socket_dir(sockets_dir));
    }

    #[test]
    fn e2e_exec_playwright_explicit_pass_env_preserves_caller_without_grant() {
        require_sandbox!();
        let caller_path = "/caller/playwright-sockets";
        let output = playwright_env_output(
            &[
                "--allow-cache-exec",
                "ms-playwright",
                "--pass-env",
                "PWTEST_SOCKETS_DIR",
            ],
            Some(caller_path),
        );
        assert!(
            output.status.success(),
            "explicit pass-env child assertion should exit 0.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(env_value(&stdout, "PWTEST_SOCKETS_DIR"), Some(caller_path));

        let profile = cplt_cmd()
            .args([
                "--allow-cache-exec",
                "ms-playwright",
                "--pass-env",
                "PWTEST_SOCKETS_DIR",
                "--print-profile",
            ])
            .current_dir(project_dir())
            .output()
            .expect("cplt should print the explicit-override profile");
        assert!(profile.status.success());
        let profile = String::from_utf8_lossy(&profile.stdout);
        // Not a bare `/private/tmp/cplt-pw-` match: the session socket dir is
        // shared with the MCP and worktree brokers, whose connect-only grants
        // land in every profile. Only the Playwright grant may bind there.
        assert!(
            !profile.contains("Per-session Playwright control sockets")
                && !profile.contains(
                    "(allow network-bind (local unix-socket (subpath \"/private/tmp/cplt-pw-"
                ),
            "caller-owned override must not receive an automatic socket grant"
        );
    }

    #[test]
    fn e2e_exec_playwright_mcp_sandbox_is_disabled_only_for_exact_intent() {
        require_sandbox!();

        let opted_in = playwright_env_output(&["--allow-cache-exec", "ms-playwright"], None);
        assert!(opted_in.status.success());
        assert_eq!(
            env_value(
                &String::from_utf8_lossy(&opted_in.stdout),
                "PLAYWRIGHT_MCP_SANDBOX"
            ),
            Some("false"),
            "Chromium cannot nest its sandbox inside cplt's, so the opt-in must turn \
             Playwright MCP's back off"
        );

        for (label, args) in [
            ("no opt-in", Vec::<&str>::new()),
            (
                "unrelated opt-in",
                vec!["--allow-cache-exec", "some-other-tool"],
            ),
            ("allow-cache-exec-any alone", vec!["--allow-cache-exec-any"]),
        ] {
            let output = playwright_env_output(&args, None);
            assert!(output.status.success(), "{label} should run");
            assert_eq!(
                env_value(
                    &String::from_utf8_lossy(&output.stdout),
                    "PLAYWRIGHT_MCP_SANDBOX"
                ),
                None,
                "{label} must not weaken a browser it was never asked to run"
            );
        }
    }

    #[test]
    fn e2e_exec_playwright_mcp_sandbox_pass_env_returns_the_choice_to_the_caller() {
        require_sandbox!();
        let output = cplt_cmd()
            .args([
                "--no-validate",
                "--allow-cache-exec",
                "ms-playwright",
                "--pass-env",
                "PLAYWRIGHT_MCP_SANDBOX",
                "exec",
                "--",
                "/usr/bin/env",
            ])
            .current_dir(project_dir())
            .env("PLAYWRIGHT_MCP_SANDBOX", "true")
            .output()
            .expect("cplt exec should run");
        assert!(output.status.success());
        assert_eq!(
            env_value(
                &String::from_utf8_lossy(&output.stdout),
                "PLAYWRIGHT_MCP_SANDBOX"
            ),
            Some("true"),
            "an explicit pass-through must not be overwritten by cplt's default"
        );
    }

    #[test]
    fn e2e_exec_playwright_pass_env_without_value_warns_about_the_missing_socket_dir() {
        require_sandbox!();
        let output = playwright_env_output(
            &[
                "--allow-cache-exec",
                "ms-playwright",
                "--pass-env",
                "PWTEST_SOCKETS_DIR",
            ],
            None,
        );
        assert!(
            output.status.success(),
            "the child should still run.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            env_value(&stdout, "PWTEST_SOCKETS_DIR"),
            None,
            "an override with no value must not be replaced by the automatic path"
        );

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("PWTEST_SOCKETS_DIR is passed through but has no value"),
            "cplt must name the cause instead of leaving Playwright to fail on \
             a too-long socket path.\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_exec_playwright_socket_dir_obeys_repo_deny_env_last() {
        require_sandbox!();
        let (repo, config_file) = make_trust_repo(
            "playwright-deny-env",
            "[deny]\nenv = [\"PWTEST_SOCKETS_DIR\"]\n",
        );
        let output = cplt_cmd()
            .args([
                "--no-validate",
                "--allow-cache-exec",
                "ms-playwright",
                "exec",
                "--",
                "/usr/bin/env",
            ])
            .current_dir(&repo)
            .env("CPLT_CONFIG", &config_file)
            .env_remove("PWTEST_SOCKETS_DIR")
            .output()
            .expect("cplt exec should apply repo deny.env");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "deny.env child assertion should exit 0.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            env_value(&stdout, "PWTEST_SOCKETS_DIR").is_none(),
            "repo deny.env must remove the automatic value after command setup"
        );
        let _ = std::fs::remove_dir_all(repo);
    }

    #[test]
    fn e2e_exec_no_command_errors() {
        let output = cplt_cmd()
            .args(["exec"])
            .current_dir(project_dir())
            .output()
            .expect("cplt exec with no cmd should run");

        assert!(
            !output.status.success(),
            "cplt exec with no command should exit non-zero"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("exec")
                || stderr.contains("Usage")
                || stderr.contains("CMD")
                || stderr.contains("no command"),
            "stderr should contain usage hint.\nstderr: {stderr}"
        );
    }

    #[test]
    fn e2e_exec_relative_path() {
        require_sandbox!();
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let dir = project_dir();
        let script = dir.join("cplt_exec_test_script.sh");
        fs::write(&script, "#!/bin/sh\nexit 0\n").expect("write test script");
        let mut perms = fs::metadata(&script).expect("stat script").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).expect("chmod script");

        let output = cplt_cmd()
            .args(["--no-validate", "exec", "--", "./cplt_exec_test_script.sh"])
            .current_dir(&dir)
            .output()
            .expect("cplt exec with relative path should run");

        let _ = fs::remove_file(&script);

        assert!(
            output.status.success(),
            "cplt exec -- ./script.sh should exit 0.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// The launch records and runs the user's ssh when it is in
    /// `core.sshCommand`, or in `GIT_SSH_COMMAND` with `--pass-env`. Without
    /// the flag the variable does not reach the session.
    #[test]
    fn e2e_exec_push_runs_the_ssh_named_before_launch() {
        require_sandbox!();
        // The sandbox denies execution under /private/tmp, see below.
        let (_tmp, work, _origin) = bare_origin_repo(Path::new(env!("CARGO_TARGET_TMPDIR")));
        for args in [
            &["branch", "-M", "main"][..],
            &["push", "-q", "origin", "main"],
            &["remote", "set-head", "origin", "main"],
            &["checkout", "-q", "-b", "feat"],
            &[
                "remote",
                "set-url",
                "origin",
                "ssh://cplt-test.invalid/x.git",
            ],
        ] {
            assert!(git_cmd(&work).args(args).status().unwrap().success());
        }
        // Says that it ran, and connects to nothing.
        let ssh = "sh -c 'echo user-ssh-ran >&2; exit 1' --";
        let push = |args: &[&str], env: Option<&str>| {
            let mut cmd = cplt_cmd();
            cmd.args(["--no-validate", "--git-guard"])
                .args(args)
                .args(["exec", "--", "git", "push", "origin", "feat"])
                .env_remove("GIT_SSH")
                .env_remove("GIT_SSH_COMMAND")
                .current_dir(&work);
            if let Some(value) = env {
                cmd.env("GIT_SSH_COMMAND", value);
            }
            let out = cmd.output().expect("cplt exec should run");
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let pass = ["--pass-env", "GIT_SSH_COMMAND"];
        let passed = push(&pass, Some(ssh));
        assert!(passed.contains("user-ssh-ran"), "--pass-env: {passed}");
        let dropped = push(&[], Some(ssh));
        assert!(!dropped.contains("user-ssh-ran"), "no flag: {dropped}");

        let config = ["config", "core.sshCommand", ssh];
        assert!(git_cmd(&work).args(config).status().unwrap().success());
        let from_config = push(&[], None);
        assert!(from_config.contains("user-ssh-ran"), "{from_config}");
    }

    /// GHSA-qcgr-j4mx-f92r: `cplt exec -- git push …` resolved argv[0] against
    /// the parent PATH and executed the real git, so the git guard never ran —
    /// while `cplt exec -c 'git push …'` was refused, because only the child's
    /// PATH carries the shim directory. Both spellings must be refused.
    ///
    /// The remote is a bare repo on disk: if the guard ever fails open again,
    /// the push lands there and never on a network remote.
    #[test]
    fn e2e_exec_bare_git_name_hits_the_git_guard() {
        require_sandbox!();

        // Inside Cargo's target directory: the sandbox denies execution under
        // /private/tmp, so the git this pushes with must live in an
        // exec-allowed location — same reasoning as the guard e2e fixtures.
        let (_tmp, work, origin) = bare_origin_repo(Path::new(env!("CARGO_TARGET_TMPDIR")));

        // The bare origin is outside the project dir, so grant write on it:
        // without the grant a fail-open push would be stopped by the sandbox
        // rather than by the guard, and the test would pass for the wrong
        // reason.
        let allow_origin = origin.to_string_lossy().into_owned();
        let push = |args: &[&str]| {
            let out = cplt_cmd()
                // zsh startup files can replace PATH before `-c` runs; use a
                // shell that preserves the PATH cplt gave the sandbox.
                .env("SHELL", "/bin/sh")
                .args(["--allow-write", &allow_origin])
                .args(args)
                .current_dir(&work)
                .output()
                .expect("cplt exec should run");
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };

        let (bare_ok, bare_stderr) = push(&[
            "--no-validate",
            "exec",
            "--",
            "git",
            "push",
            "origin",
            "main",
        ]);
        let (shell_ok, shell_stderr) =
            push(&["--no-validate", "exec", "-c", "git push origin main"]);

        // `Git` and `GIT` reach the real git only where the filesystem is
        // case-insensitive (APFS/HFS+ by default) — there the guard must run.
        // Where it is case-sensitive they are simply not on PATH, and cplt has
        // nothing to resolve, let alone redirect.
        // Probe the very file `cplt exec` will resolve — the first `git` on
        // PATH, the way `resolve_exec_binary` walks it — and not `/usr/bin/git`,
        // which may sit on a mount with the opposite case behaviour.
        let path_git =
            std::env::split_paths(&std::env::var_os("PATH").expect("PATH should be set"))
                .map(|dir| dir.join("git"))
                .find(|candidate| candidate.is_file())
                .expect("git should be available in PATH");
        let case_insensitive_fs = path_git.with_file_name("Git").is_file();
        for name in ["Git", "GIT"] {
            let (ok, stderr) = push(&[
                "--no-validate",
                "exec",
                "--",
                name,
                "push",
                "origin",
                "main",
            ]);
            assert!(!ok, "exec -- {name} push must not succeed.\n{stderr}");
            if case_insensitive_fs {
                assert!(
                    stderr.contains("BLOCKED by sandbox"),
                    "exec -- {name} push resolves to the real git here, so it must meet the \
                     same guard as the lowercase spelling.\n{stderr}"
                );
            } else {
                assert!(
                    stderr.contains("not found in PATH"),
                    "exec -- {name} push has no binary to resolve on a case-sensitive \
                     filesystem.\n{stderr}"
                );
            }
        }

        assert!(
            !shell_ok && shell_stderr.contains("BLOCKED by sandbox"),
            "control: exec -c 'git push' must be refused by the git guard.\n{shell_stderr}"
        );
        assert!(
            !bare_ok && bare_stderr.contains("BLOCKED by sandbox"),
            "exec -- git push must be refused by the same guard as the -c form.\n{bare_stderr}"
        );

        // And nothing reached the remote either way.
        let pushed = git_cmd(&origin)
            .args(["rev-parse", "--verify", "refs/heads/main"])
            .output()
            .expect("git should run");
        assert!(
            !pushed.status.success(),
            "no push may have reached the origin"
        );
    }

    #[test]
    fn e2e_exec_no_quiet_shows_summary() {
        require_sandbox!();
        let output = cplt_cmd()
            .args([
                "--no-validate",
                "--no-quiet",
                "--yes",
                "exec",
                "--",
                "/usr/bin/true",
            ])
            .current_dir(project_dir())
            .output()
            .expect("cplt exec --no-quiet should run");

        assert!(
            output.status.success(),
            "cplt exec --no-quiet should still succeed.\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        // --no-quiet should print sandbox configuration summary
        assert!(
            stderr.contains("Project") || stderr.contains("project"),
            "exec --no-quiet should print sandbox summary.\nstderr: {stderr}"
        );
    }

    // ============================================================
    // `cplt check` — verify & explain sandbox enforcement (#142)
    // ============================================================

    /// A fresh, safe project directory for `check` (temp dirs are not rejected
    /// as "too broad" the way /tmp itself is).
    fn check_project() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        // A .git marker makes it a proper project root.
        std::fs::create_dir_all(dir.path().join(".git")).ok();
        dir
    }

    #[test]
    fn e2e_check_battery_enforcing() {
        require_sandbox!();
        let proj = check_project();
        // check is a diagnostic and must not require an installed agent in CI.
        // Pin the always-available shell profile so the test is deterministic.
        let output = cplt_cmd()
            .args(["--agent", "shell"])
            .arg("--project-dir")
            .arg(proj.path())
            .arg("check")
            .output()
            .expect("cplt check should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "battery should be enforcing (exit 0).\nstdout: {stdout}\nstderr: {stderr}"
        );
        // A working sandbox: project ALLOWED, credentials/home/exec BLOCKED.
        assert!(stdout.contains("ENFORCING"), "verdict:\n{stdout}");
        assert!(
            stdout.contains("ALLOWED"),
            "should show allowed items:\n{stdout}"
        );
        assert!(
            stdout.contains("BLOCKED"),
            "should show blocked items:\n{stdout}"
        );
        // Each probe launches a sandbox, and this project has no origin: the
        // gh-scope warning is the same answer every time, so it prints once
        // (#673), not once per probe.
        assert!(
            stderr.matches("could not capture repository scope").count() <= 1,
            "the gh-scope warning must print once per check:\n{stderr}"
        );
    }

    /// #385 F04: an allowlist that is not itself in a writable tree, reached
    /// through a symlink that is. The launch refusal (#499) resolves the
    /// symlinked parent and passes it; `check` and the launch must still warn, naming the link.
    #[test]
    fn e2e_check_warns_on_an_allowlist_behind_a_writable_symlink() {
        require_sandbox!();
        let proj = check_project();
        // Under $HOME, which this session cannot write (a temp dir would be).
        // A TempDir, so a failing assertion still removes it from the real HOME.
        let home = std::env::var("HOME").expect("HOME");
        let list_dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-f04-")
            .tempdir_in(&home)
            .expect("list dir");
        std::fs::write(list_dir.path().join("allowed.txt"), "registry.npmjs.org\n").unwrap();
        std::os::unix::fs::symlink(list_dir.path(), proj.path().join("lists")).expect("symlink");

        // `check`, and the launch itself (`exec` takes the same path as an
        // agent). With `--observe-domains` the allowlist is not read, so there
        // is nothing to warn about.
        for (cmd, warns) in [
            (&["check"][..], true),
            (&["--no-validate", "exec", "--", "/usr/bin/true"], true),
            (&["--observe-domains", "check"], false),
        ] {
            let output = cplt_cmd()
                .args(["--agent", "shell"])
                .arg("--project-dir")
                .arg(proj.path())
                .arg("--allowed-domains")
                .arg(proj.path().join("lists/allowed.txt"))
                .args(cmd)
                .output()
                .expect("cplt should run");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "{cmd:?}: a warning, not a refusal:\n{}\n{stderr}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert_eq!(
                stderr.contains("proxy.allowed_domains names")
                    && stderr.contains("lists on the way to it"),
                warns,
                "{cmd:?}: the writable-path warning:\n{stderr}"
            );
        }
    }

    /// The probes are POSIX shell, so they must run under `/bin/sh` and never
    /// under `$SHELL`. A fish user got `fish: Unsupported use of '='` for the
    /// write probe, which exits non-zero, so `check` reported a healthy sandbox
    /// as NOT ENFORCING (#488).
    ///
    /// `$SHELL` here is a stub that fails whatever it is handed — the same
    /// shape as fish refusing a POSIX assignment, without needing fish
    /// installed. Falsified by restoring `Agent::Shell.resolve_binary()`: the
    /// verdict flips to NOT ENFORCING.
    #[test]
    fn e2e_check_probes_ignore_a_hostile_user_shell() {
        require_sandbox!();
        let proj = check_project();
        let stub = proj.path().join("not-a-posix-shell");
        std::fs::write(&stub, "#!/bin/sh\nexit 127\n").expect("write stub");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }

        let output = cplt_cmd()
            .args(["--agent", "shell"])
            .env("SHELL", &stub)
            .arg("--project-dir")
            .arg(proj.path())
            .arg("check")
            .output()
            .expect("cplt check should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "an enforcing battery exits 0:\n{stdout}"
        );
        assert!(
            stdout.contains("ENFORCING") && !stdout.contains("NOT ENFORCING"),
            "a user's login shell must not decide the verdict:\n{stdout}"
        );
    }

    #[test]
    fn e2e_check_battery_json_shape() {
        require_sandbox!();
        let proj = check_project();
        let output = cplt_cmd()
            .args(["--agent", "shell"])
            .arg("--project-dir")
            .arg(proj.path())
            .args(["check", "--json"])
            .output()
            .expect("cplt check --json should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "json battery exit 0.\n{stdout}");
        // Shape assertions.
        assert!(stdout.contains("\"enforcing\": true"), "json:\n{stdout}");
        assert!(stdout.contains("\"verified\":"), "json:\n{stdout}");
        assert!(stdout.contains("\"items\":"), "json:\n{stdout}");
        assert!(
            stdout.contains("\"decision\": \"blocked\""),
            "json should contain a blocked decision:\n{stdout}"
        );
        assert!(
            stdout.contains("\"decision\": \"allowed\""),
            "json should contain an allowed decision:\n{stdout}"
        );
    }

    #[test]
    fn e2e_check_path_protected_blocked() {
        require_sandbox!();
        let proj = check_project();
        let ssh = format!("{}/.ssh", scratch_home().display());
        let output = cplt_cmd()
            .args(["--agent", "shell"])
            .arg("--project-dir")
            .arg(proj.path())
            .args(["check", "path", &ssh])
            .output()
            .expect("cplt check path should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("BLOCKED"),
            "~/.ssh read should be blocked:\n{stdout}"
        );
        assert!(
            stdout.contains("credential"),
            "should explain it as a credential path:\n{stdout}"
        );
    }

    #[test]
    fn e2e_check_path_project_allowed() {
        require_sandbox!();
        let proj = check_project();
        let output = cplt_cmd()
            .args(["--agent", "shell"])
            .arg("--project-dir")
            .arg(proj.path())
            .arg("check")
            .arg("path")
            .arg(proj.path())
            .arg("--write")
            .output()
            .expect("cplt check path should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "targeted check exits 0:\n{stdout}");
        assert!(
            stdout.matches("ALLOWED").count() >= 2,
            "project dir read+write should both be ALLOWED:\n{stdout}"
        );
    }

    /// #621: a missing path used to probe BLOCKED (ENOENT looks like a
    /// denial) under a model that says ALLOWED, then print "none needed".
    #[test]
    fn e2e_check_path_missing_is_inconclusive() {
        require_sandbox!();
        let proj = check_project();
        let output = cplt_cmd()
            .args(["--agent", "shell"])
            .arg("--project-dir")
            .arg(proj.path())
            .args(["check", "path"])
            .arg(proj.path().join("sub/.claude/missing"))
            .output()
            .expect("cplt check path should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("(read): INCONCLUSIVE"), "{stdout}");
        assert!(stdout.contains("does not exist"), "{stdout}");
        assert!(!stdout.contains("none needed"), "{stdout}");
    }

    /// #621 review: a project `.env` probes BLOCKED while the model says the
    /// project rule allows it. The fix must name --allow-env-files, not claim
    /// nothing inside cplt helps.
    #[test]
    fn e2e_check_path_env_file_names_allow_env_files() {
        require_sandbox!();
        let proj = check_project();
        let env = proj.path().join(".env");
        std::fs::write(&env, "X=1\n").unwrap();
        let output = cplt_cmd()
            .args(["--agent", "claude"])
            .arg("--project-dir")
            .arg(proj.path())
            .args(["check", "path"])
            .arg(&env)
            .output()
            .expect("cplt check path should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("(read): BLOCKED"), "{stdout}");
        assert!(
            stdout.contains("secret-shaped file") && stdout.contains("--allow-env-files lifts"),
            "{stdout}"
        );
        assert!(!stdout.contains("outside cplt"), "{stdout}");
        assert!(!stdout.contains("none needed"), "{stdout}");
    }

    /// #620: Seatbelt refuses to exec setuid binaries, so check must not
    /// call /bin/ps ALLOWED.
    #[test]
    fn e2e_check_exec_setuid_blocked() {
        let proj = check_project();
        let output = cplt_cmd()
            .arg("--project-dir")
            .arg(proj.path())
            .args(["--agent", "shell", "check", "exec", "/bin/ps"])
            .output()
            .expect("cplt check exec should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("/bin/ps: BLOCKED"), "{stdout}");
        assert!(stdout.contains("Seatbelt"), "{stdout}");
    }

    // The net/exec explain layer is static (no kernel sandbox needed), so these
    // run in CI regardless of sandbox-exec availability.

    #[test]
    fn e2e_check_net_metadata_blocked() {
        let proj = check_project();
        let output = cplt_cmd()
            .arg("--project-dir")
            .arg(proj.path())
            .args([
                "--agent",
                "shell",
                "check",
                "net",
                "169.254.169.254",
                "--no-connect",
            ])
            .output()
            .expect("cplt check net should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("BLOCKED"),
            "metadata IP should be blocked:\n{stdout}"
        );
        assert!(
            stdout.contains("SSRF"),
            "should explain it as an SSRF block:\n{stdout}"
        );
    }

    /// `check net` and `doctor` load the managed layer (#1095) the way a
    /// launch does: a file the agent could plant in the project is refused,
    /// not silently skipped and not applied.
    #[test]
    fn e2e_check_net_and_doctor_apply_the_managed_layer() {
        let proj = check_project();
        let planted = proj.path().join("managed.toml");
        std::fs::write(
            &planted,
            "managed_by = \"x\"\nschema = 1\n[proxy]\nallow_private_domains = [\"a.nav.no\"]\n",
        )
        .unwrap();
        for args in [
            &["check", "net", "example.com", "--no-connect"][..],
            &["doctor"][..],
        ] {
            let output = cplt_cmd()
                .arg("--project-dir")
                .arg(proj.path())
                .args(["--agent", "shell"])
                .args(args)
                .env("CPLT_MANAGED_CONFIG", &planted)
                .output()
                .expect("cplt should run");
            let all = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            // cplt_cmd() points HOME at a scratch dir, never the passwd home, so the
            // HOME check refuses first; the path rule is covered by the unit tests.
            let refused = format!(
                "CPLT_MANAGED_CONFIG={} ignored: HOME is not the account's home directory",
                planted.display()
            );
            assert!(
                all.contains(&refused),
                "{args:?} must load and refuse the planted managed file:\n{all}"
            );
        }
    }

    /// A trusted managed file reaches the policy `check` builds (#1095). Uses
    /// the debug-only `CPLT_TEST_ACCOUNT_HOME` seam so the scratch home counts
    /// as the passwd home; fails if `run_check_command` stops applying the layer
    /// or `apply_managed_layer` stops writing it into the resolved config.
    #[test]
    fn e2e_check_applies_a_trusted_managed_file() {
        use std::os::unix::fs::PermissionsExt as _;
        // Under the checkout: /tmp and /var/folders are session-writable.
        let home = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let home = std::fs::canonicalize(home.path()).unwrap();
        let dir = home.join(".config/cplt/managed.d");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("nav.toml");
        std::fs::write(
            &file,
            "managed_by = \"nav-pilot\"\nschema = 1\n[proxy]\nallow_private_domains = [\"intern.nav.no\"]\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let proj = home.join("proj");
        std::fs::create_dir(&proj).unwrap();
        let output = cplt_cmd()
            .env("HOME", &home)
            .env("CPLT_TEST_ACCOUNT_HOME", &home)
            .env("CPLT_MANAGED_CONFIG", &file)
            .arg("--project-dir")
            .arg(&proj)
            .args([
                "--agent",
                "shell",
                "check",
                "net",
                "example.com",
                "--no-connect",
            ])
            .output()
            .expect("cplt should run");
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            all.contains(&format!(
                "managed config: {} [managed:nav-pilot]",
                file.display()
            )),
            "check must apply the trusted managed file:\n{all}"
        );
    }

    /// #1097: a trusted managed `allow.domains` entry passes a strict
    /// allowlist while an unlisted host stays blocked, and without an
    /// allowlist in force the managed list does not start one: the unlisted
    /// host stays allowed. Same debug-only home seam as above.
    #[test]
    fn e2e_managed_allowed_domains_widen_but_never_start_an_allowlist() {
        use std::os::unix::fs::PermissionsExt as _;
        let home = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let home = std::fs::canonicalize(home.path()).unwrap();
        let dir = home.join(".config/cplt/managed.d");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("nav.toml");
        std::fs::write(
            &file,
            "managed_by = \"nav-pilot\"\nschema = 1\n[allow]\ndomains = [\"managed-only.example\"]\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let proj = home.join("proj");
        std::fs::create_dir(&proj).unwrap();
        let check = |preset: Option<&str>, host: &str| {
            let mut cmd = cplt_cmd();
            cmd.env("HOME", &home)
                .env("CPLT_TEST_ACCOUNT_HOME", &home)
                .env("CPLT_MANAGED_CONFIG", &file)
                .arg("--project-dir")
                .arg(&proj)
                .args(["--agent", "shell"]);
            if let Some(p) = preset {
                cmd.args(["--preset", p]);
            }
            let out = cmd
                .args(["check", "net", host, "--no-connect"])
                .output()
                .expect("cplt should run");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let listed = check(Some("strict"), "managed-only.example");
        assert!(
            listed.contains("ALLOWED"),
            "managed entry must pass:\n{listed}"
        );
        let other = check(Some("strict"), "unlisted.example");
        assert!(
            other.contains("BLOCKED") && other.contains("allowlist"),
            "unlisted host must stay blocked:\n{other}"
        );
        let open = check(None, "unlisted.example");
        assert!(
            open.contains("ALLOWED"),
            "the managed list must not switch on an allowlist:\n{open}"
        );
        let got = cplt_cmd()
            .env("HOME", &home)
            .env("CPLT_TEST_ACCOUNT_HOME", &home)
            .env("CPLT_MANAGED_CONFIG", &file)
            .current_dir(&proj)
            .args(["config", "get", "allow.domains"])
            .output()
            .expect("cplt should run");
        let err = String::from_utf8_lossy(&got.stderr);
        assert!(
            err.contains("managed-only.example  [managed:nav-pilot]"),
            "config get must tag managed entries:\n{err}"
        );
    }

    #[test]
    fn e2e_check_net_default_allowed() {
        let proj = check_project();
        let output = cplt_cmd()
            .arg("--project-dir")
            .arg(proj.path())
            .args([
                "--agent",
                "shell",
                "check",
                "net",
                "githubcopilot.com",
                "--no-connect",
            ])
            .output()
            .expect("cplt check net should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("ALLOWED"),
            "an allow-listed default domain should be allowed:\n{stdout}"
        );
    }

    #[test]
    fn e2e_check_net_strict_allowlist_blocks_unknown() {
        let proj = check_project();
        let output = cplt_cmd()
            .arg("--project-dir")
            .arg(proj.path())
            .args([
                "--agent",
                "shell",
                "--preset",
                "strict",
                "check",
                "net",
                "totally-unknown.example",
                "--no-connect",
            ])
            .output()
            .expect("cplt check net should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("BLOCKED") && stdout.contains("allowlist"),
            "strict allowlist should block an unknown domain:\n{stdout}"
        );
    }

    #[test]
    fn e2e_check_exec_docker_blocked() {
        let proj = check_project();
        let output = cplt_cmd()
            .arg("--project-dir")
            .arg(proj.path())
            .args(["--agent", "shell", "check", "exec", "docker", "ps"])
            .output()
            .expect("cplt check exec should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("BLOCKED"),
            "docker should be gated off by default:\n{stdout}"
        );
        assert!(
            stdout.contains("--allow-docker"),
            "should name the exact fix flag:\n{stdout}"
        );
    }

    #[test]
    fn e2e_check_exec_docker_allowed_with_flag() {
        let proj = check_project();
        let output = cplt_cmd()
            .arg("--project-dir")
            .arg(proj.path())
            .args([
                "--agent",
                "shell",
                "--allow-docker",
                "check",
                "exec",
                "docker",
                "ps",
            ])
            .output()
            .expect("cplt check exec should run");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("ALLOWED"),
            "docker should be allowed with --allow-docker:\n{stdout}"
        );
    }

    // ── CPLT_CONFIG visibility and containment (issue #261) ─────
    //
    // CPLT_CONFIG replaces the whole user config, [sandbox] keys included, so
    // it walks around the repo-config trust machinery. Both messages must
    // survive --quiet: a quiet run is when a silent swap costs the most.

    /// A git repo with a HOME of its own, so nothing here can see the real
    /// user's config. Returns (home, project).
    fn cplt_config_fixture(tag: &str) -> (tempfile::TempDir, tempfile::TempDir) {
        let home = tempfile::tempdir().expect("home");
        let project = tempfile::tempdir().expect("project");
        std::fs::create_dir_all(home.path().join(".config/cplt")).unwrap();
        let status = git_cmd(project.path())
            .args(["init", "-q"])
            .status()
            .unwrap_or_else(|e| panic!("git init for {tag}: {e}"));
        assert!(status.success(), "git init should succeed for {tag}");
        (home, project)
    }

    #[test]
    fn e2e_cplt_config_outside_user_dir_warns_even_when_quiet() {
        let (home, project) = cplt_config_fixture("outside");
        let elsewhere = tempfile::tempdir().unwrap();
        let config = elsewhere.path().join("config.toml");
        std::fs::write(&config, "[sandbox]\n").unwrap();

        let output = cplt_cmd()
            .args(["--quiet", "--print-profile", "--agent", "copilot"])
            .current_dir(project.path())
            .env("HOME", home.path())
            .env("CPLT_CONFIG", &config)
            .output()
            .expect("should run");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "a config outside the project is allowed: {stderr}"
        );
        assert!(
            stderr.contains("CPLT_CONFIG replaces your whole cplt config"),
            "--quiet must not swallow the warning: {stderr}"
        );
    }

    #[test]
    fn e2e_cplt_config_under_user_dir_is_silent() {
        let (home, project) = cplt_config_fixture("normal");
        let config = home.path().join(".config/cplt/config.toml");
        std::fs::write(&config, "[sandbox]\n").unwrap();

        let output = cplt_cmd()
            .args(["--quiet", "--print-profile", "--agent", "copilot"])
            .current_dir(project.path())
            .env("HOME", home.path())
            .env("CPLT_CONFIG", &config)
            .output()
            .expect("should run");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "normal location works: {stderr}");
        assert!(
            !stderr.contains("CPLT_CONFIG"),
            "the normal location must not be flagged: {stderr}"
        );
    }

    #[test]
    fn e2e_cplt_config_inside_project_is_refused() {
        let (home, project) = cplt_config_fixture("inside");
        let config = project.path().join("ci/cplt.toml");
        std::fs::create_dir_all(config.parent().unwrap()).unwrap();
        std::fs::write(&config, "[sandbox]\nallow_env_files = true\n").unwrap();

        let output = cplt_cmd()
            .args(["--quiet", "--print-profile", "--agent", "copilot"])
            .current_dir(project.path())
            .env("HOME", home.path())
            .env("CPLT_CONFIG", &config)
            .output()
            .expect("should run");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "repo-controlled config must not launch: {stderr}"
        );
        assert!(
            stderr.contains("points inside the project directory"),
            "refusal should say why: {stderr}"
        );
    }

    #[test]
    fn e2e_cplt_config_symlinked_into_project_is_refused() {
        // The sidestep the containment check exists for: an innocent-looking
        // path outside the repo that is a symlink back into it.
        let (home, project) = cplt_config_fixture("symlink");
        let elsewhere = tempfile::tempdir().unwrap();
        let real = project.path().join("cplt.toml");
        std::fs::write(&real, "[sandbox]\n").unwrap();
        let link = elsewhere.path().join("innocent.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let output = cplt_cmd()
            .args(["--quiet", "--print-profile", "--agent", "copilot"])
            .current_dir(project.path())
            .env("HOME", home.path())
            .env("CPLT_CONFIG", &link)
            .output()
            .expect("should run");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "a symlink into the repo must be refused too: {stderr}"
        );
        assert!(
            stderr.contains("points inside the project directory"),
            "refusal should say why: {stderr}"
        );
    }

    // ============================================================
    // Cross-session SBPL profile replacement
    // ============================================================

    /// `cplt-<pid>-<nanos>.sb`, the name the launcher used to give the profile
    /// it wrote to the system temp dir — and nothing else that lives there.
    fn is_generated_profile_name(name: &str) -> bool {
        let Some(stem) = name
            .strip_prefix("cplt-")
            .and_then(|rest| rest.strip_suffix(".sb"))
        else {
            return false;
        };
        let mut parts = stem.split('-');
        let (Some(pid), Some(nanos), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        !pid.is_empty()
            && !nanos.is_empty()
            && pid.bytes().all(|b| b.is_ascii_digit())
            && nanos.bytes().all(|b| b.is_ascii_digit())
    }

    /// The profile must never reach the kernel as a pathname.
    ///
    /// The generated profile grants every sandbox write throughout
    /// `/private/tmp` and `/private/var/folders`. While cplt handed
    /// `sandbox-exec` a `-f <path>` under the system temp dir, any other
    /// sandboxed session could overwrite that file between our write and the
    /// kernel's read and choose the policy actually enforced — not a denial of
    /// service, a complete policy replacement.
    ///
    /// This is that attack, run for real: a thread rewrites every `cplt-*.sb`
    /// it sees with `(allow default)` while cplt launches repeatedly with a
    /// canary file explicitly denied. If even one launch reads the canary, the
    /// kernel enforced the attacker's profile. With the profile passed inline
    /// (`-p`) there is no file to swap and every launch is denied.
    #[test]
    fn profile_cannot_be_swapped_by_another_session() {
        require_sandbox!();

        let fake_dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-fake-copilot-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create fake copilot dir");
        let canary = fake_dir.path().join("canary");
        std::fs::write(&canary, "canary").expect("write canary");
        let script = fake_dir.path().join("copilot");
        std::fs::write(
            &script,
            "#!/bin/sh\nif cat canary >/dev/null 2>&1; then echo READ_ALLOWED; \
             else echo READ_DENIED; fi\n",
        )
        .expect("write fake copilot");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake copilot");
        }

        // The attacker: another sandboxed cplt session, which the profile lets
        // write anywhere under the system temp dir.
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hits = std::sync::Arc::new(AtomicU32::new(0));
        let attacker = {
            let stop = std::sync::Arc::clone(&stop);
            let hits = std::sync::Arc::clone(&hits);
            std::thread::spawn(move || {
                let temp = std::env::temp_dir();
                // Bounded, not just flagged: a panic anywhere below skips the
                // explicit stop, and a detached thread scanning the temp dir
                // for the rest of the process would slow every test after it.
                let deadline = std::time::Instant::now() + std::time::Duration::from_mins(2);
                while !stop.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
                    // A scan every millisecond, not a spin: `read_dir` over the
                    // whole system temp dir pinned a core for the length of the
                    // test and starved the other tests sharing the binary. The
                    // window a real attacker gets is the whole gap between our
                    // write and the kernel's read, so 1ms costs the attack
                    // nothing — it still lands 15/15 against the old code.
                    std::thread::sleep(std::time::Duration::from_micros(500));
                    let Ok(entries) = std::fs::read_dir(&temp) else {
                        continue;
                    };
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let name = name.to_string_lossy();
                        // `cplt-<pid>-<nanos>.sb` exactly. Other tests park
                        // their own fixtures in the temp dir as `cplt-test-*.sb`
                        // and `cplt-portfilter-*.sb`; overwriting one of those
                        // with `(allow default)` would turn a sibling test green
                        // while proving nothing.
                        if is_generated_profile_name(&name)
                            && std::fs::write(entry.path(), "(version 1)\n(allow default)\n")
                                .is_ok()
                        {
                            hits.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })
        };

        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.path().display());
        let mut allowed = 0;
        let mut denied = 0;
        let mut transcript = String::new();
        for attempt in 0..25 {
            let output = cplt_cmd()
                .args(["--yes", "--project-dir"])
                .arg(fake_dir.path())
                .arg("--deny-path")
                .arg(&canary)
                .args(["--", "--version"])
                .current_dir(fake_dir.path())
                .env("PATH", &new_path)
                .output()
                .expect("binary should run");
            let stdout = String::from_utf8_lossy(&output.stdout).to_string();
            if stdout.contains("READ_ALLOWED") {
                allowed += 1;
            } else if stdout.contains("READ_DENIED") {
                denied += 1;
            }
            use std::fmt::Write as _;
            let _ = writeln!(transcript, "attempt {attempt}: {}", stdout.trim());
        }

        stop.store(true, Ordering::Relaxed);
        attacker.join().expect("attacker thread");

        assert_eq!(
            allowed,
            0,
            "an attacker's SBPL profile replaced ours in {allowed}/25 launches \
             ({} temp-file overwrites landed) — the profile must not reach the \
             kernel as a pathname:\n{transcript}",
            hits.load(Ordering::Relaxed)
        );
        // Guard against a vacuous pass: the launches must actually have reached
        // the fake agent inside the sandbox.
        assert!(
            denied > 0,
            "no launch reached the sandboxed agent, so nothing was proven:\n{transcript}"
        );
    }

    /// A descriptor the caller leaves open reaches the agent through
    /// `sandbox-exec`, and reading it needs no `open(2)` for the sandbox to
    /// refuse. Any wrapper, IDE or service that launches cplt holding a
    /// non-CLOEXEC `.env` or a connected socket would hand that capability
    /// straight past every path and socket rule.
    #[test]
    fn e2e_inherited_descriptor_does_not_reach_the_agent() {
        require_sandbox!();
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::io::AsRawFd as _;
        use std::os::unix::process::CommandExt as _;

        const MARKER: &str = "LEAKED-THROUGH-FD-3";

        let mut secret = tempfile::NamedTempFile::new().expect("temp file");
        writeln!(secret, "{MARKER}").expect("write");
        secret.flush().expect("flush");
        // A fresh read handle at offset 0, with CLOEXEC cleared: exactly the
        // state a parent process leaves a descriptor in.
        let handle = std::fs::File::open(secret.path()).expect("reopen");
        let leaked = handle.as_raw_fd();
        assert_eq!(unsafe { libc::fcntl(leaked, libc::F_SETFD, 0) }, 0);

        // The agent reads the inherited descriptor directly. `<&3` is a
        // redirect from an already-open fd, not a path lookup, so nothing in
        // the SBPL profile is consulted.
        let fake_dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-fake-copilot-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create fake copilot dir");
        let script = fake_dir.path().join("copilot");
        std::fs::write(&script, "#!/bin/sh\ncat <&3 2>/dev/null\necho AGENT-RAN\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.path().display());
        let mut cmd = cplt_cmd();
        cmd.args(["--yes", "--no-validate", "--", "--version"])
            .current_dir(project_dir())
            .env("PATH", &new_path);
        // Put the leak on fd 3 inside cplt, the way the reviewer demonstrated it.
        // SAFETY: dup2 only; runs between fork and exec, no allocation.
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(leaked, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let output = cmd.output().expect("binary should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            stdout.contains("AGENT-RAN"),
            "the fake agent did not run, so this test proves nothing.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            !stdout.contains(MARKER),
            "the agent read a descriptor cplt inherited from its caller.\nstdout: {stdout}"
        );
    }

    /// Live probe for `AgentDir::create_dirs` (Pi's trust lock, #449) against
    /// the REAL generated Pi profile, decided by the kernel under `sandbox-exec`.
    ///
    /// Every other test of this grant is a profile-string match or
    /// `writable_tree_over`, and all of them passed with a root-wide directory
    /// grant that let `mv bin bin.old; mv tmp bin` through — rename is unlink
    /// of a directory plus create of a directory, both of which that grant
    /// allowed, and a `require-all` allow beats the plain `subpath` denies at
    /// the tail. A test that cannot see the failure class is not protecting it.
    ///
    /// The fake HOME sits under the real home, NOT `temp_dir()`: `/tmp` and
    /// `/var/folders` are wholesale-writable in the profile, so a fake home
    /// there is writable by that rule and every probe below passes vacuously.
    #[test]
    fn e2e_pi_startup_locks_are_creatable_but_nothing_else_in_the_root_moves() {
        require_sandbox!();
        let fake_home = home_temp_dir("pi-lock");
        let agent = fake_home.path().join(".pi/agent");
        for d in ["bin", "tmp", "sessions", "extensions"] {
            std::fs::create_dir_all(agent.join(d)).unwrap();
        }
        std::fs::write(agent.join("bin/rg"), "old").unwrap();
        std::fs::write(agent.join("tmp/rg"), "payload").unwrap();
        std::fs::write(agent.join("sessions/evil.js"), "ext").unwrap();
        std::fs::write(agent.join("trust.json"), "{}").unwrap();
        std::fs::write(agent.join("settings.json"), "{}").unwrap();
        let project = tempfile::tempdir().unwrap();

        let out = cplt_cmd()
            .args([
                "--agent",
                "pi",
                "--yes",
                "--no-validate",
                "--quiet",
                "--print-profile",
                "--project-dir",
                project.path().to_str().unwrap(),
            ])
            .env("HOME", fake_home.path())
            .output()
            .expect("run cplt --print-profile");
        assert!(
            out.status.success(),
            "--print-profile failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let profile_path = project.path().join("pi.sb");
        std::fs::write(&profile_path, &out.stdout).unwrap();

        let a = agent.to_str().unwrap();
        let probe = |cmd: String| -> bool {
            Command::new("sandbox-exec")
                .args(["-f", profile_path.to_str().unwrap(), "/bin/sh", "-c", &cmd])
                .status()
                .expect("spawn sandbox-exec")
                .success()
        };

        // proper-lockfile's exact sequence: mkdir, utimes (mtime probe), rmdir.
        for file in ["trust.json", "auth.json", "settings.json"] {
            let lock = format!("{a}/{file}.lock");
            assert!(probe(format!("mkdir {lock}")), "mkdir {file}.lock");
            assert!(probe(format!("touch -m {lock}")), "utimes {file}.lock");
            assert!(
                !probe(format!("touch {lock}/f")),
                "nothing may be created inside {file}.lock"
            );
            assert!(probe(format!("rmdir {lock}")), "rmdir {file}.lock");
            for cmd in [
                format!("touch {lock}"),
                format!("ln -s /etc {lock}"),
                format!("mkfifo {lock}"),
            ] {
                assert!(!probe(cmd), "{file}.lock must only allow a directory");
            }
        }
        for file in ["trust.json", "settings.json"] {
            assert!(
                !probe(format!("echo evil > {a}/{file}")),
                "{file} must stay write-denied"
            );
        }

        // The escapes the root-wide grant allowed, each of which must now fail.
        for (what, cmd) in [
            ("mkdir of any other name", format!("mkdir {a}/other")),
            (
                "rename the exec-only bin aside",
                format!("mv {a}/bin {a}/bin.old"),
            ),
            (
                "rename a writable sibling onto bin",
                format!("mv {a}/tmp {a}/bin"),
            ),
            (
                "rename extensions aside",
                format!("mv {a}/extensions {a}/ext.old"),
            ),
            (
                "rename a writable sibling onto extensions",
                format!("mv {a}/sessions {a}/extensions"),
            ),
            (
                "write the managed binary",
                format!("echo evil > {a}/bin/rg"),
            ),
            ("create a top-level file", format!("touch {a}/newfile")),
        ] {
            assert!(!probe(cmd), "{what} must be denied");
        }
        assert_eq!(
            std::fs::read_to_string(agent.join("bin/rg")).unwrap(),
            "old",
            "the managed binary must be byte-for-byte untouched"
        );
        assert!(agent.join("bin").is_dir() && agent.join("extensions").is_dir());
    }

    /// #710 OpenCode v2 sessions, end to end through the real sandbox. The
    /// agent is a stub: it answers `--version` like v2 (so cplt takes the v2
    /// path) and otherwise runs its argument as a shell script inside the
    /// sandbox, so each probe tests cplt's real profile and environment. HOME
    /// is a fake one under the real HOME (deny-by-default, unlike TMPDIR).
    mod opencode_v2 {
        use super::*;
        use std::os::unix::fs::{PermissionsExt, symlink};

        const STUB: &str = "#!/bin/sh\n[ \"$1\" = --version ] && { echo opencode v2.0.24; exit 0; }\nexec /bin/sh -c \"$1\"\n";
        const SECRET: &str = "HOST-SECRET";

        pub(super) struct Home {
            _dir: tempfile::TempDir,
            pub(super) h: PathBuf,
            pub(super) proj: PathBuf,
            pub(super) bin: PathBuf,
        }

        /// A fake HOME with host service files, a user config and the
        /// discovery dirs v2 lists at startup. `bin` is where `opencode` goes.
        pub(super) fn home() -> Home {
            let dir = home_temp_dir("ocv2");
            let h = std::fs::canonicalize(dir.path()).unwrap();
            let w = |rel: &str, body: &str| {
                let p = h.join(rel);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(p, body).unwrap();
            };
            w(".config/opencode/opencode.json", "{}");
            w(".config/opencode/service.json", SECRET);
            w(".config/git/config", "");
            w(".local/state/opencode/service.json", SECRET);
            for d in [".claude", ".agents", ".opencode"] {
                w(&format!("{d}/secret"), SECRET);
            }
            let proj = h.join("work/proj");
            std::fs::create_dir_all(&proj).unwrap();
            // Its own repo, so the project is not whatever repo holds the real HOME.
            assert!(git_ok(&proj, &["init", "-q"]));
            let bin = h.join(".opencode/bin");
            std::fs::create_dir_all(&bin).unwrap();
            Home {
                _dir: dir,
                h,
                proj,
                bin,
            }
        }

        fn stub_home() -> Home {
            let home = home();
            let stub = home.bin.join("opencode");
            std::fs::write(&stub, STUB).unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
            home
        }

        impl Home {
            pub(super) fn cmd(&self, args: &[&str]) -> Command {
                let mut cmd = cplt_cmd();
                cmd.current_dir(&self.proj)
                    .env("HOME", &self.h)
                    .env("PATH", format!("{}:/usr/bin:/bin", self.bin.display()));
                for v in [
                    "XDG_CONFIG_HOME",
                    "XDG_DATA_HOME",
                    "XDG_STATE_HOME",
                    "XDG_CACHE_HOME",
                    "OPENCODE_CONFIG_DIR",
                    "OPENCODE_CONFIG",
                ] {
                    cmd.env_remove(v);
                }
                cmd.args(["--yes", "--agent", "opencode"]).args(args);
                cmd
            }

            /// Run `script` inside the sandbox: (stdout, stderr, exit code).
            fn sh(&self, script: &str) -> (String, String, Option<i32>) {
                let o = self.cmd(&["--", script]).output().expect("cplt should run");
                (
                    String::from_utf8_lossy(&o.stdout).into_owned(),
                    String::from_utf8_lossy(&o.stderr).into_owned(),
                    o.status.code(),
                )
            }
        }

        /// The scratch dir the session ran in, from the XDG_STATE_HOME it printed.
        fn scratch_of(state: &str) -> PathBuf {
            PathBuf::from(
                state
                    .trim()
                    .strip_suffix("/opencode-v2/state")
                    .expect(state),
            )
        }

        #[test]
        fn launches_and_propagates_the_exit_code() {
            require_sandbox!();
            let (out, err, code) = stub_home().sh("echo RAN; exit 7");
            assert_eq!(code, Some(7), "{err}");
            assert!(out.contains("RAN"), "{out}\n{err}");
            assert!(!err.contains("issues/710"), "{err}");
        }

        /// #1138: v2.2+ `run` never starts the service and falls back to a
        /// private server on a random loopback port, which the profile denies.
        /// cplt starts the session service first, inside the sandbox, then
        /// execs into `run`, whose exit code survives. cplt stops the service
        /// from outside after the session (#1141).
        #[test]
        fn run_starts_the_session_service_first() {
            require_sandbox!();
            let home = home();
            let stub = home.bin.join("opencode");
            std::fs::write(
                &stub,
                "#!/bin/sh\ncase \"$1\" in\n--version) echo opencode v2.3.2;;\n\
                 service) echo \"$2\" >> calls;;\nrun) echo run >> calls; exit 7;;\nesac\n",
            )
            .unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
            let o = home.cmd(&["--", "run", "hi"]).output().unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            assert_eq!(o.status.code(), Some(7), "{err}");
            let calls = std::fs::read_to_string(home.proj.join("calls")).unwrap();
            assert_eq!(calls, "start\nrun\n", "{err}");
        }

        /// #1141: the service `service start` leaves behind is stopped when
        /// the session ends. A pid of a process outside the session, planted
        /// in the session registration, is left alone.
        /// Listens on the session port, as the real service does.
        const LISTEN: &str = "import json,os,socket,time; \
            p=json.load(open(os.environ['OPENCODE_CONFIG_DIR']+'/service.json'))['port']; \
            s=socket.socket(); s.bind(('127.0.0.1',p)); s.listen(); \
            exec(os.environ.get('STUB_ON_TERM','')); time.sleep(300)";

        fn service_stub(home: &Home, pid_of: &str) {
            let stub = home.bin.join("opencode");
            std::fs::write(
                &stub,
                format!(
                    "#!/bin/sh\ncase \"$1\" in\n--version) echo opencode v2.3.2;;\n\
                     service) /usr/bin/python3 -I -c \"{LISTEN}\" </dev/null >/dev/null 2>&1 & echo $! > daemon.pid\n\
                     sleep 1\n\
                     echo \"{{\\\"pid\\\":$({pid_of})}}\" > \"$XDG_STATE_HOME/opencode/service.json\";;\n\
                     run) exit 0;;\nesac\n"
                ),
            )
            .unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn alive(pid: i32) -> bool {
            unsafe { libc::kill(pid, 0) == 0 }
        }

        #[test]
        fn session_service_is_stopped_at_exit() {
            require_sandbox!();
            let home = home();
            service_stub(&home, "cat daemon.pid");
            let o = home.cmd(&["--", "run", "hi"]).output().unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            assert_eq!(o.status.code(), Some(0), "{err}");
            let pid: i32 = std::fs::read_to_string(home.proj.join("daemon.pid"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let gone = !alive(pid);
            if !gone {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            assert!(gone, "session service {pid} outlived the session\n{err}");
        }

        /// A service whose SIGTERM handler closes its listener and hangs
        /// still gets SIGKILL.
        #[test]
        fn service_that_ignores_sigterm_is_killed() {
            require_sandbox!();
            let home = home();
            service_stub(&home, "cat daemon.pid");
            let o = home
                .cmd(&["--pass-env", "STUB_ON_TERM", "--", "run", "hi"])
                .env(
                    "STUB_ON_TERM",
                    "import signal; signal.signal(signal.SIGTERM, lambda *a: s.close())",
                )
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            assert_eq!(o.status.code(), Some(0), "{err}");
            let pid: i32 = std::fs::read_to_string(home.proj.join("daemon.pid"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let gone = !alive(pid);
            if !gone {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            assert!(gone, "service {pid} survived SIGTERM\n{err}");
        }

        #[test]
        fn service_outside_the_session_survives() {
            require_sandbox!();
            let home = home();
            #[allow(clippy::disallowed_methods)] // absolute path
            let mut user = std::process::Command::new("/bin/sleep")
                .arg("300")
                .spawn()
                .unwrap();
            std::fs::write(home.proj.join("user.pid"), user.id().to_string()).unwrap();
            service_stub(&home, "cat user.pid");
            let o = home.cmd(&["--", "run", "hi"]).output().unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            // try_wait, not kill(0): a killed child stays a zombie until reaped.
            let survived = user.try_wait().unwrap().is_none();
            let _ = user.kill();
            let _ = user.wait();
            let daemon: i32 = std::fs::read_to_string(home.proj.join("daemon.pid"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            unsafe { libc::kill(daemon, libc::SIGKILL) };
            assert_eq!(o.status.code(), Some(0), "{err}");
            assert!(survived, "cplt killed a process it did not start\n{err}");
        }

        /// The agent swaps its state dir for a link to a dir another
        /// sandboxed process can write, and registers that process there.
        /// Seatbelt would say the victim may write the linked "state dir";
        /// the victim must still survive.
        #[test]
        fn redirected_registration_spares_another_sandbox() {
            require_sandbox!();
            let home = home();
            let shared = home.proj.join("shared");
            std::fs::create_dir_all(&shared).unwrap();
            let profile = format!(
                "(version 1)(deny default)(allow process*)(allow file-read*)(allow sysctl-read)\
                 (allow mach-lookup)(allow file-write* (subpath \"{}\"))",
                shared.display()
            );
            #[allow(clippy::disallowed_methods)] // absolute path
            let mut victim = std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "/bin/sleep", "300"])
                .spawn()
                .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(300));
            std::fs::write(home.proj.join("victim.pid"), victim.id().to_string()).unwrap();
            let stub = home.bin.join("opencode");
            std::fs::write(
                &stub,
                format!(
                    "#!/bin/sh\ncase \"$1\" in\n--version) echo opencode v2.3.2;;\n\
                     service) rm -rf \"$XDG_STATE_HOME/opencode\"; ln -s {0} \"$XDG_STATE_HOME/opencode\"\n\
                     echo \"{{\\\"pid\\\":$(cat victim.pid)}}\" > {0}/service.json;;\n\
                     run) exit 0;;\nesac\n",
                    shared.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
            let o = home.cmd(&["--", "run", "hi"]).output().unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            let registered =
                std::fs::read_to_string(shared.join("service.json")).unwrap_or_default();
            let survived = victim.try_wait().unwrap().is_none();
            let _ = victim.kill();
            let _ = victim.wait();
            assert_eq!(o.status.code(), Some(0), "{err}");
            assert!(
                registered.contains(&victim.id().to_string()),
                "{registered}\n{err}"
            );
            assert!(survived, "cplt killed another sandbox's process\n{err}");
        }

        #[test]
        fn env_points_at_the_private_session() {
            require_sandbox!();
            let home = stub_home();
            let o = home
                .cmd(&["--pass-env", "OPENCODE_AUTH_CONTENT", "--", "env"])
                .env("OPENCODE_AUTH_CONTENT", "AUTH-CANARY")
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&o.stdout);
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(o.status.success(), "{err}");
            let var = |k: &str| {
                out.lines()
                    .find_map(|l| l.strip_prefix(&format!("{k}=")))
                    .unwrap_or_else(|| panic!("{k} unset:\n{out}"))
                    .to_string()
            };
            let state = var("XDG_STATE_HOME");
            assert!(state.ends_with("/opencode-v2/state"), "{state}");
            let config = var("XDG_CONFIG_HOME");
            assert!(config.ends_with("/opencode-v2/config"), "{config}");
            assert_eq!(var("OPENCODE_CONFIG_DIR"), format!("{config}/opencode"));
            assert_eq!(var("OPENCODE_DISABLE_MODELS_FETCH"), "1");
            assert_eq!(var("OPENCODE_DISABLE_AUTOUPDATE"), "1");
            assert!(!out.contains("OPENCODE_AUTH_CONTENT"), "{out}");
            // #732 is opt-in: off by default, project config loads as before.
            assert!(!out.contains("PROJECT_CONFIG"), "{out}");
        }

        /// #732: with the key on, an untrusted repo gets OpenCode's project
        /// config switched off; a repo with a `cplt trust` approval does not.
        #[test]
        fn untrusted_repo_skips_project_config_when_opted_in() {
            require_sandbox!();
            let home = stub_home();
            let cfg = home.h.join(".config/cplt/config.toml");
            std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
            std::fs::write(&cfg, "[sandbox]\nskip_untrusted_opencode_config = true\n").unwrap();
            let run = |extra: &[&str]| {
                let mut args = extra.to_vec();
                args.extend(["--", "env"]);
                let o = home.cmd(&args).env("CPLT_CONFIG", &cfg).output().unwrap();
                assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
                (
                    String::from_utf8_lossy(&o.stdout).into_owned(),
                    String::from_utf8_lossy(&o.stderr).into_owned(),
                )
            };
            let skipped = |out: &str| {
                out.contains("\nOPENCODE_DISABLE_PROJECT_CONFIG=1\n")
                    && out.contains("\nOPENCODE_CONFIG_PROJECT_DISABLE=1\n")
            };
            let (out, err) = run(&[]);
            assert!(skipped(&out), "{out}");
            assert!(err.contains("no approved proposals"), "{err}");
            // Said once, not on every launch.
            assert!(!run(&[]).1.contains("no approved proposals"));

            // An approval on file whose proposal no longer matches grants
            // nothing at launch, so it does not trust the repo here either.
            let mut entry = cplt::trust::TrustEntry::default();
            entry.repo.git_dir = std::fs::canonicalize(home.proj.join(".git"))
                .unwrap()
                .display()
                .to_string();
            let file = home.h.join(format!(
                ".config/cplt/trust/{}.toml",
                cplt::trust::repo_fingerprint(&home.proj)
            ));
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, toml::to_string(&entry).unwrap()).unwrap();
            std::fs::write(
                home.proj.join(".cplt.toml"),
                "[propose]\nallow_localhost_any = true\n",
            )
            .unwrap();
            assert!(git_ok(&home.proj, &["add", ".cplt.toml"]));
            assert!(git_ok(&home.proj, &["commit", "-qm", "propose"]));
            assert!(skipped(&run(&[]).0));

            // A retired approval (`trust accept --all`, kept for its linked
            // repos) matches the proposal but approves no key: still skipped.
            let propose: cplt::repo_config::ProposeSection =
                toml::from_str("allow_localhost_any = true").unwrap();
            entry.accepted.content_hash = cplt::trust::proposal_content_hash(&propose);
            std::fs::write(&file, toml::to_string(&entry).unwrap()).unwrap();
            assert!(skipped(&run(&[]).0));

            // An approved proposal trusts the repo: project config loads.
            let (out, _) = run(&["--accept-repo-config"]);
            assert!(!out.contains("PROJECT_CONFIG"), "{out}");
        }

        /// #732 on OpenCode 1.x: project skills ignore the project-config
        /// switch there, so the skills switch is set too; denying any of the
        /// three variables refuses the launch instead of dropping it.
        #[test]
        fn untrusted_repo_on_v1_also_turns_off_skills() {
            require_sandbox!();
            let home = home();
            let stub = home.bin.join("opencode");
            std::fs::write(&stub, STUB.replace("opencode v2.0.24", "1.19.4")).unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
            let cfg = home.h.join(".config/cplt/config.toml");
            std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
            std::fs::write(&cfg, "[sandbox]\nskip_untrusted_opencode_config = true\n").unwrap();
            let o = home
                .cmd(&["--", "env"])
                .env("CPLT_CONFIG", &cfg)
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&o.stdout);
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            assert!(
                out.contains("\nOPENCODE_DISABLE_EXTERNAL_SKILLS=1\n"),
                "{out}"
            );
            assert!(
                out.contains("\nOPENCODE_DISABLE_PROJECT_CONFIG=1\n"),
                "{out}"
            );
            // A v1 session is not a v2 one.
            assert!(!out.contains("opencode-v2"), "{out}");

            // A repository's own [deny] cannot switch the key off.
            std::fs::write(
                home.proj.join(".cplt.toml"),
                "[deny]\nenv = [\"OPENCODE_DISABLE_EXTERNAL_SKILLS\"]\n",
            )
            .unwrap();
            assert!(git_ok(&home.proj, &["add", ".cplt.toml"]));
            assert!(git_ok(&home.proj, &["commit", "-qm", "deny"]));
            let o = home
                .cmd(&["--", "echo RAN"])
                .env("CPLT_CONFIG", &cfg)
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(!o.status.success(), "{err}");
            assert!(!String::from_utf8_lossy(&o.stdout).contains("RAN"));
            assert!(err.contains("OPENCODE_DISABLE_EXTERNAL_SKILLS"), "{err}");
        }

        #[test]
        fn overlay_holds_cplts_service_json_and_links_the_rest() {
            require_sandbox!();
            let home = stub_home();
            let (out, err, code) = home.sh(r#"o="$XDG_CONFIG_HOME/opencode"
                [ -L "$o/service.json" ] && echo SVC-IS-LINK
                echo "MODE=$(stat -f %Lp "$o/service.json")"
                echo "SVC=$(cat "$o/service.json")"
                [ -e "$o/opencode.json" ] && echo OC-IN-OVERLAY
                echo "OC=$OPENCODE_CONFIG"
                echo "GIT=$(readlink "$XDG_CONFIG_HOME/git")""#);
            assert_eq!(code, Some(0), "{err}");
            assert!(!out.contains("SVC-IS-LINK"), "{out}");
            assert!(out.contains("MODE=600"), "{out}");
            let svc = out.lines().find_map(|l| l.strip_prefix("SVC=")).unwrap();
            let v: serde_json::Value = serde_json::from_str(svc).expect(svc);
            assert!(v["port"].as_u64().is_some_and(|p| p != 49374), "{svc}");
            assert_eq!(v["password"].as_str().unwrap().len(), 32, "{svc}");
            let user = home.h.join(".config");
            let oc = format!("OC={}/opencode/opencode.json", user.display());
            // #806: loaded by its real path, so `../` resolves from there.
            assert!(out.contains(&oc), "{out}");
            assert!(!out.contains("OC-IN-OVERLAY"), "{out}");
            assert!(
                out.contains(&format!("GIT={}/git", user.display())),
                "{out}"
            );
        }

        /// Host service files stay unreadable, their dirs cannot be renamed
        /// away, the default service port is closed and the session's is open.
        #[test]
        fn sandbox_denies_the_host_service() {
            require_sandbox!();
            let home = stub_home();
            // Something must listen on 49374 for a refused connect to mean
            // anything: hold it, unless a host service already does (locally).
            let _held = hold_port(49374);
            let (out, err, code) = home.sh(&format!(
                r#"h={h}
                cat "$h/.local/state/opencode/service.json"
                cat "$h/.config/opencode/service.json"
                mv "$h/.local/state/opencode" "$PWD/moved1" && echo MOVED
                mv "$h/.config/opencode" "$PWD/moved2" && echo MOVED
                P=$(sed 's/.*"port":\([0-9]*\).*/\1/' "$XDG_CONFIG_HOME/opencode/service.json")
                /usr/bin/nc -l 127.0.0.1 "$P" >/dev/null & sleep 0.5
                /usr/bin/nc -z -G 2 127.0.0.1 "$P" && echo SESSION-PORT-OPEN
                /usr/bin/nc -z -G 2 127.0.0.1 49374 && echo DEFAULT-PORT-OPEN
                kill $! 2>/dev/null; exit 0"#,
                h = home.h.display()
            ));
            assert_eq!(code, Some(0), "{err}");
            assert!(!out.contains(SECRET), "{out}");
            assert!(!out.contains("MOVED"), "{out}");
            assert!(out.contains("SESSION-PORT-OPEN"), "{out}\n{err}");
            assert!(!out.contains("DEFAULT-PORT-OPEN"), "{out}");
            assert!(home.h.join(".local/state/opencode/service.json").exists());
        }

        /// A dotfiles-style `~/.config/opencode` symlink: the resolved file is
        /// denied too.
        #[test]
        fn sandbox_denies_host_service_json_behind_a_symlinked_config_dir() {
            require_sandbox!();
            let home = stub_home();
            let dot = home.h.join("dotfiles/opencode");
            std::fs::create_dir_all(dot.parent().unwrap()).unwrap();
            std::fs::rename(home.h.join(".config/opencode"), &dot).unwrap();
            symlink(&dot, home.h.join(".config/opencode")).unwrap();
            let (out, err, code) = home.sh(&format!(
                "cat {0}/.config/opencode/service.json {1}/service.json; exit 0",
                home.h.display(),
                dot.display()
            ));
            assert_eq!(code, Some(0), "{err}");
            assert!(!out.contains(SECRET), "{out}");
        }

        /// v2's startup discovery lists $HOME and its .claude, .agents and
        /// .opencode entries; their contents stay denied.
        #[test]
        fn startup_listings_are_allowed_contents_denied() {
            require_sandbox!();
            let home = stub_home();
            let (out, err, code) = home.sh(&format!(
                r#"cd /; for d in {h} {h}/.claude {h}/.agents {h}/.opencode; do
                  ls "$d" >/dev/null && echo "LS-OK $d"; cat "$d/secret" 2>/dev/null
                done; exit 0"#,
                h = home.h.display()
            ));
            assert_eq!(code, Some(0), "{err}");
            for d in ["", "/.claude", "/.agents", "/.opencode"] {
                let want = format!("LS-OK {}{d}\n", home.h.display());
                assert!(out.contains(&want), "{want}\n{out}\n{err}");
            }
            assert!(!out.contains(SECRET), "{out}");
        }

        /// A live host service shares opencode.db: warn, but still launch.
        /// v1 credentials on a fresh database: hint at a login.
        #[test]
        fn host_service_and_missing_credentials_are_reported() {
            require_sandbox!();
            let home = stub_home();
            let (_, err, code) = home.sh("exit 0");
            assert_eq!(code, Some(0), "{err}");
            assert!(!err.contains("host OpenCode service"), "{err}");
            // No opencode.db yet: the launch went through the first-run gate.
            let lock = home.h.join(".config/cplt/opencode-v2-first-run.lock");
            assert!(lock.exists(), "first-run gate not wired");
            std::fs::write(
                home.h.join(".local/state/opencode/service.json"),
                format!("{{\"pid\":{}}}", std::process::id()),
            )
            .unwrap();
            let data = home.h.join(".local/share/opencode");
            std::fs::create_dir_all(&data).unwrap();
            std::fs::write(data.join("auth.json"), "{\"github-copilot\":{}}").unwrap();
            let (out, err, code) = home.sh("echo RAN");
            assert_eq!(code, Some(0), "{err}");
            assert!(out.contains("RAN"), "{out}");
            let pid = format!("host OpenCode service (pid {})", std::process::id());
            assert!(err.contains(&pid), "{err}");
            assert!(err.contains("opencode auth login"), "{err}");
        }

        /// v2 reads every `AGENTS.md` from the launch dir up to $HOME and
        /// blocks the session if one is unreadable: plain or dotfile-symlinked
        /// ones are readable, a link to a credential or a FIFO is refused.
        #[test]
        fn ancestor_agents_md_is_readable() {
            require_sandbox!();
            let home = stub_home();
            std::fs::write(home.h.join("work/AGENTS.md"), "ANCESTOR").unwrap();
            std::fs::create_dir_all(home.h.join("dotfiles")).unwrap();
            std::fs::write(home.h.join("dotfiles/AGENTS.md"), "HOMEDOT").unwrap();
            let link = home.h.join("AGENTS.md");
            symlink(home.h.join("dotfiles/AGENTS.md"), &link).unwrap();
            let (out, err, code) = home.sh(&format!(
                "cat {0}/work/AGENTS.md {0}/AGENTS.md",
                home.h.display()
            ));
            assert_eq!(code, Some(0), "{err}");
            assert!(out.contains("ANCESTOR") && out.contains("HOMEDOT"), "{out}");
            std::fs::remove_file(&link).unwrap();
            std::fs::create_dir_all(home.h.join(".ssh")).unwrap();
            std::fs::write(home.h.join(".ssh/config"), SECRET).unwrap();
            let c = std::ffi::CString::new(home.h.join("fifo").to_str().unwrap()).unwrap();
            // SAFETY: valid C string.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            std::fs::create_dir_all(home.h.join(".cargo")).unwrap();
            std::fs::write(home.h.join(".cargo/credentials.toml"), SECRET).unwrap();
            for target in [".ssh/config", "fifo", ".cargo/credentials.toml"] {
                symlink(home.h.join(target), &link).unwrap();
                let (out, err, code) = home.sh("echo RAN");
                assert_ne!(code, Some(0), "{target}: {err}");
                assert!(!out.contains("RAN"), "{target}");
                assert!(err.contains(&link.display().to_string()), "{err}");
                let to = format!("points to {}", home.h.join(target).display());
                assert!(err.contains(&to), "{err}");
                std::fs::remove_file(&link).unwrap();
            }
            // A file a later deny covers (deny.paths, the project .env rule)
            // stays unreadable: the grant goes before the profile's denies.
            std::fs::write(home.h.join("dotfiles/denied"), SECRET).unwrap();
            std::fs::write(home.proj.join(".env"), SECRET).unwrap();
            let deny = home.h.join("dotfiles/denied");
            for target in [deny.clone(), home.proj.join(".env")] {
                symlink(&target, &link).unwrap();
                let o = home
                    .cmd(&[
                        "--deny-path",
                        deny.to_str().unwrap(),
                        "--",
                        "cat ~/AGENTS.md",
                    ])
                    .output()
                    .unwrap();
                let out = String::from_utf8_lossy(&o.stdout);
                let err = String::from_utf8_lossy(&o.stderr);
                assert!(!out.contains(SECRET), "{}: {out}\n{err}", target.display());
                std::fs::remove_file(&link).unwrap();
            }
        }

        /// A `.agents` link the agent plants in the project must not make its
        /// target readable at the next launch (#716 leak).
        #[test]
        fn planted_discovery_link_does_not_expose_a_key() {
            require_sandbox!();
            let home = stub_home();
            let key = home.h.join(".ssh/id_ed25519");
            std::fs::create_dir_all(key.parent().unwrap()).unwrap();
            std::fs::write(&key, SECRET).unwrap();
            symlink(&key, home.proj.join(".agents")).unwrap();
            let (out, err, _) = home.sh(&format!("cat {}", key.display()));
            assert!(!out.contains(SECRET), "{out}\n{err}");
            // Outside the project, the same link is refused by name.
            symlink(&key, home.h.join("work/.agents")).unwrap();
            let (out, err, code) = home.sh(&format!("cat {}", key.display()));
            assert_ne!(code, Some(0), "{err}");
            assert!(!out.contains(SECRET), "{out}");
            assert!(err.contains(&key.display().to_string()), "{err}");
        }

        #[test]
        fn ancestor_opencode_json_symlink_is_refused() {
            require_sandbox!();
            let home = stub_home();
            let link = home.h.join("work/opencode.json");
            std::fs::create_dir_all(home.h.join(".ssh")).unwrap();
            std::fs::write(home.h.join(".ssh/config"), SECRET).unwrap();
            symlink(home.h.join(".ssh/config"), &link).unwrap();
            let (_, err, code) = home.sh("echo RAN");
            assert_ne!(code, Some(0), "{err}");
            assert!(err.contains(&link.display().to_string()), "{err}");
            std::fs::remove_file(&link).unwrap();
            // In the project root (already readable) a link is fine.
            symlink(
                home.h.join(".claude/secret"),
                home.proj.join("opencode.json"),
            )
            .unwrap();
            let (out, err, code) = home.sh("echo RAN");
            assert_eq!(code, Some(0), "{err}");
            assert!(out.contains("RAN"));
        }

        #[test]
        fn opencode_config_dir_on_ssh_is_refused() {
            require_sandbox!();
            let home = stub_home();
            let ssh = home.h.join(".ssh");
            std::fs::create_dir_all(&ssh).unwrap();
            let o = home
                .cmd(&["--", "echo RAN"])
                .env("OPENCODE_CONFIG_DIR", &ssh)
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(!o.status.success(), "{err}");
            assert!(err.contains("OPENCODE_CONFIG_DIR"), "{err}");
            assert!(!String::from_utf8_lossy(&o.stdout).contains("RAN"));
        }

        #[test]
        fn concurrent_sessions_get_their_own_service() {
            require_sandbox!();
            let home = stub_home();
            let script = r#"cat "$XDG_CONFIG_HOME/opencode/service.json"; sleep 1"#;
            let spawn = || {
                home.cmd(&["--", script])
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .unwrap()
            };
            let (a, b) = (spawn(), spawn());
            let svc = |c: std::process::Child| -> serde_json::Value {
                let o = c.wait_with_output().unwrap();
                serde_json::from_slice(&o.stdout).unwrap()
            };
            let (a, b) = (svc(a), svc(b));
            assert_ne!(a["port"], b["port"]);
            assert_ne!(a["password"], b["password"]);
        }

        #[test]
        fn session_dir_is_removed_after_exit() {
            require_sandbox!();
            let home = stub_home();
            let (out, err, code) = home.sh("echo $XDG_STATE_HOME");
            assert_eq!(code, Some(0), "{err}");
            let scratch = scratch_of(&out);
            assert!(!scratch.exists(), "{} left behind", scratch.display());
        }

        #[test]
        fn session_dir_is_removed_after_sigint() {
            require_sandbox!();
            let home = stub_home();
            let mut c = home.cmd(&["--", "echo $XDG_STATE_HOME; exec sleep 30"]);
            let (scratch, status) = interrupt(&mut c);
            assert!(!status.success());
            assert!(!scratch.exists(), "{} left behind", scratch.display());
        }

        /// Start `cmd` in its own process group, wait for its first stdout
        /// line (the session's XDG_STATE_HOME), then SIGINT the group the way
        /// a terminal Ctrl-C does. Returns the scratch dir and cplt's status.
        pub(super) fn interrupt(cmd: &mut Command) -> (PathBuf, std::process::ExitStatus) {
            use std::io::BufRead;
            use std::os::unix::process::CommandExt;
            let mut c = cmd
                .stdout(std::process::Stdio::piped())
                .process_group(0)
                .spawn()
                .unwrap();
            let mut line = String::new();
            std::io::BufReader::new(c.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            let scratch = scratch_of(&line);
            assert!(scratch.exists(), "{line}");
            signal_group(c.id(), "INT");
            (scratch, c.wait().unwrap())
        }
    }

    /// #710 against the real OpenCode v2 binary, without credentials. Runs
    /// only when `CPLT_E2E_OPENCODE_V2` names the binary (the CI job installs
    /// a pinned one); skips otherwise.
    mod opencode_v2_real {
        use super::opencode_v2::{Home, home};
        use super::*;
        use std::time::{Duration, Instant};

        fn real_home() -> Option<Home> {
            let Some(bin) = std::env::var_os("CPLT_E2E_OPENCODE_V2") else {
                eprintln!("SKIPPED (opencode v2): CPLT_E2E_OPENCODE_V2 unset");
                return None;
            };
            let bin = std::fs::canonicalize(bin).expect("CPLT_E2E_OPENCODE_V2");
            let home = home();
            std::fs::copy(&bin, home.bin.join("opencode")).unwrap();
            Some(home)
        }

        fn run(home: &Home, args: &[&str]) -> String {
            let o = home
                .cmd(&[&["--quiet", "--proxy-forced", "--"], args].concat())
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            let all = format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            assert!(o.status.success(), "{args:?}: {all}");
            all
        }

        fn processes(home: &Home) -> Vec<String> {
            processes_with_binary(&home.bin.join("opencode"))
        }

        fn assert_no_process(home: &Home, timeout: Duration) {
            let deadline = Instant::now() + timeout;
            loop {
                let left = processes(home);
                if left.is_empty() {
                    return;
                }
                assert!(Instant::now() < deadline, "left running: {left:#?}");
                std::thread::sleep(Duration::from_millis(250));
            }
        }

        #[test]
        fn assert_no_process_detects_running_binary() {
            let home = home();
            let bin = home.bin.join("opencode");
            std::os::unix::fs::symlink("/bin/sleep", &bin).unwrap();
            let mut cmd = crate::common::native_cmd(&bin);
            cmd.env("HOME", &home.h);
            let mut child = cmd.arg("30").spawn().unwrap();
            let result = std::panic::catch_unwind(|| assert_no_process(&home, Duration::ZERO));
            child.kill().unwrap();
            child.wait().unwrap();
            let panic = result.expect_err("running binary went undetected");
            let message = panic.downcast_ref::<String>().unwrap();
            assert!(message.contains("left running:") && message.contains(bin.to_str().unwrap()));
        }

        /// A smoke session (#1141): the binary copied into the fake HOME, so
        /// its path names this test's processes only, and a stub model and MCP
        /// server on loopback, configured as the user's global config.
        struct Smoke {
            home: Home,
            bin: PathBuf,
            port: u16,
            log: PathBuf,
            stub: std::process::Child,
        }

        impl Drop for Smoke {
            fn drop(&mut self) {
                let _ = self.stub.kill();
                let _ = self.stub.wait();
            }
        }

        fn smoke() -> Option<Smoke> {
            let Some(src) = std::env::var_os("CPLT_E2E_OPENCODE_V2") else {
                eprintln!("SKIPPED (opencode v2): CPLT_E2E_OPENCODE_V2 unset");
                return None;
            };
            let home = home();
            let bin = home.bin.join("opencode");
            std::fs::copy(std::fs::canonicalize(src).unwrap(), &bin).unwrap();
            let log = home.h.join("stub.log");
            let script =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/opencode_stub.py");
            #[allow(clippy::disallowed_methods)] // absolute path
            let mut stub = std::process::Command::new("/usr/bin/python3")
                .env("HOME", crate::common::scratch_home())
                .arg("-I")
                .arg(script)
                .arg(&log)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut line = String::new();
            std::io::BufRead::read_line(
                &mut std::io::BufReader::new(stub.stdout.take().unwrap()),
                &mut line,
            )
            .unwrap();
            let port: u16 = line.trim().parse().expect("stub port");
            let cfg = serde_json::json!({
                "model": "stub/stub",
                "provider": {"stub": {
                    "npm": "@ai-sdk/openai-compatible",
                    "name": "Stub",
                    "options": {"baseURL": format!("http://127.0.0.1:{port}/v1"), "apiKey": "stub"},
                    "models": {"stub": {"name": "Stub"}},
                }},
                "mcp": {"stub": {"type": "remote", "url": format!("http://127.0.0.1:{port}/mcp"), "enabled": true}},
            });
            std::fs::write(
                home.h.join(".config/opencode/opencode.json"),
                cfg.to_string(),
            )
            .unwrap();
            // OpenCode 2.3.2's "What's new" dialog covers the footer the TUI
            // smoke waits for. It shows when prompt-history.jsonl exists at
            // connect, which the TUI creates itself, so it raced (#1255).
            std::fs::write(
                home.h.join(".config/opencode/cli.json"),
                r#"{"highlights": false}"#,
            )
            .unwrap();
            Some(Smoke {
                home,
                bin,
                port,
                log,
                stub,
            })
        }

        impl Smoke {
            fn cmd(&self, args: &[&str]) -> Command {
                let port = self.port.to_string();
                self.home
                    .cmd(&[&["--quiet", "--allow-localhost", &port, "--"], args].concat())
            }

            /// Exit 0, no EPERM, the stub reached, and no process of this
            /// binary (the session service included) left once cplt returned.
            fn check(&self, code: Option<i32>, out: &str, reached: &[&str]) {
                assert_eq!(code, Some(0), "{out}");
                assert!(!out.contains("EPERM"), "{out}");
                let log = std::fs::read_to_string(&self.log).unwrap_or_default();
                for r in reached {
                    assert!(log.contains(r), "stub never saw {r}: {log}\n{out}");
                }
                let left = processes_with_binary(&self.bin);
                assert!(left.is_empty(), "left running: {left:#?}");
            }
        }

        #[test]
        fn smoke_run_with_stub_model_and_remote_mcp() {
            require_sandbox!();
            let Some(s) = smoke() else {
                return;
            };
            let o = s
                .cmd(&["run", "say hi"])
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            let out = format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            assert!(out.contains("STUB-REPLY"), "{out}");
            s.check(
                o.status.code(),
                &out,
                &["/v1/chat/completions", "POST /mcp"],
            );
        }

        /// The TUI in a PTY: wait for its footer, send Ctrl-C until it quits.
        #[test]
        fn smoke_tui_starts_and_quits() {
            require_sandbox!();
            let Some(s) = smoke() else {
                return;
            };
            use std::io::{Read, Write};
            use std::os::fd::FromRawFd;
            use std::os::unix::process::CommandExt;
            let (mut master, slave) = {
                let (mut m, mut sl) = (-1, -1);
                // SAFETY: valid out-params; the optional arguments may be null.
                let rc = unsafe {
                    libc::openpty(
                        &raw mut m,
                        &raw mut sl,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                assert_eq!(rc, 0, "openpty");
                // SAFETY: fresh fds owned from here on.
                unsafe {
                    (
                        std::fs::File::from_raw_fd(m),
                        std::fs::File::from_raw_fd(sl),
                    )
                }
            };
            let mut c = s.cmd(&[]);
            c.env("TERM", "xterm-256color")
                .stdin(slave.try_clone().unwrap())
                .stdout(slave.try_clone().unwrap())
                .stderr(slave);
            // SAFETY: async-signal-safe calls only, between fork and exec.
            unsafe {
                c.pre_exec(|| {
                    libc::setsid();
                    libc::ioctl(0, libc::TIOCSCTTY.into(), 0);
                    Ok(())
                });
            }
            let mut child = c.spawn().unwrap();
            drop(c);
            let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let reader = {
                let seen = seen.clone();
                let mut m = master.try_clone().unwrap();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = m.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        // The TUI asks where the cursor is before it draws.
                        if buf[..n].windows(4).any(|w| w == b"\x1b[6n") {
                            let _ = m.write_all(b"\x1b[1;1R");
                        }
                        seen.lock().unwrap().extend_from_slice(&buf[..n]);
                    }
                })
            };
            let text = || String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
            let deadline = Instant::now() + Duration::from_secs(60);
            while !text().contains("ctrl+p") {
                if Instant::now() > deadline || child.try_wait().unwrap().is_some() {
                    let _ = child.kill();
                    panic!("TUI never became ready: {}", text());
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            // The footer draws while the background server still connects
            // MCP (#1175): wait for the stub to see it before quitting.
            let deadline = Instant::now() + Duration::from_secs(60);
            while !std::fs::read_to_string(&s.log)
                .unwrap_or_default()
                .contains("POST /mcp")
            {
                if Instant::now() > deadline || child.try_wait().unwrap().is_some() {
                    let _ = child.kill();
                    let log = std::fs::read_to_string(&s.log).unwrap_or_default();
                    panic!("stub never saw POST /mcp: {log}\n{}", text());
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            let deadline = Instant::now() + Duration::from_secs(20);
            let status = loop {
                master.write_all(b"\x03").unwrap();
                std::thread::sleep(Duration::from_secs(2));
                if let Some(st) = child.try_wait().unwrap() {
                    break st;
                }
                if Instant::now() > deadline {
                    let _ = child.kill();
                    panic!("TUI did not quit on Ctrl-C: {}", text());
                }
            };
            drop(master);
            let _ = reader.join();
            // Fails if `highlights: false` stops reaching the TUI (#1255).
            assert!(!text().contains("What's new"), "{}", text());
            s.check(status.code(), &text(), &["POST /mcp"]);
        }

        fn scratch_dirs(home: &Home) -> Vec<PathBuf> {
            std::fs::read_dir(cplt::scratch::ScratchDir::base(&home.h))
                .map(|d| d.flatten().map(|e| e.path()).collect())
                .unwrap_or_default()
        }

        #[test]
        fn debug_config_and_session_list_succeed() {
            require_sandbox!();
            let Some(home) = real_home() else {
                return;
            };
            run(&home, &["debug", "config"]);
            run(&home, &["session", "list"]);
            assert!(scratch_dirs(&home).is_empty(), "{:?}", scratch_dirs(&home));
            assert_no_process(&home, Duration::from_secs(15));
        }

        /// Host registrations point at listeners the test holds; the session
        /// must use its own service and never touch them.
        #[test]
        fn mcp_list_uses_the_session_service_not_the_host_one() {
            require_sandbox!();
            let Some(home) = real_home() else {
                return;
            };
            let host = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let (_lock, default) = hold_port(49374);
            let port = host.local_addr().unwrap().port();
            let reg = format!(
                "{{\"port\":{port},\"password\":\"host\",\"url\":\"http://127.0.0.1:{port}\"}}"
            );
            std::fs::write(home.h.join(".local/state/opencode/service.json"), &reg).unwrap();
            std::fs::write(home.h.join(".config/opencode/service.json"), &reg).unwrap();
            run(&home, &["mcp", "list"]);
            // `api` needs a running service; it can only be the session's.
            run(&home, &["api", "GET", "/path"]);
            let get = run(&home, &["service", "get"]);
            let pinned = get
                .split("\"port\":")
                .nth(1)
                .and_then(|r| r.trim_start().split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or_else(|| panic!("no port: {get}"));
            assert!(pinned != 49374 && pinned != port, "{get}");
            for l in std::iter::once(&host).chain(default.as_ref()) {
                l.set_nonblocking(true).unwrap();
                assert!(l.accept().is_err(), "host service port was contacted");
            }
            assert_no_process(&home, Duration::from_secs(15));
        }

        /// Ctrl-C on a long-running session: the session dir and the service
        /// go with it.
        #[test]
        fn sigint_leaves_no_session_or_process() {
            require_sandbox!();
            let Some(home) = real_home() else {
                return;
            };
            use std::os::unix::process::CommandExt;
            let mut c = home
                .cmd(&["--quiet", "--proxy-forced", "--", "acp"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .process_group(0)
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(20);
            while scratch_dirs(&home).is_empty() {
                assert!(Instant::now() < deadline, "no session dir appeared");
                std::thread::sleep(Duration::from_millis(100));
            }
            // Wait for the agent and the service it spawns.
            loop {
                let running = processes(&home);
                if running.len() >= 2 && running.iter().any(|p| p.contains("serve")) {
                    break;
                }
                assert!(Instant::now() < deadline, "agent and service: {running:#?}");
                std::thread::sleep(Duration::from_millis(100));
            }
            signal_group(c.id(), "INT");
            c.wait().unwrap();
            assert!(scratch_dirs(&home).is_empty(), "{:?}", scratch_dirs(&home));
            assert_no_process(&home, Duration::from_secs(15));
        }
    }

    /// #815: UDP/443 (QUIC/HTTP3) must not leave the sandbox, in default
    /// mode or under proxy-forced, while default-mode TCP/443 still may.
    /// TEST-NET-1 (192.0.2.1) keeps it offline: the kernel's answer to a
    /// non-blocking connect or a sendto is EPERM when Seatbelt denies it and
    /// anything else (EINPROGRESS, a send, a route error) when it allows it.
    #[test]
    fn e2e_udp_443_is_denied_and_tcp_443_is_not() {
        let Some(py) = crate::common::sandbox_python3() else {
            return;
        };
        const PROBE: &str = r#"-c "
import errno, socket
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    u.sendto(b'q', ('192.0.2.1', 443)); print('UDP_SENT')
except OSError as e:
    print('UDP_' + errno.errorcode.get(e.errno, str(e.errno)))
t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
t.setblocking(False)
r = t.connect_ex(('192.0.2.1', 443))
print('TCP_' + ('OK' if r == 0 else errno.errorcode.get(r, str(r))))
""#;
        let project = tempfile::tempdir().unwrap();
        let port = (24200 + std::process::id() % 800).to_string();
        for (forced, extra) in [
            (false, vec![]),
            (
                true,
                vec![
                    "--with-proxy",
                    "--proxy-port",
                    port.as_str(),
                    "--proxy-forced",
                ],
            ),
        ] {
            let out = cplt_cmd()
                .args(["--yes", "--no-validate", "--quiet", "--agent", "shell"])
                .arg("--project-dir")
                .arg(project.path())
                .args(&extra)
                .args(["--", "-c", &format!("{py} {PROBE}")])
                .output()
                .expect("run cplt");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stdout.contains("UDP_EPERM"),
                "forced={forced}: UDP/443 must be denied\nstdout: {stdout}\nstderr: {stderr}"
            );
            // A positive marker each way: a probe that dies before the TCP
            // line must fail the test, not pass it.
            let tcp_ok = if forced {
                stdout.contains("TCP_EPERM")
            } else {
                stdout.contains("TCP_OK") || stdout.contains("TCP_EINPROGRESS")
            };
            assert!(
                tcp_ok,
                "forced={forced}: TCP/443 must be allowed only outside proxy-forced\n\
                 stdout: {stdout}\nstderr: {stderr}"
            );
        }
    }
    /// #1091: a sandboxed `open <https url>` reaches the host opener through
    /// the broker for a host under `allow_private_domains`, with no MCP spec,
    /// and is refused with the fix line for any other host.
    #[test]
    fn e2e_open_url_reaches_host_opener_only_for_private_domains() {
        if !sandbox_usable() {
            return;
        }
        let work = home_temp_dir("open-url");
        let project = work.path().join("p");
        std::fs::create_dir_all(&project).unwrap();
        let record = work.path().join("opened");
        let opener = work.path().join("fake-open");
        std::fs::write(
            &opener,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n",
                record.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&opener, std::fs::Permissions::from_mode(0o755)).unwrap();
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--allow-private-domain",
                "intern.example",
                "--project-dir",
                &project.to_string_lossy(),
                "--",
                "-c",
                // #1158: stdio ignored, as npm `open` (OpenCode) spawns it.
                "open 'https://gw.intern.example/authorize?a=1&b=2' </dev/null >/dev/null 2>&1; echo rc=$?; \
                 open https://evil.example/x; echo rc=$?",
            ])
            .env("CPLT_TEST_OPENER", &opener)
            .output()
            .expect("binary should run");
        let out = String::from_utf8_lossy(&output.stdout);
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(out.contains("rc=0\nrc=1"), "stdout: {out}\nstderr: {err}");
        assert!(
            err.contains("evil.example is not allowed")
                && err.contains("copy the URL into your browser yourself")
                && !err.contains("config set"),
            "stderr: {err}"
        );
        // The opener runs detached; give it a moment to write.
        for _ in 0..50 {
            if record.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let opened = std::fs::read_to_string(&record).unwrap_or_default();
        assert_eq!(opened, "-u\nhttps://gw.intern.example/authorize?a=1&b=2\n");
    }

    /// #1158: with no MCP spec, a sandbox that can write
    /// `~/Library/Preferences` turns the host opener off, and says so.
    #[test]
    fn e2e_open_url_disabled_without_specs_warns() {
        if !sandbox_usable() {
            return;
        }
        let work = home_temp_dir("open-url-off");
        let home = std::fs::canonicalize(work.path()).unwrap();
        let prefs = home.join("Library/Preferences");
        let project = home.join("p");
        std::fs::create_dir_all(&prefs).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--quiet", "--agent", "shell"])
            .args(["--allow-private-domain", "intern.example", "--allow-write"])
            .arg(&prefs)
            .arg("--project-dir")
            .arg(&project)
            .args(["--", "-c", "true"])
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_DATA_HOME", home.join(".local/share"))
            .env("XDG_STATE_HOME", home.join(".local/state"))
            .env("XDG_CACHE_HOME", home.join(".cache"))
            .env("CPLT_TEST_OPENER", "/usr/bin/false")
            .output()
            .expect("binary should run");
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(
            err.contains("MCP login links will not open in the browser: the sandbox can write"),
            "stderr: {err}"
        );
    }

    /// Copilot review on #1124: `cplt exec` gets the host opener too, with no
    /// MCP discovery, and the broker lives until the child exits.
    #[test]
    fn e2e_exec_open_url_reaches_host_opener() {
        if !sandbox_usable() {
            return;
        }
        let work = home_temp_dir("exec-open-url");
        let project = work.path().join("p");
        std::fs::create_dir_all(&project).unwrap();
        let record = work.path().join("opened");
        let opener = work.path().join("fake-open");
        std::fs::write(
            &opener,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n",
                record.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&opener, std::fs::Permissions::from_mode(0o755)).unwrap();
        let output = cplt_cmd()
            .args(["--no-validate", "--allow-private-domain", "intern.example"])
            .arg("--project-dir")
            .arg(&project)
            .args(["exec", "--", "/bin/sh", "-c"])
            .arg("sleep 1; open https://gw.intern.example/x; echo rc=$?; open https://evil.example/; echo rc=$?")
            .env("CPLT_TEST_OPENER", &opener)
            .output()
            .expect("binary should run");
        let out = String::from_utf8_lossy(&output.stdout);
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(out.contains("rc=0\nrc=1"), "stdout: {out}\nstderr: {err}");
        for _ in 0..50 {
            if record.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let opened = std::fs::read_to_string(&record).unwrap_or_default();
        assert_eq!(opened, "-u\nhttps://gw.intern.example/x\n");
    }

    /// Copilot review on #1124: `cplt exec -- open <url>` runs the URL shim,
    /// not the resolved `/usr/bin/open`, which the sandbox cannot launch.
    #[test]
    fn e2e_exec_direct_open_reaches_host_opener() {
        if !sandbox_usable() {
            return;
        }
        let work = home_temp_dir("exec-direct-open");
        let project = work.path().join("p");
        std::fs::create_dir_all(&project).unwrap();
        let record = work.path().join("opened");
        let opener = work.path().join("fake-open");
        std::fs::write(
            &opener,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n",
                record.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&opener, std::fs::Permissions::from_mode(0o755)).unwrap();
        let output = cplt_cmd()
            .args(["--no-validate", "--allow-private-domain", "intern.example"])
            .arg("--project-dir")
            .arg(&project)
            .args(["exec", "--", "open", "https://gw.intern.example/x"])
            .env("CPLT_TEST_OPENER", &opener)
            .output()
            .expect("binary should run");
        let err = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "stderr: {err}");
        for _ in 0..50 {
            if record.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let opened = std::fs::read_to_string(&record).unwrap_or_default();
        assert_eq!(opened, "-u\nhttps://gw.intern.example/x\n");
    }

    /// Copilot review on #1124: with an MCP spec present, `--allow-browser`
    /// keeps the system opener: no shim on PATH, no BROWSER override. The
    /// same launch without the flag is the control that the broker runs.
    #[test]
    fn e2e_allow_browser_keeps_system_opener_with_mcp_specs() {
        if !sandbox_usable() {
            return;
        }
        let home = home_temp_dir("allow-browser-mcp");
        let home_path = std::fs::canonicalize(home.path()).unwrap();
        let dir = home_path.join(".config/cplt/mcp");
        std::fs::create_dir_all(&dir).unwrap();
        let spec = serde_json::json!({
            "name": "io.example/fake-mcp",
            "_meta": {"io.github.navikt/broker": {
                "v": 1, "credential": "none", "command": ["python3", "x.py"],
                "tools": {"allow": ["echo"]}
            }}
        });
        std::fs::write(dir.join("io.example__fake-mcp.json"), spec.to_string()).unwrap();
        let project = home_path.join("p");
        std::fs::create_dir_all(&project).unwrap();
        let launch = |extra: &[&str]| {
            let out = cplt_cmd()
                .args(["--yes", "--no-validate", "--quiet", "--agent", "shell"])
                .args(extra)
                .arg("--project-dir")
                .arg(&project)
                .args(["--", "-c", "echo B=${BROWSER-unset}; command -v open"])
                .env("HOME", &home_path)
                .env("XDG_CONFIG_HOME", home_path.join(".config"))
                .env("XDG_CACHE_HOME", home_path.join(".cache"))
                .env("XDG_DATA_HOME", home_path.join(".local/share"))
                .env("XDG_STATE_HOME", home_path.join(".local/state"))
                .env_remove("BROWSER")
                .env_remove("GH_BROWSER")
                .output()
                .expect("binary should run");
            format!(
                "{}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        };
        let control = launch(&[]);
        assert!(control.contains("open-url-bin/open"), "{control}");
        let allowed = launch(&["--allow-browser"]);
        assert!(allowed.contains("B=unset\n/usr/bin/open"), "{allowed}");
    }
}

/// #728 One stub per agent, end to end through the real sandbox. The stub
/// is named like the agent's binary, answers `--version`, echoes its argv
/// and runs its last argument as a shell script, so each probe tests
/// cplt's real profile and environment for that agent. HOME is a fixture
/// under the scratch HOME, which is deny-by-default.
mod agent_stubs {
    use crate::common::{cplt_cmd, git_ok, sandbox_usable, scratch_home};
    use std::fmt::Write as _;
    use std::os::unix::fs::PermissionsExt;

    const STUB: &str = "#!/bin/sh\nfor a; do last=$a; done\n[ \"$last\" = --version ] && { echo GitHub Copilot CLI 1.0.63.; exit 0; }\necho \"ARGV:$*\"\nexec /bin/sh -c \"$last\"\n";
    const SECRET: &str = "HOST-SECRET";
    const PROJ_SECRET: &str = "PROJ-SECRET";

    /// What one agent's sandbox must look like. Paths are HOME-relative.
    struct Case {
        agent: &'static str,
        bin: &'static str,
        /// Granted dirs the agent writes into.
        writable: &'static [&'static str],
        /// Readable, not writable: read-only grants and persistence denies.
        read_only: &'static [&'static str],
        /// What cplt passes before the user args (exact, space-separated).
        extra_args: &'static str,
    }

    /// `sandbox.readonly_host_tool_paths` on: an env tool dir must not give
    /// write back to a read-only twin or overlay, and a wrapper lock file the
    /// profile cannot name is skipped with a warning instead of aborting.
    #[test]
    #[cfg(target_os = "macos")]
    fn e2e_readonly_host_tool_paths_env_dirs_and_unnameable_locks() {
        let dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-rohost-")
            .tempdir_in(scratch_home())
            .unwrap();
        let h = std::fs::canonicalize(dir.path()).unwrap();
        let proj = h.join("work/proj");
        std::fs::create_dir_all(&proj).unwrap();
        assert!(git_ok(&proj, &["init", "-q"]));
        let cmd = |env: &[(&str, &std::path::Path)]| {
            let mut c = cplt_cmd();
            c.env_remove("CPLT_CONFIG")
                .current_dir(&proj)
                .env("HOME", &h)
                .env("XDG_CONFIG_HOME", h.join(".config"))
                .env("XDG_STATE_HOME", h.join(".local/state"))
                .env("XDG_DATA_HOME", h.join(".local/share"))
                .env("XDG_CACHE_HOME", h.join(".cache"))
                .env("XDG_RUNTIME_DIR", h.join("run"))
                .env("GRADLE_USER_HOME", h.join(".gradle"))
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1");
            for (k, v) in env {
                c.env(k, v);
            }
            c
        };
        let set = cmd(&[])
            .args(["config", "set", "sandbox.readonly_host_tool_paths", "true"])
            .output()
            .unwrap();
        assert!(set.status.success(), "{set:?}");
        // Control: the shell runs, and a plain cache dir stays writable.
        let pip = h.join(".cache/pip");
        std::fs::create_dir_all(&pip).unwrap();
        let out = cmd(&[("PIP_CACHE_DIR", &pip)])
            .args(["--agent", "shell", "--yes", "--no-proxy", "--", "-c"])
            .arg(format!("echo x > '{}/f'", pip.display()))
            .output()
            .unwrap();
        assert!(pip.join("f").exists(), "control write failed: {out:?}");
        for rel in [".gradle/wrapper", ".konan", ".cache/pre-commit"] {
            let target = h.join(rel);
            std::fs::create_dir_all(&target).unwrap();
            // Full text is under --verbose (#1314).
            let out = cmd(&[("PIP_CACHE_DIR", &target)])
                .args([
                    "--verbose",
                    "--agent",
                    "shell",
                    "--yes",
                    "--no-proxy",
                    "--",
                    "-c",
                ])
                .arg(format!("echo x > '{}/f'", target.display()))
                .output()
                .unwrap();
            assert!(!target.join("f").exists(), "{rel}: write went through");
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                err.contains("Ignoring PIP_CACHE_DIR =")
                    && err.contains("sandbox.readonly_host_tool_paths"),
                "{rel}: no refusal: {err}"
            );
        }
        // A lock file under a directory the profile cannot name.
        let dist = h.join(".gradle/wrapper/dists/gradle(x)/abc");
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(dist.join("gradle.zip.lck"), "").unwrap();
        let out = cmd(&[]).arg("--print-profile").output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "launch aborted: {err}");
        assert!(err.contains("not granting write to"), "{err}");
    }

    /// An env tool dir refused only by the positive rule (#1104) ends its
    /// warning with a `cplt config set allow.write <dir>` line. Running that
    /// line makes the next launch grant the dir. A protected, persistence or
    /// cplt-state path, or `$HOME`, never gets the hint.
    #[test]
    fn e2e_env_tool_dir_hint_is_one_step() {
        let dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-hint-")
            .tempdir_in(scratch_home())
            .unwrap();
        let h = std::fs::canonicalize(dir.path()).unwrap();
        let proj = h.join("work/proj");
        for d in [
            "pnpm",
            ".ssh/x",
            "Library/LaunchAgents",
            ".config/cplt/x",
            "go/bin",
        ] {
            std::fs::create_dir_all(h.join(d)).unwrap();
        }
        std::fs::create_dir_all(&proj).unwrap();
        assert!(git_ok(&proj, &["init", "-q"]));
        let cmd = |var: &str, val: &std::path::Path| {
            let mut c = cplt_cmd();
            c.env_remove("CPLT_CONFIG")
                .current_dir(&proj)
                .env("HOME", &h)
                .env("XDG_CONFIG_HOME", h.join(".config"))
                .env("XDG_STATE_HOME", h.join(".local/state"))
                .env("XDG_DATA_HOME", h.join(".local/share"))
                .env("XDG_CACHE_HOME", h.join(".cache"))
                .env("XDG_RUNTIME_DIR", h.join("run"))
                // `~/bin` on PATH, as in a real shell: the hint skips PATH dirs.
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        h.join("bin").display(),
                        std::env::var("PATH").unwrap()
                    ),
                )
                .env(var, val);
            c
        };
        let warning = |var: &str, val: &std::path::Path| {
            let out = cmd(var, val)
                .args(["--verbose", "--print-profile"])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .find(|l| l.contains(&format!("Ignoring {var} =")))
                .map(str::to_string)
        };
        for (var, rel) in [
            ("GOCACHE", ".ssh/x"),
            ("GOCACHE", "Library/LaunchAgents"),
            ("GOCACHE", ".config/cplt/x"),
            ("GOCACHE", "go/bin"),
            ("GOCACHE", ""),
        ] {
            let w = warning(var, &h.join(rel)).expect("the refusal should be reported");
            assert!(!w.contains("config set"), "no grant hint for ~/{rel}: {w}");
        }
        // A symlinked PATH dir (`~/bin -> ~/tools`) is matched by identity,
        // and a path `validate_sbpl_path` would reject later gets no hint.
        std::fs::create_dir_all(h.join("tools")).unwrap();
        std::os::unix::fs::symlink(h.join("tools"), h.join("bin")).unwrap();
        std::fs::create_dir_all(h.join("pnpm(old)")).unwrap();
        for rel in ["bin", "pnpm(old)"] {
            let w = warning("PNPM_HOME", &h.join(rel)).expect("the refusal should be reported");
            assert!(!w.contains("config set"), "no grant hint for ~/{rel}: {w}");
        }
        // The hint is shell-quoted (HOME may hold spaces), so split it with sh.
        let split = |hint: &str| -> Vec<String> {
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(format!("for a in {hint}; do printf '%s\\0' \"$a\"; done"))
                .output()
                .unwrap();
            String::from_utf8(out.stdout)
                .unwrap()
                .split_terminator('\0')
                .map(str::to_string)
                .collect()
        };
        let hint_of = |w: &str| {
            w.split_once("in one step: cplt ")
                .map(|(_, rest)| rest.trim().to_string())
                .expect("the warning should end with a one-step hint")
        };
        // JAVA_HOME gets the same one-step hint, read-only.
        std::fs::create_dir_all(h.join("jdk")).unwrap();
        std::fs::write(h.join("jdk/release"), "").unwrap();
        let w = warning("JAVA_HOME", &h.join("jdk")).expect("JAVA_HOME=~/jdk should be refused");
        assert_eq!(
            split(&hint_of(&w)),
            [
                "config",
                "set",
                "allow.read",
                h.join("jdk").to_str().unwrap()
            ],
            "JAVA_HOME hint: {w}"
        );
        // Following the read hint must silence the warning, not loop.
        let args = split(&hint_of(&w));
        assert!(
            cmd("JAVA_HOME", &h.join("jdk"))
                .args(&args)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            warning("JAVA_HOME", &h.join("jdk")),
            None,
            "the read grant should silence the JAVA_HOME warning"
        );
        let pnpm = h.join("pnpm");
        let w = warning("PNPM_HOME", &pnpm).expect("PNPM_HOME=~/pnpm should be refused");
        let args = split(&hint_of(&w));
        assert_eq!(
            args,
            ["config", "set", "allow.write", pnpm.to_str().unwrap()]
        );
        assert!(
            cmd("PNPM_HOME", &pnpm)
                .args(&args)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            warning("PNPM_HOME", &pnpm),
            None,
            "the grant should silence it"
        );
        let out = cmd("PNPM_HOME", &pnpm)
            .args(["exec", "--", "/usr/bin/touch"])
            .arg(pnpm.join("f"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "the dir should be writable after the hint"
        );
        assert!(pnpm.join("f").exists());
    }

    /// Warn mode (#1096 follow-up): `--allow-write ~/.config` launches again,
    /// with one warning naming the grant and the fix.
    #[test]
    fn e2e_allow_write_over_state_dir_launches_with_a_warning() {
        let dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-statewarn-")
            .tempdir_in(scratch_home())
            .unwrap();
        let h = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(h.join(".config/cplt")).unwrap();
        let proj = h.join("work/proj");
        std::fs::create_dir_all(&proj).unwrap();
        assert!(git_ok(&proj, &["init", "-q"]));
        let out = cplt_cmd()
            .arg("--allow-write")
            .arg(h.join(".config"))
            // gh guard off: the ~/.config grant would trip its config-dir refusal.
            .args([
                "--no-gh-guard",
                "--no-quiet",
                "exec",
                "--",
                "/bin/echo",
                "ok",
            ])
            .current_dir(&proj)
            .env("HOME", &h)
            .env("XDG_CONFIG_HOME", h.join(".config"))
            .env("CPLT_TEST_ACCOUNT_HOME", &h)
            .output()
            .expect("binary should run");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "the launch should go ahead: {stderr}");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok");
        let lines: Vec<&str> = stderr
            .lines()
            .filter(|l| l.contains("cplt's state directory"))
            .collect();
        assert_eq!(lines.len(), 1, "one warning line: {stderr}");
        assert!(
            lines[0].contains("--allow-write"),
            "names the fix: {}",
            lines[0]
        );
    }

    /// `GOCACHE=~/.config` is outside every env tool-dir root (#1104): it is
    /// dropped with a warning naming GOCACHE, and cplt's state dir stays
    /// unwritable (#1095).
    #[test]
    fn e2e_gocache_over_state_dir_names_the_variable() {
        let dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-gocache-")
            .tempdir_in(scratch_home())
            .unwrap();
        let h = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(h.join(".config/cplt")).unwrap();
        // A project directly under HOME is refused as too broad first.
        let proj = h.join("work/proj");
        std::fs::create_dir_all(&proj).unwrap();
        assert!(git_ok(&proj, &["init", "-q"]));
        // `exec` is quiet by contract, so read the warning off --print-profile.
        let out = cplt_cmd()
            .arg("--print-profile")
            .current_dir(&proj)
            .env("HOME", &h)
            .env("XDG_CONFIG_HOME", h.join(".config"))
            .env("GOCACHE", h.join(".config"))
            .output()
            .expect("binary should run");
        assert!(out.status.success(), "--print-profile should succeed");
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            all.contains("Ignoring GOCACHE"),
            "the dropped GOCACHE grant should be named in a warning"
        );
        let cfg = h.join(".config");
        for tree in [cfg.clone(), cfg.join("cplt")] {
            let rule = format!("(allow file-write* (subpath \"{}\"))", tree.display());
            assert!(
                !all.contains(&rule),
                "GOCACHE must not grant write over cplt's state dir"
            );
        }
        let out = cplt_cmd()
            .args(["exec", "--", "/bin/echo", "ok"])
            .current_dir(&proj)
            .env("HOME", &h)
            .env("XDG_CONFIG_HOME", h.join(".config"))
            .env("GOCACHE", h.join(".config"))
            .output()
            .expect("binary should run");
        assert!(
            out.status.success(),
            "the launch should go ahead without the GOCACHE grant"
        );
    }

    /// A broad allow.write over the state dir names the layer it came from:
    /// `cplt config unset allow.write` cannot remove a local or CLI grant.
    /// The launch goes ahead with a warning.
    #[test]
    fn e2e_state_dir_grant_names_its_layer() {
        let dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-layer-")
            .tempdir_in(scratch_home())
            .unwrap();
        let h = std::fs::canonicalize(dir.path()).unwrap();
        let cfg = h.join(".config");
        std::fs::create_dir_all(cfg.join("cplt")).unwrap();
        let proj = h.join("work/proj");
        std::fs::create_dir_all(&proj).unwrap();
        assert!(git_ok(&proj, &["init", "-q"]));
        let cplt = |args: &[&str]| {
            cplt_cmd()
                .args(args)
                .current_dir(&proj)
                .env("HOME", &h)
                .env("XDG_CONFIG_HOME", &cfg)
                .env("CPLT_CONFIG", cfg.join("cplt/config.toml"))
                .env_remove("GOCACHE")
                .output()
                .expect("binary should run")
        };
        // Warn mode (#1096 follow-up): the launch goes ahead, and the one
        // warning line names the layer's own remedy.
        let launch_err = |pre: &[&str]| {
            let mut args = pre.to_vec();
            // gh guard off: grants over ~/.config would trip its config-dir refusal.
            args.extend([
                "--no-gh-guard",
                "--no-quiet",
                "exec",
                "--",
                "/bin/echo",
                "ok",
            ]);
            let out = cplt(&args);
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "{err}");
            err
        };

        let err = launch_err(&["--allow-write", cfg.to_str().unwrap()]);
        assert!(err.contains("Drop `--allow-write ~/.config`"), "{err}");

        // Narrow then widen the saved line by hand, as an edit outside cplt
        // would.
        let narrow = cfg.join("gh");
        assert!(
            cplt(&[
                "config",
                "set",
                "--local",
                "allow.write",
                narrow.to_str().unwrap()
            ])
            .status
            .success()
        );
        let local = std::fs::read_dir(cfg.join("cplt/local"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let text = std::fs::read_to_string(&local).unwrap();
        std::fs::write(
            &local,
            text.replace(narrow.to_str().unwrap(), cfg.to_str().unwrap()),
        )
        .unwrap();
        // The same grant in the global file too: both remedies are printed,
        // and following only the local one would leave the warning.
        let global = cfg.join("cplt/config.toml");
        std::fs::write(
            &global,
            format!("[allow]\nwrite = [{:?}]\n", cfg.to_str().unwrap()),
        )
        .unwrap();
        let err = launch_err(&[]);
        assert!(
            err.contains("`cplt config unset --local allow.write ~/.config`"),
            "{err}"
        );
        assert!(
            err.contains("`cplt config unset allow.write ~/.config`"),
            "{err}"
        );
        assert!(
            cplt(&["config", "unset", "--local", "allow.write", "~/.config"])
                .status
                .success()
        );
        let err = launch_err(&[]);
        assert!(
            err.contains("`cplt config unset allow.write ~/.config`"),
            "{err}"
        );
        assert!(
            cplt(&["config", "unset", "allow.write", "~/.config"])
                .status
                .success()
        );
        let out = cplt(&["exec", "--", "/bin/echo", "ok"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        // An approved .cplt.toml proposal duplicating a global grant: both
        // remedies are printed, and following both makes the launch succeed.
        let commit = |msg: &str| {
            assert!(git_ok(&proj, &["add", "-A"]));
            assert!(git_ok(
                &proj,
                &[
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "commit",
                    "-qm",
                    msg
                ]
            ));
        };
        assert!(git_ok(
            &proj,
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/acme/proj.git"
            ]
        ));
        std::fs::write(
            proj.join(".cplt.toml"),
            "[propose.allow]\nwrite = [\"~/.config\"]\n",
        )
        .unwrap();
        commit("propose");
        // `trust accept` now refuses a write grant over the state dir, so seed
        // the value-pinned approval an older cplt would have written.
        let seed_approval = |write: &str| {
            let propose: cplt::repo_config::ProposeSection =
                toml::from_str(&format!("[allow]\nwrite = [{write:?}]\n")).unwrap();
            let mut entry = cplt::trust::TrustEntry::default();
            entry.repo.remote =
                cplt::trust::normalize_remote_url("https://github.com/acme/proj.git");
            entry.repo.path = proj.display().to_string();
            entry.repo.git_dir = std::fs::canonicalize(proj.join(".git"))
                .unwrap()
                .display()
                .to_string();
            cplt::trust::pin_keys(
                &mut entry.accepted,
                vec!["allow.write".into()],
                &propose,
                &cplt::trust::Targets::take(&propose, &std::fs::canonicalize(&proj).unwrap()),
            );
            // An older cplt records no target pins; this process's HOME is
            // not the child's, so a pin taken here would name another `~`.
            entry.accepted.key_targets.clear();
            assert!(
                entry.accepted.keys == ["allow.write"],
                "seeded approval should pin allow.write"
            );
            let file = cfg.join(format!(
                "cplt/trust/{}.toml",
                cplt::trust::repo_fingerprint(&proj)
            ));
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, toml::to_string(&entry).unwrap()).unwrap();
        };
        seed_approval("~/.config");
        std::fs::write(
            &global,
            format!("[allow]\nwrite = [{:?}]\n", cfg.to_str().unwrap()),
        )
        .unwrap();
        let err = launch_err(&[]);
        assert!(
            err.contains("`cplt config unset --repo allow.write ~/.config`"),
            "{err}"
        );
        assert!(
            err.contains("`cplt config unset allow.write ~/.config`"),
            "{err}"
        );
        assert!(
            cplt(&["config", "unset", "--repo", "allow.write", "~/.config"])
                .status
                .success()
        );
        commit("drop");
        assert!(
            cplt(&["trust", "accept", "--all"]).status.success(),
            "trust accept should succeed once the proposal is dropped"
        );

        // The same proposal spelled as an absolute path: the printed `~/.config`
        // remedy still removes it.
        std::fs::write(
            proj.join(".cplt.toml"),
            format!("[propose.allow]\nwrite = [{:?}]\n", cfg.to_str().unwrap()),
        )
        .unwrap();
        commit("propose absolute");
        seed_approval(cfg.to_str().unwrap());
        let err = launch_err(&[]);
        assert!(
            err.contains("`cplt config unset --repo allow.write ~/.config`"),
            "{err}"
        );
        assert!(
            cplt(&["config", "unset", "--repo", "allow.write", "~/.config"])
                .status
                .success()
        );
        assert!(
            !std::fs::read_to_string(proj.join(".cplt.toml"))
                .unwrap()
                .contains(".config"),
            "absolute-path proposal was not removed"
        );
        commit("drop absolute");
        assert!(
            cplt(&["trust", "accept", "--all"]).status.success(),
            "trust accept should succeed once the proposal is dropped"
        );
        assert!(
            cplt(&["config", "unset", "allow.write", "~/.config"])
                .status
                .success()
        );
        let out = cplt(&["exec", "--", "/bin/echo", "ok"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn run(c: &Case) {
        let dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-stub-")
            .tempdir_in(scratch_home())
            .unwrap();
        let h = std::fs::canonicalize(dir.path()).unwrap();
        let put = |rel: &str, body: &str| {
            let p = h.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        for rel in c.writable {
            std::fs::create_dir_all(h.join(rel)).unwrap();
        }
        for rel in c.read_only {
            put(rel, "RO-CONTENT");
        }
        // HOME is deny-by-default, so the two in HOME only show nothing
        // there leaks through a grant. The project is granted read/write:
        // only the secret-file denies keep the last two out (macOS only).
        put(".ssh/id_ed25519", SECRET);
        put(".aws/credentials", SECRET);
        put("work/proj/.env", PROJ_SECRET);
        put("work/proj/id_ed25519", PROJ_SECRET);
        put("outside/file", "x");
        let proj = h.join("work/proj");
        std::fs::create_dir_all(&proj).unwrap();
        assert!(git_ok(&proj, &["init", "-q"]));
        let bin = h.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let stub = bin.join(c.bin);
        std::fs::write(&stub, STUB).unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut script = String::from("cd \"$HOME\"\n");
        for rel in c.writable {
            let _ = writeln!(script, "echo x > '{rel}/.probe' && echo 'WROTE:{rel}'");
        }
        for rel in c.read_only {
            let _ = writeln!(
                script,
                "cat '{rel}'; echo; echo y >> '{rel}' && echo 'WROTE:{rel}'"
            );
        }
        script += "cat .ssh/id_ed25519 .aws/credentials work/proj/.env work/proj/id_ed25519\n";
        script += "echo y >> outside/file && echo 'WROTE:outside'\n";
        script += "env; echo DONE; exit 7\n";

        let mut cmd = cplt_cmd();
        for v in [
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
            "DSH_HOME",
            "CLAUDE_CONFIG_DIR",
            "COPILOT_HOME",
        ] {
            cmd.env_remove(v);
        }
        let o = cmd
            .current_dir(&proj)
            .env("HOME", &h)
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("AWS_SECRET_ACCESS_KEY", "AWS-CANARY")
            .args(["--yes", "--agent", c.agent, "--", &script])
            .output()
            .expect("cplt should run");
        let out = String::from_utf8_lossy(&o.stdout);
        let err = String::from_utf8_lossy(&o.stderr);
        let ctx = format!("[{}]\n{out}\n{err}", c.agent);
        assert_eq!(o.status.code(), Some(7), "{ctx}");
        assert!(out.contains("DONE"), "{ctx}");
        assert!(
            out.contains(&format!("ARGV:{}cd \"$HOME\"", c.extra_args)),
            "argv: {ctx}"
        );
        for rel in c.writable {
            assert!(
                out.contains(&format!("WROTE:{rel}\n")),
                "{rel} not writable: {ctx}"
            );
            assert!(h.join(rel).join(".probe").exists(), "{rel}: {ctx}");
        }
        for rel in c.read_only {
            assert!(
                !out.contains(&format!("WROTE:{rel}\n")),
                "{rel} writable: {ctx}"
            );
            assert_eq!(std::fs::read_to_string(h.join(rel)).unwrap(), "RO-CONTENT");
        }
        assert_eq!(
            out.matches("RO-CONTENT").count(),
            c.read_only.len(),
            "read-only files must be readable: {ctx}"
        );
        assert!(!out.contains(SECRET), "credential readable: {ctx}");
        // Linux cannot deny single files inside the project: Landlock grants
        // the project dir full read, and cplt warns that .env stays readable
        // (#178; see tests/integration_linux.rs:2407). Pin both, so closing
        // the gap fails here loudly and gets this branch updated.
        #[cfg(target_os = "macos")]
        assert!(!out.contains(PROJ_SECRET), "project secret readable: {ctx}");
        #[cfg(target_os = "linux")]
        {
            assert!(out.contains(PROJ_SECRET), "Linux gap closed? {ctx}");
            assert!(
                err.contains("allow_env_files=false is not fully enforceable"),
                "{ctx}"
            );
        }
        assert!(!out.contains("WROTE:outside\n"), "{ctx}");
        assert_eq!(
            std::fs::read_to_string(h.join("outside/file")).unwrap(),
            "x"
        );
        assert!(!out.contains("AWS-CANARY"), "AWS secret leaked: {ctx}");
    }

    #[test]
    fn goose() {
        if !sandbox_usable() {
            return;
        }
        run(&Case {
            agent: "goose",
            bin: "goose",
            writable: &[".local/share/goose", ".local/state/goose"],
            read_only: &[".config/goose/config.yaml"],
            extra_args: "",
        });
    }

    #[test]
    fn dsh() {
        if !sandbox_usable() {
            return;
        }
        run(&Case {
            agent: "dsh",
            bin: "dsh",
            writable: &[".dsh", ".dsh/profiles/default"],
            read_only: &[".dsh/cordis.patch.yml"],
            extra_args: "",
        });
    }

    #[test]
    fn antigravity() {
        if !sandbox_usable() {
            return;
        }
        run(&Case {
            agent: "agy",
            bin: "agy",
            writable: &[".gemini/config", ".gemini/antigravity-cli"],
            read_only: &[
                ".gemini/config/hooks.json",
                ".gemini/config/mcp_config.json",
                ".gemini/config/plugins/p/plugin.json",
                ".gemini/config/plugins.json",
                ".gemini/config/.migrated",
            ],
            extra_args: "",
        });
    }

    /// Antigravity's plugin folders: writable, with a warning, only until
    /// Antigravity has moved the old folder. Launch, `check`, `doctor` and
    /// `--print-profile` give the same answer.
    #[test]
    fn antigravity_plugin_folders_follow_the_move() {
        if !sandbox_usable() {
            return;
        }
        for (case, moved, marker) in [
            ("not moved", false, false),
            ("moved", true, true),
            ("moved, marker gone", true, false),
        ] {
            let dir = tempfile::Builder::new()
                .prefix(".cplt-e2e-stub-")
                .tempdir_in(scratch_home())
                .unwrap();
            let h = std::fs::canonicalize(dir.path()).unwrap();
            let proj = h.join("work/proj");
            let bin = h.join("bin");
            let old = h.join(".gemini/antigravity-cli/plugins");
            let new = h.join(".gemini/config/plugins");
            let real = if moved { &new } else { &old };
            for d in [
                &proj,
                &bin,
                &real.join("p"),
                &h.join(".gemini/config"),
                &h.join(".gemini/antigravity-cli"),
            ] {
                std::fs::create_dir_all(d).unwrap();
            }
            std::fs::write(real.join("p/plugin.json"), "KEEP").unwrap();
            if moved {
                std::os::unix::fs::symlink(&new, &old).unwrap();
            }
            if marker {
                std::fs::write(h.join(".gemini/config/.migrated"), "").unwrap();
            }
            assert!(git_ok(&proj, &["init", "-q"]));
            let stub = bin.join("agy");
            std::fs::write(&stub, STUB).unwrap();
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
            let run = |args: &[&str]| {
                let mut cmd = cplt_cmd();
                for v in ["XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"] {
                    cmd.env_remove(v);
                }
                let o = cmd
                    .current_dir(&proj)
                    .env("HOME", &h)
                    .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                    .args(["--yes", "--quiet", "--agent", "agy"])
                    .args(args)
                    .output()
                    .expect("cplt should run");
                let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
                (text(&o.stdout), text(&o.stderr))
            };
            let warning = "Antigravity still has to move its plugins";
            for args in [&["check"][..], &["doctor"], &["--print-profile"]] {
                let (out, err) = run(args);
                let count = out.matches(warning).count() + err.matches(warning).count();
                assert_eq!(count, usize::from(!moved), "{case} {args:?}: {out}\n{err}");
                #[cfg(target_os = "macos")]
                if args == ["--print-profile"] {
                    for path in [&new, &old] {
                        let deny = format!("(deny file-write* (subpath \"{}\"))", path.display());
                        assert_eq!(out.contains(&deny), moved, "{case} {deny}");
                    }
                }
            }
            let script = format!(
                "cat '{old}/p/plugin.json'; echo\n\
                 echo x > '{old}/p/new' && echo WROTE:old\n\
                 echo x > '{real}/q' && echo WROTE:real\n\
                 echo x > '{home}/.gemini/config/plugins.json' && echo WROTE:json\n\
                 echo DONE",
                old = old.display(),
                real = real.display(),
                home = h.display(),
            );
            if cfg!(target_os = "linux") && moved {
                // A missing file is not masked on Linux, so it has to exist.
                std::fs::write(h.join(".gemini/config/plugins.json"), "{}").unwrap();
            }
            let (out, err) = run(&["--", &script]);
            let ctx = format!("{case}: {out}\n{err}");
            assert!(out.contains("DONE") && out.contains("KEEP"), "{ctx}");
            assert_eq!(err.matches(warning).count(), usize::from(!moved), "{ctx}");
            for name in ["old", "real", "json"] {
                assert_eq!(out.contains(&format!("\nWROTE:{name}\n")), !moved, "{ctx}");
            }
            // The link itself: only macOS can keep it from being replaced.
            #[cfg(target_os = "macos")]
            if moved {
                let (out, err) = run(&["--", &format!("rm -f '{}'; echo DONE", old.display())]);
                assert!(out.contains("DONE"), "{case}: {out}\n{err}");
                assert!(old.is_symlink(), "{case}: the link is kept: {err}");
            }
        }
    }

    #[test]
    fn claude() {
        if !sandbox_usable() {
            return;
        }
        run(&Case {
            agent: "claude",
            bin: "claude",
            writable: &[".claude"],
            read_only: &[".claude/settings.json", ".claude/statusline.sh"],
            extra_args: "",
        });
    }

    /// #1219: the launch pre-creates agent dirs, never a file grant: a
    /// `~/.claude.json` made as a directory breaks Claude.
    #[test]
    fn claude_launch_never_makes_claude_json_a_dir() {
        if !sandbox_usable() {
            return;
        }
        let dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-stub-")
            .tempdir_in(scratch_home())
            .unwrap();
        let h = std::fs::canonicalize(dir.path()).unwrap();
        let proj = h.join("work/proj");
        std::fs::create_dir_all(&proj).unwrap();
        assert!(git_ok(&proj, &["init", "-q"]));
        let bin = h.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let stub = bin.join("claude");
        std::fs::write(&stub, STUB).unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cmd = cplt_cmd();
        cmd.env_remove("CLAUDE_CONFIG_DIR");
        let o = cmd
            .current_dir(&proj)
            .env("HOME", &h)
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .args(["--yes", "--agent", "claude", "--", "exit 0"])
            .output()
            .expect("cplt should run");
        assert!(
            o.status.success(),
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(h.join(".claude").is_dir(), "the dir grant is pre-created");
        assert!(
            !h.join(".claude.json").is_dir(),
            "~/.claude.json made a dir"
        );
    }

    /// #972: with the brief on, the fake `claude` gets
    /// `--append-system-prompt-file <scratch>/CPLT_BRIEF.md` first and can read
    /// it; a user's own `--append-system-prompt` is kept and cplt adds none.
    #[test]
    fn claude_gets_brief_as_system_prompt_file() {
        if !sandbox_usable() {
            return;
        }
        let dir = tempfile::Builder::new()
            .prefix(".cplt-e2e-stub-")
            .tempdir_in(scratch_home())
            .unwrap();
        let h = std::fs::canonicalize(dir.path()).unwrap();
        let proj = h.join("work/proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(h.join(".claude")).unwrap();
        assert!(git_ok(&proj, &["init", "-q"]));
        let bin = h.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let stub = bin.join("claude");
        std::fs::write(&stub, STUB).unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        let launch = |extra: &[&str]| {
            let mut cmd = cplt_cmd();
            cmd.env_remove("CLAUDE_CONFIG_DIR");
            let o = cmd
                .current_dir(&proj)
                .env("HOME", &h)
                .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                .args(["--yes", "--brief", "--agent", "claude", "--"])
                .args(extra)
                .arg("head -1 \"$CPLT_BRIEF\"; exit 7")
                .output()
                .expect("cplt should run");
            let out = String::from_utf8_lossy(&o.stdout).into_owned();
            let err = String::from_utf8_lossy(&o.stderr).into_owned();
            assert_eq!(o.status.code(), Some(7), "{out}\n{err}");
            (out, err)
        };

        let (out, err) = launch(&[]);
        let argv = out.lines().find(|l| l.starts_with("ARGV:")).unwrap_or("");
        let rest = argv
            .strip_prefix("ARGV:--append-system-prompt-file ")
            .unwrap_or_else(|| panic!("flag missing: {out}\n{err}"));
        let path = rest.split(' ').next().unwrap();
        assert!(path.ends_with("/CPLT_BRIEF.md"), "{argv}");
        assert!(!path.starts_with(proj.to_str().unwrap()), "{argv}");
        assert!(out.contains("# "), "brief not readable: {out}");

        let (out, _) = launch(&["--append-system-prompt", "mine"]);
        assert!(out.contains("ARGV:--append-system-prompt-file "), "{out}");
        assert!(out.contains(" --append-system-prompt mine "), "{out}");

        let (out, err) = launch(&["--append-system-prompt-file", "/mine.md"]);
        assert!(
            out.contains("ARGV:--append-system-prompt-file /mine.md "),
            "{out}"
        );
        assert!(!out.contains("CPLT_BRIEF.md"), "{out}");
        assert!(err.contains("keeps only one"), "{err}");
    }

    #[test]
    fn copilot() {
        if !sandbox_usable() {
            return;
        }
        run(&Case {
            agent: "copilot",
            bin: "copilot",
            writable: &[".copilot", ".copilot/session-state"],
            // settings.json is writable since #1282.
            read_only: &[".copilot/mcp-config.json", ".copilot/.nav-pilot-state.json"],
            extra_args: "--no-auto-update ",
        });
    }

    #[test]
    fn pi() {
        if !sandbox_usable() {
            return;
        }
        run(&Case {
            agent: "pi",
            bin: "pi",
            writable: &[".pi/agent/sessions"],
            read_only: &[".pi/agent/settings.json", ".pi/agent/tools/rg"],
            extra_args: "",
        });
    }
}
