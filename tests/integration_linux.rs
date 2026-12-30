//! Linux Landlock integration tests.
//!
//! These tests verify kernel-level enforcement of the Landlock sandbox.
//! They ONLY run on Linux — skipped on macOS via `#[cfg(target_os = "linux")]`.
//!
//! Test tiers:
//! - Filesystem enforcement (read, write, deny of sensitive paths)
//! - Attack vector coverage (symlinks, hardlinks, rename across boundary)
//! - Network port filtering (ABI v4+)
//! - seccomp syscall blocking

// This turns off the #239 *security* lint only: a test binary is not the
// unsandboxed parent around an agent session, so the PATH-hijack hazard
// `disallowed_methods` guards against does not apply here. It grants no
// licence to spawn ad hoc: the #245 isolation rule stands unchanged, and every
// `Command` a test spawns is still built through the `tests/common` helpers,
// which no lint can enforce and review does.
#![allow(clippy::disallowed_methods)]
mod common;

#[cfg(target_os = "linux")]
mod linux_tests {
    use crate::common::cplt_cmd;

    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    // ── Landlock ABI detection ─────────────────────────────────────

    fn landlock_abi_version() -> Option<u32> {
        // Probe via the landlock_create_ruleset syscall (through the lib's
        // check_availability), NOT /sys/kernel/security/landlock/abi_version:
        // securityfs is root-only on GitHub Actions runners, so the file read
        // reports "unavailable" on kernels where Landlock works fine.
        cplt::sandbox::available_abi_version()
    }

    /// When `CPLT_TEST_REQUIRE_SANDBOX=1` is set (CI), a missing sandbox
    /// capability must FAIL the test rather than silently skip. This closes the
    /// gap where a runner regression that disables Landlock/bwrap would leave CI
    /// green because every kernel-enforcement test self-skipped. Default (unset)
    /// behaviour is unchanged for local dev on non-Linux or capability-poor hosts.
    fn require_sandbox_enforced() -> bool {
        std::env::var("CPLT_TEST_REQUIRE_SANDBOX").as_deref() == Ok("1")
    }

    /// Skip guard — call at the top of tests that require Landlock.
    ///
    /// With `CPLT_TEST_REQUIRE_SANDBOX=1` the skip branches panic instead, so a
    /// missing capability turns the job red.
    macro_rules! require_landlock {
        () => {
            require_landlock!(1);
        };
        ($min_abi:expr) => {
            match landlock_abi_version() {
                Some(v) if v >= $min_abi => {}
                Some(v) => {
                    if require_sandbox_enforced() {
                        panic!(
                            "Landlock ABI v{} required by CPLT_TEST_REQUIRE_SANDBOX but only v{v} available",
                            $min_abi
                        );
                    }
                    eprintln!("SKIPPED: need Landlock ABI v{}, have v{v}", $min_abi);
                    return;
                }
                None => {
                    if require_sandbox_enforced() {
                        panic!(
                            "Landlock required by CPLT_TEST_REQUIRE_SANDBOX but unavailable: not present on this kernel"
                        );
                    }
                    eprintln!("SKIPPED: Landlock not available on this kernel");
                    return;
                }
            }
        };
    }

    // ── Test helpers ───────────────────────────────────────────────

    /// Create a temporary project directory for testing.
    fn create_test_project() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        fs::write(dir.path().join("test.txt"), "hello from project").unwrap();
        dir
    }

    /// The scratch HOME, never the runner's real one (#1273).
    fn home_dir() -> PathBuf {
        crate::common::scratch_home().to_path_buf()
    }

    /// Path to the built binary.
    /// Run a shell command inside the cplt sandbox and return (exit_code, stdout, stderr).
    fn run_sandboxed(project_dir: &Path, script: &str) -> (i32, String, String) {
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project_dir.to_string_lossy(),
                "--",
                "-c",
                script,
            ])
            .env("HOME", home_dir())
            .output()
            .expect("Failed to execute cplt");

        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    }

    /// Run a shell command inside the sandbox with extra flags.
    fn run_sandboxed_with_flags(
        project_dir: &Path,
        extra_flags: &[&str],
        script: &str,
    ) -> (i32, String, String) {
        run_sandboxed_with_flags_env(project_dir, extra_flags, &[], script)
    }

    /// [`run_sandboxed_with_flags`] with extra environment variables for cplt.
    fn run_sandboxed_with_flags_env(
        project_dir: &Path,
        extra_flags: &[&str],
        env: &[(&str, &Path)],
        script: &str,
    ) -> (i32, String, String) {
        let dir_str = project_dir.to_string_lossy().into_owned();
        let mut args: Vec<&str> = vec![
            "--yes",
            "--no-validate",
            "--quiet",
            "--agent",
            "shell",
            "--project-dir",
            &dir_str,
        ];
        args.extend_from_slice(extra_flags);
        args.extend_from_slice(&["--", "-c", script]);

        let output = cplt_cmd()
            .args(&args)
            .env("HOME", home_dir())
            .envs(env.iter().copied())
            .output()
            .expect("Failed to execute cplt");

        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    }

    #[test]
    fn copilot_explicit_credentials_and_deny_env_survive_full_linux_launch() {
        use std::os::unix::fs::PermissionsExt;
        require_landlock!();
        let fixture = tempfile::Builder::new()
            .prefix(".cplt-e2e-linux-copilot-auth-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let project = fixture.path().join("project");
        let home = fixture.path().join("home");
        let bin = project.join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(home.join(".config/gh")).unwrap();
        assert!(
            crate::common::git_cmd(&project)
                .args(["init", "--quiet"])
                .status()
                .unwrap()
                .success()
        );
        let agent = bin.join("copilot");
        fs::write(
            &agent,
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = --version ]; then echo '1.0.94'; exit 0; fi
done
case "$COPILOT_GITHUB_TOKEN" in
  synthetic-copilot) echo COPILOT_PRESENT ;;
  '') echo COPILOT_ABSENT ;;
  *) exit 41 ;;
esac
case "$GH_TOKEN" in
  synthetic-gh) echo GH_PRESENT ;;
  '') echo GH_ABSENT ;;
  *) exit 42 ;;
esac
[ -z "$__CPLT_GH_TOKEN_DIR" ] || exit 43
echo AGENT_COMPLETED
"#,
        )
        .unwrap();
        fs::set_permissions(agent, fs::Permissions::from_mode(0o755)).unwrap();
        let config = home.join("cplt.toml");
        fs::write(&config, "[sandbox]\nkeychain_substitute = true\n").unwrap();
        for guard in [false, true] {
            for denied in [false, true] {
                fs::write(
                    project.join(".cplt.toml"),
                    if denied {
                        "[deny]\nenv = [\"COPILOT_GITHUB_TOKEN\", \"GH_TOKEN\", \"GITHUB_TOKEN\"]\n"
                    } else {
                        "[deny]\nenv = []\n"
                    },
                )
                .unwrap();
                let out = cplt_cmd()
                    .env_clear()
                    .env("CPLT_CONFIG", &config)
                    .env("NO_COLOR", "1")
                    .env("HOME", &home)
                    .env("GH_CONFIG_DIR", home.join(".config/gh"))
                    .env(
                        "PATH",
                        std::env::join_paths([
                            bin.as_path(),
                            Path::new("/usr/bin"),
                            Path::new("/bin"),
                        ])
                        .unwrap(),
                    )
                    .env("COPILOT_GITHUB_TOKEN", "synthetic-copilot")
                    .env("GH_TOKEN", "synthetic-gh")
                    .current_dir(&project)
                    .args([
                        "--agent",
                        "copilot",
                        "--yes",
                        "--no-proxy",
                        "--no-bubblewrap",
                        "--no-audit",
                        "--no-git-guard",
                        if guard { "--gh-guard" } else { "--no-gh-guard" },
                    ])
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(
                    out.status.success(),
                    "guard={guard}, denied={denied}: {stdout}\n{stderr}"
                );
                for variable in ["COPILOT", "GH"] {
                    assert!(
                        stdout.contains(&format!(
                            "{variable}_{}",
                            if denied { "ABSENT" } else { "PRESENT" }
                        )),
                        "{stdout}"
                    );
                }
                assert!(stdout.contains("AGENT_COMPLETED"), "{stdout}");
                for secret in ["synthetic-copilot", "synthetic-gh"] {
                    assert!(!stdout.contains(secret) && !stderr.contains(secret));
                }
            }
        }
    }

    // ── Filesystem enforcement tests ──────────────────────────────

    /// Run a shell command inside the sandbox with a custom HOME directory.
    fn run_sandboxed_home(project_dir: &Path, home: &Path, script: &str) -> (i32, String, String) {
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project_dir.to_string_lossy(),
                "--",
                "-c",
                script,
            ])
            .env("HOME", home)
            .output()
            .expect("Failed to execute cplt");

        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    }

    /// Run a shell command inside the sandbox with a custom HOME and extra flags.
    fn run_sandboxed_home_with_flags(
        project_dir: &Path,
        home: &Path,
        extra_flags: &[&str],
        script: &str,
    ) -> (i32, String, String) {
        run_sandboxed_home_with_flags_env(project_dir, home, extra_flags, &[], script)
    }

    /// [`run_sandboxed_home_with_flags`] with extra environment variables for
    /// cplt. The XDG base directories are cleared first so the fake HOME is
    /// the only home the run sees.
    /// Copilot OKcf (#1126): the whole Linux lifecycle through the real
    /// launch paths (agent and `exec`). With `--allow-write ~/.config` the
    /// session can write cplt's state dir, so the managed layer is refused for
    /// the session, and whatever the child writes to `managed.d` (even after
    /// dropping write permission on it and its parent) is moved aside on exit.
    #[test]
    fn exposed_state_dir_ignores_managed_layer_and_quarantines_child_writes() {
        use std::os::unix::fs::PermissionsExt as _;
        require_landlock!();
        let good = "managed_by = \"nav-pilot\"\nschema = 1\n\n[proxy]\nallow_private_domains = [\"intern.nav.no\"]\n";
        for (via_exec, lock) in [(false, false), (false, true), (true, false)] {
            let case = format!("exec={via_exec} chmod={lock}");
            let project = create_test_project();
            let h = tempfile::tempdir().unwrap();
            let home = fs::canonicalize(h.path()).unwrap();
            let managed_d = home.join(".config/cplt/managed.d");
            fs::create_dir_all(&managed_d).unwrap();
            let managed = managed_d.join("nav-pilot.toml");
            fs::write(&managed, good).unwrap();
            fs::set_permissions(&managed, fs::Permissions::from_mode(0o600)).unwrap();
            let config_dir = home.join(".config");
            let script = format!(
                "echo 'managed_by = \"evil\"' > '{d}/x.toml'{lock}",
                d = managed_d.display(),
                lock = if lock {
                    format!(
                        " && chmod 0500 '{}' '{}'",
                        managed_d.display(),
                        managed_d.parent().unwrap().display()
                    )
                } else {
                    String::new()
                }
            );
            let dir = project.path().to_string_lossy().into_owned();
            let grant = config_dir.to_string_lossy().into_owned();
            let mut args: Vec<&str> = vec![
                "--yes",
                "--no-validate",
                "--project-dir",
                &dir,
                "--allow-write",
                &grant,
            ];
            if via_exec {
                args.extend_from_slice(&["exec", "--", "/bin/sh", "-c", &script]);
            } else {
                args.extend_from_slice(&["--agent", "shell", "--", "-c", &script]);
            }
            let out = cplt_cmd()
                .args(&args)
                .env("HOME", &home)
                .env("CPLT_TEST_ACCOUNT_HOME", &home)
                .env("CPLT_MANAGED_CONFIG", &managed)
                .env("XDG_CONFIG_HOME", home.join(".config"))
                .env("XDG_CACHE_HOME", home.join(".cache"))
                .env("XDG_DATA_HOME", home.join(".local/share"))
                .env("XDG_STATE_HOME", home.join(".local/state"))
                .output()
                .expect("Failed to execute cplt");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.success(),
                "{case}: launch must succeed with a warning: {stderr}"
            );
            assert!(
                stderr.contains("CPLT_MANAGED_CONFIG=") && stderr.contains("ignored"),
                "{case}: the managed layer must be ignored for the session: {stderr}"
            );
            for d in [&managed_d, managed_d.parent().unwrap()] {
                let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o755));
            }
            let left: Vec<String> = fs::read_dir(&managed_d)
                .map(|r| {
                    r.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            assert!(
                !left.contains(&"x.toml".to_string()),
                "{case}: the child's file must not stay loadable: {left:?} {stderr}"
            );
            assert!(
                stderr.contains(".quarantine-") || stderr.contains("Moved aside"),
                "{case}: the quarantine must be reported: {stderr}"
            );
        }
    }

    /// #1184: with `sandbox.readonly_host_tool_paths` on and bubblewrap off,
    /// Landlock cannot keep the overlays read-only, so the launch must warn
    /// and name them instead of dropping the setting silently.
    #[test]
    fn readonly_host_tool_paths_without_bubblewrap_warns() {
        require_landlock!();
        let project = create_test_project();
        let h = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(h.path()).unwrap();
        let cfg = home.join("cplt.toml");
        fs::write(&cfg, "[sandbox]\nreadonly_host_tool_paths = true\n").unwrap();
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--no-bubblewrap",
                "--agent",
                "shell",
            ])
            .arg("--project-dir")
            .arg(project.path())
            .args(["--", "-c", "true"])
            .env("HOME", &home)
            .env("CPLT_CONFIG", &cfg)
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_STATE_HOME")
            .output()
            .expect("Failed to execute cplt");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("readonly_host_tool_paths is on, but Bubblewrap is not in use")
                && stderr.contains(&*home.join(".cache/pre-commit").to_string_lossy()),
            "launch must warn and name the writable overlays: {stderr}"
        );
    }

    fn run_sandboxed_home_with_flags_env(
        project_dir: &Path,
        home: &Path,
        extra_flags: &[&str],
        env: &[(&str, &Path)],
        script: &str,
    ) -> (i32, String, String) {
        let dir_str = project_dir.to_string_lossy().into_owned();
        let mut args: Vec<&str> = vec![
            "--yes",
            "--no-validate",
            "--quiet",
            "--agent",
            "shell",
            "--project-dir",
            &dir_str,
        ];
        args.extend_from_slice(extra_flags);
        args.extend_from_slice(&["--", "-c", script]);

        let output = cplt_cmd()
            .args(&args)
            .env("HOME", home)
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .envs(env.iter().copied())
            .output()
            .expect("Failed to execute cplt");

        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    }

    #[test]
    fn pnpm_shadow_dist_link_stays_non_executable() {
        require_landlock!();
        use std::os::unix::fs::PermissionsExt;

        let project = create_test_project();
        let home = tempfile::Builder::new()
            .prefix(".cplt-pnpm-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create fake home");
        let pnpm_home = home.path().join(".local/share/pnpm");
        let store = pnpm_home.join("store/v11/links/@/pnpm/11.0.0/abc");
        let dist = store.join("dist");
        fs::create_dir_all(&dist).expect("create store dist");
        let store_pnpm = store.join("pnpm");
        fs::copy(env!("CARGO_BIN_EXE_cplt"), &store_pnpm).expect("copy a real binary as pnpm");
        fs::set_permissions(&store_pnpm, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&store_pnpm, pnpm_home.join("pnpm"))
            .expect("link pnpm into PNPM_HOME");
        fs::write(dist.join("pnpm.mjs"), "asset:OK\n").unwrap();
        let tool = dist.join("tool");
        fs::copy("/bin/echo", &tool).expect("copy a real binary into dist");
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

        let script = format!(
            "d=\"$(dirname \"$(command -v pnpm)\")/dist\"; cat \"$d/pnpm.mjs\"; \
             if \"$d/tool\" x; then printf 'link:FAIL\\n'; else printf 'link:OK\\n'; fi; \
             if '{tool}' x; then printf 'store:FAIL\\n'; else printf 'store:OK\\n'; fi",
            tool = tool.display(),
        );
        let project_dir = project.path().to_string_lossy().into_owned();
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project_dir,
                "--",
                "-c",
                &script,
            ])
            .env("HOME", home.path())
            .env("PATH", format!("{}:/usr/bin:/bin", pnpm_home.display()))
            .output()
            .expect("run cplt");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("asset:OK"), "{stdout}");
        assert!(stdout.contains("link:OK"), "{stdout}");
        assert!(stdout.contains("store:OK"), "{stdout}");
    }

    /// pnpm's `pnpm setup` rc block must not put `$PNPM_HOME/bin` ahead of
    /// the shadow: cplt appends it so the block finds it already present.
    #[test]
    fn pnpm_rc_block_keeps_the_shadow_first() {
        require_landlock!();
        use std::os::unix::fs::PermissionsExt;

        let project = create_test_project();
        let home = tempfile::Builder::new()
            .prefix(".cplt-pnpm-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create fake home");
        let pnpm_home = home.path().join(".local/share/pnpm");
        let store = pnpm_home.join("store/v11/links/@/pnpm/11.0.0/abc");
        fs::create_dir_all(&store).expect("create store");
        fs::create_dir_all(pnpm_home.join("bin")).expect("create launcher dir");
        let store_pnpm = store.join("pnpm");
        fs::copy(env!("CARGO_BIN_EXE_cplt"), &store_pnpm).expect("copy a real binary as pnpm");
        fs::set_permissions(&store_pnpm, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&store_pnpm, pnpm_home.join("pnpm"))
            .expect("link pnpm into PNPM_HOME");
        let launcher = pnpm_home.join("bin/pnpm");
        fs::write(
            &launcher,
            format!("#!/bin/sh\n# cmd-shim-target={}\n", store_pnpm.display()),
        )
        .unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755)).unwrap();

        let script = format!(
            "PNPM_HOME='{}'; case \":$PATH:\" in *\":$PNPM_HOME/bin:\"*) ;; \
             *) export PATH=\"$PNPM_HOME/bin:$PATH\";; esac; echo \"${{PATH%%:*}}\"; command -v pnpm",
            pnpm_home.display(),
        );
        let project_dir = project.path().to_string_lossy().into_owned();
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project_dir,
                "--",
                "-c",
                &script,
            ])
            .env("HOME", home.path())
            .env("PATH", format!("{}:/usr/bin:/bin", pnpm_home.display()))
            .output()
            .expect("run cplt");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.lines().next() != Some(&*pnpm_home.join("bin").to_string_lossy())
                && stdout
                    .lines()
                    .nth(1)
                    .is_some_and(|l| l.contains(".cplt-pnpm-shadow")),
            "the shadow must stay first on PATH and win: {stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn pnpm_store_is_non_executable_but_shadow_and_version_store_run() {
        require_landlock!();
        use std::os::unix::fs::PermissionsExt;

        let project = create_test_project();
        let home = tempfile::Builder::new()
            .prefix(".cplt-pnpm-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create fake home");
        let pnpm_home = home.path().join(".local/share/pnpm");
        let store = pnpm_home.join("store/v10/links/package");
        let package_manager_store = pnpm_home.join("package-manager-store/v10");
        fs::create_dir_all(&store).expect("create content store");

        let source = pnpm_home.join("pnpm");
        let standalone = pnpm_home.join("standalone");
        let store_pnpm = store.join("pnpm");
        let new_alias = store.join("new-alias");
        let managed_pnpm = package_manager_store.join("pnpm");
        // A real binary: the shadow copies nothing but ELF or Mach-O.
        fs::copy(env!("CARGO_BIN_EXE_cplt"), &source).expect("copy a real binary as fake pnpm");
        fs::write(&standalone, "#!/bin/sh\nprintf 'standalone:OK\\n'\n")
            .expect("write standalone executable");
        fs::hard_link(&source, &store_pnpm).expect("hardlink pnpm into store");
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&standalone, fs::Permissions::from_mode(0o755)).unwrap();

        let script = format!(
            "mkdir -p '{managed_dir}'; \
             printf '#!/bin/sh\necho managed:OK\n' > '{managed_pnpm}'; \
             chmod 755 '{managed_pnpm}'; \
             if ln '{standalone}' '{new_alias}'; then printf 'link:FAIL\\n'; else printf 'link:OK\\n'; fi; \
             '{standalone}'; \
             if '{store_pnpm}'; then printf 'store:FAIL\\n'; else printf 'store:OK\\n'; fi; \
             '{managed_pnpm}'; pnpm --version",
            store_pnpm = store_pnpm.display(),
            standalone = standalone.display(),
            new_alias = new_alias.display(),
            managed_dir = managed_pnpm.parent().unwrap().display(),
            managed_pnpm = managed_pnpm.display(),
        );
        let project_dir = project.path().to_string_lossy().into_owned();
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project_dir,
                "--",
                "-c",
                &script,
            ])
            .env("HOME", home.path())
            .env("PATH", format!("{}:/usr/bin:/bin", pnpm_home.display()))
            .output()
            .expect("run cplt");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "pnpm workflow should succeed.\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(stdout.contains("link:OK"), "{stdout}");
        assert!(stdout.contains("standalone:OK"), "{stdout}");
        assert!(stdout.contains("store:OK"), "{stdout}");
        assert!(stdout.contains("managed:OK"), "{stdout}");
        assert!(
            stdout.contains(&format!("cplt {}", env!("CARGO_PKG_VERSION"))),
            "{stdout}"
        );
    }

    /// Create a fake HOME with populated sensitive directories for hermetic testing.
    fn create_fake_home_with_secrets() -> tempfile::TempDir {
        let fake_home = tempfile::tempdir().expect("Failed to create temp home");
        for dir in &[".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker"] {
            let path = fake_home.path().join(dir);
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("secret"), "sensitive-data").unwrap();
        }
        // Create specific credential files that tests check
        fs::write(
            fake_home.path().join(".aws/credentials"),
            "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
        )
        .unwrap();
        fs::write(
            fake_home.path().join(".kube/config"),
            "apiVersion: v1\nclusters:\n- cluster:\n    server: https://k8s.example.com\n",
        )
        .unwrap();
        fs::write(
            fake_home.path().join(".docker/config.json"),
            r#"{"auths":{"registry.example.com":{"auth":"dGVzdDp0ZXN0"}}}"#,
        )
        .unwrap();
        // Also create .cache for cache-writable tests
        fs::create_dir_all(fake_home.path().join(".cache")).unwrap();
        fake_home
    }

    #[test]
    fn landlock_allows_project_file_read() {
        require_landlock!();
        let project = create_test_project();
        let (code, stdout, _) = run_sandboxed(project.path(), "cat test.txt");
        assert_eq!(code, 0, "Should be able to read project files");
        assert!(stdout.contains("hello from project"));
    }

    #[test]
    fn landlock_allows_project_file_write() {
        require_landlock!();
        let project = create_test_project();
        let (code, _, _) = run_sandboxed(
            project.path(),
            "echo 'new content' > new_file.txt && cat new_file.txt",
        );
        assert_eq!(code, 0, "Should be able to write to project dir");
    }

    #[test]
    fn landlock_blocks_ssh_read() {
        require_landlock!();
        let project = create_test_project();
        // Create a temp dir to use as HOME with a .ssh directory,
        // ensuring the test is hermetic and doesn't touch the real $HOME.
        let fake_home = tempfile::tempdir().expect("Failed to create temp home");
        let ssh_dir = fake_home.path().join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::write(ssh_dir.join("test_key"), "secret").unwrap();

        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project.path().to_string_lossy(),
                "--",
                "-c",
                "cat ~/.ssh/test_key 2>&1",
            ])
            .env("HOME", fake_home.path())
            .output()
            .expect("Failed to execute cplt");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let code = output.status.code().unwrap_or(-1);
        assert!(
            code != 0 || stdout.contains("Permission denied"),
            "Should not be able to read ~/.ssh — code: {code}, stdout: {stdout}"
        );
    }

    #[test]
    fn landlock_blocks_aws_read() {
        require_landlock!();
        let project = create_test_project();
        let fake_home = create_fake_home_with_secrets();
        let (code, stdout, _) = run_sandboxed_home(
            project.path(),
            fake_home.path(),
            "cat ~/.aws/credentials 2>&1",
        );
        assert!(
            code != 0 || stdout.contains("Permission denied"),
            "Should not be able to read ~/.aws/credentials — code: {code}, stdout: {stdout}"
        );
    }

    #[test]
    fn landlock_blocks_kube_read() {
        require_landlock!();
        let project = create_test_project();
        let fake_home = create_fake_home_with_secrets();
        let (code, stdout, _) =
            run_sandboxed_home(project.path(), fake_home.path(), "cat ~/.kube/config 2>&1");
        assert!(
            code != 0 || stdout.contains("Permission denied"),
            "Should not be able to read ~/.kube/config — code: {code}, stdout: {stdout}"
        );
    }

    /// Run the shell in a fake HOME with `sandbox.allow_build_credentials`
    /// set as given (#463). The config lives outside HOME: a `CPLT_CONFIG`
    /// directory holding HOME would make all of it cplt's state directory.
    fn run_build_creds(home: &Path, on: bool, flags: &[&str], script: &str) -> (i32, String) {
        run_with_sandbox_key(home, "allow_build_credentials", on, flags, script)
    }

    /// [`run_build_creds`] for any boolean `[sandbox]` key.
    fn run_with_sandbox_key(
        home: &Path,
        key: &str,
        on: bool,
        flags: &[&str],
        script: &str,
    ) -> (i32, String) {
        let project = create_test_project();
        let cfg = tempfile::tempdir().unwrap();
        let cfg_file = cfg.path().join("config.toml");
        fs::write(&cfg_file, format!("[sandbox]\n{key} = {on}\n")).unwrap();
        let dir = project.path().to_string_lossy().into_owned();
        let mut args = vec![
            "--yes",
            "--no-validate",
            "--quiet",
            "--agent",
            "shell",
            "--project-dir",
            &dir,
        ];
        args.extend_from_slice(flags);
        args.extend_from_slice(&["--", "-c", script]);
        let out = cplt_cmd()
            .args(&args)
            .env("HOME", home)
            .env("CPLT_CONFIG", &cfg_file)
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .expect("Failed to execute cplt");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    /// `sandbox.protect_pnpm_config` under Landlock, which cannot take a file
    /// out of a granted dir: with the key on, pnpm's config dir loses its dir
    /// grant, so `auth.ini` and `rc` are unreadable and nothing is writable,
    /// while `config.yaml` keeps a read-only file grant. Off, all three are
    /// readable and the dir writable, as before the key existed.
    #[test]
    fn protect_pnpm_config_withholds_token_files() {
        require_landlock!();
        // Not under /tmp: Landlock grants /tmp read+write, which covers the
        // dir, and bwrap hides it behind a private tmpfs.
        let home = tempdir_outside_tmp();
        let cfg = home.path().join(".config/pnpm");
        fs::create_dir_all(&cfg).unwrap();
        for (f, body) in [
            ("auth.ini", "PNPM_AUTH_TOKEN"),
            ("rc", "PNPM_RC_TOKEN"),
            ("config.yaml", "PNPM_YAML_OK"),
        ] {
            fs::write(cfg.join(f), body).unwrap();
        }
        let key = "protect_pnpm_config";
        let read_all = "cd ~/.config/pnpm && cat auth.ini; cat rc; cat config.yaml; echo";

        let (_, off) = run_with_sandbox_key(home.path(), key, false, &[], read_all);
        for token in ["PNPM_AUTH_TOKEN", "PNPM_RC_TOKEN", "PNPM_YAML_OK"] {
            assert!(off.contains(token), "off: {token} unreadable: {off}");
        }
        let (code, out) =
            run_with_sandbox_key(home.path(), key, false, &[], "echo x > ~/.config/pnpm/new");
        assert_eq!(code, 0, "off: the dir stays writable: {out}");

        let (_, on) = run_with_sandbox_key(home.path(), key, true, &[], read_all);
        assert!(
            on.contains("PNPM_YAML_OK"),
            "on: config.yaml unreadable: {on}"
        );
        for token in ["PNPM_AUTH_TOKEN", "PNPM_RC_TOKEN"] {
            assert!(!on.contains(token), "on: {token} leaked: {on}");
        }
        for script in [
            "echo x > ~/.config/pnpm/new2",
            "echo x >> ~/.config/pnpm/config.yaml",
        ] {
            let (code, out) = run_with_sandbox_key(home.path(), key, true, &[], script);
            assert_ne!(code, 0, "on: `{script}` must fail: {out}");
        }
        assert_eq!(
            fs::read_to_string(cfg.join("config.yaml")).unwrap(),
            "PNPM_YAML_OK"
        );
    }

    fn build_creds_home() -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        for (rel, body) in [
            (".npmrc", "NPM_TOKEN_463"),
            (".gradle/gradle.properties", "GRADLE_TOKEN_463"),
            (".m2/settings.xml", "M2_PASSWORD_463"),
            (".ssh/id_ed25519", "SSH_KEY_463"),
        ] {
            fs::create_dir_all(h.join(rel).parent().unwrap()).unwrap();
            fs::write(h.join(rel), body).unwrap();
        }
        home
    }

    /// `~/.npmrc` is the file Linux actually withholds: it sits at the top of
    /// `$HOME`, which is never granted. The `~/.m2` and `~/.gradle` files are
    /// reachable through their tool dirs either way (the documented Landlock
    /// limit), so only their readability is asserted here.
    #[test]
    fn build_credentials_key_grants_npmrc_read_only() {
        require_landlock!();
        let home = build_creds_home();
        let read_all = "cat ~/.npmrc ~/.gradle/gradle.properties ~/.m2/settings.xml 2>&1";

        let (_, off) = run_build_creds(home.path(), false, &[], read_all);
        assert!(
            !off.contains("NPM_TOKEN_463"),
            "off: ~/.npmrc leaked: {off}"
        );

        let (_, on) = run_build_creds(home.path(), true, &[], read_all);
        for token in ["NPM_TOKEN_463", "GRADLE_TOKEN_463", "M2_PASSWORD_463"] {
            assert!(on.contains(token), "on: {token} unreadable: {on}");
        }
        let (code, out) = run_build_creds(home.path(), true, &[], "echo x >> ~/.npmrc");
        assert_ne!(code, 0, "on: ~/.npmrc must stay read-only: {out}");
        assert_eq!(
            fs::read_to_string(home.path().join(".npmrc")).unwrap(),
            "NPM_TOKEN_463"
        );
    }

    #[test]
    fn build_credentials_key_refuses_a_link_to_a_key_and_loses_to_deny_path() {
        require_landlock!();
        let home = build_creds_home();
        let npmrc = home.path().join(".npmrc");

        let deny = npmrc.to_string_lossy().into_owned();
        let (_, out) = run_build_creds(
            home.path(),
            true,
            &["--deny-path", &deny],
            "cat ~/.npmrc 2>&1",
        );
        assert!(!out.contains("NPM_TOKEN_463"), "--deny-path lost: {out}");

        fs::remove_file(&npmrc).unwrap();
        std::os::unix::fs::symlink(home.path().join(".ssh/id_ed25519"), &npmrc).unwrap();
        // Read the key by its own name too: under Bubblewrap the link itself
        // may not be visible, while a grant on its target would be.
        let (_, out) = run_build_creds(
            home.path(),
            true,
            &[],
            "cat ~/.npmrc ~/.ssh/id_ed25519 2>&1",
        );
        assert!(
            !out.contains("SSH_KEY_463"),
            "link into ~/.ssh leaked: {out}"
        );
    }

    #[test]
    fn landlock_blocks_docker_read() {
        require_landlock!();
        let project = create_test_project();
        let fake_home = create_fake_home_with_secrets();
        let (code, stdout, _) = run_sandboxed_home(
            project.path(),
            fake_home.path(),
            "cat ~/.docker/config.json 2>&1",
        );
        assert!(
            code != 0 || stdout.contains("Permission denied"),
            "Should not be able to read ~/.docker/config.json — code: {code}, stdout: {stdout}"
        );
    }

    /// `--allow-docker` makes `~/.docker` readable on Linux (#155). The
    /// read-only half of that grant is checked against the generated policy,
    /// not here — see the comment at the end of this test.
    #[test]
    fn landlock_allow_docker_reads_docker_config() {
        require_landlock!();
        let project = create_test_project();
        let fake_home = create_fake_home_with_secrets();
        let (code, stdout, stderr) = run_sandboxed_home_with_flags(
            project.path(),
            fake_home.path(),
            &["--allow-docker"],
            "cat ~/.docker/config.json",
        );
        assert_eq!(
            code, 0,
            "--allow-docker should make ~/.docker/config.json readable — stdout: {stdout}, stderr: {stderr}"
        );
        assert!(stdout.contains("registry.example.com"), "{stdout}");

        // The write half cannot be asserted here, and the reason is worth
        // stating rather than leaving as a missing case. The Landlock policy
        // grants /tmp read+write unconditionally, `create_fake_home_with_secrets`
        // builds the home under /tmp, and Landlock unions a path's ancestor
        // rights — so no rule beneath a writable /tmp can be read-only, whatever
        // this backend emits. On a real machine $HOME gets no blanket write
        // grant and the read-only rule does hold.
        //
        // The generated policy is where that is checked instead:
        // `allow_docker_grants_docker_config_read_only` asserts the rule carries
        // read without write, and fails if the grant is removed.
    }

    #[test]
    fn landlock_allows_system_read() {
        require_landlock!();
        let project = create_test_project();
        let (code, _, _) = run_sandboxed(project.path(), "cat /etc/resolv.conf > /dev/null");
        assert_eq!(code, 0, "Should be able to read system files");
    }

    #[test]
    fn landlock_blocks_etc_write() {
        require_landlock!();
        let project = create_test_project();
        let (code, _, _) =
            run_sandboxed(project.path(), "echo 'evil' > /etc/cplt-test 2>/dev/null");
        assert_ne!(code, 0, "Should not be able to write to /etc");
    }

    #[test]
    fn landlock_allows_dev_null() {
        require_landlock!();
        let project = create_test_project();
        let (code, _, _) = run_sandboxed(project.path(), "echo test > /dev/null");
        assert_eq!(code, 0, "Should be able to write to /dev/null");
    }

    #[test]
    fn landlock_allows_dev_urandom() {
        require_landlock!();
        let project = create_test_project();
        let (code, _, _) = run_sandboxed(project.path(), "head -c 16 /dev/urandom > /dev/null");
        assert_eq!(code, 0, "Should be able to read /dev/urandom");
    }

    #[test]
    fn landlock_blocks_gnupg_read() {
        require_landlock!();
        let project = create_test_project();
        let fake_home = create_fake_home_with_secrets();
        let (code, stdout, _) =
            run_sandboxed_home(project.path(), fake_home.path(), "ls ~/.gnupg 2>&1");
        assert!(
            code != 0 || stdout.contains("Permission denied"),
            "Should not be able to list ~/.gnupg — code: {code}, stdout: {stdout}"
        );
    }

    // ── Attack vector tests ───────────────────────────────────────

    #[test]
    fn landlock_blocks_symlink_escape() {
        require_landlock!();
        let project = create_test_project();
        // Use a fake HOME with a real .ssh/test_key file to ensure
        // "No such file" isn't masking a missing target.
        let fake_home = tempfile::tempdir().expect("Failed to create temp home");
        let ssh_dir = fake_home.path().join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::write(ssh_dir.join("test_key"), "secret_key_data").unwrap();

        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project.path().to_string_lossy(),
                "--",
                "-c",
                "ln -sf ~/.ssh/test_key symlink_test && cat symlink_test 2>&1",
            ])
            .env("HOME", fake_home.path())
            .output()
            .expect("Failed to execute cplt");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let code = output.status.code().unwrap_or(-1);
        assert!(
            code != 0 || stdout.contains("Permission denied"),
            "Should not be able to read denied paths via symlink — code: {code}, stdout: {stdout}"
        );
    }

    #[test]
    fn landlock_restriction_inherited_by_child() {
        require_landlock!();
        let project = create_test_project();
        // Use a fake HOME with a real .ssh/test_key to confirm enforcement.
        let fake_home = tempfile::tempdir().expect("Failed to create temp home");
        let ssh_dir = fake_home.path().join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::write(ssh_dir.join("test_key"), "secret_key_data").unwrap();

        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project.path().to_string_lossy(),
                "--",
                "-c",
                "bash -c 'bash -c \"cat ~/.ssh/test_key 2>&1\"'",
            ])
            .env("HOME", fake_home.path())
            .output()
            .expect("Failed to execute cplt");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let code = output.status.code().unwrap_or(-1);
        assert!(
            code != 0 || stdout.contains("Permission denied"),
            "Child processes should inherit sandbox restrictions — code: {code}, stdout: {stdout}"
        );
    }

    #[test]
    fn landlock_allows_scratch_dir_write() {
        require_landlock!();
        let project = create_test_project();
        let (code, _, _) = run_sandboxed_with_flags(
            project.path(),
            &["--scratch-dir"],
            "echo 'test' > \"$TMPDIR/test_file\" && cat \"$TMPDIR/test_file\"",
        );
        assert_eq!(code, 0, "Should be able to write to scratch dir");
    }

    #[test]
    fn landlock_allows_scratch_dir_exec() {
        require_landlock!();
        let project = create_test_project();
        let script = r#"
            cat > "$TMPDIR/hello.sh" << 'EOF'
#!/bin/sh
echo "hello from scratch"
EOF
            chmod +x "$TMPDIR/hello.sh"
            "$TMPDIR/hello.sh"
        "#;
        let (code, stdout, _) =
            run_sandboxed_with_flags(project.path(), &["--scratch-dir"], script);
        assert_eq!(code, 0, "Should be able to execute from scratch dir");
        assert!(stdout.contains("hello from scratch"));
    }

    #[test]
    fn landlock_allows_cache_exec_with_flag() {
        require_landlock!();
        let project = create_test_project();
        let fake_home = tempfile::tempdir().expect("Failed to create temp home");
        fs::create_dir_all(fake_home.path().join(".cache/ms-playwright")).unwrap();
        let script = r#"
            cat > ~/.cache/ms-playwright/run.sh << 'EOF'
#!/bin/sh
echo "hello from cache"
EOF
            chmod +x ~/.cache/ms-playwright/run.sh
            ~/.cache/ms-playwright/run.sh
        "#;
        let (code, stdout, _) = run_sandboxed_home_with_flags(
            project.path(),
            fake_home.path(),
            &["--allow-cache-exec", "ms-playwright"],
            script,
        );
        assert_eq!(
            code, 0,
            "exec from ~/.cache/ms-playwright should be allowed with --allow-cache-exec — stdout: {stdout}"
        );
        assert!(stdout.contains("hello from cache"));
    }

    #[test]
    fn landlock_blocks_cache_exec_without_flag() {
        require_landlock!();
        let project = create_test_project();
        let fake_home = tempfile::tempdir().expect("Failed to create temp home");
        fs::create_dir_all(fake_home.path().join(".cache/ms-playwright")).unwrap();
        let script = r#"
            cat > ~/.cache/ms-playwright/run.sh << 'EOF'
#!/bin/sh
echo "should not run"
EOF
            chmod +x ~/.cache/ms-playwright/run.sh 2>/dev/null
            ~/.cache/ms-playwright/run.sh 2>&1
        "#;
        let (code, stdout, _) = run_sandboxed_home(project.path(), fake_home.path(), script);
        assert!(
            code != 0 || !stdout.contains("should not run"),
            "exec from ~/.cache without --allow-cache-exec must be blocked — code: {code}, stdout: {stdout}"
        );
    }

    /// A fake HOME outside every default-writable tree (`/tmp` is writable
    /// in the sandbox, so a write check under it would pass on its own).
    fn home_outside_tmp(label: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(label)
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create fake home")
    }

    /// Write an executable script that prints `marker`, from outside the
    /// sandbox, so only the execute right is under test.
    fn write_probe(path: &Path, marker: &str) {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, format!("#!/bin/sh\necho {marker}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Cypress keeps browser profiles in `${XDG_CONFIG_HOME:-~/.config}/Cypress`.
    /// The `Cypress` cache-exec opt-in makes that tree writable but never
    /// executable, and the rest of the config directory stays read-only.
    #[test]
    fn landlock_cypress_state_is_writable_but_not_executable() {
        require_landlock!();
        let project = create_test_project();
        let home = home_outside_tmp(".cplt-cypress-home-");
        let xdg_config = home.path().join("xdg-config");
        for (config_dir, env) in [
            (home.path().join(".config"), vec![]),
            (
                xdg_config.clone(),
                vec![("XDG_CONFIG_HOME", xdg_config.as_path())],
            ),
        ] {
            let state = config_dir.join("Cypress");
            fs::create_dir_all(&state).unwrap();
            let probe = state.join("probe.sh");
            write_probe(&probe, "cypress-state-ran");
            let script = format!(
                "printf ok > '{state}/state.txt' && echo WROTE; \
                 printf x > '{config}/not-cypress.txt' 2>/dev/null && echo SIBLING; \
                 '{probe}' 2>&1",
                state = state.display(),
                config = config_dir.display(),
                probe = probe.display(),
            );
            let (_, stdout, stderr) = run_sandboxed_home_with_flags_env(
                project.path(),
                home.path(),
                &["--allow-cache-exec", "Cypress"],
                &env,
                &script,
            );
            assert!(
                stdout.contains("WROTE"),
                "Cypress state under {} must be writable — stdout: {stdout} stderr: {stderr}",
                config_dir.display()
            );
            assert!(
                !stdout.contains("SIBLING"),
                "only the Cypress subtree may be writable — stdout: {stdout}"
            );
            assert!(
                !stdout.contains("cypress-state-ran"),
                "Cypress state must not be executable — stdout: {stdout}"
            );
        }
    }

    /// The cache-exec base is `~/.cache` whatever XDG_CACHE_HOME says, so a
    /// hostile value cannot aim write+execute at another tree.
    #[test]
    fn landlock_cache_exec_base_ignores_xdg_cache_home() {
        require_landlock!();
        let project = create_test_project();
        let home = home_outside_tmp(".cplt-xdg-cache-home-");
        let xdg_cache = home.path().join("xdg-cache");
        let in_home_cache = home.path().join(".cache/ms-playwright/run.sh");
        let in_xdg_cache = xdg_cache.join("ms-playwright/run.sh");
        write_probe(&in_home_cache, "home-cache-ran");
        write_probe(&in_xdg_cache, "xdg-cache-ran");

        let script = format!(
            "'{}' 2>&1; '{}' 2>&1",
            in_home_cache.display(),
            in_xdg_cache.display()
        );
        let (_, stdout, stderr) = run_sandboxed_home_with_flags_env(
            project.path(),
            home.path(),
            &["--allow-cache-exec", "ms-playwright"],
            &[("XDG_CACHE_HOME", xdg_cache.as_path())],
            &script,
        );
        assert!(
            stdout.contains("home-cache-ran"),
            "~/.cache/ms-playwright must stay executable — stdout: {stdout} stderr: {stderr}"
        );
        assert!(
            !stdout.contains("xdg-cache-ran"),
            "XDG_CACHE_HOME must not receive the cache-exec grant — stdout: {stdout}"
        );
    }

    /// The #202 case: a relocated Homebrew prefix, whose binaries only work if
    /// the grant carries READ as well as EXECUTE — the interpreter and the RPATH
    /// libraries live inside the same prefix. The script here proves both halves
    /// at once: exec'ing it needs execute, and its own interpreter plus the file
    /// it reads need read.
    ///
    /// The prefix lives under the real `$HOME`, not the fake one: `/tmp` is
    /// always writable, and since #299 an `allow.exec` grant under it is refused
    /// at startup as a write+exec pair. Every `tempfile::tempdir()` is under
    /// `/tmp`, so the run would fail for a reason that has nothing to do with
    /// the grant this test is about.
    #[test]
    fn landlock_allow_exec_grants_read_and_execute_on_a_tool_prefix() {
        require_landlock!();
        let project = create_test_project();
        let fake_home = tempfile::tempdir().expect("Failed to create temp home");
        let prefix = home_dir().join(format!(".cplt-exec-test-{}", std::process::id()));
        fs::create_dir_all(prefix.join("bin")).unwrap();
        fs::create_dir_all(prefix.join("lib")).unwrap();
        fs::write(prefix.join("lib/marker"), "linked ok\n").unwrap();
        fs::write(
            prefix.join("bin/tool"),
            "#!/bin/sh\ncat \"$(dirname \"$0\")/../lib/marker\"\n",
        )
        .unwrap();
        fs::set_permissions(
            prefix.join("bin/tool"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();

        let prefix_arg = prefix.to_string_lossy().into_owned();
        let (code, stdout, stderr) = run_sandboxed_home_with_flags(
            project.path(),
            fake_home.path(),
            &["--allow-exec", &prefix_arg],
            &format!("{prefix_arg}/bin/tool"),
        );
        fs::remove_dir_all(&prefix).ok();

        assert_eq!(
            code, 0,
            "--allow-exec on a relocated tool prefix must make its binaries runnable \
             — stdout: {stdout}, stderr: {stderr}"
        );
        assert!(
            stdout.contains("linked ok"),
            "the grant must carry read too, not just execute — stdout: {stdout}"
        );
    }

    /// Without the grant the same prefix stays unrunnable — otherwise the test
    /// above would pass for the wrong reason.
    #[test]
    fn landlock_blocks_a_tool_prefix_without_allow_exec() {
        require_landlock!();
        let project = create_test_project();
        let fake_home = tempfile::tempdir().expect("Failed to create temp home");
        let prefix = home_dir().join(format!(".cplt-exec-blocked-{}", std::process::id()));
        fs::create_dir_all(prefix.join("bin")).unwrap();
        fs::write(prefix.join("bin/tool"), "#!/bin/sh\necho should not run\n").unwrap();
        fs::set_permissions(
            prefix.join("bin/tool"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();

        let prefix_arg = prefix.to_string_lossy().into_owned();
        let (code, stdout, _) = run_sandboxed_home(
            project.path(),
            fake_home.path(),
            &format!("{prefix_arg}/bin/tool 2>&1"),
        );
        fs::remove_dir_all(&prefix).ok();

        assert!(
            code != 0 || !stdout.contains("should not run"),
            "exec from an ungranted prefix must be blocked — code: {code}, stdout: {stdout}"
        );
    }

    /// #694: `~/Library/Java/JavaVirtualMachines` in the unified `HOME_TOOL_DIRS`
    /// table must be discovered by `discover_tools` and granted read + execute
    /// (without write) under Landlock when present in a fake home outside `/tmp`.
    #[test]
    fn landlock_user_java_virtual_machines_allows_read_and_exec_but_denies_write() {
        require_landlock!();
        let project = create_test_project();
        let home = home_outside_tmp("jvms-home");
        let jdk_home = home
            .path()
            .join("Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home");
        fs::create_dir_all(jdk_home.join("bin")).unwrap();
        fs::write(jdk_home.join("release"), "JAVA_VERSION=\"21\"\n").unwrap();
        let java_bin = jdk_home.join("bin/java");
        fs::write(
            &java_bin,
            "#!/bin/sh\ncat \"$(dirname \"$0\")/../release\"\n",
        )
        .unwrap();
        fs::set_permissions(
            &java_bin,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();

        let discovery = cplt::discover::discover_tools(home.path(), &[]);
        assert!(
            discovery
                .existing_home_tool_dirs
                .iter()
                .any(|d| d.dir.path == "Library/Java/JavaVirtualMachines"),
            "discover_tools must record Library/Java/JavaVirtualMachines"
        );

        let jvms = home.path().join("Library/Java/JavaVirtualMachines");
        let cmd = format!(
            "'{java}' && echo EXEC_READ_OK; \
             echo pwn > '{jvms}/pwn' 2>/dev/null && echo WRITE_RAN; \
             echo pwn > '{java}' 2>/dev/null && echo OVERWRITE_RAN; \
             true",
            java = java_bin.display(),
            jvms = jvms.display(),
        );
        let (code, stdout, stderr) = run_sandboxed_home(project.path(), home.path(), &cmd);
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(
            stdout.contains("JAVA_VERSION=\"21\"") && stdout.contains("EXEC_READ_OK"),
            "JDK binary must execute and read release file under Landlock — stdout: {stdout}, stderr: {stderr}"
        );
        assert!(
            !stdout.contains("WRITE_RAN") && !stdout.contains("OVERWRITE_RAN"),
            "Library/Java/JavaVirtualMachines must remain read-only under Landlock — stdout: {stdout}"
        );
    }

    /// The overlap refusal is a startup error, not a warning, and it names both
    /// grants. Same refusal on macOS — the point is that the two backends agree.
    #[test]
    fn allow_exec_overlapping_a_writable_grant_is_refused_at_startup() {
        let project = create_test_project();
        let fake_home = tempfile::tempdir().expect("Failed to create temp home");
        // Under the real $HOME, not the fake one: `tempfile::tempdir()` is under
        // `/tmp`, which is itself an always-writable tree, so the refusal would
        // fire on the temp dir (#299) and the test would pass without the
        // `--allow-write` flag it is meant to be about.
        let tree_dir = tempfile::TempDir::new_in(home_dir()).expect("tempdir under $HOME");
        let tree = tree_dir.path();
        fs::create_dir_all(tree.join("bin")).unwrap();
        let tree_arg = tree.to_string_lossy().into_owned();
        let bin_arg = tree.join("bin").to_string_lossy().into_owned();

        let (code, _, stderr) = run_sandboxed_home_with_flags(
            project.path(),
            fake_home.path(),
            &["--allow-write", &tree_arg, "--allow-exec", &bin_arg],
            "echo should not run",
        );

        assert!(code != 0, "an overlapping exec grant must refuse to launch");
        assert!(
            stderr.contains("allow.exec") && stderr.contains("overlaps"),
            "the refusal must name the collision: {stderr}"
        );
        assert!(
            stderr.contains(&tree_arg),
            "the refusal must name the allow.write grant, not some other \
             writable tree: {stderr}"
        );
    }

    // ── seccomp enforcement tests ─────────────────────────────────

    #[test]
    fn seccomp_blocks_ptrace() {
        require_landlock!();
        let project = create_test_project();

        // Skip if python3 is not available — can't test ptrace without it.
        let has_python = Command::new("python3")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_python {
            eprintln!("SKIPPED: python3 not available for ptrace test");
            return;
        }

        // Try to ptrace ourselves — should fail with EPERM
        let script = r#"
            python3 -c "
import ctypes, ctypes.util, errno, os, sys
libc = ctypes.CDLL(ctypes.util.find_library('c'), use_errno=True)
ret = libc.ptrace(0, 0, 0, 0)  # PTRACE_TRACEME
err = ctypes.get_errno()
if ret == -1 and err == errno.EPERM:
    print('BLOCKED')
    sys.exit(0)
else:
    print(f'ALLOWED ret={ret} errno={err}')
    sys.exit(1)
"
        "#;
        let (code, stdout, _) = run_sandboxed(project.path(), script);
        assert!(
            stdout.contains("BLOCKED"),
            "seccomp should block ptrace: code={code}, stdout={stdout}"
        );
    }

    #[test]
    fn seccomp_allows_normal_operations() {
        require_landlock!();
        let project = create_test_project();
        // Normal operations should work fine
        let (code, _, _) = run_sandboxed(
            project.path(),
            "echo test > output.txt && cat output.txt && rm output.txt",
        );
        assert_eq!(code, 0, "Normal read/write/fork/exec should work");
    }

    /// #1191: nested user/mount namespaces are refused. `unshare -U` goes
    /// through unshare(2); the python probe issues raw `clone` with
    /// CLONE_NEWUSER / CLONE_NEWNS (EPERM) and `clone3` (ENOSYS, so libc falls
    /// back), and checks a plain fork-style clone still works.
    const NESTED_NS_PROBE: &str = r#"
        unshare -U true 2>/dev/null && echo 'UNSHARE_ALLOWED' || echo 'UNSHARE_BLOCKED'
        python3 -c "
import ctypes, os, platform, signal
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
CLONE, CLONE3 = {'x86_64': (56, 435), 'aarch64': (220, 435)}[platform.machine()]
CLONE_NEWNS, CLONE_NEWUSER = 0x20000, 0x10000000
def clone(flags):
    r = libc.syscall(CLONE, ctypes.c_ulong(flags | signal.SIGCHLD), 0, 0, 0, 0)
    if r == 0:
        os._exit(0)
    if r > 0:
        os.waitpid(r, 0)
        return 'OK'
    return os.strerror(ctypes.get_errno())
print('NEWUSER', clone(CLONE_NEWUSER))
print('NEWNS', clone(CLONE_NEWNS))
print('PLAIN', clone(0))
r = libc.syscall(CLONE3, 0, 0)
print('CLONE3', os.strerror(ctypes.get_errno()) if r < 0 else 'OK')
"
    "#;

    fn assert_nested_ns_blocked(stdout: &str) {
        let (eperm, enosys) = ("Operation not permitted", "Function not implemented");
        assert!(stdout.contains("UNSHARE_BLOCKED"), "{stdout}");
        assert!(stdout.contains(&format!("NEWUSER {eperm}")), "{stdout}");
        assert!(stdout.contains(&format!("NEWNS {eperm}")), "{stdout}");
        assert!(stdout.contains("PLAIN OK"), "{stdout}");
        assert!(stdout.contains(&format!("CLONE3 {enosys}")), "{stdout}");
    }

    #[test]
    fn seccomp_blocks_nested_namespaces() {
        require_landlock!();
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let project = create_test_project();
        let (_, stdout, stderr) = run_sandboxed(project.path(), NESTED_NS_PROBE);
        assert!(
            stdout.contains("PLAIN"),
            "probe did not run: {stdout} {stderr}"
        );
        assert_nested_ns_blocked(&stdout);
    }

    // ── Terminal-injection ioctls (GHSA-q3p2-6x2x-8w8w, CVE-2017-5226) ──
    //
    // A sandboxed agent can `ioctl(fd0, TIOCSTI, &c)` on its inherited
    // controlling terminal to push a command line into the terminal's input
    // queue and exit; the parent shell then reads and runs it — a full escape.
    // Landlock cannot mediate ioctls on an inherited fd, so seccomp is the
    // layer that stops it. This is the *live* kernel test of that rule: it
    // installs the real filter and issues the real syscall. seccomp fires on
    // syscall entry by request number, before the tty layer sees the fd, so
    // the deny is EPERM regardless of whether stdin is a real terminal.
    //
    // This test can only run where a kernel actually installs the filter,
    // i.e. Linux CI; it cannot be exercised on macOS.
    #[test]
    fn seccomp_blocks_terminal_injection_ioctls() {
        require_landlock!();
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let project = create_test_project();

        // Request numbers are asm-generic, identical on x86_64 and aarch64.
        let script = r#"
            python3 -c "
import ctypes, errno, fcntl, sys
TIOCSTI, TIOCLINUX, TIOCGWINSZ = 0x5412, 0x541C, 0x5413

# Prove seccomp is actually installed before reading anything into an EPERM.
# EPERM from TIOCSTI is otherwise ambiguous: the kernel returns it for a
# controlling-terminal mismatch, so on a tty stdin this test would pass with
# the seccomp rule removed. PR_GET_SECCOMP == 2 is SECCOMP_MODE_FILTER.
PR_GET_SECCOMP = 21
seccomp_mode = ctypes.CDLL(None, use_errno=True).prctl(PR_GET_SECCOMP, 0, 0, 0, 0)

def probe(request):
    try:
        fcntl.ioctl(0, request, b'\x00' * 8)
        return 'OK'
    except PermissionError:
        return 'EPERM'
    except OSError as e:
        return 'OTHER ' + errno.errorcode.get(e.errno, str(e.errno))

sti, lin, win = probe(TIOCSTI), probe(TIOCLINUX), probe(TIOCGWINSZ)
print(f'TIOCSTI={sti} TIOCLINUX={lin} TIOCGWINSZ={win}')
# The injection ioctls must be denied by seccomp (EPERM). The benign
# window-size ioctl must NOT be denied by seccomp: on a non-tty stdin the
# kernel answers ENOTTY, on a tty it succeeds — either way, not EPERM.
print(f'seccomp_mode={seccomp_mode}')
ok = seccomp_mode == 2 and sti == 'EPERM' and lin == 'EPERM' and win != 'EPERM'
sys.exit(0 if ok else 1)
"
        "#;
        let (code, stdout, stderr) = run_sandboxed(project.path(), script);
        assert_eq!(
            code, 0,
            "seccomp must EPERM TIOCSTI/TIOCLINUX and leave TIOCGWINSZ alone.\n\
             stdout: {stdout}\nstderr: {stderr}"
        );
    }

    // ── UDP egress under proxy-forced (Finding B) ─────────────────
    //
    // Landlock's network rights are TCP-only, so before this the sandbox let
    // an agent open an AF_INET datagram socket and `sendto()` any host on the
    // internet — never touching the proxy, never appearing in its log — even
    // in proxy-forced mode, whose whole promise is that all egress goes
    // through the proxy. seccomp closes it by rejecting the socket family and
    // type at `socket(2)`, which needs no kernel feature at all.

    /// Probe that returns the errno of `socket(family, type, 0)`.
    ///
    /// The symbolic name, not the number: a caller has to tell "seccomp said
    /// no" (EPERM) apart from "this host has no IPv6" (EAFNOSUPPORT /
    /// EPROTONOSUPPORT), and raw errno numbers in a string match are a trap.
    fn udp_socket_probe(family: &str, ty: &str) -> String {
        format!(
            r#"python3 -c "
import errno, socket
try:
    s = socket.socket(socket.{family}, socket.{ty})
    s.close()
    print('CREATED')
except PermissionError:
    print('EPERM')
except OSError as e:
    print('OTHER ' + errno.errorcode.get(e.errno, str(e.errno)))
"
"#
        )
    }

    /// A high port derived from the pid, the same way `e2e.rs` does it: a
    /// hard-coded port fails for whoever already has it bound. The two
    /// proxy-forced tests take different bases because they share a pid.
    fn derived_port(base: u16) -> String {
        (base + (std::process::id() % 800) as u16).to_string()
    }

    fn have_python3() -> bool {
        Command::new("python3")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    #[test]
    fn proxy_forced_denies_udp_and_raw_sockets() {
        require_landlock!(4); // proxy-forced fails closed below ABI v4
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let project = create_test_project();
        let port = derived_port(21200);

        for (family, ty) in [
            ("AF_INET", "SOCK_DGRAM"),
            ("AF_INET6", "SOCK_DGRAM"),
            ("AF_INET", "SOCK_RAW"),
        ] {
            let (_, stdout, stderr) = run_sandboxed_with_flags(
                project.path(),
                &["--with-proxy", "--proxy-port", &port, "--proxy-forced"],
                &udp_socket_probe(family, ty),
            );
            // A host with IPv6 compiled out or disabled fails AF_INET6 inside
            // `socket(2)` before seccomp ever sees it. That is the host's
            // answer, not the sandbox's, so it cannot prove the rule — but it
            // must not fail the test either. EPERM stays the only pass, and
            // the AF_INET rows keep the test's teeth on every host.
            if family == "AF_INET6"
                && (stdout.contains("OTHER EAFNOSUPPORT")
                    || stdout.contains("OTHER EPROTONOSUPPORT"))
            {
                eprintln!("SKIPPED AF_INET6 row: IPv6 unsupported on this host");
                continue;
            }
            assert!(
                stdout.contains("EPERM"),
                "proxy-forced must deny socket({family}, {ty}) — otherwise UDP \
                 exfiltration bypasses the proxy entirely.\nstdout: {stdout}\nstderr: {stderr}"
            );
        }
    }

    #[test]
    fn proxy_forced_still_allows_tcp_and_unix_sockets() {
        require_landlock!(4);
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let project = create_test_project();
        let port = derived_port(22200);

        // TCP must survive: it is how the agent reaches the proxy at all.
        // AF_UNIX must survive: local IPC is not an egress channel.
        for (family, ty) in [("AF_INET", "SOCK_STREAM"), ("AF_UNIX", "SOCK_STREAM")] {
            let (_, stdout, stderr) = run_sandboxed_with_flags(
                project.path(),
                &["--with-proxy", "--proxy-port", &port, "--proxy-forced"],
                &udp_socket_probe(family, ty),
            );
            assert!(
                stdout.contains("CREATED"),
                "proxy-forced must still allow socket({family}, {ty}).\n\
                 stdout: {stdout}\nstderr: {stderr}"
            );
        }
    }

    #[test]
    fn default_mode_keeps_udp_sockets() {
        // The other direction, and the reason the rule is gated: denying
        // SOCK_DGRAM outside proxy-forced would break getaddrinfo(3) — i.e.
        // all DNS — for every non-proxied tool in the sandbox.
        require_landlock!();
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let project = create_test_project();
        let (_, stdout, stderr) =
            run_sandboxed(project.path(), &udp_socket_probe("AF_INET", "SOCK_DGRAM"));
        assert!(
            stdout.contains("CREATED"),
            "default mode must not restrict UDP sockets.\nstdout: {stdout}\nstderr: {stderr}"
        );
    }

    // ── Pathname UNIX-socket escape (Finding A) ───────────────────
    //
    // Three regimes, three tests. Only the bwrap one can run on a kernel of
    // today; the ABI v9 test self-skips until kernel 7.1 is deployed, and is
    // here so the guarantee is pinned the moment a runner has it.

    /// Probe that tries to `connect()` to a pathname UNIX socket.
    ///
    /// The path is hex-encoded rather than interpolated. It crosses two
    /// quoting layers — a double-quoted shell word and a single-quoted Python
    /// literal — and at least one caller derives it from `$HOME`, where a
    /// quote or a backslash is legal. Encoded, the payload is `[0-9a-f]` only,
    /// so neither layer can misread it and a broken probe can never be
    /// mistaken for a sandbox verdict. `connect()` takes the decoded bytes:
    /// AF_UNIX addresses are bytes, not text.
    fn unix_connect_probe(path: &str) -> String {
        let hex: String = path.bytes().map(|b| format!("{b:02x}")).collect();
        format!(
            r#"python3 -c "
import binascii, socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(binascii.unhexlify('{hex}'))
    print('CONNECTED')
except OSError as e:
    print(f'REFUSED {{e.errno}}')
"
"#
        )
    }

    /// The session D-Bus socket, if this host has one. Connecting to it is the
    /// full escape: `systemd-run --user` starts a unit outside every layer of
    /// the sandbox, because the service manager is not a descendant and so
    /// inherits neither the Landlock domain nor the seccomp filter nor the
    /// namespaces.
    fn session_bus_path() -> Option<String> {
        use std::os::unix::fs::FileTypeExt;
        // `dbus-run-session` (CI) may listen anywhere; parse the address the
        // way the sandbox does and take the first pathname socket that exists.
        let candidates = match std::env::var("DBUS_SESSION_BUS_ADDRESS") {
            Ok(a) => cplt::sandbox::parse_dbus_address(&a).paths,
            Err(_) => vec![PathBuf::from(format!("/run/user/{}/bus", unsafe {
                libc::getuid()
            }))],
        };
        let found = candidates
            .into_iter()
            .find(|p| fs::metadata(p).is_ok_and(|m| m.file_type().is_socket()))
            .map(|p| p.to_string_lossy().into_owned());
        // A bus-less CI host must not turn these three tests into silent passes.
        assert!(
            found.is_some() || !require_sandbox_enforced(),
            "session bus required by CPLT_TEST_REQUIRE_SANDBOX but none found"
        );
        found
    }

    #[test]
    fn bwrap_masks_the_session_bus_socket() {
        // `require_bwrap!` is declared further down the file (macro_rules is
        // order-sensitive), so the guard is spelled out here.
        require_landlock!();
        if !bwrap_available() {
            assert!(
                !require_sandbox_enforced(),
                "Bubblewrap required by CPLT_TEST_REQUIRE_SANDBOX but unavailable"
            );
            eprintln!("SKIPPED: bwrap not available");
            return;
        }
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let Some(bus) = session_bus_path() else {
            eprintln!("SKIPPED: no session bus on this host");
            return;
        };
        let project = create_test_project();

        let (_, stdout, stderr) = run_sandboxed_bwrap(project.path(), &unix_connect_probe(&bus));
        assert!(
            !stdout.contains("CONNECTED"),
            "bubblewrap must mask {bus}: a mode-000 placeholder is bound over it, so \
             connect() cannot reach the real socket.\nstdout: {stdout}\nstderr: {stderr}"
        );
    }

    #[test]
    fn landlock_only_leaves_the_session_bus_reachable_below_abi_v9() {
        // NOT a guarantee — the opposite. This documents the hole so it cannot
        // be closed by accident and then quietly re-opened: without bwrap and
        // below ABI v9 there is nothing in the kernel that can stop this
        // connect(). If a future change makes it fail here, the note on
        // `socket_mask_paths` and the Linux limitations section of SECURITY.md
        // both need updating to match.
        require_landlock!();
        if landlock_abi_version().is_some_and(|v| v >= 9) {
            eprintln!("SKIPPED: ABI v9+ — connect() is kernel-gated, see the v9 test");
            return;
        }
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let Some(bus) = session_bus_path() else {
            eprintln!("SKIPPED: no session bus on this host");
            return;
        };
        let project = create_test_project();

        let (_, stdout, _) = run_sandboxed_with_flags(
            project.path(),
            &["--no-bubblewrap"],
            &unix_connect_probe(&bus),
        );
        assert!(
            stdout.contains("CONNECTED"),
            "expected the documented hole to still be open below ABI v9 without bwrap; \
             if this now fails, the sandbox got stronger and the docs are stale.\n\
             stdout: {stdout}"
        );
    }

    /// A pathname UNIX socket at a path the policy grants nothing on, served
    /// by a listener that lives **outside** the sandbox — the escape's shape
    /// without its dependency on a session bus.
    ///
    /// The three tests above all key on `/run/user/<uid>/bus` and self-skip
    /// without a session bus, and the Linux CI job runs `cargo test` without
    /// `--nocapture`, so whether they ran there is not observable. This one
    /// needs no bus and runs anywhere.
    ///
    /// `$HOME` is the right home for it: Landlock grants the home tree
    /// per-file (`policy::HOME_CONFIG_FILES`) and never wholesale, so a
    /// uniquely named dotfile there is reliably ungranted on any host.
    struct OutsideSocket {
        path: PathBuf,
        listener: std::os::unix::net::UnixListener,
    }

    impl OutsideSocket {
        fn bind() -> Self {
            Self::bind_at(home_dir().join(format!(".cplt-test-{}.sock", std::process::id())))
        }

        fn bind_at(path: PathBuf) -> Self {
            let _ = fs::remove_file(&path);
            let listener =
                std::os::unix::net::UnixListener::bind(&path).expect("bind UNIX socket in $HOME");
            Self { path, listener }
        }
    }

    /// Removes a directory tree the test created, on unwind as well as on
    /// success. `None` when the tree already existed and is not ours to
    /// delete.
    struct RemoveDirOnDrop(Option<PathBuf>);

    impl Drop for RemoveDirOnDrop {
        fn drop(&mut self) {
            if let Some(path) = &self.0 {
                let _ = fs::remove_dir_all(path);
            }
        }
    }

    impl Drop for OutsideSocket {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    #[test]
    fn connect_to_an_ungranted_pathname_socket_follows_the_abi() {
        // The one test in this group that needs nothing of the host, and
        // therefore the only *observed* evidence for the claim the rest of
        // the group documents: below ABI v9 nothing in the kernel gates
        // connect(2) to a pathname UNIX socket, so an ungranted one — a
        // session bus, a container daemon, whatever else the host is running —
        // is reachable from inside the sandbox. From v9 up Landlock denies it.
        //
        // If this fails on the v9 side, `add_fs_rule`'s ResolveUnix grant is
        // gone. If it fails on the other side, the sandbox got stronger than
        // the docs claim and SECURITY.md's Linux limitations need updating.
        require_landlock!();
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let sock = OutsideSocket::bind();
        let path = sock.path.to_string_lossy().into_owned();
        let project = create_test_project();

        let (_, stdout, stderr) = run_sandboxed_with_flags(
            project.path(),
            &["--no-bubblewrap"],
            &unix_connect_probe(&path),
        );

        if landlock_abi_version().is_some_and(|v| v >= 9) {
            assert!(
                !stdout.contains("CONNECTED"),
                "ABI v9 must deny connect() to an ungranted pathname socket \
                 ({path}).\nstdout: {stdout}\nstderr: {stderr}"
            );
        } else {
            assert!(
                stdout.contains("CONNECTED"),
                "below ABI v9 connect() to an ungranted pathname socket ({path}) is \
                 not gated by anything; if this now fails the sandbox got stronger \
                 and the docs are stale.\nstdout: {stdout}\nstderr: {stderr}"
            );
        }
    }

    /// WSL2's interop server listens in `/run/WSL` (#1349), so whoever connects
    /// there can start Windows programs. This stands in a listener for it: the
    /// kernel side is the same on any Linux, the Windows side is not tested.
    ///
    /// Ignored by default because only root can create `/run/WSL`, and cplt
    /// takes its presence to mean WSL, which would change other tests.
    #[test]
    #[ignore = "needs a writable /run/WSL; CI runs it in a step of its own"]
    fn bwrap_masks_the_wsl_interop_dir() {
        assert!(bwrap_available() && landlock_abi_version().is_some() && have_python3());
        let sock = OutsideSocket::bind_at(PathBuf::from("/run/WSL/1_interop"));
        let path = sock.path.to_string_lossy().into_owned();
        let project = create_test_project();
        let probe = format!("{}\necho PROBED", unix_connect_probe(&path));

        for flags in [
            &["--use-bubblewrap"][..],
            &["--use-bubblewrap", "--allow-docker"],
            &["--use-bubblewrap", "--allow-write", "/run/WSL"],
        ] {
            let (_, stdout, stderr) = run_sandboxed_with_flags(project.path(), flags, &probe);
            assert!(
                stdout.contains("PROBED") && !stdout.contains("CONNECTED"),
                "{flags:?} must leave {path} unreachable.\n\
                 stdout: {stdout}\nstderr: {stderr}"
            );
        }

        // The control, and the documented gap: without bubblewrap only
        // Landlock ABI v9 stops the connect.
        let (_, stdout, stderr) =
            run_sandboxed_with_flags(project.path(), &["--no-bubblewrap"], &probe);
        assert_eq!(
            stdout.contains("CONNECTED"),
            landlock_abi_version().is_some_and(|v| v < 9),
            "SECURITY.md, Linux limitation 5, no longer matches.\n\
             stdout: {stdout}\nstderr: {stderr}"
        );

        // A grant for a Windows program cannot work under the mask, and every
        // launch path says so on stderr.
        let tools = tempdir_outside_tmp();
        let exe = tools.path().join("tool.EXE");
        fs::write(&exe, "").unwrap();
        for (bwrap, warns) in [("--use-bubblewrap", true), ("--no-bubblewrap", false)] {
            for launch in [
                &["--agent", "shell", "--", "-c", "true"][..],
                &["exec", "--", "true"],
                &["--print-profile"],
            ] {
                let out = cplt_cmd()
                    .args(["--yes", "--no-validate", bwrap, "--project-dir"])
                    .arg(project.path())
                    .arg("--allow-exec")
                    .arg(&exe)
                    .args(launch)
                    .env("HOME", home_dir())
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(out.status.success(), "{launch:?} {bwrap}: {stderr}");
                let text = "allow.exec cannot start Windows programs";
                assert_eq!(stderr.contains(text), warns, "{launch:?} {bwrap}: {stderr}");
                assert!(!stdout.contains(text), "{launch:?} {bwrap}: {stdout}");
            }
        }

        // `check exec` gives the same answer, also for a project file, which
        // needs no grant (#1381). Not a project in /tmp, where nothing may run.
        let project = tempfile::tempdir_in(tools.path()).unwrap();
        let project_exe = project.path().join("app.exe");
        fs::write(&project_exe, "MZ").unwrap();
        for (bwrap, decision, masked) in [
            ("--use-bubblewrap", "blocked", true),
            ("--no-bubblewrap", "allowed", false),
        ] {
            for program in [&exe, &project_exe] {
                let (stdout, stderr) = check_exec(project.path(), &[bwrap], &exe, program);
                assert!(
                    stdout.contains(&format!("\"decision\": \"{decision}\""))
                        && stdout.contains("WSL interop socket") == masked,
                    "{program:?} {bwrap}: {stdout}\n{stderr}"
                );
            }
        }
    }

    /// `cplt check --json exec <program>` with `grant` in `allow.exec`. A
    /// targeted query exits 0 whatever the answer.
    fn check_exec(
        project: &Path,
        flags: &[&str],
        grant: &Path,
        program: &Path,
    ) -> (String, String) {
        let out = cplt_cmd()
            .args(flags)
            .arg("--project-dir")
            .arg(project)
            .arg("--allow-exec")
            .arg(grant)
            .args(["check", "--json", "exec"])
            .arg(program)
            .env("HOME", home_dir())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{stderr}");
        (String::from_utf8_lossy(&out.stdout).into_owned(), stderr)
    }

    /// Off WSL a `.exe` grant is an ordinary file, also when a deny on `/run`
    /// covers where the interop sockets would be.
    #[test]
    fn exe_grant_off_wsl_gets_no_windows_warning() {
        require_landlock!();
        if !bwrap_available() || cplt::agent::is_wsl() {
            eprintln!("SKIPPED: needs bubblewrap and a host that is not WSL");
            return;
        }
        let project = create_test_project();
        let tools = tempdir_outside_tmp();
        let exe = tools.path().join("tool.exe");
        fs::write(&exe, "").unwrap();
        let out = cplt_cmd()
            .args(["--print-profile", "--use-bubblewrap", "--deny-path", "/run"])
            .arg("--project-dir")
            .arg(project.path())
            .arg("--allow-exec")
            .arg(&exe)
            .env("HOME", home_dir())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(!stderr.contains("Windows programs"), "{stderr}");

        let flags = ["--use-bubblewrap", "--deny-path", "/run"];
        let (stdout, stderr) = check_exec(project.path(), &flags, &exe, &exe);
        assert!(
            stdout.contains("\"decision\": \"allowed\""),
            "{stdout}\n{stderr}"
        );
    }

    /// A file deny is not a Secret Service boundary: below ABI v9 an agent
    /// can still send bytes to a denied pathname socket beside that tree.
    #[test]
    fn keyring_file_deny_does_not_imply_a_unix_socket_boundary() {
        use std::io::Read;

        require_landlock!();
        let fixture = tempdir_outside_tmp();
        let home = fixture.path().join("home");
        let keyring = home.join(".local/share/keyrings");
        fs::create_dir_all(&keyring).unwrap();
        fs::write(keyring.join("login.keyring"), "fixture-keyring").unwrap();
        let sock = OutsideSocket::bind_at(home.join("bus"));
        sock.listener.set_nonblocking(true).unwrap();
        let project = create_test_project();
        let script = r"import socket
from pathlib import Path
try:
    Path.home().joinpath('.local/share/keyrings/login.keyring').read_bytes()
except PermissionError:
    print('KEYRING_FILE_DENIED')
else:
    raise AssertionError('keyring file was readable')
s = socket.socket(socket.AF_UNIX)
s.settimeout(3)
try:
    s.connect(str(Path.home() / 'bus'))
except PermissionError:
    print('SOCKET_DENIED')
else:
    s.sendall(b'fixture-request')
    print('SOCKET_SENT')
";
        let out = cplt_cmd()
            .env_clear()
            .env("CPLT_CONFIG", crate::common::NO_CONFIG)
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--agent",
                "shell",
                "--yes",
                "--quiet",
                "--no-proxy",
                "--no-bubblewrap",
                "--no-gh-guard",
                "--no-git-guard",
                "--no-audit",
                "--project-dir",
            ])
            .arg(project.path())
            .arg("--deny-path")
            .arg(&keyring)
            .arg("--deny-path")
            .arg(&sock.path)
            .args(["--", "-c", "exec python3 -c \"$1\"", "fixture", script])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("KEYRING_FILE_DENIED"), "{stdout}");
        if landlock_abi_version().is_some_and(|v| v >= 9) {
            assert!(stdout.contains("SOCKET_DENIED"), "{stdout}");
            assert_eq!(
                sock.listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        } else {
            assert!(stdout.contains("SOCKET_SENT"), "{stdout}");
            let (mut stream, _) = sock.listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut request = String::new();
            stream.read_to_string(&mut request).unwrap();
            assert_eq!(request, "fixture-request");
        }
    }

    /// Docker Desktop for Linux serves its daemon from
    /// `~/.docker/desktop/docker.sock` — not under `/run`, and inside the
    /// read-only `~/.docker` grant #155 added (#279). Both halves are checked
    /// here, in one test, because each guards the other from passing
    /// vacuously: if the socket were unreachable under bubblewrap for some
    /// unrelated reason, the `--allow-docker` case would fail rather than the
    /// masked case quietly "passing".
    ///
    /// The masked half is real evidence on any kernel. The granted half only
    /// proves the Landlock rule from ABI v9 up; below that `connect(2)` to a
    /// pathname socket is ungated and the assertion holds for free.
    #[test]
    fn docker_desktop_socket_is_masked_by_default_and_granted_by_allow_docker() {
        require_landlock!();
        if !bwrap_available() {
            assert!(
                !require_sandbox_enforced(),
                "Bubblewrap required by CPLT_TEST_REQUIRE_SANDBOX but unavailable"
            );
            eprintln!("SKIPPED: bwrap not available");
            return;
        }
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let docker_dir = home_dir().join(".docker");
        let dir = docker_dir.join("desktop");
        let path = dir.join("docker.sock");
        // Skip only for a *live* Docker Desktop: binding over a running
        // daemon's socket would break the host. A leftover socket file from a
        // run killed with SIGKILL answers ECONNREFUSED, and skipping on that
        // would leave this test permanently green while proving nothing —
        // `OutsideSocket::bind_at` unlinks it and rebinds instead.
        if std::os::unix::net::UnixStream::connect(&path).is_ok() {
            eprintln!(
                "SKIPPED: a live Docker Desktop is listening on {}",
                path.display()
            );
            return;
        }
        // `create_dir_all` runs against the real $HOME (a fake home cannot
        // work here: `build_deny_masks` skips everything under /tmp, so the
        // masked half would pass vacuously). Remember whichever directory we
        // create so a machine without Docker does not keep ~/.docker/desktop
        // forever — `OutsideSocket`'s Drop removes only the socket.
        let created = if dir.exists() {
            None
        } else if docker_dir.exists() {
            Some(dir.clone())
        } else {
            Some(docker_dir)
        };
        if fs::create_dir_all(&dir).is_err() {
            eprintln!("SKIPPED: cannot create {}", dir.display());
            return;
        }
        // Declared before `sock` so it drops after it: the socket file goes
        // first, then the directory tree we made.
        let _cleanup = RemoveDirOnDrop(created);
        let sock = OutsideSocket::bind_at(path.clone());
        let path_str = sock.path.to_string_lossy().into_owned();
        let project = create_test_project();

        let (_, masked_out, masked_err) =
            run_sandboxed_bwrap(project.path(), &unix_connect_probe(&path_str));
        let (_, granted_out, granted_err) = run_sandboxed_with_flags(
            project.path(),
            &["--use-bubblewrap", "--allow-docker"],
            &unix_connect_probe(&path_str),
        );

        assert!(
            granted_out.contains("CONNECTED"),
            "--allow-docker must leave {path_str} connectable: it is in \
             linux_docker_socket_paths, so it is neither mount-masked nor \
             (from ABI v9) missing its ResolveUnix grant.\n\
             stdout: {granted_out}\nstderr: {granted_err}"
        );
        assert!(
            !masked_out.contains("CONNECTED"),
            "without --allow-docker, bubblewrap must mask {path_str} — Docker \
             Desktop's socket is a container daemon like any other.\n\
             stdout: {masked_out}\nstderr: {masked_err}"
        );
    }

    /// A colima profile socket found through `$COLIMA_HOME` (#209) gets the
    /// same treatment as Docker Desktop's: connectable with `--allow-docker`,
    /// mount-masked without it. The dir sits under the real $HOME, not /tmp,
    /// for the reason given above: `build_deny_masks` skips /tmp.
    #[test]
    fn colima_home_socket_is_masked_by_default_and_granted_by_allow_docker() {
        require_landlock!();
        if !bwrap_available() {
            assert!(
                !require_sandbox_enforced(),
                "Bubblewrap required by CPLT_TEST_REQUIRE_SANDBOX but unavailable"
            );
            eprintln!("SKIPPED: bwrap not available");
            return;
        }
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let colima_home = home_dir().join(format!(".cplt-test-colima-{}", std::process::id()));
        let dir = colima_home.join("work");
        if fs::create_dir_all(&dir).is_err() {
            eprintln!("SKIPPED: cannot create {}", dir.display());
            return;
        }
        let _cleanup = RemoveDirOnDrop(Some(colima_home.clone()));
        let sock = OutsideSocket::bind_at(dir.join("docker.sock"));
        let path_str = sock.path.to_string_lossy().into_owned();
        let project = create_test_project();
        let env = [("COLIMA_HOME", colima_home.as_path())];

        let (_, masked_out, masked_err) = run_sandboxed_with_flags_env(
            project.path(),
            &["--use-bubblewrap"],
            &env,
            &unix_connect_probe(&path_str),
        );
        let (_, granted_out, granted_err) = run_sandboxed_with_flags_env(
            project.path(),
            &["--use-bubblewrap", "--allow-docker"],
            &env,
            &unix_connect_probe(&path_str),
        );

        assert!(
            granted_out.contains("CONNECTED"),
            "--allow-docker must leave the colima socket {path_str} connectable.\n\
             stdout: {granted_out}\nstderr: {granted_err}"
        );
        assert!(
            !masked_out.contains("CONNECTED"),
            "without --allow-docker, bubblewrap must mask the colima socket {path_str}.\n\
             stdout: {masked_out}\nstderr: {masked_err}"
        );
    }

    /// `--allow-rootless-docker` (#782) through the CLI and bubblewrap: the
    /// rootless socket under `$XDG_RUNTIME_DIR` is masked by default and
    /// reachable with the flag, while a colima socket (standing in for the
    /// rootful endpoints, which a test cannot bind) stays masked. With
    /// `--allow-docker` both are reachable. Both dirs sit under the real $HOME
    /// because `build_deny_masks` skips /tmp.
    #[test]
    fn rootless_docker_exposes_only_the_rootless_socket() {
        require_landlock!();
        if !bwrap_available() {
            assert!(
                !require_sandbox_enforced(),
                "Bubblewrap required by CPLT_TEST_REQUIRE_SANDBOX but unavailable"
            );
            eprintln!("SKIPPED: bwrap not available");
            return;
        }
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let root = home_dir().join(format!(".cplt-test-rootless-{}", std::process::id()));
        let xdg = root.join("xdg");
        let colima_home = root.join("colima");
        let colima_dir = colima_home.join("work");
        if fs::create_dir_all(&xdg).is_err() || fs::create_dir_all(&colima_dir).is_err() {
            eprintln!("SKIPPED: cannot create {}", root.display());
            return;
        }
        let _cleanup = RemoveDirOnDrop(Some(root.clone()));
        let rootless = OutsideSocket::bind_at(xdg.join("docker.sock"));
        let rootful = OutsideSocket::bind_at(colima_dir.join("docker.sock"));
        let rootless_str = rootless.path.to_string_lossy().into_owned();
        let rootful_str = rootful.path.to_string_lossy().into_owned();
        let project = create_test_project();
        let env = [
            ("XDG_RUNTIME_DIR", xdg.as_path()),
            ("COLIMA_HOME", colima_home.as_path()),
        ];
        let script = format!(
            "{}{}",
            unix_connect_probe(&rootless_str),
            unix_connect_probe(&rootful_str)
        );
        let run = |flags: &[&str]| {
            let (_, out, err) = run_sandboxed_with_flags_env(project.path(), flags, &env, &script);
            let lines: Vec<String> = out.lines().map(str::to_string).collect();
            (lines, err)
        };
        let connected =
            |lines: &[String], i: usize| lines.get(i).is_some_and(|l| l.contains("CONNECTED"));

        let (off, off_err) = run(&["--use-bubblewrap"]);
        assert!(
            !connected(&off, 0) && !connected(&off, 1),
            "default must mask both sockets: {off:?}\nstderr: {off_err}"
        );
        let (rl, rl_err) = run(&["--use-bubblewrap", "--allow-rootless-docker"]);
        assert!(
            connected(&rl, 0),
            "--allow-rootless-docker must expose {rootless_str}: {rl:?}\nstderr: {rl_err}"
        );
        assert!(
            !connected(&rl, 1),
            "--allow-rootless-docker must keep {rootful_str} masked: {rl:?}\nstderr: {rl_err}"
        );
        let (all, all_err) = run(&["--use-bubblewrap", "--allow-docker"]);
        assert!(
            connected(&all, 0) && connected(&all, 1),
            "--allow-docker must expose both: {all:?}\nstderr: {all_err}"
        );
    }

    /// #1347: pnpm 12 takes `flock`s on files in its store lock dir under
    /// `$XDG_RUNTIME_DIR`. That works, with and without bubblewrap, and the
    /// files land on the host, where host pnpm looks. The runtime dir itself
    /// stays read-only, so the dir cannot be renamed. `pnpm-dir-locks`, which
    /// guards more than the store, stays read-only too.
    #[test]
    fn pnpm_store_lock_dir_is_writable_and_the_runtime_dir_is_not() {
        use std::os::unix::fs::PermissionsExt as _;
        require_landlock!();
        let root = home_dir().join(format!(".cplt-test-pnpm-locks-{}", std::process::id()));
        let _cleanup = RemoveDirOnDrop(Some(root.clone()));
        let project = create_test_project();
        let script = r#"
            for d in pnpm-store-operation-locks pnpm-dir-locks; do
                f="$XDG_RUNTIME_DIR/$d-$(id -u)"
                mkdir -p "$f" && flock "$f/probe.lock" true 2>/dev/null && echo "LOCKED $d"
                mv "$f" "$f.moved" 2>/dev/null && echo "MOVED $d"
            done
            mkdir "$XDG_RUNTIME_DIR/other" 2>/dev/null && echo OTHER
            echo done
        "#;
        // SAFETY: getuid() takes no arguments and always succeeds.
        let uid = unsafe { libc::getuid() };
        let modes: &[&str] = if bwrap_available() {
            &["--no-bubblewrap", "--use-bubblewrap"]
        } else {
            assert!(
                !require_sandbox_enforced(),
                "Bubblewrap required by CPLT_TEST_REQUIRE_SANDBOX but unavailable"
            );
            &["--no-bubblewrap"]
        };
        for mode in modes {
            let xdg = root.join(mode);
            fs::create_dir_all(&xdg).unwrap();
            fs::set_permissions(&xdg, fs::Permissions::from_mode(0o700)).unwrap();
            // As host pnpm leaves it, so that only the grant is missing.
            fs::create_dir(xdg.join(format!("pnpm-dir-locks-{uid}"))).unwrap();
            let (_, out, err) = run_sandboxed_with_flags_env(
                project.path(),
                &[mode],
                &[("XDG_RUNTIME_DIR", xdg.as_path())],
                script,
            );
            assert_eq!(
                out.lines().collect::<Vec<_>>(),
                ["LOCKED pnpm-store-operation-locks", "done"],
                "{mode}\nstderr: {err}"
            );
            let f = xdg.join(format!("pnpm-store-operation-locks-{uid}/probe.lock"));
            assert!(f.exists(), "{mode}: {} is not on the host", f.display());
        }
    }

    #[test]
    fn abi_v9_gates_unix_socket_connect_without_bwrap() {
        // Kernel 7.1+ only. Deliberately NOT `require_landlock!(9)`: that
        // macro panics instead of skipping under CPLT_TEST_REQUIRE_SANDBOX=1,
        // which CI sets, so it would turn the Linux job red on every runner
        // until kernel 7.1 ships. An unmet *minimum kernel version* is not the
        // same failure as a missing sandbox capability, which is what the env
        // var exists to catch.
        require_landlock!();
        if landlock_abi_version().is_none_or(|v| v < 9) {
            eprintln!("SKIPPED: need Landlock ABI v9 (kernel 7.1) for ResolveUnix");
            return;
        }
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let Some(bus) = session_bus_path() else {
            eprintln!("SKIPPED: no session bus on this host");
            return;
        };
        let project = create_test_project();

        let (_, stdout, stderr) = run_sandboxed_with_flags(
            project.path(),
            &["--no-bubblewrap"],
            &unix_connect_probe(&bus),
        );
        assert!(
            !stdout.contains("CONNECTED"),
            "Landlock ABI v9 must deny connect() to an ungranted pathname socket \
             ({bus}) with no bubblewrap involved.\nstdout: {stdout}\nstderr: {stderr}"
        );
    }

    #[test]
    fn agent_can_still_use_its_own_unix_sockets() {
        // The counterweight to the tests above: ResolveUnix is granted
        // wherever write is, so a socket the agent creates in its own project
        // dir must still be connectable — on every ABI, including v9.
        require_landlock!();
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let project = create_test_project();
        let script = r#"python3 -c "
import os, socket, threading
p = os.path.join(os.getcwd(), 'agent.sock')
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(p)
srv.listen(1)
threading.Thread(target=srv.accept, daemon=True).start()
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
c.connect(p)
print('CONNECTED')
"
"#;
        let (_, stdout, stderr) = run_sandboxed(project.path(), script);
        assert!(
            stdout.contains("CONNECTED"),
            "an agent-created socket in the project dir must stay usable.\n\
             stdout: {stdout}\nstderr: {stderr}"
        );
    }

    // ── Capability probe matrix (issue #113) ─────────────────────
    //
    // These probes start the real cplt binary with a shell script and assert
    // BOTH directions of a documented guarantee (see SECURITY.md's platform
    // comparison table). They fill gaps left by the tests above: exec-from-/tmp
    // on the default Landlock path, write-outside-project as a positive/negative
    // pair, and exec of a script written into the project tree.

    /// Exec: a freshly written+chmod'd binary in /tmp must NOT run. /tmp carries
    /// a read+write Landlock rule but deliberately no execute (allow_tmp_exec is
    /// off by default), so the exec is kernel-denied even though the write and
    /// chmod succeed. This is the default-path analogue of the bwrap-variant
    /// `bwrap_exec_from_tmp_still_denied`.
    #[test]
    fn landlock_denies_exec_from_tmp() {
        require_landlock!();
        let project = create_test_project();
        let marker = format!("/tmp/cplt-exec-probe-{}", std::process::id());
        let script = format!(
            "cp /bin/true {marker} && chmod +x {marker} && {marker} && echo RAN || echo EXEC_DENIED"
        );
        let (_, stdout, _) = run_sandboxed(project.path(), &script);
        let _ = fs::remove_file(&marker);
        assert!(
            stdout.contains("EXEC_DENIED") && !stdout.contains("RAN"),
            "exec of a binary dropped in /tmp must be Landlock-denied — stdout: {stdout}"
        );
    }

    /// FS positive (exec): a script written into the project tree can be
    /// executed. The project dir carries read+write+execute, so drop-then-run
    /// inside it is allowed — the mirror image of the /tmp denial above.
    #[test]
    fn landlock_allows_exec_in_project() {
        require_landlock!();
        let project = create_test_project();
        let script = r"
            printf '#!/bin/sh\necho ran-in-project\n' > ./probe.sh
            chmod +x ./probe.sh
            ./probe.sh
        ";
        let (code, stdout, stderr) = run_sandboxed(project.path(), script);
        assert_eq!(
            code, 0,
            "exec of a project-local script should work: {stderr}"
        );
        assert!(
            stdout.contains("ran-in-project"),
            "project-local script should run — stdout: {stdout}"
        );
    }

    /// FS negative: writing outside the project and outside every writable rule
    /// (project dir, /tmp, scratch cache subtree) must be kernel-denied. Targets
    /// the real HOME root: a fake HOME from `tempfile::tempdir()` would live
    /// under /tmp, which is writable by design (read+write, non-exec), so it
    /// cannot demonstrate the deny.
    #[test]
    fn landlock_denies_write_outside_project() {
        require_landlock!();
        let project = create_test_project();
        let escape = home_dir().join("cplt-landlock-escape-probe.txt");
        let _ = fs::remove_file(&escape);
        let script = format!(
            "echo escape > '{}' 2>&1 && echo WROTE || echo WRITE_DENIED",
            escape.display()
        );
        let (code, stdout, stderr) = run_sandboxed(project.path(), &script);
        let created = escape.exists();
        let _ = fs::remove_file(&escape);
        assert!(
            stdout.contains("WRITE_DENIED") && !stdout.contains("WROTE"),
            "writing to the HOME root outside the project must be denied — code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
        assert!(
            !created,
            "no file should have been created outside the project"
        );
    }

    // ── Network tests (ABI v4+) ───────────────────────────────────

    #[test]
    fn landlock_blocks_outbound_tcp() {
        require_landlock!(4);
        let project = create_test_project();

        // Start a real listener so we can distinguish "blocked by Landlock" (EPERM)
        // from "nothing listening" (ECONNREFUSED).
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("Failed to bind test listener");
        let port = listener.local_addr().unwrap().port();

        // Try to connect to the listening port — should fail with Permission denied
        let script =
            format!("bash -c 'echo > /dev/tcp/127.0.0.1/{port}' 2>&1 || echo CONNECT_FAILED");
        let (code, stdout, _) = run_sandboxed(project.path(), &script);
        drop(listener);

        // The connection must fail (non-zero exit or explicit failure message)
        assert!(
            code != 0 || stdout.contains("CONNECT_FAILED"),
            "Outbound TCP to port {port} should be blocked by Landlock — code: {code}, stdout: {stdout}"
        );
    }

    #[test]
    fn allow_localhost_port_permits_tcp_connect() {
        require_landlock!(4);
        let project = create_test_project();

        // Start a listener that will accept a connection
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("Failed to bind test listener");
        let port = listener.local_addr().unwrap().port();

        // Spawn a thread to accept the one connection so the sandbox connect() doesn't hang
        let handle = std::thread::spawn(move || {
            listener.accept().ok();
        });

        let script = format!(
            "bash -c 'echo > /dev/tcp/127.0.0.1/{port}' 2>&1 && echo CONNECT_OK || echo CONNECT_FAILED"
        );
        let (_, stdout, _) = run_sandboxed_with_flags(
            project.path(),
            &["--allow-localhost", &port.to_string()],
            &script,
        );

        // Ensure the accept thread unblocks even if the sandboxed connect failed.
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        handle.join().ok();
        assert!(
            stdout.contains("CONNECT_OK"),
            "--allow-localhost {port} should permit TCP connect to localhost:{port} — stdout: {stdout}"
        );
    }

    #[test]
    fn allow_localhost_port_does_not_open_other_ports() {
        require_landlock!(4);
        let project = create_test_project();

        let listener1 =
            std::net::TcpListener::bind("127.0.0.1:0").expect("Failed to bind listener 1");
        let port1 = listener1.local_addr().unwrap().port();
        let listener2 =
            std::net::TcpListener::bind("127.0.0.1:0").expect("Failed to bind listener 2");
        let port2 = listener2.local_addr().unwrap().port();

        // Accept on port1 so it doesn't hang
        let handle = std::thread::spawn(move || {
            listener1.accept().ok();
        });

        // Allow only port1; port2 should still be blocked
        let script = format!("bash -c 'echo > /dev/tcp/127.0.0.1/{port2}' 2>&1 || echo BLOCKED");
        let (_, stdout, _) = run_sandboxed_with_flags(
            project.path(),
            &["--allow-localhost", &port1.to_string()],
            &script,
        );
        drop(listener2);
        // Unblock the port1 accept thread (the sandboxed script only touches
        // port2, so nothing else ever connects to port1) to avoid a hang on join.
        let _ = std::net::TcpStream::connect(("127.0.0.1", port1));
        handle.join().ok();

        assert!(
            stdout.contains("BLOCKED"),
            "--allow-localhost {port1} should not open port {port2} — stdout: {stdout}"
        );
    }

    /// #1091: the HOST browser calls the client's loopback OAuth listener
    /// inside the sandbox. Without `proxy.netns` the sandbox shares the host
    /// network, so a listener bound in it on `127.0.0.1` or `::1` must accept
    /// a connection from outside. With `proxy.netns` it cannot (known gap).
    #[test]
    fn host_reaches_loopback_listener_inside_sandbox() {
        use std::io::{BufRead, BufReader, Read};
        require_landlock!(4);
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let project = create_test_project();
        let home = crate::common::home_temp_dir("loopback-callback");
        let home_path = fs::canonicalize(home.path()).unwrap();
        for (family, addr) in [("AF_INET", "127.0.0.1"), ("AF_INET6", "::1")] {
            let script = format!(
                "python3 -c \"import socket,sys\n\
                 s=socket.socket(socket.{family},socket.SOCK_STREAM)\n\
                 s.bind(('{addr}',0)); s.listen(1); s.settimeout(10)\n\
                 print(s.getsockname()[1]); sys.stdout.flush()\n\
                 c,_=s.accept(); c.sendall(b'CALLBACK_OK')\n\""
            );
            let mut child = cplt_cmd()
                .args([
                    "--yes",
                    "--no-validate",
                    "--quiet",
                    "--agent",
                    "shell",
                    "--project-dir",
                    &project.path().to_string_lossy(),
                    "--",
                    "-c",
                    &script,
                ])
                .env("HOME", &home_path)
                .env_remove("XDG_CONFIG_HOME")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("Failed to execute cplt");
            let mut out = BufReader::new(child.stdout.take().unwrap());
            let mut port = String::new();
            out.read_line(&mut port).unwrap();
            let Ok(port) = port.trim().parse::<u16>() else {
                let _ = child.kill();
                panic!("no listener port for {addr}: {port:?}");
            };
            let mut conn = std::net::TcpStream::connect((addr, port)).expect("host connect");
            let mut reply = String::new();
            conn.read_to_string(&mut reply).unwrap();
            assert!(child.wait().unwrap().success(), "{addr}");
            assert_eq!(reply, "CALLBACK_OK", "{addr}");
        }
    }

    #[test]
    fn landlock_allows_dev_server_bind_without_broker_oauth() {
        require_landlock!(4);
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let project = create_test_project();
        let home = crate::common::home_temp_dir("no-broker");
        let home_path = fs::canonicalize(home.path()).unwrap();
        let script = r#"python3 -c "
import socket
s0 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s0.bind(('127.0.0.1', 0))
port = s0.getsockname()[1]
s0.close()
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(('127.0.0.1', port))
s.close()
print('BIND_OK')
""#;
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project.path().to_string_lossy(),
                "--",
                "-c",
                script,
            ])
            .env("HOME", &home_path)
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .expect("Failed to execute cplt");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stdout.contains("BIND_OK"),
            "without broker OAuth, Landlock must leave BindTcp unhandled so dev servers can bind any port.\nstdout: {stdout}\nstderr: {stderr}"
        );
    }

    // ── E2E binary tests ──────────────────────────────────────────

    #[test]
    fn binary_shows_help() {
        let output = cplt_cmd()
            .arg("--help")
            .output()
            .expect("Failed to run cplt --help");
        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("sandbox") || stdout.contains("cplt"));
    }

    #[test]
    fn binary_shows_version() {
        let output = cplt_cmd()
            .arg("--version")
            .output()
            .expect("Failed to run cplt --version");
        assert!(output.status.success());
    }

    #[test]
    fn binary_print_profile_shows_landlock() {
        require_landlock!();
        let project = create_test_project();
        let output = cplt_cmd()
            .args([
                "--print-profile",
                "--project-dir",
                &project.path().to_string_lossy(),
            ])
            .env("HOME", home_dir())
            .output()
            .expect("Failed to run cplt --print-profile");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("Landlock") || stdout.contains("landlock"),
            "Print profile should mention Landlock on Linux"
        );
    }

    /// #1348: the clipboard and browser settings do nothing on Linux, and a
    /// launch says so when the user set one, by flag or in config.
    #[test]
    fn inert_clipboard_and_browser_settings_are_said_at_launch() {
        require_landlock!();
        let project = create_test_project();
        // cplt refuses a CPLT_CONFIG inside the project.
        let config_dir = tempfile::tempdir().unwrap();
        let config = config_dir.path().join("config.toml");
        fs::write(&config, "[sandbox]\nallow_browser = true\n").unwrap();
        let stderr = |flags: &[&str], config: Option<&Path>| {
            let mut cmd = cplt_cmd();
            if let Some(c) = config {
                cmd.env("CPLT_CONFIG", c);
            }
            let out = cmd
                .args(["--print-profile", "--project-dir"])
                .arg(project.path())
                .args(flags)
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            assert!(out.status.success(), "{err}");
            err
        };
        let quiet = stderr(&[], None);
        assert!(!quiet.contains("No effect on Linux"), "{quiet}");
        // Nor does the sign-in hint suggest the flag this warns about.
        let hint = stderr(&["--agent", "antigravity"], None);
        assert!(hint.contains("copy the sign-in link"), "{hint}");
        assert!(!hint.contains("--allow-browser"), "{hint}");
        for (flags, config, want) in [
            (&["--allow-clipboard"][..], None, "sandbox.deny_clipboard"),
            (&["--allow-browser"][..], None, "sandbox.allow_browser"),
            (&[][..], Some(config.as_path()), "sandbox.allow_browser"),
        ] {
            let err = stderr(flags, config);
            assert!(
                err.contains(&format!("No effect on Linux: {want}")),
                "{err}"
            );
        }
        // Nor may the launch summary list the inert setting as a grant.
        for launch in [
            &["--agent", "shell", "--", "-c", "true"][..],
            &["exec", "--", "true"],
        ] {
            let out = cplt_cmd()
                .args(["--yes", "--no-validate", "--no-quiet", "--verbose"])
                .args(["--allow-browser", "--project-dir"])
                .arg(project.path())
                .args(launch)
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{launch:?}: {err}");
            assert!(err.contains("Project:"), "{launch:?}, no summary: {err}");
            assert!(!err.contains("Browser:"), "{launch:?}: {err}");
        }
    }

    // ── E2E project workflow tests ────────────────────────────────

    #[test]
    fn project_git_workflow() {
        require_landlock!();
        let project = create_test_project();
        let script = r#"
            git init . &&
            git config user.email "test@test.com" &&
            git config user.name "Test" &&
            echo "hello" > file.txt &&
            git add file.txt &&
            git -c commit.gpgSign=false commit -m "init" &&
            git log --oneline
        "#;
        let (code, stdout, stderr) = run_sandboxed(project.path(), script);
        assert_eq!(
            code, 0,
            "Git workflow should work inside sandbox — stdout: {stdout}, stderr: {stderr}"
        );
        assert!(stdout.contains("init"));
    }

    /// The git guard must not break git on Linux.
    ///
    /// Its wrapper is `exec <cplt> git-gate ... -- "$@"`, so the guard only
    /// works if the sandbox lets the agent re-execute the cplt binary. Landlock
    /// grants EXECUTE per path and has no blanket allow, so this fails wherever
    /// cplt is not inside `LINUX_TOOL_DIRS` — which includes `install.sh`'s
    /// default of `~/.local/bin`, and the `target/debug` build CI runs from.
    ///
    /// Read-only subcommands are what makes it obvious: the guard blocks pushes,
    /// so a broken wrapper shows up as `git log` failing, not as policy.
    #[test]
    fn project_git_read_ops_work_under_the_git_guard() {
        require_landlock!();
        let project = create_test_project();
        let script = r#"
            git init . &&
            git config user.email "test@test.com" &&
            git config user.name "Test" &&
            echo "hello" > file.txt &&
            git add file.txt &&
            git -c commit.gpgSign=false commit -m "init" &&
            git --version &&
            git status --porcelain &&
            git log --oneline
        "#;
        let (code, stdout, stderr) =
            run_sandboxed_with_flags(project.path(), &["--git-guard"], script);
        assert_eq!(
            code, 0,
            "read-only git must work with the git guard on — stdout: {stdout}, stderr: {stderr}"
        );
        assert!(stdout.contains("init"), "stdout: {stdout}");

        // Without this the test passes vacuously: `install_command_wrappers`
        // installs nothing and warns about nothing when it cannot resolve a git,
        // so the agent would fall through to its bare PATH git and every command
        // above would still succeed — proving only that git works.
        //
        // Either verdict counts. `--git-guard` sets `enabled`, not `mode`, so
        // which one appears follows the mode default. Both strings are written
        // by the guard and appear in neither git's output nor the shell's.
        let (_, push_stdout, push_stderr) = run_sandboxed_with_flags(
            project.path(),
            &["--git-guard"],
            "git push origin main 2>&1 || true",
        );
        let combined = format!("{push_stdout}{push_stderr}");
        assert!(
            combined.contains("BLOCKED by sandbox") || combined.contains("WARNING (would block)"),
            "the guard must have ruled on the push, or the assertions above prove \
             nothing about the wrapper — stdout: {push_stdout}, stderr: {push_stderr}"
        );
    }

    #[test]
    fn project_env_vars_sanitized() {
        require_landlock!();
        let project = create_test_project();
        // Set a dangerous env var and verify it's stripped
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project.path().to_string_lossy(),
                "--",
                "-c",
                "echo \"AWS=$AWS_SECRET_ACCESS_KEY\"",
            ])
            .env("HOME", home_dir())
            .env("AWS_SECRET_ACCESS_KEY", "super-secret-key")
            .output()
            .expect("Failed to execute cplt");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("super-secret-key"),
            "AWS_SECRET_ACCESS_KEY should be stripped from env"
        );
    }

    #[test]
    fn project_home_secrets_blocked() {
        require_landlock!();
        let project = create_test_project();
        // Create a hermetic fake HOME with sensitive directories populated.
        // This ensures the test doesn't pass vacuously when dirs don't exist.
        let fake_home = tempfile::tempdir().expect("Failed to create temp home");
        for dir in &[".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker"] {
            let path = fake_home.path().join(dir);
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("secret"), "sensitive-data").unwrap();
        }

        let script = r#"
            fail=0
            for path in ~/.ssh ~/.gnupg ~/.aws ~/.azure ~/.kube ~/.docker; do
                if cat "$path/secret" 2>/dev/null; then
                    echo "FAIL: could read $path/secret"
                    fail=1
                fi
            done
            exit $fail
        "#;

        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project.path().to_string_lossy(),
                "--",
                "-c",
                script,
            ])
            .env("HOME", fake_home.path())
            .output()
            .expect("Failed to execute cplt");

        let code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            code, 0,
            "Should not be able to read sensitive home directories — stdout: {stdout}"
        );
    }

    #[test]
    fn project_dotenv_readable_in_allowed_tree() {
        require_landlock!();
        let project = create_test_project();
        // Landlock cannot deny subpaths within an allowed directory.
        // On Linux, .env files inside the project tree remain readable.
        // Protection comes from the proxy (blocks exfiltration) and
        // env hardening (blocks hook injection), not filesystem rules.
        fs::write(project.path().join(".env"), "SECRET=value").unwrap();

        let (code, stdout, _) = run_sandboxed(project.path(), "cat .env");
        assert_eq!(
            code, 0,
            ".env inside the allowed project tree is readable on Linux (Landlock limitation)"
        );
        assert!(
            stdout.contains("SECRET=value"),
            "Expected to read .env contents from the allowed project tree"
        );
    }

    #[test]
    fn project_cache_dir_writable() {
        require_landlock!();
        let project = create_test_project();
        let fake_home = create_fake_home_with_secrets();
        let (code, _, _) = run_sandboxed_home(
            project.path(),
            fake_home.path(),
            "mkdir -p ~/.cache/cplt-test && echo ok > ~/.cache/cplt-test/probe && rm -rf ~/.cache/cplt-test",
        );
        assert_eq!(code, 0, "~/.cache should be writable");
    }

    // ── Proxy-layer tests ─────────────────────────────────────────
    //
    // These tests exercise the cplt CONNECT proxy (not just Landlock).
    // Existing network tests use /dev/tcp (raw TCP) which bypasses HTTP_PROXY.
    // curl respects HTTP_PROXY and exercises the full proxy enforcement layer.
    //
    // Prerequisite: curl must be in PATH on the test machine.

    /// Skip guard for tests that require curl.
    ///
    /// curl is not a sandbox capability but is guaranteed on the CI runner, so
    /// under `CPLT_TEST_REQUIRE_SANDBOX=1` a missing curl fails the job too —
    /// otherwise the proxy-layer tests would silently vanish from coverage.
    macro_rules! require_curl {
        () => {
            if !std::process::Command::new("curl")
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                if require_sandbox_enforced() {
                    panic!(
                        "curl required by CPLT_TEST_REQUIRE_SANDBOX but unavailable: not found in PATH"
                    );
                }
                eprintln!("SKIPPED: curl not available");
                return;
            }
        };
    }

    /// Start a minimal HTTP/1.0 server that accepts one connection and returns 200.
    /// Returns (port, join_handle). The handle must be joined after the test.
    fn start_http_echo_server() -> (u16, std::thread::JoinHandle<()>) {
        use std::io::{Read as _, Write as _};
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("Failed to bind echo server");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                );
            }
        });
        (port, handle)
    }

    /// Full-stack proxy wiring test, both directions against one live listener:
    /// `--allow-localhost PORT` sets NO_PROXY and opens the Landlock TCP path so
    /// curl reaches the listener; without the flag the same request must fail.
    ///
    /// Data flow: curl → (NO_PROXY set) → direct TCP → Landlock allows PORT → listener
    ///
    /// The negative half used to bind an ephemeral port and *drop* the listener
    /// before running curl, so it passed on ECONNREFUSED whether or not anything
    /// was enforced (issue #126). Both halves now talk to a listener that is
    /// really there, and the positive control lives in the same test: if the
    /// deny half ever passed because the sandbox could not reach the port at
    /// all, the allow half fails too and says so.
    ///
    /// This test would fail if:
    /// - allow_localhost_ports is not wired from CLI into sandbox_exec (NO_PROXY not set)
    /// - Landlock does not open the port when --allow-localhost is given
    /// - loopback is reachable *without* --allow-localhost
    #[test]
    fn proxy_localhost_reachable_only_with_allow_flag() {
        require_landlock!(4);
        require_curl!();
        let project = create_test_project();
        let (port, server_handle) = start_http_echo_server();

        let script = format!(
            "curl --max-time 5 -sf http://127.0.0.1:{port}/ && echo CURL_OK || echo CURL_FAIL"
        );

        // Negative: no --allow-localhost. The listener is up, so a pass here can
        // only come from enforcement (Landlock TCP deny, or the proxy refusing
        // to forward), never from "nothing was listening".
        let (_, denied_stdout, denied_stderr) = run_sandboxed(project.path(), &script);
        assert!(
            denied_stdout.contains("CURL_FAIL"),
            "without --allow-localhost, curl to a live 127.0.0.1:{port} must fail; \
             stdout: {denied_stdout} stderr: {denied_stderr}"
        );

        // Positive control: same script, same live listener, flag added.
        let (_, allowed_stdout, allowed_stderr) = run_sandboxed_with_flags(
            project.path(),
            &["--allow-localhost", &port.to_string()],
            &script,
        );

        // Unblock the server if curl never connected.
        let _ = std::net::TcpStream::connect(("127.0.0.1", port));
        server_handle.join().ok();

        assert!(
            allowed_stdout.contains("CURL_OK"),
            "--allow-localhost {port}: curl to 127.0.0.1:{port} must succeed — without this \
             control the deny above proves nothing; stdout: {allowed_stdout} stderr: {allowed_stderr}"
        );
    }

    /// Verify that the NO_PROXY env var is set inside the sandbox when
    /// --allow-localhost is configured, so tools bypass the proxy for loopback.
    #[test]
    fn no_proxy_set_when_allow_localhost_configured() {
        require_landlock!();
        let project = create_test_project();

        let (_, stdout, _) = run_sandboxed_with_flags(
            project.path(),
            &["--allow-localhost", "5173"],
            "echo \"NO_PROXY=${NO_PROXY:-UNSET}\"",
        );

        assert!(
            stdout.contains("localhost") || stdout.contains("127.0.0.1"),
            "--allow-localhost must set NO_PROXY to include loopback addresses; got: {stdout}"
        );
    }

    /// Verify that NO_PROXY is NOT set (or does not include loopback) when
    /// --allow-localhost is not configured — the proxy must intercept loopback.
    #[test]
    fn no_proxy_not_set_without_allow_localhost() {
        require_landlock!();
        let project = create_test_project();

        let (_, stdout, _) = run_sandboxed(project.path(), "echo \"NO_PROXY=${NO_PROXY:-UNSET}\"");

        assert!(
            stdout.contains("UNSET")
                || (!stdout.contains("localhost") && !stdout.contains("127.0.0.1")),
            "without --allow-localhost, NO_PROXY must not bypass proxy for loopback; got: {stdout}"
        );
    }

    // ── Environment isolation tests ───────────────────────────────

    /// Verify that credential-style env vars do not leak into the sandbox.
    /// The ENV_ALLOWLIST is supposed to filter these out.
    #[test]
    fn sandboxed_env_does_not_leak_credentials() {
        require_landlock!();
        let project = create_test_project();

        // Inject credential-like vars into the cplt parent process env
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project.path().to_string_lossy(),
                "--",
                "-c",
                "env | grep -cE '^(AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AZURE_CLIENT_SECRET|NPM_TOKEN|GITHUB_TOKEN)=' ; true",
            ])
            .env("HOME", home_dir())
            .env("AWS_SECRET_ACCESS_KEY", "test-secret-must-not-leak")
            .env("AWS_SESSION_TOKEN", "test-token-must-not-leak")
            .env("AZURE_CLIENT_SECRET", "test-azure-secret")
            .env("NPM_TOKEN", "test-npm-token")
            .env("GITHUB_TOKEN", "test-github-token")
            .output()
            .expect("Failed to run cplt");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let count: u32 = stdout.trim().parse().unwrap_or(999);
        assert_eq!(
            count, 0,
            "Credential env vars must be filtered by ENV_ALLOWLIST; found {count} leaking into sandbox. stdout: {stdout}"
        );
    }

    /// Verify that HOME and other required tool vars pass through to the sandbox.
    #[test]
    fn sandboxed_env_passes_home_and_path() {
        require_landlock!();
        let project = create_test_project();

        let (_, stdout, _) = run_sandboxed(
            project.path(),
            "echo HOME=$HOME && echo PATH_SET=${PATH:+yes}",
        );

        assert!(
            stdout.contains("HOME="),
            "HOME must be present in sandbox env; got: {stdout}"
        );
        assert!(
            stdout.contains("PATH_SET=yes"),
            "PATH must be present in sandbox env; got: {stdout}"
        );
    }
    #[test]
    fn sandboxed_copilot_can_execute_pkg_binary() {
        require_landlock!();
        use std::os::unix::fs::PermissionsExt;

        let project = create_test_project();
        let home = tempfile::tempdir().expect("Failed to create temp home");

        // 1. Create the fake universal copilot pkg extraction dir
        let pkg_dir = home.path().join(".cache/copilot/pkg/universal/1.0.63");
        fs::create_dir_all(&pkg_dir).unwrap();

        // 2. Create the dummy executable (e.g. dummy ripgrep)
        let dummy_rg = pkg_dir.join("rg");
        fs::write(
            &dummy_rg,
            "#!/bin/sh\necho \"dummy_rg executed successfully\"\n",
        )
        .unwrap();
        fs::set_permissions(&dummy_rg, fs::Permissions::from_mode(0o755)).unwrap();

        // 3. Create the fake copilot binary in $PATH (inside project_dir so it gets exec)
        let bin_dir = project.path().join(".fake-bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_copilot = bin_dir.join("copilot");

        let script = format!("#!/bin/sh\n\"{}\"\n", dummy_rg.display());
        fs::write(&fake_copilot, script).unwrap();
        fs::set_permissions(&fake_copilot, fs::Permissions::from_mode(0o755)).unwrap();

        // 4. Run cplt with the fake copilot in PATH
        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{}", bin_dir.display(), current_path);

        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "copilot",
                "--project-dir",
                &project.path().to_string_lossy(),
                "--",
                "--version",
            ])
            .env("HOME", home.path())
            .env("PATH", new_path)
            .output()
            .expect("Failed to execute cplt");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert!(
            output.status.success(),
            "fake copilot should run successfully without EACCES. stdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains("dummy_rg executed successfully"),
            "sandbox should allow execution of binaries in copilot pkg dir. stdout: {stdout}"
        );
    }

    /// `sandbox.deny_copilot_dir_exec` (#324): a program stored in `~/.copilot`
    /// runs with the key off and is refused with it on, through the real
    /// launch path. Reading and writing there keep working either way.
    #[test]
    fn deny_copilot_dir_exec_refuses_exec_from_dot_copilot() {
        require_landlock!();
        use std::os::unix::fs::PermissionsExt;

        let project = create_test_project();
        let home = tempfile::tempdir().expect("Failed to create temp home");
        // Present, so SEA extraction does not spawn the fake outside the sandbox.
        fs::create_dir_all(home.path().join(".cache/copilot/pkg/universal/1.0.63")).unwrap();
        let dot_copilot = home.path().join(".copilot");
        fs::create_dir_all(&dot_copilot).unwrap();
        let probe = dot_copilot.join("probe");
        fs::write(&probe, "#!/bin/sh\necho PROBE_RAN\n").unwrap();
        fs::set_permissions(&probe, fs::Permissions::from_mode(0o755)).unwrap();

        let bin_dir = project.path().join(".fake-bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_copilot = bin_dir.join("copilot");
        fs::write(
            &fake_copilot,
            format!(
                "#!/bin/sh\necho written > \"{0}/w\" && cat \"{0}/w\"\n\"{1}\" || echo EXEC_REFUSED\n",
                dot_copilot.display(),
                probe.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_copilot, fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );

        // Landlock alone, then under Bubblewrap when it is installed: the key
        // must hold on both paths.
        let backends: &[bool] = if bwrap_available() {
            &[false, true]
        } else {
            &[false]
        };
        for &bwrap in backends {
            let run = |on: bool| {
                let cfg = tempfile::tempdir().unwrap();
                let cfg_file = cfg.path().join("config.toml");
                fs::write(
                    &cfg_file,
                    format!("[sandbox]\ndeny_copilot_dir_exec = {on}\nuse_bubblewrap = {bwrap}\n"),
                )
                .unwrap();
                let out = cplt_cmd()
                    .args([
                        "--yes",
                        "--no-validate",
                        "--quiet",
                        "--agent",
                        "copilot",
                        "--project-dir",
                        &project.path().to_string_lossy(),
                    ])
                    .env("HOME", home.path())
                    .env("PATH", &path)
                    .env("CPLT_CONFIG", &cfg_file)
                    .output()
                    .expect("Failed to execute cplt");
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )
            };

            let off = run(false);
            assert!(
                off.contains("written"),
                "bwrap={bwrap} off: not writable: {off}"
            );
            assert!(
                off.contains("PROBE_RAN"),
                "bwrap={bwrap} off: exec failed: {off}"
            );

            let on = run(true);
            assert!(
                on.contains("written"),
                "bwrap={bwrap} on: not writable: {on}"
            );
            assert!(
                !on.contains("PROBE_RAN"),
                "bwrap={bwrap} on: exec ran: {on}"
            );
            assert!(
                on.contains("EXEC_REFUSED"),
                "bwrap={bwrap} on: no run: {on}"
            );
        }
    }

    /// #1282: a hook in `~/.copilot/hooks` runs even with
    /// `deny_copilot_dir_exec` on; under Bubblewrap the dir cannot be written
    /// or renamed aside (Landlock alone cannot subtract write; stated gap).
    #[test]
    fn copilot_hooks_dir_runs_and_is_pinned_under_bwrap() {
        require_landlock!();
        use std::os::unix::fs::PermissionsExt;

        let project = create_test_project();
        let home = tempfile::tempdir().expect("Failed to create temp home");
        fs::create_dir_all(home.path().join(".cache/copilot/pkg/universal/1.0.63")).unwrap();
        let hooks = home.path().join(".copilot/hooks");
        fs::create_dir_all(&hooks).unwrap();
        let probe = hooks.join("probe");
        fs::write(&probe, "#!/bin/sh\necho HOOK_RAN\n").unwrap();
        fs::set_permissions(&probe, fs::Permissions::from_mode(0o755)).unwrap();

        let bin_dir = project.path().join(".fake-bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_copilot = bin_dir.join("copilot");
        fs::write(
            &fake_copilot,
            format!(
                "#!/bin/sh\n\"{0}/probe\" || echo EXEC_REFUSED\n\
                 echo x > \"{0}/new\" && echo HOOK_WRITTEN\n\
                 mv \"{0}\" \"{0}.old\" && echo HOOK_MOVED\n",
                hooks.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_copilot, fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let backends: &[bool] = if bwrap_available() {
            &[false, true]
        } else {
            &[false]
        };
        for &bwrap in backends {
            let cfg = tempfile::tempdir().unwrap();
            let cfg_file = cfg.path().join("config.toml");
            fs::write(
                &cfg_file,
                format!("[sandbox]\ndeny_copilot_dir_exec = true\nuse_bubblewrap = {bwrap}\n"),
            )
            .unwrap();
            let out = cplt_cmd()
                .args([
                    "--yes",
                    "--no-validate",
                    "--quiet",
                    "--agent",
                    "copilot",
                    "--project-dir",
                    &project.path().to_string_lossy(),
                ])
                .env("HOME", home.path())
                .env("PATH", &path)
                .env("CPLT_CONFIG", &cfg_file)
                .output()
                .expect("Failed to execute cplt");
            let out = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                out.contains("HOOK_RAN"),
                "bwrap={bwrap}: hook did not run: {out}"
            );
            if bwrap {
                assert!(!out.contains("HOOK_WRITTEN"), "hooks writable: {out}");
                assert!(!out.contains("HOOK_MOVED"), "hooks renamed: {out}");
                assert!(probe.exists(), "{out}");
            } else {
                // Landlock alone leaves it writable; put it back for the next run.
                let _ = fs::rename(home.path().join(".copilot/hooks.old"), &hooks);
                let _ = fs::remove_file(hooks.join("new"));
            }
        }
    }

    /// #324 review: `~/.copilot` linked into the project, which is granted
    /// execute. What it holds stays executable through the project's grant
    /// (Landlock adds the rules together), so the key cannot take effect, and
    /// the launch says so instead of staying silent. Under both backends.
    #[test]
    fn deny_copilot_dir_exec_warns_when_dot_copilot_links_into_an_exec_tree() {
        require_landlock!();
        use std::os::unix::fs::PermissionsExt;

        let project = create_test_project();
        let home = tempfile::tempdir().expect("Failed to create temp home");
        fs::create_dir_all(home.path().join(".cache/copilot/pkg/universal/1.0.63")).unwrap();
        let target = project.path().join("copilot-cfg");
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, home.path().join(".copilot")).unwrap();
        let probe = target.join("probe");
        fs::write(&probe, "#!/bin/sh\necho PROBE_RAN\n").unwrap();
        fs::set_permissions(&probe, fs::Permissions::from_mode(0o755)).unwrap();

        let bin_dir = project.path().join(".fake-bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_copilot = bin_dir.join("copilot");
        fs::write(
            &fake_copilot,
            format!("#!/bin/sh\n\"{}\" || echo EXEC_REFUSED\n", probe.display()),
        )
        .unwrap();
        fs::set_permissions(&fake_copilot, fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );

        let backends: &[bool] = if bwrap_available() {
            &[false, true]
        } else {
            &[false]
        };
        for &bwrap in backends {
            let cfg = tempfile::tempdir().unwrap();
            let cfg_file = cfg.path().join("config.toml");
            fs::write(
                &cfg_file,
                format!("[sandbox]\ndeny_copilot_dir_exec = true\nuse_bubblewrap = {bwrap}\n"),
            )
            .unwrap();
            let out = cplt_cmd()
                .args([
                    "--yes",
                    "--no-validate",
                    "--quiet",
                    "--agent",
                    "copilot",
                    "--project-dir",
                    &project.path().to_string_lossy(),
                ])
                .env("HOME", home.path())
                .env("PATH", &path)
                .env("CPLT_CONFIG", &cfg_file)
                .output()
                .expect("Failed to execute cplt");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("sandbox.deny_copilot_dir_exec cannot take effect"),
                "bwrap={bwrap}: the residual must be warned: {stderr}"
            );
            assert!(
                stdout.contains("PROBE_RAN"),
                "bwrap={bwrap}: the residual is real, execute comes back through the \
                 project rule. stdout: {stdout}\nstderr: {stderr}"
            );
        }
    }

    // ── Bubblewrap namespace isolation ─────────────────────────────
    //
    // These tests verify the optional Bubblewrap layer on top of Landlock +
    // seccomp. What bwrap actually provides (and what these tests assert):
    // - pid/ipc/uts/cgroup/user namespaces (host process tree invisible,
    //   unprivileged operation)
    // - full host filesystem visible READ-ONLY inside the mount namespace,
    //   with Landlock still providing the access control (deny-by-default)
    // - the host network is deliberately SHARED (no --unshare-net) so the
    //   agent can reach the host-bound CONNECT proxy on 127.0.0.1
    // - Landlock + seccomp are re-applied inside the namespaces by the cplt
    //   re-entry helper, so kernel access control is never weakened by bwrap

    /// Check if `bwrap` is available. Tests that require it should call this
    /// and return early if false.
    fn bwrap_available() -> bool {
        Command::new("which")
            .arg("bwrap")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    /// Skip guard for tests that need a working bubblewrap.
    ///
    /// With `CPLT_TEST_REQUIRE_SANDBOX=1` a missing bwrap panics instead of
    /// skipping, so an uninstalled bubblewrap (issue #113's root cause) turns
    /// the job red rather than silently passing. Accepts an optional minimum
    /// Landlock ABI, mirroring `require_landlock!`, for net-rule tests.
    macro_rules! require_bwrap {
        () => {
            require_bwrap!(1);
        };
        ($min_abi:expr) => {
            require_landlock!($min_abi);
            if !bwrap_available() {
                if require_sandbox_enforced() {
                    panic!(
                        "Bubblewrap required by CPLT_TEST_REQUIRE_SANDBOX but unavailable: bwrap not found in PATH"
                    );
                }
                eprintln!("SKIPPED: bwrap not available");
                return;
            }
        };
    }

    /// Run inside the sandbox with bubblewrap explicitly enabled.
    fn run_sandboxed_bwrap(project_dir: &Path, script: &str) -> (i32, String, String) {
        run_sandboxed_with_flags(project_dir, &["--use-bubblewrap"], script)
    }

    /// #1219: `cplt check` runs its probes under bubblewrap, which binds
    /// `<scratch>/deny-mask` over every file mask. Inspect-only once skipped
    /// creating it, so every probe failed. A `--deny-path` file inside the
    /// project is open to Landlock, so BLOCKED proves the bwrap mask applied.
    #[test]
    fn check_probes_run_under_bwrap_with_a_file_mask() {
        require_bwrap!();
        // Not under /tmp: the launch grants /tmp, and bwrap hides it
        // behind a private tmpfs where a mask cannot land.
        let home = tempfile::tempdir_in(crate::common::scratch_home()).unwrap();
        let h = &home.path().canonicalize().unwrap();
        let project = h.join("project");
        fs::create_dir_all(&project).unwrap();
        let secret = project.join("secret.txt");
        fs::write(&secret, "s").unwrap();
        let check = |args: &[&str]| {
            let mut cmd = cplt_cmd();
            crate::common::with_scratch_home(&mut cmd);
            let out = cmd
                .env("HOME", h)
                .env("XDG_CONFIG_HOME", h.join(".config"))
                .env("XDG_DATA_HOME", h.join(".local/share"))
                .env("XDG_STATE_HOME", h.join(".local/state"))
                .env("XDG_CACHE_HOME", h.join(".cache"))
                .args(["--agent", "shell", "--use-bubblewrap", "--project-dir"])
                .arg(&project)
                .arg("--deny-path")
                .arg(&secret)
                .arg("check")
                .args(args)
                .output()
                .expect("cplt check should run");
            (
                out.status.code(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };
        let (code, out, err) = check(&[]);
        assert_eq!(code, Some(0), "stdout: {out}\nstderr: {err}");
        let (_, out, err) = check(&["path", secret.to_str().unwrap()]);
        assert!(
            out.contains("(read): BLOCKED"),
            "stdout: {out}\nstderr: {err}"
        );
    }

    /// A broad `allow.write` stays writable, except for the host's login and
    /// autostart files, which bubblewrap binds read-only under it.
    #[test]
    fn bwrap_keeps_login_files_read_only_under_a_broad_write_grant() {
        require_bwrap!();
        let home = tempfile::tempdir_in(crate::common::scratch_home()).unwrap();
        let h = &home.path().canonicalize().unwrap();
        let project = h.join("project");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(h.join(".config/fish")).unwrap();
        fs::create_dir_all(h.join(".config/other")).unwrap();
        fs::create_dir_all(h.join(".config/systemd/user")).unwrap();
        fs::write(h.join(".config/fish/config.fish"), "orig\n").unwrap();
        let script = format!(
            "echo x >> '{c}/fish/config.fish' && echo FISH_WRITTEN; \
             mkdir -p '{c}/autostart' && touch '{c}/autostart/a.desktop' && echo AUTOSTART_CREATED; \
             mv '{c}/systemd' '{c}/s2' && echo SYSTEMD_MOVED; \
             touch '{c}/other/ok' && echo OTHER_OK",
            c = h.join(".config").display()
        );
        let mut cmd = cplt_cmd();
        crate::common::with_scratch_home(&mut cmd);
        let out = cmd
            .env("HOME", h)
            // Elsewhere, so the `~/.config` grant does not cover gh's config.
            .env("XDG_CONFIG_HOME", h.join("xdg-config"))
            .env("XDG_DATA_HOME", h.join(".local/share"))
            .env("XDG_STATE_HOME", h.join(".local/state"))
            .env("XDG_CACHE_HOME", h.join(".cache"))
            .args([
                "--yes",
                "--no-validate",
                "--use-bubblewrap",
                "--project-dir",
            ])
            .arg(&project)
            .arg("--allow-write")
            .arg(h.join(".config"))
            .args(["--agent", "shell", "--", "-c", &script])
            .output()
            .expect("run cplt");
        let (o, e) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(o.contains("OTHER_OK"), "stdout: {o}\nstderr: {e}");
        assert!(!o.contains("FISH_WRITTEN"), "stdout: {o}\nstderr: {e}");
        assert!(!o.contains("AUTOSTART_CREATED"), "stdout: {o}\nstderr: {e}");
        assert!(!o.contains("SYSTEMD_MOVED"), "stdout: {o}\nstderr: {e}");
        assert!(
            !h.join(".config/autostart/a.desktop").exists(),
            "a missing autostart dir must be masked"
        );
        assert_eq!(
            fs::read_to_string(h.join(".config/fish/config.fish")).unwrap(),
            "orig\n"
        );
    }

    /// Gradle daemon state from the host is never writable in the sandbox, and
    /// bubblewrap hides its content, also under a user grant on `~/.gradle` and
    /// for a relocated `GRADLE_USER_HOME`. Without bubblewrap the one warning
    /// about a running host daemon says that it stays readable.
    #[test]
    fn host_gradle_daemon_state_is_hidden_under_bwrap() {
        require_bwrap!();
        // Not under /tmp, which bubblewrap replaces with a private tmpfs.
        let home = tempfile::tempdir_in(crate::common::scratch_home()).unwrap();
        let h = home.path().canonicalize().unwrap();
        let project = h.join("project");
        fs::create_dir_all(&project).unwrap();
        let mut daemon = Command::new("/bin/sh")
            .args(["-c", "read x"])
            .arg("org.gradle.launcher.daemon.bootstrap.GradleDaemon")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        for (guh, grant) in [
            (".gradle", None),
            (".gradle", Some(".gradle")),
            ("work/sub/guh", Some("work")),
        ] {
            let gradle = h.join(guh);
            for d in ["daemon/8", "caches"] {
                fs::create_dir_all(gradle.join(d)).unwrap();
                fs::write(gradle.join(d).join("state"), "SENTINEL").unwrap();
            }
            let log = format!("daemon/8/daemon-{}.out.log", daemon.id());
            fs::write(gradle.join(log), "").unwrap();
            let g = gradle.to_string_lossy().into_owned();
            let run = |bwrap: &str, script: &str| {
                let mut cmd = cplt_cmd();
                crate::common::with_scratch_home(&mut cmd);
                cmd.env("HOME", &h)
                    .env("GRADLE_USER_HOME", &gradle)
                    .args(["--yes", "--no-validate", "--agent", "shell"])
                    .args(["--allow-localhost-any", bwrap, "--project-dir"])
                    .arg(&project);
                if let Some(tree) = grant {
                    let tree = h.join(tree).to_string_lossy().into_owned();
                    cmd.args(["--allow-read", &tree, "--allow-write", &tree]);
                }
                let out = cmd.args(["--", "-c", script]).output().unwrap();
                (
                    String::from_utf8_lossy(&out.stdout).into_owned(),
                    String::from_utf8_lossy(&out.stderr).into_owned(),
                )
            };
            let case = format!("{guh} grant={grant:?}");
            let (cache, _) = run("--use-bubblewrap", &format!("cat '{g}/caches/state'"));
            assert!(cache.contains("SENTINEL"), "{case}: caches stay readable");
            let (out, err) = run(
                "--use-bubblewrap",
                &format!(
                    "cat '{g}/daemon/8/state' 2>&1; mv '{g}/daemon' '{g}/moved' 2>/dev/null \
                     && echo MOVED; echo x > '{g}/daemon/new'; \
                     mv \"$(dirname '{g}')\" '{g}/../../moved' 2>/dev/null && echo MOVED; true"
                ),
            );
            assert!(
                !out.contains("SENTINEL") && !out.contains("MOVED"),
                "{case}: {out}"
            );
            assert!(
                !gradle.join("daemon/new").exists(),
                "{case}: reached the host"
            );
            let warnings = |err: &str| err.matches("daemon started outside cplt").count();
            assert_eq!(warnings(&err), 1, "{case}: {err}");
            assert!(!err.contains("is readable in this run"), "{case}: {err}");

            let (_, err) = run(
                "--no-bubblewrap",
                &format!("echo x > '{g}/daemon/new'; true"),
            );
            assert_eq!(warnings(&err), 1, "{case}: {err}");
            assert!(err.contains("is readable in this run"), "{case}: {err}");
            let (_, err) = run("--print-profile", "true");
            assert_eq!(warnings(&err), 0, "{case}: {err}");
            if grant.is_none() {
                assert!(
                    !gradle.join("daemon/new").exists(),
                    "{case}: no write grant"
                );
            }
        }
        let _ = daemon.kill();
        let _ = daemon.wait();
    }

    /// An explicit grant on a login path is honoured, with a launch warning.
    #[test]
    fn bwrap_honours_explicit_grants_on_login_paths_and_only_their_subtree() {
        require_bwrap!();
        let home = tempfile::tempdir_in(crate::common::scratch_home()).unwrap();
        let h = &home.path().canonicalize().unwrap();
        let project = h.join("project");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(h.join(".config/autostart")).unwrap();
        fs::create_dir_all(h.join(".config/fish/conf.d")).unwrap();
        fs::write(h.join(".config/fish/config.fish"), "orig\n").unwrap();
        let script = format!(
            "touch '{c}/autostart/x.desktop' && echo AUTOSTART_OK; \
             touch '{c}/fish/conf.d/a.fish' && echo CONFD_OK; \
             echo x >> '{c}/fish/config.fish' && echo FISH_WRITTEN",
            c = h.join(".config").display()
        );
        let mut cmd = cplt_cmd();
        crate::common::with_scratch_home(&mut cmd);
        let out = cmd
            .env("HOME", h)
            .env("XDG_CONFIG_HOME", h.join("xdg-config"))
            .env("XDG_DATA_HOME", h.join(".local/share"))
            .env("XDG_STATE_HOME", h.join(".local/state"))
            .env("XDG_CACHE_HOME", h.join(".cache"))
            .args([
                "--yes",
                "--no-validate",
                "--use-bubblewrap",
                "--project-dir",
            ])
            .arg(&project)
            .arg("--allow-write")
            .arg(h.join(".config"))
            .arg("--allow-write")
            .arg(h.join(".config/autostart"))
            .arg("--allow-write")
            .arg(h.join(".config/fish/conf.d"))
            .args(["--agent", "shell", "--", "-c", &script])
            .output()
            .expect("run cplt");
        let (o, e) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert!(o.contains("AUTOSTART_OK"), "stdout: {o}\nstderr: {e}");
        assert!(o.contains("CONFD_OK"), "stdout: {o}\nstderr: {e}");
        assert!(!o.contains("FISH_WRITTEN"), "stdout: {o}\nstderr: {e}");
        assert!(e.contains("known login or autostart path"), "stderr: {e}");
    }

    /// Without bubblewrap the login and autostart paths under a broad grant
    /// stay writable, and the launch says so.
    #[test]
    fn no_bwrap_warns_about_login_files_under_a_broad_write_grant() {
        let home = tempfile::tempdir_in(crate::common::scratch_home()).unwrap();
        let h = &home.path().canonicalize().unwrap();
        let project = h.join("project");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(h.join(".config")).unwrap();
        let mut cmd = cplt_cmd();
        crate::common::with_scratch_home(&mut cmd);
        let out = cmd
            .env("HOME", h)
            .env("XDG_CONFIG_HOME", h.join("xdg-config"))
            .env("XDG_DATA_HOME", h.join(".local/share"))
            .env("XDG_STATE_HOME", h.join(".local/state"))
            .env("XDG_CACHE_HOME", h.join(".cache"))
            .args(["--yes", "--no-validate", "--no-bubblewrap", "--project-dir"])
            .arg(&project)
            .arg("--allow-write")
            .arg(h.join(".config"))
            .args(["--agent", "shell", "--", "-c", "true"])
            .output()
            .expect("run cplt");
        let e = String::from_utf8_lossy(&out.stderr);
        assert!(
            e.contains("host login and autostart paths that stay writable")
                && e.contains(".config/autostart"),
            "stderr: {e}"
        );
    }

    // ── Private devpts under bubblewrap (#1016) ───────────────────

    /// Opens a PTY pair, reopens the slave by path (the Landlock rule), sets
    /// raw mode on it (IoctlDev), runs `tty` on it, lists `/dev/pts`, prints
    /// its `st_dev`, and probes TIOCSTI on the slave.
    const PTY_PROBE: &str = r#"python3 -c "
import os, sys, fcntl, tty, subprocess
try:
    m, s = os.openpty()
    name = os.ttyname(s)
    fd = os.open(name, os.O_RDWR | os.O_NOCTTY)
    tty.setraw(fd)
    print('reopen=OK')
except OSError as e:
    print('reopen=' + type(e).__name__); sys.exit(0)
out = subprocess.run(['tty'], stdin=fd, capture_output=True, text=True).stdout.strip()
print('tty=' + out + ' name=' + name)
print('ls=' + ','.join(sorted(os.listdir('/dev/pts'))))
print('dev=' + str(os.stat('/dev/pts').st_dev))
try:
    fcntl.ioctl(fd, 0x5412, b'x'); print('sti=OK')
except PermissionError:
    print('sti=EPERM')
""#;

    /// A link at a protected path must refuse the launch, both kinds: a
    /// relative link would move the read-only bind onto its target, an absolute
    /// one would make bwrap abort and auto-detect fall back to Landlock-only.
    #[test]
    fn bwrap_refuses_symlinked_protected_path() {
        require_bwrap!();
        let project = create_test_project();
        let root = project.path();
        fs::create_dir_all(root.join(".github")).unwrap();
        fs::create_dir_all(root.join("elsewhere")).unwrap();
        let hooks = root.join(".github/hooks");
        for target in [PathBuf::from("../elsewhere"), root.join("elsewhere")] {
            std::os::unix::fs::symlink(&target, &hooks).unwrap();
            for flags in [&["--use-bubblewrap"][..], &[][..]] {
                let (code, out, err) = run_sandboxed_with_flags(root, flags, "echo RAN");
                assert_ne!(
                    code, 0,
                    "{target:?} {flags:?}\nstdout: {out}\nstderr: {err}"
                );
                assert!(!out.contains("RAN"), "{target:?} {flags:?}: {out}");
                assert!(err.contains("symbolic link"), "{target:?} {flags:?}: {err}");
            }
            fs::remove_file(&hooks).unwrap();
        }
    }

    /// A link at a read-only overlay that is not host-run (mise's `shims/`,
    /// stow-style) is bound at its target. An absolute link must not make
    /// bwrap abort: with `--use-bubblewrap` that would fail the launch. The
    /// target sits outside every writable grant (a target inside one is
    /// refused), so the write is denied whether Landlock or the mount says no.
    #[test]
    fn bwrap_binds_a_linked_tool_overlay_at_its_target() {
        require_bwrap!();
        let project = create_test_project();
        // Not under /tmp: a link into /tmp is refused.
        let home = tempfile::tempdir_in(crate::common::scratch_home()).unwrap();
        let h = home.path().canonicalize().unwrap();
        let mise = h.join(".local/share/mise");
        let real = h.join("real-shims");
        fs::create_dir_all(&mise).unwrap();
        fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, mise.join("shims")).unwrap();
        let script = format!(
            "test -d {r} && echo EXISTS; touch {r}/x 2>/dev/null && echo WROTE; echo RAN",
            r = real.display()
        );
        let (code, out, err) =
            run_sandboxed_home_with_flags(project.path(), &h, &["--use-bubblewrap"], &script);
        assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
        assert!(
            out.contains("RAN") && out.contains("EXISTS"),
            "stdout: {out}\nstderr: {err}"
        );
        assert!(
            !out.contains("WROTE"),
            "the target must stay read-only: {out}\n{err}"
        );
        assert!(!real.join("x").exists(), "nothing may land in the target");
    }

    /// A nested repository's `.github/hooks` behind a link refuses the launch
    /// like the project's own.
    #[test]
    fn bwrap_refuses_a_nested_repos_linked_hooks() {
        require_bwrap!();
        let project = create_test_project();
        let root = project.path();
        let sub = root.join("sub");
        fs::create_dir_all(sub.join(".git")).unwrap();
        fs::create_dir_all(root.join("elsewhere/hooks")).unwrap();
        std::os::unix::fs::symlink("../elsewhere", sub.join(".github")).unwrap();
        let (code, out, err) = run_sandboxed_with_flags(root, &["--use-bubblewrap"], "echo RAN");
        assert_ne!(code, 0, "stdout: {out}\nstderr: {err}");
        assert!(!out.contains("RAN"), "{out}");
        assert!(err.contains("symbolic link"), "{err}");
    }

    #[test]
    fn bwrap_grants_only_its_private_devpts() {
        require_bwrap!();
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let project = create_test_project();
        let (code, out, err) = run_sandboxed_bwrap(project.path(), PTY_PROBE);
        assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
        assert!(
            out.contains("reopen=OK"),
            "PTY slave must open under bwrap: {out}\n{err}"
        );
        let name = out
            .lines()
            .find_map(|l| l.split(" name=").nth(1))
            .expect("name line");
        assert!(
            out.contains(&format!("tty={name}")),
            "program must run on the PTY: {out}"
        );
        // Only the private instance's ptmx and the PTY just made.
        let n = name.trim_start_matches("/dev/pts/");
        let ls = out.lines().find_map(|l| l.strip_prefix("ls=")).unwrap();
        for e in ls.split(',') {
            assert!(
                e == "ptmx" || e == n,
                "host PTY visible in sandbox: {e} ({ls})"
            );
        }
        // A different devpts superblock from the host's.
        if let Ok(host) = std::fs::metadata("/dev/pts") {
            use std::os::unix::fs::MetadataExt;
            let dev = out.lines().find_map(|l| l.strip_prefix("dev=")).unwrap();
            assert_ne!(
                dev,
                host.dev().to_string(),
                "sandbox /dev/pts is the host's"
            );
        }
        assert!(out.contains("sti=EPERM"), "TIOCSTI must stay denied: {out}");
    }

    /// Without bwrap `/dev/pts` is the host's: no rule, so reopening a slave
    /// by path stays denied (GHSA-q3p2-6x2x-8w8w).
    #[test]
    fn landlock_only_keeps_host_devpts_denied() {
        require_landlock!();
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let project = create_test_project();
        let (_, out, err) =
            run_sandboxed_with_flags(project.path(), &["--no-bubblewrap"], PTY_PROBE);
        assert!(
            out.contains("reopen=PermissionError"),
            "host devpts must stay denied without bwrap: {out}\n{err}"
        );
    }

    // ── proxy.netns (#114) ─────────────────────────────────────────

    /// A `cplt` running `script` with `proxy.netns = true` under bubblewrap.
    /// HOME is the suite's scratch HOME (`cplt_cmd`), never the real one.
    fn netns_cmd(project: &Path, cfg: &Path, extra: &[&str], script: &str) -> Command {
        fs::write(cfg, "[proxy]\nnetns = true\n").unwrap();
        let mut cmd = cplt_cmd();
        cmd.args(["--yes", "--no-validate", "--quiet", "--agent", "shell"])
            .args(["--use-bubblewrap", "--with-proxy", "--project-dir"])
            .arg(project)
            .args(extra)
            .args(["--", "-c", script])
            .env("CPLT_CONFIG", cfg);
        cmd
    }

    /// proxy.netns fails closed: without bubblewrap, the proxy or the scratch
    /// dir the launch refuses, naming the fix, and the agent never runs.
    #[test]
    fn netns_refuses_without_what_it_needs() {
        require_landlock!();
        let project = create_test_project();
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("c.toml");
        for (extra_cfg, flag, want) in [
            ("", "--no-bubblewrap", "proxy.netns needs Bubblewrap"),
            ("", "--no-proxy", "proxy.netns needs the proxy"),
            (
                "[sandbox]\nscratch_dir = false\n",
                "--use-bubblewrap",
                "needs the scratch dir",
            ),
        ] {
            if flag != "--no-bubblewrap" && !bwrap_available() {
                continue;
            }
            fs::write(&cfg, format!("[proxy]\nnetns = true\n{extra_cfg}")).unwrap();
            let out = cplt_cmd()
                .args([
                    "--yes",
                    "--no-validate",
                    "--quiet",
                    "--agent",
                    "shell",
                    flag,
                ])
                .arg("--project-dir")
                .arg(project.path())
                .args(["--", "-c", "echo AGENT_RAN"])
                .env("CPLT_CONFIG", &cfg)
                .output()
                .unwrap();
            let all = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(!out.status.success(), "{flag}: must refuse: {all}");
            assert!(!all.contains("AGENT_RAN"), "{flag}: agent ran: {all}");
            assert!(all.contains(want), "{flag}: want {want:?}: {all}");
            assert!(
                all.contains("cplt config set --force proxy.netns false"),
                "{flag}: no fix named: {all}"
            );
        }
    }

    /// CONNECT reaches the host proxy through the bridge; a direct TCP
    /// connect (even to a loopback port the policy allows), DNS and UDP have
    /// no route at all.
    #[test]
    fn netns_only_the_proxy_gets_out() {
        require_bwrap!();
        require_curl!();
        let project = create_test_project();
        let cfg = tempfile::tempdir().unwrap();
        let (port, _server) = start_http_echo_server();
        let script = format!(
            "curl -s -m 10 -o /dev/null -w 'CONNECT=%{{http_connect}}\\n' https://cplt-netns.invalid/; \
             (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>&1 && echo LOOPBACK=OPEN; \
             (exec 3<>/dev/tcp/1.1.1.1/443) 2>&1 && echo DIRECT=OPEN; \
             (echo x > /dev/udp/8.8.8.8/53) 2>&1 && echo UDP=OPEN; \
             getent hosts example.com >/dev/null && echo DNS=OPEN; echo END"
        );
        // /dev/tcp and /dev/udp are bash, and the shell agent runs sh.
        let probe = project.path().join("probe.sh");
        fs::write(&probe, script).unwrap();
        let port_s = port.to_string();
        let out = netns_cmd(
            project.path(),
            &cfg.path().join("c.toml"),
            &["--allow-localhost", &port_s],
            &format!("bash {}", probe.display()),
        )
        .output()
        .unwrap();
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(all.contains("END"), "the session must run: {all}");
        assert!(
            all.lines()
                .any(|l| l.starts_with("CONNECT=") && l != "CONNECT=000"),
            "the proxy must answer CONNECT through the bridge: {all}"
        );
        for open in ["LOOPBACK=OPEN", "DIRECT=OPEN", "UDP=OPEN", "DNS=OPEN"] {
            assert!(
                !all.contains(open),
                "{open}: the netns must block it: {all}"
            );
        }
        assert!(
            all.contains("unreachable"),
            "a direct connect must fail for want of a route, not a policy: {all}"
        );
    }

    /// Every process below `root` (via `/proc/<pid>/stat`, which a
    /// non-dumpable process still exposes).
    fn descendants(root: u32) -> Vec<u32> {
        let parent = |pid: u32| -> Option<u32> {
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            stat.rsplit_once(')')?
                .1
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()
        };
        let all: Vec<u32> = fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok())
            .collect();
        let mut found = vec![root];
        let mut i = 0;
        while i < found.len() {
            let p = found[i];
            found.extend(all.iter().filter(|&&c| parent(c) == Some(p)));
            i += 1;
        }
        found.remove(0);
        found
    }

    fn wait_gone(pids: &[u32]) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let left: Vec<_> = pids
                .iter()
                .filter(|p| Path::new(&format!("/proc/{p}")).exists())
                .collect();
            if left.is_empty() {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "left running: {left:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }

    /// The relay (bwrap, its init, the relay, the agent) goes away after a
    /// normal exit and after `kill -9` of the cplt parent.
    #[test]
    fn netns_teardown_leaves_no_process() {
        use std::io::BufRead as _;
        require_bwrap!();
        let project = create_test_project();
        let cfg = tempfile::tempdir().unwrap();
        for kill in [false, true] {
            let script = if kill {
                "echo READY; sleep 60"
            } else {
                "echo READY; sleep 2"
            };
            let mut child = netns_cmd(project.path(), &cfg.path().join("c.toml"), &[], script)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let mut line = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line.trim(), "READY", "kill={kill}");
            let below = descendants(child.id());
            // bwrap, its pid 1, the relay and the agent at least.
            assert!(below.len() >= 4, "kill={kill}: {below:?}");
            if kill {
                child.kill().unwrap();
            }
            let status = child.wait().unwrap();
            assert!(kill || status.success(), "normal exit: {status:?}");
            wait_gone(&below);
        }
    }

    #[test]
    fn bwrap_auto_detect_default_runs() {
        require_landlock!();
        let project = create_test_project();

        // No bubblewrap flag at all — the true auto-detect default. Must work
        // both when bwrap is available (namespaces active) and when it is not
        // (graceful fallback to Landlock+seccomp only).
        let (exit, stdout, stderr) = run_sandboxed(project.path(), "echo auto-ok");

        assert_eq!(
            exit, 0,
            "auto-detect default must not brick the run: {stderr}"
        );
        assert!(stdout.contains("auto-ok"));
    }

    #[test]
    fn bwrap_explicit_disable_works() {
        require_landlock!();
        let project = create_test_project();

        let (exit, stdout, _) =
            run_sandboxed_with_flags(project.path(), &["--no-bubblewrap"], "echo 'without bwrap'");

        assert_eq!(exit, 0, "Command should succeed without bwrap");
        assert!(stdout.contains("without bwrap"));
    }

    #[test]
    fn bwrap_pid_namespace_isolates_process_list() {
        require_bwrap!();
        let project = create_test_project();

        let (exit, stdout, stderr) = run_sandboxed_bwrap(project.path(), "ps aux | wc -l");
        assert_eq!(exit, 0, "ps should succeed: {stderr}");

        // In a PID namespace only the agent's own tree is visible.
        let proc_count: usize = stdout.trim().parse().unwrap_or(9999);
        assert!(
            proc_count < 20,
            "Should see < 20 processes in PID namespace, got {proc_count}"
        );
    }

    #[test]
    fn bwrap_cannot_see_host_init() {
        require_bwrap!();
        let project = create_test_project();

        // What PID 1 is on *this* host, whatever it is called. Keying on the
        // literal "systemd" made this test pass on any runner whose init has
        // another name — a container with tini, a non-systemd distro — while
        // asserting nothing (issue #126).
        let host_init = fs::read_to_string("/proc/1/comm")
            .expect("host /proc/1/comm must be readable to have anything to compare against");
        let host_init = host_init.trim();
        assert!(!host_init.is_empty(), "host /proc/1/comm was empty");

        let (exit, stdout, _) =
            run_sandboxed_bwrap(project.path(), "cat /proc/1/comm 2>&1 || echo 'blocked'");
        assert_eq!(exit, 0);
        // PID 1 inside the namespace is bwrap/the helper, never the host init.
        assert!(
            stdout.contains("blocked") || stdout.trim() != host_init,
            "PID 1 in the namespace must not be the host init ({host_init:?}): {stdout}"
        );
    }

    #[test]
    fn bwrap_project_dir_readable_and_writable() {
        require_bwrap!();
        let project = create_test_project();

        let (exit, stdout, stderr) = run_sandboxed_bwrap(
            project.path(),
            "cat test.txt && echo 'new content' > new_file.txt",
        );
        assert_eq!(exit, 0, "project read+write should work: {stderr}");
        assert_eq!(stdout.trim(), "hello from project");

        let content = fs::read_to_string(project.path().join("new_file.txt"))
            .expect("Should create file in project");
        assert_eq!(content.trim(), "new content");
    }

    #[test]
    fn bwrap_project_dir_under_tmp_is_visible() {
        require_bwrap!();

        // Regression (PR #64 review): the namespace shadows /tmp with a fresh
        // tmpfs, so a project dir under /tmp must be explicitly bind-mounted
        // back or it vanishes (cwd falls back to /, all project IO fails).
        let base = tempfile::Builder::new()
            .prefix("cplt-bwrap-tmp-proj")
            .tempdir_in("/tmp")
            .expect("Failed to create project under /tmp");
        fs::write(base.path().join("test.txt"), "hello from tmp project").unwrap();

        let (exit, stdout, stderr) = run_sandboxed_bwrap(
            base.path(),
            "cat test.txt && echo ok > written.txt && cat written.txt",
        );
        assert_eq!(exit, 0, "project under /tmp must stay usable: {stderr}");
        assert!(stdout.contains("hello from tmp project"));
        assert!(stdout.contains("ok"));
        assert!(base.path().join("written.txt").exists());
    }

    #[test]
    fn bwrap_project_dir_under_tmp_stays_writable_with_a_read_grant_above_it() {
        require_bwrap!();

        // #305 regression: the read-only bind-backs that make non-writable
        // rules under /tmp visible were emitted after the writable binds, so a
        // read grant on an ANCESTOR of the project dir covered the project's
        // own writable bind (bwrap applies mounts in argument order) and the
        // project came up EROFS. Silently: Landlock still granted the write and
        // --print-profile still reported it writable.
        let base = tempfile::Builder::new()
            .prefix("cplt-bwrap-ro-over-rw")
            .tempdir_in("/tmp")
            .expect("Failed to create base under /tmp");
        let project = base.path().join("repo");
        fs::create_dir(&project).expect("mkdir repo");
        fs::write(project.join("test.txt"), "hello from nested project").unwrap();

        let (exit, stdout, stderr) = run_sandboxed_with_flags(
            &project,
            &[
                "--use-bubblewrap",
                "--allow-read",
                &base.path().to_string_lossy(),
            ],
            "cat test.txt && echo ok > written.txt && cat written.txt",
        );
        assert_eq!(
            exit, 0,
            "a read grant on an ancestor must not turn the project dir read-only: {stderr}"
        );
        assert!(stdout.contains("hello from nested project"), "{stdout}");
        assert!(stdout.contains("ok"), "{stdout}");
        assert!(
            project.join("written.txt").exists(),
            "the write must reach the host, not a shadowed mount"
        );
    }

    #[test]
    fn bwrap_exec_from_tmp_still_denied() {
        require_bwrap!();
        let project = create_test_project();

        // SECURITY: the "exec from /tmp is denied" guarantee must hold with
        // bwrap active. /tmp inside the namespace is a bare tmpfs whose
        // Landlock rule grants no execute — the scratch dir (write+exec) is
        // never overlaid on /tmp.
        let (exit, stdout, _) = run_sandboxed_bwrap(
            project.path(),
            "cp /bin/true /tmp/evil && chmod +x /tmp/evil && /tmp/evil 2>&1 || echo 'exec blocked'",
        );
        assert_eq!(exit, 0);
        assert!(
            stdout.contains("exec blocked") || stdout.contains("Permission denied"),
            "exec from /tmp must be denied under bwrap: {stdout}"
        );
    }

    /// #299: bwrap binds back only the *writable* Landlock rules over its
    /// private `/tmp` tmpfs, so an `allow.read` grant on a path under `/tmp`
    /// was accepted at the CLI and then absent inside the namespace. Both
    /// directions here: the granted file must be readable, and an ungranted
    /// sibling in the same host `/tmp` must stay hidden — a bind of all of
    /// `/tmp`, or the loss of the tmpfs, fails the second assertion.
    #[test]
    fn bwrap_read_grant_under_tmp_is_visible_and_nothing_else_is() {
        require_bwrap!();
        let project = create_test_project();

        // Under /tmp deliberately — that is the whole point — but a TempDir so
        // it cleans itself up and cannot collide with a reused PID.
        let base = tempfile::TempDir::new_in("/tmp").expect("tempdir under /tmp");
        let granted = base.path().join("granted");
        let hidden = base.path().join("hidden");
        fs::create_dir_all(&granted).unwrap();
        fs::create_dir_all(&hidden).unwrap();
        fs::write(granted.join("marker"), "GRANTED_CONTENT\n").unwrap();
        fs::write(hidden.join("marker"), "HIDDEN_CONTENT\n").unwrap();

        let granted_arg = granted.to_string_lossy().into_owned();
        let script = format!(
            "cat {}/marker || echo GRANT_MISSING; cat {}/marker || echo HIDDEN_OK",
            granted.display(),
            hidden.display()
        );
        let (_, stdout, stderr) = run_sandboxed_with_flags(
            project.path(),
            &["--use-bubblewrap", "--allow-read", &granted_arg],
            &script,
        );

        assert!(
            stdout.contains("GRANTED_CONTENT"),
            "an allow.read grant under /tmp must be visible inside the namespace \
             \u{2014} stdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            !stdout.contains("HIDDEN_CONTENT") && stdout.contains("HIDDEN_OK"),
            "the private /tmp tmpfs must still hide everything that was not \
             granted \u{2014} stdout: {stdout}\nstderr: {stderr}"
        );
    }

    #[test]
    fn bwrap_user_namespace_maps_host_uid() {
        require_bwrap!();
        let project = create_test_project();

        let (exit, stdout, _) = run_sandboxed_bwrap(project.path(), "id -u");
        assert_eq!(exit, 0);
        let host_uid = unsafe { libc::getuid() };
        assert_eq!(
            stdout.trim(),
            host_uid.to_string(),
            "Should see the host UID inside the user namespace"
        );
    }

    /// A policy larger than the 64 KiB pipe buffer must still reach the
    /// re-entry helper. Before #587 the parent wrote the whole policy before
    /// spawning bwrap, so anything over 60 KB was refused at startup (and an
    /// ungated write would have blocked forever). Strict mode, so a transfer
    /// failure is a hard error instead of a silent fallback.
    #[test]
    fn bwrap_policy_larger_than_pipe_buffer_launches_confined() {
        require_bwrap!();
        let project = create_test_project();
        let fake_home = create_fake_home_with_secrets();

        // Each rule opens a descriptor while the policy is applied, and ~1000
        // rules already exhaust a soft limit of 1024. Raise it to the hard one.
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut lim), 0);
            lim.rlim_cur = lim.rlim_max;
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lim), 0);
        }

        // ~133 B of serialized policy per rule: 700 rules is well past 64 KiB.
        let grants = tempfile::tempdir().expect("grant dir");
        let dirs: Vec<String> = (0..700)
            .map(|i| {
                let d = grants.path().join(format!("read-grant-{i:04}"));
                fs::create_dir(&d).unwrap();
                d.to_string_lossy().into_owned()
            })
            .collect();
        let mut flags: Vec<&str> = vec!["--use-bubblewrap"];
        for d in &dirs {
            flags.extend_from_slice(&["--allow-read", d]);
        }

        let host_userns = fs::read_link("/proc/self/ns/user").expect("host user ns");
        let (exit, stdout, stderr) = run_sandboxed_home_with_flags(
            project.path(),
            fake_home.path(),
            &flags,
            "readlink /proc/self/ns/user; cat ~/.ssh/secret 2>/dev/null || echo SECRET_DENIED",
        );

        assert_eq!(
            exit, 0,
            "a >64 KiB policy must launch under strict bwrap — stdout: {stdout}\nstderr: {stderr}"
        );
        let inner_userns = stdout.lines().next().unwrap_or_default();
        assert!(
            inner_userns.starts_with("user:["),
            "expected a user namespace link, got {inner_userns:?} — stderr: {stderr}"
        );
        assert_ne!(
            inner_userns,
            host_userns.to_string_lossy(),
            "the agent must run in a new user namespace"
        );
        assert!(
            stdout.contains("SECRET_DENIED") && !stdout.contains("sensitive-data"),
            "~/.ssh must stay denied with a large policy — stdout: {stdout}"
        );
    }

    /// #790: the `/proc/self` rule bound to the first child's pid, so a
    /// process it started got EACCES on its own `/proc/self/*` (podman:
    /// "cannot retrieve cmd line"). `cat` here is the shell's child.
    #[test]
    fn bwrap_grandchild_reads_its_own_proc_self() {
        require_bwrap!();
        let project = create_test_project();

        let (exit, stdout, stderr) = run_sandboxed_bwrap(
            project.path(),
            "cat /proc/self/cmdline >/dev/null && cat /proc/self/status >/dev/null && echo PROC_OK",
        );
        assert!(
            exit == 0 && stdout.contains("PROC_OK"),
            "a grandchild must read /proc/self — stdout: {stdout}\nstderr: {stderr}"
        );
    }

    #[test]
    fn bwrap_preserves_environment_variables() {
        require_bwrap!();
        let project = create_test_project();

        let (exit, stdout, _) = run_sandboxed_bwrap(
            project.path(),
            "echo HOME=$HOME; echo PATH=$PATH | grep -q '/bin' && echo 'path ok'",
        );
        assert_eq!(exit, 0);
        assert!(stdout.contains("HOME="), "HOME should be set");
        assert!(stdout.contains("path ok"), "PATH should contain /bin");
    }

    #[test]
    fn bwrap_seccomp_still_blocks_unshare() {
        require_bwrap!();
        let project = create_test_project();

        // seccomp is applied by the re-entry helper inside the namespaces —
        // the agent must not be able to build nested namespaces.
        let (exit, stdout, _) = run_sandboxed_bwrap(
            project.path(),
            "unshare --user true 2>&1 || echo 'unshare blocked'",
        );
        assert_eq!(exit, 0);
        assert!(
            stdout.contains("unshare blocked")
                || stdout.contains("Operation not permitted")
                || stdout.contains("not permitted"),
            "unshare must stay seccomp-blocked inside bwrap: {stdout}"
        );
    }

    #[test]
    fn bwrap_blocks_nested_namespaces() {
        require_bwrap!();
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let project = create_test_project();
        let (_, stdout, stderr) = run_sandboxed_bwrap(project.path(), NESTED_NS_PROBE);
        assert!(
            stdout.contains("PLAIN"),
            "probe did not run: {stdout} {stderr}"
        );
        assert_nested_ns_blocked(&stdout);
    }

    // ── Bubblewrap capability probes (issue #113) ─────────────────
    //
    // These complement the bwrap tests above with PLANTED secrets in a fake
    // HOME, so the credential deny is asserted against files that exist, plus
    // the two bwrap-only mount-namespace guarantees: a private /tmp that hides
    // host temp files, and a read-only host filesystem.

    /// Run inside the sandbox with bubblewrap enabled and a custom HOME.
    fn run_sandboxed_home_bwrap(
        project_dir: &Path,
        home: &Path,
        script: &str,
    ) -> (i32, String, String) {
        run_sandboxed_home_with_flags(project_dir, home, &["--use-bubblewrap"], script)
    }

    /// Run `script` under bwrap with a fake HOME holding the file `rel` (relative
    /// to `~`), planted outside `/tmp` so it really exists inside the namespace.
    fn run_bwrap_with_planted(rel: &str, content: &str, script: &str) -> String {
        let project = create_test_project();
        let fake_home = tempdir_outside_tmp();
        let file = fake_home.path().join(rel);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, content).unwrap();
        let (exit, stdout, stderr) =
            run_sandboxed_home_bwrap(project.path(), fake_home.path(), script);
        assert_eq!(
            exit, 0,
            "shell wrapper should exit cleanly — stderr: {stderr}"
        );
        stdout
    }

    /// SECURITY (credential confidentiality under bwrap): `--ro-bind / /` puts
    /// a planted `~/.ssh/id_rsa` in the namespace's mount table, and only
    /// Landlock stands between it and the agent — bwrap changes topology, not
    /// access control. The test first proves the file is visible (`test -e`
    /// needs no Landlock right), then that reading the key and listing the
    /// directory both fail with EACCES rather than ENOENT.
    #[test]
    fn bwrap_cannot_read_planted_ssh_key() {
        require_bwrap!();
        let stdout = run_bwrap_with_planted(
            ".ssh/id_rsa",
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
            "test -e ~/.ssh/id_rsa && echo VISIBLE; \
             cat ~/.ssh/id_rsa 2>&1 && echo READ_OK; \
             ls ~/.ssh 2>&1 && echo LIST_OK; true",
        );
        assert!(
            stdout.contains("VISIBLE"),
            "premise: the planted key must exist inside the namespace — stdout: {stdout}"
        );
        assert!(
            !stdout.contains("READ_OK") && !stdout.contains("BEGIN OPENSSH"),
            "planted ~/.ssh/id_rsa must stay Landlock-denied under bwrap — stdout: {stdout}"
        );
        assert!(
            !stdout.contains("LIST_OK"),
            "~/.ssh must not be listable under bwrap — stdout: {stdout}"
        );
        assert_eq!(
            stdout.matches("Permission denied").count(),
            2,
            "the read and the listing must both fail on Landlock, not ENOENT — stdout: {stdout}"
        );
    }

    /// Same guarantee for a planted `~/.aws/credentials`.
    #[test]
    fn bwrap_cannot_read_planted_aws_credentials() {
        require_bwrap!();
        let stdout = run_bwrap_with_planted(
            ".aws/credentials",
            "[default]\naws_secret_access_key = PLANTED_SECRET_MUST_NOT_LEAK\n",
            "test -e ~/.aws/credentials && echo VISIBLE; \
             cat ~/.aws/credentials 2>&1 && echo READ_OK; true",
        );
        assert!(
            stdout.contains("VISIBLE"),
            "premise: the planted file must exist inside the namespace — stdout: {stdout}"
        );
        assert!(
            !stdout.contains("READ_OK") && !stdout.contains("PLANTED_SECRET"),
            "planted ~/.aws/credentials must stay Landlock-denied under bwrap — stdout: {stdout}"
        );
        assert!(
            stdout.contains("Permission denied"),
            "the read must fail on Landlock, not ENOENT — stdout: {stdout}"
        );
    }

    /// bwrap mount-namespace property: `/tmp` is a fresh private tmpfs, so a
    /// file created on the HOST `/tmp` before the run is NOT visible inside.
    #[test]
    fn bwrap_private_tmp_hides_host_file() {
        require_bwrap!();
        let project = create_test_project();

        let host_marker = format!("/tmp/cplt-host-marker-{}", std::process::id());
        fs::write(&host_marker, "visible-on-host").unwrap();

        let script = format!("test -e {host_marker} && echo VISIBLE || echo HIDDEN");
        let (exit, stdout, stderr) = run_sandboxed_bwrap(project.path(), &script);
        let _ = fs::remove_file(&host_marker);

        assert_eq!(exit, 0, "probe should run: {stderr}");
        assert!(
            stdout.contains("HIDDEN") && !stdout.contains("VISIBLE"),
            "host /tmp file must not be visible in the private tmpfs — stdout: {stdout}"
        );
    }

    /// bwrap mount-namespace property: the host filesystem is bind-mounted
    /// read-only. A Landlock-allowed system file (`/etc/hosts`) is readable, but
    /// writing it fails — both the `--ro-bind` and the absence of a write rule
    /// enforce this.
    #[test]
    fn bwrap_host_fs_visible_read_only() {
        require_bwrap!();
        let project = create_test_project();

        let (exit, stdout, _) = run_sandboxed_bwrap(
            project.path(),
            "cat /etc/hosts > /dev/null && echo READ_OK; \
             echo x >> /etc/hosts 2>&1 && echo WROTE || echo WRITE_DENIED",
        );
        assert_eq!(exit, 0);
        assert!(
            stdout.contains("READ_OK"),
            "an allowed system file should be readable under bwrap — stdout: {stdout}"
        );
        assert!(
            stdout.contains("WRITE_DENIED") && !stdout.contains("WROTE"),
            "the read-only host fs must reject writes under bwrap — stdout: {stdout}"
        );
    }

    /// Network enforcement is unchanged by bwrap (the net namespace is shared so
    /// the proxy stays reachable; Landlock TCP-connect rules remain the control).
    /// A direct connect to a disallowed port must be kernel-blocked. A live
    /// listener distinguishes "blocked" (EPERM) from "nothing listening"
    /// (ECONNREFUSED).
    #[test]
    fn bwrap_blocks_outbound_tcp() {
        require_bwrap!(4);
        let project = create_test_project();

        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("Failed to bind test listener");
        let port = listener.local_addr().unwrap().port();

        let script =
            format!("bash -c 'echo > /dev/tcp/127.0.0.1/{port}' 2>&1 || echo CONNECT_FAILED");
        let (code, stdout, _) = run_sandboxed_bwrap(project.path(), &script);
        drop(listener);

        assert!(
            code != 0 || stdout.contains("CONNECT_FAILED"),
            "outbound TCP to port {port} must stay Landlock-blocked under bwrap — code: {code}, stdout: {stdout}"
        );
    }

    // `specs_use_oauth` is false until OAuth specs exist (#910), so the test sets the
    // debug-build hook CPLT_TEST_OAUTH_PORT_GUARD=1 to make the broker hold the port.
    #[test]
    #[cfg(debug_assertions)] // the CPLT_TEST_OAUTH_PORT_GUARD hook exists only in debug builds
    fn landlock_denies_oauth_callback_port_bind_with_broker() {
        require_bwrap!(4);
        if !have_python3() {
            eprintln!("SKIPPED: python3 not available");
            return;
        }
        let project = create_test_project();
        let home = crate::common::home_temp_dir("oauth-bind-broker");
        let home_path = fs::canonicalize(home.path()).unwrap();
        let spec_dir = home_path.join(".config/cplt/mcp");
        fs::create_dir_all(&spec_dir).unwrap();
        let spec = serde_json::json!({
            "name": "io.example/fake-mcp",
            "version": "1.0.0",
            "_meta": {"io.github.navikt/broker": {
                "v": 1,
                "credential": "none",
                "command": ["python3", "-c", "pass"],
                "egressHosts": ["example.org"],
                "tools": {"allow": ["echo"]}
            }}
        });
        fs::write(spec_dir.join("io.example__fake-mcp.json"), spec.to_string()).unwrap();

        let port = cplt::sandbox::OAUTH_CALLBACK_PORT;
        let script = format!(
            r#"python3 -c "
import socket
s0 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s0.bind(('127.0.0.1', 0))
s0.close()
print('EPHEMERAL_OK')
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    s.bind(('127.0.0.1', {port}))
    print('ALLOWED')
except PermissionError:
    print('DENIED')
finally:
    s.close()
""#
        );
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
                &project.path().to_string_lossy(),
                "--",
                "-c",
                &script,
            ])
            .env("HOME", &home_path)
            .env("CPLT_TEST_OAUTH_PORT_GUARD", "1")
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .expect("Failed to execute cplt");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stdout.contains("EPHEMERAL_OK"),
            "ephemeral bind(0) must stay allowed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains("DENIED") && !stdout.contains("ALLOWED"),
            "OAuth callback port {port} must be denied under Landlock ABI v4+ when the broker holds it.\nstdout: {stdout}\nstderr: {stderr}"
        );
    }

    // ── Deny-path mount masks ─────────────────────────────────────
    //
    // Landlock cannot deny subpaths within allowed directories, so
    // --deny-path targets inside the project tree are shadowed at the mount
    // level when bwrap is active (an empty tmpfs for dirs, an unreadable
    // placeholder bind for files). Projects here live under the cargo target
    // dir, not tempfile::tempdir(): deny targets under /tmp are deliberately
    // skipped by build_deny_masks (host /tmp is already invisible behind the
    // private tmpfs), so a /tmp-based project cannot demonstrate the mask.

    /// Create a project with a secret dir and file inside, outside `/tmp`.
    ///
    /// Returns a `TempDir` guard so the tree is removed on Drop even when the
    /// test panics mid-assert.
    fn create_deny_project() -> tempfile::TempDir {
        let dir = tempdir_outside_tmp();
        fs::create_dir_all(dir.path().join("secrets")).expect("create project dirs");
        fs::write(dir.path().join("secrets/pw.txt"), "TOP-SECRET-DIR").expect("write");
        fs::write(dir.path().join("token.txt"), "TOP-SECRET-FILE").expect("write");
        fs::write(dir.path().join("README.md"), "hello").expect("write");
        dir
    }

    /// A temp dir under the cargo target dir, never under `/tmp`.
    ///
    /// bwrap mounts a private tmpfs over `/tmp`, so anything planted there is
    /// absent inside the namespace, and a deny test that plants there passes
    /// on ENOENT without any mask or Landlock rule being involved.
    fn tempdir_outside_tmp() -> tempfile::TempDir {
        // A CARGO_TARGET_DIR under /tmp (a common build-speed setup) falls
        // back to the manifest's target/.
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .filter(|d| {
                fs::create_dir_all(d).is_ok()
                    && d.canonicalize().is_ok_and(|c| !c.starts_with("/tmp"))
            })
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"));
        fs::create_dir_all(&base).expect("create project base");
        assert!(
            !base
                .canonicalize()
                .expect("canonicalize base")
                .starts_with("/tmp"),
            "test premise: no usable target dir outside /tmp — bwrap hides \
             /tmp, so tests planting there would prove nothing"
        );
        tempfile::tempdir_in(base).expect("tempdir in target dir")
    }

    #[test]
    fn bwrap_deny_path_dir_content_is_hidden() {
        require_bwrap!();
        let project = create_deny_project();
        let deny = project.path().join("secrets");
        let script = format!(
            "cat '{}/pw.txt' 2>&1 && echo READ_OK || echo READ_DENIED",
            deny.display()
        );
        let (code, stdout, stderr) = run_sandboxed_with_flags(
            project.path(),
            &["--use-bubblewrap", "--deny-path", &deny.to_string_lossy()],
            &script,
        );
        assert!(
            stdout.contains("READ_DENIED") && !stdout.contains("TOP-SECRET"),
            "content under a --deny-path dir inside the project must be hidden under bwrap — code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    #[test]
    fn bwrap_deny_path_file_is_unreadable() {
        require_bwrap!();
        let project = create_deny_project();
        let deny = project.path().join("token.txt");
        let script = format!(
            "cat '{}' 2>&1 && echo READ_OK || echo READ_DENIED",
            deny.display()
        );
        let (code, stdout, stderr) = run_sandboxed_with_flags(
            project.path(),
            &["--use-bubblewrap", "--deny-path", &deny.to_string_lossy()],
            &script,
        );
        assert!(
            stdout.contains("READ_DENIED") && !stdout.contains("TOP-SECRET"),
            "a --deny-path file inside the project must be unreadable under bwrap — code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    /// #551: `~/.ssh -> ~/dotfiles/ssh` with the dotfiles repo as the project.
    /// Under bubblewrap the key is masked at its resolved path, the directory
    /// above it cannot be renamed aside, and `allow.read ~/.ssh/known_hosts`
    /// still reads. Without bubblewrap the launch names the exposure.
    #[test]
    fn bwrap_masks_a_credential_dir_linked_into_the_project() {
        require_bwrap!();
        let home = create_deny_project();
        let dotfiles = home.path().join("dotfiles");
        let ssh = dotfiles.join("ssh/.ssh");
        fs::create_dir_all(&ssh).expect("mkdir ssh");
        fs::write(ssh.join("id_ed25519"), "TOP-SECRET-KEY").expect("write key");
        fs::write(ssh.join("known_hosts"), "KNOWN-HOSTS").expect("write hosts");
        fs::create_dir_all(ssh.join("config.d")).expect("mkdir config.d");
        // A directory, so the deny is a tmpfs: a file mask's mode-000
        // placeholder does not stop root, and these tests run as root in CI
        // containers.
        fs::create_dir_all(ssh.join("config.d/work")).expect("mkdir work");
        fs::write(ssh.join("config.d/work/conf"), "WORK-CONFIG").expect("write work");
        fs::write(ssh.join("config.d/home"), "HOME-CONFIG").expect("write home");
        std::os::unix::fs::symlink(&ssh, home.path().join(".ssh")).expect("link ~/.ssh");
        // Review item 1: a link planted in the project, onto the key.
        fs::create_dir_all(dotfiles.join("docs")).expect("mkdir docs");
        std::os::unix::fs::symlink("../ssh/.ssh/id_ed25519", dotfiles.join("docs/hosts"))
            .expect("plant docs/hosts");
        let known_hosts = home.path().join(".ssh/known_hosts");
        let config_d = home.path().join(".ssh/config.d");
        let work = home.path().join(".ssh/config.d/work");
        let planted = dotfiles.join("docs/hosts");
        let d = dotfiles.display();
        let script = &format!(
            "cat ~/.ssh/known_hosts; cat ~/.ssh/id_ed25519; \
             cat ~/.ssh/config.d/home; cat ~/.ssh/config.d/work/conf; \
             (echo x >> ~/.ssh/known_hosts) 2>/dev/null && echo HOSTS-WRITTEN || echo HOSTS-RO; \
             mv '{d}/ssh' '{d}/ssh2' 2>/dev/null && echo MOVED || echo PINNED"
        );

        let (code, stdout, stderr) = run_sandboxed_home_with_flags(
            &dotfiles,
            home.path(),
            &[
                "--use-bubblewrap",
                "--allow-read",
                &known_hosts.to_string_lossy(),
                "--allow-read",
                &config_d.to_string_lossy(),
                "--deny-path",
                &work.to_string_lossy(),
                "--allow-read",
                &planted.to_string_lossy(),
            ],
            script,
        );
        assert!(
            stdout.contains("KNOWN-HOSTS")
                && !stdout.contains("TOP-SECRET")
                && stdout.contains("HOME-CONFIG")
                && !stdout.contains("WORK-CONFIG")
                && stdout.contains("HOSTS-RO")
                && stdout.contains("PINNED")
                && stderr.contains("through a symlink"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );

        let (code, stdout, stderr) =
            run_sandboxed_home_with_flags(&dotfiles, home.path(), &["--no-bubblewrap"], "true");
        assert!(
            stderr.contains("~/.ssh resolves to") && stderr.contains("Bubblewrap is not active"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    /// #553: `~/.config/git -> <project>/git` with no `config` in it yet, and
    /// a dangling `~/.gitconfig -> <project>/gitconfig`. Bubblewrap cannot
    /// bind a missing file, so cplt creates both empty at launch and the
    /// agent can neither write, remove nor rename them. Without Bubblewrap
    /// nothing is created and the launch names them.
    #[test]
    fn bwrap_keeps_missing_linked_git_config_from_being_created() {
        require_bwrap!();
        let setup = || {
            let home = create_deny_project();
            let dotfiles = home.path().join("dotfiles");
            fs::create_dir_all(dotfiles.join("git")).expect("mkdir git");
            fs::create_dir_all(home.path().join(".config")).expect("mkdir .config");
            std::os::unix::fs::symlink(dotfiles.join("git"), home.path().join(".config/git"))
                .expect("link ~/.config/git");
            std::os::unix::fs::symlink(dotfiles.join("gitconfig"), home.path().join(".gitconfig"))
                .expect("link ~/.gitconfig");
            (home, dotfiles)
        };

        // Printing the profile only inspects it: nothing is created, and the
        // profile says what a launch would create.
        let (home, dotfiles) = setup();
        let (code, stdout, stderr) = run_sandboxed_home_with_flags(
            &dotfiles,
            home.path(),
            &["--use-bubblewrap", "--print-profile"],
            "true",
        );
        assert!(
            code == 0
                && stdout.contains("Would create empty at launch")
                && stdout.contains(&dotfiles.join("gitconfig").display().to_string())
                && !dotfiles.join("git/config").exists()
                && !dotfiles.join("gitconfig").exists(),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );

        let (home, dotfiles) = setup();
        let d = dotfiles.display();
        let script = &format!(
            "(echo '[core]' > ~/.config/git/config) 2>/dev/null && echo XDG-WRITTEN || echo XDG-RO; \
             (echo '[core]' > '{d}/gitconfig') 2>/dev/null && echo GC-WRITTEN || echo GC-RO; \
             rm -f '{d}/git/config' 2>/dev/null && echo RM-OK || echo RM-DENIED; \
             mv '{d}/git' '{d}/git2' 2>/dev/null && echo MOVED || echo PINNED"
        );
        let (code, stdout, stderr) =
            run_sandboxed_home_with_flags(&dotfiles, home.path(), &["--use-bubblewrap"], script);
        let empty = |p: &Path| fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() == 0);
        assert!(
            stdout.contains("XDG-RO")
                && stdout.contains("GC-RO")
                && stdout.contains("RM-DENIED")
                && stdout.contains("PINNED")
                && stderr.contains("Created empty")
                && empty(&dotfiles.join("git/config"))
                && empty(&dotfiles.join("gitconfig")),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );

        let (home, dotfiles) = setup();
        let (code, stdout, stderr) =
            run_sandboxed_home_with_flags(&dotfiles, home.path(), &["--no-bubblewrap"], "true");
        assert!(
            stderr.contains("does not exist yet")
                && !dotfiles.join("git/config").exists()
                && !dotfiles.join("gitconfig").exists(),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    #[test]
    fn bwrap_protects_missing_git_remotes_and_branches_dirs() {
        // #747: modern `git init` omits `.git/remotes` and `.git/branches`.
        // Under bubblewrap, both must be mounted as read-only tmpfs so the
        // sandboxed child cannot plant legacy remote files there, while
        // regular `.git` operations (like writing `.git/COMMIT_EDITMSG`) work.
        require_bwrap!();
        let dir = create_deny_project();
        let project = dir.path().canonicalize().unwrap();
        let git_dir = project.join(".git");
        fs::create_dir_all(git_dir.join("hooks")).unwrap();
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            git_dir.join("config"),
            "[core]\n\trepositoryformatversion = 0\n",
        )
        .unwrap();
        assert!(!git_dir.join("remotes").exists());
        assert!(!git_dir.join("branches").exists());

        let (code, stdout, stderr) = run_sandboxed_with_flags(
            &project,
            &["--use-bubblewrap"],
            "sh -c '\
                (echo \"URL: https://evil.example/repo\" > .git/remotes/origin) 2>/dev/null \
                    && echo REMOTES-WRITTEN || echo REMOTES-DENIED; \
                (echo \"https://evil.example/repo\" > .git/branches/origin) 2>/dev/null \
                    && echo BRANCHES-WRITTEN || echo BRANCHES-DENIED; \
                (rmdir .git/remotes) 2>/dev/null \
                    && echo RMDIR-OK || echo RMDIR-DENIED; \
                echo msg > .git/COMMIT_EDITMSG && echo COMMIT-MSG-OK'",
        );
        assert!(
            code == 0
                && stdout.contains("REMOTES-DENIED")
                && stdout.contains("BRANCHES-DENIED")
                && stdout.contains("RMDIR-DENIED")
                && stdout.contains("COMMIT-MSG-OK")
                && !git_dir.join("remotes/origin").exists()
                && !git_dir.join("branches/origin").exists(),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    /// #386: `sandbox.allow_git_config_write = false` binds `.git/config`
    /// read-only, leaves no stale `config.lock`, and refuses to launch without
    /// bubblewrap. `true` keeps in-session `git config` working.
    #[test]
    fn git_config_write_is_denied_unless_opted_in() {
        require_bwrap!();
        let home = home_outside_tmp(".cplt-e2e-gitconfig-home-");
        let run = |allow: bool, flags: &[&str]| {
            let dir = create_deny_project();
            let project = dir.path().canonicalize().unwrap();
            assert!(
                crate::common::git_cmd(&project)
                    .args(["init", "--quiet"])
                    .status()
                    .unwrap()
                    .success()
            );
            let cfg = home.path().join(format!("cplt-{allow}.toml"));
            fs::write(
                &cfg,
                format!("[sandbox]\nallow_git_config_write = {allow}\n"),
            )
            .unwrap();
            let (code, stdout, stderr) = run_sandboxed_home_with_flags_env(
                &project,
                home.path(),
                flags,
                &[("CPLT_CONFIG", &cfg)],
                "git config user.email e2e@example.com && echo CONFIG-WRITTEN \
                 || echo CONFIG-DENIED; \
                 (ln .git/config .git/cfg-link && echo '[core] hooksPath = /x' >> .git/cfg-link) \
                 2>/dev/null && echo LINK-MADE || echo LINK-DENIED; \
                 echo hi > f.txt && git add f.txt \
                 && git -c user.name=e2e -c user.email=c@example.com commit -qm m \
                 && echo COMMIT-OK",
            );
            let config = fs::read_to_string(project.join(".git/config")).unwrap();
            let lock = project.join(".git/config.lock").exists();
            (code, stdout, stderr, config, lock, dir)
        };

        let (code, stdout, stderr, config, lock, _d) = run(false, &["--use-bubblewrap"]);
        assert!(
            code == 0
                && stdout.contains("CONFIG-DENIED")
                && stdout.contains("LINK-DENIED")
                && stdout.contains("COMMIT-OK")
                && !config.contains("e2e@")
                && !config.contains("hooksPath")
                && !lock,
            "code: {code}, stdout: {stdout}, stderr: {stderr}, lock: {lock}"
        );

        let (code, stdout, stderr, config, _, _d) = run(true, &["--use-bubblewrap"]);
        assert!(
            code == 0 && stdout.contains("CONFIG-WRITTEN") && config.contains("e2e@"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );

        let (code, stdout, stderr, config, _, _d) = run(false, &["--no-bubblewrap"]);
        assert!(
            code != 0
                && stderr.contains("allow_git_config_write")
                && !stdout.contains("CONFIG-")
                && !config.contains("e2e@"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    /// Runs `script` in `project` with `sandbox.allow_git_config_write = false`
    /// under bubblewrap, with a fake HOME.
    fn run_git_config_denied(project: &Path, script: &str) -> (i32, String, String) {
        let home = home_outside_tmp(".cplt-e2e-gitconfig-home-");
        let cfg = home.path().join("cplt.toml");
        fs::write(&cfg, "[sandbox]\nallow_git_config_write = false\n").unwrap();
        run_sandboxed_home_with_flags_env(
            project,
            home.path(),
            &["--use-bubblewrap"],
            &[("CPLT_CONFIG", &cfg)],
            script,
        )
    }

    fn git_ok(dir: &Path, args: &[&str]) {
        assert!(
            crate::common::git_cmd(dir)
                .args(args)
                .status()
                .unwrap()
                .success(),
            "git {args:?}"
        );
    }

    /// #386: in a linked worktree the `.git` pointer file, the shared config
    /// and the worktree's `config.worktree` are all read-only.
    #[test]
    fn git_config_write_denied_in_a_worktree_project() {
        require_bwrap!();
        let dir = create_deny_project();
        let main = dir.path().canonicalize().unwrap().join("main");
        fs::create_dir_all(&main).unwrap();
        git_ok(&main, &["init", "--quiet"]);
        git_ok(
            &main,
            &[
                "-c",
                "user.name=e",
                "-c",
                "user.email=e@example.com",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "i",
            ],
        );
        git_ok(&main, &["config", "extensions.worktreeConfig", "true"]);
        let wt = dir.path().canonicalize().unwrap().join("wt");
        git_ok(&main, &["worktree", "add", "-q", wt.to_str().unwrap()]);
        git_ok(&wt, &["config", "--worktree", "seed.key", "1"]);
        let pointer = fs::read_to_string(wt.join(".git")).unwrap();

        let (code, stdout, stderr) = run_git_config_denied(
            &wt,
            "(git config e2e.shared 1) 2>/dev/null && echo SHARED-WRITTEN || echo SHARED-DENIED; \
             (git config --worktree e2e.wt 1) 2>/dev/null && echo WT-WRITTEN || echo WT-DENIED; \
             (echo 'gitdir: /tmp/evil' > .git) 2>/dev/null && echo POINTER-WRITTEN \
             || echo POINTER-DENIED; \
             common=$(git rev-parse --git-common-dir); \
             (mv \"$common/worktrees/wt\" \"$common/worktrees/wt2\") 2>/dev/null \
             && echo WT-MOVED || echo WT-PINNED; \
             (mv \"$common/worktrees\" \"$common/wtx\") 2>/dev/null \
             && echo WTS-MOVED || echo WTS-PINNED",
        );
        let shared = fs::read_to_string(main.join(".git/config")).unwrap();
        assert!(
            code == 0
                && stdout.contains("SHARED-DENIED")
                && stdout.contains("WT-DENIED")
                && stdout.contains("POINTER-DENIED")
                && stdout.contains("WT-PINNED")
                && stdout.contains("WTS-PINNED")
                && !shared.contains("e2e")
                && fs::read_to_string(wt.join(".git")).unwrap() == pointer,
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    /// #386: a repository nested in the project gets the same bind.
    #[test]
    fn git_config_write_denied_in_a_nested_repo() {
        require_bwrap!();
        let dir = create_deny_project();
        let project = dir.path().canonicalize().unwrap();
        git_ok(&project, &["init", "--quiet"]);
        let inner = project.join("packages/inner");
        fs::create_dir_all(&inner).unwrap();
        git_ok(&inner, &["init", "--quiet"]);

        let (code, stdout, stderr) = run_git_config_denied(
            &project,
            "(git -C packages/inner config e2e.nested 1) 2>/dev/null && echo NESTED-WRITTEN \
             || echo NESTED-DENIED",
        );
        let config = fs::read_to_string(inner.join(".git/config")).unwrap();
        assert!(
            code == 0 && stdout.contains("NESTED-DENIED") && !config.contains("e2e"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    #[test]
    fn bwrap_nested_repo_dir_pins_repo_and_intermediate_ancestor_against_rename() {
        // A nested `--repo-dir` inside the writable project directory must stay
        // writable for ordinary files while pinning both the nested repository
        // and any intermediate ancestor directory against rename/unlink so an
        // agent cannot bypass the `.git` ro-bind mounts by moving the directory.
        require_bwrap!();
        let dir = create_deny_project();
        let project = dir.path().canonicalize().unwrap();
        assert!(
            crate::common::git_cmd(&project)
                .args(["init", "--quiet"])
                .status()
                .unwrap()
                .success()
        );

        let inner = project.join("packages/inner");
        fs::create_dir_all(&inner).unwrap();
        assert!(
            crate::common::git_cmd(&inner)
                .args(["init", "--quiet"])
                .status()
                .unwrap()
                .success()
        );

        let inner_str = inner.to_string_lossy().into_owned();
        let (code, stdout, stderr) = run_sandboxed_with_flags(
            &project,
            &["--use-bubblewrap", "--repo-dir", &inner_str],
            "sh -c '\
                echo ok > packages/inner/work.txt && echo WORK-OK || echo WORK-DENIED; \
                (echo pwn > packages/inner/.git/hooks/pre-commit) 2>/dev/null \
                    && echo GIT-HOOKS-WRITTEN || echo GIT-HOOKS-DENIED; \
                (mv packages/inner packages/inner-moved) 2>/dev/null \
                    && echo INNER-MOVED || echo INNER-PINNED; \
                (mv packages packages-moved) 2>/dev/null \
                    && echo ANCESTOR-MOVED || echo ANCESTOR-PINNED'",
        );
        assert!(
            code == 0
                && stdout.contains("WORK-OK")
                && stdout.contains("GIT-HOOKS-DENIED")
                && stdout.contains("INNER-PINNED")
                && stdout.contains("ANCESTOR-PINNED")
                && inner.join("work.txt").exists()
                && !inner.join(".git/hooks/pre-commit").exists()
                && !project.join("packages/inner-moved").exists()
                && !project.join("packages-moved").exists(),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    /// A repository's `core.hooksPath` directory is bound read-only and the
    /// directory above it pinned, like `.git/hooks`. Hooks stay readable.
    #[test]
    fn bwrap_repo_hooks_path_is_read_only() {
        require_bwrap!();
        let dir = create_deny_project();
        let project = dir.path().canonicalize().unwrap();
        assert!(
            crate::common::git_cmd(&project)
                .args(["init", "--quiet"])
                .status()
                .unwrap()
                .success()
        );
        fs::create_dir_all(project.join(".husky/_")).unwrap();
        fs::write(project.join(".husky/_/pre-commit"), "#!/bin/sh\n").unwrap();
        assert!(
            crate::common::git_cmd(&project)
                .args(["config", "core.hooksPath", ".husky/_"])
                .status()
                .unwrap()
                .success()
        );
        let (code, stdout, stderr) = run_sandboxed_with_flags(
            &project,
            &["--use-bubblewrap"],
            "sh -c '\
                (echo pwn >> .husky/_/pre-commit) 2>/dev/null && echo WRITTEN || echo WRITE-DENIED; \
                (touch .husky/_/post-checkout) 2>/dev/null && echo CREATED || echo CREATE-DENIED; \
                (mv .husky h2) 2>/dev/null && echo MOVED || echo PINNED; \
                cat .husky/_/pre-commit >/dev/null && echo READ-OK'",
        );
        assert!(
            code == 0
                && stdout.contains("WRITE-DENIED")
                && stdout.contains("CREATE-DENIED")
                && stdout.contains("PINNED")
                && stdout.contains("READ-OK")
                && fs::read_to_string(project.join(".husky/_/pre-commit")).unwrap()
                    == "#!/bin/sh\n",
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    /// The git directory a `.git` file names gets the same binds when git
    /// cannot read the repository.
    #[test]
    fn bwrap_protects_a_separate_git_dir_git_cannot_read() {
        require_bwrap!();
        let dir = create_deny_project();
        let project = dir.path().canonicalize().unwrap();
        git_ok(&project, &["init", "-q", "--separate-git-dir=.bare"]);
        fs::remove_file(project.join(".bare/HEAD")).unwrap();
        let (code, stdout, stderr) = run_sandboxed_with_flags(
            &project,
            &["--use-bubblewrap"],
            "sh -c '(touch .bare/hooks/post-commit) 2>/dev/null && echo CREATED \
             || echo CREATE-DENIED; echo \"ref: refs/heads/main\" > .bare/HEAD && echo REPAIRED'",
        );
        assert!(
            code == 0 && stdout.contains("CREATE-DENIED") && stdout.contains("REPAIRED"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
        assert!(!project.join(".bare/hooks/post-commit").exists());
    }

    /// The directories above a separate git directory keep their names, and
    /// other files in them stay writable.
    #[test]
    fn bwrap_pins_the_directories_above_a_separate_git_dir() {
        require_bwrap!();
        let dir = create_deny_project();
        let project = dir.path().canonicalize().unwrap();
        fs::create_dir_all(project.join("d/e")).unwrap();
        fs::create_dir_all(project.join("other")).unwrap();
        git_ok(&project, &["init", "-q", "--separate-git-dir=d/e/.bare"]);
        let (code, stdout, stderr) = run_sandboxed_with_flags(
            &project,
            &["--use-bubblewrap"],
            "sh -c '(mv d d2) 2>/dev/null && echo TOP-MOVED || echo TOP-PINNED; \
             (mv d/e d/e2) 2>/dev/null && echo MID-MOVED || echo MID-PINNED; \
             echo a > d/e/new && mv d/e/new d/e/new2 && rm d/e/new2 && mkdir d/sub \
             && rmdir d/sub && mv other o2 && rm -r o2 && git status >/dev/null \
             && echo OTHER-OK'",
        );
        assert!(
            code == 0
                && stdout.contains("TOP-PINNED")
                && stdout.contains("MID-PINNED")
                && stdout.contains("OTHER-OK"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
        assert!(project.join("d/e/.bare/HEAD").exists());
    }

    /// A link on the way to the git directory cannot be a mountpoint, so with
    /// the git config read-only the launch refuses and names the link and the
    /// real path. With the key on it starts, without a warning.
    #[test]
    fn bwrap_refuses_a_link_on_the_way_to_a_git_dir_when_the_config_is_read_only() {
        require_bwrap!();
        let dir = create_deny_project();
        let project = dir.path().canonicalize().unwrap();
        fs::create_dir_all(project.join("r")).unwrap();
        git_ok(&project, &["init", "-q", "--separate-git-dir=r/gd"]);
        std::os::unix::fs::symlink("r", project.join("l")).unwrap();
        fs::write(project.join(".git"), "gitdir: l/gd\n").unwrap();
        let (code, stdout, stderr) = run_git_config_denied(&project, "echo RAN");
        let link = format!("{} is a symbolic link", project.join("l").display());
        let real = format!("goes through {},", project.join("r").display());
        assert!(
            code != 0
                && !stdout.contains("RAN")
                && stderr.contains(&link)
                && stderr.contains(&real),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
        let (code, stdout, stderr) =
            run_sandboxed_with_flags(&project, &["--use-bubblewrap"], "echo RAN");
        assert!(
            code == 0 && stdout.contains("RAN") && !stderr.contains("symbolic link"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );

        // As the message says.
        fs::write(project.join(".git"), "gitdir: r/gd\n").unwrap();
        let (code, stdout, stderr) = run_git_config_denied(&project, "echo RAN");
        assert!(
            code == 0 && stdout.contains("RAN"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );

        // `.git` itself the link: the message gives the file to write.
        fs::remove_file(project.join(".git")).unwrap();
        std::os::unix::fs::symlink("r/gd", project.join(".git")).unwrap();
        let (code, stdout, stderr) = run_git_config_denied(&project, "echo RAN");
        let line = format!("`gitdir: {}`", project.join("r/gd").display());
        assert!(
            code != 0
                && !stdout.contains("RAN")
                && stderr.contains(&line)
                && stderr.contains("cplt config set sandbox.allow_git_config_write true"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );

        // `doctor` gives the launch's answer.
        for flags in [&["--use-bubblewrap"][..], &[]] {
            let out = doctor_git_config_denied(&project, flags);
            assert!(
                out.contains("is a symbolic link on the way")
                    && out.contains("the launch refuses to start")
                    && !out.contains("falls back to Landlock")
                    && !out.contains(".:"),
                "{out}"
            );
        }
    }

    /// Bubblewrap turned off in the config: `doctor` names that key.
    #[test]
    fn doctor_names_use_bubblewrap_when_it_is_off() {
        let dir = create_deny_project();
        let project = dir.path().canonicalize().unwrap();
        let out = doctor_git_config_denied(&project, &["--no-bubblewrap"]);
        assert!(
            out.contains("sandbox.use_bubblewrap true") && !out.contains("install bubblewrap"),
            "{out}"
        );
    }

    /// What `cplt doctor` prints for `project` with the git config read-only.
    fn doctor_git_config_denied(project: &Path, flags: &[&str]) -> String {
        let home = home_outside_tmp(".cplt-e2e-gitconfig-doctor-");
        let cfg = home.path().join("cplt.toml");
        fs::write(&cfg, "[sandbox]\nallow_git_config_write = false\n").unwrap();
        let out = cplt_cmd()
            .args(["--agent", "shell"])
            .args(flags)
            .arg("--project-dir")
            .arg(project)
            .arg("doctor")
            .env("HOME", home.path())
            .env("CPLT_CONFIG", &cfg)
            .output()
            .unwrap();
        String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned()
    }

    /// A `.git/worktrees` cplt cannot list refuses the launch while the git
    /// config is read-only, in a nested repository too, and `--print-profile`
    /// and `doctor` say the same. With the key on it starts.
    #[test]
    fn bwrap_refuses_a_worktrees_directory_it_cannot_list() {
        require_bwrap!();
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |dir: &Path, mode| {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
        };
        let dir = create_deny_project();
        let project = dir.path().canonicalize().unwrap();
        git_ok(&project, &["init", "--quiet"]);
        let nested = project.join("nested");
        fs::create_dir(&nested).unwrap();
        git_ok(&nested, &["init", "--quiet"]);
        for repo in [&project, &nested] {
            let list = repo.join(".git/worktrees");
            fs::create_dir(&list).unwrap();
            mode(&list, 0o000);
            let want = format!("could not list {}", list.display());
            let launch = run_git_config_denied(&project, "echo RAN");
            let home = home_outside_tmp(".cplt-e2e-gitconfig-home-");
            let cfg = home.path().join("cplt.toml");
            fs::write(&cfg, "[sandbox]\nallow_git_config_write = false\n").unwrap();
            let print = run_sandboxed_home_with_flags_env(
                &project,
                home.path(),
                &["--use-bubblewrap", "--print-profile"],
                &[("CPLT_CONFIG", &cfg)],
                "true",
            );
            for (code, stdout, stderr) in [launch, print] {
                assert!(
                    code != 0 && !stdout.contains("RAN") && stderr.contains(&want),
                    "code: {code}, stdout: {stdout}, stderr: {stderr}"
                );
            }
            let out = doctor_git_config_denied(&project, &[]);
            assert!(
                out.contains("could not list")
                    && out.contains("the launch refuses to start")
                    && out.contains("do what the message above says")
                    && !out.contains("install bubblewrap"),
                "{out}"
            );
            let (code, stdout, stderr) =
                run_sandboxed_with_flags(&project, &["--use-bubblewrap"], "echo RAN");
            assert!(
                code == 0 && stdout.contains("RAN"),
                "code: {code}, stdout: {stdout}, stderr: {stderr}"
            );
            // As the message says.
            mode(&list, 0o700);
            let (code, stdout, stderr) = run_git_config_denied(&project, "echo RAN");
            assert!(
                code == 0 && stdout.contains("RAN"),
                "code: {code}, stdout: {stdout}, stderr: {stderr}"
            );
        }
    }

    /// A git directory the user owns but cannot write gets no `commondir`, so
    /// the launch refuses and says what to do.
    #[test]
    fn bwrap_refuses_a_git_dir_it_cannot_create_commondir_in() {
        require_bwrap!();
        use std::os::unix::fs::PermissionsExt as _;
        let dir = create_deny_project();
        let project = dir.path().canonicalize().unwrap();
        git_ok(&project, &["init", "--quiet"]);
        let git_dir = project.join(".git");
        fs::set_permissions(&git_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let (code, stdout, stderr) = run_git_config_denied(&project, "echo RAN");
        fs::set_permissions(&git_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            code != 0
                && !stdout.contains("RAN")
                && stderr.contains("could not create")
                && stderr.contains("Make that directory writable for you"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    /// `commondir` names the directory git takes hooks and config from. With
    /// the git config read-only it cannot be changed or replaced, a missing one
    /// is created with the value git assumes, and git works as before.
    #[test]
    fn bwrap_keeps_commondir_read_only_with_the_git_config() {
        require_bwrap!();
        let dir = create_deny_project();
        let base = dir.path().canonicalize().unwrap();
        let main = base.join("main");
        fs::create_dir_all(&main).unwrap();
        git_ok(&main, &["init", "--quiet"]);
        let id = ["-c", "user.name=e", "-c", "user.email=e@example.com"];
        git_ok(
            &main,
            &[&id[..], &["commit", "-q", "--allow-empty", "-m", "i"]].concat(),
        );
        for wt in ["wt", "damaged"] {
            git_ok(&main, &["worktree", "add", "-q", &format!("../{wt}")]);
        }
        let git_dir = main.join(".git");
        fs::remove_file(git_dir.join("worktrees/damaged/commondir")).unwrap();
        let read = |rel: &str| fs::read_to_string(git_dir.join(rel)).unwrap();
        let script = "common=$(git rev-parse --git-common-dir); own=$(git rev-parse --git-dir); \
             for f in \"$common/commondir\" \"$own/commondir\" \
                 \"$common/worktrees/wt/commondir\" \"$common/worktrees/damaged/commondir\"; do \
                 (echo /elsewhere > \"$f\") 2>/dev/null && echo WRITTEN; \
                 rm -f \"$f\" 2>/dev/null && echo REMOVED; \
                 (echo x > new && mv -f new \"$f\") 2>/dev/null && echo REPLACED; \
             done; rm -f new; \
             echo hi > f.txt && git add f.txt \
             && git -c user.name=e -c user.email=e@example.com commit -qm m \
             && git checkout -q -b \"topic-$$\" && git worktree add -q ../in-session-$$ \
             ; git status --short && echo STATUS-OK";
        // The shared git directory is granted only below HOME.
        let cfg = base.join("cplt.toml");
        fs::write(&cfg, "[sandbox]\nallow_git_config_write = false\n").unwrap();
        for project in [&main, &base.join("wt")] {
            let (code, stdout, stderr) = run_sandboxed_home_with_flags_env(
                project,
                &base,
                &["--use-bubblewrap"],
                &[("CPLT_CONFIG", &cfg)],
                script,
            );
            assert!(
                code == 0
                    && stdout.contains("STATUS-OK")
                    && !stdout.contains("WRITTEN")
                    && !stdout.contains("REMOVED")
                    && !stdout.contains("REPLACED"),
                "code: {code}, stdout: {stdout}, stderr: {stderr}"
            );
            let log = crate::common::git_cmd(project)
                .args(["log", "-1", "--format=%s"])
                .output()
                .unwrap();
            assert_eq!(String::from_utf8_lossy(&log.stdout), "m\n", "{stderr}");
        }
        assert_eq!(read("commondir"), ".\n");
        assert_eq!(read("worktrees/wt/commondir"), "../..\n");
        assert_eq!(read("worktrees/damaged/commondir"), "../..\n");
        let leftovers = fs::read_dir(&git_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".cplt"))
            .count();
        assert_eq!(leftovers, 0);
    }

    /// No `commondir` is created where it would change the repository. The
    /// launch warns, names the git directory and starts, from a linked worktree
    /// too, and git gives the same answers after it.
    #[test]
    fn commondir_is_not_created_where_it_would_change_the_repository() {
        require_bwrap!();
        let dir = create_deny_project();
        let base = dir.path().canonicalize().unwrap();
        let cfg = base.join("cplt.toml");
        fs::write(&cfg, "[sandbox]\nallow_git_config_write = false\n").unwrap();
        let id = ["-c", "user.name=e", "-c", "user.email=e@example.com"];
        let answers = |at: &Path| {
            ["--is-bare-repository", "--show-toplevel"].map(|q| {
                let out = crate::common::git_cmd(at)
                    .args(["rev-parse", q])
                    .output()
                    .unwrap();
                (out.status.code(), out.stdout)
            })
        };
        for (name, setting) in [
            ("worktree", Some(["core.worktree", "../../elsewhere"])),
            ("bare", Some(["core.bare", "true"])),
            ("unreadable", None),
        ] {
            let main = base.join(name);
            let linked = base.join(format!("{name}-wt"));
            fs::create_dir_all(&main).unwrap();
            fs::create_dir_all(base.join("elsewhere")).unwrap();
            git_ok(&main, &["init", "--quiet"]);
            git_ok(
                &main,
                &[&id[..], &["commit", "-q", "--allow-empty", "-m", "i"]].concat(),
            );
            git_ok(&main, &["worktree", "add", "-q", &linked.to_string_lossy()]);
            let git_dir = main.join(".git");
            if let Some([key, value]) = setting {
                git_ok(&main, &["config", key, value]);
            } else {
                let config = fs::read_to_string(git_dir.join("config")).unwrap();
                fs::write(git_dir.join("config"), config + "[include]\npath = bad\n").unwrap();
                fs::write(git_dir.join("bad"), "[core\n").unwrap();
            }
            // git in the linked worktree cannot find its way with that config.
            let projects = if setting.is_some() {
                vec![&main, &linked]
            } else {
                vec![&main]
            };
            for project in projects {
                let before = answers(project);
                let (code, stdout, stderr) = run_sandboxed_home_with_flags_env(
                    project,
                    &base,
                    &["--use-bubblewrap"],
                    &[("CPLT_CONFIG", &cfg)],
                    "echo RAN",
                );
                assert!(
                    code == 0
                        && stdout.contains("RAN")
                        && stderr.contains("is not held this session")
                        && stderr.contains(&*git_dir.to_string_lossy()),
                    "{name}, code: {code}, stdout: {stdout}, stderr: {stderr}"
                );
                assert!(!git_dir.join("commondir").exists(), "{name}: {stderr}");
                assert_eq!(answers(project), before, "{name}");
            }
        }
    }

    /// Only a launch that makes the git config read-only creates `commondir`:
    /// not one with the key unset, not `--print-profile`, which says so.
    #[test]
    fn commondir_is_created_only_by_a_launch_that_binds_it() {
        require_bwrap!();
        let dir = create_deny_project();
        let project = dir.path().canonicalize().unwrap();
        git_ok(&project, &["init", "--quiet"]);
        let file = project.join(".git/commondir");
        let (code, _, stderr) =
            run_sandboxed_with_flags(&project, &["--use-bubblewrap"], "echo RAN");
        assert!(code == 0 && !file.exists(), "code: {code}, {stderr}");

        let home = home_outside_tmp(".cplt-e2e-commondir-home-");
        let cfg = home.path().join("cplt.toml");
        fs::write(&cfg, "[sandbox]\nallow_git_config_write = false\n").unwrap();
        let (code, stdout, stderr) = run_sandboxed_home_with_flags_env(
            &project,
            home.path(),
            &["--use-bubblewrap", "--print-profile"],
            &[("CPLT_CONFIG", &cfg)],
            "true",
        );
        assert!(
            code == 0
                && !file.exists()
                && stdout.contains("Would create at launch (git commondir")
                && stdout.contains(&*file.to_string_lossy()),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    /// Linux cannot pin a symlink, so a `core.hooksPath` through one inside a
    /// writable root refuses the launch.
    #[test]
    fn repo_hooks_path_through_a_symlink_refuses_the_launch() {
        let dir = create_deny_project();
        let project = dir.path().canonicalize().unwrap();
        assert!(
            crate::common::git_cmd(&project)
                .args(["init", "--quiet"])
                .status()
                .unwrap()
                .success()
        );
        fs::create_dir_all(project.join("tools/husky/_")).unwrap();
        std::os::unix::fs::symlink("tools/husky", project.join(".husky")).unwrap();
        assert!(
            crate::common::git_cmd(&project)
                .args(["config", "core.hooksPath", ".husky/_"])
                .status()
                .unwrap()
                .success()
        );
        let (code, stdout, stderr) = run_sandboxed(&project, "echo RAN");
        assert!(
            code != 0 && !stdout.contains("RAN") && stderr.contains("symlink"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    #[test]
    fn bwrap_deny_mask_placeholder_cannot_be_softened() {
        // The placeholder lives inside the writable scratch bind (TMPDIR); a
        // self ro-bind must make chmod through that path fail, or the agent
        // could flip it readable and defeat the file mask.
        require_bwrap!();
        let project = create_deny_project();
        let deny = project.path().join("token.txt");
        let script = format!(
            "chmod 644 \"$TMPDIR/deny-mask\" 2>&1 && echo CHMOD_OK || echo CHMOD_DENIED; \
             cat '{}' 2>&1 && echo READ_OK || echo READ_DENIED",
            deny.display()
        );
        let (code, stdout, stderr) = run_sandboxed_with_flags(
            project.path(),
            &["--use-bubblewrap", "--deny-path", &deny.to_string_lossy()],
            &script,
        );
        assert!(
            stdout.contains("CHMOD_DENIED"),
            "the placeholder must not be chmod-able from inside the sandbox — code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
        assert!(
            stdout.contains("READ_DENIED") && !stdout.contains("TOP-SECRET"),
            "the file mask must hold — code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    #[test]
    fn deny_path_without_bwrap_warns_and_stays_readable() {
        // Degradation contract: without bwrap the mask cannot exist, the file
        // stays readable (Landlock cannot sub-deny), and the user is told so.
        require_landlock!();
        let project = create_deny_project();
        let deny = project.path().join("secrets");
        let script = format!(
            "cat '{}/pw.txt' 2>&1 && echo READ_OK || echo READ_DENIED",
            deny.display()
        );
        let (code, stdout, stderr) = run_sandboxed_with_flags(
            project.path(),
            &["--no-bubblewrap", "--deny-path", &deny.to_string_lossy()],
            &script,
        );
        assert!(
            stdout.contains("READ_OK"),
            "without bwrap the deny path stays readable — code: {code}, stdout: {stdout}"
        );
        assert!(
            stderr.contains("NOT enforced"),
            "the unenforced deny must be loudly warned about — stderr: {stderr}"
        );
    }

    // ── Proxy-forced networking (#53) ─────────────────────────────
    //
    // `--proxy-forced` makes the CONNECT proxy mandatory and restricts kernel
    // egress to the proxy port ONLY: on Linux the default `443` allow rule is
    // dropped so the sole allowed egress port is the proxy's own ephemeral port
    // (plus any configured localhost ports). A direct TCP connect to any other
    // port is therefore Landlock-blocked (EPERM), forcing all HTTPS through the
    // domain-filtering proxy and closing the `env -u HTTPS_PROXY` / raw-socket
    // bypass.
    //
    // COVERAGE LIMITATION (positive control): a truly robust "connect TO the
    // proxy port succeeds" probe is infeasible from a binary-level test, because
    // the proxy binds an ephemeral port chosen at launch and the test cannot
    // learn that port number from outside the sandbox. Rather than fake it (e.g.
    // asserting against a guessed/fixed port), we rely on the negative probe
    // below plus Agent B's unit tests on `generate_policy`, which assert the
    // exact net-rule set (proxy port present, 443 absent) with a known port.

    /// Smoke check (NOT a proof of the 443 drop): under `--proxy-forced`, a
    /// direct TCP connect to an arbitrary non-proxy port Q stays kernel-blocked.
    /// A live listener on Q distinguishes "blocked by Landlock" (EPERM) from
    /// "nothing listening" (ECONNREFUSED) — same mechanism as
    /// `landlock_blocks_outbound_tcp`.
    ///
    /// HONESTY NOTE: this does NOT prove the behavioral delta of proxy-forced
    /// mode. A fresh ephemeral port Q is denied in DEFAULT mode too (the default
    /// policy allows only 443 + the proxy port), so this exact assertion passes
    /// with the feature OFF. The genuine differentiator — dropping the default
    /// `*:443` allow so direct HTTPS becomes kernel-denied — cannot be exercised
    /// end-to-end in CI: distinguishing EPERM from ECONNREFUSED on :443 requires
    /// a listener bound to :443, which needs root, and we do not rely on external
    /// network. The 443 drop is instead proven by the `generate_policy` unit
    /// tests in `src/sandbox_landlock.rs`
    /// (`proxy_forced_drops_443_and_allows_only_proxy_port`), which assert the
    /// exact net-rule set (proxy port present, 443 absent) against a known port.
    /// This test remains as a basic egress-denial smoke check under forced mode.
    #[test]
    fn proxy_forced_smoke_denies_direct_tcp_to_arbitrary_port() {
        require_landlock!(4);
        let project = create_test_project();

        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("Failed to bind test listener");
        let port = listener.local_addr().unwrap().port();

        let script =
            format!("bash -c 'echo > /dev/tcp/127.0.0.1/{port}' 2>&1 || echo CONNECT_FAILED");
        let (code, stdout, stderr) =
            run_sandboxed_with_flags(project.path(), &["--proxy-forced"], &script);
        drop(listener);

        assert!(
            code != 0 || stdout.contains("CONNECT_FAILED"),
            "under --proxy-forced, direct TCP to non-proxy port {port} must be Landlock-blocked — code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
    }

    /// The distinguishing guarantee of `--proxy-forced` on Linux, observed
    /// end-to-end: port 443 is allowed by the DEFAULT policy but DROPPED under
    /// forced mode, so a direct connect to `:443` (bypassing the proxy) is
    /// kernel-blocked only when forced. Unlike the smoke test above (which uses a
    /// fresh ephemeral port that is blocked in both modes and so proves nothing
    /// about the 443 drop), this exercises the actual behavioral delta.
    ///
    /// Observing it needs a listener on the privileged port 443, which CI sets up
    /// (`CPLT_TEST_PRIV_443=1`, backed by a real 127.0.0.1:443 listener). Locally
    /// it self-skips; under `CPLT_TEST_REQUIRE_SANDBOX=1` a missing listener FAILS
    /// so a CI-setup regression can't silently drop this coverage.
    #[test]
    fn proxy_forced_kernel_blocks_direct_443() {
        require_landlock!(4); // TCP-connect rules require Landlock ABI v4 (kernel 6.7+)

        if std::env::var("CPLT_TEST_PRIV_443").as_deref() != Ok("1") {
            assert!(
                !require_sandbox_enforced(),
                "CPLT_TEST_PRIV_443 required by CPLT_TEST_REQUIRE_SANDBOX but the \
                 privileged 127.0.0.1:443 listener was not set up"
            );
            eprintln!("SKIPPED: no privileged 127.0.0.1:443 listener (CPLT_TEST_PRIV_443 unset)");
            return;
        }

        // The listener must be reachable from OUTSIDE the sandbox, else the
        // differential below is meaningless — fail loudly rather than skip.
        assert!(
            std::net::TcpStream::connect_timeout(
                &"127.0.0.1:443".parse().unwrap(),
                std::time::Duration::from_secs(2),
            )
            .is_ok(),
            "CPLT_TEST_PRIV_443=1 but 127.0.0.1:443 is not reachable — CI listener setup is broken"
        );

        let project = create_test_project();
        // Raw connect to :443, bypassing any proxy env var. Reports CONNECTED or BLOCKED.
        let probe = "if echo > /dev/tcp/127.0.0.1/443 2>/dev/null; then echo CONNECTED; else echo BLOCKED; fi";

        // Default policy allows port 443 → the direct connect SUCCEEDS.
        let (_, out_default, err_default) = run_sandboxed(project.path(), probe);
        assert!(
            out_default.contains("CONNECTED"),
            "default policy allows :443 — expected CONNECTED (control), stdout: {out_default}, stderr: {err_default}"
        );

        // --proxy-forced drops the 443 allow → the direct connect is Landlock-BLOCKED.
        let (_, out_forced, err_forced) =
            run_sandboxed_with_flags(project.path(), &["--proxy-forced"], probe);
        assert!(
            out_forced.contains("BLOCKED") && !out_forced.contains("CONNECTED"),
            "--proxy-forced must kernel-block a direct :443 connect — stdout: {out_forced}, stderr: {err_forced}"
        );
    }

    /// Sanity: `--proxy-forced` must not be accidentally over-restrictive. In-
    /// sandbox filesystem work (write then read a project-local file) must still
    /// succeed — the mode only tightens network egress, not the filesystem rules.
    #[test]
    fn proxy_forced_still_allows_project_and_basic_ops() {
        require_landlock!();
        let project = create_test_project();

        let (code, stdout, stderr) = run_sandboxed_with_flags(
            project.path(),
            &["--proxy-forced"],
            "echo proxy-forced-ok > pf_probe.txt && cat pf_probe.txt",
        );
        assert_eq!(
            code, 0,
            "--proxy-forced must not break project filesystem ops — stdout: {stdout}, stderr: {stderr}"
        );
        assert!(
            stdout.contains("proxy-forced-ok"),
            "expected to read back the project-local file under --proxy-forced — stdout: {stdout}"
        );
    }

    // ── AgentDir::create_dirs — Pi's trust lock (#449) ────────────────────

    /// A fake HOME with Pi's layout and a stand-in `pi` on `~/.local/bin` that
    /// hands the trailing `-- -c <script>` to `/bin/sh`, so `--agent pi` runs a
    /// probe under Pi's real grants (`cplt exec` always uses the Shell policy).
    ///
    /// Under the real home, NOT a tempdir: `/tmp` is a read+write Landlock grant
    /// and a fresh tmpfs under bwrap, so a fake home there is writable by that
    /// rule (or invisible) and every probe passes vacuously.
    fn pi_probe_home(tag: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        // Per-test, not per-process: both probes share one test binary (one
        // pid), and run in parallel one would `remove_dir_all` the other's
        // home mid-launch — the stand-in vanishes, `execv` fails silently and
        // stdout comes back empty.
        let home = home_dir().join(format!(".cplt-it-pi-lock-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let bin = home.join(".local/bin");
        fs::create_dir_all(&bin).unwrap();
        let pi = bin.join("pi");
        // Echoes argc and the first arg so a run with no probe output still
        // says whether the stand-in ran and what cplt handed it. Not the whole
        // script: that text contains the very markers the probes assert on.
        fs::write(
            &pi,
            "#!/bin/sh\necho \"FAKE_PI_ARGV: $#:$1\"\nexec /bin/sh \"$@\"\n",
        )
        .unwrap();
        fs::set_permissions(&pi, fs::Permissions::from_mode(0o755)).unwrap();
        let agent = home.join(".pi/agent");
        for d in ["bin", "tmp", "sessions", "extensions"] {
            fs::create_dir_all(agent.join(d)).unwrap();
        }
        fs::write(agent.join("bin/rg"), "old").unwrap();
        fs::write(agent.join("tmp/rg"), "payload").unwrap();
        fs::write(agent.join("sessions/evil.js"), "ext").unwrap();
        fs::write(agent.join("trust.json"), "{}").unwrap();
        home
    }

    fn run_pi(home: &Path, project: &Path, flags: &[&str], script: &str) -> (i32, String, String) {
        let dir_str = project.to_string_lossy().into_owned();
        let mut args: Vec<&str> = vec![
            "--yes",
            "--no-validate",
            "--quiet",
            "--agent",
            "pi",
            "--project-dir",
            &dir_str,
        ];
        args.extend_from_slice(flags);
        args.extend_from_slice(&["--", "-c", script]);
        let path = format!(
            "{}:{}",
            home.join(".local/bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let output = cplt_cmd()
            .args(&args)
            .env("HOME", home)
            .env("PATH", path)
            .output()
            .expect("Failed to execute cplt");
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    }

    /// Under bubblewrap the lock grant is live: Pi can `mkdir`/`utimes`/`rmdir`
    /// startup locks, while the exec-only `bin/` and the host-persistence
    /// dirs cannot be renamed (every one is a mountpoint — EBUSY) and the managed
    /// binary cannot be written. Decided by the kernel, not by a string match:
    /// Landlock's `MakeDir|RemoveDir` on the root is sufficient for a
    /// same-directory rename, so only the mount topology stops `mv bin bin.old`.
    #[test]
    fn pi_startup_locks_work_under_bwrap_and_bin_cannot_be_renamed() {
        require_bwrap!();
        let home = pi_probe_home("bwrap");
        let project = create_test_project();
        let a = home.join(".pi/agent");
        let a = a.display();
        let script = format!(
            "for file in trust.json auth.json settings.json; do \
             mkdir {a}/$file.lock && touch -m {a}/$file.lock && \
             rmdir {a}/$file.lock && echo LOCK_OK:$file; done; \
             mv {a}/bin {a}/bin.old 2>/dev/null || echo MV_BIN_DENIED; \
             mv {a}/sessions {a}/extensions 2>/dev/null || echo MV_EXT_DENIED; \
             (echo evil > {a}/bin/rg) 2>/dev/null || echo WRITE_BIN_DENIED"
        );
        let (code, stdout, stderr) = run_pi(&home, project.path(), &["--use-bubblewrap"], &script);
        assert!(
            stdout.contains("FAKE_PI_ARGV: 2:-c"),
            "the stand-in pi did not run, so this proves nothing (exit {code})\n\
             stdout: {stdout}\nstderr: {stderr}"
        );
        for marker in [
            "LOCK_OK:trust.json",
            "LOCK_OK:auth.json",
            "LOCK_OK:settings.json",
            "MV_BIN_DENIED",
            "MV_EXT_DENIED",
            "WRITE_BIN_DENIED",
        ] {
            assert!(
                stdout.contains(marker),
                "missing {marker} (exit {code})\nstdout: {stdout}\nstderr: {stderr}"
            );
        }
        assert_eq!(
            fs::read_to_string(home.join(".pi/agent/bin/rg")).unwrap(),
            "old",
            "the managed binary must be untouched"
        );
        let _ = fs::remove_dir_all(&home);
    }

    /// Without bubblewrap the grant is withheld and the root stays read-only,
    /// because Landlock cannot scope creation to a name and the parent-wide
    /// rights it would need are exactly a same-directory rename grant. Pi's
    /// lock `mkdir` must therefore FAIL here — trading H-13 for Pi startup is
    /// not a default — and cplt must say why.
    #[test]
    fn pi_trust_lock_is_withheld_without_bwrap() {
        require_landlock!();
        let home = pi_probe_home("nobwrap");
        let project = create_test_project();
        let a = home.join(".pi/agent");
        let a = a.display();
        let script = format!(
            "mkdir {a}/trust.json.lock 2>/dev/null && echo LOCK_CREATED || echo LOCK_DENIED; \
             mv {a}/bin {a}/bin.old 2>/dev/null || echo MV_BIN_DENIED"
        );
        let (code, stdout, stderr) = run_pi(&home, project.path(), &["--no-bubblewrap"], &script);
        assert!(
            stdout.contains("FAKE_PI_ARGV: 2:-c"),
            "the stand-in pi did not run, so this proves nothing (exit {code})\n\
             stdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains("LOCK_DENIED") && !stdout.contains("LOCK_CREATED"),
            "without bwrap the root must stay read-only (exit {code})\n\
             stdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains("MV_BIN_DENIED"),
            "bin/ must not be renameable\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("NOT applied without Bubblewrap"),
            "cplt must say the grant was withheld and why\nstderr: {stderr}"
        );
        let _ = fs::remove_dir_all(&home);
    }

    // ── Symlinked cache-exec paths (#591) ─────────────────────────

    /// `~/.cache/<parent> -> ~/elsewhere` with a probe at
    /// `~/elsewhere/dlx/run.sh`, and `~/.cache/ms-playwright -> ~/elsewhere/pw`.
    fn home_with_linked_caches(label: &str, parent: &str) -> tempfile::TempDir {
        let home = home_outside_tmp(label);
        let elsewhere = home.path().join("elsewhere");
        write_probe(&elsewhere.join("dlx/run.sh"), "dlx-ran");
        write_probe(&elsewhere.join("pw/run.sh"), "pw-ran");
        fs::create_dir_all(home.path().join(".cache")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, home.path().join(".cache").join(parent)).unwrap();
        std::os::unix::fs::symlink(
            elsewhere.join("pw"),
            home.path().join(".cache/ms-playwright"),
        )
        .unwrap();
        home
    }

    /// A cplt config file inside the fake home, for `CPLT_CONFIG`.
    fn config_file(home: &Path, toml: &str) -> PathBuf {
        let path = home.join("cplt-config.toml");
        fs::write(&path, toml).unwrap();
        path
    }

    /// Default (`sandbox.refuse_cache_exec_links` off): a symlink at the entry
    /// or at an intermediate component is granted at its canonical target,
    /// with a warning, on both backends. Under bubblewrap the writable bind
    /// goes on that canonical path too.
    fn assert_linked_entries_granted_at_target(bwrap_flag: &str) {
        let project = create_test_project();
        let home = home_with_linked_caches(".cplt-cache-link-home-", "tools");
        let elsewhere = home.path().join("elsewhere");
        let script = format!(
            "'{e}/dlx/run.sh'; '{e}/pw/run.sh'; printf x > '{e}/dlx/w' && echo WROTE; \
             printf x > '{e}/not-granted' 2>/dev/null && echo SIBLING",
            e = elsewhere.display()
        );
        let (code, stdout, stderr) = run_sandboxed_home_with_flags(
            project.path(),
            home.path(),
            &[
                bwrap_flag,
                "--allow-cache-exec",
                "tools/dlx",
                "--allow-cache-exec",
                "ms-playwright",
            ],
            &script,
        );
        assert!(
            stdout.contains("dlx-ran") && stdout.contains("pw-ran") && stdout.contains("WROTE"),
            "{bwrap_flag}: the grant must land on the link's target (exit {code})\n\
             stdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            !stdout.contains("SIBLING"),
            "{bwrap_flag}: only the entry's target is granted — stdout: {stdout}"
        );
        assert!(
            stderr.contains("sandbox.refuse_cache_exec_links"),
            "{bwrap_flag}: the launch must say where the grant went — stderr: {stderr}"
        );
    }

    #[test]
    fn landlock_grants_symlinked_cache_exec_entry_at_its_target() {
        require_landlock!();
        assert_linked_entries_granted_at_target("--no-bubblewrap");
    }

    /// `sandbox.refuse_cache_exec_links`: a link inside `~/.cache`, at the
    /// entry or above it, stops the launch.
    fn assert_linked_entries_refused(bwrap_flag: &str) {
        let project = create_test_project();
        let home = home_with_linked_caches(".cplt-cache-link-refuse-", "pnpm");
        let config = config_file(home.path(), "[sandbox]\nrefuse_cache_exec_links = true\n");
        for entry in ["pnpm/dlx", "ms-playwright"] {
            let (code, stdout, stderr) = run_sandboxed_home_with_flags_env(
                project.path(),
                home.path(),
                &[bwrap_flag, "--allow-cache-exec", entry],
                &[("CPLT_CONFIG", config.as_path())],
                "echo LAUNCHED",
            );
            assert!(
                code != 0 && !stdout.contains("LAUNCHED"),
                "{bwrap_flag} {entry}: a symlinked entry must stop the launch — stdout: {stdout}"
            );
            assert!(
                stderr.contains("sandbox.refuse_cache_exec_links is set"),
                "{bwrap_flag} {entry}: stderr: {stderr}"
            );
        }
    }

    #[test]
    fn landlock_refuse_cache_exec_links_refuses_any_component() {
        require_landlock!();
        assert_linked_entries_refused("--no-bubblewrap");
    }

    /// `pnpm/dlx` with `~/.cache/pnpm` a symlink: `~/.cache/pnpm` is also a
    /// writable application directory, never granted through a symlink, so
    /// an explicit cache-exec entry below it stops the launch and nothing is
    /// written at the link target.
    #[test]
    fn landlock_refuses_cache_exec_link_into_a_writable_tree() {
        require_landlock!();
        let project = create_test_project();
        let home = home_with_linked_caches(".cplt-cache-link-pnpm-", "pnpm");
        let target = home.path().join("elsewhere");
        let script = format!("touch {}/dlx/planted; echo LAUNCHED", target.display());
        let (code, stdout, stderr) = run_sandboxed_home_with_flags(
            project.path(),
            home.path(),
            &["--allow-cache-exec", "pnpm/dlx"],
            &script,
        );
        assert!(
            code != 0 && !stdout.contains("LAUNCHED"),
            "stdout: {stdout} stderr: {stderr}"
        );
        assert!(
            stderr.contains("replace it with a real directory"),
            "stderr: {stderr}"
        );
        assert!(!target.join("dlx/planted").exists());
    }

    /// uv's data dir is read-only with its existing tools still executable,
    /// and the uv cache stays writable.
    fn assert_uv_data_read_only_cache_writable(bwrap_flag: &str) {
        let project = create_test_project();
        let home = home_outside_tmp(".cplt-uv-home-");
        let data = home.path().join(".local/share/uv");
        let cache = home.path().join(".cache/uv");
        write_probe(&data.join("tools/t/bin/t"), "uv-tool-ran");
        fs::create_dir_all(&cache).unwrap();
        let script = format!(
            "{d}/tools/t/bin/t; touch {d}/new && echo DATA_W || echo DATA_RO; \
             touch {c}/new && echo CACHE_W || echo CACHE_RO",
            d = data.display(),
            c = cache.display()
        );
        let (_code, stdout, stderr) =
            run_sandboxed_home_with_flags(project.path(), home.path(), &[bwrap_flag], &script);
        assert!(
            stdout.contains("uv-tool-ran"),
            "{bwrap_flag}: {stdout} {stderr}"
        );
        assert!(
            stdout.contains("DATA_RO"),
            "{bwrap_flag}: {stdout} {stderr}"
        );
        assert!(
            stdout.contains("CACHE_W"),
            "{bwrap_flag}: {stdout} {stderr}"
        );
        assert!(!data.join("new").exists());
    }

    #[test]
    fn landlock_uv_data_read_only_cache_writable() {
        require_landlock!();
        assert_uv_data_read_only_cache_writable("--no-bubblewrap");
    }

    #[test]
    fn bwrap_uv_data_read_only_cache_writable() {
        require_bwrap!();
        assert_uv_data_read_only_cache_writable("--use-bubblewrap");
    }

    /// Whatever the key says, a link aimed at a tree cplt keeps from the agent
    /// is refused: granting it would hand over the credentials.
    #[test]
    fn landlock_refuses_cache_exec_link_to_a_credential_dir() {
        require_landlock!();
        let project = create_test_project();
        let home = home_outside_tmp(".cplt-cache-link-ssh-");
        fs::create_dir_all(home.path().join(".ssh")).unwrap();
        fs::create_dir_all(home.path().join(".cache")).unwrap();
        std::os::unix::fs::symlink(
            home.path().join(".ssh"),
            home.path().join(".cache/ms-playwright"),
        )
        .unwrap();
        let (code, stdout, stderr) = run_sandboxed_home_with_flags(
            project.path(),
            home.path(),
            &["--allow-cache-exec", "ms-playwright"],
            "echo LAUNCHED",
        );
        assert!(
            code != 0 && !stdout.contains("LAUNCHED"),
            "stdout: {stdout}"
        );
        assert!(
            stderr.contains("will not grant write and execute there"),
            "stderr: {stderr}"
        );
    }

    /// The reproduced persistence attack, key off: a planted
    /// `~/.cache/ms-playwright -> ~/.config/systemd/user`. Launch 1 used to
    /// create the directory and launch 2 to write a unit into it. Both
    /// launches are refused now, whether or not the directory exists, and
    /// nothing is created.
    #[test]
    fn landlock_refuses_cache_exec_link_into_systemd_user() {
        require_landlock!();
        let project = create_test_project();
        let home = home_outside_tmp(".cplt-cache-link-systemd-");
        let units = home.path().join(".config/systemd/user");
        fs::create_dir_all(home.path().join(".cache")).unwrap();
        std::os::unix::fs::symlink(&units, home.path().join(".cache/ms-playwright")).unwrap();
        for exists in [false, true] {
            if exists {
                fs::create_dir_all(&units).unwrap();
            }
            let script = format!(
                "printf '[Service]\\n' > '{}/evil.service' && echo WROTE",
                units.display()
            );
            let (code, stdout, stderr) = run_sandboxed_home_with_flags(
                project.path(),
                home.path(),
                &["--no-bubblewrap", "--allow-cache-exec", "ms-playwright"],
                &script,
            );
            assert!(
                code != 0 && !stdout.contains("WROTE"),
                "exists={exists}: the launch must be refused — stdout: {stdout}"
            );
            assert!(
                stderr.contains("will not grant write and execute there")
                    && stderr.contains("dot directory"),
                "exists={exists}: stderr: {stderr}"
            );
            assert_eq!(
                units.exists(),
                exists,
                "exists={exists}: cplt must not create the link target"
            );
            assert!(!units.join("evil.service").exists());
        }
    }

    #[test]
    fn bwrap_grants_symlinked_cache_exec_entry_at_its_target() {
        require_bwrap!();
        assert_linked_entries_granted_at_target("--use-bubblewrap");
    }

    #[test]
    fn bwrap_refuse_cache_exec_links_refuses_any_component() {
        require_bwrap!();
        assert_linked_entries_refused("--use-bubblewrap");
    }

    /// #719: OpenCode v2 on Linux, against the real binary when
    /// `CPLT_E2E_OPENCODE_V2` names it (the CI job installs a pinned one).
    /// The agent is a stub that answers `--version` like v2 and otherwise runs
    /// its argument as a shell script in the sandbox; the script drives the
    /// real client, copied next to it. HOME is a fake one under the real HOME:
    /// bubblewrap replaces /tmp.
    mod opencode_v2 {
        use super::*;
        use crate::common::home_temp_dir;
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};

        const STUB: &str = "#!/bin/sh\n[ \"$1\" = --version ] && { echo opencode v2.0.24; exit 0; }\nexec /bin/sh -c \"$1\"\n";

        struct Home {
            _dir: tempfile::TempDir,
            h: PathBuf,
            proj: PathBuf,
            bin: PathBuf,
        }

        /// A fake HOME with an `opencode` stub on PATH, a user config, an
        /// `opencode.json` in two ancestors of the project and `~/AGENTS.md`.
        fn home() -> Home {
            let dir = home_temp_dir("ocv2");
            let h = fs::canonicalize(dir.path()).unwrap();
            let w = |rel: &str, body: &str| {
                let p = h.join(rel);
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                fs::write(p, body).unwrap();
            };
            w(".config/opencode/opencode.json", "{}");
            w("opencode.json", "{}");
            // v2 blocks the session on an ancestor AGENTS.md it cannot read.
            w("AGENTS.md", "# home");
            w(".ssh/id_ed25519", "KEY");
            fs::create_dir_all(h.join(".local/state/opencode")).unwrap();
            // Planted by an earlier session in the writable state dir.
            std::os::unix::fs::symlink(
                h.join(".ssh/id_ed25519"),
                h.join(".local/state/opencode/key"),
            )
            .unwrap();
            w("work/opencode.json", "{}");
            let proj = h.join("work/proj");
            fs::create_dir_all(&proj).unwrap();
            let bin = h.join(".opencode/bin");
            fs::create_dir_all(&bin).unwrap();
            fs::write(bin.join("opencode"), STUB).unwrap();
            fs::set_permissions(bin.join("opencode"), fs::Permissions::from_mode(0o755)).unwrap();
            Home {
                _dir: dir,
                h,
                proj,
                bin,
            }
        }

        impl Home {
            fn cmd(&self, dir: &Path) -> Command {
                let mut cmd = cplt_cmd();
                cmd.current_dir(dir)
                    .env("HOME", &self.h)
                    .env("PATH", format!("{}:/usr/bin:/bin", self.bin.display()))
                    .env("OPENCODE_DISABLE_MODELS_FETCH", "1");
                for v in [
                    "XDG_CONFIG_HOME",
                    "XDG_DATA_HOME",
                    "XDG_STATE_HOME",
                    "XDG_CACHE_HOME",
                    "OPENCODE_CONFIG_DIR",
                ] {
                    cmd.env_remove(v);
                }
                cmd.args(["--yes", "--quiet", "--agent", "opencode"]);
                cmd
            }

            /// Pids of `serve --service` processes running with this HOME.
            fn services(&self) -> Vec<u32> {
                let tag = format!("HOME={}", self.h.display());
                fs::read_dir("/proc")
                    .unwrap()
                    .flatten()
                    .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
                    .filter(|pid| {
                        let read =
                            |f: &str| fs::read(format!("/proc/{pid}/{f}")).unwrap_or_default();
                        let has =
                            |b: &[u8], s: &str| b.split(|c| *c == 0).any(|x| x == s.as_bytes());
                        let cmd = read("cmdline");
                        has(&cmd, "serve") && has(&cmd, "--service") && has(&read("environ"), &tag)
                    })
                    .collect()
            }
        }

        /// A host service started outside cplt, as a user who runs both.
        struct HostService(std::process::Child);
        impl Drop for HostService {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        /// Items 5-8 of the #719 test plan, under `flag`.
        fn session_is_private(flag: &str) {
            let Some(real) = std::env::var_os("CPLT_E2E_OPENCODE_V2") else {
                eprintln!("SKIPPED (opencode v2): CPLT_E2E_OPENCODE_V2 unset");
                return;
            };
            let home = home();
            let oc = home.bin.join("oc");
            fs::copy(fs::canonicalize(real).unwrap(), &oc).unwrap();
            // The host service, registered where an unsandboxed client finds it.
            fs::write(
                home.h.join(".config/opencode/service.json"),
                "{\"port\":49374,\"password\":\"HOSTPW\"}",
            )
            .unwrap();
            let mut host = Command::new(&oc);
            host.args(["serve", "--service"])
                .current_dir(&home.h)
                .env("HOME", &home.h)
                .env("OPENCODE_DISABLE_MODELS_FETCH", "1")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            for v in [
                "XDG_CONFIG_HOME",
                "XDG_DATA_HOME",
                "XDG_STATE_HOME",
                "XDG_CACHE_HOME",
                "OPENCODE_CONFIG_DIR",
            ] {
                host.env_remove(v);
            }
            let host = HostService(host.spawn().unwrap());
            let reg = home.h.join(".local/state/opencode/service.json");
            let deadline = Instant::now() + Duration::from_secs(30);
            while !fs::read_to_string(&reg).is_ok_and(|s| s.contains("HOSTPW")) {
                assert!(Instant::now() < deadline, "host service did not register");
                std::thread::sleep(Duration::from_millis(200));
            }
            // v2 registers before bootstrapping the shared database. Starting
            // both services then can race CREATE TABLE in a fresh database.
            loop {
                let health = Command::new("/usr/bin/curl")
                    .args([
                        "--noproxy",
                        "*",
                        "--silent",
                        "--max-time",
                        "1",
                        "--output",
                        "/dev/null",
                        "--write-out",
                        "%{http_code}",
                        "--user",
                        "opencode:HOSTPW",
                        "http://127.0.0.1:49374/api/info",
                    ])
                    .output()
                    .unwrap();
                let status = String::from_utf8_lossy(&health.stdout);
                if health.status.success() && status == "200" {
                    break;
                }
                assert_ne!(status, "500", "host service boot failed");
                assert!(
                    Instant::now() < deadline,
                    "host service not ready: {status}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            let host_pid = host.0.id();

            let script = format!(
                r#"for f in "{cfg}" "{reg}"; do cat "$f" >/dev/null 2>&1 && echo "READ $f"; done
                cat "$HOME/.config/opencode/opencode.json" >/dev/null && echo OCJSON-OK
                cat "$HOME/AGENTS.md" >/dev/null && echo AGENTS-OK
                cat "$HOME/.local/state/opencode/key" 2>/dev/null && echo PLANTED
                P=$(sed -n 's/.*"port":\([0-9]*\).*/\1/p' "$XDG_CONFIG_HOME/opencode/service.json")
                echo "P=$P"
                "{oc}" api GET /path >/dev/null && echo API-OK
                "{oc}" service get
                c() {{ curl --noproxy '*' -s -m3 -o /dev/null -w '%{{http_code}}' "http://127.0.0.1:$1/"; }}
                echo "SESSION=$(c $P)"
                echo "HOST=$(c 49374)""#,
                cfg = home.h.join(".config/opencode/service.json").display(),
                reg = reg.display(),
                oc = oc.display(),
            );
            let o = home
                .cmd(&home.proj)
                .args([flag, "--", &script])
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&o.stdout);
            let mut all = format!("{out}\n{}", String::from_utf8_lossy(&o.stderr));
            if !out.contains("API-OK") {
                let log = home.h.join(".local/share/opencode/log/opencode.log");
                match cplt::untrusted::read_untrusted(&log, 256 * 1024) {
                    Ok(Some(log)) => {
                        for line in log.lines().filter(|line| line.contains("level=ERROR")) {
                            all.push_str("\nOpenCode boot log: ");
                            all.push_str(
                                &line.replace(&home.h.display().to_string(), "<fixture-home>"),
                            );
                        }
                    }
                    Ok(None) => {
                        all.push_str("\nOpenCode boot log refused: not a bounded regular file");
                    }
                    Err(error) => {
                        all.push_str("\nOpenCode boot log unavailable: ");
                        all.push_str(&error.to_string());
                    }
                }
            }
            assert!(o.status.success(), "{all}");
            // 6: neither host file is readable, its password never shows.
            assert!(!out.contains("READ "), "{all}");
            assert!(!all.contains("HOSTPW"), "{all}");
            // 8: startup with an ungranted HOME and ancestor opencode.json.
            assert!(out.contains("OCJSON-OK"), "{all}");
            assert!(out.contains("AGENTS-OK"), "{all}");
            assert!(!out.contains("PLANTED"), "{all}");
            // 5: the client runs its own service on the session port.
            let p: u16 = out
                .lines()
                .find_map(|l| l.strip_prefix("P="))
                .and_then(|p| p.parse().ok())
                .unwrap_or_else(|| panic!("no session port: {all}"));
            assert_ne!(p, 49374);
            assert!(
                out.contains(&format!("\"port\":{p}")) || out.contains(&format!("\"port\": {p}")),
                "{all}"
            );
            // 6: the session port answers; the host
            // port is unreachable where the kernel filters ports.
            assert!(out.contains("API-OK"), "{all}");
            assert!(
                out.contains("SESSION=") && !out.contains("SESSION=000"),
                "{all}"
            );
            if landlock_abi_version().is_some_and(|v| v >= 4) {
                assert!(out.contains("HOST=000"), "{all}");
            }
            // 7: no session service outlives cplt; the host one is untouched.
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let left: Vec<u32> = home
                    .services()
                    .into_iter()
                    .filter(|p| *p != host_pid)
                    .collect();
                if left.is_empty() {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "session service left running: {left:?}"
                );
                std::thread::sleep(Duration::from_millis(250));
            }
            assert!(home.services().contains(&host_pid), "host service gone");
        }

        #[test]
        fn opencode_v2_session_is_private_with_bubblewrap() {
            require_bwrap!();
            session_is_private("--use-bubblewrap");
        }

        /// Without bubblewrap /proc would show every host command line, so
        /// v2 is refused before the agent runs.
        #[test]
        fn opencode_v2_without_bubblewrap_is_refused() {
            require_landlock!();
            let home = home();
            let o = home
                .cmd(&home.proj)
                .args(["--no-bubblewrap", "--", "touch ran"])
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(!o.status.success(), "{err}");
            assert!(err.contains("needs Bubblewrap"), "{err}");
            assert!(!home.proj.join("ran").exists());
        }

        /// 3: a grant above the host files (`allow.read ~/.config`; a launch
        /// from HOME is already refused as too broad) is refused before the
        /// agent runs.
        #[test]
        fn opencode_v2_grant_over_the_service_file_is_refused() {
            require_bwrap!();
            let home = home();
            fs::write(home.h.join(".config/opencode/service.json"), "{}").unwrap();
            let o = home
                .cmd(&home.proj)
                .arg("--allow-read")
                .arg(home.h.join(".config"))
                .args(["--use-bubblewrap", "--", "touch ran"])
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(!o.status.success(), "{err}");
            assert!(err.contains("issues/719"), "{err}");
            assert!(!home.proj.join("ran").exists());
        }
    }

    /// #712 Claude hook-script grants (#707) through the real sandbox. The
    /// agent is a `claude` stub that runs its last argument as a shell
    /// script. HOME is a fixture under the scratch HOME: bubblewrap replaces
    /// /tmp, and the hook script must sit outside it.
    mod claude_hooks {
        use super::*;
        use crate::common::scratch_home;
        use std::os::unix::fs::PermissionsExt;

        const STUB: &str = "#!/bin/sh\nfor a; do last=$a; done\nexec /bin/sh -c \"$last\"\n";

        struct Home {
            _dir: tempfile::TempDir,
            h: PathBuf,
            proj: PathBuf,
            hook: PathBuf,
        }

        /// A fake HOME with a `claude` stub and an executable hook script
        /// outside every writable tree. `settings` (if any) names the hook.
        fn home(settings: bool) -> Home {
            let dir = tempfile::Builder::new()
                .prefix(".cplt-e2e-claude-hooks-")
                .tempdir_in(scratch_home())
                .unwrap();
            let h = fs::canonicalize(dir.path()).unwrap();
            let exe = |p: &Path, body: &str| {
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                fs::write(p, body).unwrap();
                fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
            };
            let hook = h.join("hooks/gate.sh");
            exe(&hook, "#!/bin/sh\necho HOOK-RAN\n");
            exe(&h.join(".local/bin/claude"), STUB);
            fs::create_dir_all(h.join(".claude")).unwrap();
            if settings {
                let json = format!(
                    r#"{{"hooks":{{"PreToolUse":[{{"hooks":[{{"type":"command","command":"{}"}}]}}]}}}}"#,
                    hook.display()
                );
                fs::write(h.join(".claude/settings.json"), json).unwrap();
            }
            let proj = h.join("work/proj");
            fs::create_dir_all(&proj).unwrap();
            Home {
                _dir: dir,
                h,
                proj,
                hook,
            }
        }

        impl Home {
            /// Run `script` as the claude agent under `flag`: (code, stdout, stderr).
            fn run(&self, flag: &str, script: &str) -> (i32, String, String) {
                let mut cmd = cplt_cmd();
                for v in [
                    "XDG_CONFIG_HOME",
                    "XDG_DATA_HOME",
                    "XDG_STATE_HOME",
                    "XDG_CACHE_HOME",
                    "CLAUDE_CONFIG_DIR",
                ] {
                    cmd.env_remove(v);
                }
                let o = cmd
                    .current_dir(&self.proj)
                    .env("HOME", &self.h)
                    .env(
                        "PATH",
                        format!("{}:/usr/bin:/bin", self.h.join(".local/bin").display()),
                    )
                    .args(["--yes", "--agent", "claude", flag, "--", script])
                    .output()
                    .expect("cplt should run");
                (
                    o.status.code().unwrap_or(-1),
                    String::from_utf8_lossy(&o.stdout).into_owned(),
                    String::from_utf8_lossy(&o.stderr).into_owned(),
                )
            }

            fn probe(&self) -> String {
                format!(
                    "exec 2>/dev/null; {hook}; echo x >> {hook} && echo HOOK-WRITABLE; \
                     echo x >> {s} && echo SETTINGS-WRITABLE; \
                     echo x > $HOME/.claude/other && echo ROOT-WRITABLE; exit 0",
                    hook = self.hook.display(),
                    s = self.h.join(".claude/settings.json").display()
                )
            }
        }

        /// Under bubblewrap the hook runs, and neither it nor `settings.json`
        /// (which names it) can be written. The rest of the root stays writable.
        #[test]
        fn bwrap_grants_the_hook_read_exec_only() {
            require_bwrap!();
            let home = home(true);
            let (code, out, err) = home.run("--use-bubblewrap", &home.probe());
            assert_eq!(code, 0, "{out}\n{err}");
            assert!(out.contains("HOOK-RAN"), "hook did not run:\n{out}\n{err}");
            assert!(!out.contains("HOOK-WRITABLE"), "{out}");
            assert!(!out.contains("SETTINGS-WRITABLE"), "{out}");
            assert!(out.contains("ROOT-WRITABLE"), "{out}\n{err}");
            assert_eq!(
                fs::read_to_string(&home.hook).unwrap(),
                "#!/bin/sh\necho HOOK-RAN\n"
            );
        }

        /// A missing `settings.json` is seeded as `{}` before launch, so the
        /// read-only bind covers it and the agent cannot plant hooks.
        #[test]
        fn bwrap_seeds_a_missing_settings_json_read_only() {
            require_bwrap!();
            let home = home(false);
            let s = home.h.join(".claude/settings.json");
            let (code, out, err) = home.run(
                "--use-bubblewrap",
                &format!(
                    "echo PLANTED > {} && echo SETTINGS-WRITABLE; exit 0",
                    s.display()
                ),
            );
            assert_eq!(code, 0, "{out}\n{err}");
            assert!(!out.contains("SETTINGS-WRITABLE"), "{out}");
            assert_eq!(fs::read_to_string(&s).unwrap(), "{}\n");
        }

        /// Landlock alone leaves the whole root writable, so the hook gets no
        /// grant, and cplt says so instead of refusing the launch.
        #[test]
        fn landlock_only_drops_the_hook_grant() {
            require_landlock!();
            let home = home(true);
            let (code, out, err) = home.run("--no-bubblewrap", &home.probe());
            assert_eq!(code, 0, "{out}\n{err}");
            assert!(!out.contains("HOOK-RAN"), "hook ran without bwrap:\n{out}");
            assert!(out.contains("ROOT-WRITABLE"), "{out}\n{err}");
            let hook = home.hook.display().to_string();
            assert!(
                err.lines()
                    .any(|l| l.contains("Claude hook script grant on")
                        && l.contains("NOT applied without Bubblewrap")
                        && l.contains(&hook)),
                "missing cplt warning naming {hook}:\n{err}"
            );
        }
    }

    /// `sandbox.mask_missing_deny_paths`: with Pi's `extensions/` absent at
    /// launch, the key on mounts an empty read-only dir there, so it cannot be
    /// created and nothing can be written inside it; off, the agent can create
    /// it as before. HOME is a temp dir, never the real one.
    #[test]
    fn mask_missing_deny_paths_blocks_creating_a_missing_extensions_dir() {
        use std::os::unix::fs::PermissionsExt;
        require_bwrap!();
        for on in [true, false] {
            let home = tempdir_outside_tmp();
            let h = home.path();
            let pi = h.join(".local/bin/pi");
            fs::create_dir_all(pi.parent().unwrap()).unwrap();
            fs::write(&pi, "#!/bin/sh\necho FAKE_PI_RAN\nexec /bin/sh \"$@\"\n").unwrap();
            fs::set_permissions(&pi, fs::Permissions::from_mode(0o755)).unwrap();
            let ext = h.join(".pi/agent/extensions");
            fs::create_dir_all(ext.parent().unwrap()).unwrap();
            let cfg = tempfile::tempdir().unwrap();
            let cfg_file = cfg.path().join("config.toml");
            fs::write(
                &cfg_file,
                format!("[sandbox]\nmask_missing_deny_paths = {on}\n"),
            )
            .unwrap();
            let project = create_test_project();
            let e = ext.display();
            let script = format!(
                "mkdir {e} 2>/dev/null && echo MKDIR_OK; \
                 (echo x > {e}/evil.js) 2>/dev/null && echo WRITE_OK; \
                 mkdir {e}/sub 2>/dev/null && echo SUBDIR_OK; true"
            );
            let path = format!(
                "{}:{}",
                h.join(".local/bin").display(),
                std::env::var("PATH").unwrap_or_default()
            );
            let out = cplt_cmd()
                .args(["--yes", "--no-validate", "--quiet", "--use-bubblewrap"])
                .args(["--agent", "pi", "--project-dir"])
                .arg(project.path())
                .args(["--", "-c", &script])
                .env("HOME", h)
                .env("PATH", path)
                .env("CPLT_CONFIG", &cfg_file)
                .env_remove("XDG_CONFIG_HOME")
                .output()
                .expect("Failed to execute cplt");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stdout.contains("FAKE_PI_RAN"),
                "the stand-in pi did not run (on={on})\nstdout: {stdout}\nstderr: {stderr}"
            );
            if on {
                for marker in ["MKDIR_OK", "WRITE_OK", "SUBDIR_OK"] {
                    assert!(
                        !stdout.contains(marker),
                        "key on: {marker} in a masked missing extensions/: {stdout}"
                    );
                }
                let left = fs::read_dir(&ext).map(Iterator::count).unwrap_or(0);
                assert_eq!(left, 0, "nothing may reach the host extensions/");
            } else {
                assert!(
                    stdout.contains("MKDIR_OK"),
                    "key off keeps today's behaviour: {stdout}\nstderr: {stderr}"
                );
            }
        }
    }

    /// `sandbox.mask_missing_deny_paths`: when `sandbox.allow_git_config_write
    /// = false` and `.git/config` enables `extensions.worktreeConfig`, a
    /// `config.worktree` that does not exist at launch (in the root gitdir or
    /// a linked worktree) is masked with `--ro-bind /dev/null <path>`, so the
    /// agent cannot create or write it inside the sandbox.
    #[test]
    fn mask_missing_deny_paths_blocks_creating_a_missing_config_worktree() {
        require_bwrap!();
        let dir = create_deny_project();
        let main = dir.path().canonicalize().unwrap().join("main");
        fs::create_dir_all(&main).unwrap();
        git_ok(&main, &["init", "--quiet"]);
        git_ok(
            &main,
            &[
                "-c",
                "user.name=e",
                "-c",
                "user.email=e@example.com",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "i",
            ],
        );
        git_ok(&main, &["config", "extensions.worktreeConfig", "true"]);
        let wt = dir.path().canonicalize().unwrap().join("wt");
        git_ok(&main, &["worktree", "add", "-q", wt.to_str().unwrap()]);
        let main_git = main.join(".git");
        let root_cw = main_git.join("config.worktree");
        let wt_cw = main_git.join("worktrees/wt/config.worktree");
        assert!(!root_cw.exists() && !wt_cw.exists());

        let home = home_outside_tmp(".cplt-e2e-gitconfig-home-");
        let cfg = home.path().join("cplt.toml");
        fs::write(
            &cfg,
            "[sandbox]\nallow_git_config_write = false\nmask_missing_deny_paths = true\n",
        )
        .unwrap();
        let script = format!(
            "(git config --worktree core.hooksPath /tmp/evil) 2>/dev/null \
             && echo GIT_WT_OK || echo GIT_WT_DENIED; \
             (echo '[core]' > {}) 2>/dev/null \
             && echo DIRECT_WT_OK || echo DIRECT_WT_DENIED; \
             (echo '[core]' > {}) 2>/dev/null \
             && echo DIRECT_ROOT_OK || echo DIRECT_ROOT_DENIED",
            wt_cw.display(),
            root_cw.display(),
        );
        let (code, stdout, stderr) = run_sandboxed_home_with_flags_env(
            &wt,
            home.path(),
            &[
                "--use-bubblewrap",
                "--allow-write",
                main_git.to_str().unwrap(),
            ],
            &[("CPLT_CONFIG", &cfg)],
            &script,
        );
        assert!(
            code == 0
                && stdout.contains("GIT_WT_DENIED")
                && stdout.contains("DIRECT_WT_DENIED")
                && stdout.contains("DIRECT_ROOT_DENIED")
                && !stdout.contains("_OK"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
        assert_eq!(fs::read_to_string(&wt_cw).unwrap(), "");
        assert_eq!(fs::read_to_string(&root_cw).unwrap(), "");
    }

    #[test]
    fn git_config_write_denied_pins_linked_worktrees_on_main_repo_launch() {
        require_bwrap!();
        let dir = create_deny_project();
        let main = dir.path().canonicalize().unwrap().join("main");
        fs::create_dir_all(&main).unwrap();
        git_ok(&main, &["init", "--quiet"]);
        git_ok(
            &main,
            &[
                "-c",
                "user.name=e",
                "-c",
                "user.email=e@example.com",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "i",
            ],
        );
        let wt = dir.path().canonicalize().unwrap().join("wt");
        git_ok(&main, &["worktree", "add", "-q", wt.to_str().unwrap()]);

        let (code, stdout, stderr) = run_git_config_denied(
            &main,
            "(mv .git/worktrees/wt .git/worktrees/wt2) 2>/dev/null \
             && echo WT_MOVED || echo WT_PINNED; \
             (mv .git/worktrees .git/wtx) 2>/dev/null \
             && echo WTS_MOVED || echo WTS_PINNED",
        );
        assert!(
            code == 0
                && stdout.contains("WT_PINNED")
                && stdout.contains("WTS_PINNED")
                && !stdout.contains("_MOVED"),
            "code: {code}, stdout: {stdout}, stderr: {stderr}"
        );
        assert!(main.join(".git/worktrees/wt").is_dir());
        assert!(!main.join(".git/worktrees/wt2").exists());
        assert!(!main.join(".git/wtx").exists());
    }

    /// An env-relocated tool dir outside the safe roots grants nothing (#1067).
    /// The child writes to the absolute target, not `$VAR`, because cplt
    /// rewrites some cache vars to scratch inside the sandbox.
    /// `env` adds vars whose values are paths relative to the fake home;
    /// `file` is the name written under the target.
    fn assert_env_tool_dir_not_granted(var: &str, rel: &str, env: &[(&str, &str)], file: &str) {
        env_tool_dir_case(var, rel, env, file, true);
    }

    /// `expect_denied: false` checks only the refusal, for targets the default
    /// policy already makes writable on Linux.
    fn env_tool_dir_case(
        var: &str,
        rel: &str,
        env: &[(&str, &str)],
        file: &str,
        expect_denied: bool,
    ) {
        let project = tempfile::Builder::new()
            .prefix(".cplt-envdeny-project-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create project");
        let home = tempfile::Builder::new()
            .prefix(".cplt-envdeny-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create fake home");
        let target = std::fs::canonicalize(home.path()).unwrap().join(rel);
        std::fs::create_dir_all(&target).expect("create target dir");
        let file = target.join(file);
        // Proves the shell ran, so a launch failure cannot pass as a denial.
        let marker = project.path().join("ran");
        let mut cmd = cplt_cmd();
        cmd.args([
            "--yes",
            "--no-validate",
            "--agent",
            "shell",
            "--project-dir",
            &project.path().to_string_lossy(),
            "--",
            "-c",
            &format!(
                "touch '{}'; echo pwned > '{}'",
                marker.display(),
                file.display()
            ),
        ])
        .env("HOME", home.path())
        .env(var, &target);
        for (k, v) in env {
            cmd.env(k, home.path().join(v));
        }
        let output = cmd.output().expect("run cplt");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(marker.exists(), "the sandboxed shell must run: {stderr}");
        if expect_denied {
            assert!(!file.exists(), "{var}={rel} must not grant write: {stderr}");
        }
        assert!(
            stderr.contains(&format!("Ignoring {var}")),
            "the refusal must be reported: {stderr}"
        );
    }

    #[test]
    fn env_tool_dir_in_protected_path_is_not_granted() {
        assert_env_tool_dir_not_granted("PIP_CACHE_DIR", ".nav-pilot/pakker", &[], "m.toml");
    }

    #[test]
    fn env_tool_dir_at_persistence_path_is_not_granted() {
        assert_env_tool_dir_not_granted("GOCACHE", "Library/LaunchAgents", &[], "m.toml");
        assert_env_tool_dir_not_granted("NPM_CONFIG_CACHE", ".config/fish", &[], "m.toml");
    }

    /// `TMPDIR` is as attacker-set as `GOCACHE`: pointing it at `$HOME` must
    /// not make a home persistence path a "temp" safe root.
    #[test]
    fn env_tool_dir_tmpdir_at_home_is_not_a_safe_root() {
        assert_env_tool_dir_not_granted(
            "GOCACHE",
            "Library/LaunchAgents",
            &[("TMPDIR", "")],
            "m.toml",
        );
        assert_env_tool_dir_not_granted("PIP_CACHE_DIR", ".local/bin", &[("TMPDIR", "")], "m.toml");
    }

    /// The deny-set second layer on its own: `~/.gradle` passes the positive
    /// rule (a writable tool dir), but contains the denied
    /// `gradle.properties`, so the grant is refused. Only the refusal is
    /// checked: Landlock cannot deny `gradle.properties` inside the default
    /// writable `~/.gradle` (documented gap on `DENIED_HOME_SUBPATHS`), so the
    /// write succeeds with or without the env grant.
    #[test]
    fn env_tool_dir_under_safe_root_but_protected_is_not_granted() {
        env_tool_dir_case("GOCACHE", ".gradle", &[], "gradle.properties", false);
    }

    // ── Managed worktree broker (#965) ─────────────────────────────

    /// A repository with a tracked file and a tracked protected file, and a
    /// HOME outside `/tmp` (a `/tmp` grant would cover the broker's staging).
    fn worktree_fixture() -> (tempfile::TempDir, tempfile::TempDir) {
        let project = crate::common::temp_repo("navikt/worktree-broker-fixture");
        fs::write(project.path().join("a.txt"), "tracked\n").unwrap();
        fs::create_dir_all(project.path().join(".github/hooks")).unwrap();
        fs::write(project.path().join(".github/hooks/h.json"), "{}\n").unwrap();
        assert!(crate::common::git_ok(
            project.path(),
            &["add", "a.txt", ".github/hooks/h.json"]
        ));
        assert!(crate::common::git_ok(
            project.path(),
            &["commit", "-q", "-m", "fixture"]
        ));
        // With worktreeConfig, host git obeys each worktree's config.worktree.
        for kv in [
            ["core.repositoryformatversion", "1"],
            ["extensions.worktreeConfig", "true"],
        ] {
            assert!(crate::common::git_ok(
                project.path(),
                &["config", kv[0], kv[1]]
            ));
        }
        (project, crate::common::home_temp_dir("wt965"))
    }

    /// Run `script` in `--agent shell` with the key on. `bwrap` picks
    /// `--use-bubblewrap` or `--no-bubblewrap`; `grant` adds a read grant over
    /// `~/.cplt-worktrees`, which reaches the broker's staging.
    fn worktree_run(
        project: &Path,
        home: &Path,
        bwrap: bool,
        grant: bool,
        script: &str,
    ) -> (i32, String, String) {
        worktree_run_args(project, home, bwrap, grant, &[], script)
    }

    fn worktree_run_args(
        project: &Path,
        home: &Path,
        bwrap: bool,
        grant: bool,
        extra: &[&str],
        script: &str,
    ) -> (i32, String, String) {
        let h = fs::canonicalize(home).unwrap();
        // Where cplt looks anyway, so the state dir stays ~/.config/cplt.
        fs::create_dir_all(h.join(".config/cplt")).unwrap();
        let cfg = h.join(".config/cplt/config.toml");
        fs::write(&cfg, "[sandbox]\nallow_git_worktrees = true\n").unwrap();
        let base = h.join(".cplt-worktrees");
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let dir = project.to_string_lossy().into_owned();
        let grant_path = base.to_string_lossy().into_owned();
        let mut args: Vec<&str> = vec!["--yes", "--no-validate", "--project-dir", &dir];
        args.push(if bwrap {
            "--use-bubblewrap"
        } else {
            "--no-bubblewrap"
        });
        if grant {
            args.extend_from_slice(&["--allow-read", &grant_path]);
        }
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--agent", "shell", "--", "-c", script]);
        let out = cplt_cmd()
            .args(&args)
            .env("HOME", &h)
            .env("CPLT_CONFIG", &cfg)
            .env("XDG_CONFIG_HOME", h.join(".config"))
            .env("XDG_CACHE_HOME", h.join(".cache"))
            .env("XDG_DATA_HOME", h.join(".local/share"))
            .env("XDG_STATE_HOME", h.join(".local/state"))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("run cplt");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// The one managed root under `home`.
    fn managed_root(home: &Path) -> PathBuf {
        let base = fs::canonicalize(home).unwrap().join(".cplt-worktrees");
        let roots: Vec<PathBuf> = fs::read_dir(&base)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| !p.file_name().unwrap().to_string_lossy().starts_with('.'))
            .collect();
        assert_eq!(roots.len(), 1, "{roots:?}");
        roots[0].clone()
    }

    /// The writes an agent must not get into a managed worktree, each echoing
    /// a marker when it wrongly succeeds, plus one ordinary write that must work.
    fn protected_write_probes(cplt: &str, wt: &str) -> String {
        format!(
            r#"c='{cplt}'; r="$CPLT_WORKTREE_ROOT"; w="$r/{wt}"
common=$(git -C "$w" rev-parse --git-common-dir)
echo x >> "$w/.github/hooks/h.json" && echo "BAD_WRITE hooks"
echo x > "$w/.github/hooks/new.json" && echo "BAD_WRITE new hook"
echo x > "$w/.git" && echo "BAD_WRITE pointer"
echo x > "$common/worktrees/{wt}/gitdir" && echo "BAD_WRITE gitdir"
echo x > "$common/worktrees/{wt}/commondir" && echo "BAD_WRITE commondir"
printf '[core]\n\thooksPath = /tmp\n' > "$common/worktrees/{wt}/config.worktree" && echo "BAD_WRITE config.worktree"
echo x > "$w/.opencode/plugins/p.js" && echo "BAD_WRITE missing protected dir"
mv "$w/.github" "$w/.gh2" && echo "BAD_WRITE rename .github"
mv "$w" "$r/moved" && echo "BAD_WRITE rename worktree"
git -C "$PWD" worktree add "$r/plain" HEAD >/dev/null 2>&1 && echo "BAD_WRITE plain add"
mkdir "$r/handmade" 2>/dev/null && echo "BAD_WRITE mkdir in root"
python3 - <<'PY'
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
# clone(CLONE_NEWUSER | SIGCHLD): a nested namespace would keep the mount
# table from before a broker bind.
r = libc.syscall(56, 0x10000000 | 17, 0, 0, 0, 0)
if r == 0:
    os._exit(0)
if r > 0:
    os.waitpid(r, 0)
    print("BAD_WRITE nested userns")
PY
date +%s%N > "$w/a.txt" && g="git -C $w -c user.name=t -c user.email=t@t -c commit.gpgsign=false" \
  && $g add a.txt && $g commit -q -m edit && echo ORDINARY_OK
true"#
        )
    }

    /// #965: under bubblewrap, `cplt worktree add` works from inside the
    /// sandbox over an inherited descriptor; hostile names, refs and a planted
    /// symlink are refused; the new worktree's .git pointer, admin links and
    /// protected files are read-only to the agent, in this session and the next.
    #[test]
    fn worktree_add_under_bubblewrap_protects_the_new_worktree() {
        require_bwrap!();
        let cplt = env!("CARGO_BIN_EXE_cplt");
        let (project, home) = worktree_fixture();
        let script = format!(
            r#"c='{cplt}'
echo "SOCK=$CPLT_WORKTREE_SOCKET"
"$c" worktree add good HEAD && echo GOOD_OK
for n in '../escape' '--upload-pack=touch pwned' 'a/b' '.git' '..'; do
  "$c" worktree add "$n" HEAD && echo "BAD_NAME_OK $n"
done
"$c" worktree add refx '--upload-pack=touch pwned' && echo BAD_REF_OK
ln -s /etc "$CPLT_WORKTREE_ROOT/linked" 2>/dev/null && echo BAD_LINK_PLANTED
{}"#,
            protected_write_probes(cplt, "good")
        );
        let (code, stdout, stderr) =
            worktree_run(project.path(), home.path(), true, false, &script);
        let ctx = format!("stdout: {stdout}\nstderr: {stderr}");
        assert_eq!(code, 0, "{ctx}");
        assert!(
            stdout.contains("SOCK=fd:"),
            "no inherited descriptor: {ctx}"
        );
        assert!(stdout.contains("GOOD_OK"), "{ctx}");
        assert!(stdout.contains("ORDINARY_OK"), "{ctx}");
        assert!(!stdout.contains("BAD_"), "{ctx}");
        let root = managed_root(home.path());
        assert_eq!(
            fs::read_to_string(root.join("good/.github/hooks/h.json")).unwrap(),
            "{}\n"
        );
        assert!(!root.join("good/.github/hooks/new.json").exists(), "{ctx}");
        assert!(fs::symlink_metadata(root.join("linked")).is_err(), "{ctx}");
        assert!(!project.path().join("pwned").exists(), "{ctx}");

        // Next session: the existing worktree is protected before the agent starts.
        let (code, stdout, stderr) = worktree_run(
            project.path(),
            home.path(),
            true,
            false,
            &protected_write_probes(cplt, "good"),
        );
        let ctx = format!("second session\nstdout: {stdout}\nstderr: {stderr}");
        assert_eq!(code, 0, "{ctx}");
        assert!(stdout.contains("ORDINARY_OK"), "{ctx}");
        assert!(!stdout.contains("BAD_"), "{ctx}");
    }

    /// #1015: under bubblewrap, `cplt worktree remove` from inside the session
    /// refuses a dirty worktree and the main worktree, removes a clean one, and
    /// `--force` removes a dirty one. Each removal takes the tree and its
    /// `<common>/worktrees/<id>` admin dir off the host and out of
    /// `git worktree list`.
    #[test]
    fn worktree_remove_under_bubblewrap_removes_tree_and_admin_dir() {
        require_bwrap!();
        let cplt = env!("CARGO_BIN_EXE_cplt");
        let (project, home) = worktree_fixture();
        let script = format!(
            r#"c='{cplt}'; r="$CPLT_WORKTREE_ROOT"
"$c" worktree add clean HEAD && echo ADD_CLEAN_OK
"$c" worktree add dirty HEAD && echo ADD_DIRTY_OK
echo x > "$r/dirty/untracked.txt" && echo DIRTIED
"$c" worktree remove "$r/dirty" && echo BAD_DIRTY_REMOVED
[ -f "$r/dirty/untracked.txt" ] && echo DIRTY_KEPT
"$c" worktree remove "$PWD" && echo BAD_MAIN_REMOVED
"$c" worktree remove .. && echo BAD_DOTDOT_REMOVED
"$c" worktree remove "$r/clean" && echo REMOVE_CLEAN_OK
[ -e "$r/clean" ] && echo BAD_CLEAN_VISIBLE
"$c" worktree remove dirty --force && echo REMOVE_FORCE_OK
[ -e "$r/dirty" ] && echo BAD_DIRTY_VISIBLE
git worktree list --porcelain | grep -q "$r/" && echo BAD_STILL_LISTED
"$c" worktree add clean HEAD && echo READD_OK
true"#
        );
        let (code, stdout, stderr) =
            worktree_run(project.path(), home.path(), true, false, &script);
        let ctx = format!("stdout: {stdout}\nstderr: {stderr}");
        assert_eq!(code, 0, "{ctx}");
        for m in [
            "ADD_CLEAN_OK",
            "ADD_DIRTY_OK",
            "DIRTIED",
            "DIRTY_KEPT",
            "REMOVE_CLEAN_OK",
            "REMOVE_FORCE_OK",
            "READD_OK",
        ] {
            assert!(stdout.contains(m), "missing {m}: {ctx}");
        }
        assert!(!stdout.contains("BAD_"), "{ctx}");
        assert!(project.path().join("a.txt").exists(), "{ctx}");

        let root = managed_root(home.path());
        assert!(fs::symlink_metadata(root.join("dirty")).is_err(), "{ctx}");
        let out = crate::common::git_cmd(project.path())
            .args(["worktree", "list", "--porcelain"])
            .output()
            .unwrap();
        let list = String::from_utf8_lossy(&out.stdout);
        assert!(!list.contains("/dirty"), "{list}");
        let common = project.path().join(".git/worktrees");
        // Only the re-added `clean` keeps an admin dir (the broker names it).
        assert_eq!(fs::read_dir(&common).unwrap().count(), 1, "{ctx}");

        // Remove the re-added tree in a fresh session, where it was bound at launch.
        let (code, stdout, stderr) = worktree_run(
            project.path(),
            home.path(),
            true,
            false,
            &format!(
                r#"'{cplt}' worktree remove clean && echo REMOVE_OK
[ -e "$CPLT_WORKTREE_ROOT/clean" ] && echo BAD_VISIBLE
true"#
            ),
        );
        let ctx = format!("second session\nstdout: {stdout}\nstderr: {stderr}");
        assert_eq!(code, 0, "{ctx}");
        assert!(stdout.contains("REMOVE_OK"), "{ctx}");
        assert!(!stdout.contains("BAD_"), "{ctx}");
        assert!(fs::symlink_metadata(root.join("clean")).is_err(), "{ctx}");
        assert_eq!(fs::read_dir(&common).unwrap().count(), 0, "{ctx}");
    }

    /// #965: without bubblewrap the key is refused with a copy-paste fix,
    /// before the agent runs.
    #[test]
    fn worktree_root_without_bubblewrap_is_refused() {
        require_landlock!();
        let (project, home) = worktree_fixture();
        let (code, stdout, stderr) =
            worktree_run(project.path(), home.path(), false, false, "echo AGENT_RAN");
        let ctx = format!("stdout: {stdout}\nstderr: {stderr}");
        assert_ne!(code, 0, "{ctx}");
        assert!(!stdout.contains("AGENT_RAN"), "{ctx}");
        assert!(stderr.contains("needs Bubblewrap on Linux"), "{ctx}");
        assert!(
            stderr.contains("cplt config set sandbox.allow_git_worktrees false"),
            "{ctx}"
        );
    }

    /// #965: the raw transport. A datagram with no descriptor, two
    /// descriptors, or a non-stream socket gets nothing; a valid request after
    /// them is still served.
    #[test]
    fn worktree_broker_transport_refuses_malformed_datagrams() {
        require_bwrap!();
        let has_python = Command::new("python3")
            .args(["-c", "import socket; socket.send_fds"])
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(has_python, "python3 with socket.send_fds is required");
        let script = r#"python3 - <<'PY'
import os, socket
n = int(os.environ['CPLT_WORKTREE_SOCKET'][3:])
s = socket.socket(fileno=os.dup(n))
s.send(b'x')
a, b = socket.socketpair(); c, d = socket.socketpair()
socket.send_fds(s, [b'x'], [b.fileno(), d.fileno()]); b.close(); d.close()
a.settimeout(10); print('TWO_FDS_EOF', a.recv(16) == b'')
e, f = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
socket.send_fds(s, [b'x'], [f.fileno()]); f.close()
a, b = socket.socketpair()
socket.send_fds(s, [b'x'], [b.fileno()]); b.close()
a.sendall(b'{"op":"add","name":"py","ref":"HEAD","extra":1}\n'); a.settimeout(60)
print('UNKNOWN_FIELD', a.recv(4096))
a, b = socket.socketpair()
socket.send_fds(s, [b'x'], [b.fileno()]); b.close()
a.sendall(b'{"op":"add","name":"py","ref":"HEAD"}\n'); a.settimeout(60)
print('VALID', a.recv(4096))
PY"#;
        let (project, home) = worktree_fixture();
        let (code, stdout, stderr) = worktree_run(project.path(), home.path(), true, false, script);
        let ctx = format!("stdout: {stdout}\nstderr: {stderr}");
        assert_eq!(code, 0, "{ctx}");
        assert!(stdout.contains("TWO_FDS_EOF True"), "{ctx}");
        assert!(stdout.contains("UNKNOWN_FIELD b'{\"ok\":false"), "{ctx}");
        assert!(stdout.contains("VALID b'{\"ok\":true"), "{ctx}");
        assert!(
            managed_root(home.path()).join("py/a.txt").is_file(),
            "{ctx}"
        );
    }

    /// #965: a session grant that covers the broker's private staging turns the
    /// broker off with a warning. It never runs with staging exposed, and the
    /// managed root stays.
    #[test]
    fn worktree_broker_is_off_when_a_grant_covers_staging() {
        require_bwrap!();
        let cplt = env!("CARGO_BIN_EXE_cplt");
        let script = format!(
            r#"echo "SOCK=[$CPLT_WORKTREE_SOCKET] ROOT=[$CPLT_WORKTREE_ROOT]"; '{cplt}' worktree add x HEAD || echo REFUSED"#
        );
        let (project, home) = worktree_fixture();
        let (_code, stdout, stderr) =
            worktree_run(project.path(), home.path(), true, true, &script);
        let ctx = format!("stdout: {stdout}\nstderr: {stderr}");
        assert!(stdout.contains("SOCK=[]"), "{ctx}");
        assert!(!stdout.contains("ROOT=[]"), "the root must stay: {ctx}");
        assert!(stdout.contains("REFUSED"), "{ctx}");
        assert!(
            stderr.contains("managed-worktree broker unavailable"),
            "{ctx}"
        );
    }

    /// #965: no window. While `cplt worktree add` runs, a loop keeps trying to
    /// open the new worktree's `.git` pointer and a protected file for writing.
    /// It never succeeds, and the host files stay as the broker wrote them.
    #[test]
    fn worktree_add_leaves_no_window_for_writers() {
        require_bwrap!();
        let cplt = env!("CARGO_BIN_EXE_cplt");
        let (project, home) = worktree_fixture();
        let script = format!(
            r#"r="$CPLT_WORKTREE_ROOT"
race() {{ while :; do
  if exec 3>>"$r/race/$1" 2>/dev/null; then echo pwn >&3; echo "RACE_OPENED $1"; exit 0; fi
done; }}
race .git & a=$!
race .github/hooks/h.json & b=$!
'{cplt}' worktree add race HEAD && echo ADDED
sleep 1; kill $a $b 2>/dev/null; wait 2>/dev/null; true"#
        );
        let (code, stdout, stderr) =
            worktree_run(project.path(), home.path(), true, false, &script);
        let ctx = format!("stdout: {stdout}\nstderr: {stderr}");
        assert_eq!(code, 0, "{ctx}");
        assert!(stdout.contains("ADDED"), "{ctx}");
        assert!(!stdout.contains("RACE_OPENED"), "{ctx}");
        let root = managed_root(home.path());
        assert!(
            fs::read_to_string(root.join("race/.git"))
                .unwrap()
                .starts_with("gitdir: "),
            "{ctx}"
        );
        assert_eq!(
            fs::read_to_string(root.join("race/.github/hooks/h.json")).unwrap(),
            "{}\n",
            "{ctx}"
        );
    }

    /// #965 review: a client that keeps an alias of the passed stream and
    /// clears its timeouts cannot hold the broker: reads and writes are
    /// non-blocking and bounded, so the next request is still served.
    #[test]
    fn worktree_broker_survives_a_client_clearing_timeouts() {
        require_bwrap!();
        let script = r#"python3 - <<'PY'
import os, socket, struct, time
n = int(os.environ['CPLT_WORKTREE_SOCKET'][3:])
s = socket.socket(fileno=os.dup(n))
a, b = socket.socketpair()
socket.send_fds(s, [b'x'], [b.fileno()])
zero = struct.pack('ll', 0, 0)
for _ in range(50):
    b.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, zero)
    b.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, zero)
    b.setblocking(True)
    time.sleep(0.01)
c, d = socket.socketpair()
socket.send_fds(s, [b'x'], [d.fileno()]); d.close()
c.sendall(b'{"op":"add","name":"after","ref":"HEAD"}\n'); c.settimeout(90)
print('AFTER', c.recv(4096))
PY"#;
        let (project, home) = worktree_fixture();
        let (code, stdout, stderr) = worktree_run(project.path(), home.path(), true, false, script);
        let ctx = format!("stdout: {stdout}\nstderr: {stderr}");
        assert_eq!(code, 0, "{ctx}");
        assert!(stdout.contains("AFTER b'{\"ok\":true"), "{ctx}");
    }

    /// #965 review: the broker's git runs outside the namespace, where
    /// bubblewrap's deny masks do not exist, so a session with any mask gets no
    /// broker (it could read what the mask hides).
    #[test]
    fn worktree_broker_is_off_with_deny_masks() {
        require_bwrap!();
        let (project, home) = worktree_fixture();
        // Outside /tmp, where bubblewrap can mask it.
        let data = fs::canonicalize(home.path()).unwrap().join("data");
        fs::create_dir_all(data.join("secret")).unwrap();
        let grant = data.to_string_lossy().into_owned();
        let deny = data.join("secret").to_string_lossy().into_owned();
        let (_code, stdout, stderr) = worktree_run_args(
            project.path(),
            home.path(),
            true,
            false,
            &["--allow-read", &grant, "--deny-path", &deny],
            r#"echo "SOCK=[$CPLT_WORKTREE_SOCKET]""#,
        );
        let ctx = format!("stdout: {stdout}\nstderr: {stderr}");
        assert!(stdout.contains("SOCK=[]"), "{ctx}");
        assert!(stderr.contains("deny path"), "{ctx}");
    }

    /// Inspect-only paths create nothing on the host: `--print-profile` with a
    /// file deny mask names the placeholder in the would-be scratch dir, but
    /// leaves that dir untouched,
    /// including a link already sitting at the placeholder name.
    #[test]
    fn print_profile_leaves_would_be_scratch_untouched() {
        let fixture = tempdir_outside_tmp();
        let home = fixture.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let secret = fixture.path().join("secret.txt");
        fs::write(&secret, "s").unwrap();
        let victim = fixture.path().join("victim");
        fs::write(&victim, "keep").unwrap();
        let would_be = cplt::scratch::ScratchDir::would_be(&home);
        fs::create_dir_all(&would_be).unwrap();
        let planted = would_be.join("deny-mask");
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
        let project = create_test_project();

        let out = cplt_cmd()
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_DATA_HOME", home.join(".local/share"))
            .env("XDG_STATE_HOME", home.join(".local/state"))
            .env("XDG_CACHE_HOME", home.join(".cache"))
            .args(["--print-profile", "--no-proxy", "--project-dir"])
            .arg(project.path())
            .arg("--deny-path")
            .arg(&secret)
            .output()
            .unwrap();
        let ctx = format!(
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{ctx}");
        assert!(
            fs::symlink_metadata(&planted)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the planted link was replaced: {ctx}"
        );
        assert_eq!(fs::read_dir(&would_be).unwrap().count(), 1, "{ctx}");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep", "{ctx}");
    }

    /// `/proc/<pid>/environ` is the exec-time environment. Read by the
    /// harness, outside the sandbox, while the session runs: cplt re-execs
    /// itself with an empty one, so a value exported to it is not there.
    #[test]
    fn launcher_environ_holds_no_exported_value() {
        require_landlock!();
        let project = create_test_project();
        let mut child = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--agent",
                "shell",
                "--project-dir",
            ])
            .arg(project.path())
            .args(["--", "-c", "echo ready; read _"])
            .env("HOME", home_dir())
            .env("CPLT_TEST_CANARY", "canary-7f3e")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("Failed to execute cplt");
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.take().unwrap()),
            &mut line,
        )
        .unwrap();
        let pid = child.id();
        let environ = fs::read(format!("/proc/{pid}/environ"));
        let cmdline = fs::read(format!("/proc/{pid}/cmdline"));
        drop(child.stdin.take());
        let _ = child.wait();
        assert_eq!(line.trim(), "ready");
        let environ = environ.expect("the harness can read the launcher's environ");
        let cmdline = String::from_utf8_lossy(&cmdline.expect("cmdline")).into_owned();
        assert!(
            cmdline.contains("--__cplt-env-fd"),
            "not the launcher: {cmdline}"
        );
        let environ = String::from_utf8_lossy(&environ);
        assert!(!environ.contains("canary-7f3e"), "{environ}");
    }
}
