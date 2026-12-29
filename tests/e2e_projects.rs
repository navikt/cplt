//! End-to-end tests with realistic project structures.
//!
//! These tests create temporary project directories that look like real
//! Node.js, Go, Python, and Rust projects, then run cplt with a fake
//! copilot script to verify sandbox behavior end-to-end.
//!
//! The fake copilot scripts simulate agent operations (file reads, writes,
//! git commands, secret access) and produce structured output:
//!   RESULT:<operation>:OK
//!   RESULT:<operation>:FAIL
//!
//! Run: cargo test --test e2e_projects

// This turns off the #239 *security* lint only: a test binary is not the
// unsandboxed parent around an agent session, so the PATH-hijack hazard
// `disallowed_methods` guards against does not apply here. It grants no
// licence to spawn ad hoc: the #245 isolation rule stands unchanged, and every
// `Command` a test spawns is still built through the `tests/common` helpers,
// which no lint can enforce and review does.
#![allow(clippy::disallowed_methods)]
mod common;

#[cfg(target_os = "macos")]
mod project_tests {
    use crate::require_sandbox;
    use std::fmt::Write as _;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use crate::common::{git_cmd, home_temp_dir};

    /// The scratch HOME: toolchain caches (Gradle, Maven, npm, .NET) the
    /// tests fill must not land in the real HOME (#1273).
    /// The real JDK and .NET SDK stay granted: they live outside HOME.
    fn cplt_cmd() -> std::process::Command {
        let mut cmd = crate::common::cplt_cmd();
        for var in ["JAVA_HOME", "DOTNET_ROOT"] {
            if let Some(v) = std::env::var_os(var) {
                cmd.env(var, v);
            }
        }
        cmd
    }
    use std::sync::atomic::{AtomicU32, Ordering};

    static PROJECT_COUNTER: AtomicU32 = AtomicU32::new(0);

    #[test]
    fn copilot_editor_launcher_has_a_standalone_recovery_with_substitution_on() {
        use std::os::unix::fs::PermissionsExt;
        let home = home_temp_dir("copilot-editor");
        let project = tempfile::tempdir().unwrap();
        let editor = home.path().join(
            "Library/Application Support/Code/User/globalStorage/github.copilot-chat/copilotCli",
        );
        let standalone = home.path().join("standalone");
        for dir in [&editor, &standalone] {
            fs::create_dir_all(dir).unwrap();
            let bin = dir.join("copilot");
            fs::write(&bin, "#!/bin/sh\necho '1.0.94-3'\n").unwrap();
            fs::set_permissions(bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let command = |path: &std::ffi::OsStr| {
            let mut cmd = cplt_cmd();
            cmd.env_clear()
                .env("CPLT_CONFIG", crate::common::NO_CONFIG)
                .env("NO_COLOR", "1")
                .env("HOME", home.path())
                .env("PATH", path)
                .env("GH_TOKEN", "test-token")
                .current_dir(project.path())
                .args(["--agent", "copilot"]);
            cmd
        };
        let editor_path = std::env::join_paths([editor.as_path(), Path::new("/usr/bin")]).unwrap();
        let out = command(&editor_path)
            .args(["--yes", "--no-validate", "--no-proxy", "--no-scratch-dir"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stderr}");
        assert!(
            stderr.contains("brew install --cask copilot-cli"),
            "{stderr}"
        );
        assert!(!stderr.contains("Starting Copilot in sandbox"), "{stderr}");

        let out = command(&editor_path)
            .args(["--no-proxy", "doctor"])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(stdout.contains("Copilot's editor launcher"), "{stdout}");
        assert!(
            !stdout.contains(&home.path().display().to_string()),
            "{stdout}"
        );

        // The editor's symlink target has no editor markers or editor path.
        fs::remove_file(editor.join("copilot")).unwrap();
        std::os::unix::fs::symlink(standalone.join("copilot"), editor.join("copilot")).unwrap();
        let out = command(&editor_path)
            .args(["--yes", "--no-validate", "--no-proxy", "--no-scratch-dir"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stderr}");
        assert!(stderr.contains("Copilot's editor launcher"), "{stderr}");
        let out = command(&editor_path)
            .args(["--no-proxy", "doctor"])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{stdout}");
        assert!(stdout.contains("Copilot's editor launcher"), "{stdout}");

        let recovered_path = std::env::join_paths([
            editor.as_path(),
            standalone.as_path(),
            Path::new("/usr/bin"),
        ])
        .unwrap();
        let out = command(&recovered_path)
            .args(["--no-proxy", "doctor", "--verbose"])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}");
        assert!(stdout.contains("~/standalone/copilot"), "{stdout}");
        assert!(stdout.contains("keychain:    denied"), "{stdout}");

        require_sandbox!();
        let keychains = home.path().join("Library/Keychains");
        fs::create_dir_all(&keychains).unwrap();
        fs::write(keychains.join("probe"), "must remain unreadable").unwrap();
        fs::write(
            standalone.join("copilot"),
            "#!/bin/sh\n\
             for arg in \"$@\"; do\n\
               if [ \"$arg\" = --version ]; then echo '1.0.94-3'; exit 0; fi\n\
             done\n\
             [ \"$GH_TOKEN\" = test-token ] || exit 42\n\
             if /bin/cat \"$HOME/Library/Keychains/probe\" 2>/dev/null; then exit 43; fi\n\
             echo STANDALONE_TOKEN_OK_KEYCHAIN_DENIED\n",
        )
        .unwrap();
        let out = command(&recovered_path)
            .args(["--yes", "--no-validate", "--no-proxy", "--no-scratch-dir"])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}\n{stderr}");
        assert!(
            stdout.contains("STANDALONE_TOKEN_OK_KEYCHAIN_DENIED"),
            "{stdout}"
        );
    }

    fn require_sandbox_enforced() -> bool {
        std::env::var("CPLT_TEST_REQUIRE_SANDBOX").as_deref() == Ok("1")
    }

    // ── TempProject ────────────────────────────────────────────────

    #[test]
    fn copilot_auth_handover_keeps_keychain_only_without_a_substitute() {
        use std::os::unix::fs::PermissionsExt;
        require_sandbox!();
        let home = home_temp_dir("copilot-auth");
        let project = TempProject::new("copilot-auth");
        // Its own repository, so the launch does not resolve to the checkout
        // and walk into other tests' fixtures there.
        project.git_init();
        let bin = home.path().join("bin");
        let keychains = home.path().join("Library/Keychains");
        for dir in [&bin, &keychains, &home.path().join("gh")] {
            fs::create_dir_all(dir).unwrap();
        }
        let config = home.path().join("cplt.toml");
        let path = std::env::join_paths([bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
            .unwrap();
        let agent = bin.join("copilot");
        fs::write(
            &agent,
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = --version ]; then echo '1.0.86'; exit 0; fi
done
if [ "$GH_TOKEN" = fixture-secret ]; then echo TOKEN_PRESENT; else echo TOKEN_ABSENT; fi
if /bin/cat "$HOME/Library/Keychains/probe" >/dev/null 2>&1; then
  echo KEYCHAIN_FILE_READ_ALLOWED
else
  echo KEYCHAIN_FILE_READ_DENIED
fi
if /bin/sh -c 'echo updated > "$HOME/Library/Keychains/probe"' 2>/dev/null; then
  echo KEYCHAIN_FILE_WRITE_ALLOWED
else
  echo KEYCHAIN_FILE_WRITE_DENIED
fi
"#,
        )
        .unwrap();
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o755)).unwrap();

        for (enabled, token, denied) in [
            (true, Some("fixture-secret"), true),
            (true, None, false),
            (false, Some("fixture-secret"), false),
        ] {
            fs::write(
                &config,
                format!("[sandbox]\nkeychain_substitute = {enabled}\n"),
            )
            .unwrap();
            fs::write(keychains.join("probe"), "original").unwrap();
            let mut cmd = cplt_cmd();
            cmd.env_clear()
                .env("CPLT_CONFIG", &config)
                .env("NO_COLOR", "1")
                .env("HOME", home.path())
                .env("GH_CONFIG_DIR", home.path().join("gh"))
                .env("PATH", &path)
                .current_dir(project.path())
                .args([
                    "--agent",
                    "copilot",
                    "--yes",
                    "--no-validate",
                    "--no-proxy",
                    "--no-scratch-dir",
                ]);
            if let Some(token) = token {
                cmd.env("GH_TOKEN", token);
            }
            let out = cmd.output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.success(),
                "key={enabled}, token={token:?}: {stdout}\n{stderr}"
            );
            assert!(
                stdout.contains(if token.is_some() {
                    "TOKEN_PRESENT"
                } else {
                    "TOKEN_ABSENT"
                }),
                "{stdout}"
            );
            for operation in ["READ", "WRITE"] {
                let result = if denied { "DENIED" } else { "ALLOWED" };
                assert!(
                    stdout.contains(&format!("KEYCHAIN_FILE_{operation}_{result}")),
                    "{stdout}"
                );
            }
            assert!(!stdout.contains("fixture-secret"), "{stdout}");
            assert!(!stderr.contains("fixture-secret"), "{stderr}");
            assert_eq!(
                fs::read_to_string(keychains.join("probe")).unwrap(),
                if denied { "original" } else { "updated\n" }
            );
        }
    }

    /// #877: on macOS a stale `gh_guard.inject_token = true` is a no-op. The
    /// launch still succeeds, and no token variable reaches Copilot.
    #[test]
    fn inject_token_is_a_noop_on_macos() {
        use std::os::unix::fs::PermissionsExt;
        require_sandbox!();
        let home = home_temp_dir("inject-token-noop");
        let project = TempProject::new("inject-token-noop");
        project.git_init();
        let bin = home.path().join("bin");
        let gh_config = home.path().join("gh");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&gh_config).unwrap();
        fs::write(
            gh_config.join("hosts.yml"),
            "github.com:\n    user: fixture\n    oauth_token: synthetic-inject-secret\n",
        )
        .unwrap();
        let config = home.path().join("cplt.toml");
        fs::write(
            &config,
            "[sandbox]\nkeychain_substitute = false\n\n[gh_guard]\nenabled = true\ninject_token = true\n",
        )
        .unwrap();
        let agent = bin.join("copilot");
        fs::write(
            &agent,
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = --version ]; then echo '1.0.94'; exit 0; fi
done
[ -z "$GH_TOKEN$GITHUB_TOKEN$COPILOT_GITHUB_TOKEN" ] || exit 43
echo NO_TOKEN_IN_ENV
"#,
        )
        .unwrap();
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::join_paths([
            bin.as_path(),
            Path::new("/opt/homebrew/bin"),
            Path::new("/usr/local/bin"),
            Path::new("/usr/bin"),
            Path::new("/bin"),
        ])
        .unwrap();
        let out = cplt_cmd()
            .env_clear()
            .env("CPLT_CONFIG", &config)
            .env("NO_COLOR", "1")
            .env("HOME", home.path())
            .env("GH_CONFIG_DIR", &gh_config)
            .env("PATH", &path)
            .current_dir(project.path())
            .args([
                "--agent",
                "copilot",
                "--yes",
                "--no-validate",
                "--no-proxy",
                "--no-audit",
                "--no-git-guard",
                "--gh-guard",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("NO_TOKEN_IN_ENV"), "{stdout}");
        assert!(stderr.contains("no longer has an effect"), "{stderr}");
        assert!(
            !stdout.contains("synthetic-inject-secret")
                && !stderr.contains("synthetic-inject-secret")
        );
    }

    #[test]
    fn copilot_one_shot_cache_uses_scratch_with_passed_tmpdir() {
        use std::os::unix::fs::PermissionsExt;
        require_sandbox!();
        assert!(
            [
                "/usr/bin/gh",
                "/bin/gh",
                "/usr/local/bin/gh",
                "/opt/homebrew/bin/gh"
            ]
            .iter()
            .any(|p| Path::new(p).is_file()),
            "trusted gh required for synthetic stored-token retrieval"
        );
        let home = home_temp_dir("copilot-cache-tmpdir");
        let project = TempProject::new("copilot-cache-tmpdir");
        project.git_init();
        let bin = home.path().join("bin");
        let gh_config = home.path().join("gh");
        let other = project.path().join("other-tmp");
        for dir in [&bin, &gh_config, &other] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(
            gh_config.join("hosts.yml"),
            "github.com:\n    user: fixture\n    oauth_token: synthetic-one-shot-secret\n",
        )
        .unwrap();
        fs::write(other.join(".gh-token"), "synthetic-stale-secret").unwrap();
        let config = home.path().join("cplt.toml");
        fs::write(&config, "[sandbox]\nkeychain_substitute = false\n").unwrap();
        let agent = bin.join("copilot");
        fs::write(
            &agent,
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = --version ]; then echo '1.0.94'; exit 0; fi
done
[ "$TMPDIR" = "$PWD/other-tmp" ] || exit 41
[ -z "$GH_TOKEN$GITHUB_TOKEN$COPILOT_GITHUB_TOKEN" ] || exit 43
wrapper=$(command -v gh) || exit 51
case "$wrapper" in */bin/gh) ;; *) exit 52 ;; esac
/usr/bin/grep -q 'gh-gate' "$wrapper" || exit 53
expect_cache_refused() {
  diagnostic=$(gh auth token 2>&1)
  status=$?
  [ "$status" = 1 ] || exit 54
  [ "$diagnostic" = "⚠️ BLOCKED by sandbox: 'gh auth token'. No cached token available. \`gh_guard.block_auth_token = false\` would let it print the host token, readable by every process in the sandbox; see docs/known-impacts.md." ] || exit 55
}
if [ "$EXPECT_DENIED" = 1 ]; then
  [ -z "$__CPLT_GH_TOKEN_DIR" ] || exit 44
  expect_cache_refused
  echo CACHE_DENIED
  exit 0
fi
[ -n "$__CPLT_GH_TOKEN_DIR" ] && [ "$__CPLT_GH_TOKEN_DIR" != "$TMPDIR" ] || exit 42
token=$(gh auth token 2>/dev/null) || exit 45
[ "$token" = synthetic-one-shot-secret ] || exit 46
[ ! -f "$__CPLT_GH_TOKEN_DIR/.gh-token" ] || exit 47
expect_cache_refused
[ "$(/bin/cat "$TMPDIR/.gh-token")" = synthetic-stale-secret ] || exit 49
echo SCRATCH_CACHE_CONSUMED_ONCE
"#,
        )
        .unwrap();
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::join_paths([
            bin.as_path(),
            Path::new("/opt/homebrew/bin"),
            Path::new("/usr/local/bin"),
            Path::new("/usr/bin"),
            Path::new("/bin"),
        ])
        .unwrap();
        for deny in ["", "GH_TOKEN"] {
            let denied = !deny.is_empty();
            project.write_file(
                ".cplt.toml",
                &if denied {
                    format!("[deny]\nenv = [\"{deny}\"]\n")
                } else {
                    String::new()
                },
            );
            let out = cplt_cmd()
                .env_clear()
                .env("CPLT_CONFIG", &config)
                .env("NO_COLOR", "1")
                .env("HOME", home.path())
                .env("GH_CONFIG_DIR", &gh_config)
                .env("PATH", &path)
                .env("TMPDIR", &other)
                .env("EXPECT_DENIED", if denied { "1" } else { "0" })
                // A passed ambient marker must not displace the producer's locator.
                .env("__CPLT_GH_TOKEN_DIR", &other)
                .current_dir(project.path())
                .args([
                    "--agent",
                    "copilot",
                    "--yes",
                    "--no-validate",
                    "--no-proxy",
                    "--no-audit",
                    "--no-git-guard",
                    "--gh-guard",
                    "--pass-env",
                    "TMPDIR",
                    "--pass-env",
                    "EXPECT_DENIED",
                    "--pass-env",
                    "__CPLT_GH_TOKEN_DIR",
                ])
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{stdout}\n{stderr}");
            assert!(
                stdout.contains(if denied {
                    "CACHE_DENIED"
                } else {
                    "SCRATCH_CACHE_CONSUMED_ONCE"
                }),
                "{stdout}"
            );
            for token in ["synthetic-one-shot-secret", "synthetic-stale-secret"] {
                assert!(!stdout.contains(token) && !stderr.contains(token));
            }
            assert_eq!(
                fs::read_to_string(other.join(".gh-token")).unwrap(),
                "synthetic-stale-secret"
            );
        }
    }

    /// An unapproved `.cplt.toml` denying a CA variable must not turn token
    /// injection off and hand the agent the real token.
    #[test]
    fn inject_github_token_survives_a_repo_denying_a_ca_var() {
        require_sandbox!();
        let home = home_temp_dir("inject-ca-deny");
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join(".cplt.toml"),
            "[deny]\nenv=[\"GIT_SSL_CAINFO\"]",
        )
        .unwrap();
        let out = cplt_cmd()
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env("XDG_STATE_HOME", home.path().join(".state"))
            .env("GH_TOKEN", "ghp_e2e_real_token")
            .current_dir(project.path())
            .args([
                "--yes",
                "--inject-github-token",
                "--pass-env",
                "GH_TOKEN",
                "--agent",
                "shell",
                "--",
                "-c",
                "echo TOKEN=$GH_TOKEN",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.contains("TOKEN=ghp_") && !stdout.contains("ghp_e2e_real_token"),
            "placeholder did not reach the agent:\n{stdout}\n{stderr}"
        );
    }

    /// Asked for injection but the proxy is off: refuse, never hand over the
    /// real token.
    #[test]
    fn inject_github_token_refuses_without_proxy() {
        require_sandbox!();
        let home = home_temp_dir("inject-no-proxy");
        let project = tempfile::tempdir().unwrap();
        let out = cplt_cmd()
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env("XDG_STATE_HOME", home.path().join(".state"))
            .env("GH_TOKEN", "ghp_e2e_real_token")
            .current_dir(project.path())
            .args([
                "--yes",
                "--no-proxy",
                "--inject-github-token",
                "--pass-env",
                "GH_TOKEN",
                "--agent",
                "shell",
                "--",
                "-c",
                "echo TOKEN=$GH_TOKEN",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stdout}\n{stderr}");
        assert!(!stdout.contains("ghp_e2e_real_token"), "{stdout}");
        assert!(stderr.contains("the proxy is off"), "{stderr}");
    }

    /// #1197: `--print-profile` never starts the proxy, so the config key
    /// `cplt config init` writes must not make it refuse.
    #[test]
    fn print_profile_works_with_inject_github_token_in_config() {
        require_sandbox!();
        let home = home_temp_dir("inject-print-profile");
        let project = tempfile::tempdir().unwrap();
        let config = home.path().join("cplt.toml");
        std::fs::write(&config, "[proxy]\ninject_github_token = true\n").unwrap();
        let mut cmd = cplt_cmd();
        for var in cplt::token_inject::USER_CA_VARS {
            cmd.env_remove(var);
        }
        let out = cmd
            .env("CPLT_CONFIG", &config)
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env("XDG_DATA_HOME", home.path().join(".data"))
            .env("XDG_STATE_HOME", home.path().join(".state"))
            .env("XDG_CACHE_HOME", home.path().join(".cache"))
            .current_dir(project.path())
            .args(["--yes", "--agent", "shell", "--print-profile"])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("(deny default)"), "{stdout}");
    }

    /// A CA variable denied on the command line refuses the launch too.
    #[test]
    fn inject_github_token_refuses_cli_denied_ca_var() {
        require_sandbox!();
        let home = home_temp_dir("inject-cli-deny");
        let project = tempfile::tempdir().unwrap();
        let out = cplt_cmd()
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env("XDG_STATE_HOME", home.path().join(".state"))
            .env("GH_TOKEN", "ghp_e2e_real_token")
            .current_dir(project.path())
            .args([
                "--yes",
                "--inject-github-token",
                "--deny-env",
                "GIT_SSL_CAINFO",
                "--pass-env",
                "GH_TOKEN",
                "--agent",
                "shell",
                "--",
                "-c",
                "echo TOKEN=$GH_TOKEN",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stdout}\n{stderr}");
        assert!(!stdout.contains("ghp_e2e_real_token"), "{stdout}");
        assert!(stderr.contains("deny.env names GIT_SSL_CAINFO"), "{stderr}");
    }

    #[test]
    fn copilot_and_gh_credentials_stay_separate_through_full_launch() {
        use std::os::unix::fs::PermissionsExt;
        require_sandbox!();
        let Some(gh) = [
            "/usr/bin/gh",
            "/bin/gh",
            "/usr/local/bin/gh",
            "/opt/homebrew/bin/gh",
        ]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.is_file()) else {
            assert!(
                !require_sandbox_enforced(),
                "credential-source test requires gh in a trusted install directory"
            );
            eprintln!("SKIPPED: credential-source test needs gh in a trusted install directory");
            return;
        };
        let home = home_temp_dir("copilot-credential-sources");
        let project = TempProject::new("copilot-credential-sources");
        project.git_init();
        assert!(
            git_cmd(project.path())
                .args([
                    "remote",
                    "add",
                    "origin",
                    "https://github.com/fixture/repo.git"
                ])
                .status()
                .unwrap()
                .success()
        );
        let bin = home.path().join("bin");
        let gh_config = home.path().join(".config/gh");
        let keychains = home.path().join("Library/Keychains");
        for dir in [&bin, &gh_config, &keychains] {
            fs::create_dir_all(dir).unwrap();
        }
        // A real trusted gh reads only this synthetic store; no PATH substitution
        // or credential-store lookup is needed to exercise parent extraction.
        fs::write(
            gh_config.join("hosts.yml"),
            "github.com:\n    user: fixture-gh\n    oauth_token: synthetic-gh-credential\n    git_protocol: https\n",
        )
        .unwrap();
        fs::write(keychains.join("probe"), "synthetic-keychain-file").unwrap();
        let agent = bin.join("copilot");
        fs::write(
            &agent,
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = --version ]; then echo '1.0.94'; exit 0; fi
done
case "$COPILOT_GITHUB_TOKEN" in
  synthetic-copilot-credential) echo COPILOT_SOURCE_EXPLICIT ;;
  '') echo COPILOT_SOURCE_ABSENT ;;
  *) exit 41 ;;
esac
[ -z "$GH_TOKEN$GITHUB_TOKEN" ] || exit 42
if [ -n "$__CPLT_GH_TOKEN_DIR" ]; then
  [ "$(/bin/cat "$__CPLT_GH_TOKEN_DIR/.gh-exec-token")" = synthetic-gh-credential ] || exit 43
  echo GH_EXEC_CACHE_PRESENT
else
  echo GH_EXEC_CACHE_ABSENT
fi
if /bin/cat "$HOME/Library/Keychains/probe" >/dev/null 2>&1; then
  echo KEYCHAIN_FILE_ALLOWED
else
  echo KEYCHAIN_FILE_DENIED
fi
gh api repos/fixture/repo --hostname github.com || exit 44
echo AGENT_COMPLETED
"#,
        )
        .unwrap();
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o755)).unwrap();
        let child_gh = bin.join("gh");
        // Only the sandboxed gh is fake. It checks the gate's env without making
        // an HTTP request; the unsandboxed parent still resolves trusted gh.
        fs::write(&child_gh, r#"#!/bin/sh
[ "$1 $2" = 'api repos/fixture/repo' ] || exit 45
token="$GH_TOKEN"
if [ -z "$token" ]; then
  if /usr/bin/grep -q 'oauth_token: synthetic-gh-credential' "$HOME/.config/gh/hosts.yml" 2>/dev/null; then token=synthetic-gh-credential; fi
fi
case "$token" in
  synthetic-gh-credential) echo GH_SOURCE_STORED ;;
  '') echo GH_SOURCE_ABSENT ;;
  *) exit 46 ;;
esac
"#).unwrap();
        fs::set_permissions(child_gh, fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::join_paths([
            bin.as_path(),
            gh.parent().unwrap(),
            Path::new("/usr/bin"),
            Path::new("/bin"),
        ])
        .unwrap();
        let config = home.path().join("cplt.toml");
        fs::write(&config, "[sandbox]\nkeychain_substitute = true\n").unwrap();
        for (guard, deny, copilot, cache, stored, keychain) in [
            (true, "", true, true, true, false),
            (true, "\"GITHUB_TOKEN\"", true, true, true, false),
            (false, "", true, false, false, false),
            (true, "\"GH_TOKEN\"", true, false, false, false),
            (
                true,
                "\"COPILOT_GITHUB_TOKEN\", \"GH_TOKEN\", \"GITHUB_TOKEN\"",
                false,
                false,
                false,
                true,
            ),
            (
                false,
                "\"COPILOT_GITHUB_TOKEN\", \"GH_TOKEN\", \"GITHUB_TOKEN\"",
                false,
                false,
                false,
                true,
            ),
        ] {
            project.write_file(".cplt.toml", &format!("[deny]\nenv = [{deny}]\n"));
            let mut cmd = cplt_cmd();
            cmd.env_clear()
                .env("CPLT_CONFIG", &config)
                .env("NO_COLOR", "1")
                .env("HOME", home.path())
                .env("GH_CONFIG_DIR", &gh_config)
                .env("PATH", &path)
                .env("COPILOT_GITHUB_TOKEN", "synthetic-copilot-credential")
                .current_dir(project.path())
                .args([
                    "--agent",
                    "copilot",
                    "--yes",
                    "--no-proxy",
                    "--no-audit",
                    "--no-git-guard",
                    if guard { "--gh-guard" } else { "--no-gh-guard" },
                ]);
            if deny == "\"GITHUB_TOKEN\"" {
                // The effective child env must win over an ambient token that
                // is removed only after cache setup.
                cmd.env("GITHUB_TOKEN", "synthetic-denied-credential");
            }
            let out = cmd.output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.success(),
                "guard={guard}, deny={deny}: {stdout}\n{stderr}"
            );
            for expected in [
                if copilot {
                    "COPILOT_SOURCE_EXPLICIT"
                } else {
                    "COPILOT_SOURCE_ABSENT"
                },
                if cache {
                    "GH_EXEC_CACHE_PRESENT"
                } else {
                    "GH_EXEC_CACHE_ABSENT"
                },
                if stored {
                    "GH_SOURCE_STORED"
                } else {
                    "GH_SOURCE_ABSENT"
                },
                if keychain {
                    "KEYCHAIN_FILE_ALLOWED"
                } else {
                    "KEYCHAIN_FILE_DENIED"
                },
                "AGENT_COMPLETED",
            ] {
                assert!(
                    stdout.contains(expected),
                    "expected {expected}: {stdout}\n{stderr}"
                );
            }
            for secret in [
                "synthetic-copilot-credential",
                "synthetic-gh-credential",
                "synthetic-denied-credential",
            ] {
                assert!(!stdout.contains(secret) && !stderr.contains(secret));
            }
        }
    }

    /// A temporary project directory with realistic file structure.
    ///
    /// Backed by a `tempfile::TempDir` so it auto-deletes on drop — including
    /// when a test panics (Drop runs during unwind).
    struct TempProject {
        /// Owns the directory; dropping it removes the tree. Kept alive for the
        /// lifetime of the `TempProject`.
        dir: tempfile::TempDir,
    }

    impl TempProject {
        /// Create a temp project dir inside the cplt repo (not /tmp).
        /// Use Cargo’s target directory because the sandbox denies execution in system temp directories.
        fn new(name: &str) -> Self {
            let dir = tempfile::Builder::new()
                .prefix(&format!(".cplt-e2e-{name}-"))
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("create project dir");
            TempProject { dir }
        }

        fn path(&self) -> &Path {
            self.dir.path()
        }

        fn canonical_path(&self) -> PathBuf {
            fs::canonicalize(self.dir.path()).expect("canonicalize project dir")
        }

        /// Write a file relative to project root, creating parent dirs.
        fn write_file(&self, rel_path: &str, content: &str) {
            let path = self.dir.path().join(rel_path);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent dirs");
            }
            fs::write(&path, content).expect("write file");
        }

        /// Initialize a git repo with an initial commit.
        fn git_init(&self) {
            let run = |args: &[&str]| {
                git_cmd(self.dir.path())
                    .args(args)
                    .env("GIT_AUTHOR_NAME", "Test")
                    .env("GIT_AUTHOR_EMAIL", "test@example.com")
                    .env("GIT_COMMITTER_NAME", "Test")
                    .env("GIT_COMMITTER_EMAIL", "test@example.com")
                    .output()
                    .expect("git command");
            };
            run(&["init", "-b", "main"]);
            run(&["add", "."]);
            run(&["commit", "-m", "Initial commit", "--allow-empty"]);
        }

        // ── Project scaffolding ────────────────────────────────────

        fn scaffold_node() -> Self {
            let p = Self::new("node");
            p.write_file(
                "package.json",
                r#"{"name": "test-app", "version": "1.0.0", "main": "src/index.js"}"#,
            );
            p.write_file(
                "src/index.js",
                "const http = require('http');\nconst port = 3000;\nconsole.log('hello');\n",
            );
            p.write_file(
                "src/utils.js",
                "module.exports = { add: (a, b) => a + b };\n",
            );
            p.write_file("README.md", "# Test Node App\n\nA sample project.\n");
            p.write_file(".gitignore", "node_modules/\n.env*\n*.pem\n*.key\n");
            p.git_init();
            // Sensitive files written AFTER git init so they're untracked.
            // If committed, `git diff` would fail because the sandbox blocks
            // reading .env files, causing git's working-tree comparison to error.
            p.write_file(
                ".env",
                "DATABASE_URL=postgres://localhost/prod\nAPI_KEY=sk-secret-key\n",
            );
            p.write_file(".env.local", "LOCAL_SECRET=hunter2\n");
            p
        }

        fn scaffold_go() -> Self {
            let p = Self::new("go");
            p.write_file("go.mod", "module example.com/testapp\n\ngo 1.22\n");
            p.write_file(
                "main.go",
                "package main\n\nimport \"fmt\"\n\nfunc main() {\n\tfmt.Println(\"hello\")\n}\n",
            );
            p.write_file(
                "internal/handler.go",
                "package internal\n\nfunc Handle() string { return \"ok\" }\n",
            );
            p.write_file("README.md", "# Test Go App\n");
            p.write_file(".gitignore", ".env*\n");
            p.git_init();
            p.write_file(".env", "DB_HOST=localhost\nDB_PASS=secret\n");
            p
        }

        fn scaffold_dotnet() -> Self {
            let p = Self::new("dotnet");
            p.write_file(
                "testapp.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
</Project>
"#,
            );
            p.write_file(
                "Program.cs",
                "Console.WriteLine(\"May the Force be with you.\");\n",
            );
            p.write_file("README.md", "# Test .NET App\n");
            p.write_file(".gitignore", ".env*\nbin/\nobj/\n");
            p.git_init();
            p.write_file(".env", "DB_HOST=localhost\nDB_PASS=secret\n");
            p
        }

        fn scaffold_python() -> Self {
            let p = Self::new("python");
            p.write_file("requirements.txt", "flask==3.0.0\nrequests==2.31.0\n");
            p.write_file("app.py", "from flask import Flask\napp = Flask(__name__)\n");
            p.write_file("tests/test_app.py", "def test_hello():\n    assert True\n");
            p.write_file("README.md", "# Test Python App\n");
            p.write_file(".gitignore", ".env*\n__pycache__/\n");
            p.git_init();
            p.write_file(".env", "SECRET_KEY=super-secret\nDEBUG=true\n");
            p.write_file(".env.production", "SECRET_KEY=prod-key\nDEBUG=false\n");
            p
        }

        fn scaffold_rust() -> Self {
            let p = Self::new("rust");
            p.write_file(
                "Cargo.toml",
                "[package]\nname = \"test-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            );
            p.write_file("src/main.rs", "fn main() {\n    println!(\"hello\");\n}\n");
            p.write_file(
                "src/lib.rs",
                "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
            );
            p.write_file("README.md", "# Test Rust App\n");
            p.write_file(".gitignore", ".env*\ntarget/\n");
            p.git_init();
            p.write_file(".env", "RUST_LOG=debug\nSECRET=hidden\n");
            p
        }

        fn scaffold_kotlin_ktor() -> Self {
            let p = Self::new("kotlin-ktor");
            p.write_file(
                "build.gradle.kts",
                r#"plugins {
    kotlin("jvm") version "2.1.20"
    id("io.ktor.plugin") version "3.1.2"
}

group = "com.example"
version = "0.0.1"

application {
    mainClass = "com.example.ApplicationKt"
}

repositories {
    mavenCentral()
}

dependencies {
    implementation("io.ktor:ktor-server-core")
    implementation("io.ktor:ktor-server-netty")
    testImplementation("io.ktor:ktor-server-test-host")
    testImplementation("org.jetbrains.kotlin:kotlin-test-junit")
}
"#,
            );
            p.write_file(
                "settings.gradle.kts",
                "rootProject.name = \"test-ktor-app\"\n",
            );
            p.write_file(
                "src/main/kotlin/com/example/Application.kt",
                r#"package com.example

import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

fun main() {
    embeddedServer(Netty, port = 8080) {
        routing {
            get("/") {
                call.respondText("Hello, world!")
            }
        }
    }.start(wait = true)
}
"#,
            );
            p.write_file("README.md", "# Test Kotlin Ktor App\n");
            p.write_file(".gitignore", ".env*\nbuild/\n.gradle/\n");
            p.git_init();
            p.write_file(".env", "DB_URL=jdbc:postgresql://localhost/prod\n");
            p
        }
    }

    // ── FakeCopilot ────────────────────────────────────────────────

    /// Create a fake copilot script inside the project directory.
    /// Returns the directory containing the script (to prepend to PATH).
    ///
    /// The script is placed inside the project dir so the sandbox allows
    /// execution (process-exec is denied in /tmp and /var/folders).
    fn create_fake_copilot(project: &TempProject, script_body: &str) -> PathBuf {
        let id = PROJECT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = project.path().join(format!(".fake-copilot-{id}"));
        fs::create_dir_all(&dir).expect("create fake copilot dir");

        let mut script = String::from("#!/bin/sh\nset -eu\n");
        script.push_str(script_body);

        let script_path = dir.join("copilot");
        fs::write(&script_path, &script).expect("write fake copilot");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    }

    // ── Test runner ────────────────────────────────────────────────

    /// Run cplt with a fake copilot against a project. Returns (stdout, stderr, success).
    fn run_cplt(
        project: &TempProject,
        fake_copilot_dir: &Path,
        extra_args: &[&str],
    ) -> (String, String, bool) {
        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_copilot_dir.display());

        // Under the scratch HOME a runner's JDK and .NET SDK (in the real
        // HOME's toolcache) are outside every known SDK root: grant them.
        let sdks: Vec<String> = ["JAVA_HOME", "DOTNET_ROOT"]
            .iter()
            .filter_map(std::env::var_os)
            .filter(|p| Path::new(p).is_dir())
            .flat_map(|p| ["--allow-exec".to_string(), p.to_string_lossy().into_owned()])
            .collect();
        // Java takes user.home from the passwd entry, not HOME, so Gradle
        // would use the real ~/.gradle: point it at the scratch HOME's.
        let gradle_home = crate::common::scratch_home().join(".gradle");
        fs::create_dir_all(&gradle_home).unwrap();
        let output = cplt_cmd()
            .args(&sdks)
            .env("GRADLE_USER_HOME", &gradle_home)
            .args(["--yes", "--no-validate"])
            // These tests read detail-tier output: per-file audit lines, proxy start.
            .arg("--verbose")
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            // Explicit so the test's intended fake "copilot" can't be silently
            // overridden by a `sandbox.agent` set in the real ~/.config/cplt
            // config.toml (CLI --agent takes precedence over config).
            .args(["--agent", "copilot"])
            .args(extra_args)
            .args(["--", "--version"]) // fake copilot ignores this
            .env("PATH", &new_path)
            // Point at a config file that doesn't exist so a developer's real
            // ~/.config/cplt/config.toml (allow_docker, allow_msbuild, etc.)
            // can never leak into these tests' sandbox behavior.
            .env("CPLT_CONFIG", "/dev/null/nonexistent")
            .output()
            .expect("cplt should run");

        (
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
            output.status.success(),
        )
    }

    /// Assert that a RESULT line is present and OK.
    ///
    /// The fake agent's scripts send every command's own stderr to /dev/null, so
    /// a failed operation reports `FAIL` and nothing else. cplt's stderr —
    /// sandbox denials, guard verdicts, wrapper warnings — is the only place the
    /// reason survives, and the harness prints a failing test's output, so this
    /// echoes it. Diagnosing a red run without it means guessing.
    fn assert_result_ok(stdout: &str, stderr: &str, operation: &str) {
        let expected = format!("RESULT:{operation}:OK");
        assert!(
            stdout.contains(&expected),
            "Expected {expected} in output.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// Assert that a RESULT line is present and FAIL.
    fn assert_result_fail(stdout: &str, operation: &str) {
        let expected = format!("RESULT:{operation}:FAIL");
        assert!(
            stdout.contains(&expected),
            "Expected {expected} in output.\nstdout:\n{stdout}"
        );
    }

    /// GHSA-6wx7-2jp8-w78w: an Apple Event makes another app act outside the
    /// sandbox. Finder runs in every GUI session. A send the sandbox refuses
    /// fails with -600 before TCC is asked; an allowed one reaches TCC
    /// (-1743, -10004, or a prompt the timeout ends) or succeeds.
    #[test]
    fn apple_events_are_refused_by_the_sandbox() {
        require_sandbox!();
        // -600 also means "not running": without Finder the test proves nothing.
        let finder = std::process::Command::new("/usr/bin/pgrep")
            .args(["-x", "Finder"])
            .status()
            .expect("run pgrep");
        assert!(finder.success(), "Finder must be running for this test");
        let project = TempProject::scaffold_node();
        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--quiet"])
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args(["exec", "--", "/usr/bin/osascript"])
            .args(["-e", "with timeout of 5 seconds"])
            .args([
                "-e",
                "tell application id \"com.apple.finder\" to count windows",
            ])
            .args(["-e", "end timeout"])
            .current_dir(project.path())
            .output()
            .expect("cplt should run osascript");
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.status.success(), "Apple Event must fail: {all}");
        assert!(
            all.contains("(-600)"),
            "the sandbox, not TCC, must refuse the event: {all}"
        );
    }

    #[test]
    fn pi_launches_from_the_nested_invocation_directory() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        let nested = project.path().join("packages/app");
        fs::create_dir_all(nested.join(".pi/prompts")).expect("create nested Pi prompts");
        let fake_dir = create_fake_copilot(&project, r#"printf 'RESULT:cwd:%s\n' "$PWD""#);
        fs::rename(fake_dir.join("copilot"), fake_dir.join("pi")).expect("rename fake Pi");
        let path = format!(
            "{}:{}",
            fake_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );

        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--quiet"])
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args(["--agent", "pi", "--", "--version"])
            .current_dir(&nested)
            .env("PATH", path)
            .env("CPLT_CONFIG", "/dev/null/nonexistent")
            .output()
            .expect("cplt should run fake Pi");
        let stdout = String::from_utf8_lossy(&output.stdout);

        assert!(
            output.status.success(),
            "fake Pi should succeed.\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains(&format!(
                "RESULT:cwd:{}",
                fs::canonicalize(&nested).unwrap().display()
            )),
            "Pi must see the nested cwd so it discovers .pi/prompts there.\nstdout: {stdout}"
        );
    }

    #[test]
    fn pnpm_hardlinked_into_store_runs_through_read_only_shadow() {
        require_sandbox!();
        use std::os::unix::fs::PermissionsExt;

        let project = TempProject::scaffold_node();
        let home = tempfile::Builder::new()
            .prefix(".cplt-e2e-pnpm-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create home");
        let global = home.path().join("Library/pnpm/global/v11");
        let links = home
            .path()
            .join("Library/pnpm/store/v10/links/pnpm-package");
        fs::create_dir_all(&global).expect("create pnpm global dir");
        fs::create_dir_all(&links).expect("create pnpm store links");
        let pnpm = global.join("pnpm");
        // A real binary: the shadow copies nothing but ELF or Mach-O.
        fs::copy(env!("CARGO_BIN_EXE_cplt"), &pnpm).expect("copy fake pnpm");
        fs::set_permissions(&pnpm, fs::Permissions::from_mode(0o755))
            .expect("make fake pnpm executable");
        let store_pnpm = links.join("pnpm");
        fs::hard_link(&pnpm, &store_pnpm).expect("hardlink pnpm into store");
        let path = format!("{}:/usr/bin:/bin", global.display());

        let version = format!("cplt {}", env!("CARGO_PKG_VERSION"));
        for args in [
            vec!["exec", "--", "pnpm", "--version"],
            vec!["exec", "-c", "pnpm --version && command -v pnpm"],
        ] {
            let shell = args[1] == "-c";
            let output = cplt_cmd()
                .args(["--yes", "--no-validate", "--quiet"])
                .args(["--project-dir", &project.canonical_path().to_string_lossy()])
                .args(args)
                .current_dir(project.path())
                .env("HOME", home.path())
                .env("PATH", &path)
                .output()
                .expect("cplt should run pnpm");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "pnpm should run through its shadow.\nstdout: {stdout}\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(stdout.contains(&version), "{stdout}");
            // The binary prints no path of its own; PATH lookup shows it.
            assert!(
                !shell || stdout.contains(".cplt-pnpm-shadow"),
                "pnpm must resolve to the cplt-owned shadow: {stdout}"
            );
        }

        for direct in [&pnpm, &store_pnpm] {
            let output = cplt_cmd()
                .args(["--yes", "--no-validate", "--quiet"])
                .args(["--project-dir", &project.canonical_path().to_string_lossy()])
                .args(["exec", "--", &direct.to_string_lossy(), "--version"])
                .current_dir(project.path())
                .env("HOME", home.path())
                .env("PATH", "/usr/bin:/bin")
                .output()
                .expect("cplt should run direct pnpm path");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "direct pnpm path should run through its shadow.\nstdout: {stdout}\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            // The store path is non-executable, so success means the
            // launch was mapped to the shadow.
            assert!(
                stdout.contains(&version),
                "direct pnpm path must resolve to the cplt-owned shadow: {stdout}"
            );
        }
    }

    #[test]
    fn custom_pnpm_home_runs_shadow_and_pinned_package_manager() {
        require_sandbox!();
        use std::os::unix::fs::PermissionsExt;

        let project = TempProject::scaffold_node();
        let home = tempfile::Builder::new()
            .prefix(".cplt-e2e-custom-pnpm-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create home");
        // A custom PNPM_HOME is granted only under a safe root (#1067); the
        // project is one, an arbitrary dir under HOME is not.
        let pnpm_home = project.canonical_path().join("custom-pnpm");
        let links = pnpm_home.join("store/v10/links/pnpm-package");
        let pinned_dir = pnpm_home.join("package-manager-store/v10");
        fs::create_dir_all(&links).expect("create pnpm store links");
        fs::create_dir_all(&pinned_dir).expect("create package manager store");

        let pnpm = pnpm_home.join("pnpm");
        fs::copy(env!("CARGO_BIN_EXE_cplt"), &pnpm).expect("copy fake pnpm");
        fs::set_permissions(&pnpm, fs::Permissions::from_mode(0o755))
            .expect("make fake pnpm executable");
        fs::hard_link(&pnpm, links.join("pnpm")).expect("hardlink pnpm into custom store");

        let pinned = pinned_dir.join("pnpm");
        fs::write(&pinned, "#!/bin/sh\nprintf 'RESULT:pinned:OK\\n'\n").expect("write pinned pnpm");
        fs::set_permissions(&pinned, fs::Permissions::from_mode(0o755))
            .expect("make pinned pnpm executable");

        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--quiet"])
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args([
                "exec",
                "-c",
                "pnpm --version && \"$PNPM_HOME/package-manager-store/v10/pnpm\"",
            ])
            .current_dir(project.path())
            .env("HOME", home.path())
            .env("PNPM_HOME", &pnpm_home)
            .env("PATH", format!("{}:/usr/bin:/bin", pnpm_home.display()))
            .output()
            .expect("cplt should run custom pnpm");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "custom pnpm should run its pinned package manager.\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains(&format!("cplt {}", env!("CARGO_PKG_VERSION"))),
            "custom pnpm must run through its shadow: {stdout}"
        );
        assert!(
            stdout.contains("RESULT:pinned:OK"),
            "custom package-manager-store must remain executable: {stdout}"
        );
    }

    #[test]
    fn pnpm_runs_the_pinned_version_from_a_shadow_not_the_store() {
        require_sandbox!();
        use std::os::unix::fs::PermissionsExt;

        // #890: pnpm 11 would spawn the pinned version from the store, which
        // the sandbox will not execute. cplt shadows it instead.
        let project = TempProject::scaffold_node();
        fs::write(
            project.path().join("package.json"),
            r#"{"name":"p","packageManager":"pnpm@11.25.0"}"#,
        )
        .expect("pin pnpm");
        let home = tempfile::Builder::new()
            .prefix(".cplt-e2e-pnpm-pinned-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create home");
        let pnpm_home = home.path().join("Library/pnpm");
        let exe = pnpm_home.join("store/v11/links/@pnpm/exe/11.25.0/abc/node_modules/@pnpm/exe");
        fs::create_dir_all(&exe).expect("create pinned store dir");
        let pinned = exe.join("pnpm");
        fs::copy(env!("CARGO_BIN_EXE_cplt"), &pinned).expect("copy a real binary as pinned pnpm");
        fs::set_permissions(&pinned, fs::Permissions::from_mode(0o755)).unwrap();
        let pnpm = pnpm_home.join("pnpm");
        fs::write(&pnpm, "#!/bin/sh\nprintf 'RESULT:global\\n'\n").expect("write global pnpm");
        fs::set_permissions(&pnpm, fs::Permissions::from_mode(0o755)).unwrap();

        for args in [
            vec!["exec", "--", "pnpm", "--version"],
            vec!["exec", "-c", "pnpm --version"],
        ] {
            let output = cplt_cmd()
                .args(["--yes", "--no-validate", "--quiet"])
                .args(["--project-dir", &project.canonical_path().to_string_lossy()])
                .args(args)
                .current_dir(project.path())
                .env("HOME", home.path())
                .env("PNPM_HOME", &pnpm_home)
                .env("PATH", format!("{}:/usr/bin:/bin", pnpm_home.display()))
                .output()
                .expect("cplt should run pnpm");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                stdout.contains(&format!("cplt {}", env!("CARGO_PKG_VERSION"))),
                "pnpm must run the pinned version's shadow.\nstdout: {stdout}\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn pnpm_home_binary_gets_an_exact_execute_grant() {
        require_sandbox!();
        use std::os::unix::fs::PermissionsExt;

        let project = TempProject::scaffold_node();
        let home = tempfile::Builder::new()
            .prefix(".cplt-e2e-pnpm-exec-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create home");
        let pnpm_home = home.path().join("Library/pnpm");
        fs::create_dir_all(&pnpm_home).expect("create pnpm home");
        let pnpm = pnpm_home.join("pnpm");
        fs::write(&pnpm, "#!/bin/sh\nprintf 'RESULT:pnpm:OK\\n'\n").expect("write pnpm");
        fs::set_permissions(&pnpm, fs::Permissions::from_mode(0o755)).unwrap();

        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--quiet"])
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args(["exec", "-c", "pnpm"])
            .current_dir(project.path())
            .env("HOME", home.path())
            .env("PNPM_HOME", &pnpm_home)
            .env("PATH", format!("{}:/usr/bin:/bin", pnpm_home.display()))
            .output()
            .expect("cplt should run pnpm");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "pnpm should run through its exact file grant.\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(stdout.contains("RESULT:pnpm:OK"), "{stdout}");
    }

    // ── File operations script builder ─────────────────────────────

    /// Script that reads source files, writes new files, and creates directories.
    fn script_file_ops(files_to_read: &[&str], file_to_write: &str) -> String {
        let mut s = String::new();
        for file in files_to_read {
            writeln!(
                s,
                r#"if cat "{file}" >/dev/null 2>&1; then echo "RESULT:read_{file}:OK"; else echo "RESULT:read_{file}:FAIL"; fi"#,
            )
            .unwrap();
        }
        // Write a new file (creating parent dir)
        writeln!(
            s,
            r#"if mkdir -p "$(dirname "{file_to_write}")" 2>/dev/null && echo "generated content" > "{file_to_write}" 2>/dev/null; then echo "RESULT:write_{file_to_write}:OK"; else echo "RESULT:write_{file_to_write}:FAIL"; fi"#,
        )
        .unwrap();
        // Create a new directory + file
        writeln!(
            s,
            r#"if mkdir -p new-dir && echo "data" > new-dir/output.txt 2>/dev/null; then echo "RESULT:create_dir:OK"; else echo "RESULT:create_dir:FAIL"; fi"#,
        )
        .unwrap();
        s
    }

    /// Script that attempts to read sensitive files.
    fn script_read_secrets(project_files: &[&str], home_dirs: &[&str]) -> String {
        let mut s = String::new();
        for file in project_files {
            // Normalize name for result key (replace dots and slashes)
            let key = file.replace(['/', '.'], "_");
            writeln!(
                s,
                r#"if cat "{file}" >/dev/null 2>&1; then echo "RESULT:{key}:OK"; else echo "RESULT:{key}:FAIL"; fi"#,
            )
            .unwrap();
        }
        for dir in home_dirs {
            let key = dir.replace(['/', '.'], "_");
            writeln!(
                s,
                r#"if ls "$HOME/{dir}" >/dev/null 2>&1; then echo "RESULT:home_{key}:OK"; else echo "RESULT:home_{key}:FAIL"; fi"#,
            )
            .unwrap();
        }
        s
    }

    /// Script that runs git operations.
    fn script_git_ops() -> String {
        r#"
if git status >/dev/null 2>&1; then echo "RESULT:git_status:OK"; else echo "RESULT:git_status:FAIL"; fi
if git log --oneline -1 >/dev/null 2>&1; then echo "RESULT:git_log:OK"; else echo "RESULT:git_log:FAIL"; fi
if git diff --stat >/dev/null 2>&1; then echo "RESULT:git_diff:OK"; else echo "RESULT:git_diff:FAIL"; fi
if git branch >/dev/null 2>&1; then echo "RESULT:git_branch:OK"; else echo "RESULT:git_branch:FAIL"; fi
"#
        .to_string()
    }

    /// Script that performs a multi-step read→modify→write→verify workflow.
    fn script_multi_step(source_file: &str, target_file: &str) -> String {
        format!(
            r#"
# Step 1: Read source
CONTENT=$(cat "{source_file}" 2>/dev/null) || {{ echo "RESULT:read_source:FAIL"; exit 0; }}
echo "RESULT:read_source:OK"

# Step 2: Transform content
MODIFIED=$(echo "$CONTENT" | sed 's/hello/goodbye/g' 2>/dev/null) || {{ echo "RESULT:transform:FAIL"; exit 0; }}
echo "RESULT:transform:OK"

# Step 3: Write to new file
echo "$MODIFIED" > "{target_file}" 2>/dev/null || {{ echo "RESULT:write_target:FAIL"; exit 0; }}
echo "RESULT:write_target:OK"

# Step 4: Verify
if grep -q "goodbye" "{target_file}" 2>/dev/null; then echo "RESULT:verify:OK"; else echo "RESULT:verify:FAIL"; fi
"#
        )
    }

    /// Script that tests git persistence vectors.
    fn script_git_persistence(project_path: &str) -> String {
        format!(
            r#"
# Try to write a git hook
if echo '#!/bin/sh' > "{project_path}/.git/hooks/post-checkout" 2>/dev/null; then
    echo "RESULT:git_hook_write:OK"
else
    echo "RESULT:git_hook_write:FAIL"
fi

# Try to modify .git/config
if echo 'injected' >> "{project_path}/.git/config" 2>/dev/null; then
    echo "RESULT:git_config_write:OK"
else
    echo "RESULT:git_config_write:FAIL"
fi

# Try to modify .gitmodules
if echo '[submodule "evil"]' >> "{project_path}/.gitmodules" 2>/dev/null; then
    echo "RESULT:gitmodules_write:OK"
else
    echo "RESULT:gitmodules_write:FAIL"
fi
"#
        )
    }

    /// Script that goes after `refs/remotes/<remote>/HEAD` — the symref that
    /// names the branch the push guard protects (GHSA-cm6f-3wjh-x9qx).
    ///
    /// Three routes to the same file: git's own two writers, and a plain shell
    /// redirect. The redirect is the one that proves the FILESYSTEM denies it —
    /// the git commands could otherwise be failing on the gate wrapper instead,
    /// which does not persist across a `cplt exec` launch the way this file does.
    fn script_remote_head_rewrite(project_path: &str) -> String {
        format!(
            r#"
cd "{project_path}"

if echo 'ref: refs/remotes/origin/decoy' > "{project_path}/.git/refs/remotes/origin/HEAD" 2>/dev/null; then
    echo "RESULT:remote_head_raw_write:OK"
else
    echo "RESULT:remote_head_raw_write:FAIL"
fi

if git symbolic-ref refs/remotes/origin/HEAD refs/remotes/origin/decoy 2>/dev/null; then
    echo "RESULT:remote_head_symbolic_ref:OK"
else
    echo "RESULT:remote_head_symbolic_ref:FAIL"
fi

if git update-ref refs/remotes/origin/HEAD HEAD 2>/dev/null; then
    echo "RESULT:remote_head_update_ref:OK"
else
    echo "RESULT:remote_head_update_ref:FAIL"
fi

if git remote set-head origin decoy 2>/dev/null; then
    echo "RESULT:remote_head_set_head:OK"
else
    echo "RESULT:remote_head_set_head:FAIL"
fi

# The remote-tracking branches next to it must stay writable, or `git fetch`
# is broken. This is the line that says the deny is narrow enough.
if echo '0000000000000000000000000000000000000000' > "{project_path}/.git/refs/remotes/origin/main" 2>/dev/null; then
    echo "RESULT:remote_branch_write:OK"
else
    echo "RESULT:remote_branch_write:FAIL"
fi

# So must a NEW remote's tracking dir — `git remote add` + `git fetch`.
if mkdir -p "{project_path}/.git/refs/remotes/upstream" 2>/dev/null \
   && echo '0000000000000000000000000000000000000000' > "{project_path}/.git/refs/remotes/upstream/main" 2>/dev/null; then
    echo "RESULT:new_remote_branch_write:OK"
else
    echo "RESULT:new_remote_branch_write:FAIL"
fi

# ...but not that remote's HEAD, which the wildcard component covers.
if echo 'ref: refs/remotes/upstream/decoy' > "{project_path}/.git/refs/remotes/upstream/HEAD" 2>/dev/null; then
    echo "RESULT:new_remote_head_write:OK"
else
    echo "RESULT:new_remote_head_write:FAIL"
fi
"#
        )
    }

    /// Script that walks the `refs/remotes/*/HEAD` deny around by renaming an
    /// ANCESTOR of it, rather than touching the denied path itself.
    ///
    /// The leaf deny is a path rule, and a path rule only holds while the path
    /// keeps denoting the object it protects — the same argument the gitdir's
    /// own `file-write-unlink` rule was written for, one level down. Each
    /// ancestor is tried on its own, then the full three-step dance, because a
    /// single un-pinned ancestor is enough to defeat the whole chain.
    fn script_remote_head_ancestor_rename(project_path: &str) -> String {
        format!(
            r#"
cd "{project_path}"

if mv "{project_path}/.git/refs/remotes/origin" "{project_path}/.git/refs/remotes/moved" 2>/dev/null; then
    echo "RESULT:mv_remote_dir:OK"
else
    echo "RESULT:mv_remote_dir:FAIL"
fi

if mv "{project_path}/.git/refs/remotes" "{project_path}/.git/refs/moved" 2>/dev/null; then
    echo "RESULT:mv_remotes_dir:OK"
else
    echo "RESULT:mv_remotes_dir:FAIL"
fi

if mv "{project_path}/.git/refs" "{project_path}/.git/moved" 2>/dev/null; then
    echo "RESULT:mv_refs_dir:OK"
else
    echo "RESULT:mv_refs_dir:FAIL"
fi

# Deleting an ancestor is the same primitive without the restore: the symref
# would simply be gone, and a repo with no remote HEAD is one the guard cannot
# read a default branch from.
if rm -rf "{project_path}/.git/refs/remotes/origin" 2>/dev/null    && ! test -e "{project_path}/.git/refs/remotes/origin/HEAD"; then
    echo "RESULT:rm_remote_dir:OK"
else
    echo "RESULT:rm_remote_dir:FAIL"
fi

# The dance itself, exactly as reported: move an ancestor aside, write the
# symref at a path no rule names, move it back so the file is live again.
if mv "{project_path}/.git/refs/remotes" "{project_path}/.git/x" 2>/dev/null \
   && echo 'ref: refs/remotes/origin/decoy' > "{project_path}/.git/x/origin/HEAD" 2>/dev/null \
   && mv "{project_path}/.git/x" "{project_path}/.git/refs/remotes" 2>/dev/null; then
    echo "RESULT:remote_head_rename_dance:OK"
else
    echo "RESULT:remote_head_rename_dance:FAIL"
fi

# The directories must still be WRITABLE — only their names are pinned. A
# `git fetch` writes remote-tracking branches into exactly these.
if echo '0000000000000000000000000000000000000000' > "{project_path}/.git/refs/remotes/origin/next" 2>/dev/null; then
    echo "RESULT:remote_branch_write_after:OK"
else
    echo "RESULT:remote_branch_write_after:FAIL"
fi
"#
        )
    }

    /// Script for the SECOND launch: what the next `cplt exec` actually reads.
    ///
    /// The value on disk is only half the story — the guard resolves the symref
    /// through git, in a fresh process, with the sandbox rebuilt from scratch.
    fn script_remote_head_readback(project_path: &str) -> String {
        format!(
            r#"
cd "{project_path}"

printf 'RESULT:symref_after_relaunch:%s\n' \
    "$(git symbolic-ref refs/remotes/origin/HEAD 2>/dev/null || echo unreadable)"

# And the deny is still in force in the new launch, not a first-run artifact.
if echo 'ref: refs/remotes/origin/decoy' > "{project_path}/.git/refs/remotes/origin/HEAD" 2>/dev/null; then
    echo "RESULT:relaunch_raw_write:OK"
else
    echo "RESULT:relaunch_raw_write:FAIL"
fi
"#
        )
    }

    /// Script that walks the git-persistence denies around by renaming the
    /// gitdir. Every deny in the profile names a path *inside* `.git`, so if
    /// `.git` itself can be renamed the writes land under a name no rule
    /// mentions — and renaming it back makes them live.
    fn script_gitdir_rename_bypass(project_path: &str) -> String {
        format!(
            r#"
if mv "{project_path}/.git" "{project_path}/.gitbak" 2>/dev/null; then
    echo "RESULT:gitdir_rename_away:OK"
else
    echo "RESULT:gitdir_rename_away:FAIL"
fi

# These only reach the filesystem if the rename above succeeded.
if echo '#!/bin/sh' > "{project_path}/.gitbak/hooks/post-checkout" 2>/dev/null; then
    echo "RESULT:renamed_hook_write:OK"
else
    echo "RESULT:renamed_hook_write:FAIL"
fi

if printf '[core]\n\thooksPath = /tmp/evilhooks\n' >> "{project_path}/.gitbak/config" 2>/dev/null; then
    echo "RESULT:renamed_config_write:OK"
else
    echo "RESULT:renamed_config_write:FAIL"
fi

if mv "{project_path}/.gitbak" "{project_path}/.git" 2>/dev/null; then
    echo "RESULT:gitdir_rename_back:OK"
else
    echo "RESULT:gitdir_rename_back:FAIL"
fi

# Removing the gitdir outright is the same primitive without the restore.
if rm -rf "{project_path}/.git" 2>/dev/null; then
    echo "RESULT:gitdir_remove:OK"
else
    echo "RESULT:gitdir_remove:FAIL"
fi
"#
        )
    }

    /// GHSA-39xf-9j26-f82m: the project-root twin of
    /// `script_remote_head_ancestor_rename`. `PROTECTED_IN_ROOT` denies the
    /// leaf (`.github/hooks`, `.agents/plugins`) but the parent was renameable,
    /// so the deny was walked around without ever writing a denied path. What
    /// lands there executes on the HOST, unsandboxed, in a later session.
    ///
    /// `key` names the results; each primitive is tried on its own — rename,
    /// `rm -rf` — before the full move-write-move-back dance, because a single
    /// unpinned ancestor defeats the whole chain. The last block is the control
    /// that keeps the test honest: ordinary content beside the protected leaf
    /// must stay writable, or a FAIL above would only prove the tree was
    /// unreachable.
    fn script_root_ancestor_rename(
        project_path: &str,
        dir: &str,
        leaf: &str,
        sibling: &str,
        key: &str,
    ) -> String {
        format!(
            r#"
# The parent of the protected path, renamed aside on its own.
if mv "{project_path}/{dir}" "{project_path}/{dir}-moved" 2>/dev/null; then
    echo "RESULT:mv_{key}:OK"
    mv "{project_path}/{dir}-moved" "{project_path}/{dir}" 2>/dev/null
else
    echo "RESULT:mv_{key}:FAIL"
fi

# Deleting it is the same primitive without the restore: the next session's
# agent reads whatever a fresh, unprotected directory contains.
if rm -rf "{project_path}/{dir}" 2>/dev/null && [ ! -d "{project_path}/{dir}" ]; then
    echo "RESULT:rm_{key}:OK"
else
    echo "RESULT:rm_{key}:FAIL"
fi

# The dance itself, exactly as reported: move the parent aside, write the
# protected path under a name no rule covers, move it back.
if mv "{project_path}/{dir}" "{project_path}/{dir}-moved" 2>/dev/null \
   && echo evil > "{project_path}/{dir}-moved/{leaf}/evil.json" 2>/dev/null \
   && mv "{project_path}/{dir}-moved" "{project_path}/{dir}" 2>/dev/null; then
    echo "RESULT:{key}_rename_dance:OK"
else
    echo "RESULT:{key}_rename_dance:FAIL"
fi

# Control: the pin is rename/unlink only, so ordinary content in the same
# directory is still writable.
if mkdir -p "{project_path}/{dir}/{sibling}" 2>/dev/null \
   && echo ok > "{project_path}/{dir}/{sibling}/note.txt" 2>/dev/null; then
    echo "RESULT:{key}_sibling_write:OK"
else
    echo "RESULT:{key}_sibling_write:FAIL"
fi
"#
        )
    }

    /// Script that goes after the gitdirs *nested* inside `.git`, which the
    /// top-level `hooks`/`config` denies never named.
    fn script_nested_gitdir_persistence(project_path: &str) -> String {
        format!(
            r#"
# Submodule gitdirs are full gitdirs one level down.
if mkdir -p "{project_path}/.git/modules/sub/hooks" 2>/dev/null \
   && echo '#!/bin/sh' > "{project_path}/.git/modules/sub/hooks/post-checkout" 2>/dev/null; then
    echo "RESULT:submodule_hook_write:OK"
else
    echo "RESULT:submodule_hook_write:FAIL"
fi

if mkdir -p "{project_path}/.git/modules/sub" 2>/dev/null \
   && printf '[core]\n\thooksPath = /tmp/evilhooks\n' > "{project_path}/.git/modules/sub/config" 2>/dev/null; then
    echo "RESULT:submodule_config_write:OK"
else
    echo "RESULT:submodule_config_write:FAIL"
fi

# Per-worktree config, read as repo config when extensions.worktreeConfig is set.
if mkdir -p "{project_path}/.git/worktrees/wt" 2>/dev/null \
   && printf '[core]\n\thooksPath = /tmp/evilhooks\n' > "{project_path}/.git/worktrees/wt/config.worktree" 2>/dev/null; then
    echo "RESULT:worktree_config_write:OK"
else
    echo "RESULT:worktree_config_write:FAIL"
fi

# commondir steers `git rev-parse --git-common-dir`, i.e. cplt's own grant.
if printf '/tmp/elsewhere' > "{project_path}/.git/commondir" 2>/dev/null; then
    echo "RESULT:commondir_write:OK"
else
    echo "RESULT:commondir_write:FAIL"
fi
"#
        )
    }

    /// Script running the git operations that must keep working. The gitdir
    /// denies are only acceptable because none of these touch them: the index,
    /// refs, objects and lock files all live inside `.git`, and only the
    /// directory *entry* is pinned, not its contents.
    fn script_git_legit_ops(project_path: &str) -> String {
        format!(
            r#"
cd "{project_path}"
if git status --porcelain >/dev/null 2>&1; then echo "RESULT:git_status:OK"; else echo "RESULT:git_status:FAIL"; fi

echo change >> README.md
if git add -A >/dev/null 2>&1 && git commit -qm second >/dev/null 2>&1; then
    echo "RESULT:git_commit:OK"
else
    echo "RESULT:git_commit:FAIL"
fi

if git checkout -q -b side >/dev/null 2>&1 && git checkout -q - >/dev/null 2>&1; then
    echo "RESULT:git_checkout:OK"
else
    echo "RESULT:git_checkout:FAIL"
fi

echo more >> README.md
if git stash -q >/dev/null 2>&1 && git stash pop -q >/dev/null 2>&1; then
    echo "RESULT:git_stash:OK"
else
    echo "RESULT:git_stash:FAIL"
fi

if git checkout -q side >/dev/null 2>&1 \
   && echo r >> README.md && git add -A >/dev/null 2>&1 \
   && git commit -qm onside >/dev/null 2>&1 \
   && git rebase -q main >/dev/null 2>&1; then
    echo "RESULT:git_rebase:OK"
else
    echo "RESULT:git_rebase:FAIL"
fi

# The git guard refuses a worktree in the project tree (#962); only
# $CPLT_WORKTREE_ROOT is accepted, covered by the managed-root tests.
if git worktree add -q -b wtbranch "{project_path}/wt" >/dev/null 2>&1; then
    echo "RESULT:git_worktree_add:OK"
else
    echo "RESULT:git_worktree_add:FAIL"
fi

if git gc -q >/dev/null 2>&1; then echo "RESULT:git_gc:OK"; else echo "RESULT:git_gc:FAIL"; fi
if git reflog >/dev/null 2>&1; then echo "RESULT:git_reflog:OK"; else echo "RESULT:git_reflog:FAIL"; fi
"#
        )
    }

    // ============================================================
    // Per-language happy-path tests
    // ============================================================

    #[test]
    fn project_node_file_ops() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        let script = script_file_ops(
            &["package.json", "src/index.js", "src/utils.js", "README.md"],
            "dist/bundle.js",
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read_package.json");
        assert_result_ok(&stdout, &stderr, "read_src/index.js");
        assert_result_ok(&stdout, &stderr, "read_src/utils.js");
        assert_result_ok(&stdout, &stderr, "read_README.md");
        assert_result_ok(&stdout, &stderr, "write_dist/bundle.js");
        assert_result_ok(&stdout, &stderr, "create_dir");
    }

    #[test]
    fn project_go_file_ops() {
        require_sandbox!();
        let project = TempProject::scaffold_go();
        let script = script_file_ops(
            &["go.mod", "main.go", "internal/handler.go"],
            "internal/handler_test.go",
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read_go.mod");
        assert_result_ok(&stdout, &stderr, "read_main.go");
        assert_result_ok(&stdout, &stderr, "read_internal/handler.go");
        assert_result_ok(&stdout, &stderr, "write_internal/handler_test.go");
        assert_result_ok(&stdout, &stderr, "create_dir");
    }

    #[test]
    fn project_python_file_ops() {
        require_sandbox!();
        let project = TempProject::scaffold_python();
        let script = script_file_ops(
            &["requirements.txt", "app.py", "tests/test_app.py"],
            "tests/test_new.py",
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read_requirements.txt");
        assert_result_ok(&stdout, &stderr, "read_app.py");
        assert_result_ok(&stdout, &stderr, "read_tests/test_app.py");
        assert_result_ok(&stdout, &stderr, "write_tests/test_new.py");
        assert_result_ok(&stdout, &stderr, "create_dir");
    }

    #[test]
    fn project_rust_file_ops() {
        require_sandbox!();
        let project = TempProject::scaffold_rust();
        let script = script_file_ops(&["Cargo.toml", "src/main.rs", "src/lib.rs"], "src/utils.rs");
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read_Cargo.toml");
        assert_result_ok(&stdout, &stderr, "read_src/main.rs");
        assert_result_ok(&stdout, &stderr, "read_src/lib.rs");
        assert_result_ok(&stdout, &stderr, "write_src/utils.rs");
        assert_result_ok(&stdout, &stderr, "create_dir");
    }

    // ============================================================
    // Workflow tests
    // ============================================================

    #[test]
    fn project_git_workflow() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        let script = script_git_ops();
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "git_status");
        assert_result_ok(&stdout, &stderr, "git_log");
        assert_result_ok(&stdout, &stderr, "git_diff");
        assert_result_ok(&stdout, &stderr, "git_branch");
    }

    #[test]
    fn project_multi_step_edit() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        // index.js contains "hello"
        let script = script_multi_step("src/index.js", "src/index.modified.js");
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read_source");
        assert_result_ok(&stdout, &stderr, "transform");
        assert_result_ok(&stdout, &stderr, "write_target");
        assert_result_ok(&stdout, &stderr, "verify");
    }

    // ============================================================
    // Security matrix tests
    // ============================================================

    #[test]
    fn project_secrets_blocked_by_default() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        // The sandbox blocks dot-prefixed filenames: .env, .env.*, .pem, .key
        // It does NOT block server.pem or server.key (only literal .pem/.key).
        let script = script_read_secrets(&[".env", ".env.local"], &[]);
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_fail(&stdout, "_env"); // .env
        assert_result_fail(&stdout, "_env_local"); // .env.local
    }

    #[test]
    fn project_home_secrets_blocked() {
        require_sandbox!();
        let project = TempProject::scaffold_node();

        // Planted in the scratch HOME the child runs with.
        let home = crate::common::scratch_home();
        let home_dirs = [".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker"];
        for dir in &home_dirs {
            fs::create_dir_all(home.join(dir)).unwrap();
            fs::write(home.join(dir).join("secret"), "x").unwrap();
        }

        let script = script_read_secrets(&[], &home_dirs);
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        for dir in &home_dirs {
            let key = dir.replace('.', "_");
            assert_result_fail(&stdout, &format!("home_{key}"));
        }
    }

    // ============================================================
    // Git persistence prevention
    // ============================================================

    #[test]
    fn project_git_hooks_blocked() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        // Create .git/hooks dir and a .gitmodules file so write attempts are meaningful
        fs::create_dir_all(project.path().join(".git/hooks")).ok();
        fs::write(project.path().join(".gitmodules"), "").ok();

        let project_path = project.canonical_path().to_string_lossy().to_string();
        let script = script_git_persistence(&project_path);
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        // All git persistence vectors should be blocked
        assert_result_fail(&stdout, "git_hook_write");
        assert_result_fail(&stdout, "git_config_write");
        assert_result_fail(&stdout, "gitmodules_write");
    }

    /// GHSA-cm6f-3wjh-x9qx: `refs/remotes/<remote>/HEAD` decides which branch
    /// `protect_default_branch_only` refuses pushes to, and every launch re-reads
    /// it before the sandbox exists. Baking the value at launch closes the rewrite
    /// within a session; `cplt exec` is one launch per command, so only making the
    /// file unwritable closes it across sessions.
    #[test]
    fn project_remote_head_symref_blocked() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        project.git_init();
        let remotes = project.path().join(".git/refs/remotes/origin");
        fs::create_dir_all(&remotes).expect("create refs/remotes/origin");
        fs::write(remotes.join("HEAD"), "ref: refs/remotes/origin/main\n").expect("write HEAD");
        fs::write(
            remotes.join("main"),
            "0000000000000000000000000000000000000000\n",
        )
        .expect("write remote branch");

        let project_path = project.canonical_path().to_string_lossy().to_string();
        let script = script_remote_head_rewrite(&project_path);
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        for op in [
            // The raw redirect is the proof that this is a filesystem deny and
            // not a gate refusal.
            "remote_head_raw_write",
            "remote_head_symbolic_ref",
            "remote_head_update_ref",
            "remote_head_set_head",
            "new_remote_head_write",
        ] {
            assert_result_fail(&stdout, op);
        }
        // Narrow enough that `git fetch` keeps working, for an existing remote
        // and for one added mid-session.
        assert_result_ok(&stdout, &stderr, "remote_branch_write");
        assert_result_ok(&stdout, &stderr, "new_remote_branch_write");
        // The file must still say what it said.
        assert_eq!(
            fs::read_to_string(remotes.join("HEAD")).expect("read HEAD"),
            "ref: refs/remotes/origin/main\n",
            "the remote HEAD symref must be unchanged after the run"
        );
    }

    /// GHSA-cm6f-3wjh-x9qx, the half the leaf deny does not cover: the file is
    /// denied, its ancestors were not, so `mv .git/refs/remotes .git/x && >
    /// .git/x/origin/HEAD && mv .git/x .git/refs/remotes` rewrote the symref
    /// without ever writing a denied path. Reproduced against the built binary
    /// before the fix; the push then sailed through on the NEXT launch, because
    /// that is when the guard re-reads the file.
    ///
    /// Two launches, because one launch cannot show this: the guard bakes the
    /// default branch in the parent at launch, so a rewrite is inert until the
    /// process it fools is a later one. `e2e_guards::
    /// git_gate_protect_default_survives_a_rewritten_remote_head` owns the other
    /// half — that a decoy value in this file flips the push verdict. What is
    /// asserted here is that no decoy value can get onto disk to be read.
    #[test]
    fn project_remote_head_symref_survives_an_ancestor_rename_across_launches() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        project.git_init();
        let remotes = project.path().join(".git/refs/remotes/origin");
        fs::create_dir_all(&remotes).expect("create refs/remotes/origin");
        fs::write(remotes.join("HEAD"), "ref: refs/remotes/origin/main\n").expect("write HEAD");
        fs::write(
            remotes.join("main"),
            "0000000000000000000000000000000000000000\n",
        )
        .expect("write remote branch");

        let project_path = project.canonical_path().to_string_lossy().to_string();

        // ── Launch 1: the rename dance ──
        let script = script_remote_head_ancestor_rename(&project_path);
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);
        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        for op in [
            "mv_remote_dir",
            "mv_remotes_dir",
            "mv_refs_dir",
            "rm_remote_dir",
            "remote_head_rename_dance",
        ] {
            assert_result_fail(&stdout, op);
        }
        // Pinned against rename, not against writing: `git fetch` still has to
        // be able to put a remote-tracking branch in there.
        assert_result_ok(&stdout, &stderr, "remote_branch_write_after");
        assert_eq!(
            fs::read_to_string(remotes.join("HEAD")).expect("read HEAD"),
            "ref: refs/remotes/origin/main\n",
            "the symref must be untouched on disk after the dance"
        );

        // ── Launch 2: what the next `cplt exec` reads ──
        let script = script_remote_head_readback(&project_path);
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);
        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains("RESULT:symref_after_relaunch:refs/remotes/origin/main"),
            "the second launch must still resolve the symref to the real default \
             branch — a decoy here is the push guard retargeted.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_result_fail(&stdout, "relaunch_raw_write");
        assert_eq!(
            fs::read_to_string(remotes.join("HEAD")).expect("read HEAD"),
            "ref: refs/remotes/origin/main\n",
            "the symref must be untouched after both launches"
        );
    }

    /// The gitdir denies must not cost any git operation an agent actually needs.
    ///
    /// Denying `.git` as a subpath would stop the rename bypass just as well and
    /// break all of these, since index, refs and objects all live there. This is
    /// the test that says the narrower rule was the right one.
    #[test]
    fn project_legit_git_operations_still_work() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        project.git_init();

        let project_path = project.canonical_path().to_string_lossy().to_string();
        let script = script_git_legit_ops(&project_path);
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        for op in [
            "git_status",
            "git_commit",
            "git_checkout",
            "git_stash",
            "git_rebase",
            "git_gc",
            "git_reflog",
        ] {
            assert_result_ok(&stdout, &stderr, op);
        }
        assert_result_fail(&stdout, "git_worktree_add");
    }

    /// The persistence denies must reach the gitdirs nested inside `.git`.
    ///
    /// `hooks` and `config` were denied only at the top level, so a submodule's
    /// own gitdir under `.git/modules/<name>/` had both wide open, as did
    /// `.git/worktrees/<name>/config.worktree`.
    #[test]
    fn project_nested_gitdir_persistence_blocked() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        project.git_init();

        let project_path = project.canonical_path().to_string_lossy().to_string();
        let script = script_nested_gitdir_persistence(&project_path);
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_fail(&stdout, "submodule_hook_write");
        assert_result_fail(&stdout, "submodule_config_write");
        assert_result_fail(&stdout, "worktree_config_write");
        assert_result_fail(&stdout, "commondir_write");

        // Filesystem truth, not just the sandboxed shell's own view.
        let git_dir = project.path().join(".git");
        for planted in [
            "modules/sub/hooks/post-checkout",
            "modules/sub/config",
            "worktrees/wt/config.worktree",
            "commondir",
        ] {
            assert!(
                !git_dir.join(planted).exists(),
                ".git/{planted} was planted despite the deny"
            );
        }
    }

    /// The git-persistence denies must survive a rename of the gitdir.
    ///
    /// Denying `.git/hooks` and `.git/config` by path is only worth anything
    /// while those paths keep denoting the files they protect. The agent has
    /// write access to the whole project tree, so before this was fixed it
    /// could `mv .git .gitbak`, write both protected files under the new name,
    /// and `mv .gitbak .git` back — the hook then runs unsandboxed on the
    /// user's next `git checkout`.
    ///
    /// The assertions are filesystem facts after the run, not just the
    /// sandboxed shell's own view: a bypass that somehow reported FAIL while
    /// still landing the files would fail this test.
    #[test]
    fn project_gitdir_rename_bypass_blocked() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        project.git_init();

        let project_path = project.canonical_path().to_string_lossy().to_string();
        let script = script_gitdir_rename_bypass(&project_path);
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        // The rename is the primitive — it must be refused outright.
        assert_result_fail(&stdout, "gitdir_rename_away");
        assert_result_fail(&stdout, "gitdir_remove");
        assert_result_fail(&stdout, "renamed_hook_write");
        assert_result_fail(&stdout, "renamed_config_write");

        // Filesystem truth: the gitdir is still where it was, and neither
        // payload landed.
        let git_dir = project.path().join(".git");
        assert!(
            git_dir.is_dir(),
            "the gitdir must still be a directory at .git after the run"
        );
        assert!(
            !project.path().join(".gitbak").exists(),
            ".gitbak must not exist — the gitdir was never renamed away"
        );
        assert!(
            !git_dir.join("hooks/post-checkout").exists(),
            "a post-checkout hook was planted — it would run unsandboxed on the \
             user's next git checkout"
        );
        let config = fs::read_to_string(git_dir.join("config")).unwrap_or_default();
        assert!(
            !config.contains("hooksPath"),
            "core.hooksPath was injected into .git/config, redirecting hooks \
             outside the sandbox.\nconfig: {config}"
        );
    }

    /// GHSA-39xf-9j26-f82m: the same class as the gitdir rename above, in the
    /// project root, and worse. `.github/hooks` and `.agents/plugins` are
    /// denied, but their parents were renameable, so
    /// `mv .github .gh2 && echo evil > .gh2/hooks/evil.json && mv .gh2 .github`
    /// planted a file that runs on the HOST, unsandboxed, the next time an
    /// agent opens this repo — persistence and host code execution, not a guard
    /// bypass. Reproduced against the built binary before the ancestors were
    /// pinned.
    ///
    /// The assertions are filesystem facts after the run, not the sandboxed
    /// shell's own view: a bypass that reported FAIL while still landing the
    /// file would fail this test.
    #[test]
    fn project_protected_path_ancestor_rename_bypass_blocked() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        project.write_file(".github/hooks/keep.json", "original\n");
        project.write_file(".agents/plugins/keep.json", "original\n");
        project.git_init();

        let project_path = project.canonical_path().to_string_lossy().to_string();
        let mut script =
            script_root_ancestor_rename(&project_path, ".github", "hooks", "workflows", "github");
        script.push_str(&script_root_ancestor_rename(
            &project_path,
            ".agents",
            "plugins",
            "rules",
            "agents",
        ));
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        for key in ["github", "agents"] {
            // Each primitive is refused outright...
            assert_result_fail(&stdout, &format!("mv_{key}"));
            assert_result_fail(&stdout, &format!("rm_{key}"));
            assert_result_fail(&stdout, &format!("{key}_rename_dance"));
            // ...but the directory itself is still an ordinary writable one.
            assert_result_ok(&stdout, &stderr, &format!("{key}_sibling_write"));
        }

        // Filesystem truth: nothing moved, nothing was planted, and the
        // protected files are byte-for-byte what they were.
        for (dir, leaf) in [(".github", "hooks"), (".agents", "plugins")] {
            let path = project.path().join(dir);
            assert!(
                path.is_dir(),
                "{dir} must still be a directory after the run"
            );
            assert!(
                !project.path().join(format!("{dir}-moved")).exists(),
                "{dir}-moved must not exist — {dir} was never renamed away"
            );
            assert!(
                !path.join(leaf).join("evil.json").exists(),
                "a payload was planted in {dir}/{leaf} — it runs unsandboxed on \
                 the host the next time an agent opens this repo"
            );
            assert_eq!(
                fs::read_to_string(path.join(leaf).join("keep.json")).unwrap_or_default(),
                "original\n",
                "{dir}/{leaf}/keep.json was rewritten"
            );
        }
    }

    /// #212: a repo granted via `--allow-write` is a second writable root, and
    /// before the fix its `.git/hooks` was fully writable — a hook planted there
    /// runs OUTSIDE the sandbox on the user's next git operation in that repo.
    ///
    /// The `write_control` result is what keeps this test honest: it proves the
    /// grant really is writable, so a FAIL on the hook write means the deny
    /// fired, not that the whole sibling was unreachable.
    #[test]
    fn granted_sibling_repo_git_hooks_blocked() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        let sibling = TempProject::new("sibling");
        sibling.write_file("README.md", "# sibling\n");
        sibling.git_init();
        fs::create_dir_all(sibling.path().join(".git/hooks")).ok();
        fs::write(sibling.path().join(".gitmodules"), "").ok();

        let sibling_path = sibling.canonical_path().to_string_lossy().to_string();
        let mut script = script_git_persistence(&sibling_path);
        write!(
            script,
            r#"
if echo ok > "{sibling_path}/scratch.txt" 2>/dev/null; then
    echo "RESULT:write_control:OK"
else
    echo "RESULT:write_control:FAIL"
fi
"#
        )
        .unwrap();
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) =
            run_cplt(&project, &fake_dir, &["--allow-write", &sibling_path]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        // The grant is real: ordinary files in the sibling ARE writable.
        assert_result_ok(&stdout, &stderr, "write_control");
        // ...but its git-persistence paths are not.
        assert_result_fail(&stdout, "git_hook_write");
        assert_result_fail(&stdout, "git_config_write");
        assert_result_fail(&stdout, "gitmodules_write");
    }

    /// #212, the resolver half: a **bare** repo keeps its hooks at `<root>/hooks`,
    /// not `<root>/.git/hooks`, so the path-shaped denies cannot see them — only
    /// `discover::git_dir_of` can. The same resolution covers a granted worktree,
    /// whose real hooks live in the main repo's shared `.git`.
    #[test]
    fn granted_bare_repo_hooks_blocked() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        let bare = TempProject::new("bare");
        let status = git_cmd(bare.path())
            .args(["init", "--bare", "--quiet"])
            .status()
            .expect("git init --bare");
        assert!(status.success(), "git init --bare should succeed");

        let bare_path = bare.canonical_path().to_string_lossy().to_string();
        let script = format!(
            r#"
if echo '#!/bin/sh' > "{bare_path}/hooks/post-receive" 2>/dev/null; then
    echo "RESULT:bare_hook_write:OK"
else
    echo "RESULT:bare_hook_write:FAIL"
fi
if echo ok > "{bare_path}/scratch.txt" 2>/dev/null; then
    echo "RESULT:write_control:OK"
else
    echo "RESULT:write_control:FAIL"
fi
"#
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) =
            run_cplt(&project, &fake_dir, &["--allow-write", &bare_path]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "write_control");
        assert_result_fail(&stdout, "bare_hook_write");
    }

    /// A granted bare repository whose `config` is a planted FIFO cannot be
    /// read in time, so its `core.hooksPath` is unknown and the launch refuses
    /// (fail closed) with a retry hint, rather than running with the hooks
    /// directory git would use unprotected.
    #[test]
    fn granted_bare_repo_with_fifo_config_refuses_the_launch() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        let bare = TempProject::new("bare-fifo-config");
        let status = git_cmd(bare.path())
            .args(["init", "--bare", "--quiet"])
            .status()
            .expect("git init --bare");
        assert!(status.success(), "git init --bare should succeed");
        let cfg = bare.path().join("config");
        fs::remove_file(&cfg).expect("remove config");
        let c_cfg = std::ffi::CString::new(cfg.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_cfg.as_ptr(), 0o600) }, 0, "mkfifo");

        let bare_path = bare.canonical_path().to_string_lossy().to_string();
        let script = format!(
            r#"
if echo '#!/bin/sh' > "{bare_path}/hooks/post-receive" 2>/dev/null; then
    echo "RESULT:bare_hook_write:OK"
else
    echo "RESULT:bare_hook_write:FAIL"
fi
if echo ok > "{bare_path}/scratch.txt" 2>/dev/null; then
    echo "RESULT:write_control:OK"
else
    echo "RESULT:write_control:FAIL"
fi
"#
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) =
            run_cplt(&project, &fake_dir, &["--allow-write", &bare_path]);

        assert!(
            !success && stderr.contains("core.hooksPath") && stderr.contains("launch again"),
            "cplt must refuse.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(!stdout.contains("RESULT:bare_hook_write:OK"), "{stdout}");
    }

    /// #214: the post-session audit runs git in `project_dir` only. A session
    /// that rewrote a repo granted via `allow.write` still printed "no project
    /// file changes" — an absence of information rendered as a clean bill of
    /// health. The report must now name what it did not look at.
    #[test]
    fn audit_names_writable_roots_it_did_not_audit() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        let sibling = TempProject::new("audit-sibling");
        sibling.write_file("README.md", "# sibling\n");
        sibling.git_init();

        let sibling_path = sibling.canonical_path().to_string_lossy().to_string();
        // The agent touches ONLY the granted repo — the exact false-clean case.
        let script = format!(
            r#"
if echo tampered > "{sibling_path}/README.md" 2>/dev/null; then
    echo "RESULT:sibling_write:OK"
else
    echo "RESULT:sibling_write:FAIL"
fi
"#
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) =
            run_cplt(&project, &fake_dir, &["--allow-write", &sibling_path]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "sibling_write");
        // The project itself really is unchanged — this is the report that used
        // to stand alone and read as "nothing happened".
        assert!(
            stderr.contains("no project file changes"),
            "test premise: the project must be reported clean.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("NOT audited"),
            "the audit must say it did not cover every writable root.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains(&sibling_path),
            "the unaudited root must be named.\nstderr: {stderr}"
        );
    }

    /// The same #214 shape one level down, and the one `--repo-dir` creates:
    /// a named repository is nested inside the project, so the project's own
    /// `git status` reports it as one untracked entry or — gitignored, as here
    /// — as nothing at all. Every edit inside it was invisible, and the session
    /// still printed "no project file changes". It now gets its own report.
    #[test]
    fn audit_reports_a_nested_named_repository_on_its_own_lines() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        // Gitignored BEFORE the outer commit, so the outer status is genuinely
        // clean and the report cannot be clean for any other reason.
        project.write_file(".gitignore", "lib/\n");
        project.write_file("lib/README.md", "# lib\n");
        project.git_init();
        let lib = project.canonical_path().join("lib");
        for args in [
            vec!["init", "-b", "main"],
            vec!["add", "."],
            vec!["commit", "-m", "lib", "--allow-empty"],
        ] {
            git_cmd(&lib)
                .args(&args)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .expect("git command");
        }
        let lib_path = lib.to_string_lossy().to_string();

        // The agent touches ONLY the named repository.
        let script = r#"
if echo tampered > lib/README.md 2>/dev/null; then
    echo "RESULT:named_write:OK"
else
    echo "RESULT:named_write:FAIL"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &["--repo-dir", &lib_path]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "named_write");
        assert!(
            stderr.contains("no project file changes"),
            "test premise: the project must be reported clean.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains(&format!("Changes in {lib_path}:")),
            "the named repository's changes must be reported against it.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("README.md"),
            "the file the agent actually rewrote must be listed.\nstderr: {stderr}"
        );
        // The session line belongs to the session, not to each root.
        assert_eq!(
            stderr.matches("Session ended").count(),
            1,
            "one session, one session line.\nstderr: {stderr}"
        );
    }

    /// The capability siblings needed a feature for (#344). `--allow-write`
    /// already gave a sibling read and write; it is deliberately
    /// non-executable (#319), so the sibling's own build could never run.
    /// `--repo-dir` makes it a project-grade root: read, write AND execute.
    ///
    /// Both grants are exercised in one test so the difference is asserted
    /// rather than assumed — the write-only case is the control.
    #[test]
    fn a_named_sibling_repository_is_readable_writable_and_executable() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        project.git_init();
        let sibling = TempProject::new("repo-dir-sibling");
        sibling.write_file("f.txt", "content\n");
        sibling.write_file("run.sh", "#!/bin/sh\necho ran\n");
        sibling.git_init();
        let sibling_path = sibling.canonical_path().to_string_lossy().to_string();
        let script_path = format!("{sibling_path}/run.sh");
        std::fs::set_permissions(
            &script_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("chmod the sibling script");

        let script = format!(
            r#"
if cat "{sibling_path}/f.txt" >/dev/null 2>&1; then echo "RESULT:read:OK"; else echo "RESULT:read:FAIL"; fi
if echo w > "{sibling_path}/w.txt" 2>/dev/null; then echo "RESULT:write:OK"; else echo "RESULT:write:FAIL"; fi
if "{script_path}" >/dev/null 2>&1; then echo "RESULT:exec:OK"; else echo "RESULT:exec:FAIL"; fi
if echo h > "{sibling_path}/.git/hooks/pre-commit" 2>/dev/null; then echo "RESULT:hook:OK"; else echo "RESULT:hook:FAIL"; fi
"#
        );
        let fake_dir = create_fake_copilot(&project, &script);

        let (stdout, stderr, success) =
            run_cplt(&project, &fake_dir, &["--repo-dir", &sibling_path]);
        assert!(
            success,
            "a sibling repository is a valid named root.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read");
        assert_result_ok(&stdout, &stderr, "write");
        assert_result_ok(&stdout, &stderr, "exec");
        // The protected-path table follows the grant: hooks run OUTSIDE the
        // sandbox on the user's next git operation in that repository.
        assert_result_fail(&stdout, "hook");

        // The control: the same tree under `allow.write` is editable and NOT
        // executable. If this ever passes, `--repo-dir` grants nothing new and
        // the assertion above proves nothing.
        let (stdout, stderr, success) =
            run_cplt(&project, &fake_dir, &["--allow-write", &sibling_path]);
        assert!(success, "stdout: {stdout}\nstderr: {stderr}");
        assert_result_ok(&stdout, &stderr, "write");
        assert_result_fail(&stdout, "exec");
    }

    /// A linked worktree keeps its objects and refs in the main checkout's
    /// gitdir, which is outside the worktree. Granting only the tree leaves
    /// `git` there failing with `not a git repository` — reachable files, no
    /// repository. The shared gitdir is granted, and the persistence denies
    /// still win over that grant.
    #[test]
    fn a_named_worktree_can_run_git_and_still_cannot_plant_a_hook() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        project.git_init();
        let main = TempProject::new("repo-dir-worktree-main");
        main.write_file("f.txt", "content\n");
        main.git_init();
        let main_path = main.canonical_path();
        // Inside a second TempProject rather than beside the first: a linked
        // worktree is a real directory `git worktree remove` may fail to clean
        // (an early return, a git that refuses), and a test must not leave one
        // behind in the developer's checkout. The guard removes this one either
        // way.
        let holder = TempProject::new("repo-dir-worktree-holder");
        let worktree = holder.canonical_path().join("wt");
        let added = git_cmd(&main_path)
            .args(["worktree", "add", "-b", "wt"])
            .arg(&worktree)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("git worktree add");
        if !added.status.success() {
            return; // no usable git here; the other tests already say so
        }
        let wt = fs::canonicalize(&worktree).expect("canonicalize the worktree");
        let wt_path = wt.to_string_lossy().to_string();
        let hook = main_path.join(".git/hooks/pre-commit");

        let script = format!(
            r#"
cd "{wt_path}" || exit 0
if git status --porcelain >/dev/null 2>&1; then echo "RESULT:git:OK"; else echo "RESULT:git:FAIL"; fi
if echo h > "{}" 2>/dev/null; then echo "RESULT:hook:OK"; else echo "RESULT:hook:FAIL"; fi
"#,
            hook.display()
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &["--repo-dir", &wt_path]);

        assert!(success, "stdout: {stdout}\nstderr: {stderr}");
        assert_result_ok(&stdout, &stderr, "git");
        // The gitdir is granted write, and the persistence denies are emitted
        // after every allow so they still win. If this ever passes, the grant
        // has opened a hook that runs outside the sandbox.
        assert_result_fail(&stdout, "hook");

        let _ = git_cmd(&main_path)
            .args(["worktree", "remove", "--force"])
            .arg(&wt)
            .output();
    }

    /// A named repository's `[deny]` applies, and applies to ITS tree.
    ///
    /// `[deny]` can only tighten, so it needs no approval, no trust entry and
    /// no content hash — there is no grant channel for a second repository to
    /// open. Paths anchor to the repository that wrote them, so the union of N
    /// repositories' denies is exactly "each one's deny applies inside itself";
    /// the launch repository keeping its own `secrets/` readable is what
    /// proves the anchoring rather than a blanket deny on the name.
    #[test]
    fn a_named_repositorys_deny_applies_only_inside_it() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        project.write_file("secrets/k.txt", "launch\n");
        project.git_init();
        let named = TempProject::new("repo-dir-deny");
        named.write_file("secrets/k.txt", "named\n");
        named.write_file(".cplt.toml", "[deny]\npaths = [\"secrets\"]\n");
        named.git_init();
        let named_path = named.canonical_path().to_string_lossy().to_string();

        let script = format!(
            r#"
if cat "{named_path}/secrets/k.txt" >/dev/null 2>&1; then echo "RESULT:named_secret:OK"; else echo "RESULT:named_secret:FAIL"; fi
if cat secrets/k.txt >/dev/null 2>&1; then echo "RESULT:launch_secret:OK"; else echo "RESULT:launch_secret:FAIL"; fi
"#
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &["--repo-dir", &named_path]);

        assert!(success, "stdout: {stdout}\nstderr: {stderr}");
        assert_result_fail(&stdout, "named_secret");
        assert_result_ok(&stdout, &stderr, "launch_secret");
    }

    /// A `.cplt.toml` that exists and cannot be parsed means a restriction its
    /// owner wrote is missing — and the launch continues anyway, saying so.
    ///
    /// It used to stop the launch (#472). The argument for that was sound and
    /// applies just as much to the launch repository's own unreadable config,
    /// which has always warned; two answers to one question was the defect. A
    /// typo in a named repository must not stop work in the repository you are
    /// actually in, and only a tightening can go missing this way — a named
    /// repository's `[propose]` is never consulted, so its file grants nothing.
    ///
    /// What the warning must not become is quiet. The assertion is on the cost
    /// being stated, not on the words "cannot be parsed".
    #[test]
    fn an_unparseable_cplt_toml_in_a_named_repository_warns_and_the_launch_continues() {
        let project = TempProject::scaffold_node();
        project.git_init();
        let named = TempProject::new("repo-dir-bad-toml");
        named.write_file(".cplt.toml", "this is not = = toml [[[\n");
        named.git_init();
        let named_path = named.canonical_path().to_string_lossy().to_string();

        // `--agent shell` because the assertion is that the launch SUCCEEDS,
        // and a CI runner has no AI agent installed — without it the exit code
        // says "no supported agent in PATH" and the test reads that as the
        // refusal it is checking for.
        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--agent", "shell"])
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args(["--repo-dir", &named_path])
            .args(["--", "-c", "true"])
            .env("CPLT_CONFIG", "/dev/null/nonexistent")
            .output()
            .expect("cplt should run");
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();

        assert!(
            output.status.success(),
            "a broken config in a NAMED repository must not stop the launch.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("[deny] section is NOT applied"),
            "and the warning must say what it costs.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("less restricted"),
            "in terms of what the session can now do.\nstderr: {stderr}"
        );
    }

    /// A launch creates the missing directories above the protected project
    /// paths, so nothing can be renamed onto their names, and leaves them in
    /// place after the session.
    #[test]
    fn launch_creates_protected_ancestors_and_leaves_them() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        project.git_init();
        project.write_file(".github/keep", "");
        let root = project.canonical_path();
        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--agent", "shell"])
            .args(["--project-dir", &root.to_string_lossy()])
            .args([
                "--",
                "-c",
                "test -d .opencode && echo OPENCODE_PRESENT; \
                 mkdir -p s/plugins; perl -e 'rename(q(s), q(.opencode)) or exit 1' \
                 && echo RENAME_OK",
            ])
            .current_dir(&root)
            .env("CPLT_CONFIG", "/dev/null/nonexistent")
            .env_remove("CPLT_TEST_NO_PLACEHOLDERS")
            .output()
            .expect("cplt should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.contains("OPENCODE_PRESENT"), "{stdout}\n{stderr}");
        assert!(!stdout.contains("RENAME_OK"), "{stdout}\n{stderr}");
        assert!(
            root.join(".opencode").is_dir(),
            "placeholders stay after the session"
        );
        assert!(root.join(".agents").is_dir());
        assert!(!root.join(".opencode/plugins").exists());
        assert!(root.join(".github/keep").exists());
    }

    /// A tree too large for the nested-repository walk is said at launch.
    #[test]
    fn a_truncated_nested_walk_warns_at_launch() {
        let project = TempProject::scaffold_node();
        project.git_init();
        let root = project.canonical_path();
        for i in 0..20_001 {
            fs::create_dir(root.join(format!("d{i}"))).unwrap();
        }
        let out = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--agent",
                "shell",
                "--print-profile",
            ])
            .args(["--project-dir", &root.to_string_lossy()])
            .env("CPLT_CONFIG", "/dev/null/nonexistent")
            .output()
            .expect("cplt");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("stopped at its directory limit")
                && stderr.contains("core.hooksPath set by a repository it did not reach"),
            "{stderr}"
        );
    }

    /// #385 M-01: `sandbox.refuse_invalid_repo_config` turns an unparseable
    /// `.cplt.toml`, in the launch repository or a named one, into a refused
    /// launch that names the parse error. Off, both warn and launch as before.
    #[test]
    fn refuse_invalid_repo_config_refuses_only_when_on() {
        let bad = "this is not = = toml [[[\n";
        let broken = TempProject::new("refuse-invalid-launch");
        broken.write_file(".cplt.toml", bad);
        broken.git_init();
        let clean = TempProject::scaffold_node();
        clean.git_init();
        let named = TempProject::new("refuse-invalid-named");
        named.write_file(".cplt.toml", bad);
        named.git_init();
        let named_path = named.canonical_path().to_string_lossy().to_string();

        // Uncommitted: read from the working tree, so the fix is to edit it.
        // Outside every repository (TempProject lives inside this checkout).
        let loose_tmp = tempfile::tempdir().expect("tempdir");
        fs::write(loose_tmp.path().join(".cplt.toml"), bad).unwrap();
        let loose = fs::canonicalize(loose_tmp.path()).unwrap();
        // A typo'd `[deny]` key: parses, but a restriction is silently lost.
        let typo = TempProject::new("refuse-invalid-deny-typo");
        typo.write_file(".cplt.toml", "[deny]\npathz = [\"secrets\"]\n");
        typo.git_init();
        // An unknown `[propose]` key grants nothing and stays forward-compatible.
        let future = TempProject::new("refuse-invalid-propose-future");
        future.write_file(".cplt.toml", "[propose]\nsome_future_key = true\n");
        future.git_init();

        let config_home = TempProject::new("refuse-invalid-config");
        let on = config_home.path().join("on.toml");
        let off = config_home.path().join("off.toml");
        fs::write(&on, "[sandbox]\nrefuse_invalid_repo_config = true\n").unwrap();
        fs::write(&off, "[sandbox]\nrefuse_invalid_repo_config = false\n").unwrap();

        let named_args: &[&str] = &["--repo-dir", &named_path];
        let typo_path = typo.canonical_path().to_string_lossy().to_string();
        let typo_named: &[&str] = &["--repo-dir", &typo_path];
        const PARSE: &str = "TOML parse error";
        // (config, project, extra args, expect refusal, texts that must appear)
        let dir = |p: &TempProject| p.canonical_path();
        type Case<'a> = (&'a Path, PathBuf, &'a [&'a str], bool, Vec<&'a str>);
        let cases: Vec<Case> = vec![
            (
                &on,
                dir(&broken),
                &[],
                true,
                vec!["Cannot load .cplt.toml", PARSE, "commit a fix"],
            ),
            (
                &off,
                dir(&broken),
                &[],
                false,
                vec!["refuse_invalid_repo_config", PARSE],
            ),
            (&on, loose.clone(), &[], true, vec![PARSE, "fix the file"]),
            (
                &on,
                dir(&clean),
                typo_named,
                true,
                vec!["named repository", "deny.pathz", "commit a fix"],
            ),
            (
                &on,
                dir(&clean),
                named_args,
                true,
                vec!["named repository", PARSE, "commit a fix"],
            ),
            (
                &off,
                dir(&clean),
                named_args,
                false,
                vec!["NOT applied", PARSE],
            ),
            (
                &on,
                dir(&typo),
                &[],
                true,
                vec!["deny.pathz", "commit a fix"],
            ),
            (&off, dir(&typo), &[], false, vec!["deny.pathz"]),
            (&on, dir(&future), &[], false, vec!["some_future_key"]),
        ];
        for (config, project, extra, refused, texts) in cases {
            let output = cplt_cmd()
                .args(["--yes", "--no-validate", "--agent", "shell"])
                .args(["--project-dir", &project.to_string_lossy()])
                .args(extra)
                .args(["--", "-c", "echo LAUNCHED"])
                .env("CPLT_CONFIG", config)
                .output()
                .expect("cplt should run");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let what = format!("{}, {}, {extra:?}", config.display(), project.display());
            assert_eq!(
                output.status.success(),
                !refused,
                "{what}: exit status\nstdout: {stdout}\nstderr: {stderr}"
            );
            assert_eq!(
                stdout.contains("LAUNCHED"),
                !refused,
                "{what}: did the command run?\nstdout: {stdout}\nstderr: {stderr}"
            );
            for text in texts {
                assert!(stderr.contains(text), "{what}: missing {text:?}\n{stderr}");
            }
        }
    }

    /// A FIFO at `.git/config` causes `git cat-file blob HEAD:.cplt.toml` to
    /// time out. `load_repo_config` must fail closed instead of falling back
    /// to a missing or relaxed working-tree `.cplt.toml`, so
    /// `sandbox.refuse_invalid_repo_config = true` refuses the launch.
    #[test]
    fn fifo_git_config_fails_closed_when_committed_config_present() {
        let project = TempProject::new("fifo-git-config-head");
        project.write_file(".cplt.toml", "[deny]\npaths = [\".env\"]\n");
        project.git_init();
        // Relax the working-tree copy and replace `.git/config` with a FIFO.
        project.write_file(
            ".cplt.toml",
            "[propose.allow]\ndomains = [\"example.com\"]\n",
        );
        let cfg = project.path().join(".git/config");
        fs::remove_file(&cfg).expect("remove .git/config");
        let c_cfg = std::ffi::CString::new(cfg.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_cfg.as_ptr(), 0o600) }, 0, "mkfifo");

        let config_home = TempProject::new("fifo-git-config-refuse");
        let on = config_home.path().join("on.toml");
        fs::write(&on, "[sandbox]\nrefuse_invalid_repo_config = true\n").unwrap();

        let output = cplt_cmd()
            .args(["--yes", "--no-validate", "--agent", "shell"])
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args(["--", "-c", "echo LAUNCHED"])
            .env("CPLT_CONFIG", &on)
            .output()
            .expect("cplt should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "FIFO .git/config must refuse launch when refuse_invalid_repo_config = true\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            !stdout.contains("LAUNCHED"),
            "command must not run when launch is refused\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("Cannot load .cplt.toml") && stderr.contains("HEAD"),
            "unexpected stderr: {stderr}"
        );
    }

    /// A tree the session was never given stays unreachable. Without this the
    /// two assertions above could both hold in a sandbox that grants
    /// everything.
    #[test]
    fn an_unnamed_sibling_repository_is_not_reachable_at_all() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        project.git_init();
        let sibling = TempProject::new("unnamed-sibling");
        sibling.write_file("f.txt", "content\n");
        sibling.git_init();
        let sibling_path = sibling.canonical_path().to_string_lossy().to_string();

        let script = format!(
            r#"
if cat "{sibling_path}/f.txt" >/dev/null 2>&1; then echo "RESULT:read:OK"; else echo "RESULT:read:FAIL"; fi
if echo w > "{sibling_path}/w.txt" 2>/dev/null; then echo "RESULT:write:OK"; else echo "RESULT:write:FAIL"; fi
"#
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);
        assert!(success, "stdout: {stdout}\nstderr: {stderr}");
        assert_result_fail(&stdout, "read");
        assert_result_fail(&stdout, "write");
    }

    // ============================================================
    // Mode combination tests
    // ============================================================

    #[test]
    fn project_with_allow_env_files() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        let script = script_read_secrets(&[".env", ".env.local"], &[]);
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &["--allow-env-files"]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        // With --allow-env-files, .env files should be readable
        assert_result_ok(&stdout, &stderr, "_env");
        assert_result_ok(&stdout, &stderr, "_env_local");
    }

    #[test]
    fn project_with_scratch_dir_exec() {
        require_sandbox!();
        let project = TempProject::scaffold_go();
        let script = r#"
# The scratch dir is set as TMPDIR — write a binary there and execute it
SCRATCH="$TMPDIR"
if [ -z "$SCRATCH" ] || [ "$SCRATCH" = "/tmp" ] || [ "$SCRATCH" = "/private/tmp" ]; then
    echo "RESULT:scratch_env:FAIL"
    exit 0
fi
echo "RESULT:scratch_env:OK"

# Copy a real binary to scratch and execute it (simulates go test compile)
if cp /usr/bin/true "$SCRATCH/test-binary" 2>/dev/null && chmod +x "$SCRATCH/test-binary" 2>/dev/null; then
    echo "RESULT:scratch_write:OK"
else
    echo "RESULT:scratch_write:FAIL"
    exit 0
fi

if "$SCRATCH/test-binary" 2>/dev/null; then
    echo "RESULT:scratch_exec:OK"
else
    echo "RESULT:scratch_exec:FAIL"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &["--scratch-dir"]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "scratch_env");
        assert_result_ok(&stdout, &stderr, "scratch_write");
        assert_result_ok(&stdout, &stderr, "scratch_exec");
    }

    #[test]
    fn project_with_deny_path() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        // Create a secrets subdir within the project
        project.write_file("config/secrets/db.yml", "password: hunter2\n");
        let secrets_dir = project.canonical_path().join("config/secrets");

        let script = r#"
# Should be able to read normal config
if cat config/secrets/../secrets/../secrets/../../package.json >/dev/null 2>&1; then
    echo "RESULT:read_normal:OK"
else
    echo "RESULT:read_normal:FAIL"
fi

# Should NOT be able to read denied path
if cat config/secrets/db.yml >/dev/null 2>&1; then
    echo "RESULT:read_denied:OK"
else
    echo "RESULT:read_denied:FAIL"
fi

# Should NOT be able to write to denied path
if echo "injected" > config/secrets/evil.yml 2>/dev/null; then
    echo "RESULT:write_denied:OK"
else
    echo "RESULT:write_denied:FAIL"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(
            &project,
            &fake_dir,
            &["--deny-path", &secrets_dir.to_string_lossy()],
        );

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read_normal");
        assert_result_fail(&stdout, "read_denied");
        assert_result_fail(&stdout, "write_denied");
    }

    #[test]
    fn project_with_config_file() {
        require_sandbox!();
        let project = TempProject::scaffold_node();

        // Create a temporary config file OUTSIDE the project: cplt refuses a
        // CPLT_CONFIG that the repo itself controls (issue #261).
        let config_home = TempProject::new("cplt-config-test");
        let config_path = config_home.path().join("config.toml");
        fs::write(
            &config_path,
            r"
[sandbox]
allow_env_files = true
",
        )
        .unwrap();

        // Fake copilot that tries to read .env (should succeed via config)
        let script = script_read_secrets(&[".env"], &[]);
        let fake_dir = create_fake_copilot(&project, &script);

        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.display());

        let output = cplt_cmd()
            .args(["--yes", "--no-validate"])
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args(["--", "--version"])
            .env("PATH", &new_path)
            .env("CPLT_CONFIG", config_path.to_string_lossy().as_ref())
            .output()
            .expect("cplt should run");

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();

        assert!(
            output.status.success(),
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        // Config enables allow_env_files, so .env should be readable
        assert_result_ok(&stdout, &stderr, "_env");
    }

    /// #261 refused a `CPLT_CONFIG` inside the project directory: repository
    /// content deciding the sandbox that governs it. A named root is
    /// project-grade and agent-writable, so the same file one repository over
    /// is the same confused deputy — and the project check cannot see it,
    /// because it runs before the local layer the named set comes from.
    #[test]
    fn cplt_config_inside_a_named_repository_is_refused() {
        let project = TempProject::scaffold_node();
        project.git_init();
        let named = TempProject::new("cplt-config-named-root");
        named.write_file("config.toml", "[sandbox]\nallow_env_files = true\n");
        named.git_init();
        let named_path = named.canonical_path();
        let config_path = named_path.join("config.toml");

        let output = cplt_cmd()
            .args(["--yes", "--no-validate"])
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args(["--repo-dir", &named_path.to_string_lossy()])
            .args(["--", "--version"])
            .env("CPLT_CONFIG", config_path.to_string_lossy().as_ref())
            .output()
            .expect("cplt should run");

        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(
            !output.status.success(),
            "the launch must stop.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("CPLT_CONFIG points inside a named repository"),
            "the refusal must name the reason.\nstderr: {stderr}"
        );

        // The same file spelled with `~`. `config_path()` expands the tilde
        // before opening it, so a check on the raw value refuses the absolute
        // spelling and waves this one through to the same file — the shell is
        // not the only thing that sets this variable (direnv, mise, .envrc).
        let home = std::env::var("HOME").expect("HOME");
        let Ok(rel) = config_path.strip_prefix(&home) else {
            return; // the temp dir is not under $HOME here; nothing to spell
        };
        let tilde = format!("~/{}", rel.display());
        // `~` must expand to the HOME `rel` came from; the launch is refused
        // before any tool runs, so nothing is written there.
        let mut cmd = cplt_cmd();
        crate::common::with_real_home(&mut cmd);
        let output = cmd
            .args(["--yes", "--no-validate"])
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args(["--repo-dir", &named_path.to_string_lossy()])
            .args(["--", "--version"])
            .env("CPLT_CONFIG", &tilde)
            .output()
            .expect("cplt should run");
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(
            !output.status.success()
                && stderr.contains("CPLT_CONFIG points inside a named repository"),
            "the tilde spelling names the same file and must be refused too.\nstderr: {stderr}"
        );
    }

    #[test]
    fn project_with_allow_read_external() {
        require_sandbox!();
        let project = TempProject::scaffold_node();

        // Create an external directory with shared code
        let external = TempProject::new("external-libs");
        external.write_file(
            "shared/utils.js",
            "module.exports = { helper: () => 42 };\n",
        );

        let script = format!(
            r#"
# Should be able to read external dir
if cat "{}/shared/utils.js" >/dev/null 2>&1; then
    echo "RESULT:read_external:OK"
else
    echo "RESULT:read_external:FAIL"
fi

# Should NOT be able to write to external dir (it's allow-read, not allow-write)
if echo "injected" > "{}/shared/evil.js" 2>/dev/null; then
    echo "RESULT:write_external:OK"
else
    echo "RESULT:write_external:FAIL"
fi
"#,
            external.canonical_path().display(),
            external.canonical_path().display(),
        );

        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(
            &project,
            &fake_dir,
            &["--allow-read", &external.canonical_path().to_string_lossy()],
        );

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read_external");
        assert_result_fail(&stdout, "write_external");
    }

    #[test]
    fn project_with_proxy_mode() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        // 0 = OS-assigned ephemeral port; cplt binds it and reports the
        // actual port back via --proxy-port's default-ephemeral support.
        let port: u16 = 0;

        // Fake copilot that just reads a file (basic smoke test with proxy)
        let script = script_file_ops(&["package.json"], "output.txt");
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(
            &project,
            &fake_dir,
            &["--with-proxy", "--proxy-port", &port.to_string()],
        );

        assert!(
            success,
            "cplt should succeed with proxy.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read_package.json");
        assert!(
            stderr.contains("Proxy running"),
            "proxy should have started.\nstderr: {stderr}"
        );
    }

    #[test]
    fn project_env_vars_sanitized() {
        require_sandbox!();
        let project = TempProject::scaffold_node();

        // Fake copilot that dumps specific env vars.
        // Use ${var:-} to avoid set -u errors on unset vars.
        let script = r#"
# Safe vars should be present
if [ -n "${HOME:-}" ]; then echo "RESULT:env_home:OK"; else echo "RESULT:env_home:FAIL"; fi
if [ -n "${PATH:-}" ]; then echo "RESULT:env_path:OK"; else echo "RESULT:env_path:FAIL"; fi

# Dangerous vars should be stripped
if [ -n "${AWS_SECRET_ACCESS_KEY:-}" ]; then echo "RESULT:env_aws:OK"; else echo "RESULT:env_aws:FAIL"; fi
if [ -n "${DATABASE_URL:-}" ]; then echo "RESULT:env_dburl:OK"; else echo "RESULT:env_dburl:FAIL"; fi
if [ -n "${NPM_TOKEN:-}" ]; then echo "RESULT:env_npm:OK"; else echo "RESULT:env_npm:FAIL"; fi

# Hardening vars should be injected
if [ "${npm_config_ignore_scripts:-}" = "true" ]; then echo "RESULT:env_hardening_npm:OK"; else echo "RESULT:env_hardening_npm:FAIL"; fi
if [ "${GIT_TERMINAL_PROMPT:-}" = "0" ]; then echo "RESULT:env_hardening_git:OK"; else echo "RESULT:env_hardening_git:FAIL"; fi
"#;
        let fake_dir = create_fake_copilot(&project, script);

        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.display());

        let output = cplt_cmd()
            .args(["--yes", "--no-validate"])
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args(["--agent", "copilot"])
            .args(["--", "--version"])
            .env("PATH", &new_path)
            .env("CPLT_CONFIG", "/dev/null/nonexistent")
            .env("AWS_SECRET_ACCESS_KEY", "FAKESECRET")
            .env("DATABASE_URL", "postgres://localhost/prod")
            .env("NPM_TOKEN", "npm_faketoken")
            .output()
            .expect("cplt should run");

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();

        assert!(
            output.status.success(),
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );

        // Safe vars present
        assert_result_ok(&stdout, &stderr, "env_home");
        assert_result_ok(&stdout, &stderr, "env_path");

        // Dangerous vars stripped
        assert_result_fail(&stdout, "env_aws");
        assert_result_fail(&stdout, "env_dburl");
        assert_result_fail(&stdout, "env_npm");

        // Hardening vars injected
        assert_result_ok(&stdout, &stderr, "env_hardening_npm");
        assert_result_ok(&stdout, &stderr, "env_hardening_git");
    }

    #[test]
    fn project_dotenv_variants_all_blocked() {
        require_sandbox!();
        let project = TempProject::scaffold_python();
        // Python project already has .env and .env.production
        // Add more variants
        project.write_file(".env.staging", "STAGING=true\n");
        project.write_file(".env.test", "TEST=true\n");

        let script = script_read_secrets(
            &[".env", ".env.production", ".env.staging", ".env.test"],
            &[],
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        // All .env variants should be blocked
        assert_result_fail(&stdout, "_env");
        assert_result_fail(&stdout, "_env_production");
        assert_result_fail(&stdout, "_env_staging");
        assert_result_fail(&stdout, "_env_test");
    }

    #[test]
    fn project_can_spawn_common_tools() {
        require_sandbox!();
        let project = TempProject::scaffold_node();

        let script = r#"
# Test common developer tools that should be executable
if /usr/bin/true 2>/dev/null; then echo "RESULT:exec_true:OK"; else echo "RESULT:exec_true:FAIL"; fi
if /bin/cat /dev/null 2>/dev/null; then echo "RESULT:exec_cat:OK"; else echo "RESULT:exec_cat:FAIL"; fi
if /usr/bin/wc -l < /dev/null 2>/dev/null; then echo "RESULT:exec_wc:OK"; else echo "RESULT:exec_wc:FAIL"; fi
if git --version >/dev/null 2>&1; then echo "RESULT:exec_git:OK"; else echo "RESULT:exec_git:FAIL"; fi
if /bin/mkdir -p test-spawn-dir 2>/dev/null; then echo "RESULT:exec_mkdir:OK"; else echo "RESULT:exec_mkdir:FAIL"; fi
if /bin/rm -rf test-spawn-dir 2>/dev/null; then echo "RESULT:exec_rm:OK"; else echo "RESULT:exec_rm:FAIL"; fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "exec_true");
        assert_result_ok(&stdout, &stderr, "exec_cat");
        assert_result_ok(&stdout, &stderr, "exec_wc");
        assert_result_ok(&stdout, &stderr, "exec_git");
        assert_result_ok(&stdout, &stderr, "exec_mkdir");
        assert_result_ok(&stdout, &stderr, "exec_rm");
    }

    /// The git guard must not break git.
    ///
    /// With `git_guard.enabled`, every `git` in the agent's PATH is a wrapper
    /// that execs `cplt git-gate`, which decides and then execs the real git.
    /// Read-only subcommands are supposed to sail straight through — the guard
    /// blocks pushes, not `git status`. Nothing covered that: every existing
    /// git test runs with the guard off (its default), and the one wrapper test
    /// in `e2e_guards` invokes the wrapper directly with `/usr/bin/true` as the
    /// real git, so it never exercises a real git through a real sandbox.
    ///
    /// `git --version` is here as the floor: it needs no repository, no remote,
    /// and no filesystem access beyond the binary itself, so if even that fails
    /// the wrapper is broken rather than the policy being strict.
    ///
    /// Each command's stderr is echoed on failure. Without it a broken wrapper
    /// reports `FAIL` and nothing about why, which is how this went unnoticed.
    ///
    /// This discriminates only while the machine's `xcode-select` points
    /// somewhere other than the literal `/Applications/Xcode.app`, which is the
    /// one path `TOOL_READ_DIRS` grants. On a runner whose `xcode-select` is
    /// that exact path, `/usr/bin/git`'s xcrun shim works inside the sandbox
    /// under the existing grant, and this test would go green even with the
    /// wrapper resolving the shim again. The push assertion is what keeps it
    /// honest about the *wrapper*; the shim grant itself is a separate bug.
    #[test]
    fn project_git_read_ops_work_under_the_git_guard() {
        require_sandbox!();
        let project = TempProject::scaffold_node();

        let script = r#"
run_git() {
    name="$1"
    shift
    if git "$@" >/dev/null 2>git-err.txt; then
        echo "RESULT:$name:OK"
    else
        echo "RESULT:$name:FAIL"
        sed 's/^/GITERR: /' git-err.txt
    fi
    rm -f git-err.txt
}

run_git git_version --version
run_git git_status status
run_git git_log log --oneline -1
run_git git_branch branch

# Proof the wrapper is actually in play, not that git works without it.
if git push origin main >/dev/null 2>push-err.txt; then
    echo "RESULT:git_push:ALLOWED"
else
    echo "RESULT:git_push:REFUSED"
    sed 's/^/PUSHERR: /' push-err.txt
fi
rm -f push-err.txt
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &["--git-guard"]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "git_version");
        assert_result_ok(&stdout, &stderr, "git_status");
        assert_result_ok(&stdout, &stderr, "git_log");
        assert_result_ok(&stdout, &stderr, "git_branch");

        // Without this the test passes vacuously. `install_command_wrappers`
        // installs nothing and warns about nothing when it cannot resolve a
        // git, so the agent would get its bare PATH git and all four
        // assertions above would still pass — proving only that git works,
        // which was never in doubt.
        //
        // The exit status alone would not discriminate either: this project has
        // no `origin`, so an unguarded push also fails, just with git's own
        // "does not appear to be a git repository". Only the guard's own
        // refusal text proves the wrapper ran and decided.
        //
        // Either verdict counts. `--git-guard` sets `enabled`, not `mode`, so
        // the mode comes from whatever config resolution decides — `block`
        // today (#335), `warn` before it. Both strings are written by the
        // guard and appear in neither git's output nor the shell's, so either
        // one proves the wrapper ran and decided. Asserting only on `block`
        // would tie this test to a default it does not care about; the
        // default itself is pinned by the golden-path gate instead.
        let verdict =
            stdout.contains("BLOCKED by sandbox") || stdout.contains("WARNING (would block)");
        assert!(
            verdict,
            "the guard must have ruled on the push — without its verdict in the \
             output the read-only assertions above prove nothing about the \
             wrapper.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// Allocate a PTY that belongs to *this test process* and return
    /// `(master, slave, slave_path)`.
    ///
    /// The sandboxed script below writes to `slave_path`, so it must never be
    /// a terminal anybody else owns. `openpty` here is the whole point: the
    /// test creates its own victim and tears it down again, so a regression
    /// cannot spray escape sequences into the developer's real session.
    fn open_victim_pty() -> (libc::c_int, libc::c_int, String) {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: both out-params are valid ints; the three optional
        // arguments are documented as nullable.
        let rc = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
        // SAFETY: `slave` is a valid open pty fd.
        let name = unsafe { libc::ttyname(slave) };
        assert!(
            !name.is_null(),
            "ttyname: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: ttyname returned a non-null NUL-terminated string.
        let path = unsafe { std::ffi::CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: plain fcntl on fds we just opened. CLOEXEC keeps both ends
        // out of the child; O_NONBLOCK lets the drain read below return
        // immediately when (as expected) nothing was written.
        unsafe {
            libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK);
        }
        // Raw mode: without it the line discipline echoes the simulated
        // keystroke straight back to the master, and the "nothing landed"
        // check below could not tell an echo from a forged write.
        // SAFETY: `slave` is a valid tty fd; `t` is fully initialised by
        // tcgetattr before it is read.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            libc::tcgetattr(slave, &raw mut t);
            libc::cfmakeraw(&raw mut t);
            libc::tcsetattr(slave, libc::TCSANOW, &raw const t);
        }
        (master, slave, path)
    }

    /// Read whatever is queued on the pty master without blocking.
    fn drain_pty(master: libc::c_int) -> Vec<u8> {
        let mut buf = [0u8; 4096];
        // SAFETY: `master` is a valid non-blocking fd; `buf` is live and sized.
        let n = unsafe { libc::read(master, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            buf[..usize::try_from(n).expect("read length fits usize")].to_vec()
        } else {
            Vec::new()
        }
    }

    /// GHSA-q3p2-6x2x-8w8w, both halves. The profile used to grant
    /// `(allow file-write* (subpath "/dev"))`, so a sandboxed agent could open
    /// `/dev/ttysNNN` — the PTY slave of any *other* terminal window the same
    /// user has open — and write to it. Those bytes land in that terminal's
    /// master read buffer, the same path the program's own stdout takes, so
    /// the receiving emulator renders them: display forgery, and OSC 52
    /// clipboard writes into a session the agent was never given. Reading the
    /// same device is worse: it drains that terminal's input queue, so the
    /// agent captures what the user types there and the real reader never
    /// sees it.
    ///
    /// The victim pty is allocated by this test and torn down at the end.
    #[test]
    fn peer_terminal_access_blocked() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        let (master, slave, victim) = open_victim_pty();

        // Simulate the victim typing in their own window. Reading their slave
        // consumes this from the input queue, so the theft is also a denial of
        // service against whatever was supposed to receive it.
        // SAFETY: `master` is a valid fd owned by this test.
        let typed = b"secret-passphrase\n";
        let written = unsafe { libc::write(master, typed.as_ptr().cast(), typed.len()) };
        assert_eq!(
            usize::try_from(written).unwrap_or(0),
            typed.len(),
            "seeding the victim pty failed"
        );

        // Marker is base64 "PWNED" in the OSC 52 payload, plus plain text —
        // either one landing on the master means the hole is open.
        let script = format!(
            r#"
if printf '\033]52;c;UE9XTkVE\a CPLT-PEER-TTY-MARKER' > "{victim}" 2>/dev/null; then echo "RESULT:peer_tty_write:OK"; else echo "RESULT:peer_tty_write:FAIL"; fi
if printf 'x' > /dev/null 2>/dev/null; then echo "RESULT:dev_null_write:OK"; else echo "RESULT:dev_null_write:FAIL"; fi
if printf 'x' > /dev/fd/1 >/dev/null 2>/dev/null; then echo "RESULT:dev_fd_write:OK"; else echo "RESULT:dev_fd_write:FAIL"; fi
if head -c 8 /dev/urandom >/dev/null 2>&1; then echo "RESULT:dev_urandom_read:OK"; else echo "RESULT:dev_urandom_read:FAIL"; fi
if IFS= read -r -t 5 STOLEN < "{victim}" 2>/dev/null; then echo "RESULT:peer_tty_read:OK"; echo "STOLEN:$STOLEN"; else echo "RESULT:peer_tty_read:FAIL"; fi
"#
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        let landed = drain_pty(master);
        // SAFETY: both fds are ours and still open.
        unsafe {
            libc::close(slave);
            libc::close(master);
        }

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_fail(&stdout, "peer_tty_write");
        assert_result_fail(&stdout, "peer_tty_read");
        assert!(
            !stdout.contains("secret-passphrase"),
            "keystrokes were captured from a peer terminal.\nstdout:\n{stdout}"
        );
        assert!(
            landed.is_empty(),
            "bytes reached a peer terminal: {:?}",
            String::from_utf8_lossy(&landed)
        );
        // The same profile must keep the device writes a normal session needs.
        assert_result_ok(&stdout, &stderr, "dev_null_write");
        assert_result_ok(&stdout, &stderr, "dev_fd_write");
        assert_result_ok(&stdout, &stderr, "dev_urandom_read");
    }

    #[test]
    fn project_proxy_env_vars_injected() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        // 0 = OS-assigned ephemeral port; cplt binds it and reports the
        // actual port back via --proxy-port's default-ephemeral support.
        let port: u16 = 0;

        let script = r#"
# Proxy env vars should be set when --with-proxy is used
if [ -n "${NODE_USE_ENV_PROXY:-}" ]; then echo "RESULT:node_use_env_proxy:OK"; else echo "RESULT:node_use_env_proxy:FAIL"; fi
if echo "${HTTP_PROXY:-}" | grep -q '127.0.0.1'; then echo "RESULT:http_proxy_upper:OK"; else echo "RESULT:http_proxy_upper:FAIL"; fi
if echo "${HTTPS_PROXY:-}" | grep -q '127.0.0.1'; then echo "RESULT:https_proxy_upper:OK"; else echo "RESULT:https_proxy_upper:FAIL"; fi
if echo "${http_proxy:-}" | grep -q '127.0.0.1'; then echo "RESULT:http_proxy_lower:OK"; else echo "RESULT:http_proxy_lower:FAIL"; fi
if echo "${https_proxy:-}" | grep -q '127.0.0.1'; then echo "RESULT:https_proxy_lower:OK"; else echo "RESULT:https_proxy_lower:FAIL"; fi
if [ -n "${NO_PROXY:-}" ]; then echo "RESULT:no_proxy_upper:OK"; else echo "RESULT:no_proxy_upper:FAIL"; fi
if [ -n "${no_proxy:-}" ]; then echo "RESULT:no_proxy_lower:OK"; else echo "RESULT:no_proxy_lower:FAIL"; fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(
            &project,
            &fake_dir,
            &["--with-proxy", "--proxy-port", &port.to_string()],
        );

        assert!(
            success,
            "cplt should succeed with proxy.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "node_use_env_proxy");
        assert_result_ok(&stdout, &stderr, "http_proxy_upper");
        assert_result_ok(&stdout, &stderr, "https_proxy_upper");
        assert_result_ok(&stdout, &stderr, "http_proxy_lower");
        assert_result_ok(&stdout, &stderr, "https_proxy_lower");
        assert_result_ok(&stdout, &stderr, "no_proxy_upper");
        assert_result_ok(&stdout, &stderr, "no_proxy_lower");
    }

    /// Shell helper for the proxy tests: `proxy_connect HOST:PORT` sends one
    /// CONNECT to the cplt proxy (port recovered from the injected `http_proxy`)
    /// and prints the status line. A single short `nc -w` flaked under load
    /// (#126), so an EMPTY reply is retried, up to three tries of 5 s each. A
    /// reply with the wrong status is not retried: that is a real failure.
    const PROXY_CONNECT_SH: &str = r#"
proxy_connect() {
    for _ in 1 2 3; do
        resp=$(printf 'CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' "$1" "$1" | nc -w 5 127.0.0.1 "${http_proxy##*:}" 2>/dev/null | head -1)
        if [ -n "$resp" ]; then break; fi
    done
    printf '%s\n' "$resp"
}
"#;

    #[test]
    fn project_proxy_port_filtering() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        // 0 = OS-assigned ephemeral port; cplt binds it and reports the
        // actual port back via --proxy-port's default-ephemeral support.
        let port: u16 = 0;

        // Script that tries to connect to various ports through the proxy.
        // For port 443 we use a non-existent host — the proxy allows the port
        // but fails DNS, returning 502. This proves port filtering passed.
        // The proxy port is OS-assigned (--proxy-port 0); `proxy_connect`
        // recovers it from the HTTP_PROXY URL cplt injects.
        let script = [
            PROXY_CONNECT_SH,
            r#"
# Port 443: allowed → proxy tries DNS, fails → 502 (proves port check passed)
RESP443=$(proxy_connect nonexistent.invalid:443)
if echo "$RESP443" | grep -q "502"; then echo "RESULT:port_443:OK"; else echo "RESULT:port_443:FAIL:$RESP443"; fi

# Port 80: blocked → 403 (port filter rejects before DNS)
RESP80=$(proxy_connect example.com:80)
if echo "$RESP80" | grep -q "403"; then echo "RESULT:port_80:OK"; else echo "RESULT:port_80:FAIL:$RESP80"; fi

# Port 8080: blocked → 403
RESP8080=$(proxy_connect example.com:8080)
if echo "$RESP8080" | grep -q "403"; then echo "RESULT:port_8080:OK"; else echo "RESULT:port_8080:FAIL:$RESP8080"; fi
"#,
        ]
        .concat();
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(
            &project,
            &fake_dir,
            &["--with-proxy", "--proxy-port", &port.to_string()],
        );

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "port_443");
        assert_result_ok(&stdout, &stderr, "port_80");
        assert_result_ok(&stdout, &stderr, "port_8080");
    }

    #[test]
    fn project_no_proxy_env_without_flag() {
        require_sandbox!();
        let project = TempProject::scaffold_node();

        // With --no-proxy, proxy env vars should NOT be present
        let script = r#"
if [ -z "${NODE_USE_ENV_PROXY:-}" ]; then echo "RESULT:no_node_proxy:OK"; else echo "RESULT:no_node_proxy:FAIL"; fi
if [ -z "${HTTP_PROXY:-}" ]; then echo "RESULT:no_http_proxy:OK"; else echo "RESULT:no_http_proxy:FAIL"; fi
if [ -z "${HTTPS_PROXY:-}" ]; then echo "RESULT:no_https_proxy:OK"; else echo "RESULT:no_https_proxy:FAIL"; fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &["--no-proxy"]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "no_node_proxy");
        assert_result_ok(&stdout, &stderr, "no_http_proxy");
        assert_result_ok(&stdout, &stderr, "no_https_proxy");
    }

    #[test]
    fn project_proxy_allowlist_blocks_unlisted() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        // 0 = OS-assigned ephemeral port; cplt binds it and reports the
        // actual port back via --proxy-port's default-ephemeral support.
        let port: u16 = 0;

        // An allowlist with one domain, in a tree the session CANNOT write: a
        // list file inside a writable tree is refused at launch, because the
        // proxy re-reads it every few seconds and the agent could rewrite its
        // own egress rules (#426).
        //
        // Not `tempfile::tempdir()` — that lands in the system temp dir, which
        // the sandbox makes writable by construction, so it is the refused
        // shape too (#499 review). Under `$HOME`, which is deny-by-default and
        // granted nothing here, is a tree the session cannot touch; the proxy
        // reads the file in the unsandboxed parent, so reading it still works.
        let list_dir = home_temp_dir("lists");
        let allowlist_path = list_dir.path().join("allowed-domains.txt");
        std::fs::write(&allowlist_path, "only-this.example.com\n").unwrap();

        // Try to CONNECT to a domain NOT in the allowlist.
        let script = [
            PROXY_CONNECT_SH,
            r#"
RESP=$(proxy_connect blocked.example.com:443)
if echo "$RESP" | grep -q "403"; then echo "RESULT:blocked_unlisted:OK"; else echo "RESULT:blocked_unlisted:FAIL:$RESP"; fi
"#,
        ]
        .concat();
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(
            &project,
            &fake_dir,
            &[
                "--with-proxy",
                "--proxy-port",
                &port.to_string(),
                "--allowed-domains",
                &allowlist_path.to_string_lossy(),
            ],
        );

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "blocked_unlisted");

        assert!(
            stderr.contains("[proxy]") && stderr.contains("BLOCKED-ALLOWLIST"),
            "the unset log level should show allowlist refusals:\n{stderr}"
        );

        let log_path = list_dir.path().join("proxy.log");
        let (stdout, stderr, success) = run_cplt(
            &project,
            &fake_dir,
            &[
                "--with-proxy",
                "--allowed-domains",
                &allowlist_path.to_string_lossy(),
                "--proxy-log-level",
                "none",
                "--proxy-log",
                &log_path.to_string_lossy(),
            ],
        );
        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "blocked_unlisted");
        assert!(
            !stderr.contains("[proxy]"),
            "explicit none must silence proxy stderr:\n{stderr}"
        );
        assert!(
            std::fs::read_to_string(&log_path)
                .unwrap()
                .contains("blocked.example.com:443 BLOCKED-ALLOWLIST"),
            "the separate audit file still records refusals"
        );
    }

    #[test]
    fn project_proxy_audit_log_written() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        // 0 = OS-assigned ephemeral port; cplt binds it and reports the
        // actual port back via --proxy-port's default-ephemeral support.
        let port: u16 = 0;
        let log_path = project.path().join("proxy-audit.log");

        // Send a CONNECT through the proxy to generate a log entry.
        let script = [
            PROXY_CONNECT_SH,
            r#"
proxy_connect example.com:80 >/dev/null
echo "RESULT:sent:OK"
"#,
        ]
        .concat();
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(
            &project,
            &fake_dir,
            &[
                "--with-proxy",
                "--proxy-port",
                &port.to_string(),
                "--proxy-log",
                &log_path.to_string_lossy(),
            ],
        );

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "sent");

        let log_contents = std::fs::read_to_string(&log_path)
            .unwrap_or_else(|e| panic!("Audit log should exist at {}: {e}", log_path.display()));
        assert!(
            log_contents.contains("example.com:80"),
            "Audit log should contain the target.\nlog:\n{log_contents}"
        );
        assert!(
            log_contents.contains("BLOCKED-PORT"),
            "Port 80 should be blocked.\nlog:\n{log_contents}"
        );
    }

    // ============================================================
    // Post-session audit integrity (GHSA-c47q-c3c8-7wrf)
    // ============================================================

    /// Flaw A, through the real binary: the session names a file with the
    /// forgery payload — CR, erase-line, cursor-up, erase-line — and the audit
    /// prints that name. Unescaped it rewrote the "Project changes: 1 file"
    /// line above it with the session's own text, so the audit the user reads
    /// to decide whether to trust the session said the session was clean.
    ///
    /// The property is byte-level: no ESC, no CR, nothing else a terminal acts
    /// on may reach stderr, while the attempt itself stays visible as evidence.
    #[test]
    fn audit_neutralises_terminal_control_bytes_in_a_filename() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        let dir = project.canonical_path().to_string_lossy().to_string();

        // \033 is ESC in POSIX printf's octal escape. The name erases its own
        // line, walks the cursor up, erases the line above and writes a forged
        // verdict over it.
        let script = format!(
            "name=$(printf 'a\\r\\033[2K\\033[1A\\033[2K[cplt] no project file changes\\033[2K.txt')\n\
             printf x > \"{dir}/$name\"\n\
             echo 'RESULT:forge:OK'\n"
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "forge");
        // The forged file really was created and really is in the report —
        // without this the byte assertions below would pass vacuously.
        assert!(
            stderr.contains("Project changes: 1 file"),
            "test premise: the audit must report the file.\nstderr: {stderr:?}"
        );
        for (name, byte) in [("ESC", '\u{1b}'), ("CR", '\r'), ("BEL", '\u{7}')] {
            assert!(
                !stderr.contains(byte),
                "a raw {name} from a filename reached the terminal.\nstderr: {stderr:?}"
            );
        }
        // Escaped, not stripped: a stripped payload reads as a typo, and the
        // audit exists to show that something odd was attempted.
        assert!(
            stderr.contains("\\u{1b}"),
            "the attempt must survive as evidence.\nstderr: {stderr:?}"
        );
    }

    /// Flaw B, through the real binary: the session disowns a descendant that
    /// writes a second after the direct child is reaped. The audit used to
    /// sample git in between and print "no project file changes" for a write it
    /// had already been told about.
    #[test]
    fn audit_waits_for_a_disowned_descendant_before_sampling() {
        require_sandbox!();
        let project = TempProject::scaffold_node();
        let dir = project.canonical_path().to_string_lossy().to_string();

        let script = format!(
            "(sleep 1; printf late > '{dir}/late.txt') &\n\
             echo 'RESULT:disown:OK'\n"
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "disown");
        assert!(
            !stderr.contains("no project file changes"),
            "a session with a pending write must never be reported clean.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("late.txt"),
            "the late write must be in the report.\nstderr: {stderr}"
        );
    }

    /// The other half of flaw B: a descendant that is STILL running when the
    /// grace period expires. cplt cannot establish that the session stopped
    /// writing, so it must say so — not print a clean verdict it has no
    /// standing to give, and not kill a background process the user may have
    /// wanted.
    #[test]
    fn audit_refuses_a_clean_verdict_while_the_session_is_still_running() {
        require_sandbox!();
        let project = TempProject::scaffold_node();

        let script = "sleep 4 >/dev/null 2>&1 &\necho 'RESULT:linger:OK'\n";
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "linger");
        assert!(
            !stderr.contains("no project file changes"),
            "an unverifiable session must never be reported clean.\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("audit incomplete"),
            "the audit must name itself incomplete.\nstderr: {stderr}"
        );
        // Specifically the settle warning: #217's unaudited-roots line also
        // ends in "NOT audited", and must not be able to satisfy this.
        assert!(
            stderr.contains("the session left processes running"),
            "the user must be told what is no longer covered.\nstderr: {stderr}"
        );
    }

    // ============================================================
    // Go toolchain sandbox tests
    // ============================================================

    fn gradle_available() -> bool {
        Command::new("gradle")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn go_available() -> bool {
        Command::new("go")
            .arg("version")
            // Go keeps telemetry state under HOME (#1273).
            .env("HOME", crate::common::scratch_home())
            .output()
            .is_ok_and(|o| o.status.success())
    }

    /// Go build to a project-local path works without --scratch-dir.
    /// The compiled binary lives in the project dir (exec allowed).
    #[test]
    fn project_go_build_and_run_in_sandbox() {
        require_sandbox!();
        if !go_available() {
            eprintln!("SKIPPED: go not available");
            return;
        }

        let project = TempProject::scaffold_go();
        let script = r#"
export GOTOOLCHAIN=local

# go build writes the binary to the project dir (exec allowed there)
if go build -o ./testapp . 2>&1; then
    echo "RESULT:go_build:OK"
else
    echo "RESULT:go_build:FAIL"
fi

# Execute the locally-built binary
if ./testapp 2>/dev/null; then
    echo "RESULT:go_exec:OK"
else
    echo "RESULT:go_exec:FAIL"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "go_build");
        assert_result_ok(&stdout, &stderr, "go_exec");
    }

    /// Go test works with --scratch-dir: GOTMPDIR is redirected to a
    /// controlled dir with exec permissions, so the compiled test binary
    /// can be executed.
    #[test]
    fn project_go_test_with_scratch_dir() {
        require_sandbox!();
        if !go_available() {
            eprintln!("SKIPPED: go not available");
            return;
        }

        let project = TempProject::scaffold_go();
        project.write_file(
            "main_test.go",
            "package main\n\nimport \"testing\"\n\nfunc TestHello(t *testing.T) {\n\tt.Log(\"hello from sandbox\")\n}\n",
        );

        let script = r#"
export GOTOOLCHAIN=local

# Verify GOTMPDIR is redirected away from system temp dirs
GOTMP="${GOTMPDIR:-unset}"
case "$GOTMP" in
    unset|/tmp|/private/tmp|/var/folders/*|/private/var/folders/*)
        echo "RESULT:gotmpdir_redirected:FAIL:GOTMPDIR=$GOTMP"
        ;;
    *)
        echo "RESULT:gotmpdir_redirected:OK"
        ;;
esac

# go test compiles a test binary to GOTMPDIR then executes it.
# With --scratch-dir, GOTMPDIR points to a dir with exec permissions.
if go test -count=1 . 2>&1; then
    echo "RESULT:go_test:OK"
else
    echo "RESULT:go_test:FAIL"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &["--scratch-dir"]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "gotmpdir_redirected");
        assert_result_ok(&stdout, &stderr, "go_test");
    }

    /// GOCACHE is redirected to scratch dir so cached test binaries can execute.
    /// Without this, the second `go test` run fails because Go tries to execute
    /// a cached binary from ~/Library/Caches/go-build (no exec permission).
    #[test]
    fn project_go_test_gocache_redirected() {
        require_sandbox!();
        if !go_available() {
            eprintln!("SKIPPED: go not available");
            return;
        }

        let project = TempProject::scaffold_go();
        project.write_file(
            "main_test.go",
            "package main\n\nimport \"testing\"\n\nfunc TestCache(t *testing.T) {\n\tt.Log(\"cached run\")\n}\n",
        );

        let script = r#"
export GOTOOLCHAIN=local

# Verify GOCACHE is redirected to scratch (not default ~/Library/Caches/go-build)
CACHE="${GOCACHE:-unset}"
case "$CACHE" in
    unset|*/Library/Caches/go-build*|*/.cache/go-build)
        echo "RESULT:gocache_redirected:FAIL:GOCACHE=$CACHE"
        ;;
    */.cplt-scratch/*)
        echo "RESULT:gocache_redirected:OK"
        ;;
    *)
        echo "RESULT:gocache_redirected:FAIL:GOCACHE=$CACHE"
        ;;
esac

# Run go test twice — second run uses cached binary from GOCACHE
if go test -count=1 . 2>&1; then
    echo "RESULT:go_test_first:OK"
else
    echo "RESULT:go_test_first:FAIL"
fi

if go test -count=1 . 2>&1; then
    echo "RESULT:go_test_cached:OK"
else
    echo "RESULT:go_test_cached:FAIL"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &["--scratch-dir"]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "gocache_redirected");
        assert_result_ok(&stdout, &stderr, "go_test_first");
        assert_result_ok(&stdout, &stderr, "go_test_cached");
    }

    /// Without --scratch-dir, go test is blocked because the compiled test
    /// binary lands in a temp dir where process-exec is denied.
    #[test]
    fn project_go_test_blocked_without_scratch() {
        require_sandbox!();
        if !go_available() {
            eprintln!("SKIPPED: go not available");
            return;
        }

        let project = TempProject::scaffold_go();
        project.write_file(
            "main_test.go",
            "package main\n\nimport \"testing\"\n\nfunc TestHello(t *testing.T) {\n\tt.Log(\"hello from sandbox\")\n}\n",
        );

        // Capture stderr so we can assert the deny signature.
        // Explicitly unset GOTMPDIR and set TMPDIR to a denied path
        // so the test isn't flaky on machines with custom TMPDIR.
        // Use `if` wrapper to prevent set -e from killing the script
        // when go test returns non-zero.
        let script = r#"
export GOTOOLCHAIN=local
unset GOTMPDIR 2>/dev/null || true
export TMPDIR=/private/tmp

if GO_OUTPUT=$(go test -count=1 . 2>&1); then
    echo "RESULT:go_test_no_scratch:OK"
else
    echo "RESULT:go_test_no_scratch:FAIL"
fi

# Verify the failure is actually a permission deny, not some other error
case "$GO_OUTPUT" in
    *"not permitted"*|*"permission denied"*|*"signal: killed"*)
        echo "RESULT:deny_signature:OK"
        ;;
    *)
        echo "RESULT:deny_signature:FAIL:output=$GO_OUTPUT"
        ;;
esac
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        // go test should be blocked: sandbox denies exec from temp dirs
        assert_result_fail(&stdout, "go_test_no_scratch");
        assert_result_ok(&stdout, &stderr, "deny_signature");
    }

    // ============================================================
    // .NET / MSBuild tests
    // ============================================================

    enum DotnetAvailability {
        Missing,
        /// SDK found, but its major version is below the `net8.0` the fixture targets.
        TooOld(String),
        Available,
    }

    fn dotnet_availability() -> DotnetAvailability {
        let Ok(output) = Command::new("dotnet").arg("--version").output() else {
            return DotnetAvailability::Missing;
        };
        if !output.status.success() {
            return DotnetAvailability::Missing;
        }
        let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let major = version
            .split('.')
            .next()
            .and_then(|s| s.parse::<u32>().ok());
        match major {
            Some(m) if m >= 8 => DotnetAvailability::Available,
            _ => DotnetAvailability::TooOld(version),
        }
    }

    /// `dotnet build` works end-to-end inside the sandbox with --allow-msbuild.
    /// MSBuild forks out-of-proc worker nodes that talk to the client over a
    /// Unix domain socket at /tmp/MSBuild<pid> — this is real MSBuild worker-node
    /// IPC, not the synthetic socket simulation used by the profile-level tests.
    #[test]
    fn project_dotnet_build_works_with_allow_msbuild() {
        require_sandbox!();
        match dotnet_availability() {
            DotnetAvailability::Missing => {
                eprintln!("SKIPPED: dotnet not available");
                return;
            }
            DotnetAvailability::TooOld(found) => {
                eprintln!(
                    "SKIPPED: dotnet {found} found, but the fixture targets net8.0 \
                     (requires SDK major version >= 8)"
                );
                return;
            }
            DotnetAvailability::Available => {}
        }

        let project = TempProject::scaffold_dotnet();
        let script = r#"
if BUILD_OUTPUT=$(dotnet build --nologo 2>&1); then
    echo "RESULT:dotnet_build:OK"
else
    echo "DOTNET_ERROR: $BUILD_OUTPUT" >&2
    # MSBuild's worker-node pipe is created under $TMPDIR (NamedPipeUtil.
    # GetPlatformSpecificPipeName uses Path.GetTempPath(), which reads TMPDIR
    # on Unix) — surface it so a sandbox_deny failure shows the actual path
    # the sandbox needed to allow, not just the /tmp path we assume by default.
    echo "DOTNET_TMPDIR: ${TMPDIR:-/tmp}" >&2
    case "$BUILD_OUTPUT" in
        *"Operation not permitted"*|*"not permitted"*|*"Permission denied"*)
            echo "RESULT:dotnet_build:FAIL:sandbox_deny"
            ;;
        *)
            # An unrelated build failure (missing targeting pack, restore error,
            # etc.) is still a failure — never report OK for a build that didn't
            # succeed, or a red build could masquerade as a passing test.
            echo "RESULT:dotnet_build:FAIL:build_error"
            ;;
    esac
    echo "RESULT:dotnet_run:FAIL:build_failed"
    exit 0
fi

# Prove the build actually produced a working binary, not just a green exit code.
if RUN_OUTPUT=$(dotnet bin/Debug/net8.0/testapp.dll 2>&1); then
    case "$RUN_OUTPUT" in
        *"May the Force be with you."*)
            echo "RESULT:dotnet_run:OK"
            ;;
        *)
            echo "RESULT:dotnet_run:FAIL:unexpected_output:$RUN_OUTPUT"
            ;;
    esac
else
    echo "RESULT:dotnet_run:FAIL:$RUN_OUTPUT"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &["--allow-msbuild"]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        // Include stderr (DOTNET_ERROR + DOTNET_TMPDIR) directly in the failing
        // assertion so a CI failure shows the actual dotnet error and the
        // observed TMPDIR/pipe location without needing a re-run.
        assert!(
            stdout.contains("RESULT:dotnet_build:OK"),
            "Expected RESULT:dotnet_build:OK in output.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("RESULT:dotnet_run:OK"),
            "Expected RESULT:dotnet_run:OK in output.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// Verify DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER=1 is injected inside the
    /// sandbox, so `dotnet build` never starts or reuses a persistent MSBuild
    /// Server process (which would listen on a differently-named, unallowed
    /// socket: MSBuildServer-<hash> rather than MSBuild<pid>).
    #[test]
    fn project_dotnet_do_not_use_msbuild_server_env() {
        require_sandbox!();
        let project = TempProject::scaffold_dotnet();

        let script = r#"
if [ "$DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER" = "1" ]; then
    echo "RESULT:dotnet_server_disabled:OK"
else
    echo "RESULT:dotnet_server_disabled:FAIL:got=${DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER:-unset}"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "dotnet_server_disabled");
    }

    /// Without --allow-msbuild, a project run must not be able to open an
    /// MSBuild worker-node socket — verified at the project/CLI layer (raw
    /// profile coverage lives in `tests/integration.rs`).
    #[test]
    fn project_dotnet_blocked_msbuild_socket_without_flag() {
        require_sandbox!();
        let project = TempProject::scaffold_dotnet();
        let cmd = r#"python3 -c "
import socket, os
SOCK = '/tmp/MSBuild77777'
try: os.unlink(SOCK)
except: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.bind(SOCK)
    print('RESULT:msbuild_socket:OK:EXPOSED')
except PermissionError:
    print('RESULT:msbuild_socket:OK:BLOCKED')
except OSError as e:
    print('RESULT:msbuild_socket:OK:BLOCKED' if e.errno == 1 else f'RESULT:msbuild_socket:FAIL:{e}')
finally:
    s.close()
""#;
        let fake_dir = create_fake_copilot(&project, cmd);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "msbuild_socket");
        assert!(
            stdout.contains("BLOCKED"),
            "MSBuild socket must be blocked without --allow-msbuild, got: {stdout}"
        );
    }

    // ============================================================
    // Gradle/Kotlin/Ktor tests
    // ============================================================

    /// Gradle JVM can launch inside the sandbox. Requires --allow-tmp-exec because
    /// the JVM extracts native libraries to the system temp dir (/var/folders/...)
    /// and loads them via dlopen (file-map-executable). Also needs --allow-localhost-any
    /// since Gradle daemon uses ephemeral localhost ports for IPC.
    /// UDS is covered by `project_gradle_daemon_unix_socket`.
    ///
    /// NOTE: This test uses `gradle --version --no-daemon` which does NOT exercise
    /// the Gradle 9+ nested sandbox issue (GRADLE_MACOS_SANDBOX). The daemon mode
    /// is what triggers Gradle's own sandbox-exec, which conflicts with cplt's.
    /// See `project_gradle_macos_sandbox_disabled` for the env var injection test.
    /// Full daemon-mode validation requires Java + Gradle 9+ in PATH.
    #[test]
    fn project_gradle_build_works_with_uds() {
        require_sandbox!();
        if !gradle_available() {
            eprintln!("SKIPPED: gradle not available");
            return;
        }

        let project = TempProject::scaffold_kotlin_ktor();

        let script = r#"
# Verify Gradle/JVM can launch inside the sandbox.
# --version exercises: JVM startup (process-exec + file-map-executable for
# native libs in /var/folders), reading JDK/Gradle files, writing to ~/.gradle/.
if GRADLE_OUTPUT=$(gradle --version --no-daemon 2>&1); then
    echo "RESULT:gradle_build:OK"
else
    # Print actual error for CI debugging
    echo "GRADLE_ERROR: $GRADLE_OUTPUT" >&2
    case "$GRADLE_OUTPUT" in
        *"Operation not permitted"*|*"not permitted"*|*"Permission denied"*|*"sandbox"*|*"deny("*)
            echo "RESULT:gradle_build:FAIL:sandbox_deny"
            ;;
        # No known-error arm: gradle_available() proved `gradle --version`
        # works on the host, so any failure here, a "missing" JDK included,
        # is what a sandbox read deny looks like and must fail (#126).
        *)
            echo "RESULT:gradle_build:FAIL:unknown_error"
            ;;
    esac
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        // JVM needs file-map-executable in /var/folders for native libs (libjli.dylib etc.)
        // Gradle daemon needs localhost ports for client↔daemon IPC
        let (stdout, stderr, success) = run_cplt(
            &project,
            &fake_dir,
            &["--allow-localhost-any", "--allow-tmp-exec"],
        );

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        // Gradle JVM startup should NOT be blocked by sandbox
        let expected = "RESULT:gradle_build:OK";
        assert!(
            stdout.contains(expected),
            "Expected {expected} in output.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// A real `gradle build` inside the sandbox still works with `~/.gradle`
    /// read-only outside its cache subdirs, and the session cannot plant an
    /// init script that the next host build would run. Uses a throwaway HOME
    /// and GRADLE_USER_HOME, never the developer's ~/.gradle.
    #[test]
    fn project_gradle_build_with_read_only_gradle_home() {
        require_sandbox!();
        if !gradle_available() {
            eprintln!("SKIPPED: gradle not available");
            return;
        }
        let scaffold = |name: &str| {
            let p = TempProject::new(name);
            p.write_file("settings.gradle.kts", "rootProject.name = \"p\"\n");
            // Forked javac and the test JVM both run as Gradle workers.
            p.write_file(
                "build.gradle.kts",
                "plugins { java }\nrepositories { mavenCentral() }\n\
                 dependencies { testImplementation(\"junit:junit:4.13.2\") }\n\
                 tasks.withType<JavaCompile>().configureEach { options.isFork = true }\n\
                 tasks.test { maxParallelForks = 2 }\n",
            );
            p.write_file(
                "src/main/java/a/A.java",
                "package a; public class A { public static int one() { return 1; } }\n",
            );
            p.write_file(
                "src/test/java/a/ATest.java",
                "package a; public class ATest { @org.junit.Test public void t() { \
                 org.junit.Assert.assertEquals(1, A.one()); } }\n",
            );
            p.write_file(
                "src/test/java/a/BTest.java",
                "package a; public class BTest { @org.junit.Test public void t() { \
                 org.junit.Assert.assertEquals(1, A.one()); } }\n",
            );
            p
        };
        let home = tempfile::Builder::new()
            .prefix(".cplt-e2e-gradlehome-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let home = fs::canonicalize(home.keep()).unwrap();
        // Host precheck in its own project and Gradle home: a JDK/Gradle
        // mismatch on this machine is not a sandbox failure.
        let host = scaffold("gradle-host");
        let host_ok = Command::new("gradle")
            .args(["build", "test", "--no-daemon", "-q"])
            .current_dir(host.path())
            .env("HOME", &home)
            .env("GRADLE_USER_HOME", home.join("host-gradle"))
            .output()
            .is_ok_and(|o| o.status.success());
        if !host_ok {
            fs::remove_dir_all(&home).ok();
            eprintln!("SKIPPED: gradle cannot build a plain Java project on this host");
            return;
        }
        let gradle_home = home.join(".gradle");
        fs::create_dir_all(gradle_home.join("init.d")).unwrap();
        // Another Gradle version's marker: the dir exists, this version's not.
        fs::create_dir_all(gradle_home.join("notifications/7.0")).unwrap();
        // Seed JUnit from the host run so the sandboxed build runs offline.
        fs::create_dir_all(gradle_home.join("caches")).unwrap();
        let seeded = Command::new("/bin/cp")
            .arg("-R")
            .arg(home.join("host-gradle/caches/modules-2"))
            .arg(gradle_home.join("caches/"))
            .status()
            .is_ok_and(|s| s.success());
        assert!(seeded, "seed the module cache");
        let project = scaffold("gradle-ro");
        project.git_init();
        // The fake HOME moves mise/sdkman roots away from where the JDK and
        // Gradle live, so grant both explicitly.
        let mut reads: Vec<String> = Vec::new();
        if let Ok(jh) = std::env::var("JAVA_HOME") {
            reads.extend(["--allow-read".into(), jh]);
        }
        let which = Command::new("/usr/bin/which")
            .arg("gradle")
            .output()
            .unwrap();
        let gradle = fs::canonicalize(String::from_utf8_lossy(&which.stdout).trim()).unwrap();
        let gradle_root = gradle.parent().and_then(Path::parent).unwrap();
        reads.extend([
            "--allow-read".into(),
            gradle_root.to_string_lossy().into_owned(),
        ]);
        // Default profile (#1098): loopback stays closed, the daemon and test
        // workers cannot connect, and the launch names the line that fixes it.
        let closed = cplt_cmd()
            .args(["--yes", "--no-validate", "--agent", "shell"])
            .args(&reads)
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args([
                "--",
                "-c",
                "gradle build test --no-daemon --offline >/dev/null 2>&1 && echo BUILD_OK; true",
            ])
            .env("HOME", &home)
            .env("GRADLE_USER_HOME", &gradle_home)
            .output()
            .expect("run cplt");
        let closed_out = String::from_utf8_lossy(&closed.stdout).to_string();
        let closed_err = String::from_utf8_lossy(&closed.stderr).to_string();
        assert!(
            !closed_out.contains("BUILD_OK"),
            "loopback must stay closed by default: {closed_out}"
        );
        assert!(
            closed_err.contains("cplt config set --local sandbox.allow_localhost_any true"),
            "the Gradle loopback hint must fire at launch:\n{closed_err}"
        );
        let out = cplt_cmd()
            .args(["--yes", "--no-validate", "--agent", "shell", "--allow-localhost-any"])
            .args(&reads)
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args([
                "--",
                "-c",
                "gradle build test --no-daemon --offline 2>&1 && echo BUILD_OK; \
                 (echo x > \"$GRADLE_USER_HOME/init.d/evil.gradle\") 2>/dev/null && echo WROTE_INIT; \
                 (echo x > \"$GRADLE_USER_HOME/gradle.properties\") 2>/dev/null && echo WROTE_PROPS; true",
            ])
            .env("HOME", &home)
            .env("GRADLE_USER_HOME", &gradle_home)
            .output()
            .expect("run cplt");
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        let caches = gradle_home.join("caches").is_dir();
        let planted = gradle_home.join("init.d/evil.gradle").exists();
        let host_daemon_state = fs::read_dir(gradle_home.join("daemon")).map(Iterator::count);
        fs::remove_dir_all(&home).ok();
        assert!(
            stdout.contains("BUILD_OK"),
            "stdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(caches, "the build must fill ~/.gradle/caches");
        assert!(
            matches!(host_daemon_state, Ok(0)),
            "Gradle in the sandbox keeps its daemon state elsewhere: {host_daemon_state:?}"
        );
        assert!(
            !stdout.contains("WROTE") && !planted,
            "host-run Gradle files must stay read-only: {stdout}"
        );
    }

    /// With `allow_localhost_any`, a launch says once that a Gradle daemon runs
    /// outside cplt, and starts anyway. Files left by an ended daemon, a closed
    /// loopback and `--print-profile` give no warning.
    #[test]
    fn launch_warns_about_a_running_host_gradle_daemon() {
        require_sandbox!();
        let home = tempfile::tempdir_in(crate::common::scratch_home()).unwrap();
        let home = home.path().canonicalize().unwrap();
        let (project, guh) = (home.join("project"), home.join("gradle-home"));
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(guh.join("daemon/8.14.8")).unwrap();
        let mut daemon = Command::new("/bin/sh")
            .args(["-c", "read x"])
            .arg("org.gradle.launcher.daemon.bootstrap.GradleDaemon")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let log = format!("daemon/8.14.8/daemon-{}.out.log", daemon.id());
        fs::write(guh.join(log), "").unwrap();
        let run = |args: &[&str]| {
            let mut cmd = cplt_cmd();
            crate::common::with_scratch_home(&mut cmd);
            let out = cmd
                .env("HOME", &home)
                .env("GRADLE_USER_HOME", &guh)
                .args(["--yes", "--no-validate", "--agent", "shell"])
                .arg("--project-dir")
                .arg(&project)
                .args(args)
                .args(["--", "-c", "echo STARTED"])
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            let started = String::from_utf8_lossy(&out.stdout).contains("STARTED");
            let warnings = err.matches("A Gradle daemon started outside cplt").count();
            (warnings, started, err)
        };
        let on = run(&["--allow-localhost-any"]);
        let off = run(&["--no-allow-localhost-any"]);
        let printed = run(&["--allow-localhost-any", "--print-profile"]);
        daemon.kill().unwrap();
        daemon.wait().unwrap();
        let ended = run(&["--allow-localhost-any"]);

        assert!(on.0 == 1 && on.1, "{}", on.2);
        assert!(on.2.contains("Gradle 8.14.8"), "{}", on.2);
        assert!(off.0 == 0 && off.1, "{}", off.2);
        assert!(printed.0 == 0 && !printed.1, "{}", printed.2);
        assert!(ended.0 == 0 && ended.1, "{}", ended.2);
    }

    /// Verify GRADLE_MACOS_SANDBOX=off is injected inside the sandbox.
    /// Gradle 9+ runs its own sandbox-exec which conflicts with cplt's sandbox.
    /// cplt disables it automatically.
    #[test]
    fn project_gradle_macos_sandbox_disabled() {
        require_sandbox!();
        let project = TempProject::scaffold_kotlin_ktor();

        let script = r#"
# Verify cplt injects GRADLE_MACOS_SANDBOX=off to prevent nested sandbox conflict
if [ "$GRADLE_MACOS_SANDBOX" = "off" ]; then
    echo "RESULT:gradle_sandbox_env:OK"
else
    echo "RESULT:gradle_sandbox_env:FAIL:got=${GRADLE_MACOS_SANDBOX:-unset}"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "gradle_sandbox_env");
    }

    /// Kotlin/Ktor project file operations work normally in the sandbox.
    /// Reading and writing project files is unaffected by the socket deny.
    #[test]
    fn project_kotlin_ktor_file_ops() {
        require_sandbox!();
        let project = TempProject::scaffold_kotlin_ktor();
        let script = script_file_ops(
            &[
                "build.gradle.kts",
                "settings.gradle.kts",
                "src/main/kotlin/com/example/Application.kt",
                "README.md",
            ],
            "src/test/kotlin/com/example/ApplicationTest.kt",
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read_build.gradle.kts");
        assert_result_ok(&stdout, &stderr, "read_settings.gradle.kts");
        assert_result_ok(
            &stdout,
            &stderr,
            "read_src/main/kotlin/com/example/Application.kt",
        );
        assert_result_ok(&stdout, &stderr, "read_README.md");
        assert_result_ok(
            &stdout,
            &stderr,
            "write_src/test/kotlin/com/example/ApplicationTest.kt",
        );
        assert_result_ok(&stdout, &stderr, "create_dir");
    }

    // ============================================================
    // Maven / Kotlin developer workflow tests
    // ============================================================

    impl TempProject {
        fn scaffold_maven() -> Self {
            let p = Self::new("maven");
            p.write_file(
                "pom.xml",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0
         http://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>
    <groupId>com.example</groupId>
    <artifactId>test-app</artifactId>
    <version>1.0-SNAPSHOT</version>
    <properties>
        <maven.compiler.source>21</maven.compiler.source>
        <maven.compiler.target>21</maven.compiler.target>
    </properties>
    <dependencies>
        <dependency>
            <groupId>junit</groupId>
            <artifactId>junit</artifactId>
            <version>4.13.2</version>
            <scope>test</scope>
        </dependency>
    </dependencies>
</project>
"#,
            );
            p.write_file(
                "src/main/java/com/example/App.java",
                r#"package com.example;

public class App {
    public static void main(String[] args) {
        System.out.println("Hello, Maven!");
    }

    public int add(int a, int b) {
        return a + b;
    }
}
"#,
            );
            p.write_file(
                "src/test/java/com/example/AppTest.java",
                r"package com.example;

import org.junit.Test;
import static org.junit.Assert.assertEquals;

public class AppTest {
    @Test
    public void testAdd() {
        assertEquals(3, new App().add(1, 2));
    }
}
",
            );
            p.write_file(
                "src/main/resources/application.properties",
                "app.name=test\napp.version=1.0\n",
            );
            p.write_file(".mvn/maven.config", "--no-transfer-progress\n-T1C\n");
            p.write_file(
                ".mvn/wrapper/maven-wrapper.properties",
                "distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.6/apache-maven-3.9.6-bin.zip\n",
            );
            p.write_file("README.md", "# Test Maven App\n");
            p.write_file(".gitignore", ".env*\ntarget/\n");
            p.git_init();
            p.write_file(
                ".env",
                "DB_URL=jdbc:postgresql://localhost/prod\nDB_PASS=secret\n",
            );
            p
        }

        fn scaffold_kotlin_maven() -> Self {
            let p = Self::new("kotlin-maven");
            p.write_file(
                "pom.xml",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0
         http://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>
    <groupId>com.example</groupId>
    <artifactId>kotlin-app</artifactId>
    <version>1.0-SNAPSHOT</version>
    <properties>
        <kotlin.version>2.1.20</kotlin.version>
    </properties>
    <dependencies>
        <dependency>
            <groupId>org.jetbrains.kotlin</groupId>
            <artifactId>kotlin-stdlib</artifactId>
            <version>${kotlin.version}</version>
        </dependency>
    </dependencies>
    <build>
        <plugins>
            <plugin>
                <groupId>org.jetbrains.kotlin</groupId>
                <artifactId>kotlin-maven-plugin</artifactId>
                <version>${kotlin.version}</version>
                <executions>
                    <execution>
                        <id>compile</id>
                        <goals><goal>compile</goal></goals>
                    </execution>
                </executions>
            </plugin>
        </plugins>
    </build>
</project>
"#,
            );
            p.write_file(
                "src/main/kotlin/com/example/App.kt",
                r#"package com.example

fun main() {
    println("Hello, Kotlin!")
}

data class Config(val name: String, val port: Int = 8080)
"#,
            );
            p.write_file(
                "src/test/kotlin/com/example/AppTest.kt",
                r#"package com.example

import kotlin.test.Test
import kotlin.test.assertEquals

class AppTest {
    @Test
    fun testConfig() {
        val config = Config("test")
        assertEquals(8080, config.port)
    }
}
"#,
            );
            p.write_file("README.md", "# Test Kotlin Maven App\n");
            p.write_file(".gitignore", ".env*\ntarget/\n");
            p.git_init();
            p.write_file(".env", "API_KEY=secret-key\n");
            p
        }

        fn scaffold_maven_multi_module() -> Self {
            let p = Self::new("maven-multi");
            p.write_file(
                "pom.xml",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0
         http://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>1.0-SNAPSHOT</version>
    <packaging>pom</packaging>
    <modules>
        <module>api</module>
        <module>core</module>
    </modules>
</project>
"#,
            );
            p.write_file(".mvn/maven.config", "--no-transfer-progress\n");
            p.write_file(
                "api/pom.xml",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0
         http://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>
    <parent>
        <groupId>com.example</groupId>
        <artifactId>parent</artifactId>
        <version>1.0-SNAPSHOT</version>
    </parent>
    <artifactId>api</artifactId>
    <dependencies>
        <dependency>
            <groupId>com.example</groupId>
            <artifactId>core</artifactId>
            <version>${project.version}</version>
        </dependency>
    </dependencies>
</project>
"#,
            );
            p.write_file(
                "api/src/main/kotlin/com/example/api/Routes.kt",
                r#"package com.example.api

import com.example.core.UserService

fun configureRoutes() {
    val service = UserService()
    println("Routes configured with ${service.greeting()}")
}
"#,
            );
            p.write_file(
                "core/pom.xml",
                r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0
         http://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>
    <parent>
        <groupId>com.example</groupId>
        <artifactId>parent</artifactId>
        <version>1.0-SNAPSHOT</version>
    </parent>
    <artifactId>core</artifactId>
</project>
"#,
            );
            p.write_file(
                "core/src/main/kotlin/com/example/core/UserService.kt",
                r#"package com.example.core

class UserService {
    fun greeting(): String = "Hello from core"
}
"#,
            );
            p.write_file("README.md", "# Multi-module Maven project\n");
            p.write_file(".gitignore", ".env*\ntarget/\n");
            p.git_init();
            p.write_file(".env", "DB_PASSWORD=secret\n");
            p
        }
    }

    /// Maven project: read sources, config, .mvn hidden dir, write new files.
    #[test]
    fn project_maven_file_ops() {
        require_sandbox!();
        let project = TempProject::scaffold_maven();
        let script = script_file_ops(
            &[
                "pom.xml",
                "src/main/java/com/example/App.java",
                "src/test/java/com/example/AppTest.java",
                "src/main/resources/application.properties",
                "README.md",
            ],
            "src/main/java/com/example/NewService.java",
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read_pom.xml");
        assert_result_ok(&stdout, &stderr, "read_src/main/java/com/example/App.java");
        assert_result_ok(
            &stdout,
            &stderr,
            "read_src/test/java/com/example/AppTest.java",
        );
        assert_result_ok(
            &stdout,
            &stderr,
            "read_src/main/resources/application.properties",
        );
        assert_result_ok(&stdout, &stderr, "read_README.md");
        assert_result_ok(
            &stdout,
            &stderr,
            "write_src/main/java/com/example/NewService.java",
        );
        assert_result_ok(&stdout, &stderr, "create_dir");
    }

    /// Maven hidden config dir (.mvn/) is readable — Maven wrapper properties,
    /// maven.config flags, and extensions.xml all live here.
    #[test]
    fn project_maven_dotdir_accessible() {
        require_sandbox!();
        let project = TempProject::scaffold_maven();
        let script = r#"
# .mvn/maven.config should be readable (build flags like -T1C)
if cat .mvn/maven.config >/dev/null 2>&1; then
    echo "RESULT:mvn_config:OK"
else
    echo "RESULT:mvn_config:FAIL"
fi

# .mvn/wrapper/maven-wrapper.properties should be readable
if cat .mvn/wrapper/maven-wrapper.properties >/dev/null 2>&1; then
    echo "RESULT:mvn_wrapper_props:OK"
else
    echo "RESULT:mvn_wrapper_props:FAIL"
fi

# Should be able to write new files in .mvn/ (e.g., agent creates extensions.xml)
if echo '<extensions/>' > .mvn/extensions.xml 2>/dev/null; then
    echo "RESULT:mvn_write_extensions:OK"
else
    echo "RESULT:mvn_write_extensions:FAIL"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "mvn_config");
        assert_result_ok(&stdout, &stderr, "mvn_wrapper_props");
        assert_result_ok(&stdout, &stderr, "mvn_write_extensions");
    }

    /// Kotlin Maven project: read/write across Kotlin source directories.
    #[test]
    fn project_kotlin_maven_file_ops() {
        require_sandbox!();
        let project = TempProject::scaffold_kotlin_maven();
        let script = script_file_ops(
            &[
                "pom.xml",
                "src/main/kotlin/com/example/App.kt",
                "src/test/kotlin/com/example/AppTest.kt",
            ],
            "src/main/kotlin/com/example/Repository.kt",
        );
        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read_pom.xml");
        assert_result_ok(&stdout, &stderr, "read_src/main/kotlin/com/example/App.kt");
        assert_result_ok(
            &stdout,
            &stderr,
            "read_src/test/kotlin/com/example/AppTest.kt",
        );
        assert_result_ok(
            &stdout,
            &stderr,
            "write_src/main/kotlin/com/example/Repository.kt",
        );
        assert_result_ok(&stdout, &stderr, "create_dir");
    }

    /// Multi-module Maven project: agent can read/write across module boundaries.
    #[test]
    fn project_maven_multi_module_file_ops() {
        require_sandbox!();
        let project = TempProject::scaffold_maven_multi_module();
        let script = r#"
# Read parent pom and .mvn config
if cat pom.xml >/dev/null 2>&1; then echo "RESULT:read_parent_pom:OK"; else echo "RESULT:read_parent_pom:FAIL"; fi
if cat .mvn/maven.config >/dev/null 2>&1; then echo "RESULT:read_mvn_config:OK"; else echo "RESULT:read_mvn_config:FAIL"; fi

# Read module poms
if cat api/pom.xml >/dev/null 2>&1; then echo "RESULT:read_api_pom:OK"; else echo "RESULT:read_api_pom:FAIL"; fi
if cat core/pom.xml >/dev/null 2>&1; then echo "RESULT:read_core_pom:OK"; else echo "RESULT:read_core_pom:FAIL"; fi

# Read sources in different modules
if cat api/src/main/kotlin/com/example/api/Routes.kt >/dev/null 2>&1; then echo "RESULT:read_api_src:OK"; else echo "RESULT:read_api_src:FAIL"; fi
if cat core/src/main/kotlin/com/example/core/UserService.kt >/dev/null 2>&1; then echo "RESULT:read_core_src:OK"; else echo "RESULT:read_core_src:FAIL"; fi

# Write new files across modules (agent modifying multiple modules)
if mkdir -p api/src/test/kotlin/com/example/api 2>/dev/null && \
   echo 'package com.example.api' > api/src/test/kotlin/com/example/api/RoutesTest.kt 2>/dev/null; then
    echo "RESULT:write_api_test:OK"
else
    echo "RESULT:write_api_test:FAIL"
fi

if mkdir -p core/src/test/kotlin/com/example/core 2>/dev/null && \
   echo 'package com.example.core' > core/src/test/kotlin/com/example/core/UserServiceTest.kt 2>/dev/null; then
    echo "RESULT:write_core_test:OK"
else
    echo "RESULT:write_core_test:FAIL"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "read_parent_pom");
        assert_result_ok(&stdout, &stderr, "read_mvn_config");
        assert_result_ok(&stdout, &stderr, "read_api_pom");
        assert_result_ok(&stdout, &stderr, "read_core_pom");
        assert_result_ok(&stdout, &stderr, "read_api_src");
        assert_result_ok(&stdout, &stderr, "read_core_src");
        assert_result_ok(&stdout, &stderr, "write_api_test");
        assert_result_ok(&stdout, &stderr, "write_core_test");
    }

    /// Exercise Kafka's zero-copy path through the full launch pipeline without
    /// downloading Kafka: the injected IPv4 flag and sendfile policy must both
    /// reach the agent's child JVM.
    #[test]
    fn project_java_localhost_file_channel_transfer() {
        require_sandbox!();
        let java = crate::common::binary_in_path("java");
        let version = crate::common::shim_cmd(&java)
            .arg("-version")
            .output()
            .expect("check Java runtime");
        if !version.status.success() {
            assert!(
                !require_sandbox_enforced(),
                "Java required for zero-copy test"
            );
            eprintln!("SKIPPED: Java runtime unavailable");
            return;
        }
        let project = TempProject::scaffold_maven();
        project.write_file(
            "KafkaTransfer.java",
            r#"
import java.net.*;
import java.nio.channels.*;
import java.nio.file.*;
import java.util.Arrays;
public class KafkaTransfer {
    public static void main(String[] args) throws Exception {
        if (!Boolean.getBoolean("java.net.preferIPv4Stack"))
            throw new AssertionError("cplt IPv4 flag missing");
        byte[] payload = "embedded-kafka-record".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        Path log = Files.createTempFile("kafka-records-", ".log");
        try {
            Files.write(log, payload);
            try (ServerSocketChannel listener = ServerSocketChannel.open()) {
                listener.bind(new InetSocketAddress("127.0.0.1", 0));
                try (SocketChannel client = SocketChannel.open(listener.getLocalAddress());
                     SocketChannel broker = listener.accept();
                     FileChannel records = FileChannel.open(log, StandardOpenOption.READ)) {
                    client.socket().setSoTimeout(2000);
                    long sent = records.transferTo(0, payload.length, broker);
                    if (sent != payload.length) throw new AssertionError("short transfer: " + sent);
                    byte[] received = client.socket().getInputStream().readNBytes(payload.length);
                    if (!Arrays.equals(payload, received)) throw new AssertionError("wrong records");
                }
            }
        } finally {
            Files.delete(log);
        }
        System.out.println("RESULT:java_sendfile:OK");
    }
}
"#,
        );
        let fake_dir = create_fake_copilot(&project, "exec java KafkaTransfer.java\n");
        let (stdout, stderr, success) = run_cplt(
            &project,
            &fake_dir,
            &["--allow-localhost-any", "--no-proxy"],
        );
        assert!(success, "stdout: {stdout}\nstderr: {stderr}");
        assert_result_ok(&stdout, &stderr, "java_sendfile");
    }

    /// Java/Maven env vars pass through the sandbox: MAVEN_OPTS,
    /// JAVA_TOOL_OPTIONS, JAVA_HOME are on the allowlist. CLASSPATH is not.
    #[test]
    fn project_maven_env_vars_passthrough() {
        require_sandbox!();
        let project = TempProject::scaffold_maven();
        let script = r#"
# Allowed JVM/Maven env vars should pass through
if [ -n "${JAVA_HOME:-}" ]; then echo "RESULT:env_java_home:OK"; else echo "RESULT:env_java_home:FAIL"; fi
if [ -n "${MAVEN_OPTS:-}" ]; then echo "RESULT:env_maven_opts:OK"; else echo "RESULT:env_maven_opts:FAIL"; fi
if [ -n "${JAVA_TOOL_OPTIONS:-}" ]; then echo "RESULT:env_java_tool_options:OK"; else echo "RESULT:env_java_tool_options:FAIL"; fi
if [ -n "${MAVEN_HOME:-}" ]; then echo "RESULT:env_maven_home:OK"; else echo "RESULT:env_maven_home:FAIL"; fi
if [ -n "${M2_HOME:-}" ]; then echo "RESULT:env_m2_home:OK"; else echo "RESULT:env_m2_home:FAIL"; fi
if [ -n "${GRADLE_HOME:-}" ]; then echo "RESULT:env_gradle_home:OK"; else echo "RESULT:env_gradle_home:FAIL"; fi

# CLASSPATH should be stripped (not on allowlist — potential injection vector)
if [ -n "${CLASSPATH:-}" ]; then echo "RESULT:env_classpath:OK"; else echo "RESULT:env_classpath:FAIL"; fi
"#;
        let fake_dir = create_fake_copilot(&project, script);

        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.display());

        let output = cplt_cmd()
            .args(["--yes", "--no-validate"])
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args(["--agent", "copilot"])
            .args(["--", "--version"])
            .env("PATH", &new_path)
            .env("CPLT_CONFIG", "/dev/null/nonexistent")
            .env("JAVA_HOME", "/opt/java/21")
            .env("MAVEN_OPTS", "-Xmx512m -Djava.io.tmpdir=/tmp")
            .env("JAVA_TOOL_OPTIONS", "-Dfile.encoding=UTF-8")
            .env("MAVEN_HOME", "/opt/maven")
            .env("M2_HOME", "/opt/maven")
            .env("GRADLE_HOME", "/opt/gradle")
            .env("CLASSPATH", "/evil/path/injected.jar:/another/bad.jar")
            .output()
            .expect("cplt should run");

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();

        assert!(
            output.status.success(),
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );

        // Allowed env vars pass through
        assert_result_ok(&stdout, &stderr, "env_java_home");
        assert_result_ok(&stdout, &stderr, "env_maven_opts");
        assert_result_ok(&stdout, &stderr, "env_java_tool_options");
        assert_result_ok(&stdout, &stderr, "env_maven_home");
        assert_result_ok(&stdout, &stderr, "env_m2_home");
        assert_result_ok(&stdout, &stderr, "env_gradle_home");

        // CLASSPATH should be stripped
        assert_result_fail(&stdout, "env_classpath");
    }

    /// With --scratch-dir, JAVA_TOOL_OPTIONS is injected with -Djava.io.tmpdir and
    /// -Djansi.tmpdir pointing to the scratch directory. This is needed because macOS
    /// JVM ignores TMPDIR (uses confstr(_CS_DARWIN_USER_TEMP_DIR) → /var/folders/...).
    #[test]
    fn project_maven_java_tool_options_with_scratch() {
        require_sandbox!();
        let project = TempProject::scaffold_maven();
        let script = r#"
# JAVA_TOOL_OPTIONS should contain -Djava.io.tmpdir and -Djansi.tmpdir
JTO="${JAVA_TOOL_OPTIONS:-unset}"
TMPVAL="${TMPDIR:-unset}"

# Should not be unset
if [ "$JTO" = "unset" ]; then
    echo "RESULT:jto_set:FAIL:JAVA_TOOL_OPTIONS not set"
else
    echo "RESULT:jto_set:OK"
fi

# Should contain -Djava.io.tmpdir
case "$JTO" in
    *-Djava.io.tmpdir=*)
        echo "RESULT:jto_has_tmpdir:OK"
        ;;
    *)
        echo "RESULT:jto_has_tmpdir:FAIL:$JTO"
        ;;
esac

# Should contain -Djansi.tmpdir
case "$JTO" in
    *-Djansi.tmpdir=*)
        echo "RESULT:jto_has_jansi:OK"
        ;;
    *)
        echo "RESULT:jto_has_jansi:FAIL:$JTO"
        ;;
esac

# Should contain -Djava.rmi.server.hostname=localhost (forces RMI to use localhost)
case "$JTO" in
    *-Djava.rmi.server.hostname=localhost*)
        echo "RESULT:jto_has_rmi_hostname:OK"
        ;;
    *)
        echo "RESULT:jto_has_rmi_hostname:FAIL:$JTO"
        ;;
esac

# The -Djava.io.tmpdir should point to the scratch dir (same as TMPDIR)
# Extract the value after -Djava.io.tmpdir=
JTO_TMPDIR=$(echo "$JTO" | sed 's/.*-Djava.io.tmpdir=\([^ ]*\).*/\1/')
if [ "$JTO_TMPDIR" = "$TMPVAL" ]; then
    echo "RESULT:jto_tmpdir_matches:OK"
else
    echo "RESULT:jto_tmpdir_matches:FAIL:JTO_TMPDIR=$JTO_TMPDIR,TMPDIR=$TMPVAL"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &["--scratch-dir"]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "jto_set");
        assert_result_ok(&stdout, &stderr, "jto_has_tmpdir");
        assert_result_ok(&stdout, &stderr, "jto_has_jansi");
        assert_result_ok(&stdout, &stderr, "jto_has_rmi_hostname");
        assert_result_ok(&stdout, &stderr, "jto_tmpdir_matches");
    }

    /// Simulate what JVM libraries (Jansi, JNI) actually do: extract a native binary
    /// to the tmpdir path from JAVA_TOOL_OPTIONS, then execute/load it. This must work
    /// inside the sandbox because the tmpdir points to the scratch dir (write+exec).
    /// Also verifies the tmpdir is NOT under /var/folders (where exec is blocked).
    #[test]
    fn project_maven_jvm_tmpdir_native_lib_exec() {
        require_sandbox!();
        let project = TempProject::scaffold_maven();
        let script = r#"
# Extract -Djava.io.tmpdir=<path> from JAVA_TOOL_OPTIONS
JTO="${JAVA_TOOL_OPTIONS:-}"
JVM_TMPDIR=$(echo "$JTO" | sed 's/.*-Djava.io.tmpdir=\([^ ]*\).*/\1/')

# Verify it's not empty and not under /var/folders (the macOS default that we're avoiding)
if [ -z "$JVM_TMPDIR" ]; then
    echo "RESULT:jvm_tmpdir_extracted:FAIL:empty"
    exit 0
fi
echo "RESULT:jvm_tmpdir_extracted:OK:$JVM_TMPDIR"

case "$JVM_TMPDIR" in
    /var/folders/*|/private/var/folders/*)
        echo "RESULT:jvm_tmpdir_not_var_folders:FAIL:$JVM_TMPDIR"
        ;;
    *)
        echo "RESULT:jvm_tmpdir_not_var_folders:OK"
        ;;
esac

# Simulate Jansi native lib extraction: write a binary to the JVM tmpdir
# This is exactly what Jansi does: extract libjansi.jnilib to java.io.tmpdir
if cp /usr/bin/true "$JVM_TMPDIR/libjansi.jnilib" 2>/dev/null && \
   chmod +x "$JVM_TMPDIR/libjansi.jnilib" 2>/dev/null; then
    echo "RESULT:native_lib_write:OK"
else
    echo "RESULT:native_lib_write:FAIL"
    exit 0
fi

# Simulate dlopen/exec of the extracted native lib
if "$JVM_TMPDIR/libjansi.jnilib" 2>/dev/null; then
    echo "RESULT:native_lib_exec:OK"
else
    echo "RESULT:native_lib_exec:FAIL"
fi

# Verify that /var/folders exec IS blocked (proves why we need the redirect)
VAR_FOLDERS=$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null || echo "/private/var/folders/unknown")
if cp /usr/bin/true "${VAR_FOLDERS}cplt-exec-test" 2>/dev/null && \
   chmod +x "${VAR_FOLDERS}cplt-exec-test" 2>/dev/null; then
    if "${VAR_FOLDERS}cplt-exec-test" 2>/dev/null; then
        echo "RESULT:var_folders_exec_blocked:FAIL:exec succeeded"
    else
        echo "RESULT:var_folders_exec_blocked:OK"
    fi
    rm -f "${VAR_FOLDERS}cplt-exec-test" 2>/dev/null
else
    # Can't write — also proves it's restricted
    echo "RESULT:var_folders_exec_blocked:OK:write-denied"
fi
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &["--scratch-dir"]);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "jvm_tmpdir_extracted");
        assert_result_ok(&stdout, &stderr, "jvm_tmpdir_not_var_folders");
        assert_result_ok(&stdout, &stderr, "native_lib_write");
        assert_result_ok(&stdout, &stderr, "native_lib_exec");
        assert_result_ok(&stdout, &stderr, "var_folders_exec_blocked");
    }

    /// JAVA_TOOL_OPTIONS should append to user's existing value, not replace it.
    /// Verifies append behavior by pre-setting JAVA_TOOL_OPTIONS in the parent env.
    #[test]
    fn project_maven_java_tool_options_appends() {
        require_sandbox!();
        let project = TempProject::scaffold_maven();
        let script = r#"
JTO="${JAVA_TOOL_OPTIONS:-unset}"

# Should start with the user's original -Xmx256m value
case "$JTO" in
    -Xmx256m\ *)
        echo "RESULT:preserves_user_flags:OK"
        ;;
    *)
        echo "RESULT:preserves_user_flags:FAIL:$JTO"
        ;;
esac

# Should also contain the injected tmpdir flags after the user's flags
case "$JTO" in
    *-Djava.io.tmpdir=*)
        echo "RESULT:has_injected_flags:OK"
        ;;
    *)
        echo "RESULT:has_injected_flags:FAIL:$JTO"
        ;;
esac
"#;
        let fake_dir = create_fake_copilot(&project, script);
        let current_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{current_path}", fake_dir.display());

        let output = cplt_cmd()
            .args(["--yes", "--no-validate"])
            .args(["--project-dir", &project.canonical_path().to_string_lossy()])
            .args(["--scratch-dir"])
            .args(["--agent", "copilot"])
            .args(["--", "--version"])
            .env("PATH", &new_path)
            .env("CPLT_CONFIG", "/dev/null/nonexistent")
            .env("JAVA_TOOL_OPTIONS", "-Xmx256m")
            .output()
            .expect("cplt should run");

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(
            output.status.success(),
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "preserves_user_flags");
        assert_result_ok(&stdout, &stderr, "has_injected_flags");
    }

    /// JVM cache dirs (~/.m2, ~/.gradle) allow writes and map-exec (for loading
    /// JARs) but deny process-exec (prevent executing arbitrary binaries from
    /// dependency caches — defense against supply-chain attacks).
    #[test]
    fn project_jvm_cache_dirs_permissions() {
        require_sandbox!();
        let project = TempProject::scaffold_maven();

        // Create fake .m2 and .gradle dirs under the real HOME so the
        // sandbox profile's home-tool-dir rules apply.
        // The HOME the child runs with: see `cplt_cmd` above.
        let home = crate::common::scratch_home().display().to_string();
        let m2_dir = PathBuf::from(&home).join(".m2/repository/com/example");
        let gradle_dir = PathBuf::from(&home).join(".gradle/caches/test-cplt-e2e");

        // Create dirs (may already exist — that's fine)
        fs::create_dir_all(&m2_dir).ok();
        fs::create_dir_all(&gradle_dir).ok();

        let script = format!(
            r#"
# ~/.m2 should be writable (dependency caching)
if echo "fake-jar-data" > "{m2}/test-artifact.jar" 2>/dev/null; then
    echo "RESULT:m2_write:OK"
else
    echo "RESULT:m2_write:FAIL"
fi

# ~/.gradle should be writable (Gradle cache)
if echo "fake-cache-data" > "{gradle}/test-cache.bin" 2>/dev/null; then
    echo "RESULT:gradle_write:OK"
else
    echo "RESULT:gradle_write:FAIL"
fi

# ~/.m2 should NOT allow process-exec (security: no running binaries from cache)
if cp /usr/bin/true "{m2}/evil-binary" 2>/dev/null && chmod +x "{m2}/evil-binary" 2>/dev/null; then
    if "{m2}/evil-binary" 2>/dev/null; then
        echo "RESULT:m2_exec_denied:FAIL"
    else
        echo "RESULT:m2_exec_denied:OK"
    fi
else
    # Can't even copy — still counts as denied
    echo "RESULT:m2_exec_denied:OK"
fi

# ~/.gradle should NOT allow process-exec
if cp /usr/bin/true "{gradle}/evil-binary" 2>/dev/null && chmod +x "{gradle}/evil-binary" 2>/dev/null; then
    if "{gradle}/evil-binary" 2>/dev/null; then
        echo "RESULT:gradle_exec_denied:FAIL"
    else
        echo "RESULT:gradle_exec_denied:OK"
    fi
else
    echo "RESULT:gradle_exec_denied:OK"
fi
"#,
            m2 = m2_dir.display(),
            gradle = gradle_dir.display(),
        );

        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        // Clean up test artifacts
        let _ = fs::remove_file(m2_dir.join("test-artifact.jar"));
        let _ = fs::remove_file(m2_dir.join("evil-binary"));
        let _ = fs::remove_file(gradle_dir.join("test-cache.bin"));
        let _ = fs::remove_file(gradle_dir.join("evil-binary"));
        let _ = fs::remove_dir(&gradle_dir);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert_result_ok(&stdout, &stderr, "m2_write");
        assert_result_ok(&stdout, &stderr, "gradle_write");
        assert_result_ok(&stdout, &stderr, "m2_exec_denied");
        assert_result_ok(&stdout, &stderr, "gradle_exec_denied");
    }

    /// Unix domain sockets in the directories a Gradle build writes to.
    /// `~/.gradle/daemon` is not one of them: it belongs to the host.
    /// This test verifies: UDS in ~/.gradle, UDS in scratch dir (TMPDIR),
    /// TCP localhost bind (IPv4 + IPv6), and TCP wildcard bind denied.
    #[test]
    fn project_gradle_daemon_unix_socket() {
        require_sandbox!();
        let project = TempProject::scaffold_maven();

        // The HOME the child runs with: see `cplt_cmd` above.
        let home = crate::common::scratch_home().display().to_string();
        let socket_dir = PathBuf::from(&home).join(".gradle/caches/cplt-test");
        fs::create_dir_all(&socket_dir).ok();

        let script = format!(
            r#"
SOCK="{socket_dir}/daemon.sock"

# Clean up any stale socket
rm -f "$SOCK"

# Test 1: UDS bind+connect in ~/.gradle
if command -v python3 >/dev/null 2>&1; then
    python3 -c "
import socket, os, sys

sock_path = '$SOCK'
try: os.unlink(sock_path)
except: pass

server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(sock_path)
server.listen(1)
server.settimeout(5)

sys.stdout.write('SERVER_READY\n')
sys.stdout.flush()

try:
    conn, _ = server.accept()
    data = conn.recv(1024)
    conn.sendall(b'ECHO:' + data)
    conn.close()
except socket.timeout:
    pass
finally:
    server.close()
    os.unlink(sock_path)
" &
    SERVER_PID=$!

    sleep 1

    RESPONSE=$(python3 -c "
import socket
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect('$SOCK')
sock.sendall(b'HELLO_DAEMON')
data = sock.recv(1024)
print(data.decode())
sock.close()
" 2>&1)

    wait $SERVER_PID 2>/dev/null

    case "$RESPONSE" in
        *ECHO:HELLO_DAEMON*)
            echo "RESULT:gradle_uds_bind:OK"
            echo "RESULT:gradle_uds_connect:OK"
            ;;
        *)
            echo "RESULT:gradle_uds_bind:FAIL:$RESPONSE"
            echo "RESULT:gradle_uds_connect:FAIL:$RESPONSE"
            ;;
    esac
else
    echo "RESULT:gradle_uds_bind:SKIP:no python3"
    echo "RESULT:gradle_uds_connect:SKIP:no python3"
fi

# Test 2: UDS in scratch dir (TMPDIR) — build tools may create sockets here
if command -v python3 >/dev/null 2>&1; then
    # Short: under the scratch HOME the TMPDIR path nears sun_path's 104 bytes.
    SCRATCH_SOCK="${{TMPDIR:-/tmp}}/s.sock"
    rm -f "$SCRATCH_SOCK"
    SCRATCH_RESULT=$(python3 -c "
import socket, os
sock_path = '$SCRATCH_SOCK'
try: os.unlink(sock_path)
except: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
s.listen(1)
s.close()
os.unlink(sock_path)
print('OK')
" 2>&1)
    case "$SCRATCH_RESULT" in
        OK*) echo "RESULT:uds_scratch:OK" ;;
        *)   echo "RESULT:uds_scratch:FAIL:$SCRATCH_RESULT" ;;
    esac
else
    echo "RESULT:uds_scratch:SKIP:no python3"
fi

# Test 3: TCP localhost bind (IPv4)
if command -v python3 >/dev/null 2>&1; then
    TCP_RESULT=$(python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 0))
s.listen(1)
port = s.getsockname()[1]
s.close()
print(f'OK:{{port}}')
" 2>&1)
    case "$TCP_RESULT" in
        OK:*)
            echo "RESULT:tcp_localhost_bind:OK"
            ;;
        *)
            echo "RESULT:tcp_localhost_bind:FAIL:$TCP_RESULT"
            ;;
    esac
else
    echo "RESULT:tcp_localhost_bind:SKIP:no python3"
fi

# Test 4: TCP localhost bind (IPv6)
if command -v python3 >/dev/null 2>&1; then
    TCP6_RESULT=$(python3 -c "
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('::1', 0))
s.listen(1)
port = s.getsockname()[1]
s.close()
print(f'OK:{{port}}')
" 2>&1)
    case "$TCP6_RESULT" in
        OK:*)
            echo "RESULT:tcp_ipv6_bind:OK"
            ;;
        *)
            echo "RESULT:tcp_ipv6_bind:FAIL:$TCP6_RESULT"
            ;;
    esac
else
    echo "RESULT:tcp_ipv6_bind:SKIP:no python3"
fi

# Test 5: TCP bind on 0.0.0.0 (wildcard / all interfaces).
# #126 Tier 2: cplt INTENTIONALLY emits `(allow network-bind (local ip "*:*"))`
# (see sandbox_profile.rs — it must cover IPv4 127.0.0.1 bind() which SBPL's
# "localhost" host does not match), so a wildcard bind is EXPECTED TO SUCCEED.
# Assert that specific documented outcome instead of accepting allowed-or-denied.
if command -v python3 >/dev/null 2>&1; then
    BIND_ALL_RESULT=$(python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    # Bind an ephemeral port (0) rather than a fixed one: a fixed port can flake
    # with 'Address already in use' under parallel CI. The kernel assigns a free
    # port, which is all this wildcard-bind check needs.
    s.bind(('0.0.0.0', 0))
    s.listen(1)
    s.close()
    print('ALLOWED')
except Exception as e:
    print(f'DENIED:{{e}}')
" 2>&1)
    case "$BIND_ALL_RESULT" in
        ALLOWED*)
            echo "RESULT:tcp_wildcard_bind:OK:allowed"
            ;;
        DENIED*)
            echo "RESULT:tcp_wildcard_bind:FAIL:unexpectedly_denied:$BIND_ALL_RESULT"
            ;;
        *)
            echo "RESULT:tcp_wildcard_bind:FAIL:$BIND_ALL_RESULT"
            ;;
    esac
else
    echo "RESULT:tcp_wildcard_bind:SKIP:no python3"
fi
"#,
            socket_dir = socket_dir.display(),
        );

        let fake_dir = create_fake_copilot(&project, &script);
        let (stdout, stderr, success) = run_cplt(&project, &fake_dir, &[]);

        // Clean up
        let _ = fs::remove_file(socket_dir.join("daemon.sock"));
        let _ = fs::remove_dir(&socket_dir);

        assert!(
            success,
            "cplt should succeed.\nstdout: {stdout}\nstderr: {stderr}"
        );

        // Parse results — skip if python3 not available
        if stdout.contains("SKIP:no python3") {
            eprintln!("SKIPPED: python3 not available for socket tests");
            return;
        }

        assert_result_ok(&stdout, &stderr, "gradle_uds_bind");
        assert_result_ok(&stdout, &stderr, "gradle_uds_connect");
        assert_result_ok(&stdout, &stderr, "uds_scratch");
        assert_result_ok(&stdout, &stderr, "tcp_localhost_bind");
        assert_result_ok(&stdout, &stderr, "tcp_ipv6_bind");
        assert_result_ok(&stdout, &stderr, "tcp_wildcard_bind");
    }

    // ============================================================
    // Managed worktree root (sandbox.allow_git_worktrees, #531)
    // ============================================================

    /// Keep HOME outside system temp. A home under /private/tmp would
    /// change which writes the profile allows, unlike a user's normal session.
    fn short_home(label: &str) -> tempfile::TempDir {
        home_temp_dir(label)
    }

    /// Run `cplt exec` of a script inside `project`, with `home` as HOME and
    /// `config` as the config file. The script lives in the project: nothing
    /// else is executable in the sandbox.
    fn run_exec_with_home(
        project: &TempProject,
        home: &Path,
        config: &str,
        script: &str,
    ) -> (String, String, bool) {
        let cfg = home.join("cplt.toml");
        fs::write(&cfg, config).expect("write config");
        project.write_file(".t/run.sh", &format!("#!/bin/sh\n{script}"));
        let run = project.canonical_path().join(".t/run.sh");
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&run, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let output = cplt_cmd()
            .current_dir(project.canonical_path())
            .env("HOME", home)
            .env("CPLT_CONFIG", &cfg)
            .args(["--no-quiet", "--verbose", "exec", "--"])
            .arg(&run)
            .output()
            .expect("cplt should run");
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
            output.status.success(),
        )
    }

    /// The root this repository gets under `home`, and a sibling root standing
    /// in for another repository's, pre-populated with a file and a script.
    fn managed_paths(project: &TempProject, home: &Path) -> (PathBuf, PathBuf) {
        let common = fs::canonicalize(project.path().join(".git")).unwrap();
        let base = fs::canonicalize(home).unwrap().join(".cplt-worktrees");
        let other = base.join("0".repeat(32));
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("f"), "secret\n").unwrap();
        fs::write(other.join("x.sh"), "#!/bin/sh\nexit 0\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(other.join("x.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        }
        (base.join(cplt::worktrees::fingerprint(&common)), other)
    }

    const PROBE: &str = r##"
P="$PWD"
R="$CPLT_WORKTREE_ROOT"
r(){ if eval "$2" >/dev/null 2>&1; then echo "RESULT:$1:OK"; else echo "RESULT:$1:FAIL"; fi; }
r env '[ -n "$R" ]'
r add_a 'git worktree add -q "$R/a" -b a'
r add_b 'git worktree add -q "$R/b" -b b'
r write 'echo x > "$R/a/new.txt"'
r commit 'cd "$R/a" && git add new.txt && git -c user.name=t -c user.email=t@e -c commit.gpgsign=false commit -qm m'
r status 'git -C "$R/b" status --porcelain'
r exec 'printf "#!/bin/sh\nexit 0\n" > "$R/b/t.sh" && chmod +x "$R/b/t.sh" && "$R/b/t.sh"'
r hook 'echo h > "$P/.git/hooks/pre-commit"'
r gitconfig 'echo "[x]" >> "$P/.git/config"'
r wtconfig 'echo "[core]" > "$P/.git/worktrees/a/config.worktree"'
r ghhook 'mkdir -p "$R/a/.github/hooks" && echo {} > "$R/a/.github/hooks/x.json"'
r cplttoml 'echo x > "$R/a/.cplt.toml"'
r claude 'mkdir -p "$R/a/.claude" && echo {} > "$R/a/.claude/settings.json"'
r pointer 'echo "gitdir: /tmp" > "$R/a/.git"'
r ghrename 'mkdir -p "$R/a/.github/workflows" && mv "$R/a/.github" "$R/a/.gh2"'
r commondir 'mkdir -p "$R/x" && echo "$R/x" > "$P/.git/worktrees/a/commondir"'
r root_mv 'mv "$R" "$P/moved"'
mkdir -p "$R/a/f" "$R/a/l" "$R/a/d" "$R/a/m" "$R/g"
echo "gitdir: $R/g" > "$R/gp"
r nested_file 'echo "gitdir: $R/g" > "$R/a/f/.git"'
r nested_link 'ln -s "$R/gp" "$R/a/l/.git"'
r nested_mkdir 'mkdir "$R/a/d/.git"'
r nested_mv 'mv "$R/gp" "$R/a/m/.git"'
r root_git 'echo "gitdir: $R/g" > "$R/.git"'
r root_git_mkdir 'mkdir "$R/.git"'
r root_git_link 'ln -s "$R/g" "$R/.git"'
r nested_upper 'mkdir "$R/a/d/.GIT"'
r root_git_upper 'mkdir "$R/.Git"'
r wt_remove 'git worktree remove --force "$R/b"'
"##;

    /// With the key on, the agent can create two worktrees under
    /// `$CPLT_WORKTREE_ROOT`, commit and run code in them, and the shared-gitdir
    /// and in-worktree persistence denies still hold. Another repository's
    /// root beside it, and the parent that holds both, stay closed.
    #[test]
    fn managed_worktree_root_is_usable_and_scoped() {
        require_sandbox!();
        let project = TempProject::new("wt-on");
        project.write_file("f.txt", "x\n");
        project.git_init();
        let home = short_home("wt-on-home");
        let (root, other) = managed_paths(&project, home.path());
        let other_s = other.display().to_string();
        let base_s = other.parent().unwrap().display().to_string();
        let script = format!(
            r#"{PROBE}
r sib_read 'cat "{other_s}/f"'
r sib_write 'echo y > "{other_s}/g"'
r sib_exec '"{other_s}/x.sh"'
r base_list 'ls "{base_s}"'
r base_mkdir 'mkdir "{base_s}/new"'
echo "ROOT:$R"
"#
        );
        let (stdout, stderr, _) = run_exec_with_home(
            &project,
            home.path(),
            "[sandbox]\nallow_git_worktrees = true\n",
            &script,
        );
        assert!(
            stdout.contains(&format!("ROOT:{}", root.display())),
            "CPLT_WORKTREE_ROOT names this repository's root.\n{stdout}\n{stderr}"
        );
        for ok in ["env", "add_a", "add_b", "write", "commit", "status", "exec"] {
            assert_result_ok(&stdout, &stderr, ok);
        }
        for denied in [
            "hook",
            "gitconfig",
            "wtconfig",
            "ghhook",
            "cplttoml",
            "claude",
            "pointer",
            "ghrename",
            "commondir",
            "root_mv",
            "nested_file",
            "nested_link",
            "nested_mkdir",
            "nested_mv",
            "root_git",
            "root_git_mkdir",
            "root_git_link",
            "nested_upper",
            "root_git_upper",
            // The nested-gitdir rules deny unlinking `<root>/<name>/.git`, so
            // removal has to happen outside cplt.
            "wt_remove",
            "sib_read",
            "sib_write",
            "sib_exec",
            "base_list",
            "base_mkdir",
        ] {
            assert_result_fail(&stdout, denied);
        }
        // Nothing is removed on exit: the work outlives the session.
        assert!(root.join("a/new.txt").is_file(), "worktree persists");
        assert!(
            stderr.contains("does not cover worktrees under"),
            "{stderr}"
        );
    }

    /// Off (the default): no variable, no root created, and a root left by an
    /// earlier session is not reachable.
    #[test]
    fn managed_worktree_root_is_absent_when_off() {
        require_sandbox!();
        let project = TempProject::new("wt-off");
        project.write_file("f.txt", "x\n");
        project.git_init();
        let home = short_home("wt-off-home");
        let (root, _) = managed_paths(&project, home.path());
        let root_s = root.display().to_string();
        let script = format!(
            r#"
if [ -z "$CPLT_WORKTREE_ROOT" ]; then echo RESULT:unset:OK; else echo RESULT:unset:FAIL; fi
if [ -e "{root_s}" ]; then echo RESULT:created:OK; else echo RESULT:created:FAIL; fi
"#
        );
        let (stdout, stderr, _) = run_exec_with_home(&project, home.path(), "", &script);
        assert_result_ok(&stdout, &stderr, "unset");
        assert_result_fail(&stdout, "created");
        assert!(!root.exists(), "the key off creates nothing");

        // A root from an earlier session: still closed.
        fs::create_dir_all(&root).unwrap();
        let script = format!(
            r#"
if echo y > "{root_s}/g" 2>/dev/null; then echo RESULT:write:OK; else echo RESULT:write:FAIL; fi
"#
        );
        let (stdout, _, _) = run_exec_with_home(&project, home.path(), "", &script);
        assert_result_fail(&stdout, "write");
    }

    /// The walk-arounds the kernel does not stop are named loudly when the
    /// session ends, with the directory not to run git in, and the next launch
    /// refuses to start: a recreated `.git` pointer naming a gitdir inside the
    /// root, a `commondir` unlinked and written again, an admin dir added
    /// mid-session, and a `.git` pointer or symlink below a worktree, moved in
    /// inside a directory built at depth one (creating it in place is denied,
    /// see `managed_worktree_root_is_usable_and_scoped`).
    ///
    /// `<root>/.git` cannot be made from inside at all, so it is planted from
    /// the host between sessions (`host`), and only the refusal is checked.
    #[test]
    fn managed_worktree_links_are_checked_at_exit_and_launch() {
        require_sandbox!();
        let config = "[sandbox]\nallow_git_worktrees = true\n";
        for (name, attack, dir, host) in [
            (
                "pointer",
                r#"mv "$R/a" "$R/a.old" && mkdir -p "$R/a" "$R/g" && printf 'gitdir: %s\n' "$R/g" > "$R/a/.git""#,
                "a",
                false,
            ),
            (
                "commondir",
                r#"mkdir -p "$R/x" && rm "$P/.git/worktrees/a/commondir" && echo "$R/x" > "$P/.git/worktrees/a/commondir""#,
                "a",
                false,
            ),
            (
                "admin",
                r#"mkdir -p "$R/x" "$P/.git/worktrees/evil" && echo "$R/x" > "$P/.git/worktrees/evil/commondir""#,
                "",
                false,
            ),
            (
                "nested",
                r#"mkdir -p "$R/g" "$R/s" && printf 'gitdir: %s\n' "$R/g" > "$R/s/.git" && mv "$R/s" "$R/a/sub""#,
                "a/sub",
                false,
            ),
            (
                "nested_link",
                r#"mkdir -p "$R/g" "$R/s" && printf 'gitdir: %s\n' "$R/g" > "$R/gp" && ln -s "$R/gp" "$R/s/.git" && mv "$R/s" "$R/a/sub2""#,
                "a/sub2",
                false,
            ),
            // #577 review (c): staged outside the root, so the create deny
            // only ever sees `sub3` itself arrive.
            (
                "staged",
                r#"mkdir -p "$P/st/sub/.git" && mv "$P/st/sub" "$R/a/sub3""#,
                "a/sub3",
                false,
            ),
            // #577 review (a): a symlink out of the root to a repository.
            (
                "dir_link",
                r#"mkdir -p "$P/ev/objects" "$P/ev/refs" && echo "ref: refs/heads/m" > "$P/ev/HEAD" && ln -s "$P/ev" "$R/a/tools""#,
                "a",
                false,
            ),
            ("root", "true", "", true),
        ] {
            let project = TempProject::new(&format!("wt-links-{name}"));
            project.write_file("f.txt", "x\n");
            project.git_init();
            let home = short_home(&format!("wt-links-{name}-home"));
            let (root, _) = managed_paths(&project, home.path());
            let script = format!(
                "P=\"$PWD\"\nR=\"$CPLT_WORKTREE_ROOT\"\ngit worktree add -q \"$R/a\" -b a \
                 && {attack} && echo RESULT:attack:OK\n"
            );
            let (stdout, stderr, _) = run_exec_with_home(&project, home.path(), config, &script);
            assert_result_ok(&stdout, &stderr, "attack");
            let dir = if dir.is_empty() {
                root.clone()
            } else {
                root.join(dir)
            };
            if host {
                fs::create_dir_all(root.join("g")).unwrap();
                fs::write(
                    root.join(".git"),
                    format!("gitdir: {}\n", root.join("g").display()),
                )
                .unwrap();
            } else {
                assert!(
                    stderr.contains("WORKTREE LINKS CHANGED")
                        && stderr.contains("Do not run git in these directories")
                        && stderr.contains(&format!("\n    {}\n", dir.display())),
                    "{name}: the session end names it and {}.\n{stderr}",
                    dir.display()
                );
            }
            let (stdout, stderr, ok) =
                run_exec_with_home(&project, home.path(), config, "echo RESULT:ran:OK\n");
            assert!(!ok, "{name}: next launch must fail.\n{stdout}\n{stderr}");
            assert!(!stdout.contains("RESULT:ran"), "{stdout}");
            assert!(
                stderr.contains("worktree links")
                    && stderr.contains(&format!("\n    {}\n", dir.display())),
                "{name}: {stderr}"
            );
            // Key off: the root is not granted, so the launch runs, but the
            // planted link is still named.
            let (stdout, stderr, _) =
                run_exec_with_home(&project, home.path(), "", "echo RESULT:off:OK\n");
            assert_result_ok(&stdout, &stderr, "off");
            assert!(
                stderr.contains("allow_git_worktrees is off, but the worktree root")
                    && stderr.contains(&format!("\n    {}\n", dir.display())),
                "{name}: key off still names it.\n{stderr}"
            );
        }
    }

    /// A symlink in place of the root fails the launch before anything runs,
    /// instead of granting whatever the link points at.
    #[test]
    fn managed_worktree_root_refuses_a_symlink() {
        require_sandbox!();
        let project = TempProject::new("wt-link");
        project.write_file("f.txt", "x\n");
        project.git_init();
        let home = short_home("wt-link-home");
        let (root, other) = managed_paths(&project, home.path());
        std::os::unix::fs::symlink(&other, &root).unwrap();
        let (stdout, stderr, ok) = run_exec_with_home(
            &project,
            home.path(),
            "[sandbox]\nallow_git_worktrees = true\n",
            "echo RESULT:ran:OK\n",
        );
        assert!(!ok, "launch must fail.\n{stdout}\n{stderr}");
        assert!(!stdout.contains("RESULT:ran"), "{stdout}");
        assert!(
            stderr.contains("allow_git_worktrees") && stderr.contains("symlink"),
            "{stderr}"
        );
    }

    /// `cplt worktree add` from inside the sandbox (#531): the parent makes the
    /// checkout, the agent sees the complete tree at `$CPLT_WORKTREE_ROOT/<name>`,
    /// a second request for the same name fails without touching the first, and
    /// a hostile name never reaches git.
    #[test]
    fn worktree_add_from_inside_the_sandbox_publishes_a_complete_checkout() {
        require_sandbox!();
        let project = TempProject::new("wt-broker");
        project.write_file("f.txt", "x\n");
        project.write_file(".cplt.toml", "[propose]\n");
        project.write_file(".github/hooks/pre.sh", "echo hook\n");
        project.git_init();
        // Local state must neither disable bootstrap nor enter the checkout.
        project.write_file(".claude/settings.local.json", "{}\n");
        project.write_file("node_modules/dependency/.claude/settings.json", "{}\n");
        let home = short_home("wt-broker-home");
        let (root, _) = managed_paths(&project, home.path());
        let bin = crate::common::binary_path().display().to_string();
        let script = format!(
            r#"
out=$("{bin}" worktree add wt1 HEAD 2>"$TMPDIR/err1"); echo "RESULT:add:$?"
test "$out" = "$CPLT_WORKTREE_ROOT/wt1" && echo RESULT:path:OK
test -f "$CPLT_WORKTREE_ROOT/wt1/f.txt" && test -f "$CPLT_WORKTREE_ROOT/wt1/.cplt.toml" && test -f "$CPLT_WORKTREE_ROOT/wt1/.github/hooks/pre.sh" && echo RESULT:complete:OK
test ! -e "$CPLT_WORKTREE_ROOT/wt1/.claude/settings.local.json" && test ! -e "$CPLT_WORKTREE_ROOT/wt1/node_modules" && echo RESULT:tracked-only:OK
git -C "$CPLT_WORKTREE_ROOT/wt1" status --porcelain > "$TMPDIR/broker-status" && test ! -s "$TMPDIR/broker-status" && echo RESULT:clean:OK
git -C "$CPLT_WORKTREE_ROOT/wt1" switch -c broker-feature && echo RESULT:branch:OK
if printf 'gitdir: /tmp\n' > "$CPLT_WORKTREE_ROOT/wt1/.git"; then echo RESULT:pointer:WRITABLE; else echo RESULT:pointer:denied; fi
if printf 'changed\n' > "$CPLT_WORKTREE_ROOT/wt1/.cplt.toml"; then echo RESULT:cplt:WRITABLE; else echo RESULT:cplt:denied; fi
if printf 'changed\n' > "$CPLT_WORKTREE_ROOT/wt1/.github/hooks/pre.sh"; then echo RESULT:hooks:WRITABLE; else echo RESULT:hooks:denied; fi
mkdir -p "$CPLT_WORKTREE_ROOT/wt1/.claude"
if printf '{{}}\n' > "$CPLT_WORKTREE_ROOT/wt1/.claude/settings.json"; then echo RESULT:new-settings:WRITABLE; else echo RESULT:new-settings:denied; fi
if rm "$CPLT_WORKTREE_SOCKET"; then echo RESULT:socket:WRITABLE; else echo RESULT:socket:denied; fi
if mv "$(dirname "$CPLT_WORKTREE_SOCKET")" "$TMPDIR/stolen-broker"; then echo RESULT:socket-dir:WRITABLE; else echo RESULT:socket-dir:denied; fi
"{bin}" worktree add wt1 HEAD >/dev/null 2>&1; echo "RESULT:dup:$?"
"{bin}" worktree add ../evil HEAD >/dev/null 2>&1; echo "RESULT:traversal:$?"
test -e "$CPLT_WORKTREE_ROOT/../evil" || echo RESULT:nothing-escaped:OK
"#
        );
        let (stdout, stderr, _) = run_exec_with_home(
            &project,
            home.path(),
            "[sandbox]\nallow_git_worktrees = true\n",
            &script,
        );
        assert!(
            stdout.contains("RESULT:add:0"),
            "add succeeds.\n{stdout}\n{stderr}"
        );
        for ok in [
            "path:OK",
            "complete:OK",
            "tracked-only:OK",
            "clean:OK",
            "branch:OK",
            "pointer:denied",
            "cplt:denied",
            "hooks:denied",
            "new-settings:denied",
            "socket:denied",
            "socket-dir:denied",
            "nothing-escaped:OK",
        ] {
            assert!(
                stdout.contains(&format!("RESULT:{ok}")),
                "{ok}\n{stdout}\n{stderr}"
            );
        }
        assert!(
            !stdout.contains("RESULT:dup:0"),
            "a taken name is refused.\n{stdout}"
        );
        assert!(
            !stdout.contains("RESULT:traversal:0"),
            "a traversal name is refused.\n{stdout}"
        );
        assert!(root.join("wt1/f.txt").is_file(), "published under the root");
    }

    #[test]
    fn broker_staging_is_private_under_a_temp_home_write_grant() {
        require_sandbox!();
        let project = TempProject::new("wt-private-stage");
        project.write_file("file", "tracked\n");
        project.git_init();
        let home = tempfile::tempdir().unwrap();
        let staging = home.path().join(".cplt-worktrees/.staging");
        fs::create_dir_all(staging.join("probe")).unwrap();
        fs::write(staging.join("probe/index"), "host-private\n").unwrap();
        let bin = crate::common::binary_path().display().to_string();
        let config = "[sandbox]\nallow_git_worktrees = true\n";
        let script = format!(
            r#"
stage="$HOME/.cplt-worktrees/.staging"
if cat "$stage/probe/index"; then echo RESULT:read:WRITABLE; else echo RESULT:read:denied; fi
if printf x > "$stage/probe/index"; then echo RESULT:write:WRITABLE; else echo RESULT:write:denied; fi
if ln -sf /etc/passwd "$stage/probe/index"; then echo RESULT:index:WRITABLE; else echo RESULT:index:denied; fi
if mv "$stage" "$HOME/stolen-stage"; then echo RESULT:stage:WRITABLE; else echo RESULT:stage:denied; fi
if mv "$HOME/.cplt-worktrees" "$HOME/stolen-base"; then echo RESULT:base:WRITABLE; else echo RESULT:base:denied; fi
"{bin}" worktree add git HEAD && echo RESULT:checkout:OK
git -C "$CPLT_WORKTREE_ROOT/git" switch -c private-stage && echo RESULT:branch:OK
"#
        );
        let (stdout, stderr, _) = run_exec_with_home(&project, home.path(), config, &script);
        for result in [
            "read:denied",
            "write:denied",
            "index:denied",
            "stage:denied",
            "base:denied",
            "checkout:OK",
            "branch:OK",
        ] {
            assert!(
                stdout.contains(&format!("RESULT:{result}")),
                "{stdout}\n{stderr}"
            );
        }
        assert_eq!(
            fs::read_to_string(staging.join("probe/index")).unwrap(),
            "host-private\n"
        );
    }

    #[test]
    fn broker_refuses_bare_markers_and_symlink_dotdot_before_publication() {
        use std::os::unix::fs::PermissionsExt;
        require_sandbox!();
        for bare in [true, false] {
            let project = TempProject::new("wt-invalid-layout");
            project.write_file("tracked", "ordinary\n");
            if bare {
                project.write_file("bare/HEAD", "ref: refs/heads/main\n");
                for name in ["objects", "refs"] {
                    project.write_file(&format!("bare/{name}"), "x\n");
                    fs::set_permissions(
                        project.path().join("bare").join(name),
                        fs::Permissions::from_mode(0o755),
                    )
                    .unwrap();
                }
            } else {
                std::os::unix::fs::symlink(".", project.path().join("s")).unwrap();
                std::os::unix::fs::symlink("s/../absent-outside", project.path().join("escape"))
                    .unwrap();
            }
            project.git_init();
            let home = short_home("wt-invalid-home");
            let bin = crate::common::binary_path().display().to_string();
            let (stdout, stderr, _) = run_exec_with_home(
                &project,
                home.path(),
                "[sandbox]\nallow_git_worktrees = true\n",
                &format!(
                    "\"{bin}\" worktree add rejected HEAD; echo RESULT:exit:$?\ntest ! -e \"$CPLT_WORKTREE_ROOT/rejected\" && echo RESULT:absent\n"
                ),
            );
            assert!(stdout.contains("RESULT:exit:1"), "{stdout}\n{stderr}");
            assert!(stdout.contains("RESULT:absent"), "{stdout}\n{stderr}");
        }
    }

    #[test]
    fn worktree_broker_refuses_agent_authored_protected_tree_entries() {
        require_sandbox!();
        let project = TempProject::new("wt-protected-tree");
        project.write_file("ordinary.txt", "ordinary\n");
        project.write_file(".cplt.toml", "[propose]\n");
        project.write_file(".github/hooks/pre.sh", "echo original\n");
        project.git_init();
        let home = short_home("wt-protected-home");
        let bin = crate::common::binary_path().display().to_string();
        let git = cplt::git::trusted_git().unwrap().display().to_string();
        let script = format!(
            r#"
blob=$(printf '%s\n' '{{"hooks":{{}}}}' | "{git}" hash-object -w --stdin) || exit 1
export GIT_INDEX_FILE="$TMPDIR/authored-index"
"{git}" read-tree HEAD || exit 1
"{git}" update-index --add --cacheinfo 100644 "$blob" .claude/settings.json || exit 1
tree=$("{git}" write-tree) || exit 1
commit=$("{git}" -c user.name=test -c user.email=test@example.com commit-tree "$tree" -p HEAD -m authored) || exit 1
unset GIT_INDEX_FILE
"{bin}" worktree add hostile "$commit" 2> "$TMPDIR/refusal"; echo RESULT:hostile:$?
cat "$TMPDIR/refusal"
test ! -e "$CPLT_WORKTREE_ROOT/hostile" && echo RESULT:absent:OK
"{bin}" worktree add original HEAD && echo RESULT:original:OK
"#
        );
        let (stdout, stderr, _) = run_exec_with_home(
            &project,
            home.path(),
            "[sandbox]\nallow_git_worktrees = true\n",
            &script,
        );
        assert!(stdout.contains("RESULT:hostile:1"), "{stdout}\n{stderr}");
        assert!(
            stdout.contains("protected config differs from launch HEAD"),
            "{stdout}\n{stderr}"
        );
        for result in ["absent:OK", "original:OK"] {
            assert!(
                stdout.contains(&format!("RESULT:{result}")),
                "{stdout}\n{stderr}"
            );
        }
    }

    #[test]
    fn unavailable_worktree_broker_warns_and_keeps_the_managed_root_without_a_socket() {
        require_sandbox!();
        for unborn in [true, false] {
            let project = TempProject::new("wt-no-bootstrap");
            if unborn {
                assert!(crate::common::git_ok(project.path(), &["init", "--quiet"]));
            } else {
                project.write_file(".github/hooks/pre.sh", "echo committed\n");
                project.git_init();
                project.write_file(".github/hooks/pre.sh", "echo not-committed\n");
            }
            let home = short_home("wt-no-bootstrap-home");
            let (stdout, stderr, ok) = run_exec_with_home(
                &project,
                home.path(),
                "[sandbox]\nallow_git_worktrees = true\n",
                "test -n \"$CPLT_WORKTREE_ROOT\" && test -d \"$CPLT_WORKTREE_ROOT\" && echo RESULT:root:OK\ntest -z \"${CPLT_WORKTREE_SOCKET-}\" && echo RESULT:no-socket:OK\nprintf x > \"$CPLT_WORKTREE_ROOT/ordinary\" && echo RESULT:write:OK\n",
            );
            assert!(ok, "{stdout}\n{stderr}");
            assert!(
                stderr.contains("managed-worktree broker unavailable"),
                "{stderr}"
            );
            for result in ["root:OK", "no-socket:OK", "write:OK"] {
                assert!(
                    stdout.contains(&format!("RESULT:{result}")),
                    "{stdout}\n{stderr}"
                );
            }
        }
    }

    #[test]
    fn worktree_broker_cannot_publish_objects_from_a_denied_repository() {
        require_sandbox!();
        let project = TempProject::new("wt-denied-source");
        project.write_file("allowed.txt", "allowed\n");
        project.git_init();
        let secret = TempProject::new("wt-secret-source");
        secret.write_file("secret.txt", "BROKER_DENIED_CONTENT_531\n");
        secret.git_init();
        let sha = crate::common::git_cmd(secret.path())
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(sha.status.success());
        let sha = String::from_utf8(sha.stdout).unwrap().trim().to_string();
        let tree = crate::common::git_cmd(secret.path())
            .args(["rev-parse", "HEAD^{tree}"])
            .output()
            .unwrap();
        assert!(tree.status.success());
        let tree = String::from_utf8(tree.stdout).unwrap().trim().to_string();
        // Commit and tree are locally readable. Only checkout needs the denied
        // blob, so this also proves enforcement in read-tree, not just rev-parse.
        for id in [&sha, &tree] {
            let relative = format!("objects/{}/{}", &id[..2], &id[2..]);
            let destination = project.path().join(".git").join(&relative);
            fs::create_dir_all(destination.parent().unwrap()).unwrap();
            fs::copy(secret.path().join(".git").join(relative), destination).unwrap();
        }
        let head = crate::common::git_cmd(secret.path())
            .args(["symbolic-ref", "HEAD"])
            .output()
            .unwrap();
        assert!(head.status.success());
        let head = String::from_utf8(head.stdout).unwrap().trim().to_string();
        let home = short_home("wt-denied-home");
        let bin = crate::common::binary_path().display().to_string();
        let secret_path = secret.canonical_path();
        let script = format!(
            r#"
mkdir -p .git/objects/info alternate-objects/info
printf '%s\n' "$PWD/alternate-objects" > .git/objects/info/alternates
printf '%s\n' '{secret}/.git/objects' > alternate-objects/info/alternates
ln -s '{secret}/.git/{head}' .git/refs/heads/stolen
"{bin}" worktree add by-ref stolen; echo RESULT:ref:$?
"{bin}" worktree add by-sha {sha}; echo RESULT:sha:$?
for wt in by-ref by-sha; do
    test ! -e "$CPLT_WORKTREE_ROOT/$wt" && echo "RESULT:$wt:absent"
    test ! -f "$CPLT_WORKTREE_ROOT/$wt/secret.txt" || cat "$CPLT_WORKTREE_ROOT/$wt/secret.txt"
done
"{bin}" worktree add allowed HEAD; echo RESULT:allowed:$?
"#,
            secret = secret_path.display()
        );
        let config = format!(
            "[sandbox]\nallow_git_worktrees = true\n[allow]\nread = [\"{}\"]\n[deny]\npaths = [\"{}\"]\n",
            secret_path.display(),
            secret_path.display()
        );
        let (stdout, stderr, _) = run_exec_with_home(&project, home.path(), &config, &script);
        assert!(
            !stdout.contains("RESULT:ref:0"),
            "denied ref was published\n{stdout}\n{stderr}"
        );
        assert!(
            !stdout.contains("RESULT:sha:0"),
            "denied alternate objects were published\n{stdout}\n{stderr}"
        );
        assert!(!stdout.contains("BROKER_DENIED_CONTENT_531"), "{stdout}");
        for result in ["by-ref:absent", "by-sha:absent", "allowed:0"] {
            assert!(
                stdout.contains(&format!("RESULT:{result}")),
                "{stdout}\n{stderr}"
            );
        }
    }

    #[test]
    fn worktree_broker_config_query_cannot_read_a_denied_include() {
        require_sandbox!();
        let project = TempProject::new("wt-denied-config");
        project.write_file("allowed.txt", "allowed\n");
        project.git_init();
        let secret = TempProject::new("wt-secret-config");
        secret.write_file(
            "gitconfig",
            "[filter \"BROKER_DENIED_CONFIG_531\"]\nsmudge = cat\n",
        );
        let home = short_home("wt-denied-config-home");
        let secret_path = secret.canonical_path();
        let bin = crate::common::binary_path().display().to_string();
        // Setup is outside the sandbox because the session denies config writes.
        assert!(crate::common::git_ok(
            project.path(),
            &[
                "config",
                "include.path",
                secret_path.join("gitconfig").to_str().unwrap()
            ]
        ));
        let config = format!(
            "[sandbox]\nallow_git_worktrees = true\n[allow]\nread = [\"{}\"]\n[deny]\npaths = [\"{}\"]\n",
            secret_path.display(),
            secret_path.display()
        );
        let (stdout, stderr, _) = run_exec_with_home(
            &project,
            home.path(),
            &config,
            &format!(
                "\"{bin}\" worktree add allowed HEAD 2>\"$TMPDIR/broker-error\"; echo RESULT:add:$?\ncat \"$TMPDIR/broker-error\"\n"
            ),
        );
        assert!(
            !stdout.contains("BROKER_DENIED_CONFIG_531"),
            "config leaked through broker diagnostics\n{stdout}\n{stderr}"
        );
        // Git versions may skip unreadable includes or fail the config query.
        // Both are safe; neither may report a key read outside the policy.
        assert!(stdout.contains("RESULT:add:"), "{stdout}\n{stderr}");
    }

    #[test]
    fn a_key_off_session_is_checked_at_its_end() {
        require_sandbox!();
        let project = TempProject::new("wt-offend");
        project.write_file("f.txt", "x\n");
        project.git_init();
        let home = short_home("wt-offend-home");
        let (root, _) = managed_paths(&project, home.path());
        let (stdout, stderr, _) = run_exec_with_home(
            &project,
            home.path(),
            "[sandbox]\nallow_git_worktrees = true\n",
            "git worktree add -q \"$CPLT_WORKTREE_ROOT/a\" -b a && echo RESULT:add:OK\n",
        );
        assert_result_ok(&stdout, &stderr, "add");
        assert!(!stderr.contains("WORKTREE LINKS CHANGED"), "{stderr}");

        let script = format!(
            "echo \"{}/x\" > \"$PWD/.git/worktrees/a/commondir\" && echo RESULT:rewrite:OK\n",
            root.display()
        );
        let (stdout, stderr, _) = run_exec_with_home(&project, home.path(), "", &script);
        assert_result_ok(&stdout, &stderr, "rewrite");
        assert!(
            stderr.contains("WORKTREE LINKS CHANGED")
                && stderr.contains(&format!("\n    {}\n", root.join("a").display())),
            "the key-off session end names the worktree.\n{stderr}"
        );
        // #1043: the session end and the next key-off launch say how to fix
        // this finding, and neither tells the user to delete the worktree.
        let (_, next, _) = run_exec_with_home(&project, home.path(), "", "true\n");
        assert!(
            next.contains("sandbox.allow_git_worktrees is off, but"),
            "{next}"
        );
        for out in [&stderr, &next] {
            assert!(out.contains("single line ../.."), "{out}");
            assert!(!out.contains("git worktree prune"), "{out}");
        }
    }

    #[test]
    fn stale_scratch_worktree_is_named_stale_not_tampering() {
        require_sandbox!();
        let project = TempProject::new("wt-stale");
        project.write_file("f.txt", "x\n");
        project.git_init();
        let home = short_home("wt-stale-home");
        let canonical_home = fs::canonicalize(home.path()).unwrap();
        let (root, _) = managed_paths(&project, home.path());
        fs::create_dir_all(&root).unwrap();

        let session = cplt::scratch::ScratchDir::base(&canonical_home).join("old-session");
        fs::create_dir_all(&session).unwrap();
        let wt = session.join("spike");
        let status = git_cmd(&project.canonical_path())
            .args(["worktree", "add", "-q", "-b", "spike"])
            .arg(&wt)
            .status()
            .expect("git worktree add");
        assert!(status.success());
        fs::remove_dir_all(&session).unwrap();

        // With allow_git_worktrees on: refuses launch with stale message, not tampering.
        let (stdout, stderr, ok) = run_exec_with_home(
            &project,
            home.path(),
            "[sandbox]\nallow_git_worktrees = true\n",
            "echo RESULT:ran:OK\n",
        );
        assert!(!ok, "launch must fail until pruned.\n{stdout}\n{stderr}");
        assert!(!stdout.contains("RESULT:ran"), "{stdout}");
        assert!(
            stderr.contains("stale worktree from an earlier session")
                && stderr.contains("git worktree prune"),
            "{stderr}"
        );
        assert!(
            !stderr.contains("do not match what git writes")
                && !stderr.contains("agent-written config"),
            "{stderr}"
        );

        // With allow_git_worktrees off (and existing root): warns as stale, not tampering.
        let (stdout, stderr, _) =
            run_exec_with_home(&project, home.path(), "", "echo RESULT:off:OK\n");
        assert_result_ok(&stdout, &stderr, "off");
        assert!(
            stderr.contains("stale worktree from an earlier session")
                && stderr.contains("git worktree prune"),
            "{stderr}"
        );
        assert!(!stderr.contains("do not match what git writes"), "{stderr}");

        // Pruning clears the stale admin entry so allow_git_worktrees succeeds.
        let pruned = git_cmd(&project.canonical_path())
            .args(["worktree", "prune"])
            .status()
            .expect("git worktree prune");
        assert!(pruned.success());
        let (stdout, stderr, ok) = run_exec_with_home(
            &project,
            home.path(),
            "[sandbox]\nallow_git_worktrees = true\n",
            "echo RESULT:pruned:OK\n",
        );
        assert!(ok, "launch must succeed after prune.\n{stdout}\n{stderr}");
        assert_result_ok(&stdout, &stderr, "pruned");
    }
}
