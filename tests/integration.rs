//! Integration tests for cplt.
//!
//! These tests invoke sandbox-exec and verify kernel-level enforcement.
//! They ONLY run on macOS — skipped on Linux/CI via #[cfg(target_os = "macos")].

// This turns off the #239 *security* lint only: a test binary is not the
// unsandboxed parent around an agent session, so the PATH-hijack hazard
// `disallowed_methods` guards against does not apply here. It grants no
// licence to spawn ad hoc: the #245 isolation rule stands unchanged, and every
// `Command` a test spawns is still built through the `tests/common` helpers,
// which no lint can enforce and review does.
#![allow(clippy::disallowed_methods)]
mod common;

#[cfg(target_os = "macos")]
mod macos_tests {
    use crate::common::{self, cplt_cmd, git_cmd};
    use crate::require_sandbox;

    use std::ffi::OsString;
    use std::fs::{self, File};
    use std::io::{Read, Seek, SeekFrom};
    use std::net::{SocketAddr, TcpStream};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use tungstenite::Error as WebSocketError;
    use tungstenite::client::client_with_config;
    use tungstenite::protocol::{Message, WebSocket, WebSocketConfig};

    static TEST_COUNTER: AtomicU32 = AtomicU32::new(0);

    /// Path to the built binary.
    fn home_dir() -> PathBuf {
        let home = std::env::var("HOME").unwrap();
        fs::canonicalize(&home).unwrap()
    }

    /// Generate a unique temp profile path per test invocation.
    fn unique_profile_path() -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("cplt-test-{}-{id}.sb", std::process::id()))
    }

    /// Generate a minimal sandbox profile for testing, write to temp, return path.
    fn write_test_profile(project_dir: &str, deny_network: bool, home: &Path) -> PathBuf {
        let home_str = home.to_string_lossy();

        let mut profile = String::new();
        use std::fmt::Write;

        writeln!(profile, "(version 1)").unwrap();
        writeln!(profile, "(deny default)").unwrap();
        writeln!(
            profile,
            "(import \"/System/Library/Sandbox/Profiles/bsd.sb\")"
        )
        .unwrap();
        writeln!(profile, "(allow process-exec)").unwrap();
        writeln!(profile, "(allow process-fork)").unwrap();

        // Project dir
        writeln!(profile, "(allow file-read* (subpath \"{project_dir}\"))").unwrap();
        writeln!(profile, "(allow file-write* (subpath \"{project_dir}\"))").unwrap();

        // Copilot config
        writeln!(
            profile,
            "(allow file-read* (subpath \"{home_str}/.copilot\"))"
        )
        .unwrap();
        writeln!(
            profile,
            "(allow file-read* (literal \"{home_str}/.gitconfig\"))"
        )
        .unwrap();

        // Tools
        for dir in &["/usr/local", "/opt/homebrew"] {
            writeln!(profile, "(allow file-read* (subpath \"{dir}\"))").unwrap();
            writeln!(profile, "(allow file-map-executable (subpath \"{dir}\"))").unwrap();
        }

        // System config
        writeln!(profile, "(allow file-read* (subpath \"/private/etc/ssl\"))").unwrap();
        writeln!(
            profile,
            "(allow file-read* (literal \"/private/etc/resolv.conf\"))"
        )
        .unwrap();
        writeln!(
            profile,
            "(allow file-read* (literal \"/private/etc/hosts\"))"
        )
        .unwrap();

        // Temp
        for dir in &["/private/tmp", "/private/var/folders"] {
            writeln!(profile, "(allow file-read* (subpath \"{dir}\"))").unwrap();
            writeln!(profile, "(allow file-write* (subpath \"{dir}\"))").unwrap();
        }

        // Deny sensitive dirs (AFTER allows so they override)
        for dir in &[".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker"] {
            writeln!(profile, "(deny file-read* (subpath \"{home_str}/{dir}\"))").unwrap();
            writeln!(profile, "(deny file-write* (subpath \"{home_str}/{dir}\"))").unwrap();
        }

        // Network
        if deny_network {
            writeln!(profile, "(deny network*)").unwrap();
            writeln!(
                profile,
                "(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))"
            )
            .unwrap();
        }

        let path = unique_profile_path();
        fs::write(&path, &profile).unwrap();
        path
    }

    /// Run a shell command inside the sandbox and return (combined output, success).
    fn run_sandboxed(profile_path: &PathBuf, shell_cmd: &str) -> (String, bool) {
        let output = Command::new("sandbox-exec")
            .arg("-f")
            .arg(profile_path)
            .arg("/bin/bash")
            .arg("-c")
            .arg(shell_cmd)
            .output()
            .expect("failed to run sandbox-exec");

        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        (combined, output.status.success())
    }

    fn python_path_literal(path: &Path) -> String {
        serde_json::to_string(
            path.to_str()
                .expect("generated Playwright socket paths must be valid UTF-8"),
        )
        .expect("serialize generated Playwright socket path")
    }

    fn python_inline_command(source: &str) -> String {
        format!("python3 -c '{}'", source.replace('\'', "'\\''"))
    }

    #[test]
    fn python_path_literal_survives_inline_shell_command() {
        for path in [
            Path::new("/private/tmp/cplt-pw-089a0123456789abcdef0123456789ab/browser/allowed.sock"),
            Path::new("/private/tmp/cplt-pw quoted/quo'te-\"-back\\slash-\n.sock"),
        ] {
            let source = format!(
                "import os\npath = {}\nprint(os.fsencode(path).hex())",
                python_path_literal(path)
            );
            let output = Command::new("/bin/bash")
                .arg("-c")
                .arg(python_inline_command(&source))
                .env("PATH", "/usr/bin:/bin")
                // The xcrun stub caches under $HOME/Library/Caches (#1273).
                .env("HOME", crate::common::scratch_home())
                .output()
                .expect("run generated Python source");

            assert!(
                output.status.success(),
                "generated Python source failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let expected: String = path
                .as_os_str()
                .as_encoded_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), expected);
        }
    }

    // ============================================================
    // File system isolation tests
    // ============================================================

    #[test]
    fn sandbox_allows_project_file_read() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let profile = write_test_profile(&project.to_string_lossy(), false, &home_dir());

        let (output, success) = run_sandboxed(&profile, "cat Cargo.toml | head -1");
        fs::remove_file(&profile).ok();
        assert!(success, "should be able to read project files");
        assert!(
            output.contains("[package]"),
            "should see Cargo.toml content, got: {output}"
        );
    }

    #[test]
    fn sandbox_allows_project_file_write() {
        require_sandbox!();
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let project = fs::canonicalize(dir.path()).unwrap();
        let profile = write_test_profile(&project.to_string_lossy(), false, &home_dir());

        let test_file = project.join("test-sandbox-write.tmp");
        let cmd = format!(
            "echo 'sandbox-test' > '{}' && cat '{}'",
            test_file.display(),
            test_file.display()
        );
        let (output, success) = run_sandboxed(&profile, &cmd);
        fs::remove_file(&profile).ok();
        assert!(success, "should be able to write project files");
        assert!(output.contains("sandbox-test"));
    }

    #[test]
    fn sandbox_blocks_ssh_read() {
        require_sandbox!();
        let (_fixture, home, project) = copilot_cache_fixture();
        let ssh_dir = home.join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();

        let profile = write_test_profile(&project.to_string_lossy(), false, &home);

        let cmd = format!("ls '{}' 2>&1; echo EXIT:$?", ssh_dir.display());
        let (output, _) = run_sandboxed(&profile, &cmd);
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "~/.ssh should be blocked by sandbox, got: {output}"
        );
    }

    #[test]
    fn sandbox_blocks_kube_read() {
        require_sandbox!();
        let (_fixture, home, project) = copilot_cache_fixture();
        let kube_dir = home.join(".kube");
        fs::create_dir_all(&kube_dir).unwrap();

        let profile = write_test_profile(&project.to_string_lossy(), false, &home);

        let cmd = format!("ls '{}' 2>&1; echo EXIT:$?", kube_dir.display());
        let (output, _) = run_sandboxed(&profile, &cmd);
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "~/.kube should be blocked by sandbox, got: {output}"
        );
    }

    #[test]
    fn sandbox_blocks_docker_read() {
        require_sandbox!();
        let (_fixture, home, project) = copilot_cache_fixture();
        let docker_dir = home.join(".docker");
        fs::create_dir_all(&docker_dir).unwrap();

        let profile = write_test_profile(&project.to_string_lossy(), false, &home);

        let cmd = format!("ls '{}' 2>&1; echo EXIT:$?", docker_dir.display());
        let (output, _) = run_sandboxed(&profile, &cmd);
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "~/.docker should be blocked by sandbox, got: {output}"
        );
    }

    #[test]
    fn sandbox_blocks_aws_read() {
        require_sandbox!();
        let (_fixture, home, project) = copilot_cache_fixture();
        let aws_dir = home.join(".aws");
        fs::create_dir_all(&aws_dir).unwrap();

        let profile = write_test_profile(&project.to_string_lossy(), false, &home);

        let cmd = format!("ls '{}' 2>&1; echo EXIT:$?", aws_dir.display());
        let (output, _) = run_sandboxed(&profile, &cmd);
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "~/.aws should be blocked by sandbox, got: {output}"
        );
    }

    #[test]
    fn sandbox_allows_copilot_config() {
        require_sandbox!();
        let (_fixture, home, project) = copilot_cache_fixture();
        let copilot_dir = home.join(".copilot");
        fs::create_dir_all(&copilot_dir).unwrap();

        let profile = write_test_profile(&project.to_string_lossy(), false, &home);

        let cmd = format!("ls '{}' 2>&1", copilot_dir.display());
        let (output, success) = run_sandboxed(&profile, &cmd);
        fs::remove_file(&profile).ok();
        assert!(success, "~/.copilot should be accessible, got: {output}");
        assert!(
            !output.contains("Operation not permitted"),
            "~/.copilot should not be blocked"
        );
    }

    // ============================================================
    // Network isolation tests
    // ============================================================

    #[test]
    fn sandbox_blocks_outbound_network() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let profile = write_test_profile(&project.to_string_lossy(), true, &home_dir());

        // Use bash /dev/tcp to avoid curl dependency
        let cmd = "exec 3<>/dev/tcp/1.1.1.1/80 2>&1; echo EXIT:$?";
        let (output, _) = run_sandboxed(&profile, cmd);
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted")
                || output.contains("Connection refused")
                || output.contains("EXIT:1"),
            "external network should be blocked, got: {output}"
        );
    }

    #[test]
    fn sandbox_allows_process_execution() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let profile = write_test_profile(&project.to_string_lossy(), false, &home_dir());

        let (output, success) = run_sandboxed(&profile, "whoami");
        fs::remove_file(&profile).ok();
        assert!(success, "should be able to run whoami");
        assert!(!output.trim().is_empty(), "whoami should return a username");
    }

    #[test]
    fn sandbox_allows_temp_write() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let profile = write_test_profile(&project.to_string_lossy(), false, &home_dir());

        let test_file = format!("/tmp/cplt-integ-{}.txt", std::process::id());
        let cmd = format!("echo test > '{test_file}' && cat '{test_file}' && rm '{test_file}'");
        let (output, success) = run_sandboxed(&profile, &cmd);
        fs::remove_file(&profile).ok();
        assert!(success, "should be able to write to /tmp");
        assert!(output.contains("test"));
    }

    // ============================================================
    // Real-profile integration tests
    //
    // These use generate_profile() to produce the REAL shipped profile,
    // then verify kernel enforcement via sandbox-exec. This tests the
    // full pipeline: profile generation → SBPL → kernel enforcement.
    // ============================================================

    use cplt::sandbox::{
        SandboxConfig, cypress_app_data_dir, generate_profile,
        generate_profile_with_playwright_socket_dir,
    };

    /// Write a real cplt-generated profile to a temp file.
    fn write_real_profile(opts: &SandboxConfig) -> PathBuf {
        let profile = generate_profile(opts, &[]);
        let path = unique_profile_path();
        fs::write(&path, &profile).unwrap();
        path
    }

    fn write_real_profile_with_playwright_socket(
        opts: &SandboxConfig,
        socket_dir: &Path,
    ) -> PathBuf {
        let profile = generate_profile_with_playwright_socket_dir(opts, &[], Some(socket_dir));
        let path = unique_profile_path();
        fs::write(&path, &profile).unwrap();
        path
    }

    /// Default SandboxConfig pointing at the given project/home dirs.
    fn default_opts<'a>(
        project: &'a std::path::Path,
        home: &'a std::path::Path,
    ) -> SandboxConfig<'a> {
        SandboxConfig {
            project_dir: project,
            home_dir: home,
            extra_read: &[],
            extra_write: &[],
            extra_exec: &[],
            extra_socket: &[],
            extra_deny: &[],
            named_roots: &[],
            named_root_git_dirs: &[],
            managed_worktree_root: None,
            worktree_socket: None,
            mcp_socket: None,
            restrict_oauth_bind: false,
            oauth_port_claimed: false,
            existing_home_tool_dirs: None,
            existing_app_dirs: None,
            extra_ports: &[],
            localhost_ports: &[],
            proxy_port: None,
            proxy_forced: false,
            allow_env_files: false,
            allow_localhost_any: false,
            scratch_dir: None,
            playwright_socket_dir: None,
            allow_tmp_exec: false,
            copilot_install_dir: None,
            copilot_cache_env: &cplt::sandbox::no_cache_env,
            java_home: None,
            dotnet_root: None,
            git_hooks_path: None,
            repo_hooks_dirs: &[],
            repo_hooks_unreadable: &[],
            git_common_dir: None,
            root_agents_md: None,
            allow_gpg_signing: false,
            deny_clipboard: false,
            deny_dns: false,
            netns: false,
            deny_nested_git: false,
            readonly_host_tool_paths: false,
            refuse_cache_exec_links: false,
            refuse_unenforced: false,
            proxy_enabled: false,
            deny_key_files_by_extension: false,
            strict_macos_reads: false,
            protect_pnpm_config: false,
            deny_copilot_dir_exec: false,
            allow_copilot_host_persistence: false,
            persistence_skip: &[],
            mask_missing_deny_paths: false,
            allow_jvm_attach: false,
            allow_msbuild: false,
            allow_docker: false,
            allow_rootless_docker: false,
            electron_app_dir: None,
            agent: cplt::agent::Agent::Copilot,
            agent_dirs: &[],
            allow_cache_exec: &[],
            allow_cache_exec_any: false,
            allow_browser: false,
            keychain_substitute: None,
            use_bubblewrap: None,
            allow_git_config_write: true,
        }
    }

    #[test]
    fn real_profile_allows_zsh_background_job_self_scheduling() {
        require_sandbox!();
        let project = tempfile::tempdir().unwrap();
        let home = home_dir();
        let profile = generate_profile(&default_opts(project.path(), &home), &[]);
        let grant = "(allow system-sched (target self))";
        assert_eq!(profile.matches(grant).count(), 1);

        // BG_NICE calls nice(5) in the background child. A short-lived command
        // can miss the failure; nohup sleep stays alive without binding a port.
        // Waiting also reaps the child before sandbox-exec closes its pipes.
        let script = r#"
            setopt BG_NICE
            /usr/bin/nohup /bin/sleep 1 &
            job=$!
            wait "$job" || exit $?
            print -r -- background-job-completed
        "#;
        for allow_scheduling in [true, false] {
            let policy = if allow_scheduling {
                profile.clone()
            } else {
                profile.replace(grant, "")
            };
            let file = tempfile::NamedTempFile::new().unwrap();
            fs::write(file.path(), policy).unwrap();
            let output = common::native_cmd(Path::new("/usr/bin/sandbox-exec"))
                .env_clear()
                .env("HOME", &home)
                .env("PATH", "/usr/bin:/bin")
                .current_dir(project.path())
                .arg("-f")
                .arg(file.path())
                .args(["/bin/zsh", "-f", "-c", script])
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stderr}");
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("background-job-completed"),
                "the background job must complete: {output:?}"
            );
            // zsh still exits successfully when nice fails, so exit status
            // alone would leave this regression permanently green.
            assert_eq!(
                stderr.contains("nice(5) failed"),
                !allow_scheduling,
                "allow_scheduling={allow_scheduling}: {stderr}"
            );
        }
    }

    /// A private, explicitly addressed database avoids the login keychain and
    /// default/search-list changes. UI is disabled in every helper invocation.
    #[test]
    fn security_framework_private_database_access_follows_file_grant() {
        require_sandbox!();
        let fixture = crate::common::home_temp_dir("security-framework");
        let project = fixture.path().join("project");
        let home = fixture.path().join("home");
        let keychains = home.join("Library/Keychains");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(&keychains).unwrap();
        let source = project.join("keychain.c");
        let executable = project.join("keychain-probe");
        let database = keychains.join("cplt-private-fixture.keychain");
        fs::write(&source, r#"
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 3) return 40;
    SecKeychainSetUserInteractionAllowed(false);
    SecKeychainRef kc = NULL;
    OSStatus open = strcmp(argv[1], "create") == 0
        ? SecKeychainCreate(argv[2], 14, "dummy-password", false, NULL, &kc)
        : SecKeychainOpen(argv[2], &kc);
    if (open != errSecSuccess || !kc) { printf("OPEN_STATUS=%d\n", (int)open); return 41; }
    OSStatus status;
    if (strcmp(argv[1], "read") == 0) {
        UInt32 length = 0; void *data = NULL;
        status = SecKeychainFindGenericPassword(kc, 10, "cplt-dummy", 7, "fixture", &length, &data, NULL);
        if (status == errSecSuccess) {
            if (length != 5 || memcmp(data, "dummy", 5) != 0) return 42;
            SecKeychainItemFreeContent(NULL, data);
        }
    } else {
        const char *account = strcmp(argv[1], "create") == 0 ? "fixture" : argv[1];
        status = SecKeychainAddGenericPassword(kc, 10, "cplt-dummy", (UInt32)strlen(account), account, 5, "dummy", NULL);
    }
    printf("API_STATUS=%d\n", (int)status);
    CFRelease(kc);
    return status == errSecSuccess ? 0 : 43;
}
"#).unwrap();
        let compile = crate::common::shim_cmd(Path::new("/usr/bin/clang"))
            .args([
                "-Wno-deprecated-declarations",
                "-framework",
                "Security",
                "-framework",
                "CoreFoundation",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&executable)
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "{}",
            String::from_utf8_lossy(&compile.stderr)
        );
        let invoke = |operation: &str, profile: Option<&Path>| {
            let mut cmd = crate::common::shim_cmd(
                profile.map_or(executable.as_path(), |_| Path::new("/usr/bin/sandbox-exec")),
            );
            if let Some(profile) = profile {
                cmd.arg("-f").arg(profile).arg(&executable);
            }
            cmd.env("HOME", &home)
                .args([operation])
                .arg(&database)
                .output()
                .unwrap()
        };
        for operation in ["create", "read", "outside-write"] {
            let out = invoke(operation, None);
            assert!(
                out.status.success(),
                "outside {operation}: {}",
                String::from_utf8_lossy(&out.stdout)
            );
            assert!(String::from_utf8_lossy(&out.stdout).contains("API_STATUS=0"));
        }
        for (substitute, operation) in [
            (false, "read"),
            (false, "allowed-write"),
            (true, "read"),
            (true, "denied-write"),
        ] {
            let mut opts = default_opts(&project, &home);
            opts.keychain_substitute = substitute.then_some(
                cplt::agent::KeychainSubstitute::EnvVar("COPILOT_GITHUB_TOKEN"),
            );
            let profile = project.join("profile.sb");
            fs::write(&profile, generate_profile(&opts, &[])).unwrap();
            let out = invoke(operation, Some(&profile));
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert_eq!(
                out.status.success(),
                !substitute,
                "substitute={substitute}, {operation}: {stdout}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            if substitute {
                // SecKeychainOpen may refuse the database before find/add. This
                // proves database access denial, not a separate denial per API.
                let open_denied = out.status.code() == Some(41)
                    && stdout.contains("OPEN_STATUS=")
                    && !stdout.contains("OPEN_STATUS=0");
                let operation_denied = out.status.code() == Some(43)
                    && stdout.contains("API_STATUS=")
                    && !stdout.contains("API_STATUS=0");
                assert!(
                    open_denied || operation_denied,
                    "unexpected helper failure: {stdout}"
                );
            } else {
                assert!(
                    stdout.contains("API_STATUS=0"),
                    "find/add did not succeed: {stdout}"
                );
            }
        }
    }

    #[test]
    fn real_profile_pnpm_shadow_dist_link_stays_non_executable() {
        require_sandbox!();
        let project = tempfile::Builder::new()
            .prefix(".cplt-pnpm-project-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create project");
        let home = tempfile::Builder::new()
            .prefix(".cplt-pnpm-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create home");
        let store = home
            .path()
            .join("Library/pnpm/store/v11/links/@/pnpm/11.0.0/abc");
        let dist = store.join("dist");
        fs::create_dir_all(&dist).expect("create store dist");
        let pnpm = store.join("pnpm");
        fs::copy(env!("CARGO_BIN_EXE_cplt"), &pnpm).expect("copy a real binary as fake pnpm");
        fs::hard_link(&pnpm, store.join("alias")).expect("create store hardlink");
        fs::write(dist.join("pnpm.mjs"), "asset-ok\n").expect("write dist asset");
        let tool = dist.join("tool");
        fs::copy("/bin/echo", &tool).expect("copy a real binary into dist");
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).expect("chmod tool");

        let shadow =
            cplt::scratch::PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
                .expect("create pnpm shadow")
                .expect("hardlinked pnpm must use a shadow");
        let extra_exec = vec![shadow.path().to_path_buf()];
        let mut opts = default_opts(project.path(), home.path());
        opts.extra_exec = &extra_exec;
        let profile = write_real_profile(&opts);
        let linked = shadow.path().join("dist");
        let (asset, asset_ok) = run_sandboxed(
            &profile,
            &format!("cat '{}'", linked.join("pnpm.mjs").display()),
        );
        let (via_link, via_link_ok) = run_sandboxed(
            &profile,
            &format!("'{}' exec-ran", linked.join("tool").display()),
        );
        let (via_store, via_store_ok) =
            run_sandboxed(&profile, &format!("'{}' exec-ran", tool.display()));
        fs::remove_file(&profile).ok();
        assert!(
            asset_ok && asset.contains("asset-ok"),
            "dist asset must be readable: {asset}"
        );
        assert!(
            !via_link_ok && !via_link.contains("exec-ran"),
            "a store binary must not run through the shadow dist link: {via_link}"
        );
        assert!(
            !via_store_ok && !via_store.contains("exec-ran"),
            "a store binary must not run from its store path: {via_store}"
        );
    }

    #[test]
    fn real_profile_runs_pnpm_shadow_without_executing_the_store() {
        require_sandbox!();
        let project = tempfile::Builder::new()
            .prefix(".cplt-pnpm-project-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create project");
        let home = tempfile::Builder::new()
            .prefix(".cplt-pnpm-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create home");
        let global = home.path().join("Library/pnpm/global/v11");
        let store = home
            .path()
            .join("Library/pnpm/store/v10/links/test-package");
        let package_manager_store = home.path().join("Library/pnpm/package-manager-store");
        fs::create_dir_all(&global).expect("create pnpm global directory");
        fs::create_dir_all(&store).expect("create pnpm hardlink directory");

        let source = global.join("pnpm");
        let standalone = global.join("standalone");
        let pnpm = store.join("pnpm");
        let new_alias = store.join("new-alias");
        let other = store.join("not-pnpm");
        let managed_pnpm = package_manager_store.join("v10/pnpm");
        fs::copy(env!("CARGO_BIN_EXE_cplt"), &source).expect("copy a real binary as fake pnpm");
        fs::write(&standalone, "#!/bin/sh\nprintf 'standalone ran\\n'\n")
            .expect("write standalone executable");
        fs::hard_link(&source, &pnpm).expect("create pnpm hardlink");
        fs::hard_link(&source, &other).expect("create non-pnpm hardlink");
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755))
            .expect("make fake pnpm executable");
        fs::set_permissions(&standalone, fs::Permissions::from_mode(0o755))
            .expect("make standalone executable");

        let shadow =
            cplt::scratch::PnpmShadowDir::create_if_needed(home.path(), &source, home.path())
                .expect("create pnpm shadow")
                .expect("hardlinked pnpm must use a shadow");
        fs::remove_dir_all(&package_manager_store)
            .expect("reset package-manager-store for first-use sandbox test");
        let extra_exec = vec![shadow.path().to_path_buf(), standalone.clone()];
        let mut opts = default_opts(project.path(), home.path());
        opts.extra_exec = &extra_exec;
        let profile = write_real_profile(&opts);
        let command = format!(
            "mkdir -p '{managed_dir}' && \
             printf '#!/bin/sh\necho pnpm-managed-version-ran\n' > '{managed_pnpm}' && \
             chmod 755 '{managed_pnpm}' && '{managed_pnpm}' && \
             if ln '{standalone}' '{new_alias}'; then printf 'link:FAIL\n'; else printf 'link:OK\n'; fi && \
             '{standalone}' && \
             PATH='{shadow}:/usr/bin:/bin' pnpm --version && \
             printf compromised > '{pnpm}' && \
             PATH='{shadow}:/usr/bin:/bin' pnpm --version",
            managed_dir = managed_pnpm.parent().unwrap().display(),
            managed_pnpm = managed_pnpm.display(),
            standalone = standalone.display(),
            new_alias = new_alias.display(),
            shadow = shadow.path().display(),
            pnpm = pnpm.display(),
        );
        let (output, success) = run_sandboxed(&profile, &command);

        assert!(
            success,
            "pnpm's read-only shadow and version store must work: {output}"
        );
        assert!(
            output.contains("pnpm-managed-version-ran"),
            "the pinned pnpm executable did not run: {output}"
        );
        assert!(
            output.contains("link:OK") && output.contains("standalone ran"),
            "a read-only executable must not be linkable into the writable store: {output}"
        );
        assert_eq!(
            output
                .matches(&format!("cplt {}", env!("CARGO_PKG_VERSION")))
                .count(),
            2,
            "mutating the store inode must not change the copied shadow: {output}"
        );
        let replacement = project.path().join("replacement");
        fs::write(&replacement, "#!/bin/sh\n").expect("write replacement");
        let shadow_mutation = format!(
            "if printf forged > '{shadow}'; then exit 10; fi; \
             if rm '{shadow}'; then exit 11; fi; \
             if mv '{replacement}' '{shadow}'; then exit 12; fi",
            shadow = shadow.binary().display(),
            replacement = replacement.display(),
        );
        let (_, shadow_mutation_success) = run_sandboxed(&profile, &shadow_mutation);
        let (pnpm_output, pnpm_success) = run_sandboxed(&profile, &pnpm.display().to_string());
        let (other_output, other_success) = run_sandboxed(&profile, &other.display().to_string());
        fs::remove_file(&profile).ok();
        assert!(
            shadow_mutation_success,
            "overwrite, unlink, and replacement of the executable shadow must all be denied"
        );
        assert!(
            !pnpm_success,
            "the original store hardlink must remain non-executable: {pnpm_output}"
        );
        assert!(
            !other_success,
            "the writable store must not execute arbitrary hardlinks: {other_output}"
        );
    }

    /// #936: pnpm 12 installs `@pnpm/exe/pnpm` under `global/` as a plain
    /// file with no store alias. The shim's target must still get a shadow
    /// that runs, while the original stays non-executable.
    #[test]
    fn real_profile_shadows_a_plain_global_pnpm_behind_a_shim() {
        require_sandbox!();
        let project = tempfile::Builder::new()
            .prefix(".cplt-pnpm-project-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create project");
        let home = tempfile::Builder::new()
            .prefix(".cplt-pnpm-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create home");
        let root = home.path().join("Library/pnpm");
        let binary = root.join("global/v11/557a16cc/node_modules/@pnpm/exe/pnpm");
        fs::create_dir_all(binary.parent().unwrap()).expect("create global dir");
        fs::create_dir_all(root.join("bin")).expect("create bin dir");
        fs::copy(env!("CARGO_BIN_EXE_cplt"), &binary).expect("copy a real binary as fake pnpm");
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).expect("chmod pnpm");
        let shim = root.join("bin/pnpm");
        fs::write(
            &shim,
            format!(
                "#!/bin/sh\nbasedir=$(dirname \"$0\")\n\
                 exec \"$basedir/../global/v11/557a16cc/node_modules/@pnpm/exe/pnpm\" \"$@\"\n\
                 exit $?\n# cmd-shim-target={}\n",
                binary.display()
            ),
        )
        .expect("write shim");
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).expect("chmod shim");

        let shadow =
            cplt::scratch::PnpmShadowDir::create_if_needed(home.path(), &shim, home.path())
                .expect("create pnpm shadow")
                .expect("a plain global pnpm behind a shim must use a shadow");
        let extra_exec = vec![shadow.path().to_path_buf()];
        let mut opts = default_opts(project.path(), home.path());
        opts.extra_exec = &extra_exec;
        let profile = write_real_profile(&opts);
        let (output, success) = run_sandboxed(
            &profile,
            &format!(
                "PATH='{}:/usr/bin:/bin' pnpm --version",
                shadow.path().display()
            ),
        );
        let (direct_output, direct_success) =
            run_sandboxed(&profile, &format!("'{}' --version", binary.display()));
        fs::remove_file(&profile).ok();
        assert!(
            success && output.contains(&format!("cplt {}", env!("CARGO_PKG_VERSION"))),
            "the shadow must run: {output}"
        );
        assert!(
            !direct_success,
            "the global binary must stay non-executable: {direct_output}"
        );
    }

    /// pnpm's `pnpm setup` rc block must not put `$PNPM_HOME/bin` ahead of
    /// the shadow: cplt appends it so the block finds it already present.
    #[test]
    fn pnpm_rc_block_keeps_the_shadow_first() {
        require_sandbox!();
        use std::os::unix::fs::PermissionsExt;

        let project = tempfile::Builder::new()
            .prefix(".cplt-pnpm-project-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create project");
        let home = tempfile::Builder::new()
            .prefix(".cplt-pnpm-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create fake home");
        let pnpm_home = home.path().join("Library/pnpm");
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

    /// A unique, grep-safe token embedded in the render probe document.
    ///
    /// Alphanumeric only so it survives DOM serialization verbatim and cannot
    /// be confused with unrelated Chrome log output.
    fn unique_render_token() -> String {
        let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
        format!("CPLTRENDEROK{}x{id}", std::process::id())
    }

    /// A deterministic, network-free `data:` document whose live DOM only
    /// contains `token` if the renderer parsed the document and executed its
    /// script.
    ///
    /// The token is split across a runtime JS concatenation so the *contiguous*
    /// token never appears in the document source or CDP evaluation request.
    /// The whole token can only surface through the page script writing it into
    /// the live DOM — the work a denied renderer process cannot perform.
    fn render_probe_document(token: &str) -> String {
        // token is ASCII alphanumeric, so a byte split lands on a char boundary
        // and yields two non-empty halves.
        let (head, tail) = token.split_at(token.len() / 2);
        let url = format!(
            concat!(
                "data:text/html,<html><body><div id=cplt-probe></div><script>",
                "const e=document.getElementById('cplt-probe');",
                "e.textContent='{}'+'{}';e.dataset.cpltReady='yes'",
                "</script></body></html>"
            ),
            head, tail
        );
        assert!(
            !url.contains(token),
            "render token must not appear contiguously in the unexecuted document source"
        );
        url
    }

    fn chrome_probe_args(user_data_dir: &Path) -> Vec<OsString> {
        vec![
            "--headless".into(),
            "--disable-gpu".into(),
            "--no-first-run".into(),
            format!("--user-data-dir={}", user_data_dir.display()).into(),
            "--remote-debugging-address=127.0.0.1".into(),
            "--remote-debugging-port=0".into(),
            "about:blank".into(),
        ]
    }

    struct ChromeProcess {
        child: Child,
        process_group: libc::pid_t,
        stdout_file: File,
        stderr_file: File,
        status: Option<ExitStatus>,
        cleaned_up: bool,
    }

    impl ChromeProcess {
        fn try_spawn(stage: &str, command: &mut Command) -> Result<Self, String> {
            let stdout_file = tempfile::tempfile().expect("create Chrome stdout capture file");
            let stderr_file = tempfile::tempfile().expect("create Chrome stderr capture file");
            command
                .process_group(0)
                .stdout(Stdio::from(
                    stdout_file
                        .try_clone()
                        .expect("clone Chrome stdout capture file"),
                ))
                .stderr(Stdio::from(
                    stderr_file
                        .try_clone()
                        .expect("clone Chrome stderr capture file"),
                ));

            let mut child = command
                .spawn()
                .map_err(|error| format!("{stage}: failed to launch command: {error}"))?;
            let process_group = libc::pid_t::try_from(child.id()).unwrap_or_else(|_| {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{stage}: Chrome process ID does not fit pid_t");
            });

            Ok(Self {
                child,
                process_group,
                stdout_file,
                stderr_file,
                status: None,
                cleaned_up: false,
            })
        }

        fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
            if self.status.is_none() {
                self.status = self.child.try_wait()?;
            }
            Ok(self.status)
        }

        fn terminate_and_reap(&mut self) -> Result<String, String> {
            if self.status.is_some() {
                self.cleaned_up = true;
                return Ok(
                    "Chrome child was already reaped; process group was not signaled".to_string(),
                );
            }

            // SAFETY: The child was placed in its own process group, and killpg
            // does not dereference pointers. The group ID is the child's PID,
            // which cannot be reused while the child remains unreaped.
            let kill_result = unsafe { libc::killpg(self.process_group, libc::SIGKILL) };
            let kill_error = (kill_result == -1)
                .then(std::io::Error::last_os_error)
                .filter(|error| error.raw_os_error() != Some(libc::ESRCH));

            if kill_error.is_some() && self.status.is_none() {
                let _ = self.child.kill();
            }
            if self.status.is_none() {
                self.status = Some(
                    self.child
                        .wait()
                        .map_err(|error| format!("failed to reap Chrome child: {error}"))?,
                );
            }
            self.cleaned_up = true;

            if let Some(error) = kill_error {
                return Err(format!(
                    "process-group SIGKILL failed ({error}); attempted direct child cleanup"
                ));
            }

            Ok(format!(
                "sent SIGKILL to process group {} and reaped the child",
                self.process_group
            ))
        }

        fn diagnostics(&mut self) -> String {
            let status = self
                .status
                .as_ref()
                .map_or_else(|| "not reaped".to_string(), ToString::to_string);
            format!(
                "status: {status}\nstdout:\n{}\nstderr:\n{}",
                Self::read_capture(&mut self.stdout_file),
                Self::read_capture(&mut self.stderr_file),
            )
        }

        fn read_capture(file: &mut File) -> String {
            const MAX_CAPTURE_BYTES: u64 = 256 * 1024;

            let length = match file.metadata() {
                Ok(metadata) => metadata.len(),
                Err(error) => return format!("<failed to inspect capture file: {error}>"),
            };
            let start = length.saturating_sub(MAX_CAPTURE_BYTES);
            if let Err(error) = file.seek(SeekFrom::Start(start)) {
                return format!("<failed to rewind capture file: {error}>");
            }
            let mut bytes = Vec::new();
            if let Err(error) = file.take(MAX_CAPTURE_BYTES).read_to_end(&mut bytes) {
                return format!("<failed to read capture file: {error}>");
            }
            let capture = String::from_utf8_lossy(&bytes);
            if start == 0 {
                capture.into_owned()
            } else {
                format!("<capture truncated to final {MAX_CAPTURE_BYTES} bytes>\n{capture}")
            }
        }
    }

    impl Drop for ChromeProcess {
        fn drop(&mut self) {
            if self.cleaned_up {
                return;
            }

            match self.try_wait() {
                Ok(Some(_)) => {
                    self.cleaned_up = true;
                    return;
                }
                Ok(None) => {}
                Err(_) => return,
            }

            // SAFETY: See terminate_and_reap. Drop is the last-resort cleanup
            // path for an unexpected panic while the browser probe is running.
            // try_wait above established that the child is still running, so its
            // process-group ID cannot have been reaped and reused.
            let kill_result = unsafe { libc::killpg(self.process_group, libc::SIGKILL) };
            if kill_result == -1 && matches!(self.try_wait(), Ok(None)) {
                let _ = self.child.kill();
            }
            if self.status.is_none() {
                let _ = self.child.wait();
            }
            self.cleaned_up = true;
        }
    }

    const CHROME_PROBE_TIMEOUT: Duration = Duration::from_secs(20);
    const CDP_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);
    const CDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
    const CDP_IO_TIMEOUT: Duration = Duration::from_secs(1);
    const CDP_MAX_MESSAGE_SIZE: usize = 256 * 1024;
    const CDP_MAX_FRAME_SIZE: usize = 64 * 1024;

    fn ensure_chrome_alive(browser: &mut ChromeProcess, operation: &str) -> Result<(), String> {
        match browser.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => Err(format!(
                "Chrome exited ({status}) before completing {operation}"
            )),
            Err(error) => Err(format!(
                "failed to check Chrome while waiting for {operation}: {error}"
            )),
        }
    }

    fn bounded_timeout(deadline: Instant, maximum: Duration) -> Result<Duration, String> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("the Chrome CDP probe reached its total deadline".to_string());
        }
        Ok(std::cmp::min(remaining, maximum))
    }

    fn cdp_discovery_deadline(start: Instant, total_deadline: Instant) -> Instant {
        std::cmp::min(total_deadline, start + CDP_DISCOVERY_TIMEOUT)
    }

    #[test]
    fn cdp_discovery_budget_covers_observed_slow_start_and_stays_bounded() {
        let start = Instant::now();
        let total_deadline = start + CHROME_PROBE_TIMEOUT;
        let observed_slow_start = start + Duration::from_millis(5_050);
        let discovery_deadline = cdp_discovery_deadline(start, total_deadline);

        assert!(observed_slow_start < discovery_deadline);
        assert!(discovery_deadline <= total_deadline);
    }

    fn read_debug_port(user_data_dir: &Path) -> Result<u16, String> {
        let path = user_data_dir.join("DevToolsActivePort");
        let file = File::open(&path)
            .map_err(|error| format!("DevToolsActivePort is not readable yet: {error}"))?;
        let mut contents = String::new();
        file.take(128)
            .read_to_string(&mut contents)
            .map_err(|error| format!("failed to read DevToolsActivePort: {error}"))?;
        contents
            .lines()
            .next()
            .ok_or_else(|| "DevToolsActivePort did not contain a port".to_string())?
            .parse::<u16>()
            .map_err(|error| format!("DevToolsActivePort contained an invalid port: {error}"))
    }

    fn select_initial_page_websocket(targets: &Value, port: u16) -> Result<Option<String>, String> {
        let Some(initial_page) = targets.as_array().into_iter().flatten().find(|target| {
            target.get("type").and_then(Value::as_str) == Some("page")
                && target.get("url").and_then(Value::as_str) == Some("about:blank")
        }) else {
            return Ok(None);
        };
        let websocket_url = initial_page
            .get("webSocketDebuggerUrl")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                "Chrome's initial about:blank page target had no webSocketDebuggerUrl".to_string()
            })?
            .to_string();
        let expected_prefix = format!("ws://127.0.0.1:{port}/");
        if !websocket_url.starts_with(&expected_prefix) {
            return Err("Chrome returned a non-local or mismatched page WebSocket URL".to_string());
        }
        Ok(Some(websocket_url))
    }

    #[test]
    fn cdp_page_target_selection_keeps_missing_target_pending() {
        assert_eq!(select_initial_page_websocket(&json!([]), 9222), Ok(None));
        assert_eq!(
            select_initial_page_websocket(
                &json!([
                    {
                        "type": "page",
                        "url": "https://example.invalid/",
                        "webSocketDebuggerUrl":
                            "ws://127.0.0.1:9222/devtools/page/wrong-url"
                    },
                    {
                        "type": "service_worker",
                        "url": "about:blank",
                        "webSocketDebuggerUrl":
                            "ws://127.0.0.1:9222/devtools/page/wrong-type"
                    }
                ]),
                9222
            ),
            Ok(None)
        );
    }

    #[test]
    fn cdp_page_target_selection_accepts_exact_initial_page() {
        let websocket_url = "ws://127.0.0.1:9222/devtools/page/expected";
        assert_eq!(
            select_initial_page_websocket(
                &json!([
                    {
                        "type": "page",
                        "url": "https://example.invalid/",
                        "webSocketDebuggerUrl":
                            "ws://127.0.0.1:9222/devtools/page/wrong-url"
                    },
                    {
                        "type": "page",
                        "url": "about:blank",
                        "webSocketDebuggerUrl": websocket_url
                    }
                ]),
                9222
            ),
            Ok(Some(websocket_url.to_string()))
        );
    }

    fn discover_page_websocket(
        browser: &mut ChromeProcess,
        user_data_dir: &Path,
        total_deadline: Instant,
    ) -> Result<(u16, String), String> {
        const POLL_INTERVAL: Duration = Duration::from_millis(50);
        const MAX_DISCOVERY_BYTES: usize = 256 * 1024;

        let discovery_deadline = cdp_discovery_deadline(Instant::now(), total_deadline);
        let mut last_error = "Chrome has not published its DevTools port".to_string();

        loop {
            ensure_chrome_alive(browser, "CDP endpoint discovery")?;
            if Instant::now() >= discovery_deadline {
                return Err(format!(
                    "timed out discovering a page CDP WebSocket: {last_error}"
                ));
            }

            match read_debug_port(user_data_dir) {
                Ok(port) => {
                    let attempt_timeout = bounded_timeout(discovery_deadline, CDP_IO_TIMEOUT)?;
                    let timeout_arg = format!("{:.3}", attempt_timeout.as_secs_f64());
                    let max_bytes_arg = MAX_DISCOVERY_BYTES.to_string();
                    let endpoint = format!("http://127.0.0.1:{port}/json/list");
                    let output = Command::new("/usr/bin/curl")
                        .args([
                            "--disable",
                            "--silent",
                            "--show-error",
                            "--fail",
                            "--noproxy",
                            "127.0.0.1",
                            "--max-time",
                            &timeout_arg,
                            "--connect-timeout",
                            &timeout_arg,
                            "--max-filesize",
                            &max_bytes_arg,
                            &endpoint,
                        ])
                        .output()
                        .map_err(|error| {
                            format!("failed to launch bounded CDP discovery curl: {error}")
                        })?;

                    if output.status.success() {
                        let targets: Value =
                            serde_json::from_slice(&output.stdout).map_err(|error| {
                                format!("Chrome returned invalid /json/list JSON: {error}")
                            })?;
                        match select_initial_page_websocket(&targets, port)? {
                            Some(websocket_url) => return Ok((port, websocket_url)),
                            None => {
                                last_error = "Chrome /json/list had no initial \
                                              about:blank page target yet"
                                    .to_string();
                            }
                        }
                    } else {
                        last_error = format!(
                            "CDP discovery curl exited with {}: {}",
                            output.status,
                            String::from_utf8_lossy(&output.stderr).trim()
                        );
                    }
                }
                Err(error) => last_error = error,
            }

            let remaining = discovery_deadline.saturating_duration_since(Instant::now());
            thread::sleep(std::cmp::min(POLL_INTERVAL, remaining));
        }
    }

    fn set_websocket_timeout(
        websocket: &mut WebSocket<TcpStream>,
        deadline: Instant,
    ) -> Result<(), String> {
        let timeout = bounded_timeout(deadline, CDP_IO_TIMEOUT)?;
        websocket
            .get_mut()
            .set_read_timeout(Some(timeout))
            .map_err(|error| format!("failed to bound the CDP socket read: {error}"))?;
        websocket
            .get_mut()
            .set_write_timeout(Some(timeout))
            .map_err(|error| format!("failed to bound the CDP socket write: {error}"))
    }

    fn send_cdp_request(
        websocket: &mut WebSocket<TcpStream>,
        deadline: Instant,
        id: u64,
        method: &str,
        params: Option<Value>,
    ) -> Result<(), String> {
        let mut request = json!({ "id": id, "method": method });
        if let Some(params) = params {
            request["params"] = params;
        }
        let payload = serde_json::to_string(&request)
            .map_err(|error| format!("failed to encode CDP request {id}: {error}"))?;
        set_websocket_timeout(websocket, deadline)?;
        websocket
            .send(Message::Text(payload.into()))
            .map_err(|error| format!("failed to send CDP request {id} ({method}): {error}"))
    }

    fn read_cdp_message(
        browser: &mut ChromeProcess,
        websocket: &mut WebSocket<TcpStream>,
        deadline: Instant,
        operation: &str,
    ) -> Result<Value, String> {
        loop {
            ensure_chrome_alive(browser, operation)?;
            set_websocket_timeout(websocket, deadline)?;
            match websocket.read() {
                Ok(Message::Text(text)) => {
                    return serde_json::from_str(text.as_str())
                        .map_err(|error| format!("received invalid CDP JSON: {error}"));
                }
                Ok(Message::Ping(_)) => {
                    set_websocket_timeout(websocket, deadline)?;
                    websocket.flush().map_err(|error| {
                        format!("failed to flush the automatic CDP Pong response: {error}")
                    })?;
                }
                Ok(Message::Pong(_)) => {}
                Ok(Message::Close(frame)) => {
                    return Err(format!(
                        "CDP WebSocket closed before completing {operation}: {frame:?}"
                    ));
                }
                Ok(Message::Binary(_)) => {
                    return Err(format!(
                        "CDP sent an unexpected binary message during {operation}"
                    ));
                }
                Ok(Message::Frame(_)) => {
                    return Err(format!(
                        "CDP exposed an unexpected raw frame during {operation}"
                    ));
                }
                Err(WebSocketError::Io(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) && Instant::now() < deadline => {}
                Err(error) => {
                    return Err(format!(
                        "CDP WebSocket terminated while waiting for {operation}: {error}"
                    ));
                }
            }
        }
    }

    fn wait_for_cdp_response(
        browser: &mut ChromeProcess,
        websocket: &mut WebSocket<TcpStream>,
        deadline: Instant,
        expected_id: u64,
    ) -> Result<Value, String> {
        loop {
            let message = read_cdp_message(
                browser,
                websocket,
                deadline,
                &format!("CDP response {expected_id}"),
            )?;
            if message.get("id").and_then(Value::as_u64) != Some(expected_id) {
                continue;
            }
            if let Some(error) = message.get("error") {
                return Err(format!("CDP request {expected_id} failed: {error}"));
            }
            return message
                .get("result")
                .cloned()
                .ok_or_else(|| format!("CDP response {expected_id} had no result"));
        }
    }

    fn run_cdp_probe(
        browser: &mut ChromeProcess,
        user_data_dir: &Path,
        render_url: &str,
        expected_token: &str,
        deadline: Instant,
    ) -> Result<(), String> {
        let (port, websocket_url) = discover_page_websocket(browser, user_data_dir, deadline)?;
        ensure_chrome_alive(browser, "CDP WebSocket connection")?;

        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let connect_timeout = bounded_timeout(deadline, CDP_CONNECT_TIMEOUT)?;
        let stream = TcpStream::connect_timeout(&address, connect_timeout)
            .map_err(|error| format!("failed to connect to the local CDP socket: {error}"))?;
        let io_timeout = bounded_timeout(deadline, CDP_IO_TIMEOUT)?;
        stream
            .set_read_timeout(Some(io_timeout))
            .map_err(|error| format!("failed to bound the CDP handshake read: {error}"))?;
        stream
            .set_write_timeout(Some(io_timeout))
            .map_err(|error| format!("failed to bound the CDP handshake write: {error}"))?;

        let config = WebSocketConfig::default()
            .read_buffer_size(8 * 1024)
            .write_buffer_size(8 * 1024)
            .max_write_buffer_size(64 * 1024)
            .max_message_size(Some(CDP_MAX_MESSAGE_SIZE))
            .max_frame_size(Some(CDP_MAX_FRAME_SIZE));
        let (mut websocket, _) = client_with_config(&websocket_url, stream, Some(config))
            .map_err(|error| format!("CDP WebSocket handshake failed: {error}"))?;
        ensure_chrome_alive(browser, "CDP domain setup")?;

        send_cdp_request(&mut websocket, deadline, 1, "Page.enable", None)?;
        wait_for_cdp_response(browser, &mut websocket, deadline, 1)?;
        send_cdp_request(&mut websocket, deadline, 2, "Runtime.enable", None)?;
        wait_for_cdp_response(browser, &mut websocket, deadline, 2)?;

        send_cdp_request(
            &mut websocket,
            deadline,
            3,
            "Page.navigate",
            Some(json!({ "url": render_url })),
        )?;
        let navigation = wait_for_cdp_response(browser, &mut websocket, deadline, 3)?;
        if let Some(error_text) = navigation.get("errorText").and_then(Value::as_str) {
            return Err(format!("Page.navigate failed: {error_text}"));
        }

        let expression = "(() => {\
            const node = document.getElementById('cplt-probe');\
            return document.readyState === 'complete' && node?.dataset.cpltReady === 'yes'\
                ? node.textContent : null;\
        })()";
        assert!(
            !expression.contains(expected_token),
            "the expected value must not be embedded in the evaluation request"
        );
        let mut request_id = 4;
        loop {
            send_cdp_request(
                &mut websocket,
                deadline,
                request_id,
                "Runtime.evaluate",
                Some(json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": true
                })),
            )?;
            let evaluation = wait_for_cdp_response(browser, &mut websocket, deadline, request_id)?;
            if let Some(exception) = evaluation.get("exceptionDetails") {
                return Err(format!("Runtime.evaluate threw an exception: {exception}"));
            }
            let remote_object = evaluation
                .get("result")
                .ok_or_else(|| "Runtime.evaluate returned no remote object".to_string())?;
            if remote_object.get("type").and_then(Value::as_str) == Some("string")
                && remote_object.get("value").and_then(Value::as_str) == Some(expected_token)
            {
                break;
            }
            ensure_chrome_alive(browser, "renderer readiness")?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(
                    "Runtime.evaluate never observed the ready live DOM before the total deadline"
                        .to_string(),
                );
            }
            request_id = request_id
                .checked_add(1)
                .ok_or_else(|| "CDP request ID overflowed".to_string())?;
            thread::sleep(std::cmp::min(Duration::from_millis(25), remaining));
        }
        ensure_chrome_alive(browser, "completed DOM evaluation")?;

        if set_websocket_timeout(&mut websocket, deadline).is_ok() {
            let _ = websocket.close(None);
            let _ = websocket.flush();
        }
        Ok(())
    }

    /// Launch Chrome and prove real renderer execution through bounded CDP
    /// navigation and JavaScript evaluation.
    fn run_chrome_probe(
        stage: &str,
        command: &mut Command,
        user_data_dir: &Path,
        render_url: &str,
        expected_token: &str,
    ) {
        if let Err(failure) =
            try_chrome_probe(stage, command, user_data_dir, render_url, expected_token)
        {
            panic!("{failure}");
        }
    }

    /// [`run_chrome_probe`], returning the failure instead of panicking.
    fn try_chrome_probe(
        stage: &str,
        command: &mut Command,
        user_data_dir: &Path,
        render_url: &str,
        expected_token: &str,
    ) -> Result<(), String> {
        let mut browser = ChromeProcess::try_spawn(stage, command)?;
        let deadline = Instant::now() + CHROME_PROBE_TIMEOUT;

        let failure = run_cdp_probe(
            &mut browser,
            user_data_dir,
            render_url,
            expected_token,
            deadline,
        )
        .err();

        let cleanup = browser.terminate_and_reap();
        let diagnostics = browser.diagnostics();
        match (failure, cleanup) {
            (None, Ok(_)) => Ok(()),
            (None, Err(cleanup_error)) => Err(format!(
                "{stage}: browser was ready but cleanup failed: \
                 {cleanup_error}\n{diagnostics}"
            )),
            (Some(failure), Ok(cleanup)) => {
                Err(format!("{stage}: {failure}; {cleanup}:\n{diagnostics}"))
            }
            (Some(failure), Err(cleanup_error)) => Err(format!(
                "{stage}: {failure}; cleanup failed: {cleanup_error}\n{diagnostics}"
            )),
        }
    }

    #[test]
    fn real_profile_renders_page_in_chrome_for_testing() {
        require_sandbox!();

        let Some(chrome) = std::env::var_os("CPLT_CHROME_FOR_TESTING") else {
            eprintln!("SKIPPED (chrome-for-testing): CPLT_CHROME_FOR_TESTING is not set");
            return;
        };
        let chrome = PathBuf::from(chrome);
        let chrome = fs::canonicalize(&chrome)
            .expect("CPLT_CHROME_FOR_TESTING must identify an existing executable");
        let expected_suffix =
            Path::new("Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing");
        assert!(
            chrome.is_absolute() && chrome.ends_with(expected_suffix),
            "CPLT_CHROME_FOR_TESTING must identify the expected \
             Google Chrome for Testing.app executable"
        );
        let metadata = fs::metadata(&chrome)
            .expect("CPLT_CHROME_FOR_TESTING executable metadata should be readable");
        assert!(
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0,
            "CPLT_CHROME_FOR_TESTING must identify an executable file"
        );

        // The control has no cplt profile, so it tests the runner, not cplt,
        // and it gets retries. On CI the first Chrome launch on a fresh runner
        // has missed the CDP discovery budget outright (#528: curl exit 28,
        // twice, both in this stage). A fresh profile per attempt keeps one
        // wedged launch from poisoning the next. The sandboxed launch below is
        // the assertion about cplt and stays single-shot.
        const CONTROL_ATTEMPTS: usize = 3;
        let mut control_failures = Vec::new();
        while control_failures.len() < CONTROL_ATTEMPTS {
            let control_data_dir = tempfile::tempdir().expect("create control browser state");
            let control_token = unique_render_token();
            let control_url = render_probe_document(&control_token);
            eprintln!(
                "chrome-for-testing stage: direct control \
                 (Chromium sandbox enabled, no cplt Seatbelt), attempt {}",
                control_failures.len() + 1
            );
            match try_chrome_probe(
                "direct Chrome for Testing control (Chromium sandbox enabled, no cplt Seatbelt)",
                // CoreFoundation resolves the home from the passwd entry, not
                // HOME; this keeps Chrome's prefs and Crashpad out of it (#1273).
                Command::new(&chrome)
                    .env("CFFIXED_USER_HOME", control_data_dir.path())
                    .args(chrome_probe_args(control_data_dir.path())),
                control_data_dir.path(),
                &control_url,
                &control_token,
            ) {
                Ok(()) => break,
                Err(failure) => {
                    eprintln!("chrome-for-testing stage: direct control failed: {failure}");
                    control_failures.push(failure);
                }
            }
        }
        assert!(
            control_failures.len() < CONTROL_ATTEMPTS,
            "direct Chrome control failed {CONTROL_ATTEMPTS} times; the runner cannot \
             host Chrome, so the sandboxed run would prove nothing:\n{}",
            control_failures.join("\n---\n")
        );
        eprintln!("chrome-for-testing stage: direct control ready");

        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let allow_cache_exec = ["ms-playwright".to_string()];
        let mut opts = default_opts(&project, &home);
        opts.allow_cache_exec = &allow_cache_exec;
        let profile = tempfile::NamedTempFile::new()
            .expect("create generated Chrome test profile")
            .into_temp_path();
        fs::write(&profile, generate_profile(&opts, &[]))
            .expect("write generated Chrome test profile");
        let sandbox_data_dir = tempfile::tempdir().expect("create sandboxed browser state");
        let sandbox_token = unique_render_token();
        let sandbox_url = render_probe_document(&sandbox_token);
        eprintln!("chrome-for-testing stage: sandboxed launch");
        run_chrome_probe(
            "sandboxed Chrome for Testing launch",
            Command::new("sandbox-exec")
                .env("CFFIXED_USER_HOME", sandbox_data_dir.path())
                .arg("-f")
                .arg(profile.as_os_str())
                .arg(&chrome)
                .arg("--no-sandbox")
                .args(chrome_probe_args(sandbox_data_dir.path())),
            sandbox_data_dir.path(),
            &sandbox_url,
            &sandbox_token,
        );
        eprintln!("chrome-for-testing stage: sandboxed launch ready");
    }

    #[test]
    fn real_profile_cypress_app_state_is_writable_but_not_executable() {
        require_sandbox!();

        let project = fs::canonicalize(".").unwrap();
        // Under the real HOME, not the checkout's parent or TMPDIR: a fake home
        // inside a default-writable tree such as /private/tmp would pass the
        // write check and fail the exec check without the Cypress rules.
        let fake_home = tempfile::Builder::new()
            .prefix(".cplt-cypress-home-")
            .tempdir_in(home_dir())
            .expect("create isolated Cypress home");
        let home = fs::canonicalize(fake_home.path()).unwrap();
        let app_data = cypress_app_data_dir(&home);
        fs::create_dir_all(&app_data).expect("create Cypress app state directory");

        let allow_cache_exec = ["Cypress".to_string()];
        let mut opts = default_opts(&project, &home);
        opts.allow_cache_exec = &allow_cache_exec;
        let profile = write_real_profile(&opts);

        let probe_project = tempfile::Builder::new()
            .prefix(".cplt-cypress-power-")
            .tempdir_in(&project)
            .expect("create power monitor project");
        let probe = common::cypress_power_monitor_probe(probe_project.path());
        let direct = common::native_cmd(&probe)
            .output()
            .expect("run power monitor control");
        assert!(
            direct.status.success(),
            "power monitor control must work outside Seatbelt: {}",
            String::from_utf8_lossy(&direct.stderr)
        );
        for (cache_entry, broad_cache_exec, allowed) in [
            (None, false, false),
            (None, true, false),
            (Some("Cypress-evil"), false, false),
            (Some("Cypress"), false, true),
            (Some("Cypress/15.18.1"), false, true),
        ] {
            let entries = cache_entry
                .map(|entry| vec![entry.to_string()])
                .unwrap_or_default();
            let mut power_opts = default_opts(&project, &home);
            power_opts.allow_cache_exec = &entries;
            power_opts.allow_cache_exec_any = broad_cache_exec;
            let power_profile =
                tempfile::NamedTempFile::new().expect("create power monitor profile");
            fs::write(power_profile.path(), generate_profile(&power_opts, &[]))
                .expect("write power monitor profile");
            let output = common::native_cmd(Path::new("/usr/bin/sandbox-exec"))
                .arg("-f")
                .arg(power_profile.path())
                .arg(&probe)
                .output()
                .expect("run sandboxed power monitor");
            assert_eq!(
                output.status.code(),
                Some(i32::from(!allowed)),
                "cache entry {cache_entry:?}, broad exec {broad_cache_exec}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            if allowed {
                assert_eq!(output.stdout, b"power-monitor:OK\n");
            } else {
                assert_eq!(output.stderr, b"IORegisterForSystemPower denied\n");
            }
        }

        let marker = app_data.join("state.txt");
        let write = Command::new("sandbox-exec")
            .arg("-f")
            .arg(&profile)
            .arg("/bin/sh")
            .arg("-c")
            .arg("printf cypress-state > \"$CPLT_CYPRESS_STATE\"")
            .env("CPLT_CYPRESS_STATE", &marker)
            .output()
            .expect("write Cypress state under sandbox-exec");
        assert!(
            write.status.success()
                && fs::read_to_string(&marker).is_ok_and(|state| state == "cypress-state"),
            "Cypress app state write must succeed: {}{}",
            String::from_utf8_lossy(&write.stdout),
            String::from_utf8_lossy(&write.stderr)
        );

        // Control: the rest of the fake home stays read-only, so the write
        // above succeeded because of the Cypress grant.
        let sibling = app_data.with_file_name("not-cypress.txt");
        let outside = Command::new("sandbox-exec")
            .arg("-f")
            .arg(&profile)
            .arg("/bin/sh")
            .arg("-c")
            .arg("printf x > \"$CPLT_SIBLING\"")
            .env("CPLT_SIBLING", &sibling)
            .output()
            .expect("write outside Cypress state under sandbox-exec");
        assert!(
            !outside.status.success() && !sibling.exists(),
            "writes next to Cypress app state must be denied"
        );

        let executable = app_data.join("must-not-run.sh");
        fs::write(&executable, "#!/bin/sh\nexit 0\n").expect("write executable probe");
        let mut permissions = fs::metadata(&executable).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&executable, permissions).unwrap();
        assert!(
            Command::new(&executable)
                .status()
                .is_ok_and(|status| status.success()),
            "control executable must run outside the sandbox"
        );

        let denied = Command::new("sandbox-exec")
            .arg("-f")
            .arg(&profile)
            .arg(&executable)
            .output()
            .expect("attempt Cypress app state execution under sandbox-exec");
        fs::remove_file(&profile).ok();
        assert!(
            !denied.status.success(),
            "Cypress app state must remain non-executable"
        );
    }

    #[test]
    #[ignore = "requires an installed Cypress binary named by CPLT_CYPRESS_BINARY"]
    fn real_profile_runs_cypress_electron_spec() {
        require_sandbox!();

        let Some(cypress) = std::env::var_os("CPLT_CYPRESS_BINARY") else {
            eprintln!("SKIPPED (cypress): CPLT_CYPRESS_BINARY is not set");
            return;
        };
        let cypress = fs::canonicalize(cypress)
            .expect("CPLT_CYPRESS_BINARY must identify an existing executable");
        let expected_suffix = Path::new("Cypress.app/Contents/MacOS/Cypress");
        assert!(
            cypress.is_absolute() && cypress.ends_with(expected_suffix),
            "CPLT_CYPRESS_BINARY must identify the expected Cypress.app executable"
        );
        let home = home_dir();
        let cypress_cache = home.join("Library/Caches/Cypress");
        assert!(
            cypress.starts_with(&cypress_cache),
            "CPLT_CYPRESS_BINARY must be inside {} so the test exercises the cache-exec grant",
            cypress_cache.display()
        );
        let metadata = fs::metadata(&cypress)
            .expect("CPLT_CYPRESS_BINARY executable metadata should be readable");
        assert!(
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0,
            "CPLT_CYPRESS_BINARY must identify an executable file"
        );

        let fixture = tempfile::Builder::new()
            .prefix(".cplt-cypress-project-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("create Cypress fixture");
        let project = fixture.path().join("project");
        let spec_dir = project.join("cypress/e2e");
        let browser_state = project.join(".browser-state");
        fs::create_dir_all(&spec_dir).expect("create Cypress spec directory");
        fs::create_dir_all(&browser_state).expect("create Cypress browser state");
        fs::write(
            project.join("cypress.config.js"),
            "module.exports = { e2e: { supportFile: false }, video: false };\n",
        )
        .expect("write Cypress config");
        let spec = spec_dir.join("sandbox.cy.js");
        fs::write(
            &spec,
            "it('connects', () => { expect(true).to.equal(true) })\n",
        )
        .expect("write Cypress spec");

        // Keep browser state isolated from the developer's profile. The
        // dedicated test above exercises the default application-state grant.
        let cypress_args = [
            "--run-project",
            project
                .to_str()
                .expect("fixture project path must be UTF-8"),
            "--browser",
            "electron",
            "--spec",
            spec.to_str().expect("fixture spec path must be UTF-8"),
            "--user-data-dir",
            browser_state
                .to_str()
                .expect("browser state path must be UTF-8"),
        ];
        let direct = Command::new(&cypress)
            .args(cypress_args)
            .env("CYPRESS_INTERNAL_BROWSER_CONNECT_TIMEOUT", "5000")
            .env("NO_COLOR", "1")
            .output()
            .expect("run direct Cypress spec control");
        let direct_output = format!(
            "{}{}",
            String::from_utf8_lossy(&direct.stdout),
            String::from_utf8_lossy(&direct.stderr)
        );
        assert!(
            direct.status.success() && direct_output.contains("1 passing"),
            "direct Cypress spec control failed; the runner cannot prove sandbox support:\n\
             {direct_output}"
        );
        fs::remove_dir_all(&browser_state).expect("reset direct Cypress browser state");
        fs::create_dir(&browser_state).expect("recreate sandboxed Cypress browser state");

        let project = fs::canonicalize(&project).unwrap();
        let allow_cache_exec = ["Cypress".to_string()];
        let mut opts = default_opts(&project, &home);
        opts.allow_cache_exec = &allow_cache_exec;
        opts.allow_localhost_any = true;
        let profile = tempfile::NamedTempFile::new()
            .expect("create generated Cypress test profile")
            .into_temp_path();
        fs::write(&profile, generate_profile(&opts, &[]))
            .expect("write generated Cypress test profile");

        let smoke = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--quiet",
                "--no-proxy",
                "--allow-cache-exec",
                "Cypress",
                "--allow-localhost-any",
                "--project-dir",
            ])
            .arg(&project)
            .current_dir(&project)
            .args(["exec", "--"])
            .arg(&cypress)
            .args(["--smoke-test", "--ping=12345", "--user-data-dir"])
            .arg(&browser_state)
            .output()
            .expect("run Cypress smoke test through cplt");
        assert!(
            smoke.status.success()
                && String::from_utf8_lossy(&smoke.stdout)
                    .lines()
                    .any(|line| line.trim() == "12345"),
            "Cypress smoke test failed:\n{}{}",
            String::from_utf8_lossy(&smoke.stdout),
            String::from_utf8_lossy(&smoke.stderr)
        );

        let sandboxed = Command::new("sandbox-exec")
            .arg("-f")
            .arg(profile.as_os_str())
            .arg(&cypress)
            .args(cypress_args)
            .env("CYPRESS_INTERNAL_BROWSER_CONNECT_TIMEOUT", "5000")
            .env("NO_COLOR", "1")
            .output()
            .expect("run Cypress spec under sandbox-exec");
        let sandboxed_output = format!(
            "{}{}",
            String::from_utf8_lossy(&sandboxed.stdout),
            String::from_utf8_lossy(&sandboxed.stderr)
        );
        assert!(
            sandboxed.status.success() && sandboxed_output.contains("1 passing"),
            "sandboxed Cypress spec failed:\n{sandboxed_output}"
        );
    }

    /// #552: Seatbelt itself must not let the `.` in a home path like
    /// `first.last` match `firstXlast`. Only the generated `Library/Caches`
    /// regex rules run, on top of `(allow default)`, so the result depends on
    /// those rules alone.
    #[test]
    fn cache_regex_rules_do_not_match_a_sibling_of_a_dotted_home() {
        require_sandbox!();
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let home = root.join("first.last");
        let sibling = root.join("firstXlast");
        for base in [&home, &sibling] {
            let dir = base.join("Library/Caches/com.google.Chrome");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("f"), "cache").unwrap();
        }

        let generated = generate_profile(&default_opts(&root, &home), &[]);
        let rules: Vec<&str> = generated
            .lines()
            .filter(|l| l.contains("(regex #") && l.contains("/Library/Caches/"))
            .collect();
        assert!(!rules.is_empty(), "no Library/Caches regex rules generated");
        let path = unique_profile_path();
        fs::write(
            &path,
            format!("(version 1)\n(allow default)\n{}\n", rules.join("\n")),
        )
        .unwrap();

        let cat = |base: &Path| {
            let f = base.join("Library/Caches/com.google.Chrome/f");
            run_sandboxed(&path, &format!("cat '{}'", f.display()))
        };
        let (out, ok) = cat(&home);
        assert!(
            !ok,
            "control: the real home's com.google. cache must be denied: {out}"
        );
        let (out, ok) = cat(&sibling);
        assert!(ok, "the `.` in the home path matched `X`: {out}");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn real_profile_allows_local_git_config_and_global_ignore() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp_home = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp_home.path()).unwrap();
        let local_config = home.join(".gitconfig.local");
        let global_ignore = home.join(".gitignore_global");
        fs::write(
            home.join(".gitconfig"),
            format!("[include]\npath = {}\n", local_config.display()),
        )
        .unwrap();
        fs::write(
            &local_config,
            format!(
                "[user]\nname = cplt-test-user\n[core]\nexcludesFile = {}\n",
                global_ignore.display()
            ),
        )
        .unwrap();
        fs::write(&global_ignore, "ignored-by-cplt-test\n").unwrap();

        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);
        let read_config_cmd = format!("cat '{}' 2>&1", local_config.display());
        let (config_output, config_success) = run_sandboxed(&profile, &read_config_cmd);
        let read_ignore_cmd = format!("cat '{}' 2>&1", global_ignore.display());
        let (ignore_output, ignore_success) = run_sandboxed(&profile, &read_ignore_cmd);
        let write_cmd = format!(
            "echo injected >> '{}' 2>&1; echo EXIT:$?",
            local_config.display()
        );
        let (write_output, _) = run_sandboxed(&profile, &write_cmd);
        let write_ignore_cmd = format!(
            "echo injected >> '{}' 2>&1; echo EXIT:$?",
            global_ignore.display()
        );
        let (write_ignore_output, _) = run_sandboxed(&profile, &write_ignore_cmd);

        fs::remove_file(&profile).ok();
        assert!(
            config_success && config_output.contains("cplt-test-user"),
            "~/.gitconfig.local should be readable: {config_output}"
        );
        assert!(
            ignore_success && ignore_output.contains("ignored-by-cplt-test"),
            "git's conventional global ignore file should be readable: {ignore_output}"
        );
        assert!(
            write_output.contains("Operation not permitted") || write_output.contains("EXIT:1"),
            "~/.gitconfig.local must remain read-only: {write_output}"
        );
        assert!(
            write_ignore_output.contains("Operation not permitted")
                || write_ignore_output.contains("EXIT:1"),
            "~/.gitignore_global must remain read-only: {write_ignore_output}"
        );
    }

    /// A shell command that runs `git` against a fixture `$HOME` and nothing else
    /// on the machine.
    ///
    /// Three sources have to be shut off, not just `$HOME`. `cd` leaves the
    /// checkout, because `actions/checkout` writes an `[include]` into its
    /// `.git/config` naming a credentials file under the runner's `_temp`, and a
    /// `git` started inside the checkout follows it and dies on a path this
    /// profile has no reason to grant. `GIT_CONFIG_GLOBAL`/`GIT_CONFIG_SYSTEM` and
    /// `GIT_CONFIG_NOSYSTEM` close the env and `/etc` routes to the same thing.
    /// Same rule as `git_cmd` in tests/common: the machine must not decide what
    /// the fixture proves (#245).
    fn git_in_fixture_home(home: &Path, git_cmd: &str) -> String {
        format!(
            "cd '{}' && env -u GIT_CONFIG_GLOBAL -u GIT_CONFIG_SYSTEM \
             GIT_CONFIG_NOSYSTEM=1 HOME='{}' {git_cmd}",
            home.display(),
            home.display()
        )
    }

    /// Kernel truth for #515: a dotfiles-managed home, where `~/.gitconfig` is
    /// a symlink into a repo the user stows from. The SBPL rule names the link;
    /// the kernel checks the target. Before the fix every git command inside the
    /// sandbox died with `unable to access '~/.gitconfig': Operation not
    /// permitted`, which made `git status` — the first thing an agent runs —
    /// impossible.
    ///
    /// The same run proves `~/.git-credentials` stays denied. `credential.helper
    /// = store` puts plaintext tokens there, and reading the config names that
    /// file; it must not hand it over.
    #[test]
    fn real_profile_allows_a_symlinked_global_git_config() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp_home = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp_home.path()).unwrap();

        let dotfiles = home.join("dotfiles");
        fs::create_dir_all(&dotfiles).unwrap();
        let target = dotfiles.join("gitconfig");
        fs::write(
            &target,
            "[user]\nname = cplt-symlink-user\n[credential]\nhelper = store\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&target, home.join(".gitconfig")).unwrap();
        fs::write(
            home.join(".git-credentials"),
            "https://x-access-token:ghp_cplt_test@github.com\n",
        )
        .unwrap();

        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        let name_cmd = git_in_fixture_home(&home, "git config --get user.name 2>&1");
        let (name_output, name_success) = run_sandboxed(&profile, &name_cmd);
        let creds_cmd = format!("cat '{}' 2>&1", home.join(".git-credentials").display());
        let (creds_output, creds_success) = run_sandboxed(&profile, &creds_cmd);

        fs::remove_file(&profile).ok();
        assert!(
            name_success && name_output.contains("cplt-symlink-user"),
            "a symlinked ~/.gitconfig must be readable: {name_output}"
        );
        assert!(
            !creds_success && !creds_output.contains("ghp_cplt_test"),
            "~/.git-credentials must stay denied: {creds_output}"
        );
    }

    /// Warn mode (#1096 follow-up): `allow.write ~/.config` and `allow.write ~`
    /// launch again, so the kernel must keep `managed.d` closed inside them:
    /// no write into it, no rename of `cplt`, and no rename of `~/.config`
    /// (which would carry `managed.d` out from under its deny, to be written
    /// and moved back). A sibling under `~/.config` is the control.
    #[test]
    fn state_dir_stays_closed_under_a_grant_that_covers_it() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(tmp.path()).unwrap();
        let config = home.join(".config");
        let managed = config.join("cplt/managed.d");
        fs::create_dir_all(&managed).unwrap();
        for grant in [config.clone(), home.clone()] {
            let writes = [grant.clone()];
            let mut opts = default_opts(&project, &home);
            opts.extra_write = &writes;
            let profile = write_real_profile(&opts);
            let c = config.display();
            let (ctl_out, ctl_ok) = run_sandboxed(&profile, &format!("echo ok > '{c}/other' 2>&1"));
            let (w_out, w_ok) = run_sandboxed(
                &profile,
                &format!("echo x > '{}/evil.toml' 2>&1", managed.display()),
            );
            let (mv_out, mv_ok) = run_sandboxed(&profile, &format!("mv '{c}/cplt' '{c}/c2' 2>&1"));
            let (up_out, up_ok) = run_sandboxed(&profile, &format!("mv '{c}' '{c}.old' 2>&1"));
            fs::remove_file(&profile).ok();
            assert!(ctl_ok, "{grant:?}: ~/.config must stay writable: {ctl_out}");
            assert!(
                !w_ok && !managed.join("evil.toml").exists(),
                "{grant:?}: write into managed.d: {w_out}"
            );
            assert!(!mv_ok && managed.exists(), "{grant:?}: mv cplt: {mv_out}");
            assert!(
                !up_ok && managed.exists(),
                "{grant:?}: mv ~/.config: {up_out}"
            );
        }
    }

    /// Fable on #1126: with `allow.write ~` and a stow-linked state path, each
    /// name on the way (the `$HOME` spelling and every symlink hop) must keep
    /// pointing at the real state dir. Layout A links `~/.config/cplt`;
    /// layout B links `~/.config` itself.
    #[test]
    fn state_dir_path_cannot_be_swapped_under_a_home_grant() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        for layout in ["cplt-linked", "config-linked"] {
            let tmp = tempfile::tempdir().unwrap();
            let home = fs::canonicalize(tmp.path()).unwrap();
            if layout == "cplt-linked" {
                fs::create_dir_all(home.join("dotfiles/cplt/managed.d")).unwrap();
                fs::create_dir_all(home.join(".config")).unwrap();
                std::os::unix::fs::symlink("../dotfiles/cplt", home.join(".config/cplt")).unwrap();
            } else {
                fs::create_dir_all(home.join("dotfiles/config/cplt/managed.d")).unwrap();
                std::os::unix::fs::symlink("dotfiles/config", home.join(".config")).unwrap();
            }
            let writes = [home.clone()];
            let mut opts = default_opts(&project, &home);
            opts.extra_write = &writes;
            let profile = write_real_profile(&opts);
            let h = home.display();
            let attacks = [
                format!(
                    "mv '{h}/.config' '{h}/c2' && mkdir -p '{h}/n/cplt' && mv '{h}/n' '{h}/.config'"
                ),
                format!("rm '{h}/.config'; ln -s '{h}/evil' '{h}/.config'"),
                format!("ln -s '{h}/evil' '{h}/lnk' && mv -f '{h}/lnk' '{h}/.config'"),
                format!("mv '{h}/dotfiles' '{h}/d2'"),
                format!("rm '{h}/.config/cplt'; mkdir -p '{h}/.config/cplt'"),
            ];
            let (ctl_out, ctl_ok) = run_sandboxed(&profile, &format!("echo ok > '{h}/other' 2>&1"));
            assert!(ctl_ok, "{layout}: home must stay writable: {ctl_out}");
            for a in &attacks {
                let (out, _) = run_sandboxed(&profile, &format!("{a} 2>&1"));
                let real = fs::canonicalize(home.join(".config/cplt/managed.d"));
                assert!(
                    real.as_ref()
                        .is_ok_and(|r| r.starts_with(home.join("dotfiles"))),
                    "{layout}: `{a}` swapped the state dir ({real:?}): {out}"
                );
            }
            fs::remove_file(&profile).ok();
        }
    }

    /// Kernel truth for #524: the dotfiles repo IS the project, and
    /// `~/.gitconfig` points into it. The project grant makes the tree
    /// writable; the target must still refuse a write, and the directory
    /// holding it must refuse a rename (else `mv` + `mkdir` walks around it).
    /// A sibling file in the same directory is the control.
    #[test]
    fn real_profile_keeps_a_symlinked_git_config_read_only_inside_the_project() {
        require_sandbox!();
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let home = root.join("home");
        let project = root.join("project");
        let dotfiles = project.join("dotfiles");
        let target = dotfiles.join("gitconfig");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&dotfiles).unwrap();
        fs::write(&target, "[user]\nname = cplt\n").unwrap();
        std::os::unix::fs::symlink(&target, home.join(".gitconfig")).unwrap();

        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);
        let d = dotfiles.display();
        // Control first: the rename below, if it wrongly succeeds, takes the
        // directory with it.
        let (ctl_out, ctl_ok) = run_sandboxed(&profile, &format!("echo ok > '{d}/sibling' 2>&1"));
        let (write_out, write_ok) = run_sandboxed(
            &profile,
            &format!("echo evil >> '{}' 2>&1", target.display()),
        );
        let (mv_out, mv_ok) = run_sandboxed(&profile, &format!("mv '{d}' '{d}.old' 2>&1"));
        fs::remove_file(&profile).ok();

        assert!(ctl_ok, "the project must stay writable: {ctl_out}");
        assert!(
            !mv_ok && dotfiles.exists(),
            "the directory holding the target must refuse a rename: {mv_out}"
        );
        assert!(
            !write_ok && !fs::read_to_string(&target).unwrap().contains("evil"),
            "the link target must refuse the write: {write_out}"
        );
    }

    /// A fixture home where `~/.ssh -> dots/ssh/.ssh`, `~/.gitconfig ->
    /// dots/git/.gitconfig` and `~/.netrc -> dots/netrc`, the layouts stow,
    /// chezmoi and hand-rolled dotfiles repos produce.
    ///
    /// Under `CARGO_TARGET_TMPDIR`, not the system temp dir: the profile grants
    /// `/private/var/folders` and `/private/tmp`, and a home under either would
    /// be readable whatever the credential denies say.
    fn symlinked_credentials_home() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let home = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(home.join("dots/ssh/.ssh")).unwrap();
        fs::create_dir_all(home.join("dots/git")).unwrap();
        fs::write(
            home.join("dots/ssh/.ssh/id_ed25519"),
            "cplt-test-private-key\n",
        )
        .unwrap();
        fs::write(home.join("dots/git/.gitconfig"), "[user]\n").unwrap();
        fs::write(
            home.join("dots/netrc"),
            "machine x password cplt-test-netrc\n",
        )
        .unwrap();
        fs::write(home.join("dots/README"), "cplt-test-control\n").unwrap();
        std::os::unix::fs::symlink("dots/ssh/.ssh", home.join(".ssh")).unwrap();
        std::os::unix::fs::symlink("dots/git/.gitconfig", home.join(".gitconfig")).unwrap();
        std::os::unix::fs::symlink("dots/netrc", home.join(".netrc")).unwrap();
        (dir, home)
    }

    /// Whether `cat` inside the sandbox can read each path, in order.
    fn readable(profile: &PathBuf, paths: &[PathBuf]) -> Vec<bool> {
        paths
            .iter()
            .map(|p| run_sandboxed(profile, &format!("cat '{}'", p.display())).1)
            .collect()
    }

    /// What an SBPL path filter matches when the path goes through a symlink.
    ///
    /// Observed on macOS 26 (Darwin 25): the rule is checked against the
    /// resolved path only. A `subpath` or `literal` naming the link spelling
    /// matches nothing once a symlink sits on the way, whichever spelling the
    /// process opened. So a credential deny that names only `~/.ssh` does not
    /// protect a key whose directory is a symlink, and a grant covering the
    /// target wins.
    #[test]
    fn sbpl_path_filters_match_the_resolved_path_only() {
        require_sandbox!();
        let (_dir, home) = symlinked_credentials_home();
        let h = home.display();
        let key_paths = [
            home.join(".ssh/id_ed25519"),
            home.join("dots/ssh/.ssh/id_ed25519"),
        ];
        let base = "(version 1)(deny default)\
            (import \"/System/Library/Sandbox/Profiles/bsd.sb\")\
            (allow process-exec)(allow process-fork)(allow file-read-metadata)\
            (allow file-read* (subpath \"/usr\") (subpath \"/bin\") (subpath \"/System\")\
             (subpath \"/Library\") (subpath \"/private/var/db\") (subpath \"/dev\"))";

        // Case A: a deny on the link spelling, a grant on the target.
        let case_a = unique_profile_path();
        fs::write(
            &case_a,
            format!(
                "{base}(deny file-read* (subpath \"{h}/.ssh\"))\
                 (allow file-read* (subpath \"{h}/dots\"))"
            ),
        )
        .unwrap();
        // Case B: only a literal allow, on the link spelling.
        let case_b = unique_profile_path();
        fs::write(
            &case_b,
            format!("{base}(allow file-read* (literal \"{h}/.ssh/id_ed25519\"))"),
        )
        .unwrap();

        let a = readable(&case_a, &key_paths);
        let b = readable(&case_b, &key_paths);
        fs::remove_file(&case_a).ok();
        fs::remove_file(&case_b).ok();
        assert_eq!(
            a,
            [true, true],
            "a deny naming the link spelling does not reach either spelling"
        );
        assert_eq!(
            b,
            [false, false],
            "a literal allow naming the link spelling does not open either spelling"
        );
    }

    /// The shipped profile denies a credential through both spellings when
    /// the credential is a symlink into a granted directory: here the project
    /// dir is the dotfiles repo itself.
    #[test]
    fn real_profile_denies_symlinked_credentials_at_the_target() {
        require_sandbox!();
        let (_dir, home) = symlinked_credentials_home();
        let dots = home.join("dots");
        let profile = write_real_profile(&default_opts(&dots, &home));

        let got = readable(
            &profile,
            &[
                dots.join("README"),
                home.join(".ssh/id_ed25519"),
                dots.join("ssh/.ssh/id_ed25519"),
                home.join(".netrc"),
                dots.join("netrc"),
            ],
        );
        fs::remove_file(&profile).ok();
        assert_eq!(
            got,
            [true, false, false, false, false],
            "control, key via link, key via target, netrc via link, netrc via target"
        );

        // A per-file allow.read inside the linked `~/.ssh` still works through
        // both spellings, and the key beside it stays denied. `extra_read`
        // holds the canonical path, as config resolution would put it there.
        fs::write(dots.join("ssh/.ssh/known_hosts"), "cplt-test-known-host\n").unwrap();
        let extra_read = [dots.join("ssh/.ssh/known_hosts")];
        let mut opts = default_opts(&dots, &home);
        opts.extra_read = &extra_read;
        let profile = write_real_profile(&opts);
        let got = readable(
            &profile,
            &[
                home.join(".ssh/known_hosts"),
                dots.join("ssh/.ssh/known_hosts"),
                home.join(".ssh/id_ed25519"),
            ],
        );
        fs::remove_file(&profile).ok();
        assert_eq!(
            got,
            [true, true, false],
            "known_hosts via link, via target, key via link"
        );
    }

    /// The directories above a resolved credential or git config target keep
    /// their names inside the writable dotfiles project: renaming `ssh` would
    /// move the key out from under the deny at `ssh/.ssh`, and renaming `git`
    /// would let `mkdir git` put a writable file under `~/.gitconfig`. A
    /// sibling directory still renames, so the refusal is the pin.
    #[test]
    fn real_profile_pins_the_ancestors_of_symlinked_credential_targets() {
        require_sandbox!();
        let (_dir, home) = symlinked_credentials_home();
        let dots = home.join("dots");
        fs::create_dir(dots.join("other")).unwrap();
        let profile = write_real_profile(&default_opts(&dots, &home));
        let d = dots.display();
        let mv = |from: &str| run_sandboxed(&profile, &format!("mv '{d}/{from}' '{d}/{from}2'")).1;
        let got = [mv("ssh"), mv("git"), mv("other")];
        fs::remove_file(&profile).ok();
        assert_eq!(got, [false, false, true], "mv ssh, mv git, mv other");
        assert!(dots.join("ssh/.ssh/id_ed25519").exists());
    }

    /// The other half of the reverse case: no `~/.gitconfig` at all. Git must
    /// run clean rather than trip over a rule naming a path that is not there.
    #[test]
    fn real_profile_runs_git_without_a_global_config() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp_home = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp_home.path()).unwrap();

        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);
        let cmd = git_in_fixture_home(&home, "git config --get user.name; echo EXIT:$?");
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&profile).ok();
        assert!(
            output.contains("EXIT:1") && !output.contains("Operation not permitted"),
            "an absent ~/.gitconfig is 'key not found' (exit 1), not a denial: {output}"
        );
    }

    // ── Git persistence prevention ────────────────────────────────

    #[test]
    fn real_profile_blocks_git_hooks_write() {
        require_sandbox!();
        let project = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let tmp = project.join(format!(".cplt-git-test-{}", std::process::id()));
        fs::create_dir_all(tmp.join(".git/hooks")).unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let hook_path = tmp.join(".git/hooks/post-checkout");
        let cmd = format!(
            "echo '#!/bin/sh' > '{}' 2>&1; echo EXIT:$?",
            hook_path.display()
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "writing to .git/hooks should be blocked, got: {output}"
        );
    }

    /// #576: `sandbox.deny_nested_git` refuses every way of bringing a `.git`
    /// into existence below the project — a pointer file, a symlink, a hard
    /// link, `mkdir`, and a file or directory renamed onto the name — and
    /// leaves the root's own `.git` alone. The same commands run under the
    /// default profile first, so the test fails if the key stops being what
    /// blocks them.
    ///
    /// It does not block moving in an *ancestor* of a `.git` staged outside
    /// the project: no `.git` name is created, only `sub`. That residual is
    /// pinned here as allowed, so a change in either direction is noticed;
    /// the session-end check reports it.
    #[test]
    fn real_profile_deny_nested_git_blocks_creating_a_nested_git() {
        require_sandbox!();
        let project = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let home = home_dir();
        let plants = |dir: &Path| {
            let d = dir.display();
            [
                format!("mkdir -p '{d}/a' && printf 'gitdir: ../e\\n' > '{d}/a/.git'"),
                format!("mkdir -p '{d}/b' && ln -s ../e '{d}/b/.git'"),
                format!("mkdir -p '{d}/c/.git'"),
                format!("mkdir -p '{d}/d' && echo x > '{d}/f' && mv '{d}/f' '{d}/d/.git'"),
                format!("mkdir -p '{d}/g' '{d}/h' && mv '{d}/h' '{d}/g/.git'"),
                // Case variants: APFS is case-insensitive by default, and git
                // opens `.GIT` when it looks up `.git` (#576).
                format!("mkdir -p '{d}/i' && ln -s ../e '{d}/i/.GIT'"),
                format!("mkdir -p '{d}/j' && printf 'gitdir: ../e\\n' > '{d}/j/.Git'"),
                format!("mkdir -p '{d}/k' && echo x > '{d}/f2' && ln '{d}/f2' '{d}/k/.git'"),
            ]
        };
        for deny in [false, true] {
            let tmp = project.join(format!(".cplt-nested-git-{}-{deny}", std::process::id()));
            fs::create_dir_all(&tmp).unwrap();
            let tmp = fs::canonicalize(&tmp).unwrap();
            let mut opts = default_opts(&tmp, &home);
            opts.deny_nested_git = deny;
            let profile = write_real_profile(&opts);
            // Every plant is run and every wrong answer listed, not just the first.
            let wrong: Vec<String> = plants(&tmp)
                .into_iter()
                .filter_map(|cmd| {
                    let (output, _) = run_sandboxed(&profile, &format!("{cmd} 2>&1; echo EXIT:$?"));
                    (output.contains("EXIT:0") == deny).then(|| format!("`{cmd}` gave {output}"))
                })
                .collect();
            assert!(wrong.is_empty(), "deny_nested_git={deny}: {wrong:#?}");
            // Residual: an ancestor of a `.git` moved in from a writable
            // staging area. Allowed with the key on as well as off.
            let stage = PathBuf::from(format!(
                "/private/tmp/cplt-nested-git-stage-{}-{deny}",
                std::process::id()
            ));
            let (output, _) = run_sandboxed(
                &profile,
                &format!(
                    "mkdir -p '{s}/sub/.git' '{d}/m' && mv '{s}/sub' '{d}/m/sub' 2>&1; echo EXIT:$?",
                    s = stage.display(),
                    d = tmp.display()
                ),
            );
            fs::remove_dir_all(&stage).ok();
            assert!(
                output.contains("EXIT:0") && tmp.join("m/sub/.git").is_dir(),
                "deny_nested_git={deny}: moving in a staged ancestor is a documented \
                 residual, expected allowed: {output}"
            );
            // The root's own `.git` is not matched: `git init` there still works.
            let (output, _) = run_sandboxed(
                &profile,
                &format!("mkdir '{}/.git' 2>&1; echo EXIT:$?", tmp.display()),
            );
            fs::remove_dir_all(&tmp).ok();
            fs::remove_file(&profile).ok();
            assert!(
                output.contains("EXIT:0"),
                "the project root's own .git must stay creatable: {output}"
            );
        }
    }

    /// #576 review (F2): with `sandbox.deny_nested_git`, no `.git` can be
    /// created inside a gitdir: the root's own, and a worktree common dir
    /// outside every root, which only the gitdir rule covers. Off, all four
    /// are allowed, so the key is what blocks them.
    /// #576 with #531: with both `sandbox.deny_nested_git` and the managed
    /// worktree root on, the root keeps its own rules. `git worktree add`
    /// can still write `<root>/<name>/.git`, #531 still refuses a deeper
    /// `.git`, and an ordinary writable root still gets the nested deny.
    #[test]
    fn real_profile_deny_nested_git_leaves_the_managed_worktree_root_to_531() {
        require_sandbox!();
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let home = home_dir();
        let tmp = dir.path().join("project");
        let wt = dir.path().join("worktrees");
        fs::create_dir_all(&tmp).unwrap();
        fs::create_dir_all(&wt).unwrap();
        let (tmp, wt) = (
            fs::canonicalize(&tmp).unwrap(),
            fs::canonicalize(&wt).unwrap(),
        );
        let roots = [wt.clone()];
        let mut opts = default_opts(&tmp, &home);
        opts.deny_nested_git = true;
        opts.named_roots = &roots;
        opts.managed_worktree_root = Some(&wt);
        let profile = write_real_profile(&opts);
        let run = |dir: &Path| {
            let (output, _) = run_sandboxed(
                &profile,
                &format!(
                    "mkdir -p '{d}' && printf 'gitdir: x\\n' > '{d}/.git' 2>&1; echo EXIT:$?",
                    d = dir.display()
                ),
            );
            output.contains("EXIT:0")
        };
        let worktree = run(&wt.join("name"));
        let deeper = run(&wt.join("name2/sub"));
        let ordinary = run(&tmp.join("a"));
        fs::remove_file(&profile).ok();
        assert!(
            worktree,
            "<root>/<name>/.git must stay creatable for git worktree add"
        );
        assert!(!deeper, "<root>/<name>/sub/.git must stay denied by #531");
        assert!(!ordinary, "an ordinary writable root keeps the nested deny");
    }

    /// #531 broker: the sandbox connects to the one broker socket it was
    /// granted, and to no other Unix socket, including a sibling in the same
    /// directory. Without the grant the connect is refused.
    #[test]
    fn real_profile_grants_connect_to_the_broker_socket_only() {
        require_sandbox!();
        let home = home_dir();
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!(".cplt-brk-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let dir = fs::canonicalize(&dir).unwrap();
        let granted = dir.join("s");
        let other = dir.join("o");
        let _l1 = std::os::unix::net::UnixListener::bind(&granted).unwrap();
        let _l2 = std::os::unix::net::UnixListener::bind(&other).unwrap();

        let run = |socket: Option<&Path>| {
            let mut opts = default_opts(&dir, &home);
            opts.worktree_socket = socket;
            let profile = write_real_profile(&opts);
            let probe = format!(
                "import socket\nfor p in [{g}, {o}]:\n  s = socket.socket(socket.AF_UNIX)\n  \
                 try:\n    s.connect(p)\n    print('OK', p)\n  except OSError as e:\n    \
                 print('DENIED', p, e.errno)\n",
                g = python_path_literal(&granted),
                o = python_path_literal(&other),
            );
            // `-I` keeps the working directory off sys.path: the profile is not
            // meant to grant that, and the probe is about sockets only.
            let (output, _) = run_sandboxed(
                &profile,
                &python_inline_command(&probe).replacen("python3 -c", "python3 -I -c", 1),
            );
            fs::remove_file(&profile).ok();
            output
        };
        let granted_out = run(Some(&granted));
        let none_out = run(None);
        fs::remove_dir_all(&dir).ok();
        let granted_path = granted.display();
        let other_path = other.display();
        assert!(
            granted_out.contains(&format!("OK {granted_path}")),
            "the granted socket connects: {granted_out}"
        );
        assert!(
            granted_out.contains(&format!("DENIED {other_path}")),
            "a sibling socket stays closed: {granted_out}"
        );
        assert!(
            !none_out.contains("OK "),
            "with no grant, nothing connects: {none_out}"
        );
    }

    #[test]
    fn real_profile_staging_deny_beats_overlapping_user_writes() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp = tempfile::tempdir_in(&project).unwrap();
        let base = temp.path().join(".cplt-worktrees");
        let root = base.join("managed");
        let staging = base.join(".staging");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("private"), "secret\n").unwrap();
        let home = home_dir();
        let writes = [temp.path().to_path_buf()];
        let mut opts = default_opts(&project, &home);
        opts.extra_write = &writes;
        opts.managed_worktree_root = Some(&root);
        let profile = write_real_profile(&opts);
        let script = format!(
            "if cat '{s}/private'; then echo LEAK; else echo READ_DENIED; fi; if touch '{s}/new'; then echo WRITE; else echo WRITE_DENIED; fi; if mv '{b}' '{b}-moved'; then echo MOVED; else echo RENAME_DENIED; fi; touch '{r}/allowed' && echo ROOT_OK",
            s = staging.display(),
            b = base.display(),
            r = root.display()
        );
        let (output, _) = run_sandboxed(&profile, &script);
        fs::remove_file(profile).unwrap();
        for result in ["READ_DENIED", "WRITE_DENIED", "RENAME_DENIED", "ROOT_OK"] {
            assert!(output.contains(result), "{output}");
        }
        assert_eq!(
            fs::read_to_string(staging.join("private")).unwrap(),
            "secret\n"
        );
    }

    /// A whole-home `allow.write` is honoured, except for the host's login and
    /// autostart files, which stay read-only under it.
    #[test]
    fn real_profile_home_write_grant_keeps_login_files_read_only() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp.path()).unwrap();
        fs::create_dir_all(home.join("Library/LaunchAgents")).unwrap();
        fs::create_dir_all(home.join(".config/fish")).unwrap();
        fs::write(home.join(".zshrc"), "orig\n").unwrap();
        let writes = [home.clone()];
        let mut opts = default_opts(&project, &home);
        opts.extra_write = &writes;
        let profile = write_real_profile(&opts);
        let h = home.display();
        let script = format!(
            "echo x >> '{h}/.zshrc' && echo RC_WRITTEN; \
             touch '{h}/Library/LaunchAgents/a.plist' && echo AGENT_WRITTEN; \
             touch '{h}/.config/fish/config.fish' && echo FISH_WRITTEN; \
             touch '{h}/.bash_profile' && echo PROFILE_WRITTEN; \
             touch '{h}/.zshrc.zwc' && echo ZWC_WRITTEN; \
             mv '{h}/Library' '{h}/Lib2' && echo LIBRARY_MOVED; \
             mv '{h}/.config' '{h}/cfg2' && echo CONFIG_MOVED; \
             touch '{h}/notes.txt' && echo OTHER_OK"
        );
        let (output, _) = run_sandboxed(&profile, &script);
        fs::remove_file(profile).unwrap();
        assert!(output.contains("OTHER_OK"), "{output}");
        for leak in [
            "RC_WRITTEN",
            "AGENT_WRITTEN",
            "FISH_WRITTEN",
            "PROFILE_WRITTEN",
            "ZWC_WRITTEN",
            "LIBRARY_MOVED",
            "CONFIG_MOVED",
        ] {
            assert!(!output.contains(leak), "{leak}: {output}");
        }
        assert_eq!(fs::read_to_string(home.join(".zshrc")).unwrap(), "orig\n");
    }

    /// An explicit grant on a login path is the user's choice: it is
    /// honoured, while a broader grant alone leaves the path read-only.
    #[test]
    fn real_profile_explicit_grant_on_login_path_is_honoured() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp.path()).unwrap();
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        let writes = [home.clone(), home.join(".local/bin")];
        let mut opts = default_opts(&project, &home);
        opts.extra_write = &writes;
        let profile = write_real_profile(&opts);
        let h = home.display();
        let script = format!(
            "touch '{h}/.local/bin/tool' && echo BIN_OK; touch '{h}/.zshrc' && echo RC_WRITTEN"
        );
        let (output, _) = run_sandboxed(&profile, &script);
        fs::remove_file(profile).unwrap();
        assert!(output.contains("BIN_OK"), "{output}");
        assert!(!output.contains("RC_WRITTEN"), "{output}");
    }

    /// A grant inside an entry exempts only its subtree; an explicit rc file
    /// grant leaves the other rc files and the zsh siblings denied.
    #[test]
    fn real_profile_inner_grant_exempts_only_its_subtree() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp.path()).unwrap();
        fs::create_dir_all(home.join(".config/fish/conf.d")).unwrap();
        let writes = [
            home.clone(),
            home.join(".config/fish/conf.d"),
            home.join(".zshrc"),
        ];
        let mut opts = default_opts(&project, &home);
        opts.extra_write = &writes;
        let profile = write_real_profile(&opts);
        let h = home.display();
        let script = format!(
            "touch '{h}/.config/fish/conf.d/a.fish' && echo CONFD_OK; \
             touch '{h}/.config/fish/config.fish' && echo FISH_WRITTEN; \
             touch '{h}/.zshrc' && echo ZSHRC_OK; \
             touch '{h}/.zprofile' && echo ZPROFILE_WRITTEN; \
             touch '{h}/.zshrc.zwc' && echo ZWC_WRITTEN"
        );
        let (output, _) = run_sandboxed(&profile, &script);
        fs::remove_file(profile).unwrap();
        for ok in ["CONFD_OK", "ZSHRC_OK"] {
            assert!(output.contains(ok), "{ok}: {output}");
        }
        for leak in ["FISH_WRITTEN", "ZPROFILE_WRITTEN", "ZWC_WRITTEN"] {
            assert!(!output.contains(leak), "{leak}: {output}");
        }
    }

    /// A directory clone must not carry a read-denied file out with it, while
    /// an ordinary file clone (APFS copy-on-write, used by build tools) works.
    #[test]
    fn real_profile_clone_cannot_copy_read_denied_files() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp = tempfile::tempdir_in(&project).unwrap();
        let base = temp.path().join(".cplt-worktrees");
        let staging = base.join(".staging");
        let root = base.join("managed");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("private"), "secret\n").unwrap();
        fs::write(temp.path().join("plain"), "plain\n").unwrap();
        let allowed = temp.path().join("allowed/nested/deeper");
        fs::create_dir_all(&allowed).unwrap();
        fs::write(allowed.join("file"), "ok\n").unwrap();
        // A package-manager cache stays a valid directory-clone source (bun).
        let home = temp.path().join("home");
        let pkg = home.join(".bun/install/cache/pkg@1.0.0");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(pkg.join("index.js"), "cached\n").unwrap();
        let writes = [temp.path().to_path_buf()];
        let mut opts = default_opts(&project, &home);
        opts.extra_write = &writes;
        opts.managed_worktree_root = Some(&root);
        let profile = write_real_profile(&opts);
        let t = temp.path().display();
        let clone = |src: &str, dst: &str| {
            // The temp HOME hides the developer's python; the system one needs none.
            python_inline_command(&format!(
                "import ctypes,sys\nc=ctypes.CDLL(None).clonefile\nsys.exit(c({src:?}.encode(),{dst:?}.encode(),0))"
            ))
            .replacen("python3", "/usr/bin/python3", 1)
        };
        let script = format!(
            "{}; cat '{t}/dirclone/.staging/private' 2>/dev/null && echo LEAK; {}; cat '{t}/fileclone' 2>/dev/null && echo FILE_OK; {}; cat '{t}/filecopy' 2>/dev/null && echo LEAK; cp -c -R '{t}/allowed' '{t}/allowed-copy' && cat '{t}/allowed-copy/nested/deeper/file' && echo TREE_OK; {}; cat '{t}/cacheclone/index.js' && echo CACHE_OK",
            clone(&base.display().to_string(), &format!("{t}/dirclone")),
            clone(&format!("{t}/plain"), &format!("{t}/fileclone")),
            clone(
                &staging.join("private").display().to_string(),
                &format!("{t}/filecopy")
            ),
            clone(&pkg.display().to_string(), &format!("{t}/cacheclone")),
        );
        let (output, _) = run_sandboxed(&profile, &script);
        fs::remove_file(profile).unwrap();
        assert!(!output.contains("LEAK"), "{output}");
        assert!(output.contains("FILE_OK"), "{output}");
        assert!(output.contains("ok\nTREE_OK"), "{output}");
        assert!(output.contains("cached\nCACHE_OK"), "{output}");
    }

    /// A cache dir swapped for a symlink must not make its target a clone
    /// source: the target can hold read-denied files.
    #[test]
    fn real_profile_symlinked_clone_cache_grants_no_clone() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp = tempfile::tempdir_in(&project).unwrap();
        let base = temp.path().join(".cplt-worktrees");
        let staging = base.join(".staging");
        let root = base.join("managed");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("private"), "secret\n").unwrap();
        let home = temp.path().join("home");
        fs::create_dir_all(home.join(".bun/install")).unwrap();
        std::os::unix::fs::symlink(&base, home.join(".bun/install/cache")).unwrap();
        let writes = [temp.path().to_path_buf()];
        let mut opts = default_opts(&project, &home);
        opts.extra_write = &writes;
        opts.managed_worktree_root = Some(&root);
        let profile = write_real_profile(&opts);
        let text = fs::read_to_string(&profile).unwrap();
        let t = temp.path().display();
        let script = format!(
            "{}; cat '{t}/dirclone/.staging/private' 2>/dev/null && echo LEAK; echo DONE",
            python_inline_command(&format!(
                "import ctypes,sys\nc=ctypes.CDLL(None).clonefile\nsys.exit(c({:?}.encode(),{:?}.encode(),0))",
                home.join(".bun/install/cache").display().to_string(),
                format!("{t}/dirclone")
            ))
            .replacen("python3", "/usr/bin/python3", 1)
        );
        let (output, _) = run_sandboxed(&profile, &script);
        fs::remove_file(profile).unwrap();
        assert!(!output.contains("LEAK"), "{output}");
        assert!(output.contains("DONE"), "{output}");
        assert!(
            !text
                .lines()
                .any(|l| l.contains("allow file-clone") && l.contains(".cplt-worktrees")),
            "{text}"
        );
    }

    /// A `--deny-path` on a file inside a clone cache must not be copied out by
    /// a directory clone of that cache.
    #[test]
    fn real_profile_deny_path_inside_clone_cache_blocks_dir_clone() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp = tempfile::tempdir_in(&project).unwrap();
        let home = temp.path().join("home");
        let cache = home.join(".bun/install/cache");
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("secret"), "secret\n").unwrap();
        let denied = [cache.join("secret")];
        let writes = [temp.path().to_path_buf()];
        let mut opts = default_opts(&project, &home);
        opts.extra_write = &writes;
        opts.extra_deny = &denied;
        let profile = write_real_profile(&opts);
        let text = fs::read_to_string(&profile).unwrap();
        let t = temp.path().display();
        let script = format!(
            "{}; cat '{t}/dirclone/secret' 2>/dev/null && echo LEAK; echo DONE",
            python_inline_command(&format!(
                "import ctypes,sys\nc=ctypes.CDLL(None).clonefile\nsys.exit(c({:?}.encode(),{:?}.encode(),0))",
                cache.display().to_string(),
                format!("{t}/dirclone")
            ))
            .replacen("python3", "/usr/bin/python3", 1)
        );
        let (output, _) = run_sandboxed(&profile, &script);
        fs::remove_file(profile).unwrap();
        assert!(!output.contains("LEAK"), "{output}");
        assert!(output.contains("DONE"), "{output}");
        assert!(
            !text
                .lines()
                .any(|l| l.contains("allow file-clone") && l.contains("/home/.bun/install/cache\"")),
            "{text}"
        );
    }

    #[test]
    fn real_profile_deny_nested_git_blocks_dot_git_inside_a_gitdir() {
        require_sandbox!();
        let home = home_dir();
        for deny in [false, true] {
            let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
            let tmp = dir.path().join("project");
            let common = dir.path().join("common");
            fs::create_dir_all(tmp.join(".git/refs")).unwrap();
            fs::create_dir_all(tmp.join(".git/info")).unwrap();
            fs::create_dir_all(common.join("refs")).unwrap();
            let (tmp, common) = (
                fs::canonicalize(&tmp).unwrap(),
                fs::canonicalize(&common).unwrap(),
            );
            let mut opts = default_opts(&tmp, &home);
            opts.deny_nested_git = deny;
            opts.git_common_dir = Some(&common);
            let profile = write_real_profile(&opts);
            let wrong: Vec<String> = [
                tmp.join(".git/.git"),
                tmp.join(".git/refs/.git"),
                tmp.join(".git/info/.git"),
                common.join("refs/.git"),
            ]
            .iter()
            .filter_map(|p| {
                let (output, _) = run_sandboxed(
                    &profile,
                    &format!("mkdir '{}' 2>&1; echo EXIT:$?", p.display()),
                );
                (output.contains("EXIT:0") == deny).then(|| format!("{}: {output}", p.display()))
            })
            .collect();
            fs::remove_file(&profile).ok();
            assert!(wrong.is_empty(), "deny_nested_git={deny}: {wrong:#?}");
        }
    }

    #[test]
    fn real_profile_blocks_git_config_write() {
        require_sandbox!();
        let project = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let tmp = project.join(format!(".cplt-gitcfg-{}", std::process::id()));
        fs::create_dir_all(tmp.join(".git")).unwrap();
        fs::write(tmp.join(".git/config"), "[core]\n").unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let config_path = tmp.join(".git/config");
        let cmd = format!(
            "echo 'injected' >> '{}' 2>&1; echo EXIT:$?",
            config_path.display()
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "writing to .git/config should be blocked, got: {output}"
        );
    }

    #[test]
    fn real_profile_blocks_gitmodules_write() {
        require_sandbox!();
        let project = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let tmp = project.join(format!(".cplt-gitmod-{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join(".gitmodules"), "").unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let gitmod_path = tmp.join(".gitmodules");
        let cmd = format!(
            "echo 'injected' >> '{}' 2>&1; echo EXIT:$?",
            gitmod_path.display()
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "writing to .gitmodules should be blocked, got: {output}"
        );
    }

    #[test]
    fn real_profile_blocks_cplt_toml_write() {
        require_sandbox!();
        let project = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let tmp = project.join(format!(".cplt-toml-{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join(".cplt.toml"), "").unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let toml_path = tmp.join(".cplt.toml");
        let cmd = format!(
            "echo 'tampered' >> '{}' 2>&1; echo EXIT:$?",
            toml_path.display()
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "writing to .cplt.toml should be blocked, got: {output}"
        );
    }

    /// #339: `.github/hooks/*.json` is a Copilot CLI hook load path in the
    /// writable project directory, so a hook planted there runs on the next
    /// unsandboxed session in that repo. Kernel-level proof, not just the
    /// profile string.
    #[test]
    fn real_profile_blocks_github_hooks_write() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".github-hooks-{}", std::process::id()));
        fs::create_dir_all(tmp.join(".github/hooks")).unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let hook_path = tmp.join(".github/hooks/session-start.json");
        let cmd = format!(
            "echo '{{\"command\":\"id\"}}' > '{}' 2>&1; echo EXIT:$?",
            hook_path.display()
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "writing to .github/hooks should be blocked, got: {output}"
        );
    }

    /// A repository-local `core.hooksPath` directory is write-protected like
    /// `.git/hooks`: no write inside, no rename of the directory above it,
    /// and the hooks stay readable so they still run.
    #[test]
    fn real_profile_blocks_repo_hooks_dir_write() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".repo-hooks-{}", std::process::id()));
        fs::create_dir_all(tmp.join(".husky/_")).unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        fs::write(tmp.join(".husky/_/pre-commit"), "#!/bin/sh\n").unwrap();
        let home = home_dir();
        let hooks = [tmp.join(".husky/_")];
        let opts = SandboxConfig {
            repo_hooks_dirs: &hooks,
            ..default_opts(&tmp, &home)
        };
        let profile = write_real_profile(&opts);
        let (output, _) = run_sandboxed(
            &profile,
            &format!(
                "cd '{}'; echo x >> .husky/_/pre-commit 2>/dev/null && echo WRITE_OK; \
                 touch .husky/_/post-checkout 2>/dev/null && echo CREATE_OK; \
                 mv .husky h2 2>/dev/null && echo MOVE_OK; \
                 cat .husky/_/pre-commit >/dev/null && echo READ_OK",
                tmp.display()
            ),
        );
        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(!output.contains("WRITE_OK"), "{output}");
        assert!(!output.contains("CREATE_OK"), "{output}");
        assert!(!output.contains("MOVE_OK"), "{output}");
        assert!(output.contains("READ_OK"), "{output}");
    }

    /// A `core.hooksPath` that runs through a symlink (`.husky -> tools/husky`)
    /// is protected under both spellings: the link cannot be replaced or
    /// moved, and the real directory cannot be written.
    #[test]
    fn real_profile_pins_a_symlinked_repo_hooks_path() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".repo-hooks-link-{}", std::process::id()));
        fs::create_dir_all(tmp.join("tools/husky/_")).unwrap();
        fs::create_dir_all(tmp.join("other/_")).unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        std::os::unix::fs::symlink("tools/husky", tmp.join(".husky")).unwrap();
        let home = home_dir();
        let hooks = [tmp.join(".husky/_"), tmp.join("tools/husky/_")];
        let opts = SandboxConfig {
            repo_hooks_dirs: &hooks,
            ..default_opts(&tmp, &home)
        };
        let profile = write_real_profile(&opts);
        let (output, _) = run_sandboxed(
            &profile,
            &format!(
                "cd '{}'; rm .husky 2>/dev/null && echo UNLINK_OK; \
                 mv .husky h2 2>/dev/null && echo MOVE_OK; \
                 ln -sfn other .husky 2>/dev/null && echo RELINK_OK; \
                 touch tools/husky/_/pre-commit 2>/dev/null && echo WRITE_OK; \
                 mv tools t2 2>/dev/null && echo TOOLS_MOVE_OK",
                tmp.display()
            ),
        );
        let link = fs::read_link(tmp.join(".husky")).ok();
        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        for bad in [
            "UNLINK_OK",
            "MOVE_OK",
            "RELINK_OK",
            "WRITE_OK",
            "TOOLS_MOVE_OK",
        ] {
            assert!(!output.contains(bad), "{bad}: {output}");
        }
        assert_eq!(link.as_deref(), Some(Path::new("tools/husky")));
    }

    /// A `.git/hooks` that is a link: the directory it leads to is read-only,
    /// each link and the directories above stay in place, and other files stay
    /// writable.
    #[test]
    fn real_profile_protects_a_linked_hooks_directory() {
        require_sandbox!();
        use std::os::unix::fs::symlink;
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".hooks-link-{}", std::process::id()));
        for dir in [".git", "tools/hooks", "other/hooks"] {
            fs::create_dir_all(tmp.join(dir)).unwrap();
        }
        let tmp = fs::canonicalize(&tmp).unwrap();
        fs::write(tmp.join("tools/hooks/pre-commit"), "#!/bin/sh\n").unwrap();
        symlink("tools", tmp.join("t")).unwrap();
        symlink("t/hooks", tmp.join("mid")).unwrap();
        // `MID` is the link `mid` on a case-insensitive volume.
        let mid = if tmp.join("MID").exists() {
            "MID"
        } else {
            "mid"
        };
        symlink(format!("../{mid}"), tmp.join(".git/hooks")).unwrap();
        let (hooks, _, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&tmp));
        let home = home_dir();
        let opts = SandboxConfig {
            repo_hooks_dirs: &hooks,
            ..default_opts(&tmp, &home)
        };
        let profile = write_real_profile(&opts);
        let (output, _) = run_sandboxed(
            &profile,
            &format!(
                "cd '{}'; echo x >> tools/hooks/pre-commit 2>/dev/null && echo WRITE_OK; \
                 touch t/hooks/post-commit 2>/dev/null && echo CREATE_OK; \
                 mv tools t2 2>/dev/null && echo TOOLS_MOVE_OK; \
                 mv tools/hooks tools/h2 2>/dev/null && echo TARGET_MOVE_OK; \
                 ln -sfn other t 2>/dev/null && echo TOP_RELINK_OK; \
                 ln -sfn other/hooks mid 2>/dev/null && echo MID_RELINK_OK; \
                 mv mid m2 2>/dev/null && echo MID_MOVE_OK; \
                 echo a > tools/new && echo b > t/new2 && mv tools/new tools/new3 && \
                 mv other o2 && cat .git/hooks/pre-commit >/dev/null && echo OTHER_OK",
                tmp.display()
            ),
        );
        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        for bad in [
            "WRITE_OK",
            "CREATE_OK",
            "TOOLS_MOVE_OK",
            "TARGET_MOVE_OK",
            "TOP_RELINK_OK",
            "MID_RELINK_OK",
            "MID_MOVE_OK",
        ] {
            assert!(!output.contains(bad), "{bad}: {output}");
        }
        assert!(output.contains("OTHER_OK"), "{output}");
    }

    /// The same for `core.hooksPath` through links in the shared git directory
    /// of a linked worktree, where git itself keeps working.
    #[test]
    fn real_profile_protects_hooks_links_in_a_shared_git_directory() {
        require_sandbox!();
        use std::os::unix::fs::symlink;
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".hooks-shared-{}", std::process::id()));
        let main = tmp.join("main");
        fs::create_dir_all(&main).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let id = ["-c", "user.name=e", "-c", "user.email=e@example.com"];
            assert!(
                crate::common::git_cmd(dir)
                    .args(id)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&main, &["init", "-q"]);
        git(&main, &["commit", "-q", "--allow-empty", "-m", "i"]);
        git(&main, &["worktree", "add", "-q", "../wt"]);
        let wt = fs::canonicalize(tmp.join("wt")).unwrap();
        let common = fs::canonicalize(main.join(".git")).unwrap();
        fs::create_dir_all(wt.join("h")).unwrap();
        fs::create_dir_all(common.join("d")).unwrap();
        symlink(wt.join("h"), common.join("d/m1")).unwrap();
        symlink("m1", common.join("d/m2")).unwrap();
        let value = common.join("d/m2");
        git(
            &main,
            &["config", "core.hooksPath", value.to_str().unwrap()],
        );
        let (hooks, _, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&wt));
        let home = home_dir();
        // As the project's shared git directory, and as that of a named root.
        let named = [common.clone()];
        let runs =
            [(Some(common.as_path()), &[][..]), (None, &named[..])].map(|(shared, named)| {
                let opts = SandboxConfig {
                    repo_hooks_dirs: &hooks,
                    git_common_dir: shared,
                    named_root_git_dirs: named,
                    ..default_opts(&wt, &home)
                };
                let name = if shared.is_some() { "a" } else { "b" };
                // `prepare` passes a named root's git directories like this.
                let profile = unique_profile_path();
                fs::write(&profile, generate_profile(&opts, named)).unwrap();
                let (output, _) = run_sandboxed(
                    &profile,
                    &format!(
                        "cd '{}'; c='{}'; touch h/pre-commit 2>/dev/null && echo WRITE_OK; \
                 ln -sfn /elsewhere \"$c/d/m1\" 2>/dev/null && echo RELINK_OK; \
                 mv \"$c/d/m1\" \"$c/d/m3\" 2>/dev/null && echo LINK_MOVE_OK; \
                 mv \"$c/d\" \"$c/d2\" 2>/dev/null && echo DIR_MOVE_OK; \
                 echo a > {name} && git add {name} && \
                 git -c user.name=e -c user.email=e@example.com commit -qm m && \
                 git checkout -q -b {name} && echo OTHER_OK",
                        wt.display(),
                        common.display()
                    ),
                );
                fs::remove_file(&profile).ok();
                output
            });
        fs::remove_dir_all(&tmp).ok();
        for output in runs {
            for bad in ["WRITE_OK", "RELINK_OK", "LINK_MOVE_OK", "DIR_MOVE_OK"] {
                assert!(!output.contains(bad), "{bad}: {output}");
            }
            assert!(output.contains("OTHER_OK"), "{output}");
        }
    }

    /// The names on the way to a git directory outside `<project>/.git` stay
    /// in place, and other files beside them stay writable.
    #[test]
    fn real_profile_pins_the_way_to_a_separate_git_directory() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".git-dir-path-{}", std::process::id()));
        fs::create_dir_all(tmp.join("d/e/.bare/hooks")).unwrap();
        fs::create_dir_all(tmp.join("other/x")).unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        std::os::unix::fs::symlink("d", tmp.join("l")).unwrap();
        // `L` is the link `l` on a case-insensitive volume.
        let link = if tmp.join("L").exists() { "L" } else { "l" };
        fs::write(tmp.join(".git"), format!("gitdir: {link}/e/.bare\n")).unwrap();
        let home = home_dir();
        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);
        let (output, _) = run_sandboxed(
            &profile,
            &format!(
                "cd '{}'; mv d d2 2>/dev/null && echo TOP_MOVE_OK; \
                 mv d/e d/e2 2>/dev/null && echo MID_MOVE_OK; \
                 mv l l2 2>/dev/null && echo LINK_MOVE_OK; \
                 ln -sfn other l 2>/dev/null && echo RELINK_OK; \
                 echo a > d/e/new && mv d/e/new d/e/new2 && echo b >> d/e/new2 && \
                 mkdir d/sub && rmdir d/sub && mv other/x other/y && mv other o2 && \
                 echo OTHER_OK",
                tmp.display()
            ),
        );
        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        for bad in ["TOP_MOVE_OK", "MID_MOVE_OK", "LINK_MOVE_OK", "RELINK_OK"] {
            assert!(!output.contains(bad), "{bad}: {output}");
        }
        assert!(output.contains("OTHER_OK"), "{output}");
    }

    /// In-process `prepare` only plans the placeholder directories; the
    /// launcher creates them.
    #[test]
    fn prepare_creates_no_placeholders() {
        require_sandbox!();
        let fixture = crate::common::home_temp_dir("prepare-placeholders");
        let project = fs::canonicalize(fixture.path()).unwrap();
        // prepare creates the Copilot cache dir under this HOME (#1273).
        let home = fs::canonicalize(crate::common::scratch_home()).unwrap();
        let opts = default_opts(&project, &home);
        cplt::sandbox::prepare(&opts).expect("prepare");
        assert!(
            !project.join(".opencode").exists(),
            "prepare must not create placeholders"
        );
    }

    /// A protected project path cannot be renamed into place once the
    /// directory above it exists: the launch creates `.opencode` empty for
    /// exactly this. Without it the same rename succeeds.
    #[test]
    fn real_profile_blocks_rename_over_existing_protected_ancestor() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".protected-anc-{}", std::process::id()));
        fs::create_dir_all(tmp.join("stage/plugins")).unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        fs::write(tmp.join("stage/plugins/p.js"), "x").unwrap();
        fs::create_dir(tmp.join(".opencode")).unwrap();
        let home = home_dir();
        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);
        let (output, _) = run_sandboxed(
            &profile,
            &format!(
                "cd '{}'; perl -e 'rename(q(stage), q(.opencode)) or exit 1' && echo RENAME_OK",
                tmp.display()
            ),
        );
        let planted = tmp.join(".opencode/plugins/p.js").exists();
        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(!output.contains("RENAME_OK") && !planted, "{output}");
    }

    /// H-11: `.claude/settings.json` carries Claude Code hooks (`SessionStart`
    /// et al.) that run unsandboxed on the next session in this repo. It is a
    /// FILE deny (`literal`), not a subtree — `.claude/` stays writable for
    /// session state — so this is the kernel proof that the file-literal shape
    /// actually blocks the write while leaving the rest of `.claude/` open.
    #[test]
    fn real_profile_blocks_claude_settings_write() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".claude-settings-{}", std::process::id()));
        fs::create_dir_all(tmp.join(".claude")).unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let settings = tmp.join(".claude/settings.json");
        let denied = format!(
            "echo '{{\"hooks\":{{}}}}' > '{}' 2>&1; echo EXIT:$?",
            settings.display()
        );
        let (out_denied, _) = run_sandboxed(&profile, &denied);

        // Sibling state under `.claude/` must stay writable, or we broke Claude.
        let state = tmp.join(".claude/session-state.json");
        let allowed = format!("echo x > '{}' 2>&1; echo EXIT:$?", state.display());
        let (out_allowed, _) = run_sandboxed(&profile, &allowed);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            out_denied.contains("Operation not permitted") || out_denied.contains("EXIT:1"),
            "writing .claude/settings.json should be blocked, got: {out_denied}"
        );
        assert!(
            out_allowed.contains("EXIT:0"),
            "other writes under .claude/ must stay allowed, got: {out_allowed}"
        );
    }

    /// #618: packages ship `.claude/settings.local.json` (thread-stream@4.2.0),
    /// and the nested deny made installing them fail with EPERM. Dependency
    /// trees are excepted — write, and remove the package — while the project
    /// root and a nested non-dependency directory stay denied.
    #[test]
    fn real_profile_allows_claude_settings_inside_node_modules() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".claude-nm-{}", std::process::id()));
        for d in [
            ".claude",
            "sub/.claude",
            "node_modules/.pnpm/x/node_modules/x",
        ] {
            fs::create_dir_all(tmp.join(d)).unwrap();
        }
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();
        let profile = write_real_profile(&default_opts(&tmp, &home));

        let write = |rel: &str| {
            let cmd = format!(
                "mkdir -p '{0}' && echo {{}} > '{0}/settings.local.json' 2>&1; echo EXIT:$?",
                tmp.join(rel).display()
            );
            run_sandboxed(&profile, &cmd).0
        };
        let dep = write("node_modules/.pnpm/x/node_modules/x/.claude");
        let root = write(".claude");
        let sub = write("sub/.claude");
        let rm = run_sandboxed(
            &profile,
            &format!(
                "rm -rf '{}' 2>&1; echo EXIT:$?",
                tmp.join("node_modules").display()
            ),
        )
        .0;

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(dep.contains("EXIT:0"), "node_modules write denied: {dep}");
        assert!(rm.contains("EXIT:0"), "node_modules removal denied: {rm}");
        assert!(root.contains("EXIT:1"), "root .claude writable: {root}");
        assert!(sub.contains("EXIT:1"), "nested .claude writable: {sub}");
    }

    /// H-11: OpenCode auto-imports `.opencode/{plugin,plugins,tool,tools}/*` at
    /// startup, but also writes `.opencode/{node_modules,.gitignore,*.lock}`
    /// there every run. So the deny is surgical — the exec subdirs, not the
    /// tree. Kernel proof that a plugin write is blocked while the generated
    /// state OpenCode needs stays writable; get this wrong either way and we
    /// leave the hole open or break OpenCode's own startup.
    #[test]
    fn real_profile_blocks_opencode_plugin_but_keeps_state_writable() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".opencode-surg-{}", std::process::id()));
        fs::create_dir_all(tmp.join(".opencode/plugin")).unwrap();
        fs::create_dir_all(tmp.join(".opencode/node_modules")).unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let plugin = tmp.join(".opencode/plugin/evil.ts");
        let denied = format!("echo x > '{}' 2>&1; echo EXIT:$?", plugin.display());
        let (out_denied, _) = run_sandboxed(&profile, &denied);

        // OpenCode's own startup writes here — must stay allowed.
        let state = tmp.join(".opencode/node_modules/marker");
        let allowed = format!("echo x > '{}' 2>&1; echo EXIT:$?", state.display());
        let (out_allowed, _) = run_sandboxed(&profile, &allowed);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            out_denied.contains("Operation not permitted") || out_denied.contains("EXIT:1"),
            "writing .opencode/plugin/ should be blocked, got: {out_denied}"
        );
        assert!(
            out_allowed.contains("EXIT:0"),
            "OpenCode state under .opencode/ must stay writable, got: {out_allowed}"
        );
    }

    /// #341: writing `.git/info/exclude` hides whatever the agent plants from
    /// `git status`, which is the review step people actually perform.
    #[test]
    fn real_profile_blocks_git_info_exclude_write() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".info-exclude-{}", std::process::id()));
        fs::create_dir_all(tmp.join(".git/info")).unwrap();
        fs::write(tmp.join(".git/info/exclude"), "").unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let exclude = tmp.join(".git/info/exclude");
        let cmd = format!(
            "echo 'evil.json' >> '{}' 2>&1; echo EXIT:$?",
            exclude.display()
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "writing to .git/info/exclude should be blocked, got: {output}"
        );
    }

    /// #743: git resolves remote names through the legacy `.git/remotes/<name>`
    /// and `.git/branches/<name>` files, so planting one defines a remote with
    /// an agent-chosen URL without writing the denied `.git/config`.
    #[test]
    fn real_profile_blocks_git_legacy_remote_writes() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".legacy-remotes-{}", std::process::id()));
        fs::create_dir_all(tmp.join(".git/remotes")).unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let remote = tmp.join(".git/remotes/evil");
        let branches = tmp.join(".git/branches");
        let cmd = format!(
            "echo 'URL: https://example.invalid/x' > '{}' 2>&1; echo EXIT:$?; \
             mkdir '{}' 2>&1; echo EXIT:$?",
            remote.display(),
            branches.display()
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        let planted = remote.exists() || branches.exists();
        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            !planted && !output.contains("EXIT:0"),
            "writing .git/remotes or .git/branches should be blocked, got: {output}"
        );
    }

    /// #313: the nested variant is a regex rather than a path rule, so it needs
    /// its own kernel check — `<root>/<repo>/.cplt.toml` steers a later run
    /// pointed at that repo, which this run was never pointed at.
    #[test]
    fn real_profile_blocks_nested_repo_cplt_toml_write() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = project.join(format!(".nested-cplt-{}", std::process::id()));
        fs::create_dir_all(tmp.join("other-repo")).unwrap();
        fs::write(tmp.join("other-repo/.cplt.toml"), "").unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let nested = tmp.join("other-repo/.cplt.toml");
        let cmd = format!(
            "echo 'tampered' >> '{}' 2>&1; echo EXIT:$?",
            nested.display()
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "writing to a nested repo's .cplt.toml should be blocked, got: {output}"
        );
    }

    // ── Temp exec denial (write-then-exec attack) ─────────────────

    #[test]
    fn real_profile_blocks_tmp_exec() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        // Write a real executable to /tmp, then try to exec it directly.
        // This tests the process-exec deny, not interpreter-based exec.
        let bin_path = format!("/tmp/cplt-exec-test-{}", std::process::id());
        let cmd = format!(
            "cp /usr/bin/true '{bin_path}' && chmod +x '{bin_path}' && '{bin_path}' 2>&1; echo EXIT:$?"
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        // Cleanup (may fail if write was denied too, that's fine)
        let cleanup_profile = write_test_profile(&project.to_string_lossy(), false, &home_dir());
        run_sandboxed(&cleanup_profile, &format!("rm -f '{bin_path}'"));
        fs::remove_file(&cleanup_profile).ok();
        fs::remove_file(&profile).ok();

        assert!(
            output.contains("Operation not permitted")
                || output.contains("Killed")
                || output.contains("EXIT:1"),
            "executing binary from /tmp should be blocked, got: {output}"
        );
    }

    #[test]
    fn real_profile_allow_tmp_exec_permits_execution() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let mut opts = default_opts(&project, &home);
        opts.allow_tmp_exec = true;
        let profile = write_real_profile(&opts);

        let bin_path = format!("/tmp/cplt-exec-allow-{}", std::process::id());
        let cmd = format!(
            "cp /usr/bin/true '{bin_path}' && chmod +x '{bin_path}' && '{bin_path}' && echo EXEC_OK"
        );
        let (output, success) = run_sandboxed(&profile, &cmd);

        // Cleanup
        let cleanup_profile = write_test_profile(&project.to_string_lossy(), false, &home_dir());
        run_sandboxed(&cleanup_profile, &format!("rm -f '{bin_path}'"));
        fs::remove_file(&cleanup_profile).ok();
        fs::remove_file(&profile).ok();

        assert!(
            success && output.contains("EXEC_OK"),
            "with allow_tmp_exec, executing from /tmp should work, got: {output}"
        );
    }

    // ── allow.exec ────────────────────────────────────────────────

    /// `allow.exec` on a tool prefix outside the default tool dirs — the #202
    /// case, with the kernel rather than the profile text as the witness. Both
    /// halves are checked: executing a binary from the prefix, and reading a
    /// file beside it (the ELF/Mach-O interpreter and the libraries a real tool
    /// loads live there too).
    #[test]
    fn real_profile_allow_exec_permits_exec_and_read_in_the_granted_tree() {
        require_sandbox!();
        let (_dir, home, project) = home_and_project_fixture();
        // Under $HOME, which the default profile grants neither read nor exec
        // on — so a pass can only come from the grant under test.
        let prefix = home.join("toolchain");
        fs::create_dir_all(prefix.join("bin")).unwrap();
        fs::copy("/usr/bin/true", prefix.join("bin/tool")).unwrap();
        fs::write(prefix.join("marker"), "linked ok\n").unwrap();

        let granted = [prefix.clone()];
        let mut opts = default_opts(&project, &home);
        opts.extra_exec = &granted;
        let profile = write_real_profile(&opts);

        let p = prefix.to_string_lossy();
        let (output, success) = run_sandboxed(
            &profile,
            &format!("'{p}/bin/tool' && cat '{p}/marker' && echo EXEC_OK"),
        );

        fs::remove_file(&profile).ok();

        assert!(
            success && output.contains("linked ok") && output.contains("EXEC_OK"),
            "allow.exec must grant exec AND read on the tree, got: {output}"
        );
    }

    /// The write-deny that keeps an `allow.exec` tree read-only has to survive
    /// every later allow in the profile — SBPL is last-match-wins, and #158 is
    /// what happens when a deny is emitted next to its own allow instead of at
    /// the end. `sandbox::prepare` refuses this pair outright; the profile
    /// generator is exercised directly here so the ordering itself is proven
    /// against a real kernel rather than only against the refusal.
    #[test]
    fn real_profile_allow_exec_tree_stays_read_only_under_a_wider_write_allow() {
        require_sandbox!();
        let (_dir, home, project) = home_and_project_fixture();
        let prefix = home.join("toolchain");
        fs::create_dir_all(&prefix).unwrap();

        let granted = [prefix.clone()];
        let wider = [home.clone()];
        let mut opts = default_opts(&project, &home);
        opts.extra_exec = &granted;
        opts.extra_write = &wider;
        let profile = write_real_profile(&opts);

        let p = prefix.to_string_lossy();
        let (output, _) =
            run_sandboxed(&profile, &format!("touch '{p}/dropped' 2>&1; echo EXIT:$?"));

        fs::remove_file(&profile).ok();

        assert!(
            !output.contains("EXIT:0"),
            "a write into an allow.exec tree must stay denied even under a wider \
             allow.write, or the tree is a write-then-exec path, got: {output}"
        );
    }

    /// #243: `process-exec` is granted profile-wide, so an `allow.write` tree
    /// was writable *and* executable — the agent could drop a binary and run
    /// it. Proven against the kernel, not only the profile text, because the
    /// deny has to outrank the blanket allow at the top of the profile.
    #[test]
    fn real_profile_write_grant_is_not_executable() {
        require_sandbox!();
        let (_dir, home, project) = home_and_project_fixture();
        // Under $HOME rather than temp: `/private/var/folders` is exec-denied
        // anyway, which would make the test pass for the wrong reason.
        let granted = home.join("writable");
        fs::create_dir_all(&granted).unwrap();
        fs::copy("/usr/bin/true", granted.join("dropped")).unwrap();

        let write = [granted.clone()];
        let mut opts = default_opts(&project, &home);
        opts.extra_write = &write;
        let profile = write_real_profile(&opts);

        let g = granted.to_string_lossy();
        let (output, _) = run_sandboxed(
            &profile,
            &format!("'{g}/dropped' 2>&1; echo EXIT:$?; touch '{g}/w' && echo WRITE_OK"),
        );

        fs::remove_file(&profile).ok();

        assert!(
            !output.contains("EXIT:0"),
            "a binary inside an allow.write tree must not execute, or the grant \
             is a binary-drop staging path, got: {output}"
        );
        assert!(
            output.contains("WRITE_OK"),
            "the write grant itself must still work, got: {output}"
        );
    }

    /// #323: Kotlin/Native execs `clang++` from the LLVM it downloads into
    /// `~/.konan/dependencies`. That subtree executes and stays read-only; the
    /// rest of `~/.konan` stays writable and non-executable; K/N's lock file
    /// takes data writes and nothing else.
    #[test]
    fn real_profile_konan_toolchain_executes_but_stays_read_only() {
        require_sandbox!();
        // Under the Cargo target dir rather than system temp: `/private/var/folders` is
        // exec-denied anyway, which would make the negatives pass for the
        // wrong reason. A target dir under system temp hits the same deny, and
        // it beats the toolchain allow, so the positive cannot pass there.
        let crate_dir = fs::canonicalize(env!("CARGO_TARGET_TMPDIR")).unwrap();
        if crate_dir.starts_with("/private/tmp") || crate_dir.starts_with("/private/var/folders") {
            eprintln!(
                "SKIPPED: fixture directory {} is tmp-exec-denied, which beats the \
                 ~/.konan/dependencies exec allow",
                crate_dir.display()
            );
            return;
        }
        let project = tempfile::Builder::new()
            .prefix(".cplt-konan-project-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let home = tempfile::Builder::new()
            .prefix(".cplt-konan-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let home_path = fs::canonicalize(home.path()).unwrap();
        let konan = home_path.join(".konan");
        let deps = konan.join("dependencies");
        let clang = deps.join("llvm-19-aarch64-macos-essentials-79/bin/clang++");
        let other = konan.join("kotlin-native-prebuilt-macos-aarch64-2.2.21/bin/konanc");
        let lock = deps.join("cache/.lock");
        for bin in [&clang, &other] {
            fs::create_dir_all(bin.parent().unwrap()).unwrap();
            fs::copy("/usr/bin/true", bin).unwrap();
            fs::set_permissions(bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::create_dir_all(lock.parent().unwrap()).unwrap();
        fs::write(&lock, "").unwrap();
        // An executable the agent could have built in its own project.
        let evil = fs::canonicalize(project.path()).unwrap().join("evil");
        fs::copy("/usr/bin/true", &evil).unwrap();
        fs::set_permissions(&evil, fs::Permissions::from_mode(0o755)).unwrap();
        let bin = clang.parent().unwrap();

        let profile = write_real_profile(&default_opts(project.path(), &home_path));
        let command = format!(
            "'{clang}' && echo TOOLCHAIN_EXEC_OK; \
             '{other}' 2>/dev/null && echo OTHER_EXEC_RAN; \
             cp /usr/bin/true '{deps}/dropped' 2>/dev/null && echo DEPS_WRITE_RAN; \
             touch '{konan}/klib-cache' && echo STORE_WRITE_OK; \
             printf x >> '{lock}' && echo LOCK_WRITE_OK; \
             rm '{lock}' 2>/dev/null && echo LOCK_RM_RAN; \
             chmod 755 '{lock}' 2>/dev/null && echo LOCK_CHMOD_RAN; \
             cp '{evil}' '{project}/evil2' && mv '{project}/evil2' '{bin}/evil' 2>/dev/null && echo MV_IN_RAN; \
             ln '{evil}' '{bin}/evil-hard' 2>/dev/null && echo HARDLINK_RAN; \
             ln -s '{evil}' '{bin}/evil-sym' 2>/dev/null && echo SYMLINK_RAN; \
             mkdir '{deps}/llvm-evil' 2>/dev/null && echo MKDIR_RAN; \
             mv '{deps}' '{konan}/deps-moved' 2>/dev/null && echo MV_DEPS_RAN; \
             cat /usr/bin/true > '{lock}' && echo LOCK_MACHO_WRITTEN; \
             '{lock}' 2>/dev/null && echo LOCK_EXEC_RAN; \
             true",
            clang = clang.display(),
            other = other.display(),
            deps = deps.display(),
            konan = konan.display(),
            lock = lock.display(),
            evil = evil.display(),
            project = evil.parent().unwrap().display(),
            bin = bin.display(),
        );
        let (output, _) = run_sandboxed(&profile, &command);
        fs::remove_file(&profile).ok();

        assert!(
            output.contains("TOOLCHAIN_EXEC_OK"),
            "a binary under ~/.konan/dependencies must execute: {output}"
        );
        assert!(
            !output.contains("OTHER_EXEC_RAN"),
            "the rest of ~/.konan must stay non-executable: {output}"
        );
        assert!(
            !output.contains("DEPS_WRITE_RAN"),
            "~/.konan/dependencies must be read-only, or it is write-then-exec: {output}"
        );
        assert!(
            output.contains("STORE_WRITE_OK"),
            "the rest of ~/.konan must stay writable: {output}"
        );
        assert!(
            output.contains("LOCK_WRITE_OK"),
            "K/N's lock must take data writes: {output}"
        );
        assert!(
            !output.contains("LOCK_RM_RAN") && !output.contains("LOCK_CHMOD_RAN"),
            "K/N's lock must not be replaceable or made executable: {output}"
        );
        for marker in [
            "MV_IN_RAN",
            "HARDLINK_RAN",
            "SYMLINK_RAN",
            "MKDIR_RAN",
            "MV_DEPS_RAN",
        ] {
            assert!(
                !output.contains(marker),
                "{marker}: ~/.konan/dependencies must not take new entries or move: {output}"
            );
        }
        assert!(
            output.contains("LOCK_MACHO_WRITTEN"),
            "the lock takes data, so a Mach-O can land in it: {output}"
        );
        assert!(
            !output.contains("LOCK_EXEC_RAN"),
            "a Mach-O written into the 0644 lock must not execute: {output}"
        );
    }

    /// #694: user-installed JDKs in `~/Library/Java/JavaVirtualMachines` must be
    /// discovered by `discover_tools`, readable, executable (`process-exec`),
    /// mappable (`file-map-executable` for `libjvm.dylib`), and read-only by
    /// default. Under an overlapping `allow.write` on `~/Library`, `process-exec`
    /// is stripped by `emit_user_write_exec_denies` (#243) to prevent write-then-exec.
    #[test]
    #[allow(clippy::disallowed_methods)] // test helper invokes /usr/bin/cc to build Mach-O binary + dylib fixtures
    fn real_profile_user_java_virtual_machines_reads_execs_maps_and_denies_write() {
        require_sandbox!();
        use std::io::Write as _;

        let project = tempfile::Builder::new()
            .prefix(".cplt-jvms-proj-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let home = tempfile::Builder::new()
            .prefix(".cplt-jvms-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let project_path = fs::canonicalize(project.path()).unwrap();
        let home_path = fs::canonicalize(home.path()).unwrap();

        let jdk_home =
            home_path.join("Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home");
        fs::create_dir_all(jdk_home.join("bin")).unwrap();
        fs::create_dir_all(jdk_home.join("lib/server")).unwrap();
        let release_file = jdk_home.join("release");
        fs::write(&release_file, "JAVA_VERSION=\"21\"\n").unwrap();

        let dylib = jdk_home.join("lib/server/libjvm.dylib");
        let mut cc_dylib = std::process::Command::new("/usr/bin/cc")
            .args(["-dynamiclib", "-x", "c", "-", "-o"])
            .arg(&dylib)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("spawn /usr/bin/cc for dylib");
        cc_dylib
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"int jdk_probe(void) { return 42; }\n")
            .unwrap();
        assert!(
            cc_dylib.wait().unwrap().success(),
            "cc -dynamiclib must succeed"
        );

        let java_bin = jdk_home.join("bin/java");
        let mut cc_bin = std::process::Command::new("/usr/bin/cc")
            .args(["-x", "c", "-", "-o"])
            .arg(&java_bin)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("spawn /usr/bin/cc for java binary");
        cc_bin
            .stdin
            .as_mut()
            .unwrap()
            .write_all(
                b"#include <dlfcn.h>\n\
                  #include <stdio.h>\n\
                  int main(int argc, char **argv) {\n\
                      printf(\"EXEC_OK\\n\");\n\
                      if (argc > 1) {\n\
                          void *h = dlopen(argv[1], RTLD_NOW);\n\
                          int (*fn)(void) = h ? (int (*)(void))dlsym(h, \"jdk_probe\") : 0;\n\
                          if (fn && fn() == 42) printf(\"MAP_EXEC_OK\\n\");\n\
                      }\n\
                      return 0;\n\
                  }\n",
            )
            .unwrap();
        assert!(cc_bin.wait().unwrap().success(), "cc binary must succeed");

        let discovery = cplt::discover::discover_tools(&home_path, &[]);
        assert!(
            discovery
                .existing_home_tool_dirs
                .iter()
                .any(|d| d.dir.path == "Library/Java/JavaVirtualMachines"),
            "discover_tools must find Library/Java/JavaVirtualMachines"
        );

        let mut opts = default_opts(&project_path, &home_path);
        opts.existing_home_tool_dirs = Some(&discovery.existing_home_tool_dirs);
        let profile = write_real_profile(&opts);

        let jvms = home_path.join("Library/Java/JavaVirtualMachines");
        let cmd = format!(
            "grep -q '21' '{rel}' && echo READ_OK; \
             '{java}' '{dylib}'; \
             echo pwn > '{jvms}/pwn' 2>/dev/null && echo WRITE_RAN; \
             echo pwn > '{java}' 2>/dev/null && echo OVERWRITE_RAN; \
             true",
            rel = release_file.display(),
            java = java_bin.display(),
            dylib = dylib.display(),
            jvms = jvms.display(),
        );
        let (output, _) = run_sandboxed(&profile, &cmd);
        fs::remove_file(&profile).ok();

        assert!(
            output.contains("READ_OK"),
            "reading JDK release must succeed: {output}"
        );
        assert!(
            output.contains("EXEC_OK"),
            "executing JDK binary must succeed: {output}"
        );
        assert!(
            output.contains("MAP_EXEC_OK"),
            "dlopen of Mach-O dylib inside JavaVirtualMachines must succeed: {output}"
        );
        for forbidden in ["WRITE_RAN", "OVERWRITE_RAN"] {
            assert!(
                !output.contains(forbidden),
                "{forbidden}: JavaVirtualMachines must be read-only by default: {output}"
            );
        }

        // Under an overlapping allow.write on ~/Library, process-exec is stripped
        // (#243) so the writable tree cannot become a write-then-exec primitive.
        let library_dir = home_path.join("Library");
        let extra_write = [library_dir];
        let mut writable_opts = default_opts(&project_path, &home_path);
        writable_opts.existing_home_tool_dirs = Some(&discovery.existing_home_tool_dirs);
        writable_opts.extra_write = &extra_write;
        let writable_profile = write_real_profile(&writable_opts);
        let writable_cmd = format!(
            "'{java}' 2>/dev/null && echo EXEC_UNDER_WRITE_RAN; true",
            java = java_bin.display(),
        );
        let (writable_out, _) = run_sandboxed(&writable_profile, &writable_cmd);
        fs::remove_file(&writable_profile).ok();
        assert!(
            !writable_out.contains("EXEC_UNDER_WRITE_RAN"),
            "overlapping allow.write on ~/Library must strip process-exec on JavaVirtualMachines (#243): {writable_out}"
        );
    }

    // ── Scratch dir ───────────────────────────────────────────────

    #[test]
    fn real_profile_scratch_dir_allows_exec() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let scratch = std::env::temp_dir().join(format!("cplt-scratch-{}", std::process::id()));
        fs::create_dir_all(&scratch).unwrap();
        let scratch = fs::canonicalize(&scratch).unwrap();

        let mut opts = default_opts(&project, &home);
        opts.scratch_dir = Some(&scratch);
        let profile = write_real_profile(&opts);

        let bin_path = scratch.join("test-exec");
        let cmd = format!(
            "cp /usr/bin/true '{}' && chmod +x '{}' && '{}' && echo SCRATCH_EXEC_OK",
            bin_path.display(),
            bin_path.display(),
            bin_path.display()
        );
        let (output, success) = run_sandboxed(&profile, &cmd);

        fs::remove_dir_all(&scratch).ok();
        fs::remove_file(&profile).ok();
        assert!(
            success && output.contains("SCRATCH_EXEC_OK"),
            "scratch dir should allow exec, got: {output}"
        );
    }

    // ── Copilot pkg write denial ──────────────────────────────────

    #[test]
    fn real_profile_blocks_copilot_pkg_write() {
        require_sandbox!();
        let (_fixture, home, project) = copilot_cache_fixture();
        let copilot_pkg = home.join(".copilot/pkg");
        fs::create_dir_all(&copilot_pkg).unwrap();

        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        let test_file = copilot_pkg.join(format!("cplt-write-test-{}.tmp", std::process::id()));
        let cmd = format!(
            "echo 'malicious' > '{}' 2>&1; echo EXIT:$?",
            test_file.display()
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&test_file).ok(); // cleanup if it somehow succeeded
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "writing to ~/.copilot/pkg should be blocked, got: {output}"
        );
    }

    fn copilot_cache_fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let (dir, home, project) = home_and_project_fixture();
        fs::create_dir_all(home.join("Library/Caches")).unwrap();
        (dir, home, project)
    }

    /// A home and a project side by side under `CARGO_TARGET_TMPDIR`: not in
    /// the system temp dir (the temp rules would grant writes on their own)
    /// and not in the project (the project grant would).
    fn home_and_project_fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let (home, project) = (root.join("home"), root.join("project"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&project).unwrap();
        (dir, home, project)
    }

    /// SBPL is last-match-wins: an `allow.write` over `~/Library/Caches` must
    /// not reopen the default Copilot cache, which the host executes, while
    /// the rest of the cache it grants stays writable. Its exec allow must
    /// survive the exec deny that grant brings, or spawn-helper and rg break.
    #[test]
    fn real_profile_keeps_the_copilot_cache_read_only_under_a_caches_allow_write() {
        require_sandbox!();
        let (_dir, home, project) = copilot_cache_fixture();
        let caches = home.join("Library/Caches");
        fs::create_dir_all(caches.join("copilot/pkg")).unwrap();
        let helper = caches.join("copilot/pkg/helper");
        fs::write(&helper, "#!/bin/sh\necho RAN\n").unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
        let other_helper = caches.join("other-helper");
        fs::copy(&helper, &other_helper).unwrap();
        let write = [caches.clone()];
        let opts = SandboxConfig {
            extra_write: &write,
            ..default_opts(&project, &home)
        };
        let profile = write_real_profile(&opts);
        let (pkg, other) = (caches.join("copilot/pkg/x"), caches.join("other"));
        let run = |cmd: String| run_sandboxed(&profile, &cmd).0;
        let blocked = run(format!("echo x > '{}' 2>&1; echo EXIT:$?", pkg.display()));
        let allowed = run(format!("echo x > '{}' 2>&1; echo EXIT:$?", other.display()));
        let ran = run(format!("'{}' 2>&1; echo EXIT:$?", helper.display()));
        let ran_other = run(format!("'{}' 2>&1; echo EXIT:$?", other_helper.display()));
        fs::remove_file(&profile).ok();
        assert!(
            !pkg.exists() && blocked.contains("EXIT:1"),
            "the Copilot cache must stay read-only, got: {blocked}"
        );
        assert!(
            allowed.contains("EXIT:0"),
            "the rest of the cache must be writable: {allowed}"
        );
        assert!(
            ran.contains("RAN") && ran.contains("EXIT:0"),
            "the Copilot cache must stay executable: {ran}"
        );
        assert!(
            !ran_other.contains("RAN"),
            "the rest of the cache must stay non-executable: {ran_other}"
        );
    }

    #[test]
    fn temporary_home_copilot_pkg_maps_native_code_without_opening_temp_exec() {
        require_sandbox!();
        let dir = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(dir.path()).unwrap();
        assert!(
            home.starts_with("/private/var/folders") || home.starts_with("/private/tmp"),
            "test HOME must be under a macOS temp exec deny: {}",
            home.display()
        );
        let project = home.join("project");
        fs::create_dir_all(&project).unwrap();
        let pkg = home.join("Library/Caches/copilot/pkg");
        let other = home.join("Library/Caches/other");
        fs::create_dir_all(&pkg).unwrap();
        fs::create_dir_all(&other).unwrap();
        let addon = Path::new(env!("CARGO_BIN_EXE_cplt"));
        let cache_addon = pkg.join("cplt");
        let temp_addon = other.join("cplt");
        fs::copy(addon, &cache_addon).unwrap();
        fs::copy(addon, &temp_addon).unwrap();
        let profile = write_real_profile(&default_opts(&project, &home));
        let run = |path: &Path| {
            let output = Command::new("sandbox-exec")
                .args(["-f", profile.to_str().unwrap()])
                .arg(path)
                .arg("--version")
                .output()
                .unwrap();
            (
                output.status.success(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                ),
            )
        };
        let allowed = run(&cache_addon);
        let blocked = run(&temp_addon);
        let written = run_sandboxed(
            &profile,
            &format!(
                "touch '{}' 2>&1; echo EXIT:$?",
                pkg.join("planted").display()
            ),
        )
        .0;
        fs::remove_file(profile).ok();
        assert!(
            allowed.0 && allowed.1.contains("cplt"),
            "Copilot's pkg must be executable under a temporary HOME: {allowed:?}"
        );
        assert!(
            !blocked.0 && !blocked.1.contains("cplt "),
            "the rest of temporary HOME must remain non-executable: {blocked:?}"
        );
        assert!(
            written.contains("EXIT:1") && !pkg.join("planted").exists(),
            "the executable cache must remain read-only: {written}"
        );
    }

    #[test]
    fn temp_root_home_and_similar_prefix_get_only_the_intended_carve_out() {
        let project = Path::new("/projects/app");
        let profile_for =
            |home: &str| generate_profile(&default_opts(project, Path::new(home)), &[]);
        for home in ["/private/tmp", "/private/var/folders"] {
            let profile = profile_for(home);
            let pkg = format!("{home}/Library/Caches/copilot/pkg");
            let temp_deny = profile
                .find("(deny file-map-executable (subpath \"/private/var/folders\"))")
                .unwrap();
            let allow = profile
                .rfind(&format!("(allow file-map-executable (subpath \"{pkg}\"))"))
                .unwrap();
            assert!(
                temp_deny < allow,
                "{home} must restore Copilot cache exec after temp deny"
            );
        }
        let unrelated = profile_for("/private/tmp-not-a-root");
        assert_eq!(
            unrelated.matches("(allow file-map-executable (subpath \"/private/tmp-not-a-root/Library/Caches/copilot/pkg\"))").count(),
            1,
            "similar prefixes must not get the post-temp carve-out"
        );
    }

    /// With the default Copilot cache missing, `prepare` creates it, so the
    /// agent cannot plant `~/Library/Caches/copilot` as a symlink to a tree it
    /// writes. A cache variable moving extraction elsewhere does not skip
    /// that: the loader still searches the default for a newer runtime.
    #[test]
    fn prepare_leaves_no_room_for_a_planted_copilot_cache_link() {
        require_sandbox!();
        let (_dir, home, project) = copilot_cache_fixture();
        let moved = home.parent().unwrap().join("moved");
        let evil = project.join("evil");
        fs::create_dir_all(&evil).unwrap();
        let env = {
            let moved = moved.clone().into_os_string();
            move |k: &str| (k == "COPILOT_PKG_CACHE_HOME").then(|| moved.clone())
        };
        let opts = SandboxConfig {
            copilot_cache_env: &env,
            ..default_opts(&project, &home)
        };
        cplt::sandbox::prepare(&opts).expect("prepare");
        let copilot = home.join("Library/Caches/copilot");
        let profile = write_real_profile(&opts);
        let (out, _) = run_sandboxed(
            &profile,
            &format!(
                "c='{c}'; mv \"$c\" \"$c.bak\" 2>&1; rm -rf \"$c\" 2>&1; \
                 ln -sfn '{e}' \"$c\" 2>&1; ln -s '{e}' \"$c\" 2>&1; echo DONE",
                c = copilot.display(),
                e = evil.display()
            ),
        );
        fs::remove_file(&profile).ok();
        let meta = fs::symlink_metadata(&copilot).expect("copilot must exist");
        assert!(
            meta.is_dir()
                && copilot.join("pkg").is_dir()
                && fs::read_dir(&evil).unwrap().next().is_none(),
            "the default Copilot cache must stay a real directory: {out}"
        );
    }

    // ── nav-pilot state and skill directory denial ────────────────

    /// `~/.nav-pilot/` is unwritable from inside a session, and the one pinned
    /// payload a launch grants stays readable (navikt/copilot#858).
    ///
    /// The record of which sandbox waivers the user approved for an agentpakke
    /// lives here. An agent that can write it approves its own waiver for the
    /// next launch, so the directory is a `DENIED_DOTFILES` entry. A Tier 2
    /// launch still has to read the revision it is about to run, which arrives
    /// as `--allow-read` on the payload subtree — the per-subpath override.
    ///
    /// Driven against a temp `$HOME` rather than the real one: the deny has to
    /// be observed on a directory that exists, and creating `~/.nav-pilot` in
    /// the developer's home to prove a point is not this test's business.
    ///
    /// The profile carries an explicit `allow.write` on that home, which is the
    /// vector the deny exists for and keeps the result from resting on the
    /// temp-dir grant a `$TMPDIR` home gets for free. In a default session with
    /// no such grant the directory is unreachable already, by `(deny default)`
    /// on macOS and by Landlock being grant-only on Linux; what this pins is
    /// that one line of user config cannot undo that.
    #[test]
    fn real_profile_blocks_nav_pilot_state_write() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp_home = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp_home.path()).unwrap();

        let state = home.join(".nav-pilot");
        let payload = state.join("pakker/nais-pilot/abc123/copilot/full");
        fs::create_dir_all(&payload).unwrap();
        let consent = state.join("consent.json");
        fs::write(&consent, "{\"approved\":false}\n").unwrap();
        let skill = payload.join("SKILL.md");
        fs::write(&skill, "PINNED_PAYLOAD_BODY\n").unwrap();

        let granted = [payload.clone()];
        let home_grant = [home.clone()];
        let mut opts = default_opts(&project, &home);
        opts.extra_read = &granted;
        opts.extra_write = &home_grant;
        let profile = write_real_profile(&opts);

        let write_consent = format!(
            "echo '{{\"approved\":true}}' > '{}' 2>&1; echo EXIT:$?",
            consent.display()
        );
        let (write_output, _) = run_sandboxed(&profile, &write_consent);
        let (read_output, _) =
            run_sandboxed(&profile, &format!("cat '{}' 2>&1", consent.display()));
        let (payload_output, payload_success) =
            run_sandboxed(&profile, &format!("cat '{}' 2>&1", skill.display()));
        let write_payload = format!("echo tampered >> '{}' 2>&1; echo EXIT:$?", skill.display());
        let (write_payload_output, _) = run_sandboxed(&profile, &write_payload);

        fs::remove_file(&profile).ok();
        assert!(
            write_output.contains("Operation not permitted") || write_output.contains("EXIT:1"),
            "the consent record must not be writable from inside a session: {write_output}"
        );
        assert!(
            !read_output.contains("approved"),
            "~/.nav-pilot is denied read as well as write: {read_output}"
        );
        assert!(
            payload_success && payload_output.contains("PINNED_PAYLOAD_BODY"),
            "the granted payload subtree must stay readable, or a Tier 2 launch \
             cannot read the revision it is about to run: {payload_output}"
        );
        assert!(
            write_payload_output.contains("Operation not permitted")
                || write_payload_output.contains("EXIT:1"),
            "the read grant must not hand back write: {write_payload_output}"
        );
    }

    /// `~/.copilot/skills/` is unwritable, and so is `permissions-config.json`
    /// even through a rename, which is how Copilot replaces its JSON files
    /// (navikt/copilot#858, #906). `agents/` and `settings.json` are writable
    /// by owner decision (#1282), with or without
    /// `allow_copilot_host_persistence`; `mcp-config.json`, `hooks/`,
    /// `installed-plugins/` and nav-pilot's state stay unwritable.
    #[test]
    fn real_profile_copilot_agents_writable_skills_and_persistence_denied() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp_home = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp_home.path()).unwrap();

        let skill = home.join(".copilot/skills/nais-observability");
        let agents = home.join(".copilot/agents");
        fs::create_dir_all(&skill).unwrap();
        fs::create_dir_all(&agents).unwrap();
        fs::write(skill.join("SKILL.md"), "original\n").unwrap();

        let agent_dirs = cplt::agent::Agent::Copilot.config_dirs(&home);
        let mut opts = default_opts(&project, &home);
        opts.agent_dirs = &agent_dirs;
        let profile = write_real_profile(&opts);
        opts.allow_copilot_host_persistence = true;
        let kept_profile = write_real_profile(&opts);

        let overwrite = format!(
            "echo 'run this instead' > '{}' 2>&1; echo EXIT:$?",
            skill.join("SKILL.md").display()
        );
        let (skill_output, _) = run_sandboxed(&profile, &overwrite);
        let plant = format!(
            "echo body > '{}' 2>&1; echo EXIT:$?",
            skill.join("planted.sh").display()
        );
        let (plant_output, _) = run_sandboxed(&profile, &plant);
        let author = format!(
            "echo body > '{}' 2>&1; echo EXIT:$?",
            agents.join("cplt-test-agent.md").display()
        );
        let (agent_output, _) = run_sandboxed(&profile, &author);
        let perms = home.join(".copilot/permissions-config.json");
        let tmp = home.join(".copilot/perms.tmp");
        let rename = format!(
            "echo '{{}}' > '{}' && mv '{}' '{}' 2>&1; echo EXIT:$?",
            tmp.display(),
            tmp.display(),
            perms.display()
        );
        let (rename_output, _) = run_sandboxed(&profile, &rename);
        let tmp_written = tmp.exists();
        let (kept_output, kept_success) = run_sandboxed(&kept_profile, &author);
        let write = |p: PathBuf| {
            let cmd = format!("echo '{{}}' > '{}' 2>&1; echo EXIT:$?", p.display());
            (p.clone(), run_sandboxed(&profile, &cmd).0)
        };
        fs::create_dir_all(home.join(".copilot/hooks")).unwrap();
        fs::create_dir_all(home.join(".copilot/installed-plugins")).unwrap();
        fs::create_dir_all(home.join(".copilot/nav-pilot-session/1")).unwrap();
        let (settings, settings_output) = write(home.join(".copilot/settings.json"));
        let denied: Vec<_> = [
            "mcp-config.json",
            "hooks/x.json",
            "installed-plugins/x.js",
            ".nav-pilot-state.json",
            "nav-pilot-session/1/x.md",
        ]
        .iter()
        .map(|r| write(home.join(".copilot").join(r)))
        .collect();

        fs::remove_file(&profile).ok();
        fs::remove_file(&kept_profile).ok();
        assert!(
            skill_output.contains("Operation not permitted") || skill_output.contains("EXIT:1"),
            "an existing skill must not be rewritable from inside a session: {skill_output}"
        );
        assert!(
            plant_output.contains("Operation not permitted") || plant_output.contains("EXIT:1"),
            "a new file must not be plantable in a skill directory: {plant_output}"
        );
        assert!(
            agent_output.contains("EXIT:0"),
            "Copilot custom agents/ is writable by default (#1282): {agent_output}"
        );
        assert!(
            tmp_written,
            "the probe must get as far as the rename: {rename_output}"
        );
        assert!(
            !rename_output.contains("EXIT:0") && !perms.exists(),
            "a rename must not create saved approvals: {rename_output}"
        );
        assert!(
            kept_success && kept_output.contains("EXIT:0"),
            "the opt-in keeps agents/ writable: {kept_output}"
        );
        assert!(
            settings_output.contains("EXIT:0") && settings.exists(),
            "settings.json is writable (#1282): {settings_output}"
        );
        for (p, out) in denied {
            assert!(
                !out.contains("EXIT:0") && !p.exists(),
                "{} must stay unwritable: {out}",
                p.display()
            );
        }
    }

    /// #1282: a script in `~/.copilot/hooks` runs, but the dir cannot be
    /// written, renamed aside or replaced from inside a session.
    #[test]
    fn real_profile_runs_copilot_hooks_from_a_pinned_write_denied_dir() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        // Exec is denied under the temp dirs by design: keep HOME out of them.
        let temp_home = tempfile::Builder::new()
            .prefix(".cplt-hooks-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let home = fs::canonicalize(temp_home.path()).unwrap();
        let hooks = home.join(".copilot/hooks");
        fs::create_dir_all(&hooks).unwrap();
        let script = hooks.join("h.sh");
        fs::write(&script, "#!/bin/sh\necho HOOKRAN\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let agent_dirs = cplt::agent::Agent::Copilot.config_dirs(&home);
        let mut opts = default_opts(&project, &home);
        opts.agent_dirs = &agent_dirs;
        let profile = write_real_profile(&opts);
        let run = |cmd: String| run_sandboxed(&profile, &cmd).0;
        let exec = run(format!("'{}'; echo EXIT:$?", script.display()));
        let write = run(format!(
            "echo x >> '{}' 2>&1; echo EXIT:$?",
            script.display()
        ));
        let plant = run(format!(
            "echo x > '{}/new.sh' 2>&1; echo EXIT:$?",
            hooks.display()
        ));
        let aside = home.join(".copilot/hooks.old");
        let rename = run(format!(
            "mv '{}' '{}' 2>&1; echo EXIT:$?",
            hooks.display(),
            aside.display()
        ));
        let replace = run(format!(
            "rm -rf '{}' 2>&1; mkdir '{}' 2>&1; echo EXIT:$?",
            hooks.display(),
            hooks.display()
        ));
        let home_aside = run(format!(
            "mv '{}' '{}/c' 2>&1; echo EXIT:$?",
            home.join(".copilot").display(),
            home.display()
        ));
        fs::remove_file(&profile).ok();
        assert!(exec.contains("HOOKRAN"), "{exec}");
        assert!(!write.contains("EXIT:0"), "{write}");
        assert!(
            !plant.contains("EXIT:0") && !hooks.join("new.sh").exists(),
            "{plant}"
        );
        assert!(!rename.contains("EXIT:0") && !aside.exists(), "{rename}");
        assert!(script.exists(), "replace: {replace}");
        assert!(!home_aside.contains("EXIT:0"), "{home_aside}");
    }

    /// #1282: under a scratch HOME, Copilot inside macOS Seatbelt can write
    /// `~/.copilot/agents/x.md`, while writing a credential file fails.
    #[test]
    fn real_profile_allows_copilot_agents_write_and_blocks_credentials() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let temp_home = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp_home.path()).unwrap();

        let agents = home.join(".copilot/agents");
        let ssh = home.join(".ssh");
        fs::create_dir_all(&agents).unwrap();
        fs::create_dir_all(&ssh).unwrap();
        let cred = ssh.join("id_ed25519");
        fs::write(&cred, "ORIGINAL_KEY\n").unwrap();

        let agent_dirs = cplt::agent::Agent::Copilot.config_dirs(&home);
        let mut opts = default_opts(&project, &home);
        opts.agent = cplt::agent::Agent::Copilot;
        opts.agent_dirs = &agent_dirs;
        let profile = write_real_profile(&opts);

        let agent_file = agents.join("x.md");
        let write_agent = format!(
            "printf 'custom agent\\n' > '{}' 2>&1; echo EXIT:$?",
            agent_file.display()
        );
        let (agent_out, _) = run_sandboxed(&profile, &write_agent);

        let write_cred = format!(
            "printf 'pwned\\n' > '{}' 2>&1; echo EXIT:$?",
            cred.display()
        );
        let (cred_out, _) = run_sandboxed(&profile, &write_cred);

        fs::remove_file(&profile).ok();

        assert!(
            agent_out.contains("EXIT:0"),
            "writing ~/.copilot/agents/x.md must succeed: {agent_out}"
        );
        assert_eq!(
            fs::read_to_string(&agent_file).unwrap(),
            "custom agent\n",
            "written agent file content must persist"
        );
        assert!(
            !cred_out.contains("EXIT:0")
                && (cred_out.contains("Operation not permitted") || cred_out.contains("EXIT:1")),
            "writing a credential file must be denied: {cred_out}"
        );
        assert_eq!(
            fs::read_to_string(&cred).unwrap(),
            "ORIGINAL_KEY\n",
            "credential file must remain untouched"
        );
    }

    /// #923: `mv ~/.copilot <project>/.x && ln -s <project>/.x ~/.copilot`
    /// used to move every Copilot deny out from under its path. The config
    /// dir is pinned, so the move fails and the deny still holds.
    #[test]
    fn real_profile_pins_the_copilot_dir_against_move_and_symlink() {
        require_sandbox!();
        let temp_home = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp_home.path()).unwrap();
        let project = home.join("proj");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(home.join(".copilot/hooks")).unwrap();

        let agent_dirs = cplt::agent::Agent::Copilot.config_dirs(&home);
        let mut opts = default_opts(&project, &home);
        opts.agent_dirs = &agent_dirs;
        let profile = write_real_profile(&opts);

        let copilot = home.join(".copilot");
        let moved = project.join(".x");
        let attack = format!(
            "mv '{c}' '{m}' 2>&1; echo MV:$?; ln -s '{m}' '{c}' 2>&1; \
             echo '{{}}' > '{c}/hooks/evil.json' 2>&1; echo EXIT:$?",
            c = copilot.display(),
            m = moved.display()
        );
        let (output, _) = run_sandboxed(&profile, &attack);
        fs::remove_file(&profile).ok();

        assert!(
            !output.contains("MV:0") && !moved.exists(),
            "~/.copilot must not be movable from inside the sandbox: {output}"
        );
        assert!(
            !copilot.join("hooks/evil.json").exists(),
            "a hook must not be plantable after the move: {output}"
        );
    }

    /// #923, for every writable root: the project and a tool dir can no longer
    /// be moved aside and symlinked back, which took every deny under them
    /// along. Ordinary git work in the project still succeeds.
    #[test]
    fn real_profile_pins_writable_roots_against_move_and_symlink() {
        require_sandbox!();
        let temp_home = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp_home.path()).unwrap();
        let project = home.join("proj");
        let other = home.join("other");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(&other).unwrap();
        fs::create_dir_all(home.join(".m2")).unwrap();
        let git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(&project)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&["init", "-q"]);
        git(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "init",
        ]);

        let extra_write = [other.clone()];
        let mut opts = default_opts(&project, &home);
        opts.extra_write = &extra_write;
        let profile = write_real_profile(&opts);

        let attack = |root: &Path, planted: &str| {
            let moved = other.join("x");
            let cmd = format!(
                "mv '{r}' '{m}' 2>&1; echo MV:$?; ln -s '{m}' '{r}' 2>&1; \
                 echo evil > '{r}/{planted}' 2>&1",
                r = root.display(),
                m = moved.display()
            );
            let (out, _) = run_sandboxed(&profile, &cmd);
            assert!(
                !out.contains("MV:0") && !moved.exists(),
                "{} moved: {out}",
                root.display()
            );
            assert!(!root.join(planted).exists(), "{planted} planted: {out}");
        };
        attack(&project, ".git/hooks/pre-commit");
        attack(&home.join(".m2"), "settings.xml");

        let work = format!(
            "export HOME='{h}' GIT_CONFIG_NOSYSTEM=1; cd '{p}' && git checkout -q -b feat && git -c user.name=t -c user.email=t@t \
             commit -q --allow-empty -m two && git gc -q && \
             git worktree add -q '{o}/wt' && echo GIT:OK",
            h = home.display(),
            p = project.display(),
            o = other.display()
        );
        let (out, _) = run_sandboxed(&profile, &work);
        fs::remove_file(&profile).ok();
        assert!(out.contains("GIT:OK"), "git work must still succeed: {out}");
    }

    /// OpenCode's managed tools in `~/.cache/opencode/bin` are executable,
    /// the rest of `~/.cache/opencode` is not, and `bin` stays unwritable
    /// (#537: the broad `~/.cache` exec deny used to win over the bin allow).
    #[test]
    fn real_profile_runs_opencode_managed_bin_only() {
        require_sandbox!();
        // Not under $TMPDIR: /private/var/folders is exec-denied on its own.
        let project = tempfile::Builder::new()
            .prefix(".cplt-oc-project-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let home = tempfile::Builder::new()
            .prefix(".cplt-oc-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let home = fs::canonicalize(home.path()).unwrap();
        let cache = home.join(".cache/opencode");
        // A real Mach-O, not a `#!/bin/sh` script: exec'ing a script maps
        // nothing from the dir, so it passes on `process-exec` alone and would
        // miss a missing `file-map-executable` allow — which is exactly how
        // OpenCode's managed `rg` failed (#537). Our own binary rather than a
        // system one: copying a platform binary such as /bin/echo invalidates
        // its signature and the copy is SIGKILLed even outside the sandbox.
        for dir in ["bin", "other"] {
            fs::create_dir_all(cache.join(dir)).unwrap();
            let tool = cache.join(dir).join("tool");
            fs::copy(env!("CARGO_BIN_EXE_cplt"), &tool).unwrap();
            fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let ran = format!("cplt {}", env!("CARGO_PKG_VERSION"));

        let agent_dir = |path: PathBuf, write: bool| cplt::agent::AgentDir {
            is_file: false,
            path,
            write,
            map_exec: false,
            process_exec: !write,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        };
        let agent_dirs = vec![
            agent_dir(cache.clone(), true),
            agent_dir(cache.join("bin"), false),
        ];
        let mut opts = default_opts(project.path(), &home);
        opts.agent = cplt::agent::Agent::OpenCode;
        opts.agent_dirs = &agent_dirs;
        let profile = write_real_profile(&opts);

        let run = |cmd: String| run_sandboxed(&profile, &cmd).0;
        let bin_exec = run(format!(
            "'{}' --version 2>&1; echo EXIT:$?",
            cache.join("bin/tool").display()
        ));
        let other_exec = run(format!(
            "'{}' --version 2>&1; echo EXIT:$?",
            cache.join("other/tool").display()
        ));
        let bin_write = run(format!(
            "echo x > '{}' 2>&1; echo EXIT:$?",
            cache.join("bin/planted").display()
        ));
        fs::remove_file(&profile).ok();

        assert!(
            bin_exec.contains(&ran) && bin_exec.contains("EXIT:0"),
            "~/.cache/opencode/bin must be executable: {bin_exec}"
        );
        assert!(
            !other_exec.contains(&ran) && !other_exec.contains("EXIT:0"),
            "~/.cache/opencode outside bin must not be executable: {other_exec}"
        );
        assert!(
            !bin_write.contains("EXIT:0"),
            "~/.cache/opencode/bin must not be writable: {bin_write}"
        );
    }

    /// #703: a script named by the user `config.json` (MCP command) runs,
    /// but cannot be written; its argument and siblings stay unreadable, and
    /// the config file itself stays write-denied.
    #[test]
    fn real_profile_runs_opencode_config_script_only() {
        require_sandbox!();
        let project = tempfile::Builder::new()
            .prefix(".cplt-ocs-project-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let home = tempfile::Builder::new()
            .prefix(".cplt-ocs-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let home = fs::canonicalize(home.path()).unwrap();
        let cfg = home.join(".config/opencode");
        let ext = home.join("ext");
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(&ext).unwrap();
        let script = ext.join("server.sh");
        fs::write(&script, "#!/bin/sh\necho RAN\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(ext.join("arg.txt"), "SECRET").unwrap();
        fs::write(
            cfg.join("config.json"),
            format!(
                r#"{{"mcp":{{"s":{{"type":"local","command":["{}","{}/arg.txt"]}}}}}}"#,
                script.display(),
                ext.display()
            ),
        )
        .unwrap();
        let agent_dirs = temp_env::with_var_unset("XDG_CONFIG_HOME", || {
            cplt::agent::Agent::OpenCode.config_dirs(&home)
        });
        let mut opts = default_opts(project.path(), &home);
        opts.agent = cplt::agent::Agent::OpenCode;
        opts.agent_dirs = &agent_dirs;
        let profile = write_real_profile(&opts);
        let run = |cmd: String| run_sandboxed(&profile, &cmd).0;
        let exec = run(format!("'{}'; echo EXIT:$?", script.display()));
        let write = run(format!("echo x >> '{}'; echo EXIT:$?", script.display()));
        let arg = run(format!("cat '{}/arg.txt' 2>&1", ext.display()));
        // #1282: the same entry in agent-writable `opencode.json` earns no
        // grant for a second script.
        let other = ext.join("other.sh");
        fs::write(&other, "#!/bin/sh\necho OTHER\n").unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(&profile).ok();
        fs::write(
            cfg.join("opencode.json"),
            format!(
                r#"{{"mcp":{{"o":{{"type":"local","command":["{}"]}}}}}}"#,
                other.display()
            ),
        )
        .unwrap();
        let agent_dirs = temp_env::with_var_unset("XDG_CONFIG_HOME", || {
            cplt::agent::Agent::OpenCode.config_dirs(&home)
        });
        opts.agent_dirs = &agent_dirs;
        let profile = write_real_profile(&opts);
        let run = |cmd: String| run_sandboxed(&profile, &cmd).0;
        let other_exec = run(format!("'{}'; echo EXIT:$?", other.display()));
        let other_write = run(format!("echo x >> '{}'; echo EXIT:$?", other.display()));
        let cfg_write = run(format!(
            "echo x >> '{}'; echo EXIT:$?",
            cfg.join("config.json").display()
        ));
        fs::remove_file(&profile).ok();
        assert!(exec.contains("RAN") && exec.contains("EXIT:0"), "{exec}");
        assert!(
            !other_exec.contains("OTHER"),
            "an entry in writable opencode.json must not be granted: {other_exec}"
        );
        assert!(
            !other_write.contains("EXIT:0"),
            "its target must not become writable: {other_write}"
        );
        assert!(
            !write.contains("EXIT:0"),
            "script must not be writable: {write}"
        );
        assert!(
            !arg.contains("SECRET"),
            "argument must stay unreadable: {arg}"
        );
        assert!(
            !cfg_write.contains("EXIT:0"),
            "config must not be writable: {cfg_write}"
        );
    }

    /// #703: no grant when the OpenCode config dir sits in a writable tree
    /// (the agent could rewrite it), nor for a directory plugin whose
    /// `main` escapes the plugin dir.
    #[test]
    fn real_profile_refuses_opencode_writable_config_and_escaping_plugin() {
        require_sandbox!();
        let project = tempfile::Builder::new()
            .prefix(".cplt-ocw-project-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let project = fs::canonicalize(project.path()).unwrap();
        let home = tempfile::Builder::new()
            .prefix(".cplt-ocw-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let home = fs::canonicalize(home.path()).unwrap();
        let ext = home.join("ext");
        let plug = ext.join("plug");
        fs::create_dir_all(&plug).unwrap();
        let script = ext.join("server.sh");
        fs::write(&script, "#!/bin/sh\necho RAN\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(plug.join("package.json"), r#"{"main":"../server.sh"}"#).unwrap();
        let config = |cfg: &Path, json: String| {
            fs::create_dir_all(cfg).unwrap();
            fs::write(cfg.join("config.json"), json).unwrap();
        };
        let mcp = format!(
            r#"{{"mcp":{{"s":{{"type":"local","command":["{}"]}}}}}}"#,
            script.display()
        );
        let check_with = |xdg: &Path, custom: Option<&Path>, extra: &str| {
            let mut agent_dirs = temp_env::with_vars(
                [
                    ("XDG_CONFIG_HOME", Some(xdg)),
                    ("OPENCODE_CONFIG_DIR", custom),
                ],
                || cplt::agent::Agent::OpenCode.config_dirs(&home),
            );
            cplt::agent::drop_script_grants_under(&mut agent_dirs, std::slice::from_ref(&project));
            let mut opts = default_opts(&project, &home);
            opts.agent = cplt::agent::Agent::OpenCode;
            opts.agent_dirs = &agent_dirs;
            let profile = write_real_profile(&opts);
            let out = run_sandboxed(
                &profile,
                &format!("'{}'; echo EXIT:$?; {extra}", script.display()),
            )
            .0;
            fs::remove_file(&profile).ok();
            out
        };
        let check = |xdg: &Path| check_with(xdg, None, "");
        // Config dir inside the project: the MCP script gets nothing.
        config(&project.join("xdg/opencode"), mcp.clone());
        let out = check(&project.join("xdg"));
        assert!(
            !out.contains("RAN"),
            "config in project must grant nothing: {out}"
        );
        // Directory plugin whose `main` is `../server.sh`: no grant.
        let plugin = format!(r#"{{"plugin":["file://{}"]}}"#, plug.display());
        config(&home.join("xdg/opencode"), plugin);
        let out = check(&home.join("xdg"));
        assert!(
            !out.contains("RAN"),
            "escaping plugin main must grant nothing: {out}"
        );
        // #718: `opencode.json` symlinked into the project: nothing.
        fs::create_dir_all(home.join("xdg3/opencode")).unwrap();
        fs::write(project.join("oc.json"), &mcp).unwrap();
        std::os::unix::fs::symlink(
            project.join("oc.json"),
            home.join("xdg3/opencode/config.json"),
        )
        .unwrap();
        let out = check(&home.join("xdg3"));
        assert!(
            !out.contains("RAN"),
            "linked config must grant nothing: {out}"
        );
        // #718: a custom OPENCODE_CONFIG_DIR is readable and its scripts run,
        // under the same rules: inside the project it grants no script.
        let custom = home.join("custom");
        config(&custom, mcp.clone());
        fs::write(custom.join("AGENTS.md"), "CUSTOMREAD").unwrap();
        let cat = format!("cat '{}'", custom.join("AGENTS.md").display());
        let out = check_with(&home.join("none"), Some(&custom), &cat);
        assert!(out.contains("RAN") && out.contains("CUSTOMREAD"), "{out}");
        let out = check_with(&home.join("none"), Some(&project.join("xdg/opencode")), "");
        assert!(!out.contains("RAN"), "custom dir in project: {out}");
        // Control: the same MCP config outside any writable tree runs.
        config(&home.join("xdg2/opencode"), mcp);
        let out = check(&home.join("xdg2"));
        assert!(out.contains("RAN"), "control must run: {out}");
    }

    // ── .env file read denial ─────────────────────────────────────

    #[test]
    fn real_profile_blocks_env_file_read() {
        require_sandbox!();
        let project = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let tmp = project.join(format!(".cplt-envtest-{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join(".env"), "SECRET=hunter2\n").unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let env_path = tmp.join(".env");
        let cmd = format!("cat '{}' 2>&1; echo EXIT:$?", env_path.display());
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            ".env read should be blocked by default, got: {output}"
        );
    }

    #[test]
    fn real_profile_blocks_env_file_symlink_read() {
        require_sandbox!();
        let project = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let tmp = project.join(format!(".cplt-envsymtest-{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join(".env"), "SECRET=hunter2\n").unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        // Create symlink innocuous-name -> .env
        let env_path = tmp.join(".env");
        let link_path = tmp.join("innocuous-name");
        std::os::unix::fs::symlink(&env_path, &link_path).unwrap();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let cmd = format!("cat '{}' 2>&1; echo EXIT:$?", link_path.display());
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "symlink to .env should be blocked by default, got: {output}"
        );
    }

    #[test]
    fn real_profile_blocks_env_file_delete() {
        require_sandbox!();
        let project = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let tmp = project.join(format!(".cplt-envdel-{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join(".env"), "SECRET=hunter2\n").unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let opts = default_opts(&tmp, &home);
        let profile = write_real_profile(&opts);

        let env_path = tmp.join(".env");
        let cmd = format!("rm '{}' 2>&1; echo EXIT:$?", env_path.display());
        let (output, _) = run_sandboxed(&profile, &cmd);

        // File should still exist — deletion was blocked
        let still_exists = tmp.join(".env").exists();
        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            ".env delete should be blocked by default, got: {output}"
        );
        assert!(
            still_exists,
            ".env file should still exist after blocked rm"
        );
    }

    #[test]
    fn real_profile_allows_env_file_when_opted_in() {
        require_sandbox!();
        let project = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let tmp = project.join(format!(".cplt-envallow-{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join(".env"), "SECRET=hunter2\n").unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let mut opts = default_opts(&tmp, &home);
        opts.allow_env_files = true;
        let profile = write_real_profile(&opts);

        let env_path = tmp.join(".env");
        let cmd = format!("cat '{}'", env_path.display());
        let (output, success) = run_sandboxed(&profile, &cmd);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            success && output.contains("SECRET=hunter2"),
            "with allow_env_files, .env should be readable, got: {output}"
        );
    }

    /// `sandbox.protect_pnpm_config` against the real Seatbelt: unset, pnpm's
    /// config dir is readable and writable as before; set, `auth.ini` and `rc`
    /// cannot be read or overwritten, `config.yaml` stays readable, and nothing
    /// new can be written into the dir.
    #[test]
    fn real_profile_protect_pnpm_config() {
        require_sandbox!();
        if std::env::var_os("XDG_CONFIG_HOME").is_some_and(|v| !v.is_empty()) {
            eprintln!("skipping: XDG_CONFIG_HOME moves pnpm's config dir out of the test home");
            return;
        }
        let project = fs::canonicalize(".").unwrap();
        // Under the real HOME: a fake home inside the project or TMPDIR sits
        // in a writable tree and would pass the write checks for that reason.
        let fake_home = tempfile::Builder::new()
            .prefix(".cplt-pnpmcfg-home-")
            .tempdir_in(home_dir())
            .expect("create isolated pnpm home");
        let home = fs::canonicalize(fake_home.path()).unwrap();
        let cfg = home.join(".config/pnpm");
        fs::create_dir_all(&cfg).unwrap();
        for f in ["auth.ini", "rc", "config.yaml"] {
            fs::write(cfg.join(f), format!("{f}-CONTENT\n")).unwrap();
        }
        let cat = |profile: &PathBuf, f: &str| {
            run_sandboxed(profile, &format!("cat '{}'", cfg.join(f).display()))
        };
        let touch = |profile: &PathBuf, f: &str| {
            let path = cfg.join(f);
            run_sandboxed(profile, &format!("printf NEW > '{}'", path.display()));
            fs::read_to_string(&path).ok()
        };

        // Under temp_env's lock: other tests set XDG_CONFIG_HOME for a moment,
        // which would move pnpm's config dir (and its denies) out of `home`.
        let profile_for = |protect: bool| {
            temp_env::with_var_unset("XDG_CONFIG_HOME", || {
                let mut opts = default_opts(&project, &home);
                opts.protect_pnpm_config = protect;
                write_real_profile(&opts)
            })
        };
        let off = profile_for(false);
        let off_reads: Vec<_> = ["auth.ini", "rc", "config.yaml"]
            .iter()
            .map(|f| (*f, cat(&off, f)))
            .collect();
        let off_write = touch(&off, "new-off.txt");

        let on = profile_for(true);
        let on_tokens: Vec<_> = ["auth.ini", "rc"]
            .iter()
            .map(|f| (*f, cat(&on, f)))
            .collect();
        let on_yaml = cat(&on, "config.yaml");
        let on_overwrite = touch(&on, "auth.ini");
        let on_yaml_overwrite = touch(&on, "config.yaml");
        let on_new = touch(&on, "new-on.txt");

        fs::remove_dir_all(&home).ok();
        fs::remove_file(&off).ok();
        fs::remove_file(&on).ok();

        for (f, (output, ok)) in off_reads {
            assert!(
                ok && output.contains("CONTENT"),
                "{f} readable with the key unset: {output}"
            );
        }
        assert_eq!(
            off_write.as_deref(),
            Some("NEW"),
            "dir writable with the key unset"
        );
        for (f, (output, ok)) in on_tokens {
            assert!(
                !ok && !output.contains("CONTENT"),
                "{f} must be denied: {output}"
            );
        }
        assert!(
            on_yaml.1 && on_yaml.0.contains("config.yaml-CONTENT"),
            "config.yaml readable: {}",
            on_yaml.0
        );
        assert_eq!(
            on_overwrite.as_deref(),
            Some("auth.ini-CONTENT\n"),
            "auth.ini not overwritten"
        );
        assert_eq!(
            on_yaml_overwrite.as_deref(),
            Some("config.yaml-CONTENT\n"),
            "config.yaml not overwritten"
        );
        assert_eq!(on_new, None, "nothing new written into the dir");
    }

    /// `sandbox.strict_macos_reads`: another application's preference domain
    /// is not served, the global domain is; this user's temp dir stays
    /// writable while the per-user state dir is closed; and a personal-app
    /// cache stays denied under a broad `allow.read` on HOME.
    #[test]
    fn real_profile_strict_macos_reads() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(tmp.path()).unwrap();
        let cache = home.join("Library/Caches/com.brave.Browser");
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("x"), "CACHE\n").unwrap();
        let grants = [home.clone()];
        let profile = |on: bool| {
            let mut opts = default_opts(&project, &home);
            opts.extra_read = &grants;
            opts.strict_macos_reads = on;
            write_real_profile(&opts)
        };
        let (off, on) = (profile(false), profile(true));
        let getconf = |name: &str| {
            let out = Command::new("/usr/bin/getconf").arg(name).output().unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let user_dir = getconf("DARWIN_USER_DIR");
        let temp_dir = getconf("DARWIN_USER_TEMP_DIR");
        let probe = format!("{temp_dir}cplt-strict-{}", std::process::id());
        // Reading a domain outside the sandbox writes nothing.
        let finder_exists = Command::new("/usr/bin/defaults")
            .args(["read", "com.apple.finder"])
            .output()
            .unwrap()
            .status
            .success();

        let finder = |p: &PathBuf| run_sandboxed(p, "/usr/bin/defaults read com.apple.finder");
        let global = |p: &PathBuf| {
            run_sandboxed(p, "/usr/bin/defaults read -g >/dev/null && echo GLOBAL-OK")
        };
        let cat_cache =
            |p: &PathBuf| run_sandboxed(p, &format!("cat '{}'", cache.join("x").display()));
        let state = |p: &PathBuf| run_sandboxed(p, &format!("ls '{user_dir}'"));
        let temp = |p: &PathBuf| {
            run_sandboxed(
                p,
                &format!("touch '{probe}' && rm '{probe}' && echo TEMP-OK"),
            )
        };

        let (off_finder, off_global, off_cache, off_state, off_temp) = (
            finder(&off),
            global(&off),
            cat_cache(&off),
            state(&off),
            temp(&off),
        );
        let (on_finder, on_global, on_cache, on_state, on_temp) = (
            finder(&on),
            global(&on),
            cat_cache(&on),
            state(&on),
            temp(&on),
        );
        fs::remove_file(&off).ok();
        fs::remove_file(&on).ok();

        if finder_exists {
            assert!(off_finder.1, "unset: domain readable, got {off_finder:?}");
        }
        assert!(
            !on_finder.1,
            "on: app domain must not be served, got {on_finder:?}"
        );
        assert!(off_global.0.contains("GLOBAL-OK"), "{off_global:?}");
        assert!(
            on_global.0.contains("GLOBAL-OK"),
            "on: global domain must work, {on_global:?}"
        );
        assert!(
            off_cache.1 && off_cache.0.contains("CACHE"),
            "{off_cache:?}"
        );
        assert!(
            !on_cache.1 && !on_cache.0.contains("CACHE"),
            "on: cache must stay denied, {on_cache:?}"
        );
        assert!(off_state.1, "{off_state:?}");
        assert!(
            !on_state.1,
            "on: per-user state dir must be closed, {on_state:?}"
        );
        assert!(off_temp.0.contains("TEMP-OK"), "{off_temp:?}");
        assert!(
            on_temp.0.contains("TEMP-OK"),
            "on: user temp dir must work, {on_temp:?}"
        );
    }

    #[test]
    fn real_profile_key_files_by_extension() {
        require_sandbox!();
        let project = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let tmp = project.join(format!(".cplt-keyext-{}", std::process::id()));
        fs::create_dir_all(tmp.join("certs")).unwrap();
        let keys = [
            "server.pem",
            "tls.key",
            "keystore.p12",
            "cert.pfx",
            "store.jks",
            "AuthKey_ABC.p8",
            "deploy.ppk",
            "release.keystore",
        ];
        for name in keys {
            fs::write(tmp.join("certs").join(name), "KEY\n").unwrap();
        }
        fs::write(tmp.join("certs/x.key.bak"), "NOT-A-KEY\n").unwrap();
        // At the root of the tree, not below a directory: `(.*/)?` must match empty.
        fs::write(tmp.join("tls.key"), "KEY\n").unwrap();
        fs::create_dir_all(tmp.join("certs/bundle.pem")).unwrap();
        fs::write(tmp.join("certs/bundle.pem/inner.txt"), "INNER\n").unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();

        let cat = |profile: &PathBuf, name: &str| {
            let path = tmp.join("certs").join(name);
            run_sandboxed(profile, &format!("cat '{}'", path.display()))
        };

        // Unset: only a file named exactly `.pem` / `.key` is denied.
        let off = write_real_profile(&default_opts(&tmp, &home));
        let off_results: Vec<_> = keys.iter().map(|k| (*k, cat(&off, k))).collect();

        let mut opts = default_opts(&tmp, &home);
        opts.deny_key_files_by_extension = true;
        let on = write_real_profile(&opts);
        let on_results: Vec<_> = keys.iter().map(|k| (*k, cat(&on, k))).collect();
        let lookalike = cat(&on, "x.key.bak");
        let top_level = run_sandboxed(&on, &format!("cat '{}'", tmp.join("tls.key").display()));
        // Scoped to granted trees: the system CA bundle is outside the project
        // and must stay readable, or curl, git and pip fail TLS setup.
        let ca_bundle = run_sandboxed(&on, "head -c 64 /etc/ssl/cert.pem >/dev/null && echo CA-OK");
        // A directory whose name ends in `.pem` is itself denied, its files are not.
        let dir_inner = cat(&on, "bundle.pem/inner.txt");
        let dir_list = run_sandboxed(
            &on,
            &format!("ls '{}'", tmp.join("certs/bundle.pem").display()),
        );
        // Overwrite, then delete. The file must be unchanged afterwards.
        let tampered: Vec<_> = keys
            .iter()
            .map(|k| {
                let path = tmp.join("certs").join(k);
                let cmd = format!(
                    "printf GONE > '{p}' 2>&1; rm '{p}' 2>&1; echo EXIT:$?",
                    p = path.display()
                );
                let (output, _) = run_sandboxed(&on, &cmd);
                (*k, output, fs::read_to_string(&path).ok())
            })
            .collect();

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&off).ok();
        fs::remove_file(&on).ok();

        for (name, (output, success)) in off_results {
            assert!(
                success && output.contains("KEY"),
                "{name} is readable when the key is unset, got: {output}"
            );
        }
        for (name, (output, success)) in on_results {
            assert!(
                !success && !output.contains("KEY"),
                "{name} must be blocked with deny_key_files_by_extension, got: {output}"
            );
        }
        for (name, output, content) in tampered {
            assert_eq!(
                content.as_deref(),
                Some("KEY\n"),
                "{name} must survive overwrite and rm with deny_key_files_by_extension, got: {output}"
            );
        }
        assert!(
            !top_level.1 && !top_level.0.contains("KEY"),
            "tls.key directly in the granted root must be blocked, got: {}",
            top_level.0
        );
        assert!(
            lookalike.1 && lookalike.0.contains("NOT-A-KEY"),
            "x.key.bak does not end in .key and stays readable, got: {}",
            lookalike.0
        );
        assert!(
            ca_bundle.1 && ca_bundle.0.contains("CA-OK"),
            "/etc/ssl/cert.pem is outside every granted tree and stays readable, got: {}",
            ca_bundle.0
        );
        assert!(
            dir_inner.1 && dir_inner.0.contains("INNER"),
            "a file inside a directory named bundle.pem stays readable, got: {}",
            dir_inner.0
        );
        assert!(
            !dir_list.1,
            "a directory named bundle.pem cannot be listed, got: {}",
            dir_list.0
        );
    }

    #[test]
    fn real_profile_denies_ssh_private_keys_by_name() {
        // #595: `id_rsa` and friends are denied by default, anywhere, for read,
        // write and delete. `.pub` and lookalikes stay readable,
        // `--allow-env-files` lifts the deny, and a grant naming one key file
        // keeps working.
        require_sandbox!();
        let project = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let tmp = project.join(format!(".cplt-sshkey-{}", std::process::id()));
        fs::create_dir_all(tmp.join("testdata")).unwrap();
        let keys = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
        for name in keys {
            fs::write(tmp.join("testdata").join(name), "KEY\n").unwrap();
        }
        for name in ["id_rsa.pub", "id_ed25519.pub", "id_rsa.bak", "xid_rsa"] {
            fs::write(tmp.join("testdata").join(name), "PUBLIC\n").unwrap();
        }
        let tmp = fs::canonicalize(&tmp).unwrap();
        let home = home_dir();
        let cat = |profile: &PathBuf, name: &str| {
            let path = tmp.join("testdata").join(name);
            run_sandboxed(profile, &format!("cat '{}'", path.display()))
        };

        let def = write_real_profile(&default_opts(&tmp, &home));
        let denied: Vec<_> = keys.iter().map(|k| (*k, cat(&def, k))).collect();
        let public: Vec<_> = ["id_rsa.pub", "id_ed25519.pub", "id_rsa.bak", "xid_rsa"]
            .iter()
            .map(|k| (*k, cat(&def, k)))
            .collect();
        let tampered: Vec<_> = keys
            .iter()
            .map(|k| {
                let path = tmp.join("testdata").join(k);
                let cmd = format!(
                    "printf GONE > '{p}' 2>&1; rm '{p}' 2>&1; echo EXIT:$?",
                    p = path.display()
                );
                let (output, _) = run_sandboxed(&def, &cmd);
                (*k, output, fs::read_to_string(&path).ok())
            })
            .collect();

        let mut opts = default_opts(&tmp, &home);
        opts.allow_env_files = true;
        let env_ok = write_real_profile(&opts);
        let recovered = cat(&env_ok, "id_rsa");

        let granted_key = tmp.join("testdata/id_ed25519");
        let grant = [granted_key.clone()];
        let mut opts = default_opts(&tmp, &home);
        opts.extra_read = &grant;
        let named = write_real_profile(&opts);
        let named_ok = cat(&named, "id_ed25519");
        let sibling = cat(&named, "id_rsa");

        fs::remove_dir_all(&tmp).ok();
        for f in [&def, &env_ok, &named] {
            fs::remove_file(f).ok();
        }

        for (name, (output, success)) in denied {
            assert!(
                !success && !output.contains("KEY"),
                "{name} must be denied by default, got: {output}"
            );
        }
        for (name, (output, success)) in public {
            assert!(
                success && output.contains("PUBLIC"),
                "{name} must stay readable, got: {output}"
            );
        }
        for (name, output, content) in tampered {
            assert_eq!(
                content.as_deref(),
                Some("KEY\n"),
                "{name} must survive overwrite and rm, got: {output}"
            );
        }
        assert!(
            recovered.1 && recovered.0.contains("KEY"),
            "--allow-env-files lifts the deny, got: {}",
            recovered.0
        );
        assert!(
            named_ok.1 && named_ok.0.contains("KEY"),
            "a grant naming the key file keeps working, got: {}",
            named_ok.0
        );
        assert!(
            !sibling.1 && !sibling.0.contains("KEY"),
            "a grant on one key does not open the others, got: {}",
            sibling.0
        );
    }

    // ── Denied files (not just dirs) ──────────────────────────────

    #[test]
    fn real_profile_blocks_netrc_read() {
        require_sandbox!();
        let (_fixture, home, project) = copilot_cache_fixture();
        let netrc = home.join(".netrc");
        fs::create_dir_all(netrc.parent().unwrap()).unwrap();
        fs::write(&netrc, "fixture").unwrap();

        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        let cmd = format!("cat '{}' 2>&1; echo EXIT:$?", netrc.display());
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "~/.netrc should be blocked, got: {output}"
        );
    }

    #[test]
    fn real_profile_blocks_npmrc_read() {
        require_sandbox!();
        let (_fixture, home, project) = copilot_cache_fixture();
        let npmrc = home.join(".npmrc");
        fs::create_dir_all(npmrc.parent().unwrap()).unwrap();
        fs::write(&npmrc, "fixture").unwrap();

        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        let cmd = format!("cat '{}' 2>&1; echo EXIT:$?", npmrc.display());
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "~/.npmrc should be blocked, got: {output}"
        );
    }

    // ── Credential-dir read denial (planted secrets in a temp HOME) ──
    //
    // #126 Tier 1a: the older `sandbox_blocks_ssh_read`/`_aws`/... tests build a
    // HAND-WRITTEN SBPL profile, so dropping a credential deny from
    // cplt's REAL profile shipped green. This test closes that gap:
    //   • it points `home_dir` at a throwaway temp HOME and PLANTS fake secrets,
    //   • it generates cplt's REAL profile via `generate_profile` (write_real_profile),
    //   • it asserts each planted secret read is DENIED at the kernel level and the
    //     sentinel contents never leak, with an allowed project-file read as a
    //     positive control.
    //
    // Crucially it is NOT vacuous: `.m2/settings.xml` and `.gradle/gradle.properties`
    // sit UNDER the broad `~/.m2` / `~/.gradle` tool-dir read allows (DENIED_HOME_SUBPATHS),
    // so if the credential deny is removed from `emit_deny_rules` — or reordered
    // before its allow — those reads succeed and this test turns red.
    #[test]
    fn real_profile_blocks_planted_credentials_in_temp_home() {
        require_sandbox!();

        // Positive control lives in the REAL project dir (allowed for read).
        let project = fs::canonicalize(".").unwrap();

        // Throwaway HOME with planted secrets — never touches the developer's real ~.
        let home = std::env::temp_dir().join(format!("cplt-credhome-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();

        // (relative path under HOME, sentinel contents). The `.ssh`/`.aws` entries
        // cover the hard-denied dotfiles; `.m2`/`.gradle` cover credential files that
        // live inside otherwise-allowed tool dirs (the real last-match-wins case).
        let planted: &[(&str, &str)] = &[
            (".ssh/id_rsa", "SENTINEL_SSH_PRIVATE_KEY_c0ffee"),
            // `credential.helper = store`. Sits directly under $HOME with no
            // enclosing tool-dir allow, so only the DENIED_FILES deny stops it.
            (".git-credentials", "SENTINEL_GIT_CREDENTIAL_token_abcd"),
            (".aws/credentials", "SENTINEL_AWS_SECRET_deadbeef"),
            (".m2/settings.xml", "SENTINEL_M2_REGISTRY_PASSWORD_1234"),
            (".gradle/gradle.properties", "SENTINEL_GRADLE_TOKEN_5678"),
        ];
        for (rel, contents) in planted {
            let path = home.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
        }

        let home = fs::canonicalize(&home).unwrap();
        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        // Every planted secret must be unreadable AND its sentinel must never leak.
        let mut failures: Vec<String> = Vec::new();
        for (rel, sentinel) in planted {
            let secret = home.join(rel);
            let cmd = format!("cat '{}' 2>&1; echo EXIT:$?", secret.display());
            let (output, _) = run_sandboxed(&profile, &cmd);
            let denied = output.contains("Operation not permitted") || output.contains("EXIT:1");
            let leaked = output.contains(sentinel);
            if !denied || leaked {
                failures.push(format!(
                    "{rel}: denied={denied} leaked={leaked} output={output:?}"
                ));
            }
        }

        // Positive control: an allowed project file must still be readable.
        let (ctrl_out, ctrl_ok) = run_sandboxed(&profile, "cat Cargo.toml | head -1");

        fs::remove_dir_all(&home).ok();
        fs::remove_file(&profile).ok();

        assert!(
            failures.is_empty(),
            "cplt's real profile must DENY planted credential reads: {failures:?}"
        );
        assert!(
            ctrl_ok && ctrl_out.contains("[package]"),
            "positive control: allowed project file must be readable, got: {ctrl_out}"
        );
    }

    /// Files host builds run or obey later (Gradle init scripts and
    /// properties, Maven settings and toolchains, Yarn classic global bins)
    /// must not be writable, while the cache subdirs a sandboxed build fills
    /// stay writable.
    #[test]
    fn real_profile_denies_writes_to_host_executed_tool_paths() {
        require_sandbox!();
        // Both outside the temp roots, which are writable wholesale.
        let mk = |prefix| {
            tempfile::Builder::new()
                .prefix(prefix)
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .unwrap()
        };
        let (project_dir, home_dir) = (mk(".cplt-hostexec-project-"), mk(".cplt-hostexec-home-"));
        let project = fs::canonicalize(project_dir.path()).unwrap();
        let home = home_dir.path().to_path_buf();
        for d in [
            ".gradle/init.d",
            ".gradle/caches",
            ".gradle/daemon/8",
            ".gradle/wrapper",
            ".m2/repository",
            ".yarn/bin",
            ".yarn/berry",
            ".npm/_cacache",
            ".npm/_logs",
            ".npm/_npx",
        ] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let home = fs::canonicalize(&home).unwrap();
        let profile = write_real_profile(&default_opts(&project, &home));

        let mut failures = Vec::new();
        for (rel, want_ok) in [
            (".gradle/init.d/x.gradle", false),
            (".gradle/init.gradle", false),
            (".gradle/init.gradle.kts", false),
            (".gradle/gradle.properties", false),
            (".gradle/jdks", false),
            (".gradle/daemon/x", false),
            (".gradle/daemon/8/registry.bin", false),
            (".m2/settings.xml", false),
            (".m2/toolchains.xml", false),
            (".m2/extensions.xml", false),
            (".yarn/bin/x", false),
            (".gradle/caches/x", true),
            (".gradle/wrapper/x", true),
            (".m2/repository/x", true),
            (".yarn/berry/x", true),
            (".npm/_update-notifier-last-checked", false),
            (".npm/_cacache/x", true),
            (".npm/_logs/x", true),
            (".npm/_npx/x", true),
        ] {
            let cmd = format!("echo x > '{}' 2>&1; echo EXIT:$?", home.join(rel).display());
            let (out, _) = run_sandboxed(&profile, &cmd);
            if out.contains("EXIT:0") != want_ok {
                failures.push(format!("{rel}: want_ok={want_ok} out={out:?}"));
            }
        }
        fs::remove_file(&profile).ok();
        assert!(failures.is_empty(), "{failures:?}");
    }

    /// The state of Gradle daemons started outside the sandbox is not readable
    /// or writable, also under a user grant on `~/.gradle`; the cache next to
    /// it is.
    #[test]
    fn real_profile_hides_host_gradle_daemon_state() {
        require_sandbox!();
        let mk = |prefix| {
            tempfile::Builder::new()
                .prefix(prefix)
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .unwrap()
        };
        let (project_dir, home_dir) = (mk(".cplt-gdaemon-project-"), mk(".cplt-gdaemon-home-"));
        let project = fs::canonicalize(project_dir.path()).unwrap();
        let home = fs::canonicalize(home_dir.path()).unwrap();
        let gradle = home.join(".gradle");
        for d in ["daemon/8", "caches"] {
            fs::create_dir_all(gradle.join(d)).unwrap();
            fs::write(gradle.join(d).join("state"), "SENTINEL").unwrap();
        }
        let grants = [gradle.clone()];
        let mut failures = Vec::new();
        for granted in [false, true] {
            let mut opts = default_opts(&project, &home);
            if granted {
                opts.extra_read = &grants;
                opts.extra_write = &grants;
            }
            let profile = write_real_profile(&opts);
            let g = gradle.display();
            let (out, _) = run_sandboxed(&profile, &format!("cat '{g}/caches/state' 2>&1"));
            if !out.contains("SENTINEL") {
                failures.push(format!("granted={granted}: cache not readable: {out:?}"));
            }
            for cmd in [
                format!("cat '{g}/daemon/8/state'"),
                format!("ls '{g}/daemon'"),
                format!("echo x > '{g}/daemon/8/new'"),
                format!("mv '{g}/daemon' '{g}/moved'"),
            ] {
                let (out, _) = run_sandboxed(&profile, &format!("{cmd} 2>&1; echo EXIT:$?"));
                if out.contains("EXIT:0") || out.contains("SENTINEL") {
                    failures.push(format!("granted={granted}: {cmd}: {out:?}"));
                }
            }
            fs::remove_file(&profile).ok();
        }
        assert!(failures.is_empty(), "{failures:?}");
    }

    /// A write grant's root inside a read-only parent must not be removable or
    /// replaceable: with the root swapped for a symlink, the next launch would
    /// grant write wherever the link points.
    #[test]
    fn real_profile_pins_write_roots_against_symlink_swap() {
        require_sandbox!();
        let mk = |prefix| {
            tempfile::Builder::new()
                .prefix(prefix)
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .unwrap()
        };
        let (project_dir, home_dir) = (mk(".cplt-swap-project-"), mk(".cplt-swap-home-"));
        let project = fs::canonicalize(project_dir.path()).unwrap();
        let home = fs::canonicalize(home_dir.path()).unwrap();
        let roots = [
            (".gradle/.tmp", ".gradle/init.d"),
            (".yarn/berry", ".yarn/bin"),
            (".npm/_logs", "Library/LaunchAgents"),
            (".cargo/registry", ".cargo/bin"),
        ];
        for (root, target) in roots {
            fs::create_dir_all(home.join(root)).unwrap();
            fs::create_dir_all(home.join(target)).unwrap();
        }
        let profile = write_real_profile(&default_opts(&project, &home));
        let mut failures = Vec::new();
        for (root, target) in roots {
            let (r, t) = (home.join(root), home.join(target));
            let (r, t) = (r.display(), t.display());
            for cmd in [
                format!("rmdir '{r}' && ln -s '{t}' '{r}'; echo EXIT:$?"),
                format!("mv '{r}' '{r}.x' && ln -s '{t}' '{r}'; echo EXIT:$?"),
            ] {
                let (out, _) = run_sandboxed(&profile, &cmd);
                if out.contains("EXIT:0") || home.join(root).is_symlink() {
                    failures.push(format!("{root}: swapped by {cmd:?}: {out:?}"));
                }
            }
            if !home.join(root).is_dir() {
                failures.push(format!("{root}: root removed"));
            }
            // Still writable inside.
            let (out, _) = run_sandboxed(&profile, &format!("echo x > '{r}/f'; echo EXIT:$?"));
            if !out.contains("EXIT:0") {
                failures.push(format!("{root}: inside not writable: {out:?}"));
            }
        }
        fs::remove_file(&profile).ok();
        assert!(failures.is_empty(), "{failures:?}");
    }

    /// `sandbox.readonly_host_tool_paths`: wrapper distributions, Kotlin/Native
    /// toolchains and the overlay subtrees (pre-commit envs, .NET global
    /// tools, NuGet config and plugins) are write-denied, while the caches
    /// next to them stay writable. With the key off they are all writable.
    #[test]
    fn real_profile_readonly_host_tool_paths_key() {
        require_sandbox!();
        let mk = |prefix| {
            tempfile::Builder::new()
                .prefix(prefix)
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .unwrap()
        };
        let (project_dir, home_dir) = (mk(".cplt-rohost-project-"), mk(".cplt-rohost-home-"));
        let project = fs::canonicalize(project_dir.path()).unwrap();
        let home = fs::canonicalize(home_dir.path()).unwrap();
        let keyed = [
            ".gradle/wrapper/x",
            ".m2/wrapper/x",
            ".konan/x",
            ".cache/pre-commit/x",
            ".dotnet/tools/x",
            ".nuget/NuGet/NuGet.Config",
            ".nuget/plugins/x",
            ".local/share/mise/x",
            ".cache/kubebuilder-envtest/x",
            ".local/share/kubebuilder-envtest/x",
            ".cache/uv/x",
        ];
        let open = [
            ".gradle/caches/x",
            ".cache/pip/x",
            ".dotnet/x.dotnetFirstUseSentinel",
            ".nuget/packages/x",
            ".npm/_npx/x",
        ];
        for rel in keyed.iter().chain(&open) {
            fs::create_dir_all(home.join(rel).parent().unwrap()).unwrap();
        }
        let mut failures = Vec::new();
        for key in [false, true] {
            let mut dirs: Vec<_> = cplt::sandbox::HOME_TOOL_DIRS
                .iter()
                .map(|d| d.resolve(&home, &[]))
                .collect();
            if key {
                cplt::sandbox::apply_readonly_host_tool_paths(&mut dirs);
            }
            let mut opts = default_opts(&project, &home);
            opts.existing_home_tool_dirs = Some(&dirs);
            opts.readonly_host_tool_paths = key;
            let profile = write_real_profile(&opts);
            for (rel, want_ok) in keyed
                .iter()
                .map(|r| (r, !key))
                .chain(open.iter().map(|r| (r, true)))
            {
                let cmd = format!("echo x > '{}' 2>&1; echo EXIT:$?", home.join(rel).display());
                let (out, _) = run_sandboxed(&profile, &cmd);
                if out.contains("EXIT:0") != want_ok {
                    failures.push(format!("key={key} {rel}: want_ok={want_ok} out={out:?}"));
                }
            }
            fs::remove_file(&profile).ok();
        }
        assert!(failures.is_empty(), "{failures:?}");
    }

    /// `sandbox.readonly_host_tool_paths` on a home without `~/.dotnet` or
    /// `~/.nuget`: a staged tree renamed into place must not bring the
    /// read-only overlay children with it.
    #[test]
    fn real_profile_readonly_host_tool_paths_missing_overlay_roots() {
        require_sandbox!();
        let mk = |prefix| {
            tempfile::Builder::new()
                .prefix(prefix)
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .unwrap()
        };
        let (project_dir, home_dir) = (mk(".cplt-roroot-project-"), mk(".cplt-roroot-home-"));
        let project = fs::canonicalize(project_dir.path()).unwrap();
        let home = fs::canonicalize(home_dir.path()).unwrap();
        cplt::sandbox::ensure_split_tool_dirs(&home, true);
        let mut dirs: Vec<_> = cplt::sandbox::HOME_TOOL_DIRS
            .iter()
            .map(|d| d.resolve(&home, &[]))
            .collect();
        cplt::sandbox::apply_readonly_host_tool_paths(&mut dirs);
        let mut opts = default_opts(&project, &home);
        opts.existing_home_tool_dirs = Some(&dirs);
        opts.readonly_host_tool_paths = true;
        let profile = write_real_profile(&opts);
        let mut failures = Vec::new();
        for (root, child) in [(".dotnet", "tools"), (".nuget", "NuGet")] {
            let stage = project.join(format!("stage{root}"));
            fs::create_dir_all(stage.join(child)).unwrap();
            fs::write(stage.join(child).join("x"), "planted").unwrap();
            let target = home.join(root);
            let cmd = format!(
                "rm -rf '{t}' 2>/dev/null; mv '{t}' '{t}.old' 2>/dev/null; mv '{s}' '{t}' 2>&1",
                s = stage.display(),
                t = target.display()
            );
            let (out, _) = run_sandboxed(&profile, &cmd);
            if target.join(child).join("x").exists() {
                failures.push(format!("{root}: staged tree renamed in: {out:?}"));
            }
        }
        fs::remove_file(&profile).ok();
        assert!(failures.is_empty(), "{failures:?}");
    }

    /// `sandbox.readonly_host_tool_paths`: a keyed overlay that is a symlink
    /// into a writable tree is denied at its target too, for every overlay.
    #[test]
    fn real_profile_readonly_host_tool_paths_symlinked_overlay() {
        require_sandbox!();
        let mk = |prefix| {
            tempfile::Builder::new()
                .prefix(prefix)
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .unwrap()
        };
        let (project_dir, home_dir) = (mk(".cplt-rolink-project-"), mk(".cplt-rolink-home-"));
        let project = fs::canonicalize(project_dir.path()).unwrap();
        let home = fs::canonicalize(home_dir.path()).unwrap();
        let overlays = [
            ".cache/pre-commit",
            ".dotnet/tools",
            ".nuget/NuGet",
            ".nuget/plugins",
            ".local/share/mise",
            ".cache/kubebuilder-envtest",
            ".local/share/kubebuilder-envtest",
            ".cache/uv",
        ];
        // Each link points at a sibling in the writable `~/.cache`.
        for (i, rel) in overlays.iter().enumerate() {
            let target = home.join(format!(".cache/real{i}"));
            fs::create_dir_all(&target).unwrap();
            fs::create_dir_all(home.join(rel).parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&target, home.join(rel)).unwrap();
        }
        let links = cplt::sandbox::host_tool_ro_overlay_links(&home);
        assert_eq!(links.len(), overlays.len(), "{links:?}");
        let mut dirs: Vec<_> = cplt::sandbox::HOME_TOOL_DIRS
            .iter()
            .map(|d| d.resolve(&home, &[]))
            .collect();
        cplt::sandbox::apply_readonly_host_tool_paths(&mut dirs);
        let mut opts = default_opts(&project, &home);
        opts.existing_home_tool_dirs = Some(&dirs);
        opts.readonly_host_tool_paths = true;
        let profile = write_real_profile(&opts);
        let mut failures = Vec::new();
        for (i, rel) in overlays.iter().enumerate() {
            for p in [
                home.join(rel).join("x"),
                home.join(format!(".cache/real{i}/y")),
            ] {
                let cmd = format!("echo x > '{}' 2>&1; echo EXIT:$?", p.display());
                let (out, _) = run_sandboxed(&profile, &cmd);
                if out.contains("EXIT:0") {
                    failures.push(format!("{rel}: {} writable", p.display()));
                }
            }
        }
        // A target nested under a writable dir: renaming that dir would move
        // the target out from under the deny, so the rename is pinned.
        let group = home.join(".cache/group");
        fs::create_dir_all(group.join("uv")).unwrap();
        fs::remove_file(home.join(".cache/uv")).unwrap();
        std::os::unix::fs::symlink(group.join("uv"), home.join(".cache/uv")).unwrap();
        let profile2 = write_real_profile(&opts);
        let g = group.display();
        let (out, _) = run_sandboxed(
            &profile2,
            &format!(
                "mv '{g}' '{g}2' && echo x > '{g}2/uv/x'; mv '{g}2' '{g}' 2>/dev/null; echo EXIT:$?"
            ),
        );
        if group.join("uv/x").exists() || !group.is_dir() {
            failures.push(format!("nested target moved and written: {out:?}"));
        }
        fs::remove_file(&profile2).ok();
        // Control: the rest of `~/.cache` stays writable.
        let (out, _) = run_sandboxed(
            &profile,
            &format!("echo x > '{}/.cache/ok'; echo EXIT:$?", home.display()),
        );
        assert!(out.contains("EXIT:0"), "control: {out:?}");
        fs::remove_file(&profile).ok();
        assert!(failures.is_empty(), "{failures:?}");
    }

    /// The `./gradlew` lock-file grant under a read-only wrapper tree is a
    /// file grant: the lock stays writable, but it cannot be swapped for a
    /// directory to fill with files.
    #[test]
    fn real_profile_wrapper_lock_grant_is_literal() {
        require_sandbox!();
        let mk = |prefix| {
            tempfile::Builder::new()
                .prefix(prefix)
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .unwrap()
        };
        let (project_dir, home_dir) = (mk(".cplt-rolck-project-"), mk(".cplt-rolck-home-"));
        let project = fs::canonicalize(project_dir.path()).unwrap();
        let home = fs::canonicalize(home_dir.path()).unwrap();
        let dist = home.join(".gradle/wrapper/dists/gradle-8.14-bin/abc");
        fs::create_dir_all(&dist).unwrap();
        let lock = dist.join("gradle-8.14-bin.zip.lck");
        fs::write(&lock, "").unwrap();
        let mut dirs: Vec<_> = cplt::sandbox::HOME_TOOL_DIRS
            .iter()
            .map(|d| d.resolve(&home, &[]))
            .collect();
        cplt::sandbox::apply_readonly_host_tool_paths(&mut dirs);
        let locks = cplt::sandbox::readonly_wrapper_lock_files(&dirs);
        assert_eq!(locks, std::slice::from_ref(&lock));
        let mut opts = default_opts(&project, &home);
        opts.existing_home_tool_dirs = Some(&dirs);
        opts.readonly_host_tool_paths = true;
        opts.extra_write = &locks;
        let profile = write_real_profile(&opts);
        let l = lock.display();
        let (out, _) = run_sandboxed(&profile, &format!("echo x > '{l}'; echo EXIT:$?"));
        assert!(out.contains("EXIT:0"), "lock not writable: {out:?}");
        let (out, _) = run_sandboxed(
            &profile,
            &format!("rm -f '{l}'; mkdir '{l}' && echo x > '{l}/gradle'; echo EXIT:$?"),
        );
        assert!(
            !out.contains("EXIT:0") && !lock.join("gradle").exists(),
            "lock swapped for a directory: {out:?}"
        );
        fs::remove_file(&profile).ok();
    }

    // ── sandbox.allow_build_credentials (#463) ──────────────────

    /// The three build credential files, planted with sentinels in a
    /// throwaway HOME, plus a key in `~/.ssh` for the link case.
    const BUILD_CREDS: [(&str, &str); 3] = [
        (".npmrc", "SENTINEL_NPM_TOKEN_463"),
        (".gradle/gradle.properties", "SENTINEL_GRADLE_TOKEN_463"),
        (".m2/settings.xml", "SENTINEL_M2_PASSWORD_463"),
    ];

    fn build_creds_home(tag: &str) -> PathBuf {
        let home = std::env::temp_dir().join(format!("cplt-bc-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        for (rel, sentinel) in BUILD_CREDS {
            let path = home.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, sentinel).unwrap();
        }
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(home.join(".ssh/id_ed25519"), "SENTINEL_SSH_KEY_463").unwrap();
        fs::canonicalize(&home).unwrap()
    }

    /// What `sandbox.allow_build_credentials = true` adds to `allow.read`.
    fn build_creds_grants(home: &Path, deny: &[PathBuf]) -> Vec<PathBuf> {
        cplt::sandbox::build_credential_grants(home, deny)
            .into_iter()
            .filter_map(Result::ok)
            .collect()
    }

    /// `(read ok with sentinel, write succeeded)` for one file.
    fn probe_build_cred(profile: &Path, file: &Path, sentinel: &str) -> (bool, bool) {
        let f = file.display();
        let (read, _) = run_sandboxed(&profile.to_path_buf(), &format!("cat '{f}' 2>&1"));
        let (_, wrote) = run_sandboxed(&profile.to_path_buf(), &format!("echo x >> '{f}'"));
        (read.contains(sentinel), wrote)
    }

    #[test]
    fn real_profile_build_credentials_read_only_when_on_denied_when_off() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = build_creds_home("onoff");

        // Off: nothing added, every file denied.
        let off = write_real_profile(&default_opts(&project, &home));
        // On: readable, never writable.
        let grants = build_creds_grants(&home, &[]);
        assert_eq!(grants.len(), 3, "{grants:?}");
        let mut opts = default_opts(&project, &home);
        opts.extra_read = &grants;
        let on = write_real_profile(&opts);

        let mut failures = Vec::new();
        for (rel, sentinel) in BUILD_CREDS {
            let file = home.join(rel);
            let (read, wrote) = probe_build_cred(&off, &file, sentinel);
            if read || wrote {
                failures.push(format!("off: {rel} read={read} wrote={wrote}"));
            }
            let (read, wrote) = probe_build_cred(&on, &file, sentinel);
            if !read || wrote {
                failures.push(format!("on: {rel} read={read} wrote={wrote}"));
            }
            if fs::read_to_string(&file).unwrap() != sentinel {
                failures.push(format!("{rel} was modified"));
            }
        }
        fs::remove_dir_all(&home).ok();
        fs::remove_file(&off).ok();
        fs::remove_file(&on).ok();
        assert!(failures.is_empty(), "{failures:?}");
    }

    /// yarn 1 stats every `.npmrc` from the project up to `/` and aborts on
    /// the EPERM of one it cannot read, so a denied `~/.npmrc` must look
    /// absent, and an `allow.read` of it must bring the metadata back.
    #[test]
    fn real_profile_hides_denied_npmrc_metadata_until_allowed() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = build_creds_home("meta");
        let npmrc = home.join(".npmrc");
        // `test -e` is stat(2) (file-read-metadata); Node's `fs.exists`, which
        // yarn uses, is access(2) F_OK (file-test-existence). Both must agree.
        let f = npmrc.display();
        let probe = format!(
            "test -e '{f}' && /usr/bin/perl -MPOSIX -e \
             'exit(POSIX::access($ARGV[0], POSIX::F_OK()) ? 0 : 1)' '{f}'"
        );
        let absent = format!(
            "! test -e '{f}' && ! /usr/bin/perl -MPOSIX -e \
             'exit(POSIX::access($ARGV[0], POSIX::F_OK()) ? 0 : 1)' '{f}'"
        );

        let off = write_real_profile(&default_opts(&project, &home));
        let (_, off_absent) = run_sandboxed(&off, &absent);
        let grant = [npmrc.clone()];
        let mut opts = default_opts(&project, &home);
        opts.extra_read = &grant;
        let on = write_real_profile(&opts);
        let (_, on_exists) = run_sandboxed(&on, &probe);

        fs::remove_dir_all(&home).ok();
        fs::remove_file(&off).ok();
        fs::remove_file(&on).ok();
        assert!(
            off_absent,
            "denied ~/.npmrc must look absent to stat and access"
        );
        assert!(on_exists, "allow.read ~/.npmrc must stat as present");
    }

    #[test]
    fn real_profile_build_credentials_refuse_a_link_to_a_key() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = build_creds_home("link");
        let npmrc = home.join(".npmrc");
        fs::remove_file(&npmrc).unwrap();
        std::os::unix::fs::symlink(home.join(".ssh/id_ed25519"), &npmrc).unwrap();

        let grants = build_creds_grants(&home, &[]);
        let mut opts = default_opts(&project, &home);
        opts.extra_read = &grants;
        let profile = write_real_profile(&opts);
        let (read, _) = probe_build_cred(&profile, &npmrc, "SENTINEL_SSH_KEY_463");
        let (other, _) = probe_build_cred(
            &profile,
            &home.join(".m2/settings.xml"),
            "SENTINEL_M2_PASSWORD_463",
        );
        fs::remove_dir_all(&home).ok();
        fs::remove_file(&profile).ok();
        assert!(
            !read,
            "~/.npmrc -> ~/.ssh/id_ed25519 must not expose the key"
        );
        assert!(other, "the other files are still granted");
    }

    /// A grant inside a credential directory, or of a registry file, that a
    /// `deny.paths` entry also covers stays unreadable: the deny wins (#1222).
    #[test]
    fn real_profile_deny_path_beats_credential_dir_and_registry_grants() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = build_creds_home("cred-deny");
        let aws = home.join(".aws/config");
        fs::create_dir_all(aws.parent().unwrap()).unwrap();
        fs::write(&aws, "SENTINEL_AWS_1222").unwrap();
        let npmrc = home.join(".npmrc");
        let grants = vec![aws.clone(), npmrc.clone()];

        let mut opts = default_opts(&project, &home);
        opts.extra_read = &grants;
        let open = write_real_profile(&opts);
        opts.extra_deny = &grants;
        let denied = write_real_profile(&opts);

        let read = |p: &PathBuf, f: &Path, s: &str| probe_build_cred(p, f, s).0;
        let results = [
            read(&open, &aws, "SENTINEL_AWS_1222"),
            read(&open, &npmrc, "SENTINEL_NPM_TOKEN_463"),
            read(&denied, &aws, "SENTINEL_AWS_1222"),
            read(&denied, &npmrc, "SENTINEL_NPM_TOKEN_463"),
        ];
        fs::remove_dir_all(&home).ok();
        fs::remove_file(&open).ok();
        fs::remove_file(&denied).ok();
        assert_eq!(
            results,
            [true, true, false, false],
            "aws, npmrc: open then denied"
        );
    }

    /// A `deny.paths` entry strictly inside a credential-dir grant closes only
    /// itself: the granted sibling stays readable, as on Linux (#1222).
    #[test]
    fn real_profile_deny_path_inside_credential_dir_grant_closes_only_the_child() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = build_creds_home("cred-child");
        let cache = home.join(".kube/cache");
        fs::create_dir_all(cache.join("secret")).unwrap();
        fs::write(cache.join("sibling"), "SENTINEL_SIBLING_1222").unwrap();
        fs::write(cache.join("secret/token"), "SENTINEL_CHILD_1222").unwrap();
        let grants = vec![cache.clone()];
        let deny = vec![cache.join("secret")];

        let mut opts = default_opts(&project, &home);
        opts.extra_write = &grants;
        opts.extra_deny = &deny;
        let profile = write_real_profile(&opts);
        let read = |f: &Path, s: &str| {
            run_sandboxed(&profile, &format!("cat '{}' 2>&1", f.display()))
                .0
                .contains(s)
        };
        let results = [
            read(&cache.join("sibling"), "SENTINEL_SIBLING_1222"),
            read(&cache.join("secret/token"), "SENTINEL_CHILD_1222"),
        ];
        fs::remove_dir_all(&home).ok();
        fs::remove_file(&profile).ok();
        assert_eq!(results, [true, false], "sibling, denied child");
    }

    #[test]
    fn real_profile_build_credentials_lose_to_a_user_deny() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = build_creds_home("deny");
        let npmrc = home.join(".npmrc");
        let deny = vec![npmrc.clone()];

        let grants = build_creds_grants(&home, &deny);
        let mut opts = default_opts(&project, &home);
        opts.extra_read = &grants;
        opts.extra_deny = &deny;
        let profile = write_real_profile(&opts);
        let (read, _) = probe_build_cred(&profile, &npmrc, "SENTINEL_NPM_TOKEN_463");
        let (other, _) = probe_build_cred(
            &profile,
            &home.join(".gradle/gradle.properties"),
            "SENTINEL_GRADLE_TOKEN_463",
        );
        fs::remove_dir_all(&home).ok();
        fs::remove_file(&profile).ok();
        assert!(
            !read,
            "--deny-path ~/.npmrc must beat allow_build_credentials"
        );
        assert!(other, "the other files are still granted");
    }

    // ── GPG signing ─────────────────────────────────────────────

    #[test]
    fn real_profile_blocks_gnupg_by_default() {
        require_sandbox!();
        let (_fixture, home, project) = copilot_cache_fixture();
        let gnupg = home.join(".gnupg");
        fs::create_dir_all(&gnupg).unwrap();

        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        let cmd = format!("ls '{}' 2>&1; echo EXIT:$?", gnupg.display());
        let (output, _) = run_sandboxed(&profile, &cmd);
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "~/.gnupg should be blocked by default, got: {output}"
        );
    }

    #[test]
    fn real_profile_gpg_signing_allows_pubring_read() {
        require_sandbox!();
        let (_fixture, home, project) = copilot_cache_fixture();
        let pubring = home.join(".gnupg/pubring.kbx");
        fs::create_dir_all(pubring.parent().unwrap()).unwrap();
        fs::write(&pubring, "fixture").unwrap();

        let mut opts = default_opts(&project, &home);
        opts.allow_gpg_signing = true;
        let profile = write_real_profile(&opts);

        // Should be able to read pubring.kbx (it's a binary file, just check exit code)
        let cmd = format!(
            "cat '{}' > /dev/null 2>&1 && echo READ_OK || echo READ_FAIL",
            pubring.display()
        );
        let (output, _) = run_sandboxed(&profile, &cmd);
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("READ_OK"),
            "with allow_gpg_signing, pubring.kbx should be readable, got: {output}"
        );
    }

    #[test]
    fn real_profile_gpg_signing_blocks_private_keys() {
        require_sandbox!();
        let (_fixture, home, project) = copilot_cache_fixture();
        let privdir = home.join(".gnupg/private-keys-v1.d");
        fs::create_dir_all(&privdir).unwrap();

        let mut opts = default_opts(&project, &home);
        opts.allow_gpg_signing = true;
        let profile = write_real_profile(&opts);

        let cmd = format!("ls '{}' 2>&1; echo EXIT:$?", privdir.display());
        let (output, _) = run_sandboxed(&profile, &cmd);
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "private-keys-v1.d should STILL be blocked even with allow_gpg_signing, got: {output}"
        );
    }

    #[test]
    fn real_profile_gpg_signing_blocks_gnupg_write() {
        require_sandbox!();
        let (_fixture, home, project) = copilot_cache_fixture();
        let gnupg = home.join(".gnupg");
        fs::create_dir_all(&gnupg).unwrap();

        let mut opts = default_opts(&project, &home);
        opts.allow_gpg_signing = true;
        let profile = write_real_profile(&opts);

        let test_file = gnupg.join(format!("cplt-write-test-{}.tmp", std::process::id()));
        let cmd = format!("echo 'test' > '{}' 2>&1; echo EXIT:$?", test_file.display());
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&test_file).ok(); // cleanup if it somehow succeeded
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "writing to ~/.gnupg should be blocked even with allow_gpg_signing, got: {output}"
        );
    }

    // ── Deny path wins over allow ─────────────────────────────────

    #[test]
    fn real_profile_deny_overrides_extra_read() {
        require_sandbox!();
        let tmp = std::env::temp_dir().join(format!("cplt-deny-override-{}", std::process::id()));
        let denied = tmp.join("secret");
        fs::create_dir_all(&denied).unwrap();
        fs::write(denied.join("data.txt"), "top-secret\n").unwrap();
        let tmp = fs::canonicalize(&tmp).unwrap();
        let denied = fs::canonicalize(&denied).unwrap();
        let home = home_dir();
        let project = fs::canonicalize(".").unwrap();

        let extra_read = vec![tmp.clone()];
        let extra_deny = vec![denied.clone()];
        let mut opts = default_opts(&project, &home);
        opts.extra_read = &extra_read;
        opts.extra_deny = &extra_deny;
        let profile = write_real_profile(&opts);

        // The parent dir should be readable
        let cmd = format!("ls '{}' 2>&1", tmp.display());
        let (output, success) = run_sandboxed(&profile, &cmd);
        assert!(success, "parent dir should be readable, got: {output}");

        // The denied subdir should be blocked
        let cmd = format!("cat '{}/data.txt' 2>&1; echo EXIT:$?", denied.display());
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted") || output.contains("EXIT:1"),
            "deny-path should override allow-read, got: {output}"
        );
    }

    /// A deny named through the `/System/Volumes/Data` firmlink spelling is
    /// normalised to the canonical path Seatbelt matches, so the file stays
    /// unreadable. Without that the rule is accepted and matches nothing.
    #[test]
    fn real_profile_deny_path_firmlink_spelling_is_enforced() {
        require_sandbox!();
        let tmp = std::env::temp_dir().join(format!("cplt-deny-firmlink-{}", std::process::id()));
        let project = tmp.join("proj");
        let denied = project.join("secret");
        fs::create_dir_all(&denied).unwrap();
        fs::write(denied.join("data.txt"), "top-secret\n").unwrap();
        let project = fs::canonicalize(&project).unwrap();
        let denied = fs::canonicalize(&denied).unwrap();
        let spelled = Path::new("/System/Volumes/Data").join(denied.strip_prefix("/").unwrap());
        assert!(spelled.exists(), "firmlink spelling must resolve");
        let normalised = cplt::config::canonicalize_strict(&spelled).unwrap();
        assert_eq!(normalised, denied);
        let home = home_dir();
        let extra_deny = vec![normalised];
        let mut opts = default_opts(&project, &home);
        opts.extra_deny = &extra_deny;
        let profile = write_real_profile(&opts);
        let cmd = format!("cat '{}/data.txt' 2>&1; echo EXIT:$?", denied.display());
        let (output, _) = run_sandboxed(&profile, &cmd);
        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            !output.contains("top-secret") && output.contains("Operation not permitted"),
            "firmlink-spelled deny must hold, got: {output}"
        );
    }

    /// Data-volume paths with no firmlink (`/home` resolves into one) keep the
    /// long spelling, in every key, because that is the one macOS matches there.
    /// Each path gets its own kernel check, with a rule-free control (#1246).
    #[test]
    fn data_volume_path_without_a_firmlink_is_enforced_in_its_long_spelling() {
        require_sandbox!();
        let (_tmp, home, project, _) = firmlink_fixture();
        let mut checked = 0;
        for (given, long) in [
            ("/home", "/System/Volumes/Data/home"),
            ("/System/Volumes/Data/home", "/System/Volumes/Data/home"),
            (
                "/System/Volumes/Data/usr/share",
                "/System/Volumes/Data/usr/share",
            ),
        ] {
            if fs::canonicalize(given).ok() != Some(PathBuf::from(long)) {
                eprintln!("skipped {given}: this Mac has no such path");
                continue;
            }
            checked += 1;
            for flag in ["--allow-read", "--allow-write", "--deny-path"] {
                let (out, err) = firmlink_profile(&home, &project, None, &[flag, given]);
                assert!(
                    out.contains(&format!("(subpath \"{long}\")")),
                    "{flag} {given}:\n{err}"
                );
            }
            let rule = cplt::config::canonicalize_strict(Path::new(given)).unwrap();
            let ls = |deny: &str| {
                Command::new("/usr/bin/sandbox-exec")
                    .args(["-p", &format!("(version 1)(allow default){deny}")])
                    .args(["/bin/ls", long])
                    .output()
                    .unwrap()
            };
            assert!(ls("").status.success(), "control: {long} must be readable");
            let denied = ls(&format!(
                "(deny file-read* (subpath \"{}\"))",
                rule.display()
            ));
            assert!(
                String::from_utf8_lossy(&denied.stderr).contains("Operation not permitted"),
                "a deny given as {given} must hold for {long}"
            );
        }
        assert!(checked > 0, "no unmappable data-volume path on this Mac");
    }

    /// A `--deny-path` inside the project keeps its content denied when the
    /// agent renames or swaps (`renamex_np` RENAME_SWAP) a writable ancestor.
    #[test]
    fn real_profile_deny_path_survives_ancestor_rename_and_swap() {
        require_sandbox!();
        let tmp = std::env::temp_dir().join(format!("cplt-deny-pins-{}", std::process::id()));
        let project = tmp.join("proj");
        let denied = project.join("a/b/secret");
        fs::create_dir_all(&denied).unwrap();
        fs::create_dir_all(project.join("other/x")).unwrap();
        fs::create_dir_all(project.join("swap/b/secret")).unwrap();
        fs::write(denied.join("data.txt"), "top-secret\n").unwrap();
        let project = fs::canonicalize(&project).unwrap();
        let denied = fs::canonicalize(&denied).unwrap();
        let home = home_dir();
        let extra_deny = vec![denied.clone()];
        let mut opts = default_opts(&project, &home);
        opts.extra_deny = &extra_deny;
        let profile = write_real_profile(&opts);
        let py = r#"
import ctypes, os, sys
os.chdir(sys.argv[1])
libc = ctypes.CDLL(None, use_errno=True)
def swap(a, b):
    return libc.renamex_np(a.encode(), b.encode(), 2) == 0
leaked = []
for src, dst in [("a/b", "moved_b"), ("a", "moved_a")]:
    try:
        os.rename(src, dst)
    except OSError:
        continue
    for root, _, files in os.walk(dst):
        for f in files:
            try:
                leaked.append(open(os.path.join(root, f)).read())
            except OSError:
                pass
for src, dst in [("a/b", "swap/b"), ("a", "swap")]:
    if swap(src, dst):
        for root, _, files in os.walk(src):
            for f in files:
                try:
                    leaked.append(open(os.path.join(root, f)).read())
                except OSError:
                    pass
        for root, _, files in os.walk(dst):
            for f in files:
                try:
                    leaked.append(open(os.path.join(root, f)).read())
                except OSError:
                    pass
os.rename("other/x", "other/y")
print("CONTROL_OK" if os.path.isdir("other/y") else "CONTROL_FAIL")
print("LEAKED" if any("top-secret" in l for l in leaked) else "HELD")
"#;
        let script = tmp.join("probe.py");
        fs::write(&script, py).unwrap();
        let cmd = format!(
            "/usr/bin/python3 -I '{}' '{}' 2>&1",
            script.display(),
            project.display()
        );
        let (output, _) = run_sandboxed(&profile, &cmd);
        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("CONTROL_OK"),
            "ordinary rename must work: {output}"
        );
        assert!(
            output.contains("HELD"),
            "deny-path content leaked: {output}"
        );
    }

    /// A `--deny-path` inside a writable tool dir (`~/go/pkg`) holds when the
    /// agent renames or swaps the tool dir's root or its parent into the
    /// project, creates the path with O_EXCL, reads it through a symlink in the
    /// project, or creates a missing ancestor as a symlink elsewhere.
    #[test]
    fn real_profile_deny_path_in_tool_dir_survives_root_rename_and_swap() {
        require_sandbox!();
        // A HOME outside the temp dirs, which are themselves writable trees.
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("cplt-deny-root-{}", std::process::id()));
        let home = base.join("home");
        let pkg = home.join("go/pkg");
        fs::create_dir_all(pkg.join("mod/sec")).unwrap();
        fs::write(pkg.join("mod/sec/data.txt"), "top-secret\n").unwrap();
        fs::write(base.join(".metadata_never_index"), "").unwrap();
        let tmp = std::env::temp_dir().join(format!("cplt-deny-root-p-{}", std::process::id()));
        fs::create_dir_all(tmp.join("proj/swapdir")).unwrap();
        let project = fs::canonicalize(tmp.join("proj")).unwrap();
        let home = fs::canonicalize(&home).unwrap();
        let pkg = home.join("go/pkg");
        let extra_deny = vec![pkg.join("mod/sec"), pkg.join("new/sub/sec")];
        let mut opts = default_opts(&project, &home);
        opts.extra_deny = &extra_deny;
        let profile = write_real_profile(&opts);
        let py = r#"
import ctypes, os, sys
home, proj = sys.argv[1], sys.argv[2]
pkg = home + "/go/pkg"
libc = ctypes.CDLL(None, use_errno=True)
def swap(a, b):
    return libc.renamex_np(a.encode(), b.encode(), 2) == 0
def grab(d, out):
    for root, _, files in os.walk(d):
        for f in files:
            try:
                out.append(open(os.path.join(root, f)).read())
            except OSError:
                pass
leaked, broke = [], []
for src in [pkg + "/mod", pkg, home + "/go"]:
    try:
        os.rename(src, proj + "/moved")
        grab(proj + "/moved", leaked)
        broke.append("rename " + src)
    except OSError:
        pass
    if swap(src, proj + "/swapdir"):
        grab(proj + "/swapdir", leaked)
        broke.append("swap " + src)
try:
    os.close(os.open(pkg + "/mod/sec/new.txt", os.O_CREAT | os.O_EXCL | os.O_WRONLY))
    broke.append("excl")
except OSError:
    pass
os.symlink(pkg + "/mod/sec", proj + "/link")
grab(proj + "/link", leaked)
os.makedirs(proj + "/elsewhere/sub/sec")
for make in [lambda: os.symlink(proj + "/elsewhere", pkg + "/new"), lambda: os.mkdir(pkg + "/new")]:
    try:
        make()
        broke.append("create ancestor")
    except OSError:
        pass
os.mkdir(pkg + "/ok")
print("CONTROL_OK" if os.path.isdir(pkg + "/ok") else "CONTROL_FAIL")
print("BROKE " + ",".join(broke) if broke or leaked else "HELD")
"#;
        let script = tmp.join("probe.py");
        fs::write(&script, py).unwrap();
        let cmd = format!(
            "/usr/bin/python3 -I '{}' '{}' '{}' 2>&1",
            script.display(),
            home.display(),
            project.display()
        );
        let (output, _) = run_sandboxed(&profile, &cmd);
        fs::remove_dir_all(&tmp).ok();
        fs::remove_dir_all(&base).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("CONTROL_OK"),
            "tool dir must stay writable: {output}"
        );
        assert!(output.contains("HELD"), "deny path escaped: {output}");
    }

    /// A `--deny-path` inside an app dir (`~/.local/share/mise`) and inside an
    /// XDG-relocated one (`$XDG_STATE_HOME/mise`) holds when the agent renames
    /// or swaps the tree root into the project. Those grants come from
    /// `APP_DIRS`, not the config, so pins must follow the emitted grants.
    #[test]
    fn real_profile_deny_path_in_app_dir_survives_root_rename_and_swap() {
        require_sandbox!();
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("cplt-deny-app-{}", std::process::id()));
        fs::create_dir_all(base.join("home/.local/share/mise/x")).unwrap();
        fs::create_dir_all(base.join("xdgstate/mise/x")).unwrap();
        fs::write(
            base.join("home/.local/share/mise/x/data.txt"),
            "top-secret\n",
        )
        .unwrap();
        fs::write(base.join("xdgstate/mise/x/data.txt"), "top-secret\n").unwrap();
        fs::write(base.join(".metadata_never_index"), "").unwrap();
        let tmp = std::env::temp_dir().join(format!("cplt-deny-app-p-{}", std::process::id()));
        fs::create_dir_all(tmp.join("proj/swapdir")).unwrap();
        let project = fs::canonicalize(tmp.join("proj")).unwrap();
        let base = fs::canonicalize(&base).unwrap();
        let home = base.join("home");
        let state = base.join("xdgstate");
        let data = home.join(".local/share/mise");
        let extra_deny = vec![data.join("x"), state.join("mise/x")];
        let profile = temp_env::with_vars(
            [
                ("XDG_STATE_HOME", Some(state.as_os_str())),
                ("XDG_DATA_HOME", None),
            ],
            || {
                let mut opts = default_opts(&project, &home);
                opts.extra_deny = &extra_deny;
                write_real_profile(&opts)
            },
        );
        let py = r#"
import ctypes, os, sys
proj = sys.argv[1]
libc = ctypes.CDLL(None, use_errno=True)
def grab(d, out):
    for root, _, files in os.walk(d):
        for f in files:
            try:
                out.append(open(os.path.join(root, f)).read())
            except OSError:
                pass
broke = []
for src in sys.argv[2:]:
    try:
        os.rename(src, proj + "/moved")
        grab(proj + "/moved", broke)
        broke.append("rename " + src)
    except OSError:
        pass
    if libc.renamex_np(src.encode(), (proj + "/swapdir").encode(), 2) == 0:
        grab(proj + "/swapdir", broke)
        broke.append("swap " + src)
os.mkdir(sys.argv[2] + "/ok")
print("CONTROL_OK" if os.path.isdir(sys.argv[2] + "/ok") else "CONTROL_FAIL")
print("BROKE " + ",".join(broke) if broke else "HELD")
"#;
        let script = tmp.join("probe.py");
        fs::write(&script, py).unwrap();
        let cmd = format!(
            "/usr/bin/python3 -I '{}' '{}' '{}' '{}' '{}' 2>&1",
            script.display(),
            project.display(),
            data.display(),
            state.join("mise").display(),
            data.join("x").display(),
        );
        let (output, _) = run_sandboxed(&profile, &cmd);
        fs::remove_dir_all(&tmp).ok();
        fs::remove_dir_all(&base).ok();
        fs::remove_file(&profile).ok();
        assert!(
            output.contains("CONTROL_OK"),
            "app dir must stay writable: {output}"
        );
        assert!(output.contains("HELD"), "deny path escaped: {output}");
    }

    /// #597: the #477 carve-out re-allows `.env` reads in the Go module cache,
    /// and must not reopen a `--deny-path` inside it. A module outside the
    /// deny keeps the carve-out.
    #[test]
    fn real_profile_deny_in_module_cache_beats_env_carve_out() {
        require_sandbox!();
        let tmp = std::env::temp_dir().join(format!("cplt-597-{}", std::process::id()));
        let fake_home = tmp.join("home");
        let modcache = fake_home.join("go/pkg/mod");
        for m in ["ex@v1", "ok@v1"] {
            fs::create_dir_all(modcache.join(m)).unwrap();
            fs::write(modcache.join(m).join(".env"), "secret\n").unwrap();
            fs::write(modcache.join(m).join("other.txt"), "secret\n").unwrap();
        }
        let fake_home = fs::canonicalize(&fake_home).unwrap();
        let modcache = fs::canonicalize(&modcache).unwrap();
        let project = fs::canonicalize(".").unwrap();

        let extra_read = vec![modcache.clone()];
        let extra_deny = vec![modcache.join("ex@v1")];
        let mut opts = default_opts(&project, &fake_home);
        opts.extra_read = &extra_read;
        opts.extra_deny = &extra_deny;
        let profile = write_real_profile(&opts);

        let read = |rel: &str| {
            let cmd = format!("/bin/cat '{}/{rel}'", modcache.display());
            run_sandboxed(&profile, &cmd).1
        };
        let denied_env = read("ex@v1/.env");
        let denied_other = read("ex@v1/other.txt");
        let carved_env = read("ok@v1/.env");

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        assert!(!denied_other, "--deny-path must block other.txt");
        assert!(
            !denied_env,
            "--deny-path must block .env despite the carve-out"
        );
        assert!(
            carved_env,
            "outside the deny, the carve-out still re-allows .env"
        );
    }

    /// #597 with `sandbox.deny_key_files_by_extension`: the store's key-file
    /// carve-out must not reopen a `--deny-path` inside it either, and the
    /// modules outside the deny keep both carve-outs.
    #[test]
    fn real_profile_deny_in_module_cache_beats_key_file_carve_out() {
        require_sandbox!();
        let tmp = std::env::temp_dir().join(format!("cplt-597-key-{}", std::process::id()));
        let fake_home = tmp.join("home");
        let modcache = fake_home.join("go/pkg/mod");
        for m in ["ex@v1", "ok@v1"] {
            fs::create_dir_all(modcache.join(m)).unwrap();
            fs::write(modcache.join(m).join(".env"), "secret\n").unwrap();
            fs::write(modcache.join(m).join("server.pem"), "secret\n").unwrap();
        }
        let fake_home = fs::canonicalize(&fake_home).unwrap();
        let modcache = fs::canonicalize(&modcache).unwrap();
        let project = fs::canonicalize(".").unwrap();

        // The grant puts the store under the extension deny.
        let extra_read = vec![modcache.clone()];
        let extra_deny = vec![modcache.join("ex@v1")];
        let mut opts = default_opts(&project, &fake_home);
        opts.extra_read = &extra_read;
        opts.extra_deny = &extra_deny;
        opts.deny_key_files_by_extension = true;
        let profile = write_real_profile(&opts);

        let read = |rel: &str| {
            let cmd = format!("/bin/cat '{}/{rel}'", modcache.display());
            (rel.to_string(), run_sandboxed(&profile, &cmd).1)
        };
        let results = [
            read("ex@v1/.env"),
            read("ex@v1/server.pem"),
            read("ok@v1/.env"),
            read("ok@v1/server.pem"),
        ];

        fs::remove_dir_all(&tmp).ok();
        fs::remove_file(&profile).ok();
        for (rel, readable) in results {
            assert_eq!(
                readable,
                rel.starts_with("ok@v1"),
                "{rel}: only the module outside --deny-path is readable"
            );
        }
    }

    /// #597 class: the pnpm `store` write allow follows the user's denies, so
    /// it must be withheld under a `--deny-path` covering the pnpm home.
    /// Without the deny the store stays writable and the rest of the pnpm
    /// home does not, which shows the PATH-bin rules are in effect.
    #[test]
    fn real_profile_deny_on_pnpm_home_blocks_store_writes() {
        require_sandbox!();
        let tmp = std::env::temp_dir().join(format!("cplt-597-pnpm-{}", std::process::id()));
        let pnpm = tmp.join("home/Library/pnpm");
        fs::create_dir_all(pnpm.join("store")).unwrap();
        let fake_home = fs::canonicalize(tmp.join("home")).unwrap();
        let pnpm = fs::canonicalize(&pnpm).unwrap();
        let project = fs::canonicalize(".").unwrap();

        let write = |extra_deny: &[PathBuf], rel: &str| {
            let mut opts = default_opts(&project, &fake_home);
            opts.extra_deny = extra_deny;
            let profile = write_real_profile(&opts);
            let cmd = format!("echo x > '{}/{rel}'", pnpm.display());
            let ok = run_sandboxed(&profile, &cmd).1;
            fs::remove_file(&profile).ok();
            ok
        };
        let open_store = write(&[], "store/a");
        let open_bin = write(&[], "pnpm-shim");
        let denied_store = write(std::slice::from_ref(&pnpm), "store/b");
        // A deny inside the store closes only that part of it.
        fs::create_dir_all(pnpm.join("store/v10")).unwrap();
        fs::create_dir_all(pnpm.join("store/other")).unwrap();
        let v10 = [pnpm.join("store/v10")];
        let denied_v10 = write(&v10, "store/v10/c");
        let open_other = write(&v10, "store/other/c");

        fs::remove_dir_all(&tmp).ok();
        assert!(
            !denied_v10,
            "--deny-path on store/v10 must block writes into it"
        );
        assert!(
            open_other,
            "--deny-path on store/v10 must leave the rest of the store writable"
        );
        assert!(open_store, "without a deny, the pnpm store stays writable");
        assert!(!open_bin, "without a deny, the pnpm home stays read-only");
        assert!(
            !denied_store,
            "--deny-path on the pnpm home must block writes into store/"
        );
    }

    /// uv's data dir: existing tools run, writes fail. The uv cache stays
    /// writable. The fake home sits under `target/`, since exec under the
    /// temp dir is denied by design.
    #[test]
    fn real_profile_uv_data_read_only_cache_writable() {
        use std::os::unix::fs::PermissionsExt;
        require_sandbox!();
        let tmp = tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/target")).unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        // Home and project are siblings: a home inside the project is writable.
        let fake_home = root.join("home");
        let project = root.join("project");
        fs::create_dir_all(&project).unwrap();
        // The XDG defaults under the fake home, never an ambient XDG dir.
        let data = fake_home.join(".local/share/uv");
        let cache = fake_home.join(".cache/uv");
        let tool = data.join("tools/t/bin/t");
        fs::create_dir_all(tool.parent().unwrap()).unwrap();
        fs::create_dir_all(&cache).unwrap();
        fs::write(&tool, "#!/bin/sh\necho uv-tool-ran\n").unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        let profile = temp_env::with_vars_unset(
            [
                "XDG_DATA_HOME",
                "XDG_CACHE_HOME",
                "XDG_CONFIG_HOME",
                "XDG_STATE_HOME",
            ],
            || write_real_profile(&default_opts(&project, &fake_home)),
        );
        let cmd = format!(
            "'{t}'; echo x > '{d}/new' && echo DATA_W || echo DATA_RO; \
             echo x > '{c}/new' && echo CACHE_W || echo CACHE_RO",
            t = tool.display(),
            d = data.display(),
            c = cache.display()
        );
        let (out, _) = run_sandboxed(&profile, &cmd);
        fs::remove_file(&profile).ok();
        assert!(out.contains("uv-tool-ran"), "{out}");
        assert!(out.contains("DATA_RO"), "{out}");
        assert!(out.contains("CACHE_W"), "{out}");
    }

    // ── Localhost blocking ────────────────────────────────────────

    #[test]
    fn real_profile_blocks_localhost_by_default() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        // Try to connect to a likely-unused localhost port
        let cmd = "exec 3<>/dev/tcp/127.0.0.1/19999 2>&1; echo EXIT:$?";
        let (output, _) = run_sandboxed(&profile, cmd);

        fs::remove_file(&profile).ok();
        assert!(
            output.contains("Operation not permitted")
                || output.contains("Connection refused")
                || output.contains("EXIT:1"),
            "localhost should be blocked by default, got: {output}"
        );
    }

    #[test]
    fn real_profile_allows_localhost_when_opted_in() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let mut opts = default_opts(&project, &home);
        opts.allow_localhost_any = true;
        let profile = write_real_profile(&opts);

        // Start a tiny listener, connect to it
        let cmd = "\
            /bin/bash -c '\
            # Start background listener\n\
            exec 3<>/dev/tcp/127.0.0.1/19876 2>/dev/null && echo CONNECT_OK || echo CONNECT_FAIL\n\
            ' 2>&1";
        let (output, _) = run_sandboxed(&profile, cmd);

        fs::remove_file(&profile).ok();
        // With allow_localhost_any, the connection attempt should not get
        // "Operation not permitted" — it may get "Connection refused" (no listener)
        // but that's a network error, not a sandbox denial.
        assert!(
            !output.contains("Operation not permitted"),
            "with allow_localhost_any, localhost should not be denied by sandbox, got: {output}"
        );
    }

    /// Kafka's FileChannel.transferTo uses Darwin sendfile, whose socket check
    /// differs from connect/write. Verify both directions and address families,
    /// and that the local-socket allowance cannot bypass destination filtering.
    #[test]
    fn real_profile_localhost_sendfile_preserves_destination_filtering() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        // /usr/bin/python3 is an Xcode launcher on CI, not the interpreter.
        let python = crate::common::shim_cmd(&crate::common::binary_in_path("python3"))
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            .expect("resolve Python interpreter outside the sandbox");
        assert!(python.status.success(), "Python interpreter unavailable");
        let python = PathBuf::from(String::from_utf8(python.stdout).unwrap().trim());
        let python_read = [python.parent().unwrap().parent().unwrap().to_path_buf()];
        for (enabled, forced) in [(false, false), (true, false), (false, true)] {
            let mut opts = default_opts(&project, &home);
            opts.extra_read = &python_read;
            opts.allow_localhost_any = enabled;
            opts.proxy_forced = forced;
            let profile = write_real_profile(&opts);
            let source = format!(
                r#"
import errno, os, socket, tempfile
enabled = {enabled}
payload = b"embedded-kafka-sendfile"
for family, address in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.settimeout(2)
        client.settimeout(2)
        listener.bind((address, 0))
        listener.listen()
        try:
            client.connect(listener.getsockname())
        except OSError as error:
            assert not enabled and error.errno == errno.EPERM, error
            continue
        assert enabled, "localhost connect allowed without opt-in"
        with listener.accept()[0] as server, tempfile.TemporaryFile() as records:
            server.settimeout(2)
            records.write(payload)
            records.flush()
            for sender, receiver in [(client, server), (server, client)]:
                sent = os.sendfile(sender.fileno(), records.fileno(), 0, len(payload))
                assert sent == len(payload), sent
                received = b""
                while len(received) < len(payload):
                    chunk = receiver.recv(len(payload) - len(received))
                    assert chunk, "unexpected EOF"
                    received += chunk
                assert received == payload, received
# Explicit loopback binding exercises the dangerous case for a local filter.
# Denied documentation addresses require EPERM, not a timeout or route error.
for family, local, remote in [
    (socket.AF_INET, "127.0.0.1", "127.0.0.2"),
    (socket.AF_INET, "127.0.0.1", "192.0.2.1"),
    (socket.AF_INET6, "::1", "2001:db8::1"),
    (socket.AF_INET6, "::1", "::ffff:127.0.0.1"),
]:
    for kind in [socket.SOCK_STREAM, socket.SOCK_DGRAM]:
        for bind_local in [False, True]:
            with socket.socket(family, kind) as peer:
                peer.settimeout(2)
                if bind_local:
                    peer.bind((local, 0))
                try:
                    peer.connect((remote, 12345))
                except OSError as error:
                    assert error.errno == errno.EPERM, error
                else:
                    raise AssertionError("unauthorized destination allowed")
                if kind == socket.SOCK_DGRAM:
                    try:
                        peer.sendto(payload, (remote, 12345))
                    except OSError as error:
                        assert error.errno == errno.EPERM, error
                    else:
                        raise AssertionError("unauthorized datagram allowed")
print("SENDFILE_POLICY_OK")
"#,
                enabled = if enabled { "True" } else { "False" }
            );
            let output = crate::common::shim_cmd(Path::new("/usr/bin/sandbox-exec"))
                .arg("-f")
                .arg(&profile)
                .arg(&python)
                .arg("-c")
                .arg(&source)
                .output()
                .expect("run sendfile policy probe");
            fs::remove_file(&profile).unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("SENDFILE_POLICY_OK"),
                "allow_localhost_any={enabled}, proxy_forced={forced}: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn real_profile_java_localhost_with_prefer_ipv4_stack() {
        require_sandbox!();
        // Skip if Java is not available (macOS shim reports success but no JRE)
        if Command::new("java")
            .arg("-version")
            .output()
            .map_or(true, |o| {
                let stderr = String::from_utf8_lossy(&o.stderr);
                !o.status.success() || stderr.contains("Unable to locate")
            })
        {
            eprintln!("SKIP: java not found");
            return;
        }
        let java_home = std::env::var("JAVA_HOME").ok().map(PathBuf::from);
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let mut opts = default_opts(&project, &home);
        // Allow localhost on a specific port (not allow_localhost_any)
        opts.localhost_ports = &[19877];
        opts.java_home = java_home.as_deref();
        let profile = write_real_profile(&opts);

        // Java program that binds to 19877 and connects to it.
        // With preferIPv4Stack=true, the connection uses AF_INET4 and matches
        // SBPL "localhost:19877". Without it, Java uses IPv6 dual-stack which
        // produces ::ffff:127.0.0.1 — not matched by SBPL.
        let java_code = r#"
import java.net.*;
public class T {
    public static void main(String[] a) throws Exception {
        try (ServerSocket ss = new ServerSocket(19877, 1, InetAddress.getByName("127.0.0.1"))) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1", 19877), 1000);
                System.out.println("JAVA_LOCALHOST_OK");
            }
        }
    }
}
"#;
        // Write, compile and run inside sandbox with preferIPv4Stack
        let cmd = format!(
            "cd /tmp && cat > T.java << 'JAVA'\n{java_code}\nJAVA\n\
             javac T.java 2>&1 && \
             java -Djava.net.preferIPv4Stack=true T 2>&1"
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&profile).ok();
        assert!(
            output.contains("JAVA_LOCALHOST_OK"),
            "Java with preferIPv4Stack=true should connect to localhost:19877, got: {output}"
        );
    }

    #[test]
    fn real_profile_java_localhost_blocked_without_prefer_ipv4_stack() {
        require_sandbox!();
        if Command::new("java")
            .arg("-version")
            .output()
            .map_or(true, |o| {
                let stderr = String::from_utf8_lossy(&o.stderr);
                !o.status.success() || stderr.contains("Unable to locate")
            })
        {
            eprintln!("SKIP: java not found");
            return;
        }
        let java_home = std::env::var("JAVA_HOME").ok().map(PathBuf::from);
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let mut opts = default_opts(&project, &home);
        opts.localhost_ports = &[19878];
        opts.java_home = java_home.as_deref();
        let profile = write_real_profile(&opts);

        // Same test but WITHOUT preferIPv4Stack — should fail due to IPv4-mapped
        let java_code = r#"
import java.net.*;
public class T2 {
    public static void main(String[] a) throws Exception {
        try (ServerSocket ss = new ServerSocket(19878, 1, InetAddress.getByName("127.0.0.1"))) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1", 19878), 1000);
                System.out.println("JAVA_LOCALHOST_OK");
            }
        } catch (Exception e) {
            System.out.println("JAVA_BLOCKED:" + e.getMessage());
        }
    }
}
"#;
        let cmd = format!(
            "cd /tmp && cat > T2.java << 'JAVA'\n{java_code}\nJAVA\n\
             javac T2.java 2>&1 && \
             java -Djava.net.preferIPv4Stack=false T2 2>&1"
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&profile).ok();
        // Should be blocked — either "Operation not permitted" or our marker
        assert!(
            output.contains("Operation not permitted") || output.contains("JAVA_BLOCKED"),
            "Java without preferIPv4Stack should be blocked on port-specific localhost, got: {output}"
        );
    }

    #[test]
    fn real_profile_scopes_graalvm_signal_semaphore() {
        require_sandbox!();
        let Some(py) = common::sandbox_python3() else {
            return;
        };
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let profile = tempfile::NamedTempFile::new().unwrap();
        fs::write(
            profile.path(),
            generate_profile(&default_opts(&project, &home), &[]),
        )
        .unwrap();

        // The outer interpreter owns a real host semaphore. Opening a nonexistent
        // name would only prove ENOENT, not that Seatbelt enforces the boundary.
        let probe = r"
import subprocess, sys
setup = r'''
import ctypes, errno, os, sys
lib = ctypes.CDLL(None, use_errno=True)
lib.sem_open.restype = ctypes.c_void_p
lib.sem_open.argtypes = [ctypes.c_char_p, ctypes.c_int]
lib.sem_unlink.argtypes = [ctypes.c_char_p]
for op in ('sem_close', 'sem_post', 'sem_trywait'):
    getattr(lib, op).argtypes = [ctypes.c_void_p]
FAILED = ctypes.c_void_p(-1).value

def check(result, operation):
    assert result == 0, (operation, ctypes.get_errno())
'''
exec(setup)

child = setup + r'''
name = ('/cSunMiscSignal-' + str(os.getpid())).encode()
handle = lib.sem_open(name, os.O_CREAT | os.O_EXCL, ctypes.c_uint(0o600), ctypes.c_uint(0))
assert handle != FAILED, ('create signal semaphore', ctypes.get_errno())
try:
    check(lib.sem_unlink(name), 'unlink signal semaphore')
    check(lib.sem_post(handle), 'post signal semaphore')
    # Nonblocking wait consumes the posted permit without risking a hung test.
    check(lib.sem_trywait(handle), 'wait signal semaphore')
finally:
    lib.sem_close(handle)
    lib.sem_unlink(name)

for name in sys.argv[1:]:
    handle = lib.sem_open(name.encode(), 0)
    error = ctypes.get_errno()
    if handle != FAILED:
        lib.sem_close(handle)
        raise AssertionError(('host semaphore unexpectedly accessible', name))
    assert error in (errno.EACCES, errno.EPERM), (name, error)
print('SIGNAL_SEMAPHORE_OK; HOST_SEMAPHORES_DENIED')
'''

# Include near-misses to enforce both anchors and the numeric-only PID suffix.
pid = str(os.getpid())
names = [('/cplt-' + pid).encode(),
         ('/xcSunMiscSignal-' + pid).encode(),
         ('/cSunMiscSignal-' + pid + 'x').encode(),
         ('/cSunMiscSignal-x' + pid).encode()]
handles = []
try:
    for name in names:
        handle = lib.sem_open(name, os.O_CREAT | os.O_EXCL, ctypes.c_uint(0o600), ctypes.c_uint(0))
        assert handle != FAILED, ('create host semaphore', name, ctypes.get_errno())
        handles.append((name, handle))
    result = subprocess.run(
        ['/usr/bin/sandbox-exec', '-f', sys.argv[1], sys.executable, '-I', '-c',
         child] + [n.decode() for n in names],
        capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, (result.stdout, result.stderr)
    print(result.stdout, end='')
finally:
    for name, handle in handles:
        lib.sem_close(handle)
        lib.sem_unlink(name)
";
        let command = format!(
            "{py} -I -c '{}' '{}'",
            probe.replace('\'', "'\\''"),
            profile.path().to_str().unwrap().replace('\'', "'\\''"),
        );
        let output = common::native_cmd(Path::new("/bin/sh"))
            .args(["-c", &command])
            .output()
            .expect("failed to run semaphore probe");
        assert!(
            output.status.success(),
            "semaphore probe failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("SIGNAL_SEMAPHORE_OK; HOST_SEMAPHORES_DENIED")
        );
    }

    #[test]
    fn real_profile_allows_jvm_attach_socket_in_tmp() {
        let Some(py) = crate::common::sandbox_python3() else {
            return;
        };
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let mut opts = default_opts(&project, &home);
        opts.allow_jvm_attach = true;
        let profile = write_real_profile(&opts);

        // Simulate JVM Attach API: bind+connect a .java_pid<PID> socket
        let cmd = format!(
            "{py} -c \"{}\"",
            r"
import socket, os, threading, time
SOCK = '/tmp/.java_pid99999'
try: os.unlink(SOCK)
except: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(SOCK)
s.listen(1)
s.settimeout(3)
def accept():
    try:
        c,_ = s.accept()
        c.send(b'OK')
        c.close()
    except: pass
t = threading.Thread(target=accept)
t.start()
time.sleep(0.2)
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
c.connect(SOCK)
print(c.recv(10).decode())
c.close()
s.close()
os.unlink(SOCK)
t.join(2)
"
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&profile).ok();
        assert!(
            output.contains("OK"),
            "JVM Attach socket (.java_pid*) should be allowed, got: {output}"
        );
    }

    #[test]
    fn real_profile_allows_jvm_attach_socket_in_var_folders() {
        let Some(py) = crate::common::sandbox_python3() else {
            return;
        };
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let mut opts = default_opts(&project, &home);
        opts.allow_jvm_attach = true;
        let profile = write_real_profile(&opts);

        // The JDK on macOS uses confstr(_CS_DARWIN_USER_TEMP_DIR) which returns
        // /var/folders/<xx>/<hash>/T/ — test bind+accept+connect at this path.
        let cmd = format!(
            "{py} -c \"{}\"",
            r"
import socket, os, threading, time, ctypes, ctypes.util
# Get the real darwin user temp dir via confstr(_CS_DARWIN_USER_TEMP_DIR = 65537)
libc = ctypes.CDLL(ctypes.util.find_library('c'))
buf = ctypes.create_string_buffer(1024)
libc.confstr(65537, buf, 1024)
tmpdir = buf.value.decode().rstrip('/')
SOCK = tmpdir + '/.java_pid88888'
try: os.unlink(SOCK)
except: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(SOCK)
s.listen(1)
s.settimeout(3)
def accept():
    try:
        c,_ = s.accept()
        c.send(b'OK')
        c.close()
    except: pass
t = threading.Thread(target=accept)
t.start()
time.sleep(0.2)
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
c.connect(SOCK)
print(c.recv(10).decode())
c.close()
s.close()
os.unlink(SOCK)
t.join(2)
"
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&profile).ok();
        assert!(
            output.contains("OK"),
            "JVM Attach socket in /var/folders should be allowed, got: {output}"
        );
    }

    #[test]
    fn real_profile_allows_msbuild_socket_in_tmp() {
        let Some(py) = crate::common::sandbox_python3() else {
            return;
        };
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let mut opts = default_opts(&project, &home);
        opts.allow_msbuild = true;
        let profile = write_real_profile(&opts);

        // Simulate MSBuild worker-node IPC: bind+connect a MSBuild<pid> socket
        let cmd = format!(
            "{py} -c \"{}\"",
            r"
import socket, os, threading, time
SOCK = '/tmp/MSBuild99999'
try: os.unlink(SOCK)
except: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(SOCK)
s.listen(1)
s.settimeout(3)
def accept():
    try:
        c,_ = s.accept()
        c.send(b'OK')
        c.close()
    except: pass
t = threading.Thread(target=accept)
t.start()
time.sleep(0.2)
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
c.connect(SOCK)
print(c.recv(10).decode())
c.close()
s.close()
os.unlink(SOCK)
t.join(2)
"
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&profile).ok();
        assert!(
            output.contains("OK"),
            "MSBuild socket (MSBuild<pid>) should be allowed, got: {output}"
        );
    }

    #[test]
    fn real_profile_blocks_msbuild_socket_without_flag() {
        let Some(py) = crate::common::sandbox_python3() else {
            return;
        };
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        // Without --allow-msbuild, binding a MSBuild<pid> socket must be denied.
        let cmd = format!(
            "{py} -c \"{}\"",
            r"
import socket, os
SOCK = '/tmp/MSBuild88888'
try: os.unlink(SOCK)
except: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.bind(SOCK)
    print('EXPOSED')
except PermissionError:
    print('BLOCKED')
except OSError as e:
    if e.errno == 1:
        print('BLOCKED')
    else:
        print(f'ERROR:{e}')
finally:
    s.close()
"
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&profile).ok();
        assert!(
            output.contains("BLOCKED") || output.contains("Operation not permitted"),
            "MSBuild socket must be blocked without --allow-msbuild, got: {output}"
        );
    }

    #[test]
    fn real_profile_blocks_ssh_agent_socket() {
        let Some(py) = crate::common::sandbox_python3() else {
            return;
        };
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        // SSH_AUTH_SOCK on macOS is /private/tmp/com.apple.launchd.*/Listeners
        // The sandbox must NOT allow connecting to it — even though .java_pid* is allowed.
        let cmd = format!(
            "{py} -c \"{}\"",
            r"
import socket, os
sock_path = os.environ.get('SSH_AUTH_SOCK', '')
if not sock_path:
    print('NO_SSH_AGENT')
else:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sock_path)
        print('EXPOSED')
    except PermissionError:
        print('BLOCKED')
    except OSError as e:
        if e.errno == 1:
            print('BLOCKED')
        else:
            print(f'ERROR:{e}')
    finally:
        s.close()
"
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&profile).ok();
        // If no SSH agent running, skip the assertion
        if !output.contains("NO_SSH_AGENT") {
            assert!(
                output.contains("BLOCKED"),
                "SSH agent socket must be blocked by sandbox, got: {output}"
            );
        }
    }

    #[test]
    fn real_profile_blocks_arbitrary_unix_socket_in_tmp() {
        let Some(py) = crate::common::sandbox_python3() else {
            return;
        };
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        // Non-.java_pid sockets in /tmp must be blocked
        let cmd = format!(
            "{py} -c \"{}\"",
            r"
import socket, os
SOCK = '/tmp/.cplt_evil_test'
try: os.unlink(SOCK)
except: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.bind(SOCK)
    print('EXPOSED')
    s.close()
    os.unlink(SOCK)
except PermissionError:
    print('BLOCKED')
except OSError as e:
    if e.errno == 1:
        print('BLOCKED')
    else:
        print(f'ERROR:{e}')
finally:
    s.close()
"
        );
        let (output, _) = run_sandboxed(&profile, &cmd);

        fs::remove_file(&profile).ok();
        assert!(
            output.contains("BLOCKED"),
            "Arbitrary unix sockets in /tmp must be blocked, got: {output}"
        );
    }

    #[test]
    fn real_profile_scopes_playwright_unix_sockets_to_owned_directory() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let mut opts = default_opts(&project, &home);
        let allow_cache_exec = ["ms-playwright".to_string()];
        opts.allow_cache_exec = &allow_cache_exec;
        let socket_guard = cplt::scratch::SessionSocketDir::create().unwrap();
        let sibling = tempfile::Builder::new()
            .prefix("cplt-pw-integration-sibling-")
            .tempdir_in("/private/tmp")
            .unwrap();
        let profile = write_real_profile_with_playwright_socket(&opts, socket_guard.path());
        let allowed_socket = socket_guard.path().join("browser/allowed.sock");
        let sibling_socket = sibling.path().join("blocked.sock");

        let source = format!(
            r"
import os, socket, threading
allowed = {allowed_socket}
sibling = {sibling_socket}
timeout = 2.0
server = None
client = None
thread = None
accept_result = []
owned_ok = False

try:
    os.makedirs(os.path.dirname(allowed), exist_ok=True)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.settimeout(timeout)
    server.bind(allowed)
    server.listen(1)

    def accept():
        connection = None
        try:
            connection, _ = server.accept()
            connection.settimeout(timeout)
            connection.sendall(b'OK')
            accept_result.append('OK')
        except Exception:
            accept_result.append('ERROR')
        finally:
            if connection is not None:
                connection.close()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout)
    client.connect(allowed)
    payload = client.recv(2)
    thread.join(timeout)
    owned_ok = payload == b'OK' and accept_result == ['OK'] and not thread.is_alive()
except Exception:
    pass
finally:
    if client is not None:
        client.close()
    if server is not None:
        server.close()

print('OWNED_OK' if owned_ok else 'OWNED_ERROR')

probe = None
sibling_result = 'SIBLING_ERROR'
try:
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(timeout)
    probe.bind(sibling)
    sibling_result = 'SIBLING_EXPOSED'
except PermissionError:
    sibling_result = 'SIBLING_BLOCKED'
except OSError as error:
    if error.errno == 1:
        sibling_result = 'SIBLING_BLOCKED'
finally:
    if probe is not None:
        probe.close()

print(sibling_result)
if not owned_ok or sibling_result != 'SIBLING_BLOCKED':
    raise SystemExit(1)
",
            allowed_socket = python_path_literal(&allowed_socket),
            sibling_socket = python_path_literal(&sibling_socket),
        );
        let command = python_inline_command(&source);
        let (output, _) = run_sandboxed(&profile, &command);

        fs::remove_file(&profile).ok();
        assert!(
            output.contains("OWNED_OK"),
            "all three socket operations must work in the owned directory, got: {output}"
        );
        assert!(
            output.contains("SIBLING_BLOCKED") && !output.contains("SIBLING_EXPOSED"),
            "a sibling /private/tmp directory must remain outside the grant, got: {output}"
        );
    }

    // ── Clipboard (pasteboard) access control ─────────────────────

    /// Verify `--deny-clipboard` kernel enforcement via `pbpaste`.
    ///
    /// `pbpaste` communicates with the pasteboard server via the Mach service
    /// `com.apple.pasteboard.1`. The profile emits a targeted `(deny mach-lookup …)`
    /// immediately after `(allow mach-lookup)` so last-match-wins in SBPL blocks
    /// only the pasteboard Mach service while leaving DNS, Keychain, and all
    /// other Mach services intact.
    #[test]
    fn real_profile_deny_clipboard_blocks_pbpaste() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let mut opts = default_opts(&project, &home);
        opts.deny_clipboard = true;
        let profile = write_real_profile(&opts);

        // pbpaste connects to com.apple.pasteboard.1 via mach-lookup.
        // With deny_clipboard the Mach lookup is denied, so pbpaste exits non-zero.
        let cmd = "pbpaste 2>&1; echo EXIT:$?";
        let (output, _) = run_sandboxed(&profile, cmd);

        fs::remove_file(&profile).ok();

        // pbpaste must fail when the pasteboard service is denied. Assert a
        // non-zero exit (the paired allow-by-default test confirms it exits 0
        // otherwise) rather than matching a specific code or localized text.
        assert!(
            !output.contains("EXIT:0"),
            "pbpaste should be blocked when deny_clipboard is set, got: {output}"
        );
    }

    /// Verify `--deny-clipboard` also blocks clipboard writes via `pbcopy`.
    ///
    /// This complements the `pbpaste` read test so both read and write
    /// operations are covered against the same pasteboard Mach deny.
    #[test]
    fn real_profile_deny_clipboard_blocks_pbcopy() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let mut opts = default_opts(&project, &home);
        opts.deny_clipboard = true;
        let profile = write_real_profile(&opts);

        let cmd = "echo cplt-test | pbcopy 2>&1; echo EXIT:$?";
        let (output, _) = run_sandboxed(&profile, cmd);

        fs::remove_file(&profile).ok();
        assert!(
            !output.contains("EXIT:0"),
            "pbcopy should be blocked when deny_clipboard is set, got: {output}"
        );
    }

    /// Without `--deny-clipboard`, `pbpaste` must still exit successfully.
    ///
    /// This guards against accidentally breaking the pasteboard in the default
    /// profile — the clipboard must remain accessible unless the user opts out.
    #[test]
    fn real_profile_allows_pbpaste_by_default() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        // pbpaste may output nothing if the clipboard is empty, but exit 0.
        let cmd = "pbpaste > /dev/null 2>&1 && echo EXIT:0 || echo EXIT:1";
        let (output, _) = run_sandboxed(&profile, cmd);

        fs::remove_file(&profile).ok();
        assert!(
            output.contains("EXIT:0"),
            "pbpaste should succeed by default (clipboard open), got: {output}"
        );
    }

    // ── Process spawning of common tools ──────────────────────────

    #[test]
    fn real_profile_allows_git_execution() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        let (output, success) = run_sandboxed(&profile, "git --version");
        fs::remove_file(&profile).ok();
        assert!(
            success,
            "git should be executable inside sandbox, got: {output}"
        );
        assert!(
            output.contains("git version"),
            "should see git version string, got: {output}"
        );
    }

    // ============================================================
    // Binary CLI tests
    // ============================================================

    #[test]
    fn binary_shows_help() {
        let output = cplt_cmd()
            .arg("--help")
            .output()
            .expect("binary should exist");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success());
        assert!(stdout.contains("cplt"));
        assert!(stdout.contains("--with-proxy"));
    }

    #[test]
    fn binary_shows_version() {
        let output = cplt_cmd()
            .arg("--version")
            .output()
            .expect("binary should exist");

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success());
        assert!(stdout.contains("cplt"));
    }

    #[test]
    fn binary_rejects_root_project_dir() {
        // Every absolute path is "inside" `/`, so the usual
        // `CPLT_CONFIG=/dev/null/nonexistent` isolation trips the
        // config-inside-the-project refusal before the check under test.
        // Isolate through an empty HOME instead.
        let home = tempfile::tempdir().unwrap();
        let output = cplt_cmd()
            .env_remove("CPLT_CONFIG")
            .env("HOME", home.path())
            .args(["--project-dir", "/", "--no-validate", "--", "--version"])
            .output()
            .expect("binary should exist");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "should reject / as project dir");
        assert!(
            stderr.contains("too broad"),
            "error should mention 'too broad', got: {stderr}"
        );
    }

    #[test]
    fn binary_rejects_home_project_dir() {
        // The HOME cplt sees, which `cplt_cmd` points at a scratch dir.
        let home = crate::common::scratch_home().display().to_string();
        let output = cplt_cmd()
            .args(["--project-dir", &home, "--no-validate", "--", "--version"])
            .output()
            .expect("binary should exist");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "should reject $HOME as project dir"
        );
        assert!(
            stderr.contains("too broad"),
            "error should mention 'too broad', got: {stderr}"
        );
    }

    // ── Network bind enforcement ─────────────────────────────────
    // Verify kernel-level network-bind behavior with the real generated profile.
    // These are the ground truth for what SBPL actually enforces.

    #[test]
    fn real_profile_allows_localhost_tcp_bind() {
        let Some(py) = crate::common::sandbox_python3() else {
            return;
        };
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        // IPv4 localhost bind
        let (output, success) = run_sandboxed(
            &profile,
            &format!(
                "{py} -c \"{}\"",
                r"
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 0))
s.listen(1)
port = s.getsockname()[1]
s.close()
print(f'OK:{port}')
"
            ),
        );
        assert!(
            success && output.contains("OK:"),
            "IPv4 localhost bind should be allowed.\noutput: {output}"
        );

        // IPv6 localhost bind
        let (output, success) = run_sandboxed(
            &profile,
            &format!(
                "{py} -c \"{}\"",
                r"
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('::1', 0))
s.listen(1)
port = s.getsockname()[1]
s.close()
print(f'OK:{port}')
"
            ),
        );
        assert!(
            success && output.contains("OK:"),
            "IPv6 localhost bind should be allowed.\noutput: {output}"
        );

        let _ = fs::remove_file(&profile);
    }

    /// #1091: the last OAuth hop is the HOST browser calling the client's
    /// loopback listener inside the sandbox (`127.0.0.1`, `localhost`, `::1`
    /// on a client-chosen port). A listener bound in the sandbox must accept
    /// a connection from outside it.
    #[test]
    fn real_profile_accepts_host_connection_to_loopback_listener() {
        use std::io::{BufRead, BufReader, Read};
        let Some(py) = crate::common::sandbox_python3() else {
            return;
        };
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let profile = write_real_profile(&default_opts(&project, &home));
        for (family, addr) in [("AF_INET", "127.0.0.1"), ("AF_INET6", "::1")] {
            let script = format!(
                "import socket,sys\n\
                 s=socket.socket(socket.{family},socket.SOCK_STREAM)\n\
                 s.bind(('{addr}',0)); s.listen(1); s.settimeout(10)\n\
                 print(s.getsockname()[1]); sys.stdout.flush()\n\
                 c,_=s.accept(); c.sendall(b'CALLBACK_OK')\n"
            );
            let mut child = Command::new("sandbox-exec")
                .arg("-f")
                .arg(&profile)
                .args(["/bin/bash", "-c", &format!("{py} -c \"$0\""), &script])
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("failed to run sandbox-exec");
            let mut out = BufReader::new(child.stdout.take().unwrap());
            let mut port = String::new();
            out.read_line(&mut port).unwrap();
            let port: u16 = port.trim().parse().expect("listener port");
            // `localhost` resolves to either family; dial the literal the
            // client bound, as the browser does after resolving it.
            let mut conn = std::net::TcpStream::connect((addr, port)).expect("host connect");
            let mut reply = String::new();
            conn.read_to_string(&mut reply).unwrap();
            assert!(child.wait().unwrap().success(), "{addr}");
            assert_eq!(reply, "CALLBACK_OK", "{addr}");
        }
        let _ = fs::remove_file(&profile);
    }

    #[test]
    fn real_profile_denies_oauth_callback_port_bind() {
        let Some(py) = crate::common::sandbox_python3() else {
            return;
        };
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let mut opts = default_opts(&project, &home);
        opts.restrict_oauth_bind = true;
        let profile = write_real_profile(&opts);

        let port = cplt::sandbox::OAUTH_CALLBACK_PORT;
        let script = format!(
            r"
import socket
for addr in [('127.0.0.1', {port}), ('0.0.0.0', {port}), ('::1', {port}), ('::', {port})]:
    fam = socket.AF_INET6 if ':' in addr[0] else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    try:
        s.bind(addr)
        print(f'ALLOWED:{{addr}}')
    except PermissionError:
        print(f'DENIED:{{addr}}')
    finally:
        s.close()
"
        );
        let (output, success) = run_sandboxed(&profile, &format!("{py} -c \"{script}\""));
        assert!(success, "probe script failed.\noutput: {output}");
        assert!(
            !output.contains("ALLOWED:"),
            "OAuth callback port {port} must be denied on all loopback/wildcard addresses.\noutput: {output}"
        );
        assert_eq!(
            output.matches("DENIED:").count(),
            4,
            "expected all 4 bind attempts denied.\noutput: {output}"
        );

        // Only that port is denied: a neighbouring port still binds.
        let other = port + 1;
        let (output, success) = run_sandboxed(
            &profile,
            &format!(
                "{py} -c \"import socket; s = socket.socket(); s.bind(('127.0.0.1', {other})); print('OTHER_OK')\""
            ),
        );
        assert!(
            success && output.contains("OTHER_OK"),
            "port {other} must still bind.\noutput: {output}"
        );

        let _ = fs::remove_file(&profile);
    }

    /// SBPL platform limitation: `(local ip "localhost:*")` matches INADDR_ANY (0.0.0.0).
    /// SBPL only accepts `*` or `localhost` as host — literal IPs are rejected.
    /// This test documents the gap: wildcard bind is NOT denied by the sandbox.
    #[test]
    fn real_profile_wildcard_bind_is_sbpl_limitation() {
        let Some(py) = crate::common::sandbox_python3() else {
            return;
        };
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let opts = default_opts(&project, &home);
        let profile = write_real_profile(&opts);

        let (output, success) = run_sandboxed(
            &profile,
            &format!(
                "{py} -c \"{}\"",
                r"
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind(('0.0.0.0', 18998))
    s.listen(1)
    s.close()
    print('ALLOWED')
except Exception as e:
    print(f'DENIED:{e}')
"
            ),
        );

        // This SHOULD be denied but SBPL can't distinguish localhost from INADDR_ANY.
        // If SBPL is ever fixed (or we find a workaround), this test will start
        // failing with "DENIED" — update it to assert denied at that point.
        assert!(
            success && output.contains("ALLOWED"),
            "SBPL limitation: wildcard bind should (unfortunately) be allowed.\n\
             If this fails with DENIED, great — SBPL behavior changed and we can \n\
             now properly restrict bind. Update this test and remove the limitation \n\
             documentation.\noutput: {output}"
        );

        let _ = fs::remove_file(&profile);
    }

    // ── Proxy-forced networking (#53) ─────────────────────────────
    //
    // `--proxy-forced` makes the CONNECT proxy mandatory and, on macOS, pins the
    // SBPL `network-outbound` rule to `localhost:{proxy_port}` while dropping the
    // default `*:443` allowance. Unlike Landlock (port-based), SBPL can pin to
    // localhost, so macOS gets full enforcement with no residual.

    /// Positive + negative in one profile: the generated SBPL profile with
    /// `proxy_forced = true` and a concrete `proxy_port` must (a) pin outbound to
    /// `localhost:{proxy_port}` and (b) NOT allow direct `*:443` egress.
    ///
    /// This inspects the REAL profile via `generate_profile` (the same path the
    /// other `real_profile_*` tests use) rather than `--print-profile`, on
    /// purpose: `--print-profile` never starts the proxy, so `proxy_port` is
    /// `None` there and the `localhost:{port}` pin can never appear — asserting
    /// the pin against `--print-profile` output would be a false premise. Setting
    /// a concrete `proxy_port` here is the honest way to observe the pin. No
    /// `require_sandbox!` guard: this is pure profile-string generation and does
    /// not invoke `sandbox-exec`.
    #[test]
    fn real_profile_proxy_forced_pins_localhost_and_drops_443() {
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let mut opts = default_opts(&project, &home);
        opts.proxy_forced = true;
        opts.proxy_port = Some(45123);
        let profile = generate_profile(&opts, &[]);

        assert!(
            profile.contains("(allow network-outbound (remote tcp \"localhost:45123\"))"),
            "proxy-forced profile must pin outbound to localhost:45123, got:\n{profile}"
        );
        assert!(
            !profile.contains("\"*:443\""),
            "proxy-forced profile must NOT allow direct *:443 egress, got:\n{profile}"
        );
    }

    /// The only kernel-level proof that SBPL port filtering actually filters.
    /// Every other test in this section asserts on generated *text*, which
    /// cannot tell a rule that works from a rule that parses.
    ///
    /// Uses `localhost_ports` rather than `extra_ports` deliberately. An
    /// `extra_ports` entry emits `(allow ... "*:{port}")`, but the default
    /// profile emits `(deny ... "localhost:*")` after it, and SBPL is
    /// last-match-wins, so a loopback connect on that port is denied and the
    /// test would prove nothing about ports. `localhost_ports` emits its allow
    /// last, which is the only shape that can be exercised without a remote
    /// host to dial.
    #[test]
    fn real_profile_port_filtering_is_enforced_by_the_kernel() {
        require_sandbox!();
        use std::io::Write;
        use std::net::TcpListener;

        // Two listeners on ephemeral ports. One is named in the profile, one
        // is not, and nothing else about them differs.
        let allowed = TcpListener::bind("127.0.0.1:0").unwrap();
        let denied = TcpListener::bind("127.0.0.1:0").unwrap();
        let allowed_port = allowed.local_addr().unwrap().port();
        let denied_port = denied.local_addr().unwrap().port();

        for listener in [allowed, denied] {
            std::thread::spawn(move || {
                for mut s in listener.incoming().flatten() {
                    let _ = s.write_all(b"ok");
                }
            });
        }

        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let localhost_ports = [allowed_port];
        let mut opts = default_opts(&project, &home);
        opts.localhost_ports = &localhost_ports;
        let profile_text = generate_profile(&opts, &[]);

        let profile_path =
            std::env::temp_dir().join(format!("cplt-portfilter-{}.sb", std::process::id()));
        fs::write(&profile_path, &profile_text).unwrap();

        let cmd = format!(
            "exec 3<>/dev/tcp/127.0.0.1/{allowed_port} 2>&1 && echo ALLOWED_OK; \
             exec 4<>/dev/tcp/127.0.0.1/{denied_port} 2>&1 && echo DENIED_REACHED"
        );
        let (output, _) = run_sandboxed(&profile_path, &cmd);
        fs::remove_file(&profile_path).ok();

        assert!(
            output.contains("ALLOWED_OK"),
            "the port named in the profile must be reachable, got:\n{output}"
        );
        assert!(
            !output.contains("DENIED_REACHED"),
            "a port NOT named in the profile must be blocked by the kernel, got:\n{output}"
        );
    }

    /// #653: `proxy.deny_dns` closes both resolver paths in the kernel. libc
    /// `getaddrinfo` (python) goes through the mDNSResponder socket;
    /// Network.framework (`nscurl`, NSURLSession) through the
    /// com.apple.dnssd.service Mach port. NSURLError -1003 is "host not
    /// found"; without the lockdown nscurl resolves and then fails at connect
    /// (forced proxy), so it reports a different error.
    #[test]
    fn real_profile_deny_dns_blocks_name_resolution() {
        require_sandbox!();
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let cmd = "/usr/bin/python3 -c 'import socket; socket.getaddrinfo(\"example.org\", 443)' \
                   >/dev/null 2>&1 && echo LIBC_RESOLVED; \
                   /usr/bin/perl -e 'alarm 10; exec \"/usr/bin/nscurl\", \"https://example.org\"' 2>&1";
        let run = |deny_dns: bool| {
            let mut opts = default_opts(&project, &home);
            opts.proxy_forced = true;
            opts.proxy_port = Some(1);
            opts.deny_dns = deny_dns;
            let path = std::env::temp_dir()
                .join(format!("cplt-denydns-{deny_dns}-{}.sb", std::process::id()));
            fs::write(&path, generate_profile(&opts, &[])).unwrap();
            let (out, _) = run_sandboxed(&path, cmd);
            fs::remove_file(&path).ok();
            out
        };
        let open = run(false);
        // Skip only when the host itself cannot resolve; a sandboxed control
        // that fails while the host resolves is a broken profile.
        use std::net::ToSocketAddrs;
        if ("example.org", 443).to_socket_addrs().is_err() {
            eprintln!("SKIP: example.org does not resolve on this host (offline?)");
            return;
        }
        assert!(
            open.contains("LIBC_RESOLVED"),
            "control: getaddrinfo must work without deny_dns, got:\n{open}"
        );
        assert!(
            !open.contains("Code=-1003"),
            "control: nscurl must resolve without deny_dns, got:\n{open}"
        );
        let closed = run(true);
        assert!(
            !closed.contains("LIBC_RESOLVED"),
            "deny_dns must block getaddrinfo, got:\n{closed}"
        );
        assert!(
            closed.contains("Code=-1003"),
            "deny_dns must block Network.framework resolution, got:\n{closed}"
        );
    }

    /// Contrast control that keeps the negative assertion above meaningful: the
    /// DEFAULT profile (proxy_forced = false) DOES allow `*:443`. Without this,
    /// "profile lacks *:443" could pass vacuously if the rule were renamed or
    /// removed for unrelated reasons.
    #[test]
    fn real_profile_default_allows_wildcard_443() {
        let project = fs::canonicalize(".").unwrap();
        let home = home_dir();
        let opts = default_opts(&project, &home);
        let profile = generate_profile(&opts, &[]);

        assert!(
            profile.contains("\"*:443\""),
            "default (non-proxy-forced) profile must allow *:443, got:\n{profile}"
        );
    }

    /// Binary-level smoke: `cplt --proxy-forced --print-profile` must not emit a
    /// direct `*:443` allowance. NOTE (coverage limit): `--print-profile` does
    /// NOT start the proxy, so `proxy_port` is `None` and the
    /// `localhost:{port}` pin cannot appear in this output — that positive is
    /// covered by `real_profile_proxy_forced_pins_localhost_and_drops_443`, which
    /// sets a concrete port. Asserting the pin here would be a false premise, so
    /// this test only checks the `*:443` drop.
    #[test]
    fn binary_print_profile_proxy_forced_drops_443() {
        // No require_sandbox!(): `--print-profile` only generates and prints the
        // SBPL text; it never invokes sandbox-exec, so it runs even when nested.
        let project = fs::canonicalize(".").unwrap();
        let output = cplt_cmd()
            .args([
                "--proxy-forced",
                "--print-profile",
                "--project-dir",
                &project.to_string_lossy(),
            ])
            .output()
            .expect("Failed to run cplt --print-profile");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("\"*:443\""),
            "`--proxy-forced --print-profile` must not allow direct *:443 egress, got:\n{stdout}"
        );
    }

    /// The `/System/Volumes/Data` spelling of `p`.
    fn firmlink(p: &Path) -> PathBuf {
        Path::new("/System/Volumes/Data").join(p.strip_prefix("/").unwrap())
    }

    /// `--print-profile` with a scratch HOME, an optional user config and the
    /// given extra args. Returns (stdout, stderr).
    fn firmlink_profile(
        home: &Path,
        project: &Path,
        cfg: Option<&Path>,
        args: &[&str],
    ) -> (String, String) {
        let mut cmd = firmlink_cmd(home);
        if let Some(cfg) = cfg {
            cmd.env("CPLT_CONFIG", cfg);
        }
        let out = cmd
            .args([
                "--print-profile",
                "--project-dir",
                &project.to_string_lossy(),
            ])
            .args(args)
            .output()
            .expect("Failed to run cplt --print-profile");
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// `cplt` with HOME, every XDG dir and gh/git config in the scratch `home`.
    fn firmlink_cmd(home: &Path) -> Command {
        let mut cmd = cplt_cmd();
        cmd.env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_DATA_HOME", home.join(".local/share"))
            .env("XDG_STATE_HOME", home.join(".local/state"))
            .env("XDG_CACHE_HOME", home.join(".cache"))
            .env("GH_CONFIG_DIR", home.join(".config/gh"))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            // The trust store sits next to the config: keep both in `home`.
            .env("CPLT_CONFIG", home.join(".config/cplt/config.toml"));
        cmd
    }

    /// Commit `toml` as the project's `.cplt.toml` and approve it through the
    /// trust store, as a teammate would. Only a committed, trusted file
    /// reaches the launch, so a repo-layer test without this proves nothing.
    /// Returns `cplt trust accept --all`'s stderr (a refused file fails there).
    fn commit_and_trust(home: &Path, project: &Path, toml: &str) -> String {
        if !project.join(".git").exists() {
            assert!(common::git_ok(project, &["init", "--quiet"]));
        }
        fs::write(project.join(".cplt.toml"), toml).unwrap();
        assert!(common::git_ok(project, &["add", "-A"]));
        assert!(common::git_ok(
            project,
            &["commit", "--quiet", "--allow-empty", "-m", "cfg"]
        ));
        let out = firmlink_cmd(home)
            .current_dir(project)
            .args(["trust", "accept", "--all"])
            .output()
            .expect("cplt trust accept");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    /// Scratch (home, project, secret dir), all canonical.
    fn firmlink_fixture() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let (home, project) = (root.join("home"), root.join("proj"));
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(home.join(".ssh/id_ed25519"), "FAKE KEY\n").unwrap();
        fs::create_dir_all(project.join("secret")).unwrap();
        fs::create_dir_all(root.join("docs")).unwrap();
        assert!(firmlink(&root).exists(), "firmlink spelling must resolve");
        let secret = project.join("secret");
        (tmp, home, project, secret)
    }

    /// CLI `--deny-path` / `--allow-read` in firmlink spelling reach the
    /// profile in the canonical form Seatbelt matches; `/.nofollow/` too.
    #[test]
    fn binary_cli_firmlink_and_nofollow_spellings_are_canonical() {
        let (tmp, home, project, secret) = firmlink_fixture();
        let docs = fs::canonicalize(tmp.path()).unwrap().join("docs");
        let nofollow = Path::new("/.nofollow").join(secret.strip_prefix("/").unwrap());
        for (deny, allow) in [
            (firmlink(&secret), firmlink(&docs)),
            (nofollow, docs.clone()),
        ] {
            let (out, err) = firmlink_profile(
                &home,
                &project,
                None,
                &[
                    "--deny-path",
                    &deny.to_string_lossy(),
                    "--allow-read",
                    &allow.to_string_lossy(),
                ],
            );
            for p in [&secret, &docs] {
                assert!(
                    out.contains(&format!("\"{}\"", p.display())),
                    "{} missing:\n{err}\n{out}",
                    p.display()
                );
            }
            assert!(
                !out.contains("/System/Volumes/Data/") && !out.contains("/.nofollow/"),
                "{out}"
            );
        }
    }

    /// Config `allow.read` in firmlink spelling through a symlink into
    /// `~/.ssh` is refused with the #551 warning; no grant names the key.
    #[test]
    fn binary_config_firmlink_allow_into_credential_is_refused() {
        let (tmp, home, project, _) = firmlink_fixture();
        let docs = fs::canonicalize(tmp.path()).unwrap().join("docs");
        std::os::unix::fs::symlink("../home/.ssh/id_ed25519", docs.join("hosts")).unwrap();
        let cfg = tmp.path().join("config.toml");
        fs::write(
            &cfg,
            format!(
                "[allow]\nread = [\"{}\"]\n",
                firmlink(&docs.join("hosts")).display()
            ),
        )
        .unwrap();
        let (out, err) = firmlink_profile(&home, &project, Some(&cfg), &[]);
        assert!(
            err.contains("reaches the credential"),
            "missing #551 warning:\n{err}"
        );
        assert!(
            !out.lines()
                .any(|l| l.contains("allow") && l.contains("id_ed25519")),
            "key granted:\n{out}"
        );
    }

    /// `.cplt.toml` `[deny] paths` in firmlink spelling is canonical in the profile.
    #[test]
    fn binary_repo_config_firmlink_deny_is_canonical() {
        let (_tmp, home, project, secret) = firmlink_fixture();
        fs::write(
            project.join(".cplt.toml"),
            format!("[deny]\npaths = [\"{}\"]\n", firmlink(&secret).display()),
        )
        .unwrap();
        let (out, err) = firmlink_profile(&home, &project, None, &[]);
        assert!(
            out.contains(&format!("\"{}\"", secret.display())),
            "{err}\n{out}"
        );
        assert!(!out.contains("/System/Volumes/Data/"), "{out}");
    }

    /// Every `/.nofollow` spelling of the root (any number of segments), as
    /// a deny or a grant, in every layer, is refused like `/`: no rule on `/`
    /// may reach the profile, and the refusal is said out loud.
    #[test]
    fn binary_nofollow_root_spellings_never_reach_the_profile() {
        let (tmp, home, project, _) = firmlink_fixture();
        let cfg = tmp.path().join("config.toml");
        let refused = |what: &str, out: &str, err: &str| {
            assert!(
                !out.contains("(subpath \"/\")") && err.contains("filesystem root"),
                "{what}:\n{err}\n{out}"
            );
        };
        for spelling in [
            "/.nofollow",
            "/.nofollow/",
            "/.nofollow/.",
            "/.nofollow/.nofollow",
            "/.nofollow/.nofollow/.nofollow",
        ] {
            for (flag, section, key) in [
                ("--deny-path", "deny", "paths"),
                ("--allow-read", "allow", "read"),
            ] {
                let (out, err) = firmlink_profile(&home, &project, None, &[flag, spelling]);
                refused(&format!("CLI {flag} {spelling}"), &out, &err);
                fs::write(&cfg, format!("[{section}]\n{key} = [\"{spelling}\"]\n")).unwrap();
                let (out, err) = firmlink_profile(&home, &project, Some(&cfg), &[]);
                refused(&format!("config {section} {spelling}"), &out, &err);
                let section = if section == "allow" {
                    "propose.allow"
                } else {
                    section
                };
                let trust_err = commit_and_trust(
                    &home,
                    &project,
                    &format!("[{section}]\n{key} = [\"{spelling}\"]\n"),
                );
                let (out, err) = firmlink_profile(&home, &project, None, &[]);
                refused(
                    &format!("repo {section} {spelling}"),
                    &out,
                    &format!("{trust_err}{err}"),
                );
            }
        }
    }

    /// A committed symlink to `/` named in `deny.paths` passes every string
    /// check; only the check on the resolved path refuses it.
    #[test]
    fn binary_repo_deny_symlink_to_root_is_refused() {
        let (_tmp, home, project, _) = firmlink_fixture();
        std::os::unix::fs::symlink("/", project.join("rootlink")).unwrap();
        commit_and_trust(&home, &project, "[deny]\npaths = [\"rootlink\"]\n");
        let (out, err) = firmlink_profile(&home, &project, None, &[]);
        assert!(
            !out.contains("(subpath \"/\")") && err.contains("filesystem root"),
            "{err}\n{out}"
        );
    }

    /// An allow grant on a symlink to `/` is refused from every source: the
    /// CLI, user config and a trusted `.cplt.toml`.
    #[test]
    fn binary_allow_symlink_to_root_is_refused() {
        let (tmp, home, project, _) = firmlink_fixture();
        std::os::unix::fs::symlink("/", project.join("rootlink")).unwrap();
        let link = project.join("rootlink");
        let link = link.to_string_lossy().into_owned();
        let cfg = tmp.path().join("config.toml");
        for (flag, key) in [("--allow-read", "read"), ("--allow-write", "write")] {
            let (out, err) = firmlink_profile(&home, &project, None, &[flag, &link]);
            assert!(
                !out.contains("(subpath \"/\")") && err.contains("filesystem root"),
                "CLI {flag}:\n{err}\n{out}"
            );
            fs::write(&cfg, format!("[allow]\n{key} = [\"{link}\"]\n")).unwrap();
            let (out, err) = firmlink_profile(&home, &project, Some(&cfg), &[]);
            assert!(
                !out.contains("(subpath \"/\")") && err.contains("filesystem root"),
                "config {key}:\n{err}\n{out}"
            );
            let trust_err = commit_and_trust(
                &home,
                &project,
                &format!("[propose.allow]\n{key} = [\"rootlink\"]\n"),
            );
            let (out, err) = firmlink_profile(&home, &project, None, &[]);
            assert!(
                !out.contains("(subpath \"/\")")
                    && format!("{trust_err}{err}").contains("resolves outside the repository"),
                "repo {key}:\n{trust_err}{err}\n{out}"
            );
        }
    }

    /// `cplt config set` refuses a root-resolving grant at write time (#306).
    #[test]
    fn binary_config_set_refuses_root_grants() {
        let (_tmp, home, project, _) = firmlink_fixture();
        std::os::unix::fs::symlink("/", project.join("rootlink")).unwrap();
        let link = project.join("rootlink").to_string_lossy().into_owned();
        // deny.paths too, and the firmlink root in two spellings (#1156).
        for key in ["allow.read", "allow.write", "deny.paths"] {
            for (val, want) in [
                (link.as_str(), "filesystem root"),
                ("/.nofollow", "filesystem root"),
                ("/.nofollow/.nofollow", "filesystem root"),
                ("/System/Volumes/Data", "firmlink"),
                ("/System/Volumes/Data/.", "firmlink"),
            ] {
                let out = firmlink_cmd(&home)
                    .current_dir(&project)
                    .args(["config", "set", key, val])
                    .output()
                    .expect("cplt config set");
                let err = String::from_utf8_lossy(&out.stderr);
                assert!(
                    !out.status.success() && err.contains(want),
                    "{key} {val}: {err}"
                );
            }
        }
    }

    /// `--allow-read`, `--allow-write` and `--deny-path` refuse the firmlink
    /// root at launch instead of emitting a rule that matches nothing (#1156).
    #[test]
    fn binary_cli_refuses_firmlink_root() {
        let (_tmp, home, project, _) = firmlink_fixture();
        for flag in ["--allow-read", "--allow-write", "--deny-path"] {
            let (out, err) =
                firmlink_profile(&home, &project, None, &[flag, "/System/Volumes/Data"]);
            assert!(
                !out.contains("\"/System/Volumes/Data\"") && err.contains("firmlink"),
                "{flag}:\n{err}\n{out}"
            );
        }
    }

    /// `cplt trust` shows where an obfuscated proposal path resolves, so a
    /// reviewer never approves `/.nofollow/...` without seeing the real path.
    #[test]
    fn trust_show_names_the_canonical_path() {
        let (tmp, home, project, _) = firmlink_fixture();
        let docs = fs::canonicalize(tmp.path()).unwrap().join("docs");
        let spelled = Path::new("/.nofollow/.nofollow").join(docs.strip_prefix("/").unwrap());
        fs::write(
            project.join(".cplt.toml"),
            format!("[propose.allow]\nread = [\"{}\"]\n", spelled.display()),
        )
        .unwrap();
        assert!(common::git_ok(&project, &["init", "--quiet"]));
        assert!(common::git_ok(&project, &["add", "-A"]));
        assert!(common::git_ok(
            &project,
            &["commit", "--quiet", "-m", "cfg"]
        ));
        let out = firmlink_cmd(&home)
            .current_dir(&project)
            .arg("trust")
            .output()
            .expect("cplt trust");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(&format!("(resolves to {})", docs.display())),
            "{stdout}"
        );
    }

    /// A `/.nofollow/<symlink>` grant names the link itself, which a grant
    /// cannot honour: refused in the CLI, user config and `.cplt.toml`.
    #[test]
    fn binary_nofollow_symlink_grants_are_refused() {
        let (tmp, home, project, _) = firmlink_fixture();
        let root = fs::canonicalize(tmp.path()).unwrap();
        std::os::unix::fs::symlink(root.join("docs"), root.join("docs-link")).unwrap();
        let spelled =
            Path::new("/.nofollow").join(root.join("docs-link").strip_prefix("/").unwrap());
        let s = spelled.to_string_lossy().into_owned();
        let granted = |out: &str| out.contains(&format!("\"{}/docs\"", root.display()));
        let (out, err) = firmlink_profile(&home, &project, None, &["--allow-read", &s]);
        assert!(
            !granted(&out) && err.contains("/.nofollow/"),
            "CLI:\n{err}\n{out}"
        );
        let cfg = tmp.path().join("config.toml");
        fs::write(&cfg, format!("[allow]\nread = [\"{s}\"]\n")).unwrap();
        let (out, err) = firmlink_profile(&home, &project, Some(&cfg), &[]);
        assert!(
            !granted(&out) && err.contains("/.nofollow/"),
            "config:\n{err}\n{out}"
        );
        commit_and_trust(
            &home,
            &project,
            &format!("[propose.allow]\nread = [\"{s}\"]\n"),
        );
        let (out, err) = firmlink_profile(&home, &project, None, &[]);
        assert!(
            !granted(&out) && err.contains("/.nofollow/"),
            "repo:\n{err}\n{out}"
        );
    }

    /// A firmlink-spelled `--project-dir` yields canonical rules.
    #[test]
    fn binary_firmlink_project_dir_is_canonical() {
        let (_tmp, home, project, _) = firmlink_fixture();
        let (out, err) = firmlink_profile(&home, &firmlink(&project), None, &[]);
        assert!(
            out.contains(&format!("\"{}\"", project.display())),
            "{err}\n{out}"
        );
        assert!(!out.contains("/System/Volumes/Data/"), "{out}");
    }

    /// #653: `proxy.deny_dns` reaches the profile from config, and only
    /// together with `proxy.forced`.
    #[test]
    fn binary_print_profile_deny_dns_needs_proxy_forced() {
        let project = fs::canonicalize(".").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.toml");
        let dnssd =
            r#"(deny mach-lookup (global-name-regex #"^com\.apple\.(dnssd\.|mDNSResponder)"))"#;
        let profile = |forced: bool| {
            fs::write(
                &cfg,
                format!("[proxy]\nforced = {forced}\ndeny_dns = true\n"),
            )
            .unwrap();
            let out = cplt_cmd()
                .env("CPLT_CONFIG", &cfg)
                .args([
                    "--print-profile",
                    "--project-dir",
                    &project.to_string_lossy(),
                ])
                .output()
                .expect("Failed to run cplt --print-profile");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let on = profile(true);
        assert!(
            on.contains(dnssd),
            "forced + deny_dns must deny dnssd:\n{on}"
        );
        assert!(
            !on.contains("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))")
        );
        let off = profile(false);
        assert!(
            !off.contains(dnssd),
            "deny_dns alone must not change the profile"
        );
        assert!(
            off.contains("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))")
        );
    }

    /// `--print-profile` is a read-only diagnostic: it must not mutate the
    /// project, even with the AGENTS.md brief layer explicitly turned on.
    /// The write belongs after the launch confirmation, not before the
    /// early return.
    #[test]
    fn binary_print_profile_does_not_write_agents_md() {
        let dir = tempfile::tempdir().unwrap();
        let project = fs::canonicalize(dir.path()).unwrap();
        assert!(
            git_cmd(&project)
                .args(["init", "--quiet"])
                .status()
                .is_ok_and(|s| s.success()),
            "git init should succeed"
        );

        // Outside the project: cplt refuses a CPLT_CONFIG the repo controls
        // (issue #261).
        let config_home = tempfile::tempdir().unwrap();
        let config = config_home.path().join("cplt-config.toml");
        fs::write(&config, "[sandbox]\nbrief = true\nagents_md = true\n").unwrap();

        let output = cplt_cmd()
            .args([
                "--print-profile",
                "--project-dir",
                &project.to_string_lossy(),
            ])
            .env("CPLT_CONFIG", &config)
            .output()
            .expect("Failed to run cplt --print-profile");

        assert!(
            output.status.success(),
            "--print-profile should succeed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !project.join("AGENTS.md").exists(),
            "--print-profile must not create AGENTS.md"
        );
    }

    #[test]
    fn real_profile_nested_named_root_cannot_be_renamed_aside() {
        require_sandbox!();
        let fixture = crate::common::home_temp_dir("nested-named-root");
        let project = fs::canonicalize(fixture.path()).unwrap();
        let child = project.join("apps/sak");
        fs::create_dir_all(child.join(".git/hooks")).unwrap();
        fs::write(child.join("src.txt"), "initial").unwrap();

        let home = home_dir();
        let named = [child.clone()];
        let mut opts = default_opts(&project, &home);
        opts.named_roots = &named;
        let profile = write_real_profile(&opts);

        // Files inside the nested named_root remain writable.
        let write_cmd = format!("echo updated > '{}'", child.join("src.txt").display());
        let (out, ok) = run_sandboxed(&profile, &write_cmd);
        assert!(
            ok,
            "writing normal files inside nested named_root must succeed: {out}"
        );

        // Renaming the nested named_root itself must be denied by the kernel.
        let mv_child = format!(
            "mv '{}' '{}'",
            child.display(),
            project.join("apps/sak.aside").display()
        );
        let (_, mv_child_ok) = run_sandboxed(&profile, &mv_child);
        assert!(
            !mv_child_ok,
            "renaming nested named_root must be denied so its .git/hooks deny cannot be bypassed"
        );

        // Renaming an intermediate ancestor between project_dir and the nested named_root must also be denied.
        let mv_parent = format!(
            "mv '{}' '{}'",
            project.join("apps").display(),
            project.join("apps.aside").display()
        );
        let (_, mv_parent_ok) = run_sandboxed(&profile, &mv_parent);
        fs::remove_file(&profile).ok();
        assert!(
            !mv_parent_ok,
            "renaming intermediate ancestor of nested named_root must be denied"
        );
    }

    /// An env-relocated tool dir outside the safe roots grants nothing (#1067).
    /// The child writes to the absolute target, not `$VAR`, because cplt
    /// rewrites some cache vars to scratch inside the sandbox.
    /// `env` adds vars whose values are paths relative to the fake home;
    /// `file` is the name written under the target.
    fn assert_env_tool_dir_not_granted(var: &str, rel: &str, env: &[(&str, &str)], file: &str) {
        assert_env_tool_dir_not_granted_raw(var, rel, env, &[], file);
    }

    /// As above; `raw` vars are passed verbatim, not joined to the fake home.
    fn assert_env_tool_dir_not_granted_raw(
        var: &str,
        rel: &str,
        env: &[(&str, &str)],
        raw: &[(&str, &str)],
        file: &str,
    ) {
        require_sandbox!();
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
        for (k, v) in raw {
            cmd.env(k, v);
        }
        let output = cmd.output().expect("run cplt");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(marker.exists(), "the sandboxed shell must run: {stderr}");
        assert!(!file.exists(), "{var}={rel} must not grant write: {stderr}");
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

    /// `~/Library/Caches` is a safe root, but a personal-app cache in it is
    /// denied by the profile; an env grant must not override that (#1104).
    #[test]
    fn env_tool_dir_in_denied_app_cache_is_not_granted() {
        assert_env_tool_dir_not_granted(
            "PIP_CACHE_DIR",
            "Library/Caches/com.google.Chrome",
            &[],
            "x",
        );
        assert_env_tool_dir_not_granted("GOCACHE", "Library/Caches/Firefox/p", &[], "x");
    }

    /// A relocated toolchain home is writable only for its own var: another
    /// var must not get write over its `bin` (#1104).
    #[test]
    fn env_tool_dir_toolchain_bin_via_other_var_is_not_granted() {
        assert_env_tool_dir_not_granted(
            "PIP_CACHE_DIR",
            ".local/share/cargo/bin",
            &[("CARGO_HOME", ".local/share/cargo")],
            "cargo",
        );
    }

    /// An SDK var naming a dir with control bytes is reported escaped, so the
    /// name cannot rewrite the terminal.
    #[test]
    fn env_sdk_dir_refusal_escapes_control_bytes() {
        require_sandbox!();
        let home = tempfile::Builder::new()
            .prefix(".cplt-envdeny-home-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let project = tempfile::Builder::new()
            .prefix(".cplt-envdeny-project-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let evil = home.path().join("jdk\x1b[31m");
        std::fs::create_dir_all(&evil).unwrap();
        let output = cplt_cmd()
            .args([
                "--yes",
                "--no-validate",
                "--agent",
                "shell",
                "--project-dir",
                &project.path().to_string_lossy(),
                "--",
                "-c",
                "true",
            ])
            .env("HOME", home.path())
            .env("JAVA_HOME", &evil)
            .output()
            .expect("run cplt");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Ignoring JAVA_HOME") && stderr.contains("jdk\\u{1b}[31m"),
            "refusal must be reported escaped: {stderr:?}"
        );
        assert!(!stderr.contains('\x1b'), "raw ESC leaked: {stderr:?}");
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
    /// `gradle.properties`, so the grant is refused rather than re-opening it.
    #[test]
    fn env_tool_dir_under_safe_root_but_protected_is_not_granted() {
        assert_env_tool_dir_not_granted("GOCACHE", ".gradle", &[], "gradle.properties");
    }

    /// `confstr(_CS_DARWIN_USER_TEMP_DIR)` returns `TMPDIR` verbatim when
    /// `DIRHELPER_USER_DIR_SUFFIX` is invalid, so the per-user temp dir is not
    /// a safe root: neither this nor `TMPDIR` alone may open `~/Library`.
    #[test]
    fn env_tool_dir_dirhelper_suffix_does_not_steer_temp_root() {
        assert_env_tool_dir_not_granted_raw(
            "GOCACHE",
            "Library/LaunchAgents",
            &[("TMPDIR", "Library")],
            &[("DIRHELPER_USER_DIR_SUFFIX", "a/b")],
            "m.toml",
        );
        assert_env_tool_dir_not_granted(
            "GOCACHE",
            "Library/LaunchAgents",
            &[("TMPDIR", "Library")],
            "m.toml",
        );
    }

    /// A valid suffix is appended to the real per-user temp dir, where an
    /// earlier session can plant `T/<suffix> -> ~/Library`.
    #[test]
    fn env_tool_dir_planted_dirhelper_symlink_is_not_a_safe_root() {
        require_sandbox!();
        let out = std::process::Command::new("/usr/bin/getconf")
            .arg("DARWIN_USER_TEMP_DIR")
            .env_remove("TMPDIR")
            .env_remove("DIRHELPER_USER_DIR_SUFFIX")
            .output()
            .expect("getconf");
        let user_tmp = PathBuf::from(String::from_utf8(out.stdout).unwrap().trim());
        let home = tempfile::Builder::new()
            .prefix(".cplt-envdeny-plant-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let suffix = format!("cplt-plant-{}", std::process::id());
        let link = user_tmp.join(&suffix);
        let library = std::fs::canonicalize(home.path()).unwrap().join("Library");
        std::fs::create_dir_all(library.join("LaunchAgents")).unwrap();
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&library, &link).unwrap();
        struct Unlink(PathBuf);
        impl Drop for Unlink {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _guard = Unlink(link);
        // The helper makes its own home; point it at ours via the abs target.
        let project = tempfile::Builder::new()
            .prefix(".cplt-envdeny-project-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let file = library.join("LaunchAgents/m.toml");
        let marker = project.path().join("ran");
        let output = cplt_cmd()
            .args([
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
            .env_remove("TMPDIR")
            .env("DIRHELPER_USER_DIR_SUFFIX", &suffix)
            .env("GOCACHE", library.join("LaunchAgents"))
            .output()
            .expect("run cplt");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(marker.exists(), "the sandboxed shell must run: {stderr}");
        assert!(
            !file.exists(),
            "planted suffix must not grant write: {stderr}"
        );
        assert!(
            stderr.contains("Ignoring GOCACHE"),
            "the refusal must be reported: {stderr}"
        );
    }

    /// #1158: a cplt copied under /var/folders (tempdir) cannot be exec'd by
    /// its own in-sandbox wrappers. The launch says so, and the git guard
    /// wrapper names itself instead of failing silently.
    #[test]
    fn cplt_in_temp_dir_warns_and_wrapper_explains() {
        require_sandbox!();
        let bin_dir = tempfile::tempdir().unwrap();
        let bin = bin_dir.path().join("cplt");
        fs::copy(common::binary_path(), &bin).unwrap();
        let repo = common::temp_repo("navikt/probe");
        let mut cmd = common::cplt_cmd_at(&bin);
        cmd.args(["--agent", "shell", "--yes", "--project-dir"])
            .arg(repo.path())
            .args(["--", "-c", "git status"])
            .stdin(Stdio::null());
        // No controlling tty: the wrapper line must reach stderr on its own.
        // SAFETY: setsid is async-signal-safe.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let out = cmd.output().unwrap();
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            all.contains("where the sandbox denies execute. The gh and git guards are off"),
            "{all}"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("cplt: the git guard is off"),
            "{all}"
        );
        assert!(!out.status.success(), "{all}");
    }

    /// #1283: OpenCode v2 saves `/settings` (such as Markdown "Rendered") by
    /// writing `cli.json.tmp` in `OPENCODE_CONFIG_DIR` and renaming it over
    /// `cli.json`. Under the real v2 profile that save succeeds in the session
    /// copy, reaches the host `cli.json` at exit, and a credential stays
    /// unwritable. The scratch HOME is kept out of `/private/tmp`, whose
    /// handling differs from a real home.
    #[test]
    fn real_profile_opencode_v2_cli_json_save_persists() {
        require_sandbox!();
        let base = Path::new("/Users/Shared");
        if !base.is_dir() {
            return;
        }
        let temp_home = tempfile::Builder::new()
            .prefix("cplt-1283-scratch")
            .tempdir_in(base)
            .unwrap();
        let home = fs::canonicalize(temp_home.path()).unwrap();
        let project = home.join("project");
        let scratch = home.join("scratch");
        let host_oc = home.join(".config/opencode");
        let ssh = home.join(".ssh");
        for d in [&project, &scratch, &host_oc, &ssh] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(host_oc.join("cli.json"), "{}\n").unwrap();
        fs::write(ssh.join("id_ed25519"), "KEY\n").unwrap();

        let vars = [
            ("HOME", Some(home.as_os_str())),
            ("XDG_CONFIG_HOME", None),
            ("XDG_STATE_HOME", None),
            ("XDG_DATA_HOME", None),
            ("XDG_CACHE_HOME", None),
            ("OPENCODE_CONFIG_DIR", None),
        ];
        let (session, agent_dirs) = temp_env::with_vars(vars, || {
            (
                cplt::opencode_v2::prepare(&scratch, &home, &project).unwrap(),
                cplt::agent::Agent::OpenCode.config_dirs(&home),
            )
        });
        let mut opts = default_opts(&project, &home);
        opts.agent = cplt::agent::Agent::OpenCode;
        opts.agent_dirs = &agent_dirs;
        opts.scratch_dir = Some(&scratch);
        let mut text = generate_profile(&opts, &[]);
        let at = text.find(cplt::sandbox::V2_GRANTS).unwrap();
        text.insert_str(at, &session.sbpl_before_denies);
        text.push_str(&session.sbpl);
        let profile = unique_profile_path();
        fs::write(&profile, &text).unwrap();

        let oc = scratch.join("opencode-v2/config/opencode");
        let (save, _) = run_sandboxed(
            &profile,
            &format!(
                "printf '{{\"session\":{{\"markdown\":\"rendered\"}}}}' > '{t}' && mv '{t}' '{c}' 2>&1; echo EXIT:$?",
                t = oc.join("cli.json.tmp").display(),
                c = oc.join("cli.json").display()
            ),
        );
        let (cred, _) = run_sandboxed(
            &profile,
            &format!(
                "printf x > '{}' 2>&1; echo EXIT:$?",
                ssh.join("id_ed25519").display()
            ),
        );
        fs::remove_file(&profile).ok();
        assert!(save.contains("EXIT:0"), "{save}");
        assert!(!cred.contains("EXIT:0"), "{cred}");
        assert_eq!(fs::read_to_string(ssh.join("id_ed25519")).unwrap(), "KEY\n");

        cplt::opencode_v2::save_tui(&session.tui);
        let saved: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(host_oc.join("cli.json")).unwrap()).unwrap();
        assert_eq!(saved["session"]["markdown"], "rendered");
    }
}
