//! Real command-path checks for the parent-owned CONNECT snapshot.
//! All network endpoints belong to the test. No agent account is required.

mod common;

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod tests {
    use super::common::{cplt_cmd, git_cmd, home_temp_dir};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::process::{Command, Output};
    use std::thread::JoinHandle;
    use std::time::Duration;

    const RECORDED: &str = "Proxy-observed CONNECT attempts recorded:";

    fn project() -> tempfile::TempDir {
        let project = tempfile::Builder::new()
            .prefix(".cplt-e2e-network-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        std::fs::write(project.path().join("tracked.txt"), "baseline\n").unwrap();
        for args in [
            vec!["init", "--quiet"],
            vec!["add", "tracked.txt"],
            vec![
                "-c",
                "user.name=Network fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "baseline",
            ],
        ] {
            let output = git_cmd(project.path()).args(args).output().unwrap();
            assert!(output.status.success(), "{output:?}");
        }
        project
    }

    fn command(project: &tempfile::TempDir) -> Command {
        // --verbose: these tests read the full network report (detail tier).
        let mut command = cplt_cmd();
        command
            .current_dir(project.path())
            .env("SHELL", "/bin/sh")
            .env("NO_COLOR", "1")
            .args(["--yes", "--verbose", "--no-validate", "--agent", "shell"]);
        command
    }

    fn stderr(output: &Output) -> String {
        String::from_utf8(output.stderr.clone()).unwrap()
    }

    struct Origin {
        address: SocketAddr,
        worker: Option<JoinHandle<()>>,
    }

    impl Origin {
        fn start() -> Self {
            Self::bind("127.0.0.1:0".parse().unwrap())
        }

        fn bind(address: SocketAddr) -> Self {
            let listener = TcpListener::bind(address).unwrap();
            let address = listener.local_addr().unwrap();
            let worker = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut request = Vec::new();
                // Drain the headers before closing, so unread client bytes
                // cannot turn a successful response into a TCP reset.
                while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                    let mut byte = [0];
                    // A cleanup connection can wake accept when the child fails.
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        return;
                    }
                    request.push(byte[0]);
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nfixture-ok\n");
            });
            Self {
                address,
                worker: Some(worker),
            }
        }

        fn script(&self) -> String {
            format!(
                "/usr/bin/curl --silent --show-error --max-time 5 --proxytunnel --proxy \"$HTTPS_PROXY\" --noproxy '' http://127.0.0.1:{}/; printf 'command-stdout\\n'; exit 37",
                self.address.port()
            )
        }
    }

    impl Drop for Origin {
        fn drop(&mut self) {
            if let Some(worker) = self.worker.take() {
                if !worker.is_finished() {
                    let _ = TcpStream::connect_timeout(&self.address, Duration::from_millis(100));
                }
                let _ = worker.join();
            }
        }
    }

    #[test]
    fn both_execution_paths_report_one_record_and_preserve_child_output_and_status() {
        for exec in [false, true] {
            let project = project();
            let origin = Origin::start();
            let mut command = command(&project);
            command.args([
                "--no-quiet",
                "--allow-localhost",
                &origin.address.port().to_string(),
            ]);
            if exec {
                command.args(["exec", "--", "/bin/sh"]);
            } else {
                command.arg("--");
            }
            let output = command.args(["-c", &origin.script()]).output().unwrap();
            let stderr = stderr(&output);
            assert_eq!(output.status.code(), Some(37), "{stderr}");
            assert_eq!(output.stdout, b"fixture-ok\ncommand-stdout\n", "{stderr}");
            assert!(stderr.contains(&format!("{RECORDED} 1.")), "{stderr}");
            assert_eq!(stderr.matches(RECORDED).count(), 1, "{stderr}");
        }
    }

    #[test]
    fn audit_switch_preserves_forced_proxy_outcomes() {
        for audit in [true, false] {
            let project = project();
            let origin = Origin::start();
            let mut command = command(&project);
            command.args([
                "--no-quiet",
                "--proxy-forced",
                "--allow-localhost",
                &origin.address.port().to_string(),
            ]);
            if !audit {
                command.arg("--no-audit");
            }
            let output = command
                .args(["exec", "--", "/bin/sh", "-c", &origin.script()])
                .output()
                .unwrap();
            let stderr = stderr(&output);
            assert_eq!(output.status.code(), Some(37), "{stderr}");
            assert_eq!(output.stdout, b"fixture-ok\ncommand-stdout\n", "{stderr}");
            assert_eq!(stderr.contains(RECORDED), audit, "{stderr}");
        }
    }

    #[test]
    fn audit_switch_preserves_blocked_connect_outcomes() {
        let mut blocked_status = None;
        for audit in [true, false] {
            let project = project();
            // Not inside the project, and not `tempfile::tempdir()` either: a
            // list file in any tree the session can write is refused at launch,
            // because the proxy re-reads it every few seconds and the agent
            // could rewrite its own egress rules (#426, #499). Under `$HOME`,
            // which is deny-by-default and granted nothing here, the parent
            // still reads it — the same shape `tests/e2e_projects.rs` uses.
            let list_dir = home_temp_dir("network-lists");
            let allowlist = list_dir.path().join("allowed-domains.txt");
            std::fs::write(&allowlist, "permitted.example.invalid\n").unwrap();
            let mut command = command(&project);
            command
                .args(["--no-quiet", "--proxy-forced", "--allowed-domains"])
                .arg(&allowlist);
            if !audit {
                command.arg("--no-audit");
            }
            let output = command
                .args([
                    "exec", "--", "/bin/sh", "-c",
                    "/usr/bin/curl --silent --show-error --max-time 5 --proxy \"$HTTPS_PROXY\" --noproxy '' https://blocked.example.invalid/",
                ])
                .output()
                .unwrap();
            let stderr = stderr(&output);
            assert!(!output.status.success(), "{stderr}");
            if let Some(expected) = blocked_status {
                assert_eq!(output.status.code(), Some(expected), "{stderr}");
            } else {
                blocked_status = output.status.code();
                assert!(blocked_status.is_some(), "{stderr}");
            }
            assert!(output.stdout.is_empty(), "{output:?}");
            assert!(stderr.contains("403"), "{stderr}");
            assert_eq!(stderr.contains(RECORDED), audit, "{stderr}");
            if audit {
                assert!(stderr.contains(&format!("{RECORDED} 1.")), "{stderr}");
                assert!(
                    stderr.contains("Hosts with blocked activity: 1."),
                    "{stderr}"
                );
            }
        }
    }

    /// A port nothing listens on: bound, read, released.
    fn dead_upstream() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    }

    /// #1130: when the proxy cannot dial out, the session prints one line that
    /// names the cause and the fix, once however many requests fail.
    #[test]
    fn unreachable_upstream_prints_one_notice_per_session() {
        let stderr = unreachable_upstream_session("--no-quiet");
        assert!(stderr.contains("response 502"), "{stderr}");
        assert_eq!(
            stderr.matches("the proxy could not reach").count(),
            1,
            "{stderr}"
        );
        assert!(stderr.contains("connection refused"), "{stderr}");
        assert!(stderr.contains("Little Snitch"), "{stderr}");
    }

    /// Three requests to one dead upstream through a session's proxy. The proxy
    /// resolves the target before it dials the upstream, so the target is an IP
    /// literal: the result must not depend on what the machine's DNS answers.
    fn unreachable_upstream_session(quiet: &str) -> String {
        let project = project();
        let output = command(&project)
            .args([quiet, "--with-proxy", "--proxy-upstream", &dead_upstream()])
            .args([
                "exec", "--", "/bin/sh", "-c",
                "for i in 1 2 3; do /usr/bin/curl --silent --show-error --max-time 5 --proxy \"$HTTPS_PROXY\" --noproxy '' https://203.0.113.7/; done",
            ])
            .output()
            .unwrap();
        stderr(&output)
    }

    /// #1132 review: `--quiet` silences the notice; the 502 still fails.
    #[test]
    fn unreachable_upstream_notice_respects_quiet() {
        let stderr = unreachable_upstream_session("--quiet");
        assert!(stderr.contains("response 502"), "{stderr}");
        assert!(!stderr.contains("the proxy could not reach"), "{stderr}");
    }

    /// Doctor resolves the probed host here before it dials the upstream. Pi adds
    /// no hosts of its own, so the only candidate is an IP literal and the test
    /// does not depend on what the machine's DNS answers.
    #[test]
    fn doctor_reports_unreachable_upstream_as_blocking() {
        let project = project();
        let allowlist = project.path().join("allowed-domains.txt");
        std::fs::write(&allowlist, "203.0.113.7\n").unwrap();
        let output = cplt_cmd()
            .current_dir(project.path())
            .env("NO_COLOR", "1")
            .env_remove("CPLT_TEST_SKIP_NET_PROBE")
            .args(["--agent", "pi", "--with-proxy", "--allowed-domains"])
            .arg(&allowlist)
            .args(["--proxy-upstream", &dead_upstream(), "doctor"])
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&output.stdout);
        assert!(!output.status.success(), "{out}");
        assert!(
            out.contains("✗ the proxy could not reach 127.0.0.1"),
            "this finding is the blocking one, not only a missing agent: {out}"
        );
        assert_eq!(
            out.matches("--no-inject-github-token").count(),
            1,
            "doctor names the last-resort flags once: {out}"
        );
    }

    #[test]
    fn disabled_proxy_is_unavailable_instead_of_zero() {
        let project = project();
        let output = command(&project)
            .args([
                "--no-quiet",
                "--no-proxy",
                "exec",
                "--",
                "/bin/sh",
                "-c",
                "printf 'child-only\\n'; exit 41",
            ])
            .output()
            .unwrap();
        let stderr = stderr(&output);
        assert_eq!(output.status.code(), Some(41), "{stderr}");
        assert_eq!(output.stdout, b"child-only\n");
        assert!(
            stderr.contains("Network observations unavailable"),
            "{stderr}"
        );
        assert!(!stderr.contains(RECORDED), "{stderr}");
    }

    #[test]
    fn quiet_and_audit_controls_suppress_network_report() {
        let project = project();
        for flags in [vec![], vec!["--quiet"], vec!["--no-quiet", "--no-audit"]] {
            let output = command(&project)
                .args(flags)
                .args(["exec", "--", "/bin/sh", "-c", "printf 'child-only\\n'"])
                .output()
                .unwrap();
            let stderr = stderr(&output);
            assert!(output.status.success(), "{stderr}");
            assert_eq!(output.stdout, b"child-only\n");
            assert!(!stderr.contains(RECORDED), "{stderr}");
            assert!(
                !stderr.contains("Network observations unavailable"),
                "{stderr}"
            );
        }
        let config_dir = tempfile::tempdir().unwrap();
        let config = config_dir.path().join("audit-disabled.toml");
        std::fs::write(&config, "[sandbox]\naudit = false\n").unwrap();
        let output = command(&project)
            .env("CPLT_CONFIG", config)
            .args(["--no-quiet", "exec", "--", "/usr/bin/true"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(!stderr(&output).contains(RECORDED), "{}", stderr(&output));
    }

    #[test]
    fn quiet_observe_waits_for_descendant_connect() {
        let project = project();
        let origin = Origin::start();
        let mut command = command(&project);
        // Bubblewrap terminates its PID namespace when the direct child exits.
        // Exercise the descendant probe with the supported Landlock-only path.
        #[cfg(target_os = "linux")]
        command.arg("--no-bubblewrap");
        let output = command
            .args([
                "--observe-domains",
                "--allow-localhost",
                &origin.address.port().to_string(),
                "exec",
                "--",
                "/bin/sh",
                "-c",
                &format!(
                    "parent=$$; (while kill -0 \"$parent\" 2>/dev/null; do :; done; {}) & exit 37",
                    origin.script()
                ),
            ])
            .output()
            .unwrap();
        let stderr = stderr(&output);
        assert_eq!(output.status.code(), Some(37), "{stderr}");
        assert_eq!(output.stdout, b"fixture-ok\ncommand-stdout\n", "{stderr}");
        assert!(
            stderr.contains("1 proxy-observed retained CONNECT host"),
            "{stderr}"
        );
        assert!(stderr.contains("Classification: settled."), "{stderr}");
        assert!(!stderr.contains(RECORDED), "{stderr}");
    }

    #[test]
    fn quiet_observe_discloses_descendants_after_settle_deadline() {
        let project = project();
        let mut command = command(&project);
        // Bubblewrap terminates its PID namespace when the direct child exits.
        // Exercise the descendant probe with the supported Landlock-only path.
        #[cfg(target_os = "linux")]
        command.arg("--no-bubblewrap");
        let output = command
            .args([
                "--observe-domains",
                "exec",
                "--",
                "/bin/sh",
                "-c",
                "(while [ ! -f release-descendant ]; do :; done; printf done > descendant-done) >/dev/null 2>&1 & exit 37",
            ])
            .output()
            .unwrap();
        std::fs::write(project.path().join("release-descendant"), "release").unwrap();
        let cleanup_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !project.path().join("descendant-done").exists() {
            assert!(
                std::time::Instant::now() < cleanup_deadline,
                "descendant did not acknowledge release"
            );
            std::thread::yield_now();
        }
        let stderr = stderr(&output);
        assert_eq!(output.status.code(), Some(37), "{stderr}");
        assert!(
            stderr.contains("session left processes running"),
            "{stderr}"
        );
        assert!(
            stderr.contains(
                "network activity after the cutoff may be missing from the observed hosts and --observe-domains-out"
            ),
            "{stderr}"
        );
        assert!(!stderr.contains(RECORDED), "{stderr}");
    }

    #[test]
    fn available_empty_snapshot_does_not_claim_no_networking() {
        let project = project();
        let output = command(&project)
            .args(["--no-quiet", "exec", "--", "/usr/bin/true"])
            .output()
            .unwrap();
        let stderr = stderr(&output);
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains(&format!("{RECORDED} 0.")), "{stderr}");
        assert!(stderr.contains("does not prove"), "{stderr}");
    }

    /// #763: the proxy listens on `[::1]:<port>` alongside `127.0.0.1:<port>`,
    /// and on macOS `grpc_proxy` is injected pointing at `http://[::1]:<port>`
    /// so gRPC C-core connects over pure IPv6 loopback (`::1`), which Seatbelt's
    /// `localhost:<port>` rule allows.
    #[test]
    fn ipv6_loopback_proxy_listener_and_grpc_proxy_reach_origin() {
        if cfg!(target_os = "linux")
            && std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).is_err()
        {
            return;
        }
        let project = project();
        let origin = Origin::start();
        let proxy_var = if cfg!(target_os = "macos") {
            "$grpc_proxy"
        } else {
            "http://[::1]:${HTTPS_PROXY##*:}"
        };
        let script = format!(
            "case \"{proxy_var}\" in http://\\[::1\\]:*) ;; *) printf 'bad proxy: %s\\n' \"{proxy_var}\" >&2; exit 91 ;; esac; \
             /usr/bin/curl -g --silent --show-error --max-time 5 --proxytunnel --proxy \"{proxy_var}\" --noproxy '' http://127.0.0.1:{}/; \
             printf 'command-stdout\\n'; exit 37",
            origin.address.port()
        );
        let output = command(&project)
            .args([
                "--no-quiet",
                "--allow-localhost",
                &origin.address.port().to_string(),
                "exec",
                "--",
                "/bin/sh",
                "-c",
                &script,
            ])
            .output()
            .unwrap();
        let stderr = stderr(&output);
        assert_eq!(output.status.code(), Some(37), "{stderr}");
        assert_eq!(output.stdout, b"fixture-ok\ncommand-stdout\n", "{stderr}");
        assert!(stderr.contains(&format!("{RECORDED} 1.")), "{stderr}");
    }
}
