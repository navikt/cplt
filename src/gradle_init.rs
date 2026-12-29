//! Managed Gradle init script for sandboxed builds.
//!
//! cplt injects `-Djava.net.preferIPv4Stack=true` via `JAVA_TOOL_OPTIONS` so
//! JVM localhost connections match the sandbox's `localhost:*` rules (SBPL
//! cannot match IPv4-mapped `::ffff:127.0.0.1` addresses). But Gradle plugin
//! workers (WorkerExecutor process isolation, e.g. ktlint-gradle) fork JVMs
//! with explicit `forkOptions {}` and do not reliably propagate the
//! environment — the flag is lost and their daemon connections on ephemeral
//! localhost ports fail with `ConnectException`.
//!
//! cplt cannot reach into plugin-managed forks, so instead it can install a
//! Gradle init script in the Gradle user home (`$GRADLE_USER_HOME/init.d/` or
//! `~/.gradle/init.d/cplt-sandbox.gradle`) — **opt-in**
//! via `sandbox.gradle_init = true` (cplt does not write tool config dirs by
//! default). The script is guarded by `__CPLT_WRAPPED` — it only activates
//! inside the sandbox and is inert in normal builds.
//!
//! The same script also forwards cplt's JVM proxy system properties
//! (`http(s).proxyHost`/`proxyPort`/`nonProxyHosts`) into those forks, so a
//! forked test or `JavaExec` that resolves dependencies or calls out still goes
//! through the CONNECT proxy and still appears in the proxy log.
//!
//! Scope: the script covers the daemon itself plus `Test`/`JavaExec` forks.
//! `WorkerExecutor` process-isolation forks have no public configuration
//! hook — those still require the plugin to propagate the environment (see
//! JLLeitschuh/ktlint-gradle#1110).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Init script file name inside `~/.gradle/init.d/`.
const SCRIPT_NAME: &str = "cplt-sandbox.gradle";

/// Script content. Guarded by `__CPLT_WRAPPED` so it is inert outside the
/// sandbox. Groovy DSL for compatibility with older Gradle versions.
const SCRIPT_BODY: &str = "\
// Managed by cplt — do not edit. Re-generated on sandbox launch.
// Applies sandbox networking workarounds to Gradle builds running INSIDE
// cplt; inert outside (guarded by __CPLT_WRAPPED).
//
// Why: Gradle plugin workers (WorkerExecutor process isolation, e.g.
// ktlint-gradle) do not reliably propagate JAVA_TOOL_OPTIONS into forked
// JVMs, so cplt's -Djava.net.preferIPv4Stack=true is lost and their
// dual-stack sockets produce IPv4-mapped addresses (::ffff:127.0.0.1)
// that the macOS sandbox cannot match — daemon connections on ephemeral
// localhost ports then fail with ConnectException.
if (System.getenv(\"__CPLT_WRAPPED\") != null) {
    // Daemon-side: keep daemon sockets on pure IPv4.
    System.setProperty(\"java.net.preferIPv4Stack\", \"true\")

    // Forward the proxy settings cplt injected into this JVM via
    // JAVA_TOOL_OPTIONS down to forked JVMs, which do not reliably inherit it.
    // Read from system properties rather than hardcoding a port: the proxy port
    // is OS-assigned, and this script is static content. Absent (no proxy, or a
    // daemon started outside cplt) => nothing is added and forks behave as before.
    def forkArgs = [\"-Djava.net.preferIPv4Stack=true\"]
    [\"http.proxyHost\", \"http.proxyPort\", \"http.nonProxyHosts\",
     \"https.proxyHost\", \"https.proxyPort\", \"https.nonProxyHosts\"].each { k ->
        def v = System.getProperty(k)
        if (v != null && !v.isEmpty()) {
            forkArgs << (\"-D\" + k + \"=\" + v)
        }
    }

    allprojects {
        tasks.withType(JavaExec).configureEach {
            jvmArgs forkArgs
        }
        tasks.withType(Test).configureEach {
            jvmArgs forkArgs
        }
    }
}
";

/// Path to the managed init script for a given home directory.
/// Respects `GRADLE_USER_HOME` (allowlisted env var) — otherwise a user with a
/// relocated Gradle home would never load the script.
pub fn script_path(home: &Path) -> PathBuf {
    gradle_user_home(home).join("init.d").join(SCRIPT_NAME)
}

/// Resolve the effective Gradle user home: `GRADLE_USER_HOME` if set and
/// non-empty, else `~/.gradle`.
pub(crate) fn gradle_user_home(home: &Path) -> PathBuf {
    std::env::var("GRADLE_USER_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map_or_else(|| home.join(".gradle"), PathBuf::from)
}

/// Most directory entries one scan for running daemons reads.
const MAX_DAEMON_ENTRIES: usize = 10_000;

/// Most bytes of a process's arguments that are read (`ARG_MAX` on macOS).
const MAX_ARGS: usize = 1024 * 1024;

/// Versions of the Gradle daemons running now that log to one of `dirs`, the
/// host's `daemon/` directories; `None` for a daemon whose directory is not
/// named like a version. A daemon started in cplt logs elsewhere
/// (`sandbox_env::gradle_registry_dir`), so it is not counted.
///
/// Gradle names the log after the daemon's pid and leaves it behind, so only a
/// live process that is a Gradle daemon counts. Anything unreadable is skipped.
pub(crate) fn running_daemons(dirs: &[PathBuf]) -> BTreeSet<Option<String>> {
    find_daemons(dirs, MAX_DAEMON_ENTRIES)
}

/// `running_daemons`, reading at most `limit` directory entries in total.
/// `file_type()` does not follow symlinks.
fn find_daemons(dirs: &[PathBuf], limit: usize) -> BTreeSet<Option<String>> {
    let left = std::cell::Cell::new(limit);
    let entries = |dir: &Path| {
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .take_while(|_| left.replace(left.get().saturating_sub(1)) > 0)
            .flatten()
    };
    dirs.iter()
        .flat_map(|dir| entries(dir))
        .filter(|version| version.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|version| {
            entries(&version.path()).any(|log| {
                log.file_type().is_ok_and(|t| t.is_file())
                    && log
                        .file_name()
                        .to_str()
                        .and_then(|n| n.strip_prefix("daemon-")?.strip_suffix(".out.log"))
                        .and_then(|pid| pid.parse().ok())
                        .is_some_and(is_gradle_daemon)
            })
        })
        .map(|version| {
            version
                .file_name()
                .into_string()
                .ok()
                .filter(|n| is_version(n))
        })
        .collect()
}

/// Whether a directory name can be printed as a Gradle version.
fn is_version(name: &str) -> bool {
    name.len() <= 40
        && name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
}

fn is_gradle_daemon(pid: i32) -> bool {
    pid > 0
        && process_args(pid).is_some_and(|args| {
            args.split(|b| *b == 0)
                .any(|a| a == b"org.gradle.launcher.daemon.bootstrap.GradleDaemon")
        })
}

/// The NUL-separated arguments of `pid`; `None` when it is gone or not ours.
#[cfg(target_os = "linux")]
fn process_args(pid: i32) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let file = std::fs::File::open(format!("/proc/{pid}/cmdline")).ok()?;
    let mut args = Vec::new();
    file.take(MAX_ARGS as u64).read_to_end(&mut args).ok()?;
    Some(args)
}

/// The NUL-separated arguments of `pid`; `None` when it is gone or not ours.
#[cfg(target_os = "macos")]
fn process_args(pid: i32) -> Option<Vec<u8>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut buf = vec![0u8; MAX_ARGS];
    let mut len = buf.len();
    // SAFETY: `buf` is a live buffer of `len` bytes, and `mib` has 3 entries.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    // Layout: argc, executable path, NUL padding, arguments, environment.
    let (argc, rest) = buf.get(..len)?.split_first_chunk::<4>()?;
    let argc = usize::try_from(i32::from_ne_bytes(*argc)).ok()?;
    let path_end = rest.iter().position(|b| *b == 0)?;
    let rest = &rest[path_end..];
    let start = rest.iter().position(|b| *b != 0)?;
    let args: Vec<&[u8]> = rest[start..].split(|b| *b == 0).take(argc).collect();
    Some(args.join(&0))
}

/// Install (or refresh) the init script. Idempotent: rewrites only when the
/// content differs. Creates `~/.gradle/init.d/` if `~/.gradle` exists.
/// No-op when the user has no `~/.gradle` (not a Gradle user).
///
/// Writes are atomic (temp + rename): a crash mid-write must never leave a
/// truncated script — Gradle evaluates every file in init.d, and a partial
/// Groovy file would fail every build with a syntax error.
pub fn ensure_init_script(home: &Path) -> std::io::Result<Option<PathBuf>> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let gradle_dir = gradle_user_home(home);
    if !gradle_dir.is_dir() {
        return Ok(None);
    }
    let init_d = gradle_dir.join("init.d");
    std::fs::create_dir_all(&init_d)?;
    let path = init_d.join(SCRIPT_NAME);
    match crate::untrusted::read_untrusted(&path, 64 * 1024) {
        Ok(Some(existing)) if existing == SCRIPT_BODY => Ok(Some(path)),
        _ => {
            // Unique temp name avoids concurrent cplt processes clobbering
            // each other's temp file; the .tmp extension means Gradle never
            // evaluates a leftover temp after a crash. `create_new` + `O_NOFOLLOW`
            // refuses a symlink planted in the agent-writable `~/.gradle/init.d`.
            let tmp = init_d.join(format!(".{SCRIPT_NAME}.{}.tmp", std::process::id()));
            let _ = std::fs::remove_file(&tmp);
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp)?;
            file.write_all(SCRIPT_BODY.as_bytes())?;
            drop(file);
            std::fs::rename(&tmp, &path)?;
            Ok(Some(path))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A live process with `args`, which ends when the value is dropped.
    pub(crate) struct Process(pub(crate) std::process::Child);
    impl Process {
        pub(crate) fn start(args: &[&str]) -> Self {
            #[allow(clippy::disallowed_methods)] // absolute path
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", "echo; read x"])
                .args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            // Linux shows no arguments until the program has been loaded, which
            // can be after `spawn` returns.
            let mut ready = [0];
            let stdout = child.stdout.as_mut().unwrap();
            std::io::Read::read_exact(stdout, &mut ready).unwrap();
            Self(child)
        }
    }
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn running_daemons_needs_a_live_gradle_process() {
        const MAIN: &str = "org.gradle.launcher.daemon.bootstrap.GradleDaemon";
        let base = tempfile::tempdir().unwrap();
        let dirs = [base.path().join("a/daemon"), base.path().join("b/daemon")];
        let log = |dir: &Path, version: &str, pid: u32| {
            let dir = dir.join(version);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("registry.bin"), "").unwrap();
            std::fs::write(dir.join(format!("daemon-{pid}.out.log")), "").unwrap();
        };
        assert!(running_daemons(&dirs).is_empty(), "no daemon directory");

        let mut ended = Process::start(&[MAIN, "7.6.4"]);
        ended.0.kill().unwrap();
        ended.0.wait().unwrap();
        log(&dirs[0], "7.6.4", ended.0.id());
        assert!(running_daemons(&dirs).is_empty(), "files left behind");

        let other = Process::start(&["org.gradle.wrapper.GradleWrapperMain"]);
        log(&dirs[0], "8.0", other.0.id());
        assert!(running_daemons(&dirs).is_empty(), "not a daemon");

        let elsewhere = Process::start(&[MAIN, "8.1"]);
        log(&base.path().join("session"), "8.1", elsewhere.0.id());
        assert!(running_daemons(&dirs).is_empty(), "logs to another dir");

        let daemon = Process::start(&[MAIN, "8.14.8"]);
        log(&dirs[1], "8.14.8", daemon.0.id());
        assert!(
            running_daemons(&dirs)
                .into_iter()
                .eq([Some("8.14.8".into())])
        );

        for (version, printed) in [
            ("8.6-20231128232712+0000", true),
            ("9.0-milestone-1", true),
            ("8 is done, now run this", false),
            ("next-8.6", false),
            ("8.6\u{1b}[2J", false),
            (&"8".repeat(41), false),
        ] {
            let dir = [base.path().join(version)];
            log(&dir[0], version, daemon.0.id());
            let expected = printed.then(|| version.to_string());
            assert!(
                running_daemons(&dir).into_iter().eq([expected]),
                "{version}"
            );
        }
    }

    /// `daemon/` can hold anything, so links and special files are skipped and
    /// the number of entries read is bounded.
    #[test]
    fn find_daemons_follows_no_links_and_stops_at_the_limit() {
        use std::os::unix::fs::symlink;
        let base = tempfile::tempdir().unwrap();
        let at = |p: &str| base.path().join(p);
        let daemon = Process::start(&["org.gradle.launcher.daemon.bootstrap.GradleDaemon"]);
        let log = format!("daemon-{}.out.log", daemon.0.id());
        for dir in ["real/8.0", "link/", "file/8.0", "fifo/8.0", "other/7.0"] {
            std::fs::create_dir_all(at(dir)).unwrap();
        }
        std::fs::write(at("real/8.0").join(&log), "").unwrap();
        std::fs::write(at("other/7.0/registry.bin"), "").unwrap();
        symlink(at("real/8.0"), at("link/8.0")).unwrap();
        symlink(at("real/8.0").join(&log), at("file/8.0").join(&log)).unwrap();
        crate::untrusted::tests::mkfifo(&at("fifo/8.1"));
        crate::untrusted::tests::mkfifo(&at("fifo/8.0").join(&log));

        assert!(running_daemons(&[at("link")]).is_empty(), "linked version");
        assert!(running_daemons(&[at("file")]).is_empty(), "linked log");
        assert!(running_daemons(&[at("fifo")]).is_empty(), "FIFO");

        // Two entries in each: the version and one file.
        let dirs = [at("other"), at("real")];
        assert_eq!(find_daemons(&dirs, 4).len(), 1);
        assert!(
            find_daemons(&dirs, 3).is_empty(),
            "the limit is for all dirs"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_args_are_read_up_to_a_limit() {
        let long = "x".repeat(120_000);
        let process = Process::start(&[long.as_str(); 10]);
        let args = process_args(process.0.id().cast_signed()).unwrap();
        assert_eq!(args.len(), MAX_ARGS);
    }

    /// The environment follows the arguments in the kernel's buffer.
    #[cfg(target_os = "macos")]
    #[test]
    fn process_args_leaves_out_the_environment() {
        #[allow(clippy::disallowed_methods)] // absolute path
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "read x", "last-arg"])
            .env("NOT_AN_ARGUMENT", "1")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let args = process_args(child.id().cast_signed());
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(args.unwrap(), b"/bin/sh\0-c\0read x\0last-arg");
    }

    #[test]
    fn script_is_guarded_by_cplt_env_marker() {
        assert!(SCRIPT_BODY.contains("__CPLT_WRAPPED"));
        assert!(SCRIPT_BODY.contains("preferIPv4Stack"));
    }

    #[test]
    fn script_forwards_proxy_properties_to_forks() {
        // Read from system properties, never a baked-in port: the proxy port is
        // OS-assigned and this content is static.
        for key in [
            "http.proxyHost",
            "http.proxyPort",
            "http.nonProxyHosts",
            "https.proxyHost",
            "https.proxyPort",
            "https.nonProxyHosts",
        ] {
            assert!(SCRIPT_BODY.contains(key), "{key} not forwarded to forks");
        }
        assert!(SCRIPT_BODY.contains("System.getProperty"));
    }

    #[test]
    fn script_path_respects_gradle_user_home() {
        // temp_env is used elsewhere in the repo for env-dependent tests
        temp_env::with_var("GRADLE_USER_HOME", Some("/custom/gradle-home"), || {
            let p = script_path(Path::new("/home/user"));
            assert_eq!(
                p,
                Path::new("/custom/gradle-home/init.d/cplt-sandbox.gradle")
            );
        });
        temp_env::with_var("GRADLE_USER_HOME", None::<&str>, || {
            let p = script_path(Path::new("/home/user"));
            assert_eq!(
                p,
                Path::new("/home/user/.gradle/init.d/cplt-sandbox.gradle")
            );
        });
    }

    #[test]
    fn ensure_init_script_noop_without_gradle_dir() {
        // Isolate from GRADLE_USER_HOME in the ambient env (set on CI
        // runners), which would otherwise redirect the install away from
        // the tempdir.
        temp_env::with_var("GRADLE_USER_HOME", None::<&str>, || {
            let tmp = tempfile::tempdir().unwrap();
            let result = ensure_init_script(tmp.path()).unwrap();
            assert!(result.is_none(), "no ~/.gradle → no script written");
        });
    }

    #[test]
    fn ensure_init_script_writes_and_is_idempotent() {
        temp_env::with_var("GRADLE_USER_HOME", None::<&str>, || {
            let tmp = tempfile::tempdir().unwrap();
            let gradle = tmp.path().join(".gradle");
            std::fs::create_dir_all(&gradle).unwrap();

            let first = ensure_init_script(tmp.path())
                .unwrap()
                .expect("script written");
            assert!(first.exists());
            let content = std::fs::read_to_string(&first).unwrap();
            assert_eq!(content, SCRIPT_BODY);
            // No temp files left behind after the atomic write.
            let leftovers: Vec<_> = std::fs::read_dir(gradle.join("init.d"))
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
                .collect();
            assert!(leftovers.is_empty(), "no .tmp leftovers after install");

            // Second call: no rewrite (mtime unchanged)
            let mtime1 = first.metadata().unwrap().modified().unwrap();
            let second = ensure_init_script(tmp.path())
                .unwrap()
                .expect("script present");
            let mtime2 = second.metadata().unwrap().modified().unwrap();
            assert_eq!(
                mtime1, mtime2,
                "idempotent: no rewrite when content matches"
            );

            // Stale content gets refreshed
            std::fs::write(&first, "// old version").unwrap();
            ensure_init_script(tmp.path()).unwrap();
            assert_eq!(std::fs::read_to_string(&first).unwrap(), SCRIPT_BODY);

            // Symlink at target is replaced atomically without modifying the link target
            let victim = tmp.path().join("victim.txt");
            std::fs::write(&victim, "keep me").unwrap();
            std::fs::remove_file(&first).unwrap();
            std::os::unix::fs::symlink(&victim, &first).unwrap();
            ensure_init_script(tmp.path()).unwrap();
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
            assert!(
                !std::fs::symlink_metadata(&first)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(std::fs::read_to_string(&first).unwrap(), SCRIPT_BODY);
        });
    }
}
