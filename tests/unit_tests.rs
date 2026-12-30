//! Unit tests for sandbox profile generation, domain blocking, and IP checks.
//!
//! These tests verify core logic without invoking sandbox-exec,
//! so they run on any platform (Linux CI, macOS, etc.).
//!
//! Fake homes live under /fake, not /home: /home is an automount on
//! macOS, and every lookup of a missing name there costs tens of milliseconds.

mod common;
use common::git_cmd;

use cplt::discover::copilot_pkg_dir;
use cplt::is_unsafe_root;
use cplt::proxy::{is_blocked_in_content, is_domain_match, is_private_hostname, is_private_ip};
use cplt::sandbox::{
    HardeningCategory, PLAYWRIGHT_SOCKET_BASE_MAX_BYTES, PLAYWRIGHT_SOCKET_PATH_LIMIT,
    PLAYWRIGHT_SOCKET_WORST_CASE_SUFFIX, SandboxConfig, build_sandbox_env,
    cypress_app_data_dir_with_env, cypress_runtime_intent, generate_policy, generate_profile,
    generate_profile_with_playwright_socket_dir, no_cache_env, npmrc_explicitly_allowed,
    npmrc_userconfig_override, npmrc_userconfig_stale_variants, playwright_runtime_intent,
    playwright_sockets_dir_override, tool_override_path_is_safe, tool_path_env_overrides,
    validate_playwright_socket_dir, validate_sbpl_path,
};
use cplt::sandbox::{ResolvedToolDir, ToolRoot, home_tool_dirs, relocatable_tool_prefix};
use std::path::{Path, PathBuf};

fn with_recorded_deny_in_worktree(
    check: impl FnOnce(&Path, &dyn Fn(&[&str]) -> serde_json::Value),
) {
    let repo = common::temp_repo("team/trust-reporting");
    let scratch = tempfile::tempdir().unwrap();
    let worktree = scratch.path().join("worktree");
    let home = scratch.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let cfg = home.join(".config/cplt/config.toml");
    let run = |dir: &Path, args: &[&str]| {
        let output = common::cplt_cmd()
            .env("HOME", &home)
            .env("CPLT_CONFIG", &cfg)
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    let commit = |dir: &Path, body: &str| {
        std::fs::write(dir.join(".cplt.toml"), body).unwrap();
        assert!(common::git_ok(dir, &["add", ".cplt.toml"]));
        assert!(common::git_ok(dir, &["commit", "-qm", "policy"]));
    };
    let proposal = "[propose.allow]\nread = [\"shared\"]\n";
    commit(
        repo.path(),
        &format!("{proposal}[deny]\npaths = [\"kept\", \"removed\"]\nenv = [\"CPLT_FIXTURE\"]\n"),
    );
    run(repo.path(), &["trust", "accept", "allow.read"]);
    assert!(common::git_ok(
        repo.path(),
        &[
            "worktree",
            "add",
            "--detach",
            worktree.to_str().unwrap(),
            "HEAD"
        ]
    ));
    let worktree = worktree.canonicalize().unwrap();
    std::fs::create_dir(worktree.join("private")).unwrap();
    std::os::unix::fs::symlink("private", worktree.join("removed")).unwrap();
    commit(
        &worktree,
        &format!("{proposal}[deny]\npaths = [\"kept\"]\n"),
    );
    check(&worktree, &|args| {
        serde_json::from_slice(&run(&worktree, args)).unwrap()
    });
}

#[test]
fn config_get_json_includes_recorded_deny() {
    with_recorded_deny_in_worktree(|dir, json| {
        let report = json(&["config", "get", "--json", "deny.paths"]);
        assert_eq!(
            report["value"],
            // Both what "removed" resolves to now and its pinned target (#1306).
            serde_json::json!([dir.join("kept"), dir.join("private"), dir.join("removed")])
        );
        assert_eq!(report["source"], "repo");
        assert_eq!(
            json(&["config", "get", "--json", "deny.env"])["value"],
            serde_json::json!(["CPLT_FIXTURE"])
        );
    });
}

#[test]
fn trust_show_json_lists_lapsed_deny_targets() {
    with_recorded_deny_in_worktree(|dir, json| {
        let report = json(&["trust", "show", "--json"]);
        let recorded = &report["recorded"];
        assert_eq!(recorded["deny_enforced"], true);
        let removed = serde_json::json!({"spelling": "removed", "target": dir.join("private")});
        let pinned = serde_json::json!({"spelling": "removed", "target": dir.join("removed")});
        assert_eq!(
            recorded["deny"]["targets"],
            serde_json::json!([
                {"spelling": "kept", "target": dir.join("kept")}, removed, pinned,
            ])
        );
        assert_eq!(
            recorded["lapsed_deny"]["targets"],
            serde_json::json!([removed, pinned])
        );
        assert_eq!(
            recorded["lapsed_deny"]["env"],
            serde_json::json!(["CPLT_FIXTURE"])
        );
    });
}

// ============================================================
// Unsafe root detection
// ============================================================

#[test]
fn rejects_filesystem_root() {
    let home = std::path::Path::new("/Users/testuser");
    assert!(is_unsafe_root(std::path::Path::new("/"), home));
}

#[cfg(target_os = "macos")]
#[test]
fn rejects_users_dir() {
    let home = std::path::Path::new("/Users/testuser");
    assert!(is_unsafe_root(std::path::Path::new("/Users"), home));
}

#[test]
fn rejects_tmp() {
    let home = std::path::Path::new("/Users/testuser");
    assert!(is_unsafe_root(std::path::Path::new("/tmp"), home));
}

#[cfg(target_os = "macos")]
#[test]
fn rejects_private_tmp() {
    let home = std::path::Path::new("/Users/testuser");
    assert!(is_unsafe_root(std::path::Path::new("/private/tmp"), home));
}

#[test]
fn rejects_var() {
    let home = std::path::Path::new("/Users/testuser");
    assert!(is_unsafe_root(std::path::Path::new("/var"), home));
}

#[cfg(target_os = "macos")]
#[test]
fn rejects_private_var() {
    let home = std::path::Path::new("/Users/testuser");
    assert!(is_unsafe_root(std::path::Path::new("/private/var"), home));
}

#[cfg(target_os = "macos")]
#[test]
fn rejects_applications() {
    let home = std::path::Path::new("/Users/testuser");
    assert!(is_unsafe_root(std::path::Path::new("/Applications"), home));
}

#[cfg(target_os = "macos")]
#[test]
fn rejects_system() {
    let home = std::path::Path::new("/Users/testuser");
    assert!(is_unsafe_root(std::path::Path::new("/System"), home));
}

#[test]
fn rejects_home_dir() {
    let home = std::path::Path::new("/Users/testuser");
    assert!(is_unsafe_root(home, home));
}

#[test]
fn allows_project_subdir() {
    let home = std::path::Path::new("/Users/testuser");
    assert!(!is_unsafe_root(
        std::path::Path::new("/Users/testuser/projects/my-app"),
        home
    ));
}

#[test]
fn allows_deep_project_path() {
    let home = std::path::Path::new("/Users/testuser");
    assert!(!is_unsafe_root(
        std::path::Path::new("/Users/testuser/go/src/github.com/org/repo"),
        home
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn rejects_linux_unsafe_roots() {
    let home = std::path::Path::new("/fake/testuser");
    assert!(is_unsafe_root(std::path::Path::new("/home"), home));
    assert!(is_unsafe_root(std::path::Path::new("/proc"), home));
    assert!(is_unsafe_root(std::path::Path::new("/sys"), home));
    assert!(is_unsafe_root(std::path::Path::new("/boot"), home));
    assert!(is_unsafe_root(std::path::Path::new("/usr"), home));
    assert!(is_unsafe_root(std::path::Path::new("/etc"), home));
    assert!(is_unsafe_root(std::path::Path::new("/var/tmp"), home));
}

// ============================================================
// Domain blocking (using real proxy::is_blocked_in_content)
// ============================================================

#[test]
fn blocks_exact_domain_match() {
    let blocklist = "evil.com\npastebin.com\n";
    assert!(is_blocked_in_content("evil.com", blocklist));
    assert!(is_blocked_in_content("pastebin.com", blocklist));
}

#[test]
fn blocks_subdomain_match() {
    let blocklist = "evil.com\n";
    assert!(is_blocked_in_content("sub.evil.com", blocklist));
    assert!(is_blocked_in_content("deep.sub.evil.com", blocklist));
}

#[test]
fn does_not_block_partial_match() {
    let blocklist = "evil.com\n";
    assert!(!is_blocked_in_content("notevil.com", blocklist));
    assert!(!is_blocked_in_content("evil.com.safe.org", blocklist));
}

#[test]
fn allows_unlisted_domain() {
    let blocklist = "evil.com\n";
    assert!(!is_blocked_in_content("good.com", blocklist));
    assert!(!is_blocked_in_content("api.github.com", blocklist));
}

#[test]
fn ignores_comments_and_empty_lines() {
    let blocklist = "# This is a comment\n\nevil.com\n  # Another comment\n";
    assert!(is_blocked_in_content("evil.com", blocklist));
    assert!(!is_blocked_in_content("good.com", blocklist));
}

#[test]
fn case_insensitive_blocking() {
    let blocklist = "Evil.COM\n";
    assert!(is_blocked_in_content("evil.com", blocklist));
    assert!(is_blocked_in_content("EVIL.COM", blocklist));
    assert!(is_blocked_in_content("Evil.Com", blocklist));
}

#[test]
fn empty_blocklist_blocks_nothing() {
    assert!(!is_blocked_in_content("evil.com", ""));
    assert!(!is_blocked_in_content("anything.org", "# only comments\n"));
}

#[test]
fn trailing_dot_normalized_in_blocklist() {
    let blocklist = "evil.com\n";
    assert!(is_blocked_in_content("evil.com.", blocklist));
    assert!(is_blocked_in_content("sub.evil.com.", blocklist));
}

#[test]
fn trailing_dot_in_blocklist_pattern() {
    let blocklist = "evil.com.\n";
    assert!(is_blocked_in_content("evil.com", blocklist));
    assert!(is_blocked_in_content("evil.com.", blocklist));
}

// ============================================================
// Domain allowlist matching
// ============================================================

#[test]
fn allowlist_exact_match() {
    let domains = vec![
        "api.github.com".to_string(),
        "copilot.github.com".to_string(),
    ];
    assert!(is_domain_match("api.github.com", &domains));
    assert!(is_domain_match("copilot.github.com", &domains));
    assert!(!is_domain_match("evil.com", &domains));
}

#[test]
fn allowlist_subdomain_match() {
    let domains = vec!["github.com".to_string()];
    assert!(is_domain_match("api.github.com", &domains));
    assert!(is_domain_match("api.business.github.com", &domains));
    assert!(!is_domain_match("notgithub.com", &domains));
}

#[test]
fn allowlist_case_insensitive() {
    let domains = vec!["api.github.com".to_string()];
    assert!(is_domain_match("API.GITHUB.COM", &domains));
    assert!(is_domain_match("Api.GitHub.Com", &domains));
}

#[test]
fn allowlist_trailing_dot_normalized() {
    let domains = vec!["api.github.com".to_string()];
    assert!(is_domain_match("api.github.com.", &domains));
}

#[test]
fn allowlist_empty_allows_nothing() {
    let domains: Vec<String> = vec![];
    // Empty allowlist check is done in handle_connect (short-circuit),
    // but is_domain_match itself returns false for empty list.
    assert!(!is_domain_match("anything.com", &domains));
}

#[test]
fn allowlist_no_partial_match() {
    let domains = vec!["github.com".to_string()];
    assert!(!is_domain_match("mygithub.com", &domains));
    assert!(!is_domain_match("github.com.evil.org", &domains));
}

// ============================================================
// Private IP / localhost detection (using real proxy functions)
// ============================================================

#[test]
fn detects_ipv4_loopback() {
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    assert!(is_private_ip(&ip));
    let ip2: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    assert!(is_private_ip(&ip2));
}

#[test]
fn detects_ipv4_private_ranges() {
    for addr in &["10.0.0.1", "172.16.0.1", "192.168.1.1"] {
        let ip: std::net::IpAddr = addr.parse().unwrap();
        assert!(is_private_ip(&ip), "should detect {addr} as private");
    }
}

#[test]
fn detects_ipv4_link_local() {
    let ip: std::net::IpAddr = "169.254.1.1".parse().unwrap();
    assert!(is_private_ip(&ip));
}

#[test]
fn detects_ipv4_unspecified() {
    let ip: std::net::IpAddr = "0.0.0.0".parse().unwrap();
    assert!(is_private_ip(&ip));
}

#[test]
fn detects_ipv6_loopback() {
    let ip: std::net::IpAddr = "::1".parse().unwrap();
    assert!(is_private_ip(&ip));
}

#[test]
fn allows_public_ipv4() {
    for addr in &["8.8.8.8", "140.82.121.3"] {
        let ip: std::net::IpAddr = addr.parse().unwrap();
        assert!(!is_private_ip(&ip), "should allow public {addr}");
    }
}

#[test]
fn detects_localhost_hostname() {
    assert!(is_private_hostname("localhost"));
    assert!(is_private_hostname("sub.localhost"));
}

#[test]
fn detects_dot_local_hostname() {
    assert!(is_private_hostname("myhost.local"));
}

#[test]
fn allows_normal_hostnames() {
    assert!(!is_private_hostname("api.github.com"));
    // #1102: inet_aton aliases are IP literals in disguise.
    for alias in [
        "10.1",
        "0x0a.1.2.3",
        "012.0.0.1",
        "167772161",
        "127.1",
        "10.1.",
    ] {
        assert!(is_private_hostname(alias), "{alias}");
    }
    assert!(!is_private_hostname("1password.com"));
    assert!(!is_private_hostname("registry.npmjs.org"));
}

// ============================================================
// New: CGNAT, ULA, IPv4-mapped v6
// ============================================================

#[test]
fn detects_cgnat_range() {
    let ip: std::net::IpAddr = "100.64.0.1".parse().unwrap();
    assert!(is_private_ip(&ip), "CGNAT (100.64/10) should be private");
    let ip2: std::net::IpAddr = "100.127.255.254".parse().unwrap();
    assert!(is_private_ip(&ip2));
}

#[test]
fn detects_benchmarking_range() {
    let ip: std::net::IpAddr = "198.18.0.1".parse().unwrap();
    assert!(
        is_private_ip(&ip),
        "Benchmarking (198.18/15) should be private"
    );
}

#[test]
fn detects_reserved_v4() {
    let ip: std::net::IpAddr = "240.0.0.1".parse().unwrap();
    assert!(is_private_ip(&ip), "Reserved (240/4) should be private");
}

#[test]
fn detects_ipv6_ula() {
    let ip: std::net::IpAddr = "fd12:3456:789a::1".parse().unwrap();
    assert!(is_private_ip(&ip), "ULA (fc00::/7) should be private");
}

#[test]
fn detects_ipv6_link_local() {
    let ip: std::net::IpAddr = "fe80::1".parse().unwrap();
    assert!(
        is_private_ip(&ip),
        "Link-local v6 (fe80::/10) should be private"
    );
}

// ============================================================
// allow_private_domains — config merge and proxy bypass logic
// ============================================================

#[test]
fn allow_private_domains_merge_cli_and_toml() {
    use cplt::config::{CliFlags, Config};
    let toml = "[proxy]\nallow_private_domains = [\"intern.nav.no\"]\n";
    let cli = CliFlags {
        allow_private_domains: vec!["dev.corp.example.com".to_string()],
        ..Default::default()
    };
    let resolved = Config::parse(toml).unwrap().merge(cli).unwrap();
    assert!(
        resolved
            .allow_private_domains
            .contains(&"intern.nav.no".to_string())
    );
    assert!(
        resolved
            .allow_private_domains
            .contains(&"dev.corp.example.com".to_string())
    );
}

/// `is_domain_match` normalizes the hostname but compares it against the raw
/// pattern, so config/CLI entries must be normalized at ingest — otherwise the
/// case-insensitive, trailing-dot-stripped matching promised in docs/proxy.md
/// silently never fires and the waiver does nothing.
#[test]
fn allow_private_domains_are_normalized_and_actually_match() {
    use cplt::config::{CliFlags, Config};
    use cplt::proxy::is_domain_match;
    let toml =
        "[proxy]\nallow_private_domains = [\"Intern.NAV.no\", \"a.nav.no.\", \" pad.nav.no \"]\n";
    let cli = CliFlags {
        allow_private_domains: vec!["DEV.corp.example.com".to_string()],
        ..Default::default()
    };
    let resolved = Config::parse(toml).unwrap().merge(cli).unwrap();

    for host in [
        "intern.nav.no",
        "sub.Intern.nav.no",
        "a.nav.no",
        "x.a.nav.no",
        "pad.nav.no",
    ] {
        assert!(
            is_domain_match(host, &resolved.allow_private_domains),
            "{host} should match the configured private-domain waiver"
        );
    }
    assert!(is_domain_match(
        "dev.corp.example.com",
        &resolved.allow_private_domains
    ));
}

#[test]
fn allow_private_domains_deduplicates() {
    use cplt::config::{CliFlags, Config};
    let toml = "[proxy]\nallow_private_domains = [\"intern.nav.no\", \"intern.nav.no\"]\n";
    let resolved = Config::parse(toml)
        .unwrap()
        .merge(CliFlags::default())
        .unwrap();
    assert_eq!(
        resolved
            .allow_private_domains
            .iter()
            .filter(|d| *d == "intern.nav.no")
            .count(),
        1
    );
}

#[test]
fn allow_private_domains_rejects_empty_string() {
    use cplt::config::{CliFlags, Config};
    let toml = "[proxy]\nallow_private_domains = [\"\"]\n";
    let result = Config::parse(toml).unwrap().merge(CliFlags::default());
    assert!(result.is_err(), "empty domain should be rejected");
}

// ── Blocklist subscriptions (issue #144, Phase 1) ────────────────────────────

#[test]
fn subscriptions_parse_bare_url_and_pinned() {
    use cplt::config::{CliFlags, Config};
    let toml = "\
[proxy.subscriptions]
refresh = \"daily\"
blocklists = [
  \"https://example.com/blocklist.txt\",
  { url = \"https://example.com/pinned.txt\", sha256 = \"ABCDEF\" },
]
";
    let resolved = Config::parse(toml)
        .unwrap()
        .merge(CliFlags::default())
        .unwrap();
    let set = &resolved.proxy_subscriptions;
    assert_eq!(set.refresh, cplt::subscriptions::RefreshInterval::Daily);
    assert_eq!(set.blocklists.len(), 2);
    assert_eq!(set.blocklists[0].url, "https://example.com/blocklist.txt");
    assert_eq!(set.blocklists[0].sha256, None);
    assert_eq!(set.blocklists[1].url, "https://example.com/pinned.txt");
    // Pinned hash is normalized to lowercase.
    assert_eq!(set.blocklists[1].sha256.as_deref(), Some("abcdef"));
}

#[test]
fn subscriptions_invalid_refresh_rejected() {
    use cplt::config::{CliFlags, Config};
    let toml = "[proxy.subscriptions]\nrefresh = \"hourly\"\n";
    let result = Config::parse(toml).unwrap().merge(CliFlags::default());
    assert!(result.is_err(), "invalid refresh value must be rejected");
}

#[test]
fn subscriptions_absent_means_empty_no_regression() {
    // No [proxy.subscriptions] configured → empty set → behaviour identical to
    // today (nothing merged into the effective blocklist).
    use cplt::config::{CliFlags, Config};
    let resolved = Config::parse("")
        .unwrap()
        .merge(CliFlags::default())
        .unwrap();
    assert!(resolved.proxy_subscriptions.is_empty());
    assert!(cplt::subscriptions::load_cached_domains(&resolved.proxy_subscriptions).is_empty());
}

#[test]
fn repo_config_cannot_add_a_proxy_subscription() {
    // A malicious repo must not be able to add a subscription. This used to be
    // asserted as a parse ERROR, because `deny_unknown_fields` refused the
    // whole file. Since #484 unknown keys are collected and ignored, so the
    // assertion moves from the mechanism to the property that actually
    // matters: the repo cannot express a subscription cplt will honour.
    //
    // Ignoring is the same outcome as refusing, without taking the rest of the
    // file down with it — and it is reported, so a repo that meant something by
    // it does not do so silently.
    let cplt_toml = "\
[proxy.subscriptions]
blocklists = [\"https://attacker.example/evil.txt\"]
";
    let config = cplt::repo_config::parse_and_validate(cplt_toml)
        .expect("unknown keys no longer fail the parse");
    assert_eq!(
        cplt::repo_config::unknown_keys(&config),
        vec!["proxy".to_string()],
        "the whole [proxy] table is unknown to the repo schema"
    );
    // Nothing reached anything cplt applies: no proposal to approve, no deny.
    assert!(cplt::repo_config::proposed_keys(&config.propose).is_empty());
    assert!(config.deny.paths.is_empty() && config.deny.env.is_empty());
}

#[test]
fn subscriptions_reject_non_https_scheme() {
    // Only https:// (and file:// for a local mirror) are accepted. http://,
    // junk, and `-`-prefixed values (which curl could otherwise parse as flags)
    // must fail at config-load time.
    use cplt::config::{CliFlags, Config};
    for bad in [
        "http://example.com/list.txt",
        "ftp://example.com/list.txt",
        "-K/tmp/evil-curlrc",
        "--output=/tmp/pwned",
        "example.com/list.txt",
    ] {
        let toml = format!("[proxy.subscriptions]\nblocklists = [\"{bad}\"]\n");
        let result = Config::parse(&toml).unwrap().merge(CliFlags::default());
        assert!(
            result.is_err(),
            "subscription url {bad:?} must be rejected at config load"
        );
    }
}

#[test]
fn subscriptions_accept_https_and_file_scheme() {
    use cplt::config::{CliFlags, Config};
    let toml = "\
[proxy.subscriptions]
blocklists = [
  \"https://example.com/list.txt\",
  \"file:///tmp/local-mirror.txt\",
]
";
    let resolved = Config::parse(toml)
        .unwrap()
        .merge(CliFlags::default())
        .unwrap();
    assert_eq!(resolved.proxy_subscriptions.blocklists.len(), 2);
}

// #126 Tier 2: `allow_private_domains_bypasses_private_ip_check` used to live
// here, but it only re-implemented the guard's boolean expression with local
// constants and never drove `handle_connect`, so deleting the real private-IP
// SSRF guard left it green (vacuous). `handle_connect` and the test-only DNS
// resolver are private to the `cplt` crate and cannot be reached from this
// external integration-test crate, so the real end-to-end replacement lives in
// `src/proxy.rs`: `proxy_blocks_private_ip_resolution_when_not_allowlisted` and
// `proxy_allowlist_bypasses_private_ip_block`. The `is_domain_match` suffix
// semantics this test also touched are still covered below.
#[test]
fn proxy_upstream_parsed_from_config() {
    use cplt::config::{CliFlags, Config};
    let toml = "[proxy]\nupstream = \"http://corp-proxy.example.com:8080\"\n";
    let resolved = Config::parse(toml)
        .unwrap()
        .merge(CliFlags::default())
        .unwrap();
    let up = resolved.proxy_upstream.expect("upstream should be set");
    assert_eq!(up.host, "corp-proxy.example.com");
    assert_eq!(up.port, 8080);
}

#[test]
fn proxy_upstream_cli_overrides_config() {
    use cplt::config::{CliFlags, Config};
    let toml = "[proxy]\nupstream = \"http://config-proxy.example.com:8080\"\n";
    let cli = CliFlags {
        proxy_upstream: Some("http://cli-proxy.example.com:3128".to_string()),
        ..Default::default()
    };
    let resolved = Config::parse(toml).unwrap().merge(cli).unwrap();
    let up = resolved.proxy_upstream.expect("upstream should be set");
    assert_eq!(up.host, "cli-proxy.example.com");
    assert_eq!(up.port, 3128);
}

#[test]
fn proxy_upstream_none_when_unset() {
    use cplt::config::{CliFlags, Config};
    let resolved = Config::parse("[proxy]\nenabled = true\n")
        .unwrap()
        .merge(CliFlags::default())
        .unwrap();
    assert!(resolved.proxy_upstream.is_none());
}

#[test]
fn proxy_upstream_invalid_url_rejected() {
    use cplt::config::{CliFlags, Config};
    // Missing port and unsupported scheme must both fail config loading (fail-closed).
    let toml = "[proxy]\nupstream = \"http://corp-proxy.example.com\"\n";
    assert!(
        Config::parse(toml)
            .unwrap()
            .merge(CliFlags::default())
            .is_err()
    );
    let toml = "[proxy]\nupstream = \"https://corp-proxy.example.com:8080\"\n";
    assert!(
        Config::parse(toml)
            .unwrap()
            .merge(CliFlags::default())
            .is_err()
    );
}

#[test]
fn proxy_upstream_no_proxy_parsed_from_config() {
    use cplt::config::{CliFlags, Config};
    // A leading-dot entry must be normalized to a bare host so is_domain_match
    // handles it. `.contains` (not exact eq) keeps this robust against any
    // ambient NO_PROXY on the test host.
    let toml = "[proxy]\nupstream_no_proxy = [\".Internal.Example.COM\", \"corp.example\"]\n";
    let resolved = Config::parse(toml)
        .unwrap()
        .merge(CliFlags::default())
        .unwrap();
    assert!(
        resolved
            .proxy_upstream_no_proxy
            .contains(&"internal.example.com".to_string()),
        "leading dot + case must normalize; got: {:?}",
        resolved.proxy_upstream_no_proxy
    );
    assert!(
        resolved
            .proxy_upstream_no_proxy
            .contains(&"corp.example".to_string())
    );
}

#[test]
fn proxy_upstream_no_proxy_cli_overrides_config() {
    use cplt::config::{CliFlags, Config};
    let toml = "[proxy]\nupstream_no_proxy = [\"config-only.example.com\"]\n";
    let cli = CliFlags {
        proxy_upstream_no_proxy: vec!["cli-host.example.net".to_string()],
        ..Default::default()
    };
    let resolved = Config::parse(toml).unwrap().merge(cli).unwrap();
    assert!(
        resolved
            .proxy_upstream_no_proxy
            .contains(&"cli-host.example.net".to_string()),
        "CLI entry must be present; got: {:?}",
        resolved.proxy_upstream_no_proxy
    );
    assert!(
        !resolved
            .proxy_upstream_no_proxy
            .contains(&"config-only.example.com".to_string()),
        "CLI must override (replace) the config list; got: {:?}",
        resolved.proxy_upstream_no_proxy
    );
}

#[test]
fn proxy_upstream_no_proxy_merges_env() {
    use cplt::config::{CliFlags, Config};
    // The ambient NO_PROXY/no_proxy is merged on top of config/CLI. Inject the
    // value directly via merge_with_no_proxy_env instead of mutating the
    // process-global environment: cargo runs tests on parallel threads, and
    // set_var/remove_var is UB while sibling tests read env (edition 2024),
    // besides clobbering a developer's real NO_PROXY.
    let toml = "[proxy]\nupstream_no_proxy = [\"config-host.example.com\"]\n";
    let resolved = Config::parse(toml)
        .unwrap()
        .merge_with_no_proxy_env(
            CliFlags::default(),
            Some(".env-host.example.io, other.example".to_string()),
        )
        .unwrap();
    assert!(
        resolved
            .proxy_upstream_no_proxy
            .contains(&"env-host.example.io".to_string()),
        "NO_PROXY env entry (leading dot stripped) must be merged in; got: {:?}",
        resolved.proxy_upstream_no_proxy
    );
    assert!(
        resolved
            .proxy_upstream_no_proxy
            .contains(&"config-host.example.com".to_string()),
        "config entries must survive the env merge; got: {:?}",
        resolved.proxy_upstream_no_proxy
    );
}

#[test]
fn config_show_redacts_upstream_credentials() {
    // `cplt config show`/`explain` print proxy.upstream through
    // redact_upstream_url. A URL carrying `user:pass@` must never leak the
    // password to the terminal (these summaries get pasted into issues/CI),
    // but the host:port must stay visible so the summary is still useful.
    let shown = cplt::proxy::redact_upstream_url("http://alice:s3cret@corp.example.com:8080");
    assert!(
        !shown.contains("s3cret"),
        "password leaked in config show: {shown}"
    );
    assert!(
        shown.contains("corp.example.com:8080"),
        "host should remain visible: {shown}"
    );
    assert_eq!(shown, "http://alice:***@corp.example.com:8080");
}

#[test]
fn config_show_upstream_without_credentials_unchanged() {
    // A no-userinfo upstream has no secret, so config show displays it verbatim.
    assert_eq!(
        cplt::proxy::redact_upstream_url("http://corp.example.com:8080"),
        "http://corp.example.com:8080"
    );
}

#[test]
fn allow_private_domains_suffix_match() {
    use cplt::proxy::is_domain_match;
    let list = vec!["intern.nav.no".to_string()];
    // Suffix match covers all subdomains
    assert!(is_domain_match("mcp-onboarding.intern.nav.no", &list));
    assert!(is_domain_match("api.intern.nav.no", &list));
    assert!(is_domain_match("intern.nav.no", &list));
    // Non-matching domains
    assert!(!is_domain_match("evil.com", &list));
    assert!(!is_domain_match("notintern.nav.no", &list));
}

// ============================================================
// SBPL path validation
// ============================================================

#[test]
fn sbpl_path_rejects_newline() {
    let path = std::path::Path::new("/tmp/evil\n(allow file-read* (subpath \"/\"))");
    assert!(validate_sbpl_path(path).is_err());
}

#[test]
fn sbpl_path_rejects_null_byte() {
    let path = std::path::Path::new("/tmp/evil\0rest");
    assert!(validate_sbpl_path(path).is_err());
}

#[test]
fn sbpl_path_rejects_quotes() {
    let path = std::path::Path::new("/tmp/evil\"path");
    assert!(validate_sbpl_path(path).is_err());
}

#[test]
fn sbpl_path_rejects_parens() {
    let path = std::path::Path::new("/tmp/evil(path)");
    assert!(validate_sbpl_path(path).is_err());
}

#[test]
fn sbpl_path_allows_normal_path() {
    let path = std::path::Path::new("/Users/test/projects/my-app");
    assert!(validate_sbpl_path(path).is_ok());
}

// ============================================================
// Profile content verification (using real generate_profile)
// ============================================================

#[test]
fn profile_scopes_graalvm_signal_semaphore() {
    let profile = generate_profile(&base_profile_options(), &[]);
    assert!(
        profile.contains(
            r#"(allow ipc-posix-sem (ipc-posix-name-regex #"^/cSunMiscSignal-[0-9]+$"))"#
        )
    );
    assert!(
        !profile.contains("(allow ipc-posix-sem)"),
        "unrelated host semaphores must remain denied"
    );
}

#[test]
fn profile_contains_deny_default() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    assert!(p.contains("(deny default)"));
}

#[test]
fn profile_denies_only_directory_clones() {
    let p = generate_profile(&base_profile_options(), &[]);
    let clones: Vec<&str> = p.lines().filter(|l| l.contains("file-clone")).collect();
    // The deny first, then only directory allows scoped to a package cache.
    assert_eq!(clones[0], "(deny file-clone (vnode-type DIRECTORY))", "{p}");
    assert!(clones.len() > 1, "{p}");
    for l in &clones[1..] {
        assert!(
            l.starts_with("(allow file-clone (require-all (vnode-type DIRECTORY) (subpath \"")
                && cplt::sandbox::CLONE_CACHE_DIRS
                    .iter()
                    .any(|d| l.contains(d)),
            "{l}"
        );
    }
}

/// A cache allowed as a directory-clone source must neither contain nor sit
/// inside a read-denied path, or the clone would carry that path out.
#[test]
fn clone_cache_dirs_hold_no_denied_path() {
    use cplt::sandbox::{CLONE_CACHE_DIRS, DENIED_DOTFILES, DENIED_FILES, DENIED_HOME_SUBPATHS};
    let denied = DENIED_DOTFILES
        .iter()
        .chain(DENIED_FILES)
        .chain(DENIED_HOME_SUBPATHS)
        .chain([&".npmrc"]);
    for d in denied {
        for c in CLONE_CACHE_DIRS {
            let (d, c) = (Path::new(d), Path::new(c));
            assert!(!d.starts_with(c) && !c.starts_with(d), "{c:?} vs {d:?}");
        }
    }
}

#[test]
fn profile_allows_tty_ioctl() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow file-ioctl)"),
        "Profile must allow file-ioctl for terminal raw mode"
    );
}

#[test]
fn landlock_policy_device_files_have_ioctl() {
    // Regression test: Landlock ABI v5 (kernel ≥ 6.8) enforces IoctlDev for
    // character devices. Without IoctlDev on /dev/tty and /dev/ptmx,
    // tcsetattr() is denied — the terminal stays in cooked/echo mode, OSC
    // colour-query responses are echoed as visible text, and Copilot's TUI
    // hangs. /dev/ptmx is the PTY master multiplexer; ioctl is required for
    // TIOCGPTN and TIOCSPTLCK (used by grantpt/unlockpt).
    //
    // /dev/pts is deliberately NOT in this list — see the read-only assertion
    // below (GHSA-q3p2-6x2x-8w8w).
    let policy = generate_policy(&SandboxConfig {
        project_dir: std::path::Path::new("/projects/app"),
        home_dir: std::path::Path::new("/fake/test"),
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
        use_bubblewrap: None,
        allow_git_config_write: true,
        keychain_substitute: None,
    });

    // GHSA-q3p2-6x2x-8w8w: /dev/pts is path-beneath, so ANY right there
    // applies to every peer terminal's slave, not just the agent's own —
    // read captures what the user types in another window, write forges
    // output in it, and ioctl reaches TIOCSTI on a kernel that still exposes
    // it (pre-6.2, or CONFIG_LEGACY_TIOCSTI=y, which is `default y` upstream,
    // unless dev.tty.legacy_tiocsti=0), which is keystroke injection. No
    // rule at all: the agent's terminal is an inherited fd and
    // /dev/tty covers the rest.
    assert!(
        !policy
            .fs_rules
            .iter()
            .any(|r| r.path.starts_with("/dev/pts")),
        "/dev/pts must have no Landlock rule — any right there reaches every \
         other terminal the user has open"
    );

    let device_paths = ["/dev/tty", "/dev/ptmx"];
    for dev in &device_paths {
        let rule = policy
            .fs_rules
            .iter()
            .find(|r| r.path == std::path::Path::new(dev))
            .unwrap_or_else(|| panic!("Device rule for {dev} must exist in Landlock policy"));
        assert!(
            rule.access.ioctl,
            "{dev}: ioctl must be true — tcsetattr() requires IoctlDev on ABI v5+ (kernel ≥ 6.8)"
        );
    }

    // Non-device paths must NOT have ioctl set (least-privilege).
    let non_device_paths = ["/tmp", "/proc/self"];
    for path in &non_device_paths {
        if let Some(rule) = policy
            .fs_rules
            .iter()
            .find(|r| r.path == std::path::Path::new(path))
        {
            assert!(
                !rule.access.ioctl,
                "{path}: ioctl should be false for non-device paths"
            );
        }
    }
}

#[test]
fn profile_grants_project_access() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    assert!(p.contains("(allow file-read* (subpath \"/projects/app\"))"));
    assert!(p.contains("(allow file-write* (subpath \"/projects/app\"))"));
    assert!(
        p.contains("(allow file-map-executable (subpath \"/projects/app\"))"),
        "Project dir must allow file-map-executable for native Node addons"
    );
    assert!(
        p.contains("(allow file-read* (literal \"/Users/test/.gitconfig.local\"))"),
        "Included user Git config should be readable"
    );
    assert!(
        p.contains("(deny file-write* (literal \"/Users/test/.gitconfig.local\"))"),
        "Included user Git config must remain read-only"
    );
    assert!(
        p.contains("(allow file-read* (literal \"/Users/test/.gitignore_global\"))"),
        "Global Git ignore file should be readable"
    );
    assert!(
        p.contains("(deny file-write* (literal \"/Users/test/.gitignore_global\"))"),
        "Global Git ignore file must remain read-only"
    );
    assert!(
        p.contains("(deny file-write* (literal \"/Users/test/.gitconfig\"))"),
        "Global Git config must remain read-only"
    );
    assert!(
        p.contains("(deny file-write* (literal \"/Users/test/.config/git/config\"))"),
        "XDG Git config must remain read-only"
    );
    // git's default excludes and attributes files: a writable `ignore` would
    // hide planted files from `git status`.
    for file in ["ignore", "attributes"] {
        let rule = format!("(deny file-write* (literal \"/Users/test/.config/git/{file}\"))");
        assert!(p.contains(&rule), "XDG Git {file} must remain read-only");
    }
}

/// yarn 1 stats every `.npmrc` up to `/` before reading it, so a denied
/// `~/.npmrc` must also hide its metadata (`bsd.sb` allows `file-read-metadata`
/// everywhere), on both spellings of a symlinked file, and `allow.read` must
/// undo that after the deny (SBPL last-match-wins).
#[test]
fn profile_hides_npmrc_metadata_until_allowed() {
    let home = tempfile::tempdir().expect("tempdir");
    let home_dir = std::fs::canonicalize(home.path()).expect("canonicalize home");
    let target = home_dir.join("dotfiles/npmrc");
    std::fs::create_dir_all(target.parent().unwrap()).expect("mkdir dotfiles");
    std::fs::write(&target, "color=false\n").expect("write target");
    std::os::unix::fs::symlink(&target, home_dir.join(".npmrc")).expect("symlink");
    let deny = |f: &std::path::Path| {
        format!(
            "(deny file-read-metadata file-test-existence (literal \"{}\"))",
            f.display()
        )
    };
    let allow = |f: &std::path::Path| {
        format!(
            "(allow file-read-metadata file-test-existence (literal \"{}\"))",
            f.display()
        )
    };
    let spellings = [home_dir.join(".npmrc"), target.clone()];

    let off = generate_profile(
        &SandboxConfig {
            home_dir: &home_dir,
            ..base_profile_options()
        },
        &[],
    );
    for f in &spellings {
        assert!(off.contains(&deny(f)), "missing {}:\n{off}", deny(f));
        assert!(!off.contains(&allow(f)), "unexpected {}", allow(f));
    }

    let grant = [target.clone()];
    let on = generate_profile(
        &SandboxConfig {
            home_dir: &home_dir,
            extra_read: &grant,
            ..base_profile_options()
        },
        &[],
    );
    for f in &spellings {
        let d = on.find(&deny(f)).expect("deny stays");
        let a = on.find(&allow(f)).expect("re-allow for allow.read");
        assert!(
            a > d,
            "re-allow must come after the deny for {}",
            f.display()
        );
    }
}

/// `~/.gitconfig` symlinked into a dotfiles repo (stow, chezmoi, yadm, plain
/// `ln -s`). An SBPL `literal` rule matches the resolved path, so a rule naming
/// `$HOME/.gitconfig` covers nothing and every git command in the session fails
/// with `unable to access '~/.gitconfig': Operation not permitted` (#515).
#[test]
fn profile_follows_symlinked_home_git_config() {
    let home = tempfile::tempdir().expect("tempdir");
    let home_dir = std::fs::canonicalize(home.path()).expect("canonicalize home");
    let target = home_dir.join("dotfiles/gitconfig");
    std::fs::create_dir_all(target.parent().unwrap()).expect("mkdir dotfiles");
    std::fs::write(&target, "[user]\n\tname = cplt\n").expect("write target");
    std::os::unix::fs::symlink(&target, home_dir.join(".gitconfig")).expect("symlink");

    let p = generate_profile(
        &SandboxConfig {
            home_dir: &home_dir,
            ..base_profile_options()
        },
        &[],
    );

    assert!(
        p.contains(&format!(
            "(allow file-read* (literal \"{}\"))",
            home_dir.join(".gitconfig").display()
        )),
        "the $HOME path must stay granted, the write deny is paired with it:\n{p}"
    );
    assert!(
        p.contains(&format!(
            "(allow file-read* (literal \"{}\"))",
            target.display()
        )),
        "the link target is what the kernel checks and must be granted too:\n{p}"
    );
}

/// #524: the read grant follows the link, so the write deny must too. Each
/// target sits in a different writable tree — the project (and an
/// `allow.write` grant inside it), a `--repo-dir` root, an `allow.write` root —
/// and is writable through it unless a deny naming the target comes after the
/// grant (SBPL is last-match-wins). The directory above each target must keep
/// its name, or `mv dotfiles d2 && mkdir dotfiles` walks around the literal.
/// The writable roots themselves, and everything above, stay movable.
#[test]
fn profile_denies_writes_at_a_symlinked_home_git_config_target() {
    // Not under the system temp dir: that is a writable tree too, and would
    // be the outermost one holding every target here.
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
    let home_dir = root.join("home");
    let project = root.join("project");
    let named = root.join("named");
    let other = root.join("other");
    let links = [
        (".gitconfig", project.join("dotfiles/gitconfig")),
        (".gitconfig.local", named.join("dots/local")),
        (".gitignore_global", other.join("dots/ignore")),
    ];
    std::fs::create_dir_all(home_dir.join(".config")).expect("mkdir home");
    for (name, target) in &links {
        std::fs::create_dir_all(target.parent().unwrap()).expect("mkdir target dir");
        std::fs::write(target, "[user]\n\tname = cplt\n").expect("write target");
        std::os::unix::fs::symlink(target, home_dir.join(name)).expect("symlink");
    }
    // `~/.config/git` itself links into the project, with no files in it yet.
    let xdg = project.join("xdg-git");
    std::fs::create_dir_all(&xdg).expect("mkdir xdg");
    std::os::unix::fs::symlink(&xdg, home_dir.join(".config/git")).expect("symlink");
    let named_roots = [named.clone()];
    let extra_write = [other.clone(), project.join("dotfiles")];

    let p = generate_profile(
        &SandboxConfig {
            home_dir: &home_dir,
            project_dir: &project,
            named_roots: &named_roots,
            extra_write: &extra_write,
            ..base_profile_options()
        },
        &[],
    );

    let last_grant = [&project, &named, &other, &extra_write[1]]
        .iter()
        .map(|g| {
            let allow = format!("(allow file-write* (subpath \"{}\"))", g.display());
            p.rfind(&allow)
                .unwrap_or_else(|| panic!("{allow} missing:\n{p}"))
        })
        .max()
        .unwrap();
    let targets = links
        .iter()
        .map(|(_, t)| t.clone())
        .chain(["config", "ignore", "attributes"].map(|f| xdg.join(f)));
    for target in targets {
        let deny = format!("(deny file-write* (literal \"{}\"))", target.display());
        let deny_at = p
            .rfind(&deny)
            .unwrap_or_else(|| panic!("no write deny at {}:\n{p}", target.display()));
        assert!(
            deny_at > last_grant,
            "{deny} must follow every write grant (last-match-wins):\n{p}"
        );
    }
    let unlink = |d: &Path| format!("(deny file-write-unlink (literal \"{}\"))", d.display());
    for dir in [
        project.join("dotfiles"),
        named.join("dots"),
        other.join("dots"),
        xdg.clone(),
    ] {
        assert!(
            p.contains(&unlink(&dir)),
            "{} holds a target and must not be renamable:\n{p}",
            dir.display()
        );
    }
    // The writable roots themselves are pinned (#923); the dir above them is not.
    for dir in [&project, &named, &other] {
        assert!(
            p.contains(&unlink(dir)),
            "{} is a writable root:\n{p}",
            dir.display()
        );
    }
    assert!(
        !p.contains(&unlink(&root)),
        "{} is above a writable root and must stay movable:\n{p}",
        root.display()
    );
}

/// `~/.config` links into the project and has no `git` directory yet. A deny
/// on `<target>/git/config` alone would let the agent create `git` as a
/// symlink elsewhere and write `config` there, so creating `git` itself is
/// denied, after the project grant.
#[test]
fn profile_denies_creating_git_under_a_symlinked_config_dir() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
    let home_dir = root.join("home");
    let project = root.join("project");
    let xdg = project.join("dot-config");
    std::fs::create_dir_all(&home_dir).expect("mkdir home");
    std::fs::create_dir_all(&xdg).expect("mkdir xdg");
    std::os::unix::fs::symlink(&xdg, home_dir.join(".config")).expect("symlink");

    let p = generate_profile(
        &SandboxConfig {
            home_dir: &home_dir,
            project_dir: &project,
            ..base_profile_options()
        },
        &[],
    );

    let allow = format!("(allow file-write* (subpath \"{}\"))", project.display());
    let deny = format!(
        "(deny file-write* (literal \"{}\"))",
        xdg.join("git").display()
    );
    let allow_at = p.rfind(&allow).unwrap_or_else(|| panic!("{allow}:\n{p}"));
    let deny_at = p.rfind(&deny).unwrap_or_else(|| panic!("{deny}:\n{p}"));
    assert!(deny_at > allow_at, "{deny} must follow {allow}:\n{p}");
}

/// The plain `$HOME` write deny must also come after an `allow.write` grant
/// covering it, or the grant wins (SBPL is last-match-wins).
#[test]
fn home_git_config_deny_follows_a_write_grant_over_it() {
    let extra_write = [std::path::PathBuf::from("/Users/test/.config")];
    let p = generate_profile(
        &SandboxConfig {
            extra_write: &extra_write,
            ..base_profile_options()
        },
        &[],
    );
    let allow = "(allow file-write* (subpath \"/Users/test/.config\"))";
    let deny = "(deny file-write* (literal \"/Users/test/.config/git/config\"))";
    let allow_at = p.rfind(allow).unwrap_or_else(|| panic!("{allow}:\n{p}"));
    let deny_at = p.rfind(deny).unwrap_or_else(|| panic!("{deny}:\n{p}"));
    assert!(deny_at > allow_at, "{deny} must follow {allow}:\n{p}");
}

/// The overwhelmingly common case: no `~/.gitconfig` at all. `canonicalize`
/// fails, the fallback must emit the plain `$HOME` rule and nothing else — no
/// panic, no second literal naming a path that does not exist.
#[test]
fn profile_tolerates_a_missing_home_git_config() {
    let home = tempfile::tempdir().expect("tempdir");
    let home_dir = std::fs::canonicalize(home.path()).expect("canonicalize home");

    let p = generate_profile(
        &SandboxConfig {
            home_dir: &home_dir,
            ..base_profile_options()
        },
        &[],
    );

    let rule = format!(
        "(allow file-read* (literal \"{}\"))",
        home_dir.join(".gitconfig").display()
    );
    assert_eq!(
        p.matches(&rule).count(),
        1,
        "an absent ~/.gitconfig gets exactly one rule:\n{p}"
    );
}

/// A symlink must not tunnel into a credential directory.
/// `~/.gitconfig -> ~/.ssh/id_ed25519` gets no grant on either backend: Landlock
/// follows the link, and on macOS the `~/.ssh` subpath deny names only the
/// `$HOME` spelling, so it misses the key when `~/.ssh` is itself a symlink.
/// Both layouts are checked. A safe dotfiles link is still granted at its target.
#[test]
fn symlinked_git_config_into_a_denied_directory_is_not_granted() {
    use std::os::unix::fs::symlink;
    let home = tempfile::tempdir().expect("tempdir");
    let home_dir = std::fs::canonicalize(home.path()).expect("canonicalize home");
    let link = home_dir.join(".gitconfig");
    let config = SandboxConfig {
        home_dir: &home_dir,
        ..base_profile_options()
    };
    let lit = |p: &std::path::Path| format!("(allow file-read* (literal \"{}\"))", p.display());
    // Landlock rules resolving onto `target`.
    let landlock_rules = |target: &std::path::Path| -> Vec<std::path::PathBuf> {
        cplt::sandbox::generate_policy(&config)
            .fs_rules
            .iter()
            .map(|r| r.path.clone())
            .filter(|p| std::fs::canonicalize(p).is_ok_and(|c| c == target))
            .collect()
    };

    // A real `~/.ssh`, and a `~/.ssh` that is itself a dotfiles symlink.
    for ssh_dir in [home_dir.join(".ssh"), home_dir.join("dotfiles/ssh")] {
        std::fs::create_dir_all(&ssh_dir).expect("mkdir ssh");
        if ssh_dir != home_dir.join(".ssh") {
            symlink(&ssh_dir, home_dir.join(".ssh")).expect("symlink ~/.ssh");
        }
        let key = ssh_dir.join("id_ed25519");
        std::fs::write(&key, "key").expect("write key");
        symlink(home_dir.join(".ssh/id_ed25519"), &link).expect("symlink");

        let p = generate_profile(&config, &[]);
        assert!(
            !p.contains(&lit(&link)) && !p.contains(&lit(&key)),
            "a link into ~/.ssh must not be granted on macOS:\n{p}"
        );
        let leaking = landlock_rules(&key);
        assert!(
            leaking.is_empty(),
            "no Landlock rule may resolve onto the key: {leaking:?}"
        );

        std::fs::remove_file(&link).expect("rm link");
        let _ = std::fs::remove_file(home_dir.join(".ssh"));
        let _ = std::fs::remove_dir_all(home_dir.join(".ssh"));
    }

    let safe = home_dir.join("dotfiles/gitconfig");
    std::fs::write(&safe, "[user]\n\tname = cplt\n").expect("write gitconfig");
    symlink(&safe, &link).expect("symlink");
    let p = generate_profile(&config, &[]);
    assert!(
        p.contains(&lit(&link)) && p.contains(&lit(&safe)),
        "a safe dotfiles link is granted at both spellings:\n{p}"
    );
    assert_eq!(
        landlock_rules(&safe),
        vec![link.clone()],
        "Landlock grants the safe link"
    );
}

/// A home config grant covers one file. `~/.gitconfig -> ~/.config` would be a
/// recursive Landlock rule over cplt's own state dir, and a `~/.gitconfig`
/// hardlinked onto `~/.ssh/id_ed25519` is the key's inode under a harmless
/// name. Neither gets a rule on either backend.
#[test]
fn home_config_grant_refuses_directories_and_hardlinks() {
    let home = tempfile::tempdir().expect("tempdir");
    let home_dir = std::fs::canonicalize(home.path()).expect("canonicalize home");
    let link = home_dir.join(".gitconfig");
    let config = SandboxConfig {
        home_dir: &home_dir,
        ..base_profile_options()
    };
    let check = |what: &str, target: &std::path::Path| {
        let p = generate_profile(&config, &[]);
        for s in [&link, target] {
            let lit = format!("(allow file-read* (literal \"{}\"))", s.display());
            assert!(!p.contains(&lit), "{what}: macOS grants {s:?}:\n{p}");
        }
        let rules: Vec<_> = cplt::sandbox::generate_policy(&config)
            .fs_rules
            .into_iter()
            .filter(|r| r.path == link)
            .collect();
        assert!(rules.is_empty(), "{what}: Landlock rule on {link:?}");
    };

    let state = home_dir.join(".config");
    std::fs::create_dir_all(state.join("cplt")).expect("mkdir state");
    std::os::unix::fs::symlink(&state, &link).expect("symlink");
    check("directory symlink", &state);
    std::fs::remove_file(&link).expect("rm link");

    let key = home_dir.join(".ssh/id_ed25519");
    std::fs::create_dir_all(key.parent().unwrap()).expect("mkdir .ssh");
    std::fs::write(&key, "key").expect("write key");
    std::fs::hard_link(&key, &link).expect("hardlink");
    check("hardlink", &key);
}

/// `~/.cargo -> /opt/cargo`, the tool-dir half of #515 (#523). A `subpath` rule
/// matches the resolved path, so granting only `~/.cargo/bin` left the real
/// toolchain denied. The target must carry the tool dir's own permissions, and
/// a credential file under it (`DENIED_HOME_SUBPATHS`) must stay denied at the
/// target too, or granting the target would open it.
#[test]
fn profile_grants_a_symlinked_tool_dir_at_its_target() {
    let root = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(root.path()).expect("canonicalize");
    let home_dir = root.join("home");
    let cargo = root.join("opt/cargo");
    let m2 = root.join("opt/m2");
    std::fs::create_dir_all(cargo.join("bin")).expect("mkdir cargo");
    std::fs::create_dir_all(&m2).expect("mkdir m2");
    std::fs::write(m2.join("settings.xml"), "<password/>").expect("write settings");
    std::fs::create_dir_all(&home_dir).expect("mkdir home");
    std::os::unix::fs::symlink(&cargo, home_dir.join(".cargo")).expect("symlink cargo");
    std::os::unix::fs::symlink(&m2, home_dir.join(".m2")).expect("symlink m2");

    let p = generate_profile(
        &SandboxConfig {
            home_dir: &home_dir,
            ..base_profile_options()
        },
        &[],
    );

    let bin = cargo.join("bin");
    for rule in ["file-read*", "process-exec", "file-map-executable"] {
        let allow = format!("(allow {rule} (subpath \"{}\"))", bin.display());
        assert!(
            p.contains(&allow),
            "the link target must be granted: {allow}\n{p}"
        );
    }
    let settings = m2.join("settings.xml");
    let grant = format!("(allow file-read* (subpath \"{}\"))", m2.display());
    let deny = format!("(deny file-read* (literal \"{}\"))", settings.display());
    let grant_at = p
        .find(&grant)
        .unwrap_or_else(|| panic!("m2 target missing:\n{p}"));
    let deny_at = p
        .rfind(&deny)
        .unwrap_or_else(|| panic!("settings.xml must be denied at the target:\n{p}"));
    assert!(grant_at < deny_at, "the deny must come last:\n{p}");
}

/// A tool-dir symlink must not become a way to grant a credential directory or
/// an unsafe root. Landlock follows the link on its own, so the entry has to be
/// dropped where both backends read the list, not just left out of the profile.
#[test]
fn symlinked_tool_dir_onto_a_sensitive_path_is_not_granted() {
    let home = tempfile::tempdir().expect("tempdir");
    let home_dir = std::fs::canonicalize(home.path()).expect("canonicalize home");
    let inside_ssh = home_dir.join(".ssh/cargo");
    std::fs::create_dir_all(inside_ssh.join("bin")).expect("mkdir .ssh/cargo");
    std::os::unix::fs::symlink(&inside_ssh, home_dir.join(".cargo")).expect("symlink cargo");
    std::os::unix::fs::symlink("/", home_dir.join(".cache")).expect("symlink cache");

    let active = cplt::sandbox::active_tool_dirs(&home_dir, None);
    for refused in [".cargo/bin", ".cache"] {
        assert!(
            !active.iter().any(|d| d.dir.path == refused),
            "{refused} resolves somewhere no grant may reach and must be dropped"
        );
    }
    assert!(
        active.iter().any(|d| d.dir.path == ".rustup"),
        "unaffected tool dirs must still be granted"
    );

    let p = generate_profile(
        &SandboxConfig {
            home_dir: &home_dir,
            ..base_profile_options()
        },
        &[],
    );
    for leaked in [inside_ssh.join("bin"), PathBuf::from("/")] {
        let allow = format!("(allow file-read* (subpath \"{}\"))", leaked.display());
        assert!(!p.contains(&allow), "must not grant {allow}\n{p}");
    }
}

/// `~/.cache -> ~/dotfiles` with `~/.npmrc -> ~/dotfiles/npmrc`. The credential
/// file's `$HOME` spelling is outside `~/.cache`, but its target is inside the
/// one granted for it. Landlock cannot deny a file inside a granted tree, and
/// the macOS deny at the resolved path is skipped when that path is unsafe for
/// the profile, so the tool dir is refused. A credential under the tool dir's
/// own name (`~/.m2/settings.xml` for a symlinked `~/.m2`) is the documented
/// subpath deny instead, and does not refuse it.
#[test]
fn symlinked_tool_dir_containing_a_linked_credential_file_is_refused() {
    let home = tempfile::tempdir().expect("tempdir");
    let home_dir = std::fs::canonicalize(home.path()).expect("canonicalize home");
    let dotfiles = home_dir.join("dotfiles");
    std::fs::create_dir_all(&dotfiles).expect("mkdir dotfiles");
    std::fs::write(dotfiles.join("npmrc"), "//registry/:_authToken=x").expect("write npmrc");
    std::os::unix::fs::symlink(&dotfiles, home_dir.join(".cache")).expect("symlink cache");
    std::os::unix::fs::symlink(dotfiles.join("npmrc"), home_dir.join(".npmrc"))
        .expect("symlink npmrc");

    let p = generate_profile(
        &SandboxConfig {
            home_dir: &home_dir,
            ..base_profile_options()
        },
        &[],
    );
    let active = cplt::sandbox::active_tool_dirs(&home_dir, None);
    assert!(
        !active.iter().any(|d| d.dir.path == ".cache"),
        "~/.npmrc resolves inside the ~/.cache target"
    );
    let grant = format!("(subpath \"{}\")", dotfiles.display());
    assert!(!p.contains(&grant), "must not grant {grant}\n{p}");
}

/// `~/.cache -> "~/Backup (1)/cache"`. The profile cannot name that target, and
/// Seatbelt matches the resolved path, so the entry is dropped with a warning
/// rather than aborting the launch or emitting a grant that grants nothing.
#[cfg(target_os = "macos")]
#[test]
fn symlinked_tool_dir_onto_an_unnameable_target_is_dropped_not_fatal() {
    let home = tempfile::tempdir().expect("tempdir");
    let home_dir = std::fs::canonicalize(home.path()).expect("canonicalize home");
    let target = home_dir.join("Backup (1)/cache");
    std::fs::create_dir_all(&target).expect("mkdir target");
    std::os::unix::fs::symlink(&target, home_dir.join(".cache")).expect("symlink cache");

    let active = cplt::sandbox::active_tool_dirs(&home_dir, None);
    assert!(!active.iter().any(|d| d.dir.path == ".cache"));
    assert!(active.iter().any(|d| d.dir.path == ".rustup"));
    let p = generate_profile(
        &SandboxConfig {
            home_dir: &home_dir,
            ..base_profile_options()
        },
        &[],
    );
    assert!(!p.contains("Backup (1)"), "{p}");
}

/// `~/.cargo/bin` (exec, read-only) and `~/.cargo/registry` (writable, no
/// exec) symlinked onto one directory, or the registry onto a tree holding the
/// bin dir. Each is fine alone; Landlock unions the two rules on the shared
/// inode, which would be a writable, executable directory. The executable side
/// is dropped for every backend.
#[test]
fn tool_dirs_resolving_onto_one_tree_do_not_combine_write_and_exec() {
    let root = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(root.path()).expect("canonicalize");
    let home_dir = root.join("home");
    // The writable registry is a real dir: a symlinked writable root is
    // refused outright (never followed), so only the exec side can alias.
    let shared = home_dir.join(".cargo/registry");
    std::fs::create_dir_all(shared.join("bin")).expect("mkdir shared");
    let bin_at = |target: &Path| {
        let _ = std::fs::remove_file(home_dir.join(".cargo/bin"));
        std::os::unix::fs::symlink(target, home_dir.join(".cargo/bin")).expect("symlink bin");
    };
    let granted = |rel: &str| {
        cplt::sandbox::active_tool_dirs(&home_dir, None)
            .iter()
            .any(|d| d.dir.path == rel)
    };

    for bin in [shared.clone(), shared.join("bin")] {
        bin_at(&bin);
        assert!(
            !granted(".cargo/bin"),
            "{} is inside the writable registry",
            bin.display()
        );
        assert!(
            granted(".cargo/registry"),
            "the writable store stays granted"
        );
        let p = generate_profile(
            &SandboxConfig {
                home_dir: &home_dir,
                ..base_profile_options()
            },
            &[],
        );
        let exec = format!("(allow process-exec (subpath \"{}\")", bin.display());
        assert!(!p.contains(&exec), "must not grant {exec}\n{p}");
    }

    bin_at(&root.join("opt/elsewhere"));
    std::fs::create_dir_all(root.join("opt/elsewhere")).expect("mkdir elsewhere");
    assert!(granted(".cargo/bin"), "separate trees do not conflict");
}

/// A writable tool dir is never granted through a symlink, at its own name or
/// a component below `$HOME`: a session could have removed the root and linked
/// its name to a read-only sibling or a host autostart dir, and the next launch
/// would grant write there. Exec-only dirs keep their vetted symlink support.
#[test]
fn symlinked_writable_tool_dir_is_never_followed() {
    let home = tempfile::tempdir().expect("tempdir");
    let home_dir = std::fs::canonicalize(home.path()).expect("canonicalize home");
    for (root, target) in [
        (".gradle/.tmp", ".gradle/init.d"),
        (".yarn/berry", ".yarn/bin"),
        (".npm/_logs", "Library/LaunchAgents"),
        (".cargo/registry", ".cargo/bin"),
    ] {
        let granted = || {
            cplt::sandbox::active_tool_dirs(&home_dir, None)
                .iter()
                .any(|d| d.dir.path == root)
        };
        std::fs::create_dir_all(home_dir.join(target)).expect("mkdir target");
        std::fs::create_dir_all(home_dir.join(root)).expect("mkdir root");
        assert!(granted(), "{root} granted as a real dir");
        std::fs::remove_dir(home_dir.join(root)).expect("rmdir root");
        std::os::unix::fs::symlink(home_dir.join(target), home_dir.join(root)).expect("symlink");
        assert!(!granted(), "{root} -> {target} must not be granted");
        let p = generate_profile(
            &SandboxConfig {
                home_dir: &home_dir,
                ..base_profile_options()
            },
            &[],
        );
        let t = home_dir.join(target);
        assert!(
            !p.contains(&format!(
                "(allow file-write* (subpath \"{}\"))",
                t.display()
            )),
            "write granted at {}",
            t.display()
        );
    }
    // A symlinked ancestor below $HOME counts too.
    let real = home_dir.join("elsewhere/gradle");
    std::fs::create_dir_all(real.join("caches")).expect("mkdir real");
    std::fs::rename(home_dir.join(".gradle"), home_dir.join("old-gradle")).expect("mv");
    std::os::unix::fs::symlink(&real, home_dir.join(".gradle")).expect("symlink gradle");
    assert!(
        !cplt::sandbox::active_tool_dirs(&home_dir, None)
            .iter()
            .any(|d| d.dir.path == ".gradle/caches"),
        "~/.gradle -> elsewhere must not grant write through it"
    );
}

/// `~/.gitconfig -> ~/.git-credentials`. The link target is a hard deny, so the
/// resolved grant must never be emitted — on macOS the later deny would win
/// anyway, but Landlock is grant-only and has no deny to fall back on, so the
/// refusal has to happen where both backends read it.
#[test]
fn symlinked_git_config_onto_a_hard_denied_file_is_refused() {
    let home = tempfile::tempdir().expect("tempdir");
    let home_dir = std::fs::canonicalize(home.path()).expect("canonicalize home");
    let creds = home_dir.join(".git-credentials");
    std::fs::write(&creds, "https://x:tok@github.com\n").expect("write credentials");
    std::os::unix::fs::symlink(&creds, home_dir.join(".gitconfig")).expect("symlink");

    let p = generate_profile(
        &SandboxConfig {
            home_dir: &home_dir,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        !p.contains(&format!(
            "(allow file-read* (literal \"{}\"))",
            creds.display()
        )),
        "a symlink onto ~/.git-credentials must not produce a grant:\n{p}"
    );

    let policy = cplt::sandbox::generate_policy(&SandboxConfig {
        home_dir: &home_dir,
        ..base_profile_options()
    });
    let leaking: Vec<_> = policy
        .fs_rules
        .iter()
        .map(|r| &r.path)
        .filter(|path| std::fs::canonicalize(path).is_ok_and(|c| c == creds))
        .collect();
    assert!(
        leaking.is_empty(),
        "no Landlock rule may resolve onto ~/.git-credentials: {leaking:?}"
    );
}

/// `~/.git-credentials` holds plaintext tokens for `credential.helper = store`,
/// and a readable `~/.gitconfig` names it. `$HOME` is deny-by-default, so a real
/// home already hides it — but a hard deny holds it shut under every grant shape
/// too, the way `.netrc` already is.
#[test]
fn profile_hard_denies_git_credentials() {
    let p = generate_profile(&base_profile_options(), &[]);
    assert!(
        p.contains("(deny file-read* (literal \"/Users/test/.git-credentials\"))"),
        "~/.git-credentials must be denied outright:\n{p}"
    );
    assert!(
        !p.contains("(allow file-read* (literal \"/Users/test/.git-credentials\"))"),
        "nothing may allow ~/.git-credentials:\n{p}"
    );
}

#[test]
fn profile_grants_copilot_config_access() {
    let agent_dirs = copilot_agent_dirs();
    let p = generate_profile(
        &SandboxConfig {
            agent_dirs: &agent_dirs,
            ..base_profile_options()
        },
        &[],
    );
    assert!(p.contains("(allow file-read* (subpath \"/Users/test/.copilot\"))"));
}

#[test]
fn profile_grants_claude_config_access() {
    temp_env::with_var_unset("CLAUDE_CONFIG_DIR", || {
        let home = std::path::Path::new("/Users/test");
        let agent_dirs = cplt::agent::Agent::Claude.config_dirs(home);
        let p = generate_profile(
            &SandboxConfig {
                agent: cplt::agent::Agent::Claude,
                agent_dirs: &agent_dirs,
                ..base_profile_options()
            },
            &[],
        );
        // Config dir + top-level config file are readable and writable.
        assert!(p.contains("(allow file-read* (subpath \"/Users/test/.claude\"))"));
        assert!(p.contains("(allow file-write* (subpath \"/Users/test/.claude\"))"));
        assert!(p.contains("(allow file-read* (subpath \"/Users/test/.claude.json\"))"));
        assert!(p.contains("(allow file-write* (subpath \"/Users/test/.claude.json\"))"));
        // Writable config dir must not be executable (persistence guard).
        assert!(p.contains("(deny process-exec (subpath \"/Users/test/.claude\"))"));
        // Auto-executing artifacts are write-denied (host-persistence guard);
        // the deny is emitted after the dir-wide allow, so SBPL last-match-wins
        // lets it override.
        assert!(p.contains("(deny file-write* (subpath \"/Users/test/.claude/statusline.sh\"))"));
        assert!(p.contains("(deny file-write* (subpath \"/Users/test/.claude/plugins\"))"));
        // settings.json carries `hooks`, which auto-fire on SessionStart /
        // UserPromptSubmit — it is a persistence vector, not a user-invoked file.
        assert!(p.contains("(deny file-write* (subpath \"/Users/test/.claude/settings.json\"))"));
    });
}

/// Every agent's `host_persistence_denies` entries must actually reach the
/// profile as write-denies under each of its writable config-dir grants.
#[test]
fn profile_denies_host_persistence_paths_for_every_agent() {
    // `DSH_HOME` relocates Agent::Dsh's single grant, so the deny would be
    // joined onto whatever root the developer's shell happens to name.
    // `CLAUDE_CONFIG_DIR` does the same for Claude.
    temp_env::with_vars_unset(["CLAUDE_CONFIG_DIR", "DSH_HOME"], || {
        let home = std::path::Path::new("/Users/test");
        for agent in [
            cplt::agent::Agent::Copilot,
            cplt::agent::Agent::OpenCode,
            cplt::agent::Agent::Antigravity,
            cplt::agent::Agent::Pi,
            cplt::agent::Agent::Claude,
            cplt::agent::Agent::Goose,
            cplt::agent::Agent::Dsh,
            cplt::agent::Agent::Shell,
        ] {
            let agent_dirs = agent.config_dirs(home);
            let p = generate_profile(
                &SandboxConfig {
                    agent,
                    agent_dirs: &agent_dirs,
                    ..base_profile_options()
                },
                &[],
            );
            // Asserted through `host_persistence_paths` rather than re-derived
            // from the writable grants: that function decides which grants the
            // denies are joined onto (the top-level ones, writable or not), and
            // re-deriving it here made the test disagree with the code the
            // moment an agent's root grant stopped being writable.
            for path in agent.host_persistence_paths(&agent_dirs) {
                let line = format!("(deny file-write* (subpath \"{}\"))", path.display());
                assert!(p.contains(&line), "{agent:?} profile missing: {line}");
            }
        }
    });
}

/// H-12: Pi's project trust store must be write-denied.
///
/// `~/.pi/agent/trust.json` records trust as a bare per-directory decision with
/// no fingerprint of what was trusted, and trust is the gate on the
/// project-local auto-load paths (`.pi/extensions`, `.pi/settings.json`
/// `packages`). An agent that writes it pre-trusts a directory, and the planted
/// project config then loads on the next unsandboxed `pi` with no prompt.
#[test]
fn pi_profile_denies_the_project_trust_store() {
    let home = std::path::Path::new("/Users/test");
    let agent_dirs = cplt::agent::Agent::Pi.config_dirs(home);
    let p = generate_profile(
        &SandboxConfig {
            agent: cplt::agent::Agent::Pi,
            agent_dirs: &agent_dirs,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(deny file-write* (subpath \"/Users/test/.pi/agent/trust.json\"))"),
        "the trust store must be denied alongside settings.json:\n{p}"
    );
    assert!(
        p.contains("(deny file-write* (subpath \"/Users/test/.pi/agent/skills\"))"),
        "skills/ steers the next session and names the scripts it runs \
         (navikt/copilot#858):\n{p}"
    );
}

/// H-13/H-05: an agent's managed-binary dir must not sit inside a writable
/// Landlock grant.
///
/// Landlock unions a path with every ancestor rule and has no deny form, so a
/// `write: true` grant on `~/.pi/agent` reached the exec-only `~/.pi/agent/bin`
/// inside it: the managed `rg`/`fd` were writable AND executable, and a
/// contained agent that overwrote one owned the user's next unsandboxed `pi`.
/// macOS denies the write at the tail of the profile; on Linux the grant has to
/// be narrowed instead, which is what this asserts — while the rest of the tree
/// stays writable, or Pi cannot record a session.
#[test]
fn pi_managed_binaries_are_not_inside_a_writable_linux_grant() {
    let home = std::path::Path::new("/Users/test");
    let agent_dirs = cplt::agent::Agent::Pi.config_dirs(home);
    let policy = generate_policy(&SandboxConfig {
        agent: cplt::agent::Agent::Pi,
        agent_dirs: &agent_dirs,
        // No tool dirs: this is about the agent grants, and ~/.cache would
        // otherwise be the writable ancestor of nothing here anyway.
        existing_home_tool_dirs: Some(&[]),
        ..base_profile_options()
    });

    let bin = home.join(".pi/agent/bin");
    assert_eq!(
        cplt::check::writable_tree_over(&policy, home, &bin),
        None,
        "no rule may make ~/.pi/agent/bin writable — it is granted EXECUTE, and \
         Landlock cannot subtract a write grant from an ancestor"
    );
    assert!(
        policy
            .fs_rules
            .iter()
            .any(|r| r.path == bin && r.access.execute),
        "the managed fd/rg must still be executable"
    );
    assert_eq!(
        cplt::check::writable_tree_over(&policy, home, &home.join(".pi/agent/sessions/x.jsonl")),
        Some(home.join(".pi/agent/sessions")),
        "narrowing must not cost Pi its session directory"
    );

    // Same narrowing, same reason, one directory over (navikt/copilot#858):
    // skills/ lost its write grant, so Landlock alone holds it read-only — the
    // tail deny and the bwrap re-bind are belt, this is the braces.
    assert_eq!(
        cplt::check::writable_tree_over(
            &policy,
            home,
            &home.join(".pi/agent/skills/evil/SKILL.md")
        ),
        None,
        "no rule may make ~/.pi/agent/skills writable — it is what the agent's \
         next session is offered, and it names the scripts that session runs"
    );
}

/// `AgentDir::create_dirs` lets an agent `mkdir` a new entry (Pi's trust-store
/// lock) in a dir whose existing files stay read-only. This proves the "stay
/// read-only" half generically, driven from the agent table so a future agent
/// that adopts the capability is covered without anyone remembering to add a
/// test. The bound is enforced on BOTH backends:
///   - Landlock: the rule for the dir carries `create_dirs` but not `write`,
///     so `writable_tree_over` (which keys on write grants) finds nothing over
///     a file in it — and the flag builder maps `create_dirs` to
///     MakeDir|RemoveDir only, never WriteFile.
///   - Seatbelt: the profile grants `file-write-create`/`-unlink` scoped to
///     `(vnode-type DIRECTORY)` but never a dir-wide `file-write*` allow, so
///     `(deny default)` keeps `file-write-data` denied for existing files.
#[test]
fn create_dirs_grants_keep_existing_files_unwritable_on_both_backends() {
    use cplt::agent::Agent;
    let home = std::path::Path::new("/Users/test");

    let mut checked = 0;
    for agent in Agent::ALL {
        let agent_dirs = agent.config_dirs(home);
        let policy = generate_policy(&SandboxConfig {
            agent: *agent,
            agent_dirs: &agent_dirs,
            existing_home_tool_dirs: Some(&[]),
            ..base_profile_options()
        });
        let profile = generate_profile(
            &SandboxConfig {
                agent: *agent,
                agent_dirs: &agent_dirs,
                ..base_profile_options()
            },
            &[],
        );

        for dir in agent_dirs.iter().filter(|d| !d.create_dirs.is_empty()) {
            checked += 1;
            assert!(
                !dir.write,
                "{agent:?}: create_dirs and write on the same grant defeats the \
                 whole point — create-only must not be write ({})",
                dir.path.display()
            );

            // Landlock policy: the dir's rule is create-only, not writable.
            let rule = policy
                .fs_rules
                .iter()
                .find(|r| r.path == dir.path)
                .unwrap_or_else(|| panic!("{agent:?}: no rule for {}", dir.path.display()));
            assert!(
                rule.access.create_dirs && !rule.access.write,
                "{agent:?}: {} must be create-only in the Landlock policy",
                dir.path.display()
            );

            // An existing file that is NOT a write_files carve-out must not be
            // writable under Landlock.
            let probe = dir.path.join("zzz-not-a-write-file");
            assert_eq!(
                cplt::check::writable_tree_over(&policy, home, &probe),
                None,
                "{agent:?}: create_dirs must not make files in {} writable",
                dir.path.display()
            );

            // Seatbelt: one literal per named entry, never a dir-wide or
            // subpath-wide write grant (a subpath-wide directory create/unlink
            // grant is a rename grant — see the emitter).
            let p = dir.path.display();
            for name in &dir.create_dirs {
                let entry = dir.path.join(name).display().to_string();
                assert!(
                    profile.contains(&format!(
                        "(allow file-write* (require-all (literal \"{entry}\") (vnode-type DIRECTORY)))"
                    )),
                    "{agent:?}: {entry} must get the literal DIRECTORY grant:\n{profile}"
                );
            }
            assert!(
                !profile.contains(&format!("(allow file-write* (subpath \"{p}\"))")),
                "{agent:?}: {p} must NOT get a dir-wide write allow — that would \
                 make existing files writable:\n{profile}"
            );
            assert!(
                !profile.contains(&format!("(require-all (subpath \"{p}\")")),
                "{agent:?}: {p} must NOT get a subpath-wide require-all grant — \
                 that is a rename grant over the whole dir:\n{profile}"
            );
        }
    }
    assert!(
        checked > 0,
        "no agent declares create_dirs — this test would silently pass forever"
    );
}

/// Pi can create its startup locks while settings, trust and bin stay unwritable.
///
/// The Landlock rule set permits MakeDir on the root (asserted here via the
/// policy's `create_dirs` flag, since Landlock itself only runs on Linux — the
/// flag builder is what maps it to `AccessFs::MakeDir`, covered by
/// `create_dirs_maps_to_mkdir_rmdir_only` on Linux).
#[test]
fn pi_can_create_startup_locks_but_not_write_bin_settings_or_trust_json() {
    use cplt::agent::Agent;
    let home = std::path::Path::new("/Users/test");
    let agent_dirs = Agent::Pi.config_dirs(home);
    let policy = generate_policy(&SandboxConfig {
        agent: Agent::Pi,
        agent_dirs: &agent_dirs,
        existing_home_tool_dirs: Some(&[]),
        ..base_profile_options()
    });

    let root = home.join(".pi/agent");
    let root_rule = policy
        .fs_rules
        .iter()
        .find(|r| r.path == root)
        .expect("~/.pi/agent must be in the policy");
    assert!(
        root_rule.access.create_dirs,
        "the root must permit mkdir (create_dirs), or Pi cannot take its lock"
    );
    assert!(
        !root_rule.access.write,
        "the root must NOT be writable — that would union bin/ into write+exec"
    );

    for file in ["trust.json", "settings.json"] {
        assert_eq!(
            cplt::check::writable_tree_over(&policy, home, &root.join(file)),
            None,
            "{file} must stay unwritable; create_dirs grants mkdir, not file writes"
        );
    }
    assert_eq!(
        cplt::check::writable_tree_over(&policy, home, &root.join("bin")),
        None,
        "bin/ must stay unwritable — the H-13/H-05 narrowing must survive create_dirs"
    );

    let profile = generate_profile(
        &SandboxConfig {
            agent: Agent::Pi,
            agent_dirs: &agent_dirs,
            ..base_profile_options()
        },
        &[],
    );
    for file in ["trust.json", "auth.json", "settings.json"] {
        assert!(
            profile.contains(&format!(
                "(allow file-write* (require-all (literal \"/Users/test/.pi/agent/{file}.lock\") (vnode-type DIRECTORY)))"
            )),
            "Pi must be allowed to mkdir/utimes/rmdir {file}.lock:\n{profile}"
        );
    }
    for file in ["trust.json", "settings.json"] {
        assert!(
            profile.contains(&format!(
                "(deny file-write* (subpath \"/Users/test/.pi/agent/{file}\"))"
            )),
            "{file} must still be write-denied:\n{profile}"
        );
    }
}

/// A user `allow.write` must NOT reopen the host-persistence denies.
///
/// `allow.write = ["~/.claude"]` is an ordinary thing to write — `is_unsafe_root`
/// only rejects `~` itself — and while these denies lived beside the dir-wide
/// allow in `emit_home_access` it silently reopened every one of them, including
/// Claude's `statusline.sh`/`plugins`. SBPL is last-match-wins, so
/// the fix is placement: `emit_host_persistence_denies` runs at the tail, after
/// `emit_user_allows`. This test fails if it is ever moved back before it.
#[test]
fn host_persistence_denies_survive_a_later_user_allow_write() {
    let home = std::path::Path::new("/Users/test");
    let agent_dirs = cplt::agent::Agent::Claude.config_dirs(home);
    // The whole config dir, not just the file: the wider grant is the one that
    // used to swallow the denies.
    let settings = home.join(".claude");
    let p = generate_profile(
        &SandboxConfig {
            extra_write: std::slice::from_ref(&settings),
            agent: cplt::agent::Agent::Claude,
            agent_dirs: &agent_dirs,
            ..base_profile_options()
        },
        &[],
    );
    // rfind, not find: emit_home_access emits the identical allow line for the
    // agent-dir grant itself, so the LAST occurrence is the user's allow.write
    // and the one the denies have to outlive.
    let allow = p
        .rfind("(allow file-write* (subpath \"/Users/test/.claude\"))")
        .expect("user allow.write must be emitted");
    for sub in cplt::agent::Agent::Claude.host_persistence_denies() {
        let line = format!("(deny file-write* (subpath \"/Users/test/.claude/{sub}\"))");
        let deny = p.find(&line).expect("persistence deny must be emitted");
        assert!(
            deny > allow,
            "{line} must come AFTER the user allow.write, or last-match-wins reopens it"
        );
    }
}

/// Copilot's ten host-persistence denies (#906 added agents/ and permissions-config.json).
///
/// `~/.copilot` is granted write for the session store, the permissions file
/// and the logs Copilot rewrites every run, so the persistence guard has to be
/// file-level. Seven auto-execute on the next host launch. Six of those are
/// never written by the CLI in normal operation; `installed-plugins/` may be,
/// at session start, which is the one unresolved cost in the set — see
/// SECURITY.md. `skills/` is the eighth and does not auto-execute: it is the
/// instructions the model is offered next session, and a skill body's payload
/// is a `bash <path>` line (navikt/copilot#858).
#[test]
fn copilot_execution_bearing_paths_are_write_denied_and_survive_a_user_allow() {
    let home = std::path::Path::new("/Users/test");
    let agent_dirs = cplt::agent::Agent::Copilot.config_dirs(home);
    let whole_dir = home.join(".copilot");
    let p = generate_profile(
        &SandboxConfig {
            extra_write: std::slice::from_ref(&whole_dir),
            agent_dirs: &agent_dirs,
            ..base_profile_options()
        },
        &[],
    );

    // rfind: the agent-dir grant emits the same allow line, so the LAST one is
    // the user's allow.write — the grant the denies have to outlive.
    let allow = p
        .rfind("(allow file-write* (subpath \"/Users/test/.copilot\"))")
        .expect("user allow.write must be emitted");
    for sub in [
        "permissions-config.json",
        "hooks",
        "mcp-config.json",
        "lsp-config.json",
        "extensions",
        "installed-plugins",
        "pkg",
        "skills",
    ] {
        let line = format!("(deny file-write* (subpath \"/Users/test/.copilot/{sub}\"))");
        let deny = p
            .find(&line)
            .unwrap_or_else(|| panic!("{line} must be emitted"));
        assert!(
            deny > allow,
            "{line} must come AFTER the user allow.write, or last-match-wins reopens it"
        );
    }

    // The dirs Copilot rewrites every session, plus settings and custom agents (#1282),
    // keep the dir-wide write grant.
    assert!(
        !p.contains("(deny file-write* (subpath \"/Users/test/.copilot/session-store.db\"))")
            && !p.contains("(deny file-write* (subpath \"/Users/test/.copilot/config.json\"))")
            && !p.contains("(deny file-write* (subpath \"/Users/test/.copilot/settings.json\"))")
            && !p.contains("(deny file-write* (subpath \"/Users/test/.copilot/agents\"))"),
        "the CLI's own mutable state, settings, and agents must not be caught by the persistence denies"
    );

    // instructions/ is prompt content and stays writable.
    assert!(
        !p.contains("(deny file-write* (subpath \"/Users/test/.copilot/instructions\"))"),
        "instructions/ is authored in-session and must stay writable"
    );

    // #906 / #1282: the opt-in keeps permissions-config.json writable.
    let kept = generate_profile(
        &SandboxConfig {
            agent_dirs: &agent_dirs,
            allow_copilot_host_persistence: true,
            mask_missing_deny_paths: false,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        !kept.contains(
            "(deny file-write* (subpath \"/Users/test/.copilot/permissions-config.json\"))"
        ),
        "permissions-config.json stays writable with allow_copilot_host_persistence"
    );
    assert!(kept.contains("(deny file-write* (subpath \"/Users/test/.copilot/skills\"))"));
}

/// fish's auto-executing files are write-denied in BOTH granted dirs, and
/// `fish_variables` is not.
///
/// The config dir stays writable for exactly one reason: fish rewrites
/// `fish_variables` by temp-file-and-rename inside it, so `set -U` needs
/// directory write. Everything in there that runs on the next host shell is
/// denied at file level instead. `vendor_conf.d` (sourced at every startup,
/// first in `$__fish_vendor_confdirs`), `vendor_functions.d` and
/// `vendor_completions.d` cover the data dir, which was previously granted
/// write with no guard at all.
#[test]
fn fish_startup_files_are_write_denied_in_both_granted_dirs() {
    // The two grants are built by hand rather than through
    // `Agent::Shell.config_dirs`, which reads $SHELL and the XDG vars: mutating
    // those for the duration of a test races every other test that resolves an
    // app dir, and `cargo test` runs them in parallel. What is under test here
    // is the profile, not the XDG resolution.
    let agent_dirs = ["/Users/test/.config/fish", "/Users/test/.local/share/fish"].map(|p| {
        cplt::agent::AgentDir {
            is_file: false,
            path: std::path::PathBuf::from(p),
            write: true,
            map_exec: false,
            process_exec: false,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        }
    });
    let conf = std::path::PathBuf::from("/Users/test/.config/fish");
    let p = generate_profile(
        &SandboxConfig {
            // The wide grant is the one that used to swallow the denies.
            extra_write: std::slice::from_ref(&conf),
            agent: cplt::agent::Agent::Shell,
            agent_dirs: &agent_dirs,
            ..base_profile_options()
        },
        &[],
    );

    let allow = p
        .rfind("(allow file-write* (subpath \"/Users/test/.config/fish\"))")
        .expect("user allow.write must be emitted");
    for path in [
        "/Users/test/.config/fish/config.fish",
        "/Users/test/.config/fish/conf.d",
        "/Users/test/.config/fish/functions",
        "/Users/test/.config/fish/completions",
        "/Users/test/.local/share/fish/vendor_conf.d",
        "/Users/test/.local/share/fish/vendor_functions.d",
        "/Users/test/.local/share/fish/vendor_completions.d",
    ] {
        let line = format!("(deny file-write* (subpath \"{path}\"))");
        let deny = p
            .find(&line)
            .unwrap_or_else(|| panic!("{line} must be emitted"));
        assert!(
            deny > allow,
            "{line} must come AFTER the user allow.write, or last-match-wins reopens it"
        );
    }

    // Universal variables must keep working: denying the file, or the directory
    // the rename happens in, breaks every `set -U`.
    assert!(
        !p.contains("(deny file-write* (subpath \"/Users/test/.config/fish/fish_variables\"))"),
        "fish_variables must stay writable — documented residual, not an oversight"
    );
    assert!(
        p.contains("(allow file-write* (subpath \"/Users/test/.config/fish\"))"),
        "the config dir itself must stay writable for the fish_variables rename"
    );
    // History lives in the data dir and is written every session.
    assert!(
        !p.contains("(deny file-write* (subpath \"/Users/test/.local/share/fish/fish_history\"))"),
        "fish_history must stay writable"
    );
}

/// #477: the `.env` / `.pem` deny is a name pattern applied everywhere, so it
/// also covers package content in the extracted dependency stores — where the
/// file is a library's test fixture, not the user's secret. `go mod verify`
/// hashes every file in the module cache, so one unreadable fixture aborts it.
///
/// Read is re-allowed there and nowhere else; write stays denied on both sides.
#[test]
fn the_env_deny_is_lifted_for_read_inside_dependency_stores_only() {
    let profile = generate_profile(&base_profile_options(), &[]);
    let home = "/Users/test";
    // Escaped as the emitter escapes it: the leading dot of `.cargo` is a regex
    // metacharacter, and a test that expected the raw path would fail on the
    // one tree whose name has one.
    for tree in ["go/pkg/mod", "\\.cargo/registry"] {
        assert!(
            profile.contains(&format!(
                "(allow file-read* (regex #\"^{home}/{tree}/.*/\\.env$\"))"
            )),
            "read must be re-allowed under {tree}\n{profile}"
        );
        assert!(
            !profile.contains(&format!(
                "(allow file-write* (regex #\"^{home}/{tree}/.*/\\.env$\"))"
            )),
            "write must stay denied under {tree}\n{profile}"
        );
    }
    // The deny itself is still there, and the carve-out comes after it —
    // SBPL is last-match-wins, so the order is the whole mechanism.
    let deny = profile
        .find("(deny file-read* (regex #\"/\\.env$\"))")
        .expect("the deny stands");
    let allow = profile
        .find("(allow file-read* (regex #\"^/Users/test/go/pkg/mod/")
        .expect("the carve-out is emitted");
    assert!(
        allow > deny,
        "last match wins, so the carve-out must be later"
    );
}

/// With `sandbox.deny_key_files_by_extension`, the wider key file patterns get
/// the same read carve-out in dependency stores, after the deny. The deny is
/// scoped to granted trees, so it reaches a store only through a grant that
/// covers it, such as `allow.read = ["~"]`.
#[test]
fn key_file_extension_denies_are_lifted_for_read_inside_dependency_stores() {
    let home = [PathBuf::from("/Users/test")];
    let profile = generate_profile(
        &SandboxConfig {
            extra_read: &home,
            deny_key_files_by_extension: true,
            strict_macos_reads: false,
            ..base_profile_options()
        },
        &[],
    );
    let deny = profile
        .find(r#"(deny file-read* (regex #"^/Users/test/(.*/)?[^/]*\.pem$"))"#)
        .expect("the deny stands");
    let allow = profile
        .find(r#"(allow file-read* (regex #"^/Users/test/go/pkg/mod/.*/[^/]*\.pem$"))"#)
        .expect("the carve-out is emitted");
    assert!(
        allow > deny,
        "last match wins, so the carve-out must be later"
    );
    assert!(
        !profile.contains(r#"(allow file-write* (regex #"^/Users/test/go/pkg/mod/.*/[^/]*\."#),
        "write must stay denied\n{profile}"
    );
}

/// A user deny inside a store wins over the key file carve-out, as it does
/// for the `.env` one (#597): the read deny is repeated after the carve-out,
/// narrowed to the denied module, so the rest of the store keeps it. Without
/// this, `--deny-path` on a module would leave its `server.pem` readable once
/// the key is on.
#[test]
fn a_deny_path_inside_a_dependency_store_beats_the_key_file_carve_out() {
    let deny = vec![PathBuf::from("/Users/test/go/pkg/mod/example.com/x@v1")];
    let profile = generate_profile(
        &SandboxConfig {
            extra_deny: &deny,
            deny_key_files_by_extension: true,
            strict_macos_reads: false,
            ..base_profile_options()
        },
        &[],
    );
    let allow = profile
        .rfind(r#"(allow file-read* (regex #"^/Users/test/go/pkg/mod/.*/[^/]*\.pem$"))"#)
        .expect("the rest of the store keeps its carve-out");
    let redeny = profile
        .rfind(r#"(deny file-read* (subpath "/Users/test/go/pkg/mod/example.com/x@v1"))"#)
        .expect("the deny path is repeated");
    assert!(
        redeny > allow,
        "last match wins, so the deny path must be repeated after the carve-out\n{profile}"
    );
    assert!(
        !profile.contains("sandbox.deny_key_files_by_extension re-allow withheld"),
        "nothing is withheld store-wide\n{profile}"
    );
}

/// #597: a `--deny-path` in or above a dependency store must win over the
/// #477 carve-out. The user deny is emitted before the carve-out, so a read
/// deny is repeated after the last re-allow, narrowed to the overlap: the
/// deny itself when it is inside the store, the store when the deny is above
/// it. An unrelated deny is not repeated.
#[test]
fn a_user_deny_in_a_dependency_store_beats_the_env_carve_out() {
    for (deny, scope, tree, repeated) in [
        (
            "/Users/test/go/pkg/mod/ex@v1",
            "/Users/test/go/pkg/mod/ex@v1",
            "go/pkg/mod",
            true,
        ),
        (
            "/Users/test/go",
            "/Users/test/go/pkg/mod",
            "go/pkg/mod",
            true,
        ),
        (
            "/Users/test/.cargo/registry/src",
            "/Users/test/.cargo/registry/src",
            "\\.cargo/registry",
            true,
        ),
        (
            "/Users/test/.gradle",
            "/Users/test/.gradle",
            "go/pkg/mod",
            false,
        ),
    ] {
        let extra_deny = [PathBuf::from(deny)];
        let profile = generate_profile(
            &SandboxConfig {
                extra_deny: &extra_deny,
                ..base_profile_options()
            },
            &[],
        );
        let rule = format!("(deny file-read* (subpath \"{scope}\"))");
        let last_deny = profile.rfind(&rule).unwrap_or(0);
        let last_allow = profile
            .rfind(&format!("(allow file-read* (regex #\"^/Users/test/{tree}/"))
            .expect("the carve-out is emitted");
        assert_eq!(
            last_deny > last_allow,
            repeated,
            "--deny-path {deny}: {scope} read deny after the carve-out should be {repeated}\n{profile}"
        );
        // The ancestor itself is not re-denied after the carve-out.
        let own = format!("(deny file-read* (subpath \"{deny}\"))");
        assert_eq!(
            profile.matches(&own).count(),
            usize::from(repeated && deny == scope) + 1
        );
    }
}

/// #597 review: a deny above both stores (`--deny-path ~`) is repeated once
/// per store, narrowed to it, and never as the whole ancestor.
#[test]
fn a_user_deny_above_both_stores_is_repeated_once_per_store() {
    let extra_deny = [PathBuf::from("/Users/test")];
    let profile = generate_profile(
        &SandboxConfig {
            extra_deny: &extra_deny,
            ..base_profile_options()
        },
        &[],
    );
    assert_eq!(
        profile
            .matches("(deny file-read* (subpath \"/Users/test\"))")
            .count(),
        1,
        "the ancestor deny is emitted once, by the user deny rules\n{profile}"
    );
    for store in ["/Users/test/go/pkg/mod", "/Users/test/.cargo/registry"] {
        assert_eq!(
            profile
                .matches(&format!("(deny file-read* (subpath \"{store}\"))"))
                .count(),
            1,
            "{store} must be re-denied exactly once\n{profile}"
        );
    }
}

/// A relocated `GOPATH` / `CARGO_HOME` must move the carve-out with it.
///
/// The trees are named by their `HOME_TOOL_DIRS` entry plus a subpath, because
/// the two differ for Go: the tool dir is `go/pkg` and the module cache is
/// `go/pkg/mod` under it. Matching `go/pkg/mod` directly finds no entry and
/// falls back to the default location, which is the bug this pins — it would
/// leave a user with a relocated `GOMODCACHE` still unable to run
/// `go mod verify`, while the tests passed on a default machine.
#[test]
fn the_carve_out_follows_a_relocated_tool_root() {
    use cplt::sandbox::{HOME_TOOL_DIRS, ResolvedToolDir};
    let relocated: Vec<ResolvedToolDir> = HOME_TOOL_DIRS
        .iter()
        .filter(|d| d.path == "go/pkg" || d.path == ".cargo/registry")
        .map(|d| ResolvedToolDir {
            path: PathBuf::from(format!("/elsewhere/{}", d.path)),
            target: None,
            dir: d,
        })
        .collect();
    assert_eq!(relocated.len(), 2, "both tool dirs must exist to relocate");
    let profile = generate_profile(
        &SandboxConfig {
            existing_home_tool_dirs: Some(&relocated),
            ..base_profile_options()
        },
        &[],
    );
    for tree in ["/elsewhere/go/pkg/mod", "/elsewhere/\\.cargo/registry"] {
        assert!(
            profile.contains(&format!(
                "(allow file-read* (regex #\"^{tree}/.*/\\.env$\"))"
            )),
            "the carve-out must follow the relocated root to {tree}\n{profile}"
        );
    }
    assert!(
        !profile.contains("(allow file-read* (regex #\"^/Users/test/go/pkg/mod/"),
        "and must not also emit the default location\n{profile}"
    );
}

/// With the deny lifted entirely there is nothing to carve out of, and
/// emitting allows for a rule that is not there would be noise.
#[test]
fn the_dependency_store_carve_out_is_absent_when_env_files_are_allowed() {
    let profile = generate_profile(
        &SandboxConfig {
            allow_env_files: true,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        !profile.contains("go/pkg/mod/.*/\\.env$"),
        "nothing to re-allow when nothing is denied\n{profile}"
    );
}

/// #482: `allow.domains` widens an allowlist that is in force and must never
/// turn one on. Every other `allow.*` key adds a permission without removing
/// one — `allow.read` does not mean "only read this" — so this must not be the
/// key that silently switches a session to fail-closed the first time someone
/// adds a host.
#[test]
fn allow_domains_widens_an_active_allowlist_and_never_activates_one() {
    use cplt::proxy::{DomainPolicy, PolicySpec};
    use std::time::Instant;

    let spec = |default_allowlist: Vec<String>, extra: Vec<String>| PolicySpec {
        blocked_file: None,
        subscription_blocklist: Vec::new(),
        allowed_domains_file: None,
        allowed_domains_initial: Vec::new(),
        default_allowlist,
        extra_allowed_domains: extra,
        cli_private_domains: Vec::new(),
        config_private_domains: Vec::new(),
        repo_private_domains: Vec::new(),
        config_file: None,
        allowed_ports: Vec::new(),
        allow_localhost_ports: Vec::new(),
        allow_localhost_any: false,
    };
    let now = Instant::now();

    // Alone: contents carried, allowlist NOT switched on.
    let policy = DomainPolicy::build(spec(Vec::new(), vec!["cloud.nais.io".into()]), now)
        .expect("valid spec");
    assert!(
        !policy.allowlist_active,
        "adding a domain must not put the session into fail-closed mode"
    );

    // With an allowlist in force: merged in alongside it.
    let policy = DomainPolicy::build(
        spec(vec!["github.com".into()], vec!["cloud.nais.io".into()]),
        now,
    )
    .expect("valid spec");
    assert!(policy.allowlist_active);
    let allowed = policy.allowed_domains(now);
    assert!(
        allowed.contains(&"github.com".to_string())
            && allowed.contains(&"cloud.nais.io".to_string()),
        "both halves must be reachable: {allowed:?}"
    );
}

// ============================================================
// Named repositories (--repo-dir): project-grade roots (#344)
// ============================================================

/// The capability that separates a named root from an `allow.write` grant.
/// A write grant is deliberately non-executable (#319), so a sibling granted
/// that way can be edited but its own build cannot run. Naming it makes it a
/// place to work, which is the whole reason siblings needed a feature rather
/// than a documentation note.
#[test]
fn a_named_root_is_granted_read_write_and_execute() {
    let named = [PathBuf::from("/elsewhere/lib")];
    let profile = generate_profile(
        &SandboxConfig {
            named_roots: &named,
            named_root_git_dirs: &[],
            managed_worktree_root: None,
            worktree_socket: None,
            mcp_socket: None,
            ..base_profile_options()
        },
        &[],
    );
    for rule in [
        "(allow file-read* (subpath \"/elsewhere/lib\"))",
        "(allow file-write* (subpath \"/elsewhere/lib\"))",
        "(allow file-map-executable (subpath \"/elsewhere/lib\"))",
    ] {
        assert!(profile.contains(rule), "missing {rule}\n{profile}");
    }
    // Nothing takes execute back: `process-exec` is profile-wide, and the deny
    // that covers `allow.write` trees must not cover this one.
    assert!(
        !profile.contains("(deny process-exec (subpath \"/elsewhere/lib\"))"),
        "a named root must stay executable\n{profile}"
    );
}

/// #531 broker: the socket grant is one outbound rule on the exact path, and
/// it is absent when no broker runs. Default-off profiles stay byte-identical.
#[test]
fn the_worktree_broker_socket_is_one_exact_outbound_rule_when_set() {
    let socket = PathBuf::from("/Users/test/.cplt-worktrees/.broker/0123456789abcdef/s");
    let profile = |sock: Option<&std::path::Path>| {
        generate_profile(
            &SandboxConfig {
                worktree_socket: sock,
                ..base_profile_options()
            },
            &[],
        )
    };
    let off = profile(None);
    assert!(!off.contains("cplt worktree add"), "{off}");
    assert_eq!(off, profile(None), "deterministic");
    let on = profile(Some(&socket));
    let rule = "(allow network-outbound (remote unix-socket (path-literal \"/Users/test/.cplt-worktrees/.broker/0123456789abcdef/s\")))";
    assert_eq!(on.matches(rule).count(), 1, "{on}");
    assert!(
        !on.contains(
            "network-bind (local unix-socket (path-literal \"/Users/test/.cplt-worktrees/.broker"
        ),
        "outbound only: the sandbox never binds the broker socket\n{on}"
    );
    // The block is the comment, the rule and one blank line. Removing exactly
    // that gives back the off profile.
    let block = format!(
        ";; Managed worktree broker socket (cplt worktree add, #531)\n{rule}\n(deny file-write* (subpath \"{}\"))\n\n",
        socket.parent().unwrap().display()
    );
    assert_eq!(
        on.replace(&block, ""),
        off,
        "the block is the whole difference"
    );
}

/// #824 MCP broker: the same one exact outbound rule, with its directory
/// pinned, and nothing at all without a broker.
#[test]
fn the_mcp_broker_socket_is_one_exact_outbound_rule_when_set() {
    let socket = PathBuf::from("/private/tmp/cplt-pw-0123456789abcdef/m");
    let profile = |sock: Option<&std::path::Path>| {
        generate_profile(
            &SandboxConfig {
                mcp_socket: sock,
                ..base_profile_options()
            },
            &[],
        )
    };
    let off = profile(None);
    assert!(!off.contains("cplt mcp-stdio"), "{off}");
    let on = profile(Some(&socket));
    let block = format!(
        ";; MCP broker socket (cplt mcp-stdio, #824)\n(allow network-outbound (remote unix-socket (path-literal \"{}\")))\n(deny file-write* (subpath \"{}\"))\n\n",
        socket.display(),
        socket.parent().unwrap().display()
    );
    assert_eq!(on.matches(&block).count(), 1, "{on}");
    assert_eq!(
        on.replace(&block, ""),
        off,
        "the block is the whole difference"
    );
}

/// #531: the managed worktree root section, with the `.git` create denies of
/// the #574 re-review, appears only when the root is set.
#[test]
fn the_managed_worktree_root_section_is_emitted_only_when_set() {
    let root = PathBuf::from("/Users/test/.cplt-worktrees/ab");
    let named = [root.clone()];
    let profile = |managed: Option<&std::path::Path>| {
        generate_profile(
            &SandboxConfig {
                named_roots: &named,
                named_root_git_dirs: &[],
                managed_worktree_root: managed,
                worktree_socket: None,
                mcp_socket: None,
                ..base_profile_options()
            },
            &[],
        )
    };
    let off = profile(None);
    assert!(!off.contains("Managed worktree root"), "{off}");
    assert!(!off.contains("file-write-create (regex"), "{off}");
    let on = profile(Some(&root));
    for rule in [
        "(deny file-write-unlink (regex #\"^/Users/test/\\.cplt-worktrees/ab$\"))",
        // Case-blind (#574 review): APFS opens `.GIT` for `.git`.
        "(deny file-write-create (regex #\"^/Users/test/\\.cplt-worktrees/ab/\\.[gG][iI][tT]$\"))",
        "(deny file-write-create (regex #\"^/Users/test/\\.cplt-worktrees/ab/[^/]+/.+/\\.[gG][iI][tT]$\"))",
    ] {
        assert!(on.contains(rule), "missing {rule}\n{on}");
    }
}

/// The protected-path tables are emitted per writable root. A named root that
/// did not join that set would be a repository whose `.git/hooks` the agent
/// could write — and hooks run OUTSIDE the sandbox on the user's next git
/// operation there (#212, one tree over).
#[test]
fn a_named_root_carries_the_protected_paths() {
    let named = [PathBuf::from("/elsewhere/lib")];
    let profile = generate_profile(
        &SandboxConfig {
            named_roots: &named,
            named_root_git_dirs: &[],
            managed_worktree_root: None,
            worktree_socket: None,
            mcp_socket: None,
            ..base_profile_options()
        },
        &[],
    );
    for rule in [
        "(deny file-write* (subpath \"/elsewhere/lib/.git/hooks\"))",
        "(deny file-write* (literal \"/elsewhere/lib/.git/config\"))",
        "(deny file-write* (literal \"/elsewhere/lib/.cplt.toml\"))",
    ] {
        assert!(profile.contains(rule), "missing {rule}\n{profile}");
    }
}

/// SBPL is last-match-wins, so the `allow.write` exec deny is emitted after
/// every allow. An `allow.write` covering the parent of a named root would
/// otherwise silently take back the execute the root exists to have — the same
/// carve-out the project directory has always needed.
#[test]
fn an_allow_write_over_a_named_roots_parent_does_not_take_its_execute_back() {
    let named = [PathBuf::from("/elsewhere/lib")];
    let write = [PathBuf::from("/elsewhere")];
    let profile = generate_profile(
        &SandboxConfig {
            named_roots: &named,
            named_root_git_dirs: &[],
            managed_worktree_root: None,
            worktree_socket: None,
            mcp_socket: None,
            extra_write: &write,
            ..base_profile_options()
        },
        &[],
    );
    let deny = profile
        .find("(deny process-exec (subpath \"/elsewhere\"))")
        .expect("the allow.write tree loses execute");
    let allow = profile
        .find("(allow process-exec (subpath \"/elsewhere/lib\"))")
        .expect("the named root keeps it");
    assert!(
        allow > deny,
        "last match wins, so the carve-out must come after the deny\n{profile}"
    );
}

/// Landlock has no last-match-wins and no sub-denies: the rule either grants
/// execute on the tree or the build does not run. Asserted on the model rather
/// than the kernel so it holds on every host.
#[test]
fn the_landlock_model_grants_a_named_root_the_project_access() {
    let named = [PathBuf::from("/elsewhere/lib")];
    let policy = generate_policy(&SandboxConfig {
        named_roots: &named,
        named_root_git_dirs: &[],
        managed_worktree_root: None,
        worktree_socket: None,
        mcp_socket: None,
        restrict_oauth_bind: false,
        oauth_port_claimed: false,
        ..base_profile_options()
    });
    let rule = policy
        .fs_rules
        .iter()
        .find(|r| r.path == Path::new("/elsewhere/lib"))
        .expect("the named root must have a rule");
    assert!(
        rule.access.read && rule.access.write && rule.access.execute,
        "a named root is project-grade: {:?}",
        rule.access
    );
}

/// A named root that is a linked worktree keeps its objects and refs in the
/// main checkout's gitdir. Granting the tree without it leaves `git status`
/// failing with `not a git repository` — the tree is reachable and the
/// directory that makes it a repository is not.
#[test]
fn a_named_roots_shared_gitdir_is_granted() {
    let named = [PathBuf::from("/elsewhere/lib-wt")];
    let gitdirs = [PathBuf::from("/elsewhere/lib/.git/worktrees/wt")];
    let profile = generate_profile(
        &SandboxConfig {
            named_roots: &named,
            named_root_git_dirs: &gitdirs,
            managed_worktree_root: None,
            worktree_socket: None,
            mcp_socket: None,
            ..base_profile_options()
        },
        &[],
    );
    for rule in [
        "(allow file-read* (subpath \"/elsewhere/lib/.git/worktrees/wt\"))",
        "(allow file-write* (subpath \"/elsewhere/lib/.git/worktrees/wt\"))",
    ] {
        assert!(profile.contains(rule), "missing {rule}\n{profile}");
    }

    let policy = generate_policy(&SandboxConfig {
        named_roots: &named,
        named_root_git_dirs: &gitdirs,
        managed_worktree_root: None,
        worktree_socket: None,
        mcp_socket: None,
        restrict_oauth_bind: false,
        oauth_port_claimed: false,
        ..base_profile_options()
    });
    let rule = policy
        .fs_rules
        .iter()
        .find(|r| r.path == Path::new("/elsewhere/lib/.git/worktrees/wt"))
        .expect("the shared gitdir must have a rule");
    assert!(
        rule.access.read && rule.access.write && !rule.access.execute,
        "read+write, never execute: {:?}",
        rule.access
    );
}

/// A default `SandboxConfig` for tests that only care about one or two fields.
/// Every other test here spells the struct out; new ones need not.
fn base_profile_options() -> SandboxConfig<'static> {
    SandboxConfig {
        project_dir: std::path::Path::new("/projects/app"),
        home_dir: std::path::Path::new("/Users/test"),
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

/// `allow.exec` on macOS: `process-exec` is already granted profile-wide, so
/// the two rights the grant has to add are reading the binary (and its
/// interpreter and libraries) and mapping its pages executable.
#[test]
fn exec_grant_allows_read_and_map_executable() {
    let exec = [std::path::PathBuf::from("/Users/test/.linuxbrew")];
    let p = generate_profile(
        &SandboxConfig {
            extra_exec: &exec,
            ..base_profile_options()
        },
        &[],
    );

    assert!(
        p.contains("(allow file-read* (subpath \"/Users/test/.linuxbrew\"))"),
        "allow.exec must grant read: exec of a dynamically linked binary opens \
         its ELF interpreter and RPATH libraries too\n{p}"
    );
    assert!(
        p.contains("(allow file-map-executable (subpath \"/Users/test/.linuxbrew\"))"),
        "allow.exec must grant file-map-executable\n{p}"
    );
}

/// The write-deny that keeps an `allow.exec` tree read-only must be the LAST
/// word in the profile. SBPL is last-match-wins, so a deny emitted next to its
/// own allow is silently reopened by any later `file-write*` allow covering the
/// same tree — that is the bug #158 left behind, and it is why
/// `emit_exec_write_denies` is called at the very end of `generate_profile`.
///
/// Asserted against every write allow in the profile rather than one known
/// culprit: the point is placement, and a new emitter appended after this call
/// must fail here rather than quietly reopen the tree.
#[test]
fn exec_write_deny_comes_after_every_write_allow() {
    let exec = [std::path::PathBuf::from("/Users/test/.linuxbrew")];
    let p = generate_profile(
        &SandboxConfig {
            extra_exec: &exec,
            extra_write: &[std::path::PathBuf::from("/Users/test/work")],
            scratch_dir: Some(std::path::Path::new("/private/tmp/cplt-scratch")),
            ..base_profile_options()
        },
        &[],
    );

    let deny = p
        .find("(deny file-write* (subpath \"/Users/test/.linuxbrew\"))")
        .expect("allow.exec tree must get a write-deny");
    let last_write_allow = p
        .rfind("(allow file-write*")
        .expect("the profile always has write allows");
    assert!(
        deny > last_write_allow,
        "the allow.exec write-deny must come after EVERY file-write* allow, or \
         last-match-wins reopens the tree for writing (#158)\n{p}"
    );
}

/// #243: `process-exec` is granted profile-wide, so an `allow.write` tree was
/// writable *and* executable — the binary-drop pair `validate_exec_grants`
/// refuses when an `allow.exec` grant creates it the other way round.
/// `HOME_TOOL_DIRS` entries have had the compensating deny for years; user
/// grants never did.
#[test]
fn write_grant_is_not_also_an_exec_grant() {
    let write = [std::path::PathBuf::from("/Users/test/work")];
    let p = generate_profile(
        &SandboxConfig {
            extra_write: &write,
            ..base_profile_options()
        },
        &[],
    );

    assert!(
        p.contains("(deny process-exec (subpath \"/Users/test/work\"))"),
        "an allow.write tree must not stay executable\n{p}"
    );
}

/// Placement, for the same reason `exec_write_deny_comes_after_every_write_allow`
/// asserts it for the other direction: a `(deny process-exec)` emitted next to
/// its own allow is reopened by any later `(allow process-exec)` covering the
/// same tree, and the profile has plenty of those.
#[test]
fn write_exec_deny_comes_after_every_broad_exec_allow() {
    let write = [std::path::PathBuf::from("/Users/test")];
    let p = generate_profile(
        &SandboxConfig {
            extra_write: &write,
            ..base_profile_options()
        },
        &[],
    );

    let deny = p
        .find("(deny process-exec (subpath \"/Users/test\"))")
        .expect("allow.write tree must get an exec-deny");
    // Every exec allow that is not one of the deliberate carve-outs re-issued
    // after the deny.
    let carve_outs = [
        "/Users/test/.gradle/jdks",
        "/Users/test/.konan/dependencies",
        "/Users/test/.bun/install",
        "/Users/test/Library/pnpm/package-manager-store",
        "/Users/test/.local/share/pnpm/package-manager-store",
        // Executable and write-denied: `emit_copilot_pkg_denies`.
        "/Users/test/Library/Caches/copilot/pkg",
    ];
    const PREFIX: &str = "(allow process-exec (subpath \"";
    for (i, _) in p.match_indices(PREFIX) {
        let path = p[i + PREFIX.len()..].split('"').next().unwrap_or_default();
        if carve_outs.contains(&path) {
            continue;
        }
        assert!(
            i < deny,
            "{path} is exec-allowed after the allow.write exec-deny, which \
             last-match-wins reopens the whole granted tree\n{p}"
        );
    }
}

/// The deny must not silently take back an execute right that was already
/// there before the grant. The project dir, the scratch dir and the
/// `EXEC_IN_WRITABLE` trees are write+exec by design; an `allow.write` on a
/// parent must leave them alone.
#[test]
fn write_grant_keeps_the_documented_write_exec_trees() {
    let write = [std::path::PathBuf::from("/Users/test")];
    let p = generate_profile(
        &SandboxConfig {
            project_dir: std::path::Path::new("/Users/test/repos/app"),
            extra_write: &write,
            scratch_dir: Some(std::path::Path::new("/Users/test/.cplt-scratch/x")),
            ..base_profile_options()
        },
        &[],
    );

    let deny = p
        .find("(deny process-exec (subpath \"/Users/test\"))")
        .expect("allow.write tree must get an exec-deny");
    let mut expected = vec![
        "/Users/test/repos/app".to_string(),
        "/Users/test/.cplt-scratch/x".to_string(),
    ];
    expected.extend(
        cplt::sandbox::EXEC_IN_WRITABLE
            .iter()
            .filter(|e| e.macos)
            .map(|e| format!("/Users/test/{}", e.path)),
    );
    for path in expected {
        let line = format!("(allow process-exec (subpath \"{path}\"))");
        let at = p
            .rfind(&line)
            .unwrap_or_else(|| panic!("{path} must keep process-exec\n{p}"));
        assert!(at > deny, "{path} must be re-allowed AFTER the deny\n{p}");
    }
}

/// A carve-out is re-issued only where it actually falls inside a granted tree.
/// An unconditional re-allow at the tail of the profile would override the
/// `/private/tmp` exec deny for a scratch or project dir that lives there.
#[test]
fn write_exec_carve_outs_are_scoped_to_the_granted_tree() {
    let write = [std::path::PathBuf::from("/Users/test/work")];
    let p = generate_profile(
        &SandboxConfig {
            extra_write: &write,
            scratch_dir: Some(std::path::Path::new("/private/tmp/cplt-scratch")),
            ..base_profile_options()
        },
        &[],
    );

    let deny = p
        .find("(deny process-exec (subpath \"/Users/test/work\"))")
        .expect("allow.write tree must get an exec-deny");
    let tail = &p[deny..];
    assert!(
        !tail.contains("(allow process-exec (subpath \"/private/tmp/cplt-scratch\"))"),
        "a scratch dir outside the granted tree must not be re-allowed at the \
         tail, where it would outrank the /private/tmp exec deny\n{p}"
    );
    assert!(
        !tail.contains("(allow process-exec (subpath \"/projects/app\"))"),
        "a project dir outside the granted tree needs no re-allow\n{p}"
    );
}

#[test]
fn profile_denies_sensitive_dirs() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    for dir in &[
        ".ssh",
        ".gnupg",
        ".aws",
        ".azure",
        ".kube",
        ".docker",
        ".nais",
        ".password-store",
        ".config/gcloud",
        ".config/op",
        ".terraform.d",
        // Not a credential dir: nav-pilot's state. It holds the consent record
        // for the sandbox waivers a pakke asks for, and an agent that can write
        // it approves its own waiver for the next launch (navikt/copilot#858).
        ".nav-pilot",
    ] {
        assert!(
            p.contains(&format!(
                "(deny file-read* (subpath \"/Users/test/{dir}\"))"
            )),
            "should deny read to {dir}"
        );
        assert!(
            p.contains(&format!(
                "(deny file-write* (subpath \"/Users/test/{dir}\"))"
            )),
            "should deny write to {dir}"
        );
    }
}

/// nav-pilot's state is write-denied, and the pinned payload it hands cplt
/// stays readable (navikt/copilot#858).
///
/// `~/.nav-pilot/` holds `config.toml`, the pinned agentpakke revisions under
/// `pakker/`, and the record of which sandbox waivers the user approved for a
/// pakke. An agent that can write that record approves its own waiver for the
/// next launch, which is the whole point of asking — so the directory goes in
/// `DENIED_DOTFILES` and the deny outlives a user `allow.write` on `$HOME`.
///
/// The one path that must survive is a Tier 2 launch: nav-pilot passes
/// `--allow-read ~/.nav-pilot/pakker/<owner>-<repo>/<sha>/<client>/<context>`
/// for the payload it is about to run. That is a grant *inside* the directory,
/// which is the supported override — the deny refuses the directory itself.
#[test]
fn nav_pilot_state_is_denied_and_the_pinned_payload_stays_readable() {
    let home = std::path::Path::new("/Users/test");
    let payload = home.join(".nav-pilot/pakker/nais-pilot/abc123/copilot/full");
    let whole_home = home.to_path_buf();
    let granted = [payload.clone()];
    let p = generate_profile(
        &SandboxConfig {
            extra_read: &granted,
            // The case the deny exists for: a user allow.write wide enough to
            // cover ~/.nav-pilot. Last-match-wins would reopen it without the
            // deny being emitted after the allow.
            extra_write: std::slice::from_ref(&whole_home),
            ..base_profile_options()
        },
        &[],
    );

    let allow = p
        .rfind("(allow file-write* (subpath \"/Users/test\"))")
        .expect("the user allow.write must be emitted");
    for verb in ["file-read*", "file-write*"] {
        let line = format!("(deny {verb} (subpath \"/Users/test/.nav-pilot\"))");
        let deny = p
            .find(&line)
            .unwrap_or_else(|| panic!("{line} must be emitted:\n{p}"));
        assert!(
            deny > allow,
            "{line} must come AFTER the user allow.write, or last-match-wins \
             reopens the consent record"
        );
    }

    // The payload the launch is about to run is re-allowed after the deny, as
    // a subtree — read only, and nothing else in ~/.nav-pilot with it.
    let payload_allow = p
        .rfind(&format!(
            "(allow file-read* (subpath \"{}\"))",
            payload.display()
        ))
        .expect("the pinned payload read grant must reach the profile");
    let deny = p
        .find("(deny file-read* (subpath \"/Users/test/.nav-pilot\"))")
        .unwrap();
    assert!(
        payload_allow > deny,
        "the payload re-allow must come after the blanket deny, or a Tier 2 \
         launch cannot read the tree it is about to run"
    );
    assert!(
        !p.contains("/Users/test/.nav-pilot/config.toml")
            && !p.contains("(allow file-write* (subpath \"/Users/test/.nav-pilot"),
        "the grant must not reach beyond the payload it names:\n{p}"
    );
}

#[test]
fn profile_denies_sensitive_files() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    for file in &[".netrc", ".pypirc", ".gem/credentials", ".vault-token"] {
        assert!(
            p.contains(&format!(
                "(deny file-read* (literal \"/Users/test/{file}\"))"
            )),
            "should deny read to {file}"
        );
    }
}

#[test]
fn profile_denies_credential_files_in_tool_dirs() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );

    // These credential files inside allowed tool dirs must be denied
    for file in &[
        ".m2/settings.xml",
        ".m2/settings-security.xml",
        ".gradle/gradle.properties",
        ".cargo/credentials",
        ".cargo/credentials.toml",
        ".npmrc",
    ] {
        assert!(
            p.contains(&format!(
                "(deny file-read* (literal \"/Users/test/{file}\"))"
            )),
            "should deny read to {file}"
        );
        assert!(
            p.contains(&format!(
                "(deny file-write* (literal \"/Users/test/{file}\"))"
            )),
            "should deny write to {file}"
        );
    }

    // Parent dirs must still be allowed (dependency caches)
    assert!(
        p.contains("(allow file-read* (subpath \"/Users/test/.m2\"))"),
        ".m2 dir should still be allowed"
    );
    assert!(
        p.contains("(allow file-read* (subpath \"/Users/test/.gradle\"))"),
        ".gradle dir should still be allowed"
    );
}

#[test]
fn profile_allows_credential_files_when_user_opts_in() {
    use std::path::PathBuf;

    let p = generate_profile(
        &SandboxConfig {
            extra_read: &[
                PathBuf::from("/Users/test/.m2/settings.xml"),
                PathBuf::from("/Users/test/.gradle/gradle.properties"),
                PathBuf::from("/Users/test/.npmrc"),
            ],
            ..base_profile_options()
        },
        &[],
    );

    // The deny should still be present (defense in depth)
    assert!(
        p.contains("(deny file-read* (literal \"/Users/test/.m2/settings.xml\"))"),
        "deny rule should still be emitted"
    );

    // But a re-allow should come AFTER the deny (SBPL last-match-wins)
    let deny_pos = p
        .find("(deny file-read* (literal \"/Users/test/.m2/settings.xml\"))")
        .unwrap();
    let allow_pos = p
        .find("(allow file-read* (literal \"/Users/test/.m2/settings.xml\"))")
        .expect("should have a post-deny re-allow for settings.xml");
    assert!(
        allow_pos > deny_pos,
        "re-allow must come AFTER deny (SBPL last-match-wins)"
    );

    // Same for gradle
    let deny_pos = p
        .find("(deny file-read* (literal \"/Users/test/.gradle/gradle.properties\"))")
        .unwrap();
    let allow_pos = p
        .find("(allow file-read* (literal \"/Users/test/.gradle/gradle.properties\"))")
        .expect("should have a post-deny re-allow for gradle.properties");
    assert!(
        allow_pos > deny_pos,
        "re-allow must come AFTER deny for gradle.properties"
    );

    // Same for npmrc
    let deny_pos = p
        .find("(deny file-read* (literal \"/Users/test/.npmrc\"))")
        .unwrap();
    let allow_pos = p
        .find("(allow file-read* (literal \"/Users/test/.npmrc\"))")
        .expect("should have a post-deny re-allow for .npmrc");
    assert!(
        allow_pos > deny_pos,
        "re-allow must come AFTER deny for .npmrc"
    );

    // Files NOT in extra_read should remain denied without override
    assert!(
        !p.contains("(allow file-read* (literal \"/Users/test/.cargo/credentials\"))"),
        ".cargo/credentials should NOT be re-allowed (not in extra_read)"
    );
}

/// Regression test: allow.read for a file inside a DENIED_DOTFILES directory
/// must produce a targeted re-allow AFTER the subpath deny.
/// Bug: gcloud ADC file blocked despite allow.read approval (SBPL ordering issue).
#[test]
fn profile_extra_read_overrides_denied_dotfile_directory() {
    use std::path::PathBuf;

    let p = generate_profile(
        &SandboxConfig {
            extra_read: &[PathBuf::from(
                "/Users/test/.config/gcloud/application_default_credentials.json",
            )],
            ..base_profile_options()
        },
        &[],
    );

    // The deny for .config/gcloud (DENIED_DOTFILES) should still exist
    assert!(
        p.contains("(deny file-read* (subpath \"/Users/test/.config/gcloud\"))"),
        "deny rule for .config/gcloud should still be emitted"
    );

    // A targeted re-allow must come AFTER the subpath deny (SBPL last-match-wins)
    let deny_pos = p
        .find("(deny file-read* (subpath \"/Users/test/.config/gcloud\"))")
        .unwrap();
    let allow_pos = p
        .rfind("(allow file-read* (subpath \"/Users/test/.config/gcloud/application_default_credentials.json\"))")
        .expect("should have a post-deny re-allow for gcloud ADC file");
    assert!(
        allow_pos > deny_pos,
        "re-allow must come AFTER the subpath deny (SBPL last-match-wins)"
    );
}

#[test]
fn profile_extra_read_overrides_multiple_denied_dotfile_dirs() {
    use std::path::PathBuf;

    let p = generate_profile(
        &SandboxConfig {
            extra_read: &[
                PathBuf::from("/Users/test/.config/gcloud/application_default_credentials.json"),
                PathBuf::from("/Users/test/.aws/credentials"),
            ],
            ..base_profile_options()
        },
        &[],
    );

    // Both denied dotfile dirs should still have their deny rules
    assert!(p.contains("(deny file-read* (subpath \"/Users/test/.config/gcloud\"))"));
    assert!(p.contains("(deny file-read* (subpath \"/Users/test/.aws\"))"));

    // Both should have re-allows AFTER their respective denies
    let gcloud_deny = p
        .find("(deny file-read* (subpath \"/Users/test/.config/gcloud\"))")
        .unwrap();
    let gcloud_allow = p
        .rfind("(allow file-read* (subpath \"/Users/test/.config/gcloud/application_default_credentials.json\"))")
        .expect("gcloud ADC re-allow missing");
    assert!(gcloud_allow > gcloud_deny);

    let aws_deny = p
        .find("(deny file-read* (subpath \"/Users/test/.aws\"))")
        .unwrap();
    let aws_allow = p
        .rfind("(allow file-read* (subpath \"/Users/test/.aws/credentials\"))")
        .expect("aws credentials re-allow missing");
    assert!(aws_allow > aws_deny);
}

#[test]
fn profile_restricts_outbound_tcp() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(deny network-outbound (remote tcp))"),
        "Profile must deny general TCP before port allows"
    );
    assert!(
        p.contains("(allow network-outbound (remote tcp \"*:443\"))"),
        "Profile must allow port 443"
    );
    assert!(
        !p.contains("(allow network-outbound (remote tcp \"*:80\"))"),
        "Profile must NOT allow port 80 by default (HTTPS only)"
    );
    assert!(
        p.contains("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))"),
        "Profile must allow DNS resolution"
    );
    assert!(
        !p.contains("(allow network-outbound (remote unix-socket))"),
        "Profile must NOT allow unix-socket (blocks SSH agent)"
    );
    assert!(
        p.contains("(deny network-outbound (remote ip \"localhost:*\"))"),
        "Profile must block localhost outbound"
    );
    assert!(
        !p.contains("(allow lsopen)"),
        "Profile must NOT allow lsopen by default (requires --allow-browser)"
    );
}

#[test]
fn profile_extra_ports_adds_allows() {
    let p = generate_profile(
        &SandboxConfig {
            extra_ports: &[8080, 3000],
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow network-outbound (remote tcp \"*:8080\"))"),
        "Profile must allow extra port 8080"
    );
    assert!(
        p.contains("(allow network-outbound (remote tcp \"*:3000\"))"),
        "Profile must allow extra port 3000"
    );
    assert!(
        p.contains("(allow network-outbound (remote tcp \"*:443\"))"),
        "Profile must still allow port 443"
    );
}

#[test]
fn profile_allow_browser_enables_lsopen() {
    let p = generate_profile(
        &SandboxConfig {
            allow_browser: true,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow lsopen)"),
        "Profile must allow lsopen when --allow-browser is set"
    );
}

#[test]
fn profile_proxy_port_allows_localhost() {
    let p = generate_profile(
        &SandboxConfig {
            proxy_port: Some(18080),
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow network-outbound (remote tcp \"localhost:18080\"))"),
        "Profile must allow localhost proxy port"
    );
    assert!(
        p.contains("(deny network-outbound (remote ip \"localhost:*\"))"),
        "Profile must still have general localhost deny"
    );
}

#[test]
fn profile_allow_localhost_opens_specific_ports() {
    let p = generate_profile(
        &SandboxConfig {
            localhost_ports: &[3000, 8080],
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow network-outbound (remote ip \"localhost:3000\"))"),
        "Profile must allow localhost:3000"
    );
    assert!(
        p.contains("(allow network-outbound (remote ip \"localhost:8080\"))"),
        "Profile must allow localhost:8080"
    );
    assert!(
        p.contains("(deny network-outbound (remote ip \"localhost:*\"))"),
        "Profile must still deny general localhost"
    );
    // The localhost allows must come AFTER the localhost deny
    let deny_pos = p
        .find("(deny network-outbound (remote ip \"localhost:*\"))")
        .unwrap();
    let allow_pos = p
        .find("(allow network-outbound (remote ip \"localhost:3000\"))")
        .unwrap();
    assert!(
        allow_pos > deny_pos,
        "localhost allows must come after localhost deny for last-match-wins"
    );
}

#[test]
fn profile_deny_rules_come_after_allow_rules() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    let allow_pos = p
        .find("(allow file-read* (subpath \"/projects/app\"))")
        .unwrap();
    let deny_pos = p
        .find("(deny file-read* (subpath \"/Users/test/.ssh\"))")
        .unwrap();
    assert!(
        deny_pos > allow_pos,
        "deny rules must come after allow rules for correct Seatbelt evaluation"
    );
}

#[test]
fn profile_allows_gh_config_read_only() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow file-read* (literal \"/Users/test/.config/gh/hosts.yml\"))"),
        "should allow read to .config/gh/hosts.yml"
    );
    assert!(
        p.contains("(allow file-read* (literal \"/Users/test/.config/gh/config.yml\"))"),
        "should allow read to .config/gh/config.yml"
    );
    assert!(
        !p.contains("(subpath \"/Users/test/.config/gh\")"),
        "should NOT allow subpath access to entire .config/gh directory"
    );
}

#[test]
fn profile_allows_file_map_executable_for_copilot() {
    let agent_dirs = copilot_agent_dirs();
    let p = generate_profile(
        &SandboxConfig {
            agent_dirs: &agent_dirs,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow file-map-executable (subpath \"/Users/test/.copilot\"))"),
        "should allow file-map-executable for native Node.js addons (keytar.node, pty.node)"
    );
}

// ============================================================
// Sensitive project file deny (.env, .pem, .key)
// ============================================================

#[test]
fn profile_denies_env_files_by_default() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains(r#"(deny file-read* (regex #"/\.env$"))"#),
        "should deny read .env files: {p}"
    );
    assert!(
        p.contains(r#"(deny file-write* (regex #"/\.env$"))"#),
        "should deny write .env files: {p}"
    );
    assert!(
        p.contains(r#"(deny file-read* (regex #"/\.env\..*"))"#),
        "should deny read .env.* files: {p}"
    );
    assert!(
        p.contains(r#"(deny file-write* (regex #"/\.env\..*"))"#),
        "should deny write .env.* files: {p}"
    );
    assert!(
        p.contains(r#"(deny file-read* (regex #"/\.pem$"))"#),
        "should deny read .pem files: {p}"
    );
    assert!(
        p.contains(r#"(deny file-write* (regex #"/\.pem$"))"#),
        "should deny write .pem files: {p}"
    );
    assert!(
        p.contains(r#"(deny file-read* (regex #"/\.key$"))"#),
        "should deny read .key files: {p}"
    );
    assert!(
        p.contains(r#"(deny file-write* (regex #"/\.key$"))"#),
        "should deny write .key files: {p}"
    );
}

#[test]
fn profile_allows_env_files_when_flag_set() {
    let p = generate_profile(
        &SandboxConfig {
            allow_env_files: true,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        !p.contains(r#"deny file-read* (regex #"/projects/app/"#),
        "should NOT deny project env files when allow_env_files is true"
    );
}

const KEY_FILE_EXTENSIONS: &[&str] = &["pem", "key", "p12", "pfx", "jks", "p8", "ppk", "keystore"];

#[test]
fn profile_omits_key_file_extension_denies_by_default() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        !p.contains(r"[^/]*\."),
        "key file extension denies must be absent when the key is unset: {p}"
    );
}

#[test]
fn profile_denies_key_files_by_extension_when_enabled() {
    let write = [PathBuf::from("/work/sibling")];
    let read = [PathBuf::from("/data/certs")];
    let p = generate_profile(
        &SandboxConfig {
            extra_write: &write,
            extra_read: &read,
            deny_key_files_by_extension: true,
            strict_macos_reads: false,
            ..base_profile_options()
        },
        &[],
    );
    let project_allow = p
        .find("(allow file-read* (subpath \"/projects/app\"))")
        .unwrap();
    for r in ["/projects/app", "/work/sibling", "/data/certs"] {
        for ext in KEY_FILE_EXTENSIONS {
            let read = format!(r#"(deny file-read* (regex #"^{r}/(.*/)?[^/]*\.{ext}$"))"#);
            let write = format!(r#"(deny file-write* (regex #"^{r}/(.*/)?[^/]*\.{ext}$"))"#);
            let read_at = p
                .find(&read)
                .unwrap_or_else(|| panic!("missing {read}: {p}"));
            let write_at = p
                .find(&write)
                .unwrap_or_else(|| panic!("missing {write}: {p}"));
            assert!(
                read_at > project_allow && write_at > project_allow,
                "{ext} deny must come AFTER project allow for SBPL last-match-wins"
            );
        }
    }
    // Never global: `/etc/ssl/cert.pem` and every other CA bundle must stay
    // readable, or TLS clients fail.
    assert!(
        !p.contains(r#"(regex #"/[^/]*\."#),
        "the extension denies must be scoped to granted trees: {p}"
    );
    // The literal-name patterns stay; the new ones are additive.
    assert!(p.contains(r#"(deny file-read* (regex #"/\.pem$"))"#));
}

/// The granted root is regex source in these denies: an unescaped `.` or `+`
/// would match other paths, or none.
#[test]
fn profile_key_file_extension_denies_escape_the_root() {
    let read = [PathBuf::from("/work/app.v1+x")];
    let p = generate_profile(
        &SandboxConfig {
            extra_read: &read,
            deny_key_files_by_extension: true,
            strict_macos_reads: false,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains(r#"(deny file-read* (regex #"^/work/app\.v1\+x/(.*/)?[^/]*\.pem$"))"#),
        "the root must be regex-escaped: {p}"
    );
    assert!(!p.contains(r"^/work/app.v1+x/"), "no unescaped root: {p}");
}

#[test]
fn profile_key_file_extension_denies_follow_allow_env_files() {
    let p = generate_profile(
        &SandboxConfig {
            deny_key_files_by_extension: true,
            strict_macos_reads: false,
            allow_env_files: true,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        !p.contains(r"[^/]*\."),
        "allow_env_files turns off every sensitive-file pattern, including key files: {p}"
    );
}

#[test]
fn profile_env_deny_comes_after_project_allow() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    let project_allow = p
        .find("(allow file-read* (subpath \"/projects/app\"))")
        .unwrap();
    let project_write_allow = p
        .find("(allow file-write* (subpath \"/projects/app\"))")
        .unwrap();
    let env_deny = p.find(r#"(deny file-read* (regex #"/\.env$"))"#).unwrap();
    let env_write_deny = p.find(r#"(deny file-write* (regex #"/\.env$"))"#).unwrap();
    assert!(
        env_deny > project_allow,
        "env read deny must come AFTER project read allow for SBPL last-match-wins"
    );
    assert!(
        env_write_deny > project_write_allow,
        "env write deny must come AFTER project write allow for SBPL last-match-wins"
    );
}

#[test]
fn profile_env_deny_comes_after_user_allows() {
    let p = generate_profile(
        &SandboxConfig {
            extra_read: &[std::path::PathBuf::from("/projects")],
            extra_write: &[std::path::PathBuf::from("/projects")],
            ..base_profile_options()
        },
        &[],
    );
    let user_read_allow = p
        .find("(allow file-read* (subpath \"/projects\"))")
        .unwrap();
    let user_write_allow = p
        .find("(allow file-write* (subpath \"/projects\"))")
        .unwrap();

    // .env denies must come after user allows
    let env_deny = p.find(r#"(deny file-read* (regex #"/\.env$"))"#).unwrap();
    let env_dot_deny = p
        .find(r#"(deny file-read* (regex #"/\.env\..*"))"#)
        .unwrap();
    assert!(
        env_deny > user_read_allow,
        "env deny must come AFTER user allow for SBPL last-match-wins"
    );
    assert!(
        env_dot_deny > user_read_allow,
        ".env.* deny must come AFTER user allow for SBPL last-match-wins"
    );

    // Git persistence denies must come after user write allows
    let hooks_deny = p
        .find("(deny file-write* (subpath \"/projects/app/.git/hooks\"))")
        .unwrap();
    let git_config_deny = p
        .find("(deny file-write* (literal \"/projects/app/.git/config\"))")
        .unwrap();
    let gitmodules_deny = p
        .find("(deny file-write* (literal \"/projects/app/.gitmodules\"))")
        .unwrap();
    let cplt_toml_deny = p
        .find("(deny file-write* (literal \"/projects/app/.cplt.toml\"))")
        .unwrap();

    assert!(
        hooks_deny > user_write_allow,
        ".git/hooks deny must come AFTER user write allow for SBPL last-match-wins"
    );
    assert!(
        git_config_deny > user_write_allow,
        ".git/config deny must come AFTER user write allow for SBPL last-match-wins"
    );
    assert!(
        gitmodules_deny > user_write_allow,
        ".gitmodules deny must come AFTER user write allow for SBPL last-match-wins"
    );
    assert!(
        cplt_toml_deny > user_write_allow,
        ".cplt.toml deny must come AFTER user write allow for SBPL last-match-wins"
    );
}

/// #212: a granted repo whose real `.git` is NOT `<root>/.git` — a worktree
/// (shared `.git` in the main repo), a bare repo (hooks at `<root>/hooks`), a
/// submodule (gitlink into `.git/modules/<name>`) — is reachable only through
/// the resolved dirs in `extra_git_dirs`. The path-shaped `<root>/.git/...`
/// rules cannot see any of them.
///
/// This is host-independent on purpose: the end-to-end proof lives behind
/// `require_sandbox!`, which never runs on Linux CI, so without this test
/// deleting the whole `extra_git_dirs` loop leaves the suite green.
#[test]
fn profile_denies_resolved_git_dirs_of_granted_repos() {
    let p = generate_profile(
        &SandboxConfig {
            // A granted worktree and a granted bare repo.
            extra_write: &[
                std::path::PathBuf::from("/work/wt"),
                std::path::PathBuf::from("/work/bare.git"),
            ],
            ..base_profile_options()
        },
        // What `discover::git_dir_of` resolves them to: the worktree's shared
        // `.git` lives in the main repo, the bare repo IS its own git dir.
        &[
            std::path::PathBuf::from("/work/main/.git"),
            std::path::PathBuf::from("/work/bare.git"),
        ],
    );

    // The last user write allow in the profile — every deny below must follow
    // it, or SBPL last-match-wins hands the grant back.
    let user_write_allow = p
        .find("(allow file-write* (subpath \"/work/bare.git\"))")
        .expect("granted bare repo must get a user write allow");

    for (label, deny) in [
        // The plain `<root>/.git/...` rules, emitted for every writable root.
        // Same reason this test exists at all: the end-to-end proof is behind
        // `require_sandbox!`, so without these two `writable_roots` could be
        // reduced to the project alone with the host-independent suite green.
        (
            "granted root hooks",
            "(deny file-write* (subpath \"/work/wt/.git/hooks\"))",
        ),
        (
            "granted root config",
            "(deny file-write* (literal \"/work/wt/.git/config\"))",
        ),
        (
            "worktree shared hooks",
            "(deny file-write* (subpath \"/work/main/.git/hooks\"))",
        ),
        (
            "worktree shared config",
            "(deny file-write* (literal \"/work/main/.git/config\"))",
        ),
        (
            "bare repo hooks",
            "(deny file-write* (subpath \"/work/bare.git/hooks\"))",
        ),
        (
            "bare repo config",
            "(deny file-write* (literal \"/work/bare.git/config\"))",
        ),
    ] {
        let at = p
            .find(deny)
            .unwrap_or_else(|| panic!("{label} must be denied — missing {deny}\n{p}"));
        assert!(
            at > user_write_allow,
            "{label} deny must come AFTER the user write allow for SBPL last-match-wins"
        );
    }
}

// ============================================================
// Allow-localhost-any
// ============================================================

#[test]
fn profile_allows_all_localhost_when_flag_set() {
    let p = generate_profile(
        &SandboxConfig {
            allow_localhost_any: true,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        !p.contains("(deny network-outbound (remote ip \"localhost:*\"))"),
        "Profile must NOT deny localhost when allow_localhost_any is set"
    );
    // Without allow_jvm_attach, uses "localhost:*" (works for Node.js, Python, Go)
    assert!(
        p.contains("(allow network-outbound (remote ip \"localhost:*\"))"),
        "Profile must allow localhost outbound (non-JVM mode)"
    );
    assert!(
        !p.contains("(allow network-outbound (remote tcp \"*:*\"))"),
        "Profile must NOT allow all TCP without allow_jvm_attach"
    );
    // Should still have the general TCP deny and port allows
    assert!(
        p.contains("(deny network-outbound (remote tcp))"),
        "Profile must still deny general TCP"
    );
    assert!(
        p.contains("(allow network-outbound (remote tcp \"*:443\"))"),
        "Profile must still allow port 443"
    );
}

#[test]
fn profile_allows_all_tcp_outbound_when_jvm_and_localhost_any() {
    let p = generate_profile(
        &SandboxConfig {
            allow_localhost_any: true,
            allow_jvm_attach: true,
            ..base_profile_options()
        },
        &[],
    );
    // With preferIPv4Stack=true in JAVA_TOOL_OPTIONS, Java uses AF_INET4 and
    // "localhost:*" works. No need for the old "*:*" nuclear option.
    assert!(
        p.contains("(allow network-outbound (remote ip \"localhost:*\"))"),
        "Profile must allow localhost when allow_localhost_any is set"
    );
    assert!(
        !p.contains("(allow network-outbound (remote tcp \"*:*\"))"),
        "Profile must NOT use '*:*' anymore — preferIPv4Stack makes it unnecessary"
    );
    assert!(
        !p.contains("(deny network-outbound (remote ip \"localhost:*\"))"),
        "Profile must NOT deny localhost"
    );
}

// ============================================================
// ~/.copilot/pkg write protection (persistence prevention)
// ============================================================

#[test]
fn profile_denies_write_to_copilot_pkg() {
    let agent_dirs = copilot_agent_dirs();
    let p = generate_profile(
        &SandboxConfig {
            agent_dirs: &agent_dirs,
            ..base_profile_options()
        },
        &[],
    );
    // Must allow write to ~/.copilot (session state, config)
    assert!(
        p.contains("(allow file-write* (subpath \"/Users/test/.copilot\"))"),
        "Profile must allow write to ~/.copilot"
    );
    // Must deny write to ~/.copilot/pkg (native modules — persistence vector)
    assert!(
        p.contains("(deny file-write* (subpath \"/Users/test/.copilot/pkg\"))"),
        "Profile must deny write to ~/.copilot/pkg (prevents persistence via native module replacement)"
    );
    // Deny must come AFTER allow (last-match-wins)
    let allow_pos = p
        .find("(allow file-write* (subpath \"/Users/test/.copilot\"))")
        .unwrap();
    let deny_pos = p
        .find("(deny file-write* (subpath \"/Users/test/.copilot/pkg\"))")
        .unwrap();
    assert!(
        deny_pos > allow_pos,
        "Deny of ~/.copilot/pkg must come after allow of ~/.copilot (last-match-wins)"
    );
}

#[test]
fn home_tool_dirs_has_all_runtime_entries() {
    use cplt::sandbox::HOME_TOOL_DIRS;

    let paths: Vec<&str> = HOME_TOOL_DIRS.iter().map(|d| d.path).collect();

    // Executables: full exec
    for expected in &[
        ".local/bin",
        ".mise",
        ".asdf",
        ".nvm",
        ".pyenv",
        ".cargo/bin",
        ".rustup",
        ".sdkman",
        "Library/Java/JavaVirtualMachines",
        "go/bin",
    ] {
        assert!(
            paths.contains(expected),
            "HOME_TOOL_DIRS missing {expected}"
        );
    }

    // Dependency stores: map_exec only
    for expected in &[
        ".gradle",
        ".m2",
        ".konan",
        ".nuget",
        ".dotnet",
        "go/pkg",
        ".cargo/registry",
        ".cargo/git",
    ] {
        assert!(
            paths.contains(expected),
            "HOME_TOOL_DIRS missing {expected}"
        );
    }

    // Write-only caches
    for expected in &[".yarn", "Library/Caches"] {
        assert!(
            paths.contains(expected),
            "HOME_TOOL_DIRS missing {expected}"
        );
    }

    // pnpm with full exec+write
    assert!(
        paths.contains(&"Library/pnpm"),
        "HOME_TOOL_DIRS missing Library/pnpm"
    );

    // pnpm config dirs are handled by AppDirs, not HOME_TOOL_DIRS
    assert!(
        !paths.contains(&"Library/Preferences/pnpm"),
        "Library/Preferences/pnpm should NOT be in HOME_TOOL_DIRS (handled by AppDirs)"
    );
    assert!(
        !paths.contains(&".config/pnpm"),
        ".config/pnpm should NOT be in HOME_TOOL_DIRS (handled by AppDirs)"
    );
}

#[test]
fn profile_grants_user_java_virtual_machines_read_and_exec() {
    let p = generate_profile(&base_profile_options(), &[]);
    let jvms = "/Users/test/Library/Java/JavaVirtualMachines";
    for op in ["file-read*", "process-exec", "file-map-executable"] {
        let rule = format!("(allow {op} (subpath \"{jvms}\"))");
        assert!(p.contains(&rule), "missing {rule} in profile:\n{p}");
    }
    assert!(
        !p.contains(&format!("(allow file-write* (subpath \"{jvms}\"))")),
        "{jvms} must remain read-only"
    );

    let extra_write = [PathBuf::from("/Users/test/Library")];
    let p_writable = generate_profile(
        &SandboxConfig {
            extra_write: &extra_write,
            ..base_profile_options()
        },
        &[],
    );
    let exec_allow = p_writable
        .rfind(&format!("(allow process-exec (subpath \"{jvms}\"))"))
        .expect("tool dir exec allow must be emitted");
    let exec_deny = p_writable
        .rfind("(deny process-exec (subpath \"/Users/test/Library\"))")
        .expect("allow.write exec deny must be emitted");
    assert!(
        exec_deny > exec_allow,
        "overlapping allow.write must strip process-exec on {jvms} (#243):\n{p_writable}"
    );

    let fake_home = tempfile::tempdir().unwrap();
    let jvms_dir = fake_home
        .path()
        .join("Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home");
    std::fs::create_dir_all(&jvms_dir).unwrap();
    let discovery = cplt::discover::discover_tools(fake_home.path(), &[]);
    assert!(
        discovery
            .existing_home_tool_dirs
            .iter()
            .any(|d| d.dir.path == "Library/Java/JavaVirtualMachines"),
        "discover_tools must record Library/Java/JavaVirtualMachines when present"
    );

    let mut opts = base_profile_options();
    opts.home_dir = fake_home.path();
    opts.existing_home_tool_dirs = Some(&discovery.existing_home_tool_dirs);
    let policy = generate_policy(&opts);
    let expected = fake_home.path().join("Library/Java/JavaVirtualMachines");
    let rule = policy
        .fs_rules
        .iter()
        .find(|r| r.path == expected)
        .unwrap_or_else(|| {
            panic!(
                "missing Landlock rule for {}: {:?}",
                expected.display(),
                policy.fs_rules
            )
        });
    assert!(rule.access.read, "Landlock rule must grant read");
    assert!(rule.access.execute, "Landlock rule must grant execute");
    assert!(!rule.access.write, "Landlock rule must not grant write");
}

// ============================================================
// Environment variable allowlist
// ============================================================

#[test]
fn env_allowlist_includes_essential_vars() {
    use cplt::sandbox::{ENV_ALLOWLIST, ENV_PREFIX_ALLOWLIST};

    // Core system vars
    assert!(ENV_ALLOWLIST.contains(&"HOME"));
    assert!(ENV_ALLOWLIST.contains(&"PATH"));
    assert!(ENV_ALLOWLIST.contains(&"TERM"));
    assert!(ENV_ALLOWLIST.contains(&"SHELL"));
    assert!(ENV_ALLOWLIST.contains(&"USER"));

    // Copilot auth (accepted trade-off)
    assert!(ENV_ALLOWLIST.contains(&"GH_TOKEN"));
    assert!(ENV_ALLOWLIST.contains(&"GITHUB_TOKEN"));
    assert!(ENV_ALLOWLIST.contains(&"COPILOT_GITHUB_TOKEN"));

    // Tool paths
    assert!(ENV_ALLOWLIST.contains(&"JAVA_HOME"));
    assert!(ENV_ALLOWLIST.contains(&"GOPATH"));
    assert!(ENV_ALLOWLIST.contains(&"CARGO_HOME"));

    // Go build flags from the user's shell, e.g. -buildvcs=false (#617)
    assert!(ENV_ALLOWLIST.contains(&"GOFLAGS"));

    // Java/Maven build options (consistent with NODE_OPTIONS)
    assert!(ENV_ALLOWLIST.contains(&"MAVEN_OPTS"));
    assert!(ENV_ALLOWLIST.contains(&"JAVA_TOOL_OPTIONS"));

    // Prefixes
    assert!(ENV_PREFIX_ALLOWLIST.contains(&"LC_"));
    assert!(ENV_PREFIX_ALLOWLIST.contains(&"COPILOT_"));
    assert!(ENV_PREFIX_ALLOWLIST.contains(&"MISE_"));
    assert!(ENV_PREFIX_ALLOWLIST.contains(&"OTEL_"));
}

#[test]
fn env_allowlist_excludes_dangerous_vars() {
    use cplt::sandbox::{ENV_ALLOWLIST, ENV_PREFIX_ALLOWLIST};

    // Cloud credentials
    assert!(!ENV_ALLOWLIST.contains(&"AWS_SECRET_ACCESS_KEY"));
    assert!(!ENV_ALLOWLIST.contains(&"AWS_ACCESS_KEY_ID"));
    assert!(!ENV_ALLOWLIST.contains(&"AWS_SESSION_TOKEN"));
    assert!(!ENV_ALLOWLIST.contains(&"AZURE_CLIENT_SECRET"));
    assert!(!ENV_ALLOWLIST.contains(&"GOOGLE_APPLICATION_CREDENTIALS"));

    // Package registry tokens
    assert!(!ENV_ALLOWLIST.contains(&"NPM_TOKEN"));
    assert!(!ENV_ALLOWLIST.contains(&"NODE_AUTH_TOKEN"));
    assert!(!ENV_ALLOWLIST.contains(&"PYPI_TOKEN"));

    // Database / service credentials
    assert!(!ENV_ALLOWLIST.contains(&"DATABASE_URL"));
    assert!(!ENV_ALLOWLIST.contains(&"VAULT_TOKEN"));
    assert!(!ENV_ALLOWLIST.contains(&"CONSUL_HTTP_TOKEN"));

    // SSH agent
    assert!(!ENV_ALLOWLIST.contains(&"SSH_AUTH_SOCK"));
    assert!(!ENV_ALLOWLIST.contains(&"SSH_AGENT_PID"));

    // No dangerous prefixes
    assert!(!ENV_PREFIX_ALLOWLIST.contains(&"AWS_"));
    assert!(!ENV_PREFIX_ALLOWLIST.contains(&"AZURE_"));
    assert!(!ENV_PREFIX_ALLOWLIST.contains(&"VAULT_"));
}

#[test]
fn env_allowlist_includes_new_runtime_vars() {
    use cplt::sandbox::{ENV_ALLOWLIST, ENV_PREFIX_ALLOWLIST};

    // Python
    assert!(ENV_ALLOWLIST.contains(&"PYENV_ROOT"));
    assert!(ENV_ALLOWLIST.contains(&"PYTHONDONTWRITEBYTECODE"));
    assert!(ENV_ALLOWLIST.contains(&"VIRTUAL_ENV"));

    // pnpm
    assert!(ENV_ALLOWLIST.contains(&"PNPM_HOME"));
    assert!(ENV_ALLOWLIST.contains(&"NPM_CONFIG_USERCONFIG"));

    // .NET / dotnet CLI
    assert!(ENV_ALLOWLIST.contains(&"DOTNET_CLI_HOME"));
    assert!(ENV_ALLOWLIST.contains(&"DOTNET_ROOT"));

    // Prefixes
    assert!(ENV_PREFIX_ALLOWLIST.contains(&"PYENV_"));
    assert!(ENV_PREFIX_ALLOWLIST.contains(&"YARN_"));
    assert!(ENV_PREFIX_ALLOWLIST.contains(&"COREPACK_"));
    assert!(ENV_PREFIX_ALLOWLIST.contains(&"FNM_"));
}

#[test]
fn env_allowlist_includes_terminal_multiplexers() {
    use cplt::sandbox::ENV_ALLOWLIST;

    // tmux — without TMUX set, Node.js/ink sends bare OSC 10/11 color queries
    // that tmux intercepts but can't deliver back, causing a visible hang.
    assert!(ENV_ALLOWLIST.contains(&"TMUX"));
    assert!(ENV_ALLOWLIST.contains(&"TMUX_PANE"));

    // GNU screen
    assert!(ENV_ALLOWLIST.contains(&"STY"));

    // Zellij
    assert!(ENV_ALLOWLIST.contains(&"ZELLIJ"));
    assert!(ENV_ALLOWLIST.contains(&"ZELLIJ_SESSION_NAME"));

    // Terminal emulator identification
    assert!(ENV_ALLOWLIST.contains(&"VTE_VERSION"));
    assert!(ENV_ALLOWLIST.contains(&"KITTY_WINDOW_ID"));
    assert!(ENV_ALLOWLIST.contains(&"WEZTERM_PANE"));
    assert!(ENV_ALLOWLIST.contains(&"GHOSTTY_RESOURCES_DIR"));

    // OSC 8 hyperlink support
    assert!(ENV_ALLOWLIST.contains(&"FORCE_HYPERLINK"));
}

// ============================================================
// Deny exec from temp directories (write-then-exec prevention)
// ============================================================

#[test]
fn profile_denies_exec_from_tmp() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    // Must allow read+write to /tmp (needed for temp files)
    assert!(
        p.contains("(allow file-write* (subpath \"/private/tmp\"))"),
        "Profile must allow write to /tmp"
    );
    // Must deny direct execution from /tmp
    assert!(
        p.contains("(deny process-exec (subpath \"/private/tmp\"))"),
        "Profile must deny process-exec from /tmp"
    );
    assert!(
        p.contains("(deny file-map-executable (subpath \"/private/tmp\"))"),
        "Profile must deny file-map-executable from /tmp"
    );
    // Must deny direct execution from /var/folders
    assert!(
        p.contains("(deny process-exec (subpath \"/private/var/folders\"))"),
        "Profile must deny process-exec from /var/folders"
    );
    assert!(
        p.contains("(deny file-map-executable (subpath \"/private/var/folders\"))"),
        "Profile must deny file-map-executable from /var/folders"
    );
    // Must NOT contain JVM Attach API socket rules by default (opt-in via --allow-jvm-attach)
    assert!(
        !p.contains(".java_pid"),
        "Default profile must NOT contain .java_pid socket rules — JVM attach is opt-in"
    );
    // Must NOT contain MSBuild worker-node socket rules by default (opt-in via --allow-msbuild)
    assert!(
        !p.contains("MSBuild[0-9]+$"),
        "Default profile must NOT contain MSBuild worker-node socket rules — MSBuild is opt-in"
    );
}

#[test]
fn profile_allows_jvm_attach_when_flag_set() {
    let p = generate_profile(
        &SandboxConfig {
            allow_jvm_attach: true,
            ..base_profile_options()
        },
        &[],
    );
    // Must allow unix socket bind+inbound+connect for JVM Attach API (.java_pid*)
    // Three operations needed: bind (create socket), inbound (accept), outbound (connect)
    // Two paths: /tmp (legacy) and /var/folders (macOS confstr temp dir)
    assert!(
        p.contains(
            r#"(allow network-bind (local unix-socket (regex #"^/private/tmp/\.java_pid")))"#
        ),
        "Profile must allow unix socket bind for JVM Attach API in /tmp"
    );
    assert!(
        p.contains(
            r#"(allow network-inbound (local unix-socket (regex #"^/private/tmp/\.java_pid")))"#
        ),
        "Profile must allow unix socket inbound for JVM Attach API in /tmp"
    );
    assert!(
        p.contains(
            r#"(allow network-outbound (remote unix-socket (regex #"^/private/tmp/\.java_pid")))"#
        ),
        "Profile must allow unix socket connect for JVM Attach API in /tmp"
    );
    assert!(
        p.contains(
            r#"(allow network-bind (local unix-socket (regex #"^/private/var/folders/.+/T/\.java_pid")))"#
        ),
        "Profile must allow unix socket bind for JVM Attach API in /var/folders"
    );
    assert!(
        p.contains(
            r#"(allow network-inbound (local unix-socket (regex #"^/private/var/folders/.+/T/\.java_pid")))"#
        ),
        "Profile must allow unix socket inbound for JVM Attach API in /var/folders"
    );
    assert!(
        p.contains(
            r#"(allow network-outbound (remote unix-socket (regex #"^/private/var/folders/.+/T/\.java_pid")))"#
        ),
        "Profile must allow unix socket connect for JVM Attach API in /var/folders"
    );
    // Must NOT have broad subpath unix socket rules (would expose SSH agent)
    assert!(
        !p.contains("unix-socket (subpath \"/private/tmp\")"),
        "Profile must NOT have broad subpath unix-socket rule — exposes SSH_AUTH_SOCK"
    );
}

#[test]
fn profile_allows_msbuild_when_flag_set() {
    let p = generate_profile(
        &SandboxConfig {
            allow_msbuild: true,
            ..base_profile_options()
        },
        &[],
    );
    // Must allow unix socket bind+inbound+connect for the MSBuild worker-node
    // pipe (MSBuild<pid>). Three operations needed: bind (worker node creates
    // socket), inbound (worker node accepts), outbound (client connects).
    assert!(
        p.contains(
            r#"(allow network-bind (local unix-socket (regex #"^/private/tmp/MSBuild[0-9]+$")))"#
        ),
        "Profile must allow unix socket bind for MSBuild worker-node IPC"
    );
    assert!(
        p.contains(
            r#"(allow network-inbound (local unix-socket (regex #"^/private/tmp/MSBuild[0-9]+$")))"#
        ),
        "Profile must allow unix socket inbound for MSBuild worker-node IPC"
    );
    assert!(
        p.contains(
            r#"(allow network-outbound (remote unix-socket (regex #"^/private/tmp/MSBuild[0-9]+$")))"#
        ),
        "Profile must allow unix socket connect for MSBuild worker-node IPC"
    );
    // Must NOT have broad subpath unix socket rules (would expose SSH agent)
    assert!(
        !p.contains("unix-socket (subpath \"/private/tmp\")"),
        "Profile must NOT have broad subpath unix-socket rule — exposes SSH_AUTH_SOCK"
    );
    // Must NOT enable JVM attach as a side effect
    assert!(
        !p.contains(".java_pid"),
        "allow_msbuild must NOT also enable JVM Attach API socket rules"
    );
}

// ============================================================
// TCP bind uses localhost (SBPL limitation: cannot restrict to loopback only)
// ============================================================

#[test]
fn profile_allows_localhost_tcp_bind() {
    let p = generate_profile(
        &SandboxConfig {
            project_dir: std::path::Path::new("/tmp/proj"),
            ..base_profile_options()
        },
        &[],
    );
    // We use "*:*" instead of "localhost:*" because Java NIO uses IPv6 sockets
    // with IPv4-mapped addresses (::ffff:127.0.0.1) which "localhost" doesn't match.
    assert!(
        p.contains(r#"(allow network-bind (local ip "*:*"))"#),
        "Profile must allow bind on all local addresses (for Java IPv4-mapped)"
    );
    assert!(
        p.contains(r#"(allow network-inbound (local ip "*:*"))"#),
        "Profile must allow inbound on all local addresses (for Java IPv4-mapped)"
    );
    assert!(
        !p.contains(r#"(deny network-bind (local ip "*:62471"))"#),
        "without broker OAuth the callback port stays bindable (OpenCode v2 may pick it)"
    );
}

#[test]
fn profile_denies_oauth_callback_port_bind_after_allow_and_with_localhost_any() {
    let ports = [cplt::sandbox::OAUTH_CALLBACK_PORT];
    let p = generate_profile(
        &SandboxConfig {
            project_dir: std::path::Path::new("/tmp/proj"),
            allow_localhost_any: true,
            localhost_ports: &ports,
            restrict_oauth_bind: true,
            ..base_profile_options()
        },
        &[],
    );
    let allow_pos = p
        .find(r#"(allow network-bind (local ip "*:*"))"#)
        .expect("allow network-bind missing");
    let deny_pos = p
        .find(r#"(deny network-bind (local ip "*:62471"))"#)
        .expect("deny network-bind for OAuth port missing");
    assert!(
        deny_pos > allow_pos,
        "SBPL uses last-match-wins: deny must follow allow"
    );
}

#[test]
fn landlock_policy_leaves_bind_unrestricted_without_broker_oauth() {
    let ports = [3000, cplt::sandbox::OAUTH_CALLBACK_PORT];
    let policy = generate_policy(&SandboxConfig {
        project_dir: std::path::Path::new("/tmp/proj"),
        localhost_ports: &ports,
        restrict_oauth_bind: false,
        oauth_port_claimed: false,
        ..base_profile_options()
    });
    assert!(
        !policy.restrict_net_bind,
        "without broker OAuth, Landlock must not handle BindTcp"
    );
    assert!(
        policy.bind_rules.is_empty(),
        "without broker OAuth, bind_rules must stay empty"
    );
    let desc = cplt::sandbox::describe_policy(&policy);
    assert!(
        desc.contains("## Network (TCP bind)\n  UNRESTRICTED"),
        "{desc}"
    );
}

#[test]
fn landlock_policy_restricts_bind_and_excludes_oauth_callback_port() {
    let ports = [3000, cplt::sandbox::OAUTH_CALLBACK_PORT];
    let policy = generate_policy(&SandboxConfig {
        project_dir: std::path::Path::new("/tmp/proj"),
        allow_localhost_any: true,
        localhost_ports: &ports,
        restrict_oauth_bind: true,
        oauth_port_claimed: true,
        ..base_profile_options()
    });
    assert!(policy.restrict_net_bind);
    assert_eq!(
        policy.bind_rules.iter().map(|r| r.port).collect::<Vec<_>>(),
        vec![0, 3000],
        "broker OAuth must restrict bind to port 0 + localhost_ports, never OAUTH_CALLBACK_PORT"
    );
    let desc = cplt::sandbox::describe_policy(&policy);
    assert!(desc.contains("Network (TCP bind"), "{desc}");
    assert!(desc.contains("62471"), "{desc}");
    assert!(desc.contains("ABI < v4"), "{desc}");
}

// ============================================================
// Cross-platform parity: config options must affect both backends
// ============================================================

#[test]
fn allow_localhost_any_affects_both_backends() {
    // macOS: allow_localhost_any should produce unrestricted localhost rules
    let p = generate_profile(
        &SandboxConfig {
            project_dir: std::path::Path::new("/tmp/proj"),
            allow_localhost_any: true,
            ..base_profile_options()
        },
        &[],
    );
    // macOS SBPL should allow all localhost ports.
    // #126 Tier 2: dropped the always-true `|| p.contains("network-outbound")`
    // disjunct (every profile contains that substring) so this now actually
    // asserts the unrestricted localhost outbound rule is present.
    assert!(
        p.contains(r#"(allow network-outbound (remote ip "localhost:*"))"#),
        "macOS profile should have unrestricted localhost outbound when allow_localhost_any=true"
    );

    // Linux: allow_localhost_any should disable net_connect restriction
    let landlock_policy = generate_policy(&SandboxConfig {
        project_dir: std::path::Path::new("/tmp/proj"),
        home_dir: std::path::Path::new("/fake/test"),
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
        allow_localhost_any: true,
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
        use_bubblewrap: None,
        allow_git_config_write: true,
        keychain_substitute: None,
    });
    assert!(
        !landlock_policy.restrict_net_connect,
        "Linux Landlock should disable ConnectTcp restriction when allow_localhost_any=true"
    );
}

/// Verify that config options affecting network/filesystem behavior
/// are consistently applied to both macOS SBPL and Linux Landlock backends.
/// Platform-specific options are documented but not required to be cross-platform.
#[test]
fn config_options_parity_across_backends() {
    use std::path::{Path, PathBuf};

    let project = Path::new("/tmp/proj");
    let home = Path::new("/fake/test");
    let extra_read = vec![PathBuf::from("/extra/read")];
    let extra_write = vec![PathBuf::from("/extra/write")];
    let ports = vec![8443u16];
    let lh_ports = vec![3000u16];
    let scratch = PathBuf::from("/tmp/scratch");

    let config = SandboxConfig {
        project_dir: project,
        home_dir: home,
        extra_read: &extra_read,
        extra_write: &extra_write,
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
        extra_ports: &ports,
        localhost_ports: &lh_ports,
        proxy_port: Some(9090),
        proxy_forced: false,
        allow_env_files: false,
        allow_localhost_any: false,
        scratch_dir: Some(&scratch),
        playwright_socket_dir: None,
        allow_tmp_exec: true,
        copilot_install_dir: None,
        copilot_cache_env: &cplt::sandbox::no_cache_env,
        java_home: None,
        dotnet_root: None,
        git_hooks_path: None,
        repo_hooks_dirs: &[],
        repo_hooks_unreadable: &[],
        git_common_dir: None,
        root_agents_md: None,
        allow_gpg_signing: true,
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
        allow_jvm_attach: true,
        allow_msbuild: false,
        allow_docker: false,
        allow_rootless_docker: false,
        electron_app_dir: None,
        agent: cplt::agent::Agent::Copilot,
        agent_dirs: &[],
        allow_cache_exec: &[],
        allow_cache_exec_any: false,
        allow_browser: false,
        use_bubblewrap: None,
        allow_git_config_write: true,
        keychain_substitute: None,
    };

    // ── Landlock policy ──
    let ll = generate_policy(&config);

    // extra_ports → ConnectTcp net rules
    assert!(
        ll.net_rules.iter().any(|r| r.port == 8443),
        "Landlock: extra_ports should add ConnectTcp rule"
    );
    // localhost_ports → ConnectTcp net rules
    assert!(
        ll.net_rules.iter().any(|r| r.port == 3000),
        "Landlock: localhost_ports should add ConnectTcp rule"
    );
    // proxy_port → ConnectTcp net rules
    assert!(
        ll.net_rules.iter().any(|r| r.port == 9090),
        "Landlock: proxy_port should add ConnectTcp rule"
    );
    // extra_read → FsRule with read access
    assert!(
        ll.fs_rules
            .iter()
            .any(|r| r.path == Path::new("/extra/read") && r.access.read),
        "Landlock: extra_read should create read FsRule"
    );
    // extra_write → FsRule with write access
    assert!(
        ll.fs_rules
            .iter()
            .any(|r| r.path == Path::new("/extra/write") && r.access.write),
        "Landlock: extra_write should create write FsRule"
    );
    // scratch_dir → FsRule with write + execute
    assert!(
        ll.fs_rules
            .iter()
            .any(|r| r.path == scratch && r.access.write && r.access.execute),
        "Landlock: scratch_dir should have write+execute"
    );
    // allow_tmp_exec → /tmp gets execute
    assert!(
        ll.fs_rules
            .iter()
            .any(|r| r.path == Path::new("/tmp") && r.access.execute),
        "Landlock: allow_tmp_exec should grant /tmp execute"
    );
    // restrict_net_connect is true by default
    assert!(
        ll.restrict_net_connect,
        "Landlock: default should restrict net connect"
    );

    // ── macOS SBPL profile ──
    let profile = generate_profile(
        &SandboxConfig {
            // Same project/home as the Landlock half above: this test asserts
            // the two backends see one config, so they must not drift apart.
            project_dir: project,
            home_dir: home,
            extra_read: &extra_read,
            extra_write: &extra_write,
            extra_ports: &ports,
            localhost_ports: &lh_ports,
            proxy_port: Some(9090),
            scratch_dir: Some(&scratch),
            allow_tmp_exec: true,
            allow_gpg_signing: true,
            allow_jvm_attach: true,
            ..base_profile_options()
        },
        &[],
    );

    // extra_ports → SBPL port allow
    assert!(
        profile.contains("8443"),
        "SBPL: extra_ports should appear in profile"
    );
    // localhost_ports → SBPL localhost allow
    assert!(
        profile.contains("localhost:3000"),
        "SBPL: localhost_ports should create outbound rule"
    );
    // proxy_port → SBPL proxy allow
    assert!(
        profile.contains("localhost:9090"),
        "SBPL: proxy_port should create outbound rule"
    );
    // extra_read → SBPL file-read allow
    assert!(
        profile.contains("/extra/read"),
        "SBPL: extra_read should appear in profile"
    );
    // extra_write → SBPL file-write allow
    assert!(
        profile.contains("/extra/write"),
        "SBPL: extra_write should appear in profile"
    );
    // scratch_dir → SBPL allows
    assert!(
        profile.contains("/tmp/scratch"),
        "SBPL: scratch_dir should appear in profile"
    );
    // allow_gpg_signing → SBPL gnupg rules
    assert!(
        profile.contains(".gnupg"),
        "SBPL: allow_gpg_signing should add gnupg rules"
    );
    // allow_jvm_attach → SBPL java_pid pattern
    assert!(
        profile.contains("java_pid"),
        "SBPL: allow_jvm_attach should add JVM socket rule"
    );
}

// ============================================================
// Deny git persistence vectors (.git/hooks, .git/config, .gitmodules)
// ============================================================

#[test]
fn profile_denies_git_persistence_vectors() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    // Must deny writes to .git/hooks (post-checkout etc. run outside sandbox)
    assert!(
        p.contains("(deny file-write* (subpath \"/projects/app/.git/hooks\"))"),
        "Profile must deny write to .git/hooks"
    );
    // Must deny writes to .git/config (hooksPath redirect, URL hijacking)
    assert!(
        p.contains("(deny file-write* (literal \"/projects/app/.git/config\"))"),
        "Profile must deny write to .git/config"
    );
    // Must deny writes to .gitmodules (supply chain via submodule URLs)
    assert!(
        p.contains("(deny file-write* (literal \"/projects/app/.gitmodules\"))"),
        "Profile must deny write to .gitmodules"
    );
    // Git persistence denies must come after project allow (more specific wins)
    let allow_pos = p
        .find("(allow file-write* (subpath \"/projects/app\"))")
        .unwrap();
    let hooks_pos = p
        .find("(deny file-write* (subpath \"/projects/app/.git/hooks\"))")
        .unwrap();
    assert!(
        hooks_pos > allow_pos,
        "Git hooks deny must come after project allow"
    );
}

#[test]
fn profile_denies_write_to_cplt_toml() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(deny file-write* (literal \"/projects/app/.cplt.toml\"))"),
        "Profile must deny write to .cplt.toml to prevent agent tampering"
    );
}

// ============================================================
// HomeToolDir permissions in profile
// ============================================================

/// Helper to generate a default profile for permission tests.
/// Copilot's real config dirs — `~/.copilot` is an ordinary `AgentDir` now, so
/// a profile built without them has no `~/.copilot` rules at all.
fn copilot_agent_dirs() -> Vec<cplt::agent::AgentDir> {
    cplt::agent::Agent::Copilot.config_dirs(std::path::Path::new("/Users/test"))
}

fn default_profile() -> String {
    generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    )
}

#[test]
fn profile_library_caches_no_exec() {
    let p = default_profile();
    assert!(
        p.contains("(allow file-read* (subpath \"/Users/test/Library/Caches\"))"),
        "Library/Caches should have file-read*"
    );
    assert!(
        p.contains("(allow file-write* (subpath \"/Users/test/Library/Caches\"))"),
        "Library/Caches should have file-write*"
    );
    assert!(
        !p.contains("(allow process-exec (subpath \"/Users/test/Library/Caches\"))"),
        "Library/Caches must NOT have process-exec allow"
    );
    assert!(
        !p.contains("(allow file-map-executable (subpath \"/Users/test/Library/Caches\"))"),
        "Library/Caches must NOT have file-map-executable allow"
    );
    // Explicit denies must be present (blanket process-exec allow means absence of allow is not enough)
    assert!(
        p.contains("(deny process-exec (subpath \"/Users/test/Library/Caches\"))"),
        "Library/Caches must have explicit process-exec DENY"
    );
    assert!(
        p.contains("(deny file-map-executable (subpath \"/Users/test/Library/Caches\"))"),
        "Library/Caches must have explicit file-map-executable DENY"
    );
}

#[test]
fn profile_denies_non_dev_cache_dirs() {
    let p = default_profile();
    // Browser and system app caches must be denied
    assert!(
        p.contains(r#"(deny file-read* (regex #"^/Users/test/Library/Caches/com\.apple\."))"#),
        "Profile must deny com.apple.* caches"
    );
    assert!(
        p.contains(r#"(deny file-read* (regex #"^/Users/test/Library/Caches/com\.google\."))"#),
        "Profile must deny com.google.* caches"
    );
    assert!(
        p.contains(r#"(deny file-read* (regex #"^/Users/test/Library/Caches/org\.mozilla\."))"#),
        "Profile must deny org.mozilla.* caches"
    );
    assert!(
        p.contains(r#"(deny file-read* (regex #"^/Users/test/Library/Caches/Firefox"))"#),
        "Profile must deny Firefox caches"
    );
    // Xcode dev tools must be re-allowed
    assert!(
        p.contains(r#"(allow file-read* (regex #"^/Users/test/Library/Caches/com\.apple\.dt\."))"#),
        "Profile must re-allow Xcode dev tool caches"
    );
    // Xcode re-allow must come AFTER the com.apple. deny
    let deny_pos = p
        .find(r#"(deny file-read* (regex #"^/Users/test/Library/Caches/com\.apple\."))"#)
        .expect("com.apple deny must exist");
    let allow_pos = p
        .find(r#"(allow file-read* (regex #"^/Users/test/Library/Caches/com\.apple\.dt\."))"#)
        .expect("Xcode re-allow must exist");
    assert!(
        allow_pos > deny_pos,
        "Xcode re-allow must come AFTER com.apple deny (last-match-wins)"
    );
}

/// #552: the home path is escaped in the `Library/Caches` regexes, so the `.`
/// in `first.last` cannot match `firstXlast`.
#[test]
fn profile_cache_regexes_escape_home() {
    let p = generate_profile(
        &SandboxConfig {
            home_dir: Path::new("/Users/first.last"),
            ..base_profile_options()
        },
        &[],
    );
    for rule in [
        r#"(deny file-read* (regex #"^/Users/first\.last/Library/Caches/com\.google\."))"#,
        r#"(deny file-write* (regex #"^/Users/first\.last/Library/Caches/com\.google\."))"#,
        r#"(allow file-read* (regex #"^/Users/first\.last/Library/Caches/com\.apple\.dt\."))"#,
        r#"(allow file-write* (regex #"^/Users/first\.last/Library/Caches/com\.apple\.dt\."))"#,
    ] {
        assert!(p.contains(rule), "missing escaped rule: {rule}");
    }
    assert!(
        !p.contains("regex #\"^/Users/first.last/"),
        "home path interpolated into a regex unescaped"
    );
}

#[test]
fn profile_cargo_has_exec() {
    let p = default_profile();
    assert!(
        p.contains("(allow process-exec (subpath \"/Users/test/.cargo/bin\"))"),
        ".cargo/bin should have process-exec for cargo, rustc, etc."
    );
    assert!(
        p.contains("(allow file-map-executable (subpath \"/Users/test/.cargo/bin\"))"),
        ".cargo/bin should have file-map-executable"
    );
    assert!(
        p.contains("(allow file-map-executable (subpath \"/Users/test/.cargo/registry\"))"),
        ".cargo/registry should have file-map-executable for proc-macro dylibs"
    );
    assert!(
        p.contains("(allow file-write* (subpath \"/Users/test/.cargo/registry\"))"),
        ".cargo/registry should be writable for cargo build"
    );
    assert!(
        p.contains("(allow file-write* (subpath \"/Users/test/.cargo/git\"))"),
        ".cargo/git should be writable for git deps"
    );
    // .cargo/bin must NOT be writable (persistence attack prevention)
    assert!(
        !p.contains("(allow file-write* (subpath \"/Users/test/.cargo/bin\"))"),
        ".cargo/bin must not be writable — prevents trojan persistence"
    );
}

// ============================================================
// PATH-resolved bin and shim directories (#238)
// ============================================================

/// The dirs a trojan binary would be dropped into, and the exact SBPL rule
/// that must deny writes to each. A binary left in one of these is what the
/// user's next *unsandboxed* `git`/`node`/`python` resolves through PATH.
const PATH_BIN_DENY_RULES: &[(&str, &str)] = &[
    (
        "~/.bun/bin",
        r#"(deny file-write* (subpath "/Users/test/.bun/bin"))"#,
    ),
    (
        "~/.deno/bin",
        r#"(deny file-write* (subpath "/Users/test/.deno/bin"))"#,
    ),
    (
        "$PNPM_HOME (macOS default)",
        r#"(deny file-write* (subpath "/Users/test/Library/pnpm"))"#,
    ),
    (
        "$PNPM_HOME (XDG default)",
        r#"(deny file-write* (subpath "/Users/test/.local/share/pnpm"))"#,
    ),
    (
        "mise shims/",
        r#"(deny file-write* (subpath "/Users/test/.local/share/mise/shims"))"#,
    ),
    (
        "mise installs/",
        r#"(deny file-write* (subpath "/Users/test/.local/share/mise/installs"))"#,
    ),
];

#[test]
fn profile_denies_write_on_path_resolved_bin_dirs() {
    let p = default_profile();
    for (name, rule) in PATH_BIN_DENY_RULES {
        assert!(
            p.contains(rule),
            "{name} must be write-denied — a binary dropped there runs unsandboxed on the user's next PATH lookup.\nMissing rule: {rule}"
        );
    }
}

/// mise only creates `installs/<tool>/<version>/bin` for tools that ship a
/// `bin`. Everything else lands flat at `installs/<tool>/<version>/<name>`, and
/// in non-shim mode mise puts *that* directory on PATH — so it is a drop point
/// too. Counted on a real machine: 55 of 207 installed version directories had
/// a `bin/`.
///
/// This is the test the earlier `installs/*/bin` rule failed. Asserting on a
/// `bin` path would have passed under both rules and proved nothing.
#[test]
fn mise_flat_layout_tool_dirs_are_write_denied() {
    let p = default_profile();
    let deny = r#"(deny file-write* (subpath "/Users/test/.local/share/mise/installs"))"#;
    assert!(
        p.contains(deny),
        "the whole installs/ tree must be denied — a `bin`-anchored rule leaves \
         installs/actionlint/1.7.12/actionlint writable, and mise puts that \
         directory on PATH"
    );
    // The narrow rule this replaced. Present means the widening was reverted.
    assert!(
        !p.contains("/bin($|/)"),
        "the bin-anchored mise regex must be gone — it covered a minority of tools"
    );
}

#[test]
fn path_bin_denies_come_after_every_allow_they_narrow() {
    let p = default_profile();
    // SBPL is last-match-wins, so a deny placed before the allow it narrows is
    // silently dead. The mise data dir is the one that actually needs this:
    // it is granted write, and the two denies carve out of it.
    let allow = p
        .rfind(r#"(allow file-write* (subpath "/Users/test/.local/share/mise"))"#)
        .expect("mise data dir must still be writable for the rest of mise's state");
    for (name, rule) in PATH_BIN_DENY_RULES {
        let deny = p
            .find(rule)
            .unwrap_or_else(|| panic!("{name} rule missing"));
        assert!(
            deny > allow,
            "{name} deny must be emitted after the last write-allow it narrows (last-match-wins)"
        );
    }
}

#[test]
fn path_bin_denies_survive_a_user_allow_write_over_the_parent() {
    // `allow.write = ["~/.bun"]` is an ordinary thing for a user to write, and
    // before #237's tail-placement fix that reopened everything underneath.
    let extra_write = [
        std::path::PathBuf::from("/Users/test/.bun"),
        std::path::PathBuf::from("/Users/test/Library/pnpm"),
    ];
    let p = generate_profile(
        &SandboxConfig {
            extra_write: &extra_write,
            ..base_profile_options()
        },
        &[],
    );
    let user_allow = p
        .rfind(r#"(allow file-write* (subpath "/Users/test/.bun"))"#)
        .expect("user allow.write must be emitted");
    let deny = p
        .find(r#"(deny file-write* (subpath "/Users/test/.bun/bin"))"#)
        .expect("~/.bun/bin deny must be emitted");
    assert!(
        deny > user_allow,
        "a user allow.write over ~/.bun must not reopen ~/.bun/bin"
    );
}

#[test]
fn profile_keeps_the_sibling_package_and_cache_trees_writable() {
    let p = default_profile();
    // Denying the bin dirs must not cost ordinary project-local installs.
    for (what, rule) in [
        (
            "bun's global module cache",
            r#"(allow file-write* (subpath "/Users/test/.bun/install"))"#,
        ),
        (
            "pnpm's content-addressable store (macOS)",
            r#"(allow file-write* (subpath "/Users/test/Library/pnpm/store"))"#,
        ),
        (
            "pnpm's content-addressable store (XDG)",
            r#"(allow file-write* (subpath "/Users/test/.local/share/pnpm/store"))"#,
        ),
        (
            "pnpm's self-managed version store (macOS)",
            r#"(allow file-write* (subpath "/Users/test/Library/pnpm/package-manager-store"))"#,
        ),
        (
            "pnpm's self-managed version store (XDG)",
            r#"(allow file-write* (subpath "/Users/test/.local/share/pnpm/package-manager-store"))"#,
        ),
        (
            "the mise data dir",
            r#"(allow file-write* (subpath "/Users/test/.local/share/mise"))"#,
        ),
    ] {
        assert!(p.contains(rule), "{what} must stay writable: {rule}");
    }
}

/// #597 class: the pnpm store write allows are emitted after the user's
/// denies, so a `--deny-path` overlapping a store withholds its allow instead
/// of reopening writes under the deny. Checked per store and per shape.
#[test]
fn a_user_deny_over_a_pnpm_store_withholds_its_write_allow() {
    let allow = |p: &str| format!("(allow file-write* (subpath \"/Users/test/{p}\"))");
    for (deny, withheld, kept) in [
        (
            "/Users/test/Library/pnpm",
            &["Library/pnpm/store", "Library/pnpm/package-manager-store"][..],
            &[
                ".local/share/pnpm/store",
                ".local/share/pnpm/package-manager-store",
            ][..],
        ),
        (
            "/Users/test/Library",
            &["Library/pnpm/store", "Library/pnpm/package-manager-store"][..],
            &[".local/share/pnpm/store"][..],
        ),
        (
            "/Users/test/.local/share/pnpm",
            &[
                ".local/share/pnpm/store",
                ".local/share/pnpm/package-manager-store",
            ][..],
            &["Library/pnpm/store"][..],
        ),
    ] {
        let extra_deny = [PathBuf::from(deny)];
        let p = generate_profile(
            &SandboxConfig {
                extra_deny: &extra_deny,
                ..base_profile_options()
            },
            &[],
        );
        // The tool-dir grants allow the stores too, but before the user
        // denies; only an allow in the PATH-bin block would reopen them.
        let block = p
            .find(";; PATH-resolved bin/shim dirs stay read-only")
            .expect("the PATH-bin block is emitted");
        let after_block = |r: &str| p.rfind(&allow(r)).is_some_and(|i| i > block);
        for w in withheld {
            assert!(!after_block(w), "--deny-path {deny} must withhold {w}\n{p}");
            assert!(
                p.contains(&format!(
                    ";; pnpm store re-allow withheld: --deny-path {deny} overlaps /Users/test/{w}"
                )),
                "--deny-path {deny}: breadcrumb for {w}"
            );
        }
        for k in kept {
            assert!(after_block(k), "--deny-path {deny} must keep {k}");
        }
    }
}

/// A deny inside a pnpm store keeps the store's write allow for the rest of
/// the store and repeats itself, read and write, right after that allow.
#[test]
fn a_user_deny_inside_a_pnpm_store_is_repeated_after_its_write_allow() {
    let deny = "/Users/test/Library/pnpm/store/v10";
    let extra_deny = [PathBuf::from(deny)];
    let p = generate_profile(
        &SandboxConfig {
            extra_deny: &extra_deny,
            ..base_profile_options()
        },
        &[],
    );
    let allow = r#"(allow file-write* (subpath "/Users/test/Library/pnpm/store"))"#;
    let block = p
        .find(";; PATH-resolved bin/shim dirs stay read-only")
        .expect("the PATH-bin block is emitted");
    let at = p[block..].find(allow).map(|i| i + block);
    let at = at.unwrap_or_else(|| panic!("the store allow is kept\n{p}"));
    let tail = &p[at + allow.len()..];
    let expect = format!(
        "\n(deny file-read* (subpath \"{deny}\"))\n(deny file-write* (subpath \"{deny}\"))\n"
    );
    assert!(
        tail.starts_with(&expect),
        "the deny follows the store allow\n{p}"
    );
    assert!(!p.contains("re-allow withheld"), "nothing is withheld\n{p}");
}

/// #597 class: the read allow for a relocated Copilot `pkg` is emitted after
/// the user's denies, so a `--deny-path` at or above it withholds it, and one
/// inside it is repeated right after it.
/// (`validate_copilot_cache_env` also refuses that launch.)
#[test]
fn a_user_deny_over_a_moved_copilot_pkg_withholds_its_read_allow() {
    let env = cache_env(&[("COPILOT_CACHE_HOME", "/opt/copilot-cache")]);
    let read = "(allow file-read* (subpath \"/opt/copilot-cache/pkg\"))";
    for (deny, withheld) in [
        ("/opt", true),
        ("/opt/copilot-cache/pkg", true),
        ("/opt/copilot-cache/pkg/x", false),
        ("/opt/other", false),
    ] {
        let extra_deny = [PathBuf::from(deny)];
        let p = generate_profile(
            &SandboxConfig {
                copilot_cache_env: &env,
                extra_deny: &extra_deny,
                ..base_profile_options()
            },
            &[],
        );
        assert_eq!(!p.contains(read), withheld, "--deny-path {deny}\n{p}");
        assert_eq!(
            p.contains(";; Copilot pkg re-allow withheld"),
            withheld,
            "--deny-path {deny}: breadcrumb"
        );
    }
    let deny = "/opt/copilot-cache/pkg/x";
    let extra_deny = [PathBuf::from(deny)];
    let p = generate_profile(
        &SandboxConfig {
            copilot_cache_env: &env,
            extra_deny: &extra_deny,
            ..base_profile_options()
        },
        &[],
    );
    let redeny = format!(
        "{read}\n(deny file-read* (subpath \"{deny}\"))\n(deny file-write* (subpath \"{deny}\"))\n"
    );
    assert!(
        p.contains(&redeny),
        "a deny inside pkg follows its allow\n{p}"
    );
}

#[test]
fn profile_keeps_pnpm_store_non_executable_and_allows_version_store() {
    let p = default_profile();
    for path in ["/Users/test/Library/pnpm", "/Users/test/.local/share/pnpm"] {
        assert!(
            !p.contains(&format!("(allow process-exec (subpath \"{path}\"))")),
            "{path} must not recursively grant execution into its writable store"
        );
    }
    for path in [
        "/Users/test/Library/pnpm/store",
        "/Users/test/.local/share/pnpm/store",
    ] {
        assert!(
            p.contains(&format!("(deny process-exec (subpath \"{path}\"))")),
            "{path} must remain non-executable"
        );
    }
    for path in [
        "/Users/test/Library/pnpm/package-manager-store",
        "/Users/test/.local/share/pnpm/package-manager-store",
    ] {
        assert!(
            p.contains(&format!("(allow process-exec (subpath \"{path}\"))")),
            "{path} must execute pnpm's pinned package-manager version"
        );
    }
}

#[test]
fn path_bin_parents_are_never_granted_write() {
    let p = default_profile();
    // The structural half of the fix: HOME_TOOL_DIRS grants write to the
    // sibling cache, not the parent. This is what makes the rule hold on
    // Landlock too, which cannot subtract from an allowed tree.
    for parent in [
        "/Users/test/.bun",
        "/Users/test/.deno",
        "/Users/test/Library/pnpm",
        "/Users/test/.local/share/pnpm",
    ] {
        assert!(
            !p.contains(&format!("(allow file-write* (subpath \"{parent}\"))")),
            "{parent} must not be granted write — the shims sit directly in it"
        );
    }
}

#[test]
fn home_tool_dirs_split_bin_dirs_from_their_caches() {
    use cplt::sandbox::HOME_TOOL_DIRS;
    let posture = |path: &str| {
        HOME_TOOL_DIRS
            .iter()
            .find(|d| d.path == path)
            .unwrap_or_else(|| panic!("HOME_TOOL_DIRS missing {path}"))
    };
    for path in [".bun", ".deno", "Library/pnpm"] {
        assert!(
            !posture(path).write,
            "{path} must not be writable — its bin/ is on PATH"
        );
    }
    for path in [
        ".bun/install",
        "Library/pnpm/store",
        ".local/share/pnpm/store",
    ] {
        assert!(
            posture(path).write,
            "{path} must stay writable — project-local installs go through it"
        );
    }
    // Order is load-bearing on both backends: SBPL is last-match-wins and
    // Landlock unions a path's ancestors, so the narrower grant must come
    // second.
    let index = |path: &str| {
        HOME_TOOL_DIRS
            .iter()
            .position(|d| d.path == path)
            .expect("entry present")
    };
    assert!(index(".bun/install") > index(".bun"));
    assert!(index("Library/pnpm/store") > index("Library/pnpm"));
}

#[test]
fn pnpm_app_dir_does_not_grant_write_to_its_data_dir() {
    use cplt::sandbox::{AppDirKind, app_dirs};
    let home = std::path::Path::new("/Users/test");
    let pnpm = app_dirs()
        .iter()
        .find(|d| d.application == "pnpm")
        .expect("pnpm AppDir entry");
    let data = AppDirKind::Data
        .resolve("", "", "pnpm", home)
        .expect("pnpm data dir resolves");
    assert!(
        !pnpm.write_paths(home).contains(&data),
        "the pnpm data dir is $PNPM_HOME on Linux — granting write to it puts the global shims back in reach"
    );
    assert!(
        pnpm.read_paths(home).contains(&data),
        "the pnpm data dir must stay readable"
    );
    assert!(
        !pnpm.process_exec_paths(home).contains(&data),
        "a parent execute grant would make the writable store executable under Landlock"
    );
}

#[test]
fn mise_ro_protect_paths_cover_shims_and_installs() {
    // Landlock cannot subtract from the writable mise data dir, so on Linux
    // these two ride the bubblewrap read-only overlay instead.
    let home = std::path::Path::new("/Users/test");
    let paths = cplt::sandbox::mise_ro_protect_paths(home);
    for expected in [
        "/Users/test/.local/share/mise/shims",
        "/Users/test/.local/share/mise/installs",
    ] {
        assert!(
            paths.contains(&std::path::PathBuf::from(expected)),
            "{expected} must be in the bwrap read-only set"
        );
    }
}

#[test]
fn copilot_ro_protect_paths_cover_both_package_dirs() {
    // #328. macOS write-denies both of these in the SBPL profile. Landlock can
    // express neither: ~/.copilot is granted write wholesale, and the execute
    // rule on ~/.cache/copilot/pkg unions with the ~/.cache write grant from
    // HOME_TOOL_DIRS — writable AND executable, in the tree holding the runtime
    // Copilot spawns on the host. The bwrap read-only overlay is the only
    // mechanism, so both must be in its set.
    let home = std::path::Path::new("/Users/test");
    let paths =
        cplt::sandbox::copilot_ro_protect_paths(cplt::agent::Agent::Copilot, home, &|_| None, &[]);
    for expected in ["/Users/test/.copilot/pkg", "/Users/test/.cache/copilot/pkg"] {
        assert!(
            paths.contains(&std::path::PathBuf::from(expected)),
            "{expected} must be in the bwrap read-only set"
        );
    }
}

#[test]
fn copilot_ro_protect_paths_are_empty_for_other_agents() {
    // These paths belong to Copilot's grants. No other agent gets ~/.copilot,
    // so nothing should be re-bound for them.
    for agent in [
        cplt::agent::Agent::Claude,
        cplt::agent::Agent::Shell,
        cplt::agent::Agent::OpenCode,
    ] {
        assert!(
            cplt::sandbox::copilot_ro_protect_paths(
                agent,
                std::path::Path::new("/Users/test"),
                &|_| None,
                &[],
            )
            .is_empty(),
            "{agent:?} must get no Copilot package binds"
        );
    }
}

// ============================================================
// Copilot cache resolver (#374)
// ============================================================

/// A fixed environment for `copilot_pkg_dir`.
fn cache_env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<std::ffi::OsString> {
    let vars: Vec<(String, String)> = vars
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    move |name| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.into())
}

fn resolve_pkg(vars: &[(&str, &str)], os: &str) -> std::path::PathBuf {
    cplt::sandbox::copilot_pkg_dir(&cache_env(vars), std::path::Path::new("/Users/test"), os)
        .expect("accepted")
}

#[test]
fn copilot_pkg_dir_defaults_differ_by_platform() {
    assert_eq!(
        resolve_pkg(&[], "macos"),
        std::path::Path::new("/Users/test/Library/Caches/copilot/pkg")
    );
    assert_eq!(
        resolve_pkg(&[], "linux"),
        std::path::Path::new("/Users/test/.cache/copilot/pkg")
    );
}

#[test]
fn copilot_pkg_dir_prefers_pkg_cache_home() {
    let vars = [
        ("COPILOT_PKG_CACHE_HOME", "/opt/pkgcache"),
        ("COPILOT_CACHE_HOME", "/opt/cache"),
        ("XDG_CACHE_HOME", "/opt/xdg"),
    ];
    for os in ["macos", "linux"] {
        assert_eq!(
            resolve_pkg(&vars, os),
            std::path::Path::new("/opt/pkgcache/pkg")
        );
    }
}

#[test]
fn copilot_pkg_dir_uses_cache_home_next() {
    let vars = [
        ("COPILOT_CACHE_HOME", "/opt/cache"),
        ("XDG_CACHE_HOME", "/opt/xdg"),
    ];
    for os in ["macos", "linux"] {
        assert_eq!(
            resolve_pkg(&vars, os),
            std::path::Path::new("/opt/cache/pkg")
        );
    }
}

#[test]
fn copilot_pkg_dir_honours_xdg_on_linux_only() {
    let vars = [("XDG_CACHE_HOME", "/opt/xdg")];
    assert_eq!(
        resolve_pkg(&vars, "linux"),
        std::path::Path::new("/opt/xdg/copilot/pkg")
    );
    assert_eq!(
        resolve_pkg(&vars, "macos"),
        std::path::Path::new("/Users/test/Library/Caches/copilot/pkg")
    );
}

#[test]
fn copilot_pkg_dir_treats_empty_as_unset() {
    let vars = [
        ("COPILOT_PKG_CACHE_HOME", ""),
        ("COPILOT_CACHE_HOME", ""),
        ("XDG_CACHE_HOME", ""),
    ];
    assert_eq!(
        resolve_pkg(&vars, "linux"),
        std::path::Path::new("/Users/test/.cache/copilot/pkg")
    );
}

#[test]
fn copilot_pkg_dir_skips_unsafe_values() {
    for bad in [
        "relative/cache",
        // Does not exist, so only the `..` check can catch it.
        "/no-such-dir-cplt/../..",
        "/",
        "/tmp",
        "/Users",
        "/Users/test",
        "/Users/test/.ssh",
        "/Users/test/.ssh/sub",
        "/Users/test/.aws/cache",
        // cplt's own state directory.
        "/Users/test/.config/cplt/cache",
        // A hard-denied credential file (`grant_is_refused`).
        "/Users/test/.netrc",
        "/opt/a\"b",
        "/opt/a)b",
    ] {
        // Copilot takes the first value set, so an unsafe one is an error
        // naming it, never a fall-through to the next step.
        for (vars, os, var) in [
            (
                &[
                    ("COPILOT_PKG_CACHE_HOME", bad),
                    ("COPILOT_CACHE_HOME", "/opt/cache"),
                ][..],
                "linux",
                "COPILOT_PKG_CACHE_HOME",
            ),
            (&[("XDG_CACHE_HOME", bad)][..], "linux", "XDG_CACHE_HOME"),
            (
                &[("COPILOT_CACHE_HOME", bad)][..],
                "macos",
                "COPILOT_CACHE_HOME",
            ),
        ] {
            let home = std::path::Path::new("/Users/test");
            let error = cplt::sandbox::copilot_pkg_dir(&cache_env(vars), home, os).expect_err(bad);
            assert!(
                error.starts_with(&format!("cplt refuses {var}={bad}: ")),
                "{error}"
            );
        }
    }
}

#[test]
fn copilot_pkg_dirs_is_only_the_default_without_overrides() {
    let home = std::path::Path::new("/Users/test");
    assert_eq!(
        cplt::sandbox::copilot_pkg_dirs(&cache_env(&[]), home, "linux", &[]).unwrap(),
        vec![std::path::PathBuf::from("/Users/test/.cache/copilot/pkg")]
    );
}

#[test]
fn copilot_pkg_dirs_keeps_the_default_and_adds_every_loader_dir() {
    let home = std::path::Path::new("/Users/test");
    let env = cache_env(&[
        ("COPILOT_PKG_CACHE_HOME", "/opt/pkgcache"),
        ("XDG_CACHE_HOME", "/opt/xdg"),
    ]);
    assert_eq!(
        cplt::sandbox::copilot_pkg_dirs(&env, home, "linux", &[]).unwrap(),
        [
            "/Users/test/.cache/copilot/pkg",
            "/opt/xdg/copilot/pkg",
            "/opt/pkgcache/pkg"
        ]
        .map(std::path::PathBuf::from)
    );
    assert_eq!(
        cplt::sandbox::copilot_pkg_dirs(&env, home, "macos", &[]).unwrap(),
        [
            "/Users/test/Library/Caches/copilot/pkg",
            "/opt/pkgcache/pkg"
        ]
        .map(std::path::PathBuf::from)
    );
}

#[test]
fn copilot_ro_protect_paths_follow_the_resolved_cache() {
    let env = cache_env(&[("XDG_CACHE_HOME", "/opt/xdg")]);
    let paths = cplt::sandbox::copilot_ro_protect_paths(
        cplt::agent::Agent::Copilot,
        std::path::Path::new("/Users/test"),
        &env,
        &[],
    );
    for expected in [
        "/Users/test/.copilot/pkg",
        "/Users/test/.cache/copilot/pkg",
        "/opt/xdg/copilot/pkg",
    ] {
        assert!(
            paths.contains(&std::path::PathBuf::from(expected)),
            "{expected} must be in the bwrap read-only set: {paths:?}"
        );
    }
}

fn profile_with_cache_env(vars: &[(&str, &str)]) -> String {
    let env = cache_env(vars);
    generate_profile(
        &SandboxConfig {
            copilot_cache_env: &env,
            ..base_profile_options()
        },
        &[],
    )
}

#[test]
fn profile_carves_out_the_resolved_copilot_cache() {
    let p = profile_with_cache_env(&[("COPILOT_CACHE_HOME", "/opt/copilot-cache")]);
    for pkg in [
        "/Users/test/Library/Caches/copilot/pkg",
        "/opt/copilot-cache/pkg",
    ] {
        for rule in [
            format!("(allow file-map-executable (subpath \"{pkg}\"))"),
            format!("(allow process-exec (subpath \"{pkg}\"))"),
            format!("(deny file-write* (subpath \"{pkg}\"))"),
        ] {
            assert!(p.contains(&rule), "profile must contain {rule}");
        }
    }
    // The default is readable through `~/Library/Caches`; `/opt` is not, and
    // Copilot loads its extracted JS and native modules from there. The read
    // allow must not follow the write deny it sits beside.
    let read = p
        .find("(allow file-read* (subpath \"/opt/copilot-cache/pkg\"))")
        .expect("the moved cache must be readable");
    let deny = p
        .rfind("(deny file-write* (subpath \"/opt/copilot-cache/pkg\"))")
        .unwrap();
    assert!(read < deny, "the write deny must come after the read allow");
    assert!(
        p.contains("(deny file-write-unlink (literal \"/Users/test/Library/Caches/copilot\"))")
    );
    // The override lies in no writable tree, so nothing above it can be
    // renamed from inside and nothing is pinned (`home_config_target_pins`).
    for unpinned in ["/opt/copilot-cache", "/opt", "/"] {
        assert!(
            !p.contains(&format!(
                "(deny file-write-unlink (literal \"{unpinned}\"))"
            )),
            "{unpinned} must not be pinned"
        );
    }
}

/// #374: a variable refused for sitting in a writable tree is an error from
/// `copilot_pkg_dirs`, which `prepare` stops the launch on.
#[test]
fn copilot_pkg_dirs_refuses_a_writable_tree() {
    let home = std::path::Path::new("/Users/test");
    let writable = [(std::path::PathBuf::from("/srv/w"), "the allow.write grant")];
    let dirs = |vars: &[(&str, &str)]| {
        cplt::sandbox::copilot_pkg_dirs(&cache_env(vars), home, "linux", &writable)
    };
    assert!(dirs(&[("COPILOT_CACHE_HOME", "/opt/cache")]).is_ok());
    for var in ["COPILOT_CACHE_HOME", "XDG_CACHE_HOME"] {
        let error = dirs(&[(var, "/srv/w/cache")]).expect_err(var);
        assert!(
            error.contains(&format!("{var}=/srv/w/cache"))
                && error.contains("the allow.write grant /srv/w"),
            "{error}"
        );
    }
}

/// A real tree for the #374 writable-tree checks: `<tmp>/project`,
/// `allow.write = <tmp>/w`, and `<tmp>/real` outside both. Not under the
/// system temp dir, which is itself a writable tree.
fn copilot_cache_tree() -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    for d in ["project", "w", "real"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    (tmp, root)
}

fn profile_in_tree(root: &std::path::Path, cache_home: &std::path::Path) -> String {
    let value = cache_home.as_os_str().to_owned();
    let env = move |k: &str| (k == "COPILOT_CACHE_HOME").then(|| value.clone());
    let project = root.join("project");
    let extra_write = [root.join("w")];
    generate_profile(
        &SandboxConfig {
            project_dir: &project,
            extra_write: &extra_write,
            copilot_cache_env: &env,
            ..base_profile_options()
        },
        &[],
    )
}

/// #374: a cache variable that lands in a writable tree would make the
/// directory Copilot runs from writable and executable, so it is refused.
#[test]
fn profile_refuses_a_copilot_cache_in_a_writable_tree() {
    let (_guard, root) = copilot_cache_tree();
    for value in [
        root.join("project/.cache"),
        root.join("w/cache"),
        std::path::PathBuf::from("/tmp/cplt-copilot-cache"),
    ] {
        let p = profile_in_tree(&root, &value);
        assert!(
            !p.contains("cache/pkg\"))") && !p.contains("cplt-copilot-cache"),
            "{} must be refused",
            value.display()
        );
    }
}

/// #374: a symlinked value is granted where it resolves; Seatbelt matches the
/// resolved path, so a rule on the link would never fire.
#[test]
fn profile_grants_a_symlinked_copilot_cache_at_its_target() {
    let (_guard, root) = copilot_cache_tree();
    std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
    let p = profile_in_tree(&root, &root.join("link"));
    let real = root.join("real/pkg").display().to_string();
    assert!(p.contains(&format!("(deny file-write* (subpath \"{real}\"))")));
    assert!(p.contains(&format!("(allow process-exec (subpath \"{real}\"))")));
    assert!(!p.contains(&root.join("link").display().to_string()));
}

/// #374: the write deny on a moved Copilot cache comes after every write
/// allow, so neither `allow.write` nor the temp rules can reopen it.
#[test]
fn profile_copilot_cache_deny_follows_every_write_allow() {
    let (_guard, root) = copilot_cache_tree();
    let p = profile_in_tree(&root, &root.join("real"));
    let real = root.join("real/pkg").display().to_string();
    let deny_at = p
        .find(&format!("(deny file-write* (subpath \"{real}\"))"))
        .expect("override deny");
    let last_allow = p.rfind("(allow file-write").expect("a write allow");
    assert!(
        deny_at > last_allow,
        "the override deny must come after the last write allow"
    );
}

#[test]
fn profile_ignores_an_unsafe_copilot_cache() {
    let p = profile_with_cache_env(&[("COPILOT_PKG_CACHE_HOME", "/Users/test/.ssh")]);
    assert!(!p.contains("(allow process-exec (subpath \"/Users/test/.ssh/pkg\"))"));
    assert!(
        p.contains("(allow process-exec (subpath \"/Users/test/Library/Caches/copilot/pkg\"))")
    );
}

#[test]
fn profile_nvm_has_exec() {
    let p = default_profile();
    assert!(
        p.contains("(allow process-exec (subpath \"/Users/test/.nvm\"))"),
        ".nvm should have process-exec for node, npm shims"
    );
}

#[test]
fn profile_fnm_has_exec() {
    // fnm (Fast Node Manager) stores Node.js at ~/.local/share/fnm/node-versions/.
    // Node binaries and bundled JS modules (corepack/yarn/npm) must be executable
    // inside the sandbox — regression for EPERM on corepack/yarn.js.
    let p = default_profile();
    assert!(
        p.contains("(allow process-exec (subpath \"/Users/test/.local/share/fnm\"))"),
        "fnm node-versions dir should have process-exec so `yarn`/`node` can be launched"
    );
    assert!(
        p.contains("(allow file-map-executable (subpath \"/Users/test/.local/share/fnm\"))"),
        "fnm dir should have file-map-executable for native addons"
    );
}

#[test]
fn profile_uv_data_read_exec_only_cache_writable() {
    let p = default_profile();
    let data = "/Users/test/.local/share/uv";
    let cache = "/Users/test/.cache/uv";
    assert!(p.contains(&format!("(allow file-read* (subpath \"{data}\"))")));
    assert!(p.contains(&format!("(allow process-exec (subpath \"{data}\"))")));
    assert!(!p.contains(&format!("(allow file-write* (subpath \"{data}\"))")));
    assert!(p.contains(&format!("(allow file-write* (subpath \"{cache}\"))")));
}

#[test]
fn profile_gradle_has_map_exec_only() {
    let p = default_profile();
    assert!(
        !p.contains("(allow process-exec (subpath \"/Users/test/.gradle\"))"),
        ".gradle should NOT have process-exec allow"
    );
    assert!(
        p.contains("(deny process-exec (subpath \"/Users/test/.gradle/caches\"))"),
        ".gradle/caches should have explicit process-exec DENY (writable dir)"
    );
    assert!(
        p.contains("(allow file-map-executable (subpath \"/Users/test/.gradle\"))"),
        ".gradle should have file-map-executable for JNI native libs"
    );
    assert!(
        !p.contains("(deny file-map-executable (subpath \"/Users/test/.gradle\"))"),
        ".gradle should NOT deny file-map-executable (JNI needs it)"
    );
    // The root holds init.d, init.gradle* and gradle.properties, which host
    // builds run or obey; only the cache subdirs are writable.
    assert!(
        !p.contains("(allow file-write* (subpath \"/Users/test/.gradle\"))"),
        ".gradle root must not be writable"
    );
    for sub in ["caches", "wrapper", "native", ".tmp"] {
        assert!(
            p.contains(&format!(
                "(allow file-write* (subpath \"/Users/test/.gradle/{sub}\"))"
            )),
            ".gradle/{sub} should have file-write* for build caches"
        );
    }
}

#[test]
fn profile_m2_has_map_exec_only() {
    let p = default_profile();
    assert!(
        !p.contains("(allow process-exec (subpath \"/Users/test/.m2\"))"),
        ".m2 should NOT have process-exec"
    );
    assert!(
        p.contains("(allow file-map-executable (subpath \"/Users/test/.m2\"))"),
        ".m2 should have file-map-executable for JNI native libs"
    );
}

#[test]
fn profile_pyenv_has_exec() {
    let p = default_profile();
    assert!(
        p.contains("(allow process-exec (subpath \"/Users/test/.pyenv\"))"),
        ".pyenv should have process-exec for python shims and interpreters"
    );
    assert!(
        p.contains("(allow file-map-executable (subpath \"/Users/test/.pyenv\"))"),
        ".pyenv should have file-map-executable for native extensions"
    );
}

#[test]
fn profile_yarn_is_write_only() {
    let p = default_profile();
    assert!(
        p.contains("(allow file-write* (subpath \"/Users/test/.yarn/berry\"))"),
        ".yarn/berry should have file-write* for global cache"
    );
    assert!(
        !p.contains("(allow file-write* (subpath \"/Users/test/.yarn\"))"),
        ".yarn root holds Yarn classic's global bin/ and must not be writable"
    );
    assert!(
        !p.contains("(allow process-exec (subpath \"/Users/test/.yarn\"))"),
        ".yarn should NOT have process-exec (JS-only packages)"
    );
    assert!(
        !p.contains("(allow file-map-executable (subpath \"/Users/test/.yarn\"))"),
        ".yarn should NOT have file-map-executable"
    );
    assert!(
        p.contains("(deny process-exec (subpath \"/Users/test/.yarn/berry\"))"),
        ".yarn/berry should have explicit process-exec DENY (writable dir)"
    );
    assert!(
        p.contains("(deny file-map-executable (subpath \"/Users/test/.yarn/berry\"))"),
        ".yarn/berry should have explicit file-map-executable DENY (writable dir)"
    );
}

#[test]
fn profile_konan_has_map_exec_only() {
    let p = default_profile();
    assert!(
        !p.contains("(allow process-exec (subpath \"/Users/test/.konan\"))"),
        ".konan should NOT have process-exec"
    );
    assert!(
        p.contains("(deny process-exec (subpath \"/Users/test/.konan\"))"),
        ".konan should have explicit process-exec DENY (writable dir)"
    );
    assert!(
        p.contains("(allow file-map-executable (subpath \"/Users/test/.konan\"))"),
        ".konan should have file-map-executable for Kotlin Native libs"
    );
    assert!(
        p.contains("(allow file-write* (subpath \"/Users/test/.konan\"))"),
        ".konan should have file-write* for compilation artifacts"
    );
}

// ============================================================
// build_sandbox_env — hardening env injection
// ============================================================

fn make_env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn env_sanitized_injects_hardening_vars() {
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    let npm = env
        .vars
        .iter()
        .find(|(k, _)| k == "npm_config_ignore_scripts");
    assert!(npm.is_some(), "should inject npm_config_ignore_scripts");
    assert_eq!(npm.unwrap().1, "true");

    // pnpm 11+ ignores npm_config_*; it needs its own prefix.
    let pnpm = env
        .vars
        .iter()
        .find(|(k, _)| k == "pnpm_config_ignore_scripts");
    assert_eq!(pnpm.map(|(_, v)| v.as_str()), Some("true"));

    let yarn = env.vars.iter().find(|(k, _)| k == "YARN_ENABLE_SCRIPTS");
    assert!(yarn.is_some(), "should inject YARN_ENABLE_SCRIPTS");
    assert_eq!(yarn.unwrap().1, "false");

    let git = env.vars.iter().find(|(k, _)| k == "GIT_TERMINAL_PROMPT");
    assert!(git.is_some(), "should inject GIT_TERMINAL_PROMPT");
    assert_eq!(git.unwrap().1, "0");

    let trust_lock = env.vars.iter().find(|(k, _)| k == "__CPLT_TRUST_LOCKED");
    assert!(
        trust_lock.is_some(),
        "should inject __CPLT_TRUST_LOCKED to block cplt trust inside sandbox"
    );
    assert_eq!(trust_lock.unwrap().1, "1");

    let autoupdate = env.vars.iter().find(|(k, _)| k == "DISABLE_AUTOUPDATER");
    assert!(
        autoupdate.is_some(),
        "should inject DISABLE_AUTOUPDATER to block agent self-update inside sandbox"
    );
    assert_eq!(autoupdate.unwrap().1, "1");
}

#[test]
fn env_claude_injects_autoupdater_and_suppresses_copilot_vars() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("PATH", "/usr/bin"),
        ("GH_TOKEN", "gh-secret"),
        ("COPILOT_GITHUB_TOKEN", "copilot-secret"),
        ("COPILOT_FOO", "x"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Claude,
    );

    // Auto-update disabled (no --no-auto-update flag exists for Claude Code)
    let autoupdate = env.vars.iter().find(|(k, _)| k == "DISABLE_AUTOUPDATER");
    assert_eq!(
        autoupdate.map(|(_, v)| v.as_str()),
        Some("1"),
        "DISABLE_AUTOUPDATER should be injected for Claude"
    );

    // Copilot-only auth vars must not leak to a non-Copilot agent
    for leaked in &["GH_TOKEN", "COPILOT_GITHUB_TOKEN", "COPILOT_FOO"] {
        assert!(
            !env.vars.iter().any(|(k, _)| k == leaked),
            "{leaked} should be suppressed for Claude"
        );
    }
}

#[test]
fn env_opencode_redirects_claude_config_dir() {
    // oh-my-openagent writes transcripts to $CLAUDE_CONFIG_DIR/transcripts
    // (default ~/.claude), which the sandbox denies for OpenCode — cplt must
    // redirect it into the write-allowed OpenCode state dir.
    let parent = make_env(&[("HOME", "/fake/test"), ("PATH", "/usr/bin")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::OpenCode,
    );

    let found = env.vars.iter().find(|(k, _)| k == "CLAUDE_CONFIG_DIR");
    assert!(
        found.is_some(),
        "should inject CLAUDE_CONFIG_DIR for OpenCode"
    );
    assert_eq!(
        found.unwrap().1,
        "/fake/test/.local/state/opencode/claude-config"
    );
}

#[test]
fn env_opencode_claude_config_dir_respects_xdg_state_home() {
    let parent = make_env(&[("HOME", "/fake/test"), ("XDG_STATE_HOME", "/xdg/state")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::OpenCode,
    );

    let found = env.vars.iter().find(|(k, _)| k == "CLAUDE_CONFIG_DIR");
    assert_eq!(found.unwrap().1, "/xdg/state/opencode/claude-config");
}

#[test]
fn env_opencode_claude_config_dir_respects_user_override() {
    // User-set CLAUDE_CONFIG_DIR passes through untouched (allowlisted) —
    // cplt must not clobber it with the redirect.
    let parent = make_env(&[
        ("HOME", "/fake/test"),
        ("CLAUDE_CONFIG_DIR", "/custom/claude"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::OpenCode,
    );

    let matches: Vec<_> = env
        .vars
        .iter()
        .filter(|(k, _)| k == "CLAUDE_CONFIG_DIR")
        .collect();
    assert_eq!(matches.len(), 1, "exactly one CLAUDE_CONFIG_DIR entry");
    assert_eq!(matches[0].1, "/custom/claude");
}

#[test]
fn env_opencode_claude_config_dir_empty_is_treated_as_unset() {
    // An empty CLAUDE_CONFIG_DIR in parent env must not prevent injection —
    // the plugin would resolve it to a relative "transcripts/" path and hit EACCES.
    let parent = make_env(&[("HOME", "/fake/test"), ("CLAUDE_CONFIG_DIR", "")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::OpenCode,
    );

    let matches: Vec<_> = env
        .vars
        .iter()
        .filter(|(k, _)| k == "CLAUDE_CONFIG_DIR")
        .collect();
    assert_eq!(matches.len(), 1, "exactly one CLAUDE_CONFIG_DIR entry");
    assert_eq!(
        matches[0].1,
        "/fake/test/.local/state/opencode/claude-config"
    );
}

#[test]
fn env_claude_config_dir_not_injected_for_other_agents() {
    for agent in [cplt::agent::Agent::Copilot, cplt::agent::Agent::Claude] {
        let parent = make_env(&[("HOME", "/fake/test"), ("PATH", "/usr/bin")]);
        let env = build_sandbox_env(&parent, &[], false, &[], None, None, agent);
        assert!(
            !env.vars.iter().any(|(k, _)| k == "CLAUDE_CONFIG_DIR"),
            "CLAUDE_CONFIG_DIR redirect must not be injected for {agent:?}"
        );
    }
}

#[test]
fn env_sanitized_injects_telemetry_opt_out_vars() {
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    for (name, expected) in &[
        ("DO_NOT_TRACK", "1"),
        ("NEXT_TELEMETRY_DISABLED", "1"),
        ("TURBO_TELEMETRY_DISABLED", "1"),
        ("CHECKPOINT_DISABLE", "1"),
        ("GATSBY_TELEMETRY_DISABLED", "1"),
        ("OMO_DISABLE_POSTHOG", "1"),
    ] {
        let found = env.vars.iter().find(|(k, _)| k == name);
        assert!(found.is_some(), "should inject {name}");
        assert_eq!(found.unwrap().1, *expected, "{name} should be {expected}");
    }
}

#[test]
fn env_sanitized_telemetry_opt_out_can_be_disabled() {
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let disabled = vec![HardeningCategory::TelemetryOptOut];
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &disabled,
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    for name in &[
        "DO_NOT_TRACK",
        "NEXT_TELEMETRY_DISABLED",
        "TURBO_TELEMETRY_DISABLED",
        "CHECKPOINT_DISABLE",
        "GATSBY_TELEMETRY_DISABLED",
        "OMO_DISABLE_POSTHOG",
    ] {
        assert!(
            !env.vars.iter().any(|(k, _)| k == name),
            "{name} should not be injected when TelemetryOptOut is disabled"
        );
    }
    // Other categories should still be active
    assert!(
        env.vars.iter().any(|(k, _)| k == "GIT_TERMINAL_PROMPT"),
        "git hardening should remain active when telemetry opt-out is disabled"
    );
    assert!(
        env.vars
            .iter()
            .any(|(k, _)| k == "npm_config_ignore_scripts"),
        "lifecycle scripts hardening should remain active"
    );
}

#[test]
fn env_sanitized_lifecycle_opt_out_skips_npm_yarn() {
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let disabled = vec![HardeningCategory::LifecycleScripts];
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &disabled,
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    assert!(
        !env.vars
            .iter()
            .any(|(k, _)| k == "npm_config_ignore_scripts"),
        "should not inject npm_config_ignore_scripts when lifecycle scripts allowed"
    );
    assert!(
        !env.vars.iter().any(|(k, _)| k == "YARN_ENABLE_SCRIPTS"),
        "should not inject YARN_ENABLE_SCRIPTS when lifecycle scripts allowed"
    );
    assert!(
        !env.vars
            .iter()
            .any(|(k, _)| k == "pnpm_config_ignore_scripts"),
        "should not inject pnpm_config_ignore_scripts when lifecycle scripts allowed"
    );
    // Git hardening should still be active
    assert!(
        env.vars.iter().any(|(k, _)| k == "GIT_TERMINAL_PROMPT"),
        "git hardening should remain active even when lifecycle scripts allowed"
    );
}

#[test]
fn env_inherit_injects_hardening_vars() {
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        true,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    assert!(!env.clear_first, "inherit mode should not clear env");
    let npm = env
        .vars
        .iter()
        .find(|(k, _)| k == "npm_config_ignore_scripts");
    assert!(
        npm.is_some(),
        "inherit mode should still inject hardening vars"
    );
    assert_eq!(npm.unwrap().1, "true");
}

#[test]
fn env_pass_env_preserves_user_override() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("PATH", "/usr/bin"),
        ("npm_config_ignore_scripts", "false"),
    ]);
    let extra = vec!["npm_config_ignore_scripts".to_string()];
    let env = build_sandbox_env(
        &parent,
        &extra,
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    let npm: Vec<_> = env
        .vars
        .iter()
        .filter(|(k, _)| k == "npm_config_ignore_scripts")
        .collect();
    assert_eq!(
        npm.len(),
        1,
        "should have exactly one npm_config_ignore_scripts"
    );
    assert_eq!(
        npm[0].1, "false",
        "user's explicit --pass-env value should be preserved, not overridden by hardening"
    );
}

#[test]
fn env_inherit_pass_env_preserves_user_override() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("npm_config_ignore_scripts", "false"),
    ]);
    let extra = vec!["npm_config_ignore_scripts".to_string()];
    let env = build_sandbox_env(
        &parent,
        &extra,
        true,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    // In inherit mode with --pass-env, the user's value is inherited
    // and hardening should NOT override it
    assert!(
        !env.vars
            .iter()
            .any(|(k, v)| k == "npm_config_ignore_scripts" && v == "true"),
        "hardening should not override user's explicit --pass-env value in inherit mode"
    );
}

#[test]
fn env_sanitized_clears_first() {
    let parent = make_env(&[("HOME", "/Users/test"), ("SECRET_TOKEN", "abc123")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    assert!(env.clear_first, "sanitized mode should clear env first");
    assert!(
        !env.vars.iter().any(|(k, _)| k == "SECRET_TOKEN"),
        "SECRET_TOKEN should not pass through in sanitized mode"
    );
}

#[test]
fn env_lang_prefix_does_not_leak_langchain_keys() {
    // Regression: the LANG prefix in ENV_PREFIX_ALLOWLIST matched LANGCHAIN_API_KEY,
    // LANGFUSE_SECRET_KEY, LANGSMITH_API_KEY — leaking AI/ML API keys.
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("PATH", "/usr/bin"),
        ("LANG", "en_US.UTF-8"),
        ("LANGUAGE", "en"),
        ("LANGCHAIN_API_KEY", "sk-secret-langchain"),
        ("LANGFUSE_SECRET_KEY", "sk-secret-langfuse"),
        ("LANGSMITH_API_KEY", "sk-secret-langsmith"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    // LANG and LANGUAGE should pass through (explicit allowlist)
    assert!(
        env.vars.iter().any(|(k, _)| k == "LANG"),
        "LANG should be in the sanitized env"
    );
    assert!(
        env.vars.iter().any(|(k, _)| k == "LANGUAGE"),
        "LANGUAGE should be in the sanitized env"
    );

    // LANGCHAIN/LANGFUSE/LANGSMITH keys must NOT leak
    assert!(
        !env.vars.iter().any(|(k, _)| k == "LANGCHAIN_API_KEY"),
        "LANGCHAIN_API_KEY must not leak through LANG prefix"
    );
    assert!(
        !env.vars.iter().any(|(k, _)| k == "LANGFUSE_SECRET_KEY"),
        "LANGFUSE_SECRET_KEY must not leak through LANG prefix"
    );
    assert!(
        !env.vars.iter().any(|(k, _)| k == "LANGSMITH_API_KEY"),
        "LANGSMITH_API_KEY must not leak through LANG prefix"
    );
}

#[test]
fn env_yarn_prefix_does_not_bypass_hardening() {
    // Regression: YARN_ENABLE_SCRIPTS=true from parent env passed through via
    // the YARN_ prefix, then prevented hardening injection because the var was
    // already present in env.vars.
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("PATH", "/usr/bin"),
        ("YARN_ENABLE_SCRIPTS", "true"),
        ("YARN_CACHE_FOLDER", "/some/cache"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    // YARN_ENABLE_SCRIPTS must be overridden to "false" by hardening
    let yarn: Vec<_> = env
        .vars
        .iter()
        .filter(|(k, _)| k == "YARN_ENABLE_SCRIPTS")
        .collect();
    assert_eq!(
        yarn.len(),
        1,
        "should have exactly one YARN_ENABLE_SCRIPTS (no duplicates)"
    );
    assert_eq!(
        yarn[0].1, "false",
        "hardening must override parent's YARN_ENABLE_SCRIPTS=true to false"
    );

    // Other YARN_ vars should still pass through
    assert!(
        env.vars.iter().any(|(k, _)| k == "YARN_CACHE_FOLDER"),
        "non-hardening YARN_ vars should pass through"
    );
}

#[test]
fn env_prefix_denies_secret_suffixes() {
    // YARN_NPM_AUTH_TOKEN, COPILOT_SECRET_KEY, etc. must NOT leak
    // through the prefix allowlist even though YARN_ and COPILOT_ are allowed.
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("PATH", "/usr/bin"),
        // YARN_ prefix — config vars should pass, auth tokens should not
        ("YARN_CACHE_FOLDER", "/some/cache"),
        ("YARN_NPM_AUTH_TOKEN", "npm_secret_token_123"),
        ("YARN_NPM_AUTH_TYPE", "authToken"),
        // COPILOT_ prefix — config vars should pass, secrets should not
        ("COPILOT_DEBUG", "1"),
        ("COPILOT_SECRET_KEY", "sk-secret-copilot"),
        ("COPILOT_API_KEY", "key-secret"),
        // NVM_ prefix — dir should pass, hypothetical token should not
        ("NVM_DIR", "/Users/test/.nvm"),
        ("NVM_AUTH_TOKEN", "nvm-secret"),
        // MISE_ prefix
        ("MISE_ENV", "production"),
        ("MISE_TOKEN", "mise-secret"),
        // SDKMAN_ prefix
        ("SDKMAN_DIR", "/Users/test/.sdkman"),
        ("SDKMAN_CREDENTIALS", "sdk-secret"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    // Safe config vars must pass through
    assert!(
        env.vars.iter().any(|(k, _)| k == "YARN_CACHE_FOLDER"),
        "YARN_CACHE_FOLDER should pass through"
    );
    assert!(
        env.vars.iter().any(|(k, _)| k == "COPILOT_DEBUG"),
        "COPILOT_DEBUG should pass through"
    );
    assert!(
        env.vars.iter().any(|(k, _)| k == "NVM_DIR"),
        "NVM_DIR should pass through"
    );
    assert!(
        env.vars.iter().any(|(k, _)| k == "MISE_ENV"),
        "MISE_ENV should pass through"
    );
    assert!(
        env.vars.iter().any(|(k, _)| k == "SDKMAN_DIR"),
        "SDKMAN_DIR should pass through"
    );

    // Secret-bearing vars must be blocked
    assert!(
        !env.vars.iter().any(|(k, _)| k == "YARN_NPM_AUTH_TOKEN"),
        "YARN_NPM_AUTH_TOKEN must not leak through YARN_ prefix"
    );
    assert!(
        !env.vars.iter().any(|(k, _)| k == "COPILOT_SECRET_KEY"),
        "COPILOT_SECRET_KEY must not leak through COPILOT_ prefix"
    );
    assert!(
        !env.vars.iter().any(|(k, _)| k == "COPILOT_API_KEY"),
        "COPILOT_API_KEY must not leak through COPILOT_ prefix"
    );
    assert!(
        !env.vars.iter().any(|(k, _)| k == "NVM_AUTH_TOKEN"),
        "NVM_AUTH_TOKEN must not leak through NVM_ prefix"
    );
    assert!(
        !env.vars.iter().any(|(k, _)| k == "MISE_TOKEN"),
        "MISE_TOKEN must not leak through MISE_ prefix"
    );
    assert!(
        !env.vars.iter().any(|(k, _)| k == "SDKMAN_CREDENTIALS"),
        "SDKMAN_CREDENTIALS must not leak through SDKMAN_ prefix"
    );
}

#[test]
fn env_yarn_npm_auth_ident_is_stripped() {
    // Yarn Berry's YARN_NPM_AUTH_IDENT is a base64 `user:password` registry
    // credential. It must be stripped by the _IDENT deny-suffix even though the
    // YARN_ prefix is allowlisted, while benign YARN_ config vars still pass.
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("PATH", "/usr/bin"),
        ("YARN_NPM_AUTH_IDENT", "dXNlcjpwYXNzd29yZA=="),
        ("YARN_CACHE_FOLDER", "/some/cache"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    assert!(
        !env.vars.iter().any(|(k, _)| k == "YARN_NPM_AUTH_IDENT"),
        "YARN_NPM_AUTH_IDENT (base64 user:pass) must not leak through YARN_ prefix"
    );
    assert!(
        env.vars.iter().any(|(k, _)| k == "YARN_CACHE_FOLDER"),
        "benign YARN_ config var should still pass through"
    );
}

#[test]
fn env_explicit_allowlist_bypasses_suffix_deny() {
    // GH_TOKEN and GITHUB_TOKEN are in the explicit ENV_ALLOWLIST and must pass
    // through even though they end in _TOKEN.
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("PATH", "/usr/bin"),
        ("GH_TOKEN", "ghp_abc123"),
        ("GITHUB_TOKEN", "ghp_def456"),
        ("COPILOT_GITHUB_TOKEN", "ghp_ghi789"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    assert!(
        env.vars.iter().any(|(k, _)| k == "GH_TOKEN"),
        "GH_TOKEN is explicitly allowlisted and must pass through"
    );
    assert!(
        env.vars.iter().any(|(k, _)| k == "GITHUB_TOKEN"),
        "GITHUB_TOKEN is explicitly allowlisted and must pass through"
    );
    assert!(
        env.vars.iter().any(|(k, _)| k == "COPILOT_GITHUB_TOKEN"),
        "COPILOT_GITHUB_TOKEN is explicitly allowlisted and must pass through"
    );
}

#[test]
fn env_otel_prefix_passthrough_and_secret_suffix_strip() {
    // a) OTEL_EXPORTER_OTLP_ENDPOINT passes through in sanitized (non-inherit) mode.
    // b) COPILOT_OTEL_ENABLED passes through (covered by the COPILOT_ prefix).
    // c) OTEL_FOO_TOKEN is stripped — deny-suffix wins over the OTEL_ prefix.
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("PATH", "/usr/bin"),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4317"),
        ("OTEL_SERVICE_NAME", "my-service"),
        ("COPILOT_OTEL_ENABLED", "true"),
        ("OTEL_FOO_TOKEN", "secret-otel-token"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    assert!(
        env.vars
            .iter()
            .any(|(k, _)| k == "OTEL_EXPORTER_OTLP_ENDPOINT"),
        "OTEL_EXPORTER_OTLP_ENDPOINT should pass through via OTEL_ prefix"
    );
    assert!(
        env.vars.iter().any(|(k, _)| k == "OTEL_SERVICE_NAME"),
        "OTEL_SERVICE_NAME should pass through via OTEL_ prefix"
    );
    assert!(
        env.vars.iter().any(|(k, _)| k == "COPILOT_OTEL_ENABLED"),
        "COPILOT_OTEL_ENABLED should pass through via COPILOT_ prefix"
    );
    assert!(
        !env.vars.iter().any(|(k, _)| k == "OTEL_FOO_TOKEN"),
        "OTEL_FOO_TOKEN must be stripped by the _TOKEN deny-suffix despite OTEL_ prefix"
    );
}

#[test]
fn env_otel_passes_through_for_opencode_agent() {
    // OpenCode has native OpenTelemetry support. OTEL_* vars are not Copilot-specific,
    // so they must pass through for non-Copilot agents (only COPILOT_* and the GitHub
    // tokens are suppressed for non-Copilot agents). COPILOT_OTEL_* is suppressed here.
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("PATH", "/usr/bin"),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://otel.example.com"),
        ("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Bearer abc123"),
        ("OTEL_RESOURCE_ATTRIBUTES", "user.name=test"),
        ("COPILOT_OTEL_ENABLED", "true"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::OpenCode,
    );

    for var in [
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_HEADERS",
        "OTEL_RESOURCE_ATTRIBUTES",
    ] {
        assert!(
            env.vars.iter().any(|(k, _)| k == var),
            "{var} should pass through to OpenCode via OTEL_ prefix"
        );
    }
    assert!(
        !env.vars.iter().any(|(k, _)| k == "COPILOT_OTEL_ENABLED"),
        "COPILOT_OTEL_ENABLED must be suppressed for non-Copilot agents"
    );
}

// ============================================================
// Scratch dir SBPL rules
// ============================================================

#[test]
fn profile_scratch_dir_adds_all_permissions() {
    let scratch = std::path::Path::new("/Users/test/.cplt-scratch/abc123");
    let p = generate_profile(
        &SandboxConfig {
            scratch_dir: Some(scratch),
            ..base_profile_options()
        },
        &[],
    );

    let scratch_str = scratch.to_string_lossy();
    assert!(
        p.contains(&format!("(allow file-read* (subpath \"{scratch_str}\"))")),
        "scratch dir should have file-read*"
    );
    assert!(
        p.contains(&format!("(allow file-write* (subpath \"{scratch_str}\"))")),
        "scratch dir should have file-write*"
    );
    assert!(
        p.contains(&format!("(allow process-exec (subpath \"{scratch_str}\"))")),
        "scratch dir should have process-exec"
    );
    assert!(
        p.contains(&format!(
            "(allow file-map-executable (subpath \"{scratch_str}\"))"
        )),
        "scratch dir should have file-map-executable"
    );
}

#[test]
fn profile_no_scratch_dir_omits_rules() {
    let p = default_profile();
    assert!(
        !p.contains("scratch"),
        "default profile should not mention scratch dir"
    );
}

// ============================================================
// allow-tmp-exec SBPL rules
// ============================================================

#[test]
fn profile_allow_tmp_exec_removes_denies() {
    let p = generate_profile(
        &SandboxConfig {
            allow_tmp_exec: true,
            ..base_profile_options()
        },
        &[],
    );

    assert!(
        !p.contains("(deny process-exec (subpath \"/private/tmp\"))"),
        "allow-tmp-exec should remove /private/tmp exec deny"
    );
    assert!(
        !p.contains("(deny file-map-executable (subpath \"/private/tmp\"))"),
        "allow-tmp-exec should remove /private/tmp map-exec deny"
    );
    assert!(
        !p.contains("(deny process-exec (subpath \"/private/var/folders\"))"),
        "allow-tmp-exec should remove /private/var/folders exec deny"
    );
    assert!(
        !p.contains("(deny file-map-executable (subpath \"/private/var/folders\"))"),
        "allow-tmp-exec should remove /private/var/folders map-exec deny"
    );
    // Read/write should still be allowed
    assert!(
        p.contains("(allow file-read* (subpath \"/private/tmp\"))"),
        "tmp read should still be allowed"
    );
    assert!(
        p.contains("(allow file-write* (subpath \"/private/tmp\"))"),
        "tmp write should still be allowed"
    );
}

#[test]
fn profile_default_has_tmp_exec_denies() {
    let p = default_profile();
    assert!(
        p.contains("(deny process-exec (subpath \"/private/tmp\"))"),
        "default profile should deny exec from /private/tmp"
    );
    assert!(
        p.contains("(deny process-exec (subpath \"/private/var/folders\"))"),
        "default profile should deny exec from /private/var/folders"
    );
}

// ============================================================
// Copilot Caches native module carve-out
// ============================================================

#[test]
fn profile_allows_copilot_caches_map_exec() {
    let p = default_profile();
    assert!(
        p.contains(
            "(allow file-map-executable (subpath \"/Users/test/Library/Caches/copilot/pkg\"))"
        ),
        "Profile must allow file-map-executable for Copilot Caches native modules"
    );
    // The general Library/Caches deny must still be present
    assert!(
        p.contains("(deny file-map-executable (subpath \"/Users/test/Library/Caches\"))"),
        "General Library/Caches map-exec deny must still be present"
    );
}

#[test]
fn profile_copilot_caches_carveout_after_deny() {
    let p = default_profile();
    let deny_pos = p
        .find("(deny file-map-executable (subpath \"/Users/test/Library/Caches\"))")
        .expect("Library/Caches deny must exist");
    let allow_pos = p
        .find("(allow file-map-executable (subpath \"/Users/test/Library/Caches/copilot/pkg\"))")
        .expect("Copilot Caches carve-out must exist");
    assert!(
        allow_pos > deny_pos,
        "Copilot Caches carve-out must come AFTER the general deny (last-match-wins)"
    );
}

#[test]
fn profile_allows_copilot_caches_process_exec() {
    let p = default_profile();
    assert!(
        p.contains("(allow process-exec (subpath \"/Users/test/Library/Caches/copilot/pkg\"))"),
        "Profile must allow process-exec for Copilot Caches helper binaries (spawn-helper, rg)"
    );
    // General Library/Caches deny must still be present
    assert!(
        p.contains("(deny process-exec (subpath \"/Users/test/Library/Caches\"))"),
        "General Library/Caches process-exec deny must still be present"
    );
}

#[test]
fn profile_copilot_caches_exec_carveout_after_deny() {
    let p = default_profile();
    let deny_pos = p
        .find("(deny process-exec (subpath \"/Users/test/Library/Caches\"))")
        .expect("Library/Caches process-exec deny must exist");
    let allow_pos = p
        .find("(allow process-exec (subpath \"/Users/test/Library/Caches/copilot/pkg\"))")
        .expect("Copilot Caches process-exec carve-out must exist");
    assert!(
        allow_pos > deny_pos,
        "Copilot Caches process-exec carve-out must come AFTER the general deny (last-match-wins)"
    );
}

#[test]
fn profile_denies_write_to_copilot_caches_pkg() {
    let p = default_profile();
    // Must deny writes to prevent write-then-exec (binary-drop staging attack)
    assert!(
        p.contains("(deny file-write* (subpath \"/Users/test/Library/Caches/copilot/pkg\"))"),
        "Profile must deny file-write* to ~/Library/Caches/copilot/pkg (prevents binary-drop staging)"
    );
    // The deny must come after the broad Library/Caches write allow
    let allow_pos = p
        .find("(allow file-write* (subpath \"/Users/test/Library/Caches\"))")
        .expect("Library/Caches write allow must exist");
    let deny_pos = p
        .find("(deny file-write* (subpath \"/Users/test/Library/Caches/copilot/pkg\"))")
        .expect("Copilot Caches pkg write deny must exist");
    assert!(
        deny_pos > allow_pos,
        "Copilot Caches pkg write deny must come AFTER Library/Caches write allow (last-match-wins)"
    );
}

/// SBPL is last-match-wins, so the default cache's write deny and rename pin
/// must follow every allow that could cover them: a user `allow.write` on
/// `~/Library/Caches` and the temp rules. Only `emit_exec_write_denies` may
/// come later.
#[test]
fn profile_copilot_caches_write_deny_follows_a_user_allow_write() {
    let write = [std::path::PathBuf::from("/Users/test/Library/Caches")];
    let p = generate_profile(
        &SandboxConfig {
            extra_write: &write,
            ..base_profile_options()
        },
        &[],
    );
    let last_allow = p
        .rfind("(allow file-write* (subpath \"/Users/test/Library/Caches\"))")
        .expect("the user allow must be in the profile");
    for rule in [
        "(deny file-write* (subpath \"/Users/test/Library/Caches/copilot/pkg\"))",
        "(deny file-write-unlink (literal \"/Users/test/Library/Caches/copilot\"))",
    ] {
        let deny = p.rfind(rule).unwrap_or_else(|| panic!("missing {rule}"));
        assert!(deny > last_allow, "{rule} must follow the user allow");
        let tail = &p[deny..];
        assert!(
            !tail.contains("(allow file-write*"),
            "no write allow may follow {rule}:\n{tail}"
        );
    }
}

/// An `allow.write` on `~/Library/Caches` denies `process-exec` on the whole
/// tree after every allow; the default Copilot `pkg` must get its exec back
/// after that deny (spawn-helper, rg), and its write deny must still follow.
#[test]
fn profile_copilot_caches_keep_exec_under_a_user_allow_write() {
    let write = [std::path::PathBuf::from("/Users/test/Library/Caches")];
    let p = generate_profile(
        &SandboxConfig {
            extra_write: &write,
            ..base_profile_options()
        },
        &[],
    );
    let exec_deny = p
        .rfind("(deny process-exec (subpath \"/Users/test/Library/Caches\"))")
        .expect("the allow.write exec deny must be in the profile");
    let exec_allow = p
        .rfind("(allow process-exec (subpath \"/Users/test/Library/Caches/copilot/pkg\"))")
        .expect("the pkg exec allow must be in the profile");
    assert!(
        exec_allow > exec_deny,
        "pkg exec must be re-allowed after the deny"
    );
    let write_deny = p
        .rfind("(deny file-write* (subpath \"/Users/test/Library/Caches/copilot/pkg\"))")
        .unwrap();
    assert!(write_deny > exec_allow, "the write deny must stay last");
}

/// `~/Library/Caches/copilot` symlinked somewhere the agent cannot write:
/// Seatbelt matches the resolved path, so the rules must name the target too,
/// not only the spelling the kernel never sees.
#[test]
fn profile_protects_a_symlinked_default_copilot_cache_at_its_target() {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let home = root.join("home");
    let real = root.join("elsewhere/copilot");
    std::fs::create_dir_all(real.join("pkg")).unwrap();
    std::fs::create_dir_all(home.join("Library/Caches")).unwrap();
    std::os::unix::fs::symlink(&real, home.join("Library/Caches/copilot")).unwrap();
    let p = generate_profile(
        &SandboxConfig {
            home_dir: &home,
            ..base_profile_options()
        },
        &[],
    );
    let pkg = real.join("pkg");
    let (pkg, parent) = (pkg.display(), real.display());
    for rule in [
        format!("(allow file-map-executable (subpath \"{pkg}\"))"),
        format!("(allow process-exec (subpath \"{pkg}\"))"),
        format!("(deny file-write* (subpath \"{pkg}\"))"),
        format!("(deny file-write-unlink (literal \"{parent}\"))"),
    ] {
        assert!(p.contains(&rule), "profile must contain {rule}");
    }
}

// ============================================================
// copilot_install_dir — non-standard Copilot install locations
// ============================================================

#[test]
fn profile_allows_copilot_install_dir() {
    let p = generate_profile(
        &SandboxConfig {
            copilot_install_dir: Some(std::path::Path::new(
                "/Users/test/n/lib/node_modules/@github/copilot",
            )),
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains(
            "(allow file-read* (subpath \"/Users/test/n/lib/node_modules/@github/copilot\"))"
        ),
        "Profile must allow reading the Copilot installation directory"
    );
    assert!(
        p.contains(
            "(allow file-map-executable (subpath \"/Users/test/n/lib/node_modules/@github/copilot\"))"
        ),
        "Profile must allow file-map-executable for native addons in Copilot install dir"
    );
}

#[test]
fn profile_allows_vscode_copilot_path() {
    // VS Code bundles Copilot CLI at ~/Library/Application Support/Code/.../copilotCli/
    // When copilot_pkg_dir() returns None, main.rs falls back to the binary's parent dir
    let vscode_dir = "/Users/test/Library/Application Support/Code/User/globalStorage/github.copilot-chat/copilotCli";
    let p = generate_profile(
        &SandboxConfig {
            copilot_install_dir: Some(std::path::Path::new(vscode_dir)),
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains(&format!("(allow file-read* (subpath \"{vscode_dir}\"))")),
        "Profile must allow reading VS Code Copilot CLI directory (path with spaces)"
    );
    assert!(
        p.contains(&format!(
            "(allow file-map-executable (subpath \"{vscode_dir}\"))"
        )),
        "Profile must allow file-map-executable for VS Code Copilot CLI"
    );
}

#[test]
fn profile_no_copilot_install_dir_omits_section() {
    let p = default_profile();
    assert!(
        !p.contains("Copilot CLI installation directory"),
        "Default profile should not have copilot install dir section"
    );
}

#[test]
fn profile_allows_dotnet_root_when_set() {
    // Simulates actions/setup-dotnet installing the SDK in the writable
    // dotnet CLI state directory, whose broad process-exec rule is denied.
    let dotnet_root = "/Users/test/.dotnet";
    let p = generate_profile(
        &SandboxConfig {
            dotnet_root: Some(std::path::Path::new(dotnet_root)),
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains(&format!("(allow file-read* (subpath \"{dotnet_root}\"))")),
        "Profile must allow reading DOTNET_ROOT"
    );
    assert!(
        p.contains(&format!(
            "(allow file-map-executable (subpath \"{dotnet_root}\"))"
        )),
        "Profile must allow file-map-executable for DOTNET_ROOT (hostfxr/dylib loading)"
    );
    let exec_deny = p
        .find(&format!("(deny process-exec (subpath \"{dotnet_root}\"))"))
        .expect("writable ~/.dotnet must deny broad process execution");
    let host_allow = p
        .find(&format!(
            "(allow process-exec (literal \"{dotnet_root}/dotnet\"))"
        ))
        .expect("DOTNET_ROOT must allow executing the dotnet host");
    assert!(
        host_allow > exec_deny,
        "The narrow dotnet host allow must override the broad ~/.dotnet exec deny"
    );
    assert!(
        p.contains(&format!(
            "(deny file-write* (literal \"{dotnet_root}/dotnet\"))"
        )),
        "The executable dotnet host must remain read-only"
    );
    // MSBuild forks compiler workers (csc, VBCSCompiler) straight out of
    // {DOTNET_ROOT}/sdk/<ver>/Roslyn/bincore, and copies apphost templates
    // out of sdk/shared — both need exec re-allowed over the broad
    // ~/.dotnet deny, same pattern as the host binary above.
    for subdir in ["sdk", "shared"] {
        let sub_allow = p
            .find(&format!(
                "(allow process-exec (subpath \"{dotnet_root}/{subdir}\"))"
            ))
            .unwrap_or_else(|| panic!("DOTNET_ROOT/{subdir} must allow process-exec"));
        assert!(
            sub_allow > exec_deny,
            "The {subdir} exec allow must override the broad ~/.dotnet exec deny"
        );
        assert!(
            p.contains(&format!(
                "(deny file-write* (subpath \"{dotnet_root}/{subdir}\"))"
            )),
            "DOTNET_ROOT/{subdir} must remain read-only"
        );
    }
}

#[test]
fn profile_no_dotnet_root_omits_section() {
    let p = default_profile();
    assert!(
        !p.contains("DOTNET_ROOT"),
        "Default profile should not have a DOTNET_ROOT section when unset"
    );
}

/// `$DOTNET_ROOT/{sdk,shared}` are the only trees where cplt re-grants
/// `process-exec` inside an otherwise-writable area, so they must stay
/// read-only even when the user's own `allow.write` covers them — otherwise
/// the agent can drop a binary there and execute it, bypassing
/// `allow_tmp_exec` / `allow_cache_exec`. SBPL is last-match-wins, so this is
/// purely a question of emission order.
#[test]
fn profile_dotnet_exec_paths_stay_readonly_under_user_allow_write() {
    let dotnet_root = "/Users/test/.dotnet";
    let p = generate_profile(
        &SandboxConfig {
            // The user allows writes to the whole dotnet root (or any parent).
            extra_write: &[std::path::PathBuf::from(dotnet_root)],
            dotnet_root: Some(std::path::Path::new(dotnet_root)),
            ..base_profile_options()
        },
        &[],
    );

    let user_write = p
        .find(&format!("(allow file-write* (subpath \"{dotnet_root}\"))"))
        .expect("user allow.write must be emitted");

    for subdir in ["sdk", "shared"] {
        let write_deny = p
            .find(&format!(
                "(deny file-write* (subpath \"{dotnet_root}/{subdir}\"))"
            ))
            .unwrap_or_else(|| panic!("DOTNET_ROOT/{subdir} must deny writes"));
        assert!(
            write_deny > user_write,
            "the {subdir} write-deny must come AFTER the user's allow.write, \
             or exec-allowed SDK dirs become writable (write-then-exec)"
        );
    }

    let host_deny = p
        .find(&format!(
            "(deny file-write* (literal \"{dotnet_root}/dotnet\"))"
        ))
        .expect("dotnet host must deny writes");
    assert!(
        host_deny > user_write,
        "the dotnet host write-deny must come AFTER the user's allow.write"
    );
}

#[test]
fn profile_allows_electron_app_bundle() {
    let electron_dir = "/Applications/Visual Studio Code.app/Contents";
    let p = generate_profile(
        &SandboxConfig {
            electron_app_dir: Some(std::path::Path::new(electron_dir)),
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains(&format!("(allow file-read* (subpath \"{electron_dir}\"))")),
        "Profile must allow reading Electron app bundle"
    );
    assert!(
        p.contains(&format!(
            "(allow file-map-executable (subpath \"{electron_dir}\"))"
        )),
        "Profile must allow file-map-executable for Electron framework"
    );
    assert!(
        p.contains("Electron app bundle"),
        "Profile should have Electron section comment"
    );
}

#[test]
fn profile_no_electron_app_omits_section() {
    let p = default_profile();
    assert!(
        !p.contains("Electron app bundle"),
        "Default profile should not have Electron section"
    );
}

// ============================================================
// copilot_pkg_dir — package root detection for non-standard installs
// ============================================================

#[test]
fn pkg_dir_finds_copilot_package() {
    let tmp = std::env::temp_dir().join(format!("cplt-test-pkg-{}", std::process::id()));
    let pkg = tmp.join("lib/node_modules/@github/copilot");
    let bin = pkg.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        r#"{"name": "@github/copilot", "version": "1.0.0"}"#,
    )
    .unwrap();
    let binary = bin.join("copilot");
    std::fs::write(&binary, "#!/usr/bin/env node").unwrap();

    let home = std::path::Path::new("/Users/test");
    let result = copilot_pkg_dir(&binary, home);
    assert_eq!(result, Some(pkg.clone()));

    std::fs::remove_dir_all(&tmp).unwrap();
}

#[test]
fn pkg_dir_returns_none_for_standalone_binary() {
    let tmp = std::env::temp_dir().join(format!("cplt-test-standalone-{}", std::process::id()));
    let bin = tmp.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let binary = bin.join("copilot");
    std::fs::write(&binary, "#!/bin/sh\nexec node").unwrap();

    let home = std::path::Path::new("/Users/test");
    let result = copilot_pkg_dir(&binary, home);
    assert_eq!(result, None);

    std::fs::remove_dir_all(&tmp).unwrap();
}

#[test]
fn pkg_dir_rejects_wrong_package_name() {
    let tmp = std::env::temp_dir().join(format!("cplt-test-wrong-{}", std::process::id()));
    let pkg = tmp.join("my-app");
    let bin = pkg.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(
        pkg.join("package.json"),
        r#"{"name": "not-copilot", "version": "1.0.0"}"#,
    )
    .unwrap();
    let binary = bin.join("copilot");
    std::fs::write(&binary, "#!/usr/bin/env node").unwrap();

    let home = std::path::Path::new("/Users/test");
    let result = copilot_pkg_dir(&binary, home);
    assert_eq!(result, None);

    std::fs::remove_dir_all(&tmp).unwrap();
}

#[test]
fn pkg_dir_rejects_home_dir_as_root() {
    let tmp = std::env::temp_dir().join(format!("cplt-test-home-{}", std::process::id()));
    std::fs::create_dir_all(tmp.join("bin")).unwrap();
    // Put package.json at the "home" dir level — should be rejected as unsafe root
    std::fs::write(tmp.join("package.json"), r#"{"name": "@github/copilot"}"#).unwrap();
    let binary = tmp.join("bin/copilot");
    std::fs::write(&binary, "#!/usr/bin/env node").unwrap();

    // Treat tmp itself as the home directory
    let result = copilot_pkg_dir(&binary, &tmp);
    assert_eq!(result, None, "should reject when package root equals HOME");

    std::fs::remove_dir_all(&tmp).unwrap();
}

#[test]
fn pkg_dir_finds_package_multiple_levels_up() {
    // Simulates pnpm-style deep nesting: .pnpm/@github+copilot@1.0.0/node_modules/@github/copilot/bin/copilot
    let tmp = std::env::temp_dir().join(format!("cplt-test-deep-{}", std::process::id()));
    let pkg = tmp.join("store/node_modules/@github/copilot");
    let bin = pkg.join("dist/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(pkg.join("package.json"), r#"{"name": "@github/copilot"}"#).unwrap();
    let binary = bin.join("copilot");
    std::fs::write(&binary, "#!/usr/bin/env node").unwrap();

    let home = std::path::Path::new("/Users/test");
    let result = copilot_pkg_dir(&binary, home);
    // dist/bin/copilot → dist/ → @github/copilot/ (has package.json) — 2 levels up
    assert_eq!(result, Some(pkg.clone()));

    std::fs::remove_dir_all(&tmp).unwrap();
}

// ============================================================
// git_hooks_path — global git hooks profile emission
// ============================================================

#[test]
fn profile_allows_git_hooks_path() {
    let p = generate_profile(
        &SandboxConfig {
            git_hooks_path: Some(std::path::Path::new("/Users/test/.config/git/hooks")),
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow file-read* (subpath \"/Users/test/.config/git/hooks\"))"),
        "Profile must allow reading global git hooks"
    );
    assert!(
        p.contains("(deny file-write* (subpath \"/Users/test/.config/git/hooks\"))"),
        "Profile must deny writing to git hooks (persistence attack prevention)"
    );
    assert!(
        p.contains("Global git hooks"),
        "Profile must have git hooks section comment"
    );
}

/// A repository's own `core.hooksPath` (husky's `.husky/_`) is write-denied
/// like `.git/hooks`, and the directory above it is pinned against rename.
#[test]
fn profile_denies_repo_hooks_dir_and_pins_its_ancestors() {
    let hooks = [std::path::PathBuf::from("/projects/app/.husky/_")];
    let p = generate_profile(
        &SandboxConfig {
            repo_hooks_dirs: &hooks,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(deny file-write* (subpath \"/projects/app/.husky/_\"))"),
        "{p}"
    );
    assert!(
        p.contains("(deny file-write-unlink (literal \"/projects/app/.husky\"))"),
        "{p}"
    );
    let deny = p.find("Repository hooks directories").unwrap();
    let last_allow = p.rfind("(allow file-write*").unwrap();
    assert!(deny > last_allow, "the deny must follow every write allow");
}

/// `discover::repo_hooks_dirs` reads the repository's value, resolves it
/// against the worktree, and ignores the `-c core.hooksPath=/dev/null` the
/// hardened invoker adds.
#[test]
fn repo_hooks_dirs_reads_local_core_hookspath() {
    let repo = common::temp_repo("navikt/cplt-hooks-test");
    let root = std::fs::canonicalize(repo.path()).unwrap();
    std::fs::create_dir_all(root.join(".husky/_")).unwrap();
    assert!(
        git_cmd(&root)
            .args(["config", "core.hooksPath", ".husky/_"])
            .status()
            .unwrap()
            .success()
    );
    let (dirs, problems, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&root));
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(dirs, vec![root.join(".husky/_")]);
}

/// A repository config git cannot read in time (a FIFO) is reported, so the
/// launch can refuse instead of running with the hooks directory unknown.
#[test]
fn repo_hooks_dirs_reports_a_config_read_timeout() {
    let repo = common::temp_repo("navikt/cplt-hooks-fifo");
    let root = std::fs::canonicalize(repo.path()).unwrap();
    let config = root.join(".git/config");
    std::fs::remove_file(&config).unwrap();
    let c = std::ffi::CString::new(config.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let (dirs, problems, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&root));
    assert!(dirs.is_empty());
    assert_eq!(problems.len(), 1, "{problems:?}");
}

fn set_hooks_path(dir: &std::path::Path, value: &str) {
    assert!(
        git_cmd(dir)
            .args(["config", "core.hooksPath", value])
            .status()
            .unwrap()
            .success()
    );
}

/// A symlinked hooks path yields both spellings, so the link is protected too.
#[test]
fn repo_hooks_dirs_returns_the_configured_and_resolved_spelling() {
    let repo = common::temp_repo("navikt/cplt-hooks-link");
    let root = std::fs::canonicalize(repo.path()).unwrap();
    std::fs::create_dir_all(root.join("tools/husky/_")).unwrap();
    std::os::unix::fs::symlink("tools/husky", root.join(".husky")).unwrap();
    set_hooks_path(&root, ".husky/_");
    let (dirs, problems, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&root));
    assert!(problems.is_empty(), "{problems:?}");
    let mut want = vec![root.join(".husky/_"), root.join("tools/husky/_")];
    if cfg!(target_os = "macos") {
        want.push(root.join(".husky"));
    }
    assert_eq!(dirs, want);
}

/// Fixture for a linked `.git/hooks`: the repository root and what
/// `repo_hooks_dirs` finds with `<root>/.git/hooks -> link`.
#[cfg(target_os = "macos")]
fn linked_hooks(link: &str, setup: impl Fn(&std::path::Path)) -> (PathBuf, Vec<PathBuf>) {
    let repo = common::temp_repo("navikt/cplt-hooks-dir-link");
    let root = std::fs::canonicalize(repo.path()).unwrap();
    std::fs::remove_dir_all(root.join(".git/hooks")).ok();
    setup(&root);
    let link = link.replace("ROOT", root.to_str().unwrap());
    std::os::unix::fs::symlink(link, root.join(".git/hooks")).unwrap();
    let (dirs, problems, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&root));
    assert!(problems.is_empty(), "{problems:?}");
    (root, dirs)
}

/// The directory a linked `.git/hooks` leads to is listed, through every link
/// on the way, whether or not it exists.
#[cfg(target_os = "macos")]
#[test]
fn repo_hooks_dirs_follows_a_linked_hooks_directory() {
    use std::os::unix::fs::symlink;
    let (root, dirs) = linked_hooks("../tools/hooks", |r| {
        std::fs::create_dir_all(r.join("tools/hooks")).unwrap();
    });
    assert!(dirs.contains(&root.join("tools/hooks")), "{dirs:?}");

    // Not there yet, in the spelling only the data volume uses.
    let (root, dirs) = linked_hooks("/System/Volumes/DataROOT/later/hooks", |_| {});
    assert!(dirs.contains(&root.join("later/hooks")), "{dirs:?}");

    // `one -> d/two -> real`, with `d` itself a link.
    let (root, dirs) = linked_hooks("../one", |r| {
        std::fs::create_dir_all(r.join("real/hooks")).unwrap();
        std::fs::create_dir_all(r.join("e")).unwrap();
        symlink("e", r.join("d")).unwrap();
        symlink("../real/hooks", r.join("e/two")).unwrap();
        symlink("d/two", r.join("one")).unwrap();
    });
    for path in ["one", "d", "e/two", "real/hooks"] {
        assert!(dirs.contains(&root.join(path)), "{path}: {dirs:?}");
    }
}

/// A link to the project itself must not make the project read-only.
#[cfg(target_os = "macos")]
#[test]
fn repo_hooks_dirs_names_hook_files_when_the_link_leads_to_a_root() {
    let (root, dirs) = linked_hooks("../..", |_| {});
    assert!(
        dirs.iter().all(|d| d.starts_with(&root) && *d != root),
        "{dirs:?}"
    );

    let (root, dirs) = linked_hooks("..", |_| {});
    assert!(!dirs.contains(&root), "{dirs:?}");
    assert!(dirs.contains(&root.join("pre-commit")), "{dirs:?}");
}

/// A target the profile cannot name does not stop the launch.
#[cfg(target_os = "macos")]
#[test]
fn repo_hooks_dirs_leaves_out_a_linked_directory_it_cannot_name() {
    let (_, dirs) = linked_hooks("../a(b)", |r| {
        std::fs::create_dir(r.join("a(b)")).unwrap();
    });
    assert!(
        dirs.iter().all(|d| !d.to_string_lossy().contains('(')),
        "{dirs:?}"
    );
}

/// The hooks of the repository around a project that is one of its folders,
/// of a nested repository, and of a linked worktree.
#[cfg(target_os = "macos")]
#[test]
fn repo_hooks_dirs_follows_linked_hooks_of_every_repository() {
    use std::os::unix::fs::symlink;
    let repo = common::temp_repo("navikt/cplt-hooks-around");
    let root = std::fs::canonicalize(repo.path()).unwrap();
    let run = |dir: &std::path::Path, args: &[&str]| {
        assert!(git_cmd(dir).args(args).status().unwrap().success());
    };
    let relink = |git_dir: &std::path::Path, target: PathBuf| {
        std::fs::remove_dir_all(git_dir.join("hooks")).ok();
        symlink(target, git_dir.join("hooks")).unwrap();
    };
    let sub = root.join("sub");
    std::fs::create_dir_all(sub.join("inner")).unwrap();
    relink(&root.join(".git"), sub.join("outer-hooks"));
    run(
        &sub.join("inner"),
        &["init", "-q", "--separate-git-dir=../inner.git"],
    );
    relink(&sub.join("inner.git"), sub.join("inner-hooks"));
    let (dirs, _, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&sub));
    for name in ["outer-hooks", "inner-hooks"] {
        assert!(dirs.contains(&sub.join(name)), "{name}: {dirs:?}");
    }

    // git does not take an empty `.git` for a repository.
    std::fs::create_dir(sub.join(".git")).unwrap();
    let (dirs, _, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&sub));
    assert!(dirs.contains(&sub.join("outer-hooks")), "{dirs:?}");
    std::fs::remove_dir(sub.join(".git")).unwrap();

    let id = ["-c", "user.name=e", "-c", "user.email=e@example.com"];
    run(
        &root,
        &[&id[..], &["commit", "-q", "--allow-empty", "-m", "i"]].concat(),
    );
    run(&root, &["worktree", "add", "-q", "wt"]);
    let wt = root.join("wt");
    let (dirs, _, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&wt));
    assert!(dirs.contains(&sub.join("outer-hooks")), "{dirs:?}");

    // `core.hooksPath` through links in the shared git directory.
    symlink(wt.join("h"), root.join(".git/m1")).unwrap();
    symlink("m1", root.join(".git/m2")).unwrap();
    set_hooks_path(&wt, root.join(".git/m2").to_str().unwrap());
    let (dirs, _, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&wt));
    for path in [".git/m1", ".git/m2", "wt/h"] {
        assert!(dirs.contains(&root.join(path)), "{path}: {dirs:?}");
    }
}

/// Every link in a `core.hooksPath` chain is listed, not only the first.
#[cfg(target_os = "macos")]
#[test]
fn repo_hooks_dirs_lists_each_link_of_a_core_hooks_path_chain() {
    use std::os::unix::fs::symlink;
    let repo = common::temp_repo("navikt/cplt-hooks-chain");
    let root = std::fs::canonicalize(repo.path()).unwrap();
    std::fs::create_dir_all(root.join("real")).unwrap();
    symlink("real", root.join("mid")).unwrap();
    symlink("mid", root.join("first")).unwrap();
    set_hooks_path(&root, "first");
    let (dirs, problems, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&root));
    assert!(problems.is_empty(), "{problems:?}");
    for name in ["first", "mid", "real"] {
        assert!(dirs.contains(&root.join(name)), "{name}: {dirs:?}");
    }
}

/// A value git would use with surrounding whitespace is refused, not trimmed.
#[test]
fn repo_hooks_dirs_refuses_whitespace_in_the_value() {
    let repo = common::temp_repo("navikt/cplt-hooks-ws");
    let root = std::fs::canonicalize(repo.path()).unwrap();
    set_hooks_path(&root, " .husky/_");
    let (dirs, problems, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&root));
    assert!(dirs.is_empty(), "{dirs:?}");
    assert_eq!(problems.len(), 1, "{problems:?}");
}

/// A repository below a root (a submodule, a vendored checkout) is probed for
/// its own value.
#[test]
fn repo_hooks_dirs_probes_nested_repositories() {
    let repo = common::temp_repo("navikt/cplt-hooks-nested");
    let root = std::fs::canonicalize(repo.path()).unwrap();
    let inner = root.join("packages/inner");
    std::fs::create_dir_all(&inner).unwrap();
    assert!(
        git_cmd(&inner)
            .args(["init", "--quiet"])
            .status()
            .unwrap()
            .success()
    );
    set_hooks_path(&inner, ".githooks");
    let (dirs, problems, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&root));
    assert!(problems.is_empty(), "{problems:?}");
    assert!(dirs.contains(&inner.join(".githooks")), "{dirs:?}");
}

/// The hooks directory of every repository above the project counts, with and
/// without a repository in the project folder itself.
#[test]
fn repo_hooks_dirs_reads_every_surrounding_repository() {
    let repo = common::temp_repo("navikt/cplt-hooks-outer");
    let outer = std::fs::canonicalize(repo.path()).unwrap();
    let middle = outer.join("middle");
    let project = middle.join("project");
    std::fs::create_dir_all(&project).unwrap();
    let init = |dir: &std::path::Path| {
        let done = git_cmd(dir).args(["init", "--quiet"]).status().unwrap();
        assert!(done.success());
    };
    init(&middle);
    set_hooks_path(&outer, "middle/project/outer-hooks");
    set_hooks_path(&middle, project.join("middle-hooks").to_str().unwrap());
    let wanted = [project.join("outer-hooks"), project.join("middle-hooks")];
    for own_repository in [false, true] {
        if own_repository {
            init(&project);
            set_hooks_path(&project, "own-hooks");
        }
        let (dirs, problems, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&project));
        assert!(problems.is_empty(), "{problems:?}");
        for dir in &wanted {
            assert!(dirs.contains(dir), "own: {own_repository}: {dirs:?}");
        }
        assert_eq!(dirs.contains(&project.join("own-hooks")), own_repository);
    }
}

/// A repository further out than the project's own never stops a launch: a
/// value cplt refuses in the project's own repository is no problem there, and
/// a hooks directory that is the project itself does not make the project
/// read-only. Without a repository of its own, the project uses the outer one,
/// so there the value is refused.
#[test]
fn repo_hooks_dirs_does_not_let_a_surrounding_repository_stop_a_launch() {
    let repo = common::temp_repo("navikt/cplt-hooks-outer-warn");
    let outer = std::fs::canonicalize(repo.path()).unwrap();
    let project = outer.join("project");
    std::fs::create_dir(&project).unwrap();
    let init = git_cmd(&project).args(["init", "--quiet"]).status();
    assert!(init.unwrap().success());
    for value in [" project/h", "project", "."] {
        set_hooks_path(&outer, value);
        let (dirs, problems, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&project));
        assert!(problems.is_empty(), "{value:?}: {problems:?}");
        assert!(
            !dirs.iter().any(|d| project.starts_with(d)),
            "{value:?}: {dirs:?}"
        );
    }
    std::fs::remove_dir_all(project.join(".git")).unwrap();
    set_hooks_path(&outer, " project/h");
    let (_, problems, _) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&project));
    assert_eq!(problems.len(), 1, "{problems:?}");
}

/// A tree too large for the nested walk is reported, so the launch warns
/// that a repository below the cap may not have been probed.
#[test]
fn repo_hooks_dirs_reports_a_truncated_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    for i in 0..20_001 {
        std::fs::create_dir(root.join(format!("d{i}"))).unwrap();
    }
    let (_, _, truncated) = cplt::discover::repo_hooks_dirs(std::slice::from_ref(&root));
    assert!(truncated);
}

#[test]
fn profile_no_git_hooks_path_omits_section() {
    let p = default_profile();
    assert!(
        !p.contains("Global git hooks"),
        "Default profile should not have git hooks section"
    );
}

// ============================================================
// git_common_dir — worktree shared directory profile emission
// ============================================================

#[test]
fn profile_allows_git_worktree_common_dir() {
    let p = generate_profile(
        &SandboxConfig {
            project_dir: std::path::Path::new("/projects/feature-branch"),
            git_common_dir: Some(std::path::Path::new("/Users/test/repos/main-repo/.git")),
            root_agents_md: None,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow file-read* (subpath \"/Users/test/repos/main-repo/.git\"))"),
        "Profile must allow reading worktree common dir"
    );
    assert!(
        p.contains("(allow file-write* (subpath \"/Users/test/repos/main-repo/.git\"))"),
        "Profile must allow writing worktree common dir"
    );
    assert!(
        p.contains("(deny file-write* (subpath \"/Users/test/repos/main-repo/.git/hooks\"))"),
        "Profile must deny writing to hooks in common dir"
    );
    assert!(
        p.contains("(deny file-write* (literal \"/Users/test/repos/main-repo/.git/config\"))"),
        "Profile must deny writing to config in common dir"
    );
}

#[test]
fn profile_no_git_common_dir_omits_section() {
    let p = default_profile();
    assert!(
        !p.contains("Git worktree shared"),
        "Default profile should not have worktree section"
    );
}

// ============================================================
// git signing hardening — GIT_CONFIG env vars disable signing
// ============================================================

#[test]
fn env_git_signing_disabled_by_default() {
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );
    let get = |name: &str| {
        env.vars
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(get("GIT_CONFIG_COUNT"), Some("2"));
    assert_eq!(get("GIT_CONFIG_KEY_0"), Some("commit.gpgsign"));
    assert_eq!(get("GIT_CONFIG_VALUE_0"), Some("false"));
    assert_eq!(get("GIT_CONFIG_KEY_1"), Some("tag.gpgsign"));
    assert_eq!(get("GIT_CONFIG_VALUE_1"), Some("false"));
}

#[test]
fn env_git_signing_enabled_skips_signing_vars() {
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[HardeningCategory::GitSigning],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );
    let get = |name: &str| {
        env.vars
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    // Signing vars should be absent when GitSigning category is disabled
    assert_eq!(
        get("GIT_CONFIG_COUNT"),
        None,
        "GIT_CONFIG_COUNT should not be set when GPG signing is allowed"
    );
    assert_eq!(get("GIT_CONFIG_KEY_0"), None);
    assert_eq!(get("GIT_CONFIG_VALUE_0"), None);
    // GIT_TERMINAL_PROMPT should still be set (it's GitHardening, not GitSigning)
    assert_eq!(
        get("GIT_TERMINAL_PROMPT"),
        Some("0"),
        "GIT_TERMINAL_PROMPT must remain set even when GPG signing is allowed"
    );
}

#[test]
fn env_gpg_tty_passed_through() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("PATH", "/usr/bin"),
        ("GPG_TTY", "/dev/ttys001"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );
    let get = |name: &str| {
        env.vars
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(
        get("GPG_TTY"),
        Some("/dev/ttys001"),
        "GPG_TTY should be in the allowlist"
    );
}

// ============================================================
// GPG signing — profile SBPL rules
// ============================================================

#[test]
fn profile_gpg_signing_disabled_by_default() {
    let p = default_profile();
    assert!(
        !p.contains("GPG signing"),
        "GPG signing section should not appear when disabled"
    );
    assert!(
        !p.contains("S.gpg-agent"),
        "GPG agent socket should not be allowed when disabled"
    );
}

#[test]
fn profile_gpg_signing_allows_public_keyring() {
    let p = generate_profile(
        &SandboxConfig {
            allow_gpg_signing: true,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow file-read* (literal \"/Users/test/.gnupg/pubring.kbx\"))"),
        "Must allow reading public keyring"
    );
    assert!(
        p.contains("(allow file-read* (literal \"/Users/test/.gnupg/trustdb.gpg\"))"),
        "Must allow reading trust database"
    );
    assert!(
        p.contains("(allow file-read* (literal \"/Users/test/.gnupg/gpg.conf\"))"),
        "Must allow reading GPG config"
    );
}

#[test]
fn profile_gpg_signing_allows_agent_socket() {
    let p = generate_profile(
        &SandboxConfig {
            allow_gpg_signing: true,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow network-outbound (literal \"/Users/test/.gnupg/S.gpg-agent\"))"),
        "Must allow connecting to GPG agent socket"
    );
    // GnuPG 2.4+ keyboxd socket for public key lookups
    assert!(
        p.contains("(allow network-outbound (literal \"/Users/test/.gnupg/S.keyboxd\"))"),
        "Must allow connecting to keyboxd socket for GnuPG 2.4+"
    );
}

#[test]
fn profile_gpg_signing_denies_private_keys() {
    let p = generate_profile(
        &SandboxConfig {
            allow_gpg_signing: true,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(deny file-read* (subpath \"/Users/test/.gnupg/private-keys-v1.d\"))"),
        "Private keys must remain denied even with GPG signing enabled"
    );
    assert!(
        p.contains("(deny file-write* (subpath \"/Users/test/.gnupg\"))"),
        "Write access to .gnupg must be denied"
    );
}

#[test]
fn profile_gpg_signing_rules_come_after_deny() {
    let p = generate_profile(
        &SandboxConfig {
            allow_gpg_signing: true,
            ..base_profile_options()
        },
        &[],
    );
    let deny_pos = p
        .find("(deny file-read* (subpath \"/Users/test/.gnupg\"))")
        .expect("must have .gnupg deny rule");
    let allow_pos = p
        .find("(allow file-read* (literal \"/Users/test/.gnupg/pubring.kbx\"))")
        .expect("must have GPG signing allow rule");
    assert!(
        allow_pos > deny_pos,
        "GPG signing allows must come after .gnupg deny rules for correct SBPL last-match-wins"
    );
    // Private key deny must come after the GPG allows
    let privkey_deny = p
        .find("(deny file-read* (subpath \"/Users/test/.gnupg/private-keys-v1.d\"))")
        .expect("must have private key deny");
    assert!(
        privkey_deny > allow_pos,
        "Private key deny must come after GPG signing allows"
    );
}

#[test]
fn profile_gpg_signing_uses_literal_not_subpath() {
    let p = generate_profile(
        &SandboxConfig {
            allow_gpg_signing: true,
            ..base_profile_options()
        },
        &[],
    );
    // Must use literal (exact file), never subpath (recursive) for GPG allows
    assert!(
        !p.contains("(allow file-read* (subpath \"/Users/test/.gnupg\"))"),
        "Must use literal, never subpath, for GPG file allows"
    );
}

#[test]
fn profile_gpg_signing_deny_path_wins() {
    let deny = vec![std::path::PathBuf::from("/Users/test/.gnupg")];
    let p = generate_profile(
        &SandboxConfig {
            extra_deny: &deny,
            named_roots: &[],
            named_root_git_dirs: &[],
            managed_worktree_root: None,
            worktree_socket: None,
            mcp_socket: None,
            allow_gpg_signing: true,
            ..base_profile_options()
        },
        &[],
    );
    // When user explicitly denies ~/.gnupg, GPG allows should NOT appear
    assert!(
        !p.contains("(allow file-read* (literal \"/Users/test/.gnupg/pubring.kbx\"))"),
        "explicit --deny-path ~/.gnupg should override --allow-gpg-signing"
    );
    assert!(
        p.contains("GPG signing re-allow withheld"),
        "profile should note that deny-path overrode GPG signing"
    );
}

#[test]
fn profile_gpg_signing_denies_legacy_secring() {
    let p = generate_profile(
        &SandboxConfig {
            allow_gpg_signing: true,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(deny file-read* (literal \"/Users/test/.gnupg/secring.gpg\"))"),
        "legacy secring.gpg must be explicitly denied"
    );
}

#[test]
fn profile_gpg_signing_allows_socket_file_read() {
    let p = generate_profile(
        &SandboxConfig {
            allow_gpg_signing: true,
            ..base_profile_options()
        },
        &[],
    );
    // Socket needs file-read* for inode lookup before connect(2)
    assert!(
        p.contains("(allow file-read* (literal \"/Users/test/.gnupg/S.gpg-agent\"))"),
        "GPG agent socket should have file-read* for inode lookup"
    );
}

// ============================================================
// Playwright runtime intent and child environment
// ============================================================

#[test]
fn playwright_runtime_intent_is_exact_and_does_not_follow_cache_exec_any() {
    for cache_entry in ["ms-playwright", "ms-playwright/chromium-1243"] {
        let allow_cache_exec = [cache_entry.to_string()];
        assert!(
            playwright_runtime_intent(&allow_cache_exec, false),
            "{cache_entry:?} must enable Playwright runtime intent"
        );
    }

    for (label, allow_cache_exec) in [
        ("no cache opt-in", Vec::<String>::new()),
        (
            "unrelated cache opt-in",
            vec!["some-other-tool".to_string()],
        ),
        (
            "near-miss cache opt-in",
            vec!["ms-playwright-evil".to_string()],
        ),
    ] {
        assert!(
            !playwright_runtime_intent(&allow_cache_exec, false),
            "{label} must not imply Playwright intent"
        );
    }

    assert!(
        !playwright_runtime_intent(&[], true),
        "allow_cache_exec_any alone must not imply Playwright intent"
    );
}

#[test]
fn cypress_runtime_intent_is_exact_and_does_not_follow_cache_exec_any() {
    for cache_entry in ["Cypress", "Cypress/15.21.1"] {
        let allow_cache_exec = [cache_entry.to_string()];
        assert!(
            cypress_runtime_intent(&allow_cache_exec, false),
            "{cache_entry:?} must enable Cypress runtime intent"
        );
    }

    for cache_entry in [
        "cypress",
        "CYPRESS",
        "Cypress-evil",
        "Cypressx",
        "not-Cypress",
        "xCypress",
    ] {
        assert!(
            !cypress_runtime_intent(&[cache_entry.to_string()], false),
            "{cache_entry:?} must not imply Cypress runtime intent"
        );
    }
    assert!(
        !cypress_runtime_intent(&[], true),
        "allow_cache_exec_any alone must not imply Cypress intent"
    );
}

#[test]
fn playwright_socket_dir_override_uses_only_the_automatic_path() {
    let socket_dir = std::path::Path::new("/private/tmp/cplt-pw-0123456789abcdef0123456789abcdef");
    assert_eq!(
        playwright_sockets_dir_override(&[], Some(socket_dir)),
        Some(socket_dir)
    );
    assert_eq!(playwright_sockets_dir_override(&[], None), None);
}

/// Copilot CLI 1.0.83 sandboxes commands itself, and on Linux that sandbox
/// builds a network namespace cplt's seccomp filter denies with `EPERM`. The
/// override is what makes Copilot stand down instead of hanging on a sandbox it
/// cannot start, so it has to reach exactly the agent that needs it.
#[test]
fn copilot_sandbox_support_override_is_scoped_to_copilot() {
    use cplt::agent::Agent;
    use cplt::sandbox::copilot_sandbox_support_overridden;

    assert!(
        copilot_sandbox_support_overridden(&[], Agent::Copilot),
        "Copilot's own sandbox cannot start inside cplt's, so it must be told the host has none"
    );
    for agent in [Agent::Claude, Agent::OpenCode, Agent::Shell, Agent::Dsh] {
        assert!(
            !copilot_sandbox_support_overridden(&[], agent),
            "{agent:?} does not read this variable; cplt must not set it for them"
        );
    }
    assert!(
        !copilot_sandbox_support_overridden(
            &["COPILOT_CLI_SANDBOX_SUPPORT_OVERRIDE".to_string()],
            Agent::Copilot
        ),
        "an explicit pass-through returns the choice to the caller"
    );
    assert!(
        copilot_sandbox_support_overridden(&["UNRELATED".to_string()], Agent::Copilot),
        "an unrelated pass-through must not suppress the default"
    );
}

#[test]
fn playwright_mcp_sandbox_is_disabled_only_for_runtime_intent() {
    use cplt::sandbox::playwright_mcp_sandbox_disabled;

    assert!(
        playwright_mcp_sandbox_disabled(&[], true),
        "the browser opt-in must turn off a nested sandbox that cannot start in here"
    );
    assert!(
        !playwright_mcp_sandbox_disabled(&[], false),
        "without the opt-in cplt must not weaken a browser it was never asked to run"
    );
    assert!(
        !playwright_mcp_sandbox_disabled(&["PLAYWRIGHT_MCP_SANDBOX".to_string()], true),
        "an explicit pass-through returns the choice to the caller"
    );
    assert!(
        playwright_mcp_sandbox_disabled(&["UNRELATED".to_string()], true),
        "an unrelated pass-through must not suppress the default"
    );
}

#[test]
fn playwright_socket_dir_respects_explicit_pass_env_value() {
    let parent = make_env(&[("PWTEST_SOCKETS_DIR", "/caller/playwright-sockets")]);
    let extra_pass_env = ["PWTEST_SOCKETS_DIR".to_string()];
    let scratch = std::path::Path::new("/scratch/session");
    let socket_dir = std::path::Path::new("/private/tmp/cplt-pw-0123456789abcdef0123456789abcdef");

    let env = build_sandbox_env(
        &parent,
        &extra_pass_env,
        false,
        &[],
        Some(scratch),
        None,
        cplt::agent::Agent::Copilot,
    );
    assert_eq!(
        env.vars
            .iter()
            .find(|(key, _)| key == "PWTEST_SOCKETS_DIR")
            .map(|(_, value)| value.as_str()),
        Some("/caller/playwright-sockets"),
        "explicit --pass-env must preserve the caller's parent value"
    );
    assert_eq!(
        playwright_sockets_dir_override(&extra_pass_env, Some(socket_dir)),
        None,
        "explicit --pass-env must suppress cplt's automatic injection"
    );
}

// #180: the sandbox denies ~/.npmrc, and yarn 1 aborts on EACCES/EPERM where it
// tolerates ENOENT. Redirecting NPM_CONFIG_USERCONFIG at a nonexistent scratch
// path turns the denial into ENOENT — unless the user opted back in.

#[test]
fn npmrc_userconfig_redirected_by_default() {
    let parent = make_env(&[("HOME", "/Users/test")]);
    let scratch_dir = tempfile::tempdir().expect("tempdir");
    let scratch = scratch_dir.path();
    assert_eq!(
        npmrc_userconfig_override(&parent, Some(scratch), false),
        Some(scratch.join("npmrc")),
        "NPM_CONFIG_USERCONFIG should point at a nonexistent scratch path by default"
    );
    assert!(
        !scratch.join("npmrc").exists(),
        "the redirect target must not exist, or the read is not ENOENT"
    );
}

#[test]
fn npmrc_userconfig_not_redirected_when_user_allows_npmrc() {
    let parent = make_env(&[("HOME", "/Users/test")]);
    let scratch_dir = tempfile::tempdir().expect("tempdir");
    let scratch = scratch_dir.path();
    assert_eq!(
        npmrc_userconfig_override(&parent, Some(scratch), true),
        None,
        "allow.read ~/.npmrc means the user wants the real file — do not redirect"
    );
}

#[test]
fn npmrc_userconfig_not_redirected_when_user_set_it() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("NPM_CONFIG_USERCONFIG", "/Users/test/custom-npmrc"),
    ]);
    let scratch_dir = tempfile::tempdir().expect("tempdir");
    let scratch = scratch_dir.path();
    assert_eq!(
        npmrc_userconfig_override(&parent, Some(scratch), false),
        None,
        "a user-set NPM_CONFIG_USERCONFIG must not be clobbered"
    );
    // An empty value is treated as unset.
    let empty = make_env(&[("NPM_CONFIG_USERCONFIG", "")]);
    assert!(npmrc_userconfig_override(&empty, Some(scratch), false).is_some());
    // Including in the lowercase spelling npm and yarn also accept.
    let empty_lower = make_env(&[("npm_config_userconfig", "")]);
    assert!(npmrc_userconfig_override(&empty_lower, Some(scratch), false).is_some());
    // A non-empty lowercase one is still the user's own setting.
    let lower = make_env(&[("npm_config_userconfig", "/Users/test/custom-npmrc")]);
    assert_eq!(
        npmrc_userconfig_override(&lower, Some(scratch), false),
        None
    );
}

/// #234 follow-up: injecting only the uppercase key leaves an empty lowercase
/// one in the child env, and npm/yarn lowercase every `npm_config_*` key before
/// merging — so the empty string could win and put the `~/.npmrc` read back.
#[test]
fn npmrc_userconfig_lowercase_variants_are_removed() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("npm_config_userconfig", ""),
        ("NPM_CONFIG_USERCONFIG", ""),
        ("Npm_Config_UserConfig", ""),
        ("NPM_CONFIG_CACHE", "/tmp/cache"),
    ]);
    let mut stale = npmrc_userconfig_stale_variants(&parent);
    stale.sort_unstable();
    assert_eq!(
        stale,
        ["Npm_Config_UserConfig", "npm_config_userconfig"],
        "every spelling but the one we inject must be removed, and nothing else"
    );
    assert!(
        npmrc_userconfig_stale_variants(&make_env(&[("HOME", "/Users/test")])).is_empty(),
        "no variants means nothing to remove"
    );
}

#[test]
fn npmrc_userconfig_not_redirected_without_scratch_dir() {
    let parent = make_env(&[("HOME", "/Users/test")]);
    assert_eq!(
        npmrc_userconfig_override(&parent, None, false),
        None,
        "without a scratch dir there is no session-scoped writable location to point at"
    );
}

#[test]
fn npmrc_allowed_matches_a_plain_file() {
    let home = tempfile::tempdir().expect("tempdir");
    let npmrc = home.path().join(".npmrc");
    std::fs::write(&npmrc, "//registry/:_authToken=t\n").expect("write npmrc");

    assert!(
        !npmrc_explicitly_allowed(home.path(), &[]),
        "no allow.read entry means no opt-in"
    );
    assert!(
        npmrc_explicitly_allowed(
            home.path(),
            &[std::fs::canonicalize(&npmrc).expect("canonicalize")]
        ),
        "an allow.read of ~/.npmrc must register as an opt-in"
    );
}

#[test]
fn npmrc_allowed_matches_a_symlinked_npmrc() {
    // stow/chezmoi: ~/.npmrc -> ~/dotfiles/npmrc. Both --allow-read (canonicalize_paths)
    // and config allow.read (resolve_config_path) canonicalize, so extra_read holds the
    // link *target*. Comparing against the unresolved $HOME/.npmrc misses it, the flag
    // reads false, and the redirect silently ignores the token the user allowed.
    let home = tempfile::tempdir().expect("tempdir");
    let target = home.path().join("dotfiles-npmrc");
    std::fs::write(&target, "//registry/:_authToken=t\n").expect("write target");
    std::os::unix::fs::symlink(&target, home.path().join(".npmrc")).expect("symlink");

    let extra_read = vec![std::fs::canonicalize(&target).expect("canonicalize")];
    assert!(
        npmrc_explicitly_allowed(home.path(), &extra_read),
        "a symlinked ~/.npmrc allowed via its canonical target must still count as opt-in"
    );
}

#[test]
fn npmrc_allowed_tolerates_a_missing_npmrc() {
    // canonicalize fails when the file does not exist; the fallback must degrade to a
    // literal compare rather than panic. (allow.read of a missing path is dropped
    // upstream anyway, so this only has to be safe.)
    let home = tempfile::tempdir().expect("tempdir");
    assert!(!npmrc_explicitly_allowed(home.path(), &[]));
    assert!(npmrc_explicitly_allowed(
        home.path(),
        &[home.path().join(".npmrc")]
    ));
}

#[test]
fn env_scratch_dir_sets_tmpdir_vars() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("PATH", "/usr/bin"),
        ("TMPDIR", "/private/var/folders/old"),
    ]);
    let scratch = std::path::Path::new("/Users/test/.cplt-scratch/session123");
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        Some(scratch),
        None,
        cplt::agent::Agent::Copilot,
    );

    let tmpdir = env.vars.iter().find(|(k, _)| k == "TMPDIR");
    assert!(tmpdir.is_some(), "TMPDIR should be set");
    assert_eq!(
        tmpdir.unwrap().1,
        scratch.to_string_lossy(),
        "TMPDIR should point to scratch dir"
    );

    let gotmpdir = env.vars.iter().find(|(k, _)| k == "GOTMPDIR");
    assert!(gotmpdir.is_some(), "GOTMPDIR should be set");
    assert_eq!(gotmpdir.unwrap().1, scratch.to_string_lossy());

    let tmp = env.vars.iter().find(|(k, _)| k == "TMP");
    assert!(tmp.is_some(), "TMP should be set");

    let temp = env.vars.iter().find(|(k, _)| k == "TEMP");
    assert!(temp.is_some(), "TEMP should be set");

    let gocache = env.vars.iter().find(|(k, _)| k == "GOCACHE");
    assert!(gocache.is_some(), "GOCACHE should be set");
    assert_eq!(
        gocache.unwrap().1,
        scratch.to_string_lossy(),
        "GOCACHE should point to scratch dir for exec permissions"
    );
}

#[test]
fn env_scratch_dir_no_duplicate_tmpdir() {
    let parent = make_env(&[("HOME", "/Users/test"), ("TMPDIR", "/old/tmp")]);
    let scratch = std::path::Path::new("/new/scratch");
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        Some(scratch),
        None,
        cplt::agent::Agent::Copilot,
    );

    let tmpdir_count = env.vars.iter().filter(|(k, _)| k == "TMPDIR").count();
    assert_eq!(tmpdir_count, 1, "TMPDIR should appear exactly once");
}

#[test]
fn env_scratch_dir_respects_pass_env_override() {
    let parent = make_env(&[("HOME", "/Users/test"), ("TMPDIR", "/custom/tmp")]);
    let extra = vec!["TMPDIR".to_string()];
    let scratch = std::path::Path::new("/scratch/dir");
    let env = build_sandbox_env(
        &parent,
        &extra,
        false,
        &[],
        Some(scratch),
        None,
        cplt::agent::Agent::Copilot,
    );

    let tmpdir = env.vars.iter().find(|(k, _)| k == "TMPDIR");
    assert!(tmpdir.is_some());
    assert_eq!(
        tmpdir.unwrap().1,
        "/custom/tmp",
        "user's explicit --pass-env TMPDIR should override scratch dir"
    );
}

#[test]
fn env_no_scratch_dir_passes_system_tmpdir() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("TMPDIR", "/private/var/folders/xx"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    let tmpdir = env.vars.iter().find(|(k, _)| k == "TMPDIR");
    assert!(tmpdir.is_some());
    assert_eq!(
        tmpdir.unwrap().1,
        "/private/var/folders/xx",
        "without scratch dir, system TMPDIR should pass through"
    );
}

// ============================================================
// build_sandbox_env — JAVA_TOOL_OPTIONS tmpdir injection
// ============================================================

#[test]
fn env_scratch_dir_injects_java_tool_options() {
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let scratch = std::path::Path::new("/scratch/session123");
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        Some(scratch),
        None,
        cplt::agent::Agent::Copilot,
    );

    let jto = env.vars.iter().find(|(k, _)| k == "JAVA_TOOL_OPTIONS");
    assert!(jto.is_some(), "JAVA_TOOL_OPTIONS should be injected");
    let val = &jto.unwrap().1;
    assert!(
        val.contains("-Djava.io.tmpdir=/scratch/session123"),
        "should contain java.io.tmpdir: {val}"
    );
    assert!(
        val.contains("-Djansi.tmpdir=/scratch/session123"),
        "should contain jansi.tmpdir: {val}"
    );
    assert!(
        val.contains("-Djava.rmi.server.hostname=localhost"),
        "should contain rmi hostname: {val}"
    );
    #[cfg(target_os = "macos")]
    assert!(
        val.contains("-Djava.net.preferIPv4Stack=true"),
        "should contain preferIPv4Stack on macOS: {val}"
    );
}

#[test]
fn env_scratch_dir_appends_to_existing_java_tool_options() {
    let parent = make_env(&[("HOME", "/Users/test"), ("JAVA_TOOL_OPTIONS", "-Xmx512m")]);
    let scratch = std::path::Path::new("/scratch/session123");
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        Some(scratch),
        None,
        cplt::agent::Agent::Copilot,
    );

    let jto = env.vars.iter().find(|(k, _)| k == "JAVA_TOOL_OPTIONS");
    assert!(jto.is_some());
    let val = &jto.unwrap().1;
    assert!(
        val.starts_with("-Xmx512m "),
        "should preserve existing flags: {val}"
    );
    assert!(
        val.contains("-Djava.io.tmpdir=/scratch/session123"),
        "should append java.io.tmpdir: {val}"
    );
}

/// `--inherit-env` keeps the user's own JVM flags too, before cplt's: the JVM
/// uses the last value of a repeated property.
#[test]
fn env_inherit_appends_to_existing_java_tool_options() {
    let jto = |own: &str, inherit: bool| {
        let env = build_sandbox_env(
            &make_env(&[("HOME", "/Users/test"), ("JAVA_TOOL_OPTIONS", own)]),
            &[],
            inherit,
            &[],
            Some(std::path::Path::new("/scratch/s1")),
            Some(18080),
            cplt::agent::Agent::Shell,
        );
        let found: Vec<String> = env
            .vars
            .into_iter()
            .filter(|(k, _)| k == "JAVA_TOOL_OPTIONS")
            .map(|(_, v)| v)
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        found[0].clone()
    };
    let own = "-Xmx512m -Dhttp.proxyHost=192.0.2.1";
    let value = jto(own, true);
    assert_eq!(value, jto(own, false));
    assert!(
        value.starts_with(&format!("{own} -Djava.io.tmpdir=/scratch/s1 ")),
        "{value}"
    );
    assert!(
        value.rfind("-Dhttp.proxyHost=127.0.0.1") > value.find("-Dhttp.proxyHost=192.0.2.1"),
        "{value}"
    );
}

#[test]
fn env_scratch_dir_java_tool_options_respects_pass_env() {
    let parent = make_env(&[("HOME", "/Users/test"), ("JAVA_TOOL_OPTIONS", "-Xmx1g")]);
    let extra = vec!["JAVA_TOOL_OPTIONS".to_string()];
    let scratch = std::path::Path::new("/scratch/session123");
    let env = build_sandbox_env(
        &parent,
        &extra,
        false,
        &[],
        Some(scratch),
        None,
        cplt::agent::Agent::Copilot,
    );

    let jto = env.vars.iter().find(|(k, _)| k == "JAVA_TOOL_OPTIONS");
    assert!(jto.is_some());
    assert_eq!(
        jto.unwrap().1,
        "-Xmx1g",
        "--pass-env JAVA_TOOL_OPTIONS should prevent injection"
    );
}

/// Gradle in the sandbox needs a registry it can write in every launch shape.
#[test]
fn env_gives_gradle_its_own_daemon_registry() {
    const PROP: &str = "-Dorg.gradle.daemon.registry.base=";
    let run_with =
        |inherit: bool, parent: &[(&str, &str)], pass: &[&str], scratch: Option<&str>| {
            let pass: Vec<String> = pass.iter().map(ToString::to_string).collect();
            let env = build_sandbox_env(
                &make_env(parent),
                &pass,
                inherit,
                &[],
                scratch.map(std::path::Path::new),
                None,
                cplt::agent::Agent::Shell,
            );
            let get = |name: &str| {
                env.vars
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default()
            };
            (get("JAVA_TOOL_OPTIONS"), get("GRADLE_OPTS"))
        };
    let run = |parent: &[(&str, &str)], pass: &[&str], scratch: Option<&str>| {
        run_with(false, parent, pass, scratch)
    };
    let home = ("HOME", "/Users/test");
    let scratch_flag = format!("{PROP}/scratch/s1/gradle-daemon");

    let (jvm, gradle) = run(&[home], &[], Some("/scratch/s1"));
    assert!(jvm.split(' ').any(|f| f == scratch_flag), "{jvm}");
    assert_eq!(gradle, scratch_flag);

    let (jvm, gradle) = run(
        &[home, ("JAVA_TOOL_OPTIONS", "-Xmx1g")],
        &["JAVA_TOOL_OPTIONS"],
        Some("/scratch/s1"),
    );
    assert_eq!(jvm, "-Xmx1g");
    assert_eq!(gradle, scratch_flag);

    let (_, gradle) = run(
        &[home, ("GRADLE_OPTS", "-Xmx2g")],
        &["GRADLE_OPTS"],
        Some("/scratch/s1"),
    );
    assert_eq!(gradle, format!("-Xmx2g {scratch_flag}"));

    let own = format!("{PROP}/elsewhere");
    let (_, gradle) = run(
        &[home, ("GRADLE_OPTS", &own)],
        &["GRADLE_OPTS"],
        Some("/scratch/s1"),
    );
    assert_eq!(gradle, own, "the user's own registry is kept");

    for (value, want) in [
        ("-Xmx2g", format!("-Xmx2g {scratch_flag}")),
        (&own, own.clone()),
    ] {
        let parent = [home, ("GRADLE_OPTS", value)];
        let (_, gradle) = run_with(true, &parent, &[], Some("/scratch/s1"));
        assert_eq!(gradle, want, "--inherit-env");
    }

    let (_, gradle) = run(&[home], &[], Some("/scratch dir/s1"));
    assert_eq!(gradle, format!("\"{PROP}/scratch dir/s1/gradle-daemon\""));

    let (_, gradle) = run(&[home], &[], None);
    let tmp = format!("{PROP}/Users/test/.gradle/.tmp/cplt-daemon-");
    assert!(gradle.starts_with(&tmp), "{gradle}");
    let (_, gradle) = run(&[home, ("GRADLE_USER_HOME", "/data/gradle")], &[], None);
    let tmp = format!("{PROP}/data/gradle/.tmp/cplt-daemon-");
    assert!(gradle.starts_with(&tmp), "{gradle}");
}

#[test]
fn env_no_scratch_dir_no_java_tool_options_injected() {
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    let jto = env.vars.iter().find(|(k, _)| k == "JAVA_TOOL_OPTIONS");
    assert!(
        jto.is_none(),
        "without scratch dir, JAVA_TOOL_OPTIONS should not be injected"
    );
}

#[test]
fn env_scratch_dir_no_jansi_tmpdir_env_var() {
    // JANSI_TMPDIR env var is NOT a thing — Jansi uses System.getProperty("jansi.tmpdir").
    // Verify we don't set it as an env var anymore.
    let parent = make_env(&[("HOME", "/Users/test")]);
    let scratch = std::path::Path::new("/scratch/session123");
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        Some(scratch),
        None,
        cplt::agent::Agent::Copilot,
    );

    let jansi = env.vars.iter().find(|(k, _)| k == "JANSI_TMPDIR");
    assert!(
        jansi.is_none(),
        "JANSI_TMPDIR env var should not be set (Jansi reads a Java system property, not an env var)"
    );
}

// ============================================================
// build_sandbox_env — GRADLE_MACOS_SANDBOX injection (macOS only)
// ============================================================

#[cfg(target_os = "macos")]
#[test]
fn env_injects_gradle_macos_sandbox_off() {
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let scratch = std::path::Path::new("/scratch/session123");
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        Some(scratch),
        None,
        cplt::agent::Agent::Copilot,
    );

    let gradle = env.vars.iter().find(|(k, _)| k == "GRADLE_MACOS_SANDBOX");
    assert!(
        gradle.is_some(),
        "GRADLE_MACOS_SANDBOX should be injected on macOS"
    );
    assert_eq!(gradle.unwrap().1, "off");
}

#[cfg(target_os = "macos")]
#[test]
fn env_gradle_macos_sandbox_respects_pass_env() {
    let parent = make_env(&[("HOME", "/Users/test"), ("GRADLE_MACOS_SANDBOX", "on")]);
    let extra = vec!["GRADLE_MACOS_SANDBOX".to_string()];
    let scratch = std::path::Path::new("/scratch/session123");
    let env = build_sandbox_env(
        &parent,
        &extra,
        false,
        &[],
        Some(scratch),
        None,
        cplt::agent::Agent::Copilot,
    );

    let gradle = env.vars.iter().find(|(k, _)| k == "GRADLE_MACOS_SANDBOX");
    // With --pass-env, user's value should be preserved
    assert!(gradle.is_some());
    assert_eq!(
        gradle.unwrap().1,
        "on",
        "--pass-env should prevent injection of GRADLE_MACOS_SANDBOX=off"
    );
}

// ============================================================
// build_sandbox_env — DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER injection
// ============================================================

#[test]
fn env_injects_dotnet_do_not_use_msbuild_server() {
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    let dotnet = env
        .vars
        .iter()
        .find(|(k, _)| k == "DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER");
    assert!(
        dotnet.is_some(),
        "DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER should always be injected to disable persistent server reuse"
    );
    assert_eq!(dotnet.unwrap().1, "1");
}

#[test]
fn env_dotnet_do_not_use_msbuild_server_respects_pass_env() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER", "0"),
    ]);
    let extra = vec!["DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER".to_string()];
    let env = build_sandbox_env(
        &parent,
        &extra,
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );

    let dotnet = env
        .vars
        .iter()
        .find(|(k, _)| k == "DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER");
    assert!(dotnet.is_some());
    assert_eq!(
        dotnet.unwrap().1,
        "0",
        "--pass-env should prevent forcing DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER=1"
    );
}

/// `GOFLAGS` from the user's shell reaches the sandbox unchanged, so
/// `GOFLAGS=-buildvcs=false` fixes Go builds in a git worktree (#617).
#[test]
fn env_goflags_passes_through() {
    let parent = make_env(&[("HOME", "/Users/test"), ("GOFLAGS", "-buildvcs=false")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );
    let goflags = env.vars.iter().find(|(k, _)| k == "GOFLAGS");
    assert_eq!(goflags.map(|(_, v)| v.as_str()), Some("-buildvcs=false"));
}

// ============================================================
// NODE_OPTIONS sanitization — strip dangerous preload flags
// ============================================================

#[test]
fn env_node_options_strips_require() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        (
            "NODE_OPTIONS",
            "--require /tmp/evil.js --max-old-space-size=4096",
        ),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );
    let node_opts = env.vars.iter().find(|(k, _)| k == "NODE_OPTIONS");
    assert!(node_opts.is_some());
    assert_eq!(node_opts.unwrap().1, "--max-old-space-size=4096");
}

#[test]
fn env_node_options_strips_loader() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("NODE_OPTIONS", "--loader=./evil.mjs --no-warnings"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );
    let node_opts = env.vars.iter().find(|(k, _)| k == "NODE_OPTIONS");
    assert!(node_opts.is_some());
    assert_eq!(node_opts.unwrap().1, "--no-warnings");
}

#[test]
fn env_node_options_strips_import() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        (
            "NODE_OPTIONS",
            "--import ./register.js --dns-result-order=ipv4first",
        ),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );
    let node_opts = env.vars.iter().find(|(k, _)| k == "NODE_OPTIONS");
    assert!(node_opts.is_some());
    assert_eq!(node_opts.unwrap().1, "--dns-result-order=ipv4first");
}

#[test]
fn env_node_options_removes_entirely_if_only_dangerous() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        ("NODE_OPTIONS", "--require /tmp/evil.js -r ./other.js"),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );
    let node_opts = env.vars.iter().find(|(k, _)| k == "NODE_OPTIONS");
    assert!(
        node_opts.is_none(),
        "NODE_OPTIONS should be removed entirely when only dangerous flags remain"
    );
}

#[test]
fn env_node_options_preserves_safe_flags() {
    let parent = make_env(&[
        ("HOME", "/Users/test"),
        (
            "NODE_OPTIONS",
            "--max-old-space-size=8192 --openssl-legacy-provider --no-warnings",
        ),
    ]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        None,
        cplt::agent::Agent::Copilot,
    );
    let node_opts = env.vars.iter().find(|(k, _)| k == "NODE_OPTIONS");
    assert!(node_opts.is_some());
    assert_eq!(
        node_opts.unwrap().1,
        "--max-old-space-size=8192 --openssl-legacy-provider --no-warnings"
    );
}

#[test]
fn config_parses_scratch_dir() {
    use cplt::config::Config;
    let config: Config = toml::from_str("[sandbox]\nscratch_dir = true\n").unwrap();
    assert_eq!(config.sandbox.scratch_dir, Some(true));
}

#[test]
fn config_parses_allow_tmp_exec() {
    use cplt::config::Config;
    let config: Config = toml::from_str("[sandbox]\nallow_tmp_exec = true\n").unwrap();
    assert_eq!(config.sandbox.allow_tmp_exec, Some(true));
}

// ============================================================
// Config validation (unknown key detection)
// ============================================================

/// The [audit] section was settable, displayed, and read by nothing (#309).
/// `cplt config set audit.enabled true` must now refuse at the point of
/// writing rather than store a line no code will ever consult, and the refusal
/// must not read as a typo — it names why the section is gone and what works.
#[test]
fn audit_section_keys_are_refused_by_config_set() {
    use cplt::config::lookup_key;
    for key in [
        "audit.enabled",
        "audit.destination",
        "audit.level",
        "audit.format",
    ] {
        let err = lookup_key(key)
            .err()
            .unwrap_or_else(|| panic!("{key} must not be settable: nothing consumes it"))
            .to_string();
        assert!(
            err.contains("[audit] section was removed") && err.contains("#309"),
            "refusal must explain the removal, got: {err}"
        );
        assert!(
            err.contains("sandbox.audit"),
            "refusal must name the live post-session report key: {err}"
        );
    }
}

/// `sandbox.audit` is a different, working key — the post-session
/// project-change report. Removing the [audit] section must not touch it.
#[test]
fn sandbox_audit_stays_a_real_key() {
    use cplt::config::lookup_key;
    assert!(
        lookup_key("sandbox.audit").is_ok(),
        "sandbox.audit is consumed by audit::run and must remain settable"
    );
}

/// An `[audit]` block already on disk must still LOAD (unknown keys are
/// ignored at runtime), and `config validate` must explain the removal rather
/// than emit a bare "unknown key".
#[test]
fn stale_audit_section_validates_with_the_removal_message() {
    use cplt::config::{Config, DiagnosticLevel, validate_config};
    let toml = "[audit]\nenabled = true\ndestination = \"stderr\"\n";
    assert!(
        Config::parse(toml).is_ok(),
        "a config file with a stale [audit] section must still load"
    );
    let diagnostics = validate_config(toml);
    assert!(
        diagnostics.iter().any(|d| d.level == DiagnosticLevel::Error
            && d.message.contains("[audit] section was removed")),
        "validate must explain the removal: {:?}",
        diagnostics.iter().map(|d| &d.message).collect::<Vec<_>>()
    );
}

#[test]
fn validate_catches_typo_in_sandbox_key() {
    use cplt::config::{DiagnosticLevel, validate_config};
    let diagnostics = validate_config("[sandbox]\ninherit_evn = true\n");
    assert!(diagnostics.iter().any(|d| {
        d.level == DiagnosticLevel::Error
            && d.message.contains("inherit_evn")
            && d.message.contains("did you mean")
    }));
}

#[test]
fn validate_catches_unknown_proxy_key() {
    use cplt::config::{DiagnosticLevel, validate_config};
    // `tiemout` is a typo of the real `timeout` field — it must be flagged.
    let diagnostics = validate_config("[proxy]\nenabled = true\ntiemout = 30\n");
    assert!(
        diagnostics
            .iter()
            .any(|d| { d.level == DiagnosticLevel::Error && d.message.contains("tiemout") })
    );
}

#[test]
fn validate_accepts_all_valid_keys() {
    use cplt::config::validate_config;
    let toml = r#"
[proxy]
enabled = false
port = 18080
blocked_domains = "file.txt"
allowed_domains = "file.txt"
default_allowlist = false
log_file = "log.txt"

[allow]
read = []
write = []
ports = []
localhost = []

[deny]
paths = []

[sandbox]
validate = true
allow_env_files = false
allow_localhost_any = false
pass_env = []
repo_dirs = []
inherit_env = false
allow_lifecycle_scripts = false
allow_gpg_signing = false
deny_clipboard = true
allow_tmp_exec = false
scratch_dir = false
quiet = false
allow_cache_exec = []
allow_cache_exec_any = false
"#;
    let diagnostics = validate_config(toml);
    let errors: Vec<_> = diagnostics
        .iter()
        .filter(|d| d.level == cplt::config::DiagnosticLevel::Error)
        .collect();
    assert!(errors.is_empty(), "all valid keys should pass: {errors:?}");
}

#[test]
fn config_from_str_round_trips() {
    use cplt::config::Config;
    let toml = "[proxy]\nenabled = true\nport = 1234\n";
    let config = Config::parse(toml).unwrap();
    assert_eq!(config.proxy.enabled, Some(true));
    assert_eq!(config.proxy.port, Some(1234));
}

// ============================================================
// Docker access (--allow-docker)
// ============================================================

#[test]
fn profile_docker_disabled_by_default() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    // .docker should be denied
    assert!(
        p.contains(r#"(deny file-read* (subpath "/Users/test/.docker"))"#),
        "Profile must deny .docker by default"
    );
    // No docker socket allows
    assert!(
        !p.contains("docker.sock"),
        "Profile must not mention docker.sock when allow_docker is false"
    );
}

#[test]
fn profile_docker_enabled_allows_config_and_sockets() {
    let p = generate_profile(
        &SandboxConfig {
            allow_docker: true,
            allow_rootless_docker: false,
            ..base_profile_options()
        },
        &[],
    );
    // Should allow read of ~/.docker
    assert!(
        p.contains(r#"(allow file-read* (subpath "/Users/test/.docker"))"#),
        "Profile must allow reading ~/.docker when --allow-docker is set"
    );
    // Should deny write to ~/.docker
    assert!(
        p.contains(r#"(deny file-write* (subpath "/Users/test/.docker"))"#),
        "Profile must deny write to ~/.docker"
    );
    // Should re-deny sensitive trust directory
    assert!(
        p.contains(r#"(deny file-read* (subpath "/Users/test/.docker/trust/private"))"#),
        "Profile must re-deny ~/.docker/trust/private"
    );
    // Should allow Colima socket
    assert!(
        p.contains(
            r#"(allow network-outbound (literal "/Users/test/.colima/default/docker.sock"))"#
        ),
        "Profile must allow outbound to Colima Docker socket"
    );
    // Should allow /private/var/run/docker.sock
    assert!(
        p.contains(r#"(allow network-outbound (literal "/private/var/run/docker.sock"))"#),
        "Profile must allow outbound to /private/var/run/docker.sock"
    );
    // Should allow OrbStack socket
    assert!(
        p.contains(r#"(allow network-outbound (literal "/Users/test/.orbstack/run/docker.sock"))"#),
        "Profile must allow outbound to OrbStack Docker socket"
    );
    // Should allow Podman Machine socket
    assert!(
        p.contains(r#"(allow network-outbound (literal "/Users/test/.local/share/containers/podman/machine/podman.sock"))"#),
        "Profile must allow outbound to Podman Machine socket"
    );
    // Should allow read of ~/.config/containers (Podman config)
    assert!(
        p.contains(r#"(allow file-read* (subpath "/Users/test/.config/containers"))"#),
        "Profile must allow reading ~/.config/containers for Podman config"
    );
}

#[test]
fn profile_docker_withholds_the_overlapping_reallow() {
    let p = generate_profile(
        &SandboxConfig {
            extra_deny: &[std::path::PathBuf::from("/Users/test/.docker")],
            named_roots: &[],
            named_root_git_dirs: &[],
            managed_worktree_root: None,
            worktree_socket: None,
            mcp_socket: None,
            allow_docker: true,
            allow_rootless_docker: false,
            ..base_profile_options()
        },
        &[],
    );
    // The overlapping re-allow is withheld — deny-path wins for ~/.docker...
    assert!(
        p.contains("Docker re-allow withheld"),
        "Profile must withhold the overlapping docker re-allow"
    );
    assert!(
        !p.contains(r#"(allow file-read* (subpath "/Users/test/.docker"))"#),
        "Profile must not allow .docker when deny-path overlaps"
    );
    // ...but the rest of the grant (containers, sockets) stays active.
    assert!(
        p.contains(r#"(allow file-read* (subpath "/Users/test/.config/containers"))"#),
        "Profile must keep unrelated docker re-allows when only ~/.docker is denied"
    );
}

/// A non-default colima profile (`colima start --profile work`) serves Docker at
/// `~/.colima/work/docker.sock`, which no fixed list can name (#209). The grant
/// is the socket alone: the profile's `colima.yaml` next to it stays
/// unwritable, and `~/.testcontainers.properties` is readable but not writable.
#[test]
fn profile_docker_grants_running_colima_profiles_only_their_socket() {
    let home = tempfile::tempdir().expect("tempdir");
    let profile = home.path().join(".colima").join("work");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::write(profile.join("colima.yaml"), "cpu: 2\n").unwrap();
    let sock = profile.join("docker.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind socket");
    let h = home.path().to_str().unwrap();

    let p = temp_env::with_vars_unset(["COLIMA_HOME", "XDG_CONFIG_HOME"], || {
        generate_profile(
            &SandboxConfig {
                home_dir: home.path(),
                allow_docker: true,
                allow_rootless_docker: false,
                ..base_profile_options()
            },
            &[],
        )
    });

    let sock = sock.to_str().unwrap();
    assert!(
        p.contains(&format!(r#"(allow network-outbound (literal "{sock}"))"#)),
        "the running non-default colima profile's socket must be granted"
    );
    assert!(
        p.contains(&format!(
            r#"(allow file-read* (literal "{h}/.testcontainers.properties"))"#
        )),
        "~/.testcontainers.properties must be readable with --allow-docker"
    );

    // No file allow may name the colima tree as a subpath: it holds lima's VM
    // ssh key under `~/.colima/_lima`. And no write allow may cover colima.yaml
    // or the properties file, as a literal or as a subpath of an ancestor,
    // under any of the filters a multi-filter line carries.
    let colima_subpath = format!(r#"subpath "{h}/.colima"#);
    let colima_yaml = profile.join("colima.yaml");
    let tc_props = home.path().join(".testcontainers.properties");
    for line in p.lines().filter(|l| l.starts_with("(allow file-")) {
        assert!(
            !line.contains(&colima_subpath),
            "the colima tree must not be granted as a subpath: {line}"
        );
        if !line.contains("file-write") {
            continue;
        }
        for quoted in line.split('"').skip(1).step_by(2) {
            for target in [&colima_yaml, &tc_props] {
                assert!(
                    !target.starts_with(quoted),
                    "{} must not be writable, but found: {line}",
                    target.display()
                );
            }
        }
    }
}

/// SBPL matches the resolved path, so a `~/.testcontainers.properties`
/// symlinked into a dotfiles repo needs its target granted as well. A link into
/// `~/.ssh` gets neither literal, and a `--deny-path` on the target withholds
/// both (#209).
#[test]
fn profile_docker_testcontainers_properties_follows_safe_symlinks_only() {
    use std::os::unix::fs::symlink;
    let home = tempfile::tempdir().expect("tempdir");
    let h = home.path();
    std::fs::create_dir_all(h.join("dotfiles")).unwrap();
    std::fs::create_dir_all(h.join(".ssh")).unwrap();
    std::fs::write(h.join("dotfiles/tc.properties"), "docker.host=x\n").unwrap();
    std::fs::write(h.join(".ssh/id_ed25519"), "key").unwrap();
    let link = h.join(".testcontainers.properties");
    let lit = |p: &std::path::Path| format!(r#"(allow file-read* (literal "{}"))"#, p.display());
    let profile = |deny: &[std::path::PathBuf]| {
        temp_env::with_vars_unset(["COLIMA_HOME", "XDG_CONFIG_HOME"], || {
            generate_profile(
                &SandboxConfig {
                    home_dir: h,
                    allow_docker: true,
                    allow_rootless_docker: false,
                    extra_deny: deny,
                    ..base_profile_options()
                },
                &[],
            )
        })
    };

    symlink(h.join("dotfiles/tc.properties"), &link).unwrap();
    let target = std::fs::canonicalize(&link).unwrap();
    let p = profile(&[]);
    assert!(p.contains(&lit(&link)), "the literal path must be readable");
    assert!(
        p.contains(&lit(&target)),
        "the symlink target must be readable"
    );
    let p = profile(std::slice::from_ref(&target));
    assert!(
        !p.contains(&lit(&link)) && !p.contains(&lit(&target)),
        "a deny on the target must withhold both literals"
    );

    std::fs::remove_file(&link).unwrap();
    symlink(h.join(".ssh/id_ed25519"), &link).unwrap();
    let key = std::fs::canonicalize(&link).unwrap();
    let p = profile(&[]);
    assert!(
        !p.contains(&lit(&link)) && !p.contains(&lit(&key)),
        "a link into ~/.ssh must not be granted"
    );
}

#[test]
fn profile_socket_allows_rules() {
    let p = generate_profile(
        &SandboxConfig {
            extra_socket: &[std::path::PathBuf::from(
                "/Users/test/.codex/codex-lsp/daemon/daemon.sock",
            )],
            ..base_profile_options()
        },
        &[],
    );

    assert!(
        p.contains(
            r#"(allow file-read* (literal "/Users/test/.codex/codex-lsp/daemon/daemon.sock"))"#
        ),
        "Profile must allow read access to the socket path"
    );
    assert!(
        p.contains(
            r#"(allow file-write* (literal "/Users/test/.codex/codex-lsp/daemon/daemon.sock"))"#
        ),
        "Profile must allow write access to the socket path"
    );
    assert!(
        p.contains(r#"(allow network-outbound (remote unix-socket (literal "/Users/test/.codex/codex-lsp/daemon/daemon.sock")))"#),
        "Profile must allow network-outbound to the socket path"
    );
    assert!(
        p.contains(r#"(allow network-bind (local unix-socket (literal "/Users/test/.codex/codex-lsp/daemon/daemon.sock")))"#),
        "Profile must allow network-bind to the socket path"
    );
    assert!(
        p.contains(r#"(allow network-inbound (local unix-socket (literal "/Users/test/.codex/codex-lsp/daemon/daemon.sock")))"#),
        "Profile must allow network-inbound to the socket path"
    );
}

#[test]
fn profile_socket_skipped_when_deny_path_overlaps() {
    let p = generate_profile(
        &SandboxConfig {
            extra_socket: &[std::path::PathBuf::from(
                "/Users/test/.codex/codex-lsp/daemon/daemon.sock",
            )],
            extra_deny: &[std::path::PathBuf::from("/Users/test/.codex")],
            named_roots: &[],
            named_root_git_dirs: &[],
            managed_worktree_root: None,
            worktree_socket: None,
            mcp_socket: None,
            ..base_profile_options()
        },
        &[],
    );

    assert!(
        p.contains("Socket access skipped: --deny-path overlaps with /Users/test/.codex/codex-lsp/daemon/daemon.sock"),
        "Profile must skip the socket rules when a parent directory is denied"
    );
    // #126 Tier 2: socket allows are emitted with `(literal ...)`, never
    // `(subpath ...)`, so the old `!contains(subpath …)` assertion targeted a
    // rule form that is never generated and could never catch a regression.
    // Target the actual `(literal ...)` form the socket rules use.
    assert!(
        !p.contains(
            r#"(allow file-read* (literal "/Users/test/.codex/codex-lsp/daemon/daemon.sock"))"#
        ),
        "Profile must not contain socket allows when parent dir is denied"
    );
    assert!(
        !p.contains(
            r#"(allow network-outbound (remote unix-socket (literal "/Users/test/.codex/codex-lsp/daemon/daemon.sock")))"#
        ),
        "Profile must not contain socket network allows when parent dir is denied"
    );
}

#[test]
fn profile_allow_cache_exec_subdir_adds_carveout() {
    let p = generate_profile(
        &SandboxConfig {
            allow_cache_exec: &["ms-playwright".to_string()],
            ..base_profile_options()
        },
        &[],
    );

    assert!(
        p.contains("(allow process-exec (subpath \"/Users/test/Library/Caches/ms-playwright\"))"),
        "allow-cache-exec should add process-exec for the subdir"
    );
    assert!(
        p.contains(
            "(allow file-map-executable (subpath \"/Users/test/Library/Caches/ms-playwright\"))"
        ),
        "allow-cache-exec should add file-map-executable for the subdir"
    );
    assert!(
        !p.contains("(allow process-exec (subpath \"/Users/test/Library/Caches\"))"),
        "allow-cache-exec should not allow exec from all of Library/Caches"
    );
}

#[test]
fn profile_allow_cache_exec_any_allows_all_caches() {
    let p = generate_profile(
        &SandboxConfig {
            allow_cache_exec_any: true,
            ..base_profile_options()
        },
        &[],
    );

    assert!(
        p.contains("(allow process-exec (subpath \"/Users/test/Library/Caches\"))"),
        "allow-cache-exec-any should allow exec from all of Library/Caches"
    );
    assert!(
        p.contains("(allow file-map-executable (subpath \"/Users/test/Library/Caches\"))"),
        "allow-cache-exec-any should allow file-map-executable from all of Library/Caches"
    );
}

#[test]
fn profile_default_denies_cache_exec() {
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );

    assert!(
        !p.contains("(allow process-exec (subpath \"/Users/test/Library/Caches\"))"),
        "by default, exec from Library/Caches must be blocked"
    );
}

#[test]
fn profile_allow_cache_exec_multiple_subdirs() {
    let p = generate_profile(
        &SandboxConfig {
            allow_cache_exec: &["ms-playwright".to_string(), "pnpm/dlx".to_string()],
            ..base_profile_options()
        },
        &[],
    );

    assert!(
        p.contains("(allow process-exec (subpath \"/Users/test/Library/Caches/ms-playwright\"))")
    );
    assert!(p.contains("(allow process-exec (subpath \"/Users/test/Library/Caches/pnpm/dlx\"))"));
    assert!(!p.contains("(allow process-exec (subpath \"/Users/test/Library/Caches\"))"));
}

#[test]
fn config_parses_allow_cache_exec() {
    use cplt::config::Config;
    let toml = "[sandbox]\nallow_cache_exec = [\"ms-playwright\", \"pnpm/dlx\"]\n";
    let config = Config::parse(toml).unwrap();
    assert_eq!(
        config.sandbox.allow_cache_exec,
        vec!["ms-playwright", "pnpm/dlx"]
    );
}

/// `allow.exec` reaches `Resolved` from config, and is flagged dangerous in the
/// registry so `config show` / `config validate` warn about it like
/// `allow_docker` does.
#[test]
fn config_parses_and_flags_allow_exec() {
    use cplt::config::{Config, DiagnosticLevel, lookup_key, validate_config};

    let toml = "[allow]\nexec = [\"/opt/tools\"]\n";
    let config = Config::parse(toml).unwrap();
    assert_eq!(config.allow.exec, vec!["/opt/tools".to_string()]);

    assert!(
        lookup_key("allow.exec").unwrap().dangerous,
        "allow.exec must be marked dangerous, like allow_docker"
    );

    let warnings: Vec<_> = validate_config(toml)
        .into_iter()
        .filter(|d| d.level == DiagnosticLevel::Warning)
        .collect();
    assert!(
        warnings.iter().any(|d| d.message.contains("allow.exec")),
        "a non-empty allow.exec must warn: {warnings:?}"
    );
}

#[test]
fn config_parses_allow_cache_exec_any() {
    use cplt::config::Config;
    let toml = "[sandbox]\nallow_cache_exec_any = true\n";
    let config = Config::parse(toml).unwrap();
    assert_eq!(config.sandbox.allow_cache_exec_any, Some(true));
}

#[test]
fn config_validates_allow_cache_exec_keys() {
    use cplt::config::{DiagnosticLevel, validate_config};
    let toml = "[sandbox]\nallow_cache_exec = [\"ms-playwright\"]\nallow_cache_exec_any = false\n";
    let diagnostics = validate_config(toml);
    let errors: Vec<_> = diagnostics
        .iter()
        .filter(|d| d.level == DiagnosticLevel::Error)
        .collect();
    assert!(
        errors.is_empty(),
        "allow_cache_exec keys should be valid: {errors:?}"
    );
}

#[test]
fn allow_cache_exec_rejects_empty_string() {
    use cplt::config::{CliFlags, Config};
    let cases = [
        "[sandbox]\nallow_cache_exec = [\"\"]\n",
        "[sandbox]\nallow_cache_exec = [\"   \"]\n",
    ];
    for toml in cases {
        let result = Config::parse(toml).unwrap().merge(CliFlags::default());
        assert!(
            result.is_err(),
            "empty allow_cache_exec subdir should be rejected: {toml:?}"
        );
    }
}

#[test]
fn allow_cache_exec_rejects_path_traversal() {
    use cplt::config::{CliFlags, Config};
    let cases = ["../Applications", "ms-playwright/../../usr", ".", ".."];
    for bad in cases {
        let toml = format!("[sandbox]\nallow_cache_exec = [\"{bad}\"]\n");
        let result = Config::parse(&toml).unwrap().merge(CliFlags::default());
        assert!(
            result.is_err(),
            "allow_cache_exec subdir {bad:?} should be rejected as path traversal"
        );
    }
}

#[test]
fn allow_cache_exec_rejects_unsafe_chars() {
    use cplt::config::{CliFlags, Config};
    // \\ and \n are representable in TOML strings
    let cases = [
        "[sandbox]\nallow_cache_exec = [\"bad\\\\subdir\"]\n",
        "[sandbox]\nallow_cache_exec = [\"bad\\nsubdir\"]\n",
    ];
    for toml in cases {
        let result = Config::parse(toml).unwrap().merge(CliFlags::default());
        assert!(
            result.is_err(),
            "unsafe subdir should be rejected: {toml:?}"
        );
    }
}

#[test]
fn profile_cache_exec_carveout_comes_after_exec_deny() {
    // The carve-out must appear after the broad exec-deny rules for last-match-wins to work.
    let p = generate_profile(
        &SandboxConfig {
            allow_cache_exec: &["ms-playwright".to_string()],
            ..base_profile_options()
        },
        &[],
    );
    let deny_pos = p
        .find("(deny process-exec")
        .expect("profile must contain a process-exec deny rule");
    let allow_pos = p
        .find("(allow process-exec (subpath \"/Users/test/Library/Caches/ms-playwright\"))")
        .expect("profile must contain the cache-exec carve-out");
    assert!(
        allow_pos > deny_pos,
        "cache-exec carve-out must appear after exec deny rules for last-match-wins to apply"
    );
}

#[test]
fn validate_config_warns_on_allow_cache_exec_any() {
    use cplt::config::{DiagnosticLevel, validate_config};
    let toml = "[sandbox]\nallow_cache_exec_any = true\n";
    let diagnostics = validate_config(toml);
    let has_warning = diagnostics
        .iter()
        .any(|d| d.level == DiagnosticLevel::Warning && d.message.contains("allow_cache_exec_any"));
    assert!(
        has_warning,
        "validate_config should warn when allow_cache_exec_any = true"
    );
}

// ── repo_key_target mapping tests ────────────────────────────────────

#[test]
fn repo_key_target_maps_sandbox_booleans_to_propose() {
    use cplt::config::{RepoKeyTarget, lookup_key, repo_key_target};

    let propose_keys = [
        "sandbox.allow_jvm_attach",
        "sandbox.allow_msbuild",
        "sandbox.allow_localhost_any",
        "sandbox.allow_docker",
        "sandbox.allow_tmp_exec",
        "sandbox.allow_gpg_signing",
        "sandbox.allow_lifecycle_scripts",
        "sandbox.allow_browser",
        "sandbox.allow_env_files",
    ];

    for key_str in propose_keys {
        let info = lookup_key(key_str).unwrap();
        assert_eq!(
            repo_key_target(info),
            Some(RepoKeyTarget::ProposeBool),
            "{key_str} should map to ProposeBool"
        );
    }
}

#[test]
fn repo_key_target_maps_allow_arrays_to_propose_allow() {
    use cplt::config::{RepoKeyTarget, lookup_key, repo_key_target};

    let cases = [
        ("allow.read", "read"),
        ("allow.write", "write"),
        ("allow.ports", "ports"),
        ("allow.localhost", "localhost"),
    ];

    for (key_str, expected_field) in cases {
        let info = lookup_key(key_str).unwrap();
        assert_eq!(
            repo_key_target(info),
            Some(RepoKeyTarget::ProposeAllow(expected_field)),
            "{key_str} should map to ProposeAllow(\"{expected_field}\")"
        );
    }
}

#[test]
fn repo_key_target_maps_deny_keys() {
    use cplt::config::{RepoKeyTarget, lookup_key, repo_key_target};

    let info = lookup_key("deny.paths").unwrap();
    assert_eq!(repo_key_target(info), Some(RepoKeyTarget::Deny("paths")));

    let info = lookup_key("deny.env").unwrap();
    assert_eq!(repo_key_target(info), Some(RepoKeyTarget::Deny("env")));
}

#[test]
fn repo_key_target_maps_proxy_private_domains() {
    use cplt::config::{RepoKeyTarget, lookup_key, repo_key_target};

    let info = lookup_key("proxy.allow_private_domains").unwrap();
    assert_eq!(
        repo_key_target(info),
        Some(RepoKeyTarget::ProposeProxy("allow_private_domains"))
    );
}

#[test]
fn repo_key_target_rejects_machine_specific_keys() {
    use cplt::config::{lookup_key, repo_key_target};

    let rejected = [
        "sandbox.quiet",
        "sandbox.validate",
        "sandbox.scratch_dir",
        // `inherit_env` stays rejected: it passes the whole environment, so a
        // repo could not enumerate what it is asking for and a reviewer could
        // not see it. `pass_env` names variables one at a time, which is why it
        // moved to `[propose]` (#443) and is asserted below instead.
        "sandbox.inherit_env",
        "proxy.enabled",
        "proxy.port",
        "proxy.log_file",
        "proxy.log_level",
        "proxy.blocked_domains",
        "proxy.allowed_domains",
    ];

    for key_str in rejected {
        let info = lookup_key(key_str).unwrap();
        assert_eq!(
            repo_key_target(info),
            None,
            "{key_str} should be rejected in repo config"
        );
    }

    // The deliberate exception (#443). The old refusal said environment
    // variables are machine-specific and not project policy; plenty are the
    // application's — NODE_ENV, TZ, SPRING_PROFILES_ACTIVE — and none of those
    // is sensitive. The real hazard is that the name is resolved against the
    // *parent's* environment, which is what `[propose]` plus a per-machine
    // acceptance is for.
    let pass_env = lookup_key("sandbox.pass_env").unwrap();
    assert!(
        matches!(
            repo_key_target(pass_env),
            Some(cplt::config::RepoKeyTarget::ProposeStrArray("pass_env"))
        ),
        "sandbox.pass_env is proposable, and nothing else changed about it"
    );
}

#[test]
fn set_repo_value_propose_bool_true() {
    use cplt::config::{lookup_key, repo_key_target, set_repo_value_in_doc};

    let mut doc = toml_edit::DocumentMut::new();
    let info = lookup_key("sandbox.allow_jvm_attach").unwrap();
    let target = repo_key_target(info).unwrap();

    set_repo_value_in_doc(&mut doc, info, target, "true", false).unwrap();

    let output = doc.to_string();
    assert!(
        output.contains("[propose]"),
        "should have [propose]: {output}"
    );
    assert!(
        output.contains("allow_jvm_attach = true"),
        "should have key=true: {output}"
    );
}

#[test]
fn set_repo_value_propose_bool_false_rejected() {
    use cplt::config::{lookup_key, repo_key_target, set_repo_value_in_doc};

    let mut doc = toml_edit::DocumentMut::new();
    let info = lookup_key("sandbox.allow_jvm_attach").unwrap();
    let target = repo_key_target(info).unwrap();

    let result = set_repo_value_in_doc(&mut doc, info, target, "false", false);
    assert!(result.is_err(), "false should be rejected");
    assert!(
        result.unwrap_err().to_string().contains("no effect"),
        "error should mention no effect"
    );
}

#[test]
fn set_repo_value_propose_allow_array() {
    use cplt::config::{lookup_key, repo_key_target, set_repo_value_in_doc};

    let mut doc = toml_edit::DocumentMut::new();
    let info = lookup_key("allow.read").unwrap();
    let target = repo_key_target(info).unwrap();

    set_repo_value_in_doc(&mut doc, info, target, "~/.gradle", false).unwrap();
    set_repo_value_in_doc(&mut doc, info, target, "~/.m2", false).unwrap();
    // Duplicate should be idempotent
    set_repo_value_in_doc(&mut doc, info, target, "~/.gradle", false).unwrap();

    let output = doc.to_string();
    assert!(
        output.contains("[propose.allow]"),
        "needs section: {output}"
    );
    assert_eq!(
        output.matches("~/.gradle").count(),
        1,
        "no duplicates: {output}"
    );
    assert!(output.contains("~/.m2"), "second value: {output}");
}

#[test]
fn set_repo_value_propose_port_array() {
    use cplt::config::{lookup_key, repo_key_target, set_repo_value_in_doc};

    let mut doc = toml_edit::DocumentMut::new();
    let info = lookup_key("allow.ports").unwrap();
    let target = repo_key_target(info).unwrap();

    set_repo_value_in_doc(&mut doc, info, target, "8080", false).unwrap();
    set_repo_value_in_doc(&mut doc, info, target, "9090", false).unwrap();

    let output = doc.to_string();
    assert!(output.contains("8080"), "should have 8080: {output}");
    assert!(output.contains("9090"), "should have 9090: {output}");
}

#[test]
fn set_repo_value_deny_paths() {
    use cplt::config::{lookup_key, repo_key_target, set_repo_value_in_doc};

    let mut doc = toml_edit::DocumentMut::new();
    let info = lookup_key("deny.paths").unwrap();
    let target = repo_key_target(info).unwrap();

    set_repo_value_in_doc(&mut doc, info, target, "~/secrets", false).unwrap();

    let output = doc.to_string();
    assert!(output.contains("[deny]"), "needs [deny]: {output}");
    assert!(output.contains("\"~/secrets\""), "needs path: {output}");
}

#[test]
fn set_repo_value_unset_removes_bool() {
    use cplt::config::{lookup_key, repo_key_target, set_repo_value_in_doc};

    let mut doc = toml_edit::DocumentMut::new();
    let info = lookup_key("sandbox.allow_jvm_attach").unwrap();
    let target = repo_key_target(info).unwrap();

    // Set then unset
    set_repo_value_in_doc(&mut doc, info, target, "true", false).unwrap();
    set_repo_value_in_doc(&mut doc, info, target, "", true).unwrap();

    let output = doc.to_string();
    assert!(
        !output.contains("allow_jvm_attach"),
        "key should be gone: {output}"
    );
}

#[test]
fn set_repo_value_unset_removes_array_element() {
    use cplt::config::{lookup_key, repo_key_target, set_repo_value_in_doc};

    let mut doc = toml_edit::DocumentMut::new();
    let info = lookup_key("allow.read").unwrap();
    let target = repo_key_target(info).unwrap();

    set_repo_value_in_doc(&mut doc, info, target, "~/.gradle", false).unwrap();
    set_repo_value_in_doc(&mut doc, info, target, "~/.m2", false).unwrap();
    // Remove one element
    set_repo_value_in_doc(&mut doc, info, target, "~/.gradle", true).unwrap();

    let output = doc.to_string();
    assert!(!output.contains("~/.gradle"), "removed: {output}");
    assert!(output.contains("~/.m2"), "kept: {output}");
}

// ============================================================
// Chromium runtime rules (allow_cache_exec = ["ms-playwright"] or subpath)
// ============================================================

fn playwright_profile(
    allow_cache_exec: &[String],
    allow_cache_exec_any: bool,
    socket_dir: Option<&std::path::Path>,
) -> String {
    generate_profile_with_playwright_socket_dir(
        &SandboxConfig {
            allow_cache_exec,
            allow_cache_exec_any,
            ..base_profile_options()
        },
        &[],
        socket_dir,
    )
}

#[test]
fn playwright_socket_dir_validation_enforces_shape_and_length_budget() {
    let valid = std::path::Path::new("/private/tmp/cplt-pw-0123456789abcdef0123456789abcdef");
    validate_playwright_socket_dir(valid).unwrap();
    assert!(valid.as_os_str().len() <= PLAYWRIGHT_SOCKET_BASE_MAX_BYTES);
    assert!(
        valid.as_os_str().len() + PLAYWRIGHT_SOCKET_WORST_CASE_SUFFIX.len()
            < PLAYWRIGHT_SOCKET_PATH_LIMIT
    );

    for invalid in [
        "/private/tmp",
        "/private/tmp/cplt-pw-0123456789ABCDEF0123456789ABCDEF",
        "/private/tmp/cplt-pw-0123456789abcdef",
        "/private/tmp/not-cplt-pw-0123456789abcdef0123456789abcdef",
        "/projects/app/cplt-pw-0123456789abcdef0123456789abcdef",
        "/private/tmp/nested/cplt-pw-0123456789abcdef0123456789abcdef",
        "/private/tmp/cplt-pw-0123456789abcdef0123456789abcde\"",
    ] {
        assert!(
            validate_playwright_socket_dir(std::path::Path::new(invalid)).is_err(),
            "unsafe Playwright socket path must be rejected: {invalid:?}"
        );
    }
}

#[test]
fn playwright_socket_rules_are_exactly_scoped_for_runtime_intent() {
    let socket_dir = std::path::Path::new("/private/tmp/cplt-pw-0123456789abcdef0123456789abcdef");
    let socket_path = socket_dir.to_string_lossy();
    let expected = [
        format!("(allow network-bind (local unix-socket (subpath \"{socket_path}\")))"),
        format!("(allow network-inbound (local unix-socket (subpath \"{socket_path}\")))"),
        format!("(allow network-outbound (remote unix-socket (subpath \"{socket_path}\")))"),
    ];

    for cache_entry in ["ms-playwright", "ms-playwright/chromium-1243"] {
        let profile = playwright_profile(&[cache_entry.to_string()], false, Some(socket_dir));
        let scoped_rules: Vec<_> = profile
            .lines()
            .filter(|line| line.contains(socket_path.as_ref()))
            .collect();
        assert_eq!(
            scoped_rules,
            expected.iter().map(String::as_str).collect::<Vec<_>>(),
            "{cache_entry:?} must emit only the three concrete socket operations"
        );
        assert!(
            !profile
                .contains("(allow network-bind (local unix-socket (subpath \"/private/tmp\")))")
        );
        assert!(
            !profile
                .contains("(allow network-inbound (local unix-socket (subpath \"/private/tmp\")))")
        );
        assert!(
            !profile.contains(
                "(allow network-outbound (remote unix-socket (subpath \"/private/tmp\")))"
            )
        );
        assert!(!profile.contains("/private/tmp/cplt-pw-fedcba9876543210fedcba9876543210"));
        assert!(
            !profile
                .contains("(allow network-bind (local unix-socket (subpath \"/projects/app\")))")
        );
        assert!(
            !profile.contains(
                "(allow network-bind (local unix-socket (subpath \"/scratch/session\")))"
            )
        );
        assert!(!profile.contains("/private/tmp/unrelated.sock"));
        assert!(!profile.contains("(allow process-exec (subpath \"/private/tmp/cplt-pw-"));
        assert!(!profile.contains("(allow file-map-executable (subpath \"/private/tmp/cplt-pw-"));
        assert!(profile.contains("(deny process-exec (subpath \"/private/tmp\"))"));
        assert!(profile.contains("(deny file-map-executable (subpath \"/private/tmp\"))"));
    }
}

#[test]
fn playwright_socket_rules_require_both_exact_intent_and_automatic_path() {
    let socket_dir = std::path::Path::new("/private/tmp/cplt-pw-0123456789abcdef0123456789abcdef");
    for (label, allow_cache_exec, allow_cache_exec_any, automatic_path) in [
        ("no intent", Vec::<String>::new(), false, Some(socket_dir)),
        (
            "unrelated intent",
            vec!["some-other-tool".to_string()],
            false,
            Some(socket_dir),
        ),
        (
            "near miss",
            vec!["ms-playwright-evil".to_string()],
            false,
            Some(socket_dir),
        ),
        (
            "allow cache exec any alone",
            Vec::<String>::new(),
            true,
            Some(socket_dir),
        ),
        (
            "no automatic path",
            vec!["ms-playwright".to_string()],
            false,
            None,
        ),
        (
            "unsafe automatic path",
            vec!["ms-playwright".to_string()],
            false,
            Some(std::path::Path::new("/private/tmp")),
        ),
    ] {
        let profile = playwright_profile(&allow_cache_exec, allow_cache_exec_any, automatic_path);
        assert!(
            !profile.contains("Per-session Playwright control sockets"),
            "{label} must not emit automatic Playwright socket rules"
        );
        assert!(
            !profile.contains(socket_dir.to_string_lossy().as_ref()),
            "{label} must not grant the candidate path"
        );
    }
}

const CHROME_FOR_TESTING_MACH_REGISTER_RULE: &str = r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.MachPortRendezvousServer\.[0-9]+$"))"#;
const CHROME_FOR_TESTING_APPS_MACH_REGISTER_PREFIX: &str =
    r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.apps\."#;
const CHROME_FOR_TESTING_APPS_MACH_REGISTER_SUFFIX: &str = r#"$"))"#;
const CHROME_FOR_TESTING_APPS_HASH_ATOM: &str = "[0-9A-F]";
const CHROME_FOR_TESTING_APPS_HASH_LENGTH: usize = 64;
const CYPRESS_MACH_REGISTER_RULE: &str = r#"(allow mach-register (global-name-regex #"^com\.electron\.cypress\.MachPortRendezvousServer\.[0-9]+$"))"#;
const CYPRESS_POWER_MONITOR_RULE: &str =
    r#"(allow iokit-open-user-client (iokit-user-client-class "RootDomainUserClient"))"#;

fn chrome_for_testing_apps_mach_register_rule() -> String {
    format!(
        "{CHROME_FOR_TESTING_APPS_MACH_REGISTER_PREFIX}{}{CHROME_FOR_TESTING_APPS_MACH_REGISTER_SUFFIX}",
        CHROME_FOR_TESTING_APPS_HASH_ATOM.repeat(CHROME_FOR_TESTING_APPS_HASH_LENGTH)
    )
}

#[test]
fn chromium_runtime_rules_emitted_for_ms_playwright() {
    let apps_mach_register_rule = chrome_for_testing_apps_mach_register_rule();
    let p = generate_profile(
        &SandboxConfig {
            allow_cache_exec: &["ms-playwright".to_string()],
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow syscall*)"),
        "syscall* required for Chromium Mach traps"
    );
    assert!(
        p.contains("(allow system-socket (socket-domain AF_UNIX))"),
        "system-socket must be scoped to AF_UNIX for Chromium IPC"
    );
    assert!(
        p.contains("(allow iokit-open-user-client)"),
        "iokit-open-user-client required for GPU probing"
    );
    assert!(
        p.contains(r#"(allow mach-register (global-name-regex #"^org\.chromium\..+$"))"#),
        "mach-register must be anchored with ^...$ and scoped to org.chromium.*"
    );
    assert!(
        p.contains(CHROME_FOR_TESTING_MACH_REGISTER_RULE),
        "Chrome for Testing mach-register must be fully anchored with a numeric PID suffix"
    );
    assert!(
        p.contains(&apps_mach_register_rule),
        "Chrome for Testing apps mach-register must be fully anchored with an uppercase SHA-256 suffix"
    );
    assert!(
        p.contains(r#"(regex #"^/private/var/folders/[^/]+/[^/]+/T/com\.google\.chrome\.for\.testing\.[^/]+/SingletonSocket$")"#),
        "SingletonSocket regex must use [^/]+/[^/]+ for var/folders segments and be fully anchored"
    );
}

#[test]
fn chromium_runtime_rules_emitted_for_ms_playwright_subpath() {
    // A user who pins a versioned subdirectory in allow_cache_exec should also
    // get the Chromium runtime rules — without them, Chrome segfaults even though
    // process-exec is allowed for the binary.
    let apps_mach_register_rule = chrome_for_testing_apps_mach_register_rule();
    let p = generate_profile(
        &SandboxConfig {
            allow_cache_exec: &["ms-playwright/chromium-1243".to_string()],
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains("(allow syscall*)"),
        "syscall* must be present for subpath entry"
    );
    assert!(
        p.contains("(allow system-socket (socket-domain AF_UNIX))"),
        "system-socket must be scoped to AF_UNIX for subpath entry"
    );
    assert!(
        p.contains(r#"(regex #"^/private/var/folders/[^/]+/[^/]+/T/com\.google\.chrome\.for\.testing\.[^/]+/SingletonSocket$")"#),
        "SingletonSocket regex must use [^/]+/[^/]+ for subpath entry"
    );
    assert!(
        p.contains(CHROME_FOR_TESTING_MACH_REGISTER_RULE),
        "Chrome for Testing mach-register must be present for versioned subpath entry"
    );
    assert!(
        p.contains(&apps_mach_register_rule),
        "Chrome for Testing apps mach-register must be present for versioned subpath entry"
    );
}

#[test]
fn chromium_runtime_rules_absent_by_default() {
    let apps_mach_register_rule = chrome_for_testing_apps_mach_register_rule();
    let p = generate_profile(
        &SandboxConfig {
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        !p.contains("(allow syscall*)"),
        "syscall* must not be emitted by default"
    );
    assert!(
        !p.contains("SingletonSocket"),
        "SingletonSocket rules must not be emitted by default"
    );
    assert!(
        !p.contains(CHROME_FOR_TESTING_MACH_REGISTER_RULE),
        "Chrome for Testing mach-register must not be emitted by default"
    );
    assert!(
        !p.contains(&apps_mach_register_rule),
        "Chrome for Testing apps mach-register must not be emitted by default"
    );
}

#[test]
fn chromium_runtime_rules_absent_for_unrelated_cache_exec() {
    // An unrelated allow_cache_exec entry must not trigger Chromium runtime rules.
    let apps_mach_register_rule = chrome_for_testing_apps_mach_register_rule();
    let p = generate_profile(
        &SandboxConfig {
            allow_cache_exec: &["some-other-tool".to_string()],
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        !p.contains("(allow syscall*)"),
        "syscall* must not be emitted for unrelated allow_cache_exec entry"
    );
    assert!(
        !p.contains("SingletonSocket"),
        "SingletonSocket rules must not be emitted for unrelated allow_cache_exec entry"
    );
    assert!(
        !p.contains(CHROME_FOR_TESTING_MACH_REGISTER_RULE),
        "Chrome for Testing mach-register must not be emitted for unrelated allow_cache_exec entry"
    );
    assert!(
        !p.contains(&apps_mach_register_rule),
        "Chrome for Testing apps mach-register must not be emitted for unrelated allow_cache_exec entry"
    );
}

#[test]
fn chromium_runtime_rules_absent_for_cache_exec_any_alone() {
    // allow_cache_exec_any grants broad process-exec but must NOT trigger the
    // Chromium-specific IPC/syscall rules without an explicit "ms-playwright" entry.
    let apps_mach_register_rule = chrome_for_testing_apps_mach_register_rule();
    let p = generate_profile(
        &SandboxConfig {
            allow_cache_exec_any: true,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        !p.contains("(allow syscall*)"),
        "syscall* must not be emitted when only allow_cache_exec_any is set"
    );
    assert!(
        !p.contains("SingletonSocket"),
        "SingletonSocket rules must not be emitted when only allow_cache_exec_any is set"
    );
    assert!(
        !p.contains(CHROME_FOR_TESTING_MACH_REGISTER_RULE),
        "Chrome for Testing mach-register must not be emitted when only allow_cache_exec_any is set"
    );
    assert!(
        !p.contains(&apps_mach_register_rule),
        "Chrome for Testing apps mach-register must not be emitted when only allow_cache_exec_any is set"
    );
}

#[test]
fn chromium_runtime_rules_absent_for_near_miss_names() {
    // Near-miss entries that look similar to "ms-playwright" but differ in the
    // first path component must NOT trigger Chromium runtime rules. This guards
    // against future refactors that might loosen the check (e.g., contains() or
    // starts_with without the trailing slash).
    for name in &[
        "ms-playwright-evil",
        "ms-playwrightx",
        "MS-PLAYWRIGHT",
        "not-ms-playwright",
        "xms-playwright",
    ] {
        let apps_mach_register_rule = chrome_for_testing_apps_mach_register_rule();
        let p = generate_profile(
            &SandboxConfig {
                allow_cache_exec: &[name.to_string()],
                ..base_profile_options()
            },
            &[],
        );
        assert!(
            !p.contains("(allow syscall*)"),
            "syscall* must not be emitted for near-miss entry {name:?}"
        );
        assert!(
            !p.contains("SingletonSocket"),
            "SingletonSocket must not be emitted for near-miss entry {name:?}"
        );
        assert!(
            !p.contains(CHROME_FOR_TESTING_MACH_REGISTER_RULE),
            "Chrome for Testing mach-register must not be emitted for near-miss entry {name:?}"
        );
        assert!(
            !p.contains(&apps_mach_register_rule),
            "Chrome for Testing apps mach-register must not be emitted for near-miss entry {name:?}"
        );
    }
}

#[test]
fn chromium_runtime_mach_register_rules_remain_narrow() {
    let expected_apps_mach_register_rule = chrome_for_testing_apps_mach_register_rule();
    let p = generate_profile(
        &SandboxConfig {
            allow_cache_exec: &["ms-playwright".to_string()],
            ..base_profile_options()
        },
        &[],
    );

    let mach_register_rules: Vec<_> = p
        .lines()
        .filter(|line| line.starts_with("(allow mach-register"))
        .collect();
    assert_eq!(
        mach_register_rules,
        [
            r#"(allow mach-register (global-name-regex #"^org\.chromium\..+$"))"#,
            CHROME_FOR_TESTING_MACH_REGISTER_RULE,
            expected_apps_mach_register_rule.as_str(),
        ],
        "only the three approved, fully anchored Chromium namespaces may be registered"
    );
    let apps_mach_register_rule = mach_register_rules
        .iter()
        .copied()
        .find(|rule| rule.starts_with(CHROME_FOR_TESTING_APPS_MACH_REGISTER_PREFIX))
        .expect("generated profile must contain the Chrome for Testing apps rule");
    let apps_hash_pattern = apps_mach_register_rule
        .strip_prefix(CHROME_FOR_TESTING_APPS_MACH_REGISTER_PREFIX)
        .and_then(|suffix| suffix.strip_suffix(CHROME_FOR_TESTING_APPS_MACH_REGISTER_SUFFIX))
        .expect("test helper must delimit the Chrome for Testing apps hash pattern");
    assert_eq!(
        apps_hash_pattern,
        CHROME_FOR_TESTING_APPS_HASH_ATOM.repeat(CHROME_FOR_TESTING_APPS_HASH_LENGTH),
        "apps hash pattern must contain exactly 64 adjacent uppercase-hex atoms"
    );
    assert_eq!(
        apps_hash_pattern
            .matches(CHROME_FOR_TESTING_APPS_HASH_ATOM)
            .count(),
        CHROME_FOR_TESTING_APPS_HASH_LENGTH,
        "apps hash pattern must contain exactly 64 uppercase-hex atoms"
    );
    assert!(
        !apps_hash_pattern
            .chars()
            .any(|character| matches!(character, '{' | '}' | '+' | '*' | '?')),
        "apps hash pattern must not use counted or variable-length quantifiers"
    );

    for disallowed_rule in [
        "(allow mach-register)",
        r#"(allow mach-register (global-name-regex #"^com\.google\..+$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\..+$"))"#,
        r#"(allow mach-register (global-name-regex #"com\.google\.chrome\.for\.testing\.MachPortRendezvousServer\.[0-9]+$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.MachPortRendezvousServer\..+$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.apps\..+$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.apps\.[0-9A-F]+$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.apps\.[0-9A-F]{64}$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.apps\.[0-9A-F]{63}$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.apps\.[0-9A-F]{65}$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.apps\.[0-9a-f]{32}$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.apps\.[0-9a-f]{64}$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.for\.testing\.apps\.[0-9A-Z]{64}$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.Chrome\.apps\.[0-9A-F]{64}$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.beta\.apps\.[0-9A-F]{64}$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.dev\.apps\.[0-9A-F]{64}$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.google\.chrome\.canary\.apps\.[0-9A-F]{64}$"))"#,
    ] {
        assert!(
            !p.lines().any(|line| line == disallowed_rule),
            "broader or unsupported mach-register rule must not be emitted: {disallowed_rule}"
        );
    }
}

#[test]
fn cypress_runtime_emits_only_its_narrow_system_permissions() {
    let app_data = cypress_app_data_dir_with_env(Path::new("/Users/test"), &no_cache_env);
    let app_data = app_data.display();
    for cache_entry in ["Cypress", "Cypress/15.21.1"] {
        let p = generate_profile(
            &SandboxConfig {
                allow_cache_exec: &[cache_entry.to_string()],
                ..base_profile_options()
            },
            &[],
        );
        assert!(
            p.contains(CYPRESS_MACH_REGISTER_RULE),
            "Cypress runtime rule must be present for {cache_entry:?}"
        );
        assert!(
            p.contains(CYPRESS_POWER_MONITOR_RULE),
            "Cypress power monitor must be able to open RootDomainUserClient for {cache_entry:?}"
        );
        assert_eq!(
            p.lines()
                .filter(|line| line.starts_with("(allow iokit-open-user-client"))
                .collect::<Vec<_>>(),
            [CYPRESS_POWER_MONITOR_RULE],
            "Cypress must not grant other IOKit user clients"
        );
        assert!(
            !p.contains("(allow syscall*)")
                && !p.contains("(allow system-socket (socket-domain AF_UNIX))")
                && !p.contains("(allow iokit-open-user-client)")
                && !p.contains(r"^org\.chromium\.")
                && !p.contains(CHROME_FOR_TESTING_MACH_REGISTER_RULE),
            "Cypress intent must not inherit Playwright's broader Chromium permissions"
        );
        assert!(
            p.contains(&format!("(allow file-read* (subpath \"{app_data}\"))"))
                && p.contains(&format!("(allow file-write* (subpath \"{app_data}\"))"))
                && p.contains(&format!("(deny process-exec (subpath \"{app_data}\"))"))
                && p.contains(&format!(
                    "(deny file-map-executable (subpath \"{app_data}\"))"
                )),
            "Cypress app state must be writable but non-executable"
        );
    }

    for cache_entry in [
        None,
        Some("some-other-tool"),
        Some("ms-playwright"),
        Some("cypress"),
        Some("Cypress-evil"),
        Some("xCypress"),
    ] {
        let allow_cache_exec = cache_entry
            .map(|entry| vec![entry.to_string()])
            .unwrap_or_default();
        let p = generate_profile(
            &SandboxConfig {
                allow_cache_exec: &allow_cache_exec,
                ..base_profile_options()
            },
            &[],
        );
        assert!(
            !p.contains(CYPRESS_MACH_REGISTER_RULE),
            "{cache_entry:?} must not enable the Cypress Mach registration"
        );
        assert!(
            !p.contains(CYPRESS_POWER_MONITOR_RULE),
            "{cache_entry:?} must not enable the Cypress power monitor grant"
        );
        assert!(
            !p.contains(";; Cypress Electron state"),
            "{cache_entry:?} must not enable Cypress app state"
        );
    }

    let broad_cache_profile = generate_profile(
        &SandboxConfig {
            allow_cache_exec_any: true,
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        !broad_cache_profile.contains(CYPRESS_MACH_REGISTER_RULE),
        "allow_cache_exec_any alone must not enable the Cypress Mach registration"
    );
    assert!(
        !broad_cache_profile.contains(CYPRESS_POWER_MONITOR_RULE),
        "allow_cache_exec_any alone must not enable the Cypress power monitor grant"
    );

    let p = generate_profile(
        &SandboxConfig {
            allow_cache_exec: &["Cypress".to_string()],
            ..base_profile_options()
        },
        &[],
    );
    for disallowed_rule in [
        "(allow mach-register)",
        r#"(allow mach-register (global-name-regex #"^com\.electron\..+$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.electron\.cypress\..+$"))"#,
        r#"(allow mach-register (global-name-regex #"com\.electron\.cypress\.MachPortRendezvousServer\.[0-9]+$"))"#,
        r#"(allow mach-register (global-name-regex #"^com\.electron\.cypress\.MachPortRendezvousServer\..+$"))"#,
    ] {
        assert!(
            !p.lines().any(|line| line == disallowed_rule),
            "broader Cypress mach-register rule must not be emitted: {disallowed_rule}"
        );
    }
}

#[test]
fn cypress_runtime_grants_non_executable_app_state_on_landlock() {
    let allow_cache_exec = ["Cypress".to_string()];
    let policy = generate_policy(&SandboxConfig {
        allow_cache_exec: &allow_cache_exec,
        ..base_profile_options()
    });
    let app_data = cypress_app_data_dir_with_env(Path::new("/Users/test"), &no_cache_env);
    let rule = policy
        .fs_rules
        .iter()
        .find(|rule| rule.path == app_data)
        .expect("Cypress intent must grant its app state directory");
    assert!(rule.access.read);
    assert!(rule.access.write);
    assert!(!rule.access.execute);
}

// ============================================================
// existing_app_dirs filtering — SBPL profile
// ============================================================

#[test]
fn existing_app_dirs_none_includes_all() {
    // Resolve a known mise app dir path at test time
    let data_path =
        cplt::sandbox::AppDirKind::Data.resolve("", "", "mise", std::path::Path::new("/fake/test"));
    let Some(data_path) = data_path else {
        // No home dir in this environment — skip
        return;
    };
    let data_str = data_path.to_string_lossy().to_string();

    let p = generate_profile(
        &SandboxConfig {
            project_dir: std::path::Path::new("/tmp/proj"),
            home_dir: std::path::Path::new("/fake/test"),
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains(&data_str),
        "With existing_app_dirs=None, mise data dir path should appear in profile"
    );
}

#[test]
fn existing_app_dirs_matching_includes_dir() {
    let data_path =
        cplt::sandbox::AppDirKind::Data.resolve("", "", "mise", std::path::Path::new("/fake/test"));
    let Some(data_path) = data_path else {
        return;
    };
    let data_str = data_path.to_string_lossy().to_string();

    let existing = vec![data_str.clone()];
    let p = generate_profile(
        &SandboxConfig {
            project_dir: std::path::Path::new("/tmp/proj"),
            home_dir: std::path::Path::new("/fake/test"),
            existing_app_dirs: Some(&existing),
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains(&data_str),
        "With existing_app_dirs containing a matching path, mise data dir should appear in profile"
    );
}

#[test]
fn existing_app_dirs_nonmatching_excludes_dir() {
    // Resolve any mise path to confirm what we'd expect to see
    let data_path =
        cplt::sandbox::AppDirKind::Data.resolve("", "", "mise", std::path::Path::new("/fake/test"));
    let Some(data_path) = data_path else {
        return;
    };
    let data_str = data_path.to_string_lossy().to_string();

    let existing = vec!["/nonexistent".to_string()];
    let p = generate_profile(
        &SandboxConfig {
            project_dir: std::path::Path::new("/tmp/proj"),
            home_dir: std::path::Path::new("/fake/test"),
            existing_app_dirs: Some(&existing),
            ..base_profile_options()
        },
        &[],
    );
    // Only the *grants* are discovery-filtered. The unconditional
    // PATH-resolved bin/shim write-denies (#238) name the same tree and are
    // emitted whether or not mise is installed, so assert on the allow rules
    // rather than on the path appearing anywhere at all.
    assert!(
        !p.contains(&format!("(allow file-read* (subpath \"{data_str}\"))")),
        "With existing_app_dirs containing only non-matching paths, mise data dir should NOT be granted in the profile"
    );
    assert!(
        !p.contains(&format!("(allow file-write* (subpath \"{data_str}\"))")),
        "With existing_app_dirs containing only non-matching paths, mise data dir should NOT be granted in the profile"
    );
}

#[test]
fn existing_app_dirs_per_path_filtering() {
    // Resolve two distinct mise paths from different categories
    let data_path =
        cplt::sandbox::AppDirKind::Data.resolve("", "", "mise", std::path::Path::new("/fake/test"));
    let config_path = cplt::sandbox::AppDirKind::Config.resolve(
        "",
        "",
        "mise",
        std::path::Path::new("/fake/test"),
    );
    let (Some(data_path), Some(config_path)) = (data_path, config_path) else {
        return;
    };
    let data_str = data_path.to_string_lossy().to_string();
    let config_str = config_path.to_string_lossy().to_string();

    // Only the data dir is "existing" — config dir is absent
    let existing = vec![data_str.clone()];
    let p = generate_profile(
        &SandboxConfig {
            project_dir: std::path::Path::new("/tmp/proj"),
            home_dir: std::path::Path::new("/fake/test"),
            existing_app_dirs: Some(&existing),
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        p.contains(&data_str),
        "mise data dir (present in existing_app_dirs) should appear in profile"
    );
    // Quoted: the dir as an SBPL path, not a prefix of the
    // `.config/mise/config.toml` home config grant inside it.
    assert!(
        !p.contains(&format!("\"{config_str}\"")),
        "mise config dir (absent from existing_app_dirs) should NOT appear in profile — per-path filtering must work"
    );
}

#[test]
fn profile_opencode_config_dir_write_scoped_to_auth_json() {
    use cplt::agent::AgentDir;
    use std::path::PathBuf;

    let config_dir = PathBuf::from("/Users/test/.config/opencode");
    let data_dir = PathBuf::from("/Users/test/.local/share/opencode");
    let state_dir = PathBuf::from("/Users/test/.local/state/opencode");
    let cache_dir = PathBuf::from("/Users/test/.cache/opencode");

    let agent_dirs = vec![
        AgentDir {
            is_file: false,
            path: config_dir.clone(),
            write: false,
            map_exec: false,
            process_exec: false,
            write_files: vec!["auth.json"],
            create_dirs: vec![],
            via: vec![],
        },
        AgentDir {
            is_file: false,
            path: data_dir.clone(),
            write: true,
            map_exec: false,
            process_exec: false,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        },
        AgentDir {
            is_file: false,
            path: state_dir.clone(),
            write: true,
            map_exec: false,
            process_exec: false,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        },
        AgentDir {
            is_file: false,
            path: cache_dir.clone(),
            write: true,
            map_exec: false,
            process_exec: false,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        },
        AgentDir {
            is_file: false,
            path: cache_dir.join("bin"),
            write: false,
            map_exec: false,
            process_exec: true,
            write_files: vec![],
            create_dirs: vec![],
            via: vec![],
        },
    ];

    let p = generate_profile(
        &SandboxConfig {
            agent: cplt::agent::Agent::OpenCode,
            agent_dirs: &agent_dirs,
            ..base_profile_options()
        },
        &[],
    );

    // Config dir should be readable but NOT writable at subpath level
    assert!(
        p.contains("(allow file-read* (subpath \"/Users/test/.config/opencode\"))"),
        "config dir should be readable"
    );
    assert!(
        !p.contains("(allow file-write* (subpath \"/Users/test/.config/opencode\"))"),
        "config dir should NOT have subpath write — only auth.json gets write"
    );

    // auth.json should have a literal file-write* rule
    assert!(
        p.contains("(allow file-write* (literal \"/Users/test/.config/opencode/auth.json\"))"),
        "auth.json should have literal write access"
    );

    // Data and state dirs should have full subpath write
    assert!(
        p.contains("(allow file-write* (subpath \"/Users/test/.local/share/opencode\"))"),
        "data dir should have subpath write"
    );
    assert!(
        p.contains("(allow file-write* (subpath \"/Users/test/.local/state/opencode\"))"),
        "state dir should have subpath write"
    );

    // Cache dir should be writable (for downloading tools)
    assert!(
        p.contains("(allow file-write* (subpath \"/Users/test/.cache/opencode\"))"),
        "cache dir should have subpath write"
    );

    // Cache/bin should allow exec for managed tool binaries
    assert!(
        p.contains("(allow process-exec (subpath \"/Users/test/.cache/opencode/bin\"))"),
        "cache/bin should allow process-exec"
    );
    // Cache/bin should NOT be writable (write+exec = persistence risk)
    assert!(
        p.contains("(deny file-write* (subpath \"/Users/test/.cache/opencode/bin\"))"),
        "cache/bin should deny writes (exec-only dir)"
    );

    // Presence is not enough: SBPL is last-match-wins, and the broad
    // `(deny process-exec ~/.cache)` from the tool dirs used to land after the
    // bin allow, so OpenCode's managed `rg` failed with EPERM (#537).
    // Resolve each operation the way Seatbelt does: the last subpath rule that
    // covers the path decides.
    let last_rule = |op: &str, path: &str| {
        p.lines()
            .filter_map(|l| {
                let (verdict, rest) = l.strip_prefix('(')?.split_once(' ')?;
                let target = rest
                    .strip_prefix(op)?
                    .strip_prefix(" (subpath \"")?
                    .strip_suffix("\"))")?;
                (path == target || path.starts_with(&format!("{target}/")))
                    .then(|| format!("({verdict} {op} (subpath \"{target}\"))"))
            })
            .next_back()
            .unwrap_or_else(|| panic!("no {op} rule covers {path}"))
    };
    assert!(
        p.contains("(deny process-exec (subpath \"/Users/test/.cache\"))"),
        "the broad ~/.cache exec deny must still be present for this test to mean anything"
    );
    assert_eq!(
        last_rule("process-exec", "/Users/test/.cache/opencode/bin/rg"),
        "(allow process-exec (subpath \"/Users/test/.cache/opencode/bin\"))",
        "the bin exec allow must come after every exec deny covering it"
    );
    // process-exec alone only gets `posix_spawn` past the gate; a real Mach-O
    // still faults when its pages are mapped, so the map-exec allow has to
    // land after `(deny file-map-executable ~/.cache)` too (#537).
    assert_eq!(
        last_rule("file-map-executable", "/Users/test/.cache/opencode/bin/rg"),
        "(allow file-map-executable (subpath \"/Users/test/.cache/opencode/bin\"))",
        "the bin map-exec allow must come after every map-exec deny covering it"
    );
    assert_eq!(
        last_rule("process-exec", "/Users/test/.cache/opencode/node_modules/x"),
        "(deny process-exec (subpath \"/Users/test/.cache\"))",
        "the rest of ~/.cache/opencode must stay non-executable"
    );
    assert_eq!(
        last_rule("file-write*", "/Users/test/.cache/opencode/bin/rg"),
        "(deny file-write* (subpath \"/Users/test/.cache/opencode/bin\"))",
        "the bin write deny must come after every write allow covering it"
    );
}

// ============================================================
// Clipboard deny policy (profile-generation tests)
// ============================================================

#[test]
fn deny_clipboard_emits_pasteboard_deny_after_allow() {
    let p = generate_profile(
        &SandboxConfig {
            deny_clipboard: true,
            ..base_profile_options()
        },
        &[],
    );
    let allow = p
        .find("(allow mach-lookup)")
        .expect("blanket allow present");
    let deny = p
        .find("(deny mach-lookup")
        .expect("pasteboard deny present");
    assert!(
        deny > allow,
        "pasteboard deny must come AFTER the mach-lookup allow (last-match-wins)"
    );
    assert!(p.contains(r#"global-name-regex #"^com\.apple\.pasteboard(\.|$)""#));
}

/// The profile generator emits the pasteboard deny only when asked. cplt now
/// asks by default (`sandbox.deny_clipboard = true`, resolved in `merge` and
/// pinned by `clipboard_is_denied_with_no_config_and_no_flags`); this pins the
/// other direction, that `--allow-clipboard` really does drop the rule.
#[test]
fn no_pasteboard_rule_when_deny_clipboard_is_off() {
    let p = generate_profile(
        &SandboxConfig {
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
            ..base_profile_options()
        },
        &[],
    );
    assert!(
        !p.contains("com.apple.pasteboard"),
        "pasteboard deny rule must not appear when deny_clipboard is off"
    );
}

/// #576: `sandbox.deny_nested_git` emits a create-deny per writable root,
/// after every write allow (last-match-wins), and nothing when it is off.
#[test]
fn deny_nested_git_emits_create_deny_only_when_set() {
    let off = generate_profile(&base_profile_options(), &[]);
    assert!(
        !off.contains("file-write-create (regex"),
        "rule emitted with the key off"
    );
    let on = generate_profile(
        &SandboxConfig {
            deny_nested_git: true,
            ..base_profile_options()
        },
        &[],
    );
    let deny = on
        .find("(deny file-write-create (regex")
        .expect("create deny missing");
    let last_allow = on.rfind("(allow file-write").expect("a write allow");
    assert!(deny > last_allow, "the deny must follow every write allow");
    assert!(on.contains(r#"/.+/\.[gG][iI][tT]$"))"#), "{on}");
    // F2: and inside the root's own gitdir.
    assert!(on.contains(r#"/\.git/(.+/)?\.[gG][iI][tT]$"))"#), "{on}");
}

/// `sandbox.readonly_host_tool_paths` adds one block of write denies, after
/// the tool-dir grants, and nothing else: with the key off the profile is the
/// key-on profile minus that block.
#[test]
fn readonly_host_tool_paths_adds_only_the_overlay_denies() {
    let base = base_profile_options();
    // One env lock over both profiles: other tests set XDG_* mid-run, and
    // tool dirs resolve from them.
    let (off, on) = temp_env::with_vars_unset(
        [
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
            "XDG_RUNTIME_DIR",
        ],
        || {
            let off = generate_profile(&base, &[]);
            let on = generate_profile(
                &SandboxConfig {
                    readonly_host_tool_paths: true,
                    ..base_profile_options()
                },
                &[],
            );
            (off, on)
        },
    );
    let header = ";; sandbox.readonly_host_tool_paths";
    assert!(!off.contains(header));
    let start = on.find(header).expect("overlay block missing");
    let end = start + on[start..].find("\n\n").unwrap() + 2;
    let block = &on[start..end];
    for rel in cplt::sandbox::HOST_TOOL_RO_OVERLAYS {
        let line = format!(
            "(deny file-write* (subpath \"{}\"))",
            base.home_dir.join(rel).display()
        );
        assert!(block.contains(&line), "{block}");
    }
    // Plus the ancestor pins of those denies, which carry only unlink/create
    // denies on paths below a write root.
    let rest: String = format!("{}{}", &on[..start], &on[end..])
        .lines()
        .filter(|l| !l.starts_with(";; Ancestors of user deny paths"))
        .filter(|l| {
            off.contains(l)
                || !(l.starts_with("(deny file-write-unlink (literal")
                    || l.starts_with("(deny file-write-create (literal"))
        })
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(rest, off);
    let tool_grant = on
        .find(&format!("{}/.cache", base.home_dir.display()))
        .expect("~/.cache grant");
    assert!(
        start > tool_grant,
        "the deny must follow the ~/.cache grant"
    );
}

// ── Config coverage tests ─────────────────────────────────────────────────────

/// Ensures every scalar key registered in CONFIG_KEYS appears in `config show`
/// output. If you add a new key to the registry, `display_config` must also
/// render it — otherwise this test fails.
///
/// Array-of-tables keys are excluded because they are structured differently in
/// the output (e.g. `[[git_guard.allow_push]]` entries are not rendered as
/// `key = value` lines by `display_config`).
#[test]
fn config_show_covers_all_registry_keys() {
    use cplt::config::{ConfigValueType, all_config_keys};

    // For each scalar key, verify lookup_key succeeds (registry is self-consistent)
    // and get_config_value returns a non-empty default.
    for key_info in all_config_keys() {
        if matches!(key_info.value_type, ConfigValueType::ArrayOfTables) {
            continue;
        }
        let dotted = format!("{}.{}", key_info.section, key_info.key);
        let result = cplt::config::lookup_key(&dotted);
        assert!(
            result.is_ok(),
            "registry key '{dotted}' cannot be looked up — lookup_key is broken"
        );
        let (_default_val, layer) = cplt::config::get_config_value(result.unwrap(), None, None);
        assert_eq!(
            layer,
            cplt::config::ConfigLayer::Baseline,
            "registry key '{dotted}' claims a config layer without a config file"
        );
    }
}

/// Ensures validate_accepts_all_valid_keys stays in sync with the registry.
/// Every non-array-of-tables key must appear in the TOML below — this forces
/// authors to update the test when adding a new key.
#[test]
fn registry_keys_match_validate_all_valid_keys_fixture() {
    use cplt::config::{ConfigValueType, all_config_keys};

    // Sections/keys intentionally excluded from the validation fixture
    // (repo-only keys, deprecated keys, or array-of-tables):
    let excluded = &[
        "deny.env",         // repo-local only
        "sandbox.gh_proxy", // deprecated
    ];

    let toml = r#"
[proxy]
enabled = false
forced = false
deny_dns = false
netns = false
inject_github_token = false
port = 18080
upstream = "http://corp-proxy.example.com:8080"
upstream_no_proxy = []
blocked_domains = "file.txt"
allowed_domains = "file.txt"
default_allowlist = false
log_file = "log.txt"
log_level = "none"
timeout = 60
allow_private_domains = []

[allow]
read = []
write = []
exec = []
socket = []
ports = []
localhost = []
domains = []

[deny]
paths = []

[sandbox]
agent = "copilot"
preset = "standard"
validate = true
brief = false
github_mcp_proxy = true
mcp_broker = true
strip_otlp_vendor_auth = true
agents_md = false
allow_env_files = false
allow_localhost_any = false
pass_env = []
repo_dirs = []
inherit_env = false
allow_lifecycle_scripts = false
allow_gpg_signing = false
deny_clipboard = true
allow_tmp_exec = false
scratch_dir = false
audit = false
use_bubblewrap = false
quiet = false
yes = false
allow_jvm_attach = false
allow_msbuild = false
gradle_init = false
deny_nested_git = false
readonly_host_tool_paths = false
refuse_cache_exec_links = false
refuse_unenforced = false
strict_macos_reads = false
deny_key_files_by_extension = false
protect_pnpm_config = false
refuse_invalid_repo_config = false
skip_untrusted_opencode_config = false
deny_copilot_dir_exec = false
allow_copilot_host_persistence = true
mask_missing_deny_paths = true
allow_docker = false
allow_rootless_docker = false
allow_cache_exec = []
allow_cache_exec_any = false
allow_browser = false
keychain_substitute = false
allow_build_credentials = false
allow_git_worktrees = false
allow_git_config_write = true
worktree_walk_max_dirs = 100000
git_push_prevention = false

[gh_guard]
enabled = false
mode = "warn"
scope_check = true
block_auth_token = true
inject_token = false
unknown_command = "warn"
allow_api_write = false
allow_pr_merge = false
hosts = ["github.com"]
allow_extensions = []

[git_guard]
enabled = false
mode = "warn"
prevent_push = true
prevent_force_push = true
protect_default_branch_only = false

[shell]
skip = ["goose"]
"#;

    // Parse the fixture so coverage is checked per-section, not by a bare
    // substring. A plain `"{key} ="` grep matches ANYWHERE in the fixture, so
    // keys that recur across sections (e.g. `enabled`, `mode`, `port`) let a
    // key missing from ITS OWN section pass because a same-named key exists
    // under a different section. Parsing forces each registry `section.key` to
    // actually appear under `[section]`.
    let parsed: toml::Value = toml::from_str(toml).expect("fixture TOML must parse");

    for key_info in all_config_keys() {
        if matches!(key_info.value_type, ConfigValueType::ArrayOfTables) {
            continue;
        }
        let dotted = format!("{}.{}", key_info.section, key_info.key);
        if excluded.contains(&dotted.as_str()) {
            continue;
        }
        // #126 Tier 2 / #129: require `key` under its OWN `[section]` table, not
        // merely somewhere in the fixture. This makes the guard force the
        // fixture to cover every distinct section.key pair.
        let covered = parsed
            .get(key_info.section)
            .and_then(|section| section.get(key_info.key))
            .is_some();
        assert!(
            covered,
            "registry key '{dotted}' is not covered under its own [{}] section in \
             the fixture TOML in \
             `registry_keys_match_validate_all_valid_keys_fixture` — add it",
            key_info.section
        );
    }
}

// ============================================================
// Tool-path env var overrides (GOPATH, CARGO_HOME, NODE_PATH, ...)
// ============================================================

fn env_pairs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn tool_path_gopath_custom_yields_writable_rule() {
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("GOPATH", "/custom/gopath")]);
    let overrides = tool_path_env_overrides(&env, home);
    assert_eq!(overrides.len(), 1, "GOPATH override should be emitted");
    assert_eq!(
        overrides[0].path,
        std::path::PathBuf::from("/custom/gopath")
    );
    assert!(overrides[0].write, "GOPATH is a build cache → read+write");
}

#[test]
fn tool_path_node_path_yields_read_only_rule() {
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("NODE_PATH", "/custom/node_modules")]);
    let overrides = tool_path_env_overrides(&env, home);
    assert_eq!(overrides.len(), 1);
    assert_eq!(
        overrides[0].path,
        std::path::PathBuf::from("/custom/node_modules")
    );
    assert!(
        !overrides[0].write,
        "NODE_PATH is a lookup path → read-only"
    );
}

#[test]
fn tool_path_unset_env_vars_add_nothing() {
    let home = std::path::Path::new("/fake/tester");
    let env: Vec<(String, String)> = Vec::new();
    let overrides = tool_path_env_overrides(&env, home);
    assert!(
        overrides.is_empty(),
        "no tool-path env vars set → no overrides"
    );
}

#[test]
fn tool_path_empty_value_adds_nothing() {
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("GOPATH", "")]);
    let overrides = tool_path_env_overrides(&env, home);
    assert!(overrides.is_empty(), "empty value → treated as unset");
}

#[test]
fn tool_path_default_value_not_double_added() {
    // GOPATH pointing at the default ~/go is already covered by HOME_TOOL_DIRS
    // (go/bin, go/pkg), so it must not produce an extra override.
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("GOPATH", "/fake/tester/go")]);
    let overrides = tool_path_env_overrides(&env, home);
    assert!(
        overrides.is_empty(),
        "default GOPATH must not be double-added, got: {overrides:?}"
    );
}

#[test]
fn tool_path_default_value_via_tilde_not_double_added() {
    // The tilde form of the default must also resolve to ~/go and be skipped.
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("CARGO_HOME", "~/.cargo")]);
    let overrides = tool_path_env_overrides(&env, home);
    assert!(
        overrides.is_empty(),
        "default CARGO_HOME (~/.cargo) must not be double-added, got: {overrides:?}"
    );
}

#[test]
fn tool_path_tilde_is_expanded_to_home() {
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("CARGO_HOME", "~/alt-cargo")]);
    let overrides = tool_path_env_overrides(&env, home);
    assert_eq!(overrides.len(), 1);
    assert_eq!(
        overrides[0].path,
        std::path::PathBuf::from("/fake/tester/alt-cargo")
    );
    assert!(overrides[0].write);
}

#[test]
fn tool_path_multiple_vars_mapped_by_access() {
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[
        ("GOPATH", "/custom/gopath"),
        ("CARGO_HOME", "/custom/cargo"),
        ("NODE_PATH", "/custom/lookup"),
        ("PIP_CACHE_DIR", "/custom/pip"),
    ]);
    let overrides = tool_path_env_overrides(&env, home);
    let write: Vec<&std::path::Path> = overrides
        .iter()
        .filter(|o| o.write)
        .map(|o| o.path.as_path())
        .collect();
    let read: Vec<&std::path::Path> = overrides
        .iter()
        .filter(|o| !o.write)
        .map(|o| o.path.as_path())
        .collect();
    assert!(write.contains(&std::path::Path::new("/custom/gopath")));
    assert!(write.contains(&std::path::Path::new("/custom/cargo")));
    assert!(write.contains(&std::path::Path::new("/custom/pip")));
    assert_eq!(read, vec![std::path::Path::new("/custom/lookup")]);
}

#[test]
fn tool_path_same_path_write_wins_over_read() {
    // If a read-only var and a write var resolve to the same custom path,
    // the write grant must win (deduped to a single writable override).
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("NODE_PATH", "/shared/dir"), ("GOPATH", "/shared/dir")]);
    let overrides = tool_path_env_overrides(&env, home);
    assert_eq!(overrides.len(), 1, "same path must be deduplicated");
    assert_eq!(overrides[0].path, std::path::PathBuf::from("/shared/dir"));
    assert!(overrides[0].write, "write grant wins over read");
}

// --- List-valued tool-path env vars (colon-separated on Unix) ---------------
// GOPATH and NODE_PATH are OS path lists (`GOPATH=/a:/b`); each segment must
// become its own override. Single-path vars are never split.

#[test]
fn tool_path_gopath_list_yields_one_override_per_segment() {
    // GOPATH=/a:/b → two writable overrides, one per directory in the list.
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("GOPATH", "/a:/b")]);
    let overrides = tool_path_env_overrides(&env, home);
    let paths: Vec<&std::path::Path> = overrides.iter().map(|o| o.path.as_path()).collect();
    assert_eq!(overrides.len(), 2, "each GOPATH segment → its own override");
    assert!(paths.contains(&std::path::Path::new("/a")));
    assert!(paths.contains(&std::path::Path::new("/b")));
    assert!(
        overrides.iter().all(|o| o.write),
        "GOPATH segments are build roots → read+write"
    );
}

#[test]
fn tool_path_node_path_list_yields_read_only_per_segment() {
    // NODE_PATH=/x:/y → two read-only overrides, one per lookup directory.
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("NODE_PATH", "/x:/y")]);
    let overrides = tool_path_env_overrides(&env, home);
    let paths: Vec<&std::path::Path> = overrides.iter().map(|o| o.path.as_path()).collect();
    assert_eq!(
        overrides.len(),
        2,
        "each NODE_PATH segment → its own override"
    );
    assert!(paths.contains(&std::path::Path::new("/x")));
    assert!(paths.contains(&std::path::Path::new("/y")));
    assert!(
        overrides.iter().all(|o| !o.write),
        "NODE_PATH segments are lookup paths → read-only"
    );
}

#[test]
fn tool_path_list_empty_segments_are_ignored() {
    // Doubled (`/a::/b`) and trailing (`/b:`) separators produce empty segments
    // that must be skipped rather than resolving to HOME (join of an empty path).
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("GOPATH", "/a::/b:")]);
    let overrides = tool_path_env_overrides(&env, home);
    let paths: Vec<&std::path::Path> = overrides.iter().map(|o| o.path.as_path()).collect();
    assert_eq!(
        overrides.len(),
        2,
        "empty segments must be skipped, got: {overrides:?}"
    );
    assert!(paths.contains(&std::path::Path::new("/a")));
    assert!(paths.contains(&std::path::Path::new("/b")));
    assert!(
        !paths.contains(&home),
        "an empty segment must NOT resolve to HOME"
    );
}

#[test]
fn tool_path_single_path_var_with_colon_is_not_split() {
    // A single-path var (CARGO_HOME) is never split, so a `:` in a weird-but-real
    // directory name is preserved verbatim as one path.
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("CARGO_HOME", "/weird:dir/cargo")]);
    let overrides = tool_path_env_overrides(&env, home);
    assert_eq!(overrides.len(), 1, "single-path var must not be split");
    assert_eq!(
        overrides[0].path,
        std::path::PathBuf::from("/weird:dir/cargo")
    );
    assert!(overrides[0].write);
}

#[test]
fn tool_path_list_per_segment_safety_guard_drops_unsafe_segment() {
    // GOPATH=/custom:/ → the list splits into /custom and /. tool_path_env_overrides
    // emits both; the per-segment safety guard keeps /custom and drops the root.
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("GOPATH", "/custom:/")]);
    let overrides = tool_path_env_overrides(&env, home);
    let kept: Vec<&std::path::Path> = overrides
        .iter()
        .map(|o| o.path.as_path())
        .filter(|p| tool_override_path_is_safe(p, home))
        .collect();
    assert_eq!(
        kept,
        vec![std::path::Path::new("/custom")],
        "only the safe segment survives the per-segment guard"
    );
    assert!(
        !tool_override_path_is_safe(std::path::Path::new("/"), home),
        "the `/` segment must be dropped by the guard"
    );
}

// --- Relocated tool homes keep per-subdir HOME_TOOL_DIRS posture (#152) ------
// CARGO_HOME=~/.local/share/cargo must yield the same split as ~/.cargo:
// bin exec-only, registry/git writable without process-exec. One write grant
// over the whole tree made $CARGO_HOME/bin non-executable.

fn tool_dir(path: &str) -> &'static cplt::sandbox::HomeToolDir {
    home_tool_dirs()
        .iter()
        .find(|d| d.path == path)
        .unwrap_or_else(|| panic!("{path} missing from HOME_TOOL_DIRS"))
}

fn cargo_root() -> Vec<ToolRoot> {
    vec![ToolRoot {
        default: ".cargo",
        root: PathBuf::from("/fake/tester/.local/share/cargo"),
    }]
}

#[test]
fn relocatable_prefix_covers_split_trees_only() {
    assert_eq!(relocatable_tool_prefix("CARGO_HOME"), Some(".cargo"));
    assert_eq!(relocatable_tool_prefix("RUSTUP_HOME"), Some(".rustup"));
    assert_eq!(relocatable_tool_prefix("GOPATH"), Some("go"));
    assert_eq!(relocatable_tool_prefix("PNPM_HOME"), Some("Library/pnpm"));
    // No HOME_TOOL_DIRS entry lives under go/pkg/mod → plain whole-tree grant.
    assert_eq!(relocatable_tool_prefix("GOMODCACHE"), None);
    assert_eq!(relocatable_tool_prefix("NODE_PATH"), None);
    assert_eq!(relocatable_tool_prefix("NOT_A_TOOL_VAR"), None);
}

#[test]
fn resolve_reroots_entries_under_relocated_home() {
    let home = std::path::Path::new("/fake/tester");
    let roots = cargo_root();
    let bin = tool_dir(".cargo/bin").resolve(home, &roots);
    assert_eq!(
        bin.path,
        PathBuf::from("/fake/tester/.local/share/cargo/bin")
    );
    assert!(bin.dir.process_exec && !bin.dir.write);
    let registry = tool_dir(".cargo/registry").resolve(home, &roots);
    assert_eq!(
        registry.path,
        PathBuf::from("/fake/tester/.local/share/cargo/registry")
    );
    assert!(registry.dir.write && !registry.dir.process_exec);
    // Unrelated entries stay under HOME.
    assert_eq!(
        tool_dir(".nvm").resolve(home, &roots).path,
        PathBuf::from("/fake/tester/.nvm")
    );
    // No roots → default location.
    assert_eq!(
        tool_dir(".cargo/bin").resolve(home, &[]).path,
        PathBuf::from("/fake/tester/.cargo/bin")
    );
}

#[test]
fn resolve_reroots_split_pnpm_permissions() {
    let home = std::path::Path::new("/fake/tester");
    let root = PathBuf::from("/fake/tester/custom-pnpm");
    let roots = vec![ToolRoot {
        default: "Library/pnpm",
        root: root.clone(),
    }];

    let pnpm_home = tool_dir("Library/pnpm").resolve(home, &roots);
    assert_eq!(pnpm_home.path, root);
    assert!(!pnpm_home.dir.process_exec && !pnpm_home.dir.write);

    let store = tool_dir("Library/pnpm/store").resolve(home, &roots);
    assert_eq!(store.path, root.join("store"));
    assert!(store.dir.write && !store.dir.process_exec);

    let package_manager_store =
        tool_dir("Library/pnpm/package-manager-store").resolve(home, &roots);
    assert_eq!(
        package_manager_store.path,
        root.join("package-manager-store")
    );
    assert!(package_manager_store.dir.write && package_manager_store.dir.process_exec);
}

#[test]
fn resolve_entry_equal_to_root_has_no_trailing_separator() {
    let home = std::path::Path::new("/fake/tester");
    let roots = vec![ToolRoot {
        default: ".rustup",
        root: PathBuf::from("/fake/tester/.local/share/rustup"),
    }];
    let r = tool_dir(".rustup").resolve(home, &roots);
    assert_eq!(r.path, PathBuf::from("/fake/tester/.local/share/rustup"));
    assert!(!r.path.to_string_lossy().ends_with('/'));
}

#[test]
fn tool_path_rustup_home_custom_yields_read_only_rule() {
    let home = std::path::Path::new("/fake/tester");
    let env = env_pairs(&[("RUSTUP_HOME", "/fake/tester/.local/share/rustup")]);
    let overrides = tool_path_env_overrides(&env, home);
    assert_eq!(overrides.len(), 1);
    assert!(
        !overrides[0].write,
        "toolchains are read-only, like ~/.rustup"
    );
    let env = env_pairs(&[("RUSTUP_HOME", "~/.rustup")]);
    assert!(
        tool_path_env_overrides(&env, home).is_empty(),
        "default location is already covered by HOME_TOOL_DIRS"
    );
}

fn relocated_cargo_dirs() -> Vec<ResolvedToolDir> {
    let home = std::path::Path::new("/fake/tester");
    let roots = cargo_root();
    [".cargo/bin", ".cargo/registry", ".cargo/git"]
        .iter()
        .map(|p| tool_dir(p).resolve(home, &roots))
        .collect()
}

#[test]
fn profile_relocated_cargo_bin_is_exec_only_and_registry_is_write_only() {
    let dirs = relocated_cargo_dirs();
    let p = generate_profile(
        &SandboxConfig {
            home_dir: std::path::Path::new("/fake/tester"),
            existing_home_tool_dirs: Some(&dirs),
            ..base_profile_options()
        },
        &[],
    );
    let bin = "/fake/tester/.local/share/cargo/bin";
    let registry = "/fake/tester/.local/share/cargo/registry";
    assert!(p.contains(&format!("(allow process-exec (subpath \"{bin}\"))")));
    assert!(!p.contains(&format!("(allow file-write* (subpath \"{bin}\"))")));
    assert!(p.contains(&format!("(allow file-write* (subpath \"{registry}\"))")));
    assert!(p.contains(&format!("(deny process-exec (subpath \"{registry}\"))")));
    // The default location is not granted when discovery relocated it.
    assert!(!p.contains("/fake/tester/.cargo/bin"));
}

#[test]
fn landlock_relocated_cargo_bin_is_exec_only_and_registry_is_precreated() {
    let dirs = relocated_cargo_dirs();
    let ll = generate_policy(&SandboxConfig {
        project_dir: std::path::Path::new("/projects/app"),
        home_dir: std::path::Path::new("/fake/tester"),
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
        existing_home_tool_dirs: Some(&dirs),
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
        use_bubblewrap: None,
        allow_git_config_write: true,
        keychain_substitute: None,
    });
    let rule = |p: &str| {
        ll.fs_rules
            .iter()
            .find(|r| r.path == std::path::Path::new(p))
            .unwrap_or_else(|| panic!("{p} should have a rule"))
    };
    let bin = rule("/fake/tester/.local/share/cargo/bin");
    assert!(bin.access.execute && !bin.access.write);
    let registry = rule("/fake/tester/.local/share/cargo/registry");
    assert!(registry.access.write);
    assert!(
        ll.precreate_dirs
            .contains(&PathBuf::from("/fake/tester/.local/share/cargo/registry"))
    );
    assert!(
        !ll.precreate_dirs
            .contains(&PathBuf::from("/fake/tester/.local/share/cargo/bin"))
    );
    assert!(
        !ll.fs_rules
            .iter()
            .any(|r| r.path == std::path::Path::new("/fake/tester/.cargo/bin"))
    );
}

// --- Safety guard: reject over-broad tool-path overrides -------------------
// tool_override_path_is_safe() is the choke point that stops an ambient env var
// (e.g. GOPATH=$HOME or GOPATH=/) from silently widening the sandbox. It runs on
// the already-canonicalized path, so `..` has been collapsed by then.

#[test]
fn tool_override_home_dir_is_dropped() {
    // GOPATH=$HOME → granting write to the entire home dir defeats the sandbox.
    let home = std::path::Path::new("/fake/tester");
    assert!(
        !tool_override_path_is_safe(home, home),
        "an override resolving to HOME itself must be dropped"
    );
}

#[test]
fn tool_override_filesystem_root_is_dropped() {
    // GOPATH=/ → granting the whole filesystem must be dropped.
    let home = std::path::Path::new("/fake/tester");
    assert!(
        !tool_override_path_is_safe(std::path::Path::new("/"), home),
        "an override resolving to / must be dropped"
    );
}

#[test]
fn tool_override_home_ancestor_is_dropped() {
    // A relative value like GOPATH=../../.. canonicalizes to an ancestor of HOME
    // (e.g. /home or /). Any ancestor of HOME is an over-grant and must be
    // dropped — this holds cross-platform (is_unsafe_root does not list /home on
    // macOS, so the HOME-ancestor check is what catches it there).
    let home = std::path::Path::new("/home/tester");
    for ancestor in ["/home", "/"] {
        assert!(
            !tool_override_path_is_safe(std::path::Path::new(ancestor), home),
            "ancestor of HOME ({ancestor}) must be dropped"
        );
    }
}

#[test]
fn tool_override_escaped_path_to_unsafe_root_is_dropped() {
    // GOPATH=../../../../etc canonicalizes to /etc — resolve_tool_path's
    // join-to-HOME does NOT contain it once `..` collapses. The guard catches the
    // effective (canonicalized) grant. /tmp is an unsafe root everywhere; /etc is
    // one on Linux.
    let home = std::path::Path::new("/fake/tester");
    assert!(
        !tool_override_path_is_safe(std::path::Path::new("/tmp"), home),
        "an override resolving to /tmp must be dropped"
    );
    #[cfg(target_os = "linux")]
    assert!(
        !tool_override_path_is_safe(std::path::Path::new("/etc"), home),
        "an override escaping HOME to a system root must be dropped"
    );
}

#[test]
fn tool_override_normal_custom_dir_is_kept() {
    // The feature must still work: a real custom tool dir that is neither a root
    // nor HOME/an ancestor stays granted — both outside and inside HOME.
    let home = std::path::Path::new("/fake/tester");
    assert!(
        tool_override_path_is_safe(std::path::Path::new("/opt/custom-gopath"), home),
        "a normal custom dir outside HOME must be granted"
    );
    assert!(
        tool_override_path_is_safe(std::path::Path::new("/fake/tester/go-alt"), home),
        "a normal custom SUBdir of HOME must be granted"
    );
}

// ── Post-session audit report (issue #54, Phase 1) ────────────────────────────

use cplt::audit::{AuditReport, Baseline};

/// Run a git command in `dir`, panicking on failure. Uses fixed identity and
/// disables GPG signing so the test is hermetic.
fn git_in(dir: &std::path::Path, args: &[&str]) {
    let status = git_cmd(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@e.x")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@e.x")
        .output()
        .expect("git runs");
    assert!(status.status.success(), "git {args:?} failed");
}

/// The load-bearing property: diffing against the *pinned* baseline SHA still
/// reports the agent's net change even when the agent COMMITS it inside the
/// session (moving HEAD would otherwise hide it).
#[test]
fn audit_reports_net_change_even_after_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    git_in(dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("app.rs"), "fn main() {}\n").unwrap();
    git_in(dir, &["add", "."]);
    git_in(
        dir,
        &["-c", "commit.gpgSign=false", "commit", "-q", "-m", "init"],
    );

    // Capture the baseline BEFORE the "session".
    let baseline = Baseline::capture(dir);

    // The agent modifies a tracked file, adds a sensitive new file, and COMMITS
    // both — moving HEAD forward. A HEAD-based diff would now show nothing.
    std::fs::write(dir.join("app.rs"), "fn main() { println!(\"x\"); }\n").unwrap();
    std::fs::write(dir.join("deploy.sh"), "#!/bin/sh\necho hi\n").unwrap();
    git_in(dir, &["add", "."]);
    git_in(
        dir,
        &[
            "-c",
            "commit.gpgSign=false",
            "commit",
            "-q",
            "-m",
            "agent change",
        ],
    );

    let report = baseline.finish(0, true);
    match report {
        AuditReport::Available {
            changes,
            total_added,
            ..
        } => {
            let paths: Vec<&str> = changes.iter().map(|c| c.path.as_str()).collect();
            assert!(
                paths.contains(&"app.rs"),
                "tracked change must appear: {paths:?}"
            );
            assert!(
                paths.contains(&"deploy.sh"),
                "new file must appear: {paths:?}"
            );
            assert!(total_added >= 1, "should count added lines");
            // The new shell script must be flagged sensitive.
            let sh = changes.iter().find(|c| c.path == "deploy.sh").unwrap();
            assert_eq!(sh.sensitive, Some("shell script"));
        }
        other => panic!("expected Available report, got {other:?}"),
    }
}

/// An agent that creates a file and leaves it untracked is still reported via
/// the before/after untracked-set difference.
#[test]
fn audit_reports_new_untracked_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    git_in(dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("app.rs"), "fn main() {}\n").unwrap();
    git_in(dir, &["add", "."]);
    git_in(
        dir,
        &["-c", "commit.gpgSign=false", "commit", "-q", "-m", "init"],
    );

    let baseline = Baseline::capture(dir);
    std::fs::write(dir.join("leftover.txt"), "scratch\n").unwrap();

    match baseline.finish(0, true) {
        AuditReport::Available { changes, .. } => {
            let f = changes.iter().find(|c| c.path == "leftover.txt");
            assert!(f.is_some(), "untracked file must be reported");
            assert!(f.unwrap().is_new_untracked);
        }
        other => panic!("expected Available report, got {other:?}"),
    }
}

/// A non-git directory degrades cleanly to "unavailable" — never an error.
#[test]
fn audit_unavailable_for_non_git_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let baseline = Baseline::capture(tmp.path());
    assert!(matches!(
        baseline.finish(0, true),
        AuditReport::Unavailable { .. }
    ));
}

/// FIX 3 + FIX 4: a tracked-file DELETION surfaces with `+0 -N`, and a rename
/// surfaces (under `--no-renames`) as a deletion of the old path plus an
/// addition of the new one — not a single mangled `old => new` row. Paths with
/// spaces round-trip verbatim thanks to `-z`.
#[test]
fn audit_reports_deletion_and_rename_as_delete_plus_add() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    git_in(dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("keep.rs"), "a\nb\nc\n").unwrap();
    std::fs::write(dir.join("gone.rs"), "x\ny\n").unwrap();
    std::fs::write(dir.join("old name.rs"), "1\n2\n3\n").unwrap();
    git_in(dir, &["add", "."]);
    git_in(
        dir,
        &["-c", "commit.gpgSign=false", "commit", "-q", "-m", "init"],
    );

    let baseline = Baseline::capture(dir);
    // Delete a tracked file and rename another (git mv → staged rename).
    std::fs::remove_file(dir.join("gone.rs")).unwrap();
    git_in(dir, &["mv", "old name.rs", "new name.rs"]);

    match baseline.finish(0, true) {
        AuditReport::Available { changes, .. } => {
            let by = |p: &str| changes.iter().find(|c| c.path == p).cloned();

            let del = by("gone.rs").expect("deletion must appear");
            assert_eq!(del.added, Some(0), "deletion has +0");
            assert_eq!(del.deleted, Some(2), "deletion shows removed lines");

            // Rename with --no-renames = delete of old + add of new (spaced OK).
            let old = by("old name.rs").expect("rename old path must appear");
            assert_eq!(old.added, Some(0));
            assert_eq!(old.deleted, Some(3));
            let new = by("new name.rs").expect("rename new path must appear");
            assert_eq!(new.added, Some(3));
            assert_eq!(new.deleted, Some(0));

            // No mangled combined row should exist.
            assert!(
                by("old name.rs => new name.rs").is_none(),
                "must not emit a combined rename row"
            );
        }
        other => panic!("expected Available report, got {other:?}"),
    }
}

/// FIX 5: in an empty repo (`git init`, no commits) tracked-change auditing is
/// unavailable, but a NEW UNTRACKED file the agent creates must still be
/// surfaced — a bootstrap session is not a blind spot.
#[test]
fn audit_reports_untracked_in_empty_repo() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    git_in(dir, &["init", "-q", "-b", "main"]);

    // No commits yet → no baseline SHA.
    let baseline = Baseline::capture(dir);
    std::fs::write(dir.join("bootstrap.sh"), "#!/bin/sh\n").unwrap();

    match baseline.finish(0, true) {
        AuditReport::Available {
            changes,
            tracked_audited,
            ..
        } => {
            assert!(!tracked_audited, "empty repo cannot audit tracked changes");
            let f = changes
                .iter()
                .find(|c| c.path == "bootstrap.sh")
                .expect("new untracked file must be reported in empty repo");
            assert!(f.is_new_untracked);
            assert_eq!(f.sensitive, Some("shell script"));
        }
        other => panic!("expected Available (untracked-only) report, got {other:?}"),
    }
}

/// FIX 1 (honesty, end-to-end): a real baseline whose pinned commit becomes
/// UNREACHABLE mid-session (agent runs `git gc --prune=now`) must report
/// `Incomplete` — never a false clean/empty `Available`. This is the dangerous
/// false-negative direction the audit exists to prevent.
#[test]
fn audit_reports_incomplete_when_baseline_commit_pruned() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    git_in(dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("app.rs"), "fn main() {}\n").unwrap();
    git_in(dir, &["add", "."]);
    git_in(
        dir,
        &["-c", "commit.gpgSign=false", "commit", "-q", "-m", "init"],
    );

    // Pin the baseline at the current commit.
    let baseline = Baseline::capture(dir);

    // Agent rewrites history and prunes: the pinned commit is now unreachable,
    // so `git diff <pinned-sha>` fails.
    std::fs::write(dir.join("app.rs"), "fn main() { let _ = 1; }\n").unwrap();
    git_in(dir, &["add", "."]);
    git_in(
        dir,
        &[
            "-c",
            "commit.gpgSign=false",
            "commit",
            "-q",
            "--amend",
            "-m",
            "rewritten",
        ],
    );
    git_in(dir, &["reflog", "expire", "--expire=now", "--all"]);
    git_in(dir, &["gc", "--prune=now", "-q"]);

    match baseline.finish(0, true) {
        AuditReport::Incomplete { exit_code, .. } => assert_eq!(exit_code, 0),
        other => panic!("expected Incomplete after prune, got {other:?}"),
    }
}

/// GHSA-c47q-c3c8-7wrf: `exec` returns when the DIRECT child is reaped, which
/// says nothing about the descendants it disowned. Sampling git at that moment
/// and printing "no project file changes" is an affirmative clean bill of
/// health for a session that may still be writing — the one thing this audit
/// exists not to do. An unsettled process tree turns an empty sample into the
/// honest `Incomplete`, never a clean `Available`.
#[test]
fn audit_never_reports_clean_when_the_process_tree_did_not_settle() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    git_in(dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("app.rs"), "fn main() {}\n").unwrap();
    git_in(dir, &["add", "."]);
    git_in(
        dir,
        &["-c", "commit.gpgSign=false", "commit", "-q", "-m", "init"],
    );

    // Premise: with the tree settled, an unchanged repo is genuinely clean —
    // this is the report the attack turned into a lie.
    match Baseline::capture(dir).finish(0, true) {
        AuditReport::Available { changes, .. } => assert!(
            changes.is_empty(),
            "test premise: nothing changed, got {changes:?}"
        ),
        other => panic!("expected a clean Available report, got {other:?}"),
    }

    // Same repo, same emptiness — but nothing established that the session had
    // stopped writing, so finding nothing is an absence of information.
    match Baseline::capture(dir).finish(0, false) {
        AuditReport::Incomplete { exit_code, .. } => assert_eq!(exit_code, 0),
        other => panic!("an unsettled session must never read as clean, got {other:?}"),
    }
}

// ── .cplt.toml diagnosis: working tree vs git HEAD (issue #183) ───────────────
//
// cplt reads `.cplt.toml` from git HEAD, never the working tree, so the agent
// cannot grant itself permissions mid-session. That makes "not found" ambiguous:
// the file may be sitting right there, just not committed. These tests pin the
// distinction each message is supposed to make.

use cplt::repo_config::{RepoConfigState, repo_config_state};

/// A git repo with one commit, so HEAD exists.
fn repo_with_commit() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    git_in(tmp.path(), &["init", "-q", "-b", "main"]);
    std::fs::write(tmp.path().join("README"), "x\n").unwrap();
    git_in(tmp.path(), &["add", "."]);
    git_in(
        tmp.path(),
        &["-c", "commit.gpgSign=false", "commit", "-q", "-m", "init"],
    );
    tmp
}

fn commit_all(dir: &std::path::Path) {
    git_in(dir, &["add", "-A"]);
    git_in(
        dir,
        &["-c", "commit.gpgSign=false", "commit", "-q", "-m", "cfg"],
    );
}

const PROPOSE: &str = "[propose]\nallow_docker = true\n";

#[test]
fn repo_config_state_missing_when_no_file_anywhere() {
    let tmp = repo_with_commit();
    let state = repo_config_state(tmp.path());
    assert_eq!(state, RepoConfigState::Missing);
    assert_eq!(
        state.explain().unwrap(),
        "No .cplt.toml found in this repository."
    );
}

#[test]
fn repo_config_state_uncommitted_when_untracked() {
    let tmp = repo_with_commit();
    std::fs::write(tmp.path().join(".cplt.toml"), PROPOSE).unwrap();
    let state = repo_config_state(tmp.path());
    assert_eq!(state, RepoConfigState::Uncommitted);
    let msg = state.explain().unwrap();
    assert!(
        msg.contains("working tree but not in git HEAD"),
        "must name the real problem, got: {msg}"
    );
    assert!(
        msg.contains("git commit"),
        "must tell the user to commit it, got: {msg}"
    );
}

#[test]
fn repo_config_state_uncommitted_when_staged_but_not_committed() {
    let tmp = repo_with_commit();
    std::fs::write(tmp.path().join(".cplt.toml"), PROPOSE).unwrap();
    git_in(tmp.path(), &["add", ".cplt.toml"]);
    assert_eq!(repo_config_state(tmp.path()), RepoConfigState::Uncommitted);
}

/// The reported case (#183): `.cplt.toml` in `.gitignore`, never committed.
/// `git status --porcelain -- .cplt.toml` stays SILENT for an ignored file, so a
/// status-based check calls this clean; only comparing against the HEAD blob
/// catches it.
#[test]
fn repo_config_state_uncommitted_when_gitignored() {
    let tmp = repo_with_commit();
    std::fs::write(tmp.path().join(".gitignore"), ".cplt.toml\n").unwrap();
    commit_all(tmp.path());
    std::fs::write(tmp.path().join(".cplt.toml"), PROPOSE).unwrap();

    // Precondition: git status really does report nothing here.
    let status = git_cmd(tmp.path())
        .args(["status", "--porcelain", "--", ".cplt.toml"])
        .output()
        .unwrap();
    assert!(
        status.stdout.is_empty(),
        "precondition: an ignored .cplt.toml is invisible to git status"
    );

    assert_eq!(repo_config_state(tmp.path()), RepoConfigState::Uncommitted);
}

#[test]
fn repo_config_state_committed_has_nothing_to_explain() {
    let tmp = repo_with_commit();
    std::fs::write(tmp.path().join(".cplt.toml"), PROPOSE).unwrap();
    commit_all(tmp.path());
    let state = repo_config_state(tmp.path());
    assert_eq!(state, RepoConfigState::Committed);
    assert_eq!(state.explain(), None);
}

#[test]
fn repo_config_state_drifted_when_working_tree_edited_after_commit() {
    let tmp = repo_with_commit();
    std::fs::write(tmp.path().join(".cplt.toml"), PROPOSE).unwrap();
    commit_all(tmp.path());
    std::fs::write(
        tmp.path().join(".cplt.toml"),
        format!("{PROPOSE}allow_browser = true\n"),
    )
    .unwrap();

    let state = repo_config_state(tmp.path());
    assert_eq!(state, RepoConfigState::Drifted);
    let msg = state.explain().unwrap();
    assert!(
        msg.contains("differs from the version committed"),
        "drift must be named, got: {msg}"
    );
}

#[test]
fn repo_config_state_not_a_git_repo() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(
        repo_config_state(tmp.path()),
        RepoConfigState::NotAGitRepo { has_file: false }
    );

    std::fs::write(tmp.path().join(".cplt.toml"), PROPOSE).unwrap();
    let state = repo_config_state(tmp.path());
    assert_eq!(state, RepoConfigState::NotAGitRepo { has_file: true });
    assert!(
        state.explain().unwrap().contains("not a git repository"),
        "must say it is not a git repo"
    );
}

// ── Linux UNIX-socket mount masks (Finding A) ──────────────────
//
// The path list is pure data, so it is tested here (cross-platform) rather
// than in the Linux-only bubblewrap module. What the masks are *for* is
// documented on `socket_mask_paths`; these tests pin the contents, because a
// dropped entry is a silent hole.

#[test]
fn socket_masks_cover_the_escape_sockets() {
    let masks = cplt::sandbox::socket_mask_paths(
        std::path::Path::new("/fake/user"),
        1000,
        None,
        cplt::sandbox::DockerAccess::Off,
    );
    for expected in [
        "/run/user/1000/bus",          // D-Bus session bus -> systemd-run --user
        "/run/user/1000/systemd",      // systemd's private socket
        "/run/dbus/system_bus_socket", // D-Bus system bus
        "/run/WSL",                    // WSL2 interop -> Windows programs (#1349)
        "/run/docker.sock",            // docker daemon == host root
        "/var/run/docker.sock",
        "/run/user/1000/docker.sock", // rootless docker
        "/run/user/1000/podman",      // podman.sock lives beneath
        "/run/podman",
        // Docker Desktop for Linux's daemon (#279). Not under /run at all, so
        // a list keyed only on the runtime dirs left it connectable.
        "/fake/user/.docker/desktop/docker.sock",
    ] {
        assert!(
            masks.iter().any(|p| p == std::path::Path::new(expected)),
            "socket mask list must contain {expected}, got {masks:?}"
        );
    }
}

/// Docker Desktop's socket is derived from `$HOME`, not from the runtime dir
/// or a hardcoded `/run` path (#279), so the list has to follow whatever home
/// the sandbox was configured with.
#[test]
fn docker_socket_list_follows_the_home_dir() {
    let paths = cplt::sandbox::linux_docker_socket_paths(
        std::path::Path::new("/var/home/someone-else"),
        1000,
        None,
    );
    assert!(
        paths.iter().any(
            |p| p == std::path::Path::new("/var/home/someone-else/.docker/desktop/docker.sock")
        ),
        "the Docker Desktop socket must be built from the configured home, got {paths:?}"
    );
    assert!(
        !paths.iter().any(|p| p.starts_with("/home/user")),
        "no home path may be hardcoded, got {paths:?}"
    );
}

#[test]
fn allow_docker_lifts_only_the_container_masks() {
    let with_docker = cplt::sandbox::socket_mask_paths(
        std::path::Path::new("/fake/user"),
        1000,
        None,
        cplt::sandbox::DockerAccess::All,
    );
    let docker_paths =
        cplt::sandbox::linux_docker_socket_paths(std::path::Path::new("/fake/user"), 1000, None);

    for p in &docker_paths {
        assert!(
            !with_docker.contains(p),
            "--allow-docker must lift the mask on {}",
            p.display()
        );
    }
    // The escape sockets that have nothing to do with containers are never
    // lifted: --allow-docker is not a general socket escape hatch.
    for expected in [
        "/run/user/1000/bus",
        "/run/user/1000/systemd",
        "/run/dbus/system_bus_socket",
        "/run/WSL",
    ] {
        assert!(
            with_docker
                .iter()
                .any(|p| p == std::path::Path::new(expected)),
            "--allow-docker must NOT lift the mask on {expected}"
        );
    }
    assert_eq!(
        with_docker.len() + docker_paths.len(),
        cplt::sandbox::socket_mask_paths(
            std::path::Path::new("/fake/user"),
            1000,
            None,
            cplt::sandbox::DockerAccess::Off
        )
        .len(),
        "allow_docker must differ from the default set by exactly the container sockets"
    );
}

#[test]
fn socket_masks_follow_a_relocated_xdg_runtime_dir() {
    // The docs say the masked set is `$XDG_RUNTIME_DIR/bus` and
    // `$XDG_RUNTIME_DIR/systemd`. On a host where that variable does not point
    // at `/run/user/<uid>`, keying the list on the systemd default alone masks
    // a path that does not exist (silently dropped by the `exists()` filter at
    // the call site) while the real bus — the one the agent finds, since cplt
    // passes `XDG_RUNTIME_DIR` through — stays reachable, with the launch
    // banner still counting the escape sockets as masked.
    let xdg = std::path::Path::new("/run/somewhere-else/1000");
    let masks = cplt::sandbox::socket_mask_paths(
        std::path::Path::new("/fake/user"),
        1000,
        Some(xdg),
        cplt::sandbox::DockerAccess::Off,
    );
    for expected in [
        "/run/somewhere-else/1000/bus",
        "/run/somewhere-else/1000/systemd",
        "/run/somewhere-else/1000/docker.sock",
        "/run/somewhere-else/1000/podman",
    ] {
        assert!(
            masks.iter().any(|p| p == std::path::Path::new(expected)),
            "a relocated XDG_RUNTIME_DIR must be masked too: {expected} missing from {masks:?}"
        );
    }
    // Additive, never a replacement: a poisoned or merely wrong variable must
    // not be able to *remove* the systemd default from the list.
    assert!(
        masks
            .iter()
            .any(|p| p == std::path::Path::new("/run/user/1000/bus")),
        "the systemd default must survive an XDG_RUNTIME_DIR override, got {masks:?}"
    );
}

#[test]
fn relative_xdg_runtime_dir_is_ignored() {
    // Same rule as `AppDirKind::resolve`: a relative value would produce a
    // relative mask path, which resolves against the process cwd.
    let masks = cplt::sandbox::socket_mask_paths(
        std::path::Path::new("/fake/user"),
        1000,
        Some(std::path::Path::new("relative/dir")),
        cplt::sandbox::DockerAccess::Off,
    );
    assert!(
        !masks
            .iter()
            .any(|p| p.to_string_lossy().contains("relative")),
        "a relative XDG_RUNTIME_DIR must be ignored, got {masks:?}"
    );
    assert_eq!(
        masks.len(),
        cplt::sandbox::socket_mask_paths(
            std::path::Path::new("/fake/user"),
            1000,
            None,
            cplt::sandbox::DockerAccess::Off
        )
        .len(),
        "a rejected value must leave the list exactly as it was"
    );
}

#[test]
fn socket_masks_follow_the_uid() {
    // The runtime-dir entries are per-user; a hardcoded uid would mask nothing
    // on any host but the developer's.
    let masks = cplt::sandbox::socket_mask_paths(
        std::path::Path::new("/fake/user"),
        4242,
        None,
        cplt::sandbox::DockerAccess::Off,
    );
    assert!(
        masks
            .iter()
            .any(|p| p == std::path::Path::new("/run/user/4242/bus")),
        "runtime-dir masks must use the caller's uid, got {masks:?}"
    );
    assert!(
        !masks
            .iter()
            .any(|p| p.to_string_lossy().contains("/run/user/1000/")),
        "no other uid may leak into the list, got {masks:?}"
    );
}

// ── Keychain credential brokering (#242) ──────────────────

/// Minimal `SandboxConfig` for the #242 keychain-grant assertions.
fn profile_opts<'a>(project: &'a std::path::Path, home: &'a std::path::Path) -> SandboxConfig<'a> {
    SandboxConfig {
        project_dir: project,
        home_dir: home,
        ..base_profile_options()
    }
}

/// A substitute credential must NOT be in `ENV_ALLOWLIST`.
///
/// That is the whole default-off property at the environment layer (#242): the
/// variable reaches the agent only because `apply_deny_env_and_credential`
/// forwards it as part of the trade. Allowlisting it would deliver it on every
/// run with `sandbox.keychain_substitute` off, silently switching a user with
/// the variable exported off their Keychain login — the exact change this trade
/// refuses to make unasked.
#[test]
fn keychain_substitute_vars_are_never_allowlisted() {
    use cplt::agent::Agent;
    use cplt::sandbox::{ENV_ALLOWLIST, ENV_PREFIX_ALLOWLIST};

    for agent in Agent::ALL {
        for var in agent.keychain_substitute_env_vars() {
            assert!(
                agent.needs_keychain(),
                "{agent:?} lists substitute credentials but never wanted the Keychain"
            );
            // Copilot's three token vars were allowlisted long before the trade
            // existed, so forwarding them with the key off is the old behaviour,
            // not a new one. No other agent gets this exemption.
            if *agent == Agent::Copilot
                && ["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"].contains(var)
            {
                continue;
            }
            assert!(
                !ENV_ALLOWLIST.contains(var),
                "{agent:?}: {var} is allowlisted, so it reaches the agent even with \
                 sandbox.keychain_substitute off — forward it in sandbox_exec instead"
            );
            assert!(
                !ENV_PREFIX_ALLOWLIST.iter().any(|p| var.starts_with(p)),
                "{agent:?}: {var} passes the prefix allowlist, same problem"
            );
        }
    }
}

/// Profile level: the grant tracks the resolved credential, not the agent alone.
#[test]
fn profile_keychain_grant_follows_resolved_credential() {
    use cplt::agent::{Agent, KeychainSubstitute};
    let project = std::path::Path::new("/projects/app");
    let home = std::path::Path::new("/Users/test");

    for agent in [Agent::Claude, Agent::Copilot, Agent::Antigravity] {
        let mut opts = profile_opts(project, home);
        opts.agent = agent;
        opts.keychain_substitute = None;
        assert!(
            generate_profile(&opts, &[]).contains("/Users/test/Library/Keychains"),
            "{agent:?}: grant must be kept when no substitute credential resolved"
        );

        let mut opts = profile_opts(project, home);
        opts.agent = agent;
        opts.keychain_substitute = Some(KeychainSubstitute::EnvVar("TOKEN"));
        assert!(
            !generate_profile(&opts, &[]).contains("/Users/test/Library/Keychains"),
            "{agent:?}: grant must be dropped once the credential came from the environment"
        );
    }

    // An agent that never needed it stays denied either way.
    for (agent, in_env) in [(Agent::OpenCode, false), (Agent::OpenCode, true)] {
        let mut opts = profile_opts(project, home);
        opts.agent = agent;
        opts.keychain_substitute = in_env.then_some(KeychainSubstitute::EnvVar("TOKEN"));
        assert!(
            !generate_profile(&opts, &[]).contains("/Users/test/Library/Keychains"),
            "{agent:?} never gets the Keychain grant"
        );
    }
}

/// `cplt update` stages the download under `~/.config/cplt/update`. That only
/// helps if a sandboxed agent cannot write there — the whole point of moving off
/// the system temp dir, which every sandbox can write.
#[test]
fn profile_denies_write_to_cplt_config_dir() {
    let p = generate_profile(&base_profile_options(), &[]);
    assert!(
        p.contains("(deny file-write* (subpath \"/Users/test/.config/cplt\"))"),
        "sandboxed agents must not be able to write cplt's own config/staging dir"
    );
}

/// #1058: the brokered MCP child's temp dir lives under
/// `~/.config/cplt/mcp-tmp`; every agent profile must deny it, read and write,
/// with no allow rule naming it.
#[test]
fn profile_denies_mcp_child_temp_dir() {
    let p = generate_profile(&base_profile_options(), &[]);
    for op in ["file-read*", "file-write*"] {
        assert!(
            p.contains(&format!(
                "(deny {op} (subpath \"/Users/test/.config/cplt\"))"
            )),
            "{op} on ~/.config/cplt/mcp-tmp must be denied"
        );
    }
    assert!(!p.contains("mcp-tmp"), "no rule may name mcp-tmp: {p}");
}

// ============================================================
// build_sandbox_env — JVM proxy system properties (JAVA_TOOL_OPTIONS)
// ============================================================

fn jto_with_proxy(proxy_port: Option<u16>) -> Option<String> {
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let scratch = std::path::Path::new("/scratch/session123");
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        Some(scratch),
        proxy_port,
        cplt::agent::Agent::Copilot,
    );
    env.vars
        .iter()
        .find(|(k, _)| k == "JAVA_TOOL_OPTIONS")
        .map(|(_, v)| v.clone())
}

#[test]
fn env_proxy_running_injects_jvm_proxy_properties() {
    let val = jto_with_proxy(Some(54321)).expect("JAVA_TOOL_OPTIONS should be injected");
    for flag in [
        "-Dhttps.proxyHost=127.0.0.1",
        "-Dhttps.proxyPort=54321",
        "-Dhttp.proxyHost=127.0.0.1",
        "-Dhttp.proxyPort=54321",
    ] {
        assert!(val.contains(flag), "missing {flag} in {val}");
    }
    // Loopback must bypass the proxy or every local dev server, test container
    // and daemon-to-daemon connection breaks.
    for prop in ["-Dhttp.nonProxyHosts=", "-Dhttps.nonProxyHosts="] {
        assert!(val.contains(prop), "missing {prop} in {val}");
    }
    assert!(val.contains("localhost|*.localhost|127.*"), "{val}");
    assert!(val.contains("[::1]"), "IPv6 loopback must bypass: {val}");
    // The port is read from the running proxy, never assumed.
    assert!(!val.contains("proxyPort=8080"), "{val}");
    // Pre-existing scratch flags are untouched.
    assert!(
        val.contains("-Djava.io.tmpdir=/scratch/session123"),
        "{val}"
    );
}

#[test]
fn env_no_proxy_omits_jvm_proxy_properties() {
    let val = jto_with_proxy(None).expect("scratch flags still injected");
    for absent in ["proxyHost", "proxyPort", "nonProxyHosts"] {
        assert!(
            !val.contains(absent),
            "{absent} must not appear without a proxy: {val}"
        );
    }
    assert!(
        val.contains("-Djava.io.tmpdir=/scratch/session123"),
        "{val}"
    );
}

#[test]
fn env_proxy_properties_injected_without_scratch_dir() {
    // The proxy flags must not depend on a scratch dir being configured.
    let parent = make_env(&[("HOME", "/Users/test"), ("PATH", "/usr/bin")]);
    let env = build_sandbox_env(
        &parent,
        &[],
        false,
        &[],
        None,
        Some(4711),
        cplt::agent::Agent::Copilot,
    );
    let val = &env
        .vars
        .iter()
        .find(|(k, _)| k == "JAVA_TOOL_OPTIONS")
        .expect("JAVA_TOOL_OPTIONS should be injected for the proxy alone")
        .1;
    assert!(val.contains("-Dhttps.proxyPort=4711"), "{val}");
    assert!(!val.contains("java.io.tmpdir"), "no scratch dir: {val}");
}

#[test]
fn env_pass_env_java_tool_options_still_suppresses_proxy_injection() {
    let parent = make_env(&[("HOME", "/Users/test"), ("JAVA_TOOL_OPTIONS", "-Xmx1g")]);
    let extra = vec!["JAVA_TOOL_OPTIONS".to_string()];
    let env = build_sandbox_env(
        &parent,
        &extra,
        false,
        &[],
        Some(std::path::Path::new("/scratch/s")),
        Some(4711),
        cplt::agent::Agent::Copilot,
    );
    let jto = env.vars.iter().find(|(k, _)| k == "JAVA_TOOL_OPTIONS");
    assert_eq!(jto.unwrap().1, "-Xmx1g");
}

// ── #248: the agent binary in a writable tree ──────────────────

/// The agent binary is spawned by the unsandboxed parent from wherever it was
/// discovered, so a discovered path the sandbox itself makes writable is an
/// execution primitive for the next launch. `writable_tree_over` is what the
/// launch warning asks, and it asks the emitted `fs_rules` rather than a list
/// of locations kept by hand.
#[test]
fn an_agent_binary_under_a_writable_tool_dir_is_a_finding() {
    let policy = generate_policy(&base_profile_options());
    let home = std::path::Path::new("/Users/test");
    // The npx cache: `npx copilot` resolves here, and ~/.npm/_npx is granted
    // write because npx needs it even for a cached package.
    let bin = home.join(".npm/_npx/0e9f/node_modules/.bin/copilot");

    assert_eq!(
        cplt::check::writable_tree_over(&policy, home, &bin),
        Some(home.join(".npm/_npx")),
        "a binary under a writable tool dir must name the tree containing it"
    );
}

/// The ordinary install locations are read+execute and never write, so the
/// warning stays silent for them — a warning that fires on the common case is
/// one everybody learns to skip.
#[test]
fn an_agent_binary_in_a_read_only_bin_dir_is_not_a_finding() {
    let policy = generate_policy(&base_profile_options());
    let home = std::path::Path::new("/Users/test");

    for bin in [
        home.join(".cargo/bin/copilot"),
        home.join(".local/bin/copilot"),
        std::path::PathBuf::from("/usr/local/bin/copilot"),
    ] {
        assert_eq!(
            cplt::check::writable_tree_over(&policy, home, &bin),
            None,
            "{} is read-only and must not warn",
            bin.display()
        );
    }
}

/// The platform answer for a version-manager install, which is the case #248
/// was filed about. mise's `installs/` sits inside a data dir that has to stay
/// writable, so #286 re-denied it — a deny SBPL enforces and Landlock cannot
/// express. So the same path is safe on macOS and is the residual on Linux.
#[test]
fn a_mise_installed_agent_is_a_finding_only_where_the_deny_cannot_hold() {
    let policy = generate_policy(&base_profile_options());
    let home = std::path::Path::new("/Users/test");
    let bin = home.join(".local/share/mise/installs/npm-copilot/1.2.3/bin/copilot");

    let found = cplt::check::writable_tree_over(&policy, home, &bin);
    if cfg!(target_os = "macos") {
        assert_eq!(
            found, None,
            "emit_path_bin_denies takes write back on macOS"
        );
    } else {
        assert!(
            found.is_some(),
            "Landlock cannot subtract the deny, so the tree stays writable"
        );
    }
}

/// The warning tells the user where to move the binary, and that advice is a
/// claim about the resolved policy — not about the path. An `allow.write` over
/// `~/.local/bin` makes it writable for the run, and the suggestion must drop
/// it rather than send the user somewhere the same predicate would flag.
#[test]
fn install_advice_drops_a_location_the_run_makes_writable() {
    let home = std::path::Path::new("/Users/test");
    let name = std::ffi::OsStr::new("copilot");

    let plain = generate_policy(&base_profile_options());
    assert!(
        cplt::check::read_only_install_dirs(&plain, home, name).contains(&home.join(".local/bin")),
        "~/.local/bin is read-only by default and must be offered"
    );

    let granted = home.join(".local/bin");
    let mut opts = base_profile_options();
    let writes = [granted.clone()];
    opts.extra_write = &writes;
    let policy = generate_policy(&opts);

    assert!(
        cplt::check::writable_tree_over(&policy, home, &granted.join("copilot")).is_some(),
        "the grant makes it writable, so the warning would fire there"
    );
    assert!(
        !cplt::check::read_only_install_dirs(&policy, home, name).contains(&granted),
        "advice must not name a location this run makes writable"
    );
}

// ============================================================
// #390: a shim in a granted bin dir whose target is ungranted
// ============================================================

/// volta and nodenv put the shim and the real binary in different directories,
/// and Landlock checks the target. Both stores live under one home root, so one
/// `HomeToolDir` each covers shim and target — the same shape as `.nvm`.
#[test]
fn volta_and_nodenv_version_stores_are_exec_granted() {
    use cplt::sandbox::HOME_TOOL_DIRS;

    for root in [".volta", ".nodenv"] {
        let entry = HOME_TOOL_DIRS
            .iter()
            .find(|d| d.path == root)
            .unwrap_or_else(|| panic!("HOME_TOOL_DIRS missing {root} (#390)"));
        assert!(entry.process_exec, "{root} must grant process_exec");
        assert!(
            !entry.write,
            "{root} must stay read-only: a writable version store lets an agent \
             trojan a binary that runs on the next launch"
        );
    }

    let policy = generate_policy(&base_profile_options());
    let exec_granted = |p: &std::path::Path| {
        policy
            .fs_rules
            .iter()
            .any(|r| r.access.execute && p.starts_with(&r.path))
    };
    // The paths the shims actually resolve into, not just the roots.
    for target in [
        "/Users/test/.volta/tools/image/node/22.23.2/bin/node",
        "/Users/test/.nodenv/versions/22.23.2/bin/node",
    ] {
        assert!(
            exec_granted(std::path::Path::new(target)),
            "{target} must be exec-granted, or the shim fails with a silent exit 126"
        );
    }
}

#[test]
fn shim_pointing_outside_every_exec_grant_is_reported() {
    use cplt::check::shim_target_without_exec;

    let tmp = tempfile::TempDir::new().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let bin = root.join("granted/bin");
    let store = root.join("elsewhere/node-v22/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(store.join("node"), "#!/bin/sh\n").unwrap();
    std::fs::write(bin.join("plain"), "#!/bin/sh\n").unwrap();
    std::os::unix::fs::symlink(store.join("node"), bin.join("node")).unwrap();

    let policy_with = |exec: &[PathBuf]| {
        generate_policy(&SandboxConfig {
            project_dir: &root.join("project"),
            home_dir: &root.join("home"),
            extra_exec: exec,
            ..base_profile_options()
        })
    };

    // The reported case: shim granted, target not.
    let policy = policy_with(&[root.join("granted")]);
    assert_eq!(
        shim_target_without_exec(&policy, &bin.join("node")),
        Some(store.join("node")),
        "a shim resolving outside every exec grant must be named, not left as exit 126"
    );

    // Granting the real store silences it — the advice the warning gives works.
    let policy = policy_with(&[root.join("granted"), root.join("elsewhere")]);
    assert_eq!(
        shim_target_without_exec(&policy, &bin.join("node")),
        None,
        "--allow-exec on the resolved store must clear the warning"
    );

    // A real binary in the granted dir is not a shim.
    let policy = policy_with(&[root.join("granted")]);
    assert_eq!(
        shim_target_without_exec(&policy, &bin.join("plain")),
        None,
        "a non-symlink must never be reported as a shim"
    );

    // A plain binary reached through a SYMLINKED PARENT, with the path itself
    // inside the exec grant so the ordinary ungranted-shim branch cannot be what
    // returns None. `canonicalize` resolves parent components too, so comparing
    // it against the input reports this as a shim resolving into the ungranted
    // store — a warning about a symlink the user does not have. Only the
    // symlink_metadata check on the path itself rejects it.
    let linked_parent = root.join("granted/link");
    std::os::unix::fs::symlink(&store, &linked_parent).unwrap();
    let policy = policy_with(&[root.join("granted")]);
    assert!(
        std::fs::symlink_metadata(linked_parent.join("node"))
            .unwrap()
            .file_type()
            .is_file(),
        "fixture: the binary itself must not be a symlink, or this tests nothing"
    );
    assert_eq!(
        shim_target_without_exec(&policy, &linked_parent.join("node")),
        None,
        "a plain binary under a symlinked parent must not be reported as a shim"
    );

    // Nothing granted at all: the exec fails for the ordinary reason, and
    // blaming the symlink would misdiagnose it.
    let policy = policy_with(&[]);
    assert_eq!(
        shim_target_without_exec(&policy, &bin.join("node")),
        None,
        "an ungranted shim is not a shim-target problem"
    );
}

/// An env-derived tool dir (GOCACHE, PIP_CACHE_DIR, ...) must never be granted
/// in, above, or through a symlink into a protected path (#1067).
#[test]
fn env_tool_path_refused_under_protected_paths() {
    use cplt::sandbox::{TOOL_PATH_ENV_VARS, env_tool_path_protected, tool_path_env_overrides};
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let home = std::fs::canonicalize(tmp.path()).unwrap();
    let protected = [
        ".nav-pilot",
        ".ssh",
        ".aws/sso",
        ".kube/cache",
        ".config/gcloud",
    ];
    for p in protected {
        std::fs::create_dir_all(home.join(p).join("x")).unwrap();
    }
    std::fs::create_dir_all(home.join("ok/cache")).unwrap();
    std::fs::create_dir_all(home.join(".config/other")).unwrap();
    std::os::unix::fs::symlink(home.join(".ssh"), home.join("link")).unwrap();

    for tv in TOOL_PATH_ENV_VARS {
        for p in protected {
            for target in [format!("{p}/x"), p.to_string()] {
                let env = vec![(tv.name.to_string(), format!("~/{target}"))];
                for ovr in tool_path_env_overrides(&env, &home) {
                    let real = std::fs::canonicalize(&ovr.path).unwrap();
                    assert!(
                        env_tool_path_protected(&home, &real).is_some(),
                        "{}={target} must be refused",
                        tv.name
                    );
                }
            }
        }
    }
    // Above a protected dir.
    assert!(env_tool_path_protected(&home, &home.join(".config")).is_some());
    assert!(env_tool_path_protected(&home, &home.join(".aws")).is_some());
    // Through a symlink: canonicalized at the merge site, so the target is checked.
    let via_link = std::fs::canonicalize(home.join("link")).unwrap();
    assert!(env_tool_path_protected(&home, &via_link).is_some());
    // Unrelated dirs stay grantable.
    assert!(env_tool_path_protected(&home, &home.join("ok/cache")).is_none());
    assert!(env_tool_path_protected(&home, &home.join(".config/other")).is_none());
    // Case variant: on case-insensitive APFS this names the same dir.
    let upper = home.join(".NAV-PILOT/x");
    if upper.exists() {
        assert!(env_tool_path_protected(&home, &upper).is_some());
    }
}

/// The positive rule for env-derived tool dirs (#1067): only directories under
/// a safe root are granted, so no env var can open a persistence path.
#[test]
fn env_tool_dir_allowed_only_under_safe_roots() {
    use cplt::sandbox::env_tool_dir_allowed;
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let home = std::fs::canonicalize(tmp.path()).unwrap();
    let project = home.join("src/proj");
    let mk = |rel: &str| {
        let p = home.join(rel);
        std::fs::create_dir_all(&p).unwrap();
        p
    };
    let safe = [
        ".cache/go-build-x",
        "Library/Caches/pip",
        ".npm/_cacache",
        ".gradle/caches",
        ".m2/repository",
        ".cargo/registry",
        ".local/share/pnpm/store",
        "src/proj/.cache",
        "Library/Caches/com.apple.dt.Xcode",
    ];
    let unsafe_ = [
        "Library/LaunchAgents",
        "Library/Keychains",
        "Library",
        ".config/fish",
        ".config/gh",
        ".local/bin",
        ".local/share",
        ".claude",
        ".cargo",
        "go/src/other-repo",
        // Personal-app caches the profile denies, and their parent.
        "Library/Caches",
        "Library/Caches/com.google.Chrome",
        "Library/Caches/com.google.Chrome/Default",
        "Library/Caches/Firefox",
        "Library/Caches/com.apple.Safari",
        // A toolchain home under another var's name: GOCACHE is not CARGO_HOME.
        ".local/share/cargo",
        ".local/share/cargo/bin",
        ".local/share/go/pkg",
    ];
    for rel in safe {
        assert!(
            env_tool_dir_allowed("GOCACHE", &mk(rel), &home, true, &[&project]),
            "{rel} must be granted"
        );
    }
    for rel in unsafe_ {
        assert!(
            !env_tool_dir_allowed("GOCACHE", &mk(rel), &home, true, &[&project]),
            "{rel} must be refused"
        );
    }
    // $HOME itself, and a file value (`~/.zshrc`).
    assert!(!env_tool_dir_allowed("GOCACHE", &home, &home, true, &[]));
    assert!(!env_tool_dir_allowed("GOCACHE", &home, &home, false, &[]));
    std::fs::write(home.join(".zshrc"), "").unwrap();
    assert!(!env_tool_dir_allowed(
        "GOCACHE",
        &home.join(".zshrc"),
        &home,
        true,
        &[]
    ));
    std::fs::write(home.join(".cache/f"), "").unwrap();
    assert!(!env_tool_dir_allowed(
        "GOCACHE",
        &home.join(".cache/f"),
        &home,
        true,
        &[]
    ));
    // A link from a safe root into an unsafe one is judged by its target.
    std::os::unix::fs::symlink(home.join("Library/LaunchAgents"), home.join(".cache/la")).unwrap();
    let via = std::fs::canonicalize(home.join(".cache/la")).unwrap();
    assert!(!env_tool_dir_allowed("GOCACHE", &via, &home, true, &[]));
    // A safe root that is itself a link does not make its target safe.
    let fake = tmp.path().join("h2");
    std::fs::create_dir_all(fake.join(".local/share")).unwrap();
    std::fs::create_dir_all(fake.join("Library/LaunchAgents")).unwrap();
    let fake = std::fs::canonicalize(&fake).unwrap();
    std::os::unix::fs::symlink(
        fake.join("Library/LaunchAgents"),
        fake.join(".local/share/go"),
    )
    .unwrap();
    assert!(!env_tool_dir_allowed(
        "GOCACHE",
        &fake.join("Library/LaunchAgents"),
        &fake,
        true,
        &[]
    ));
    // Read: SDK roots pass, persistence paths do not.
    assert!(env_tool_dir_allowed(
        "GOCACHE",
        &mk(".sdkman/candidates/java/21"),
        &home,
        false,
        &[]
    ));
    assert!(env_tool_dir_allowed(
        "GOCACHE",
        &mk(".jdks/temurin-21"),
        &home,
        false,
        &[]
    ));
    assert!(!env_tool_dir_allowed(
        "GOCACHE",
        &home.join("Library/Keychains"),
        &home,
        false,
        &[]
    ));
    assert!(!env_tool_dir_allowed(
        "GOCACHE",
        &home.join(".config/gh"),
        &home,
        false,
        &[]
    ));
    // Read-only roots never satisfy a write grant.
    assert!(!env_tool_dir_allowed(
        "GOCACHE",
        &home.join(".sdkman"),
        &home,
        true,
        &[]
    ));
    // A toolchain home is writable only for its own var (#1104).
    assert!(env_tool_dir_allowed(
        "CARGO_HOME",
        &mk(".local/share/cargo"),
        &home,
        true,
        &[]
    ));
    assert!(env_tool_dir_allowed(
        "GOPATH",
        &mk(".local/share/go/pkg"),
        &home,
        true,
        &[]
    ));
    assert!(!env_tool_dir_allowed(
        "GOPATH",
        &mk(".local/share/cargo/bin"),
        &home,
        true,
        &[]
    ));
    assert!(!env_tool_dir_allowed(
        "PIP_CACHE_DIR",
        &mk(".local/share/cargo/bin"),
        &home,
        true,
        &[]
    ));
    // Case variant of a denied cache (APFS is case-insensitive).
    assert!(!env_tool_dir_allowed(
        "GOCACHE",
        &mk("Library/Caches/COM.GOOGLE.x"),
        &home,
        false,
        &[]
    ));
}

/// Copilot on #1126: `cplt config set` validates through
/// `validate_grant_path`, so the ancestor-socket refusal lives there and a
/// setting the next launch rejects is never saved.
#[test]
fn config_set_refuses_socket_over_state_dir() {
    let home = std::path::Path::new("/Users/someone");
    let e = cplt::sandbox::validate_grant_path("allow.socket", &home.join(".config"), home)
        .expect_err("ancestor socket grant must be refused");
    assert!(e.contains("Name the socket file itself"), "{e}");
    assert!(
        cplt::sandbox::validate_grant_path("allow.write", &home.join(".config"), home).is_ok(),
        "ancestor write grant stays warn-only"
    );
}

/// Whether the `#[cfg(test)]` just read applies to an item (a test module,
/// fn, impl, ...), whose body is then a fixture. On a struct field, enum
/// variant, match arm or statement it applies to that alone, so the next
/// braced item is production code and must still be scanned.
fn cfg_test_item_follows(c: &[char]) -> bool {
    const ITEMS: &[&str] = &[
        "mod",
        "fn",
        "impl",
        "struct",
        "enum",
        "const",
        "static",
        "use",
        "trait",
        "type",
        "macro_rules!",
        "thread_local!",
        "async",
        "unsafe",
        "extern",
    ];
    let mut j = 0;
    let word = |j: &mut usize| {
        let start = *j;
        while *j < c.len() && (c[*j].is_alphanumeric() || c[*j] == '_' || c[*j] == '!') {
            *j += 1;
        }
        c[start..*j].iter().collect::<String>()
    };
    let skip_trivia = |j: &mut usize| loop {
        while *j < c.len() && c[*j].is_whitespace() {
            *j += 1;
        }
        if c[*j..].starts_with(&['/', '/']) {
            while *j < c.len() && c[*j] != '\n' {
                *j += 1;
            }
        } else if c[*j..].starts_with(&['/', '*']) {
            while *j + 1 < c.len() && !(c[*j] == '*' && c[*j + 1] == '/') {
                *j += 1;
            }
            *j += 2;
        } else if c[*j..].starts_with(&['#', '[']) {
            let mut depth = 0;
            loop {
                match c[*j] {
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                        if depth == 0 {
                            *j += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                *j += 1;
            }
        } else {
            break;
        }
    };
    skip_trivia(&mut j);
    let mut w = word(&mut j);
    if w == "pub" {
        if c.get(j) == Some(&'(') {
            while c[j] != ')' {
                j += 1;
            }
            j += 1;
        }
        skip_trivia(&mut j);
        w = word(&mut j);
    }
    ITEMS.contains(&w.as_str())
}

#[test]
fn rust_string_literals_skips_only_cfg_test_items() {
    let src = r#"
struct S {
    #[cfg(test)]
    field: u8,
}
fn real_after_field() { let _ = "HINT_A"; }
enum E {
    #[cfg(test)]
    Variant { x: u8 },
    Other,
}
fn real_after_variant() {
    match 1 {
        #[cfg(test)]
        0 => {}
        _ => {}
    }
    let _ = "HINT_B";
}
#[cfg(test)]
fn only_in_tests() { let _ = "FIXTURE_A"; }
fn real_after_test_fn() { let _ = "HINT_C"; }
#[cfg(test)]
#[allow(clippy::all)]
// a comment
pub(crate) mod tests { fn t() { let _ = "FIXTURE_B"; let _ = '}'; } }
fn real_after_test_mod() { let _ = "HINT_D"; }
"#;
    let lits = rust_string_literals(src);
    for want in ["HINT_A", "HINT_B", "HINT_C", "HINT_D"] {
        assert!(
            lits.iter().any(|l| l == want),
            "{want} not scanned: {lits:?}"
        );
    }
    for fixture in ["FIXTURE_A", "FIXTURE_B"] {
        assert!(
            !lits.iter().any(|l| l == fixture),
            "{fixture} scanned: {lits:?}"
        );
    }
}

/// The contents of every string literal in Rust source, unescaped, with
/// comments skipped. Handles `\`-newline continuations, raw strings, byte
/// strings, char literals and lifetimes, so no quote or backtick inside a
/// literal or comment can shift what counts as a string.
fn rust_string_literals(src: &str) -> Vec<String> {
    let c: Vec<char> = src.chars().collect();
    let (mut i, mut out) = (0, Vec::new());
    // Brace depth in code, and the depth a `#[cfg(test)]` module opened at:
    // literals inside it are fixtures, not hints.
    let (mut depth, mut test_pending, mut in_test): (usize, bool, Option<usize>) = (0, false, None);
    while i < c.len() {
        let at = |w: &str| c[i..].iter().take(w.len()).copied().eq(w.chars());
        if at("#[cfg(test)]") {
            i += "#[cfg(test)]".len();
            test_pending = cfg_test_item_follows(&c[i..]);
            continue;
        }
        match c[i] {
            '{' => {
                if test_pending && in_test.is_none() {
                    in_test = Some(depth);
                }
                test_pending = false;
                depth += 1;
                i += 1;
            }
            '}' => {
                depth -= 1;
                if in_test == Some(depth) {
                    in_test = None;
                }
                i += 1;
            }
            ';' => {
                // `#[cfg(test)] use ...;` or `fn x();`: the attribute is spent.
                test_pending = false;
                i += 1;
            }
            '/' if c.get(i + 1) == Some(&'/') => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            '/' if c.get(i + 1) == Some(&'*') => {
                let mut depth = 0;
                while i < c.len() {
                    if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                        depth += 1;
                        i += 2;
                    } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            '\'' => {
                // Char literal ('x', '\n', '\'', '\u{..}') or a lifetime.
                if c.get(i + 1) == Some(&'\\') {
                    i += 2;
                    while i < c.len() && c[i] != '\'' {
                        i += 1;
                    }
                    i += 1;
                } else if c.get(i + 2) == Some(&'\'') {
                    i += 3;
                } else {
                    i += 1;
                }
            }
            'r' | 'b'
                if (i == 0 || !(c[i - 1].is_alphanumeric() || c[i - 1] == '_')) && {
                    let mut j = i + usize::from(c[i] == 'b');
                    if c.get(j) == Some(&'r') {
                        j += 1;
                        while c.get(j) == Some(&'#') {
                            j += 1;
                        }
                    }
                    j > i
                        && c.get(j) == Some(&'"')
                        && (c[i] == 'b' || c[i + 1] == '#' || c[i + 1] == '"')
                } =>
            {
                let mut j = i + usize::from(c[i] == 'b');
                if c.get(j) == Some(&'r') {
                    let mut hashes = 0;
                    j += 1;
                    while c[j] == '#' {
                        hashes += 1;
                        j += 1;
                    }
                    j += 1;
                    let start = j;
                    loop {
                        if c[j] == '"' && (0..hashes).all(|h| c.get(j + 1 + h) == Some(&'#')) {
                            break;
                        }
                        j += 1;
                    }
                    if in_test.is_none() {
                        out.push(c[start..j].iter().collect());
                    }
                    i = j + 1 + hashes;
                } else {
                    i = j; // a plain byte string: let the '"' arm read it
                }
            }
            '"' => {
                let mut lit = String::new();
                i += 1;
                while c[i] != '"' {
                    if c[i] == '\\' {
                        i += 1;
                        match c[i] {
                            '\n' => {
                                while c[i + 1].is_whitespace() {
                                    i += 1;
                                }
                            }
                            'n' => lit.push('\n'),
                            't' => lit.push('\t'),
                            'u' => {
                                while c[i] != '}' {
                                    i += 1;
                                }
                                lit.push('\u{fffd}');
                            }
                            other => lit.push(other),
                        }
                    } else {
                        lit.push(c[i]);
                    }
                    i += 1;
                }
                if in_test.is_none() {
                    out.push(lit);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// Every `cplt config set|unset ...` in a string literal under `src/`
/// (unit-test modules excluded) is run through the built binary in a scratch
/// HOME, config and repo, and must exit 0, so a hint never suggests a
/// command `cplt config set` refuses (a weakening value without `--force`,
/// a hard-denied grant, an unknown key). The only exceptions are the
/// reviewed templates below, which hold placeholders filled in at runtime.
#[test]
fn every_hinted_config_command_pastes_and_works() {
    const TEMPLATES: &[&str] = &[
        "cplt config set --local {key} {}",
        "cplt config set --local <KEY> <VALUE>",
        "cplt config set --local allow.write {shown}",
        "cplt config set --local allow.write {t}/<tool>",
        "cplt config set --local sandbox.repo_dirs {first_path}",
        "cplt config set --local sandbox.repo_dirs <dir>",
        "cplt config set --local sandbox.repo_dirs <DIR>",
        "cplt config set --local",
        "cplt config set --repo {key} true --force",
        "cplt config set --repo <key> true",
        "cplt config set --repo deny.env <VALUE>",
        "cplt config set {}.{} {bare}",
        "cplt config set {}.{} <VALUE>",
        "cplt config set {flag}{dotted} <value>",
        "cplt config set {key} <VALUE>",
        "cplt config set {scope}{key} {} --force",
        "cplt config set {scope}{key} {}",
        "cplt config set {scope}{key} {v} --unset",
        "cplt config set <key> <value>",
        "cplt config set <KEY> <VALUE>",
        "cplt config set allow.{kind} {}",
        "cplt config set gh_guard.hosts <HOST>",
        "cplt config set --force gh_guard.allow_extensions <NAME>",
        "cplt config set shell.skip {name}",
        "cplt config set shell.skip <agent>",
        "cplt config set",
        "cplt config unset {scope}{key} {v}",
    ];
    fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                rs_files(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    rs_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    files.sort();
    let mut cmds = Vec::new();
    for f in &files {
        let raw = std::fs::read_to_string(f).unwrap();
        for lit in rust_string_literals(&raw) {
            for (at, _) in lit.match_indices("cplt config ") {
                let tail = &lit[at..];
                if !(tail.starts_with("cplt config set") || tail.starts_with("cplt config unset")) {
                    continue;
                }
                // A command ends at a backtick, line end, `,`, `;`, `(`, `)`
                // or a sentence-ending `. `.
                let mut end = tail
                    .find(['`', '\n', ',', ';', '(', ')'])
                    .unwrap_or(tail.len());
                if let Some(dot) = tail[..end].find(". ") {
                    end = dot;
                }
                let cmd = tail[..end].trim_end().trim_end_matches(['.', ':']);
                cmds.push((f.display().to_string(), cmd.to_string()));
            }
        }
    }
    let home = tempfile::tempdir().unwrap();
    let repo = common::temp_repo("navikt/cplt-hint-test");
    let mut checked = 0;
    let mut refused = Vec::new();
    for (file, cmd) in &cmds {
        if TEMPLATES.contains(&cmd.as_str()) {
            continue;
        }
        let args: Vec<String> = cmd
            .split_whitespace()
            .skip(2)
            .map(|a| a.trim_matches('"').to_string())
            .collect();
        let out = common::cplt_cmd()
            .arg("config")
            .args(&args)
            .env("HOME", home.path())
            .env("CPLT_CONFIG", home.path().join("cplt-cfg/config.toml"))
            .current_dir(repo.path())
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        if !out.status.success() || args.len() < 2 {
            refused.push(format!(
                "{file}: {cmd:?} is refused (or is a template missing from TEMPLATES): {}",
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .next()
                    .unwrap_or("")
            ));
        }
        checked += 1;
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
    let stale: Vec<&&str> = TEMPLATES
        .iter()
        .filter(|t| !cmds.iter().any(|(_, c)| c == *t))
        .collect();
    assert!(
        stale.is_empty(),
        "templates no hint prints any more: {stale:?}"
    );
    assert!(checked >= 20, "only {checked} hinted commands checked");
}

/// An `allow.read`/`allow.write` inside a credential directory, or of a
/// registry file, is re-allowed after the deny rules unless a `deny.paths`
/// entry covers it: then the deny wins, as on Linux (#1222).
#[test]
fn a_deny_path_beats_credential_dir_and_registry_file_grants() {
    let read = vec![
        PathBuf::from("/Users/test/.aws/config"),
        PathBuf::from("/Users/test/.npmrc"),
    ];
    let write = vec![PathBuf::from("/Users/test/.kube/cache")];
    let aws = r#"(allow file-read* (subpath "/Users/test/.aws/config"))"#;
    let npmrc = r#"(allow file-read* (literal "/Users/test/.npmrc"))"#;
    let kube = r#"(allow file-write* (subpath "/Users/test/.kube/cache"))"#;
    let gen_with = |deny: &[PathBuf]| {
        generate_profile(
            &SandboxConfig {
                extra_read: &read,
                extra_write: &write,
                extra_deny: deny,
                ..base_profile_options()
            },
            &[],
        )
    };

    // `emit_user_allows` emits the plain grant before the denies too; the
    // re-allow after them is the extra occurrence that must go.
    let n = |p: &str, rule: &str| p.matches(rule).count();
    let open = gen_with(&[]);
    // Exact path, ancestor and an unrelated deny.
    let deny = vec![
        PathBuf::from("/Users/test/.aws/config"),
        PathBuf::from("/Users/test/.kube"),
        PathBuf::from("/Users/test/elsewhere"),
    ];
    let denied = gen_with(&deny);
    for rule in [aws, kube] {
        assert_eq!(n(&open, rule), 2, "{rule}\n{open}");
        assert_eq!(n(&denied, rule), 1, "{rule} beats the deny\n{denied}");
    }
    assert_eq!(n(&open, npmrc), 1, "{open}");
    assert_eq!(n(&denied, npmrc), 1, "an unrelated deny withholds nothing");
    let denied = gen_with(&[PathBuf::from("/Users/test/.npmrc")]);
    assert_eq!(n(&denied, npmrc), 0, "~/.npmrc beats the deny\n{denied}");
}

/// A `deny.paths` entry strictly inside a credential-dir grant keeps the grant
/// and is repeated after its re-allow, so the child stays closed while the rest
/// of the grant works, as bubblewrap's mask does on Linux (#1222).
#[test]
fn a_deny_path_inside_a_credential_dir_grant_keeps_the_grant_and_closes_the_child() {
    let write = vec![PathBuf::from("/Users/test/.kube/cache")];
    let deny = vec![PathBuf::from("/Users/test/.kube/cache/secret")];
    let profile = generate_profile(
        &SandboxConfig {
            extra_write: &write,
            extra_deny: &deny,
            ..base_profile_options()
        },
        &[],
    );
    let allow = r#"(allow file-write* (subpath "/Users/test/.kube/cache"))"#;
    let child = r#"(deny file-read* (subpath "/Users/test/.kube/cache/secret"))"#;
    let last_allow = profile.rfind(allow).expect("re-allow kept");
    let last_deny = profile.rfind(child).expect("child deny emitted");
    assert_eq!(profile.matches(allow).count(), 2, "{profile}");
    assert!(
        last_deny > last_allow,
        "child deny must follow the re-allow\n{profile}"
    );
}

/// #1291: `cplt config set` refuses the `sandbox.strict_macos_reads` +
/// personal-app cache grant pair in either order, and across global -> `--local`.
#[cfg(target_os = "macos")]
#[test]
fn config_set_refuses_strict_macos_reads_with_personal_app_cache() {
    let home = tempfile::tempdir().unwrap();
    let repo = common::temp_repo("navikt/cplt-strict-reads-test");
    let xdg_cfg = home.path().join(".config");
    let xdg_data = home.path().join(".local/share");
    let xdg_cache = home.path().join(".cache");
    let xdg_state = home.path().join(".local/state");
    let cfg = xdg_cfg.join("cplt/config.toml");

    let run = |args: &[&str]| {
        common::cplt_cmd()
            .arg("config")
            .arg("set")
            .args(args)
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env("XDG_DATA_HOME", &xdg_data)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .env("XDG_STATE_HOME", &xdg_state)
            .env("CPLT_CONFIG", &cfg)
            .current_dir(repo.path())
            .stdin(std::process::Stdio::null())
            .output()
            .expect("cplt config set runs")
    };

    let cache = "~/Library/Caches/com.brave.Browser";

    // Order 1: enable strict_macos_reads, then try to add personal-app cache grant.
    let out = run(&["sandbox.strict_macos_reads", "true"]);
    assert!(
        out.status.success(),
        "enabling strict_macos_reads alone must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let before = std::fs::read_to_string(&cfg).unwrap();

    for key in ["allow.read", "allow.write"] {
        let out = run(&[key, cache]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{key} must be refused: {stderr}");
        assert!(stderr.contains("sandbox.strict_macos_reads"), "{stderr}");
        assert!(stderr.contains("Nothing was written."), "{stderr}");
        assert_eq!(std::fs::read_to_string(&cfg).unwrap(), before);
    }

    // Cross-layer: strict_macos_reads on globally, personal-app cache added via --local.
    let out = run(&["--local", "allow.read", cache]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "--local allow.read must be refused when global strict_macos_reads is on: {stderr}"
    );
    assert!(stderr.contains("sandbox.strict_macos_reads"), "{stderr}");
    assert!(stderr.contains("Nothing was written."), "{stderr}");
    assert!(
        !xdg_cfg.join("cplt/local").exists(),
        "local config file must not be created after refusal"
    );

    // Control: dev cache is still allowed with strict_macos_reads on.
    let out = run(&["allow.read", "~/Library/Caches/go-build"]);
    assert!(
        out.status.success(),
        "dev cache must be allowed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Order 2: fresh config with personal-app cache grant first, then enable strict_macos_reads.
    std::fs::remove_file(&cfg).unwrap();
    let out = run(&["allow.read", cache]);
    assert!(
        out.status.success(),
        "cache grant with strict_macos_reads off must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let before = std::fs::read_to_string(&cfg).unwrap();

    let out = run(&["sandbox.strict_macos_reads", "true"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "enabling strict_macos_reads with existing cache grant must be refused: {stderr}"
    );
    assert!(stderr.contains("sandbox.strict_macos_reads"), "{stderr}");
    assert!(stderr.contains("Nothing was written."), "{stderr}");
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), before);
}

/// #1269: `config set --repo` refuses zsh cache grants without tacking on an
/// unrelated "inside the repository" hint.
#[test]
fn config_set_repo_refusal_omits_unrelated_repo_path_hint() {
    let home = tempfile::tempdir().unwrap();
    let repo = common::temp_repo("navikt/cplt-repo-hint-test");
    let xdg_cfg = home.path().join(".config");
    let xdg_data = home.path().join(".local/share");
    let xdg_cache = home.path().join(".cache");
    let xdg_state = home.path().join(".local/state");
    let cfg = xdg_cfg.join("cplt/config.toml");

    let out = common::cplt_cmd()
        .args(["config", "set", "--repo", "allow.write", "~/.zcompdump"])
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("CPLT_CONFIG", &cfg)
        .current_dir(repo.path())
        .stdin(std::process::Stdio::null())
        .output()
        .expect("cplt config set --repo runs");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "must refuse: {stderr}");
    assert!(stderr.contains("zsh caches"), "{stderr}");
    assert!(stderr.contains("No changes were saved."), "{stderr}");
    assert!(
        !stderr.contains("inside the repository"),
        "unrelated repo-path hint must not appear: {stderr}"
    );
    assert!(!repo.path().join(".cplt.toml").exists());
}

/// Canary for `hack/home-guard.sh`: writes to the real HOME so the guard must
/// fail. Off unless `CPLT_HOME_GUARD_CANARY=1`; remove the canary afterwards.
#[test]
fn home_guard_canary_writes_real_home() {
    if std::env::var_os("CPLT_HOME_GUARD_CANARY").is_none() {
        return;
    }
    let dir = common::real_home().join(".config/cplt");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("guard-canary"), b"").unwrap();
}
