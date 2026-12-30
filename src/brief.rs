//! Agent-facing sandbox brief.
//!
//! An agent running inside cplt today gets zero context: it hits EPERM,
//! retries, searches for workarounds, and burns tokens before giving up
//! confusingly. This module renders two things from the *resolved* policy
//! (never a static template, so the brief never claims something is
//! blocked/allowed that isn't):
//!
//! 1. A per-session brief written to the scratch directory
//!    (`CPLT_BRIEF.md`) — accurate for exactly this launch.
//! 2. A short, sandbox-agnostic managed block inserted into the
//!    project-root `AGENTS.md` (created if absent) — opt-in via
//!    `--agents-md` / `sandbox.agents_md`, persistent, and left for the user
//!    to review and commit. Delimited by stable markers so it can be inserted, updated in
//!    place, or safely skipped without ever duplicating or mangling
//!    hand-written content.
//!
//! Implements design issue #148 (agent-facing sandbox policy exposure).
//!
//! The session brief is on in configs written by `cplt config init` (#967)
//! and reaches Copilot and OpenCode through their own instruction channels
//! ([`delivery_env`]). The AGENTS.md layer stays EXPERIMENTAL: off by default,
//! and its wording and markers may change.

use std::path::Path;

use crate::agent::Agent;
use crate::config::Resolved;

/// Begin marker for the managed AGENTS.md block. Never change this string
/// without also handling migration of the old marker (breaks idempotency
/// for anyone who already has the old block committed).
pub const BLOCK_BEGIN: &str = "<!-- cplt:sandbox begin -->";
/// End marker for the managed AGENTS.md block.
pub const BLOCK_END: &str = "<!-- cplt:sandbox end -->";

/// The decidable facts the brief states, captured once.
///
/// Both renderings come from this: the Markdown prose an agent reads, and the
/// JSON a tool reads. Two renderings that each re-derived their own answers
/// from `Resolved` could drift apart, and the one thing this file must not do
/// is tell the agent something the sandbox will not honour — so every claim
/// both of them make is decided here, once.
///
/// The JSON carries more than the prose does (the grant lists, the port
/// numbers): saying *more* cannot contradict the prose, saying something
/// *different* can.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BriefFacts {
    /// The agent this session is sandboxing, by display name.
    pub agent: String,
    /// Every repository in scope, launch repository included, whether or not
    /// any were named. The Markdown omits the section for a single-repository
    /// session because it would restate what the rest of the brief assumes;
    /// this list does not, because a tool cannot tell an omitted section from
    /// an empty scope.
    pub repositories: Vec<BriefRepo>,
    pub network: BriefNetwork,
    pub credentials: BriefCredentials,
    pub paths: BriefPaths,
    /// `$CPLT_WORKTREE_ROOT` when `sandbox.allow_git_worktrees` is on (#531),
    /// else `None`. Set by the launcher after [`Self::capture`]: the root is
    /// created at launch and is not part of `Resolved`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree_root: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct BriefRepo {
    /// `owner/name`, or a directory-name fallback when the origin is not a
    /// GitHub URL.
    pub name: String,
    pub path: String,
    /// Where it was named: `launch repository`, `--repo-dir`, `local config`.
    pub source: String,
    /// The enum, not a string: the Markdown renderer matches on it, so a
    /// fourth grant would fail to compile rather than be rendered silently
    /// with the wording of whichever arm happened to be the catch-all.
    /// Serialized as `launch`, `inherited` or `new_tree`.
    pub grant: crate::config::RepoGrant,
    /// Whether `gh` may target it. False for an origin that is not a GitHub
    /// URL — the launch warns about exactly that root.
    pub in_gh_scope: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct BriefNetwork {
    pub proxy: bool,
    pub proxy_forced: bool,
    pub allow_all_domains: bool,
    /// The agent's built-in allowlist is configured (`proxy.default_allowlist`).
    /// It is one of two allowlist sources; the other is an `allowed_domains`
    /// file. Neither is ENFORCED unless the proxy is also running (the proxy is
    /// what applies it) and nothing has switched domain filtering off, which
    /// is why this and `allowlist_in_force` are separate fields and the second
    /// is the one to read.
    pub default_allowlist: bool,
    /// Domain filtering is actually applied this session.
    ///
    /// Same sources as the proxy's own `allowlist_active`
    /// (`DomainPolicy::build`): the built-in list OR an `allowed_domains` file,
    /// either one makes the proxy fail closed (#607). Then the proxy must be
    /// running, and `allow_all_domains` must not have turned filtering off: a
    /// JSON that reported an allowlist "in force" while the agent could reach
    /// any domain would be this file doing the one thing it must not do.
    /// `allow.domains` is not a source: it widens an allowlist, never starts one.
    pub allowlist_in_force: bool,
    /// The ports `allow.ports` names. CONFIGURED, not effective: under
    /// `proxy_forced` no direct socket is opened for any of them, which is why
    /// `ssh` can read `blocked_by_port` while 22 is listed here.
    pub allow_ports: Vec<u16>,
    pub allow_localhost: Vec<u16>,
    pub allow_localhost_any: bool,
    /// macOS Seatbelt does not match IPv4-mapped loopback with `localhost`,
    /// even when the user granted the destination port. The proxy's own
    /// listener is not a user grant.
    pub localhost_grant_excludes_ipv4_mapped: bool,
    /// `open`, `blocked_by_port`, or `blocked_by_keys`.
    pub ssh: &'static str,
    /// `git push` is additionally gated by the git guard.
    pub git_push_gated: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct BriefCredentials {
    /// Paths inside a denied credential directory the user re-opened for
    /// reading this session.
    pub readable_exceptions: Vec<String>,
    /// The same for writing; readable with it.
    pub writable_exceptions: Vec<String>,
    pub env_files_readable: bool,
    /// Linux only: Landlock cannot deny a subpath of an allowed directory, so
    /// registry credentials inside granted tool directories stay readable.
    pub registry_credentials_readable: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct BriefPaths {
    pub read: Vec<String>,
    pub write: Vec<String>,
    pub exec: Vec<String>,
}

impl BriefFacts {
    /// Decide every fact the brief states, from the resolved policy.
    #[must_use]
    /// `observe_domains` is `--observe-domains`, which is NOT reflected in
    /// `Resolved`: it forces the proxy on and empties the effective allowlist
    /// through locals in the launcher, leaving `with_proxy` and
    /// `default_allowlist` describing a session that is not the one running.
    /// Without it the brief told the agent "the proxy refuses everything else"
    /// during a run that permits everything, which is the exact failure this
    /// file exists to avoid.
    pub fn capture(
        resolved: &Resolved,
        agent: Agent,
        home: &Path,
        repos: &[crate::config::RepoSummaryRow],
        observe_domains: bool,
    ) -> Self {
        // Derived once and reused, so the three facts that observe mode changes
        // cannot be given three different answers.
        let proxy = resolved.with_proxy || observe_domains;
        let allow_all_domains = resolved.allow_all_domains || observe_domains;
        let strs = |v: &[std::path::PathBuf]| {
            v.iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
        };
        Self {
            agent: agent.display_name().to_string(),
            repositories: repos
                .iter()
                .map(|r| BriefRepo {
                    name: r.name.clone(),
                    path: r.path.display().to_string(),
                    source: r.source.to_string(),
                    grant: r.grant,
                    in_gh_scope: r.github,
                })
                .collect(),
            network: BriefNetwork {
                proxy,
                proxy_forced: resolved.proxy_forced,
                allow_all_domains,
                default_allowlist: resolved.default_allowlist,
                allowlist_in_force: (resolved.default_allowlist
                    || resolved.allowed_domains.is_some())
                    && proxy
                    && !allow_all_domains,
                allow_ports: resolved.allow_ports.clone(),
                allow_localhost: resolved.allow_localhost.clone(),
                allow_localhost_any: resolved.allow_localhost_any,
                localhost_grant_excludes_ipv4_mapped: cfg!(target_os = "macos")
                    && (resolved.allow_localhost_any || !resolved.allow_localhost.is_empty()),
                ssh: if !ssh_port_open(resolved) {
                    "blocked_by_port"
                } else if !ssh_key_readable(&resolved.allow_read, home)
                    && !ssh_agent_reaches(resolved)
                {
                    "blocked_by_keys"
                } else {
                    "open"
                },
                git_push_gated: resolved.git_guard.enabled && resolved.git_guard.prevent_push,
            },
            credentials: BriefCredentials {
                readable_exceptions: denied_dotfile_overrides(home, &resolved.allow_read),
                writable_exceptions: denied_dotfile_overrides(home, &resolved.allow_write),
                env_files_readable: resolved.allow_env_files,
                registry_credentials_readable: cfg!(target_os = "linux"),
            },
            paths: BriefPaths {
                read: strs(&resolved.allow_read),
                write: strs(&resolved.allow_write),
                exec: strs(&resolved.allow_exec),
            },
            worktree_root: None,
        }
    }
}

/// The JSON rendering, for a tool rather than a reader.
///
/// Pretty-printed because a human debugging "what did the agent actually see"
/// is a first-class use of it, and it is written once per session.
#[must_use]
pub fn generate_session_brief_json(facts: &BriefFacts) -> String {
    // Not `{}` on failure. An empty object parses, and a consumer reading it
    // would see no repositories, no grants and no allowlist — a policy far
    // wider than the real one, presented as fact. Serializing this struct
    // cannot fail (no map keys, no floats), so this branch is unreachable; if
    // it ever is reached, it must be unmistakable rather than plausible.
    serde_json::to_string_pretty(facts).unwrap_or_else(|e| {
        format!("{{\n  \"error\": \"cplt could not render the session brief: {e}\"\n}}\n")
    })
}

/// Generate the per-session brief written to the scratch dir.
///
/// Rendered from the live resolved config: if the user allowed `~/.aws`,
/// this must not claim AWS is blocked. Kept short — a few lines, not a
/// policy dump (`--verbose` / `cplt config show` cover that).
pub fn generate_session_brief(facts: &BriefFacts) -> String {
    use std::fmt::Write as _;

    let repos = &facts.repositories;
    let net = &facts.network;
    let creds = &facts.credentials;

    let mut out = String::new();
    out.push_str("# cplt sandbox brief\n\n");
    let _ = write!(
        out,
        "You ({}) are running inside a cplt sandbox. This file is generated \
         fresh every launch from the resolved policy — trust it over guesses. \
         The same facts are in `CPLT_BRIEF.json` beside this file, if you would \
         rather parse than read.\n\n",
        facts.agent
    );

    // Which repositories this session covers, and what each one grants. Without
    // it the agent has to infer the scope from refusals, and a session that did
    // exactly that produced two recommendations to turn the gh guard off — the
    // refusal named an escape hatch and nothing narrower, so the model relayed
    // the only fix it was shown.
    // More than one, for the prose only: telling an agent working in one
    // repository that it is working in one repository earns no lines. The JSON
    // carries the launch repository either way — a tool reading
    // `"repositories": []` would conclude nothing is in scope.
    if repos.len() > 1 {
        out.push_str("## Repositories\n\n");
        for row in repos {
            // `row.source` rather than a hard-coded `--repo-dir`: a root can
            // equally come from `sandbox.repo_dirs` in the per-checkout local
            // config, and naming a flag nobody passed is the same lie the
            // launch warnings already avoid.
            let what = match row.grant {
                crate::config::RepoGrant::Launch => {
                    "the launch repository: read, write, execute, and the repository `git push` \
                     targets by default"
                        .to_string()
                }
                crate::config::RepoGrant::Inherited => format!(
                    "named for this session ({}), inside the launch repository: you already had \
                     these files; naming it gives it its own audit and lets `git push` be judged \
                     by its own default branch",
                    row.source
                ),
                crate::config::RepoGrant::NewTree => format!(
                    "named for this session ({}): read, write and execute on a tree outside the \
                     launch repository, audited, and `git push` judged by its own default branch",
                    row.source
                ),
            };
            // Said per row rather than folded into the sentences above: a root
            // whose origin is not a GitHub URL is a named root for files,
            // `[deny]`, the audit and the git guard, and is NOT in the gh
            // scope. Claiming otherwise would tell the agent it can target a
            // repository `gh` refuses — and would contradict the launch, which
            // warns about exactly this root.
            let gh = if row.in_gh_scope {
                "; `gh` may target it"
            } else {
                "; NOT in the `gh` scope, because its origin is not a GitHub URL — `gh` \
                 commands naming it are refused"
            };
            let _ = writeln!(out, "- `{}` — {} ({what}{gh})", row.name, row.path);
        }
        out.push_str(
            "\nThat list is the whole scope. A repository not on it is refused on purpose — \
             the user chose what this session spans, so a refusal there is an answer, not an \
             obstacle to route around. Report it and carry on; only the user can add one, \
             with `--repo-dir` or `cplt config set --local sandbox.repo_dirs <DIR>`, and it \
             takes a new session.\n\n",
        );
    }

    if let Some(root) = &facts.worktree_root {
        let _ = write!(
            out,
            "## Worktrees\n\n\
             Worktrees for parallel work belong under `$CPLT_WORKTREE_ROOT` ({root}). \
             Never create one under `$TMPDIR` (deleted when the session ends, with any \
             uncommitted work) or inside the project tree. \
             Only when `$CPLT_WORKTREE_SOCKET` is set, use \
             `cplt worktree add <name> <ref>`, which prints the path. Otherwise ask the user \
             to prepare worktrees outside cplt. The broker reads local refs only. A local \
             branch `<ref>` is checked out on that branch, unless another worktree has it; \
             `cplt worktree add <name> <ref> -b <new-branch>` creates a new branch at `<ref>`; \
             a tag or commit is checked out detached. Prefer `cplt worktree add`, and never \
             run plain `git worktree add` outside `$CPLT_WORKTREE_ROOT`: it runs git directly \
             without cplt's checks. You have read, \
             write and execute there, and not in other repositories' roots. It belongs to this repository \
             only. Worktrees and branches you create persist after the session; cplt never \
             removes them. The end-of-session audit does not cover them. Do not run \
             `git worktree remove` here: it fails in the sandbox and leaves a broken worktree \
             that stops the next launch; leave removal to the user, outside cplt. A symlink \
             that leads out of its worktree, or a `.git` or bare repository anywhere but \
             where `git worktree add` puts it, also stops the next launch.\n\n"
        );
    }

    out.push_str("## Rules\n\n");
    out.push_str(
        "- `EPERM` / `Operation not permitted` = a deliberate sandbox deny, \
         not a transient error. Do NOT retry the same call, search for a \
         workaround, or try `sudo`. Report it to the user with the exact \
         command and path, and suggest the config key below.\n",
    );
    // The git error names neither cplt nor a way out (#1289): name it here.
    if cfg!(target_os = "macos") {
        out.push_str(
            "- `git clone` or `git init` into a new directory under the project or a \
             writable grant fails with `Operation not permitted` under its `.git`: a new \
             repository's config and hooks would run outside the sandbox. For a read-only \
             reference copy, clone into the session scratch dir (`$TMPDIR`); it is deleted \
             when the session ends. For a repository you will work in, ask the user to \
             clone it outside cplt and start a new session there.\n",
        );
    }
    out.push_str(
        "- The cplt config (`~/.config/cplt/config.toml`) is not readable from \
         in here, let alone writable — `~/.config/cplt` has no allow rule, so \
         it falls under the profile's default deny. Only the user can change \
         the policy, from outside the sandbox, and it takes a re-run.\n",
    );

    out.push_str("\n## Network\n\n");
    if net.allow_all_domains {
        out.push_str(
            "- No domain allowlist this session (`--allow-all-domains`): any \
             domain is reachable except the ones on the blocklist.\n",
        );
    } else if net.allowlist_in_force && net.default_allowlist {
        out.push_str(
            "- Only the agent's built-in allowlist (plus any configured \
             `allowed_domains` and `allow.domains`) is reachable. The proxy \
             refuses everything else.\n",
        );
    } else if net.allowlist_in_force {
        // An `allowed_domains` file with no built-in list: the file plus the
        // agent's own hosts (#605) is the allowlist (#607).
        out.push_str(
            "- Only the domains in the configured `allowed_domains` file, plus the \
             agent's own hosts and any `allow.domains`, are reachable. The proxy \
             refuses everything else.\n",
        );
    } else if net.default_allowlist {
        // `proxy.default_allowlist = true` with `--no-proxy` is a reachable
        // combination, and the allowlist is enforced BY the proxy. Claiming it
        // is in force with no proxy running would be the brief telling the
        // agent the opposite of the truth, which is the one thing it must not
        // do.
        out.push_str(
            "- An allowlist is configured but NOT in force: the proxy that \
             enforces it is disabled for this session, so domain filtering is \
             not applied.\n",
        );
    } else if net.proxy {
        out.push_str(
            "- HTTPS goes through a filtering CONNECT proxy, which refuses \
             blocked domains.\n",
        );
    } else {
        out.push_str("- No proxy is active for this session.\n");
    }
    if net.proxy {
        if net.proxy_forced {
            out.push_str(
                "- This fails closed: `proxy_forced` is on, so direct egress \
                 is blocked by the kernel and there is no route around the \
                 proxy.\n",
            );
            if cfg!(target_os = "linux") {
                out.push_str(
                    "- DNS and UDP are blocked too. A DNS error (`EAI_AGAIN`, \
                     `Could not resolve host`) means the tool ignores \
                     `HTTPS_PROXY`, not that the network is down.\n",
                );
            }
        } else {
            out.push_str(
                "- Only the proxy enforces that. `proxy_forced` is off this \
                 session, so direct `*:443` connections are still permitted \
                 at the kernel level: a client that ignores `HTTPS_PROXY` is \
                 not stopped. Don't treat that as an invitation — the list is \
                 the policy — but don't report a blocked domain as \
                 kernel-enforced either.\n",
            );
        }
    }
    if net.localhost_grant_excludes_ipv4_mapped {
        out.push_str(
            "- On macOS, Seatbelt does not match IPv4-mapped loopback destinations \
             (`::ffff:127.0.0.1`) with `localhost`, even on granted ports. \
             If a VSTest/testhost or `TcpClient` failure is traced to such a \
             connection, prefix the failing .NET command with \
             `DOTNET_SYSTEM_NET_DISABLEIPV6=1` (for example, \
             `DOTNET_SYSTEM_NET_DISABLEIPV6=1 dotnet test`). This changes IPv6 \
             behavior for that .NET process tree only; cplt does not set it \
             for the session.\n",
        );
    }
    if net.ssh == "blocked_by_port" {
        out.push_str(
            "- SSH is blocked, and the blocker is the port, not the keys: \
             outbound TCP is limited to 443, so port 22 is refused however \
             `~/.ssh` is configured. `ssh`/`scp` and git over `ssh://` or \
             `git@host:...` remotes fail. Git over HTTPS still works — ask \
             the user to run the SSH-only parts outside the sandbox.\n",
        );
        if cfg!(target_os = "linux") {
            out.push_str(
                "- That port limit is a Landlock rule, and Landlock only \
                 restricts outbound connect from ABI v4 (kernel 6.7). cplt \
                 applies its ruleset best-effort, so on an older kernel the \
                 restriction is silently absent and the proxy is the only \
                 network control. Treat port 22 as blocked either way — the \
                 user configured it that way — but if a connection \
                 unexpectedly succeeds, that is why.\n",
            );
        }
    } else if net.ssh == "blocked_by_keys" {
        out.push_str(
            "- SSH is blocked, and the blocker is the keys, not the port: \
             port 22 is open (`allow.ports`), but no key under `~/.ssh` is \
             readable and no agent socket reaches the sandbox, so `ssh` has \
             nothing to authenticate with. Ask the user for an `allow.read` \
             of the specific key file, or to run the SSH-only parts outside \
             the sandbox.\n",
        );
    } else {
        out.push_str(
            "- SSH may work this session: port 22 is open (`allow.ports`) and \
             the user allowed reading a key under `~/.ssh` and/or passed \
             `SSH_AUTH_SOCK` through. If `ssh`/`scp` or a `ssh://` remote \
             still fails, report the exact error rather than assuming the \
             sandbox blocked it.\n",
        );
    }
    if net.git_push_gated {
        out.push_str(
            "- `git push` is additionally gated by cplt's git guard this \
             session, HTTPS remotes included.\n",
        );
    }

    out.push_str("\n## Credentials\n\n");
    out.push_str(
        "- Credential directories (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, \
         and similar) are unreadable by design (EPERM). Don't retry; tell the \
         user.\n",
    );
    // `allow.read` or `allow.write` of a path inside one of those directories is
    // a supported configuration — the backends re-allow it after the blanket
    // deny — so the blanket claim above needs its exceptions spelled out, or the
    // agent will report a working access as blocked.
    let credential_overrides = &creds.readable_exceptions;
    if !credential_overrides.is_empty() {
        let _ = writeln!(
            out,
            "- Exceptions the user granted this session (`allow.read`), which \
             ARE readable: {}. Use them for what they are for and don't send \
             their contents anywhere.",
            credential_overrides.join(", ")
        );
    }
    let credential_writes = &creds.writable_exceptions;
    if !credential_writes.is_empty() {
        let _ = writeln!(
            out,
            "- Also writable this session (`allow.write`), and readable with it: \
             {}. `~/.ssh/known_hosts` is the usual one — `ssh` appends to it on \
             a first connection.",
            credential_writes.join(", ")
        );
    }
    if creds.registry_credentials_readable {
        out.push_str(
            "- Exception on Linux: registry credential files inside \
             otherwise-allowed tool directories (`~/.m2/settings.xml`, \
             `~/.gradle/gradle.properties`, `~/.npmrc`, ...) are NOT blocked — \
             Landlock cannot deny a subpath of an allowed directory. Treat \
             them as readable, and don't send their contents anywhere.\n",
        );
    }
    if creds.env_files_readable {
        out.push_str("- `.env*` files are readable this session (`allow_env_files` is on).\n");
    } else {
        out.push_str("- `.env*` files are also denied by default in this session.\n");
    }

    out.push_str("\n## If you hit a wall\n\n");
    out.push_str(
        "- Tell the user exactly what failed (command + path). Point them at \
         `cplt check`, `cplt trust`, `allow.read`/`allow.write` in \
         `config.toml`, or `cplt --print-profile` to inspect the active \
         policy. Don't guess a fix and burn turns on it.\n",
    );

    out
}

/// Can an outbound connection to port 22 leave the sandbox at all?
///
/// Default egress is `*:443` only — SBPL emits one `(remote tcp "*:443")`, and
/// the Landlock seed is a single `NetRule { port: 443 }`. So port 22 needs an
/// explicit `allow.ports = [22]`…
///
/// …except on Linux under `allow_localhost_any`, where `restrict_net_connect`
/// is `false` and cplt does not handle `AccessNet::ConnectTcp` at all: with no
/// connect restriction in the ruleset, *no* port is kernel-limited. The
/// `permissive` and `full-trust` presets both set it, so this is not a corner
/// case. macOS is unaffected — SBPL denies `(remote tcp)` by default and can
/// pin localhost, so its port list holds either way.
///
/// Under `proxy.forced` no port is open to a direct socket at all (#297):
/// `allow.ports` no longer emits a kernel egress rule, and `ssh` does not
/// speak `HTTP_PROXY`, so the CONNECT tunnel that keeps proxy-aware tools
/// working does nothing for it. `reconcile_proxy_forced` has already forced
/// `allow_localhost_any` off by the time this runs, so the Linux clause cannot
/// reopen it either.
fn ssh_port_open(resolved: &Resolved) -> bool {
    !resolved.proxy_forced
        && (resolved.allow_ports.contains(&22)
            || (cfg!(target_os = "linux") && resolved.allow_localhost_any))
}

/// Is a private key under `~/.ssh` actually readable?
///
/// A grant naming a *file* inside `~/.ssh` opens it on both backends: macOS
/// re-allows it after the blanket deny (`emit_denied_dotfile_overrides`), Linux
/// emits it as a plain Landlock rule. A grant naming `~/.ssh` itself opens it on
/// neither — `sandbox::prepare` refuses the run (#291).
///
/// One divergence is left, and it is the ancestor gap #207 documents: a grant on
/// `~` (or any parent of `~/.ssh`) really does make the keys readable on Linux,
/// because Landlock cannot deny a subpath inside an allowed directory. macOS
/// denies the subpath regardless. The brief must not claim otherwise on Linux.
fn ssh_key_readable(allow_read: &[std::path::PathBuf], home: &Path) -> bool {
    let ssh_dir = home.join(".ssh");
    allow_read.iter().any(|p| {
        // The directory itself counts on neither backend, whichever side of the
        // prefix test it lands on.
        *p != ssh_dir
            && (p.starts_with(&ssh_dir)
                || (cfg!(not(target_os = "macos")) && ssh_dir.starts_with(p)))
    })
}

/// Does the ssh agent socket reach the sandbox?
///
/// `--pass-env SSH_AUTH_SOCK` delivers it: `extra_pass_env` is consumed in
/// `build_sandbox_env`'s sanitized branch, which never consults
/// `ENV_ALWAYS_DENY`.
///
/// `--inherit-env` takes the other branch, which strips every
/// `ENV_ALWAYS_DENY` entry — `SSH_AUTH_SOCK` among them — **except the ones
/// named in `extra_pass_env`**. It used to strip them all, so inherit did not
/// merely fail to help: it cancelled `--pass-env SSH_AUTH_SOCK` silently, and
/// `sandbox.pass_env` in config made the combination easy to hit months apart
/// (#307). The explicit instruction wins now, in both branches.
///
/// On macOS the variable alone is still not enough. The socket lives at
/// `/private/tmp/com.apple.launchd.*/Listeners`, and the profile grants no
/// `network-outbound unix-socket` for it — deliberately, which is why the JVM
/// carve-out is regex-pinned to `.java_pid`. It also takes an `allow.socket`.
fn ssh_agent_reaches(resolved: &Resolved) -> bool {
    resolved.pass_env.iter().any(|v| v == "SSH_AUTH_SOCK")
        && (!cfg!(target_os = "macos") || !resolved.allow_socket.is_empty())
}

/// The granted paths that defeat a `DENIED_DOTFILES` deny, rendered with `~`
/// for the home prefix.
///
/// The Credentials section claims those directories are unreadable; this is
/// what keeps the claim honest by naming the exceptions. A grant on a file
/// inside one counts on both backends, and a grant on the directory itself
/// counts on neither (`sandbox::prepare` refuses it, #291). The one divergence
/// left is the ancestor gap from [`ssh_key_readable`]: on Linux a grant *above*
/// the directory — plain `~` — opens it, and Landlock cannot take it back.
fn denied_dotfile_overrides(home: &Path, granted: &[std::path::PathBuf]) -> Vec<String> {
    granted
        .iter()
        .filter(|p| {
            crate::sandbox::DENIED_DOTFILES.iter().any(|d| {
                let denied = home.join(d);
                **p != denied
                    && (p.starts_with(&denied)
                        || (cfg!(not(target_os = "macos")) && denied.starts_with(p)))
            })
        })
        .map(|p| match p.strip_prefix(home) {
            // A grant of $HOME itself renders as `~`, not `~/`.
            Ok(rest) if rest.as_os_str().is_empty() => "`~`".to_string(),
            Ok(rest) => format!("`~/{}`", rest.display()),
            Err(_) => format!("`{}`", p.display()),
        })
        .collect()
}

/// Write the session brief to `<scratch_dir>/CPLT_BRIEF.md`.
///
/// Scratch is always readable+writable inside the sandbox and avoids
/// polluting the project directory or hitting the symlink canonicalization
/// trap of writing into a path the agent later globs (issue #171).
pub fn write_session_brief(
    scratch_dir: &Path,
    facts: &BriefFacts,
) -> std::io::Result<std::path::PathBuf> {
    let path = scratch_dir.join(BRIEF_MD);
    let brief = generate_session_brief(facts);
    crate::scratch::write_session_file(&path, brief.as_bytes(), 0o644)?;
    // Copilot's copy, for `COPILOT_CUSTOM_INSTRUCTIONS_DIRS` (#967).
    let copilot = scratch_dir.join(COPILOT_DIR).join(COPILOT_FILE);
    if let Some(parent) = copilot.parent() {
        std::fs::create_dir_all(parent)?;
    }
    crate::scratch::write_session_file(&copilot, brief.as_bytes(), 0o644)?;
    // Written second, and its failure does NOT take the prose down with it: the
    // Markdown is already on disk by the time this runs, and the environment
    // variables are set per file that exists, so a missing JSON costs the agent
    // nothing it had. The error is still returned so the caller warns.
    crate::scratch::write_session_file(
        &scratch_dir.join(BRIEF_JSON),
        generate_session_brief_json(facts).as_bytes(),
        0o644,
    )?;
    Ok(path)
}

/// The brief's two filenames, in the scratch dir — which is the agent's
/// `TMPDIR`. Named here rather than spelled out at each use so the writer, the
/// environment variables and the AGENTS.md block cannot drift.
pub const BRIEF_MD: &str = "CPLT_BRIEF.md";
pub const BRIEF_JSON: &str = "CPLT_BRIEF.json";

/// Copilot reads `.github/instructions/*.instructions.md` under each directory
/// in `COPILOT_CUSTOM_INSTRUCTIONS_DIRS`; a bare `AGENTS.md` there is not
/// loaded (checked against Copilot CLI 1.0.105). So the brief gets a copy at
/// that spelling in a directory of its own.
pub const COPILOT_DIR: &str = "cplt-instructions";
const COPILOT_FILE: &str = ".github/instructions/cplt-sandbox.instructions.md";

/// The variable, and its new value, that makes `agent` load the brief through
/// its own instruction channel (#967). `current` is the value the child would
/// otherwise get: it is extended, never replaced, so nav-pilot's or the user's
/// own instruction dirs and OpenCode config survive. `Ok(None)` when the agent
/// has no channel cplt can use (Claude Code and the rest read `$CPLT_BRIEF`
/// only if told to; docs/configuration.md states the gap) or the brief was not
/// written. `Err` when the existing value cannot be extended; the caller warns.
pub fn delivery_env(
    agent: Agent,
    scratch_dir: &Path,
    current: impl Fn(&str) -> Option<String>,
) -> Result<Option<(&'static str, String)>, String> {
    match agent {
        Agent::Copilot => {
            const VAR: &str = "COPILOT_CUSTOM_INSTRUCTIONS_DIRS";
            let dir = scratch_dir.join(COPILOT_DIR);
            if !dir.join(COPILOT_FILE).is_file() {
                return Ok(None);
            }
            let dir = dir.display().to_string();
            if dir.contains(',') {
                return Err(format!(
                    "{VAR} is comma-separated and the scratch path holds a comma"
                ));
            }
            let value = match current(VAR).filter(|v| !v.is_empty()) {
                Some(v) if v.split(',').any(|d| d == dir) => v,
                Some(v) => format!("{v},{dir}"),
                None => dir,
            };
            Ok(Some((VAR, value)))
        }
        Agent::OpenCode => {
            const VAR: &str = "OPENCODE_CONFIG_CONTENT";
            let brief = scratch_dir.join(BRIEF_MD);
            if !brief.is_file() {
                return Ok(None);
            }
            let mut config: serde_json::Value = match current(VAR).filter(|v| !v.trim().is_empty())
            {
                Some(v) => serde_json::from_str(&v).map_err(|_| format!("{VAR} is not JSON"))?,
                None => serde_json::json!({}),
            };
            let obj = config
                .as_object_mut()
                .ok_or(format!("{VAR} is not a JSON object"))?;
            let list = obj
                .entry("instructions")
                .or_insert_with(|| serde_json::json!([]))
                .as_array_mut()
                .ok_or(format!("{VAR} has an `instructions` that is not a list"))?;
            let path = serde_json::Value::from(brief.display().to_string());
            if !list.contains(&path) {
                list.push(path);
            }
            Ok(Some((VAR, config.to_string())))
        }
        _ => Ok(None),
    }
}

/// Claude Code options that take a value, from `claude --help` 2.1.330. The
/// value is consumed even when it starts with `-` (Commander semantics), so it
/// is never read as a flag or as the `--` terminator.
const CLAUDE_VALUE_OPTS: &[&str] = &[
    "--agent",
    "--agents",
    "--append-system-prompt",
    "--append-system-prompt-file",
    "--autocompact",
    "--debug-file",
    "--effort",
    "--environment",
    "--fallback-model",
    "--input-format",
    "--json-schema",
    "--max-budget-usd",
    "--model",
    "-n",
    "--name",
    "--output-format",
    "--permission-mode",
    "--permission-prompts",
    "--plugin-dir",
    "--plugin-url",
    "--remote-control-session-name-prefix",
    "--session-id",
    "--setting-sources",
    "--settings",
    "--system-prompt",
    "--system-prompt-file",
    "--system-prompt-snapshot",
];
/// Variadic options: the first value is always consumed, later ones until an
/// argument that starts with `-`.
const CLAUDE_VARIADIC_OPTS: &[&str] = &[
    "--add-dir",
    "--allowedTools",
    "--allowed-tools",
    "--betas",
    "--disallowedTools",
    "--disallowed-tools",
    "--file",
    "--mcp-config",
    "--tools",
];

/// The option names in `args` (before `=`), skipping option values and
/// stopping at the `--` terminator.
fn user_flags(args: &[String]) -> impl Iterator<Item = &str> {
    let mut out = Vec::new();
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        if a == "--" {
            break;
        }
        if !a.starts_with('-') {
            continue;
        }
        let (flag, inline) = match a.split_once('=') {
            Some((f, _)) => (f, true),
            None => (a.as_str(), false),
        };
        out.push(flag);
        if inline {
            continue;
        }
        if CLAUDE_VALUE_OPTS.contains(&flag) {
            it.next();
        } else if CLAUDE_VARIADIC_OPTS.contains(&flag) {
            it.next();
            while it.next_if(|v| !v.starts_with('-')).is_some() {}
        }
    }
    out.into_iter()
}

/// Load the brief into Claude Code with `--append-system-prompt-file` (#972).
///
/// Claude Code sends an inline `--append-system-prompt` and an
/// `--append-system-prompt-file` together, but a second
/// `--append-system-prompt-file` replaces the first (checked against 2.1.330).
/// So only a user's own `--append-system-prompt-file` makes cplt skip its own,
/// with an `Err` the caller warns about, rather than silently dropping either.
/// `--system-prompt*` composes with the append and is left alone. Prepended,
/// so it sits before any `--` and cannot be read as a value of the variadic
/// `--add-dir`.
///
/// The file is the scratch `CPLT_BRIEF.md`. The agent can write there, but only
/// once it runs: Claude reads the file at startup, before any tool call, and
/// cplt itself never reads it back. `Ok` with nothing added when the brief was
/// not written (`sandbox.brief` off).
pub fn claude_brief_args(args: &mut Vec<String>, scratch_dir: &Path) -> Result<(), String> {
    let brief = scratch_dir.join(BRIEF_MD);
    if !brief.is_file() {
        return Ok(());
    }
    if user_flags(args).any(|f| f == "--append-system-prompt-file") {
        return Err(
            "--append-system-prompt-file is set and Claude Code keeps only one: the agent \
             is not pointed at the sandbox brief ($CPLT_BRIEF)."
                .to_string(),
        );
    }
    args.splice(
        0..0,
        [
            "--append-system-prompt-file".to_string(),
            brief.display().to_string(),
        ],
    );
    Ok(())
}

/// The persistent managed block content for AGENTS.md.
///
/// Deliberately generic and factual: what cplt is, how an agent can tell
/// whether it is running under one, and what a denial means. It states nothing
/// about what this repository's maintainers want, and claims no protection the
/// sandbox does not actually deliver — the per-session brief is where the
/// resolved, verifiable policy lives.
pub fn managed_block() -> String {
    format!(
        "{BLOCK_BEGIN}\n\
         <!-- Managed by cplt (sandbox.agents_md). Regenerated on launch —\n\
         \x20    edits between these markers are overwritten. -->\n\
         ## Sandbox\n\n\
         This repository is sometimes worked on by agents running under \
         [cplt](https://github.com/navikt/cplt), an OS-level sandbox that \
         restricts filesystem and network access.\n\n\
         - You are running under cplt if `$__CPLT_WRAPPED` is set in your \
         environment. If it is not set, no cplt policy applies to this \
         session.\n\
         - Under cplt, a denied file or network access surfaces as `EPERM` / \
         `Operation not permitted`, or as a connection that fails to open. \
         That is the sandbox policy, not a bug in this repository's code and \
         not a transient error — retrying, `sudo`, or routing around it will \
         not help.\n\
         - Report the exact command and path to the user instead. Only they \
         can widen the policy, from outside the sandbox (`allow.read` / \
         `allow.write` / allowed domains in the cplt config, or `cplt trust` \
         for keys this repo proposes).\n\
         - When the session brief is enabled, the policy resolved for that run \
         is written to `$TMPDIR/CPLT_BRIEF.md`, with the same facts as JSON \
         beside it (cplt redirects `$TMPDIR` to a per-session scratch dir). \
         `$CPLT_BRIEF` and `$CPLT_BRIEF_JSON` name them when they exist, so \
         check those rather than guessing the path. They are not always \
         present: this block is committed and outlives the flags that produced \
         it, and `--no-brief` with `--agents-md` writes this block without \
         the brief files or their variables. `cplt check` reports the same \
         policy from outside the sandbox either way.\n\
         {BLOCK_END}"
    )
}

#[cfg(test)]
mod md_probe {
    /// Four leading spaces make Markdown render a line as a code block, which
    /// would swallow the `## Sandbox` heading and the prose under it. The `\n\`
    /// continuations do not produce them — Rust strips the newline and the
    /// following indentation — but an explicit `\x20` can, so this checks the
    /// rendered output rather than the literal.
    ///
    /// Lines inside the leading HTML comment are exempt: Markdown does not
    /// render comment content, and one line there is deliberately indented.

    #[test]
    fn managed_block_has_no_markdown_indentation() {
        let b = super::managed_block();
        let mut in_comment = false;
        for (n, line) in b.lines().enumerate() {
            if line.contains("<!--") {
                in_comment = true;
            }
            let ends_comment = line.contains("-->");
            if !in_comment {
                assert!(
                    !line.starts_with("    "),
                    "line {n} starts with 4 spaces, which Markdown renders as a \
                     code block: {line:?}"
                );
            }
            if ends_comment {
                in_comment = false;
            }
        }
    }
}

/// Outcome of inserting/updating the managed block in an AGENTS.md file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockOutcome {
    /// File didn't exist; created with the block.
    Created,
    /// File existed without a block; block appended.
    Inserted,
    /// File existed with a stale block; replaced in place.
    Updated,
    /// File existed with an identical block already; no write performed.
    Unchanged,
    /// More than one managed block found (corrupted file) — refused to
    /// guess which to replace. Nothing was written.
    SkippedAmbiguous,
}

/// Write `content` to `path` by renaming a fresh file over it.
///
/// `fs::write` opens the path and follows whatever is there: a symlink writes
/// through to the target, a hard link writes through to the other name. This
/// runs unsandboxed, at launch, on a path a hostile repo controls, so neither
/// is acceptable — and a check before the write only narrows the window, it
/// does not close it. `rename(2)` replaces the *directory entry*: it never
/// follows a symlink at the destination, and it breaks a hard link instead of
/// writing through it, so the check above is left as the diagnostic and this is
/// the barrier.
///
/// The temp file is created in the same directory (rename cannot cross
/// filesystems) with `create_new`, so it can never land on an existing file,
/// and is removed if anything after it fails.
fn write_replacing(path: &Path, content: &str) -> Result<(), String> {
    use std::io::Write;

    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .unwrap_or(std::ffi::OsStr::new("AGENTS.md"));
    let tmp = dir.join(format!(
        ".{}.cplt.{}",
        name.to_string_lossy(),
        std::process::id()
    ));

    let write = || -> std::io::Result<()> {
        let mut f = std::fs::File::create_new(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);
        // Keep the file's own mode when replacing one — rename installs the
        // temp file's permissions, and silently loosening (or tightening) a
        // file in the user's repo is not this function's business.
        if let Ok(meta) = std::fs::metadata(path) {
            std::fs::set_permissions(&tmp, meta.permissions())?;
        }
        std::fs::rename(&tmp, path)
    };

    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot write {}: {e}", path.display())
    })
}

/// Is `path` safe for cplt to write, and for the sandbox to grant read on?
///
/// `Ok` when it does not exist yet (cplt creates it as a regular file) or is a
/// regular file with exactly one name. A symlink, a hard link or anything that
/// is not a regular file is refused: `AGENTS.md` is repository content, so a
/// hostile clone can point it at `~/.aws/credentials`. One predicate for both
/// the write in [`upsert_managed_block`] and the sandbox read grant, so they
/// cannot disagree about what a safe file is.
///
/// Uses `symlink_metadata`, which does not follow the link, so it sees both
/// kinds: `is_symlink` for the soft one, `nlink() > 1` for the hard one.
///
/// # Errors
/// Why the path is refused, naming it.
pub fn agents_md_is_plain(path: &Path) -> Result<(), String> {
    let refuse = |what: &str| {
        Err(format!(
            "{} is {what} — refusing to use it (possible hostile repo)",
            path.display()
        ))
    };
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot inspect {}: {e}", path.display())),
        Ok(meta) if meta.file_type().is_symlink() => refuse("a symlink"),
        Ok(meta) if std::os::unix::fs::MetadataExt::nlink(&meta) > 1 => refuse("a hard link"),
        Ok(meta) if !meta.is_file() => refuse("not a regular file"),
        Ok(_) => Ok(()),
    }
}

/// Insert or update the managed sandbox block in `path` (typically the
/// project-root `AGENTS.md`).
///
/// Rules (never mangle, never duplicate):
/// - Absent file → create it with just the block.
/// - Markers present exactly once → replace the content between them.
/// - Markers present more than once → refuse (ambiguous); return
///   `SkippedAmbiguous`, caller should warn.
/// - No markers → append the block at EOF.
pub fn upsert_managed_block(path: &Path) -> Result<BlockOutcome, String> {
    let block = managed_block();

    // Link guard (pre-sandbox write): this function runs BEFORE the sandbox is
    // entered, with full host privileges, on a path supplied by the (possibly
    // untrusted) project repo. A link at AGENTS.md redirects the write to an
    // arbitrary host file (e.g. ~/.zshrc) — and there are two kinds.
    //
    // symlink_metadata does not follow the link, so it sees both: `is_symlink`
    // for the soft case, `nlink() > 1` for the hard one. A hard link has no
    // "target" to inspect — the file simply has another name somewhere else,
    // and any write through this one is a write through that one. Refuse both.
    //
    // The check is the diagnostic, not the barrier: `write_replacing` below
    // renames a fresh file over the path, which cannot follow either kind of
    // link, so nothing rides on this staying race-free.
    agents_md_is_plain(path)?;

    // A FIFO planted here would hang cplt on a plain read, and a hard link
    // swapped in after the check above would copy a host file into the
    // project: refuse both on the opened descriptor.
    let existing = match crate::untrusted::open_untrusted(path).and_then(|f| {
        use std::io::Read as _;
        use std::os::unix::fs::MetadataExt as _;
        let Some(f) = f.filter(|f| f.metadata().is_ok_and(|m| m.nlink() == 1)) else {
            return Ok(None);
        };
        let mut s = String::new();
        f.take(4 * 1024 * 1024 + 1).read_to_string(&mut s)?;
        Ok((s.len() <= 4 * 1024 * 1024).then_some(s))
    }) {
        Ok(Some(content)) => content,
        Ok(None) => {
            return Err(format!(
                "cannot read {}: not a plain regular file, or larger than 4 MiB",
                path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            write_replacing(path, &format!("{block}\n"))?;
            return Ok(BlockOutcome::Created);
        }
        // Any other error (permission denied, not valid UTF-8, etc.) — refuse
        // to guess. Overwriting here could destroy an existing file we just
        // couldn't read.
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };

    let begin_count = existing.matches(BLOCK_BEGIN).count();
    let end_count = existing.matches(BLOCK_END).count();

    if begin_count > 1 || end_count > 1 || begin_count != end_count {
        return Ok(BlockOutcome::SkippedAmbiguous);
    }

    if begin_count == 1 {
        let start = existing.find(BLOCK_BEGIN).unwrap();
        let end_start = existing.find(BLOCK_END).unwrap();
        // END must open after BEGIN opens. Comparing the two *start* offsets
        // (rather than `end < start`, where `end` is past the END marker) also
        // catches the adjacent case `<!--end--><!--begin-->`: there the END
        // marker's *end* offset is exactly the BEGIN marker's start, so
        // `end < start` is false, the slice below would be empty, and we would
        // splice a second pair of markers into the file — corrupting it into
        // the permanently-ambiguous state.
        if end_start < start {
            return Ok(BlockOutcome::SkippedAmbiguous);
        }
        let end = end_start + BLOCK_END.len();
        let current_block = &existing[start..end];
        if current_block == block {
            return Ok(BlockOutcome::Unchanged);
        }
        let mut new_content = String::with_capacity(existing.len());
        new_content.push_str(&existing[..start]);
        new_content.push_str(&block);
        new_content.push_str(&existing[end..]);
        write_replacing(path, &new_content)?;
        return Ok(BlockOutcome::Updated);
    }

    // No managed markers — plain append at EOF.
    let mut new_content = existing;
    if !new_content.ends_with('\n') {
        new_content.push('\n');
    }
    if !new_content.is_empty() {
        new_content.push('\n');
    }
    new_content.push_str(&block);
    new_content.push('\n');
    write_replacing(path, &new_content)?;
    Ok(BlockOutcome::Inserted)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::config::{GhGuardPolicy, GitGuardPolicy, Resolved};
    use std::path::PathBuf;

    fn base_resolved() -> Resolved {
        Resolved {
            bool_layers: Vec::new(),
            with_proxy: true,
            proxy_forced: false,
            deny_dns: false,
            netns: false,
            inject_github_token: false,
            github_mcp_proxy: true,
            mcp_broker: true,
            strip_otlp_vendor_auth: false,
            proxy_port: 0,
            blocked_domains: None,
            allowed_domains: None,
            default_allowlist: false,
            allow_all_domains: false,
            proxy_log_file: None,
            proxy_log_level: crate::proxy::ProxyLogLevel::default(),
            proxy_log_level_explicit: false,
            proxy_timeout: std::time::Duration::from_secs(30),
            proxy_upstream: None,
            proxy_upstream_no_proxy: Vec::new(),
            proxy_subscriptions: crate::subscriptions::SubscriptionSet {
                refresh: crate::subscriptions::RefreshInterval::Manual,
                blocklists: Vec::new(),
                cache_dir: std::path::PathBuf::new(),
            },
            allow_private_domains: Vec::new(),
            repo_private_domains: Vec::new(),
            managed: None,
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            allow_write_layers: Vec::new(),
            tool_roots: Vec::new(),
            allow_write_state: Vec::new(),
            allow_exec: Vec::new(),
            allow_socket: Vec::new(),
            deny_paths: Vec::new(),
            allow_ports: Vec::new(),
            allow_localhost: Vec::new(),
            allow_domains: Vec::new(),
            allow_localhost_any: false,
            localhost_any_ignored: false,
            allow_env_files: false,
            no_validate: false,
            brief: true,
            agents_md: false,
            pass_env: Vec::new(),
            inherit_env: false,
            allow_lifecycle_scripts: false,
            allow_gpg_signing: false,
            deny_clipboard: false,
            deny_nested_git: false,
            readonly_host_tool_paths: false,
            refuse_cache_exec_links: false,
            refuse_unenforced: false,
            deny_key_files_by_extension: false,
            strict_macos_reads: false,
            protect_pnpm_config: false,
            refuse_invalid_repo_config: false,
            skip_untrusted_opencode_config: false,
            deny_copilot_dir_exec: false,
            allow_copilot_host_persistence: false,
            mask_missing_deny_paths: false,
            allow_jvm_attach: false,
            gradle_init: false,
            allow_docker: false,
            allow_rootless_docker: false,
            // #257 added this after this branch forked; the fixture is a
            // full literal, so every new field lands here.
            keychain_substitute: Some(false),
            allow_build_credentials: false,
            allow_git_worktrees: false,
            allow_git_config_write: true,
            worktree_walk_max_dirs: crate::worktrees::DEFAULT_WALK_MAX_DIRS,
            allow_msbuild: false,
            allow_tmp_exec: false,
            allow_cache_exec: Vec::new(),
            allow_cache_exec_any: false,
            allow_browser: false,
            scratch_dir: true,
            use_bubblewrap: None,
            quiet: false,
            audit: true,
            yes: false,
            gh_guard: GhGuardPolicy::default(),
            git_guard: GitGuardPolicy::default(),
            preset: None,
            agent: None,
            deny_env: Vec::new(),
            drop_user_env: Vec::new(),
        }
    }

    /// Home for the render-only tests: nothing is read from it, it only has to
    /// be a stable prefix the `~/.ssh` and credential checks can compare to.
    fn home() -> &'static Path {
        Path::new("/home/tester")
    }

    /// #1289: the git error names no way out, so the brief does (macOS).
    #[test]
    fn brief_names_the_clone_workaround_on_macos() {
        let facts = BriefFacts::capture(&base_resolved(), Agent::Copilot, home(), &[], false);
        let md = generate_session_brief(&facts);
        assert_eq!(
            md.contains("clone into the session scratch dir (`$TMPDIR`); it is deleted"),
            cfg!(target_os = "macos"),
            "{md}"
        );
    }

    #[test]
    fn mapped_loopback_limitation_follows_effective_localhost_grants() {
        let mut resolved = base_resolved();
        for (any, ports, forced) in [
            (false, vec![], false),
            (true, vec![], false),
            (false, vec![5000], false),
            (true, vec![], true),
            (true, vec![5000], true),
        ] {
            resolved.allow_localhost_any = any;
            resolved.allow_localhost = ports;
            resolved.proxy_forced = forced;
            let _ = resolved.reconcile_proxy_forced();
            let facts = BriefFacts::capture(&resolved, Agent::Copilot, home(), &[], false);
            let md = generate_session_brief(&facts);
            let json: serde_json::Value =
                serde_json::from_str(&generate_session_brief_json(&facts)).unwrap();
            let expected = cfg!(target_os = "macos")
                && (resolved.allow_localhost_any || !resolved.allow_localhost.is_empty());
            assert_eq!(
                facts.network.localhost_grant_excludes_ipv4_mapped, expected,
                "any={any}, ports={:?}, forced={forced}",
                resolved.allow_localhost
            );
            assert_eq!(
                json["network"]["localhost_grant_excludes_ipv4_mapped"],
                expected
            );
            assert_eq!(md.contains("::ffff:127.0.0.1"), expected);
            assert_eq!(md.contains("prefix the failing .NET command"), expected);
            assert_eq!(
                md.contains("DOTNET_SYSTEM_NET_DISABLEIPV6=1 dotnet test"),
                expected
            );
        }
    }

    /// Observe mode is not in `Resolved`, and the brief has to see it anyway.
    ///
    /// `--observe-domains` forces the proxy on and empties the effective
    /// allowlist through locals in the launcher; `with_proxy` and
    /// `default_allowlist` keep describing the session the user configured
    /// rather than the one running. Before this the brief told the agent "the
    /// proxy refuses everything else" during a run that permits everything, and
    /// "no proxy is active" during a run with one.
    #[test]
    fn observe_mode_is_reported_as_the_session_that_is_actually_running() {
        let mut resolved = base_resolved();
        resolved.with_proxy = false;
        resolved.default_allowlist = true;
        resolved.allow_all_domains = false;
        let facts = BriefFacts::capture(
            &resolved,
            crate::agent::Agent::Copilot,
            std::path::Path::new("/projects/app"),
            &[],
            true,
        );
        assert!(facts.network.proxy, "observe mode forces the proxy on");
        assert!(
            facts.network.allow_all_domains,
            "observe mode permits every domain"
        );
        assert!(
            !facts.network.allowlist_in_force,
            "an allowlist is configured but observe mode is not enforcing it"
        );
        let md = generate_session_brief(&facts);
        assert!(
            !md.contains("The proxy refuses everything"),
            "the prose must not promise filtering during a discovery run:\n{md}"
        );
        assert!(
            !md.contains("No proxy is active for this session"),
            "a proxy IS running:\n{md}"
        );
    }

    /// The facts must match the policy they claim to describe.
    ///
    /// The agreement test above cannot see this: `BriefFacts` is the single
    /// source both renderings read, so a field captured wrong is rendered
    /// wrong-and-consistent, and agreement still holds. Falsified by inverting
    /// `proxy` in `capture` — the agreement test passes, this one fails.
    #[test]
    fn the_captured_facts_match_the_resolved_policy() {
        for (proxy, forced, env_files, allow_all) in [
            (true, true, false, false),
            (true, false, true, true),
            (false, false, false, false),
        ] {
            let mut resolved = base_resolved();
            resolved.with_proxy = proxy;
            resolved.proxy_forced = forced;
            resolved.allow_env_files = env_files;
            resolved.allow_all_domains = allow_all;
            // On in every case, so the derived field is exercised against every
            // combination of the two things that can switch filtering off.
            resolved.default_allowlist = true;
            resolved.allow_ports = vec![443, 5432];
            let facts = BriefFacts::capture(
                &resolved,
                crate::agent::Agent::Copilot,
                std::path::Path::new("/projects/app"),
                &[],
                false,
            );
            assert_eq!(facts.network.proxy, resolved.with_proxy);
            assert_eq!(facts.network.proxy_forced, resolved.proxy_forced);
            assert_eq!(facts.network.allow_all_domains, resolved.allow_all_domains);
            assert_eq!(facts.network.allow_ports, resolved.allow_ports);
            assert_eq!(
                facts.credentials.env_files_readable,
                resolved.allow_env_files
            );
            // The one derived field. Asserted against what "in force" MEANS,
            // not against the expression that computes it: an assertion that
            // restates the implementation cannot catch the implementation being
            // wrong, and this one was. It read `default_allowlist && with_proxy`
            // and so reported an allowlist in force under `--allow-all-domains`,
            // which switches domain filtering off.
            let filtering_applies = (resolved.default_allowlist
                || resolved.allowed_domains.is_some())
                && resolved.with_proxy
                && !resolved.allow_all_domains;
            assert_eq!(
                facts.network.allowlist_in_force, filtering_applies,
                "allowlist_in_force must mean domain filtering is applied"
            );
        }
    }

    /// The JSON and the Markdown are two renderings of one policy. The whole
    /// reason `BriefFacts` exists is that renderings which each re-derive their
    /// own answers can drift, and the one thing this file must not do is tell
    /// the agent something the sandbox will not honour.
    ///
    /// Asserted on the claims that appear in BOTH: a repository listed in one
    /// is listed in the other, and the network state each describes is the same
    /// state. The JSON deliberately carries more (the grant lists, the port
    /// numbers) — saying more cannot contradict the prose.
    ///
    /// What this does NOT prove, and a falsification run showed it: inverting a
    /// field in `capture` inverts both renderings together and this test still
    /// passes. Agreement is only half the property. The other half — that the
    /// captured facts match the resolved policy — is
    /// [`the_captured_facts_match_the_resolved_policy`], and neither test is
    /// worth much without it.
    #[test]
    fn the_json_and_the_markdown_describe_the_same_session() {
        use crate::config::{RepoGrant, RepoSummaryRow};
        let rows = vec![
            RepoSummaryRow {
                name: "navikt/spleis".to_string(),
                github: true,
                path: std::path::PathBuf::from("/w/spleis"),
                source: "launch repository",
                grant: RepoGrant::Launch,
            },
            RepoSummaryRow {
                name: "vendored (no GitHub origin)".to_string(),
                github: false,
                path: std::path::PathBuf::from("/w/vendored"),
                source: "local config",
                grant: RepoGrant::NewTree,
            },
        ];
        // Both sides of every branch the two renderings share, so neither is
        // asserted only in its default state.
        for (proxy, forced, env_files, allow_all, allowlist) in [
            (true, true, false, false, true),
            (true, false, true, false, false),
            (false, false, false, false, false),
            // An allowlist configured with no proxy to enforce it.
            (false, false, false, false, true),
            // `--allow-all-domains` with an allowlist configured: the prose
            // says filtering is off, and the JSON used to say it was in force.
            (true, false, false, true, true),
        ] {
            let mut resolved = base_resolved();
            resolved.with_proxy = proxy;
            resolved.proxy_forced = forced;
            resolved.allow_env_files = env_files;
            resolved.allow_all_domains = allow_all;
            resolved.default_allowlist = allowlist;
            let facts = BriefFacts::capture(
                &resolved,
                crate::agent::Agent::Copilot,
                std::path::Path::new("/projects/app"),
                &rows,
                false,
            );
            let md = generate_session_brief(&facts);
            let json = generate_session_brief_json(&facts);

            for row in &rows {
                assert!(md.contains(&row.name), "markdown is missing {}", row.name);
                assert!(json.contains(&row.name), "json is missing {}", row.name);
            }
            // The gh-scope claim is the one that was wrong once already (#471),
            // so it is asserted PER ROW. A whole-document `contains` passes
            // even with the renderer's two arms swapped: with one true row and
            // one false row, both strings appear either way, and the test would
            // wave through exactly the bug it exists to catch.
            for row in &rows {
                let line = md
                    .lines()
                    .find(|l| l.contains(&row.name))
                    .unwrap_or_else(|| panic!("{} is not listed\n{md}", row.name));
                assert_eq!(
                    line.contains("NOT in the `gh` scope"),
                    !row.github,
                    "the row's gh-scope text does not match the row: {line}"
                );
            }
            // The proxy claim. Keyed on the enforcement paragraph, which the
            // prose emits exactly when the proxy runs — not on "No proxy is
            // active", which is the last arm of a different chain and stays
            // unsaid when an allowlist is configured without one.
            let md_says_proxy =
                md.contains("`proxy_forced` is on") || md.contains("`proxy_forced` is off this");
            assert_eq!(
                md_says_proxy,
                json.contains("\"proxy\": true"),
                "the two renderings disagree about the proxy\n{md}\n{json}"
            );
            assert_eq!(
                md.contains("`.env*` files are readable this session"),
                json.contains("\"env_files_readable\": true"),
                "the two renderings disagree about .env files\n{md}\n{json}"
            );
            // The prose branches on `allow_all_domains` FIRST, so "no allowlist
            // this session" and "allowlist in force" must never both be said.
            assert_eq!(
                md.contains("Only the agent's built-in allowlist"),
                json.contains("\"allowlist_in_force\": true"),
                "the two renderings disagree about the allowlist\n{md}\n{json}"
            );
        }
    }

    /// The scope has to be in the brief, or the agent infers it from refusals.
    /// A session that did exactly that produced two recommendations to turn the
    /// gh guard off: the refusal named an escape hatch and nothing narrower, so
    /// the model relayed the only fix it was shown.
    #[test]
    fn the_brief_lists_the_repositories_and_says_a_refusal_outside_them_is_the_answer() {
        use crate::config::{RepoGrant, RepoSummaryRow};
        let rows = vec![
            RepoSummaryRow {
                name: "navikt/spleis".to_string(),
                github: true,
                path: std::path::PathBuf::from("/w/spleis"),
                source: "launch repository",
                grant: RepoGrant::Launch,
            },
            RepoSummaryRow {
                name: "navikt/model".to_string(),
                github: true,
                path: std::path::PathBuf::from("/w/model"),
                source: "--repo-dir",
                grant: RepoGrant::NewTree,
            },
            RepoSummaryRow {
                name: "vendored (no GitHub origin)".to_string(),
                github: false,
                path: std::path::PathBuf::from("/w/vendored"),
                source: "--repo-dir",
                grant: RepoGrant::NewTree,
            },
            // Persisted, not passed on this command line.
            RepoSummaryRow {
                name: "navikt/persisted".to_string(),
                github: true,
                path: std::path::PathBuf::from("/w/spleis/persisted"),
                source: "local config",
                grant: RepoGrant::Inherited,
            },
        ];
        let brief = generate_session_brief(&BriefFacts::capture(
            &base_resolved(),
            crate::agent::Agent::Copilot,
            std::path::Path::new("/projects/app"),
            &rows,
            false,
        ));
        assert!(brief.contains("## Repositories"), "{brief}");
        for expected in ["navikt/spleis", "navikt/model", "/w/model"] {
            assert!(brief.contains(expected), "missing {expected}:\n{brief}");
        }
        assert!(
            brief.contains("a refusal there is an answer, not an"),
            "the agent must be told not to route around the scope:\n{brief}"
        );
        // A root with no GitHub origin is a named root for files, `[deny]`, the
        // audit and the git guard, and is NOT in the gh scope — the launch
        // warns about exactly this root, and the brief must not contradict it.
        let vendored = brief
            .lines()
            .find(|l| l.contains("vendored"))
            .expect("the row is listed");
        assert!(
            vendored.contains("NOT in the `gh` scope"),
            "a non-GitHub origin must not be described as targetable: {vendored}"
        );
        for line in brief.lines().filter(|l| l.contains("navikt/")) {
            assert!(
                line.contains("`gh` may target it"),
                "a GitHub origin is in scope: {line}"
            );
        }
        // A root from `sandbox.repo_dirs` was named in the per-checkout local
        // config, not by a flag. Naming a flag nobody passed sends the reader
        // looking for something that is not there — the same reason the launch
        // warnings say "named repository <path>" instead.
        let persisted = brief
            .lines()
            .find(|l| l.contains("navikt/persisted"))
            .expect("the row is listed");
        assert!(
            persisted.contains("local config") && !persisted.contains("--repo-dir"),
            "a persisted root must not be attributed to a flag: {persisted}"
        );
        // A single-repository session says nothing: the block would restate the
        // one thing the rest of the brief already assumes.
        let plain = generate_session_brief(&BriefFacts::capture(
            &base_resolved(),
            crate::agent::Agent::Copilot,
            std::path::Path::new("/projects/app"),
            &[],
            false,
        ));
        assert!(!plain.contains("## Repositories"), "{plain}");
    }

    #[test]
    fn brief_flips_env_files_warning_with_config() {
        let mut resolved = base_resolved();
        resolved.allow_env_files = false;
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Copilot,
            home(),
            &[],
            false,
        ));
        assert!(brief.contains("also denied by default"));

        resolved.allow_env_files = true;
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Copilot,
            home(),
            &[],
            false,
        ));
        assert!(!brief.contains("also denied"));
        assert!(brief.contains("readable this session"));
    }

    #[test]
    fn brief_flips_network_line_with_default_allowlist() {
        let mut resolved = base_resolved();
        resolved.default_allowlist = false;
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::OpenCode,
            home(),
            &[],
            false,
        ));
        assert!(!brief.contains("built-in allowlist"));

        resolved.default_allowlist = true;
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::OpenCode,
            home(),
            &[],
            false,
        ));
        assert!(brief.contains("built-in allowlist"));
    }

    /// An `allowed_domains` file is an allowlist on its own: the proxy fails
    /// closed on it with the built-in list off (`DomainPolicy::build`). The
    /// brief used to key only on `default_allowlist` and so told the agent no
    /// allowlist applied while the proxy was refusing everything else (#607).
    #[test]
    fn allowed_domains_file_alone_is_an_allowlist_in_force() {
        let mut resolved = base_resolved();
        resolved.default_allowlist = false;
        resolved.allowed_domains = Some(PathBuf::from("/home/u/.config/cplt/allowed.txt"));
        let facts = BriefFacts::capture(&resolved, Agent::OpenCode, home(), &[], false);
        assert!(facts.network.allowlist_in_force);
        let brief = generate_session_brief(&facts);
        assert!(
            brief.contains(
                "Only the domains in the configured `allowed_domains` file, plus the \
                 agent's own hosts and any `allow.domains`, are reachable"
            ),
            "{brief}"
        );
        assert!(!brief.contains("built-in allowlist"), "{brief}");

        // `--allow-all-domains` drops the file, so nothing is in force.
        resolved.allow_all_domains = true;
        let facts = BriefFacts::capture(&resolved, Agent::OpenCode, home(), &[], false);
        assert!(!facts.network.allowlist_in_force);
    }

    /// `allow.domains` (inline) widens an allowlist that is already in force
    /// and never starts one (`PolicySpec::extra_allowed_domains`). The brief
    /// must not report filtering the proxy does not apply.
    #[test]
    fn inline_allow_domains_alone_is_not_an_allowlist() {
        let mut resolved = base_resolved();
        resolved.default_allowlist = false;
        resolved.allow_domains = vec!["example.com".to_string()];
        let facts = BriefFacts::capture(&resolved, Agent::OpenCode, home(), &[], false);
        assert!(!facts.network.allowlist_in_force);
        let brief = generate_session_brief(&facts);
        assert!(
            !brief.contains("The proxy refuses everything else"),
            "{brief}"
        );
    }

    /// Plain proxy mode does not fail closed: direct `*:443` egress is still
    /// allowed by the kernel unless `proxy_forced` is on (sandbox_profile.rs).
    /// The brief must say so rather than promising a wall that isn't there.
    #[test]
    fn brief_claims_fail_closed_only_when_proxy_forced() {
        let mut resolved = base_resolved();
        resolved.default_allowlist = true;
        resolved.proxy_forced = false;
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(
            !brief.contains("fails closed"),
            "plain proxy mode must not claim fail-closed:\n{brief}"
        );
        assert!(brief.contains("direct `*:443` connections are still permitted"));

        resolved.proxy_forced = true;
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(brief.contains("fails closed"));
    }

    #[test]
    fn brief_says_ssh_blocked_but_not_https_git() {
        let resolved = base_resolved();
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(brief.contains("SSH is blocked"));
        // git_guard gates HTTPS push; the sandbox itself does not block
        // HTTPS remotes, and the brief must not claim otherwise.
        assert!(brief.contains("Git over HTTPS still works"));
    }

    /// Keys and the agent socket are irrelevant while port 22 is shut, which
    /// it is by default on both backends — so the brief must keep naming the
    /// port as the blocker.
    #[test]
    fn brief_keeps_ssh_denial_without_port_22() {
        let mut resolved = base_resolved();
        resolved.allow_read = vec![home().join(".ssh/id_ed25519")];
        resolved.pass_env = vec!["SSH_AUTH_SOCK".to_string()];
        resolved.allow_socket = vec![PathBuf::from("/private/tmp/x/Listeners")];
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(brief.contains("SSH is blocked"), "{brief}");
        assert!(brief.contains("outbound TCP is limited to 443"), "{brief}");
    }

    /// With port 22 open, an `allow.read` of a key file is enough — the brief
    /// must not assert a blanket denial over a supported configuration.
    #[test]
    fn brief_drops_ssh_denial_when_port_open_and_key_readable() {
        let mut resolved = base_resolved();
        resolved.allow_ports = vec![22];
        resolved.allow_read = vec![home().join(".ssh/id_ed25519")];
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(!brief.contains("SSH is blocked"), "{brief}");
        assert!(brief.contains("SSH may work this session"));
        // The blanket credentials claim needs the same treatment.
        assert!(brief.contains("`~/.ssh/id_ed25519`"), "{brief}");
    }

    /// #297: under `proxy.forced` `allow.ports` emits no kernel egress rule, and
    /// `ssh` cannot use the CONNECT tunnel that keeps proxy-aware tools working.
    /// The same `allow.ports = [22]` that opens the port in default mode must
    /// not be reported as open here, or the brief promises the agent an SSH
    /// path the kernel denies.
    #[test]
    fn brief_does_not_claim_port_22_is_open_under_proxy_forced() {
        let mut resolved = base_resolved();
        resolved.allow_ports = vec![22];
        resolved.allow_read = vec![home().join(".ssh/id_ed25519")];

        let default_mode = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(
            default_mode.contains("SSH may work this session"),
            "default mode still opens port 22:\n{default_mode}"
        );

        resolved.proxy_forced = true;
        let forced = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(
            forced.contains("SSH is blocked"),
            "proxy.forced closes the direct path port 22 needs:\n{forced}"
        );
    }

    /// Port open, nothing to authenticate with: the blocker is the keys, and
    /// the brief must not blame the port it just said was open.
    #[test]
    fn brief_blames_the_keys_when_the_port_is_open_but_nothing_authenticates() {
        let mut resolved = base_resolved();
        resolved.allow_ports = vec![22];
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(
            brief.contains("the blocker is the keys, not the port"),
            "{brief}"
        );
        assert!(
            !brief.contains("outbound TCP is limited to 443"),
            "port 22 is open — the port text is a lie here:\n{brief}"
        );
    }

    /// `--inherit-env` used to cancel `--pass-env SSH_AUTH_SOCK`: its branch
    /// swept every `ENV_ALWAYS_DENY` entry and never read `extra_pass_env`, so
    /// a user who asked for the agent socket did not get it and the brief said
    /// so — correctly, about behaviour that was itself the bug (#307).
    ///
    /// The explicit instruction wins in both branches now, so the brief reports
    /// the socket arriving either way. This test kept the old behaviour honest
    /// and now keeps the new one: the pair must agree, whichever way it is.
    #[test]
    fn the_agent_socket_arrives_with_pass_env_whether_or_not_env_is_inherited() {
        let mut resolved = base_resolved();
        resolved.allow_ports = vec![22];
        resolved.pass_env = vec!["SSH_AUTH_SOCK".to_string()];
        resolved.allow_socket = vec![PathBuf::from("/private/tmp/x/Listeners")];
        resolved.inherit_env = true;
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(
            brief.contains("SSH may work this session"),
            "an explicit --pass-env survives --inherit-env now:\n{brief}"
        );

        // And without inherit_env, unchanged.
        resolved.inherit_env = false;
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(brief.contains("SSH may work this session"), "{brief}");
    }

    /// A bare `~/.ssh` grant opens nothing on either backend now: macOS never
    /// honoured it, and since #291 `sandbox::prepare` refuses the run outright
    /// rather than letting Linux honour it alone. The brief must not promise
    /// keys on the strength of a grant that cannot start a session.
    #[test]
    fn brief_treats_a_bare_ssh_dir_grant_as_no_grant() {
        let mut resolved = base_resolved();
        resolved.allow_ports = vec![22];
        resolved.allow_read = vec![home().join(".ssh")];
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(
            brief.contains("the blocker is the keys, not the port"),
            "{brief}"
        );
        assert!(
            !brief.contains("Exceptions the user granted"),
            "a bare directory grant is not a readable exception:\n{brief}"
        );
    }

    /// A grant on a *file* inside `~/.ssh` is the supported route on both
    /// backends, and `allow.write` counts as well as `allow.read` — that is what
    /// lets `ssh` append to `known_hosts` on a first connection. Before this the
    /// write grant was inert on macOS, so the brief would have called a working
    /// write blocked.
    #[test]
    fn brief_names_a_write_grant_inside_a_credential_dir() {
        let mut resolved = base_resolved();
        resolved.allow_ports = vec![22];
        resolved.allow_write = vec![home().join(".ssh/known_hosts")];
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(
            brief.contains("Also writable this session"),
            "the credentials claim must name the write exception:\n{brief}"
        );
        assert!(brief.contains("`~/.ssh/known_hosts`"), "{brief}");
    }

    /// The one divergence left, and the one #291 deliberately did not close:
    /// Landlock cannot deny a subpath inside an allowed directory, so a grant on
    /// `~` really does expose the keys on Linux. macOS's subpath deny beats it.
    /// The brief must not claim otherwise on Linux.
    #[test]
    #[cfg(target_os = "linux")]
    fn brief_honours_an_ancestor_grant_on_linux() {
        let mut resolved = base_resolved();
        resolved.allow_ports = vec![22];
        resolved.allow_read = vec![home().to_path_buf()];
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(
            brief.contains("SSH may work this session"),
            "Landlock grants $HOME outright:\n{brief}"
        );
        assert!(
            brief.contains("Exceptions the user granted"),
            "the credentials claim must name the ancestor grant:\n{brief}"
        );
    }

    /// Linux + allow_localhost_any sets restrict_net_connect = false, so
    /// ConnectTcp is never handled and NO port is kernel-limited. Claiming
    /// port 22 is denied would be a promise the kernel is not making. Both the
    /// permissive and full-trust presets set this.
    #[test]
    #[cfg(target_os = "linux")]
    fn brief_does_not_claim_port_22_is_denied_under_allow_localhost_any() {
        let mut resolved = base_resolved();
        resolved.allow_localhost_any = true;
        assert!(!resolved.allow_ports.contains(&22), "port 22 not listed");
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(
            !brief.contains("outbound TCP is limited to 443"),
            "no connect restriction is in the ruleset at all:\n{brief}"
        );
        assert!(
            brief.contains("the blocker is the keys, not the port"),
            "{brief}"
        );
    }

    /// The cplt config directory has no allow rule, so it is unreadable inside
    /// the sandbox — not "read-only".
    #[test]
    fn brief_does_not_call_the_config_readable() {
        let brief = generate_session_brief(&BriefFacts::capture(
            &base_resolved(),
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(brief.contains("not readable from in here"), "{brief}");
        assert!(!brief.contains("read-only from in here"));
    }

    #[test]
    fn brief_flips_network_line_with_allow_all_domains() {
        let mut resolved = base_resolved();
        resolved.default_allowlist = true;
        resolved.allow_all_domains = true;
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            Agent::Claude,
            home(),
            &[],
            false,
        ));
        assert!(
            !brief.contains("built-in allowlist"),
            "must not claim an allowlist applies under --allow-all-domains"
        );
        assert!(brief.contains("No domain allowlist"));
    }

    #[test]
    fn managed_block_has_matching_markers() {
        let block = managed_block();
        assert!(block.starts_with(BLOCK_BEGIN));
        assert!(block.ends_with(BLOCK_END));
        assert!(block.contains("__CPLT_WRAPPED"));
    }

    #[test]
    fn managed_block_points_at_session_brief_via_tmpdir() {
        let block = managed_block();
        // Must reference the literal, unexpanded $TMPDIR var (not a baked-in
        // per-session scratch path) so the static managed block stays stable
        // across launches — see write_session_brief() / --scratch-dir.
        assert!(
            block.contains("$TMPDIR/CPLT_BRIEF.md"),
            "managed block should point agents at the session-specific brief"
        );
        assert!(
            !block.contains("/tmp/") || block.contains("$TMPDIR"),
            "must not embed a concrete scratch path"
        );
    }

    /// A symlinked AGENTS.md must never be written through: cplt runs this
    /// pre-sandbox with host privileges, so a hostile repo could otherwise
    /// redirect the write to an arbitrary file (e.g. ~/.zshrc).
    #[test]
    #[cfg(unix)]
    fn upsert_refuses_symlink() {
        let tmpdir = tempfile::tempdir().unwrap();
        let tmp = tmpdir.path();
        let target = tmp.join("target.txt");
        std::fs::write(&target, "precious\n").unwrap();
        let path = tmp.join("AGENTS.md");
        std::os::unix::fs::symlink(&target, &path).unwrap();

        let err = upsert_managed_block(&path).unwrap_err();
        assert!(err.contains("symlink"), "unexpected error: {err}");
        // Target untouched.
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "precious\n");
    }

    /// A FIFO at `AGENTS.md` is neither a link nor a file cplt can write: the
    /// read would block the launch until something writes into the pipe, and
    /// the sandbox read grant would hand the agent a channel out of the repo.
    #[test]
    #[cfg(unix)]
    fn upsert_refuses_fifo() {
        let tmpdir = tempfile::tempdir().unwrap();
        let path = tmpdir.path().join("AGENTS.md");
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "mkfifo");

        let err = upsert_managed_block(&path).unwrap_err();
        assert!(
            err.contains("not a regular file"),
            "unexpected error: {err}"
        );
        assert!(agents_md_is_plain(&path).is_err());
    }

    /// The other half of the same hole. A hard link has no target to inspect —
    /// `AGENTS.md` simply *is* a second name for a file outside the project, so
    /// the symlink check sees an ordinary regular file and every write through
    /// it lands on the user's real file, unsandboxed, at launch.
    #[test]
    #[cfg(unix)]
    fn upsert_refuses_hard_link() {
        let tmpdir = tempfile::tempdir().unwrap();
        let tmp = tmpdir.path();
        let target = tmp.join("target.txt");
        std::fs::write(&target, "precious\n").unwrap();
        let path = tmp.join("AGENTS.md");
        std::fs::hard_link(&target, &path).unwrap();

        let err = upsert_managed_block(&path).unwrap_err();
        assert!(err.contains("hard link"), "unexpected error: {err}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "precious\n");
    }

    /// The barrier, independent of the check: even if a link appears between
    /// the guard and the write, `rename` replaces the directory entry and
    /// cannot write through to the other name. Exercised directly on
    /// `write_replacing`, which is the only thing that touches the file.
    #[test]
    #[cfg(unix)]
    fn write_replacing_does_not_follow_a_link() {
        let tmpdir = tempfile::tempdir().unwrap();
        let tmp = tmpdir.path();

        let target = tmp.join("target.txt");
        std::fs::write(&target, "precious\n").unwrap();
        let hard = tmp.join("hard.md");
        std::fs::hard_link(&target, &hard).unwrap();
        write_replacing(&hard, "new\n").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "precious\n");
        assert_eq!(std::fs::read_to_string(&hard).unwrap(), "new\n");

        let soft_target = tmp.join("soft-target.txt");
        std::fs::write(&soft_target, "precious\n").unwrap();
        let soft = tmp.join("soft.md");
        std::os::unix::fs::symlink(&soft_target, &soft).unwrap();
        write_replacing(&soft, "new\n").unwrap();
        assert_eq!(std::fs::read_to_string(&soft_target).unwrap(), "precious\n");
        assert!(
            !std::fs::symlink_metadata(&soft)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the symlink must be replaced, not written through"
        );

        // No temp files left behind on the happy path.
        let leftovers: Vec<_> = std::fs::read_dir(tmp)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".cplt."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
    }

    #[test]
    fn upsert_creates_absent_file() {
        let tmpdir = tempfile::tempdir().unwrap();
        let tmp = tmpdir.path();
        let path = tmp.join("AGENTS.md");

        let outcome = upsert_managed_block(&path).unwrap();
        assert_eq!(outcome, BlockOutcome::Created);
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains(BLOCK_BEGIN));
        assert!(content.contains(BLOCK_END));
    }

    #[test]
    fn upsert_inserts_into_existing_file_without_block() {
        let tmpdir = tempfile::tempdir().unwrap();
        let tmp = tmpdir.path();
        let path = tmp.join("AGENTS.md");
        std::fs::write(&path, "# My project\n\nSome existing content.\n").unwrap();

        let outcome = upsert_managed_block(&path).unwrap();
        assert_eq!(outcome, BlockOutcome::Inserted);
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("Some existing content."));
        assert!(content.contains(BLOCK_BEGIN));
    }

    #[test]
    fn upsert_idempotent_on_rerun() {
        let tmpdir = tempfile::tempdir().unwrap();
        let tmp = tmpdir.path();
        let path = tmp.join("AGENTS.md");

        assert_eq!(upsert_managed_block(&path).unwrap(), BlockOutcome::Created);
        let after_first = std::fs::read_to_string(&path).unwrap();

        assert_eq!(
            upsert_managed_block(&path).unwrap(),
            BlockOutcome::Unchanged
        );
        let after_second = std::fs::read_to_string(&path).unwrap();
        assert_eq!(after_first, after_second, "no duplication on re-run");
        assert_eq!(after_second.matches(BLOCK_BEGIN).count(), 1);
    }

    #[test]
    fn upsert_replaces_stale_block() {
        let tmpdir = tempfile::tempdir().unwrap();
        let tmp = tmpdir.path();
        let path = tmp.join("AGENTS.md");
        std::fs::write(
            &path,
            format!("# Project\n\n{BLOCK_BEGIN}\nstale content\n{BLOCK_END}\n\nfooter\n"),
        )
        .unwrap();

        let outcome = upsert_managed_block(&path).unwrap();
        assert_eq!(outcome, BlockOutcome::Updated);
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(!content.contains("stale content"));
        assert!(content.contains("footer"));
        assert_eq!(content.matches(BLOCK_BEGIN).count(), 1);
    }

    /// The allowlist is enforced BY the proxy, so `default_allowlist = true`
    /// with `--no-proxy` must not be described as filtering. A brief that
    /// overstates the policy is worse than no brief: the agent plans around a
    /// restriction that is not there.
    #[test]
    fn brief_does_not_claim_filtering_without_a_proxy() {
        let mut resolved = base_resolved();
        resolved.default_allowlist = true;
        resolved.with_proxy = false;
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            crate::agent::Agent::Copilot,
            std::path::Path::new("/projects/app"),
            &[],
            false,
        ));
        assert!(
            !brief.contains("The proxy refuses everything"),
            "must not claim proxy enforcement with the proxy off:\n{brief}"
        );
        assert!(
            brief.contains("NOT in force"),
            "must say the allowlist is not applied:\n{brief}"
        );

        // With the proxy on, the original wording stands.
        resolved.with_proxy = true;
        let brief = generate_session_brief(&BriefFacts::capture(
            &resolved,
            crate::agent::Agent::Copilot,
            std::path::Path::new("/projects/app"),
            &[],
            false,
        ));
        assert!(brief.contains("The proxy refuses everything"));
    }

    #[test]
    fn upsert_appends_after_hand_written_content() {
        let tmpdir = tempfile::tempdir().unwrap();
        let tmp = tmpdir.path();
        let path = tmp.join("AGENTS.md");
        std::fs::write(
            &path,
            "# Project\n\n## Sandbox\n\nWe run our own custom sandbox setup.\n",
        )
        .unwrap();

        let outcome = upsert_managed_block(&path).unwrap();
        assert_eq!(outcome, BlockOutcome::Inserted);
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            content.contains("We run our own custom sandbox setup."),
            "hand-written content must survive"
        );
        assert_eq!(content.matches(BLOCK_BEGIN).count(), 1);
    }

    #[test]
    fn upsert_skips_ambiguous_duplicate_markers() {
        let tmpdir = tempfile::tempdir().unwrap();
        let tmp = tmpdir.path();
        let path = tmp.join("AGENTS.md");
        let doubled = format!("{BLOCK_BEGIN}\na\n{BLOCK_END}\n\n{BLOCK_BEGIN}\nb\n{BLOCK_END}\n");
        std::fs::write(&path, &doubled).unwrap();

        let outcome = upsert_managed_block(&path).unwrap();
        assert_eq!(outcome, BlockOutcome::SkippedAmbiguous);
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content, doubled, "ambiguous file must be left untouched");
    }

    /// `<!--end--><!--begin-->` with no gap: the END marker's *end* offset
    /// equals the BEGIN marker's start, so an `end < start` guard lets it
    /// through, splices the block into the zero-width slice between them, and
    /// leaves the file with two marker pairs — permanently ambiguous.
    #[test]
    fn upsert_refuses_adjacent_reversed_markers() {
        let tmpdir = tempfile::tempdir().unwrap();
        let tmp = tmpdir.path();
        let path = tmp.join("AGENTS.md");
        let reversed = format!("{BLOCK_END}{BLOCK_BEGIN}\n");
        std::fs::write(&path, &reversed).unwrap();

        let outcome = upsert_managed_block(&path).unwrap();
        assert_eq!(outcome, BlockOutcome::SkippedAmbiguous);
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content, reversed, "malformed file must be left untouched");
    }

    #[test]
    fn upsert_refuses_to_overwrite_unreadable_file() {
        // A read error that ISN'T "file not found" (e.g. invalid UTF-8,
        // permission denied) must never be treated as "absent" — that would
        // silently destroy the user's existing AGENTS.md.
        let tmpdir = tempfile::tempdir().unwrap();
        let tmp = tmpdir.path();
        let path = tmp.join("AGENTS.md");
        // Invalid UTF-8 bytes make read_to_string fail with InvalidData,
        // not NotFound.
        std::fs::write(&path, [0xff, 0xfe, 0x00, 0xff]).unwrap();

        let result = upsert_managed_block(&path);
        assert!(result.is_err(), "non-NotFound read errors must surface");

        let raw = std::fs::read(&path).unwrap();
        assert_eq!(raw, vec![0xff, 0xfe, 0x00, 0xff], "file must be untouched");
    }

    /// #967: with the brief written, Copilot gets its instructions dir and
    /// OpenCode an `instructions` entry, each added to what the child already
    /// has; with no brief, neither; other agents never.
    #[test]
    fn delivery_env_per_agent() {
        let tmp = crate::scratch::canonical_tempdir();
        let scratch = tmp.path();
        let none = |_: &str| None;
        for agent in [Agent::Copilot, Agent::OpenCode, Agent::Claude] {
            assert_eq!(
                delivery_env(agent, scratch, none),
                Ok(None),
                "brief off: {agent:?}"
            );
        }

        let resolved = base_resolved();
        let facts = BriefFacts::capture(&resolved, Agent::Copilot, home(), &[], false);
        let md = scratch.join(BRIEF_MD);
        let copy = scratch.join(COPILOT_DIR).join(COPILOT_FILE);
        // A link already at a brief's name is replaced, not written through.
        let target = scratch.join("target");
        std::fs::write(&target, "keep").unwrap();
        std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
        for link in [&md, &copy, &scratch.join(BRIEF_JSON)] {
            std::os::unix::fs::symlink(&target, link).unwrap();
        }
        write_session_brief(scratch, &facts).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert_eq!(std::fs::read(&copy).unwrap(), std::fs::read(&md).unwrap());

        let dir = scratch.join(COPILOT_DIR).display().to_string();
        let (var, v) = delivery_env(Agent::Copilot, scratch, none)
            .unwrap()
            .unwrap();
        assert_eq!(
            (var, v.as_str()),
            ("COPILOT_CUSTOM_INSTRUCTIONS_DIRS", dir.as_str())
        );
        let user = |_: &str| Some("/nav-pilot/instructions".to_string());
        let (_, v) = delivery_env(Agent::Copilot, scratch, user)
            .unwrap()
            .unwrap();
        assert_eq!(v, format!("/nav-pilot/instructions,{dir}"));

        let (var, v) = delivery_env(Agent::OpenCode, scratch, none)
            .unwrap()
            .unwrap();
        assert_eq!(var, "OPENCODE_CONFIG_CONTENT");
        let v: serde_json::Value = serde_json::from_str(&v).unwrap();
        assert_eq!(
            v["instructions"],
            serde_json::json!([md.display().to_string()])
        );
        let user = |_: &str| Some(r#"{"mcp":{"x":1},"instructions":["a.md"]}"#.to_string());
        let (_, v) = delivery_env(Agent::OpenCode, scratch, user)
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&v).unwrap();
        assert_eq!(v["mcp"]["x"], 1);
        assert_eq!(
            v["instructions"],
            serde_json::json!(["a.md", md.display().to_string()])
        );
        let blank = |_: &str| Some("  ".to_string());
        let (_, v) = delivery_env(Agent::OpenCode, scratch, blank)
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&v).unwrap();
        assert_eq!(
            v["instructions"],
            serde_json::json!([md.display().to_string()])
        );
        let bad = |_: &str| Some("[1]".to_string());
        assert!(delivery_env(Agent::OpenCode, scratch, bad).is_err());

        assert_eq!(delivery_env(Agent::Claude, scratch, none), Ok(None));
    }

    /// #972: Claude gets `--append-system-prompt-file <scratch brief>` up
    /// front, never in place of the user's own append flag, and only when the
    /// brief was written.
    #[test]
    fn claude_brief_args_rewrite() {
        let tmp = crate::scratch::canonical_tempdir();
        let scratch = tmp.path();
        let s = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();

        let mut args = s(&["--model", "sonnet"]);
        assert_eq!(claude_brief_args(&mut args, scratch), Ok(()));
        assert_eq!(args, s(&["--model", "sonnet"]), "brief off: untouched");

        let facts = BriefFacts::capture(&base_resolved(), Agent::Claude, home(), &[], false);
        write_session_brief(scratch, &facts).unwrap();
        let brief = scratch.join(BRIEF_MD).display().to_string();

        let mut args = s(&["--add-dir", "/r", "--", "prompt"]);
        claude_brief_args(&mut args, scratch).unwrap();
        assert_eq!(
            args,
            s(&[
                "--append-system-prompt-file",
                &brief,
                "--add-dir",
                "/r",
                "--",
                "prompt"
            ])
        );

        // After `--` it is the prompt, not a flag.
        let mut args = s(&["--", "--append-system-prompt"]);
        claude_brief_args(&mut args, scratch).unwrap();
        assert_eq!(args[0], "--append-system-prompt-file");

        // An inline append is sent alongside the file, so the brief is added.
        let mut args = s(&["--append-system-prompt", "mine"]);
        claude_brief_args(&mut args, scratch).unwrap();
        assert_eq!(args[0], "--append-system-prompt-file");

        // Option values are not flags, and a `--` value is not the terminator.
        for user in [
            &["--system-prompt", "--append-system-prompt-file=x"][..],
            &["--append-system-prompt", "--append-system-prompt-file"],
            &["--model", "--", "--x"],
            &["--add-dir", "--append-system-prompt-file", "/b", "--print"],
        ] {
            let mut args = s(user);
            claude_brief_args(&mut args, scratch).unwrap();
            assert_eq!(args[0], "--append-system-prompt-file", "{user:?}");
            assert_eq!(&args[2..], &s(user)[..], "{user:?}");
        }
        let mut args = s(&["--model", "--", "--append-system-prompt-file", "f"]);
        assert!(
            claude_brief_args(&mut args, scratch).is_err(),
            "`--` was a value"
        );

        for user in [
            &["--append-system-prompt-file", "/mine.md"][..],
            &["--append-system-prompt-file=/mine.md"],
            &["--add-dir", "/a", "/b", "--append-system-prompt-file", "/m"],
        ] {
            let mut args = s(user);
            let err = claude_brief_args(&mut args, scratch).unwrap_err();
            assert!(err.contains("--append-system-prompt"), "{err}");
            assert_eq!(args, s(user), "user's flag kept as given");
        }

        // `--system-prompt` composes with the append, so it does not block it.
        let mut args = s(&["--system-prompt", "x"]);
        claude_brief_args(&mut args, scratch).unwrap();
        assert_eq!(args[0], "--append-system-prompt-file");
    }
}
