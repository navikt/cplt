# Git guard

The git guard stops a sandboxed agent from pushing code to a remote. It
intercepts every `git` invocation inside the sandbox and blocks the
remote-write commands while local operations pass through. An agent can commit,
branch, merge, and rebase all it wants. A human still reviews and pushes.

## Configuration

The git guard is **on by default**, in `block` mode, scoped to the default
branch: a push to `main`/`master` is refused and a feature-branch push runs.
`--preset strict` drops the scoping and refuses every push.

```bash
cplt config set git_guard.mode warn                          # block | warn | audit (default block)
cplt config set git_guard.enabled false                      # opt out entirely
cplt config set git_guard.prevent_push true                  # block git push/request-pull/send-pack (default true)
cplt config set git_guard.prevent_force_push true            # block force push (default true)
cplt config set git_guard.protect_default_branch_only false  # block every push, not just the default branch
```

`mode` controls what happens on a block. `block` prints the message and exits
non-zero. `warn` prints `⚠️  WARNING (would block): …` and runs the command
anyway. `audit` prints `[audit] git-gate: would block: …` and runs it. Use
`warn` or `audit` during a rollout to find out what would break before you
enforce.

`git_guard.allow_push` is a structured exception list for the cases where a
push has to go through. Each entry may name a `remote`, a list of `branches`
(glob patterns), and whether `force` is permitted. An entry matches only if
every constraint it sets matches, and a force push needs `force = true`. One
exception: under `protect_default_branch_only`, a force push to a feature
branch is rejected by `prevent_force_push` before the allow list is consulted,
so `force = true` does not reach that path. `cplt config set` cannot write this
key at all, because it is an array of tables, so edit the config file directly:

```toml
[[git_guard.allow_push]]
remote = "origin"
branches = ["renovate/*", "dependabot/*"]
force = false
```

`remote` names a remote of a repository this session has **in scope**: the one
cplt was launched in, plus every repository named with `--repo-dir` /
`sandbox.repo_dirs`. The name alone is not a repository identity — every
checkout on the machine has an `origin` — so at launch the guard resolves the
name in each repository in scope and pins the rule to the URLs it found. A rule
for `origin` therefore does not authorize a push to a checkout the session was
never given, even though that checkout also calls its remote `origin`.

A rule authorizes a push only when **both** halves hold: the destination URL is
one of the pinned ones, and the push actually runs in a repository in scope
(#424). Without the second half the two halves of the guard would disagree
about what a repository is — `protect_default_branch_only` judges the
repository the push runs in, while a URL-only rule would authorize from
anywhere, including a clone the agent made underneath the project, whose
`origin` an operator writing `remote = "origin"` was never thinking about. The
in-scope half needs the scope to have been captured at launch: the launch
repository's shared git directory, or at least one named root. When neither
could be read — no trusted git in the parent, or a launch directory that is not
a git repository and no `--repo-dir` — the rule falls back to the URL alone.
cplt warns about that at launch, but the warning is suppressed in quiet mode,
which `cplt exec` defaults to.

When git is there but cannot read a repository at launch, every push from that
repository is refused for the session. That covers a git that hangs or is killed
(cplt asks once more first) and a git that fails although the launch directory or
a parent has a `.git` entry, or looks like a bare repository. The launch warning
and the refusal both say so; quiet mode hides the warning, not the refusal. Run
`git status` in the repository outside the sandbox, fix what it reports, and
start a new session. The other repositories in scope work as usual.

A push is also refused when git cannot read `push.recurseSubmodules` or
`submodule.recurse`, unless the command says `--recurse-submodules=no`.

Pinning needs a *trusted* git binary (the same one the gh guard uses to capture
its repo scope), because it runs unsandboxed in the parent at launch. A rule
that cannot be pinned — no trusted git, or no such remote in any repository in
scope — authorizes nothing at all, and cplt warns about it at launch. It
does not fall back to matching the bare name: that fallback grants exactly the
cross-repository authorization pinning exists to prevent, in every repository
the agent can reach. Fix what the warning names (add the remote to a repository
in scope, or fix the git installation) and the rule works again.

URLs are compared after normalization, so the spellings of one remote are one
remote: `git@github.com:navikt/cplt.git`, `ssh://git@github.com/navikt/cplt`,
`https://github.com/navikt/cplt.git` and `https://github.com/navikt/cplt` all
match. The host is lowercased, a `.git` suffix and a trailing slash are
dropped, and userinfo (`https://token@github.com/...`) is ignored. What is
*not* normalized: the path case (`navikt/cplt` and `navikt/CPLT` are different
remotes), host aliases (an `ssh_config` `Host` alias is a different host than
the name it expands to), and local paths — those compare as the literal string
git reports.

Nothing changes in the config file format, and a rule written against a remote
name keeps working as long as the name resolves at launch: it then covers the
repositories that name pointed at when the session started, one pinned rule per
repository in scope where it resolved, and no others. A rule that names a remote
which resolves nowhere covers nothing, and the block message says so.

<details>
<summary>CLI flag (override for a single run)</summary>

```bash
cplt --git-guard -- -p "fix the tests"
```
</details>

### protect_default_branch_only

On by default outside `--preset strict`. With it enabled, only pushes to the
default branch are blocked and feature branch pushes go through; it is what
makes `mode = "block"` shippable as a default, since `prevent_push` would
otherwise refuse every push until an `allow_push` rule exists:

```bash
cplt config set git_guard.protect_default_branch_only false  # block every push
```

The guard parses `git push [options...] [remote] [refspec...]` to find the
target branch:

| Command | Target branch | Result |
|---------|---------------|--------|
| `git push origin feature/fix-123` | `feature/fix-123` | Allowed |
| `git push origin main` | `main` | Blocked |
| `git push origin master` | `master` | Blocked |
| `git push origin develop`, in a repo whose default is `develop` | `develop` | Blocked |
| `git push origin release/2026`, in a repo whose default is `release/2026` | `release/2026` | Blocked |
| `git push origin feature/x`, in a repo with no recorded default branch | `feature/x` | Blocked — the default branch is unknown |
| `git push origin HEAD:refs/heads/main` | `main` (from refspec) | Blocked |
| `git push origin HEAD:main` | `main` (from refspec) | Blocked |
| `git push` (bare) | resolved from the current branch via the real git, in the repository the command targets | Allowed on a feature branch, blocked on `main`/`master`, blocked if the branch cannot be resolved |
| `git push origin` | same, no branch in the arguments | Allowed on a feature branch, blocked on `main`/`master`, blocked if the branch cannot be resolved |
| `git push --force origin feature/x` | `feature/x` | Blocked while `prevent_force_push` is on, which is the default |
| `git push --force origin main` | `main` | Blocked |
| `git push origin --delete feature/x` or `:refs/heads/feature/x` | `feature/x` | Allowed (bare name only when remote has that branch and no tag of the same name) |
| `git push origin --delete main` or `:refs/tags/v1` | `main` / tag | Blocked |

The default branch is the one the repository actually has. The guard reads it
from the local `refs/remotes/<remote>/HEAD` symref that `git clone` and
`git remote set-head` write, so a repository whose default is `develop`,
`trunk` or `production` is protected under the setting that promises it. When
that symref is missing (a repository made with `git init` and `git remote add`,
or a clone whose set-head never ran), the launch asks the remote, in the
parent, before the agent starts, with a 5 second limit for all remotes together
and no terminal prompt. It asks about the push URLs (`git remote get-url
--push`), since that is where a push goes: a GitHub repository through
`gh api repos/<owner>/<name>` (the parent's own git runs with no credential
helper, so a private repository would not answer it), an explicit `https://`
or `http://` URL with `git ls-remote --symref <url> HEAD`. Any other push URL
(a local path, `file://`, `git://`, non-GitHub ssh) is not asked, so pushes
there are refused until `git remote set-head <remote> --auto` runs outside the
sandbox (see [known impacts](known-impacts.md)). If a remote has several push URLs, they
must all give the same answer. cplt does not write the
answer to the repository, so it asks again at the next launch. To avoid that,
run `git remote set-head <remote> --auto` once outside the sandbox. The remote is only asked when `protect_default_branch_only` is
on. A default branch with a slash in it (`release/2026`) is
compared whole, because that is how both sides arrive: the symref gives up only
its `<remote>/` prefix, and the push argument is the branch name entire. `main`
and `master` stay protected as a floor alongside it, matched on the last path
segment, so `origin/main` and `feature/main` are both blocked. When several refspecs are
given, the guard checks all of them and blocks if any names a protected branch,
so `git push origin feature main` does not slip through.

If the default branch cannot be resolved — no such remote, or no recorded
`refs/remotes/<remote>/HEAD` and no answer from the remote at launch — the
guard cannot tell a feature branch from the
protected one, so it allows no push at all and the block message says to run
`git remote set-head <remote> -a`. The setting grants a relaxation of
`prevent_push`; a relaxation that cannot be justified is refused, not guessed
at. Falling back to `main`/`master` alone would leave a `develop` repository
unprotected by a setting that says it is protected.

cplt also warns about this at launch, so the refusal is not a surprise at the
first push — but only where the advice applies and can be heard: the repository
has remotes and none of them has a recorded default branch, and the session is
not quiet. A repository with no remote has nowhere to push and no `origin` to
run `set-head` against, and `cplt exec` is quiet by default because its stdout
and stderr belong to the command it runs. The block message at push time still
carries the reason in every case.

A push with no branch in the arguments is not waved through. The guard shells
out to the real git to resolve the current branch, and fails closed when it
cannot: an unresolvable branch counts as protected and the push is blocked.

That resolution follows the command: `-C`, `--git-dir` and `--work-tree` are
forwarded to the guard's own git calls, so the *branch* is read from the
repository the push actually targets, never from the launch repository.

The *default branch* it is judged against is a separate question, and a stricter
one, because that answer must come from launch time (it is captured in the
parent, with the trusted git, and never re-read inside the sandbox). A single
`-C <dir>` naming a repository in scope — the launch repository or a
`--repo-dir` root — is judged against the default branch captured for that
repository, so a named repository whose default is `trunk` protects `trunk` and
not the launch repository's `main`.

Everything else has no captured answer and so fails closed under
`protect_default_branch_only`: a repository outside the scope, `--git-dir` or
`--work-tree` in any form, several `-C` flags, and a `-C` into a *subdirectory*
of an in-scope repository rather than its root. The block message says which of
those happened.

**Security note:** This mode is intentionally permissive about branches. The
agent can push to any non-default branch, and the human review gate becomes the
pull request rather than the push prevention itself. Force push stays blocked
even on a feature branch while `prevent_force_push` is on, which is the
default. Use full `prevent_push = true` with `protect_default_branch_only =
false` if you want no pushes at all.

## How it works

A wrapper script lives in the sandbox's scratch directory, which is prepended to
`PATH`, so it shadows the real `git` binary. It hands every argument to
`cplt git-gate` for evaluation:

```
cplt git-gate --real-git /usr/bin/git --mode=block --prevent-push=true --prevent-force-push=true --protect-default-branch-only=false -- push origin feature/x
```

If the gate allows the command, the wrapper `exec`s the real `git`, with the
changes to `git push` described below. If the gate blocks it, the wrapper prints
an error and exits non-zero.

When pushing is limited to branches (`protect_default_branch_only` or
`allow_push`), the gate adds `--no-follow-tags` to every push it allows. The git
setting `push.followTags` would otherwise push annotated tags along with the
branch. If the setting is on, the gate says that the tags were left out. Your git
config is not changed. Push tags outside the sandbox. In `warn` and `audit` mode
nothing is added.

On macOS the gate runs `git push -u` without `-u`, because the sandbox denies
the `.git/config` write the flag asks for. It runs this push as a child instead
of `exec`ing it. If the push succeeds, it appends the original command and
working directory to a file in the scratch dir. When the session ends, cplt
reads that file outside the sandbox, checks each entry against the repository
and the guard's own policy, and writes only `branch.<b>.remote` and
`branch.<b>.merge` for those that pass. The checks are listed in
[known impacts](known-impacts.md#branch-tracking-is-silently-dropped). On Linux
the flag is not stripped and nothing is recorded: it writes `.git/config`, which fails
when `sandbox.allow_git_config_write` is `false` (set in new configs).

## Blocked commands

| Command | Reason |
|---------|--------|
| `git push` | Remote write, a human should review and push |
| `git request-pull` | Initiates upstream merge requests |
| `git send-pack` | Plumbing equivalent of push, also a remote write |
| `git subtree push`, `git lfs push` | A remote write in subtree or LFS clothing. The local forms, such as `subtree add` and `lfs ls-files`, stay allowed |
| `git push --receive-pack`, `--exec` | Picks the program that runs the push, so the guard's verdict about the remote would not bind |
| `git --exec-path=<dir> …` | Picks the helper programs that connect to a remote. Refused while `prevent_push` is active (bare `--exec-path` only prints and is allowed). Recovery: run git without `--exec-path=…` |
| `git push --all`, `--branches`, `--mirror`, `--tags`, `--follow-tags`, `--prune`, or a tag refspec | Updates refs a branch rule cannot bound. Refused under `protect_default_branch_only` and `allow_push` |
| `git remote add origin …`, `git remote set-url origin …`, `git remote rename <old> origin` | Retargets the `origin` remote, which is where the gh guard reads the enforced repo scope from |
| `git config remote.origin.url …`, `git config remote.origin.pushurl …` | Same retargeting, through config instead of the `remote` subcommand |
| `git config url.<base>.insteadOf …`, `…pushInsteadOf …` | git's URL-rewrite rules silently redirect transport for any matching URL |
| `git -c alias.<name>=<cmd> …` | An alias defined on the command line expands inside the real git, after the guard has already decided |
| Any unrecognized subcommand | See below |

Remote-URL mutation is blocked whenever the guard is active, not only under
`prevent_push`. Read-only inspection stays allowed: `git remote -v`,
`git remote get-url origin`, `git config --get remote.origin.url`, and the other
read forms. Managing remotes other than `origin`, such as
`git remote add upstream …`, is also allowed.

### Flag detection

The guard also spots the force-push flags on `git push`:

| Flag | Detection |
|------|-----------|
| `--force` / `-f` | Force-push detection |
| `--force-with-lease` | Including the `--force-with-lease=ref` form |
| `--force-if-includes` | Modern force-push variant |
| `+<ref>` refspec, `--mirror`, `--prune` | Force or discard remote refs without `--force` |

Force push is blocked wherever it lands while `prevent_force_push` is on, which
is the default, including on a feature branch under
`protect_default_branch_only`. Set `git_guard.prevent_force_push = false` if you
want the agent to be able to force-push its own branch. Force push to a default
branch is blocked unless a `git_guard.allow_push` entry names that branch with
`force = true`.

### Branch and tag deletion

Deleting a remote ref (`git push --delete` / `-d`, or a `:dst` refspec) is
allowed for an ordinary feature branch of the launch repository, even while
`prevent_force_push` is on, when pushes are not blocked altogether. It is
refused for:

- the default branch, `main`, or `master` (or when the default branch is unknown)
- tags (`refs/tags/…`), other non-branch refs, wildcard refspecs, or ambiguous
  prefixes (`refs/`, `heads/`, `tags/`)
- any deletion under `--namespace` or `GIT_NAMESPACE`
- a bare name (e.g. `git push origin --delete v0`) unless probing the remote's
  push URLs confirms `refs/heads/<name>` exists and no `refs/tags/<name>` exists

**Recovery:** To delete a feature branch, spell out the full branch ref:
`git push <remote> :refs/heads/<branch>`.

### Transport settings and trusted SSH pin

Transport configuration can redirect where a push connects without changing the
remote URL, so the guard records it at launch and checks it on every `git push`
while `prevent_push` is active:

- **Transport environment variables:** `GIT_SSH_COMMAND`, `GIT_SSH`,
  `GIT_SSH_VARIANT`, `GIT_PROXY_COMMAND`, and `GIT_EXEC_PATH` are recorded at
  launch. A push under a changed value is refused. **Recovery:** restore the
  original value, or unset the variable if it was not set at launch. You can also
  start a new session with the value you need.
- **Transport git config:** `core.sshCommand`, `core.gitProxy`, `ssh.*`,
  `http.proxy`, `http.<url>.proxy`, and `remote.<name>.proxy` are recorded at
  launch. Under `protect_default_branch_only` or `allow_push`, a push is refused
  if any of these changed since launch. **Recovery:** restore the setting, or
  change it outside the sandbox and start a new session.
- **Trusted `ssh` pin:** When no SSH program (`GIT_SSH`, `GIT_SSH_COMMAND`, or
  `core.sshCommand`) was recorded at launch, an approved `git push` sets
  `GIT_SSH_COMMAND` to the trusted `ssh` binary found in the system bin
  directories at launch, so `PATH` changes inside the sandbox cannot substitute
  `ssh` while hooks keep the caller's `PATH`. When an SSH program was recorded,
  that program runs, and a `GIT_SSH_COMMAND` set to the trusted `ssh` counts as
  a changed value. Under `protect_default_branch_only` or `allow_push`, if no
  trusted `ssh` was found at launch and no SSH program was recorded, an SSH push
  (`ssh://`, `git+ssh://`, `ssh+git://`, or `host:path`) is refused.
  **Recovery:** install `ssh` in the system bin directories, push over HTTPS, or
  name your SSH program before you start cplt: set `core.sshCommand`, or set
  `GIT_SSH_COMMAND` and start cplt with `--pass-env GIT_SSH_COMMAND`. cplt does
  not pass that variable on by default.

## Allowed commands

The guard holds an explicit allowlist of read-only, local-write, and
remote-read subcommands: `status`, `log`, `show`, `diff`, `blame`, `bisect`,
`branch`, `checkout`, `switch`, `merge`, `rebase`, `cherry-pick`, `revert`,
`reset`, `restore`, `stash`, `tag`, `worktree`, `add`, `rm`, `mv`, `clean`,
`commit`, `am`, `apply`, `fetch`, `pull`, `clone`, `ls-remote`, `remote`,
`config`, `submodule`, `lfs`, `subtree`, and the read and local-packing
plumbing (`cat-file`, `rev-parse`, `ls-files`, `pack-objects`, `gc`, and so on).
`src/gh_proxy.rs` holds the full list.

**`git worktree add` is refused unless it targets `$CPLT_WORKTREE_ROOT`**,
whatever the push settings. Elsewhere in the sandbox it either stops halfway on
a protected file (`.cplt.toml`, `.github/hooks`) or lands in the session scratch
dir, which is deleted at exit. A path strictly inside the managed root (`sandbox.allow_git_worktrees`;
the root is baked into the wrapper at launch, not read from the agent's env) is
allowed, resolved against the working
directory and any `-C`, with symlinks followed; an unknown option or a `..`
the guard can't resolve is refused. Otherwise use `cplt worktree add <name>
<ref>` (and `cplt worktree remove <name> [--force]`) when `CPLT_WORKTREE_SOCKET` is set, on macOS or Linux, or prepare worktrees outside cplt.
Other `git worktree` subcommands (`list`, `prune`, `remove`, ...) are allowed.
For `git worktree remove`, the guard prints a hint to run
`cplt worktree remove <name> [--force]` before replacing itself with Git.
Warn mode prints the refusal and runs the command.

**Aliases set for one command are refused**, also with push prevention off:
`git -c alias.w='worktree add' w ../x` would expand inside git after the guard
has decided. This covers `-c`, `--config-env` and `GIT_CONFIG_PARAMETERS` /
`GIT_CONFIG_KEY_<n>`. While push or force-push prevention is on, `GIT_CONFIG_GLOBAL`,
`GIT_CONFIG_SYSTEM` and `-c include.*` / `includeIf.*` are refused too, as are `-c` keys
that redirect a push or its transport (`remote.*`, `url.*`, `push.*`, `branch.*`,
`submodule.*`, `core.sshCommand`, `core.gitProxy`, `ssh.*`, `http.*proxy`). Aliases already in the
normal config files are unaffected.

**Default-deny while push prevention is active.** An unrecognized subcommand is
blocked, not passed through, whenever `prevent_push` or `prevent_force_push` is on. An agent can define
an alias that resolves to a blocked subcommand, and git expands aliases inside
the real binary after the guard has approved the command, so anything the guard
cannot classify has to be refused. If only `prevent_force_push` is on, plain `git push` and `git request-pull` are
allowed. Force pushes, `git send-pack`, unrecognized subcommands, injected config,
`--receive-pack`/`--exec` and unmanaged `git worktree add` stay blocked.

## Security boundaries

### What it does NOT protect against

| Gap | Explanation | Mitigation |
|-----|-------------|------------|
| **Agent commits on main locally** | Local commit is allowed | Push guard prevents remote effect; human reviews before push |
| **Wrapper bypass via real binary** | Agent can read wrapper script to find real git path | Wrapper is in scratch dir; kernel blocks writes there but path is readable |
| **Git commands that git starts itself** | The guard checks the `git` command the agent runs. `git submodule` is allowed without a check of its arguments. Git puts its own program folder first in `PATH`, so a `git` inside `git submodule foreach '<command>'` is the real git and is not checked | Server-side branch protection |
| **SSH push (if creds available)** | Agent could use raw SSH if keys were accessible | Kernel sandbox blocks `~/.ssh/` access entirely |
| **Agent modifies `.git/hooks`** | Post-push hooks or other persistence | Kernel sandbox blocks writes to `.git/hooks/` and a configured `core.hooksPath` directory on macOS and, under Bubblewrap, on Linux. It blocks `.git/config` on macOS, and on Linux under Bubblewrap when `sandbox.allow_git_config_write = false` (set in new configs). Where `.git/config` stays writable, `core.hooksPath` can still redirect hooks. |
| **Git credential helper** | Could theoretically extract tokens | `GIT_TERMINAL_PROMPT=0` disables interactive prompts; credential files blocked |
| **Agent rewrites the recorded default branch** | `protect_default_branch_only` used to resolve the default branch inside the sandbox, from `.git/refs/remotes/<remote>/HEAD`, at the moment the push was judged. That ref is agent-writable, so the agent chose the guard's yardstick (GHSA-cm6f-3wjh-x9qx). | Closed. The default branch is captured at launch, in the parent, with the trusted git binary, and baked into the wrapper; the gate never re-reads it. The ref file is denied and its parent directories are pinned against rename, so it cannot be rewritten for the *next* launch either. Write-form `git symbolic-ref refs/remotes/<remote>/HEAD` and `git remote set-head` are refused by the gate, which is what covers repositories using the `reftable` backend, where the ref is not a file and no path deny can see it. Reads are unaffected. Residual: on a Landlock-only Linux host the filesystem half is unenforced, so only the launch-time capture and the gate blocks apply. Server-side branch protection remains the boundary that holds against an agent invoking git by absolute path. |

### Defense in depth

The git guard is a soft barrier at Layer 3. It stops a compliant agent from
pushing by accident. An adversary who finds the real binary path can get around
it. These are the layers around it:

| Layer | Control | Strength |
|-------|---------|----------|
| AGENTS.md | Instructs agent not to push | Soft (compliance-based) |
| `GIT_TERMINAL_PROMPT=0` | Blocks interactive credential prompts | Medium |
| **Git wrapper (this feature)** | Blocks `git push` at command level | Strong (kernel PATH) |
| Kernel sandbox | Blocks `~/.ssh/` and `.git/hooks` writes. `.git/config` on macOS, and on Linux under Bubblewrap with `sandbox.allow_git_config_write = false` | Strongest (unbypassable) |
| Server branch protection | Rejects unauthorized pushes server-side | Strongest (server-side) |

Use the git wrapper as the primary enforcement and AGENTS.md as the UX layer, so
the agent does not even attempt a push and the experience stays clean.

## Per-repo configuration

Enable via `.cplt.toml` in the repository:

```toml
[propose]
git_push_prevention = true
```

This requires developer approval (`cplt trust accept`) before taking effect.

## Error messages

Every block starts with `⚠️ BLOCKED by sandbox:`, followed by the reason, what
is still allowed, and a line asking the agent to note it for the human operator
and carry on. The opening lines:

```
⚠️ BLOCKED by sandbox: 'git push' is not allowed in this environment.
⚠️ BLOCKED by sandbox: Force push is not allowed in this environment.
⚠️ BLOCKED by sandbox: 'git subtree push' is not allowed in this environment.
⚠️ BLOCKED by sandbox: 'git frobnicate' is not a recognized subcommand.
⚠️ BLOCKED by sandbox: 'git remote' would change a remote's URL.
⚠️ BLOCKED by sandbox: 'git -c alias.p=…' is not allowed while push prevention is active.
```

In `warn` mode the same text is prefixed with `⚠️  WARNING (would block):` and
the command runs anyway. In `audit` mode the prefix is
`[audit] git-gate: would block:`. The full message bodies live in
`src/gh_proxy.rs`.

## Testing

```bash
cargo test --lib gh_proxy              # unit tests (push parsing, branch detection)
cargo test --test e2e_guards           # E2E tests (full binary → wrapper → gate)
mise run check                         # full suite
```

Key coverage: `git push` blocked across flag combinations, `git push -c key=value`
with an option before the subcommand, `git commit` and `git add` allowed,
`protect_default_branch_only` against both branch names and refspecs, the
force-push flag variants, and wrapper script generation and execution.
