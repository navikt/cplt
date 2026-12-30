//! Git hooks that are links to files the session can write.
//!
//! A hooks directory is read-only during a session, but a hook in it can be a
//! link to an ordinary project file (`pre-commit -> ../../scripts/check.sh`).
//! That file stays writable, because working on it is normal, so a change to
//! it is reported when the session ends (owner decision: warn, do not deny).
//!
//! The state before the session is kept in this process only.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use crate::discover::GIT_HOOK_NAMES;

/// Hook links whose file is read. Past it, only metadata is compared.
const READ_LIMIT: usize = 256;

/// The linked hooks as they were before the session.
pub struct LinkedHooks {
    before: BTreeMap<PathBuf, Target>,
}

/// Where a linked hook leads and what is there.
#[derive(PartialEq)]
struct Target {
    /// The last name on the link chain, also when nothing has that name.
    file: PathBuf,
    /// File type and permissions. `None` when there is no file.
    mode: Option<u32>,
    /// Size and hash of what was read, at most the first 1 MiB.
    content: Option<(u64, String)>,
    /// Inode, size and ctime of a file that was not read in full. A program
    /// can set the mtime back, but not the ctime.
    unread: Option<(u64, u64, i64, i64)>,
}

impl Target {
    fn read(hook: &Path, read_content: bool) -> Self {
        let file = crate::sandbox::resolution_entries(hook)
            .pop()
            .unwrap_or_else(|| hook.to_path_buf());
        let meta = std::fs::metadata(hook).ok();
        let regular = meta.as_ref().filter(|m| m.is_file());
        // Checks the type again on the open file, and never blocks on a FIFO.
        let small = regular
            .filter(|_| read_content)
            .and_then(|_| crate::audit::read_small(hook));
        let read_in_full = matches!(small, Some((_, _, None)));
        Self {
            file,
            mode: meta.as_ref().map(std::fs::Metadata::mode),
            unread: regular
                .filter(|_| !read_in_full)
                .map(|m| (m.ino(), m.len(), m.ctime(), m.ctime_nsec())),
            content: small.map(|(len, bytes, _)| (len, crate::subscriptions::sha256_hex(&bytes))),
        }
    }
}

impl LinkedHooks {
    /// Record each hook that is a link the session can change the end of.
    ///
    /// `roots` are the directories the session works in: the hooks directory of
    /// every repository they are in counts, which for a linked worktree is the
    /// shared one. `hooks_dirs` is what `discover::repo_hooks_dirs` returned,
    /// and `write_roots` what the session may write.
    #[must_use]
    pub fn capture(roots: &[&Path], hooks_dirs: &[PathBuf], write_roots: &[PathBuf]) -> Self {
        let own: std::collections::BTreeSet<PathBuf> = roots
            .iter()
            .flat_map(|r| r.ancestors())
            .flat_map(crate::discover::git_dirs_on_disk)
            .map(|git_dir| git_dir.join("hooks"))
            .collect();
        let folders: Vec<&PathBuf> = own.iter().chain(hooks_dirs).collect();
        // Each entry itself, not what it leads to: a linked hooks directory can
        // lead to the project root, which stays writable. Where the directory
        // at the end is protected, `hooks_dirs` lists it too.
        let protected: Vec<PathBuf> = folders.iter().filter_map(|f| entry_of(f)).collect();
        let writable: Vec<PathBuf> = write_roots.iter().flat_map(|r| spellings(r)).collect();
        let can_write = |entry: &Path| {
            writable.iter().any(|r| entry.starts_with(r))
                && !protected.iter().any(|p| entry.starts_with(p))
        };

        let mut before = BTreeMap::new();
        for folder in folders {
            // `repo_hooks_dirs` lists single hook files in a directory that is
            // too broad to protect as a whole.
            let itself = is_hook_name(folder).then(|| folder.clone());
            for hook in GIT_HOOK_NAMES.iter().map(|n| folder.join(n)).chain(itself) {
                if !hook.is_symlink() {
                    continue;
                }
                let Some(hook) = entry_of(&hook) else {
                    continue;
                };
                if before.contains_key(&hook)
                    || !crate::sandbox::resolution_entries(&hook)
                        .iter()
                        .any(|e| !hook.starts_with(e) && can_write(e))
                {
                    continue;
                }
                let target = Target::read(&hook, before.len() < READ_LIMIT);
                before.insert(hook, target);
            }
        }
        Self { before }
    }

    /// One line for each file that changed, with the hooks that lead to it.
    #[must_use]
    pub fn notices(&self) -> Vec<String> {
        let shown = |p: &Path| crate::audit::escape_path(&p.to_string_lossy());
        let mut changed: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (hook, before) in &self.before {
            let was_read = before.content.is_some() || before.unread.is_none();
            let now = Target::read(hook, was_read);
            if now == *before {
                continue;
            }
            let file = shown(&now.file);
            let what = if now.file != before.file {
                format!(
                    "A git hook now leads to {file} instead of {}",
                    shown(&before.file)
                )
            } else if before.unread.is_some() && now.unread.is_some() {
                format!(
                    "{file} may have changed during this session (cplt did not read all of it, \
                     and its inode, size or change time differs)"
                )
            } else {
                format!("{file} changed during this session")
            };
            changed.entry(what).or_default().push(shown(hook));
        }
        changed
            .into_iter()
            .map(|(what, hooks)| {
                format!(
                    "{what}. Git runs it outside cplt through the hook link {}. Check the file \
                     before you run git there.",
                    hooks.join(" and ")
                )
            })
            .collect()
    }
}

fn is_hook_name(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|n| GIT_HOOK_NAMES.iter().any(|hook| n == *hook))
}

/// The directory entry `path` names: its last component is not followed.
fn entry_of(path: &Path) -> Option<PathBuf> {
    Some(crate::config::canonicalize_deepest(path.parent()?).join(path.file_name()?))
}

/// `path` as written and as it resolves.
fn spellings(path: &Path) -> [PathBuf; 2] {
    [
        path.to_path_buf(),
        crate::config::canonicalize_deepest(path),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    /// `<tmp>/repo` with a linked `pre-commit`, and `<tmp>/outside`, which the
    /// session cannot write.
    struct Fixture {
        _tmp: tempfile::TempDir,
        base: PathBuf,
        repo: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(tmp.path()).unwrap();
            let repo = base.join("repo");
            git_dir(&repo.join(".git"));
            fs::create_dir_all(base.join("outside")).unwrap();
            fs::write(repo.join("check.sh"), "one").unwrap();
            symlink("../../check.sh", repo.join(".git/hooks/pre-commit")).unwrap();
            Self {
                _tmp: tmp,
                base,
                repo,
            }
        }

        fn capture(&self, hooks_dirs: &[PathBuf]) -> LinkedHooks {
            LinkedHooks::capture(&[&self.repo], hooks_dirs, std::slice::from_ref(&self.repo))
        }

        /// What is said when `change` runs between start and end.
        fn after(&self, change: impl FnOnce(&Path)) -> String {
            let hooks = self.capture(&[]);
            change(&self.repo);
            hooks.notices().join("\n")
        }
    }

    fn git_dir(dir: &Path) {
        for sub in ["hooks", "objects", "refs"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_changed_file_behind_a_hook_is_named() {
        let f = Fixture::new();
        let said = f.after(|repo| fs::write(repo.join("check.sh"), "two").unwrap());
        assert!(
            said.contains(&format!("{}/.git/hooks/pre-commit", f.repo.display())),
            "{said}"
        );
        assert!(
            said.contains(&format!("{}/check.sh changed", f.repo.display())),
            "{said}"
        );
        assert!(said.contains("before you run git there"), "{said}");
    }

    #[test]
    fn a_changed_mode_is_named() {
        let f = Fixture::new();
        chmod(&f.repo.join("check.sh"), 0o644);
        let said = f.after(|repo| chmod(&repo.join("check.sh"), 0o755));
        assert!(said.contains("check.sh changed"), "{said}");
    }

    #[test]
    fn a_link_chain_that_leads_elsewhere_is_named() {
        let f = Fixture::new();
        let hook = f.repo.join(".git/hooks/pre-push");
        // The same content on both sides: only the way there differs.
        for name in ["a", "b"] {
            fs::write(f.base.join("outside").join(name), "same").unwrap();
        }
        symlink("../outside/a", f.repo.join("middle")).unwrap();
        symlink("../../middle", &hook).unwrap();
        let said = f.after(|repo| {
            fs::remove_file(repo.join("middle")).unwrap();
            symlink("../outside/b", repo.join("middle")).unwrap();
        });
        assert!(said.contains("A git hook now leads to"), "{said}");
        assert!(said.contains("outside/b instead of"), "{said}");
    }

    #[test]
    fn a_file_created_or_removed_behind_a_hook_is_named() {
        let f = Fixture::new();
        fs::remove_file(f.repo.join("check.sh")).unwrap();
        let said = f.after(|repo| fs::write(repo.join("check.sh"), "new").unwrap());
        assert!(said.contains("check.sh changed"), "{said}");
        let said = f.after(|repo| fs::remove_file(repo.join("check.sh")).unwrap());
        assert!(said.contains("check.sh changed"), "{said}");
    }

    #[test]
    fn nothing_is_said_without_a_change() {
        let f = Fixture::new();
        // The same bytes in a new file, as a branch switch and back leaves it.
        let said = f.after(|repo| {
            let mode = fs::metadata(repo.join("check.sh")).unwrap().permissions();
            fs::remove_file(repo.join("check.sh")).unwrap();
            fs::write(repo.join("check.sh"), "one").unwrap();
            fs::set_permissions(repo.join("check.sh"), mode).unwrap();
            fs::write(repo.join("other.sh"), "x").unwrap();
        });
        assert_eq!(said, "");
    }

    #[test]
    fn a_sample_an_ordinary_hook_and_a_file_out_of_reach_are_left_out() {
        let f = Fixture::new();
        let hooks = f.repo.join(".git/hooks");
        let outside = f.base.join("outside/tool");
        fs::write(&outside, "one").unwrap();
        fs::remove_file(hooks.join("pre-commit")).unwrap();
        symlink("../../check.sh", hooks.join("pre-commit.sample")).unwrap();
        fs::write(hooks.join("commit-msg"), "one").unwrap();
        symlink("commit-msg", hooks.join("pre-rebase")).unwrap();
        symlink(&outside, hooks.join("pre-push")).unwrap();
        let said = f.after(|repo| {
            fs::write(repo.join("check.sh"), "two").unwrap();
            fs::write(hooks.join("commit-msg"), "two").unwrap();
            fs::write(&outside, "two").unwrap();
        });
        assert_eq!(said, "");
    }

    #[test]
    fn a_configured_hooks_directory_and_a_single_listed_hook_count() {
        let f = Fixture::new();
        let configured = f.repo.join("githooks");
        fs::create_dir(&configured).unwrap();
        symlink("../check.sh", configured.join("commit-msg")).unwrap();
        let single = f.repo.join("pre-push");
        symlink("check.sh", &single).unwrap();
        let hooks = f.capture(&[configured, single]);
        fs::write(f.repo.join("check.sh"), "two").unwrap();
        let said = hooks.notices();
        // One file, so one line that names all three hooks.
        assert_eq!(said.len(), 1, "{said:?}");
        for hook in ["githooks/commit-msg", "repo/pre-push", "hooks/pre-commit"] {
            assert!(said[0].contains(hook), "{hook}: {said:?}");
        }
    }

    /// `.git/hooks` leads to the project root, directly or through `middle`.
    /// Only the hook names there are protected, so the file is writable.
    #[test]
    fn a_hooks_directory_that_leads_to_the_project_root_counts() {
        for middle in [false, true] {
            let f = Fixture::new();
            let hooks = f.repo.join(".git/hooks");
            fs::remove_dir_all(&hooks).unwrap();
            let mut listed = vec![hooks.clone()];
            if middle {
                symlink(".", f.repo.join("middle")).unwrap();
                symlink("../middle", &hooks).unwrap();
                listed.push(f.repo.join("middle"));
            } else {
                symlink("..", &hooks).unwrap();
            }
            listed.extend(GIT_HOOK_NAMES.iter().map(|n| f.repo.join(n)));
            #[cfg(target_os = "macos")]
            for dir in &listed {
                let (found, ..) = crate::discover::repo_hooks_dirs(std::slice::from_ref(&f.repo));
                assert!(found.contains(dir), "{}: {found:?}", dir.display());
            }
            symlink("check.sh", f.repo.join("pre-commit")).unwrap();
            for hooks_dirs in [&listed[..], &[]] {
                let hooks = f.capture(hooks_dirs);
                fs::write(f.repo.join("check.sh"), format!("{}", hooks_dirs.len())).unwrap();
                let said = hooks.notices().join("\n");
                assert!(said.contains("check.sh changed"), "{middle}: {said}");
            }
        }
    }

    /// The directory a linked `.git/hooks` leads to is listed when it is
    /// protected, and then a link that stays inside it is no news.
    #[test]
    fn a_link_inside_a_protected_linked_hooks_directory_is_left_out() {
        let f = Fixture::new();
        let hooks = f.repo.join(".git/hooks");
        let shared = f.repo.join("shared");
        fs::remove_dir_all(&hooks).unwrap();
        fs::create_dir(&shared).unwrap();
        symlink("../shared", &hooks).unwrap();
        fs::write(shared.join("commit-msg"), "one").unwrap();
        symlink("commit-msg", shared.join("pre-rebase")).unwrap();
        let listed = [hooks, shared.clone()];
        #[cfg(target_os = "macos")]
        for dir in &listed {
            let (found, ..) = crate::discover::repo_hooks_dirs(std::slice::from_ref(&f.repo));
            assert!(found.contains(dir), "{}: {found:?}", dir.display());
        }
        let hooks = f.capture(&listed);
        fs::write(shared.join("commit-msg"), "two").unwrap();
        assert_eq!(hooks.notices(), Vec::<String>::new());
    }

    /// A project path that goes through a link names the same directory.
    #[test]
    fn a_project_reached_through_a_link_keeps_its_protected_hooks() {
        let f = Fixture::new();
        let hooks = f.repo.join(".git/hooks");
        fs::write(hooks.join("commit-msg"), "one").unwrap();
        symlink("commit-msg", hooks.join("pre-rebase")).unwrap();
        let alias = f.base.join("alias");
        symlink(&f.repo, &alias).unwrap();
        let before = LinkedHooks::capture(&[&alias], &[], std::slice::from_ref(&alias));
        fs::write(hooks.join("commit-msg"), "two").unwrap();
        assert_eq!(before.notices(), Vec::<String>::new());
        fs::write(f.repo.join("check.sh"), "two").unwrap();
        assert_eq!(before.notices().len(), 1);
    }

    #[test]
    fn a_linked_worktree_uses_the_shared_hooks_directory() {
        let f = Fixture::new();
        let admin = f.repo.join(".git/worktrees/wt");
        fs::create_dir_all(&admin).unwrap();
        fs::write(admin.join("HEAD"), "ref: refs/heads/wt\n").unwrap();
        fs::write(admin.join("commondir"), "../..\n").unwrap();
        let worktree = f.base.join("wt");
        fs::create_dir_all(worktree.join("sub")).unwrap();
        fs::write(
            worktree.join(".git"),
            format!("gitdir: {}\n", admin.display()),
        )
        .unwrap();
        fs::write(worktree.join("check.sh"), "one").unwrap();
        let hook = f.repo.join(".git/hooks/pre-push");
        symlink(worktree.join("check.sh"), &hook).unwrap();
        // From a folder below the worktree: the repository starts above it.
        let hooks = LinkedHooks::capture(
            &[&worktree.join("sub")],
            &[],
            std::slice::from_ref(&worktree),
        );
        fs::write(worktree.join("check.sh"), "two").unwrap();
        let said = hooks.notices().join("\n");
        assert!(said.contains(&*hook.to_string_lossy()), "{said}");
    }

    #[test]
    fn a_large_file_is_compared_by_metadata_and_says_so() {
        let f = Fixture::new();
        let big = f.repo.join("check.sh");
        let mut bytes = vec![b'a'; (1 << 20) + 10];
        fs::write(&big, &bytes).unwrap();
        assert_eq!(f.after(|_| {}), "");
        *bytes.last_mut().unwrap() = b'b';
        std::thread::sleep(std::time::Duration::from_millis(20));
        let said = f.after(|_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            fs::write(&big, &bytes).unwrap();
        });
        assert!(said.contains("may have changed"), "{said}");
        assert!(said.contains("did not read all of it"), "{said}");
    }

    #[test]
    fn links_past_the_read_limit_are_compared_by_metadata() {
        let f = Fixture::new();
        let folders: Vec<PathBuf> = (0..=READ_LIMIT / GIT_HOOK_NAMES.len())
            .map(|i| f.repo.join(format!("hooks{i}")))
            .collect();
        for folder in &folders {
            fs::create_dir(folder).unwrap();
            for name in GIT_HOOK_NAMES {
                let file = f.repo.join(format!("{}-{name}", folder.display()));
                fs::write(&file, "one").unwrap();
                symlink(&file, folder.join(name)).unwrap();
            }
        }
        let hooks = f.capture(&folders);
        assert!(hooks.before.len() > READ_LIMIT);
        assert_eq!(hooks.notices(), Vec::<String>::new());
        std::thread::sleep(std::time::Duration::from_millis(20));
        let last = f
            .repo
            .join(format!("{}-update", folders.last().unwrap().display()));
        fs::write(&last, "two").unwrap();
        let said = hooks.notices().join("\n");
        assert!(said.contains("may have changed"), "{said}");
    }

    #[test]
    fn a_fifo_behind_a_hook_does_not_block() {
        let f = Fixture::new();
        let said = f.after(|repo| {
            let path = repo.join("check.sh");
            fs::remove_file(&path).unwrap();
            let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
            // SAFETY: a NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        });
        assert!(said.contains("check.sh changed"), "{said}");
    }

    #[test]
    fn control_characters_in_a_path_are_escaped() {
        let f = Fixture::new();
        let file = f.repo.join("a\u{1b}[2Kb");
        fs::write(&file, "one").unwrap();
        symlink(&file, f.repo.join(".git/hooks/pre-push")).unwrap();
        let said = f.after(|_| fs::write(&file, "two").unwrap());
        assert!(said.contains("Kb changed"), "{said}");
        assert!(!said.contains('\u{1b}'), "{said:?}");
    }
}
