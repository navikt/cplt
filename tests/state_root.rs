//! #851: where config.toml, trust/ and local/ live when `XDG_CONFIG_HOME` is
//! set. Every test runs against a scratch HOME from `tests/common` with
//! `XDG_CONFIG_HOME` inside it, so nothing touches the real HOME or XDG dirs.

mod common;

use std::path::{Path, PathBuf};

use cplt::config::{
    approval_dirs, config_dir, config_path, local_path, local_write_path, remove_repo_dir_keyed,
};
use cplt::trust::{
    ApprovedDeny, RecordedDeny, TrustEntry, load_trust, load_trust_checked, record_deny,
    repo_fingerprint, revoke_trust, save_trust,
};

/// `(home, legacy root, xdg root)` with `f` run under that HOME and XDG.
fn with_roots(label: &str, f: impl FnOnce(&Path, &Path, &Path)) {
    let home_dir = common::make_config_home(label);
    let home = std::fs::canonicalize(home_dir.path()).unwrap();
    let xdg = home.join("xdg");
    let (legacy_root, xdg_root) = (home.join(".config/cplt"), xdg.join("cplt"));
    temp_env::with_vars(
        [
            ("HOME", Some(home.as_os_str())),
            ("XDG_CONFIG_HOME", Some(xdg.as_os_str())),
            ("CPLT_CONFIG", None),
        ],
        || f(&home, &legacy_root, &xdg_root),
    );
}

fn entry(path: &str) -> TrustEntry {
    let mut e = TrustEntry::default();
    e.repo.path = path.into();
    e
}

fn plant_trust(root: &Path, project: &Path, path: &str) -> PathBuf {
    let file = root
        .join("trust")
        .join(format!("{}.toml", repo_fingerprint(project)));
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, toml::to_string(&entry(path)).unwrap()).unwrap();
    file
}

#[test]
fn xdg_missing_keeps_the_legacy_root() {
    with_roots("root-missing", |_, legacy, xdg| {
        assert_eq!(config_dir(), Some(legacy.to_path_buf()));
        assert_eq!(config_path(), Some(legacy.join("config.toml")));
        // An empty XDG dir does not move anything either.
        std::fs::create_dir_all(xdg).unwrap();
        assert_eq!(config_dir(), Some(legacy.to_path_buf()));
    });
}

#[test]
fn xdg_with_config_or_trust_is_the_root() {
    for marker in ["config.toml", "trust"] {
        with_roots("root-exists", |_, legacy, xdg| {
            std::fs::create_dir_all(xdg).unwrap();
            if marker == "trust" {
                std::fs::create_dir_all(xdg.join(marker)).unwrap();
            } else {
                std::fs::write(xdg.join(marker), "").unwrap();
            }
            assert_eq!(config_dir(), Some(xdg.to_path_buf()), "{marker}");
            assert_eq!(
                approval_dirs(),
                vec![xdg.to_path_buf(), legacy.to_path_buf()]
            );
        });
    }
}

#[test]
fn approvals_are_read_from_both_roots_and_written_to_the_resolved_one() {
    with_roots("root-union", |home, legacy, xdg| {
        let project = home.join("project");
        std::fs::create_dir_all(&project).unwrap();
        // An existing user: approval in legacy, config moved to XDG later.
        let old = plant_trust(legacy, &project, "legacy");
        std::fs::create_dir_all(xdg).unwrap();
        std::fs::write(xdg.join("config.toml"), "").unwrap();
        assert_eq!(load_trust(&project).unwrap().repo.path, "legacy");

        // A new approval goes to the resolved root and wins over the old one.
        save_trust(&project, &entry("xdg"), &ApprovedDeny::default()).unwrap();
        assert!(
            xdg.join("trust")
                .join(format!("{}.toml", repo_fingerprint(&project)))
                .exists()
        );
        assert_eq!(load_trust(&project).unwrap().repo.path, "xdg");

        // Revoking removes every copy, or the other would keep it trusted.
        revoke_trust(&project, &ApprovedDeny::default()).unwrap();
        assert!(!old.exists());
        assert!(load_trust(&project).is_none());

        // local/: read from the legacy root, written to the resolved one.
        let legacy_local = legacy
            .join("local")
            .join(local_write_path(&project).unwrap().file_name().unwrap());
        std::fs::create_dir_all(legacy_local.parent().unwrap()).unwrap();
        std::fs::write(&legacy_local, "").unwrap();
        assert_eq!(local_path(&project), Some(legacy_local));
        assert!(local_write_path(&project).unwrap().starts_with(xdg));
    });
}

#[test]
fn an_earlier_pin_keeps_config_and_approvals_out_of_xdg() {
    with_roots("root-marker", |home, legacy, xdg| {
        let project = home.join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(xdg).unwrap();
        std::fs::write(xdg.join("config.toml"), "").unwrap();
        plant_trust(xdg, &project, "forged");
        std::fs::create_dir_all(legacy).unwrap();
        std::fs::write(legacy.join(cplt::sandbox::XDG_PINNED_MARKER), "").unwrap();
        assert_eq!(config_dir(), Some(legacy.to_path_buf()));
        assert_eq!(approval_dirs(), vec![legacy.to_path_buf()]);
        assert!(
            load_trust(&project).is_none(),
            "the XDG copy is not trusted"
        );
    });
}

#[test]
fn cplt_config_keeps_one_root() {
    with_roots("root-custom", |home, _, xdg| {
        std::fs::create_dir_all(xdg.join("trust")).unwrap();
        let custom = home.join("custom/config.toml");
        temp_env::with_var("CPLT_CONFIG", Some(&custom), || {
            assert_eq!(config_dir(), Some(home.join("custom")));
            assert_eq!(approval_dirs(), vec![home.join("custom")]);
        });
    });
}

/// #1304: `trust revoke` unlinks a root in the local config where it lives. A
/// copy written to the preferred root would leave the original grant in force.
#[test]
fn revoke_edits_a_local_config_found_only_in_the_alternate_root() {
    with_roots("root-revoke-local", |home, legacy, xdg| {
        let project = home.join("project");
        std::fs::create_dir_all(&project).unwrap();
        // XDG is the preferred root; the local config exists only in legacy.
        std::fs::create_dir_all(xdg).unwrap();
        std::fs::write(xdg.join("config.toml"), "").unwrap();
        let preferred = local_write_path(&project).unwrap();
        assert!(preferred.starts_with(xdg));
        let alternate = legacy.join("local").join(preferred.file_name().unwrap());
        std::fs::create_dir_all(alternate.parent().unwrap()).unwrap();
        std::fs::write(
            &alternate,
            "[sandbox]\nrepo_dirs = [\"/work/other\", \"/work/keep\"]\n",
        )
        .unwrap();

        let key = std::fs::canonicalize(&project).unwrap();
        let removed = remove_repo_dir_keyed(&key.to_string_lossy(), "/work/other").unwrap();

        assert!(removed);
        let after = std::fs::read_to_string(&alternate).unwrap();
        assert!(!after.contains("/work/other"), "grant stays: {after}");
        assert!(after.contains("/work/keep"), "unrelated root lost: {after}");
        assert!(!preferred.exists(), "copy created in the preferred root");
    });
}

fn deny(paths: &[&str], env: &[&str]) -> cplt::repo_config::DenySection {
    let v = |l: &[&str]| l.iter().map(ToString::to_string).collect();
    cplt::repo_config::DenySection {
        paths: v(paths),
        env: v(env),
        ..Default::default()
    }
}

/// A repository under `home`, with `origin` if one is given.
fn repo(home: &Path, name: &str, origin: Option<&str>) -> PathBuf {
    let dir = home.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    assert!(common::git_ok(&dir, &["init", "--quiet"]));
    if let Some(o) = origin {
        assert!(common::git_ok(&dir, &["remote", "add", "origin", o]));
    }
    dir
}

fn recorded(project: &Path) -> ApprovedDeny {
    load_trust_checked(project)
        .unwrap()
        .map(|t| t.recorded_deny())
        .unwrap_or_default()
}

fn entry_files(root: &Path) -> Vec<PathBuf> {
    let Ok(dir) = std::fs::read_dir(root.join("trust")) else {
        return Vec::new();
    };
    dir.map(|f| f.unwrap().path())
        .filter(|f| f.extension().is_some_and(|e| e == "toml"))
        .collect()
}

const A: &str = "https://github.com/team/a.git";
const B: &str = "https://github.com/team/b.git";

/// #1306: a git that does not answer is an error. Falling back to the path
/// would write a second record under another name and miss the first.
#[test]
fn a_record_is_neither_read_nor_written_when_git_cannot_answer() {
    with_roots("deny-git-silent", |home, legacy, _| {
        let p = repo(home, "p", None);
        let config = p.join(".git/config");
        std::fs::remove_file(&config).unwrap();
        let c = std::ffi::CString::new(config.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(record_deny(&p, &deny(&["d"], &[]), &p).is_err());
        assert!(load_trust_checked(&p).is_err());
        assert!(entry_files(legacy).is_empty());
    });
}

/// #1306: no reader of approvals sees a record.
#[test]
fn a_record_is_hidden_from_approval_readers() {
    with_roots("deny-hidden", |home, _, _| {
        let p = repo(home, "p", Some(A));
        record_deny(&p, &deny(&["d"], &[]), &p).unwrap();
        assert!(load_trust_checked(&p).unwrap().unwrap().is_deny_record());
        assert_eq!(load_trust(&p), None);
    });
}

/// #1306: a launch that adds nothing takes no lock and writes nothing.
#[test]
fn a_recorded_deny_is_not_written_again() {
    with_roots("deny-no-write", |home, legacy, _| {
        let p = repo(home, "p", Some(A));
        record_deny(&p, &deny(&["d"], &["E"]), &p).unwrap();
        let file = entry_files(legacy).pop().unwrap();
        let ino = || std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&file).unwrap());
        let before = ino();
        std::fs::remove_file(legacy.join("trust/.lock")).unwrap();
        record_deny(&p, &deny(&["d"], &[]), &p).unwrap();
        assert_eq!(ino(), before);
        assert!(!legacy.join("trust/.lock").exists());
    });
}

/// #1306: an entry too large to read back is never written.
#[test]
fn an_oversized_record_is_refused() {
    with_roots("deny-oversize", |home, _, _| {
        let p = repo(home, "p", Some(A));
        record_deny(&p, &deny(&["kept"], &[]), &p).unwrap();
        let err = record_deny(&p, &deny(&[], &["E".repeat(2 << 20).as_str()]), &p).unwrap_err();
        assert!(err.contains("larger than"), "{err}");
        assert_eq!(recorded(&p).paths, ["kept"]);
    });
}

/// #1306: an entry recorded after the user was shown the list is not released
/// by the answer to that list.
#[test]
fn a_release_refuses_entries_the_user_did_not_see() {
    with_roots("deny-race", |home, _, _| {
        let p = repo(home, "p", Some(A));
        record_deny(&p, &deny(&["a"], &[]), &p).unwrap();
        let seen = load_trust_checked(&p).unwrap().unwrap();
        let reviewed = seen.recorded_deny();
        record_deny(&p, &deny(&["b"], &[]), &p).unwrap();

        let err = revoke_trust(&p, &reviewed).unwrap_err();
        assert!(
            err.contains("recorded for this repository meanwhile"),
            "{err}"
        );
        let err = save_trust(&p, &seen, &reviewed).unwrap_err();
        assert!(
            err.contains("recorded for this repository meanwhile"),
            "{err}"
        );
        assert_eq!(recorded(&p).paths, ["a", "b"]);

        revoke_trust(&p, &recorded(&p)).unwrap();
        assert!(recorded(&p).is_empty());
    });
}

/// #1306: the record follows the checkout when its origin changes, never as
/// an approval, and one release clears every copy.
#[test]
fn a_changed_origin_keeps_the_record() {
    with_roots("deny-origin", |home, legacy, _| {
        let p = repo(home, "p", Some(A));
        record_deny(&p, &deny(&["d"], &[]), &p).unwrap();
        assert!(common::git_ok(&p, &["remote", "set-url", "origin", B]));
        let found = RecordedDeny::load(&p).unwrap();
        assert!(found.bound_here && found.is_record);
        assert_eq!(recorded(&p).paths, ["d"]);

        record_deny(&p, &deny(&["e"], &[]), &p).unwrap();
        assert_eq!(recorded(&p).paths, ["d", "e"]);
        assert_eq!(entry_files(legacy).len(), 1, "the old entry is folded in");

        assert!(common::git_ok(&p, &["remote", "set-url", "origin", A]));
        revoke_trust(&p, &recorded(&p)).unwrap();
        assert!(recorded(&p).is_empty());
        assert!(entry_files(legacy).is_empty());
    });
}

/// #1306: an approval found under the old origin lends its `[deny]`, never
/// its keys, and keeps them for that origin.
#[test]
fn a_changed_origin_carries_no_approval() {
    with_roots("deny-origin-keys", |home, _, _| {
        let p = repo(home, "p", Some(A));
        record_deny(&p, &deny(&["d"], &[]), &p).unwrap();
        let mut approval = load_trust_checked(&p).unwrap().unwrap();
        approval.origin.clear();
        approval.accepted.keys = vec!["allow_localhost_any".into()];
        save_trust(&p, &approval, &ApprovedDeny::default()).unwrap();

        assert!(common::git_ok(&p, &["remote", "set-url", "origin", B]));
        let t = load_trust_checked(&p).unwrap().unwrap();
        assert!(t.is_deny_record() && t.accepted.keys.is_empty(), "{t:?}");
        assert_eq!(t.recorded_deny().paths, ["d"]);
        assert_eq!(load_trust(&p), None);

        revoke_trust(&p, &t.recorded_deny()).unwrap();
        assert!(recorded(&p).is_empty());
        assert!(common::git_ok(&p, &["remote", "set-url", "origin", A]));
        let back = load_trust(&p).expect("the approval for the old origin stays");
        assert_eq!(back.accepted.keys, ["allow_localhost_any"]);
    });
}

/// #1306: with a record of its own under another origin, a checkout may not
/// overwrite the entry another one holds for this origin.
#[test]
fn a_changed_origin_does_not_take_over_another_checkouts_entry() {
    with_roots("deny-takeover", |home, _, _| {
        let (p, q) = (repo(home, "p", Some(A)), repo(home, "q", Some(B)));
        record_deny(&p, &deny(&["p-dir"], &[]), &p).unwrap();
        record_deny(&q, &deny(&["q-dir"], &[]), &q).unwrap();
        assert!(common::git_ok(&p, &["remote", "set-url", "origin", B]));
        let mine = load_trust_checked(&p).unwrap().unwrap();
        assert_eq!(mine.recorded_deny().paths, ["p-dir"]);

        for err in [
            save_trust(&p, &mine, &mine.recorded_deny()).unwrap_err(),
            revoke_trust(&p, &mine.recorded_deny()).unwrap_err(),
        ] {
            assert!(err.contains("belongs to the checkout at"), "{err}");
        }
        let out = record_deny(&p, &deny(&["new"], &[]), &p).unwrap();
        assert_eq!(out.foreign.as_deref(), q.to_str());
        assert_eq!(recorded(&q).paths, ["q-dir"]);
    });
}

/// #1306: a second clone does not write to the first one's record.
#[test]
fn a_second_clone_leaves_the_record_alone() {
    with_roots("deny-clone", |home, _, _| {
        let (p, q) = (repo(home, "p", Some(A)), repo(home, "q", Some(A)));
        record_deny(&p, &deny(&["p-dir"], &[]), &p).unwrap();
        let out = record_deny(&q, &deny(&["q-dir"], &[]), &q).unwrap();
        assert_eq!(out.foreign.as_deref(), p.to_str());
        assert_eq!(recorded(&p).paths, ["p-dir"]);
        assert!(!RecordedDeny::load(&q).unwrap().bound_here);
    });
}

/// #1306: worktrees share the record, also without an origin, where each
/// checkout path names a file of its own.
#[test]
fn a_linked_worktree_shares_the_record() {
    with_roots("deny-worktree", |home, _, _| {
        for origin in [None, Some(A)] {
            let name = origin.map_or("plain", |_| "with-origin");
            let p = repo(home, name, origin);
            assert!(common::git_ok(
                &p,
                &["commit", "-q", "--allow-empty", "-m", "x"]
            ));
            let wt = home.join(format!("{name}-wt"));
            assert!(common::git_ok(
                &p,
                &["worktree", "add", "-q", "--detach", wt.to_str().unwrap()]
            ));
            record_deny(&p, &deny(&["d"], &[]), &p).unwrap();
            assert!(RecordedDeny::load(&wt).unwrap().bound_here, "{name}");
            assert_eq!(recorded(&wt).paths, ["d"], "{name}");
        }
    });
}

/// #1306: the record still applies at its path when `.git` there no longer
/// verifies as the repository it was made in, and can be released there.
#[test]
fn a_replaced_git_dir_keeps_the_record() {
    with_roots("deny-regit", |home, _, _| {
        let p = repo(home, "p", Some(A));
        record_deny(&p, &deny(&["d"], &[]), &p).unwrap();
        let elsewhere = home.join("elsewhere.git");
        std::fs::rename(p.join(".git"), &elsewhere).unwrap();
        std::fs::write(p.join(".git"), format!("gitdir: {}\n", elsewhere.display())).unwrap();
        assert!(RecordedDeny::load(&p).unwrap().bound_here);
        revoke_trust(&p, &recorded(&p)).unwrap();
        assert!(recorded(&p).is_empty());
    });
}

/// #1306: a record in the root cplt no longer writes to is read, added to and
/// released with the rest.
#[test]
fn a_record_is_kept_when_the_config_root_moves() {
    with_roots("deny-roots", |home, legacy, xdg| {
        let p = repo(home, "p", Some(A));
        record_deny(&p, &deny(&["d"], &[]), &p).unwrap();
        assert_eq!(entry_files(legacy).len(), 1);
        std::fs::create_dir_all(xdg).unwrap();
        std::fs::write(xdg.join("config.toml"), "").unwrap();
        assert_eq!(recorded(&p).paths, ["d"]);
        record_deny(&p, &deny(&["e"], &[]), &p).unwrap();
        assert_eq!(recorded(&p).paths, ["d", "e"]);
        revoke_trust(&p, &recorded(&p)).unwrap();
        assert!(recorded(&p).is_empty());
    });
}

/// #1306: a hardening variable already in a record is not cleared from it.
#[test]
fn a_recorded_hardening_variable_is_not_replayed() {
    with_roots("deny-replay", |home, legacy, _| {
        let p = repo(home, "p", Some(A));
        record_deny(&p, &deny(&[], &["MY_SECRET"]), &p).unwrap();
        let file = entry_files(legacy).pop().unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        let text = text.replace(
            "\"MY_SECRET\"",
            "\"MY_SECRET\", \"npm_config_ignore_scripts\"",
        );
        assert!(text.contains("npm_config_ignore_scripts"), "{text}");
        std::fs::write(&file, text).unwrap();
        let mut resolved = cplt::config::Config::default()
            .merge(cplt::config::CliFlags::default())
            .unwrap();
        RecordedDeny::load(&p).unwrap().apply(&mut resolved);
        assert_eq!(resolved.deny_env, ["MY_SECRET"]);
    });
}
