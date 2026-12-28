//! Reading files the sandboxed agent can write.
//!
//! cplt runs unsandboxed. A plain `read_to_string` on an agent-writable path
//! hangs forever on a planted FIFO, follows a planted symlink to read
//! somewhere else, and loads a planted multi-gigabyte file into memory. The
//! helpers here open with `O_NONBLOCK` (a FIFO opens at once), `O_NOFOLLOW`
//! (a symlink as the last component is refused), `O_CLOEXEC`, then `fstat` the
//! open descriptor and accept only a regular file.

use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Component, Path};

/// `Ok(None)` when `path` is a symlink or anything but a regular file; `Err`
/// for other open errors (`NotFound` included).
pub fn open_untrusted(path: &Path) -> io::Result<Option<File>> {
    open(path, libc::O_NOFOLLOW)
}

/// Read `path` as UTF-8 if it is a regular file (not a symlink) of at most
/// `limit` bytes. `Ok(None)` for a symlink, FIFO, device, directory or a
/// larger file.
pub fn read_untrusted(path: &Path, limit: u64) -> io::Result<Option<String>> {
    read(open_untrusted(path)?, limit)
}

/// Like [`read_untrusted`] but follows symlinks, for paths whose symlinks are
/// legitimate (a dotfile-managed `settings.json`). A FIFO or device behind the
/// link is still refused. Checking where `path` leads before calling this does
/// not confine it: use [`open_dir_beneath`] and [`read_untrusted_at`].
pub fn read_regular_following(path: &Path, limit: u64) -> io::Result<Option<String>> {
    read(open(path, 0)?, limit)
}

/// Like [`read_untrusted`] for `name` inside an already open `dir`, so a
/// link swapped in for the dir itself cannot redirect the read.
pub fn read_untrusted_at(
    dir: &File,
    name: impl AsRef<OsStr>,
    limit: u64,
) -> io::Result<Option<String>> {
    let file = match openat(dir.as_raw_fd(), name.as_ref(), 0) {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
        Err(e) => return Err(e),
    };
    let file = file.metadata()?.is_file().then_some(file);
    read(file, limit)
}

/// Open the directory `path`; a link as the last component is refused.
pub fn open_dir(path: &Path) -> io::Result<File> {
    openat(libc::AT_FDCWD, path.as_os_str(), libc::O_DIRECTORY)
}

/// Open the directory `relative` below `dir` one component at a time, so a
/// link anywhere on the way is refused instead of followed. `..` and absolute
/// paths are errors.
pub fn open_dir_beneath(dir: &File, relative: &Path) -> io::Result<File> {
    let mut at = dir.try_clone()?;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        at = openat(at.as_raw_fd(), name, libc::O_DIRECTORY)?;
    }
    Ok(at)
}

/// The `S_IFMT` type bits of `name` inside `dir`, of a link itself rather than
/// its target. Unlike opening, this works on a file the user cannot read.
pub fn file_type_at(dir: &File, name: &OsStr) -> io::Result<libc::mode_t> {
    let c = CString::new(name.as_bytes())?;
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: an open descriptor, a NUL-terminated name and room for one stat.
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            c.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatat succeeded, so it filled in `st`.
    Ok(unsafe { st.assume_init() }.st_mode & libc::S_IFMT)
}

fn openat(at: RawFd, name: &OsStr, extra: libc::c_int) -> io::Result<File> {
    let c = CString::new(name.as_bytes())?;
    // SAFETY: `at` is an open descriptor or AT_FDCWD and `c` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            at,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | extra,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new descriptor that we now own.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open(path: &Path, extra: libc::c_int) -> io::Result<Option<File>> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | extra)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(file.metadata()?.is_file().then_some(file))
}

fn read(file: Option<File>, limit: u64) -> io::Result<Option<String>> {
    let Some(file) = file else { return Ok(None) };
    if file.metadata()?.len() > limit {
        return Ok(None);
    }
    // One byte past the limit: a file that grew after the fstat is refused,
    // not silently truncated.
    let mut s = String::new();
    file.take(limit + 1).read_to_string(&mut s)?;
    Ok((s.len() as u64 <= limit).then_some(s))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// `mkfifo(path)`, for tests that plant a FIFO.
    pub(crate) fn mkfifo(path: &Path) {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "mkfifo");
    }

    /// Run `f` on a thread and fail if it takes over `limit`: a FIFO read hangs.
    pub(crate) fn bounded_within<T: Send + 'static>(
        limit: std::time::Duration,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(f()));
        rx.recv_timeout(limit).expect("hung on a planted FIFO")
    }

    /// Run `f` on a thread and fail if it takes over 10 s: a FIFO read hangs.
    pub(crate) fn bounded<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        bounded_within(std::time::Duration::from_secs(10), f)
    }

    /// Create a minimal `.git` directory whose `config` is a FIFO.
    pub(crate) fn plant_fifo_git_config(dir: &Path) {
        std::fs::create_dir_all(dir.join(".git/refs")).unwrap();
        std::fs::create_dir_all(dir.join(".git/objects")).unwrap();
        std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        mkfifo(&dir.join(".git/config"));
    }

    #[test]
    fn refuses_fifo_symlink_and_oversize() {
        let d = tempfile::tempdir().unwrap();
        let fifo = d.path().join("fifo");
        mkfifo(&fifo);
        let f = fifo.clone();
        assert!(bounded(move || read_untrusted(&f, 10).unwrap().is_none()));
        assert!(bounded(move || read_regular_following(&fifo, 10)
            .unwrap()
            .is_none()));

        let real = d.path().join("real");
        std::fs::write(&real, "hi").unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read_untrusted(&link, 10).unwrap().is_none());
        assert_eq!(
            read_regular_following(&link, 10).unwrap().as_deref(),
            Some("hi")
        );
        assert_eq!(read_untrusted(&real, 10).unwrap().as_deref(), Some("hi"));
        assert!(read_untrusted(&real, 1).unwrap().is_none());
        assert!(read_untrusted(&d.path().join("nope"), 1).is_err());
    }

    /// `detect` resolves the project directory, then opens it: a link swapped in
    /// between must not be followed.
    #[test]
    fn open_dir_refuses_a_link() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("real")).unwrap();
        std::os::unix::fs::symlink("real", d.path().join("link")).unwrap();
        assert!(open_dir(&d.path().join("real")).is_ok());
        assert!(open_dir(&d.path().join("link")).is_err());
    }

    /// The walk goes down only: no link, `..` or absolute path.
    #[test]
    fn open_dir_beneath_stays_beneath() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("a/b")).unwrap();
        std::os::unix::fs::symlink("a", d.path().join("link")).unwrap();
        let dir = open_dir(d.path()).unwrap();
        for ok in ["", "a", "a/b"] {
            assert!(open_dir_beneath(&dir, Path::new(ok)).is_ok(), "{ok:?}");
        }
        for refused in ["link", "link/b", "..", "a/..", "/"] {
            assert!(
                open_dir_beneath(&dir, Path::new(refused)).is_err(),
                "{refused:?}"
            );
        }
    }
}
