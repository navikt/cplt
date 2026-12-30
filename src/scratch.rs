//! Per-session scratch directory for TMPDIR redirect.
//!
//! Many tools (Go test, mise inline tasks, node-gyp) compile binaries to
//! `$TMPDIR` then execute them. The sandbox blocks exec from system temp dirs
//! to prevent write-then-exec attacks:
//! - macOS: `/private/tmp`, `/private/var/folders`
//! - Linux: `/tmp`, `/var/tmp`
//!
//! The scratch directory provides a controlled alternative: a per-session
//! directory with write+exec permissions, cleaned up automatically on exit.
//!
//! Location: `~/.cplt-scratch/{session-id}/`. A directory of its own in the
//! home dir, because no default grant makes it writable to a session; the
//! cache trees older versions used are.
//!
//! Each session gets a UUID subdirectory for isolation.

use crate::sandbox::validate_sbpl_path;
#[cfg(target_os = "macos")]
use crate::sandbox::{
    PLAYWRIGHT_SOCKET_DIR_PREFIX, PLAYWRIGHT_SOCKET_ROOT, validate_playwright_socket_dir,
};
use crate::ui;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Base directory for scratch dirs, relative to $HOME. Must stay outside every
/// tree a session can write by default: only the session's own subdirectory is
/// granted, so one session cannot change another's.
const SCRATCH_BASE: &str = ".cplt-scratch";

/// Where older versions put scratch dirs. Still cleaned up, and still treated
/// as writable to a session, because the cache grants cover it.
#[cfg(target_os = "macos")]
const LEGACY_SCRATCH_BASE: &str = "Library/Caches/cplt/tmp";
#[cfg(not(target_os = "macos"))]
const LEGACY_SCRATCH_BASE: &str = ".cache/cplt/tmp";

/// Maximum age for stale scratch dirs before garbage collection.
const STALE_AGE: Duration = Duration::from_hours(24);

/// cplt-owned, per-session copies of pnpm executables whose inode is linked
/// into pnpm's writable content-addressable store.
const PNPM_SHADOW_BASE: &str = ".cplt-pnpm-shadow";

/// A per-session scratch directory with write+exec permissions.
///
/// Implements `Drop` to ensure cleanup on all exit paths (RAII guard).
/// The directory is created under `$HOME/{SCRATCH_BASE}/{uuid}/`.
#[derive(Debug)]
pub struct ScratchDir {
    path: PathBuf,
    device: u64,
    inode: u64,
    /// Shared `flock` on [`SESSION_MARKER`] while the session runs, so
    /// [`ScratchDir::gc_stale`] can tell a live session from an orphan.
    _lock: Option<std::fs::File>,
}

/// Lock file marking a scratch dir whose session holds a lock while it runs.
/// Dirs without it (older cplt, or a failed lock) are left to the 24h sweep.
const SESSION_MARKER: &str = ".cplt-session";

/// gh token caches cplt writes into the scratch dir (see `sandbox_exec`).
const GH_TOKEN_FILES: [&str; 2] = [".gh-exec-token", ".gh-token"];
/// `take_cached_gh_token` renames `.gh-token` to this prefix plus pid and time.
const GH_TOKEN_CLAIMED_PREFIX: &str = ".gh-token.claimed.";

/// `sandbox_exec::write_token_file` writes `<name>.tmp.<pid>` before the rename;
/// a crash in between leaves that copy.
const GH_TOKEN_TMP_PREFIXES: [&str; 2] = [".gh-exec-token.tmp.", ".gh-token.tmp."];

/// The claimed-copy file name is agent-chosen, so escape it before it reaches
/// the user's terminal.
fn orphan_token_warning(file: &Path, e: &std::io::Error) -> String {
    format!(
        "Warning: cannot remove orphaned GitHub token {}: {e}",
        crate::audit::escape_path(&file.to_string_lossy())
    )
}

/// The fixed cache names plus any claimed or temp copy a killed guard or
/// launch left behind. `symlink_metadata` does not follow links, so only
/// regular files qualify.
fn gh_token_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = GH_TOKEN_FILES.iter().map(|f| dir.join(f)).collect();
    if let Ok(entries) = std::fs::read_dir(dir) {
        files.extend(entries.flatten().filter_map(|e| {
            let path = e.path();
            (e.file_name().to_str().is_some_and(|n| {
                n.starts_with(GH_TOKEN_CLAIMED_PREFIX)
                    || GH_TOKEN_TMP_PREFIXES.iter().any(|p| n.starts_with(p))
            }) && path.symlink_metadata().is_ok_and(|m| m.is_file()))
            .then_some(path)
        }));
    }
    files
}

/// A read-only executable copy of pnpm outside its writable store.
///
/// pnpm's standalone executable can be hardlinked into
/// `$PNPM_HOME/store/v*/links/**/pnpm` (pnpm 11 nests it 7 levels deep). The kernel then evaluates execution
/// against that writable store inode even when PATH names the global install.
/// Copying the file breaks the hardlink relationship. The sandbox grants this
/// unique directory read+execute, never write, and prepends it to PATH.
#[derive(Debug)]
pub struct PnpmShadowDir {
    path: PathBuf,
    device: u64,
    inode: u64,
    source_device: u64,
    source_inode: u64,
    store_device: u64,
    store_inode: u64,
    _lock: std::fs::File,
}

impl PnpmShadowDir {
    /// Copy `pnpm` when it shares an inode with a pnpm store hardlink, or is
    /// a launcher whose target lies in a pnpm home (#936).
    ///
    /// When `launch_dir` pins another exact pnpm version that is already in
    /// the store, shadow that binary instead (#890). pnpm 11 would otherwise
    /// switch by spawning it straight from the non-executable store.
    pub fn create_if_needed(
        home_dir: &Path,
        pnpm: &Path,
        launch_dir: &Path,
    ) -> Result<Option<Self>, String> {
        ensure_pnpm_package_manager_stores(home_dir, None)?;
        // pnpm 11 puts a `/bin/sh` launcher on PATH that execs the real
        // binary, a symlink into the store. Shadow the binary; `source`
        // stays the PATH entry so direct launches still map to the shadow.
        let pinned = pinned_pnpm_binary(home_dir, launch_dir)
            .and_then(|binary| pnpm_store_binary_source(home_dir, &binary).ok().flatten());
        let Some(source) =
            pinned.map_or_else(|| pnpm_shadow_source(home_dir, pnpm), |s| Ok(Some(s)))?
        else {
            return Ok(None);
        };
        use std::os::unix::fs::MetadataExt;
        let entry = std::fs::metadata(pnpm)
            .map_err(|e| format!("Cannot inspect pnpm executable {}: {e}", pnpm.display()))?;
        let store = source
            .file
            .metadata()
            .map_err(|e| format!("Cannot inspect pnpm store binary: {e}"))?;

        let base = home_dir.join(PNPM_SHADOW_BASE);
        match base.symlink_metadata() {
            Ok(_) => validate_dir_safety(&base, "pnpm shadow base")?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_secure_dir(&base, "pnpm shadow base")?;
            }
            Err(error) => {
                return Err(format!(
                    "Cannot inspect pnpm shadow base {}: {error}",
                    base.display()
                ));
            }
        }
        let canonical_home = std::fs::canonicalize(home_dir)
            .map_err(|e| format!("Cannot canonicalize home dir {}: {e}", home_dir.display()))?;
        let canonical_base = std::fs::canonicalize(&base).map_err(|e| {
            format!(
                "Cannot canonicalize pnpm shadow base {}: {e}",
                base.display()
            )
        })?;
        if canonical_base != canonical_home.join(PNPM_SHADOW_BASE) {
            return Err(format!(
                "pnpm shadow base resolved to {} but expected {}. An ancestor directory may be a symlink",
                canonical_base.display(),
                canonical_home.join(PNPM_SHADOW_BASE).display()
            ));
        }
        let base_identity = secure_dir_identity(&canonical_base, "pnpm shadow base")?;
        let base_file = lock_pnpm_shadow_base(&canonical_base, base_identity)?;
        gc_stale_pnpm_shadows(&canonical_base, &base_file);

        let session_dir = canonical_base.join(generate_session_id()?);
        create_secure_dir(&session_dir, "pnpm shadow dir")?;
        let identity = secure_dir_identity(&session_dir, "pnpm shadow dir")?;
        let shadow = session_dir.join("pnpm");
        if let Err(error) = place_pnpm_shadow(&canonical_base, &source.file, &shadow) {
            let _ = std::fs::remove_dir_all(&session_dir);
            return Err(error);
        }
        // @pnpm/exe 11 loads `dist/pnpm.mjs` next to its executable. Link it
        // read-only: Seatbelt and Landlock check exec on the resolved store
        // path, so nothing under it becomes executable.
        if let Some(dist) = source
            .path
            .parent()
            .map(|dir| dir.join("dist"))
            .filter(|dist| dist.is_dir())
            && let Err(error) = std::os::unix::fs::symlink(&dist, session_dir.join("dist"))
        {
            let _ = std::fs::remove_dir_all(&session_dir);
            return Err(format!("Cannot link pnpm dist into shadow: {error}"));
        }
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) =
            std::fs::set_permissions(&session_dir, std::fs::Permissions::from_mode(0o500))
        {
            let _ = std::fs::remove_dir_all(&session_dir);
            return Err(format!("Cannot make pnpm shadow read-only: {error}"));
        }
        let session_lock = match lock_pnpm_shadow_session(&session_dir, identity) {
            Ok(lock) => lock,
            Err(error) => {
                let _ =
                    std::fs::set_permissions(&session_dir, std::fs::Permissions::from_mode(0o700));
                let _ = std::fs::remove_dir_all(&session_dir);
                return Err(error);
            }
        };
        drop(base_file);

        Ok(Some(Self {
            path: session_dir,
            device: identity.0,
            inode: identity.1,
            source_device: entry.dev(),
            source_inode: entry.ino(),
            store_device: store.dev(),
            store_inode: store.ino(),
            _lock: session_lock,
        }))
    }

    /// Directory prepended to PATH and granted read+execute by the sandbox.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Copied pnpm executable used for direct `cplt exec -- pnpm` launches.
    pub fn binary(&self) -> PathBuf {
        self.path.join("pnpm")
    }

    /// The shadow to run for `cplt exec -- <requested>` resolved to `path`.
    ///
    /// A command named `pnpm` that resolves to the PATH entry, or any name
    /// (an alias such as `pn`) that resolves to the store binary the shadow
    /// copies. A multicall shim such as mise's serves `node` from the PATH
    /// entry's inode, so other names on that inode keep their own binary.
    pub fn binary_for(&self, requested: &str, path: &Path) -> Option<PathBuf> {
        use std::os::unix::fs::MetadataExt;

        let is_store = std::fs::metadata(path).is_ok_and(|metadata| {
            metadata.is_file()
                && metadata.dev() == self.store_device
                && metadata.ino() == self.store_inode
        });
        (is_store
            || Path::new(requested).file_name() == Some("pnpm".as_ref()) && self.shadows(path))
        .then(|| self.binary())
    }

    /// Whether `path` names the source inode copied into this shadow.
    pub fn shadows(&self, path: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;

        std::fs::metadata(path).is_ok_and(|metadata| {
            metadata.is_file()
                && metadata.dev() == self.source_device
                && metadata.ino() == self.source_inode
        })
    }
}

impl Drop for PnpmShadowDir {
    fn drop(&mut self) {
        remove_owned_dir(&self.path, self.device, self.inode, "pnpm shadow dir");
    }
}

/// Pre-create `package-manager-store` in each pnpm home the grant side
/// accepts. `project_dir` matters for a `PNPM_HOME` inside the project.
pub fn ensure_pnpm_package_manager_stores(
    home_dir: &Path,
    project_dir: Option<&Path>,
) -> Result<(), String> {
    let canonical_home = std::fs::canonicalize(home_dir)
        .map_err(|e| format!("Cannot canonicalize home dir {}: {e}", home_dir.display()))?;
    // The same roots as the grant side in main.rs: project plus system temp.
    let temp = crate::sandbox::env_tool_temp_roots(&canonical_home);
    let extra: Vec<&Path> = project_dir
        .into_iter()
        .chain(temp.iter().map(PathBuf::as_path))
        .collect();
    for root in pnpm_home_roots(home_dir) {
        if !root.is_dir() {
            continue;
        }
        let canonical_root = std::fs::canonicalize(&root)
            .map_err(|e| format!("Cannot resolve pnpm home {}: {e}", root.display()))?;
        // A `PNPM_HOME` the env-tool-dir rule refuses gets no grant, so
        // nothing is created under it either (#1067).
        let from_env = std::env::var_os("PNPM_HOME").is_some_and(|v| {
            let v = PathBuf::from(v);
            root == if v.is_absolute() { v } else { home_dir.join(v) }
        });
        let default =
            root == home_dir.join("Library/pnpm") || root == home_dir.join(".local/share/pnpm");
        if from_env
            && !default
            && (!crate::sandbox::env_tool_dir_allowed(
                "PNPM_HOME",
                &canonical_root,
                &canonical_home,
                true,
                &extra,
            ) || crate::sandbox::env_tool_path_protected(&canonical_home, &canonical_root)
                .is_some())
        {
            continue;
        }
        if let Ok(relative) = root.strip_prefix(home_dir) {
            let expected = canonical_home.join(relative);
            if canonical_root != expected {
                return Err(format!(
                    "pnpm home {} resolves through a symlink to {}",
                    root.display(),
                    canonical_root.display()
                ));
            }
        }
        let store = canonical_root.join("package-manager-store");
        let metadata = match store.symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::create_dir(&store) {
                    Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                        return Err(format!(
                            "Cannot create pnpm package-manager-store {}: {e}",
                            store.display()
                        ));
                    }
                    // Inspected again: another launch may have made it first.
                    _ => store.symlink_metadata(),
                }
            }
            inspected => inspected,
        };
        match metadata {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(format!(
                    "pnpm package-manager-store {} must be a real directory",
                    store.display()
                ));
            }
            Err(error) => {
                return Err(format!(
                    "Cannot inspect pnpm package-manager-store {}: {error}",
                    store.display()
                ));
            }
        }
    }
    Ok(())
}

/// Cached shadow copies, one per source identity, under the shadow base.
/// Sessions get their own name for the copy, so dropping one session never
/// removes a copy another session runs.
const PNPM_SHADOW_CACHE: &str = "cache";

/// Identity of the store binary a cached copy was made from. The store is
/// agent-writable and `utimes` can reset mtime, but every write moves ctime,
/// which the agent cannot set, so a changed binary never matches an old key.
fn pnpm_shadow_cache_key(meta: &std::fs::Metadata) -> String {
    use std::os::unix::fs::MetadataExt;
    format!(
        "{}-{}-{}-{}.{}-{}.{}",
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec()
    )
}

/// Put a read-only copy of `source` at `destination`, reusing the cached copy
/// for the same source identity. Runs under the shadow base lock.
///
/// The cache entry is a plain copy of the store binary, never a clone: a clone
/// would inherit the agent-set BSD flags, xattrs and mtime of the store file.
/// It is written under a temp name, fsynced, renamed into place, and the cache
/// dir fsynced, so a crash never publishes a torn file under the key. It is
/// reused only while it is a plain 0500 file of ours with the source's size.
fn place_pnpm_shadow(
    base: &Path,
    source: &std::fs::File,
    destination: &Path,
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let meta = source
        .metadata()
        .map_err(|e| format!("Cannot inspect pnpm store binary: {e}"))?;
    if !pnpm_shadow_cache_is_protected() {
        return copy_executable(source, destination);
    }
    let key = pnpm_shadow_cache_key(&meta);
    let cache_dir = base.join(PNPM_SHADOW_CACHE);
    match cache_dir.symlink_metadata() {
        Ok(_) => validate_dir_safety(&cache_dir, "pnpm shadow cache")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_secure_dir(&cache_dir, "pnpm shadow cache")?;
        }
        Err(error) => {
            return Err(format!(
                "Cannot inspect pnpm shadow cache {}: {error}",
                cache_dir.display()
            ));
        }
    }
    gc_pnpm_shadow_cache(&cache_dir, &key);
    let cached = cache_dir.join(&key);
    let reusable = |file: &std::fs::File| {
        file.metadata().is_ok_and(|m| {
            m.is_file()
                && m.len() == meta.len()
                && m.uid() == unsafe { libc::getuid() }
                && m.mode() & 0o7777 == 0o500
        })
    };
    let cached_file = match open_no_symlinks(&cached) {
        Ok(file) if reusable(&file) => file,
        _ => {
            // A torn, foreign or planted entry is replaced, never trusted.
            // `remove_file` unlinks a symlink itself, not its target.
            let _ = std::fs::remove_file(&cached);
            let tmp = cache_dir.join(format!("{key}.tmp.{}", std::process::id()));
            let _ = std::fs::remove_file(&tmp);
            let written = copy_executable(source, &tmp)
                .and_then(|()| open_no_symlinks(&tmp).map_err(|e| e.to_string()));
            let file = match written {
                Ok(file) => file,
                Err(error) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(error);
                }
            };
            #[cfg(test)]
            if let Some(path) = CHANGE_SOURCE_AFTER_COPY.with(std::cell::RefCell::take) {
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
                f.write_all(b"grown").unwrap();
            }
            // The store changed during the copy, size included: the copy
            // serves this session only and is never cached under the key.
            let changed = source
                .metadata()
                .map_or(true, |now| pnpm_shadow_cache_key(&now) != key);
            if changed {
                let placed = clone_or_copy_executable(&file, destination).map(drop);
                let _ = std::fs::remove_file(&tmp);
                return placed;
            }
            let published = if reusable(&file) {
                sync_pnpm_shadow(&file, &tmp)
            } else {
                Err("pnpm shadow copy is incomplete".to_owned())
            }
            .and_then(|()| {
                std::fs::rename(&tmp, &cached)
                    .map_err(|e| format!("Cannot store pnpm shadow copy {}: {e}", cached.display()))
            });
            if let Err(error) = published {
                let _ = std::fs::remove_file(&tmp);
                return Err(error);
            }
            // The entry is complete and synced; a lost rename only costs a
            // fresh copy next launch.
            if let Err(error) = std::fs::File::open(&cache_dir)
                .map_err(|e| e.to_string())
                .and_then(|dir| sync_pnpm_shadow(&dir, &cache_dir))
            {
                eprintln!("Warning: cannot sync pnpm shadow cache: {error}");
            }
            file
        }
    };
    // Every session gets its own inode. A shared one would let one session
    // chmod, utimes or (before Landlock ABI v3) truncate it under the others,
    // and Seatbelt could resolve it to the cache path, which has no exec grant.
    clone_or_copy_executable(&cached_file, destination).map(drop)
}

/// Whether the sandbox stops the agent from rewriting a cache entry in place.
/// Landlock never mediates chmod, and truncate only from ABI v3, so below v3
/// an agent could chmod the predictable entry, truncate and re-extend it, and
/// restore 0500 for later sessions to reuse. There every session copies
/// afresh. An unknown ABI counts as unprotected. bubblewrap is not relied on.
fn pnpm_shadow_cache_is_protected() -> bool {
    // Test seam: the ABI to assume, 0 meaning unknown.
    #[cfg(test)]
    if let Some(abi) = LANDLOCK_ABI.with(std::cell::Cell::get) {
        return abi >= 3;
    }
    #[cfg(target_os = "linux")]
    return crate::sandbox::available_abi_version().is_some_and(|v| v >= 3);
    #[cfg(not(target_os = "linux"))]
    true
}

/// Drop cached copies for other source identities once they are a day old.
/// Sessions hold their own clone or copy, so removing a cache entry never touches a running session.
fn gc_pnpm_shadow_cache(cache_dir: &Path, keep: &str) {
    let Ok(entries) = std::fs::read_dir(cache_dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        if entry.file_name().to_str() == Some(keep) {
            continue;
        }
        let stale = entry
            .path()
            .symlink_metadata()
            .ok()
            .filter(|m| !m.is_dir())
            .and_then(|m| m.modified().ok())
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > STALE_AGE);
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn sync_pnpm_shadow(file: &std::fs::File, path: &Path) -> Result<(), String> {
    #[cfg(test)]
    SYNCS.with(|n| n.set(n.get() + 1));
    file.sync_all()
        .map_err(|e| format!("Cannot sync pnpm shadow {}: {e}", path.display()))
}

#[cfg(test)]
thread_local! {
    static SYNCS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static CLONE_ERRNO: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
    static LANDLOCK_ABI: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    static CHANGE_SOURCE_AFTER_COPY: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Clone `source` (a cplt-owned cache entry, never the store) to a new 0500
/// file at `destination` where the filesystem can (APFS, Btrfs, XFS), else
/// copy it. Returns whether it cloned.
fn clone_or_copy_executable(source: &std::fs::File, destination: &Path) -> Result<bool, String> {
    let cloned = clone_or_fill(source, destination)?;
    // One chmod for every path: clone, reflink and copy alike.
    set_executable_mode(destination).map(|()| cloned)
}

fn clone_or_fill(source: &std::fs::File, destination: &Path) -> Result<bool, String> {
    use std::os::fd::AsRawFd;

    // Test seam: an errno the clone call reports instead of running.
    #[cfg(test)]
    let forced = CLONE_ERRNO.with(std::cell::Cell::get);
    #[cfg(not(test))]
    let forced = 0;
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let c_dest = std::ffi::CString::new(destination.as_os_str().as_bytes())
            .map_err(|e| format!("Invalid pnpm shadow path: {e}"))?;
        // SAFETY: `source` owns a valid descriptor and `c_dest` is
        // NUL-terminated. fclonefileat never overwrites an existing file.
        if forced == 0
            && unsafe { libc::fclonefileat(source.as_raw_fd(), libc::AT_FDCWD, c_dest.as_ptr(), 0) }
                == 0
        {
            return Ok(true);
        }
    }
    let destination_file = create_executable(destination)?;
    #[cfg(target_os = "linux")]
    {
        // SAFETY: both descriptors are valid for the call.
        let cloned = forced == 0
            && unsafe {
                libc::ioctl(
                    destination_file.as_raw_fd(),
                    libc::FICLONE,
                    source.as_raw_fd(),
                )
            } == 0;
        if cloned {
            return Ok(true);
        }
        let errno = if forced != 0 {
            forced
        } else {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        };
        // Only "this filesystem cannot reflink" falls back to a copy; any
        // other failure is real and must not be papered over.
        if ![libc::EOPNOTSUPP, libc::EXDEV, libc::EINVAL].contains(&errno) {
            drop(destination_file);
            let _ = std::fs::remove_file(destination);
            return Err(format!(
                "Cannot clone pnpm shadow {}: {}",
                destination.display(),
                std::io::Error::from_raw_os_error(errno)
            ));
        }
    }
    fill_executable(source, destination_file).map(|()| false)
}

/// Copy `source` byte for byte to a new 0500 file: a fresh inode with no
/// inherited flags, xattrs or timestamps.
fn copy_executable(source: &std::fs::File, destination: &Path) -> Result<(), String> {
    fill_executable(source, create_executable(destination)?)?;
    set_executable_mode(destination)
}

fn create_executable(destination: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o500)
        .open(destination)
        .map_err(|e| format!("Cannot create pnpm shadow {}: {e}", destination.display()))
}

fn fill_executable(
    source: &std::fs::File,
    mut destination_file: std::fs::File,
) -> Result<(), String> {
    use std::io::Seek;
    let mut source = source;
    source
        .seek(std::io::SeekFrom::Start(0))
        .and_then(|_| std::io::copy(&mut source, &mut destination_file))
        .map(drop)
        .map_err(|e| format!("Cannot copy pnpm executable into shadow: {e}"))
}

/// Exactly 0500 whatever the umask: `create_new(..).mode(0o500)` is masked,
/// and an exec bit the umask strips leaves a shadow nobody can run.
fn set_executable_mode(destination: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(destination, std::fs::Permissions::from_mode(0o500)).map_err(|e| {
        let _ = std::fs::remove_file(destination);
        format!("Cannot set pnpm shadow permissions: {e}")
    })
}

/// The store binary pnpm runs from, opened once so the shadow copies exactly
/// what was checked.
pub struct PnpmShadowSource {
    /// Symlink-free path the file was opened at.
    pub path: PathBuf,
    file: std::fs::File,
}

/// The binary pnpm must run from a read-only shadow, or `None` if it runs
/// from its own inode. Follows a pnpm 11 cmd-shim launcher to the binary it
/// execs. The binary can live in the sandbox-writable store, so it is opened
/// without following a symlink in any component, checked on that fd, and
/// refused unless it is a Mach-O or ELF executable.
pub fn pnpm_shadow_source(
    home_dir: &Path,
    pnpm: &Path,
) -> Result<Option<PnpmShadowSource>, String> {
    let Some(binary) = pnpm_cmd_shim_target(home_dir, pnpm) else {
        return pnpm_store_binary_source(home_dir, pnpm);
    };
    // The shim target is already confined to a pnpm home, which the sandbox
    // keeps read-only and non-executable outside `package-manager-store/`.
    // pnpm can install it as a plain file with no store alias, under
    // `global/v11/<hash>/...` (#936), so shadow it like a store binary.
    let roots: Vec<PathBuf> = pnpm_home_roots(home_dir)
        .into_iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect();
    pnpm_shadow_source_in(&binary, &roots, true)
}

/// [`pnpm_shadow_source`] for a path already known to be the binary, so no
/// shim probe runs on it.
fn pnpm_store_binary_source(
    home_dir: &Path,
    binary: &Path,
) -> Result<Option<PnpmShadowSource>, String> {
    let roots: Vec<PathBuf> = pnpm_home_roots(home_dir)
        .into_iter()
        .filter_map(|root| std::fs::canonicalize(root.join("store")).ok())
        .collect();
    pnpm_shadow_source_in(binary, &roots, false)
}

/// With `in_pnpm_home`, `roots` are canonical pnpm homes and the opened path
/// only has to lie inside one, not alias the store (a cmd-shim target).
/// Containment is checked on the path opened with no symlink in any
/// component, so a link swapped into the writable store after the shim
/// check cannot steer the copy outside the roots. Every other check runs.
fn pnpm_shadow_source_in(
    binary: &Path,
    roots: &[PathBuf],
    in_pnpm_home: bool,
) -> Result<Option<PnpmShadowSource>, String> {
    use std::os::unix::fs::FileExt;

    let path = std::fs::canonicalize(binary)
        .map_err(|e| format!("Cannot resolve pnpm executable {}: {e}", binary.display()))?;
    let file = open_no_symlinks(&path)
        .map_err(|e| format!("Cannot open pnpm executable {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Cannot inspect pnpm executable {}: {e}", path.display()))?;
    let contained = if in_pnpm_home {
        roots.iter().any(|root| path.starts_with(root))
    } else {
        pnpm_has_store_alias_in(&path, &meta, roots)
    };
    if !meta.is_file() || !contained {
        return Ok(None);
    }
    let mut magic = [0u8; 4];
    let read = file
        .read_at(&mut magic, 0)
        .map_err(|e| format!("Cannot read pnpm executable {}: {e}", path.display()))?;
    const BINARY_MAGIC: [[u8; 4]; 6] = [
        *b"\x7fELF",
        [0xcf, 0xfa, 0xed, 0xfe],
        [0xce, 0xfa, 0xed, 0xfe],
        [0xfe, 0xed, 0xfa, 0xcf],
        [0xfe, 0xed, 0xfa, 0xce],
        [0xca, 0xfe, 0xba, 0xbe],
    ];
    // Never copy anything else out of the store: a script such as the
    // `pnpm.mjs` the JS package's launcher hands to node needs no shadow,
    // and a planted link to a secret must not land in one.
    if read < magic.len() || !BINARY_MAGIC.contains(&magic) {
        return Ok(None);
    }
    Ok(Some(PnpmShadowSource { path, file }))
}

/// Open read-only, failing on a symlink in any path component.
/// `O_NONBLOCK` so a FIFO swapped in by the sandbox opens at once and fails
/// the caller's regular-file check instead of hanging.
fn open_no_symlinks(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(target_os = "linux")]
    {
        crate::sandbox::openat2_no_symlinks(
            libc::AT_FDCWD,
            path,
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0,
        )
        .map(std::fs::File::from)
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK)
            .open(path)
    }
}

/// Write a file cplt itself puts in the session scratch dir, replacing what is
/// there. `path` must be canonical.
///
/// The writer is the unsandboxed parent and the directory is writable to a
/// session, so no link is followed: the parent directory is opened with links
/// refused in every component, and the content goes to a new file that is
/// renamed over the name.
pub(crate) fn write_session_file(path: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidInput);
    let (parent, name) = path.parent().zip(path.file_name()).ok_or_else(invalid)?;
    // By component, not openat2: a container's seccomp filter may refuse that.
    #[cfg(target_os = "linux")]
    let dir = crate::sandbox::landlock_mod::open_no_symlinks_walk(parent)?;
    #[cfg(not(target_os = "linux"))]
    let dir = open_no_symlinks(parent)?;

    let mut tmp = name.as_bytes().to_vec();
    tmp.extend_from_slice(format!(".tmp.{}", std::process::id()).as_bytes());
    let tmp = std::ffi::CString::new(tmp).map_err(|_| invalid())?;
    let name = std::ffi::CString::new(name.as_bytes()).map_err(|_| invalid())?;
    // SAFETY: `dir` is an open descriptor and `tmp` a NUL-terminated name.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor this File now owns.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let res = file
        .write_all(content)
        .and_then(|()| file.set_permissions(std::fs::Permissions::from_mode(mode)))
        .and_then(|()| {
            // SAFETY: as above; both names are relative to `dir`.
            match unsafe {
                libc::renameat(
                    dir.as_raw_fd(),
                    tmp.as_ptr(),
                    dir.as_raw_fd(),
                    name.as_ptr(),
                )
            } {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    if res.is_err() {
        // SAFETY: as above.
        unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
    }
    res
}

/// A temp dir named by its real path, as [`write_session_file`] needs. The
/// macOS temp dir is reached through a link.
#[cfg(test)]
pub(crate) fn canonical_tempdir() -> tempfile::TempDir {
    let root = std::fs::canonicalize(tempfile::env::temp_dir()).unwrap();
    tempfile::tempdir_in(root).unwrap()
}

/// The store binary of the exact pnpm version pinned by the nearest
/// `package.json` with a `packageManager` field, if pnpm already put it in
/// the store. pnpm 11 switches to that binary in place, from
/// `store/v*/links/@pnpm/exe/<version>/<hash>/node_modules/@pnpm/exe/pnpm`.
pub fn pinned_pnpm_binary(home_dir: &Path, launch_dir: &Path) -> Option<PathBuf> {
    let pin = launch_dir.ancestors().find_map(|dir| {
        // Read before the sandbox exists: refuse a FIFO or device and cap
        // the size, so a planted `package.json` cannot hang every launch.
        let manifest =
            crate::untrusted::read_regular_following(&dir.join("package.json"), 1 << 20).ok()??;
        let manifest: serde_json::Value = serde_json::from_str(&manifest).ok()?;
        Some(manifest.get("packageManager")?.as_str()?.to_owned())
    })?;
    let version = pin.strip_prefix("pnpm@")?.split('+').next()?;
    // An exact version is one path component, never `..` or a separator.
    if !version.starts_with(|c: char| c.is_ascii_digit())
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return None;
    }
    for root in pnpm_home_roots(home_dir) {
        let Ok(stores) = std::fs::read_dir(root.join("store")) else {
            continue;
        };
        for store in stores.flatten() {
            let Ok(hashes) = std::fs::read_dir(store.path().join("links/@pnpm/exe").join(version))
            else {
                continue;
            };
            let mut hashes: Vec<PathBuf> = hashes.flatten().map(|hash| hash.path()).collect();
            hashes.sort();
            if let Some(binary) = hashes
                .into_iter()
                .map(|hash| hash.join("node_modules/@pnpm/exe/pnpm"))
                .find(|binary| binary.is_file())
            {
                return Some(binary);
            }
        }
    }
    None
}

/// The binary a pnpm cmd-shim launcher execs, when it lies in a pnpm home.
///
/// pnpm writes `$PNPM_HOME/bin/pnpm` as a small `/bin/sh` script ending in
/// `# cmd-shim-target=<path>`, absolute or relative to the shim. Anything
/// else returns `None`.
pub fn pnpm_cmd_shim_target(home_dir: &Path, pnpm: &Path) -> Option<PathBuf> {
    let roots: Vec<PathBuf> = pnpm_home_roots(home_dir)
        .into_iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect();
    pnpm_cmd_shim_target_in(pnpm, &roots)
}

pub const PNPM_SHIM_LIMIT: u64 = 16 * 1024;

pub fn oversized_pnpm_shim(path: &Path) -> Option<u64> {
    use std::io::Read;

    let mut file = crate::untrusted::open_untrusted(path).ok()??;
    let size = file.metadata().ok()?.len();
    if size <= PNPM_SHIM_LIMIT {
        return None;
    }
    let mut prefix = [0; 9];
    file.read_exact(&mut prefix).ok()?;
    (&prefix == b"#!/bin/sh").then_some(size)
}

fn pnpm_cmd_shim_target_in(pnpm: &Path, roots: &[PathBuf]) -> Option<PathBuf> {
    // The agent can swap a FIFO in for the shim; this read is unsandboxed.
    // Generated NODE_PATH entries can push the trailing target marker past 4 KiB.
    let script = crate::untrusted::read_regular_following(pnpm, PNPM_SHIM_LIMIT).ok()??;
    if !script.starts_with("#!/bin/sh") {
        return None;
    }
    let target = script
        .lines()
        .find_map(|line| line.strip_prefix("# cmd-shim-target="))
        .map(PathBuf::from)?;
    // A shim inside a relocatable root, such as the default PNPM_HOME, names
    // its target relative to the shim's real directory (#936).
    let shim_dir = std::fs::canonicalize(pnpm).ok()?.parent()?.to_path_buf();
    let target = std::fs::canonicalize(shim_dir.join(target)).ok()?;
    (target.is_file() && roots.iter().any(|root| target.starts_with(root))).then_some(target)
}

fn pnpm_has_store_alias_in(pnpm: &Path, source: &std::fs::Metadata, roots: &[PathBuf]) -> bool {
    use std::os::unix::fs::MetadataExt;

    for root in roots {
        if pnpm.starts_with(root) {
            return true;
        }
        if source.nlink() < 2 {
            continue;
        }
        let Ok(versions) = std::fs::read_dir(root) else {
            continue;
        };
        for version in versions.flatten() {
            let name = version.file_name();
            if !name.to_string_lossy().starts_with('v') {
                continue;
            }
            if store_links_contain_inode(&version.path().join("links"), 0, source) {
                return true;
            }
        }
    }
    false
}

/// Directory levels below `links/` to search. pnpm 11 nests the binary at
/// `links/@pnpm/exe/<version>/<hash>/node_modules/@pnpm/exe/pnpm` (7 levels).
const PNPM_LINKS_MAX_DEPTH: usize = 8;

/// Bounded walk for a regular file named `pnpm` sharing `source`'s inode.
/// Symlinks are never followed: `DirEntry::file_type` does not resolve them.
fn store_links_contain_inode(dir: &Path, depth: usize, source: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;

    if depth > PNPM_LINKS_MAX_DEPTH {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            if store_links_contain_inode(&entry.path(), depth + 1, source) {
                return true;
            }
        } else if file_type.is_file()
            && entry.file_name() == "pnpm"
            && entry
                .metadata()
                .is_ok_and(|m| m.dev() == source.dev() && m.ino() == source.ino())
        {
            return true;
        }
    }
    false
}

fn lock_pnpm_shadow_base(
    base: &Path,
    expected_identity: (u64, u64),
) -> Result<std::fs::File, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let base_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(base)
        .map_err(|error| format!("Cannot open pnpm shadow base {}: {error}", base.display()))?;
    let metadata = base_file.metadata().map_err(|error| {
        format!(
            "Cannot inspect pnpm shadow base {}: {error}",
            base.display()
        )
    })?;
    if (metadata.dev(), metadata.ino()) != expected_identity {
        return Err(format!(
            "pnpm shadow base {} changed while it was being opened",
            base.display()
        ));
    }
    // SAFETY: `base_file` owns a valid descriptor. The advisory lock is
    // released automatically when the file is dropped.
    while unsafe { libc::flock(base_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = std::io::Error::last_os_error();
        // A blocking flock restarts after a caught signal, so a stop would not end it.
        if error.kind() != std::io::ErrorKind::WouldBlock {
            return Err(format!(
                "Cannot lock pnpm shadow base {}: {error}",
                base.display()
            ));
        }
        crate::supervisor::checkpoint().map_err(|e| e.to_string())?;
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(base_file)
}

fn lock_pnpm_shadow_session(
    path: &Path,
    expected_identity: (u64, u64),
) -> Result<std::fs::File, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let session = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("Cannot open pnpm shadow {}: {error}", path.display()))?;
    let metadata = session
        .metadata()
        .map_err(|error| format!("Cannot inspect pnpm shadow {}: {error}", path.display()))?;
    if (metadata.dev(), metadata.ino()) != expected_identity {
        return Err(format!(
            "pnpm shadow {} changed while it was being opened",
            path.display()
        ));
    }
    // SAFETY: `session` owns a valid descriptor. Keeping this shared lock for
    // the guard's lifetime prevents garbage collection of a live shadow.
    if unsafe { libc::flock(session.as_raw_fd(), libc::LOCK_SH) } != 0 {
        return Err(format!(
            "Cannot lock pnpm shadow {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(session)
}

/// Remove stale pnpm shadows even when the current pnpm does not need one.
pub fn cleanup_stale_pnpm_shadows(home_dir: &Path) -> Result<(), String> {
    let base = home_dir.join(PNPM_SHADOW_BASE);
    match base.symlink_metadata() {
        Ok(_) => validate_dir_safety(&base, "pnpm shadow base")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "Cannot inspect pnpm shadow base {}: {error}",
                base.display()
            ));
        }
    }
    let canonical_home = std::fs::canonicalize(home_dir)
        .map_err(|e| format!("Cannot canonicalize home dir {}: {e}", home_dir.display()))?;
    let canonical_base = std::fs::canonicalize(&base).map_err(|e| {
        format!(
            "Cannot canonicalize pnpm shadow base {}: {e}",
            base.display()
        )
    })?;
    if canonical_base != canonical_home.join(PNPM_SHADOW_BASE) {
        return Err(format!(
            "pnpm shadow base resolved to {} but expected {}. An ancestor directory may be a symlink",
            canonical_base.display(),
            canonical_home.join(PNPM_SHADOW_BASE).display()
        ));
    }
    let identity = secure_dir_identity(&canonical_base, "pnpm shadow base")?;
    let base_file = lock_pnpm_shadow_base(&canonical_base, identity)?;
    gc_stale_pnpm_shadows(&canonical_base, &base_file);
    Ok(())
}

fn gc_stale_pnpm_shadows(base: &Path, base_file: &std::fs::File) {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    let now = SystemTime::now();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_session_id(name_str) {
            continue;
        }
        let Ok(c_name) = std::ffi::CString::new(name.as_bytes()) else {
            continue;
        };
        // SAFETY: `base_file` remains open for the call, `c_name` is
        // NUL-terminated, and openat returns a new owned descriptor on success.
        let child_fd = unsafe {
            libc::openat(
                base_file.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if child_fd < 0 {
            continue;
        }
        // SAFETY: `child_fd` was returned by openat and ownership transfers to File.
        let child = unsafe { std::fs::File::from_raw_fd(child_fd) };
        // SAFETY: `child` owns a valid descriptor. A live shadow keeps a
        // shared lock, so cleanup skips it even after the stale-age threshold.
        if unsafe { libc::flock(child.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            continue;
        }
        let Ok(metadata) = child.metadata() else {
            continue;
        };
        if metadata.uid() != unsafe { libc::getuid() } {
            continue;
        }
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age <= STALE_AGE {
            continue;
        }
        if child
            .set_permissions(std::fs::Permissions::from_mode(0o700))
            .is_err()
        {
            continue;
        }

        // SAFETY: both descriptors and C strings are valid for the calls. All
        // operations are anchored to the validated directory descriptors, so
        // replacing the base pathname cannot redirect cleanup elsewhere.
        // `dist` is a symlink; unlinkat removes the link, not its target.
        for entry in [c"pnpm", c"dist"] {
            unsafe {
                libc::unlinkat(child.as_raw_fd(), entry.as_ptr(), 0);
            }
        }
        // SAFETY: same as above; AT_REMOVEDIR removes only the opened base's
        // immediate UUID-named child and fails if unexpected entries remain.
        let removed =
            unsafe { libc::unlinkat(base_file.as_raw_fd(), c_name.as_ptr(), libc::AT_REMOVEDIR) };
        if removed != 0 {
            ui::warn("Warning: cannot remove a stale pnpm shadow");
        }
    }
}

/// pnpm data roots that can contain executable shims and writable stores.
pub fn pnpm_home_roots(home_dir: &Path) -> Vec<PathBuf> {
    let mut roots = vec![
        home_dir.join("Library/pnpm"),
        home_dir.join(".local/share/pnpm"),
    ];
    if let Some(xdg_data_home) = std::env::var_os("XDG_DATA_HOME").filter(|value| !value.is_empty())
    {
        let xdg_data_home = PathBuf::from(xdg_data_home);
        roots.push(if xdg_data_home.is_absolute() {
            xdg_data_home.join("pnpm")
        } else {
            home_dir.join(xdg_data_home).join("pnpm")
        });
    }
    if let Some(pnpm_home) = std::env::var_os("PNPM_HOME").filter(|value| !value.is_empty()) {
        let pnpm_home = PathBuf::from(pnpm_home);
        roots.push(if pnpm_home.is_absolute() {
            pnpm_home
        } else {
            home_dir.join(pnpm_home)
        });
    }
    roots.sort();
    roots.dedup();
    roots
}

/// [`pnpm_home_roots`] for `home_dir` and for the literal `env_home`.
///
/// `home_dir` is canonical, but `pnpm setup` writes `PNPM_HOME` with the
/// `$HOME` it saw, and its rc block compares PATH entries as strings. When
/// `$HOME` is a symlink only the literal spelling matches.
pub fn pnpm_path_roots(home_dir: &Path, env_home: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = pnpm_home_roots(home_dir);
    if let Some(home) = env_home.filter(|h| h.is_absolute() && *h != home_dir) {
        roots.extend(pnpm_home_roots(home));
    }
    roots.sort();
    roots.dedup();
    roots
}

/// Whether the launch dir pins a pnpm already in the store, which cplt
/// shadows instead of whatever pnpm is on PATH (#890).
pub fn pinned_pnpm_shadow_applies(home_dir: &Path, launch_dir: &Path) -> bool {
    pinned_pnpm_binary(home_dir, launch_dir)
        .is_some_and(|binary| matches!(pnpm_store_binary_source(home_dir, &binary), Ok(Some(_))))
}

/// Whether a pnpm executable needs an exact file-level execute grant.
pub fn pnpm_needs_exec_grant(home_dir: &Path, pnpm: &Path) -> bool {
    let roots: Vec<PathBuf> = pnpm_home_roots(home_dir)
        .into_iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect();
    pnpm_exec_grant_allowed(pnpm, &roots)
}

fn pnpm_exec_grant_allowed(pnpm: &Path, roots: &[PathBuf]) -> bool {
    if roots.iter().any(|root| {
        pnpm.starts_with(root.join("store")) || pnpm.starts_with(root.join("package-manager-store"))
    }) {
        return false;
    }
    roots.iter().any(|root| pnpm.starts_with(root))
}

/// Existing PATH executables inside pnpm homes that can be granted exactly.
///
/// Directory-wide execution would also cover the writable content store.
/// Hardlinked files and targets inside either writable store are excluded.
pub fn pnpm_path_executables(home_dir: &Path) -> Vec<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    pnpm_path_executables_in(home_dir, &path)
}

fn pnpm_path_executables_in(home_dir: &Path, path: &std::ffi::OsStr) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt;

    let roots: Vec<PathBuf> = pnpm_home_roots(home_dir)
        .into_iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect();
    let mut executables = Vec::new();

    for dir in std::env::split_paths(path) {
        let Ok(dir) = std::fs::canonicalize(dir) else {
            continue;
        };
        if !roots.iter().any(|root| dir.starts_with(root)) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let candidate = entry.path();
            if !crate::git::is_executable_file(&candidate) {
                continue;
            }
            let Ok(candidate) = std::fs::canonicalize(candidate) else {
                continue;
            };
            if !pnpm_exec_grant_allowed(&candidate, &roots) {
                continue;
            }
            let Ok(metadata) = std::fs::metadata(&candidate) else {
                continue;
            };
            if metadata.nlink() == 1 && !executables.contains(&candidate) {
                executables.push(candidate);
            }
        }
    }
    executables
}

impl ScratchDir {
    /// Create a new per-session scratch directory.
    ///
    /// Steps:
    /// 1. Create base dir (`~/.cplt-scratch/`) if needed
    /// 2. Canonicalize base + home and verify base is under expected prefix
    ///    (catches symlinks at any ancestor level)
    /// 3. Validate base dir ownership and permissions
    /// 4. Create session subdir with random UUID
    /// 5. Set permissions to 0700
    /// 6. Validate path for SBPL injection
    pub fn create(home_dir: &Path) -> Result<Self, String> {
        let base = home_dir.join(SCRATCH_BASE);

        // Bubblewrap binds only directories that exist when its arguments are
        // built, so a new home needs its writable `~/.cache` by now. Best
        // effort: tools fail on their own without it.
        #[cfg(target_os = "linux")]
        let _ = std::fs::create_dir_all(home_dir.join(".cache"));

        // Create base directory tree
        std::fs::create_dir_all(&base)
            .map_err(|e| format!("Cannot create scratch base {}: {e}", base.display()))?;

        // Canonicalize both home and base to catch symlinks at ANY ancestor level.
        // If the base is a symlink to /somewhere/else, canonicalize will resolve it,
        // and the prefix check below will reject the escape.
        let canonical_home = std::fs::canonicalize(home_dir)
            .map_err(|e| format!("Cannot canonicalize home dir {}: {e}", home_dir.display()))?;
        let canonical_base = std::fs::canonicalize(&base)
            .map_err(|e| format!("Cannot canonicalize scratch base {}: {e}", base.display()))?;

        let expected_prefix = canonical_home.join(SCRATCH_BASE);
        if canonical_base != expected_prefix {
            return Err(format!(
                "Scratch base resolved to {} but expected {}. \
                 An ancestor directory may be a symlink",
                canonical_base.display(),
                expected_prefix.display()
            ));
        }

        // Validate base dir: must be owned by us, 0700, not a symlink
        validate_dir_safety(&canonical_base, "Scratch base")?;

        // Generate a unique session directory name
        let session_id = generate_session_id()?;
        let session_dir = canonical_base.join(&session_id);

        // Create session directory with restricted permissions
        create_secure_dir(&session_dir, "scratch dir")?;

        let (device, inode) = match secure_dir_identity(&session_dir, "scratch dir") {
            Ok(identity) => identity,
            Err(error) => {
                let _ = std::fs::remove_dir_all(&session_dir);
                return Err(error);
            }
        };

        // Validate for SBPL injection before we use it in profile generation
        if let Err(e) = validate_sbpl_path(&session_dir) {
            let _ = std::fs::remove_dir_all(&session_dir);
            return Err(format!("Scratch dir path unsafe: {e}"));
        }

        let lock = lock_session(&session_dir);
        Ok(ScratchDir {
            path: session_dir,
            device,
            inode,
            _lock: lock,
        })
    }

    /// The directory every scratch dir is created under, whether or not one
    /// exists yet.
    #[must_use]
    pub fn base(home_dir: &Path) -> PathBuf {
        home_dir.join(SCRATCH_BASE)
    }

    /// [`Self::base`] and the base older versions used.
    ///
    /// Callers that must know what a session can write — the proxy list-file
    /// check (#426) — need the trees, not this run's instance.
    #[must_use]
    pub fn all_bases(home_dir: &Path) -> [PathBuf; 2] {
        [SCRATCH_BASE, LEGACY_SCRATCH_BASE].map(|b| home_dir.join(b))
    }

    /// Path to the scratch directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where [`Self::create`] would put a session dir, without creating
    /// anything: for inspect-only runs (`--print-profile`, `cplt check`,
    /// #1198). The name is a placeholder; a real one is random anyway.
    #[must_use]
    pub fn would_be(home_dir: &Path) -> PathBuf {
        std::fs::canonicalize(home_dir)
            .unwrap_or_else(|_| home_dir.to_path_buf())
            .join(SCRATCH_BASE)
            .join("inspect-only")
    }

    /// Garbage-collect stale scratch directories older than 24 hours.
    ///
    /// Only deletes entries that look like our UUID-named session dirs.
    /// Runs best-effort: errors are logged but don't prevent startup.
    pub fn gc_stale(home_dir: &Path) {
        for rel in [SCRATCH_BASE, LEGACY_SCRATCH_BASE] {
            if let Some(base_file) = open_base_from_home(home_dir, rel) {
                gc_stale_session_dirs(&home_dir.join(rel), &base_file);
            }
        }
    }
}

/// Open the scratch base by walking each component below the home dir with
/// `openat(O_DIRECTORY | O_NOFOLLOW)`. The agent can write the tree around
/// [`LEGACY_SCRATCH_BASE`], so any component may have been swapped for a link; a
/// path-based open would follow a swapped ancestor even with `O_NOFOLLOW`.
fn open_base_from_home(home_dir: &Path, rel: &str) -> Option<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut cur = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(home_dir)
        .ok()?;
    let parts: Vec<&str> = rel.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        let name = std::ffi::CString::new(*part).ok()?;
        let next = if i + 1 == parts.len() {
            openat_dir_nofollow(&cur, &name)
        } else {
            openat_nofollow(&cur, &name)
        };
        cur = match next {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(_) => {
                ui::warn(&format!(
                    "Skipping cleanup of old scratch dirs: {} is not a plain directory \
                     under your home (a link or unreadable), so cplt will not delete \
                     anything there. No action needed.",
                    home_dir.join(rel).display()
                ));
                return None;
            }
        };
    }
    (cur.metadata().ok()?.uid() == unsafe { libc::getuid() }).then_some(cur)
}

/// Every destructive step is relative to a descriptor opened without
/// following links, from the home dir down, so a dir swapped for a symlink at
/// any level cannot steer a delete or chmod outside the scratch tree.
fn gc_stale_session_dirs(base: &Path, base_file: &std::fs::File) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;

    let uid = unsafe { libc::getuid() };
    let now = SystemTime::now();

    for c_name in list_dir_at(base_file) {
        let Ok(name) = c_name.to_str() else {
            continue;
        };
        // Only delete entries that look like our session IDs (hex UUID)
        if !is_session_id(name) {
            continue;
        }
        let path = base.join(name);

        // A session that crashed or was killed never ran `Drop`, so its gh
        // token cache would sit on disk until the 24h sweep. Remove it now
        // when the dir is marked and its lock is free. Unmarked dirs may be
        // live sessions of an older cplt: leave them alone.
        // The agent may have left its TMPDIR read-only (#1054).
        let Ok(dir) = openat_dir_nofollow(base_file, &c_name) else {
            continue;
        };
        let Ok(metadata) = dir.metadata() else {
            continue;
        };
        if metadata.uid() != uid {
            continue;
        }
        let held = session_lock_held_at(&dir);
        if held == Some(false) {
            let _ = dir.set_permissions(std::fs::Permissions::from_mode(0o700));
            for c_file in list_dir_at(&dir) {
                let n = c_file.to_string_lossy();
                if !(GH_TOKEN_FILES.contains(&n.as_ref())
                    || n.starts_with(GH_TOKEN_CLAIMED_PREFIX)
                    || GH_TOKEN_TMP_PREFIXES.iter().any(|p| n.starts_with(p)))
                {
                    continue;
                }
                // Regular files only: a planted link is left alone.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir.as_raw_fd(),
                        c_file.as_ptr(),
                        &raw mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                    || st.st_mode & libc::S_IFMT != libc::S_IFREG
                {
                    continue;
                }
                let file = path.join(n.as_ref());
                if unsafe { libc::unlinkat(dir.as_raw_fd(), c_file.as_ptr(), 0) } != 0 {
                    let e = std::io::Error::last_os_error();
                    if e.kind() != std::io::ErrorKind::NotFound {
                        ui::warn(&orphan_token_warning(&file, &e));
                    }
                }
            }
        }

        // Kept at exit for a dirty worktree (#963): the user removes it.
        // Honoured only while a linked worktree is still there, so a planted
        // or outlived marker does not keep the dir forever.
        if read_untrusted_file_at(&dir, KEPT_MARKER) && !linked_worktrees_in(&dir, &path).is_empty()
        {
            continue;
        }

        // Check age via directory modification time
        let Ok(modified) = metadata.modified() else {
            continue;
        };

        if let Ok(age) = now.duration_since(modified)
            && age > STALE_AGE
            && held != Some(true)
            && let Err(e) = remove_tree_at(base_file, &c_name)
        {
            ui::warn(&format!(
                "Warning: cannot remove stale scratch dir {}: {e}",
                path.display()
            ));
        }
    }
}

/// Open directory `name` under `parent` without following a link, making it
/// readable (0700, on the entry itself) when the agent left it unreadable.
fn openat_dir_nofollow(
    parent: &std::fs::File,
    name: &std::ffi::CStr,
) -> std::io::Result<std::fs::File> {
    match openat_nofollow(parent, name) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            chmod_700_nofollow_at(std::os::unix::io::AsRawFd::as_raw_fd(parent), name)?;
            openat_nofollow(parent, name)
        }
        other => other,
    }
}

/// Open directory `name` under `parent`; a link or non-dir fails.
fn openat_nofollow(
    parent: &std::fs::File,
    name: &std::ffi::CStr,
) -> std::io::Result<std::fs::File> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor this File now owns.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Deepest tree [`remove_tree_at`] descends: each level holds a descriptor,
/// and an agent-built tree must not exhaust them or the stack.
const REMOVE_TREE_MAX_DEPTH: usize = 64;

/// Remove `name` under `parent` and everything below it with `unlinkat`,
/// never following a link: a link is unlinked, not descended into.
fn remove_tree_at(parent: &std::fs::File, name: &std::ffi::CStr) -> std::io::Result<()> {
    remove_tree_at_depth(parent, name, 0)
}

/// Past [`REMOVE_TREE_MAX_DEPTH`] it fails closed: nothing at that level or
/// below is removed, and the error reaches the caller's warning.
fn remove_tree_at_depth(
    parent: &std::fs::File,
    name: &std::ffi::CStr,
    depth: usize,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;
    if depth >= REMOVE_TREE_MAX_DEPTH {
        return Err(std::io::Error::other(format!(
            "directory tree deeper than {REMOVE_TREE_MAX_DEPTH} levels, left in place"
        )));
    }
    let dir = openat_dir_nofollow(parent, name)?;
    let _ = dir.set_permissions(std::fs::Permissions::from_mode(0o700));
    for child in list_dir_at(&dir) {
        // Fails for a directory; the recursion opens it O_NOFOLLOW.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), child.as_ptr(), 0) } != 0 {
            remove_tree_at_depth(&dir, &child, depth + 1)?;
        }
    }
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Remove directories in `base` whose name passes `name_ok` and whose mtime is
/// older than `max_age`. Same rules as [`gc_stale_session_dirs`]: no symlinks,
/// real directories only, owned by us. Best-effort, one `readdir`.
pub(crate) fn sweep_old_dirs(base: &Path, name_ok: impl Fn(&str) -> bool, max_age: Duration) {
    use std::os::unix::fs::MetadataExt;
    let uid = unsafe { libc::getuid() };
    let Ok(base_file) = open_dir_nofollow(base) else {
        return;
    };
    let now = SystemTime::now();
    for c_name in list_dir_at(&base_file) {
        if !c_name.to_str().is_ok_and(&name_ok) {
            continue;
        }
        // A link fails O_NOFOLLOW here, so it is never entered or removed through.
        let Ok(dir) = openat_nofollow(&base_file, &c_name) else {
            continue;
        };
        let Ok(metadata) = dir.metadata() else {
            continue;
        };
        // A live session keeps its dir however old it is.
        if metadata.uid() != uid || session_lock_held_at(&dir) == Some(true) {
            continue;
        }
        let old = metadata
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age > max_age);
        if old && let Err(e) = remove_tree_at(&base_file, &c_name) {
            ui::warn(&format!(
                "Warning: cannot remove stale dir {}: {e}",
                base.join(c_name.to_string_lossy().as_ref()).display()
            ));
        }
    }
}

/// Socket dirs left behind by a killed session (Drop never ran).
#[cfg(target_os = "macos")]
const SOCKET_STALE_AGE: Duration = Duration::from_hours(24 * 7);

/// Our socket-dir name, and no running session holds its lock: a live
/// session keeps its dir however old it is.
#[cfg(target_os = "macos")]
fn socket_dir_sweepable(name: &str) -> bool {
    name.strip_prefix(PLAYWRIGHT_SOCKET_DIR_PREFIX)
        .is_some_and(is_session_id)
}

/// Create [`SESSION_MARKER`] in `dir` and hold a shared lock on it. On
/// failure the marker is removed, so launches never treat the dir as orphaned.
fn lock_session(dir: &Path) -> Option<std::fs::File> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: `f` owns a valid descriptor; the lock lives as long as it.
    lock_session_with(dir, |f| unsafe {
        libc::flock(f.as_raw_fd(), libc::LOCK_SH) == 0
    })
}

fn lock_session_with(dir: &Path, flock: impl Fn(&std::fs::File) -> bool) -> Option<std::fs::File> {
    let marker = dir.join(SESSION_MARKER);
    // The dir is new, so anything already at the name is not ours.
    let locked = std::fs::File::create_new(&marker).ok().filter(|f| flock(f));
    if locked.is_none() {
        let _ = std::fs::remove_file(&marker);
        ui::warn(
            "Warning: cannot lock the scratch dir; stale gh token caches are left to the 24-hour cleanup.",
        );
    }
    locked
}

/// `None`: the dir has no session marker. `Some(true)`: a running cplt holds
/// it. `Some(false)`: marked and unlocked, so its session is gone.
#[cfg(test)]
fn session_lock_held(dir: &Path) -> Option<bool> {
    session_lock_held_at(&open_dir_nofollow(dir).ok()?)
}

/// [`session_lock_held`] on an open dir: the marker is opened relative to it.
fn session_lock_held_at(dir: &std::fs::File) -> Option<bool> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let name = std::ffi::CString::new(SESSION_MARKER).ok()?;
    // The agent can write the scratch dir: never follow a symlink, and never
    // block on a FIFO it left in place of the marker.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a fresh descriptor this File now owns.
    let f = unsafe { std::fs::File::from_raw_fd(fd) };
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    // SAFETY: `f` owns a valid descriptor; the lock is released when it drops.
    Some(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0)
}

/// `name` under `dir` is a plain file (not a link, FIFO or dir).
fn read_untrusted_file_at(dir: &std::fs::File, name: &str) -> bool {
    crate::untrusted::read_untrusted_at(dir, name, 0).is_ok_and(|r| r.is_some())
}

/// A short, random, per-session macOS directory for Playwright control sockets.
///
/// The directory is deliberately independent of [`ScratchDir`]: it remains
/// available when scratch execution is disabled and receives socket-only SBPL
/// rules. The guard must outlive every sandboxed child that uses its path.
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub struct SessionSocketDir {
    path: PathBuf,
    device: u64,
    inode: u64,
    _lock: Option<std::fs::File>,
}

#[cfg(target_os = "macos")]
impl SessionSocketDir {
    /// Atomically create a cplt-owned Playwright socket base under `/private/tmp`.
    pub fn create() -> Result<Self, String> {
        let root = Path::new(PLAYWRIGHT_SOCKET_ROOT);
        let canonical_root = std::fs::canonicalize(root)
            .map_err(|e| format!("Cannot canonicalize Playwright socket root: {e}"))?;
        let root_metadata = root
            .symlink_metadata()
            .map_err(|e| format!("Cannot stat Playwright socket root: {e}"))?;
        if canonical_root != root
            || root_metadata.file_type().is_symlink()
            || !root_metadata.is_dir()
        {
            return Err("Playwright socket root is not the expected real directory".to_string());
        }
        sweep_old_dirs(root, socket_dir_sweepable, SOCKET_STALE_AGE);

        let session_id = generate_session_id()?;
        Self::create_for_session_id(&session_id)
    }

    fn create_for_session_id(session_id: &str) -> Result<Self, String> {
        let path = Path::new(PLAYWRIGHT_SOCKET_ROOT)
            .join(format!("{PLAYWRIGHT_SOCKET_DIR_PREFIX}{session_id}"));
        validate_playwright_socket_dir(&path)?;
        create_secure_dir(&path, "Playwright socket dir")?;

        let identity = secure_dir_identity(&path, "Playwright socket dir");
        let (device, inode) = match identity {
            Ok(identity) => identity,
            Err(error) => {
                let _ = std::fs::remove_dir(&path);
                return Err(error);
            }
        };

        let lock = lock_session(&path);
        Ok(Self {
            path,
            device,
            inode,
            _lock: lock,
        })
    }

    /// Exact validated directory authorized by the generated SBPL profile.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(target_os = "macos")]
impl Drop for SessionSocketDir {
    fn drop(&mut self) {
        remove_owned_dir(&self.path, self.device, self.inode, "Playwright socket dir");
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        // Identity and permission checks first: nothing below may run on a
        // root the agent swapped for a symlink or another directory.
        if !prepare_owned_dir(&self.path, self.device, self.inode, "scratch dir") {
            return;
        }
        let kept = dirty_worktrees(&self.path);
        if kept.is_empty() {
            remove_prepared_dir(&self.path, "scratch dir");
            return;
        }
        // Re-open the root fd-relative and re-check it is still ours.
        let root = open_dir_nofollow(&self.path).ok().filter(|f| {
            use std::os::unix::fs::MetadataExt;
            f.metadata()
                .is_ok_and(|m| m.dev() == self.device && m.ino() == self.inode)
        });
        let Some(root) = root else {
            ui::warn("Warning: refusing to cleanup replaced scratch dir");
            return;
        };
        let keep: Vec<Vec<std::ffi::OsString>> = kept
            .iter()
            .filter_map(|k| k.strip_prefix(&self.path).ok())
            .map(|rel| rel.iter().map(ToOwned::to_owned).collect())
            .collect();
        remove_all_except_at(&root, &keep);
        for file in gh_token_files(&self.path) {
            if file.symlink_metadata().is_ok() {
                ui::error(&format!(
                    "cannot delete the gh token cache {}; delete it by hand",
                    crate::audit::escape_path(&file.to_string_lossy())
                ));
            }
        }
        // Written after the sweep, so a marker the agent planted is gone and
        // this one is ours. `gc_stale_session_dirs` leaves the dir alone.
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.path.join(KEPT_MARKER));
        for wt in &kept {
            ui::warn(&kept_message(wt));
        }
    }
}

/// Worktree names are agent-chosen: escape them before they reach the terminal.
fn kept_message(wt: &Path) -> String {
    format!(
        "Kept a git worktree with uncommitted changes: {}\n  \
         Commit what you need on a branch, or copy it out, then run \
         `git worktree remove <path>` in the repository.",
        crate::audit::escape_path(&wt.to_string_lossy())
    )
}

/// Marks a scratch dir kept at exit because it holds a dirty worktree (#963).
/// Orphan cleanup skips it: the user deletes it after recovering the work.
const KEPT_MARKER: &str = ".cplt-kept-worktree";

/// Walk bounds for [`dirty_worktrees`]. The tree is agent-written, so the walk
/// must terminate however deep or wide it is. A worktree past the bounds is
/// deleted as before.
const WORKTREE_SCAN_DEPTH: usize = 4;
const WORKTREE_SCAN_ENTRIES: usize = 20_000;
const WORKTREE_STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Linked git worktrees under `scratch` that hold uncommitted work: tracked
/// changes or untracked, non-ignored files.
///
/// Everything here is agent-written. The walk never follows a symlink, `.git`
/// must be a plain file naming a gitdir in some repository's
/// `.git/worktrees/<id>` outside scratch, and status runs through
/// [`crate::git::command`] (no hooks, fsmonitor or repo filters). When status
/// cannot be determined the worktree is kept: losing work is worse than a
/// leftover directory.
fn dirty_worktrees(scratch: &Path) -> Vec<PathBuf> {
    let mut found = linked_worktrees(scratch);
    found.retain(|wt| worktree_dirty(wt));
    found
}

/// Every linked worktree under `scratch`, within the walk bounds.
fn linked_worktrees(scratch: &Path) -> Vec<PathBuf> {
    match open_dir_nofollow(scratch) {
        Ok(root) => linked_worktrees_in(&root, scratch),
        Err(_) => Vec::new(),
    }
}

/// The walk behind [`linked_worktrees`], from an open `root` at `scratch`.
/// Every step is `openat(O_NOFOLLOW)` from the parent's descriptor, so a dir
/// swapped for a link mid-walk is skipped, not followed.
fn linked_worktrees_in(root: &std::fs::File, scratch: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut budget = WORKTREE_SCAN_ENTRIES;
    let Ok(first) = root.try_clone() else {
        return found;
    };
    let mut stack = vec![(first, scratch.to_path_buf(), 0usize)];
    while let Some((dir, dir_path, depth)) = stack.pop() {
        for name in list_dir_at(&dir) {
            if budget == 0 {
                return found;
            }
            budget -= 1;
            let Ok(child) = openat_nofollow(&dir, &name) else {
                continue; // not a dir, a link, or unreadable
            };
            let path = dir_path.join(name.to_string_lossy().as_ref());
            if is_linked_worktree(&child, &path, scratch) {
                found.push(path.clone());
            }
            // Clean worktrees are walked too: a dirty one can sit below.
            if depth + 1 < WORKTREE_SCAN_DEPTH && name.as_bytes() != b".git" {
                stack.push((child, path, depth + 1));
            }
        }
    }
    found
}

fn is_linked_worktree(dir_file: &std::fs::File, dir: &Path, scratch: &Path) -> bool {
    let Ok(Some(text)) = crate::untrusted::read_untrusted_at(dir_file, ".git", 4096) else {
        return false;
    };
    let Some(gitdir) = text.trim_end().strip_prefix("gitdir: ") else {
        return false;
    };
    let Ok(gitdir) = std::fs::canonicalize(dir.join(gitdir)) else {
        return false;
    };
    let in_worktrees = gitdir
        .parent()
        .is_some_and(|p| p.file_name() == Some(std::ffi::OsStr::new("worktrees")));
    let scratch = std::fs::canonicalize(scratch).unwrap_or_else(|_| scratch.to_path_buf());
    in_worktrees && !gitdir.starts_with(scratch)
}

fn worktree_dirty(dir: &Path) -> bool {
    // Bounded: the agent can plant a FIFO where git reads its admin files,
    // and exit must not hang. Timeout or failure counts as dirty (kept).
    // `--ignore-submodules=dirty` beats the hardening's `ignoreSubmodules=all`,
    // so a submodule checked out at a different commit counts. Not `none`:
    // that runs status inside each submodule, whose config was never probed
    // for content filters.
    crate::git::command(
        dir,
        &[
            "status",
            "--porcelain",
            "--untracked-files=normal",
            "--ignore-submodules=dirty",
        ],
    )
    .and_then(|c| crate::discover::bounded_stdout(c, WORKTREE_STATUS_TIMEOUT))
    .is_none_or(|out| !out.is_empty())
        || has_initialized_submodule(dir)
}

/// Any gitlink in the index with a `.git` at its path. Edits inside a
/// submodule are invisible to `--ignore-submodules=dirty`, and git is never
/// run inside one, so an initialized submodule keeps the worktree. Failure
/// to list the index counts as yes.
fn has_initialized_submodule(dir: &Path) -> bool {
    let Some(out) = crate::git::command(dir, &["ls-files", "--stage", "-z"])
        .and_then(|c| crate::discover::bounded_stdout(c, WORKTREE_STATUS_TIMEOUT))
    else {
        return true;
    };
    out.split(|b| *b == 0)
        .filter_map(|rec| rec.strip_prefix(b"160000 "))
        .filter_map(|rec| rec.iter().position(|b| *b == b'\t').map(|i| &rec[i + 1..]))
        .any(|path| {
            use std::os::unix::ffi::OsStrExt;
            dir.join(std::ffi::OsStr::from_bytes(path))
                .join(".git")
                .symlink_metadata()
                .is_ok()
        })
}

/// Delete everything under the open directory `dir` except the `keep` paths
/// (relative component lists) and the directories leading to them.
///
/// Fully fd-relative, like [`chmod_subdirs_at`]: children are listed through
/// the fd, entered with `openat(O_DIRECTORY|O_NOFOLLOW)` and removed with
/// `unlinkat`. A sandboxed process that swaps a directory for a symlink
/// mid-walk gets its symlink unlinked; the walk never leaves scratch.
fn remove_all_except_at(dir: &std::fs::File, keep: &[Vec<std::ffi::OsString>]) {
    use std::os::unix::ffi::OsStrExt;
    for name in list_dir_at(dir) {
        let os = std::ffi::OsStr::from_bytes(name.to_bytes());
        let below: Vec<Vec<std::ffi::OsString>> = keep
            .iter()
            .filter(|k| k.first().is_some_and(|c| c == os))
            .map(|k| k[1..].to_vec())
            .collect();
        if below.iter().any(Vec::is_empty) {
            continue;
        }
        if below.is_empty() {
            remove_at(dir, &name);
        } else if let Some(child) = open_subdir_at(dir, &name) {
            remove_all_except_at(&child, &below);
        } else {
            // No longer a directory: whatever is there now is not ours to keep.
            remove_at(dir, &name);
        }
    }
}

/// Open `name` under `dir` as a directory without following a symlink, and
/// give the owner rwx so its entries can be removed.
fn open_subdir_at(dir: &std::fs::File, name: &std::ffi::CStr) -> Option<std::fs::File> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    // SAFETY: plain openat on a valid dir fd and NUL-terminated name.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a fresh descriptor this File now owns.
    let child = unsafe { std::fs::File::from_raw_fd(fd) };
    if let Ok(meta) = child.metadata() {
        let mode = meta.permissions().mode() | 0o700;
        let _ = child.set_permissions(std::fs::Permissions::from_mode(mode));
    }
    Some(child)
}

/// Remove `name` under `dir`, recursing fd-relative into a real directory.
fn remove_at(dir: &std::fs::File, name: &std::ffi::CStr) {
    use std::os::unix::io::AsRawFd;
    let rc = if let Some(child) = open_subdir_at(dir, name) {
        for sub in list_dir_at(&child) {
            remove_at(&child, &sub);
        }
        drop(child);
        // SAFETY: plain unlinkat; AT_REMOVEDIR fails on a swapped-in symlink.
        unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) }
    } else {
        // SAFETY: unlinkat without flags removes a link, never its target.
        unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) }
    };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        ui::warn(&format!(
            "Warning: cannot cleanup scratch entry {}: {e}",
            crate::audit::escape_path(&name.to_string_lossy())
        ));
    }
}

/// Names in `dir`, read through the fd (never a path).
fn list_dir_at(dir: &std::fs::File) -> Vec<std::ffi::CString> {
    use std::os::unix::io::AsRawFd;
    // fdopendir takes ownership of the fd it gets, so hand it a dup.
    let dup = unsafe { libc::dup(dir.as_raw_fd()) };
    if dup < 0 {
        return Vec::new();
    }
    let stream = unsafe { libc::fdopendir(dup) };
    if stream.is_null() {
        unsafe { libc::close(dup) };
        return Vec::new();
    }
    let mut names = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(stream) };
        if ent.is_null() {
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            names.push(name.to_owned());
        }
    }
    unsafe { libc::closedir(stream) };
    names
}

/// Generate a random session ID using /dev/urandom.
pub(crate) fn generate_session_id() -> Result<String, String> {
    let mut buf = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read;
            f.read_exact(&mut buf)
        })
        .map_err(|_| "Cannot generate a cryptographically random session ID".to_string())?;
    Ok(hex_encode(&buf))
}

/// Check if a string looks like one of our session IDs (32-char hex).
pub(crate) fn is_session_id(name: &str) -> bool {
    name.len() == 32 && name.chars().all(|c| c.is_ascii_hexdigit())
}

/// Validate that a directory is safe to use as scratch base.
///
/// Checks:
/// - Is a directory (not a symlink to one)
/// - Owned by current user
/// - Permissions are 0700 (set if not)
fn open_dir_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let open_rdonly = || {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    };
    match open_rdonly() {
        Ok(file) => Ok(file),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            if chmod_700_nofollow(path).is_ok() {
                return open_rdonly();
            }
            Err(e)
        }
        Err(e) => Err(e),
    }
}

/// `chmod 0700` on `path` itself, never on what a link there points to.
fn chmod_700_nofollow(path: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    chmod_700_nofollow_at(libc::AT_FDCWD, &c_path)
}

/// `chmod 0700` on `name` under `dirfd` itself, never on a link's target.
fn chmod_700_nofollow_at(dirfd: libc::c_int, name: &std::ffi::CStr) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let rc = unsafe { libc::fchmodat(dirfd, name.as_ptr(), 0o700, libc::AT_SYMLINK_NOFOLLOW) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    // Linux: an O_PATH fd on the entry itself (a link fails O_DIRECTORY),
    // then chmod through /proc, which reaches that inode and nothing else.
    // Portable where fchmodat's AT_SYMLINK_NOFOLLOW is not (glibc < 2.32).
    #[cfg(not(target_os = "macos"))]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::FromRawFd;
        let fd = unsafe {
            libc::openat(
                dirfd,
                name.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor this File now owns.
        let fd = unsafe { std::fs::File::from_raw_fd(fd) };
        std::fs::set_permissions(
            format!(
                "/proc/self/fd/{}",
                std::os::unix::io::AsRawFd::as_raw_fd(&fd)
            ),
            std::fs::Permissions::from_mode(0o700),
        )
    }
}

pub(crate) fn validate_dir_safety(path: &Path, label: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;

    let metadata = path
        .symlink_metadata()
        .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;

    // Must be a real directory, not a symlink
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "{label} {} is a symlink, cplt refuses to use it",
            path.display()
        ));
    }

    if !metadata.is_dir() {
        return Err(format!("{label} {} is not a directory", path.display()));
    }

    // Must be owned by us
    let my_uid = unsafe { libc::getuid() };
    if metadata.uid() != my_uid {
        return Err(format!(
            "{label} {} is owned by uid {}, expected {}. cplt refuses to use it",
            path.display(),
            metadata.uid(),
            my_uid
        ));
    }

    let dir_file =
        open_dir_nofollow(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let fd_meta = dir_file
        .metadata()
        .map_err(|e| format!("Cannot fstat {}: {e}", path.display()))?;
    if fd_meta.dev() != metadata.dev() || fd_meta.ino() != metadata.ino() {
        return Err(format!(
            "{label} {} was replaced during validation",
            path.display()
        ));
    }
    if fd_meta.uid() != my_uid {
        return Err(format!(
            "{label} {} is owned by uid {}, expected {}. cplt refuses to use it",
            path.display(),
            fd_meta.uid(),
            my_uid
        ));
    }

    // Ensure permissions are 0700 on the verified fd to avoid path TOCTOU
    let mode = fd_meta.mode() & 0o777;
    if mode != 0o700 && unsafe { libc::fchmod(dir_file.as_raw_fd(), 0o700) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(format!("Cannot set permissions on {}: {e}", path.display()));
    }

    Ok(())
}

/// Create a directory with 0700 permissions atomically.
pub(crate) fn create_secure_dir(path: &Path, label: &str) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("Cannot create {label} {}: {e}", path.display()))
}

pub(crate) fn secure_dir_identity(path: &Path, label: &str) -> Result<(u64, u64), String> {
    use std::os::unix::fs::MetadataExt;

    validate_dir_safety(path, label)?;
    let metadata = path
        .symlink_metadata()
        .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    Ok((metadata.dev(), metadata.ino()))
}

pub(crate) fn remove_owned_dir(
    path: &Path,
    expected_device: u64,
    expected_inode: u64,
    label: &str,
) {
    if prepare_owned_dir(path, expected_device, expected_inode, label) {
        remove_prepared_dir(path, label);
    }
}

fn remove_prepared_dir(path: &Path, label: &str) {
    if let Err(error) = remove_tree(path) {
        ui::warn(&format!(
            "Warning: cannot cleanup {label} {}: {error}",
            path.display()
        ));
    }
}

/// True when `path` is still the directory we created (same device and
/// inode, not a symlink) and has been made 0700 so cleanup can proceed.
fn prepare_owned_dir(path: &Path, expected_device: u64, expected_inode: u64, label: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;

    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
        Err(error) => {
            ui::warn(&format!(
                "Warning: cannot inspect {label} {} during cleanup: {error}",
                path.display()
            ));
            return false;
        }
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.dev() != expected_device
        || metadata.ino() != expected_inode
    {
        ui::warn(&format!(
            "Warning: refusing to cleanup replaced {label} {}",
            path.display()
        ));
        return false;
    }
    let Ok(dir_file) = open_dir_nofollow(path) else {
        ui::warn(&format!(
            "Warning: cannot open {label} {} during cleanup",
            path.display()
        ));
        return false;
    };
    let Ok(fd_meta) = dir_file.metadata() else {
        return false;
    };
    if fd_meta.dev() != expected_device || fd_meta.ino() != expected_inode {
        ui::warn(&format!(
            "Warning: refusing to cleanup replaced {label} {}",
            path.display()
        ));
        return false;
    }
    if unsafe { libc::fchmod(dir_file.as_raw_fd(), 0o700) } != 0 {
        let error = std::io::Error::last_os_error();
        ui::warn(&format!(
            "Warning: cannot make {label} {} removable during cleanup: {error}",
            path.display()
        ));
        return false;
    }
    true
}

/// `remove_dir_all`, retrying once after giving the owner rwx on every real
/// directory below `dir`. Tools run in the sandbox (Go's module cache, for
/// one) leave read-only dirs behind. The walk only runs on EACCES, so a
/// large `node_modules` costs no extra chmods in the common case.
fn remove_tree(dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            make_subdirs_removable(dir);
            std::fs::remove_dir_all(dir)
        }
        other => other,
    }
}

/// Never follows symlinks at any depth: the walk is fd-relative. Each child
/// is opened with `openat(parent, name, O_DIRECTORY|O_NOFOLLOW)`, listed
/// through `fdopendir` and chmodded with `fchmod`, so swapping any dir in the
/// tree for a symlink cannot steer the walk outside the scratch dir.
fn make_subdirs_removable(dir: &Path) {
    if let Ok(top) = open_dir_nofollow(dir) {
        chmod_subdirs_at(&top);
    }
}

fn chmod_subdirs_at(dir: &std::fs::File) {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let names = list_dir_at(dir);
    for name in names {
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            continue; // not a dir, a symlink, or unreadable
        }
        // SAFETY: `fd` is a fresh descriptor this File now owns.
        let child = unsafe { std::fs::File::from_raw_fd(fd) };
        if let Ok(meta) = child.metadata() {
            let mode = meta.permissions().mode() | 0o700;
            let _ = child.set_permissions(std::fs::Permissions::from_mode(mode));
            chmod_subdirs_at(&child);
        }
    }
}

/// Encode bytes as lowercase hex string.
fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn age(path: &std::path::Path, by: std::time::Duration) {
        let t = std::time::SystemTime::now() - by;
        std::fs::File::open(path).unwrap().set_modified(t).unwrap();
    }

    /// Set the link's own mtime, not its target's.
    fn age_link(path: &std::path::Path, by: std::time::Duration) {
        use std::os::unix::ffi::OsStrExt;
        let secs = (std::time::SystemTime::now() - by)
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let tv = libc::timeval {
            tv_sec: secs as libc::time_t,
            tv_usec: 0,
        };
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::lutimes(c.as_ptr(), [tv, tv].as_ptr()) }, 0);
    }

    fn check_sweep(
        old_name: &str,
        fresh_name: &str,
        held_name: Option<&str>,
        filter: impl Fn(&Path, &str) -> bool,
        max: Duration,
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("keep");
        std::fs::create_dir(&target).unwrap();
        let dir = |n: &str| {
            let d = tmp.path().join(n);
            std::fs::create_dir(&d).unwrap();
            d
        };
        let (old, fresh, unmatched) = (dir(old_name), dir(fresh_name), dir("not-ours"));
        std::fs::write(old.join("f"), "x").unwrap();
        let held = held_name.map(dir);
        let _lock = held.as_deref().map(lock_session);
        // A name the filter accepts, so only the no-follow check protects it.
        let link = tmp.path().join(old_name.replace('a', "b"));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        for d in [&old, &unmatched, &target].into_iter().chain(held.as_ref()) {
            age(d, max * 2);
        }
        age_link(&link, max * 2);
        sweep_old_dirs(tmp.path(), |n| filter(tmp.path(), n), max);
        assert!(!old.exists(), "old dir removed");
        assert!(fresh.exists(), "fresh dir kept");
        assert!(unmatched.exists(), "old dir with a foreign name kept");
        assert!(held.is_none_or(|h| h.exists()), "dir with a held lock kept");
        assert!(
            target.exists() && link.symlink_metadata().is_ok(),
            "link target untouched"
        );
    }

    #[test]
    fn sweep_removes_old_update_staging_dirs() {
        let id = |c: char| c.to_string().repeat(32);
        let f = |_: &Path, n: &str| is_session_id(n);
        check_sweep(&id('a'), &id('c'), None, f, Duration::from_hours(24));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sweep_removes_old_socket_dirs() {
        let id = |c: char| format!("cplt-pw-{}", c.to_string().repeat(32));
        check_sweep(
            &id('a'),
            &id('c'),
            Some(&id('d')),
            |_, n| socket_dir_sweepable(n),
            SOCKET_STALE_AGE,
        );
    }

    #[test]
    fn the_eacces_chmod_never_follows_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let _ = super::chmod_700_nofollow(&link);
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        // A plain dir is still fixed.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o000)).unwrap();
        super::chmod_700_nofollow(&target).unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn session_id_is_32_hex_chars() {
        let id = generate_session_id().unwrap();
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn is_session_id_accepts_valid() {
        assert!(is_session_id("0123456789abcdef0123456789abcdef"));
        assert!(is_session_id("AABBCCDD00112233AABBCCDD00112233"));
    }

    #[test]
    fn is_session_id_rejects_invalid() {
        assert!(!is_session_id("too-short"));
        assert!(!is_session_id("0123456789abcdef0123456789abcde")); // 31 chars
        assert!(!is_session_id("0123456789abcdef0123456789abcdefg")); // 33 chars
        assert!(!is_session_id("0123456789abcdef0123456789abcdeg")); // non-hex
    }

    #[test]
    fn creates_missing_pnpm_package_manager_store() {
        let home = tempfile::tempdir().unwrap();
        let pnpm_home = home.path().join(".local/share/pnpm");
        std::fs::create_dir_all(&pnpm_home).unwrap();

        ensure_pnpm_package_manager_stores(home.path(), None).unwrap();

        assert!(pnpm_home.join("package-manager-store").is_dir());
    }

    /// Launches that start at once in a new home all find the store missing;
    /// the ones that lose the race to create it must still start.
    #[test]
    fn concurrent_launches_create_one_pnpm_package_manager_store() {
        for _ in 0..200 {
            let home = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(home.path().join(".local/share/pnpm")).unwrap();
            let start = std::sync::Barrier::new(4);
            std::thread::scope(|s| {
                for _ in 0..4 {
                    s.spawn(|| {
                        start.wait();
                        ensure_pnpm_package_manager_stores(home.path(), None).unwrap();
                    });
                }
            });
        }
    }

    #[test]
    fn refuses_symlinked_pnpm_home_before_creating_version_store() {
        let home = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".local/share")).unwrap();
        std::os::unix::fs::symlink(target.path(), home.path().join(".local/share/pnpm")).unwrap();

        let error = ensure_pnpm_package_manager_stores(home.path(), None)
            .expect_err("symlink must be refused");

        assert!(error.contains("resolves through a symlink"));
        assert!(!target.path().join("package-manager-store").exists());
    }

    /// A crashed session's gh token cache goes at the next start. A live
    /// session's stays, and so does an unmarked dir's (an older cplt that
    /// takes no lock may still be using it). `Drop` takes the rest.
    #[test]
    fn gc_removes_orphaned_gh_token_caches_only() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let live = ScratchDir::create(&home).unwrap();
        let new_dir = || {
            let d = ScratchDir::base(&home).join(generate_session_id().unwrap());
            std::fs::create_dir(&d).unwrap();
            d
        };
        // Crashed session: marked, nobody holds the lock.
        let orphan = new_dir();
        std::fs::write(orphan.join(SESSION_MARKER), "").unwrap();
        // Older cplt (or failed lock): no marker.
        let unmarked = new_dir();
        for dir in [live.path(), orphan.as_path(), unmarked.as_path()] {
            for f in GH_TOKEN_FILES {
                std::fs::write(dir.join(f), "x").unwrap();
            }
        }
        // A guard killed between claim and unlink leaves a claimed copy.
        let claimed = orphan.join(".gh-token.claimed.123.456");
        std::fs::write(&claimed, "x").unwrap();
        // A launch killed between write and rename leaves a temp copy (#1078).
        let tmp_copy = orphan.join(".gh-exec-token.tmp.77");
        std::fs::write(&tmp_copy, "x").unwrap();
        // A symlink with that prefix is skipped by gh_token_files (not a regular
        // file), so it is neither followed nor removed.
        let target = home.join("victim");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, orphan.join(".gh-token.claimed.9.9")).unwrap();
        // The agent can leave its TMPDIR read-only (#1054).
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&orphan, std::fs::Permissions::from_mode(0o500)).unwrap();
        ScratchDir::gc_stale(&home);
        for f in GH_TOKEN_FILES {
            assert!(live.path().join(f).exists(), "live {f} kept");
            assert!(unmarked.join(f).exists(), "unmarked {f} kept");
            assert!(!orphan.join(f).exists(), "orphan {f} removed");
        }
        assert!(!claimed.exists(), "orphan claimed token removed");
        assert!(!tmp_copy.exists(), "orphan temp token removed");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert!(
            orphan
                .join(".gh-token.claimed.9.9")
                .symlink_metadata()
                .is_ok(),
            "symlink entry left alone"
        );
        let live_path = live.path().to_path_buf();
        drop(live);
        assert!(!live_path.exists(), "Drop removes the session dir");
    }

    #[test]
    fn orphan_token_warning_escapes_control_bytes() {
        let name = ".gh-token.claimed.\x1b]0;x\x07\nFAKE";
        let e = std::io::Error::other("boom");
        let w = orphan_token_warning(Path::new("/s").join(name).as_path(), &e);
        assert!(w.contains("FAKE"));
        assert!(
            !w.contains(['\x1b', '\x07', '\n']),
            "raw control bytes: {w:?}"
        );
    }

    #[allow(clippy::disallowed_methods)] // test fixture; trusted_git is absolute
    fn git(dir: &Path, args: &[&str]) {
        let ok = std::process::Command::new(crate::git::trusted_git().unwrap())
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "git {} failed", args[0]);
    }

    /// #963: a dirty linked worktree in scratch survives exit, a clean one and
    /// a symlinked `.git` do not, the token cache is deleted, and the next
    /// launch's orphan cleanup leaves the kept dir alone.
    #[test]
    fn exit_keeps_only_dirty_worktrees() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let repo = home.join("repo");
        std::fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        std::fs::write(repo.join("a"), "a").unwrap();
        git(&repo, &["add", "a"]);
        git(&repo, &["commit", "-qm", "a"]);

        let scratch = ScratchDir::create(&home).unwrap();
        let s = scratch.path().to_path_buf();
        let dirty = s.join("nested/dirty");
        let clean = s.join("clean");
        git(&repo, &["worktree", "add", "-q", dirty.to_str().unwrap()]);
        git(&repo, &["worktree", "add", "-q", clean.to_str().unwrap()]);
        std::fs::write(dirty.join("new"), "work").unwrap();
        // A `.git` symlink to the dirty worktree's gitfile is not a worktree.
        let linked = s.join("linked");
        std::fs::create_dir(&linked).unwrap();
        std::os::unix::fs::symlink(dirty.join(".git"), linked.join(".git")).unwrap();
        std::fs::write(s.join(".gh-exec-token"), "secret").unwrap();
        std::fs::write(s.join("other"), "x").unwrap();

        drop(scratch);
        assert!(dirty.join("new").exists(), "dirty worktree kept");
        assert!(!clean.exists(), "clean worktree deleted");
        assert!(!linked.exists(), "symlinked .git ignored");
        assert!(!s.join(".gh-exec-token").exists(), "token deleted");
        assert!(!s.join("other").exists());
        assert!(s.join(KEPT_MARKER).is_file());

        age(&s, STALE_AGE + Duration::from_secs(60));
        ScratchDir::gc_stale(&home);
        assert!(dirty.join("new").exists(), "orphan cleanup keeps it");

        // Once the user removes the worktree, the marker no longer holds.
        std::fs::remove_dir_all(s.join("nested")).unwrap();
        age(&s, STALE_AGE + Duration::from_secs(60));
        ScratchDir::gc_stale(&home);
        assert!(!s.exists(), "marker without a worktree is collected");
    }

    fn repo_with_commit(home: &Path, gitignore: &str) -> PathBuf {
        let repo = home.join("repo");
        std::fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        std::fs::write(repo.join(".gitignore"), gitignore).unwrap();
        git(&repo, &["add", ".gitignore"]);
        git(&repo, &["commit", "-qm", "a"]);
        repo
    }

    /// A scratch root swapped for a symlink is not cleaned, even when the
    /// target holds a dirty worktree: nothing outside scratch is deleted.
    #[test]
    fn swapped_root_is_never_cleaned() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let repo = repo_with_commit(&home, "");
        let target = home.join("target");
        std::fs::create_dir(&target).unwrap();
        git(
            &repo,
            &["worktree", "add", "-q", target.join("wt").to_str().unwrap()],
        );
        std::fs::write(target.join("wt/new"), "work").unwrap();
        std::fs::write(target.join("precious"), "x").unwrap();
        let scratch = ScratchDir::create(&home).unwrap();
        let s = scratch.path().to_path_buf();
        std::fs::rename(&s, home.join("moved")).unwrap();
        std::os::unix::fs::symlink(&target, &s).unwrap();
        drop(scratch);
        assert!(target.join("precious").exists());
        assert!(target.join("wt/new").exists());
    }

    /// A root left 0500 is repaired before the selective sweep, so the
    /// token cache still goes and the kept marker is written.
    #[test]
    fn read_only_root_still_loses_its_token() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let repo = repo_with_commit(&home, "");
        let scratch = ScratchDir::create(&home).unwrap();
        let s = scratch.path().to_path_buf();
        git(
            &repo,
            &["worktree", "add", "-q", s.join("wt").to_str().unwrap()],
        );
        std::fs::write(s.join("wt/new"), "work").unwrap();
        std::fs::write(s.join(".gh-token"), "secret").unwrap();
        std::fs::set_permissions(&s, std::fs::Permissions::from_mode(0o500)).unwrap();
        drop(scratch);
        assert!(!s.join(".gh-token").exists());
        assert!(s.join(KEPT_MARKER).is_file());
        assert!(s.join("wt/new").exists());
    }

    /// A dirty worktree below a clean one (in its ignored build dir) is found.
    #[test]
    fn dirty_worktree_inside_clean_one_is_kept() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let repo = repo_with_commit(&home, "build/\n");
        let scratch = ScratchDir::create(&home).unwrap();
        let s = scratch.path().to_path_buf();
        let outer = s.join("outer");
        let inner = outer.join("build/inner");
        git(&repo, &["worktree", "add", "-q", outer.to_str().unwrap()]);
        git(&repo, &["worktree", "add", "-q", inner.to_str().unwrap()]);
        std::fs::write(inner.join("new"), "work").unwrap();
        drop(scratch);
        assert!(inner.join("new").exists());
    }

    /// A submodule checked out at another commit counts as uncommitted work,
    /// despite the hardening's `diff.ignoreSubmodules=all`.
    #[test]
    fn submodule_change_counts_as_dirty() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let repo = repo_with_commit(&home, "");
        let fake = "1111111111111111111111111111111111111111";
        git(
            &repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{fake},sub"),
            ],
        );
        git(&repo, &["commit", "-qm", "gitlink"]);
        let scratch = ScratchDir::create(&home).unwrap();
        let wt = scratch.path().join("wt");
        git(&repo, &["worktree", "add", "-q", wt.to_str().unwrap()]);
        let sub = wt.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        git(&sub, &["init", "-q"]);
        git(&sub, &["commit", "-q", "--allow-empty", "-m", "s"]);
        assert!(worktree_dirty(&wt));
        drop(scratch);
        assert!(sub.exists());
    }

    /// Edits inside an initialized submodule at the recorded commit keep the
    /// worktree, without git running inside the submodule.
    #[test]
    fn edits_inside_initialized_submodule_are_kept() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let repo = repo_with_commit(&home, "");
        let scratch = ScratchDir::create(&home).unwrap();
        let wt = scratch.path().join("wt");
        git(&repo, &["worktree", "add", "-q", wt.to_str().unwrap()]);
        let sub = wt.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        git(&sub, &["init", "-q"]);
        git(&sub, &["commit", "-q", "--allow-empty", "-m", "s"]);
        git(&wt, &["add", "sub"]);
        git(&wt, &["commit", "-qm", "gitlink"]);
        std::fs::write(sub.join("edit"), "work").unwrap();
        assert!(has_initialized_submodule(&wt));
        drop(scratch);
        assert!(sub.join("edit").exists());
    }

    /// Symlinks below the root, including one standing where a kept
    /// worktree's ancestor dir was, are unlinked and never entered.
    #[test]
    fn selective_sweep_never_follows_symlinks_below_root() {
        let base = tempfile::tempdir().unwrap();
        let outside = base.path().join("outside");
        std::fs::create_dir_all(outside.join("wt")).unwrap();
        std::fs::write(outside.join("precious"), "x").unwrap();
        let root = base.path().join("root");
        std::fs::create_dir_all(root.join("a/wt")).unwrap();
        std::fs::write(root.join("a/wt/work"), "w").unwrap();
        std::fs::write(root.join("a/junk"), "j").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("a/b")).unwrap();
        // Was a kept worktree's ancestor; swapped for a link to outside.
        std::os::unix::fs::symlink(&outside, root.join("swapped")).unwrap();
        let keep: Vec<Vec<std::ffi::OsString>> = vec![
            vec!["a".into(), "wt".into()],
            vec!["swapped".into(), "wt".into()],
        ];
        remove_all_except_at(&open_dir_nofollow(&root).unwrap(), &keep);
        assert!(root.join("a/wt/work").exists());
        assert!(!root.join("a/junk").exists());
        assert!(root.join("a/b").symlink_metadata().is_err());
        assert!(root.join("swapped").symlink_metadata().is_err());
        assert!(outside.join("precious").exists() && outside.join("wt").exists());
    }

    #[test]
    fn kept_message_escapes_control_chars() {
        let msg = kept_message(Path::new("/s/\x1b]0;x\x07wt"));
        assert!(!msg.contains('\x1b') && !msg.contains('\x07'));
    }

    /// A FIFO planted in the worktree's admin dir cannot hang exit; the
    /// worktree is kept because its status is unknown.
    #[test]
    fn hung_worktree_status_times_out_and_keeps() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let admin = home.join("fake/.git/worktrees/x");
        std::fs::create_dir_all(&admin).unwrap();
        crate::untrusted::tests::mkfifo(&admin.join("commondir"));
        crate::untrusted::tests::mkfifo(&admin.join("HEAD"));
        let scratch = ScratchDir::create(&home).unwrap();
        let wt = scratch.path().join("wt");
        std::fs::create_dir(&wt).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
        let start = std::time::Instant::now();
        drop(scratch);
        assert!(start.elapsed() < Duration::from_secs(20));
        assert!(wt.exists(), "unknown status keeps the worktree");
    }

    /// A failed lock leaves no marker, so later launches skip the dir.
    #[test]
    fn failed_session_lock_leaves_no_marker() {
        let dir = tempfile::tempdir().unwrap();
        assert!(lock_session_with(dir.path(), |_| false).is_none());
        assert!(!dir.path().join(SESSION_MARKER).exists());
        assert_eq!(session_lock_held(dir.path()), None);
        let ok = tempfile::tempdir().unwrap();
        let _lock = lock_session(ok.path()).unwrap();
        assert_eq!(session_lock_held(ok.path()), Some(true));
    }

    /// A FIFO or symlink planted as the marker is ignored, without blocking.
    #[test]
    fn planted_marker_is_ignored() {
        let fifo = tempfile::tempdir().unwrap();
        let path = std::ffi::CString::new(
            fifo.path()
                .join(SESSION_MARKER)
                .as_os_str()
                .as_encoded_bytes(),
        )
        .unwrap();
        // SAFETY: valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        assert_eq!(session_lock_held(fifo.path()), None);

        let link = tempfile::tempdir().unwrap();
        let target = link.path().join("target");
        std::fs::write(&target, "").unwrap();
        std::os::unix::fs::symlink(&target, link.path().join(SESSION_MARKER)).unwrap();
        assert_eq!(session_lock_held(link.path()), None);
    }

    /// A link already at the marker name is not opened, so its target is not
    /// truncated.
    #[test]
    fn session_lock_does_not_follow_a_link() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        let dir = tmp.path().join("session");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(&target, dir.join(SESSION_MARKER)).unwrap();
        assert!(lock_session(&dir).is_none());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    }

    #[test]
    fn write_session_file_replaces_a_link_without_following_it() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = canonical_tempdir();
        let target = tmp.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        let dir = tmp.path().join("bin");
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("git");
        std::os::unix::fs::symlink(&target, &file).unwrap();

        for body in ["one", "two"] {
            write_session_file(&file, body.as_bytes(), 0o755).unwrap();
            let meta = std::fs::symlink_metadata(&file).unwrap();
            assert!(meta.is_file());
            assert_eq!(meta.permissions().mode() & 0o777, 0o755);
            assert_eq!(std::fs::read_to_string(&file).unwrap(), body);
        }
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            1,
            "temp file left"
        );
    }

    /// The temp name is known in advance, so it can be taken already.
    #[test]
    fn write_session_file_writes_only_to_a_new_temp_file() {
        let tmp = canonical_tempdir();
        let target = tmp.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        let file = tmp.path().join("git");
        let temp = tmp.path().join(format!("git.tmp.{}", std::process::id()));

        std::os::unix::fs::symlink(&target, &temp).unwrap();
        assert!(write_session_file(&file, b"x", 0o755).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");

        std::fs::remove_file(&temp).unwrap();
        std::fs::hard_link(&target, &temp).unwrap();
        assert!(write_session_file(&file, b"x", 0o755).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert!(!file.exists());
    }

    #[test]
    fn write_session_file_refuses_a_linked_directory() {
        let tmp = canonical_tempdir();
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("sub")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, tmp.path().join("link")).unwrap();
        for dir in ["link", "link/sub"] {
            let file = tmp.path().join(dir).join("f");
            assert!(write_session_file(&file, b"x", 0o600).is_err(), "{dir}");
        }
        assert!(!elsewhere.join("f").exists() && !elsewhere.join("sub/f").exists());
    }

    /// Only the session's own subdirectory may be writable, so the base must
    /// not sit in a tree every session can write.
    #[test]
    fn scratch_base_is_outside_every_default_writable_tree() {
        let home = Path::new("/h");
        let dirs: Vec<_> = crate::sandbox::HOME_TOOL_DIRS
            .iter()
            .map(|d| d.resolve(home, &[]))
            .collect();
        let roots = crate::sandbox::home_and_temp_writable_roots(home, &dirs, None);
        let covered = |p: &Path| roots.iter().any(|r| p.starts_with(r));
        assert!(!covered(&ScratchDir::base(home)));
        let [_, legacy] = ScratchDir::all_bases(home);
        assert!(covered(&legacy), "control: the older base is in one");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_new_home_gets_a_cache_dir() {
        let home = tempfile::tempdir().unwrap();
        let _scratch = ScratchDir::create(home.path()).unwrap();
        assert!(home.path().join(".cache").is_dir());
    }

    /// The 24h sweep spares a dir whose session still holds the lock.
    #[test]
    fn gc_sweep_skips_locked_old_dirs() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        for base in ScratchDir::all_bases(&home) {
            let (live, orphan) = (base.join("a".repeat(32)), base.join("b".repeat(32)));
            std::fs::create_dir_all(&live).unwrap();
            std::fs::create_dir_all(&orphan).unwrap();
            let _lock = lock_session(&live).unwrap();
            for dir in [&live, &orphan] {
                age(dir, STALE_AGE + Duration::from_secs(60));
            }
            ScratchDir::gc_stale(&home);
            assert!(live.exists(), "{}", base.display());
            assert!(!orphan.exists(), "{}", base.display());
        }
    }

    #[test]
    fn scratch_dir_creates_and_cleans_up() {
        let tmp = tempfile::env::temp_dir().join("cplt-test-scratch");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        {
            let scratch = ScratchDir::create(&tmp).unwrap();
            assert!(scratch.path().exists());
            assert!(scratch.path().is_dir());

            // Verify permissions are 0700
            let meta = scratch.path().metadata().unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        }
        // After drop, the session dir should be gone
        let base = tmp.join(SCRATCH_BASE);
        if base.exists() {
            let entries: Vec<_> = std::fs::read_dir(&base).unwrap().collect();
            assert!(
                entries.is_empty(),
                "scratch dir should be cleaned up on drop"
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn scratch_dir_rejects_symlink_base() {
        let tmp = tempfile::env::temp_dir().join("cplt-test-symlink");
        let _ = std::fs::remove_dir_all(&tmp);
        let real_dir = tmp.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();

        let link_base = tmp.join(SCRATCH_BASE);
        std::fs::create_dir_all(link_base.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_base).unwrap();

        let result = ScratchDir::create(&tmp);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("symlink"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pnpm_11_launcher_shadows_the_store_binary_it_execs() {
        use std::os::unix::fs::PermissionsExt;

        // Layout written by `pnpm add --global @pnpm/exe@11.5.1`.
        let home = tempfile::tempdir().unwrap();
        let pnpm_home = home.path().join("Library/pnpm");
        let exe =
            pnpm_home.join("store/v11/links/@pnpm/exe/11.5.1/6d9e6c9c/node_modules/@pnpm/exe");
        let modules = pnpm_home.join("global/v11/4c2a-1a17dcdd4ea/node_modules/@pnpm");
        let bin = pnpm_home.join("bin");
        for dir in [&exe.join("dist"), &modules, &bin] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(exe.join("pnpm"), b"\xcf\xfa\xed\xfe").unwrap();
        std::fs::write(exe.join("dist/pnpm.mjs"), b"").unwrap();
        std::os::unix::fs::symlink(&exe, modules.join("exe")).unwrap();
        let target = modules.join("exe/pnpm");
        let launcher = bin.join("pnpm");
        std::fs::write(
            &launcher,
            format!(
                "#!/bin/sh\nbasedir=$(dirname \"$(echo \"$0\" | sed -e 's,\\\\,/,g')\")\n\n\
                 exec \"$basedir/../global/v11/4c2a-1a17dcdd4ea/node_modules/@pnpm/exe/pnpm\"   \"$@\"\n\
                 exit $?\n# cmd-shim-target={}\n",
                target.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();

        let shadow = PnpmShadowDir::create_if_needed(home.path(), &launcher, home.path())
            .unwrap()
            .expect("a launcher into the store needs a shadow");
        assert_eq!(std::fs::read(shadow.binary()).unwrap(), b"\xcf\xfa\xed\xfe");
        assert!(shadow.path().join("dist/pnpm.mjs").exists());
        assert!(shadow.shadows(&launcher));
        let session_path = shadow.path().to_path_buf();
        drop(shadow);
        assert!(!session_path.exists());
        assert!(
            exe.join("dist/pnpm.mjs").exists(),
            "cleanup must not follow dist"
        );
    }

    #[test]
    fn pnpm_shadow_uses_the_version_the_project_pins() {
        // #890: pnpm 11 switches to a pinned version by spawning it from the
        // store. Shadow that version so no switch is needed.
        let home = tempfile::tempdir().unwrap();
        let links = home.path().join("Library/pnpm/store/v11/links");
        let global = links.join("@pnpm/exe/11.26.0/aaaa/node_modules/@pnpm/exe");
        let pinned = links.join("@pnpm/exe/11.25.0/bbbb/node_modules/@pnpm/exe");
        for dir in [&global, &pinned.join("dist")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(global.join("pnpm"), b"\xcf\xfa\xed\xfeglobal").unwrap();
        std::fs::write(pinned.join("pnpm"), b"\xcf\xfa\xed\xfepinned").unwrap();
        let project = home.path().join("project");
        std::fs::create_dir_all(project.join("sub")).unwrap();
        let shadow_bytes = |pin: &str| {
            std::fs::write(
                project.join("package.json"),
                format!(r#"{{"packageManager":"{pin}"}}"#),
            )
            .unwrap();
            let shadow = PnpmShadowDir::create_if_needed(
                home.path(),
                &global.join("pnpm"),
                &project.join("sub"),
            )
            .unwrap()
            .unwrap();
            assert!(shadow.shadows(&global.join("pnpm")));
            std::fs::read(shadow.binary()).unwrap()
        };

        assert_eq!(
            shadow_bytes("pnpm@11.25.0+sha512.abc"),
            b"\xcf\xfa\xed\xfepinned"
        );
        // Not in the store, a range, another tool, or a path: keep PATH pnpm.
        for pin in [
            "pnpm@11.24.0",
            "pnpm@^11",
            "yarn@11.25.0",
            "pnpm@../../../x",
        ] {
            assert_eq!(shadow_bytes(pin), b"\xcf\xfa\xed\xfeglobal", "{pin}");
        }
        // A multicall shim (mise) serves pnpm and node from one inode; an
        // alias such as `pn` names the pinned store binary itself.
        std::fs::write(
            project.join("package.json"),
            r#"{"packageManager":"pnpm@11.25.0"}"#,
        )
        .unwrap();
        let mise = home.path().join("mise");
        std::fs::write(&mise, b"\xcf\xfa\xed\xfemise").unwrap();
        let shadow = PnpmShadowDir::create_if_needed(home.path(), &mise, &project)
            .unwrap()
            .unwrap();
        assert_eq!(
            shadow.binary_for("shims/pnpm", &mise),
            Some(shadow.binary())
        );
        assert_eq!(shadow.binary_for("shims/node", &mise), None);
        assert_eq!(
            shadow.binary_for("pn", &pinned.join("pnpm")),
            Some(shadow.binary())
        );
        drop(shadow);
        // Never copy a pinned file that is not a binary.
        std::fs::write(pinned.join("pnpm"), b"#!/bin/sh\n").unwrap();
        assert_eq!(shadow_bytes("pnpm@11.25.0"), b"\xcf\xfa\xed\xfeglobal");
    }

    #[test]
    fn pinned_pnpm_ignores_a_fifo_or_device_package_json() {
        let home = tempfile::tempdir().unwrap();
        let fifo = home.path().join("fifo");
        std::fs::create_dir_all(&fifo).unwrap();
        let c = std::ffi::CString::new(fifo.join("package.json").as_os_str().as_encoded_bytes())
            .unwrap();
        // SAFETY: `c` is a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let zero = home.path().join("zero");
        std::fs::create_dir_all(&zero).unwrap();
        std::os::unix::fs::symlink("/dev/zero", zero.join("package.json")).unwrap();
        for dir in [&fifo, &zero] {
            assert_eq!(pinned_pnpm_binary(home.path(), dir), None);
        }
    }

    #[test]
    fn pnpm_shadow_breaks_store_hardlink_and_cleans_up() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let home = tempfile::tempdir().unwrap();
        let global = home.path().join("Library/pnpm/global/v11");
        let links = home
            .path()
            .join("Library/pnpm/store/v10/links/pnpm-package");
        std::fs::create_dir_all(&global).unwrap();
        std::fs::create_dir_all(&links).unwrap();
        let pnpm = global.join("pnpm");
        std::fs::write(&pnpm, b"\xcf\xfa\xed\xfe").unwrap();
        std::fs::set_permissions(&pnpm, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::hard_link(&pnpm, links.join("pnpm")).unwrap();

        let shadow = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
            .unwrap()
            .expect("hardlinked pnpm needs a shadow");
        let shadow_path = shadow.binary();
        let source_meta = std::fs::metadata(&pnpm).unwrap();
        let shadow_meta = std::fs::metadata(&shadow_path).unwrap();

        assert_ne!(source_meta.ino(), shadow_meta.ino());
        assert_eq!(shadow_meta.permissions().mode() & 0o777, 0o500);
        assert_eq!(
            std::fs::metadata(shadow.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o500
        );
        assert!(shadow.shadows(&pnpm));
        assert!(shadow.shadows(&links.join("pnpm")));
        assert!(!shadow.shadows(&shadow_path));
        // An alias to the store binary still runs the shadow.
        assert_eq!(
            shadow.binary_for("pn", &links.join("pnpm")),
            Some(shadow_path.clone())
        );
        let session_path = shadow.path().to_path_buf();
        drop(shadow);
        assert!(!session_path.exists());
    }

    /// A pnpm whose inode is hardlinked into the store, so it needs a shadow.
    fn hardlinked_pnpm(home: &Path, body: &[u8]) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        // Cache tests must not depend on the host kernel's Landlock ABI.
        LANDLOCK_ABI.with(|a| a.set(Some(3)));
        let global = home.join("Library/pnpm/global");
        let links = home.join("Library/pnpm/store/v10/links/pnpm-package");
        std::fs::create_dir_all(&global).unwrap();
        std::fs::create_dir_all(&links).unwrap();
        let pnpm = global.join("pnpm");
        std::fs::write(&pnpm, body).unwrap();
        std::fs::set_permissions(&pnpm, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::hard_link(&pnpm, links.join("pnpm")).unwrap();
        (
            pnpm,
            std::fs::canonicalize(home)
                .unwrap()
                .join(PNPM_SHADOW_BASE)
                .join(PNPM_SHADOW_CACHE),
        )
    }

    #[test]
    fn pnpm_shadow_reuses_cache_and_sessions_keep_their_own_copy() {
        use std::os::unix::fs::MetadataExt;
        let home = tempfile::tempdir().unwrap();
        let (pnpm, cache) = hardlinked_pnpm(home.path(), b"\xcf\xfa\xed\xfeone");
        let first = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
            .unwrap()
            .unwrap();
        let cached = cache.join(pnpm_shadow_cache_key(&std::fs::metadata(&pnpm).unwrap()));
        let cached_ino = std::fs::metadata(&cached).unwrap().ino();
        let second = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
            .unwrap()
            .unwrap();
        // Reused, not rewritten.
        assert_eq!(std::fs::metadata(&cached).unwrap().ino(), cached_ino);
        // A shared inode could be chmodded or truncated by another session,
        // and Seatbelt could resolve it to the cache path: never share one.
        assert_ne!(
            std::fs::metadata(second.binary()).unwrap().ino(),
            cached_ino
        );
        let second_bin = second.binary();
        drop(first);
        assert_eq!(std::fs::read(&second_bin).unwrap(), b"\xcf\xfa\xed\xfeone");
        assert!(cached.exists());
    }

    #[test]
    fn pnpm_shadow_cache_misses_when_the_store_binary_changes_under_old_mtime() {
        let home = tempfile::tempdir().unwrap();
        let (pnpm, _) = hardlinked_pnpm(home.path(), b"\xcf\xfa\xed\xfeone");
        drop(PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path()).unwrap());
        let mtime = std::fs::metadata(&pnpm).unwrap().modified().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        // Same size, then mtime reset as an agent could with utimes.
        let file = std::fs::OpenOptions::new().write(true).open(&pnpm).unwrap();
        std::os::unix::fs::FileExt::write_at(&file, b"two", 4).unwrap();
        file.set_modified(mtime).unwrap();
        drop(file);
        let shadow = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read(shadow.binary()).unwrap(),
            b"\xcf\xfa\xed\xfetwo"
        );
    }

    #[test]
    fn pnpm_shadow_replaces_a_torn_cached_copy() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let (pnpm, cache) = hardlinked_pnpm(home.path(), b"\xcf\xfa\xed\xfeone");
        drop(PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path()).unwrap());
        let cached = cache.join(pnpm_shadow_cache_key(&std::fs::metadata(&pnpm).unwrap()));
        std::fs::set_permissions(&cached, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&cached, b"\xcf\xfa").unwrap();
        std::fs::set_permissions(&cached, std::fs::Permissions::from_mode(0o500)).unwrap();
        let shadow = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read(shadow.binary()).unwrap(),
            b"\xcf\xfa\xed\xfeone"
        );
    }

    #[test]
    fn pnpm_shadow_never_follows_a_link_or_fifo_planted_in_the_cache() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let (pnpm, cache) = hardlinked_pnpm(home.path(), b"\xcf\xfa\xed\xfeone");
        drop(PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path()).unwrap());
        let cached = cache.join(pnpm_shadow_cache_key(&std::fs::metadata(&pnpm).unwrap()));
        // Same size and mode as a good copy, so only the link check refuses it.
        let secret = home.path().join("secret");
        std::fs::write(&secret, b"SECRET!").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o500)).unwrap();
        std::fs::remove_file(&cached).unwrap();
        std::os::unix::fs::symlink(&secret, &cached).unwrap();
        let shadow = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read(shadow.binary()).unwrap(),
            b"\xcf\xfa\xed\xfeone"
        );
        assert_eq!(std::fs::read(&secret).unwrap(), b"SECRET!");
        drop(shadow);

        std::fs::remove_file(&cached).unwrap();
        let c = std::ffi::CString::new(cached.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let shadow = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read(shadow.binary()).unwrap(),
            b"\xcf\xfa\xed\xfeone"
        );
    }

    #[test]
    fn pnpm_shadow_refuses_a_symlinked_cache_dir() {
        let home = tempfile::tempdir().unwrap();
        let (pnpm, cache) = hardlinked_pnpm(home.path(), b"\xcf\xfa\xed\xfeone");
        drop(PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path()).unwrap());
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::remove_dir_all(&cache).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), &cache).unwrap();
        assert!(PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path()).is_err());
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    }

    #[test]
    fn pnpm_shadow_syncs_new_cache_entries_only() {
        let home = tempfile::tempdir().unwrap();
        let (pnpm, _) = hardlinked_pnpm(home.path(), b"\xcf\xfa\xed\xfeone");
        SYNCS.with(|n| n.set(0));
        drop(PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path()).unwrap());
        // The temp file before the rename, then the cache dir after it.
        assert_eq!(SYNCS.with(std::cell::Cell::get), 2);
        drop(PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path()).unwrap());
        assert_eq!(SYNCS.with(std::cell::Cell::get), 2);
    }

    fn cache_names(cache: &Path) -> Vec<String> {
        std::fs::read_dir(cache)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pnpm_shadow_ignores_flags_the_agent_sets_on_the_store_binary() {
        let home = tempfile::tempdir().unwrap();
        let (pnpm, cache) = hardlinked_pnpm(home.path(), b"\xcf\xfa\xed\xfeone");
        let c = std::ffi::CString::new(pnpm.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::chflags(c.as_ptr(), libc::UF_IMMUTABLE) }, 0);
        let result = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path());
        assert_eq!(unsafe { libc::chflags(c.as_ptr(), 0) }, 0);
        let shadow = result.unwrap().unwrap();
        assert_eq!(
            std::fs::read(shadow.binary()).unwrap(),
            b"\xcf\xfa\xed\xfeone"
        );
        assert!(cache_names(&cache).iter().all(|n| !n.contains(".tmp.")));
    }

    #[test]
    fn pnpm_shadow_gc_keeps_a_fresh_entry_for_an_old_store_binary() {
        let home = tempfile::tempdir().unwrap();
        let (pnpm, cache) = hardlinked_pnpm(home.path(), b"\xcf\xfa\xed\xfeone");
        let old = SystemTime::now() - Duration::from_hours(72);
        std::fs::File::options()
            .write(true)
            .open(&pnpm)
            .unwrap()
            .set_modified(old)
            .unwrap();
        drop(PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path()).unwrap());
        let first = pnpm_shadow_cache_key(&std::fs::metadata(&pnpm).unwrap());
        std::fs::write(&pnpm, b"\xcf\xfa\xed\xfetwo!").unwrap();
        drop(PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path()).unwrap());
        assert!(cache.join(first).exists());
    }

    #[test]
    fn pnpm_shadow_gc_removes_day_old_entries_for_other_keys() {
        let home = tempfile::tempdir().unwrap();
        let (pnpm, cache) = hardlinked_pnpm(home.path(), b"\xcf\xfa\xed\xfeone");
        drop(PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path()).unwrap());
        let stale = cache.join("1-2-3-4.5-6.7");
        std::fs::write(&stale, b"old").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_hours(48))
            .unwrap();
        drop(PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path()).unwrap());
        assert!(!stale.exists());
    }

    #[test]
    fn pnpm_shadow_replaces_a_cached_copy_with_the_wrong_mode() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let (pnpm, cache) = hardlinked_pnpm(home.path(), b"\xcf\xfa\xed\xfeone");
        drop(PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path()).unwrap());
        let cached = cache.join(pnpm_shadow_cache_key(&std::fs::metadata(&pnpm).unwrap()));
        std::fs::set_permissions(&cached, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&cached, b"\xcf\xfa\xed\xfeBAD").unwrap();
        let shadow = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read(shadow.binary()).unwrap(),
            b"\xcf\xfa\xed\xfeone"
        );
    }

    #[test]
    fn pnpm_shadow_does_not_cache_a_copy_of_a_changing_store_binary() {
        let home = tempfile::tempdir().unwrap();
        let (pnpm, cache) = hardlinked_pnpm(home.path(), b"\xcf\xfa\xed\xfeone");
        let key = pnpm_shadow_cache_key(&std::fs::metadata(&pnpm).unwrap());
        CHANGE_SOURCE_AFTER_COPY.with(|p| *p.borrow_mut() = Some(pnpm.clone()));
        let shadow = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read(shadow.binary()).unwrap(),
            b"\xcf\xfa\xed\xfeone"
        );
        assert!(!cache.join(key).exists());
        assert!(cache_names(&cache).iter().all(|n| !n.contains(".tmp.")));
    }

    #[test]
    fn pnpm_shadow_copies_when_clone_fails() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        std::fs::write(&source, b"\xcf\xfa\xed\xfebody").unwrap();
        let file = std::fs::File::open(&source).unwrap();
        CLONE_ERRNO.with(|f| f.set(libc::EOPNOTSUPP));
        let copied = clone_or_copy_executable(&file, &dir.path().join("copy"));
        #[cfg(target_os = "linux")]
        let failed = {
            CLONE_ERRNO.with(|f| f.set(libc::EIO));
            clone_or_copy_executable(&file, &dir.path().join("io"))
        };
        CLONE_ERRNO.with(|f| f.set(0));
        assert_eq!(copied, Ok(false));
        // Any other clone error fails loudly and leaves nothing behind.
        #[cfg(target_os = "linux")]
        {
            assert!(failed.is_err());
            assert!(!dir.path().join("io").exists());
        }
        assert_eq!(
            std::fs::read(dir.path().join("copy")).unwrap(),
            b"\xcf\xfa\xed\xfebody"
        );
        // HFS+ and other non-cloning volumes copy instead: either is fine.
        assert!(clone_or_copy_executable(&file, &dir.path().join("clone")).is_ok());
        assert_eq!(
            std::fs::read(dir.path().join("clone")).unwrap(),
            b"\xcf\xfa\xed\xfebody"
        );
    }

    #[test]
    fn pnpm_shadow_is_exactly_0500_under_a_hostile_umask() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        std::fs::write(&source, b"\xcf\xfa\xed\xfebody").unwrap();
        let file = std::fs::File::open(&source).unwrap();
        let dest = dir.path().join("copy");
        // umask is process-wide, so set it only in a forked child.
        // SAFETY: the child only makes a few syscalls and exits with _exit.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe { libc::umask(0o111) };
            let ok = clone_or_copy_executable(&file, &dest).is_ok()
                && clone_or_copy_executable(&file, &dir.path().join("clone")).is_ok();
            unsafe { libc::_exit(i32::from(!ok)) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
        assert_eq!(status, 0);
        for name in ["copy", "clone"] {
            let mode = std::fs::metadata(dir.path().join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0o500, "{name}");
        }
    }

    #[test]
    fn pnpm_shadow_skips_the_cache_without_landlock_truncate() {
        use std::os::unix::fs::MetadataExt;
        // 0 stands for an unknown ABI, which must count as unprotected.
        for abi in [0, 2] {
            let home = tempfile::tempdir().unwrap();
            let (pnpm, cache) = hardlinked_pnpm(home.path(), b"\xcf\xfa\xed\xfeone");
            LANDLOCK_ABI.with(|a| a.set(Some(abi)));
            let first = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path());
            let second = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path());
            LANDLOCK_ABI.with(|a| a.set(Some(3)));
            let (first, second) = (first.unwrap().unwrap(), second.unwrap().unwrap());
            assert!(!cache.exists(), "{abi:?}");
            assert_ne!(
                std::fs::metadata(first.binary()).unwrap().ino(),
                std::fs::metadata(second.binary()).unwrap().ino()
            );
            assert_eq!(
                std::fs::read(second.binary()).unwrap(),
                b"\xcf\xfa\xed\xfeone"
            );
        }
    }

    #[test]
    fn pnpm_executed_directly_from_store_always_uses_a_shadow() {
        use std::os::unix::fs::PermissionsExt;

        let home = tempfile::tempdir().unwrap();
        let store = home.path().join("Library/pnpm/store/v10/links/package");
        std::fs::create_dir_all(&store).unwrap();
        let pnpm = store.join("pnpm");
        std::fs::write(&pnpm, b"\xcf\xfa\xed\xfe").unwrap();
        std::fs::set_permissions(&pnpm, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn pnpm_shadow_refuses_a_symlinked_store_binary() {
        let home = tempfile::tempdir().unwrap();
        let store = home.path().join("Library/pnpm/store/v10/links/package");
        std::fs::create_dir_all(&store).unwrap();
        let secret = home.path().join("id_ed25519");
        std::fs::write(&secret, b"\xcf\xfa\xed\xfesecret").unwrap();
        let pnpm = store.join("pnpm");
        std::os::unix::fs::symlink(&secret, &pnpm).unwrap();
        let roots = [std::fs::canonicalize(home.path().join("Library/pnpm/store")).unwrap()];

        // The canonical store path, swapped for a link after canonicalize.
        let canonical = std::fs::canonicalize(&store).unwrap().join("pnpm");
        assert!(open_no_symlinks(&canonical).is_err());
        // A parent directory swapped for a link.
        let real = home.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("pnpm"), b"\xcf\xfa\xed\xfe").unwrap();
        let linked = std::fs::canonicalize(home.path()).unwrap().join("linked");
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        assert!(open_no_symlinks(&linked.join("pnpm")).is_err());
        // Resolved outside the store, the target is never shadowed.
        assert!(
            pnpm_shadow_source_in(&pnpm, &roots, false)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pnpm_shadow_refuses_a_store_fifo_without_blocking() {
        let home = tempfile::tempdir().unwrap();
        let store = home.path().join("Library/pnpm/store/v10/links/package");
        std::fs::create_dir_all(&store).unwrap();
        let fifo = std::fs::canonicalize(&store).unwrap().join("pnpm");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c` is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let roots = [std::fs::canonicalize(home.path().join("Library/pnpm/store")).unwrap()];
        assert!(
            pnpm_shadow_source_in(&fifo, &roots, false)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pnpm_shadow_refuses_a_non_binary_store_file() {
        let home = tempfile::tempdir().unwrap();
        let store = home.path().join("Library/pnpm/store/v10/links/package");
        std::fs::create_dir_all(&store).unwrap();
        let pnpm = store.join("pnpm");
        std::fs::write(&pnpm, b"-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();

        assert!(
            PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
                .unwrap()
                .is_none(),
            "a non-binary store file must never be copied into a shadow"
        );
    }

    #[test]
    fn pnpm_cmd_shim_relative_target_resolves_against_shim_dir() {
        // The `@pnpm/exe` layout in the default PNPM_HOME gets a relocatable
        // shim: `exec "$basedir/../global/..."` and a relative marker (#936).
        let home = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(home.path())
            .unwrap()
            .join("Library/pnpm");
        let rel = "../global/v11/abc123/node_modules/@pnpm/exe/pnpm";
        let binary = root.join("bin").join(rel);
        std::fs::create_dir_all(binary.parent().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(&binary, b"\xcf\xfa\xed\xfe").unwrap();
        let shim = root.join("bin/pnpm");
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nbasedir=$(dirname \"$0\")\nexec \"$basedir/{rel}\" \"$@\"\nexit $?\n# cmd-shim-target={rel}\n"
            ),
        )
        .unwrap();
        let roots = [root.clone()];
        assert_eq!(
            pnpm_cmd_shim_target_in(&shim, &roots),
            Some(std::fs::canonicalize(&binary).unwrap())
        );
        // A relative target that climbs out of every pnpm root stays refused.
        std::fs::write(home.path().join("outside"), b"x").unwrap();
        std::fs::write(&shim, "#!/bin/sh\n# cmd-shim-target=../../../outside\n").unwrap();
        assert!(pnpm_cmd_shim_target_in(&shim, &roots).is_none());
    }

    #[test]
    fn pnpm_cmd_shim_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("pnpm");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c` is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(pnpm_cmd_shim_target_in(&fifo, &[dir.path().to_path_buf()]).is_none());
    }

    #[test]
    fn pnpm_global_shadow_links_the_sibling_dist() {
        // #936: @pnpm/exe 12 ships `dist/` without `pnpm.mjs`. The shadow
        // links the global binary's own `dist`, whatever it holds, and a
        // missing `dist` does not fail the shadow.
        use std::os::unix::fs::PermissionsExt;

        for dist_files in [
            Some(&["pnpm.mjs", "node_modules/x"][..]),
            Some(&["node_modules/x", "node-gyp-bin/x"][..]),
            None,
        ] {
            let home = tempfile::tempdir().unwrap();
            let root = home.path().join("Library/pnpm");
            let exe = root.join("global/v11/557a16cc/node_modules/@pnpm/exe");
            std::fs::create_dir_all(&exe).unwrap();
            std::fs::create_dir_all(root.join("bin")).unwrap();
            let binary = exe.join("pnpm");
            std::fs::write(&binary, b"\xcf\xfa\xed\xfe").unwrap();
            std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
            for file in dist_files.unwrap_or_default() {
                let path = exe.join("dist").join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, b"").unwrap();
            }
            let shim = root.join("bin/pnpm");
            std::fs::write(
                &shim,
                format!("#!/bin/sh\n# cmd-shim-target={}\n", binary.display()),
            )
            .unwrap();

            let shadow = PnpmShadowDir::create_if_needed(home.path(), &shim, home.path())
                .unwrap()
                .expect("a global pnpm behind a shim needs a shadow");
            let link = std::fs::read_link(shadow.path().join("dist")).ok();
            assert_eq!(
                link,
                dist_files.map(|_| std::fs::canonicalize(exe.join("dist")).unwrap())
            );
            for file in dist_files.unwrap_or_default() {
                assert!(shadow.path().join("dist").join(file).exists());
            }
        }
    }

    #[test]
    fn oversized_pnpm_shim_requires_shell_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pnpm");
        let mut bytes = vec![0; PNPM_SHIM_LIMIT as usize + 1];
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(oversized_pnpm_shim(&path), None);
        bytes[..9].copy_from_slice(b"#!/bin/sh");
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(oversized_pnpm_shim(&path), Some(PNPM_SHIM_LIMIT + 1));
    }

    #[test]
    fn pnpm_cmd_shim_target_in_global_without_store_alias_is_shadowed() {
        // #936: pnpm 12 installs `@pnpm/exe/pnpm` under `global/` as a plain
        // file (nlink 1), no hardlink into the store. The shim still execs it
        // from the non-executable pnpm home, so it needs a shadow.
        use std::os::unix::fs::PermissionsExt;

        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("Library/pnpm");
        let binary = root.join("global/v11/557a16cc/node_modules/@pnpm/exe/pnpm");
        std::fs::create_dir_all(binary.parent().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::copy(std::env::current_exe().unwrap(), &binary).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        let shim = root.join("bin/pnpm");
        let write_shim = |target: &Path| {
            std::fs::write(
                &shim,
                format!(
                    "#!/bin/sh\nbasedir=$(dirname \"$0\")\n\
                     exec \"$basedir/../global/v11/557a16cc/node_modules/@pnpm/exe/pnpm\" \"$@\"\n\
                     exit $?\n# cmd-shim-target={}\n",
                    target.display()
                ),
            )
            .unwrap();
        };

        write_shim(&binary);
        let script = std::fs::read_to_string(&shim).unwrap();
        let script = script.replace(
            "#!/bin/sh\n",
            &format!("#!/bin/sh\n#{}\n", " ".repeat(4460)),
        );
        std::fs::write(&shim, script).unwrap();
        let source = pnpm_shadow_source(home.path(), &shim)
            .unwrap()
            .expect("a plain binary under global/ needs a shadow");
        assert_eq!(source.path, std::fs::canonicalize(&binary).unwrap());

        // A target outside every pnpm home gets nothing.
        let outside = home.path().join("outside-pnpm");
        std::fs::copy(&binary, &outside).unwrap();
        write_shim(&outside);
        assert!(pnpm_shadow_source(home.path(), &shim).unwrap().is_none());

        // A target that is not a Mach-O or ELF binary gets nothing.
        let script = root.join("global/v11/557a16cc/node_modules/pnpm.cjs");
        std::fs::write(&script, b"#!/usr/bin/env node\n").unwrap();
        write_shim(&script);
        assert!(pnpm_shadow_source(home.path(), &shim).unwrap().is_none());

        // A pnpm binary on PATH, not reached through a shim, still needs a
        // store alias: the relaxed check is for the shim target only.
        assert!(pnpm_shadow_source(home.path(), &binary).unwrap().is_none());
        assert!(pnpm_shadow_source(home.path(), &outside).unwrap().is_none());

        // A target that passed the shim check but was swapped for a link out
        // of the roots before the open must not be copied.
        let roots = [std::fs::canonicalize(&root).unwrap()];
        let swapped = root.join("store/swapped");
        std::fs::create_dir_all(root.join("store")).unwrap();
        std::os::unix::fs::symlink(&outside, &swapped).unwrap();
        assert!(
            pnpm_shadow_source_in(&swapped, &roots, true)
                .unwrap()
                .is_none()
        );
        assert!(
            pnpm_shadow_source_in(&binary, &roots, true)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn pnpm_js_package_launcher_needs_no_shadow() {
        for script in ["pnpm.mjs", "pnpm.cjs"] {
            js_package_launcher_needs_no_shadow(script);
        }
    }

    fn js_package_launcher_needs_no_shadow(script: &str) {
        // Layout written by `pnpm add --global pnpm@11` (the JS package).
        let home = tempfile::tempdir().unwrap();
        let pnpm_home = home.path().join("Library/pnpm");
        let package = pnpm_home.join("store/v11/links/@/pnpm/11.5.1/abc/node_modules/pnpm");
        let bin = pnpm_home.join("bin");
        std::fs::create_dir_all(package.join("bin")).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let target = package.join("bin").join(script);
        std::fs::write(&target, b"#!/usr/bin/env node\nimport '../dist/pnpm.mjs'\n").unwrap();
        let launcher = bin.join("pnpm");
        std::fs::write(
            &launcher,
            format!(
                "#!/bin/sh\nexec node \"{}\" \"$@\"\n# cmd-shim-target={}\n",
                target.display(),
                target.display()
            ),
        )
        .unwrap();

        assert!(
            PnpmShadowDir::create_if_needed(home.path(), &launcher, home.path())
                .expect("the launch must proceed")
                .is_none()
        );
    }

    #[test]
    fn pnpm_without_store_hardlink_needs_no_shadow() {
        use std::os::unix::fs::PermissionsExt;

        let home = tempfile::tempdir().unwrap();
        let pnpm = home.path().join("pnpm");
        std::fs::write(&pnpm, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&pnpm, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pnpm_shadow_rejects_a_symlinked_base_before_cleanup() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let home = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        symlink(target.path(), home.path().join(PNPM_SHADOW_BASE)).unwrap();

        let global = home.path().join("Library/pnpm/global/v11");
        let links = home.path().join("Library/pnpm/store/v10/links/package");
        std::fs::create_dir_all(&global).unwrap();
        std::fs::create_dir_all(&links).unwrap();
        let pnpm = global.join("pnpm");
        std::fs::write(&pnpm, b"\xcf\xfa\xed\xfe").unwrap();
        std::fs::set_permissions(&pnpm, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::hard_link(&pnpm, links.join("pnpm")).unwrap();

        let err = PnpmShadowDir::create_if_needed(home.path(), &pnpm, home.path())
            .expect_err("a symlinked shadow base must be rejected");
        assert!(err.contains("is a symlink"));
        assert!(
            target.path().read_dir().unwrap().next().is_none(),
            "the symlink target must not be traversed or modified"
        );
    }

    #[test]
    fn pnpm_shadow_removes_only_stale_owned_sessions() {
        let home = tempfile::tempdir().unwrap();
        let base = home.path().join(PNPM_SHADOW_BASE);
        create_secure_dir(&base, "pnpm shadow base").unwrap();
        let stale = base.join("0123456789abcdef0123456789abcdef");
        let fresh = base.join("fedcba9876543210fedcba9876543210");
        create_secure_dir(&stale, "stale shadow").unwrap();
        create_secure_dir(&fresh, "fresh shadow").unwrap();
        std::fs::write(stale.join("pnpm"), b"stale").unwrap();
        std::fs::write(fresh.join("pnpm"), b"fresh").unwrap();
        let stale_time = SystemTime::now() - STALE_AGE - Duration::from_secs(1);
        std::fs::File::open(&stale)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(stale_time))
            .unwrap();
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o500)).unwrap();
        std::fs::set_permissions(&fresh, std::fs::Permissions::from_mode(0o500)).unwrap();

        cleanup_stale_pnpm_shadows(home.path()).unwrap();

        assert!(!stale.exists());
        assert!(fresh.exists());
    }

    #[test]
    fn pnpm_shadow_keeps_a_locked_live_session_past_stale_age() {
        let home = tempfile::tempdir().unwrap();
        let base = home.path().join(PNPM_SHADOW_BASE);
        create_secure_dir(&base, "pnpm shadow base").unwrap();
        let live = base.join("0123456789abcdef0123456789abcdef");
        create_secure_dir(&live, "live shadow").unwrap();
        std::fs::write(live.join("pnpm"), b"live").unwrap();
        let live_identity = secure_dir_identity(&live, "live shadow").unwrap();
        let _live_lock = lock_pnpm_shadow_session(&live, live_identity).unwrap();
        let stale_time = SystemTime::now() - STALE_AGE - Duration::from_secs(1);
        std::fs::File::open(&live)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(stale_time))
            .unwrap();
        std::fs::set_permissions(&live, std::fs::Permissions::from_mode(0o500)).unwrap();

        cleanup_stale_pnpm_shadows(home.path()).unwrap();

        assert!(live.exists());
    }

    #[test]
    fn pnpm_11_deep_store_alias_is_detected() {
        use std::os::unix::fs::PermissionsExt;

        let home = tempfile::tempdir().unwrap();
        let pnpm_home = home.path().join("Library/pnpm");
        let hash = "f46248bbf917cdf17e3592d9b231e3a131c0bbe510c80cdc381baf092bbd7728";
        let exe = pnpm_home.join(format!(
            "store/v11/links/@pnpm/exe/11.5.1/{hash}/node_modules/@pnpm/exe"
        ));
        let platform = pnpm_home.join(format!(
            "store/v11/links/@pnpm/macos-arm64/11.5.1/{hash}/node_modules/@pnpm/macos-arm64"
        ));
        let global = pnpm_home.join("global/v11/node_modules/@pnpm/exe");
        for dir in [&exe, &platform, &global] {
            std::fs::create_dir_all(dir).unwrap();
        }
        // @pnpm/exe's setup.js hardlinks the platform binary as exe/pnpm,
        // so both store paths and the global install share one inode.
        let binary = platform.join("pnpm");
        std::fs::write(&binary, b"\xcf\xfa\xed\xfe").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::hard_link(&binary, exe.join("pnpm")).unwrap();
        let pnpm = global.join("pnpm");
        std::fs::hard_link(&binary, &pnpm).unwrap();

        assert!(
            pnpm_shadow_source_in(&pnpm, &[pnpm_home.join("store")], false)
                .unwrap()
                .is_some(),
            "a pnpm 11 deep store alias must be detected"
        );

        let unrelated = global.join("other");
        std::fs::write(&unrelated, b"x").unwrap();
        std::fs::hard_link(&unrelated, global.join("other2")).unwrap();
        assert!(
            pnpm_shadow_source_in(&unrelated, &[pnpm_home.join("store")], false)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn pnpm_shadow_follows_custom_pnpm_home() {
        use std::os::unix::fs::PermissionsExt;

        let home = tempfile::tempdir().unwrap();
        let pnpm_home = home.path().join("custom-pnpm");
        let global = pnpm_home.join("global/v11");
        let links = pnpm_home.join("store/v10/links/pnpm-package");
        std::fs::create_dir_all(&global).unwrap();
        std::fs::create_dir_all(&links).unwrap();
        let pnpm = global.join("pnpm");
        std::fs::write(&pnpm, b"\xcf\xfa\xed\xfe").unwrap();
        std::fs::set_permissions(&pnpm, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::hard_link(&pnpm, links.join("pnpm")).unwrap();

        assert!(
            pnpm_shadow_source_in(&pnpm, &[pnpm_home.join("store")], false)
                .unwrap()
                .is_some(),
            "a custom PNPM_HOME store alias must be detected"
        );
    }

    #[test]
    fn pnpm_path_grants_only_non_hardlinked_executables() {
        use std::os::unix::fs::PermissionsExt;

        let home = tempfile::tempdir().unwrap();
        let pnpm_home = home.path().join("Library/pnpm");
        let bin = pnpm_home.join("global/bin");
        let store = pnpm_home.join("store/v10/links/package");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&store).unwrap();

        let safe = bin.join("safe-tool");
        let linked = bin.join("linked-tool");
        std::fs::write(&safe, b"#!/bin/sh\n").unwrap();
        std::fs::write(&linked, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&safe, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&linked, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::hard_link(&linked, store.join("linked-tool")).unwrap();
        let path = std::env::join_paths([&bin]).unwrap();

        let grants = pnpm_path_executables_in(home.path(), &path);

        assert_eq!(grants, vec![safe.canonicalize().unwrap()]);
    }

    #[test]
    fn pnpm_exec_grants_reject_nested_stores_and_external_symlink_targets() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let home = tempfile::tempdir().unwrap();
        let outer = home.path().join("Library/pnpm");
        let nested = outer.join("custom");
        let nested_store = nested.join("store/v10");
        let external = home.path().join("external");
        std::fs::create_dir_all(&nested_store).unwrap();
        std::fs::create_dir_all(&external).unwrap();
        let stored = nested_store.join("pnpm");
        let outside = external.join("pnpm");
        std::fs::write(&stored, b"#!/bin/sh\n").unwrap();
        std::fs::write(&outside, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&stored, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&outside, nested.join("external-pnpm")).unwrap();

        let roots = vec![
            outer.canonicalize().unwrap(),
            nested.canonicalize().unwrap(),
        ];
        assert!(!pnpm_exec_grant_allowed(
            &stored.canonicalize().unwrap(),
            &roots
        ));
        assert!(!pnpm_exec_grant_allowed(
            &nested.join("external-pnpm").canonicalize().unwrap(),
            &roots
        ));
    }

    #[test]
    fn package_manager_store_does_not_need_an_extra_exec_grant() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("Library/pnpm");
        let global = root.join("global/v11/pnpm");
        let managed = root.join("package-manager-store/v10/pnpm");
        std::fs::create_dir_all(global.parent().unwrap()).unwrap();
        std::fs::create_dir_all(managed.parent().unwrap()).unwrap();
        std::fs::write(&global, b"pnpm").unwrap();
        std::fs::write(&managed, b"pnpm").unwrap();

        assert!(pnpm_needs_exec_grant(
            home.path(),
            &global.canonicalize().unwrap()
        ));
        assert!(!pnpm_needs_exec_grant(
            home.path(),
            &managed.canonicalize().unwrap()
        ));
    }

    #[test]
    fn gc_removes_stale_dirs() {
        let tmp = tempfile::env::temp_dir().join("cplt-test-gc");
        let _ = std::fs::remove_dir_all(&tmp);
        let base = tmp.join(SCRATCH_BASE);
        std::fs::create_dir_all(&base).unwrap();

        // Create a "stale" session dir with a valid-looking name
        let stale_name = "0123456789abcdef0123456789abcdef";
        let stale_dir = base.join(stale_name);
        std::fs::create_dir(&stale_dir).unwrap();

        // Backdate the modification time to 25 hours ago using libc::utimes
        let old_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            - 25 * 3600;
        let times = [
            libc::timeval {
                tv_sec: old_secs,
                tv_usec: 0,
            },
            libc::timeval {
                tv_sec: old_secs,
                tv_usec: 0,
            },
        ];
        let c_path = std::ffi::CString::new(stale_dir.to_str().unwrap()).unwrap();
        unsafe {
            libc::utimes(c_path.as_ptr(), times.as_ptr());
        }

        // Create a "fresh" session dir
        let fresh_name = "fedcba9876543210fedcba9876543210";
        let fresh_dir = base.join(fresh_name);
        std::fs::create_dir(&fresh_dir).unwrap();

        ScratchDir::gc_stale(&tmp);

        assert!(!stale_dir.exists(), "stale dir should be removed");
        assert!(fresh_dir.exists(), "fresh dir should be preserved");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn gc_removes_stale_dir_with_read_only_subdirs() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join(SCRATCH_BASE);
        let stale_dir = base.join("0123456789abcdef0123456789abcdef");
        let ro = stale_dir.join("go/pkg/mod/x@v1");
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::write(ro.join("f.go"), "package x").unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::os::unix::fs::symlink(&outside, ro.join("link")).unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::set_permissions(ro.parent().unwrap(), std::fs::Permissions::from_mode(0o555))
            .unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(25 * 3600);
        std::fs::File::open(&stale_dir)
            .unwrap()
            .set_modified(old)
            .unwrap();

        ScratchDir::gc_stale(tmp.path());

        assert!(
            !stale_dir.exists(),
            "stale dir with read-only subdirs should be removed"
        );
        let mode = outside.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o555,
            "symlink target outside scratch must not be chmodded"
        );
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A scratch base replaced by a link to another directory is not swept,
    /// and nothing at the link's target is removed.
    #[test]
    fn gc_does_not_follow_a_symlinked_base() {
        for rel in [SCRATCH_BASE, LEGACY_SCRATCH_BASE] {
            let tmp = tempfile::tempdir().unwrap();
            let victim = tmp.path().join("victim");
            let stale = victim.join("0123456789abcdef0123456789abcdef");
            std::fs::create_dir_all(&stale).unwrap();
            std::fs::write(stale.join("keep"), "x").unwrap();
            age(&stale, std::time::Duration::from_secs(25 * 3600));
            let base = tmp.path().join(rel);
            std::fs::create_dir_all(base.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&victim, &base).unwrap();

            ScratchDir::gc_stale(tmp.path());

            assert!(stale.join("keep").exists(), "gc followed the link at {rel}");
        }
    }

    /// The worktree walk does not enter a link, even one whose target holds
    /// a linked worktree.
    #[test]
    fn linked_worktrees_does_not_follow_links() {
        let tmp = tempfile::tempdir().unwrap();
        let scratch = tmp.path().join("scratch");
        let outside = tmp.path().join("outside");
        let admin = tmp.path().join("repo/.git/worktrees/x");
        std::fs::create_dir_all(&admin).unwrap();
        for d in [&scratch.join("real"), &outside] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
        }
        std::os::unix::fs::symlink(&outside, scratch.join("link")).unwrap();

        let found = linked_worktrees(&scratch);
        assert_eq!(found, vec![scratch.join("real")], "{found:?}");
    }

    /// A tree deeper than the cap is left in place, with nothing removed
    /// beyond it, rather than exhausting descriptors.
    #[test]
    fn remove_tree_at_stops_at_the_depth_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let mut deep = tmp.path().join("top");
        for _ in 0..REMOVE_TREE_MAX_DEPTH + 2 {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("f"), "x").unwrap();
        let base = std::fs::File::open(tmp.path()).unwrap();
        let name = std::ffi::CString::new("top").unwrap();

        assert!(
            remove_tree_at(&base, &name).is_err(),
            "over-deep tree must fail"
        );
        assert!(deep.join("f").exists(), "nothing past the cap is removed");
    }

    /// A link at an ancestor of the scratch base is not followed either.
    #[test]
    fn gc_does_not_follow_a_symlinked_ancestor() {
        let tmp = tempfile::tempdir().unwrap();
        let (first, rest) = LEGACY_SCRATCH_BASE.split_once('/').unwrap();
        let victim = tmp.path().join("victim");
        let stale = victim.join(rest).join("0123456789abcdef0123456789abcdef");
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(stale.join("keep"), "x").unwrap();
        age(&stale, std::time::Duration::from_secs(25 * 3600));
        std::os::unix::fs::symlink(&victim, tmp.path().join(first)).unwrap();

        ScratchDir::gc_stale(tmp.path());

        assert!(
            stale.join("keep").exists(),
            "gc followed a symlinked ancestor"
        );
    }

    #[test]
    fn gc_ignores_non_session_entries() {
        let tmp = tempfile::env::temp_dir().join("cplt-test-gc-safe");
        let _ = std::fs::remove_dir_all(&tmp);
        let base = tmp.join(SCRATCH_BASE);
        std::fs::create_dir_all(&base).unwrap();

        // Create dirs that don't look like session IDs
        let safe_dir = base.join("not-a-session-id");
        std::fs::create_dir(&safe_dir).unwrap();
        let file_path = base.join("some-file.txt");
        std::fs::write(&file_path, "test").unwrap();

        ScratchDir::gc_stale(&tmp);

        assert!(safe_dir.exists(), "non-session dirs should be preserved");
        assert!(file_path.exists(), "files should be preserved");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn playwright_socket_dir_has_secure_short_shape_and_cleans_up_exactly() {
        use crate::sandbox::{PLAYWRIGHT_SOCKET_PATH_LIMIT, PLAYWRIGHT_SOCKET_WORST_CASE_SUFFIX};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let guard = SessionSocketDir::create().unwrap();
        let path = guard.path().to_path_buf();
        let sibling = tempfile::Builder::new()
            .prefix("cplt-pw-test-sibling-")
            .tempdir_in(PLAYWRIGHT_SOCKET_ROOT)
            .unwrap();
        std::fs::write(path.join("marker"), b"owned").unwrap();

        assert_eq!(path.parent(), Some(Path::new(PLAYWRIGHT_SOCKET_ROOT)));
        validate_playwright_socket_dir(&path).unwrap();
        let suffix = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap()
            .strip_prefix(PLAYWRIGHT_SOCKET_DIR_PREFIX)
            .unwrap();
        assert_eq!(suffix.len(), 32);
        assert!(
            suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );

        let metadata = path.symlink_metadata().unwrap();
        assert!(metadata.is_dir());
        assert!(!metadata.file_type().is_symlink());
        assert_eq!(metadata.uid(), unsafe { libc::getuid() });
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        assert!(
            path.as_os_str().len() + PLAYWRIGHT_SOCKET_WORST_CASE_SUFFIX.len()
                < PLAYWRIGHT_SOCKET_PATH_LIMIT
        );

        drop(guard);
        assert!(!path.exists());
        assert!(
            sibling.path().exists(),
            "cleanup must not touch sibling directories"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn playwright_socket_dir_collision_preserves_existing_directory() {
        let guard = SessionSocketDir::create().unwrap();
        let path = guard.path().to_path_buf();
        let session_id = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix(PLAYWRIGHT_SOCKET_DIR_PREFIX))
            .unwrap();

        let collision = SessionSocketDir::create_for_session_id(session_id);
        assert!(collision.is_err());
        assert!(path.is_dir(), "collision handling must preserve the owner");

        drop(guard);
        assert!(!path.exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn playwright_socket_dir_cleanup_refuses_replaced_path() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let guarded_path = tmp.path().join("guarded");
        let original_path = tmp.path().join("original");
        let unrelated = tmp.path().join("unrelated");
        std::fs::create_dir(&guarded_path).unwrap();
        let metadata = guarded_path.symlink_metadata().unwrap();
        std::fs::rename(&guarded_path, &original_path).unwrap();
        std::fs::create_dir(&unrelated).unwrap();
        std::os::unix::fs::symlink(&unrelated, &guarded_path).unwrap();

        let guard = SessionSocketDir {
            path: guarded_path.clone(),
            device: metadata.dev(),
            inode: metadata.ino(),
            _lock: None,
        };
        drop(guard);

        assert!(guarded_path.is_symlink());
        assert!(original_path.is_dir());
        assert!(unrelated.is_dir());
    }

    #[test]
    fn scratch_dir_cleanup_refuses_replaced_path() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let scratch = ScratchDir::create(&home).unwrap();
        let path = scratch.path().to_path_buf();
        let moved = home.join("moved-scratch");
        let victim = home.join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("keep.txt"), "keep").unwrap();

        std::fs::rename(&path, &moved).unwrap();
        std::os::unix::fs::symlink(&victim, &path).unwrap();

        drop(scratch);

        assert!(path.is_symlink());
        assert!(victim.join("keep.txt").exists());
    }

    #[test]
    fn mode_0300_dir_is_repaired_and_cleaned_up() {
        use std::os::unix::fs::PermissionsExt;

        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let dir = home.join("no-read-dir");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();

        validate_dir_safety(&dir, "test dir").expect("mode 0300 dir should be repaired to 0700");
        let mode = dir.symlink_metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let scratch = ScratchDir::create(&home).unwrap();
        let scratch_path = scratch.path().to_path_buf();
        std::fs::write(scratch_path.join("file.txt"), "data").unwrap();
        std::fs::set_permissions(&scratch_path, std::fs::Permissions::from_mode(0o300)).unwrap();
        drop(scratch);
        assert!(
            !scratch_path.exists(),
            "mode 0300 scratch dir must still be removed on drop"
        );
    }
}
