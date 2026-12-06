//! ⟨M06 W3⟩ The one authorized_keys safety module (ADR-0005 §3.3; ADR-0012 §3.5
//! ⟨2026-11-21⟩, ruling 8 (c); ADR-0006 §18.7 reading (c)). Both writers use it: the
//! enrollment writer ([`crate::post_image`], whose remote script runs on the destination
//! and whose post-write checks are the rules here) and the runner's management-line writer
//! (`heimdall_runtime::paired_lines`, a local edit through [`local`]).
//!
//! **The rules** (pure; the first half of this file). A caller names *its* lines with a
//! selector over one raw line (its bytes without the `\n`; a `\r` stays part of the line):
//! * [`selected`], [`without`], [`with_line`], [`append_bytes`]: byte-preserving line
//!   selection and post-image construction. Removing a line removes its bytes and its own
//!   `\n`, nothing else.
//! * [`check_added`]: after an add or a rewrite, exactly one selected line, equal to the
//!   line byte for byte, and the content without it starts with the inspected image (an
//!   administrator append landing after ours is allowed).
//! * [`check_removed`]: after a removal, no selected line, and the content starts with the
//!   post-image.
//!
//! **The local file operations** ([`local`], Unix only; the one place in this otherwise
//! pure crate that touches a file, so the steps exist once):
//! * every read is bounded ([`local::MAX_BYTES`]), regular-file only, and never follows a
//!   symlink or blocks on a FIFO or device;
//! * **add**: one write through `O_APPEND`, never a rewrite; a missing file is created
//!   exclusively, mode 0600, inside an existing owner-only directory;
//! * **rewrite and remove**: compare, then rename. The target's identity, size,
//!   modification time and content are checked again immediately before the rename, and any
//!   difference abandons the edit;
//! * a file that is a symlink, has more than one link, is not owned by the account, or sits
//!   in a directory writable by others is never written (add included);
//! * ⟨W-RC1 U3; T03A-02⟩ the directory is opened from `/` one component at a time, and
//!   every ancestor above the account's home must pass sshd's `StrictModes` rule (owned by
//!   root or the account; not writable by group or others unless a root-owned sticky
//!   directory). The directory's own parent, when the account owns it, gets an owner-only
//!   check: in sshd's default layout it is the home, which ADR-0006 §18.7 reports as
//!   `strict_modes` and leaves as it is. In any other layout the account-owned directory in
//!   that position gets the same owner-only check, and sshd's own `StrictModes` still
//!   refuses a group-writable one at login. Every later step
//!   (open, create, rename, unlink) is relative to that descriptor, never following a link
//!   at the file's own name;
//! * ⟨T03A-05⟩ a rewrite gives the staged file the preimage's group and mode and verifies
//!   its owner, group and mode before the rename. As ADR-0005 §3.3 requires ("a registry
//!   that ... carries ACLs or labels Heimdall cannot reproduce is not rewritten; the owner
//!   gets exact manual instructions instead"), a preimage with an ACL or any other
//!   extended attribute (on Linux; only a `security.selinux` label equal to the staged
//!   file's is kept), is refused unchanged with
//!   [`local::manual_instructions`]; so is one that group or others can write;
//! * **after every write** the file is read again and checked with the rules above.
//!
//! **Disclosed limit** (ADR-0005 §3.3): an administrator write landing between the final
//! check and the rename is lost; the window is two system calls.

use crate::line::lines;

/// The lines of `content` that `ours` selects, without their terminator.
pub fn selected(content: &[u8], ours: impl Fn(&[u8]) -> bool) -> Vec<&[u8]> {
    lines(content).filter(|l| ours(l)).collect()
}

/// `content` minus exactly the lines `ours` selects (each with its own `\n`); every other
/// byte kept, in order.
pub fn without(content: &[u8], ours: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len());
    for piece in content.split_inclusive(|b| *b == b'\n') {
        if !ours(piece.strip_suffix(b"\n").unwrap_or(piece)) {
            out.extend_from_slice(piece);
        }
    }
    out
}

/// The bytes an add appends to `pre`: `line` and its `\n`, with a leading newline only
/// when `pre` does not end with one.
#[must_use]
pub fn append_bytes(pre: &[u8], line: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(line.len() + 2);
    if !pre.is_empty() && !pre.ends_with(b"\n") {
        out.push(b'\n');
    }
    out.extend_from_slice(line);
    out.push(b'\n');
    out
}

/// `base` followed by `line` on its own line.
#[must_use]
pub fn with_line(base: &[u8], line: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    out.extend_from_slice(&append_bytes(base, line));
    out
}

/// Why a post-write check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PostCheckError {
    /// The selected lines are not what the write should have left: not exactly the one
    /// line after an add, or any at all after a removal.
    Lines {
        /// How many lines the selector matched.
        selected: usize,
    },
    /// The rest of the content neither equals nor starts with the inspected image.
    Prefix,
}

/// The re-read check after an add or a rewrite (module docs). `rest_starts_with_image`
/// receives the content without the selected line and answers whether it starts with the
/// image inspected before the write (by bytes or by digest).
///
/// # Errors
/// [`PostCheckError`].
pub fn check_added(
    post: &[u8],
    ours: impl Fn(&[u8]) -> bool,
    line: &[u8],
    rest_starts_with_image: impl FnOnce(&[u8]) -> bool,
) -> Result<(), PostCheckError> {
    let have = selected(post, &ours);
    if have.len() != 1 || have[0] != line {
        return Err(PostCheckError::Lines {
            selected: have.len(),
        });
    }
    if rest_starts_with_image(&without(post, &ours)) {
        Ok(())
    } else {
        Err(PostCheckError::Prefix)
    }
}

/// The re-read check after a removal (module docs). `starts_with_image` answers whether
/// the content starts with the post-image (by bytes or by digest).
///
/// # Errors
/// [`PostCheckError`].
pub fn check_removed(
    post: &[u8],
    ours: impl Fn(&[u8]) -> bool,
    starts_with_image: impl FnOnce(&[u8]) -> bool,
) -> Result<(), PostCheckError> {
    let count = selected(post, ours).len();
    if count != 0 {
        return Err(PostCheckError::Lines { selected: count });
    }
    if starts_with_image(post) {
        Ok(())
    } else {
        Err(PostCheckError::Prefix)
    }
}

/// The local file operations (module docs).
#[cfg(unix)]
pub mod local {
    use std::collections::VecDeque;
    use std::ffi::{OsStr, OsString};
    use std::fs::{File, Metadata, OpenOptions};
    use std::io::{Read as _, Write as _};
    use std::os::unix::ffi::OsStringExt as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::path::{Component, Path};
    use std::sync::atomic::{AtomicU64, Ordering};

    use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;

    use super::{append_bytes, check_added, check_removed, selected, with_line, without};

    /// The most bytes a keys file may hold to be read or written: the enrollment
    /// protocol's registry bound ([`crate::hm1::MAX_CONTENT_BYTES`]).
    pub const MAX_BYTES: usize = crate::hm1::MAX_CONTENT_BYTES;

    /// Why a file is not read or written.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Refused {
        /// The path is a symlink.
        Symlink,
        /// Not a regular file (a directory, FIFO, socket or device).
        NotRegular,
        /// More than one link.
        HardLinked,
        /// Not owned by the account.
        NotOwned,
        /// The directory is missing, not a directory, not the account's, or writable by
        /// others; or one of its ancestors fails the `StrictModes` rule ([`put`]'s docs).
        Directory,
        /// Larger than the bound (or the write would make it so).
        TooLarge,
        /// ⟨T03A-05⟩ A rewrite would replace a file that group or other accounts can write.
        /// Such a file is never rewritten (sshd's `StrictModes` refuses it too), and its
        /// mode is not carried over. [`manual_instructions`] says what to do.
        UnsafeMode,
        /// ⟨T03A-05; ADR-0005 §3.3⟩ A rewrite would not keep what the file carries: an
        /// access control list, an extended attribute, or a security label the replacement
        /// file does not have, or
        /// an owner, group or mode that cannot be set on it. Nothing was changed;
        /// [`manual_instructions`] says what to do.
        Unreproducible,
    }

    /// Why a local operation did not complete.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum LocalError {
        /// The file is one this module never reads or writes; nothing was changed.
        Refused(Refused),
        /// The file changed concurrently (the compare step, an exclusive create that
        /// lost, or the re-read check). Never retried blindly.
        Changed,
        /// Any other I/O failure.
        Io(std::io::ErrorKind),
    }

    fn io(e: std::io::Error) -> LocalError {
        LocalError::Io(e.kind())
    }

    fn errno(e: Errno) -> LocalError {
        io(e.into())
    }

    /// ⟨T03A-05; ADR-0005 §3.3⟩ The owner's manual instructions for a rewrite this module
    /// refuses because it cannot keep the file's permissions ([`Refused::UnsafeMode`],
    /// [`Refused::Unreproducible`]); `None` for every other outcome.
    #[must_use]
    pub fn manual_instructions(why: Refused, path: &Path) -> Option<String> {
        let path = path.display();
        let edit = format!(
            "To make the change by hand, edit {path} in place with an editor that keeps the \
             file's owner, group, permissions, access control list and security label: delete \
             the line or lines Heimdall manages for this client (they carry its client marker) \
             and, when the client is being activated, add its new line; keep every other line \
             as it is."
        );
        match why {
            Refused::UnsafeMode => Some(format!(
                "Heimdall did not rewrite {path}: other accounts can write to it, and sshd's \
                 StrictModes rejects such a file. Remove their write permission \
                 (chmod go-w {path}), then let Heimdall retry. {edit}"
            )),
            Refused::Unreproducible => Some(format!(
                "Heimdall did not rewrite {path}: it carries an access control list, an \
                 extended attribute or a security label, or a group or mode, that a \
                 replacement file would not keep, so the file was left unchanged. {edit} \
                 Alternatively, remove the access control list (setfacl -b {path}) and the \
                 extended attributes (list them with getfattr -d -m - {path}; remove each \
                 except security.selinux with setfattr -x <name> {path}), then let Heimdall retry."
            )),
            _ => None,
        }
    }

    /// A file as read: its bytes and the metadata of the descriptor they came from.
    #[derive(Debug)]
    pub struct Snapshot {
        /// The content.
        pub bytes: Vec<u8>,
        meta: Metadata,
    }

    /// What [`put`] did.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Put {
        /// The one selected line already equals the line; nothing was written.
        Unchanged,
        /// The file did not exist and was created exclusively.
        Created,
        /// The line was appended.
        Appended,
        /// Selected lines existed and differed: compare, then rename.
        Rewritten,
    }

    /// `O_NONBLOCK`: opening a FIFO or a device never blocks; a regular file is unaffected.
    const OPEN_FLAGS: i32 = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

    /// The same flags for an open relative to the pinned directory.
    const READ_AT: OFlags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC)
        .union(OFlags::NONBLOCK);
    const APPEND_AT: OFlags = OFlags::WRONLY
        .union(OFlags::APPEND)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC)
        .union(OFlags::NONBLOCK);
    const CREATE_AT: OFlags = OFlags::WRONLY
        .union(OFlags::CREATE)
        .union(OFlags::EXCL)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    /// The directory holding the file: read access, for its `fsync` after a rename.
    const PARENT_AT: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    /// An ancestor only needs search access (`O_PATH` where the platform has it).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const ANCESTOR_AT: OFlags = OFlags::PATH
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const ANCESTOR_AT: OFlags = PARENT_AT;
    /// How many root-owned symbolic links ([`open_parent`]) a path may pass through.
    const MAX_LINKS: usize = 8;

    /// An open failure: a symlink at the path is a refusal, anything else I/O.
    fn open_error(path: &Path, e: std::io::Error) -> LocalError {
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => LocalError::Refused(Refused::Symlink),
            _ => io(e),
        }
    }

    /// The bytes behind an open descriptor: a regular file of at most `max` bytes.
    fn snapshot(f: &File, max: usize) -> Result<Snapshot, LocalError> {
        let meta = f.metadata().map_err(io)?;
        if !meta.is_file() {
            return Err(LocalError::Refused(Refused::NotRegular));
        }
        let bound = u64::try_from(max).unwrap_or(u64::MAX);
        if meta.len() > bound {
            return Err(LocalError::Refused(Refused::TooLarge));
        }
        let mut bytes = Vec::new();
        f.take(bound.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(io)?;
        if bytes.len() > max {
            return Err(LocalError::Refused(Refused::TooLarge));
        }
        Ok(Snapshot { bytes, meta })
    }

    /// Read `path` without following a symlink: a regular file of at most `max` bytes.
    /// `None` when it does not exist.
    ///
    /// # Errors
    /// [`LocalError::Refused`] for a symlink, a non-regular file or one past `max`
    /// (nothing is read from a FIFO or device, and the call never blocks on one);
    /// [`LocalError::Io`] otherwise.
    pub fn read(path: &Path, max: usize) -> Result<Option<Snapshot>, LocalError> {
        let f = match OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_FLAGS)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(open_error(path, e)),
        };
        snapshot(&f, max).map(Some)
    }

    /// ⟨T03A-02⟩ The ancestor rule, as sshd's `StrictModes` applies it: owned by root or
    /// the account, and not writable by group or others unless it is a root-owned sticky
    /// directory (`/tmp`).
    fn ancestor_passes(meta: &Metadata, uid: u32) -> bool {
        let (owner, mode) = (meta.uid(), meta.mode());
        meta.is_dir()
            && (owner == 0 || owner == uid)
            && (mode & 0o022 == 0 || (owner == 0 && mode & 0o1000 != 0))
    }

    /// The directory holding the file: the account's, not writable by others.
    fn parent_passes(meta: &Metadata, uid: u32) -> bool {
        meta.is_dir() && meta.uid() == uid && meta.mode() & 0o022 == 0
    }

    /// The normal components of `path`; any `.` or `..` refuses.
    fn components(path: &Path) -> Result<VecDeque<OsString>, LocalError> {
        let mut out = VecDeque::new();
        for c in path.components() {
            match c {
                Component::RootDir => {}
                Component::Normal(n) => out.push_back(n.to_os_string()),
                _ => return Err(LocalError::Refused(Refused::Directory)),
            }
        }
        Ok(out)
    }

    fn open_root(uid: u32) -> Result<File, LocalError> {
        let refused = LocalError::Refused(Refused::Directory);
        let root = File::from(
            rfs::openat(rfs::CWD, "/", ANCESTOR_AT, Mode::empty()).map_err(|_| refused)?,
        );
        if !ancestor_passes(&root.metadata().map_err(|_| refused)?, uid) {
            return Err(refused);
        }
        Ok(root)
    }

    /// ⟨T03A-02⟩ Open the directory holding the absolute `path`, one component at a time
    /// from `/`, each relative to the last and never through a link, and check each:
    /// every ancestor by [`ancestor_passes`], the directory itself by [`parent_passes`].
    /// The directory's own parent, when the account owns it, gets an owner-only check. In
    /// sshd's default layout it is the account's home: the M09 ruling checks the ancestors
    /// *above* the home, and a group-writable home is reported (ADR-0006 §18.7,
    /// `strict_modes`), not refused. In any other layout the account-owned directory in that
    /// position gets the same check, and sshd's own `StrictModes` still refuses a
    /// group-writable one at login (writes go through the verified descriptor either way).
    /// A root-owned symbolic link on the way (macOS's `/var` and `/tmp`) is followed when
    /// its target has no `.` or `..` component; any other link refuses. Every later step
    /// works relative to the returned descriptor, so swapping an ancestor afterwards
    /// redirects nothing.
    fn open_parent(path: &Path, uid: u32) -> Result<(File, &OsStr), LocalError> {
        let refused = LocalError::Refused(Refused::Directory);
        let name = path.file_name().ok_or(refused)?;
        if !path.is_absolute() {
            return Err(refused);
        }
        let mut rest = components(path.parent().ok_or(refused)?)?;
        let mut dir = open_root(uid)?;
        let (mut links, mut reached) = (0, false);
        while let Some(c) = rest.pop_front() {
            let st = rfs::statat(&dir, &c, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| refused)?;
            if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
                links += 1;
                if st.st_uid != 0 || links > MAX_LINKS {
                    return Err(refused);
                }
                let target = rfs::readlinkat(&dir, &c, Vec::new()).map_err(|_| refused)?;
                let target = std::path::PathBuf::from(OsString::from_vec(target.into_bytes()));
                let mut parts = components(&target)?;
                if target.is_absolute() {
                    dir = open_root(uid)?;
                }
                parts.extend(rest);
                rest = parts;
                reached = false;
                continue;
            }
            let last = rest.is_empty();
            let home = rest.len() == 1;
            let next = File::from(
                rfs::openat(
                    &dir,
                    &c,
                    if last { PARENT_AT } else { ANCESTOR_AT },
                    Mode::empty(),
                )
                .map_err(|_| refused)?,
            );
            let meta = next.metadata().map_err(|_| refused)?;
            let passes = if last {
                parent_passes(&meta, uid)
            } else if home && meta.uid() == uid {
                meta.is_dir()
            } else {
                ancestor_passes(&meta, uid)
            };
            if !passes {
                return Err(refused);
            }
            dir = next;
            reached = last;
        }
        if reached {
            Ok((dir, name))
        } else {
            Err(refused)
        }
    }

    /// Open `name` in `dir` with `flags`; `None` when it does not exist, a symlink is a
    /// refusal.
    fn open_at(dir: &File, name: &OsStr, flags: OFlags) -> Result<Option<File>, LocalError> {
        match rfs::openat(dir, name, flags, Mode::empty()) {
            Ok(fd) => Ok(Some(File::from(fd))),
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(match rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => {
                    LocalError::Refused(Refused::Symlink)
                }
                _ => errno(e),
            }),
        }
    }

    /// [`read`], relative to the pinned directory; the descriptor comes back too.
    fn read_at(dir: &File, name: &OsStr) -> Result<Option<(File, Snapshot)>, LocalError> {
        let Some(f) = open_at(dir, name, READ_AT)? else {
            return Ok(None);
        };
        let s = snapshot(&f, MAX_BYTES)?;
        Ok(Some((f, s)))
    }

    /// A regular file with one link, owned by `uid`.
    fn writable(meta: &Metadata, uid: u32) -> Result<(), LocalError> {
        let why = if !meta.is_file() {
            Refused::NotRegular
        } else if meta.nlink() != 1 {
            Refused::HardLinked
        } else if meta.uid() != uid {
            Refused::NotOwned
        } else {
            return Ok(());
        };
        Err(LocalError::Refused(why))
    }

    fn create_exclusive(dir: &File, name: &OsStr) -> Result<File, Errno> {
        rfs::openat(dir, name, CREATE_AT, Mode::from_raw_mode(0o600)).map(File::from)
    }

    /// Create `name` exclusively (0600) in the pinned directory and write `bytes`.
    fn create(dir: &File, name: &OsStr, bytes: &[u8]) -> Result<(), LocalError> {
        let mut f = create_exclusive(dir, name).map_err(|e| {
            if e == Errno::EXIST {
                LocalError::Changed
            } else {
                errno(e)
            }
        })?;
        f.write_all(bytes).map_err(io)?;
        f.sync_all().map_err(io)
    }

    /// Append `bytes` in one write through `O_APPEND` (never a rewrite).
    fn append(dir: &File, name: &OsStr, uid: u32, bytes: &[u8]) -> Result<(), LocalError> {
        let mut f =
            open_at(dir, name, APPEND_AT)?.ok_or(LocalError::Io(std::io::ErrorKind::NotFound))?;
        writable(&f.metadata().map_err(io)?, uid)?;
        f.write_all(bytes).map_err(io)?;
        f.sync_all().map_err(io)
    }

    /// The compare step's identity: the same inode, size and modification time, and the
    /// same mode, owner and group, so a concurrent `chmod` or `chown` (which changes
    /// neither the bytes nor the modification time) is a change too and is not undone by
    /// the rename of a replacement staged with the old ones.
    pub(super) fn same_file(a: &Metadata, b: &Metadata) -> bool {
        a.dev() == b.dev()
            && a.ino() == b.ino()
            && a.mode() == b.mode()
            && a.uid() == b.uid()
            && a.gid() == b.gid()
            && a.len() == b.len()
            && a.mtime() == b.mtime()
            && a.mtime_nsec() == b.mtime_nsec()
    }

    /// A new exclusive owner-only file beside `name`. The name only has to be unused:
    /// the directory is owner-only and the create is exclusive.
    fn temporary(dir: &File, name: &str) -> Result<(OsString, File), LocalError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        for _ in 0..16 {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let tmp = OsString::from(format!(".{name}.hm-{:x}-{t:x}-{n:x}", std::process::id()));
            match create_exclusive(dir, &tmp) {
                Ok(f) => return Ok((tmp, f)),
                Err(Errno::EXIST) => {}
                Err(e) => return Err(errno(e)),
            }
        }
        Err(LocalError::Io(std::io::ErrorKind::AlreadyExists))
    }

    /// ⟨T03A-05⟩ Give the staged file the preimage's group and mode, then verify its
    /// owner, group and mode against the preimage's.
    fn stage_metadata(staged: &File, pre: &Metadata) -> Result<(), LocalError> {
        let unreproducible = LocalError::Refused(Refused::Unreproducible);
        let mode = pre.mode() & 0o7777;
        if staged.metadata().map_err(io)?.gid() != pre.gid() {
            rfs::fchown(staged, None, Some(rfs::Gid::from_raw(pre.gid()))).map_err(|e| {
                if e == Errno::PERM {
                    unreproducible
                } else {
                    errno(e)
                }
            })?;
        }
        // After the group: a change of group can clear the set-ID bits.
        let raw = rfs::RawMode::try_from(mode).map_err(|_| unreproducible)?;
        rfs::fchmod(staged, Mode::from_raw_mode(raw)).map_err(errno)?;
        let now = staged.metadata().map_err(io)?;
        if now.uid() != pre.uid() || now.gid() != pre.gid() || now.mode() & 0o7777 != mode {
            return Err(unreproducible);
        }
        Ok(())
    }

    /// ⟨T03A-05⟩ An extended attribute's value; `None` when it is absent or the file
    /// system has none.
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    fn xattr(f: &File, name: &str) -> Result<Option<Vec<u8>>, LocalError> {
        #[cfg(target_vendor = "apple")]
        const ABSENT: Errno = Errno::NOATTR;
        #[cfg(not(target_vendor = "apple"))]
        const ABSENT: Errno = Errno::NODATA;
        let absent = |e: Errno| e == ABSENT || e == Errno::NOTSUP || e == Errno::OPNOTSUPP;
        let len = match rfs::fgetxattr_query(f, name) {
            Ok(len) => len,
            Err(e) if absent(e) => return Ok(None),
            Err(e) => return Err(errno(e)),
        };
        let mut value = vec![0; len];
        match rfs::fgetxattr(f, name, &mut value[..]) {
            Ok(n) => {
                value.truncate(n);
                Ok(Some(value))
            }
            Err(e) if absent(e) => Ok(None),
            Err(e) => Err(errno(e)),
        }
    }

    /// ⟨W-RC1 U3 follow-up⟩ The names of every extended attribute on `f` (an ACL is one:
    /// `system.posix_acl_access`, `system.nfs4_acl`); none when the file system has none.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn xattr_names(f: &File) -> Result<Vec<Vec<u8>>, LocalError> {
        let none = |e: Errno| e == Errno::NOTSUP || e == Errno::OPNOTSUPP;
        let len = match rfs::flistxattr_query(f) {
            Ok(len) => len,
            Err(e) if none(e) => return Ok(Vec::new()),
            Err(e) => return Err(errno(e)),
        };
        let mut list = vec![0; len];
        // A list that grew since the query fails with ERANGE: refused, never guessed at.
        let n = rfs::flistxattr(f, &mut list[..]).map_err(errno)?;
        list.truncate(n);
        Ok(list
            .split(|b| *b == 0)
            .filter(|n| !n.is_empty())
            .map(<[u8]>::to_vec)
            .collect())
    }

    /// The one attribute a rewrite keeps: the label the staged file gets anyway.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const LABEL: &str = "security.selinux";

    /// ⟨T03A-05; ADR-0005 §3.3; W-RC1 U3 follow-up⟩ Linux: a rename keeps no extended
    /// attribute, so a registry carrying any (an ACL, NFSv4 ACL, `user.*`, IMA, ...) is not
    /// replaced, except a `security.selinux` label equal to the one the staged file got; the
    /// staged file must carry nothing else either (an ACL inherited from a default ACL).
    /// Refusing rather than copying `user.*` attributes: a copy is not atomic with the
    /// rename, other namespaces (`trusted.*`, `security.*`) cannot be set unprivileged, and
    /// the registry would then hold a mix. Read from the compare step's descriptor,
    /// immediately before the rename.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn attributes_kept(pre: &File, staged: &File) -> Result<(), LocalError> {
        let unreproducible = LocalError::Refused(Refused::Unreproducible);
        for f in [pre, staged] {
            if xattr_names(f)?
                .iter()
                .any(|n| n.as_slice() != LABEL.as_bytes())
            {
                return Err(unreproducible);
            }
        }
        if xattr(pre, LABEL)? != xattr(staged, LABEL)? {
            return Err(unreproducible);
        }
        Ok(())
    }

    /// ⟨T03A-05⟩ macOS: the ACL as `com.apple.acl.text`. **Residual:** the system does not
    /// expose ACLs through the extended attribute interface (measured on Darwin 27.2: absent
    /// on a file with a `chmod +a` entry), so this finds none and a rewrite there drops an
    /// ACL; other attributes are not checked. macOS runs no runner (ADR-0012 §4 item 1).
    #[cfg(target_vendor = "apple")]
    fn attributes_kept(pre: &File, staged: &File) -> Result<(), LocalError> {
        const ACL: &str = "com.apple.acl.text";
        if xattr(pre, ACL)?.is_some() || xattr(staged, ACL)?.is_some() {
            return Err(LocalError::Refused(Refused::Unreproducible));
        }
        Ok(())
    }

    /// **Residual:** on other Unix systems (the BSDs, illumos) rustix has no extended
    /// attribute interface, so nothing is checked and a rewrite drops ACLs and attributes.
    /// None of them runs a runner (ADR-0012 §4 item 1).
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    fn attributes_kept(_: &File, _: &File) -> Result<(), LocalError> {
        Ok(())
    }

    /// Compare, then rename (module docs): replace `path`, read as `pre`, by `post`.
    /// The edit is abandoned ([`LocalError::Changed`]) when the file is no longer what
    /// `pre` holds immediately before the rename; no temporary file is left behind.
    ///
    /// # Errors
    /// [`LocalError`]; nothing is renamed on any error.
    pub fn rewrite(path: &Path, uid: u32, pre: &Snapshot, post: &[u8]) -> Result<(), LocalError> {
        let (dir, name) = open_parent(path, uid)?;
        rewrite_at(&dir, name, uid, pre, post)
    }

    /// [`rewrite`] in the pinned directory. ⟨T03A-05⟩ The staged file gets the
    /// preimage's group and mode and is verified before the rename; a preimage others can
    /// write, or one whose ACL, label, group or mode the staged file cannot carry, is
    /// refused and left unchanged.
    fn rewrite_at(
        dir: &File,
        name: &OsStr,
        uid: u32,
        pre: &Snapshot,
        post: &[u8],
    ) -> Result<(), LocalError> {
        writable(&pre.meta, uid)?;
        if pre.meta.mode() & 0o022 != 0 {
            return Err(LocalError::Refused(Refused::UnsafeMode));
        }
        if post.len() > MAX_BYTES {
            return Err(LocalError::Refused(Refused::TooLarge));
        }
        let text = name
            .to_str()
            .ok_or(LocalError::Io(std::io::ErrorKind::InvalidInput))?;
        let (tmp, mut f) = temporary(dir, text)?;
        let mut finish = || {
            f.write_all(post).map_err(io)?;
            stage_metadata(&f, &pre.meta)?;
            f.sync_all().map_err(io)?;
            // The compare step, immediately before the rename.
            match read_at(dir, name) {
                Ok(Some((now_f, now)))
                    if now.bytes == pre.bytes && same_file(&pre.meta, &now.meta) =>
                {
                    attributes_kept(&now_f, &f)?;
                }
                _ => return Err(LocalError::Changed),
            }
            rfs::renameat(dir, &tmp, dir, name).map_err(errno)
        };
        if let Err(e) = finish() {
            let _ = rfs::unlinkat(dir, &tmp, AtFlags::empty());
            return Err(e);
        }
        rfs::fsync(dir).map_err(errno)
    }

    fn reread(dir: &File, name: &OsStr) -> Result<Vec<u8>, LocalError> {
        Ok(read_at(dir, name)?.ok_or(LocalError::Changed)?.1.bytes)
    }

    /// Make `line` the one line `ours` selects in `path` (module docs): create, append,
    /// or compare-then-rename, then the re-read check.
    ///
    /// ⟨T03A-02⟩ Before anything is read, the directory holding `path` is opened from `/`
    /// one component at a time and every ancestor above the account's home is checked as
    /// sshd's `StrictModes` does (owned by root or the account; not writable by group or
    /// others unless a root-owned sticky directory; the home's mode is reported by the
    /// caller, not refused); every later step is relative to that descriptor,
    /// and the file's own name is never followed through a link.
    ///
    /// # Errors
    /// [`LocalError`]. After `Changed` the file may or may not hold the line; the caller
    /// reconciles, never retries blindly.
    pub fn put(
        path: &Path,
        uid: u32,
        ours: impl Fn(&[u8]) -> bool,
        line: &[u8],
    ) -> Result<Put, LocalError> {
        let (dir, name) = open_parent(path, uid)?;
        let (did, base) = match read_at(&dir, name)? {
            None => {
                create(&dir, name, &with_line(&[], line))?;
                (Put::Created, Vec::new())
            }
            Some((_, pre)) => {
                let have = selected(&pre.bytes, &ours);
                if have.len() == 1 && have[0] == line {
                    return Ok(Put::Unchanged);
                }
                let added = have.is_empty();
                let base = without(&pre.bytes, &ours);
                if base.len() + line.len() + 2 > MAX_BYTES {
                    return Err(LocalError::Refused(Refused::TooLarge));
                }
                if added {
                    append(&dir, name, uid, &append_bytes(&pre.bytes, line))?;
                    (Put::Appended, base)
                } else {
                    rewrite_at(&dir, name, uid, &pre, &with_line(&base, line))?;
                    (Put::Rewritten, base)
                }
            }
        };
        check_added(&reread(&dir, name)?, &ours, line, |rest| {
            rest.starts_with(&base)
        })
        .map_err(|_| LocalError::Changed)?;
        Ok(did)
    }

    /// Remove every line `ours` selects from `path` (compare, then rename, then the
    /// re-read check), in the directory [`put`] pins the same way. `false` when there was
    /// nothing to remove (or no file).
    ///
    /// # Errors
    /// [`LocalError`].
    pub fn remove(path: &Path, uid: u32, ours: impl Fn(&[u8]) -> bool) -> Result<bool, LocalError> {
        // No file (or no directory) is nothing to remove, as before the directory is pinned.
        if read(path, MAX_BYTES)?.is_none() {
            return Ok(false);
        }
        let (dir, name) = open_parent(path, uid)?;
        let Some((_, pre)) = read_at(&dir, name)? else {
            return Ok(false);
        };
        if selected(&pre.bytes, &ours).is_empty() {
            return Ok(false);
        }
        let base = without(&pre.bytes, &ours);
        rewrite_at(&dir, name, uid, &pre, &base)?;
        check_removed(&reread(&dir, name)?, &ours, |post| post.starts_with(&base))
            .map_err(|_| LocalError::Changed)?;
        Ok(true)
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};

    use super::local::{self, LocalError, MAX_BYTES, Put, Refused};

    const OURS: &[u8] = b"key-one tag:ours";

    fn ours(l: &[u8]) -> bool {
        l.ends_with(b" tag:ours")
    }

    /// A scratch owner-only directory under the system temporary directory, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "hm-keys-file-{tag}-{}-{:x}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            Scratch(dir)
        }
        fn file(&self) -> PathBuf {
            self.0.join("authorized_keys")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn uid(dir: &Path) -> u32 {
        std::fs::metadata(dir).unwrap().uid()
    }

    /// ⟨M06 W3; M06-W2-R03⟩ Through the shared API a symlink and a hard link are refused
    /// by every operation, the add included (the stricter of the two former
    /// implementations: the enrollment script refuses a hard-linked registry before an
    /// append as well), and the link's target is untouched.
    #[test]
    fn links_are_refused_by_every_operation() {
        let s = Scratch::new("links");
        let (path, uid) = (s.file(), uid(&s.0));
        std::fs::write(&path, "user line\n").unwrap();
        let link = s.0.join("elsewhere");
        std::fs::hard_link(&path, &link).unwrap();
        let hard = Err(LocalError::Refused(Refused::HardLinked));
        assert_eq!(local::put(&path, uid, ours, OURS), hard, "append");
        std::fs::write(&path, "user line\nold tag:ours\n").unwrap();
        assert_eq!(local::put(&path, uid, ours, OURS), hard, "rewrite");
        assert_eq!(
            local::remove(&path, uid, ours).map(|_| ()),
            hard.map(|_| ())
        );
        assert_eq!(
            std::fs::read_to_string(&link).unwrap(),
            "user line\nold tag:ours\n"
        );
        std::fs::remove_file(&link).unwrap();
        let real = s.0.join("real");
        std::fs::rename(&path, &real).unwrap();
        std::os::unix::fs::symlink(&real, &path).unwrap();
        let sym = LocalError::Refused(Refused::Symlink);
        assert_eq!(local::read(&path, MAX_BYTES).map(|_| ()), Err(sym));
        assert_eq!(local::put(&path, uid, ours, OURS), Err(sym));
        assert_eq!(local::remove(&path, uid, ours), Err(sym));
        assert_eq!(
            std::fs::read_to_string(&real).unwrap(),
            "user line\nold tag:ours\n"
        );
        // A dangling symlink is not "no file": nothing is created through it.
        std::fs::remove_file(&real).unwrap();
        assert_eq!(local::put(&path, uid, ours, OURS), Err(sym));
        assert!(!real.exists());
    }

    /// ⟨M06-W2-R03⟩ A read is bounded and regular-file only: an oversized file, a
    /// directory and a FIFO are refused, and the FIFO does not block the reader.
    #[test]
    fn reads_are_bounded_and_regular_files_only() {
        let s = Scratch::new("reads");
        let path = s.file();
        std::fs::write(&path, vec![b'a'; 65]).unwrap();
        assert_eq!(
            local::read(&path, 64).map(|_| ()),
            Err(LocalError::Refused(Refused::TooLarge))
        );
        assert_eq!(local::read(&path, 65).unwrap().unwrap().bytes.len(), 65);
        assert_eq!(
            local::read(&s.0, MAX_BYTES).map(|_| ()),
            Err(LocalError::Refused(Refused::NotRegular))
        );
        let fifo = s.0.join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        assert_eq!(
            local::read(&fifo, MAX_BYTES).map(|_| ()),
            Err(LocalError::Refused(Refused::NotRegular))
        );
        assert!(
            local::read(&s.0.join("absent"), MAX_BYTES)
                .unwrap()
                .is_none()
        );
        // A write that would pass the bound is refused before anything is written.
        std::fs::write(&path, vec![b'a'; MAX_BYTES - 4]).unwrap();
        assert_eq!(
            local::put(&path, uid(&s.0), ours, OURS),
            Err(LocalError::Refused(Refused::TooLarge))
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            (MAX_BYTES - 4) as u64
        );
    }

    /// The whole procedure through the one API: exclusive create, append with the leading
    /// newline, compare-then-rename, removal; and a directory writable by others is never
    /// written into.
    #[test]
    fn put_and_remove_follow_the_procedure() {
        let s = Scratch::new("put");
        let (path, uid) = (s.file(), uid(&s.0));
        assert_eq!(local::put(&path, uid, ours, OURS), Ok(Put::Created));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(local::put(&path, uid, ours, OURS), Ok(Put::Unchanged));
        assert_eq!(local::remove(&path, uid, ours), Ok(true));
        assert_eq!(local::remove(&path, uid, ours), Ok(false));
        std::fs::write(&path, "user\r\nlast").unwrap();
        assert_eq!(local::put(&path, uid, ours, OURS), Ok(Put::Appended));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"user\r\nlast\nkey-one tag:ours\n"
        );
        assert_eq!(
            local::put(&path, uid, ours, b"key-two tag:ours"),
            Ok(Put::Rewritten)
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"user\r\nlast\nkey-two tag:ours\n"
        );
        std::fs::set_permissions(&s.0, std::fs::Permissions::from_mode(0o777)).unwrap();
        let dir = Err(LocalError::Refused(Refused::Directory));
        assert_eq!(local::put(&path, uid, ours, OURS), dir);
        assert_eq!(local::remove(&path, uid, ours).map(|_| ()), dir.map(|_| ()));
        std::fs::set_permissions(&s.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(std::fs::read_dir(&s.0).unwrap().count(), 1, "no temporary");
    }

    /// A group the process may give its own file other than `not`: one of its groups, or
    /// any for root. `None` when it has no other.
    fn other_group(not: u32) -> Option<u32> {
        let out = std::process::Command::new("id").arg("-G").output().unwrap();
        let mut groups: Vec<u32> = String::from_utf8(out.stdout)
            .unwrap()
            .split_whitespace()
            .filter_map(|g| g.parse().ok())
            .collect();
        if rustix::process::geteuid().is_root() {
            groups.push(4242);
        }
        groups.into_iter().find(|g| *g != not)
    }

    /// ⟨W-RC1 ruling 12, review B4⟩ A `chmod` alone changes neither the bytes nor the
    /// modification time, and the compare step still sees a changed file.
    #[test]
    fn a_mode_change_alone_is_a_changed_file() {
        let s = Scratch::new("mode");
        let path = s.file();
        std::fs::write(&path, b"x\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = std::fs::symlink_metadata(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let after = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            (before.mtime(), before.mtime_nsec()),
            (after.mtime(), after.mtime_nsec())
        );
        assert!(local::same_file(&before, &before));
        assert!(!local::same_file(&before, &after));
    }

    /// ⟨W-RC1 U3; T03A-05⟩ A management-line rewrite keeps the registry's mode (0640) and
    /// its group, set to one other than the directory's (on macOS a new file takes the
    /// directory's group, elsewhere the process's), so the staged file must be given both
    /// before the rename; and a registry group or others can write is refused, unchanged.
    #[test]
    fn rewrite_keeps_mode_and_group() {
        let s = Scratch::new("meta");
        let (path, uid) = (s.file(), uid(&s.0));
        std::fs::write(&path, "user line\nold tag:ours\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let dir_gid = std::fs::metadata(&s.0).unwrap().gid();
        let gid = other_group(dir_gid).and_then(|g| {
            std::os::unix::fs::chown(&path, None, Some(g))
                .ok()
                .map(|()| g)
        });
        let ino = std::fs::metadata(&path).unwrap().ino();
        assert_eq!(local::put(&path, uid, ours, OURS), Ok(Put::Rewritten));
        let meta = std::fs::metadata(&path).unwrap();
        assert_ne!(meta.ino(), ino, "replaced by a rename");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"user line\nkey-one tag:ours\n"
        );
        assert_eq!(meta.mode() & 0o7777, 0o640, "mode kept");
        assert_eq!(meta.gid(), gid.unwrap_or(dir_gid), "group kept");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert_eq!(
            local::remove(&path, uid, ours),
            Err(LocalError::Refused(Refused::UnsafeMode))
        );
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o7777, 0o660);
        assert_eq!(std::fs::read_dir(&s.0).unwrap().count(), 1, "no temporary");
    }

    /// ⟨W-RC1 U3; T03A-05; ADR-0005 §3.3⟩ A registry carrying a POSIX ACL (set as the
    /// `system.posix_acl_access` attribute, which the owner may do unprivileged) is not
    /// rewritten: refused with manual instructions, the file unchanged. Linux only: macOS
    /// does not expose ACLs through extended attributes.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn an_acl_the_rewrite_cannot_keep_is_refused() {
        let s = Scratch::new("acl");
        let (path, uid) = (s.file(), uid(&s.0));
        let before = b"user line\nold tag:ours\n";
        std::fs::write(&path, before).unwrap();
        // version 2; USER_OBJ rw, USER 65534 r, GROUP_OBJ -, MASK r, OTHER -.
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (0x01u16, 6u16, u32::MAX),
            (0x02, 4, 65534),
            (0x04, 0, u32::MAX),
            (0x10, 4, u32::MAX),
            (0x20, 0, u32::MAX),
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&perm.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        rustix::fs::setxattr(
            &path,
            "system.posix_acl_access",
            &acl,
            rustix::fs::XattrFlags::empty(),
        )
        .expect("the scratch file system takes a POSIX ACL");
        let refused = LocalError::Refused(Refused::Unreproducible);
        assert_eq!(local::put(&path, uid, ours, OURS), Err(refused));
        assert_eq!(local::remove(&path, uid, ours), Err(refused));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(
            rustix::fs::getxattr(&path, "system.posix_acl_access", &mut [0u8; 64][..]).is_ok(),
            "the ACL is still there"
        );
        assert_eq!(std::fs::read_dir(&s.0).unwrap().count(), 1, "no temporary");
        let text = local::manual_instructions(Refused::Unreproducible, &path).unwrap();
        assert!(text.contains(&*path.to_string_lossy()) && text.contains("setfacl -b"));
    }

    /// ⟨W-RC1 U3 follow-up; T03A-05⟩ Any other extended attribute a rename would drop (here
    /// a `user.*` one, which the owner may set) refuses the rewrite and the removal, with
    /// the file, its attribute and its inode unchanged. Linux only.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn an_extended_attribute_the_rewrite_cannot_keep_is_refused() {
        let s = Scratch::new("xattr");
        let (path, uid) = (s.file(), uid(&s.0));
        let before = b"user line\nold tag:ours\n";
        std::fs::write(&path, before).unwrap();
        // ⟨ruling 37⟩ The mode explicitly, as the sibling tests do: under umask 002 the file
        // would be group-writable, and the rewrite refuses that first (UnsafeMode).
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        rustix::fs::setxattr(
            &path,
            "user.origin",
            b"kept",
            rustix::fs::XattrFlags::empty(),
        )
        .expect("the scratch file system takes user.* attributes");
        let ino = std::fs::metadata(&path).unwrap().ino();
        let refused = Err(LocalError::Refused(Refused::Unreproducible));
        assert_eq!(local::put(&path, uid, ours, OURS), refused);
        assert_eq!(
            local::remove(&path, uid, ours).map(|_| ()),
            refused.map(|_| ())
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), ino);
        let mut value = [0u8; 16];
        let n = rustix::fs::getxattr(&path, "user.origin", &mut value[..]).unwrap();
        assert_eq!(&value[..n], b"kept");
        assert_eq!(std::fs::read_dir(&s.0).unwrap().count(), 1, "no temporary");
    }

    /// ⟨W-RC1 U3; T03A-02⟩ Every ancestor of the directory is checked as sshd's
    /// `StrictModes` does: one the account owns that group or others can write (sticky or
    /// not: the sticky exception is root's), or a link the account owns, refuses every
    /// operation, and nothing is created; the same layout under safe ancestors is written.
    /// (The scratch root itself sits under the system temporary directory: on macOS
    /// through `/var`, a root-owned link, and on Linux under `/tmp`, root's sticky 1777.)
    #[test]
    fn an_unsafe_ancestor_is_refused() {
        let s = Scratch::new("ancestor");
        let shared = s.0.join("shared");
        let ssh = shared.join("home").join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        for d in [&shared, &shared.join("home"), &ssh] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = ssh.join("authorized_keys");
        let uid = uid(&s.0);
        let dir = Err(LocalError::Refused(Refused::Directory));
        for mode in [0o777, 0o1777, 0o720, 0o702] {
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(local::put(&path, uid, ours, OURS), dir, "{mode:o}");
            assert!(!path.exists(), "{mode:o}: nothing created");
        }
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        // The home itself (the directory's parent, the account's) may be group-writable:
        // ADR-0006 §18.7 reports it (`strict_modes`) and writes; the ruling's check is for
        // the ancestors above it.
        std::fs::set_permissions(shared.join("home"), std::fs::Permissions::from_mode(0o775))
            .unwrap();
        assert_eq!(local::put(&path, uid, ours, OURS), Ok(Put::Created));
        // Through a link the account owns: refused, whatever it points at.
        let via = s.0.join("via");
        std::os::unix::fs::symlink(&shared, &via).unwrap();
        let linked = via.join("home").join(".ssh").join("authorized_keys");
        assert_eq!(local::put(&linked, uid, ours, b"key-two tag:ours"), dir);
        assert_eq!(
            local::remove(&linked, uid, ours).map(|_| ()),
            dir.map(|_| ())
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"key-one tag:ours\n");
    }
}
