//! The real-filesystem configuration source (m02-plan U3).
//!
//! Non-blocking open, then `fstat`: regular files only (a FIFO include never blocks,
//! `a21_fifo_include_does_not_block`); symlinks followed as OpenSSH does; the bounds of
//! `heimdall_sshconf::limits::Limits`.
//!
//! * [`read_bounded`]: `stat` first (a FIFO, device or directory is refused unopened),
//!   then an `O_NONBLOCK|O_NOCTTY` open (so a FIFO swapped in after the `stat` opens
//!   without waiting for a writer), then `fstat` on the open file, which must be a
//!   regular file of at most the bound. On Windows a path in the device namespace
//!   (`\\.\…`, `\\?\…`, `//./…`; a named pipe, for example the agent's) is refused
//!   before any call, so reading configuration never connects to a pipe. ⟨W4A-2⟩ On
//!   Windows the path's components are then walked without following any link (a
//!   symbolic link or a junction), and a link whose target names a remote path is refused
//!   before anything is opened through it. Local links are followed, within a bound
//!   ([`read_passive`]).
//! * [`glob_bounded`]: `glob(3)` semantics as OpenSSH calls it (wildcards never match
//!   `/` or a leading `.`), bytewise-sorted, more than the bound refused. A directory
//!   the walk cannot read is an error, not "no match": the tree is then not fully
//!   readable (fail closed; OpenSSH's `glob` would skip it silently).

use std::io::Read;
#[cfg(any(windows, test))]
use std::path::Component;
use std::path::{Path, PathBuf};

use heimdall_sshconf::include::{ConfigSource, SourceBytes, SourceError};
use heimdall_sshconf::limits::Limits;

use crate::env::Env;
use crate::paths::SshPaths;

/// Bounded, read-only access to the real configuration tree.
#[derive(Debug, Clone)]
pub struct BoundedSource {
    paths: SshPaths,
    env: Env,
    limits: Limits,
}

impl BoundedSource {
    /// A source over `paths`, expanding `${VAR}` from `env`.
    #[must_use]
    pub fn new(paths: SshPaths, env: Env, limits: Limits) -> Self {
        Self { paths, env, limits }
    }

    /// The bounds in force.
    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The paths in force.
    #[must_use]
    pub fn paths(&self) -> &SshPaths {
        &self.paths
    }
}

impl ConfigSource for BoundedSource {
    fn allows_local_path(&self, path: &Path) -> bool {
        allows_passive_path(path)
    }

    fn read(&self, path: &Path) -> Result<SourceBytes, SourceError> {
        read_bounded(path, self.limits.file_bytes)
    }

    fn glob(&self, pattern: &Path) -> Result<Vec<PathBuf>, SourceError> {
        glob_bounded(pattern, self.limits.glob_results)
    }

    fn account_home(&self) -> &Path {
        &self.paths.account_home
    }

    fn user_dir(&self) -> &Path {
        &self.paths.user_dir
    }

    fn system_dir(&self) -> &Path {
        &self.paths.system_dir
    }

    fn env(&self, name: &str) -> Option<String> {
        self.env
            .get(name)
            .and_then(|v| v.to_str())
            .map(str::to_owned)
    }

    /// The trait's rule (ADR-0007 §12.17 item 9) over the raw `HOME`, so a value that
    /// is not UTF-8, which `env` cannot show, is still compared and never taken for an
    /// unset `HOME` (fail closed).
    fn include_home(&self) -> Option<&Path> {
        include_home_for(&self.env, &self.paths.account_home)
    }
}

/// The home an `Include`'s `~` and a relative user `Include` resolve under for this
/// environment (ADR-0007 §12.17 item 9; `ConfigSource::include_home`): the account home
/// when `HOME` is unset (`glob(3)` falls back to the account database) or names it,
/// `None` when `HOME` is anything else. `None` makes those includes undetermined, and
/// the doctor reports `home_mismatch`.
#[must_use]
pub fn include_home_for<'a>(env: &Env, account_home: &'a Path) -> Option<&'a Path> {
    match env.get("HOME") {
        None => Some(account_home),
        Some(value) => heimdall_sshconf::include::home_matches(Path::new(value), account_home)
            .then_some(account_home),
    }
}

/// An I/O error as a [`SourceError`]: its kind only, never the path.
#[must_use]
pub fn map_io(e: &std::io::Error) -> SourceError {
    match e.kind() {
        std::io::ErrorKind::NotFound => SourceError::NotFound,
        std::io::ErrorKind::PermissionDenied => SourceError::PermissionDenied,
        kind => SourceError::Io(format!("{kind:?}")),
    }
}

/// Whether `path` is in the Windows device namespace (`\\.\`, `\\?\`, `//./`, `//?/`),
/// where a "file" may be a pipe or a device. Always `false` off Windows.
#[must_use]
pub fn is_device_namespace(path: &Path) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let s = path.to_string_lossy();
    let b = s.as_bytes();
    b.len() >= 4
        && matches!(b[0], b'\\' | b'/')
        && matches!(b[1], b'\\' | b'/')
        && matches!(b[2], b'.' | b'?')
        && matches!(b[3], b'\\' | b'/')
        // `\\?\C:\…` is the verbatim form of an ordinary drive path, not a device.
        && !(b[2] == b'?' && b.len() >= 6 && b[5] == b':')
}

/// Refuse explicit UNC paths, remote drive letters and device paths before a
/// passive filesystem operation. Drive classification uses the root alone.
#[must_use]
pub fn allows_passive_path(path: &Path) -> bool {
    #[cfg(windows)]
    {
        !is_device_namespace(path)
            && !remote_windows_path(path, crate::sys::windows_drive_is_remote)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        true
    }
}

#[cfg(any(windows, test))]
fn remote_windows_path(path: &Path, drive_is_remote: impl FnOnce(u8) -> bool) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    let sep = |byte| matches!(byte, b'\\' | b'/');
    let drive = match bytes {
        [a, b, b'?', c, rest @ ..] if sep(*a) && sep(*b) && sep(*c) => {
            if let [u, n, c, sep_byte, ..] = rest
                && [*u, *n, *c].eq_ignore_ascii_case(b"UNC")
                && sep(*sep_byte)
            {
                return true;
            }
            rest
        }
        [a, b, ..] if sep(*a) && sep(*b) => return true,
        _ => bytes,
    };
    matches!(drive, [letter, b':', ..] if letter.is_ascii_alphabetic() && drive_is_remote(*letter))
}

/// Read one configuration file: regular files only, at most `max` bytes, never
/// blocking on a FIFO (module documentation). The canonical path follows symlinks.
/// [`read_passive`], with a path refused as not passive-safe reported as
/// `PermissionDenied`.
///
/// # Errors
/// [`SourceError`]: `NotRegular`, `BoundExceeded`, `NotFound`, `PermissionDenied`,
/// `Io`.
pub fn read_bounded(path: &Path, max: usize) -> Result<SourceBytes, SourceError> {
    read_passive(path, max).map_err(SourceError::from)
}

/// ⟨W4A-2⟩ Why [`read_passive`] read nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassiveReadError {
    /// The path, or the target of a link on the way to it, names a remote path (on
    /// Windows: UNC, extended UNC, or a drive whose type is remote). Nothing was opened
    /// on or through it.
    Remote,
    /// On Windows, a link on the way to the path could not be read, or more than
    /// [`LINK_HOPS`] links lead to it. Nothing was opened through them (fail closed).
    LinksUnresolved,
    /// Any other refusal or failure.
    Source(SourceError),
}

impl From<PassiveReadError> for SourceError {
    fn from(error: PassiveReadError) -> Self {
        match error {
            PassiveReadError::Remote | PassiveReadError::LinksUnresolved => {
                SourceError::PermissionDenied
            }
            PassiveReadError::Source(error) => error,
        }
    }
}

/// The most links one passive read follows (⟨W4A-2⟩, Windows) before it refuses the path.
/// Windows follows at most 63 on one open; a dotfile tree needs a few.
pub const LINK_HOPS: usize = 32;

/// [`read_bounded`], saying why a path was refused as not passive-safe, so that a caller
/// can stop where Git, which opens the same file, must not be asked either (the Git walk).
///
/// ⟨W4A-2⟩ On Windows, before anything is opened, every component of the path is looked
/// at without following it (`walk_links`: `symlink_metadata`, then `read_link` on a
/// link). A link whose target names a remote path is [`PassiveReadError::Remote`];
/// nothing at or below it is looked at, so nothing reaches the share. A link to a local
/// target is followed (dotfile links keep working), at most [`LINK_HOPS`] of them.
/// Elsewhere links are followed, as OpenSSH follows them.
///
/// # Errors
/// [`PassiveReadError`].
pub fn read_passive(path: &Path, max: usize) -> Result<SourceBytes, PassiveReadError> {
    let source = PassiveReadError::Source;
    let io = |e: std::io::Error| PassiveReadError::Source(map_io(&e));
    if is_device_namespace(path) {
        return Err(source(SourceError::NotRegular));
    }
    if !allows_passive_path(path) {
        return Err(PassiveReadError::Remote);
    }
    if !path.is_absolute() {
        return Err(source(SourceError::Io("relative path".to_owned())));
    }
    #[cfg(windows)]
    {
        match walk_links(path, &RealLinks, &|p| !allows_passive_path(p)).map_err(io)? {
            LinkWalk::Local => {}
            LinkWalk::Remote => return Err(PassiveReadError::Remote),
            LinkWalk::Unresolved => return Err(PassiveReadError::LinksUnresolved),
        }
    }
    let meta = std::fs::metadata(path).map_err(io)?;
    if !meta.is_file() {
        return Err(source(SourceError::NotRegular));
    }
    let file = open_nonblocking(path).map_err(io)?;
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() {
        return Err(source(SourceError::NotRegular));
    }
    let bound = u64::try_from(max).unwrap_or(u64::MAX);
    if meta.len() > bound {
        return Err(source(SourceError::BoundExceeded));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(max));
    file.take(bound.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() > max {
        return Err(source(SourceError::BoundExceeded));
    }
    // Only now, after the walk found every link local, may the path be resolved.
    let canonical = canonical_path(path).map_err(io)?;
    Ok(SourceBytes { canonical, bytes })
}

/// The two no-follow observations [`walk_links`] makes: the real filesystem on Windows
/// ([`RealLinks`]), a model in the tests on every platform.
#[cfg(any(windows, test))]
trait LinkView {
    /// Whether the entry at `path` is itself a link, never following it.
    fn is_link(&self, path: &Path) -> std::io::Result<bool>;
    /// A link's target, as its own data names it (absolute, or relative to the link's
    /// directory).
    fn read_link(&self, path: &Path) -> std::io::Result<PathBuf>;
}

/// The real filesystem's links: `symlink_metadata`, whose `is_symlink` is true for every
/// name-surrogate reparse point (a symbolic link, a junction, and the rarer kinds that
/// name another path), and `read_link`, which reads the link's own data and fails on a
/// kind it cannot read.
#[cfg(windows)]
struct RealLinks;

#[cfg(windows)]
impl LinkView for RealLinks {
    fn is_link(&self, path: &Path) -> std::io::Result<bool> {
        Ok(std::fs::symlink_metadata(path)?.file_type().is_symlink())
    }

    fn read_link(&self, path: &Path) -> std::io::Result<PathBuf> {
        std::fs::read_link(path)
    }
}

/// What [`walk_links`] found.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkWalk {
    /// No link on the way names a remote path: the path may be opened.
    Local,
    /// A link's target names a remote path.
    Remote,
    /// A link could not be read, or more than [`LINK_HOPS`] links.
    Unresolved,
}

/// ⟨W4A-2⟩ Walk an absolute path the way Windows opens it, without following anything:
/// - `.` and `..` are resolved lexically first, as Windows resolves them before it opens
///   anything;
/// - each component, from the root down, is asked [`LinkView::is_link`];
/// - a link's target text is classified by `is_remote` before anything at or below the
///   link is looked at;
/// - a local target (absolute, or joined to the link's directory, then resolved
///   lexically) replaces the link, and the walk starts again from the new path's root.
///
/// An absent component ends the walk with `NotFound`, as the open would. A target that
/// does not resolve to an absolute path is unresolved.
///
/// # Errors
/// `is_link` failed (`NotFound` when a component is absent).
#[cfg(any(windows, test))]
fn walk_links(
    path: &Path,
    links: &dyn LinkView,
    is_remote: &dyn Fn(&Path) -> bool,
) -> std::io::Result<LinkWalk> {
    let mut current = lexical(path);
    let mut hops = 0usize;
    'walk: loop {
        let mut prefix = PathBuf::new();
        let mut components = current.components();
        while let Some(component) = components.next() {
            prefix.push(component);
            if !matches!(component, Component::Normal(_)) || !links.is_link(&prefix)? {
                continue;
            }
            hops += 1;
            if hops > LINK_HOPS {
                return Ok(LinkWalk::Unresolved);
            }
            let Ok(target) = links.read_link(&prefix) else {
                return Ok(LinkWalk::Unresolved);
            };
            if is_remote(&target) {
                return Ok(LinkWalk::Remote);
            }
            prefix.pop();
            let mut next = lexical(&prefix.join(&target));
            let rest = components.as_path();
            if !rest.as_os_str().is_empty() {
                next.push(rest);
            }
            if is_remote(&next) {
                return Ok(LinkWalk::Remote);
            }
            if !next.is_absolute() {
                return Ok(LinkWalk::Unresolved);
            }
            current = next;
            continue 'walk;
        }
        return Ok(LinkWalk::Local);
    }
}

/// `path` with `.` and `..` resolved by its text alone (`..` at a root stays at the root).
#[cfg(any(windows, test))]
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(unix)]
fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
}

#[cfg(not(unix))]
fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// The canonical path, with Windows' verbatim drive prefix removed so display and
/// comparison use the ordinary form.
///
/// # Errors
/// The path cannot be resolved.
pub fn canonical_path(path: &Path) -> std::io::Result<PathBuf> {
    if !allows_passive_path(path) {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    let c = std::fs::canonicalize(path)?;
    Ok(strip_verbatim(c))
}

#[cfg(windows)]
fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\")
        && rest.as_bytes().get(1) == Some(&b':')
    {
        return PathBuf::from(rest);
    }
    p
}

#[cfg(not(windows))]
fn strip_verbatim(p: PathBuf) -> PathBuf {
    p
}

/// Expand one absolute pattern with `glob(3)` semantics: bytewise order, at most
/// `max` matches, an unreadable directory an error.
///
/// # Errors
/// [`SourceError`]: `BoundExceeded` above `max`; `PermissionDenied` or `Io` when a
/// directory cannot be read or the pattern is not UTF-8 or malformed; `NotRegular` for
/// a Windows device-namespace pattern.
pub fn glob_bounded(pattern: &Path, max: usize) -> Result<Vec<PathBuf>, SourceError> {
    if is_device_namespace(pattern) {
        return Err(SourceError::NotRegular);
    }
    if !allows_passive_path(pattern) {
        return Err(SourceError::PermissionDenied);
    }
    if !pattern.is_absolute() {
        return Err(SourceError::Io("relative pattern".to_owned()));
    }
    let text = pattern
        .to_str()
        .ok_or_else(|| SourceError::Io("pattern is not UTF-8".to_owned()))?;
    let options = glob::MatchOptions {
        case_sensitive: !cfg!(windows),
        require_literal_separator: true,
        require_literal_leading_dot: true,
    };
    let entries = glob::glob_with(text, options)
        .map_err(|_| SourceError::Io("malformed pattern".to_owned()))?;
    let mut out = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| map_io(e.error()))?;
        out.push(path);
        if out.len() > max {
            return Err(SourceError::BoundExceeded);
        }
    }
    out.sort_by(|a, b| {
        a.as_os_str()
            .as_encoded_bytes()
            .cmp(b.as_os_str().as_encoded_bytes())
    });
    out.dedup();
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn windows_remote_path_classifier_checks_only_drive_letters() {
        for remote in [
            r"\\server\share\a",
            r"\\?\unc\server\share\a",
            "//server/share/a",
        ] {
            assert!(remote_windows_path(Path::new(remote), |_| {
                panic!("UNC must be refused without querying a drive")
            }));
        }
        for mapped in [r"X:\a", r"\\?\X:\a", "x:relative"] {
            assert!(remote_windows_path(Path::new(mapped), |c| c.eq_ignore_ascii_case(&b'X')));
        }
        for local in [r"C:\a", r"\\?\C:\a", "relative"] {
            assert!(!remote_windows_path(Path::new(local), |c| c.eq_ignore_ascii_case(&b'X')));
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_passive_unc_paths_are_refused_before_filesystem_access() {
        for remote in [r"\\server\share\a", r"\\?\UNC\server\share\a"] {
            let path = Path::new(remote);
            assert!(!allows_passive_path(path));
            assert!(matches!(
                read_bounded(path, 1),
                Err(SourceError::NotRegular | SourceError::PermissionDenied)
            ));
            assert!(matches!(
                glob_bounded(path, 1),
                Err(SourceError::NotRegular | SourceError::PermissionDenied)
            ));
            assert_eq!(
                canonical_path(path).unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn reads_regular_files_within_the_bound_only() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.conf");
        std::fs::write(&f, b"Host a\n").unwrap();
        let got = read_bounded(&f, 1024).unwrap();
        assert_eq!(got.bytes, b"Host a\n");
        assert_eq!(got.canonical, canonical_path(&f).unwrap());
        assert_eq!(read_bounded(&f, 3).unwrap_err(), SourceError::BoundExceeded);
        assert_eq!(
            read_bounded(dir.path(), 1024).unwrap_err(),
            SourceError::NotRegular
        );
        assert_eq!(
            read_bounded(&dir.path().join("missing"), 1024).unwrap_err(),
            SourceError::NotFound
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_followed_and_canonicalized() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("t.conf");
        std::fs::write(&target, b"Port 1\n").unwrap();
        let link = dir.path().join("l.conf");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let got = read_bounded(&link, 1024).unwrap();
        assert_eq!(got.canonical, canonical_path(&target).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("f.conf");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let started = std::time::Instant::now();
        assert_eq!(
            read_bounded(&fifo, 1024).unwrap_err(),
            SourceError::NotRegular
        );
        // A nonblocking open of the FIFO itself (the race the `fstat` closes).
        let f = open_nonblocking(&fifo).unwrap();
        assert!(!f.metadata().unwrap().is_file());
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn glob_sorts_bytewise_skips_dotfiles_and_bounds_results() {
        let dir = tempfile::tempdir().unwrap();
        // Names that differ by more than case: APFS and NTFS are case-insensitive.
        for name in ["b2.conf", "B1.conf", "a.conf", ".hidden.conf", "x.txt"] {
            std::fs::write(dir.path().join(name), b"").unwrap();
        }
        let pattern = dir.path().join("*.conf");
        let got = glob_bounded(&pattern, 16).unwrap();
        let names: Vec<_> = got
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["B1.conf", "a.conf", "b2.conf"]);
        assert_eq!(
            glob_bounded(&pattern, 2).unwrap_err(),
            SourceError::BoundExceeded
        );
        assert!(
            glob_bounded(&dir.path().join("none-*.conf"), 16)
                .unwrap()
                .is_empty()
        );
        assert!(glob_bounded(Path::new("relative/*.conf"), 16).is_err());
    }

    /// ADR-0007 §12.17 item 9: the include home is the account home only when `HOME`
    /// is unset or names it. A `HOME` that is not UTF-8 is compared too, never taken
    /// for an unset one (the trait's default reads `env`, which cannot show it).
    #[test]
    fn include_home_follows_the_home_rule_over_the_raw_value() {
        use std::ffi::OsString;
        let paths =
            SshPaths::with_test_override(PathBuf::from("/hm/home"), PathBuf::from("/hm/etc"));
        let home = |value: Option<OsString>| {
            let vars: Vec<(OsString, OsString)> = value
                .map(|v| (OsString::from("HOME"), v))
                .into_iter()
                .collect();
            let source = BoundedSource::new(paths.clone(), Env::from_vars(vars), Limits::default());
            source.include_home().map(Path::to_path_buf)
        };
        let account = Some(PathBuf::from("/hm/home"));
        assert_eq!(home(None), account);
        assert_eq!(home(Some("/hm/home".into())), account);
        assert_eq!(home(Some("/hm/home/".into())), account);
        for other in ["/hm/other", "", "hm/home", "/hm/home/x"] {
            assert_eq!(home(Some(other.into())), None, "{other:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            assert_eq!(home(Some(OsString::from_vec(b"/hm/\xff".to_vec()))), None);
        }
    }

    /// A model of links for [`walk_links`]: `links` maps a path to its target text, every
    /// other path under `root` is a plain entry, and `missing` is absent. It records every
    /// path it is asked about.
    struct ModelLinks {
        links: std::collections::BTreeMap<PathBuf, PathBuf>,
        unreadable: Vec<PathBuf>,
        missing: Vec<PathBuf>,
        asked: std::cell::RefCell<Vec<PathBuf>>,
    }

    impl ModelLinks {
        fn new(links: &[(&Path, &Path)]) -> Self {
            Self {
                links: links
                    .iter()
                    .map(|(l, t)| (l.to_path_buf(), t.to_path_buf()))
                    .collect(),
                unreadable: Vec::new(),
                missing: Vec::new(),
                asked: std::cell::RefCell::default(),
            }
        }

        /// Whether the walk looked at `path` or anything below it.
        fn looked_at_or_below(&self, path: &Path) -> bool {
            self.asked.borrow().iter().any(|p| p.starts_with(path))
        }
    }

    impl LinkView for ModelLinks {
        fn is_link(&self, path: &Path) -> std::io::Result<bool> {
            self.asked.borrow_mut().push(path.to_path_buf());
            if self.missing.iter().any(|m| path.starts_with(m)) {
                return Err(std::io::ErrorKind::NotFound.into());
            }
            Ok(self.links.contains_key(path) || self.unreadable.iter().any(|u| u == path))
        }

        fn read_link(&self, path: &Path) -> std::io::Result<PathBuf> {
            self.links
                .get(path)
                .cloned()
                .ok_or_else(|| std::io::Error::other("unsupported reparse point"))
        }
    }

    /// The production classifier over link targets, with drive `X:` modelled as remote.
    fn model_remote(path: &Path) -> bool {
        remote_windows_path(path, |c| c.eq_ignore_ascii_case(&b'X'))
    }

    /// An absolute root on this platform.
    fn model_root() -> PathBuf {
        PathBuf::from(if cfg!(windows) { r"C:\" } else { "/" })
    }

    /// ⟨W4A-2⟩ The link walk, through a link-reading seam on every platform:
    /// - no link, and local links (absolute, relative with `..`, chained, on a directory)
    ///   are followed, and the walk checks the path the link leads to;
    /// - a link whose target names a UNC share or a remote drive is refused, and nothing
    ///   at or below that link is looked at (so nothing is opened through it);
    /// - a local link that leads to a link to a share is refused too;
    /// - a loop and a link that cannot be read are unresolved (fail closed);
    /// - `..` is resolved lexically before any link is looked at, as Windows does;
    /// - an absent component is `NotFound`, as the open would be.
    #[test]
    fn the_link_walk_follows_local_links_and_refuses_one_that_names_a_remote_path() {
        let r = model_root();
        let home = r.join("home");
        let walk = |links: &ModelLinks, p: &Path| walk_links(p, links, &model_remote);

        // No link: local, and every component was looked at, from the root down.
        let plain = ModelLinks::new(&[]);
        let file = home.join(".gitconfig");
        assert_eq!(walk(&plain, &file).unwrap(), LinkWalk::Local);
        assert_eq!(*plain.asked.borrow(), [home.clone(), file.clone()]);

        // Local links keep working: absolute, relative with `..`, on a directory, chained.
        let dotfiles = r.join("dotfiles");
        let rel = Path::new("..").join("dotfiles").join("gitconfig");
        let local = ModelLinks::new(&[
            (&home.join("abs.conf"), &dotfiles.join("gitconfig")),
            (&home.join("rel.conf"), &rel),
            (&home.join("conf.d"), &dotfiles),
            (&home.join("chain.conf"), &home.join("abs.conf")),
        ]);
        for p in [
            home.join("abs.conf"),
            home.join("rel.conf"),
            home.join("conf.d").join("x.conf"),
            home.join("chain.conf"),
        ] {
            assert_eq!(walk(&local, &p).unwrap(), LinkWalk::Local, "{p:?}");
        }
        assert!(local.looked_at_or_below(&dotfiles.join("gitconfig")));
        assert!(local.looked_at_or_below(&dotfiles.join("x.conf")));

        // A link to a share, on the file or on a directory above it: refused, and nothing
        // at or below the link was looked at past the link itself.
        let share = Path::new("//server/share/inc.conf");
        let drive = Path::new("X:/inc.conf");
        let remote = ModelLinks::new(&[
            (&home.join("unc.conf"), share),
            (
                &home.join("verbatim.conf"),
                Path::new(r"\\?\UNC\server\share\x"),
            ),
            (&home.join("drive.conf"), drive),
            (&home.join("mnt"), Path::new("//server/share")),
            (&home.join("hop.conf"), &home.join("unc.conf")),
        ]);
        for p in [
            home.join("unc.conf"),
            home.join("verbatim.conf"),
            home.join("drive.conf"),
            home.join("mnt").join("deep").join("inc.conf"),
            home.join("hop.conf"),
        ] {
            assert_eq!(walk(&remote, &p).unwrap(), LinkWalk::Remote, "{p:?}");
        }
        assert!(!remote.looked_at_or_below(&home.join("mnt").join("deep")));
        assert!(!remote.looked_at_or_below(Path::new("//server")));

        // A loop, and a link whose data cannot be read: unresolved, never opened.
        let mut odd = ModelLinks::new(&[
            (&home.join("a"), &home.join("b")),
            (&home.join("b"), &home.join("a")),
        ]);
        odd.unreadable.push(home.join("wsl"));
        assert_eq!(walk(&odd, &home.join("a")).unwrap(), LinkWalk::Unresolved);
        assert_eq!(walk(&odd, &home.join("wsl")).unwrap(), LinkWalk::Unresolved);
        let loop_asks = odd.asked.borrow().len();
        assert!(loop_asks <= (LINK_HOPS + 2) * 3, "{loop_asks}");

        // `..` is resolved lexically first: `conf.d/..` never looks at `conf.d`, even
        // when `conf.d` is a link to a share.
        let lexical_case = ModelLinks::new(&[(&home.join("conf.d"), Path::new("//server/s"))]);
        let through = home.join("conf.d").join("..").join(".gitconfig");
        assert_eq!(walk(&lexical_case, &through).unwrap(), LinkWalk::Local);
        assert!(!lexical_case.looked_at_or_below(&home.join("conf.d")));

        // An absent component ends the walk as the open would.
        let mut absent = ModelLinks::new(&[]);
        absent.missing.push(home.join("gone"));
        assert_eq!(
            walk(&absent, &home.join("gone").join("x.conf"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }

    /// ⟨W4A-2⟩ `read_bounded` keeps its error kinds for the refusals `read_passive` names.
    #[test]
    fn a_passive_refusal_is_permission_denied_to_the_ssh_reader() {
        assert_eq!(
            SourceError::from(PassiveReadError::Remote),
            SourceError::PermissionDenied
        );
        assert_eq!(
            SourceError::from(PassiveReadError::LinksUnresolved),
            SourceError::PermissionDenied
        );
        assert_eq!(
            SourceError::from(PassiveReadError::Source(SourceError::NotFound)),
            SourceError::NotFound
        );
    }

    /// ⟨W4A-2⟩ Native: a file reached through a real symbolic link whose target names a
    /// share (on the file, or on its directory) is refused before anything is opened
    /// through the link, at once; a link to a local file still reads, with its target's
    /// canonical path. Creating a symbolic link needs the privilege (or Developer Mode):
    /// without it, the row is `blocked: no symlink privilege`, printed for the job.
    #[cfg(windows)]
    #[test]
    fn windows_a_link_to_a_share_is_refused_unopened_and_a_local_link_reads() {
        use std::os::windows::fs::{symlink_dir, symlink_file};
        /// `ERROR_PRIVILEGE_NOT_HELD`.
        const NO_PRIVILEGE: i32 = 1314;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.conf");
        std::fs::write(&real, b"Port 1\n").unwrap();
        let local = dir.path().join("local.conf");
        match symlink_file(&real, &local) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(NO_PRIVILEGE) => {
                #[allow(clippy::print_stdout)]
                {
                    println!("blocked: no symlink privilege");
                }
                return;
            }
            Err(e) => panic!("creating a symbolic link: {e}"),
        }
        let share = r"\\127.0.0.1\heimdall-absent-share";
        let to_share = dir.path().join("share.conf");
        symlink_file(format!(r"{share}\x.conf"), &to_share).unwrap();
        let share_dir = dir.path().join("share-dir");
        symlink_dir(share, &share_dir).unwrap();

        let got = read_bounded(&local, 1024).unwrap();
        assert_eq!(got.bytes, b"Port 1\n");
        assert_eq!(got.canonical, canonical_path(&real).unwrap());

        let started = std::time::Instant::now();
        assert_eq!(
            read_passive(&to_share, 1024).unwrap_err(),
            PassiveReadError::Remote
        );
        assert_eq!(
            read_passive(&share_dir.join("x.conf"), 1024).unwrap_err(),
            PassiveReadError::Remote
        );
        assert_eq!(
            read_bounded(&to_share, 1024).unwrap_err(),
            SourceError::PermissionDenied
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "a refusal that waited ({:?}) suggests the share was contacted",
            started.elapsed()
        );
    }

    #[test]
    fn device_namespace_is_refused_only_on_windows() {
        let pipe = Path::new(r"\\.\pipe\openssh-ssh-agent");
        let fwd = Path::new("//./pipe/openssh-ssh-agent");
        assert_eq!(is_device_namespace(pipe), cfg!(windows));
        assert_eq!(is_device_namespace(fwd), cfg!(windows));
        assert!(!is_device_namespace(Path::new(r"\\?\C:\Users\x")));
        assert!(!is_device_namespace(Path::new("/etc/ssh/ssh_config")));
    }
}
