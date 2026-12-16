//! Unix endpoints: owner-only socket directory, peer credentials (ADR-0006 §2.1).
//!
//! * Runtime dir: `$XDG_RUNTIME_DIR/heimdall/` when set, else a per-user directory
//!   under the state dir; created `0700`, owned by the runtime's uid; both checked
//!   (`fstat` after open, compared with the `lstat` of the path so a symlink or a
//!   swapped directory is refused) before any bind.
//! * Socket: `0600`. **Umask equivalent, as implemented** (ADR-0006 §2.1 rev2,
//!   wave-1 E13): the baseline's "bound under umask `077`" is met by the pair
//!   (a) the runtime directory verified `0700` and owned by the runtime uid through
//!   `fstat` on an opened handle (above), then (b) `chmod 0600` of the socket
//!   immediately after `bind`, re-checked by `lstat` (socket, our uid, no
//!   group/other bits; otherwise the socket is unlinked and `bind` fails), all
//!   before the first `accept`. The workspace has no `libc`/`rustix` and denies
//!   `unsafe`, so the process umask itself is never changed (it is process-wide
//!   and would race other threads). Between `bind` and `chmod` the socket is
//!   unreachable for other users because its directory is `0700` and ours: the
//!   directory, not the socket mode, is the barrier (macOS ignores socket modes
//!   for `connect` anyway). The peer check on every accepted connection is the
//!   authentication.
//! * Stale socket: unlinked only when it is a socket, owned by our uid, and dead
//!   (`connect` → `ECONNREFUSED`); never by glob. A live socket, a foreign-owned
//!   socket, or any non-socket file at the path is left in place and `bind` fails.
//! * Peer check: `UnixStream::peer_cred()` (tokio; `getpeereid` on macOS,
//!   `SO_PEERCRED` on Linux) must report the runtime's uid.
//! * Client side: the socket's parent directory must be `0700` (no group/other
//!   bits) and owned by the client's uid, and the socket must be ours, before
//!   connecting; after connecting the server's peer credentials must be ours too
//!   (stale-socket and squatting defence; a same-user attacker is out of scope,
//!   spec §14.1).
//! * ⟨M07 S2-07; ADR-0013 §8⟩ The server's process ID is read from the same peer
//!   credentials (Linux `SO_PEERCRED`; macOS `LOCAL_PEEREPID`, which the pinned tokio's
//!   `peer_cred` queries beside `getpeereid`) and returned with the stream
//!   ([`connect_verified`], [`crate::VerifiedConnection`]). A PID the platform does not
//!   report (absent, zero or negative) is a refusal (`PeerRejected::Unavailable`), never
//!   skipped: no byte is sent on such a connection.
//! * The same rules serve the control and signing endpoints; the kind only selects
//!   the file name and the frame limit. ⟨M03⟩ The issuer kind is reserved and never
//!   bound ([`IssuerEndpointReserved`]; ADR-0008 Q1).
//! * Server identity: [`crate::session::ControlConnection::with_server_identity`]
//!   is kept (decision recorded with E13): the runtime (M01-U8) sets the
//!   environment ID and server `PeerInfo` once per listener.
//!
//! The injected-`stat` rules ([`PathFacts`], [`classify_existing`],
//! [`check_private_dir`], [`check_own_socket`]) are `#[doc(hidden)] pub` for the
//! `integration_ipc_unix` test target; they are not a supported API.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use tokio::net::{UnixListener, UnixStream};

use crate::endpoint::{EndpointKind, ExpectedOwner, PeerIdentity, PeerRejected, verify_peer};

/// ⟨M03⟩ The typed refusal of `Listener::bind` for `EndpointKind::Issuer`, which is
/// reserved and never bound (ADR-0008 Q1; wave-0 verify E7). Carried inside the
/// returned `io::Error` (`ErrorKind::Unsupported`); recover it with
/// `io::Error::get_ref` and `downcast_ref`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuerEndpointReserved;

impl std::fmt::Display for IssuerEndpointReserved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the issuer endpoint kind is reserved and is never bound")
    }
}

impl std::error::Error for IssuerEndpointReserved {}

impl From<IssuerEndpointReserved> for std::io::Error {
    fn from(e: IssuerEndpointReserved) -> Self {
        std::io::Error::new(std::io::ErrorKind::Unsupported, e)
    }
}

/// A bound, owner-only listener. Dropping it unlinks its socket if the path still
/// names the socket this listener created (same device and inode).
#[derive(Debug)]
pub struct Listener {
    kind: EndpointKind,
    inner: UnixListener,
    path: PathBuf,
    /// `(st_dev, st_ino)` of the socket this listener bound.
    bound: (u64, u64),
}

impl Listener {
    /// Create the directory if needed, verify ownership and mode, remove a dead
    /// socket of ours, bind, and restrict the socket to `0600`.
    ///
    /// Must be called inside a tokio runtime with I/O enabled.
    ///
    /// ⟨M03⟩ `EndpointKind::Issuer` is reserved and never bound (ADR-0008 Q1: the
    /// issuer child speaks over its stdio, never over a listener; wave-0 verify E7):
    /// it is refused with [`IssuerEndpointReserved`] (`ErrorKind::Unsupported`)
    /// before anything is created, checked or removed.
    pub fn bind(path: &Path, kind: EndpointKind) -> std::io::Result<Self> {
        if kind == EndpointKind::Issuer {
            return Err(IssuerEndpointReserved.into());
        }
        let uid = current_uid();
        let dir = parent_dir(path)?;
        ensure_private_dir(dir, uid)?;

        let existing = match fs::symlink_metadata(path) {
            Ok(meta) => Some(PathFacts::of(&meta)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        // ⟨C6 A3, ruling 72⟩ What the probe saw, for the LiveOurs refusal: a stale socket that
        // reads as live under load is diagnosable only from its error kind and errno.
        let mut probed = None;
        let class = classify_existing(existing, uid, || {
            let r = std::os::unix::net::UnixStream::connect(path).map(drop);
            probed = Some(probe_detail(&r));
            r
        });
        match class {
            Existing::Absent => {}
            Existing::DeadOurs => match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            },
            Existing::LiveOurs => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "a live endpoint is already listening at this path (probe: {})",
                        probed.as_deref().unwrap_or("not run")
                    ),
                ));
            }
            Existing::ForeignOwner => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the existing endpoint belongs to another user; left in place",
                ));
            }
            Existing::NotASocket => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a non-socket file occupies the endpoint path; left in place",
                ));
            }
        }

        let inner = UnixListener::bind(path)?;
        let finish = || -> io::Result<(u64, u64)> {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            let meta = fs::symlink_metadata(path)?;
            let facts = PathFacts::of(&meta);
            if facts.kind != FileKind::Socket || facts.uid != uid || facts.mode & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "bound socket is not owner-only",
                ));
            }
            Ok((meta.dev(), meta.ino()))
        };
        match finish() {
            Ok(bound) => Ok(Self {
                kind,
                inner,
                path: path.to_path_buf(),
                bound,
            }),
            Err(e) => {
                drop(inner);
                let _ = fs::remove_file(path);
                Err(e)
            }
        }
    }

    /// Accept one connection and read its peer credentials. A peer that has
    /// already gone (for example another instance's liveness probe, which
    /// connects and closes) is skipped rather than reported as an error.
    pub async fn accept(&self) -> std::io::Result<(UnixStream, PeerIdentity)> {
        loop {
            let (stream, _) = self.inner.accept().await?;
            let cred = match stream.peer_cred() {
                Ok(cred) => cred,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotConnected | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            let peer = PeerIdentity::Unix {
                uid: cred.uid(),
                gid: cred.gid(),
                pid: cred.pid(),
            };
            return Ok((stream, peer));
        }
    }

    /// Endpoint kind.
    #[must_use]
    pub fn kind(&self) -> EndpointKind {
        self.kind
    }

    /// Socket path this listener bound.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && (meta.dev(), meta.ino()) == self.bound
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Connect as a client after verifying the directory is ours and private, then
/// verify the server's peer credentials are ours too. [`connect_verified`] without the
/// server's process ID (which it still requires).
pub async fn connect(path: &Path) -> Result<UnixStream, ConnectError> {
    connect_verified(path)
        .await
        .map(crate::VerifiedConnection::into_stream)
}

/// ⟨M07 S2-07; ADR-0013 §8⟩ [`connect`]'s checks, returning the stream with the server's
/// process ID from the verified peer credentials. An unknown PID is
/// `PeerRejected::Unavailable`.
pub async fn connect_verified(
    path: &Path,
) -> Result<crate::VerifiedConnection<UnixStream>, ConnectError> {
    let uid = current_uid();
    let dir = parent_dir(path)?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            check_private_dir(&PathFacts::of(&meta), uid).map_err(|_| ConnectError::Insecure)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(ConnectError::NotRunning),
        Err(e) => return Err(ConnectError::Io(e)),
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => check_own_socket(&PathFacts::of(&meta), uid)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(ConnectError::NotRunning),
        Err(e) => return Err(ConnectError::Io(e)),
    }
    let stream = UnixStream::connect(path)
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => ConnectError::NotRunning,
            _ => ConnectError::Io(e),
        })?;
    let cred = stream.peer_cred().map_err(|_| PeerRejected::Unavailable)?;
    verify_peer(
        &PeerIdentity::Unix {
            uid: cred.uid(),
            gid: cred.gid(),
            pid: cred.pid(),
        },
        &ExpectedOwner::Uid(uid),
    )?;
    let server_pid = known_pid(cred.pid())?;
    Ok(crate::VerifiedConnection::new(stream, server_pid))
}

/// ⟨M07 S2-07⟩ The peer's process ID as reported, or `Unavailable` when the platform
/// reports none, zero (Linux: a peer outside this PID namespace) or a negative value.
#[doc(hidden)]
pub fn known_pid(reported: Option<i32>) -> Result<u32, PeerRejected> {
    reported
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid != 0)
        .ok_or(PeerRejected::Unavailable)
}

/// Client-side connect failure.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// No runtime is listening (on-demand start may follow).
    #[error("no runtime is listening")]
    NotRunning,
    /// Directory or socket ownership/mode is wrong.
    #[error("endpoint location is not owner-only")]
    Insecure,
    /// Peer verification failed.
    #[error("peer rejected: {0}")]
    Peer(#[from] PeerRejected),
    /// Other I/O.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// The runtime's own (effective) uid.
///
/// Obtained without `libc`/`unsafe`: the peer credentials of a freshly created
/// socket pair are the calling process's effective uid (`getpeereid` /
/// `SO_PEERCRED`), the same value a peer check on an accepted connection compares
/// against. Computed once on a dedicated thread (so it works inside or outside a
/// tokio runtime) and cached. If the probe fails the function returns `u32::MAX`
/// (`(uid_t)-1`, never a real user), so every ownership and peer check fails
/// closed.
#[must_use]
pub fn current_uid() -> u32 {
    static UID: OnceLock<u32> = OnceLock::new();
    *UID.get_or_init(|| match probe_euid() {
        Ok(uid) => uid,
        Err(e) => {
            tracing::error!(error = %e, "could not determine the process uid; refusing all peers");
            u32::MAX
        }
    })
}

fn probe_euid() -> io::Result<u32> {
    std::thread::spawn(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        rt.block_on(async {
            let (a, _b) = UnixStream::pair()?;
            Ok(a.peer_cred()?.uid())
        })
    })
    .join()
    .map_err(|_| io::Error::other("uid probe thread panicked"))?
}

fn parent_dir(path: &Path) -> io::Result<&Path> {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "endpoint path must name a file inside a runtime directory",
            )
        })
}

/// Create `dir` (mode `0700`) if missing, then verify it is a real directory,
/// owned by `uid`, with no group/other permission bits. The check uses `fstat`
/// on an opened handle and requires it to be the same object the path names
/// without following symlinks.
fn ensure_private_dir(dir: &Path, uid: u32) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            // The umask may have removed owner bits; the leaf is ours and new.
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        Err(e) => return Err(e),
    }
    verify_private_dir(dir, uid).map(drop)
}

/// The longest Unix socket path this platform binds, in bytes without the terminator
/// (`sun_path` is 104 bytes on macOS and the BSDs, 108 on Linux).
pub const SOCKET_PATH_MAX: usize = if cfg!(any(target_os = "linux", target_os = "android")) {
    107
} else {
    103
};

/// ⟨M06 W5 `w5r`⟩ Create `dir` **exclusively** (mode `0700`, its parent must exist) and
/// verify it as [`Listener::bind`] verifies a runtime directory: a real directory, owned
/// by this uid, no group/other bits, the `lstat` and the `fstat` of an opened handle the
/// same object. Anything already at the name, a symbolic link included, is refused
/// (`AlreadyExists`) and left untouched: `mkdir` never follows a link at its last
/// component. Returns the directory's `(st_dev, st_ino)`, so a later removal can check it
/// removes this directory and no other.
///
/// # Errors
/// The `mkdir`'s error, or `PermissionDenied` when the created directory fails the check
/// (it is then left in place: what is at the name may no longer be ours).
pub fn create_private_dir_exclusive(dir: &Path) -> io::Result<(u64, u64)> {
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    // The umask may have removed owner bits. A same-user program could swap the new
    // directory before this (spec P03; out of scope): the check below would refuse it.
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    verify_private_dir(dir, current_uid())
}

/// ⟨M06 W5 `w5r`⟩ The check `Listener::bind` applies to its directory, on an existing
/// `dir`, without creating anything: a real directory (never a link), owned by `uid`, no
/// group/other bits, and the `lstat` of the path and the `fstat` of an opened handle the
/// same object.
/// Returns its `(st_dev, st_ino)`.
///
/// # Errors
/// `PermissionDenied` when it is not such a directory; the `lstat`'s or `open`'s error.
pub fn verify_private_dir(dir: &Path, uid: u32) -> io::Result<(u64, u64)> {
    let lmeta = fs::symlink_metadata(dir)?;
    check_private_dir(&PathFacts::of(&lmeta), uid)
        .map_err(|p| io::Error::new(io::ErrorKind::PermissionDenied, p.to_string()))?;
    let handle = fs::File::open(dir)?;
    let fmeta = handle.metadata()?;
    if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime directory changed while it was being checked",
        ));
    }
    check_private_dir(&PathFacts::of(&fmeta), uid)
        .map_err(|p| io::Error::new(io::ErrorKind::PermissionDenied, p.to_string()))?;
    Ok((lmeta.dev(), lmeta.ino()))
}

/// File kind as far as the endpoint checks care.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// A real directory.
    Dir,
    /// A Unix socket.
    Socket,
    /// A symbolic link (never followed).
    Symlink,
    /// Anything else.
    Other,
}

/// The `stat` fields the endpoint checks use. Separate from `fs::Metadata` so the
/// foreign-owner branches can be tested with injected values (changing a file's
/// owner needs root).
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathFacts {
    /// File kind (`lstat`, symlinks not followed).
    pub kind: FileKind,
    /// Owner uid.
    pub uid: u32,
    /// Permission bits (`& 0o7777`).
    pub mode: u32,
}

impl PathFacts {
    /// Facts from `lstat`/`fstat` metadata.
    #[must_use]
    pub fn of(meta: &fs::Metadata) -> Self {
        let ft = meta.file_type();
        let kind = if ft.is_symlink() {
            FileKind::Symlink
        } else if ft.is_dir() {
            FileKind::Dir
        } else if ft.is_socket() {
            FileKind::Socket
        } else {
            FileKind::Other
        };
        Self {
            kind,
            uid: meta.uid(),
            mode: meta.mode() & 0o7777,
        }
    }
}

/// Why a runtime directory is not acceptable.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DirProblem {
    /// Not a real directory.
    #[error("runtime directory path is not a directory (or is a symlink)")]
    NotADirectory,
    /// Owned by another uid.
    #[error("runtime directory is owned by another user")]
    WrongOwner,
    /// Group or other permission bits set.
    #[error("runtime directory grants group or other access")]
    TooPermissive,
}

/// Pure directory rule: a real directory, ours, no group/other bits.
#[doc(hidden)]
pub fn check_private_dir(f: &PathFacts, uid: u32) -> Result<(), DirProblem> {
    if f.kind != FileKind::Dir {
        return Err(DirProblem::NotADirectory);
    }
    if f.uid != uid {
        return Err(DirProblem::WrongOwner);
    }
    if f.mode & 0o077 != 0 {
        return Err(DirProblem::TooPermissive);
    }
    Ok(())
}

/// Pure client rule for the socket file itself.
#[doc(hidden)]
pub fn check_own_socket(f: &PathFacts, uid: u32) -> Result<(), ConnectError> {
    if f.kind == FileKind::Socket && f.uid == uid && f.mode & 0o077 == 0 {
        Ok(())
    } else {
        Err(ConnectError::Insecure)
    }
}

/// What occupies an endpoint path before `bind`.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existing {
    /// Nothing there.
    Absent,
    /// Our socket, nobody listening: safe to unlink.
    DeadOurs,
    /// Our socket with a live listener (or an undetermined probe): leave it.
    LiveOurs,
    /// A socket owned by another uid: never probed, never unlinked.
    ForeignOwner,
    /// A regular file, directory, symlink or device: never unlinked.
    NotASocket,
}

/// ⟨C6 A3, ruling 72⟩ The liveness probe's outcome in words: a connection, or the error's
/// kind and raw OS error number. No path or peer data.
#[doc(hidden)]
#[must_use]
pub fn probe_detail(probe: &io::Result<()>) -> String {
    match probe {
        Ok(()) => "a listener accepted the connection".to_owned(),
        Err(e) => match e.raw_os_error() {
            Some(errno) => format!("{:?}, os error {errno}", e.kind()),
            None => format!("{:?}, no os error", e.kind()),
        },
    }
}

/// Pure stale-socket rule. `probe` connects to the path; it is called only for a
/// socket we own.
#[doc(hidden)]
pub fn classify_existing(
    facts: Option<PathFacts>,
    uid: u32,
    probe: impl FnOnce() -> io::Result<()>,
) -> Existing {
    let Some(f) = facts else {
        return Existing::Absent;
    };
    if f.kind != FileKind::Socket {
        return Existing::NotASocket;
    }
    if f.uid != uid {
        return Existing::ForeignOwner;
    }
    match probe() {
        // Refused: nobody listens. NotFound: it vanished between lstat and probe.
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            Existing::DeadOurs
        }
        // Ok (someone answered) or any other error: do not delete what we cannot
        // prove dead.
        _ => Existing::LiveOurs,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// ⟨C6 A3, ruling 72⟩ A LiveOurs refusal names what the probe saw: a live listener
    /// reads "accepted", and an error reads as its kind and errno, never as nothing.
    #[test]
    fn a_live_refusal_names_the_probe_outcome() {
        assert_eq!(probe_detail(&Ok(())), "a listener accepted the connection");
        let e = io::Error::from_raw_os_error(35);
        let kind = e.kind();
        assert_eq!(probe_detail(&Err(e)), format!("{kind:?}, os error 35"));
        let e = io::Error::new(io::ErrorKind::TimedOut, "t");
        assert_eq!(probe_detail(&Err(e)), "TimedOut, no os error");

        let dir = tempfile::tempdir().unwrap();
        let mut perms = fs::metadata(dir.path()).unwrap().permissions();
        perms.set_mode(0o700);
        fs::set_permissions(dir.path(), perms).unwrap();
        let path = dir.path().join("control.sock");
        let _live = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = rt
            .block_on(async { Listener::bind(&path, EndpointKind::Control) })
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert!(
            err.to_string()
                .ends_with("(probe: a listener accepted the connection)"),
            "{err}"
        );
    }

    /// ⟨M07 S2-07⟩ A PID the platform does not report, zero or negative is a refusal.
    #[test]
    fn an_unknown_server_pid_refuses() {
        assert_eq!(known_pid(Some(4242)), Ok(4242));
        for unknown in [None, Some(0), Some(-1), Some(i32::MIN)] {
            assert_eq!(
                known_pid(unknown),
                Err(PeerRejected::Unavailable),
                "{unknown:?}"
            );
        }
    }

    /// ⟨M07 S2-07⟩ The server PID of a verified connection is the listening process's
    /// (here: this test process), read from the connection itself.
    #[tokio::test(flavor = "current_thread")]
    async fn verified_connection_reports_the_server_pid() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run").join("control.sock");
        let listener = Listener::bind(&path, EndpointKind::Control).unwrap();
        let (accepted, connected) = tokio::join!(listener.accept(), connect_verified(&path));
        let (_server, peer) = accepted.unwrap();
        let connected = connected.unwrap();
        assert_eq!(connected.server_pid(), std::process::id());
        let PeerIdentity::Unix { pid, .. } = peer else {
            panic!("a Unix peer");
        };
        assert_eq!(
            pid.and_then(|p| u32::try_from(p).ok()),
            Some(std::process::id())
        );
    }

    /// ⟨M07 S2-07⟩ No listener: refused before anything is read; a non-socket at the path is
    /// `Insecure`.
    #[tokio::test(flavor = "current_thread")]
    async fn verified_connect_refuses_without_a_live_own_socket() {
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run");
        fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
        let path = run.join("control.sock");
        assert!(matches!(
            connect_verified(&path).await,
            Err(ConnectError::NotRunning)
        ));
        fs::write(&path, b"").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            connect_verified(&path).await,
            Err(ConnectError::Insecure)
        ));
    }
}
