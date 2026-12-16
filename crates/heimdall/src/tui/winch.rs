//! ⟨TUI-01, ruling 18⟩ The TUI's terminal resizes, taken on the main loop's own thread,
//! including a resize back to the drawn size. ⟨ruling 25 (b)⟩ And its continues: SIGCONT is
//! blocked, caught and taken exactly as SIGWINCH is, and counted in the same generation.
//! While the TUI was stopped another job could own the terminal, and the kernel then sent a
//! resize to that job, not to the TUI; so a continue (a stop and `fg`) invalidates the frame
//! on the screen as a resize does. Its continue action still happens: only its handler is a
//! no-op, and a blocked SIGCONT continues the process all the same.
//!
//! A key batch must not act on a frame that a resize cut, even when the terminal came back
//! to the drawn size (review M07-W2-R01). That needs every SIGWINCH generated before the
//! keys were read to be counted before the batch acts. A signal counted by a task on
//! another thread (the worker's runtime, before this module) can still be uncounted when
//! the keys arrive, so:
//!
//! * **Unix, at process start** ([`prepare_process`], called in `main` for the TUI only,
//!   before the command thread or any other thread exists, so every thread inherits the
//!   mask): SIGWINCH and SIGCONT get a caught handler that does nothing (never `SIG_IGN`: a
//!   blocked signal whose disposition is to ignore may be discarded when it is generated,
//!   and `SIG_IGN` survives `execve`, which would leave `ssh` blind to resizes) and are
//!   blocked. Neither is then delivered to any thread: each stays pending for the process
//!   (and is recorded by the kqueue on macOS) until [`Resizes::take`] collects it. Every
//!   other command keeps the caller's mask, including for a payload `heimdall run` launches.
//! * **Linux and other non-Apple Unix:** a zero-timeout `sigtimedwait` both checks for and
//!   collects a pending SIGWINCH or SIGCONT; it never waits.
//! * **macOS:** a kqueue with an `EVFILT_SIGNAL` filter for each of SIGWINCH and SIGCONT,
//!   registered before the first frame; XNU records each attempt to deliver the signal when
//!   it is posted, blocked or not, and a zero-timeout `kevent` returns those since the last
//!   read.
//! * **Windows:** console resize events arrive in the input queue in order with the keys;
//!   the main loop counts each with [`Resizes::note`] (and one still queued behind a key,
//!   `tui::console::pending_resize`).
//!
//! **Children.** Rust's `std::process` keeps the spawning thread's signal mask in the child
//! (the standard library no longer resets it), and a caught handler becomes the default at
//! `execve`. So the connect handoff runs its child with SIGWINCH and SIGCONT unblocked on
//! the main loop's thread ([`handoff`]), and the main loop counts a resize afterwards; the
//! runtime the TUI starts gets both unblocked in the child only, before `exec`
//! ([`prepare_service`]), as unblocking the worker's thread around the spawn could collect
//! a resize before the main loop sees it. Children the worker starts with no controlling
//! terminal (`ssh -G`, `git`, the explicit probes) keep the block (ruling 20, a residual).
//!
//! The Unix signal calls are the TUI's only `unsafe` besides the Windows console peek
//! (`tui::console`): each block is one call on local values or on a descriptor this module
//! owns (`docs/security/unsafe-inventory.md`).
#![allow(unsafe_code)]

use std::io;

#[cfg(unix)]
use rustix::process::Signal;
#[cfg(unix)]
use std::sync::OnceLock;

/// The signals the main loop takes: SIGWINCH (a resize) and SIGCONT (a continue).
#[cfg(unix)]
const SIGNALS: [Signal; 2] = [Signal::WINCH, Signal::CONT];
/// The blocked set, set only in a TUI process, before it starts any threads.
#[cfg(unix)]
static BLOCKED: OnceLock<libc::sigset_t> = OnceLock::new();

#[cfg(unix)]
extern "C" fn noop(_: libc::c_int) {}

/// A signal set holding exactly [`SIGNALS`].
#[cfg(unix)]
fn signal_set() -> io::Result<libc::sigset_t> {
    // SAFETY: `sigemptyset` initializes the whole local set before `sigaddset` adds valid
    // signal numbers to it.
    unsafe {
        let mut set = std::mem::zeroed();
        if libc::sigemptyset(&raw mut set) != 0 {
            return Err(io::Error::last_os_error());
        }
        for signal in SIGNALS {
            if libc::sigaddset(&raw mut set, signal.as_raw()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(set)
    }
}

/// Block (`SIG_BLOCK`) or unblock (`SIG_UNBLOCK`) `set` in the calling thread.
#[cfg(unix)]
fn mask(how: libc::c_int, set: &libc::sigset_t) -> io::Result<()> {
    // SAFETY: the initialized set lives through this call; the old mask is not read (null).
    let error = unsafe { libc::pthread_sigmask(how, set, std::ptr::null_mut()) };
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error))
    }
}

/// Set SIGWINCH's and SIGCONT's disposition and mask for a TUI process (module docs). Must
/// run before any thread is created: a thread's mask is inherited from the thread that
/// creates it. Other commands never call it and keep the caller's mask.
///
/// # Errors
/// The operating system could not install the disposition or the signal mask.
#[cfg(unix)]
pub(crate) fn prepare_process() -> io::Result<()> {
    // SAFETY: a zeroed `sigaction` is a valid value (no flags, no extra pointers); its mask
    // is initialized here. The handler is a plain `extern "C"` function that touches
    // nothing, so it is async-signal-safe; the old action is not read (null).
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = noop as extern "C" fn(libc::c_int) as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        if libc::sigemptyset(&raw mut action.sa_mask) != 0 {
            return Err(io::Error::last_os_error());
        }
        for signal in SIGNALS {
            if libc::sigaction(signal.as_raw(), &raw const action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    let set = signal_set()?;
    mask(libc::SIG_BLOCK, &set)?;
    let _ = BLOCKED.set(set);
    Ok(())
}

/// ⟨W-INT.1⟩ WINT-R03: whether [`prepare_process`] put the TUI's blocked set in place.
/// `tui::run` refuses without it, so a TUI never runs on a mask it did not set, whatever
/// `cli::opens_tui` decided before the command thread started.
#[cfg(unix)]
pub(crate) fn prepared() -> bool {
    BLOCKED.get().is_some()
}

/// A runtime launched by the TUI must not inherit its private mask: unblock both signals in
/// the child only, before `exec`. Unblocking the worker's thread around the spawn could
/// collect a pending resize before the main loop sees it. Does nothing outside a TUI
/// process.
#[cfg(unix)]
pub(crate) fn prepare_service(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt as _;
    if let Some(set) = BLOCKED.get() {
        // SAFETY: the child performs only the async-signal-safe `sigprocmask` with a
        // preinitialized, immutable set, and reads errno on failure.
        unsafe {
            command.pre_exec(move || {
                if libc::sigprocmask(libc::SIG_UNBLOCK, set, std::ptr::null_mut()) == 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            });
        }
    }
}

/// Run `run` (the connect handoff's foreground child) with SIGWINCH and SIGCONT unblocked on
/// the calling thread, so the child it spawns starts with both unblocked and `ssh` follows
/// the terminal's size; both are blocked again afterwards. One delivered in between runs the
/// no-op handler and may not be counted: the caller counts a resize itself.
///
/// # Errors
/// Changing the calling thread's signal mask failed (after `run`, the block could not be
/// restored, and the TUI cannot go on counting resizes).
#[cfg(unix)]
pub(super) fn handoff<T>(run: impl FnOnce() -> T) -> io::Result<T> {
    let set = signal_set()?;
    mask(libc::SIG_UNBLOCK, &set)?;
    let result = run();
    mask(libc::SIG_BLOCK, &set)?;
    Ok(result)
}

/// The generation the main loop compares (module docs): every resize and every continue
/// taken or noted advances it.
pub(crate) struct Resizes {
    generation: u64,
    #[cfg(unix)]
    monitor: Monitor,
}

impl Resizes {
    /// Start counting. On macOS this registers the kqueue filters, which count from now on.
    ///
    /// # Errors
    /// The signal set cannot be built, or the kqueue cannot be created or its filters
    /// registered (macOS).
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            generation: 0,
            #[cfg(unix)]
            monitor: Monitor::new()?,
        })
    }

    /// The generation now (without taking pending resizes).
    #[must_use]
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Count one change of the screen seen otherwise (a Windows console resize event, one
    /// still queued behind a key, a connect handoff, a key batch dropped outside the
    /// foreground).
    pub(crate) fn note(&mut self) {
        self.generation += 1;
    }

    /// Collect every SIGWINCH and SIGCONT posted since the last take and advance the
    /// generation when there was any (`true`). Never waits. An interrupted check counts as
    /// a change: one cannot be ruled out.
    ///
    /// # Errors
    /// The pending signals cannot be read (Unix).
    pub(crate) fn take(&mut self) -> io::Result<bool> {
        #[cfg(unix)]
        let changed = self.monitor.changed()?;
        #[cfg(not(unix))]
        let changed = false;
        if changed {
            self.generation += 1;
        }
        Ok(changed)
    }
}

/// Linux and other non-Apple Unix: the blocked set, collected with `sigtimedwait`.
#[cfg(all(unix, not(target_os = "macos")))]
struct Monitor(libc::sigset_t);

#[cfg(all(unix, not(target_os = "macos")))]
impl Monitor {
    fn new() -> io::Result<Self> {
        signal_set().map(Self)
    }

    /// A zero timeout both checks and collects a pending signal. Collect up to one per
    /// signal (standard signals do not queue: any number of resizes while pending are one),
    /// so a resume and a resize need only one repaint, and continuous resizing cannot keep
    /// the main loop here.
    fn changed(&self) -> io::Result<bool> {
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        for taken in 0..SIGNALS.len() {
            // SAFETY: both inputs are initialized locals, the signals are blocked in every
            // TUI thread, and no siginfo output is requested (null).
            let r = unsafe {
                libc::sigtimedwait(&raw const self.0, std::ptr::null_mut(), &raw const zero)
            };
            if r < 0 {
                let error = io::Error::last_os_error();
                return match error.kind() {
                    io::ErrorKind::WouldBlock => Ok(taken != 0),
                    io::ErrorKind::Interrupted => Ok(true),
                    _ => Err(error),
                };
            }
        }
        Ok(true)
    }
}

/// macOS: XNU records signal posts on the kqueue even while delivery is blocked.
#[cfg(target_os = "macos")]
struct Monitor(std::os::fd::OwnedFd);

#[cfg(target_os = "macos")]
impl Monitor {
    fn new() -> io::Result<Self> {
        use rustix::event::kqueue::{Event, EventFilter, EventFlags, kevent, kqueue};
        let fd = kqueue()?;
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
        let filters = SIGNALS.map(|signal| {
            Event::new(
                EventFilter::Signal { signal, times: 0 },
                EventFlags::ADD | EventFlags::CLEAR,
                std::ptr::null_mut(),
            )
        });
        // SAFETY: these filters refer only to signals, never to descriptors. An empty
        // output buffer makes registration errors synchronous.
        let mut empty: [Event; 0] = [];
        unsafe { kevent(&fd, &filters, &mut empty, None) }?;
        Ok(Self(fd))
    }

    fn changed(&self) -> io::Result<bool> {
        use rustix::event::kqueue::{Event, kevent};
        let mut events = [std::mem::MaybeUninit::<Event>::uninit(); SIGNALS.len()];
        // SAFETY: only signal filters are registered, and none are added here.
        let result = unsafe { kevent(&self.0, &[], &mut events, Some(std::time::Duration::ZERO)) };
        match result {
            Ok((ready, _)) => Ok(!ready.is_empty()),
            Err(rustix::io::Errno::INTR) => Ok(true),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_noted_resize_advances_the_generation() {
        let mut r = Resizes::new().unwrap();
        assert_eq!(r.generation(), 0);
        r.note();
        assert_eq!(r.generation(), 1);
    }
}
