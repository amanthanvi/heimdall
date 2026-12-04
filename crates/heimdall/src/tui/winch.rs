//! ⟨TUI-01, ruling 18⟩ The TUI's terminal resizes, taken on the main loop's own thread.
//! ⟨ruling 25 (b)⟩ And its continues: SIGCONT is blocked, caught and taken exactly as
//! SIGWINCH is, and counted in the same generation. While the TUI was stopped another job
//! could own the terminal, and the kernel then sent a resize to that job, not to the TUI;
//! so a continue (a stop and `fg`) invalidates the frame on the screen as a resize does.
//! Its continue action still happens: only its handler is a no-op, and a blocked SIGCONT
//! continues the process all the same.
//!
//! A key batch must not act on a frame that a resize cut, even when the terminal came back
//! to the drawn size (review M07-W2-R01). That needs every SIGWINCH generated before the
//! keys were read to be counted before the batch acts. A signal counted by a task on
//! another thread (the worker's runtime, before this module) can still be uncounted when
//! the keys arrive. So:
//!
//! * **Unix, at process start** ([`prepare_process`], called first thing in `main`, before
//!   the command thread or any other thread exists, so every thread inherits the mask):
//!   for the TUI, SIGWINCH and SIGCONT get a caught handler that does nothing (never
//!   `SIG_IGN`: a blocked signal whose disposition is to ignore may be discarded when it is
//!   generated, and `SIG_IGN` survives `execve`, which would leave `ssh` blind to resizes)
//!   and are blocked. It is then never delivered to any thread: it stays pending for the process
//!   (and is recorded by the kqueue on macOS) until [`Resizes::take`] collects it. Every
//!   other command unblocks both instead, so a Heimdall process the TUI starts (the
//!   runtime its worker may start) and what that process launches never inherit the block.
//! * **Linux and other non-Apple Unix:** `sigpending` reports the process's pending set
//!   (thread and process-directed), and a pending SIGWINCH or SIGCONT is collected with
//!   `sigwait`, which returns at once.
//! * **macOS:** a kqueue with an `EVFILT_SIGNAL` filter for each of SIGWINCH and SIGCONT,
//!   registered before the first frame; XNU records each attempt to deliver the signal when it is posted, blocked
//!   or not, and a zero-timeout `kevent` returns how many there were since the last read.
//! * **Windows:** console resize events arrive in the input queue in order with the keys;
//!   the main loop counts each with [`Resizes::note`].
//!
//! **Children.** Rust's `std::process` keeps the spawning thread's signal mask in the child
//! (the standard library no longer resets it), and a caught handler becomes the default at
//! `execve`. So the connect handoff runs its child with SIGWINCH and SIGCONT unblocked on
//! the main loop's thread ([`unblocked_for_child`]), and the main loop counts a resize afterwards.
//!
//! The only `unsafe` of the TUI: each block is one libc call on local values, wrapped in a
//! small safe function (`docs/security/unsafe-inventory.md`).
#![allow(unsafe_code)]

/// Set SIGWINCH's and SIGCONT's disposition and mask for this process (module docs). Must
/// run before any thread is created: a thread's mask is inherited from the thread that
/// creates it.
pub(crate) fn prepare_process(tui: bool) {
    #[cfg(unix)]
    {
        if tui {
            install_noop_handler(libc::SIGWINCH);
            install_noop_handler(libc::SIGCONT);
            set_mask(libc::SIG_BLOCK);
        } else {
            set_mask(libc::SIG_UNBLOCK);
        }
    }
    #[cfg(not(unix))]
    let _ = tui;
}

#[cfg(unix)]
extern "C" fn ignore_signal(_: libc::c_int) {}

/// A caught handler for `signal` (SIGWINCH or SIGCONT) that does nothing (module docs:
/// never `SIG_IGN`).
#[cfg(unix)]
fn install_noop_handler(signal: libc::c_int) {
    // SAFETY: `action` is a zeroed local `sigaction` (all-zero is a valid value: no flags,
    // an empty mask) whose handler is a plain `extern "C"` function that touches nothing,
    // so it is async-signal-safe; the old action is not read (null).
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = ignore_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::sigemptyset(&raw mut action.sa_mask);
        action.sa_flags = libc::SA_RESTART;
        libc::sigaction(signal, &raw const action, std::ptr::null_mut());
    }
}

/// The signals the main loop takes: SIGWINCH (a resize) and SIGCONT (a continue).
#[cfg(unix)]
const TAKEN: [libc::c_int; 2] = [libc::SIGWINCH, libc::SIGCONT];

/// A signal set holding exactly `signals`.
#[cfg(unix)]
fn set_of(signals: &[libc::c_int]) -> libc::sigset_t {
    // SAFETY: `sigemptyset` initializes the whole local set before `sigaddset` adds valid
    // signal numbers to it.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        for &signal in signals {
            libc::sigaddset(&raw mut set, signal);
        }
        set
    }
}

/// Block (`SIG_BLOCK`) or unblock (`SIG_UNBLOCK`) SIGWINCH and SIGCONT in the calling
/// thread.
#[cfg(unix)]
fn set_mask(how: libc::c_int) {
    let set = set_of(&TAKEN);
    // SAFETY: `set` is an initialized local set; the old mask is not read (null).
    unsafe {
        libc::pthread_sigmask(how, &raw const set, std::ptr::null_mut());
    }
}

/// While alive, SIGWINCH and SIGCONT are unblocked on the calling thread, so a child it
/// spawns starts with both unblocked; dropping it blocks them again. One delivered in
/// between runs the no-op handler and is not counted: the caller counts a resize itself.
#[must_use]
pub(crate) struct UnblockedForChild(());

/// Unblock SIGWINCH and SIGCONT on this thread for a child's lifetime ([`UnblockedForChild`]).
pub(crate) fn unblocked_for_child() -> UnblockedForChild {
    #[cfg(unix)]
    set_mask(libc::SIG_UNBLOCK);
    UnblockedForChild(())
}

impl Drop for UnblockedForChild {
    fn drop(&mut self) {
        #[cfg(unix)]
        set_mask(libc::SIG_BLOCK);
    }
}

/// The generation the main loop compares (module docs): every resize and every continue
/// taken or noted advances it.
pub(crate) struct Resizes {
    generation: u64,
    #[cfg(target_os = "macos")]
    kq: std::os::fd::OwnedFd,
}

impl Resizes {
    /// Start counting. On macOS this registers the kqueue filters, which count from now on.
    ///
    /// # Errors
    /// The kqueue cannot be created or the filter registered (macOS).
    pub(crate) fn new() -> std::io::Result<Self> {
        Ok(Self {
            generation: 0,
            #[cfg(target_os = "macos")]
            kq: kq::register()?,
        })
    }

    /// The generation now (without taking pending resizes).
    #[must_use]
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Count one resize seen otherwise (the Windows console event; a connect handoff).
    pub(crate) fn note(&mut self) {
        self.generation += 1;
    }

    /// Add every SIGWINCH and SIGCONT posted since the last take to the generation; `true`
    /// when there was any. A read that fails counts as a resize: one cannot be ruled out.
    pub(crate) fn take(&mut self) -> bool {
        #[cfg(target_os = "macos")]
        let n = kq::take(&self.kq);
        #[cfg(all(unix, not(target_os = "macos")))]
        let n = pending::take();
        #[cfg(not(unix))]
        let n = 0;
        self.generation += n;
        n > 0
    }
}

#[cfg(target_os = "macos")]
mod kq {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    fn event(signal: libc::c_int, flags: u16) -> libc::kevent {
        libc::kevent {
            ident: signal as libc::uintptr_t,
            filter: libc::EVFILT_SIGNAL,
            flags,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        }
    }

    /// A new kqueue with SIGWINCH's and SIGCONT's signal filters added.
    pub(super) fn register() -> std::io::Result<OwnedFd> {
        // SAFETY: `kqueue` takes no arguments; a non-negative result is a new descriptor
        // that nothing else owns, so `OwnedFd` takes it (and closes it on drop).
        let kq = unsafe {
            let fd = libc::kqueue();
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        let changes = super::TAKEN.map(|signal| event(signal, libc::EV_ADD | libc::EV_CLEAR));
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `changes.len()` changes read from a local array, no event list (null,
        // 0), a local zero timeout; `kq` is a live kqueue descriptor.
        let r = unsafe {
            libc::kevent(
                kq.as_raw_fd(),
                changes.as_ptr(),
                libc::c_int::try_from(changes.len()).unwrap_or(1),
                std::ptr::null_mut(),
                0,
                &raw const zero,
            )
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(kq)
    }

    /// The SIGWINCH and SIGCONT deliveries recorded since the last read (at least 1 when
    /// the read fails).
    pub(super) fn take(kq: &OwnedFd) -> u64 {
        let mut out = super::TAKEN.map(|signal| event(signal, 0));
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: no changes (null, 0), room for `out.len()` events in a local array, a
        // local zero timeout; `kq` is a live kqueue descriptor.
        let r = unsafe {
            libc::kevent(
                kq.as_raw_fd(),
                std::ptr::null(),
                0,
                out.as_mut_ptr(),
                libc::c_int::try_from(out.len()).unwrap_or(1),
                &raw const zero,
            )
        };
        let Ok(n) = usize::try_from(r) else {
            return 1;
        };
        out.iter()
            .take(n)
            .map(|e| {
                if e.filter == libc::EVFILT_SIGNAL && e.flags & libc::EV_ERROR == 0 {
                    u64::try_from(e.data).unwrap_or(1).max(1)
                } else {
                    1
                }
            })
            .sum()
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod pending {
    /// How many of SIGWINCH and SIGCONT were pending (each is now collected): 0, 1 or 2.
    /// Standard signals do not queue: any number of resizes while pending are one.
    pub(super) fn take() -> u64 {
        // SAFETY: `pending` is a zeroed local set that `sigpending` fills.
        let pending = unsafe {
            let mut pending: libc::sigset_t = std::mem::zeroed();
            if libc::sigpending(&raw mut pending) != 0 {
                return 1;
            }
            pending
        };
        let mut n = 0;
        for signal in super::TAKEN {
            // SAFETY: `pending` is the initialized local set filled above.
            if unsafe { libc::sigismember(&raw const pending, signal) } != 1 {
                continue;
            }
            let set = super::set_of(&[signal]);
            let mut sig: libc::c_int = 0;
            // SAFETY: `set` and `sig` are locals; `signal` is pending and blocked in this
            // thread (and every other), so `sigwait` returns at once with it.
            unsafe {
                libc::sigwait(&raw const set, &raw mut sig);
            }
            n += 1;
        }
        n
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
