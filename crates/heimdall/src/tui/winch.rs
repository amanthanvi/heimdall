//! Observe terminal changes on the input thread, including a resize back to
//! the old size. An IPC worker can run too late to protect queued answers.
//!
//! Block both signals before the first thread starts. SIGCONT still resumes a
//! stopped job. It also tells us that the shell might have owned the terminal
//! and received its resizes in the meantime. A caught signal stays pending
//! while blocked, and exec resets the handler to the default for SSH.
//!
//! Based on Heimdall's TUI-01 work. Only this module calls the Unix signal
//! APIs. Each call uses local storage or a descriptor owned by the monitor.
#![allow(unsafe_code)]

use rustix::process::Signal;
use std::io;
use std::sync::OnceLock;

const SIGNALS: [Signal; 2] = [Signal::WINCH, Signal::CONT];
/// Set only in a TUI process, before it starts any threads.
static BLOCKED: OnceLock<libc::sigset_t> = OnceLock::new();

extern "C" fn noop(_: libc::c_int) {}

fn signal_set() -> io::Result<libc::sigset_t> {
    // SAFETY: sigemptyset initializes the local set before sigaddset uses it.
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

fn mask(how: libc::c_int, set: &libc::sigset_t) -> io::Result<()> {
    // SAFETY: the initialized set lives through this call. No old mask is requested.
    let error = unsafe { libc::pthread_sigmask(how, set, std::ptr::null_mut()) };
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error))
    }
}

/// All TUI threads inherit this mask. Other CLI invocations keep the
/// caller's mask, including for payloads launched by `heimdall run`.
///
/// # Errors
/// The operating system could not install the disposition or signal mask.
pub(crate) fn prepare_process() -> io::Result<()> {
    // SAFETY: a zeroed sigaction has no flags or extra pointers. Its mask is
    // initialized here. The C handler does nothing, even in signal context.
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

/// A runtime launched by the TUI must not inherit its private mask.
/// Only unblock in the child. Unblocking the worker around spawn could
/// consume a pending resize before the input thread sees it.
pub(crate) fn prepare_service(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt as _;
    if let Some(set) = BLOCKED.get() {
        // SAFETY: the child performs only async-signal-safe sigprocmask
        // with a preinitialized, immutable set and reads errno on failure.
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

/// The foreground child inherits the spawning thread's signal mask. Let SSH
/// handle resizes itself, then repaint in full when the TUI resumes.
///
/// # Errors
/// Changing the calling thread's signal mask failed.
pub(super) fn handoff<T>(run: impl FnOnce() -> T) -> io::Result<T> {
    let set = signal_set()?;
    mask(libc::SIG_UNBLOCK, &set)?;
    let result = run();
    mask(libc::SIG_BLOCK, &set)?;
    Ok(result)
}

#[cfg(not(target_os = "macos"))]
pub(super) struct Monitor(libc::sigset_t);

#[cfg(not(target_os = "macos"))]
impl Monitor {
    pub(super) fn new() -> io::Result<Self> {
        signal_set().map(Self)
    }

    /// A zero timeout both checks and collects a pending signal. Collect
    /// up to one per signal so a resume and a resize need only one repaint.
    /// The bound keeps input responsive even during continuous resizing.
    pub(super) fn changed(&self) -> io::Result<bool> {
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        for taken in 0..SIGNALS.len() {
            // SAFETY: both inputs are initialized locals, the signals are
            // blocked in every TUI thread, and no siginfo output is requested.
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

// XNU records signal posts on the kqueue even while delivery is blocked.
#[cfg(target_os = "macos")]
pub(super) struct Monitor(std::os::fd::OwnedFd);

#[cfg(target_os = "macos")]
impl Monitor {
    pub(super) fn new() -> io::Result<Self> {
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
        // SAFETY: these filters refer only to signals, never descriptors.
        // An empty output buffer makes registration errors synchronous.
        let mut empty: [Event; 0] = [];
        unsafe { kevent(&fd, &filters, &mut empty, None) }?;
        Ok(Self(fd))
    }

    pub(super) fn changed(&self) -> io::Result<bool> {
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
