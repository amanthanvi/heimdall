//! Windows console input. Keep crossterm as the sole reader, including
//! its handling of UTF-16 pairs. Peek only at the kinds of pending records.
#![allow(unsafe_code)]

use std::io;
use std::sync::OnceLock;

use crossterm_winapi::{Console, ConsoleMode, Handle};
use windows_sys::Win32::System::Console::{
    ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_WINDOW_INPUT,
    INPUT_RECORD, PeekConsoleInputW, WINDOW_BUFFER_SIZE_EVENT,
};

struct Saved {
    input: Handle,
    mode: u32,
}

static SAVED: OnceLock<Saved> = OnceLock::new();

fn saved() -> io::Result<&'static Saved> {
    SAVED
        .get()
        .ok_or_else(|| io::Error::other("no saved console mode"))
}

pub(super) fn enter() -> io::Result<()> {
    if SAVED.get().is_none() {
        let input = Handle::current_in_handle()?;
        let mode = ConsoleMode::from(input.clone()).mode()?;
        let _ = SAVED.set(Saved { input, mode });
    }
    let s = saved()?;
    // Crossterm's raw mode clears these three bits. Resize records also
    // need ENABLE_WINDOW_INPUT, which might be off in the calling shell.
    let cooked = ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT;
    ConsoleMode::from(s.input.clone()).set_mode((s.mode & !cooked) | ENABLE_WINDOW_INPUT)
}

pub(super) fn leave() {
    if let Some(s) = SAVED.get() {
        let _ = ConsoleMode::from(s.input.clone()).set_mode(s.mode);
    }
}

pub(super) fn input_queued() -> io::Result<bool> {
    Ok(Console::from(saved()?.input.clone()).number_of_console_input_events()? != 0)
}

/// A confirmation can be ahead of both records of a shrink and restore.
/// If the buffer fills, the unseen tail might contain a resize. Treat it
/// as one and let the normal reader make progress in the original order.
pub(super) fn pending_resize() -> io::Result<bool> {
    let input = &saved()?.input;
    let mut records = [INPUT_RECORD::default(); 128];
    let mut count = 0;
    // SAFETY: the console handle remains open. The array has exactly
    // the capacity supplied and count is a writable local. Only the
    // initialized event tags are inspected, never a union payload.
    let ok = unsafe {
        PeekConsoleInputW(
            (**input).cast(),
            records.as_mut_ptr(),
            records.len() as u32,
            &raw mut count,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let count = count as usize;
    Ok(count >= records.len()
        || records[..count]
            .iter()
            .any(|r| u32::from(r.EventType) == WINDOW_BUFFER_SIZE_EVENT))
}
