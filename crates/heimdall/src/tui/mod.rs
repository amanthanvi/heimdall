//! `heimdall tui`: the first useful TUI (m02-plan U10; spec §12; plan M02-T05).
//!
//! [`run`] keeps Ratatui on the main thread and the IPC with the runtime on a worker
//! thread with a current-thread tokio runtime (overview §3). The TUI is a client like
//! the CLI and authorizes nothing itself (R-UX-05): every effect is a request the
//! runtime decides, and every owner confirmation follows the client confirmation
//! contract (ADR-0006 §3.1): a typed `y`/`yes`, default No.
//!
//! **Views** ([`model`], [`view`]): the overview (Ready, Working or Needs attention, from
//! the passive doctor's findings and `inspect`; a held setup operation is Needs
//! attention with its two repairs); destinations and profiles with immediate search
//! that never probes; the destination detail (each value's provenance and freshness,
//! the provider status, the interaction basis with its date, the identity selection,
//! the projection state); the operation detail through `observe events`; and the
//! pending-decision modal (before, after and restore columns for `ApplyProjection`,
//! the decision text for `DeclareInteraction`).
//!
//! **Connect** hands the terminal to `ssh <alias>` through
//! `heimdall_launch::handoff::run_foreground`, the `system(3)` model of ADR-0007 §8:
//! the TUI restores cooked mode and leaves the alternate screen, keeps the child in its
//! own process group with SIGINT handled (the TUI survives Ctrl-C, the child gets it),
//! leaves SIGTSTP at its default (the shell stops and continues both as one job),
//! waits, then re-enters and repaints without querying the terminal.
//!
//! **Probes** are labelled actions naming their level; a level that runs the real
//! configuration tree needs the typed authorization ([`model`]).
//!
//! **Exits:** `q` or Ctrl-C exits 0; a hang-up exits 129; SIGTERM 143 and SIGINT 130
//! (from another process: Ctrl-C at the keyboard is a key in raw mode). Every exit,
//! and a panic of the TUI's thread, restores the terminal first ([`term`]).
//!
//! **Entry.** `heimdall tui`, and a bare `heimdall` with a terminal on stdin and stdout
//! and neither `--json` nor `--non-interactive` (overview §3; ADR-0007 §12.30 item 5;
//! `cli::bare`, which leaves every other bare invocation to `status`).
//!
//! **Refusals before the terminal is touched** (usage, exit 2): `--json` (the TUI has
//! no machine output), `--non-interactive` (the TUI is interactive), a stdin or stdout
//! that is not a terminal, on Unix a terminal that is not the controlling terminal or a
//! process group that is not its foreground job (ruling 23 F2), and a `HEIMDALL_TEST_*`
//! variable in a release build.
//!
//! **Test configuration** (debug builds only; a release build refuses `tui` when one is
//! set): `HEIMDALL_TEST_SSH_HOME` (scratch account home for the static pass and the
//! probes, with isolation arguments on every probe client) as for `run`/`connect`;
//! `HEIMDALL_TEST_TUI_PANIC=after_first_frame` (panic once the first frame is drawn,
//! for `panic_restores_terminal`); and `HEIMDALL_TEST_TUI_SCREEN=<absolute path>`
//! (each drawn frame's text is written there, so the end-to-end suite reads the
//! screen without parsing the terminal stream); and
//! `HEIMDALL_TEST_TUI_HOLD_RESIZE=until_next_batch` (TUI-01: the main loop skips its idle
//! pass's take of pending resizes, so only a key batch's own take counts a resize) or
//! `=idle_gap` (TUI-01, ruling 23 F1: the main loop polls input without waiting and sleeps
//! between passes instead, so input written while it sleeps is read only after the next pass
//! has taken the resize and drawn); and `HEIMDALL_TEST_TUI_READ=one_key` (TUI-01, ruling 25:
//! each read returns one key and keeps the rest of what arrived for the next reads, as the
//! Windows console reader does, so a key acts and draws before the keys written with it are
//! read); and `HEIMDALL_TEST_TUI_DRAIN_AWAIT=<keys>:<records>` (Windows only; TUI-01, ruling 26
//! N1: once `<keys>` keys have been taken from input, the drain after the next invalidating
//! flush first waits, once, until the console input holds at least `<records>` records, so every
//! record a test wrote with the key that drew the frame is queued before the drain reads).
//!
//! **Input written before a frame** (TUI-01, rulings 23 F1 and 25; the owner's redesign,
//! "terminal confirmations tied to the last fully displayed prompt"): a key batch never acts
//! on a confirmation that was not the last fully displayed prompt. A flush is *invalidating*
//! when, since the previous flush, (a) a resize was taken, (b) a continue was taken
//! (SIGCONT: while the TUI was stopped another job may have owned the terminal and received
//! its resizes; [`winch`]), or (c) the frame showed more of a guarded prompt than the frame
//! before ([`model::coverage_growths`]: a confirmation newly drawn, rows of its content never
//! drawn before, a probe level newly drawn) or changed what the active guard discloses
//! (`App::disclosure`: a new page, a new verdict, a prompt gone); and also when the frame
//! has another size than the last one, or a batch judged stale acted since. Every key byte
//! readable once such a frame is flushed was written before it; those bytes act as a batch
//! judged stale (every guarded confirmation or key in it refuses with the usual notice,
//! navigation acts), never as answers to that frame, and so does input still queued after
//! that read (`term::input_queued`). An invalidating frame, and any frame that does not show
//! the active guard, discards a typed answer before it is flushed (`App::discard_answer`), so
//! a word typed against an earlier frame never counts toward an answer. A key batch is also
//! stale when a resize or continue was taken just before it acts (on Windows, one still
//! queued behind its key). A redraw that only echoes typing or updates a status is not
//! invalidating, so a `yes` typed at any speed after the frame works.
//!
//! **Foreground only** (Unix; TUI-01, ruling 23 F2): the TUI starts only as the foreground
//! job of its controlling terminal (usage, exit 2), and drops a key batch with a notice when
//! it is not, so every resize reaches it as SIGWINCH.

#[cfg(windows)]
mod console;
mod data;
mod keys;
mod m03;
mod m05;
mod m07;
mod model;
mod search;
mod term;
mod view;
// ⟨TUI-01, ruling 18⟩ SIGWINCH, blocked in every thread and taken by the main loop.
pub(crate) mod winch;
mod worker;

use std::ffi::OsString;
use std::io::IsTerminal as _;
use std::time::{Duration, Instant};

use heimdall_contract::{Code, ExitCode, Timestamp};
use heimdall_launch::env::EnvDelta;
use heimdall_launch::handoff::{ChildOutcome, run_foreground};
use heimdall_launch::resolve::resolve_program;
use heimdall_localenv::clients::{ClientKind, ClientsConfig, selected_path, sha256_file};
use heimdall_localenv::env::{Env, Platform};
use heimdall_localenv::paths::SshPaths;
use ratatui::Terminal;

use crate::client::{Ctx, error};
use crate::output;
use crate::testcfg;
use model::{App, Effect};
use worker::{Event, Worker, WorkerConfig};

/// Debug builds only: `after_first_frame` panics once the first frame is drawn.
pub(crate) const PANIC_ENV: &str = "HEIMDALL_TEST_TUI_PANIC";

/// Debug builds only: an absolute path where every drawn frame's text is written
/// (rows joined by newlines, replaced atomically), so a test reads the screen without
/// parsing the terminal stream.
pub(crate) const SCREEN_ENV: &str = "HEIMDALL_TEST_TUI_SCREEN";

/// Debug builds only (TUI-01, rulings 16 and 18): `until_next_batch` makes the main loop skip
/// the [`winch::Resizes::take`] of its idle pass, so a resize is counted only by the take a
/// key batch makes right before it acts: the guard alone must refuse a typed confirmation
/// on a frame a resize cut. Resizes are then redrawn only after the next key batch.
/// `idle_gap` (ruling 23 F1) keeps the idle take but polls input without waiting and sleeps
/// [`INPUT_WAIT`] after an idle poll, so input written during the sleep is read only after
/// the next pass has taken the resize and drawn: the drain after that frame must refuse it.
pub(crate) const HOLD_RESIZE_ENV: &str = "HEIMDALL_TEST_TUI_HOLD_RESIZE";

/// Debug builds only (TUI-01, ruling 25 (c)): `one_key` makes each read return one key and
/// keep the rest of the bytes that arrived with it for the next reads (and for the read
/// after an invalidating flush), as the Windows console reader returns one key per read. A
/// test then writes a scroll key and a `yes` together and the scroll acts and draws while the
/// `yes` is still pending.
pub(crate) const READ_ENV: &str = "HEIMDALL_TEST_TUI_READ";

/// Debug builds only, Windows only (TUI-01, ruling 26 N1): `<keys>:<records>`. Once `<keys>`
/// keys have been taken from input (read, in order, stale batches included), the drain after
/// the next invalidating flush first waits, once (ruling 30), up to [`DRAIN_AWAIT_LIMIT`],
/// until the console input buffer holds at least `<records>` input records, and panics when
/// it does not. A
/// pseudoconsole injects the records of written bytes on its own thread: a test that writes a
/// scroll key and a `yes` together then knows every record of the `yes` (and the scroll key's
/// release before it) is queued when the drain after the scroll key's page reads. The count
/// of keys keeps the earlier pages' drains, where only a release is queued, from waiting.
pub(crate) const DRAIN_AWAIT_ENV: &str = "HEIMDALL_TEST_TUI_DRAIN_AWAIT";

/// How long the drain hold ([`DRAIN_AWAIT_ENV`]) waits for the records.
const DRAIN_AWAIT_LIMIT: Duration = Duration::from_secs(10);

/// How often the listings (and an open operation's events) are re-read.
const POLL_INTERVAL: Duration = Duration::from_secs(3);

/// Maximum idle wait before checking the clock and worker. Unix events wake the poll early.
const INPUT_WAIT: Duration = Duration::from_millis(100);

/// After a connect handoff, a SIGINT is the child's Ctrl-C, never a request to quit.
const INTERRUPT_GRACE: Duration = Duration::from_millis(500);

/// The longest alias the connect action passes to `ssh` (as `heimdall connect`).
const MAX_ALIAS_BYTES: usize = 255;

/// What `tui` runs with.
#[derive(Debug, Clone)]
pub(crate) struct TuiConfig {
    ctx: Ctx,
    no_color: bool,
}

impl TuiConfig {
    /// From the invocation: the global flags, and `NO_COLOR` (set and non-empty turns
    /// color off; no-color.org).
    #[must_use]
    pub(crate) fn from_ctx(ctx: &Ctx) -> Self {
        Self {
            ctx: ctx.clone(),
            no_color: std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
        }
    }
}

/// How the event loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exit {
    Quit,
    Hangup,
    Signal(i32),
}

fn usage(ctx: &Ctx, message: &str) -> ExitCode {
    let env = output::error_value(error(Code::UsageError, message));
    output::emit(&env, ctx.json);
    output::exit_code_for(env.code, false)
}

/// The TUI's own test hooks ([`PANIC_ENV`], [`SCREEN_ENV`], [`HOLD_RESIZE_ENV`],
/// [`READ_ENV`], [`DRAIN_AWAIT_ENV`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TestHooks {
    panic_after_first_frame: bool,
    screen: Option<std::path::PathBuf>,
    hold_resize: bool,
    idle_gap: bool,
    one_key_per_read: bool,
    drain_await: Option<DrainAwait>,
}

/// [`DRAIN_AWAIT_ENV`]: after `keys` keys, wait for `records` console input records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DrainAwait {
    keys: u64,
    records: u32,
}

/// Parse the TUI's own test hooks: parsed in debug builds, refused in release (as
/// every `HEIMDALL_TEST_*` variable is).
fn test_hooks(env: &dyn Fn(&str) -> Option<OsString>) -> Result<TestHooks, String> {
    let panic = env(PANIC_ENV);
    let screen = env(SCREEN_ENV);
    let hold = env(HOLD_RESIZE_ENV);
    let read = env(READ_ENV);
    let drain = env(DRAIN_AWAIT_ENV);
    if panic.is_none() && screen.is_none() && hold.is_none() && read.is_none() && drain.is_none() {
        return Ok(TestHooks::default());
    }
    if let Some(msg) = testcfg::refusal(testcfg::AVAILABLE, true) {
        return Err(msg.to_owned());
    }
    let panic_after_first_frame = match panic {
        None => false,
        Some(v) if v == "after_first_frame" => true,
        Some(_) => return Err(format!("{PANIC_ENV}: expected after_first_frame")),
    };
    let screen = match screen.map(std::path::PathBuf::from) {
        Some(p) if !p.is_absolute() => {
            return Err(format!("{SCREEN_ENV} must be an absolute path"));
        }
        other => other,
    };
    let (hold_resize, idle_gap) = match hold {
        None => (false, false),
        Some(v) if v == "until_next_batch" => (true, false),
        Some(v) if v == "idle_gap" => (false, true),
        Some(_) => {
            return Err(format!(
                "{HOLD_RESIZE_ENV}: expected until_next_batch or idle_gap"
            ));
        }
    };
    let one_key_per_read = match read {
        None => false,
        Some(v) if v == "one_key" => true,
        Some(_) => return Err(format!("{READ_ENV}: expected one_key")),
    };
    let drain_await = match drain {
        None => None,
        Some(v) => Some(drain_await(&v, cfg!(windows))?),
    };
    Ok(TestHooks {
        panic_after_first_frame,
        screen,
        hold_resize,
        idle_gap,
        one_key_per_read,
        drain_await,
    })
}

/// Parse [`DRAIN_AWAIT_ENV`]'s value: `<keys>:<records>`, both decimal, `<records>` at least
/// 1; refused off Windows (`windows`), where no console input buffer exists.
fn drain_await(value: &std::ffi::OsStr, windows: bool) -> Result<DrainAwait, String> {
    if !windows {
        return Err(format!("{DRAIN_AWAIT_ENV}: Windows only"));
    }
    let parsed = value
        .to_str()
        .and_then(|v| v.split_once(':'))
        .and_then(|(k, r)| {
            let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            if !digits(k) || !digits(r) {
                return None;
            }
            Some(DrainAwait {
                keys: k.parse().ok()?,
                records: r.parse().ok().filter(|&r| r >= 1)?,
            })
        });
    parsed.ok_or_else(|| format!("{DRAIN_AWAIT_ENV}: expected <keys>:<records>"))
}

/// [`DRAIN_AWAIT_ENV`]'s wait off Windows: never called, as the hook is refused when parsed
/// ([`drain_await`]).
#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
fn await_console_records(records: u32) -> std::io::Result<()> {
    let _ = (records, DRAIN_AWAIT_LIMIT);
    Ok(())
}

/// ⟨TUI-01, ruling 26 N1⟩ [`DRAIN_AWAIT_ENV`]'s wait (debug builds, Windows): until the console
/// input buffer holds at least `records` records. A panic when it does not within
/// [`DRAIN_AWAIT_LIMIT`] (the terminal is restored first) fails the test loudly.
#[cfg(windows)]
fn await_console_records(records: u32) -> std::io::Result<()> {
    let deadline = Instant::now() + DRAIN_AWAIT_LIMIT;
    loop {
        let queued =
            heimdall_localenv::sys::console_input_records().map_err(std::io::Error::other)?;
        if queued >= records {
            return Ok(());
        }
        assert!(
            Instant::now() < deadline,
            "{DRAIN_AWAIT_ENV}: the console input held {queued} of {records} records after {DRAIN_AWAIT_LIMIT:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Write the frame's text to `path` (test configuration only), replacing it whole.
fn dump_screen(buffer: &ratatui::buffer::Buffer, path: &std::path::Path) {
    let area = buffer.area;
    let mut text = String::new();
    for y in area.top()..area.bottom() {
        let row: String = (area.left()..area.right())
            .map(|x| buffer.cell((x, y)).map_or(" ", |c| c.symbol()))
            .collect();
        text.push_str(row.trim_end());
        text.push('\n');
    }
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, text).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// The isolation arguments every probe client gets under the test configuration
/// (ADR-0007 §9: isolation only, never selection options).
fn isolation_args(paths: &SshPaths) -> Vec<OsString> {
    let known = paths.user_dir.join("known_hosts");
    let global = paths.account_home.join("etc-ssh").join("ssh_known_hosts");
    vec![
        "-F".into(),
        paths.user_config.clone().into_os_string(),
        "-o".into(),
        format!("UserKnownHostsFile={}", known.display()).into(),
        "-o".into(),
        format!("GlobalKnownHostsFile={}", global.display()).into(),
    ]
}

/// Handle `tui` (module docs).
pub(crate) fn run(config: TuiConfig) -> ExitCode {
    let ctx = &config.ctx;
    // ⟨M07 W9⟩ The test variables first, before any other check: a release build refuses
    // every one of them (exit 2) even with no terminal, so `tools/validation/release-gate.sh`
    // can probe the TUI's refusal without ever starting it.
    let lookup = |n: &str| std::env::var_os(n);
    let hooks = match testcfg::launch_hooks(&lookup) {
        Ok(h) => h,
        Err(m) => return usage(ctx, &m),
    };
    let test = match test_hooks(&lookup) {
        Ok(t) => t,
        Err(m) => return usage(ctx, &m),
    };
    if ctx.json {
        return usage(
            ctx,
            "the TUI has no machine output; use the commands with --json",
        );
    }
    if ctx.non_interactive {
        return usage(
            ctx,
            "the TUI is interactive; --non-interactive cannot be honoured",
        );
    }
    // ⟨W-INT.1⟩ WINT-R03: the signal mask is set in `main` before any thread exists, when
    // `cli::opens_tui` says the TUI will run. If `dispatch` reached the TUI anyway, its
    // resizes could be taken by another thread: refuse, before any thread or terminal change.
    #[cfg(unix)]
    if !winch::prepared() {
        output::diagnostic(
            "heimdall: the TUI's terminal signals were not prepared before it started",
        );
        return ExitCode::Internal;
    }
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return usage(ctx, "the TUI needs a terminal on stdin and stdout");
    }
    // ⟨TUI-01, ruling 23 F2⟩ Only the foreground job of a controlling terminal is sent every
    // resize (SIGWINCH), so only there can a key batch be judged against the frame on the
    // screen. Checked again before each key batch acts (`event_loop`).
    #[cfg(unix)]
    if let Err(m) = term::foreground() {
        return usage(ctx, m);
    }
    // ⟨M08 W4-RF4; J74-1⟩ The worker's probes carry the scratch `-F` only under
    // `HEIMDALL_TEST_SSH_HOME` (Windows debug builds: `testcfg::inbox_client_guard`).
    if let Err(m) = crate::testcfg::inbox_client_guard(
        &|n| std::env::var_os(n),
        crate::testcfg::InboxLaunch::ScratchConfig,
    ) {
        return usage(ctx, &m);
    }
    let config_dir = ctx.paths().ok().map(|p| p.config_dir);
    let (ssh_paths, isolation) = match &hooks.ssh_home {
        Some(home) => {
            let p = SshPaths::with_test_override(home.clone(), home.join("etc-ssh"));
            let iso = isolation_args(&p);
            (Some(p), Some(iso))
        }
        None => (SshPaths::resolve().ok(), None),
    };
    let worker = match worker::spawn(WorkerConfig {
        ctx: ctx.clone(),
        ssh_paths,
        env: Env::capture(),
        config_dir,
        isolation,
    }) {
        Ok(w) => w,
        Err(e) => {
            output::diagnostic(&format!(
                "heimdall: the TUI could not start its worker thread ({:?})",
                e.kind()
            ));
            return ExitCode::Internal;
        }
    };
    // ⟨TUI-01⟩ Counting starts before the first frame (macOS: the kqueue filter).
    let mut resizes = match winch::Resizes::new() {
        Ok(r) => r,
        Err(e) => {
            output::diagnostic(&format!(
                "heimdall: the TUI could not watch for terminal resizes ({:?})",
                e.kind()
            ));
            return ExitCode::Internal;
        }
    };
    worker.send(model::Command::Refresh { doctor: true });
    term::install_panic_hook();
    if let Err(e) = term::enter() {
        term::leave();
        output::diagnostic(&format!(
            "heimdall: the terminal could not be set up ({:?})",
            e.kind()
        ));
        return ExitCode::Internal;
    }
    let result = Terminal::new(term::TermBackend::new()).and_then(|mut terminal| {
        let mut app = App::new(Timestamp::now(), config.no_color);
        event_loop(
            &mut terminal,
            &mut app,
            &worker,
            &mut resizes,
            &test,
            hooks.pinned_client.as_deref(),
        )
    });
    term::leave();
    if term::OTHER_THREAD_PANICKED.load(std::sync::atomic::Ordering::SeqCst) {
        output::diagnostic("heimdall: the TUI's worker thread stopped unexpectedly");
    }
    match result {
        Ok(Exit::Quit) => ExitCode::Success,
        Ok(Exit::Hangup) => std::process::exit(129),
        Ok(Exit::Signal(n)) => std::process::exit(128 + n),
        Err(e) if term::is_hangup(&e) => std::process::exit(129),
        Err(e) => {
            output::diagnostic(&format!("heimdall: terminal error ({:?})", e.kind()));
            ExitCode::Internal
        }
    }
}

type Term = Terminal<term::TermBackend>;

/// ⟨TUI-01, rulings 16–30; the owner's redesign 0f02ec73⟩ The frame on the screen, and what
/// makes a key batch stale against it (module docs, **Input written before a frame**). A
/// resize can cut a prompt even when the terminal returns to its old size, and a redraw can
/// disclose a prompt while an answer to it is already written. Navigation still acts on a
/// stale batch, but no guarded action does, and a typed answer it left is discarded before
/// a frame shows it.
#[derive(Default)]
struct Display {
    /// ⟨M07; review M07-W1-R01⟩ The size the last frame was drawn for.
    drawn_size: Option<ratatui::layout::Size>,
    /// ⟨M07; review M07-W2-R01⟩ The resize generation read just before the last frame was
    /// drawn: a resize that went away and came back to the same size still counts.
    drawn_resizes: Option<u64>,
    /// ⟨M07; review M07-W2-R01⟩ The next frame repaints every cell (after a stale batch).
    repaint: bool,
    /// A key batch judged stale has acted since the last flush (or the TUI could not judge
    /// one): the next flush is invalidating, so an answer the batch typed is discarded before
    /// that frame shows it, and input written meanwhile is stale too.
    stale_acted: bool,
    /// Input was still queued after the drain that followed the last invalidating flush
    /// ([`term::input_queued`]): it was written before that frame too, so the next key batch
    /// read is stale as well, until a draw or an idle read finds the queue empty.
    queued: bool,
}

impl Display {
    /// Draw and flush a frame (in full after a resize, a continue or a stale batch).
    /// Returns whether the flush is **invalidating** (the one predicate; rulings 23 F1 and
    /// 25, widened by the redesign), and the frame's buffer when `keep_buffer` (the test
    /// screen, written by the caller after its drain). The flush is invalidating when, since
    /// the previous one:
    /// * (a) a resize or (b) a continue was taken or noted (the generation changed);
    /// * (c) the frame showed more of a guarded prompt ([`model::coverage_growths`]), or what
    ///   the active guard has disclosed changed at all ([`App::disclosure`]: a new prompt, a
    ///   new page, a new verdict, a prompt gone);
    /// * the frame has another size than the last one; or
    /// * a key batch judged stale acted ([`Display::stale_acted`]), or input written before
    ///   the last frame is still queued ([`Display::queued`]): the drain after this flush
    ///   reads it as stale.
    ///
    /// On an invalidating frame, and on any frame that does not show the active guard, a
    /// typed answer is discarded before the frame is flushed ([`App::discard_answer`]): a
    /// word typed against an earlier frame never appears on this one or counts toward an
    /// answer on the next. A redraw that only echoes typing is not invalidating.
    fn draw(
        &mut self,
        terminal: &mut Term,
        app: &mut App,
        resizes: &winch::Resizes,
        keep_buffer: bool,
    ) -> std::io::Result<(bool, Option<ratatui::buffer::Buffer>)> {
        let generation = resizes.generation();
        let taken = self.drawn_resizes.is_some_and(|g| g != generation);
        if self.repaint || taken {
            // ⟨M07; review M07-W2-R01⟩ After any resize the terminal may have dropped cells
            // of the last frame even when the size is the same again, and a frame drawn as
            // a diff would leave them missing while counting as current. A full repaint
            // without any terminal query (`Terminal::clear` would ask for the cursor
            // position, which the backend refuses).
            let area = term::size()?;
            terminal.resize(ratatui::layout::Rect::new(0, 0, area.width, area.height))?;
        }
        self.drawn_resizes = Some(generation);
        let growths = model::coverage_growths();
        let before = app.disclosure();
        let last_size = self.drawn_size;
        let mut invalidating = taken || self.stale_acted || self.queued;
        // `draw` flushes the frame to the terminal before it returns.
        let frame = terminal.draw(|f| {
            let size = f.area().as_size();
            invalidating |= last_size.is_some_and(|last| last != size);
            view::render(f, app);
            let after = app.disclosure();
            invalidating |= model::coverage_growths() != growths || before != after;
            // A word and its Enter can arrive in different reads. A stale word must not
            // appear on this frame or count toward an answer on the next one. Only a
            // changed, nonempty answer needs layout again; ratatui still flushes one frame.
            if (invalidating || after.is_none()) && app.discard_answer() {
                f.buffer_mut().reset();
                view::render(f, app);
            }
        })?;
        self.drawn_size = Some(frame.area.as_size());
        self.repaint = false;
        self.stale_acted = false;
        Ok((invalidating, keep_buffer.then(|| frame.buffer.clone())))
    }

    /// Before a key batch acts, judge it against the frame on the screen. A stale batch acts
    /// as if that frame drew nothing ([`App::begin_frame`]), so every guarded confirmation
    /// in it refuses with the usual notice (`model::Seen`), not only the first. A batch is
    /// stale when the terminal's size now differs from the drawn frame's (a size
    /// that cannot be read counts as changed), when a resize or a continue was taken or
    /// noted since that frame (`resizes`, after the caller's own take), when it was written
    /// before that frame (`before_frame`: read by the drain after an invalidating flush), or
    /// when input was still queued after that drain ([`Display::queued`]).
    fn begin_batch(
        &mut self,
        terminal: &Term,
        app: &App,
        resizes: &winch::Resizes,
        before_frame: bool,
    ) {
        let resized = terminal
            .size()
            .map_or(true, |now| Some(now) != self.drawn_size)
            || self.drawn_resizes != Some(resizes.generation());
        if resized {
            self.repaint = true;
        }
        if resized || before_frame || self.queued {
            app.begin_frame();
            self.stale_acted = true;
        }
    }

    /// The frame on the screen can no longer be judged (a key batch dropped outside the
    /// foreground, Unix): the next frame is repainted in full and invalidating.
    #[cfg(unix)]
    fn invalidate(&mut self) {
        self.repaint = true;
        self.stale_acted = true;
    }
}

fn event_loop(
    terminal: &mut Term,
    app: &mut App,
    worker: &Worker,
    resizes: &mut winch::Resizes,
    test: &TestHooks,
    pinned_client: Option<&std::path::Path>,
) -> std::io::Result<Exit> {
    let mut reader = term::Reader::new(test.one_key_per_read);
    let mut dirty = true;
    let mut display = Display::default();
    let mut first_frame = true;
    let mut last_poll = Instant::now();
    let mut worker_gone = false;
    let mut ignore_interrupts_until: Option<Instant> = None;
    // ⟨TUI-01, rulings 23 F1 and 25⟩ Keys that were readable once an invalidating frame was
    // flushed: written before that frame, so they act as a stale batch (below).
    let mut written_before_frame: Vec<keys::Key> = Vec::new();
    // ⟨TUI-01, ruling 26 N1⟩ Keys taken from input so far (`DRAIN_AWAIT_ENV` only).
    let mut keys_taken: u64 = 0;
    // ⟨ruling 30⟩ The drain hold waits once: the refusal's own redraw is invalidating too,
    // and its records were read by the first wait's drain.
    let mut drain_await = test.drain_await;
    loop {
        // Worker events first, so a key acts on the latest state.
        let mut effects = Vec::new();
        loop {
            match worker.events.try_recv() {
                Ok(Event::Update(u)) => {
                    effects.extend(app.apply(*u));
                    // ⟨M07⟩ Only an update that changed what the screen shows draws.
                    dirty |= app.take_changed();
                }
                Ok(Event::Signal(2))
                    if ignore_interrupts_until.is_some_and(|t| Instant::now() < t) => {}
                Ok(Event::Signal(n)) => return Ok(Exit::Signal(n)),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if !worker_gone {
                        worker_gone = true;
                        app.status =
                            Some("the TUI's IPC worker stopped; quit and start again".to_owned());
                        dirty = true;
                    }
                    break;
                }
            }
        }
        dirty |= !effects.is_empty();
        if let Some(exit) = perform(
            app,
            worker,
            resizes,
            effects,
            &mut ignore_interrupts_until,
            pinned_client,
        )? {
            return Ok(exit);
        }
        // ⟨M07⟩ The poll only asks; its answers draw only if they change something
        // (m07-plan U1, probe P1).
        if last_poll.elapsed() >= POLL_INTERVAL {
            last_poll = Instant::now();
            for c in app.poll_commands() {
                worker.send(c);
            }
        }
        // ⟨M07⟩ The clock draws only when the displayed minute changes or a pending
        // decision expires.
        dirty |= app.set_now(Timestamp::now());
        // ⟨TUI-01, rulings 18 and 25⟩ Resizes and continues posted since the last pass
        // redraw (in full) on this pass: SIGWINCH and SIGCONT do not wake the loop, so one is
        // drawn within one `INPUT_WAIT`. The hold (`HOLD_RESIZE_ENV`) leaves them to the key
        // batch's take.
        if !test.hold_resize && resizes.take()? {
            dirty = true;
        }
        if dirty {
            let (invalidating_flush, screen) =
                display.draw(terminal, app, resizes, test.screen.is_some())?;
            dirty = false;
            // ⟨TUI-01, rulings 23 F1 and 25⟩ Keys can have been written on the last frame
            // after the last read: every byte readable now, after an invalidating flush, was
            // written before this frame, so none of it may answer it. It is read now, without
            // waiting, and acts below as a stale batch. Only bytes read after this point are
            // judged against this frame. (The test screen is written after this read, so a
            // test that types on seeing the frame types after it.)
            if invalidating_flush {
                if let Some(hold) = drain_await
                    && keys_taken >= hold.keys
                {
                    drain_await = None;
                    await_console_records(hold.records)?;
                }
                if let Some(exit) = drain(
                    &mut reader,
                    #[cfg(unix)]
                    &worker.wake,
                    resizes,
                    &mut dirty,
                    &mut written_before_frame,
                )? {
                    return Ok(exit);
                }
                // Input the drain did not read (`term::input_queued`) was written before
                // this frame too: the next batch read is stale as well.
                display.queued = term::input_queued()?;
            }
            if let (Some(path), Some(buffer)) = (&test.screen, screen) {
                dump_screen(&buffer, path);
            }
            if first_frame {
                first_frame = false;
                if test.panic_after_first_frame {
                    panic!(
                        "{PANIC_ENV}: the test configuration asked for a panic after the first frame"
                    );
                }
            }
        }
        let (input, before_frame) = if written_before_frame.is_empty() {
            let wait = if test.idle_gap {
                Duration::ZERO
            } else {
                INPUT_WAIT
            };
            let input = reader.next(
                wait,
                #[cfg(unix)]
                &worker.wake,
            )?;
            (input, false)
        } else {
            let keys = std::mem::take(&mut written_before_frame);
            (term::Input::Keys(keys), true)
        };
        match input {
            term::Input::Idle => {
                // An ignored console record (e.g. one crossterm consumes without an event)
                // may have taken the last queued input without producing a frame.
                if display.queued {
                    display.queued = term::input_queued()?;
                }
                if test.idle_gap {
                    std::thread::sleep(INPUT_WAIT);
                }
            }
            term::Input::Resize => {
                resizes.note();
                dirty = true;
            }
            term::Input::Hangup => return Ok(Exit::Hangup),
            term::Input::Keys(keys) => {
                keys_taken += u64::try_from(keys.len()).unwrap_or(u64::MAX);
                dirty = true;
                // ⟨TUI-01, ruling 23 F2⟩ Not the foreground job of the controlling terminal
                // (moved to the background since the start check): a resize may not have
                // reached this process, so no key of the batch acts, and the frame on the
                // screen is no longer judged current.
                #[cfg(unix)]
                if let Err(why) = term::foreground() {
                    app.status = Some(format!("keys not used: {why}"));
                    display.invalidate();
                    continue;
                }
                // ⟨M07; review M07-W1-R01⟩ A resize reaches this loop asynchronously (a
                // SIGWINCH is taken between passes), so keys can arrive while the terminal
                // already has another geometry than the last frame was drawn for: what that
                // frame showed is no longer what is on the screen. ⟨review M07-W2-R01⟩ The
                // size alone misses a resize that went away and came back (a tmux zoom
                // toggle, a tiling window manager), so the resize generation is compared too
                // (`Display::begin_batch`). ⟨TUI-01, ruling 18⟩ SIGWINCH and SIGCONT are
                // blocked in every thread, so every one posted before these keys were read is
                // still pending (or, on macOS, recorded by the kqueue): this take counts it
                // before any key acts.
                resizes.take()?;
                // Windows: console resizes arrive in the input queue in order with the keys,
                // and a round-trip resize can be queued *behind* this key. A batch already
                // stale needs no look.
                #[cfg(windows)]
                if !before_frame && !display.queued && console::pending_resize()? {
                    resizes.note();
                }
                display.begin_batch(terminal, app, resizes, before_frame);
                for key in keys {
                    let effects = app.key(key);
                    if let Some(exit) = perform(
                        app,
                        worker,
                        resizes,
                        effects,
                        &mut ignore_interrupts_until,
                        pinned_client,
                    )? {
                        return Ok(exit);
                    }
                }
            }
        }
    }
}

/// ⟨TUI-01, rulings 23 F1 and 25⟩ Read every key readable now, without waiting, into
/// `keys`; a console resize among them (Windows) is counted and drawn (`dirty`; review R3).
/// `Some` ends the loop (a hang-up).
fn drain(
    reader: &mut term::Reader,
    #[cfg(unix)] wake: &std::os::unix::net::UnixDatagram,
    resizes: &mut winch::Resizes,
    dirty: &mut bool,
    keys: &mut Vec<keys::Key>,
) -> std::io::Result<Option<Exit>> {
    loop {
        match reader.next(
            Duration::ZERO,
            #[cfg(unix)]
            wake,
        )? {
            term::Input::Idle => return Ok(None),
            term::Input::Hangup => return Ok(Some(Exit::Hangup)),
            term::Input::Resize => {
                resizes.note();
                *dirty = true;
            }
            term::Input::Keys(k) => keys.extend(k),
        }
    }
}

/// Carry out effects; `Some` ends the loop.
fn perform(
    app: &mut App,
    worker: &Worker,
    resizes: &mut winch::Resizes,
    effects: Vec<Effect>,
    ignore_interrupts_until: &mut Option<Instant>,
    pinned_client: Option<&std::path::Path>,
) -> std::io::Result<Option<Exit>> {
    let mut queue: std::collections::VecDeque<Effect> = effects.into();
    while let Some(effect) = queue.pop_front() {
        match effect {
            Effect::Quit => return Ok(Some(Exit::Quit)),
            Effect::Worker(c) => {
                if !worker.send(c) {
                    app.status = Some("busy: the request queue is full; try again".to_owned());
                }
            }
            Effect::Connect(alias) => {
                let text = connect(&alias, pinned_client)?;
                // ⟨TUI-01⟩ `ssh` owned the terminal, and a resize during the handoff reached
                // the no-op handler uncounted (`winch::handoff`): the next frame is a new one,
                // drawn in full. Nothing in the rest of this batch has seen it, even if the
                // size has not changed.
                resizes.note();
                app.begin_frame();
                *ignore_interrupts_until = Some(Instant::now() + INTERRUPT_GRACE);
                queue.extend(app.handoff_ended(text));
            }
        }
    }
    Ok(None)
}

/// Whether `alias` is a word `ssh` reads as a destination (as `heimdall connect`).
fn valid_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= MAX_ALIAS_BYTES
        && !alias.starts_with('-')
        && !alias.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// The connect action (module docs). Returns the status line describing the result.
fn connect(alias: &str, pinned_client: Option<&std::path::Path>) -> std::io::Result<String> {
    if !valid_alias(alias) {
        return Ok(
            "refused: the destination must be an alias (no leading '-', no spaces)".to_owned(),
        );
    }
    // ⟨M08 W4-RF4; J74-1⟩ Windows debug builds: under the test configuration the selected
    // client is started only through the pinned redirect (`testcfg::inbox_client_guard`).
    if let Err(m) = crate::testcfg::inbox_client_guard(
        &|n| std::env::var_os(n),
        crate::testcfg::InboxLaunch::Selected,
    ) {
        return Ok(format!("{alias}: refused: {m}"));
    }
    let env = Env::capture();
    let platform = Platform::current();
    let Some(client) = selected_path(&env, &ClientsConfig::default(), ClientKind::Ssh) else {
        return Ok(format!(
            "{alias}: no verified ssh client was found; nothing ran"
        ));
    };
    // ⟨M07 W9; ADR-0007 §12.52⟩ The debug pinned-client redirect, as `heimdall connect` reads
    // it (`testcfg::PINNED_CLIENT_ENV`, debug builds only: a release build refused it in
    // `launch_hooks` before the TUI started, exit 2). It replaces the program path and
    // nothing else: the path is resolved, reported and launched below exactly as the
    // selected client's, with the same single argument, environment and terminal. This is
    // the only difference from the product path.
    let client = pinned_client.map_or(client, std::path::Path::to_path_buf);
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
    let program = match resolve_program(client.as_os_str(), &env, &cwd, platform) {
        Ok(p) => p,
        Err(r) => {
            return Ok(format!(
                "{alias}: the verified client was refused ({}); nothing ran",
                r.reason()
            ));
        }
    };
    let digest = sha256_file(&program.path).unwrap_or_else(|| "unknown".to_owned());
    term::leave();
    output::diagnostic(&format!(
        "heimdall: ssh {alias} through the verified client {} (sha256 {digest}); the TUI resumes when it exits",
        program.path.display()
    ));
    // ⟨TUI-01⟩ The child inherits this thread's signal mask: SIGWINCH and SIGCONT unblocked
    // for it, so `ssh` follows the terminal's size (`winch` module docs).
    let run = || run_foreground(&program, &[OsString::from(alias)], &EnvDelta::default());
    #[cfg(unix)]
    let outcome = winch::handoff(run)?;
    #[cfg(windows)]
    let outcome = run();
    term::enter()?;
    Ok(match outcome {
        Ok(ChildOutcome::Exited(code)) => format!("ssh {alias} exited with status {code}"),
        Ok(ChildOutcome::Signaled(signal)) => {
            format!("ssh {alias} was ended by signal {signal}")
        }
        Err(e) => format!("ssh {alias} could not be launched: {e}"),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// ⟨W-INT.1⟩ WINT-R03: no test in this process runs `winch::prepare_process`, so the
    /// TUI's blocked set is not in place and `run` refuses before it checks the terminal,
    /// starts its worker or touches the terminal.
    #[cfg(unix)]
    #[test]
    fn run_refuses_without_the_prepared_signal_mask() {
        assert!(!winch::prepared());
        let ctx = Ctx {
            json: false,
            non_interactive: false,
            home: None,
            stdin_tty: true,
            request_epoch: None,
        };
        let config = TuiConfig {
            ctx,
            no_color: true,
        };
        assert_eq!(run(config), ExitCode::Internal);
    }

    #[test]
    fn connect_takes_only_an_alias() {
        for ok in ["alpha", "h1.example", "a_b-c"] {
            assert!(valid_alias(ok), "{ok}");
        }
        let long = "a".repeat(256);
        for bad in [
            "",
            "-oProxyCommand=x",
            "a b",
            "a\tb",
            "a\u{1b}b",
            long.as_str(),
        ] {
            assert!(!valid_alias(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_test_hooks_are_parsed_in_debug_and_refused_in_release() {
        let none = |_: &str| None;
        assert_eq!(test_hooks(&none), Ok(TestHooks::default()));
        let set =
            |k: &'static str, v: &'static str| move |n: &str| (n == k).then(|| OsString::from(v));
        // An absolute path on the host (a Unix path has no drive on Windows).
        let scratch_screen = if cfg!(windows) {
            "C:\\scratch\\screen"
        } else {
            "/scratch/screen"
        };
        let panic = test_hooks(&set(PANIC_ENV, "after_first_frame"));
        let screen = test_hooks(&set(SCREEN_ENV, scratch_screen));
        if testcfg::AVAILABLE {
            assert!(panic.unwrap().panic_after_first_frame);
            assert_eq!(
                screen.unwrap().screen.as_deref(),
                Some(std::path::Path::new(scratch_screen))
            );
            assert!(test_hooks(&set(PANIC_ENV, "now")).is_err());
            assert!(test_hooks(&set(SCREEN_ENV, "relative")).is_err());
        } else {
            assert!(panic.is_err(), "a release build refuses the test hooks");
            assert!(screen.is_err(), "a release build refuses the test hooks");
        }
    }

    /// ⟨TUI-01⟩ `HEIMDALL_TEST_TUI_HOLD_RESIZE` takes exactly `until_next_batch` or
    /// `idle_gap` in a debug build, and any value is refused in a release build.
    #[test]
    fn the_hold_resize_hook_takes_only_until_next_batch() {
        let set =
            |k: &'static str, v: &'static str| move |n: &str| (n == k).then(|| OsString::from(v));
        let held = test_hooks(&set(HOLD_RESIZE_ENV, "until_next_batch"));
        if testcfg::AVAILABLE {
            let held = held.unwrap();
            assert!(held.hold_resize);
            assert!(!held.idle_gap);
            assert!(!held.panic_after_first_frame);
            assert_eq!(held.screen, None);
            let gap = test_hooks(&set(HOLD_RESIZE_ENV, "idle_gap")).unwrap();
            assert!(gap.idle_gap && !gap.hold_resize);
            for bad in [
                "",
                "1",
                "true",
                "until_next_batch ",
                "UNTIL_NEXT_BATCH",
                "idle_gap ",
            ] {
                let r = test_hooks(&set(HOLD_RESIZE_ENV, bad));
                assert_eq!(
                    r,
                    Err(format!(
                        "{HOLD_RESIZE_ENV}: expected until_next_batch or idle_gap"
                    )),
                    "{bad:?}"
                );
            }
            let none = test_hooks(&|_: &str| None).unwrap();
            assert!(!none.hold_resize && !none.idle_gap && !none.one_key_per_read);
        } else {
            assert!(held.is_err(), "a release build refuses the test hooks");
        }
    }

    /// ⟨TUI-01, ruling 25⟩ `HEIMDALL_TEST_TUI_READ` takes exactly `one_key` in a debug
    /// build, and any value is refused in a release build.
    #[test]
    fn the_read_hook_takes_only_one_key() {
        let set =
            |k: &'static str, v: &'static str| move |n: &str| (n == k).then(|| OsString::from(v));
        let one = test_hooks(&set(READ_ENV, "one_key"));
        if testcfg::AVAILABLE {
            let one = one.unwrap();
            assert!(one.one_key_per_read && !one.hold_resize && !one.idle_gap);
            for bad in ["", "1", "one_key ", "ONE_KEY"] {
                assert_eq!(
                    test_hooks(&set(READ_ENV, bad)),
                    Err(format!("{READ_ENV}: expected one_key")),
                    "{bad:?}"
                );
            }
        } else {
            assert!(one.is_err(), "a release build refuses the test hooks");
        }
    }

    /// ⟨TUI-01, ruling 26 N1⟩ `HEIMDALL_TEST_TUI_DRAIN_AWAIT` takes exactly `<keys>:<records>`
    /// (decimal, at least one record) on Windows in a debug build; any value is refused off
    /// Windows and in a release build.
    #[test]
    fn the_drain_await_hook_takes_only_keys_and_records() {
        let set =
            |k: &'static str, v: &'static str| move |n: &str| (n == k).then(|| OsString::from(v));
        let hooks = test_hooks(&set(DRAIN_AWAIT_ENV, "7:9"));
        if !testcfg::AVAILABLE {
            assert!(hooks.is_err(), "a release build refuses the test hooks");
            return;
        }
        if cfg!(windows) {
            let hooks = hooks.unwrap();
            assert_eq!(
                hooks.drain_await,
                Some(DrainAwait {
                    keys: 7,
                    records: 9
                })
            );
            assert!(!hooks.one_key_per_read && !hooks.hold_resize && !hooks.idle_gap);
        } else {
            assert_eq!(hooks, Err(format!("{DRAIN_AWAIT_ENV}: Windows only")));
        }
        // The parser itself, as on Windows.
        let ok = |v: &str| drain_await(std::ffi::OsStr::new(v), true);
        assert_eq!(
            ok("0:1"),
            Ok(DrainAwait {
                keys: 0,
                records: 1
            })
        );
        for bad in [
            "",
            "9",
            ":",
            "7:",
            ":9",
            "7:0",
            "7:9 ",
            " 7:9",
            "-1:9",
            "7:+9",
            "7:9:1",
            "a:9",
            "7:99999999999",
        ] {
            assert_eq!(
                ok(bad),
                Err(format!("{DRAIN_AWAIT_ENV}: expected <keys>:<records>")),
                "{bad:?}"
            );
        }
        assert_eq!(
            drain_await(std::ffi::OsStr::new("7:9"), false),
            Err(format!("{DRAIN_AWAIT_ENV}: Windows only"))
        );
    }

    #[test]
    fn probe_isolation_names_only_scratch_files() {
        let p = SshPaths::with_test_override(
            std::path::PathBuf::from("/scratch/home"),
            std::path::PathBuf::from("/scratch/home/etc-ssh"),
        );
        let args = isolation_args(&p);
        assert_eq!(args[0], "-F");
        // Joined with the host's separator (`\` on Windows).
        let config = std::path::Path::new("/scratch/home")
            .join(".ssh")
            .join("config");
        assert_eq!(args[1], config.as_os_str());
        for a in &args {
            let a = a.to_string_lossy();
            for forbidden in [
                "IdentityAgent",
                "IdentityFile",
                "IdentitiesOnly",
                "HostName",
                "User=",
                "Port",
            ] {
                assert!(!a.contains(forbidden), "{a}");
            }
        }
    }
}
