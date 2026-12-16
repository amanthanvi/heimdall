//! M02-U10 end-to-end suite: `heimdall tui` through the **real binary** on a pty
//! (`CARGO_BIN_EXE_heimdall`, or `HEIMDALL_E2E_BIN`), against a real runtime started in
//! this test process (m02-plan U10 tests; ADR-0007 §8 TUI handoff, §12.24 item 9).
//!
//! **Isolation.** Every runtime lives in a `heimdall_testkit::home::ScratchHome`: its
//! directories, the scratch `~/.ssh/config` the TUI's static pass reads
//! (`HEIMDALL_TEST_SSH_HOME`), and the decoy counting agent at `SSH_AUTH_SOCK`. The TUI
//! gets a cleared environment with `PATH=<stub dir>:/usr/bin:/bin`: its verified client
//! `ssh` is a stub shell script that records how it ran and contacts nothing, so no
//! real `ssh` runs and no network is used. `GIT_CONFIG_NOSYSTEM=1` and a scratch
//! `GIT_CONFIG_GLOBAL` keep the doctor's Git queries in scratch. Only processes this
//! test started are stopped, through their own handles.
//!
//! **The screen.** Escape-sequence checks read the raw pty transcript; text checks read
//! the frame the TUI drew (`HEIMDALL_TEST_TUI_SCREEN`, debug builds), because ratatui
//! writes only changed cells and a word on the terminal stream may be split by cursor
//! moves.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stderr,
    clippy::panic,
    clippy::too_many_lines,
    missing_docs
)]

use std::process::{Command, Stdio};

/// The binary under test.
fn bin() -> String {
    std::env::var("HEIMDALL_E2E_BIN")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_heimdall").to_owned())
}

/// m02-plan U10: the TUI refuses, before it touches a terminal or the runtime, `--json`
/// (it has no machine output), `--non-interactive` (it is interactive) and a stdin that
/// is not a terminal: usage errors, exit 2, the Heimdall home never created.
#[test]
fn tui_refuses_json_non_interactive_and_a_non_terminal_before_touching_anything() {
    let scratch = tempfile::tempdir().unwrap();
    for (i, (args, needle)) in [
        (vec!["--json", "tui"], "machine output"),
        (vec!["--non-interactive", "tui"], "interactive"),
        (vec!["tui"], "terminal"),
    ]
    .into_iter()
    .enumerate()
    {
        let home = scratch.path().join(format!("h{i}"));
        let mut cmd = Command::new(bin());
        cmd.args(&args)
            .env_clear()
            .env("HEIMDALL_HOME", &home)
            .stdin(Stdio::null());
        if cfg!(windows) {
            for k in ["SystemRoot", "PATH", "TEMP", "TMP"] {
                if let Some(v) = std::env::var_os(k) {
                    cmd.env(k, v);
                }
            }
        } else {
            cmd.env("PATH", "/usr/bin:/bin");
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        heimdall_testkit::assert_no_canary(&stdout);
        heimdall_testkit::assert_no_canary(&stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stdout} {stderr}");
        let text = format!("{stdout}{stderr}");
        assert!(text.contains(needle), "{args:?}: {text}");
        assert!(
            !text.contains("\u{1b}[?1049h"),
            "{args:?}: no terminal state touched"
        );
        if args.contains(&"--json") {
            let env: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
            assert_eq!(env["code"], "USAGE_ERROR");
        }
        assert!(!home.exists(), "{args:?}: the runtime was never reached");
    }
}

/// The pending `DeclareInteraction` decision both terminals' cases use (the pty's and the
/// Windows pseudoconsole's), over each one's in-process runtime.
mod decisions {
    use heimdall_app::OpError;
    use heimdall_contract::catalog::{
        CatalogRequest, DeclaredInteraction, IdentitySourceSpec, IdentitySpec,
    };
    use heimdall_contract::ids::{IdentityId, RequestId};
    use heimdall_contract::provider::{EndpointKind, EndpointRef};
    use heimdall_contract::request::InspectSubject;
    use heimdall_testkit::agent::FixtureKey;
    use serde_json::Value;

    /// A runtime serving a scratch home, as the attended owner sees it.
    pub(crate) trait Runtime {
        /// A `catalog` request.
        fn catalog(&self, req: CatalogRequest) -> Result<Value, OpError>;
        /// An `inspect` of `subject` (it succeeds).
        fn inspect(&self, subject: InspectSubject) -> Value;
        /// A fresh request ID.
        fn next_id(&self, what: &str) -> RequestId;
        /// The decoy agent's locator (a socket path, or a pipe name).
        fn agent_locator(&self) -> String;
    }

    /// An adopted native-agent identity (a fixture public key at the decoy agent).
    pub(crate) fn adopt_identity(w: &impl Runtime) -> IdentityId {
        let key = FixtureKey::generate();
        let identity = w
            .catalog(CatalogRequest::AdoptIdentity {
                identity: IdentitySpec {
                    source: IdentitySourceSpec::NativeAgent {
                        endpoint: EndpointRef {
                            kind: if cfg!(windows) {
                                EndpointKind::NamedPipe
                            } else {
                                EndpointKind::UnixSocket
                            },
                            locator: w.agent_locator(),
                        },
                    },
                    public_key: key.public_line_without_comment(),
                    label: None,
                },
                request_id: w.next_id("adopt"),
            })
            .unwrap();
        IdentityId::parse(identity["identity_id"].as_str().unwrap()).unwrap()
    }

    /// An adopted native-agent identity whose `DeclareInteraction` the runtime answers
    /// with a pending decision record: the decision's ID and the identity.
    pub(crate) fn pending_declaration(w: &impl Runtime) -> (String, IdentityId) {
        let identity = adopt_identity(w);
        let refused = w
            .catalog(CatalogRequest::DeclareInteraction {
                identity: identity.clone(),
                interaction: DeclaredInteraction::None,
                request_id: w.next_id("declare"),
            })
            .unwrap_err();
        let decision = refused
            .next
            .decision_ref
            .clone()
            .expect("a decision record");
        (decision, identity)
    }

    /// Whether the runtime still lists `decision` as pending.
    pub(crate) fn decision_pending(w: &impl Runtime, decision: &str) -> bool {
        w.inspect(InspectSubject::Decisions)["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["decision_id"] == decision)
    }
}

#[cfg(unix)]
mod pty {
    use std::ffi::{OsStr, OsString};
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::process::CommandExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use heimdall_app::{Attendance, Caller, OpError, Operations};
    use heimdall_contract::catalog::{CatalogRequest, DestinationDefinitionSpec, DestinationSpec};
    use heimdall_contract::ids::{DestinationId, IdentityId, RequestId};
    use heimdall_contract::request::{InspectRequest, InspectSubject, InteractionMode};
    use heimdall_domain::principal::{CallerContext, ClientRole, PrincipalRef};
    use heimdall_localenv::env::{Env, Platform};
    use heimdall_localenv::paths::SshPaths;
    use heimdall_localenv::projection::ProjectionConfig;
    use heimdall_runtime::config::{Config, Paths};
    use heimdall_runtime::service::{ProjectionWiring, Service, ServiceOptions};
    use heimdall_testkit::assert_no_canary;
    use heimdall_testkit::home::ScratchHome;
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use rustix::termios::{SpecialCodeIndex, Termios, Winsize, tcgetattr, tcsetwinsize};
    use serde_json::Value;
    use tokio_util::sync::CancellationToken;

    use super::bin;
    use super::decisions::{Runtime, adopt_identity, decision_pending, pending_declaration};

    const SLAVE: &str = "HM_U10_PTY_SLAVE";
    const ARGV: &str = "HM_U10_PTY_ARGV";
    /// ⟨TUI-01, ruling 23 F2⟩ How [`pty_child`] sets up the terminal: unset, the pty is the
    /// session's controlling terminal and the program its foreground job; `no_ctty`, a new
    /// session with no controlling terminal (the pty opened with `O_NOCTTY`, never
    /// `TIOCSCTTY`), the pty only as stdin, stdout and stderr; `background`, the pty is the
    /// controlling terminal but the program runs in a process group of its own, which is
    /// not the foreground one (the entry waits for it and exits with its status).
    const MODE: &str = "HM_U10_PTY_MODE";
    const LONG: Duration = Duration::from_secs(60);

    /// Child-mode entry of the pty cases: a new session on the pty as its controlling
    /// terminal, then `exec` of the program named in [`ARGV`]. Does nothing in a normal
    /// run.
    #[test]
    #[ignore = "child-mode entry of the pty tests, started by them"]
    fn pty_child() {
        let (Some(slave), Some(argv)) = (std::env::var_os(SLAVE), std::env::var(ARGV).ok()) else {
            return;
        };
        let mode = std::env::var(MODE).unwrap_or_default();
        rustix::process::setsid().unwrap();
        let tty = rustix::fs::open(
            &slave,
            rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        if mode != "no_ctty" {
            rustix::process::ioctl_tiocsctty(&tty).unwrap();
        }
        rustix::stdio::dup2_stdin(&tty).unwrap();
        rustix::stdio::dup2_stdout(&tty).unwrap();
        rustix::stdio::dup2_stderr(&tty).unwrap();
        drop(tty);
        let argv: Vec<String> = serde_json::from_str(&argv).unwrap();
        // The session starts with the default terminal signals, whatever the test runner
        // ignored (ADR-0007 §12.32 item 9; `heimdall_testkit::term`).
        heimdall_testkit::term::default_terminal_signals_for_exec().unwrap();
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..]).env_remove(MODE);
        if mode == "background" {
            let status = cmd.process_group(0).status().unwrap();
            std::process::exit(status.code().unwrap_or(125));
        }
        let err = cmd.exec();
        panic!("exec failed: {err}");
    }

    // ---- the pty ---------------------------------------------------------------------

    /// A pseudo-terminal. It holds a descriptor of its slave for its whole life (ADR-0007
    /// §12.32 item 6): macOS forgets a pty's window size when the last descriptor of its
    /// slave closes, and the program then starts with no size (the TUI falls back to
    /// 80×24), so without it a case opened at 40×120 or 24×80 ran at another size. When
    /// the session leader on it exits, macOS revokes the terminal's open descriptors, so
    /// a dead held descriptor is replaced (and the size the test asked for applied again)
    /// before the next use.
    struct Pty {
        master: Option<OwnedFd>,
        slave_fd: Mutex<Option<OwnedFd>>,
        size: Mutex<(u16, u16)>,
        slave: PathBuf,
        output: Arc<Mutex<Vec<u8>>>,
        stop: Arc<AtomicBool>,
        reader: Option<std::thread::JoinHandle<()>>,
    }

    impl Pty {
        fn open(rows: u16, cols: u16) -> Pty {
            let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
            // Close-on-exec, so no child inherits the master and a hang-up is a real
            // one when this test closes it.
            rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).unwrap();
            // Non-blocking, so the drain thread can never sit in `read`: the terminal
            // may discard its output between `poll` saying "readable" and the read (the
            // session leader exiting flushes it), and a blocked reader would hang this
            // test's teardown without a bound.
            rustix::fs::fcntl_setfl(
                &master,
                rustix::fs::fcntl_getfl(&master).unwrap() | rustix::fs::OFlags::NONBLOCK,
            )
            .unwrap();
            grantpt(&master).unwrap();
            unlockpt(&master).unwrap();
            let name = ptsname(&master, Vec::new()).unwrap();
            let slave = PathBuf::from(OsStr::from_bytes(name.as_bytes()));
            let slave_fd = rustix::fs::open(
                &slave,
                rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .unwrap();
            let output = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            // Drain the terminal so the child never blocks on output. `poll` with a
            // short timeout lets the thread see `stop`, so `hang_up` can close every
            // descriptor of the master.
            let reader_fd = master.try_clone().unwrap();
            let sink = Arc::clone(&output);
            let done = Arc::clone(&stop);
            let reader = std::thread::spawn(move || {
                use rustix::event::{PollFd, PollFlags, Timespec, poll};
                let mut buf = [0u8; 8192];
                while !done.load(Ordering::SeqCst) {
                    let mut fds = [PollFd::new(&reader_fd, PollFlags::IN)];
                    let ts = Timespec {
                        tv_sec: 0,
                        tv_nsec: 20_000_000,
                    };
                    match poll(&mut fds, Some(&ts)) {
                        Ok(n) if n > 0 && fds[0].revents().contains(PollFlags::IN) => {
                            // A test holding the transcript can pause the drain before
                            // the read frees any space in the PTY output queue.
                            // Drain even if an assertion failed with the lock held.
                            // Otherwise a dying session can wait forever for output.
                            let mut transcript = sink.lock().unwrap_or_else(|e| e.into_inner());
                            match rustix::io::read(&reader_fd, &mut buf) {
                                Ok(n) if n > 0 => {
                                    transcript.extend_from_slice(&buf[..n]);
                                }
                                _ => {
                                    drop(transcript);
                                    std::thread::sleep(Duration::from_millis(10));
                                }
                            }
                        }
                        Ok(n) if n > 0 => std::thread::sleep(Duration::from_millis(10)),
                        _ => {}
                    }
                }
            });
            let pty = Pty {
                master: Some(master),
                slave_fd: Mutex::new(Some(slave_fd)),
                size: Mutex::new((rows, cols)),
                slave,
                output,
                stop,
                reader: Some(reader),
            };
            pty.resize(rows, cols);
            pty
        }

        /// A descriptor of the held slave: the held one, or, when the terminal revoked it
        /// (its session leader exited), a fresh one that is held from then on, with the
        /// size the test asked for applied again.
        fn held_slave(&self) -> OwnedFd {
            let mut held = self.slave_fd.lock().unwrap();
            let alive = held
                .as_ref()
                .is_some_and(|fd| rustix::termios::tcgetwinsize(fd).is_ok());
            if !alive {
                let fd = rustix::fs::open(
                    &self.slave,
                    rustix::fs::OFlags::RDWR
                        | rustix::fs::OFlags::NOCTTY
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .unwrap();
                let (rows, cols) = *self.size.lock().unwrap();
                set_size(&fd, rows, cols);
                *held = Some(fd);
            }
            held.as_ref().unwrap().try_clone().unwrap()
        }

        /// `TIOCSWINSZ` through the slave; the kernel signals the foreground group.
        fn resize(&self, rows: u16, cols: u16) {
            *self.size.lock().unwrap() = (rows, cols);
            set_size(&self.held_slave(), rows, cols);
        }

        /// The terminal's current mode, read through the slave.
        fn termios(&self) -> Termios {
            tcgetattr(self.held_slave()).unwrap()
        }

        /// Type `bytes` at the terminal. The master is non-blocking, so a full input
        /// queue is waited out, for at most ten seconds.
        fn write(&self, bytes: &[u8]) {
            let fd = self.master.as_ref().unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut rest = bytes;
            while !rest.is_empty() {
                match rustix::io::write(fd, rest) {
                    Ok(n) => rest = &rest[n..],
                    Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {
                        assert!(
                            Instant::now() < deadline,
                            "the terminal took no input for ten seconds"
                        );
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => panic!("writing to the terminal failed: {e}"),
                }
            }
        }

        fn transcript(&self) -> String {
            String::from_utf8_lossy(&self.output.lock().unwrap()).into_owned()
        }

        fn count(&self, needle: &str) -> usize {
            self.transcript().matches(needle).count()
        }

        /// Close every descriptor of the master (and this test's slave descriptor): the
        /// terminal hangs up.
        fn hang_up(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(r) = self.reader.take() {
                r.join().unwrap();
            }
            self.master = None;
            *self.slave_fd.lock().unwrap() = None;
        }

        /// The window size the terminal has now, read through the held slave.
        fn size(&self) -> (u16, u16) {
            let w = rustix::termios::tcgetwinsize(self.held_slave()).unwrap();
            (w.ws_row, w.ws_col)
        }

        /// The test entry's arguments for `argv` on this terminal.
        fn start(&self, env: &[(OsString, OsString)], cwd: &Path, argv: &[OsString]) -> Proc {
            // A live held slave (and so the asked-for size) before the child opens it.
            drop(self.held_slave());
            let argv: Vec<String> = argv
                .iter()
                .map(|a| a.to_str().unwrap().to_owned())
                .collect();
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "pty::pty_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
                "-q",
            ])
            .env_clear()
            .current_dir(cwd);
            for (k, v) in env {
                cmd.env(k, v);
            }
            let child = cmd
                .env(SLAVE, &self.slave)
                .env(ARGV, serde_json::to_string(&argv).unwrap())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            Proc(Some(child))
        }
    }

    fn set_size(fd: &OwnedFd, rows: u16, cols: u16) {
        tcsetwinsize(
            fd,
            Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
        )
        .unwrap();
    }

    impl Drop for Pty {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(r) = self.reader.take() {
                let _ = r.join();
            }
        }
    }

    /// A process this test started, killed through its own handle if the test fails.
    struct Proc(Option<Child>);

    impl Proc {
        fn pid(&self) -> u32 {
            self.0.as_ref().unwrap().id()
        }

        fn try_wait(&mut self) -> Option<ExitStatus> {
            self.0.as_mut().unwrap().try_wait().unwrap()
        }

        fn wait(mut self, limit: Duration) -> ExitStatus {
            let mut child = self.0.take().unwrap();
            let deadline = Instant::now() + limit;
            loop {
                if let Some(s) = child.try_wait().unwrap() {
                    return s;
                }
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("the process did not finish within {limit:?}");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    impl Drop for Proc {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    fn wait_for(what: &str, limit: Duration, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + limit;
        while !cond() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    /// The terminal modes that matter for "restored": every flag word, and the special
    /// characters a cooked terminal relies on.
    fn modes(t: &Termios) -> String {
        format!(
            "{:?} {:?} {:?} {:?} {:?}",
            t.input_modes,
            t.output_modes,
            t.control_modes,
            t.local_modes,
            [
                SpecialCodeIndex::VMIN,
                SpecialCodeIndex::VTIME,
                SpecialCodeIndex::VINTR,
                SpecialCodeIndex::VSUSP,
                SpecialCodeIndex::VEOF,
            ]
            .map(|i| t.special_codes[i])
        )
    }

    // ---- the runtime -----------------------------------------------------------------

    struct World {
        home: ScratchHome,
        stubs: PathBuf,
        marks: PathBuf,
        ops: Operations,
        handle: tokio::runtime::Handle,
        token: CancellationToken,
        thread: Option<std::thread::JoinHandle<()>>,
        uid: u32,
        n: AtomicU32,
    }

    impl World {
        /// A scratch home, a stub directory and a runtime serving the scratch home.
        fn new() -> World {
            use std::os::unix::fs::MetadataExt as _;
            let home = ScratchHome::new();
            std::fs::create_dir_all(home.root.join("etc-ssh")).unwrap();
            std::fs::create_dir_all(home.git_home.join("etc-ssh")).unwrap();
            let stubs = home.root.join("stubs");
            let marks = home.root.join("marks");
            std::fs::create_dir(&stubs).unwrap();
            std::fs::create_dir(&marks).unwrap();
            let uid = std::fs::metadata(&home.root).unwrap().uid();
            let paths =
                SshPaths::with_test_override(home.git_home.clone(), home.root.join("etc-ssh"));
            let mut projection =
                ProjectionConfig::new(paths, Platform::current(), home.config_dir.clone());
            projection.env = Env::from_vars([
                ("HOME", home.git_home.display().to_string()),
                ("GIT_CONFIG_NOSYSTEM", "1".to_owned()),
            ]);
            let root = home.root.clone();
            let token = CancellationToken::new();
            let service_token = token.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let handle = rt.handle().clone();
                rt.block_on(async move {
                    let clock =
                        Arc::new(heimdall_runtime::platform::SystemClock::try_new().unwrap());
                    let mut o = ServiceOptions::with_clock(
                        clock,
                        heimdall_testkit::ScriptedTimeSync::new(
                            heimdall_domain::time::SyncStatus::Synchronized,
                        ),
                    );
                    o.projection = ProjectionWiring::Config(Box::new(projection));
                    o.existing_access = true;
                    let service = Service::start_with(
                        Paths::under(&root),
                        Config::default(),
                        o,
                        service_token,
                    )
                    .await
                    .unwrap();
                    let _ = tx.send((handle, service.operations().clone()));
                    let _ = service.run().await;
                });
            });
            let (handle, ops) = rx.recv().expect("the runtime started");
            World {
                home,
                stubs,
                marks,
                ops,
                handle,
                token,
                thread: Some(thread),
                uid,
                n: AtomicU32::new(0),
            }
        }

        fn attended(&self) -> Caller {
            Caller {
                context: CallerContext {
                    principal: PrincipalRef::UnixUser { uid: self.uid },
                    role: ClientRole::Owner,
                    remote_client: None,
                },
                attendance: Attendance::Attended {
                    since: heimdall_contract::Timestamp::now(),
                },
                interaction: InteractionMode::Interactive,
            }
        }

        fn on<T: Send + 'static>(
            &self,
            f: impl std::future::Future<Output = T> + Send + 'static,
        ) -> T {
            let (tx, rx) = std::sync::mpsc::channel();
            self.handle.spawn(async move {
                let _ = tx.send(f.await);
            });
            rx.recv().expect("the runtime task finished")
        }

        fn next_id(&self, what: &str) -> RequestId {
            let n = self.n.fetch_add(1, Ordering::SeqCst);
            RequestId::parse(&format!("r-{what}-{n}")).unwrap()
        }

        fn catalog(&self, req: CatalogRequest) -> Result<Value, OpError> {
            let caller = self.attended();
            let ops = self.ops.clone();
            self.on(async move { ops.catalog(&caller, req).await.map(|c| c.data) })
        }

        fn inspect(&self, subject: InspectSubject) -> Value {
            let caller = self.attended();
            let ops = self.ops.clone();
            self.on(async move {
                ops.inspect(
                    &caller,
                    InspectRequest {
                        subject,
                        preview: None,
                        cwd: None,
                        redact: false,
                        select: None,
                        page: None,
                        request_id: None,
                    },
                )
                .await
                .map(|c| c.data)
            })
            .unwrap()
        }

        /// An observed catalog destination `alias`.
        fn observed(&self, alias: &str) {
            self.catalog(CatalogRequest::UpsertDestination {
                destination: DestinationSpec {
                    id: DestinationId::parse(&format!("dst-{alias}")).unwrap(),
                    alias: alias.to_owned(),
                    definition: DestinationDefinitionSpec::Observed,
                    label: None,
                },
                request_id: self.next_id("dest"),
            })
            .unwrap();
        }

        /// A stub `ssh` in the stub directory: `-V` and `-G` answer at once; every
        /// invocation is logged to `marks/invocations`; any other run executes `body`.
        fn stub_ssh(&self, body: &str) {
            let marks = self.marks.display();
            let script = format!(
                "#!/bin/sh\n\
                 # hm-u10 stub ssh: contacts nothing.\n\
                 echo \"$*\" >> '{marks}/invocations'\n\
                 for a in \"$@\"; do\n\
                   case \"$a\" in\n\
                     -V) echo 'OpenSSH_9.9p1 hm-u10-stub' >&2; exit 0 ;;\n\
                     -G) echo 'user fixture'; echo 'hostname 127.0.0.1'; echo 'port 22'; exit 0 ;;\n\
                   esac\n\
                 done\n\
                 dir='{marks}'\n\
                 {body}\n"
            );
            let path = self.stubs.join("ssh");
            std::fs::write(&path, script).unwrap();
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn screen_file(&self) -> PathBuf {
            self.home.root.join("screen.txt")
        }

        fn screen(&self) -> String {
            std::fs::read_to_string(self.screen_file()).unwrap_or_default()
        }

        fn wait_screen(&self, what: &str, limit: Duration, cond: impl Fn(&str) -> bool) {
            let deadline = Instant::now() + limit;
            loop {
                let screen = self.screen();
                if cond(&screen) {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for {what}; the last frame:\n{screen}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        fn env(&self) -> Vec<(OsString, OsString)> {
            let g = &self.home.git_home;
            let mut path = self.stubs.clone().into_os_string();
            path.push(":/usr/bin:/bin");
            let mut env: Vec<(OsString, OsString)> = vec![
                ("PATH".into(), path),
                ("HOME".into(), g.clone().into_os_string()),
                (
                    "HEIMDALL_HOME".into(),
                    self.home.root.clone().into_os_string(),
                ),
                ("HEIMDALL_TEST_SSH_HOME".into(), g.clone().into_os_string()),
                (
                    "HEIMDALL_TEST_TUI_SCREEN".into(),
                    self.screen_file().into_os_string(),
                ),
                ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
                (
                    "GIT_CONFIG_GLOBAL".into(),
                    g.join(".gitconfig").into_os_string(),
                ),
                (
                    "SSH_AUTH_SOCK".into(),
                    self.home.decoy_agent().endpoint().locator(),
                ),
                ("TERM".into(), "xterm-256color".into()),
            ];
            // ⟨M08 W4-RF4b; AGENTS.md⟩ Scratch key stores, never the account's.
            env.extend(
                heimdall_testkit::home::fixture_store_env(&self.home.root)
                    .map(|(k, v)| (k.into(), v)),
            );
            env
        }

        /// `heimdall tui` on `pty`, with `extra` added to the environment.
        fn tui(&self, pty: &Pty, extra: &[(&str, &str)]) -> Proc {
            let mut env = self.env();
            env.extend(
                extra
                    .iter()
                    .map(|(k, v)| (OsString::from(k), OsString::from(v))),
            );
            let argv = vec![OsString::from(bin()), OsString::from("tui")];
            pty.start(&env, &self.home.root, &argv)
        }

        fn mark(&self, name: &str) -> PathBuf {
            self.marks.join(name)
        }

        fn read_mark(&self, name: &str) -> String {
            std::fs::read_to_string(self.mark(name)).unwrap_or_default()
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            self.token.cancel();
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// Start the TUI and wait until the runtime's listing is on the screen (so the
    /// worker runs, its signal handlers are in place and the catalog is read).
    fn started(w: &World, pty: &Pty, extra: &[(&str, &str)]) -> Proc {
        let p = w.tui(pty, extra);
        w.wait_screen("the first frame", LONG, |s| s.contains("Overview"));
        w.wait_screen("the runtime's listing", LONG, |s| {
            s.contains("Runtime: connected")
        });
        w.wait_screen("the static pass", LONG, |s| {
            s.contains("Static pass:") && !s.contains("Static pass: running")
        });
        p
    }

    /// The screen's text with box borders removed and wrapped lines joined, so a
    /// sentence that wraps still reads as one.
    fn flat(screen: &str) -> String {
        screen
            .replace(['│', '┌', '┐', '└', '┘', '─'], " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The transcript's last 2000 bytes (for failure messages).
    fn tail(pty: &Pty) -> String {
        let t = pty.transcript();
        let start = t.len().saturating_sub(2000);
        let start = (start..t.len())
            .find(|i| t.is_char_boundary(*i))
            .unwrap_or(t.len());
        t[start..].to_owned()
    }

    fn ps(field: &str, pid: u32) -> String {
        let out = Command::new("/bin/ps")
            .args(["-o", &format!("{field}="), "-p", &pid.to_string()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn stopped(pid: u32) -> bool {
        ps("stat", pid).starts_with('T')
    }

    // ---- the tests ---------------------------------------------------------------------

    /// m02-plan U10 `search_never_probes` (FakeAgent and listener counts 0): with the
    /// decoy counting agent at `SSH_AUTH_SOCK` and the aliases pointing at a counting
    /// loopback listener, the TUI's whole session (its passive static pass included)
    /// and every search keystroke contact neither.
    #[test]
    fn search_never_probes() {
        let w = World::new();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let counter = {
            let accepted = Arc::clone(&accepted);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok(_) => {
                            accepted.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(10)),
                    }
                }
            })
        };
        let agent = w.home.decoy_agent().endpoint().locator();
        w.home
            .write_user_config(&format!(
                "Host alpha beta\n  HostName 127.0.0.1\n  Port {port}\n  IdentityAgent {}\n",
                agent.to_string_lossy()
            ))
            .unwrap();
        w.observed("alpha");
        w.observed("beta");
        w.stub_ssh("exit 0");
        let pty = Pty::open(40, 120);
        let tui = started(&w, &pty, &[]);
        // ADR-0007 §12.32 item 6: the case really runs at the size it opened the pty with.
        assert_screen_size(&w, 40, 120);
        pty.write(b"2");
        w.wait_screen("the destinations", LONG, |s| {
            s.contains("alpha") && s.contains("beta")
        });
        pty.write(b"/");
        for (typed, shown) in [
            ("alp", "(1 of 2)"),
            ("\x7f\x7f\x7f", "(2 of 2)"),
            ("bet", "(1 of 2)"),
            ("zz", "(0 of 2)"),
        ] {
            pty.write(typed.as_bytes());
            w.wait_screen(shown, LONG, |s| s.contains(shown));
        }
        pty.write(b"\x1b");
        w.wait_screen("the search cleared", LONG, |s| s.contains("2 total"));
        std::thread::sleep(Duration::from_millis(500));
        pty.write(b"q");
        let status = tui.wait(LONG);
        stop.store(true, Ordering::SeqCst);
        counter.join().unwrap();
        assert_eq!(status.code(), Some(0), "{}", pty.transcript());
        assert_eq!(w.home.decoy_agent().contact_count(), 0, "agent contacted");
        assert_eq!(w.home.decoy_agent().connections(), 0, "agent connected to");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "the listener was contacted"
        );
        assert!(
            !w.read_mark("invocations")
                .lines()
                .any(|l| !l.trim().is_empty() && l.trim() != "-V"),
            "only the static pass's `ssh -V` ran: {}",
            w.read_mark("invocations")
        );
        assert_no_canary(&pty.transcript());
    }

    /// m02-plan U10 `connect_handoff_restores_terminal_after_exit_and_after_child_signal`
    /// (pty): connect leaves the alternate screen and gives the child a cooked terminal;
    /// after the child exits, and again after it dies by a signal, the TUI survives,
    /// re-enters and repaints; on quit the terminal's mode equals the one before.
    #[test]
    fn connect_handoff_restores_terminal_after_exit_and_after_child_signal() {
        let w = World::new();
        w.home
            .write_user_config("Host alpha\n  HostName 127.0.0.1\n")
            .unwrap();
        w.observed("alpha");
        w.stub_ssh(
            "n=$(cat \"$dir/count\" 2>/dev/null || echo 0); n=$((n+1)); echo $n > \"$dir/count\"\n\
             stty -a > \"$dir/stty.$n\" 2>&1\n\
             echo \"$$ $(ps -o pgid= -p $$) $(ps -o pgid= -p $PPID)\" > \"$dir/proc.$n\"\n\
             echo \"STUB-SSH-RUN-$n $*\"\n\
             case $n in 1) exit 7 ;; *) kill -TERM $$ ;; esac",
        );
        let pty = Pty::open(40, 120);
        let before = modes(&pty.termios());
        let tui = started(&w, &pty, &[]);
        let tui_pid = tui.pid();
        let raw = modes(&pty.termios());
        assert_ne!(raw, before, "the TUI runs in raw mode");
        pty.write(b"2");
        w.wait_screen("alpha", LONG, |s| s.contains("alpha"));
        // 1: the child exits 7.
        pty.write(b"c");
        w.wait_screen("the first handoff's end", LONG, |s| {
            s.contains("ssh alpha exited with status 7")
        });
        // 2: the child dies by SIGTERM; the TUI survives it.
        pty.write(b"c");
        w.wait_screen("the second handoff's end", LONG, |s| {
            s.contains("ssh alpha was ended by signal 15")
        });
        assert_eq!(
            modes(&pty.termios()),
            raw,
            "back in the TUI's mode after the handoffs"
        );
        for n in ["1", "2"] {
            // During the handoff the child had a cooked terminal.
            let stty = w.read_mark(&format!("stty.{n}"));
            for flag in ["icanon", "isig", "echo"] {
                assert!(
                    stty.split_whitespace().any(|t| t == flag),
                    "run {n}: {flag} set during the handoff: {stty}"
                );
            }
            // The child ran in the TUI's process group (system(3) model).
            let proc = w.read_mark(&format!("proc.{n}"));
            let fields: Vec<&str> = proc.split_whitespace().collect();
            assert_eq!(fields.len(), 3, "{proc}");
            assert_eq!(
                fields[1], fields[2],
                "the child shares the TUI's group: {proc}"
            );
            assert_eq!(fields[1], tui_pid.to_string(), "{proc}");
        }
        let transcript = pty.transcript();
        assert!(transcript.contains("STUB-SSH-RUN-1 alpha"), "{transcript}");
        assert!(transcript.contains("STUB-SSH-RUN-2 alpha"));
        // Entered once, left and re-entered around each handoff.
        assert_eq!(pty.count("\u{1b}[?1049h"), 3, "{transcript}");
        assert_eq!(pty.count("\u{1b}[?1049l"), 2);
        let left = transcript.find("STUB-SSH-RUN-1").unwrap();
        assert!(
            transcript[..left].contains("\u{1b}[?1049l"),
            "the alternate screen was left before the child ran"
        );
        pty.write(b"q");
        let status = tui.wait(LONG);
        assert_eq!(status.code(), Some(0), "{}", pty.transcript());
        assert_eq!(pty.count("\u{1b}[?1049l"), 3);
        let t = pty.transcript();
        assert!(
            t.rfind("\u{1b}[?25h") > t.rfind("\u{1b}[?1049h"),
            "the cursor is shown again after the last entry"
        );
        assert_eq!(
            modes(&pty.termios()),
            before,
            "the terminal's mode is restored"
        );
        assert_no_canary(&pty.transcript());
    }

    /// ADR-0007 §12.24 item 9 `tui_handoff_ctrl_z_stops_and_fg_resumes_as_one_job`: from
    /// an interactive shell with job control, Ctrl-Z during a connect handoff stops the
    /// TUI and its child together (one process group, SIGTSTP at its default), and `fg`
    /// continues both; the child then finishes and the TUI resumes.
    #[test]
    fn tui_handoff_ctrl_z_stops_and_fg_resumes_as_one_job() {
        let w = World::new();
        w.home
            .write_user_config("Host alpha\n  HostName 127.0.0.1\n")
            .unwrap();
        w.observed("alpha");
        w.stub_ssh(
            "echo \"$$ $PPID\" > \"$dir/pids.tmp\"; mv \"$dir/pids.tmp\" \"$dir/pids\"\n\
             while [ ! -f \"$dir/go\" ]; do echo tick >> \"$dir/beat\"; sleep 0.05; done\n\
             exit 0",
        );
        let pty = Pty::open(40, 120);
        let mut env = w.env();
        env.push(("PS1".into(), "HMSH$ ".into()));
        env.push(("ENV".into(), "/dev/null".into()));
        let shell = pty.start(&env, &w.home.root, &os(&["/bin/sh", "-i"]));
        wait_for("the shell prompt", LONG, || {
            pty.transcript().contains("HMSH$")
        });
        // One simple command: a stopped job in a list would let the shell run the rest.
        pty.write(format!("'{}' tui\n", bin()).as_bytes());
        w.wait_screen("the runtime's listing", LONG, |s| {
            s.contains("Runtime: connected")
        });
        pty.write(b"2");
        w.wait_screen("alpha", LONG, |s| s.contains("alpha"));
        pty.write(b"c");
        wait_for("the child", LONG, || w.mark("pids").exists());
        let pids = w.read_mark("pids");
        let (child, tui): (u32, u32) = {
            let mut it = pids.split_whitespace().map(|p| p.parse::<u32>().unwrap());
            (it.next().unwrap(), it.next().unwrap())
        };
        assert_eq!(ps("pgid", child), ps("pgid", tui), "one process group");
        assert_eq!(
            ps("pgid", tui),
            tui.to_string(),
            "the job's leader is the TUI"
        );
        // Ctrl-Z at the cooked terminal: both stop.
        pty.write(b"\x1a");
        wait_for("both stopped", LONG, || stopped(child) && stopped(tui));
        let beats = w.read_mark("beat").lines().count();
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(
            w.read_mark("beat").lines().count(),
            beats,
            "the child does not run while the job is stopped"
        );
        wait_for("the shell prompt again", LONG, || pty.count("HMSH$") >= 2);
        // fg: both continue.
        pty.write(b"fg\n");
        wait_for("both continued", LONG, || !stopped(child) && !stopped(tui));
        wait_for("the child's heartbeat", LONG, || {
            w.read_mark("beat").lines().count() > beats
        });
        std::fs::write(w.mark("go"), b"").unwrap();
        w.wait_screen("the handoff's end", LONG, |s| {
            s.contains("ssh alpha exited with status 0")
        });
        let prompts = pty.count("HMSH$");
        pty.write(b"q");
        wait_for("the shell prompt after the TUI", LONG, || {
            pty.count("HMSH$") > prompts
        });
        pty.write(b"echo TUI-EXIT=$?\n");
        let deadline = Instant::now() + LONG;
        while !pty.transcript().contains("TUI-EXIT=") {
            assert!(
                Instant::now() < deadline,
                "no exit status: {:?}",
                tail(&pty)
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(pty.transcript().contains("TUI-EXIT=0"), "{:?}", tail(&pty));
        pty.write(b"exit\n");
        let status = shell.wait(LONG);
        assert_eq!(status.code(), Some(0), "{}", pty.transcript());
        assert_no_canary(&pty.transcript());
    }

    /// m02-plan U10 `panic_restores_terminal`: a panic of the TUI's thread restores the
    /// terminal (cooked mode, cursor shown, alternate screen left) before the panic
    /// message is printed, and the process exits 101.
    #[test]
    fn panic_restores_terminal() {
        let w = World::new();
        w.stub_ssh("exit 0");
        let pty = Pty::open(24, 80);
        let before = modes(&pty.termios());
        let tui = w.tui(&pty, &[("HEIMDALL_TEST_TUI_PANIC", "after_first_frame")]);
        let status = tui.wait(LONG);
        let transcript = pty.transcript();
        assert_eq!(status.code(), Some(101), "{transcript}");
        let entered = transcript.find("\u{1b}[?1049h").expect("the TUI entered");
        let left = transcript.rfind("\u{1b}[?1049l").expect("the TUI left");
        let message = transcript.find("panicked").expect("the panic message");
        assert!(
            entered < left && left < message,
            "restored before the message: {transcript}"
        );
        assert!(
            transcript[entered..message].contains("\u{1b}[?25h"),
            "cursor shown"
        );
        assert_eq!(
            modes(&pty.termios()),
            before,
            "the terminal's mode is restored"
        );
    }

    /// m02-plan U10 `hangup_watchdog_exits` (REPORT.md §5): when the terminal hangs up
    /// the TUI exits 129 promptly instead of spinning on a dead terminal.
    #[test]
    fn hangup_watchdog_exits() {
        let w = World::new();
        w.stub_ssh("exit 0");
        let mut pty = Pty::open(24, 80);
        let mut tui = started(&w, &pty, &[]);
        let t0 = Instant::now();
        pty.hang_up();
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(s) = tui.try_wait() {
                break s;
            }
            assert!(
                Instant::now() < deadline,
                "the TUI is still running {:?} after the hang-up",
                t0.elapsed()
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(129), "{status:?}");
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    }

    /// m02-plan U10 `no_cursor_position_query_emitted`: across a session that visits
    /// every view, opens a detail and a modal, resizes the terminal, connects once and
    /// quits, the TUI never writes `ESC[6n` (a cursor-position request a terminal may
    /// never answer).
    #[test]
    fn no_cursor_position_query_emitted() {
        let w = World::new();
        w.home
            .write_user_config("Host alpha\n  HostName 127.0.0.1\n")
            .unwrap();
        w.observed("alpha");
        w.stub_ssh("exit 0");
        let pty = Pty::open(24, 80);
        let tui = started(&w, &pty, &[]);
        for keys in ["2", "\r", "\x1b", "3", "4", "1", "?"] {
            pty.write(keys.as_bytes());
            std::thread::sleep(Duration::from_millis(150));
        }
        pty.write(b"\x1b");
        pty.resize(12, 40);
        w.wait_screen("the narrow layout", LONG, |s| s.lines().count() == 12);
        pty.resize(40, 120);
        w.wait_screen("the wide layout", LONG, |s| s.lines().count() == 40);
        // The re-entry after the handoff is where `Terminal::clear` would ask: stop
        // waiting as soon as a query shows up, so the failure names it.
        //
        // The keys are typed again while neither shows: a frame can reach the screen at
        // the new size before the TUI has counted the resize's signal, and keys typed at
        // that frame are refused once, by design (review M07-W2-R01; m07-plan U1).
        let done = || {
            w.screen().contains("exited with status 0") || pty.transcript().contains("\u{1b}[6n")
        };
        let deadline = Instant::now() + LONG;
        while !done() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for the handoff's end or a cursor query; the last frame:\n{}",
                w.screen()
            );
            pty.write(b"2c");
            let retry = Instant::now() + Duration::from_secs(2);
            while !done() && Instant::now() < retry {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        assert!(
            !pty.transcript().contains("\u{1b}[6n"),
            "a cursor-position query was emitted"
        );
        pty.write(b"q");
        assert_eq!(tui.wait(LONG).code(), Some(0));
        let transcript = pty.transcript();
        assert!(
            transcript.contains("\u{1b}[?1049h"),
            "the stream was captured"
        );
        assert!(
            !transcript.contains("\u{1b}[6n"),
            "a cursor-position query was emitted"
        );
    }

    impl Runtime for World {
        fn catalog(&self, req: CatalogRequest) -> Result<Value, OpError> {
            World::catalog(self, req)
        }
        fn inspect(&self, subject: InspectSubject) -> Value {
            World::inspect(self, subject)
        }
        fn next_id(&self, what: &str) -> RequestId {
            World::next_id(self, what)
        }
        fn agent_locator(&self) -> String {
            self.home
                .decoy_agent()
                .endpoint()
                .locator()
                .to_string_lossy()
                .into_owned()
        }
    }

    /// Whether `identity` has a declared interaction basis.
    fn declared(w: &World, identity: &IdentityId) -> bool {
        w.inspect(InspectSubject::Identities)["identities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| {
                i["identity_id"] == identity.to_string() && i["interaction_basis"] == "declared"
            })
    }

    /// m02-plan U10 `decision_modal_requires_typed_yes_default_no`, end to end: a pending
    /// `DeclareInteraction` decision is shown with its decision text; Enter alone and a
    /// typed `no` send nothing (the record stays pending); a typed `yes` completes it
    /// through `Attend` and `Decide`, and the declaration is recorded.
    #[test]
    fn decision_modal_requires_typed_yes_default_no() {
        let w = World::new();
        w.stub_ssh("exit 0");
        let (decision, identity) = pending_declaration(&w);
        let pending = |w: &World| decision_pending(w, &decision);
        assert!(pending(&w));
        let pty = Pty::open(40, 120);
        let tui = started(&w, &pty, &[]);
        pty.write(b"4");
        w.wait_screen("the decision", LONG, |s| s.contains(&decision));
        for typed in ["", "no", "yess"] {
            pty.write(b"\r");
            w.wait_screen("the modal", LONG, |s| {
                flat(s).contains("Heimdall will treat this key as needing no confirmation")
                    && s.contains("[y/N]")
            });
            pty.write(typed.as_bytes());
            pty.write(b"\r");
            w.wait_screen("not confirmed", LONG, |s| s.contains("not confirmed"));
            std::thread::sleep(Duration::from_millis(300));
            assert!(pending(&w), "{typed:?} must send nothing");
        }
        pty.write(b"\r");
        w.wait_screen("the modal", LONG, |s| s.contains("[y/N]"));
        pty.write(b"yes\r");
        wait_for("the decision completed", LONG, || !pending(&w));
        // The status line "decision <id>: <code>", not the modal's title (a frame drawn
        // before the modal closed also reads "decision <id>").
        w.wait_screen("the result", LONG, |s| {
            s.contains(&format!("decision {decision}: "))
        });
        // The record completes first and the waiting operation applies the declaration
        // as it resumes: wait for it rather than read it in that window.
        wait_for("the approved declaration is recorded", LONG, || {
            declared(&w, &identity)
        });
        pty.write(b"q");
        assert_eq!(tui.wait(LONG).code(), Some(0));
        assert_no_canary(&pty.transcript());
    }

    /// ⟨TUI-01, ruling 16⟩ The decision modal's typed `yes`, written while the TUI is
    /// stopped across a resize that goes away and comes back (`120x40 → 40x5 → 120x40`,
    /// review M07-W2-R01's probe), must send nothing: the frame on the screen was cut and
    /// never redrawn. The hold (`HEIMDALL_TEST_TUI_HOLD_RESIZE`, debug builds; rulings 16
    /// and 18) makes the main loop skip its idle take of pending resizes, so only the key
    /// batch's own take, right before it acts, can count the round trip; the decision must
    /// still be pending after the batch.
    #[test]
    fn decision_modal_yes_with_the_resize_count_held_past_the_settle() {
        use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};
        let w = World::new();
        w.stub_ssh("exit 0");
        let (decision, _identity) = pending_declaration(&w);
        let pending = |w: &World| decision_pending(w, &decision);
        assert!(pending(&w));
        let pty = Pty::open(40, 120);
        let tui = started(
            &w,
            &pty,
            &[("HEIMDALL_TEST_TUI_HOLD_RESIZE", "until_next_batch")],
        );
        pty.write(b"4");
        w.wait_screen("the decision", LONG, |s| s.contains(&decision));
        pty.write(b"\r");
        w.wait_screen("the modal", LONG, |s| {
            flat(s).contains("Heimdall will treat this key as needing no confirmation")
                && s.contains("[y/N]")
        });
        // Stop the TUI, resize there and back, type, continue (the same PID throughout).
        let pid = Pid::from_raw(i32::try_from(tui.pid()).unwrap()).unwrap();
        kill_process(pid, Signal::STOP).unwrap();
        let (_, status) = rustix::io::retry_on_intr(|| waitpid(Some(pid), WaitOptions::UNTRACED))
            .unwrap()
            .unwrap();
        assert!(status.stopped(), "the TUI must be stopped, not gone");
        pty.resize(5, 40);
        std::thread::sleep(Duration::from_millis(5));
        pty.resize(40, 120);
        pty.write(b"yes\r");
        kill_process(pid, Signal::CONT).unwrap();
        w.wait_screen("the refusal", LONG, |s| {
            s.contains("screen changed: not sent") || !pending(&w)
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            pending(&w),
            "TUI-01: a typed yes on a frame cut by a resize round trip completed decision {decision}"
        );
        drop(tui); // stopped by its Drop (the modal may still be open)
        assert_no_canary(&pty.transcript());
    }

    /// ⟨TUI-01, ruling 18⟩ The configuration-commands authorization's typed `yes`, written
    /// while the TUI is stopped across a resize round trip (`120x40 → 40x5 → 120x40`), must
    /// run nothing: the frame on the screen was cut and never redrawn. The hold
    /// (`HEIMDALL_TEST_TUI_HOLD_RESIZE`) leaves the resize to the key batch's own take, so
    /// only the guard can refuse it.
    #[test]
    fn config_commands_authorization_yes_with_the_resize_count_held() {
        use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};
        let w = World::new();
        w.home
            .write_user_config("Host alpha\n  HostName 127.0.0.1\n  ProxyCommand /bin/false\n")
            .unwrap();
        w.observed("alpha");
        w.stub_ssh("exit 0");
        let pty = Pty::open(40, 120);
        let tui = started(
            &w,
            &pty,
            &[("HEIMDALL_TEST_TUI_HOLD_RESIZE", "until_next_batch")],
        );
        let ran_g = |w: &World| {
            w.read_mark("invocations")
                .lines()
                .filter(|l| l.split_whitespace().any(|a| a == "-G"))
                .count()
        };
        pty.write(b"2");
        w.wait_screen("alpha", LONG, |s| s.contains("alpha"));
        pty.write(b"p");
        w.wait_screen("the probe menu", LONG, |s| s.contains("evaluate"));
        pty.write(b"\x1b[B\r");
        w.wait_screen("the authorization", LONG, |s| {
            flat(s).contains("runs your configuration's commands with whatever effects they have")
                && s.contains("[y/N]")
        });
        // Stop the TUI, resize there and back, type, continue (the same PID throughout).
        let pid = Pid::from_raw(i32::try_from(tui.pid()).unwrap()).unwrap();
        kill_process(pid, Signal::STOP).unwrap();
        let (_, status) = rustix::io::retry_on_intr(|| waitpid(Some(pid), WaitOptions::UNTRACED))
            .unwrap()
            .unwrap();
        assert!(status.stopped(), "the TUI must be stopped, not gone");
        pty.resize(5, 40);
        std::thread::sleep(Duration::from_millis(5));
        pty.resize(40, 120);
        pty.write(b"yes\r");
        kill_process(pid, Signal::CONT).unwrap();
        w.wait_screen("the refusal", LONG, |s| {
            s.contains("screen changed: not sent") || ran_g(&w) > 0
        });
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            ran_g(&w),
            0,
            "TUI-01: a typed yes on a frame cut by a resize round trip ran the evaluation: {}",
            w.read_mark("invocations")
        );
        drop(tui); // stopped by its Drop (the authorization may still be open)
        assert_no_canary(&pty.transcript());
    }

    /// ⟨TUI-01, ruling 23 F1⟩ The decision modal's typed `yes`, written on the cut frame
    /// while the main loop is between an idle input poll and its next pass, must send
    /// nothing. The hook value `idle_gap` (`HEIMDALL_TEST_TUI_HOLD_RESIZE`, debug builds)
    /// keeps the per-pass take of pending resizes but polls input without waiting and sleeps
    /// between passes, so the TUI is stopped (almost always) in that sleep, right after an
    /// idle poll. The resize round trip and the keys are both queued while it is stopped. On
    /// continuing, the next pass takes the resize and draws the modal again, stamped with the
    /// new generation, before it reads the keys: without the drain after that frame the batch
    /// matched the generation and the decision completed. The keys were written before that
    /// frame, so they must be refused.
    #[test]
    fn decision_modal_yes_queued_with_a_resize_while_the_loop_is_idle() {
        use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};
        let w = World::new();
        w.stub_ssh("exit 0");
        let (decision, _identity) = pending_declaration(&w);
        let pending = |w: &World| decision_pending(w, &decision);
        assert!(pending(&w));
        let pty = Pty::open(40, 120);
        let tui = started(&w, &pty, &[("HEIMDALL_TEST_TUI_HOLD_RESIZE", "idle_gap")]);
        pty.write(b"4");
        w.wait_screen("the decision", LONG, |s| s.contains(&decision));
        pty.write(b"\r");
        w.wait_screen("the modal", LONG, |s| {
            flat(s).contains("Heimdall will treat this key as needing no confirmation")
                && s.contains("[y/N]")
        });
        // Let the loop settle into its idle passes (a poll that finds nothing, then a sleep).
        std::thread::sleep(Duration::from_millis(350));
        let pid = Pid::from_raw(i32::try_from(tui.pid()).unwrap()).unwrap();
        kill_process(pid, Signal::STOP).unwrap();
        let (_, status) = rustix::io::retry_on_intr(|| waitpid(Some(pid), WaitOptions::UNTRACED))
            .unwrap()
            .unwrap();
        assert!(status.stopped(), "the TUI must be stopped, not gone");
        pty.resize(5, 40);
        std::thread::sleep(Duration::from_millis(5));
        pty.resize(40, 120);
        // ⟨ruling 24⟩ Two answers in the pending batch: every guarded key in it is refused,
        // not only the first, and the refusal shows in the open decision prompt.
        pty.write(b"yes\ryes\r");
        kill_process(pid, Signal::CONT).unwrap();
        w.wait_screen("the refusal in the decision prompt", LONG, |s| {
            s.contains("screen changed: not sent") && s.contains(&decision)
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            pending(&w),
            "TUI-01 F1: a typed yes queued with a resize while the loop was idle completed decision {decision}"
        );
        // Typed after the refusal was drawn, the same answer is accepted: only bytes written
        // before the frame were refused.
        pty.write(b"yes\r");
        wait_for("the decision completed", LONG, || !pending(&w));
        pty.write(b"q");
        assert_eq!(tui.wait(LONG).code(), Some(0), "{}", tail(&pty));
        assert_no_canary(&pty.transcript());
    }

    /// ⟨TUI-01, ruling 25 (b); review R2⟩ A stop, a resize made while the shell owns the
    /// terminal, and `fg`: the kernel sends that resize to the shell's process group, never
    /// to the stopped TUI, and the size is the same again when the TUI continues, so neither
    /// the generation nor the geometry shows it. Only the continue does. Constructed with a
    /// real job-control shell (`/bin/sh -i`, as `tui_handoff_ctrl_z_stops_and_fg_resumes_as_one_job`):
    /// the TUI runs as its foreground job; the test stops it (SIGSTOP), and the shell takes
    /// the terminal back (checked: the terminal's foreground group is no longer the TUI's);
    /// the test resizes there and back; `fg` gives the terminal back to the TUI and continues
    /// it (checked: running, foreground). The `yes` is written only then. The hold
    /// (`HEIMDALL_TEST_TUI_HOLD_RESIZE=until_next_batch`) leaves the continue to the key
    /// batch's own take, so the frame cannot be redrawn first: the batch must be refused.
    #[test]
    fn decision_modal_yes_after_a_stop_a_resize_under_the_shell_and_fg_is_refused() {
        use rustix::process::{Pid, Signal, kill_process};
        let w = World::new();
        w.stub_ssh("exit 0");
        let (decision, _identity) = pending_declaration(&w);
        let pending = |w: &World| decision_pending(w, &decision);
        assert!(pending(&w));
        let pty = Pty::open(40, 120);
        let mut env = w.env();
        env.push(("PS1".into(), "HMSH$ ".into()));
        env.push(("ENV".into(), "/dev/null".into()));
        env.push((
            "HEIMDALL_TEST_TUI_HOLD_RESIZE".into(),
            "until_next_batch".into(),
        ));
        let shell = pty.start(&env, &w.home.root, &os(&["/bin/sh", "-i"]));
        wait_for("the shell prompt", LONG, || {
            pty.transcript().contains("HMSH$")
        });
        // One simple command, a foreground job whose process becomes the TUI (same PID).
        let pid_file = w.mark("tui-pid");
        pty.write(
            format!(
                "sh -c 'echo $$ > \"{}\"; exec \"{}\" tui'\n",
                pid_file.display(),
                bin()
            )
            .as_bytes(),
        );
        w.wait_screen("the runtime's listing", LONG, |s| {
            s.contains("Runtime: connected")
        });
        w.wait_screen("the static pass", LONG, |s| {
            s.contains("Static pass:") && !s.contains("Static pass: running")
        });
        let tui: u32 = w.read_mark("tui-pid").trim().parse().unwrap();
        assert_eq!(
            ps("pgid", tui),
            tui.to_string(),
            "the job's leader is the TUI"
        );
        let foreground = || ps("tpgid", tui) == tui.to_string();
        assert!(foreground(), "the TUI is the foreground job");
        pty.write(b"4");
        w.wait_screen("the decision", LONG, |s| s.contains(&decision));
        pty.write(b"\r");
        w.wait_screen("the modal", LONG, |s| {
            flat(s).contains("Heimdall will treat this key as needing no confirmation")
                && s.contains("[y/N]")
        });
        let prompts = pty.count("HMSH$");
        let pid = Pid::from_raw(i32::try_from(tui).unwrap()).unwrap();
        kill_process(pid, Signal::STOP).unwrap();
        wait_for("the TUI stopped", LONG, || stopped(tui));
        wait_for("the shell's prompt", LONG, || pty.count("HMSH$") > prompts);
        wait_for("the shell owns the terminal", LONG, || !foreground());
        // The resize goes to the shell's process group.
        pty.resize(5, 40);
        std::thread::sleep(Duration::from_millis(5));
        pty.resize(40, 120);
        pty.write(b"fg\n");
        wait_for("the TUI continued in the foreground", LONG, || {
            !stopped(tui) && foreground()
        });
        // After `fg` the shell may have left the terminal in its own (cooked) mode: a line
        // then reaches the TUI at its end (`\r` read as a line feed, Enter to the TUI).
        pty.write(b"yes\r");
        w.wait_screen("the refusal", LONG, |s| {
            s.contains("screen changed: not sent") || !pending(&w)
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            pending(&w),
            "TUI-01 R2: a typed yes after a stop, a resize under the shell and fg completed decision {decision}"
        );
        assert!(
            w.screen().contains(&decision),
            "the refusal shows in the open decision prompt: {}",
            w.screen()
        );
        // Typed after the refusal was drawn, the same answer is accepted.
        pty.write(b"yes\r");
        wait_for("the decision completed", LONG, || !pending(&w));
        let prompts = pty.count("HMSH$");
        pty.write(b"q\r");
        wait_for("the shell prompt after the TUI", LONG, || {
            pty.count("HMSH$") > prompts
        });
        pty.write(b"echo TUI-EXIT=$?\n");
        wait_for("the TUI's exit status", LONG, || {
            pty.transcript().contains("TUI-EXIT=")
        });
        assert!(pty.transcript().contains("TUI-EXIT=0"), "{:?}", tail(&pty));
        pty.write(b"exit\n");
        assert_eq!(shell.wait(LONG).code(), Some(0), "{}", tail(&pty));
        assert_no_canary(&pty.transcript());
    }

    /// ⟨TUI-01, ruling 23 F2⟩ The TUI starts only as the foreground job of its controlling
    /// terminal; a resize reaches no other process as SIGWINCH. On a pty that is stdin,
    /// stdout and stderr but not the session's controlling terminal (a new session that never
    /// took it), and on its controlling terminal from a process group that is not the
    /// foreground one, `heimdall tui` refuses with a usage error (exit 2) that says why,
    /// before it touches the terminal.
    #[test]
    fn tui_refuses_a_terminal_it_does_not_control_or_a_background_start() {
        let w = World::new();
        for (mode, needle) in [
            ("no_ctty", "controlling terminal"),
            ("background", "foreground job"),
        ] {
            let pty = Pty::open(40, 120);
            let tui = w.tui(&pty, &[("HM_U10_PTY_MODE", mode)]);
            let status = tui.wait(LONG);
            // The drain thread may still be reading the last bytes.
            wait_for("the refusal on the terminal", LONG, || {
                pty.transcript().contains(needle)
            });
            let transcript = pty.transcript();
            assert_eq!(status.code(), Some(2), "{mode}: {transcript}");
            assert!(
                !transcript.contains("\u{1b}[?1049h"),
                "{mode}: the terminal was not touched: {transcript}"
            );
            assert!(!w.screen_file().exists(), "{mode}: no frame was drawn");
            assert_no_canary(&transcript);
        }
    }

    /// ⟨TUI-01, ruling 18⟩ The TUI blocks SIGWINCH in every thread and catches it with a
    /// no-op handler, and `std::process` keeps the spawning thread's mask in a child. The
    /// connect handoff's child must still start with SIGWINCH unblocked and at its default
    /// disposition, and receive a resize: the stub `ssh` records its mask and disposition
    /// (`perl`, signal 28 being SIGWINCH on Linux and macOS; Linux also `/proc/$$/status`),
    /// traps WINCH, and exits 0 only once one
    /// arrived after the test resized the terminal. ⟨ruling 25 (b)⟩ SIGCONT, blocked and
    /// caught by the TUI the same way, must reach the child unblocked and not ignored too
    /// (`POSIX::SIGCONT`; Linux bit 17).
    #[test]
    fn connect_handoff_child_receives_sigwinch() {
        let w = World::new();
        w.home
            .write_user_config("Host alpha\n  HostName 127.0.0.1\n")
            .unwrap();
        w.observed("alpha");
        w.stub_ssh(
            r#"if [ -r /proc/$$/status ]; then grep -E '^Sig(Blk|Ign)' /proc/$$/status > "$dir/proc-status"; fi
perl -MPOSIX -e 'my $o = POSIX::SigSet->new; sigprocmask(SIG_BLOCK, POSIX::SigSet->new, $o); my $i = (defined $SIG{WINCH} && $SIG{WINCH} eq "IGNORE") ? 1 : 0; my $ci = (defined $SIG{CONT} && $SIG{CONT} eq "IGNORE") ? 1 : 0; print "blocked=", ($o->ismember(28) ? 1 : 0), " ignored=$i cont_blocked=", ($o->ismember(SIGCONT) ? 1 : 0), " cont_ignored=$ci\n"' > "$dir/mask" 2>&1
trap 'echo winch >> "$dir/winch"' WINCH
echo ready > "$dir/ready"
i=0
while [ ! -e "$dir/winch" ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done
if [ -e "$dir/winch" ]; then exit 0; else exit 3; fi"#,
        );
        let pty = Pty::open(40, 120);
        let tui = started(&w, &pty, &[]);
        pty.write(b"2");
        w.wait_screen("alpha", LONG, |s| s.contains("alpha"));
        pty.write(b"c");
        let deadline = Instant::now() + LONG;
        while w.read_mark("ready").is_empty() {
            assert!(Instant::now() < deadline, "the stub ssh never started");
            std::thread::sleep(Duration::from_millis(20));
        }
        pty.resize(30, 100);
        w.wait_screen("the handoff's end", LONG, |s| {
            s.contains("ssh alpha exited with status")
        });
        let screen = w.screen();
        assert_eq!(
            w.read_mark("mask").trim(),
            "blocked=0 ignored=0 cont_blocked=0 cont_ignored=0",
            "the child's SIGWINCH and SIGCONT mask and disposition"
        );
        if cfg!(target_os = "linux") {
            let status = w.read_mark("proc-status");
            for field in ["SigBlk:", "SigIgn:"] {
                let hex = status
                    .lines()
                    .find_map(|l| l.strip_prefix(field))
                    .unwrap_or_else(|| panic!("{field} in {status}"))
                    .trim();
                let bits = u64::from_str_radix(hex, 16).unwrap();
                assert_eq!(bits & (1 << 27), 0, "{field} holds SIGWINCH: {status}");
                // SIGCONT is 18 on Linux (bit 17).
                assert_eq!(bits & (1 << 17), 0, "{field} holds SIGCONT: {status}");
            }
        }
        assert!(
            screen.contains("ssh alpha exited with status 0"),
            "the child received the resize's SIGWINCH: {screen}"
        );
        pty.write(b"q");
        assert_eq!(tui.wait(LONG).code(), Some(0), "{}", pty.transcript());
        assert_no_canary(&pty.transcript());
    }

    /// ⟨TUI-01, ruling 18⟩ Linux: while the TUI runs, every one of its threads has SIGWINCH
    /// (signal 28, bit 27 of the mask: `0x8000000`) blocked, and the process catches it (a
    /// no-op handler) rather than ignoring it; ⟨ruling 25 (b)⟩ and SIGCONT the same way.
    #[cfg(target_os = "linux")]
    #[test]
    fn every_tui_thread_blocks_sigwinch() {
        let w = World::new();
        let pty = Pty::open(40, 120);
        let tui = started(&w, &pty, &[]);
        let field = |status: &str, name: &str| -> u64 {
            let hex = status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .unwrap_or_else(|| panic!("{name} in {status}"))
                .trim()
                .to_owned();
            u64::from_str_radix(&hex, 16).unwrap()
        };
        let winch: u64 = 0x800_0000;
        // ⟨ruling 25 (b)⟩ SIGCONT (signal 18, bit 17) is blocked and caught the same way.
        let cont: u64 = 0x2_0000;
        let mut threads = 0;
        for entry in std::fs::read_dir(format!("/proc/{}/task", tui.pid())).unwrap() {
            let path = entry.unwrap().path().join("status");
            let Ok(status) = std::fs::read_to_string(&path) else {
                continue; // a thread that has just ended
            };
            threads += 1;
            assert_ne!(
                field(&status, "SigBlk:") & winch,
                0,
                "{}: SIGWINCH not blocked:\n{status}",
                path.display()
            );
            assert_eq!(field(&status, "SigIgn:") & winch, 0, "{status}");
            assert_ne!(field(&status, "SigCgt:") & winch, 0, "{status}");
            assert_ne!(
                field(&status, "SigBlk:") & cont,
                0,
                "{}: SIGCONT not blocked:\n{status}",
                path.display()
            );
            assert_eq!(field(&status, "SigIgn:") & cont, 0, "{status}");
            assert_ne!(field(&status, "SigCgt:") & cont, 0, "{status}");
        }
        assert!(threads >= 2, "the main loop's thread and the worker's");
        pty.write(b"q");
        assert_eq!(tui.wait(LONG).code(), Some(0), "{}", pty.transcript());
        assert_no_canary(&pty.transcript());
    }

    /// Make a real redraw block while input continues flowing. The opening
    /// Enter and the answers reach separate reads, with no resize or worker
    /// delay. Include a third word whose Enter arrives after the redraw.
    #[test]
    fn answers_queued_during_a_prompt_draw_cannot_confirm_it() {
        use rustix::fs::{Mode, OFlags, open};
        use rustix::io::{Errno, ioctl_fionread};
        #[cfg(target_os = "linux")]
        use rustix::termios::{Action, tcflow};

        let w = World::new();
        w.stub_ssh("exit 0");
        let (decision, _) = pending_declaration(&w);
        let pty = Pty::open(40, 120);
        let tui = started(&w, &pty, &[]);
        pty.write(b"4");
        w.wait_screen("the decision selected on Activity", LONG, |s| {
            s.contains("Pending decisions") && s.contains(&decision)
        });

        let tty = open(
            &pty.slave,
            OFlags::RDWR | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let paused = pty.output.lock().unwrap();
        // Linux can move buffered output to the master asynchronously,
        // making room even with no reader. Stop transmission there too.
        #[cfg(target_os = "linux")]
        tcflow(&tty, Action::OOff).unwrap();
        // Fill the output queue so the next draw has to wait for the reader.
        let mut buffered = 0;
        loop {
            match rustix::io::write(&tty, &[b' '; 1024]) {
                Err(Errno::AGAIN) => break,
                Ok(n) if n > 0 => buffered += n,
                other => panic!("unexpected write to the paused PTY: {other:?}"),
            }
            assert!(buffered <= 64 * 1024);
        }
        pty.write(b"\r");
        // On Linux the PTY master write can return before the line
        // discipline has made the input readable on the slave.
        std::thread::sleep(Duration::from_millis(20));
        let limit = Duration::from_secs(5);
        wait_for("the opening key to be read", limit, || {
            ioctl_fionread(&tty).unwrap() == 0
        });
        let queued = b"yes\ryes\ryes";
        pty.write(queued);
        wait_for("the answers queued", limit, || {
            ioctl_fionread(&tty).unwrap() == queued.len() as u64
        });
        let drawn = w.screen().contains("[y/N]");
        #[cfg(target_os = "linux")]
        tcflow(&tty, Action::OOn).unwrap();
        drop(paused);
        assert!(!drawn, "the answer must precede the prompt's flush");
        w.wait_screen("the answer", LONG, |s| {
            s.contains("screen changed: not sent")
                || s.contains("[y/N]: yes_")
                || !decision_pending(&w, &decision)
        });
        assert!(
            decision_pending(&w, &decision),
            "pre-typed answers approved the decision"
        );
        // An Enter typed now must not approve using the last queued word.
        pty.write(b"\r");
        w.wait_screen("the later Enter", LONG, |s| {
            s.contains("default No") || !decision_pending(&w, &decision)
        });
        assert!(
            decision_pending(&w, &decision),
            "a fresh Enter accepted the pre-typed word"
        );

        // A word typed against an earlier size also expires at the redraw.
        pty.write(b"\r");
        w.wait_screen("the prompt again", LONG, |s| s.contains("[y/N]: _"));
        pty.write(b"yes");
        w.wait_screen("the typed answer", LONG, |s| s.contains("[y/N]: yes_"));
        pty.resize(35, 110);
        w.wait_screen("the resized prompt", LONG, |s| {
            s.lines().count() == 35 && s.contains("[y/N]: _")
        });
        pty.write(b"\r");
        w.wait_screen("the default after resize", LONG, |s| {
            s.contains("default No")
        });
        assert!(decision_pending(&w, &decision));
        pty.write(b"\r");
        w.wait_screen("the fresh prompt", LONG, |s| s.contains("[y/N]: _"));
        pty.write(b"yes\r");
        wait_for("a fresh answer to complete the decision", LONG, || {
            !decision_pending(&w, &decision)
        });
        pty.write(b"q");
        assert_eq!(tui.wait(LONG).code(), Some(0));
        assert_no_canary(&pty.transcript());
    }

    /// m02-plan U10 ⟨r2⟩/⟨r3⟩ `config_commands_authorization_requires_typed_yes`, end to
    /// end: the `evaluate` level shows the authorization text with the line the static
    /// pass found; a typed `no` runs nothing (the stub client is never asked for
    /// `-G`); a typed `yes` runs it once, with isolation arguments only; the result
    /// labels the command list as found before the run.
    #[test]
    fn config_commands_authorization_requires_typed_yes() {
        let w = World::new();
        w.home
            .write_user_config("Host alpha\n  HostName 127.0.0.1\n  ProxyCommand /bin/false\n")
            .unwrap();
        w.observed("alpha");
        w.stub_ssh("exit 0");
        let pty = Pty::open(40, 120);
        let tui = started(&w, &pty, &[]);
        let ran_g = |w: &World| {
            w.read_mark("invocations")
                .lines()
                .filter(|l| l.split_whitespace().any(|a| a == "-G"))
                .count()
        };
        pty.write(b"2");
        w.wait_screen("alpha", LONG, |s| s.contains("alpha"));
        for refusal in ["no", ""] {
            pty.write(b"p");
            w.wait_screen("the probe menu", LONG, |s| s.contains("evaluate"));
            pty.write(b"\x1b[B\r");
            w.wait_screen("the authorization", LONG, |s| {
                flat(s)
                    .contains("runs your configuration's commands with whatever effects they have")
                    && s.contains("~/.ssh/config:3")
                    && s.contains("[y/N]")
            });
            pty.write(refusal.as_bytes());
            pty.write(b"\r");
            w.wait_screen("the decline", LONG, |s| {
                s.contains("config_commands_not_authorized")
            });
            std::thread::sleep(Duration::from_millis(500));
            assert_eq!(ran_g(&w), 0, "{refusal:?}: nothing ran");
        }
        pty.write(b"p");
        w.wait_screen("the probe menu", LONG, |s| s.contains("evaluate"));
        pty.write(b"\x1b[B\r");
        w.wait_screen("the authorization", LONG, |s| s.contains("[y/N]"));
        pty.write(b"yes\r");
        w.wait_screen("the probe result", LONG, |s| {
            flat(s).contains(
                "configuration commands found before the run; the run may have executed others",
            )
        });
        let screen = flat(&w.screen());
        assert!(screen.contains("allow_config_commands"), "{screen}");
        assert!(screen.contains("~/.ssh/config:3"), "{screen}");
        assert_eq!(ran_g(&w), 1, "{}", w.read_mark("invocations"));
        let line = w
            .read_mark("invocations")
            .lines()
            .find(|l| l.split_whitespace().any(|a| a == "-G"))
            .unwrap()
            .to_owned();
        assert!(line.starts_with("-F "), "isolation first: {line}");
        assert!(line.ends_with("-G alpha"), "{line}");
        for forbidden in [
            "IdentityAgent",
            "IdentityFile",
            "IdentitiesOnly",
            "HostName",
        ] {
            assert!(!line.contains(forbidden), "{line}");
        }
        // A lone Escape is decided by a pause (Escape then a key is Alt-key).
        pty.write(b"\x1b");
        w.wait_screen("the result closed", LONG, |s| !s.contains("probe: alpha"));
        pty.write(b"q");
        assert_eq!(tui.wait(LONG).code(), Some(0));
        assert_no_canary(&pty.transcript());
    }

    // ---- reading before confirming (ADR-0007 §12.31 item 3, Q03 and Q04) ---------------

    /// The frame on the screen is `rows` rows and about `cols` columns: the TUI really
    /// runs at the size a size-dependent case asks for.
    fn assert_screen_size(w: &World, rows: u16, cols: u16) {
        let screen = w.screen();
        let widest = screen.lines().map(|l| l.chars().count()).max().unwrap_or(0);
        assert_eq!(screen.lines().count(), usize::from(rows), "{screen}");
        assert!(
            widest <= usize::from(cols) && widest >= usize::from(cols) * 9 / 10,
            "{widest} columns of {cols}: {screen}"
        );
    }

    /// [`started`] for any width: the tab titles shorten on a narrow screen ("1 Over"),
    /// so the first frame is recognised by their common start.
    fn started_at_any_width(w: &World, pty: &Pty) -> Proc {
        started_at_any_width_with(w, pty, &[])
    }

    /// [`started_at_any_width`] with `extra` added to the environment.
    fn started_at_any_width_with(w: &World, pty: &Pty, extra: &[(&str, &str)]) -> Proc {
        let p = w.tui(pty, extra);
        w.wait_screen("the first frame", LONG, |s| s.contains("1 Over"));
        w.wait_screen("the runtime's listing", LONG, |s| {
            s.contains("Runtime: connected")
        });
        w.wait_screen("the static pass", LONG, |s| {
            s.contains("Static pass:") && !s.contains("Static pass: running")
        });
        p
    }

    /// A pty of exactly `rows`×`cols`. [`Pty`] itself now holds the slave descriptor that
    /// keeps the size (ADR-0007 §12.32 item 6), so this only checks the size took.
    fn sized_pty(rows: u16, cols: u16) -> Pty {
        let pty = Pty::open(rows, cols);
        assert_eq!(pty.size(), (rows, cols));
        pty
    }

    const PAGE_DOWN: &[u8] = b"\x1b[6~";
    const END: &[u8] = b"\x1b[F";

    /// Page down, one page at a time and waiting for each frame, until `done` holds of
    /// the screen; every frame on the way is handed to `seen`.
    fn page_down_until(
        w: &World,
        pty: &Pty,
        what: &str,
        mut seen: impl FnMut(&str),
        done: impl Fn(&str) -> bool,
    ) {
        for _ in 0..40 {
            let before = w.screen();
            seen(&before);
            if done(&before) {
                return;
            }
            pty.write(PAGE_DOWN);
            w.wait_screen("the next page", LONG, |s| s != before);
        }
        panic!("never reached {what}; the last frame:\n{}", w.screen());
    }

    /// The scratch configuration of the Q04 reproduction: `n` static `Match exec`
    /// constructs, one per line from line 3 (the stub client contacts nothing and never
    /// evaluates them).
    fn match_exec_config(n: usize) -> String {
        let mut text = "Host alpha\n  HostName 127.0.0.1\n".to_owned();
        for _ in 0..n {
            text.push_str("Match exec \"true\"\n");
        }
        text
    }

    /// The Q04 reproduction through the real binary: a configuration with 15 static
    /// `Match exec` constructs; the `evaluate` authorization lists them. On a screen too
    /// small for the list, a typed yes is refused until the end has been shown, every
    /// entry crosses the screen on the way down, and the last entry is reached by
    /// keyboard alone; then the yes runs the evaluation once. On a tall screen the whole
    /// list is shown at once and the yes runs it.
    fn inventory_of_15_constructs(rows: u16, cols: u16) {
        let tall = rows >= 40;
        let w = World::new();
        w.home.write_user_config(&match_exec_config(15)).unwrap();
        w.observed("alpha");
        w.stub_ssh("exit 0");
        let ran_g = |w: &World| {
            w.read_mark("invocations")
                .lines()
                .filter(|l| l.split_whitespace().any(|a| a == "-G"))
                .count()
        };
        let pty = sized_pty(rows, cols);
        let tui = started_at_any_width(&w, &pty);
        pty.write(b"2");
        w.wait_screen("alpha", LONG, |s| s.contains("alpha"));
        pty.write(b"p");
        w.wait_screen("the probe menu", LONG, |s| s.contains("evaluate"));
        pty.write(b"\x1b[B\r");
        w.wait_screen("the authorization", LONG, |s| s.contains("[y/N]"));
        assert_screen_size(&w, rows, cols);
        let first = w.screen();
        let entry = |n: usize| format!("~/.ssh/config:{n}");
        if tall {
            for n in 3..=17 {
                assert!(first.contains(&entry(n)), "{n}: {first}");
            }
            assert!(!first.contains("more row"), "{first}");
        } else {
            assert!(
                !first.contains(&entry(17)),
                "the last entry is below: {first}"
            );
            assert!(first.contains("more rows below"), "{first}");
            // The yes is refused before the end is shown; nothing ran.
            pty.write(b"yes\r");
            w.wait_screen("the refusal", LONG, |s| s.contains("yes refused"));
            std::thread::sleep(Duration::from_millis(400));
            assert_eq!(ran_g(&w), 0, "nothing ran");
            let refused = w.screen();
            assert!(refused.contains("[y/N]"), "the modal stays open: {refused}");
            assert!(refused.contains("read it all first"), "{refused}");
            // Reading on by keyboard: each entry crosses the screen, the last is reached.
            let mut shown = std::collections::BTreeSet::new();
            page_down_until(
                &w,
                &pty,
                "the end of the content",
                |s| {
                    for n in 3..=17 {
                        if s.contains(&entry(n)) {
                            shown.insert(n);
                        }
                    }
                },
                |s| s.contains("end of the content"),
            );
            assert_eq!(
                shown.len(),
                15,
                "every entry was on screen on the way: {shown:?}"
            );
            assert!(w.screen().contains("Without a typed yes"), "{}", w.screen());
            assert_eq!(ran_g(&w), 0, "reading runs nothing");
        }
        pty.write(b"yes\r");
        w.wait_screen("the probe result", LONG, |s| {
            flat(s).contains(
                "configuration commands found before the run; the run may have executed others",
            )
        });
        assert_eq!(ran_g(&w), 1, "{}", w.read_mark("invocations"));
        pty.write(b"\x1b");
        w.wait_screen("the result closed", LONG, |s| !s.contains("probe: alpha"));
        pty.write(b"q");
        assert_eq!(tui.wait(LONG).code(), Some(0));
        assert_no_canary(&pty.transcript());
    }

    #[test]
    fn inventory_of_15_constructs_is_reachable_and_gates_yes_at_40x12() {
        inventory_of_15_constructs(12, 40);
    }

    #[test]
    fn inventory_of_15_constructs_is_shown_whole_at_120x40() {
        inventory_of_15_constructs(40, 120);
    }

    /// ADR-0007 §12.31 item 3 through the real binary, on a `DeclareInteraction`
    /// decision at 40×12 (the text and fields do not fit): a typed yes is refused with
    /// the modal saying so and the record stays pending; the decision text and the
    /// disclosure are read page by page; then the yes completes it.
    #[test]
    fn decision_yes_is_refused_at_40x12_until_the_end_has_been_shown() {
        let w = World::new();
        w.stub_ssh("exit 0");
        let (decision, identity) = pending_declaration(&w);
        let pty = sized_pty(12, 40);
        let tui = started_at_any_width(&w, &pty);
        pty.write(b"4");
        w.wait_screen("the decision", LONG, |s| s.contains("[!!] dec_"));
        pty.write(b"\r");
        w.wait_screen("the modal", LONG, |s| {
            s.contains("[y/N]") && s.contains("more rows below")
        });
        assert_screen_size(&w, 12, 40);
        assert!(
            !flat(&w.screen()).contains("could imitate it"),
            "the end is below"
        );
        pty.write(b"yes\r");
        w.wait_screen("the refusal", LONG, |s| s.contains("yes refused"));
        std::thread::sleep(Duration::from_millis(400));
        assert!(
            decision_pending(&w, &decision),
            "a refused yes sends nothing"
        );
        let refused = w.screen();
        assert!(refused.contains("[y/N]"), "{refused}");
        assert!(refused.contains("read it all first"), "{refused}");
        // Read it all, page by page (End alone would skip the rows between: m07-plan U7).
        let mut read = String::new();
        page_down_until(
            &w,
            &pty,
            "the end of the content",
            |s| {
                read.push(' ');
                read.push_str(&flat(s));
            },
            |s| s.contains("end of the content"),
        );
        for must in [
            "Heimdall will treat this key as needing no confirmation",
            "agent's dialog can still appear",
            "Declared interaction: none",
            "could imitate it",
        ] {
            assert!(read.contains(must), "{must:?} was never on screen: {read}");
        }
        assert!(decision_pending(&w, &decision), "reading sends nothing");
        pty.write(b"yes\r");
        wait_for("the decision completed", LONG, || {
            !decision_pending(&w, &decision)
        });
        // The record completes first and the waiting operation applies the declaration
        // as it resumes: wait for it rather than read it in that window.
        wait_for("the approved declaration is recorded", LONG, || {
            declared(&w, &identity)
        });
        pty.write(b"q");
        assert_eq!(tui.wait(LONG).code(), Some(0));
        assert_no_canary(&pty.transcript());
    }

    /// ⟨TUI-01, ruling 25 (c); review R1⟩ An answer written with the PgDn that first shows
    /// a decision's last rows, and still pending when that page is flushed, was typed
    /// before that page and must send nothing. At 40×12 the `DeclareInteraction` decision
    /// takes several pages. The test counts them once, reopens the modal (a fresh reading)
    /// and pages to one short of the end; then PgDn and `yes\r` are written together. The
    /// hook `HEIMDALL_TEST_TUI_READ=one_key` (debug builds) makes each read return one key
    /// (as the Windows console reader does), so the PgDn acts and its page is drawn and
    /// flushed while `yes\r` is pending: no resize, no continue, only the page's new rows.
    /// The decision stays pending and the refusal shows in its prompt; a `yes` typed after
    /// that frame completes it (one key per read, so its echoes are drawn between its keys).
    #[test]
    fn decision_yes_pending_when_its_last_page_is_flushed_is_refused() {
        let w = World::new();
        w.stub_ssh("exit 0");
        let (decision, _identity) = pending_declaration(&w);
        let pending = |w: &World| decision_pending(w, &decision);
        let pty = sized_pty(12, 40);
        let tui = started_at_any_width_with(&w, &pty, &[("HEIMDALL_TEST_TUI_READ", "one_key")]);
        pty.write(b"4");
        w.wait_screen("the decision", LONG, |s| s.contains("[!!] dec_"));
        let open = |w: &World| {
            pty.write(b"\r");
            w.wait_screen("the modal", LONG, |s| {
                s.contains("[y/N]") && s.contains("more rows below")
            });
        };
        open(&w);
        assert_screen_size(&w, 12, 40);
        let at_end = |s: &str| s.contains("end of the content");
        let mut pages = 0;
        page_down_until(&w, &pty, "the end of the content", |_| pages += 1, at_end);
        let pages = pages - 1; // PgDn presses to the end
        assert!(pages >= 1, "the decision takes more than one page");
        // A fresh reading of the same decision.
        pty.write(b"\x1b");
        w.wait_screen("the modal closed", LONG, |s| !s.contains("[y/N]"));
        open(&w);
        for _ in 1..pages {
            let before = w.screen();
            pty.write(PAGE_DOWN);
            w.wait_screen("the next page", LONG, |s| s != before);
        }
        assert!(
            !at_end(&w.screen()),
            "one page short of the end: {}",
            w.screen()
        );
        let mut batch = PAGE_DOWN.to_vec();
        batch.extend_from_slice(b"yes\r");
        pty.write(&batch);
        w.wait_screen("the refusal", LONG, |s| {
            s.contains("yes refused") || !pending(&w)
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            pending(&w),
            "TUI-01 R1: a yes pending when the last page was flushed completed decision {decision}"
        );
        let refused = w.screen();
        assert!(
            refused.contains("[y/N]") && refused.contains("it was not on screen"),
            "the refusal shows in the open decision prompt: {refused}"
        );
        assert!(
            flat(&refused).contains("could imitate it"),
            "the last page is on the screen: {refused}"
        );
        pty.write(b"yes\r");
        wait_for("the decision completed", LONG, || !pending(&w));
        pty.write(b"q");
        assert_eq!(tui.wait(LONG).code(), Some(0), "{}", tail(&pty));
        assert_no_canary(&pty.transcript());
    }

    impl World {
        /// A `setup` request as the attended owner.
        fn setup(&self, req: heimdall_contract::setup::SetupRequest) -> Result<Value, OpError> {
            let caller = self.attended();
            let ops = self.ops.clone();
            self.on(async move { ops.setup(&caller, req).await.map(|c| c.data) })
        }

        /// A `setup` request from an unattended caller (the runtime records a decision
        /// for what needs the owner and answers `INTERACTION_REQUIRED`).
        fn setup_unattended(
            &self,
            req: heimdall_contract::setup::SetupRequest,
        ) -> Result<Value, OpError> {
            let mut caller = self.attended();
            caller.attendance = Attendance::Unattended;
            caller.interaction = InteractionMode::NonInteractive;
            let ops = self.ops.clone();
            self.on(async move { ops.setup(&caller, req).await.map(|c| c.data) })
        }

        /// A pending `ApplyProjection` decision: the first adoption of one managed
        /// destination with a long host name, refused for the owner's approval. Returns
        /// the decision's ID and the diff text it recorded.
        fn pending_apply(&self) -> (String, String) {
            use heimdall_contract::ids::AccountName;
            use heimdall_contract::setup::{PreviewIntent, SetupPlan, SetupRequest};
            let identity = adopt_identity(self);
            self.catalog(CatalogRequest::UpsertDestination {
                destination: DestinationSpec {
                    id: DestinationId::parse("dst-alpha").unwrap(),
                    alias: "alpha".to_owned(),
                    definition: DestinationDefinitionSpec::Managed {
                        hostname: "alpha-bastion.production-fleet.internal.example.invalid"
                            .to_owned(),
                        port: None,
                        account: AccountName::parse("fixture").unwrap(),
                        identity,
                        jump: None,
                    },
                    label: None,
                },
                request_id: self.next_id("dest"),
            })
            .unwrap();
            let plan: SetupPlan = serde_json::from_value(
                self.setup(SetupRequest::Preview {
                    intent: PreviewIntent::Apply {
                        include_git: false,
                        distribution: None,
                        items: Default::default(),
                    },
                })
                .unwrap(),
            )
            .unwrap();
            let refused = self
                .setup_unattended(SetupRequest::Apply {
                    plan_digest: plan.plan_digest.clone(),
                    request_id: self.next_id("apply"),
                })
                .unwrap_err();
            let decision = refused
                .next
                .decision_ref
                .clone()
                .expect("a decision record");
            let listed = self.inspect(InspectSubject::Decisions);
            let diff = listed["decisions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["decision_id"] == decision.as_str())
                .and_then(|d| d["request"]["diff_text"].as_str())
                .expect("the recorded diff text")
                .to_owned();
            (decision, diff)
        }
    }

    /// The modal's content rows on a frame: between its top border and the prompt's first
    /// line (the key hint), the borders and the background beside them removed.
    fn modal_content(screen: &str) -> Vec<String> {
        let lines: Vec<&str> = screen.lines().collect();
        let top = lines.iter().position(|l| l.contains('┌')).unwrap();
        let hint = lines
            .iter()
            .skip(top)
            .position(|l| l.contains("Tab: "))
            .map_or(lines.len(), |i| top + i);
        lines[top + 1..hint]
            .iter()
            .map(|l| {
                let chars: Vec<char> = l.chars().collect();
                let from = chars.iter().position(|c| *c == '│').unwrap();
                let to = chars.iter().rposition(|c| *c == '│').unwrap();
                chars[from + 1..to]
                    .iter()
                    .collect::<String>()
                    .trim_end()
                    .to_owned()
            })
            .collect()
    }

    /// Append `frame` to `rows`, dropping the rows it repeats from the end of `rows`
    /// (the page overlap).
    fn append_frame(rows: &mut Vec<String>, frame: Vec<String>) {
        let most = rows.len().min(frame.len());
        let overlap = (0..=most)
            .rev()
            .find(|m| rows[rows.len() - m..] == frame[..*m])
            .unwrap_or(0);
        rows.extend(frame.into_iter().skip(overlap));
    }

    /// Q03 through the real binary, at 120×40 and 40×12: an `ApplyProjection` decision
    /// whose Include line is as long as the scratch configuration path is readable in
    /// full: every line of the recorded diff reaches the screen. At 40×12 a typed yes is
    /// refused until the end has been shown, and then approves the record.
    #[test]
    fn apply_projection_decision_diff_is_readable_in_full_and_gates_yes() {
        let w = World::new();
        w.stub_ssh("exit 0");
        let (decision, diff) = w.pending_apply();
        let recorded: Vec<String> = diff
            .lines()
            .filter(|l| !l.starts_with("---") && (l.starts_with('+') || l.starts_with('-')))
            .map(|l| l[1..].trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        assert!(
            recorded.iter().any(|l| l.starts_with("Include ")),
            "the first adoption includes Heimdall's file: {diff}"
        );
        let squash = |s: &str| s.split_whitespace().collect::<String>();
        for (rows, cols) in [(40u16, 120u16), (12, 40)] {
            let small = rows < 40;
            let pty = sized_pty(rows, cols);
            let tui = started_at_any_width(&w, &pty);
            pty.write(b"4");
            w.wait_screen("the decision", LONG, |s| s.contains("[!!] dec_"));
            pty.write(b"\r");
            w.wait_screen("the modal", LONG, |s| s.contains("[y/N]"));
            assert_screen_size(&w, rows, cols);
            let mut content = Vec::new();
            append_frame(&mut content, modal_content(&w.screen()));
            // The recorded diff is long (generated key and configuration paths): whether
            // a screen shows it whole depends on its size, and either way the yes waits
            // for the end of it.
            let scrolls = w.screen().contains("more rows below");
            assert!(scrolls || !small, "40x12 cannot show it whole");
            if scrolls {
                pty.write(b"yes\r");
                w.wait_screen("the refusal", LONG, |s| s.contains("yes refused"));
                std::thread::sleep(Duration::from_millis(400));
                assert!(
                    decision_pending(&w, &decision),
                    "a refused yes sends nothing"
                );
                page_down_until(
                    &w,
                    &pty,
                    "the end of the content",
                    |s| append_frame(&mut content, modal_content(s)),
                    |s| s.contains("end of the content"),
                );
            }
            let read = squash(&content.concat());
            for line in &recorded {
                assert!(
                    read.contains(&squash(line)),
                    "{rows}x{cols}: {line:?} was not readable in full: {content:#?}"
                );
            }
            assert!(
                read.contains(&squash("could imitate it")),
                "{rows}x{cols}: the last line of the content: {content:#?}"
            );
            if small {
                pty.write(b"yes\r");
                wait_for("the decision completed", LONG, || {
                    !decision_pending(&w, &decision)
                });
            } else {
                pty.write(b"\x1b");
                w.wait_screen("the modal closed", LONG, |s| !s.contains("[y/N]"));
                assert!(decision_pending(&w, &decision), "Escape sends nothing");
            }
            pty.write(b"q");
            assert_eq!(tui.wait(LONG).code(), Some(0));
            assert_no_canary(&pty.transcript());
        }
    }

    /// End jumps to the last rows at once, ⟨M07⟩ skipping the rows between (m07-plan U7):
    /// a yes is then refused and the record stays pending. Read page by page from the
    /// top, the yes is accepted.
    #[test]
    fn decision_end_key_shows_the_last_rows_and_then_a_yes_is_accepted() {
        let w = World::new();
        w.stub_ssh("exit 0");
        let (decision, _) = pending_declaration(&w);
        let pty = sized_pty(12, 40);
        let tui = started_at_any_width(&w, &pty);
        pty.write(b"4");
        w.wait_screen("the decision", LONG, |s| s.contains("[!!] dec_"));
        pty.write(b"\r");
        w.wait_screen("the modal", LONG, |s| s.contains("more rows below"));
        pty.write(END);
        w.wait_screen("the end", LONG, |s| s.contains("read from the top"));
        assert!(flat(&w.screen()).contains("could imitate it"));
        pty.write(b"\x1b[H");
        w.wait_screen("the start", LONG, |s| s.contains("more rows below"));
        pty.write(b"yes\r");
        w.wait_screen("the refusal", LONG, |s| s.contains("yes refused"));
        std::thread::sleep(Duration::from_millis(400));
        assert!(
            decision_pending(&w, &decision),
            "the rows End skipped were never drawn: nothing is sent"
        );
        assert!(w.screen().contains("read it all first"), "{}", w.screen());
        page_down_until(
            &w,
            &pty,
            "the end of the content",
            |_| {},
            |s| s.contains("end of the content"),
        );
        pty.write(b"yes\r");
        wait_for("the decision completed", LONG, || {
            !decision_pending(&w, &decision)
        });
        pty.write(b"q");
        assert_eq!(tui.wait(LONG).code(), Some(0));
        assert_no_canary(&pty.transcript());
    }

    /// m02-plan U10: first-frame latency, measured and recorded, not gated in M02 (spec
    /// §15.1: P95 ≤ 750 ms from launch, measured in M08). Each sample is from the spawn
    /// of the process to the first frame written, and to the first frame showing the
    /// runtime's listing; the samples are printed for the evidence record.
    #[test]
    fn first_frame_latency_measured_and_recorded() {
        let w = World::new();
        w.observed("alpha");
        w.stub_ssh("exit 0");
        let mut first = Vec::new();
        let mut useful = Vec::new();
        for _ in 0..5 {
            let _ = std::fs::remove_file(w.screen_file());
            let pty = Pty::open(40, 120);
            let t0 = Instant::now();
            let tui = w.tui(&pty, &[]);
            w.wait_screen("the first frame", LONG, |s| s.contains("Overview"));
            first.push(t0.elapsed());
            w.wait_screen("the listing", LONG, |s| s.contains("Runtime: connected"));
            useful.push(t0.elapsed());
            pty.write(b"q");
            assert_eq!(tui.wait(LONG).code(), Some(0));
        }
        first.sort();
        useful.sort();
        let ms = |d: &Duration| d.as_millis();
        eprintln!(
            "M02-U10 tui first-frame latency (debug build, spawn to frame, 5 samples): first frame ms {:?} (p50 {}), with the runtime listing ms {:?} (p50 {}); spec §15.1 budget 750 ms P95, not gated in M02",
            first.iter().map(ms).collect::<Vec<_>>(),
            ms(&first[2]),
            useful.iter().map(ms).collect::<Vec<_>>(),
            ms(&useful[2]),
        );
        assert!(first.iter().all(|d| *d < LONG));
    }

    // ---- a bare `heimdall` (ADR-0007 §12.30 item 5) ------------------------------------

    impl World {
        /// `heimdall <args>` (no `tui` subcommand) on `pty`.
        fn bare(&self, pty: &Pty, args: &[&str]) -> Proc {
            let mut argv = vec![OsString::from(bin())];
            argv.extend(args.iter().map(OsString::from));
            pty.start(&self.env(), &self.home.root, &argv)
        }

        /// `heimdall <args>` with stdin closed and both outputs captured (no terminal).
        fn piped(&self, args: &[&str]) -> std::process::Output {
            let mut cmd = Command::new(bin());
            cmd.args(args).env_clear().current_dir(&self.home.root);
            for (k, v) in self.env() {
                cmd.env(k, v);
            }
            cmd.stdin(Stdio::null()).output().unwrap()
        }
    }

    /// ADR-0007 §12.30 item 5 (overview §3 "TUI mode"): a bare `heimdall` on a terminal,
    /// with no subcommand and no flag, opens the TUI: it enters the alternate screen,
    /// draws the overview with the runtime's listing, and `q` exits 0 with the terminal
    /// restored.
    #[test]
    fn bare_heimdall_on_a_terminal_opens_the_tui() {
        let w = World::new();
        w.observed("alpha");
        w.stub_ssh("exit 0");
        let pty = Pty::open(40, 120);
        let before = modes(&pty.termios());
        let tui = w.bare(&pty, &[]);
        w.wait_screen("the first frame", LONG, |s| s.contains("Overview"));
        w.wait_screen("the runtime's listing", LONG, |s| {
            s.contains("Runtime: connected")
        });
        pty.write(b"q");
        let status = tui.wait(LONG);
        let transcript = pty.transcript();
        assert_eq!(status.code(), Some(0), "{}", tail(&pty));
        assert!(transcript.contains("\u{1b}[?1049h"), "the TUI entered");
        assert!(transcript.contains("\u{1b}[?1049l"), "the TUI left");
        assert!(
            !transcript.contains("\"running\""),
            "no status envelope: {}",
            tail(&pty)
        );
        assert_eq!(modes(&pty.termios()), before, "the terminal is restored");
        assert_no_canary(&transcript);
    }

    /// ADR-0007 §12.30 item 5: without a terminal, or with `--json` or
    /// `--non-interactive` on one, a bare `heimdall` stays `status`: the runtime's
    /// summary (`running: true`, exit 0), the alternate screen never entered and no
    /// frame drawn.
    #[test]
    fn bare_heimdall_without_a_terminal_or_with_json_is_status() {
        let w = World::new();
        w.stub_ssh("exit 0");
        // No terminal: the human summary, and the envelope with --json.
        for args in [&[][..], &["--json"][..]] {
            let out = w.piped(args);
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            assert_no_canary(&stdout);
            assert_no_canary(&stderr);
            assert_eq!(out.status.code(), Some(0), "{args:?}: {stdout} {stderr}");
            assert!(!stdout.contains("\u{1b}[?1049h"), "{args:?}: {stdout}");
            assert!(stdout.contains("running"), "{args:?}: {stdout}");
            if !args.is_empty() {
                let env: Value = serde_json::from_str(stdout.trim()).unwrap();
                assert_eq!(env["code"], "OK", "{env}");
                assert_eq!(env["data"]["running"], true, "{env}");
            }
        }
        assert!(!w.screen_file().exists(), "no frame was drawn");
        // On a terminal with --json, or with --non-interactive: still status.
        for args in [&["--json"][..], &["--non-interactive"][..]] {
            let pty = Pty::open(24, 80);
            let status = w.bare(&pty, args).wait(LONG);
            std::thread::sleep(Duration::from_millis(150));
            let transcript = pty.transcript();
            assert_eq!(status.code(), Some(0), "{args:?}: {transcript}");
            assert!(
                !transcript.contains("\u{1b}[?1049h"),
                "{args:?}: the TUI was opened: {transcript}"
            );
            assert!(transcript.contains("running"), "{args:?}: {transcript}");
            if args == ["--json"] {
                let env: Value = transcript
                    .lines()
                    .rev()
                    .find_map(|l| serde_json::from_str(l.trim()).ok())
                    .unwrap_or_else(|| panic!("no envelope: {transcript}"));
                assert_eq!(env["data"]["running"], true, "{env}");
            }
            assert_no_canary(&transcript);
        }
        assert!(!w.screen_file().exists(), "no frame was drawn");
    }
}

/// ⟨M07 W7b; ADR-0007 §12.47 item 3 (D2)⟩ The A21 TUI cases on a Windows pseudoconsole
/// (ConPTY, `heimdall_testkit::console`): `heimdall tui` runs on the console itself, against
/// this test's in-process runtime over a `ScratchHome`, as the Unix [`pty`] cases do.
///
/// **The probe oracle.** On Windows the TUI's verified client is the pinned in-box
/// `%SystemRoot%\System32\OpenSSH\ssh.exe` (ADR-0004 E6), so no stub `ssh` on `PATH` can
/// record its runs. The scratch user configuration instead carries a `Match exec` that runs
/// the fixture hook (`hm-fixture-hook touch <log>`): any probe that evaluates the
/// configuration (the `evaluate` level, `ssh -G`, or any connection) runs it and appends a
/// line to the hook's log, while the passive static pass never executes it. The search case
/// also counts every connection to a loopback listener the aliases point at and every contact
/// with the decoy agent at `SSH_AUTH_SOCK`. The text checks read the frame the TUI drew
/// (`HEIMDALL_TEST_TUI_SCREEN`).
#[cfg(windows)]
mod console {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use heimdall_app::{Attendance, Caller, OpError, Operations};
    use heimdall_contract::catalog::{CatalogRequest, DestinationDefinitionSpec, DestinationSpec};
    use heimdall_contract::ids::{DestinationId, RequestId};
    use heimdall_contract::request::{InspectRequest, InspectSubject, InteractionMode};
    use heimdall_domain::principal::{CallerContext, ClientRole, PrincipalRef};
    use heimdall_localenv::env::{Env, Platform};
    use heimdall_localenv::paths::SshPaths;
    use heimdall_localenv::projection::ProjectionConfig;
    use heimdall_runtime::config::{Config, Paths};
    use heimdall_runtime::service::{ProjectionWiring, Service, ServiceOptions};
    use heimdall_testkit::assert_no_canary;
    use heimdall_testkit::console::{Terminal, TerminalCommand};
    use heimdall_testkit::home::{ScratchHome, ssh_config_quote};
    use heimdall_testkit::hook::{HookBinary, HookMode};
    use serde_json::Value;
    use tokio_util::sync::CancellationToken;

    use super::bin;
    use super::decisions::{Runtime, decision_pending, pending_declaration};

    const LONG: Duration = Duration::from_secs(60);

    /// This account as the runtime names a CLI client of it: its SID (Windows), or the
    /// scratch home's owner uid.
    fn owner_principal(home: &Path) -> PrincipalRef {
        #[cfg(windows)]
        {
            let _ = home;
            PrincipalRef::WindowsUser {
                sid: heimdall_ipc::windows::current_user_sid().unwrap(),
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            PrincipalRef::UnixUser {
                uid: std::fs::metadata(home).unwrap().uid(),
            }
        }
    }

    /// The scratch home, the hook, the in-process runtime and the TUI's environment.
    // ⟨W3 review fixes; PC job 65⟩ Fields drop in declaration order, so the scratch directory
    // comes last: every handle on its files (the store and what holds it) is dropped first. On
    // Windows an open file cannot be deleted, and the directory's drop swallows the error, which
    // leaves fixture directories in TEMP.
    struct World {
        hook: HookBinary,
        /// The hook's log: one line per run of the configuration's `Match exec`.
        log: PathBuf,
        ops: Operations,
        handle: tokio::runtime::Handle,
        token: CancellationToken,
        thread: Option<std::thread::JoinHandle<()>>,
        principal: PrincipalRef,
        n: AtomicU32,
        home: ScratchHome,
    }

    impl World {
        fn new() -> World {
            let home = ScratchHome::new();
            for d in [
                home.root.join("etc-ssh"),
                home.git_home.join("etc-ssh"),
                home.root.join("appdata"),
                home.root.join("localappdata"),
                home.root.join("programdata"),
            ] {
                std::fs::create_dir_all(d).unwrap();
            }
            let hook = HookBinary::locate().unwrap_or_else(|e| panic!("{e}"));
            let log = home.root.join("match-exec-runs.log");
            let principal = owner_principal(&home.root);
            let paths =
                SshPaths::with_test_override(home.git_home.clone(), home.root.join("etc-ssh"));
            let mut projection =
                ProjectionConfig::new(paths, Platform::current(), home.config_dir.clone());
            projection.env = Env::from_vars([
                ("HOME", home.git_home.display().to_string()),
                ("GIT_CONFIG_NOSYSTEM", "1".to_owned()),
            ]);
            let root = home.root.clone();
            let token = CancellationToken::new();
            let service_token = token.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            let thread = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let handle = rt.handle().clone();
                rt.block_on(async move {
                    let clock =
                        Arc::new(heimdall_runtime::platform::SystemClock::try_new().unwrap());
                    let mut o = ServiceOptions::with_clock(
                        clock,
                        heimdall_testkit::ScriptedTimeSync::new(
                            heimdall_domain::time::SyncStatus::Synchronized,
                        ),
                    );
                    o.projection = ProjectionWiring::Config(Box::new(projection));
                    o.existing_access = true;
                    let service = Service::start_with(
                        Paths::under(&root),
                        Config::default(),
                        o,
                        service_token,
                    )
                    .await
                    .unwrap();
                    let _ = tx.send((handle, service.operations().clone()));
                    let _ = service.run().await;
                });
            });
            let (handle, ops) = rx.recv().expect("the runtime started");
            World {
                home,
                hook,
                log,
                ops,
                handle,
                token,
                thread: Some(thread),
                principal,
                n: AtomicU32::new(0),
            }
        }

        fn attended(&self) -> Caller {
            Caller {
                context: CallerContext {
                    principal: self.principal.clone(),
                    role: ClientRole::Owner,
                    remote_client: None,
                },
                attendance: Attendance::Attended {
                    since: heimdall_contract::Timestamp::now(),
                },
                interaction: InteractionMode::Interactive,
            }
        }

        fn catalog(&self, req: CatalogRequest) -> Result<Value, OpError> {
            let caller = self.attended();
            let ops = self.ops.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            self.handle.spawn(async move {
                let _ = tx.send(ops.catalog(&caller, req).await.map(|c| c.data));
            });
            rx.recv().expect("the runtime task finished")
        }

        fn next_id(&self, what: &str) -> RequestId {
            let n = self.n.fetch_add(1, Ordering::SeqCst);
            RequestId::parse(&format!("r-{what}-{n}")).unwrap()
        }

        fn inspect(&self, subject: InspectSubject) -> Value {
            let caller = self.attended();
            let ops = self.ops.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            self.handle.spawn(async move {
                let req = InspectRequest {
                    subject,
                    preview: None,
                    cwd: None,
                    redact: false,
                    select: None,
                    page: None,
                    request_id: None,
                };
                let _ = tx.send(ops.inspect(&caller, req).await.map(|c| c.data));
            });
            rx.recv().expect("the runtime task finished").unwrap()
        }

        /// An observed catalog destination `alias`.
        fn observed(&self, alias: &str) {
            self.catalog(CatalogRequest::UpsertDestination {
                destination: DestinationSpec {
                    id: DestinationId::parse(&format!("dst-{alias}")).unwrap(),
                    alias: alias.to_owned(),
                    definition: DestinationDefinitionSpec::Observed,
                    label: None,
                },
                request_id: self.next_id("dest"),
            })
            .unwrap();
        }

        /// The `Match exec` line whose command is the hook's `touch <log>` (on Windows in
        /// the form `e2e`'s doctor cases run natively: short paths, the slash pipe form, `%`
        /// doubled, one quoted token).
        fn match_exec_line(&self) -> String {
            let mode = HookMode::Touch {
                path: self.log.clone(),
            };
            if cfg!(windows) {
                let command = self
                    .hook
                    .shell_command(&mode)
                    .replace(r"\\?\", "")
                    .replace(r"\\.\pipe\", "//./pipe/");
                format!(
                    "Match exec {}",
                    ssh_config_quote(&command.replace('%', "%%"))
                )
            } else {
                self.hook.match_exec_line(&mode)
            }
        }

        /// How many times the configuration's `Match exec` ran.
        fn hook_runs(&self) -> usize {
            std::fs::read_to_string(&self.log)
                .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count())
                .unwrap_or(0)
        }

        fn screen_file(&self) -> PathBuf {
            self.home.root.join("screen.txt")
        }

        fn screen(&self) -> String {
            std::fs::read_to_string(self.screen_file()).unwrap_or_default()
        }

        /// The TUI's environment: the scratch home as the profile and as the SSH home of the
        /// static pass, the frame file, the decoy agent, scratch Git configuration and key
        /// stores, and the system directories (the in-box OpenSSH first on `PATH`, as the
        /// native harness puts it).
        fn env(&self) -> Vec<(OsString, OsString)> {
            let g = &self.home.git_home;
            let root = &self.home.root;
            let mut env: Vec<(OsString, OsString)> = Vec::new();
            if cfg!(windows) {
                let system = PathBuf::from(
                    std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()),
                );
                let path = std::env::join_paths([
                    system.join("System32").join("OpenSSH"),
                    system.join("System32"),
                    system.clone(),
                ])
                .unwrap();
                env.push(("PATH".into(), path));
                env.push(("SystemRoot".into(), system.into_os_string()));
                env.push(("USERPROFILE".into(), g.clone().into_os_string()));
                env.push(("APPDATA".into(), root.join("appdata").into_os_string()));
                env.push((
                    "LOCALAPPDATA".into(),
                    root.join("localappdata").into_os_string(),
                ));
                // In-box OpenSSH exits 255 before logging when ProgramData is absent.
                env.push((
                    "ProgramData".into(),
                    root.join("programdata").into_os_string(),
                ));
                for k in ["SystemDrive", "windir", "ComSpec", "PATHEXT", "TEMP", "TMP"] {
                    if let Some(v) = std::env::var_os(k) {
                        env.push((k.into(), v));
                    }
                }
            } else {
                env.push(("PATH".into(), "/usr/bin:/bin".into()));
                env.push(("TERM".into(), "xterm-256color".into()));
            }
            env.extend([
                ("HOME".into(), g.clone().into_os_string()),
                ("HEIMDALL_HOME".into(), root.clone().into_os_string()),
                ("HEIMDALL_TEST_SSH_HOME".into(), g.clone().into_os_string()),
                (
                    "HEIMDALL_TEST_TUI_SCREEN".into(),
                    self.screen_file().into_os_string(),
                ),
                ("HEIMDALL_TEST_SECRET_STORE".into(), "scratch".into()),
                (
                    "HEIMDALL_TEST_MGMT_STORE".into(),
                    format!("fixture-file:{}", root.join("fixture-mgmt-store").display()).into(),
                ),
                (
                    "HEIMDALL_TEST_IROH_KEY_STORE".into(),
                    root.join("fixture-iroh-store").into_os_string(),
                ),
                ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
                (
                    "GIT_CONFIG_GLOBAL".into(),
                    g.join(".gitconfig").into_os_string(),
                ),
                (
                    "SSH_AUTH_SOCK".into(),
                    self.home.decoy_agent().endpoint().locator(),
                ),
            ]);
            env
        }

        /// `heimdall tui` on a new 120×40 pseudoconsole; returns once the runtime's listing
        /// and the finished static pass are on the screen.
        fn tui(&self) -> Terminal {
            self.tui_with(120, 40, &[])
        }

        /// [`World::tui`] on a `cols`×`rows` pseudoconsole, with `extra` added to the
        /// environment. The tab titles shorten on a narrow screen ("1 Over"), so the first
        /// frame is recognised by their common start.
        fn tui_with(&self, cols: u16, rows: u16, extra: &[(&str, &str)]) -> Terminal {
            let mut cmd = TerminalCommand::new(bin())
                .arg("tui")
                .current_dir(&self.home.root)
                .size(cols, rows);
            for (k, v) in self.env() {
                cmd = cmd.env(k, v);
            }
            for (k, v) in extra {
                cmd = cmd.env(k, v);
            }
            let mut t = cmd
                .spawn()
                .unwrap_or_else(|e| panic!("the pseudoconsole did not start: {e}"));
            self.wait_screen(&mut t, "the first frame", |s| s.contains("1 Over"));
            self.wait_screen(&mut t, "the runtime's listing", |s| {
                s.contains("Runtime: connected")
            });
            self.wait_screen(&mut t, "the static pass", |s| {
                s.contains("Static pass:") && !s.contains("Static pass: running")
            });
            t
        }

        /// Wait until the frame satisfies `cond`; panics with the last frame and the
        /// console's text when the TUI ends first or the time runs out.
        fn wait_screen(&self, t: &mut Terminal, what: &str, cond: impl Fn(&str) -> bool) {
            let deadline = Instant::now() + LONG;
            loop {
                let screen = self.screen();
                if cond(&screen) {
                    return;
                }
                assert!(
                    t.try_wait().is_none(),
                    "the TUI exited ({:?}) waiting for {what}; the last frame:\n{screen}\nconsole: {}",
                    t.try_wait(),
                    t.text()
                );
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for {what}; the last frame:\n{screen}\nconsole: {}",
                    t.text()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            self.token.cancel();
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    impl Runtime for World {
        fn catalog(&self, req: CatalogRequest) -> Result<Value, OpError> {
            World::catalog(self, req)
        }
        fn inspect(&self, subject: InspectSubject) -> Value {
            World::inspect(self, subject)
        }
        fn next_id(&self, what: &str) -> RequestId {
            World::next_id(self, what)
        }
        fn agent_locator(&self) -> String {
            self.home
                .decoy_agent()
                .endpoint()
                .locator()
                .to_string_lossy()
                .into_owned()
        }
    }

    /// Type `bytes` at the console.
    fn send(t: &mut Terminal, bytes: &[u8]) {
        t.send(bytes).unwrap();
    }

    /// The screen's text with box borders removed and wrapped lines joined.
    fn flat(screen: &str) -> String {
        screen
            .replace(['│', '┌', '┐', '└', '┘', '─'], " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// `pty::search_never_probes` (m02-plan U10; FakeAgent and listener counts 0) on a
    /// Windows pseudoconsole: with the decoy counting agent at `SSH_AUTH_SOCK`, the aliases
    /// pointing at a counting loopback listener, and a `Match exec` canary in the scratch
    /// configuration, the TUI's whole session (its passive static pass included) and every
    /// search keystroke contact neither the listener nor the agent, and run no configuration
    /// command (the hook's log stays empty, so no probe evaluated the configuration).
    #[test]
    fn search_never_probes() {
        let w = World::new();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let counter = {
            let accepted = Arc::clone(&accepted);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok(_) => {
                            accepted.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(10)),
                    }
                }
            })
        };
        let agent = w.home.decoy_agent().endpoint().locator();
        w.home
            .write_user_config(&format!(
                "Host alpha beta\n  HostName 127.0.0.1\n  Port {port}\n  IdentityAgent {}\n{}\n",
                ssh_config_quote(&agent.to_string_lossy()),
                w.match_exec_line()
            ))
            .unwrap();
        w.observed("alpha");
        w.observed("beta");
        let mut t = w.tui();
        send(&mut t, b"2");
        w.wait_screen(&mut t, "the destinations", |s| {
            s.contains("alpha") && s.contains("beta")
        });
        send(&mut t, b"/");
        for (typed, shown) in [
            ("alp", "(1 of 2)"),
            ("\x7f\x7f\x7f", "(2 of 2)"),
            ("bet", "(1 of 2)"),
            ("zz", "(0 of 2)"),
        ] {
            send(&mut t, typed.as_bytes());
            w.wait_screen(&mut t, shown, |s| s.contains(shown));
        }
        send(&mut t, b"\x1b");
        w.wait_screen(&mut t, "the search cleared", |s| s.contains("2 total"));
        std::thread::sleep(Duration::from_millis(500));
        send(&mut t, b"q");
        let code = t.wait(LONG);
        stop.store(true, Ordering::SeqCst);
        counter.join().unwrap();
        let text = t.text();
        assert_eq!(code, Some(0), "{text}");
        assert_eq!(w.home.decoy_agent().contact_count(), 0, "agent contacted");
        assert_eq!(w.home.decoy_agent().connections(), 0, "agent connected to");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "the listener was contacted"
        );
        assert_eq!(
            w.hook_runs(),
            0,
            "a probe evaluated the configuration (its Match exec ran)"
        );
        assert_no_canary(&text);
    }

    const PAGE_DOWN: &[u8] = b"\x1b[6~";

    /// Show the pending decision (Activity, `4`) and open its modal: its first page.
    fn open_decision(w: &World, t: &mut Terminal) {
        send(t, b"4");
        w.wait_screen(t, "the decision", |s| s.contains("[!!] dec_"));
        send(t, b"\r");
        w.wait_screen(t, "the modal", |s| {
            s.contains("[y/N]") && s.contains("more rows below")
        });
    }

    /// One PgDn, then wait for its frame.
    fn page_down(w: &World, t: &mut Terminal) {
        let before = w.screen();
        send(t, PAGE_DOWN);
        w.wait_screen(t, "the next page", |s| s != before);
    }

    /// ⟨TUI-01, ruling 26 N1⟩ `pty::decision_yes_pending_when_its_last_page_is_flushed_is_refused`
    /// on a Windows pseudoconsole, where the console reader returns one key per read without
    /// a test hook. At 40×12 the `DeclareInteraction` decision takes several pages. A first
    /// TUI counts them. A second TUI (a fresh reading) pages to one short of the end, and then
    /// PgDn and `yes\r` are written in one send. The decision must stay pending, with the
    /// refusal in its open prompt; a `yes` typed after that frame completes it.
    ///
    /// **Why a key release sits in the queue.** The pseudoconsole turns each written key into
    /// a key-down and a key-up input record, in order, so the console input holds: PgDn down,
    /// PgDn up, `y` down, `y` up, … Enter up. The TUI reads PgDn down, acts and flushes the
    /// last page: an invalidating flush (new rows of the prompt). The drain after it then
    /// reads PgDn up first. Before the reader fix, `term::Reader::next` returned `Idle` for any
    /// event that is not a key press or a resize, so that release ended the drain at once with
    /// nothing read; `yes\r` was then read as typed on the last page and the decision
    /// completed. Reverting the fix fails this test at its "TUI-01 R1" assertion. With the
    /// fix, `Idle` means nothing is readable: the drain skips the release, takes `yes\r` as a
    /// stale batch, and every guarded key in it refuses.
    ///
    /// **Determinism.** The pseudoconsole injects the records of written bytes on its own
    /// thread, so nothing guarantees `yes\r` is queued by the time the last page is flushed;
    /// if it were not, it would be read after the frame and accepted whatever the reader did.
    /// The second TUI therefore runs with `HEIMDALL_TEST_TUI_DRAIN_AWAIT=<keys>:9` (debug
    /// builds, Windows only): once it has taken `<keys>` keys (`4`, Enter, the PgDns, the last
    /// one included), the drain after the next invalidating flush first waits, once, until the
    /// console input holds 9 records (PgDn up and `yes\r`'s 8), and panics after 10 s
    /// otherwise. The earlier pages' drains, where only a PgDn up is queued, do not wait, and
    /// neither does the drain after the refusal's own redraw (ruling 30: that redraw is
    /// invalidating too, and the first wait's drain already read the records).
    #[test]
    fn decision_yes_queued_behind_a_page_down_release_is_refused() {
        let w = World::new();
        let (decision, _identity) = pending_declaration(&w);
        let pending = |w: &World| decision_pending(w, &decision);
        let at_end = |s: &str| s.contains("end of the content");
        // The PgDn presses from the first page to the end.
        let mut t = w.tui_with(40, 12, &[]);
        open_decision(&w, &mut t);
        let mut pages: u64 = 0;
        while !at_end(&w.screen()) {
            assert!(pages < 40, "never reached the end: {}", w.screen());
            page_down(&w, &mut t);
            pages += 1;
        }
        assert!(pages >= 1, "the decision takes more than one page");
        send(&mut t, b"\x1b");
        w.wait_screen(&mut t, "the modal closed", |s| !s.contains("[y/N]"));
        std::thread::sleep(Duration::from_millis(300));
        send(&mut t, b"q");
        let code = t.wait(LONG);
        let text = t.text();
        assert_eq!(code, Some(0), "{text}");
        assert_no_canary(&text);
        assert!(pending(&w), "reading sends nothing");
        // A second TUI, so its frames are the only ones in the screen file.
        std::fs::remove_file(w.screen_file()).unwrap();
        // `4`, Enter, then `pages` PgDns: the last one is the hold's key.
        let hold = format!("{}:9", pages + 2);
        let mut t = w.tui_with(40, 12, &[("HEIMDALL_TEST_TUI_DRAIN_AWAIT", &hold)]);
        open_decision(&w, &mut t);
        for _ in 1..pages {
            page_down(&w, &mut t);
        }
        assert!(
            !at_end(&w.screen()),
            "one page short of the end: {}",
            w.screen()
        );
        let mut batch = PAGE_DOWN.to_vec();
        batch.extend_from_slice(b"yes\r");
        send(&mut t, &batch);
        w.wait_screen(&mut t, "the refusal", |s| {
            s.contains("yes refused") || !pending(&w)
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            pending(&w),
            "TUI-01 R1: a yes queued behind the PgDn release completed decision {decision}"
        );
        let refused = w.screen();
        assert!(
            refused.contains("[y/N]") && refused.contains("it was not on screen"),
            "the refusal shows in the open decision prompt: {refused}"
        );
        assert!(
            flat(&refused).contains("could imitate it"),
            "the last page is on the screen: {refused}"
        );
        send(&mut t, b"yes\r");
        let deadline = Instant::now() + LONG;
        while pending(&w) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for the decision to complete; the last frame:\n{}",
                w.screen()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        send(&mut t, b"q");
        let code = t.wait(LONG);
        let text = t.text();
        assert_eq!(code, Some(0), "{text}");
        assert_no_canary(&text);
    }

    /// `pty::config_commands_authorization_requires_typed_yes` (m02-plan U10 ⟨r2⟩/⟨r3⟩) on a
    /// Windows pseudoconsole: the `evaluate` level shows the authorization text with the
    /// `Match exec` line the static pass found (`~/.ssh/config:3`); a typed `no` and a bare
    /// Enter run nothing (the hook's log stays empty); a typed `yes` runs the evaluation
    /// with the pinned in-box client, which reads the scratch configuration (its `Match
    /// exec` runs, so the log gains a line); the result labels the command list as found
    /// before the run and names `allow_config_commands`.
    #[test]
    fn config_commands_authorization_requires_typed_yes() {
        let w = World::new();
        w.home
            .write_user_config(&format!(
                "Host alpha\n  HostName 127.0.0.1\n{}\n",
                w.match_exec_line()
            ))
            .unwrap();
        w.observed("alpha");
        let mut t = w.tui();
        send(&mut t, b"2");
        w.wait_screen(&mut t, "alpha", |s| s.contains("alpha"));
        for refusal in ["no", ""] {
            send(&mut t, b"p");
            w.wait_screen(&mut t, "the probe menu", |s| s.contains("evaluate"));
            send(&mut t, b"\x1b[B\r");
            w.wait_screen(&mut t, "the authorization", |s| {
                flat(s)
                    .contains("runs your configuration's commands with whatever effects they have")
                    && s.contains("~/.ssh/config:3")
                    && s.contains("[y/N]")
            });
            send(&mut t, refusal.as_bytes());
            send(&mut t, b"\r");
            w.wait_screen(&mut t, "the decline", |s| {
                s.contains("config_commands_not_authorized")
            });
            std::thread::sleep(Duration::from_millis(500));
            assert_eq!(w.hook_runs(), 0, "{refusal:?}: nothing ran");
        }
        send(&mut t, b"p");
        w.wait_screen(&mut t, "the probe menu", |s| s.contains("evaluate"));
        send(&mut t, b"\x1b[B\r");
        w.wait_screen(&mut t, "the authorization", |s| s.contains("[y/N]"));
        send(&mut t, b"yes\r");
        w.wait_screen(&mut t, "the probe result", |s| {
            flat(s).contains(
                "configuration commands found before the run; the run may have executed others",
            )
        });
        let screen = flat(&w.screen());
        assert!(screen.contains("allow_config_commands"), "{screen}");
        assert!(screen.contains("~/.ssh/config:3"), "{screen}");
        let deadline = Instant::now() + LONG;
        while w.hook_runs() == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            w.hook_runs() >= 1,
            "the authorized evaluation read the scratch configuration and ran its Match exec"
        );
        // A lone Escape is decided by a pause (Escape then a key is Alt-key).
        send(&mut t, b"\x1b");
        w.wait_screen(&mut t, "the result closed", |s| !s.contains("probe: alpha"));
        std::thread::sleep(Duration::from_millis(300));
        send(&mut t, b"q");
        let code = t.wait(LONG);
        let text = t.text();
        assert_eq!(code, Some(0), "{text}");
        assert_no_canary(&text);
    }
}
