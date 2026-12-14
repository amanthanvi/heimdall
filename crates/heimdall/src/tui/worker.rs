//! The TUI's worker thread (m02-plan U10; overview §3): IPC with the runtime on a
//! current-thread tokio runtime, and the local doctor work on its blocking pool.
//!
//! The main thread owns the terminal and never waits on the runtime: it sends
//! [`Command`]s and receives [`Event`]s. The worker:
//! * connects to the control endpoint as an **interactive** client and never starts
//!   the runtime unless the owner asks ([`Command::StartRuntime`]);
//! * reads the listings with `inspect` (read-only; spec §10.2);
//! * runs the passive doctor (the `static` level: configuration and `.pub` files,
//!   agent sockets by `stat`, local queries that read no SSH configuration) only at
//!   start, on an explicit refresh, after an action, or when its catalog inputs
//!   change. A search or an unchanged poll never starts a check.
//! * runs an explicit probe level only on its labelled action, with the owner's typed
//!   authorization for a real-tree level ([`Command::Probe`]);
//! * sends `Attend` before `Decide` and before a held repair, and only for them
//!   (ADR-0006 §3.1, §13.6 item 7);
//! * on Unix, forwards SIGHUP, SIGTERM and SIGINT (and SIGWINCH as a resize) to the main
//!   loop, which restores the terminal before it exits. Its handlers stay registered
//!   for the life of the process (tokio never unregisters one), which the connect
//!   handoff relies on anyway (ADR-0007 §8).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;

use heimdall_contract::doctor::{DoctorReport, Finding, FindingSeverity};
use heimdall_contract::envelope::{Envelope, NextAction, ResourceRef};
use heimdall_contract::event::{Cursor, EventFilter};
use heimdall_contract::ids::{DecisionId, OperationId, RequestId};
use heimdall_contract::provider::{InteractionKind, ProbeLevel};
use heimdall_contract::request::{
    CancelRequest, DecideRequest, InspectRequest, InspectSubject, InteractionMode, ObserveRequest,
    Request, Verdict,
};
use heimdall_contract::setup::{
    ConflictKind, PlanDigest, PreviewIntent, RepairResolution, SetupPlan, SetupRequest,
};
use heimdall_contract::trust::WorkContext;
use heimdall_contract::{Code, Timestamp};
use heimdall_localenv::clients::{ClientKind, ClientsConfig, resolve_clients};
use heimdall_localenv::doctor::{CatalogAlias, CatalogIdentity, DoctorRequest, LocalContext};
use heimdall_localenv::env::{Env, Platform};
use heimdall_localenv::local_query::LocalQueries;
use heimdall_localenv::paths::SshPaths;
use serde_json::Value;

use super::data::{
    Catalog, Doctor, EventLine, ListingFailure, MAX_EVENTS, Operation, OperationDetail, Runtime,
};
use super::model::{Command, HeldRepair, Origin, Outcome, RepairPlan, Update};
use crate::client::{Client, Ctx, connect_as};

/// What the worker needs from the invocation.
#[derive(Debug, Clone)]
pub(crate) struct WorkerConfig {
    /// The CLI context (home, flags).
    pub ctx: Ctx,
    /// The SSH locations of the static pass; `None` when the account home cannot be
    /// resolved (the overview then needs attention: nothing was read).
    pub ssh_paths: Option<SshPaths>,
    /// This process's environment snapshot.
    pub env: Env,
    /// Heimdall's configuration directory (P and the key files live there).
    pub config_dir: Option<PathBuf>,
    /// Test configuration only: the isolation arguments a probe's client gets.
    pub isolation: Option<Vec<OsString>>,
}

impl WorkerConfig {
    fn local_context(&self, catalog: &Catalog) -> Option<LocalContext> {
        let paths = self.ssh_paths.clone()?;
        let mut local = LocalContext::new(
            paths,
            self.env.clone(),
            Platform::current(),
            ClientsConfig::default(),
            Default::default(),
        );
        local.managed_file = self.config_dir.as_ref().map(|c| c.join("ssh_config"));
        local.client_isolation = self.isolation.clone();
        local.catalog = catalog_aliases(catalog, self.config_dir.as_deref());
        Some(local)
    }
}

/// One message to the main loop.
#[derive(Debug)]
pub(crate) enum Event {
    /// A model update.
    Update(Box<Update>),
    /// A termination signal (Unix): SIGHUP, SIGTERM or SIGINT.
    #[cfg_attr(windows, allow(dead_code))]
    Signal(i32),
    /// The terminal was resized (Unix SIGWINCH).
    #[cfg_attr(windows, allow(dead_code))]
    Resize,
}

/// Queue the complete event before waking the input loop. On Unix a
/// nonblocking, unnamed socket pair makes the channel pollable alongside
/// stdin. A full socket is already readable. The channel owns the events,
/// so a missed wake costs at most one input timeout and loses no data.
#[derive(Clone)]
struct EventSender {
    queue: std::sync::mpsc::Sender<Event>,
    #[cfg(unix)]
    wake: Arc<std::os::unix::net::UnixDatagram>,
}

impl EventSender {
    fn send(&self, event: Event) -> Result<(), std::sync::mpsc::SendError<Event>> {
        self.queue.send(event)?;
        #[cfg(unix)]
        let _ = self.wake.send(&[1]);
        Ok(())
    }
}

/// The handle the main loop keeps.
pub(crate) struct Worker {
    commands: tokio::sync::mpsc::Sender<Command>,
    /// Events from the worker.
    pub events: std::sync::mpsc::Receiver<Event>,
    /// The readable end of the event signal, never the events themselves.
    #[cfg(unix)]
    pub wake: std::os::unix::net::UnixDatagram,
    /// ⟨M07; review M07-W2-R01⟩ How many terminal resizes have been seen: bumped by the
    /// worker for every SIGWINCH (Unix) **before** it forwards [`Event::Resize`], and by
    /// the main loop for a console resize event (Windows). The main loop records it just
    /// before each draw; a key batch that finds another value acts on a screen that
    /// changed since that frame, whatever size the terminal has now.
    resizes: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// ⟨M07⟩ [`Worker::settle`]'s channel.
    settle: tokio::sync::mpsc::Sender<std::sync::mpsc::SyncSender<()>>,
}

/// Bound of the command queue (overview §4: every queue is bounded).
const COMMAND_QUEUE: usize = 64;

impl Worker {
    /// Queue a command; `false` when the queue is full or the worker is gone.
    pub(crate) fn send(&self, command: Command) -> bool {
        self.commands.try_send(command).is_ok()
    }

    /// ⟨M07; review M07-W2-R01⟩ The resize generation now.
    #[must_use]
    pub(crate) fn resize_generation(&self) -> u64 {
        self.resizes.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// ⟨M07⟩ Count a resize the main loop saw itself (the Windows console event).
    pub(crate) fn note_resize(&self) {
        self.resizes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// ⟨M07; review M07-W2-R01⟩ Give the worker's runtime one bounded turn, so a SIGWINCH
    /// already delivered to the process is counted before the main loop reads
    /// [`Self::resize_generation`]: the signal reaches the generation through a task of
    /// the worker's runtime, which may not have run yet when keys wake the main loop.
    /// The settle task answers after yielding to the other tasks. `false` when the worker
    /// did not answer within `bound` (it is gone or its thread is not scheduled): the
    /// caller then cannot rule a resize out.
    pub(crate) fn settle(&self, bound: std::time::Duration) -> bool {
        let (ack, done) = std::sync::mpsc::sync_channel(1);
        self.settle.try_send(ack).is_ok() && done.recv_timeout(bound).is_ok()
    }
}

#[cfg(unix)]
fn wake_pair() -> std::io::Result<(
    std::os::unix::net::UnixDatagram,
    std::os::unix::net::UnixDatagram,
)> {
    let (writer, reader) = std::os::unix::net::UnixDatagram::pair()?;
    writer.set_nonblocking(true)?;
    reader.set_nonblocking(true)?;
    Ok((writer, reader))
}

/// Start the worker thread.
///
/// # Errors
/// The thread cannot be spawned.
pub(crate) fn spawn(config: WorkerConfig) -> std::io::Result<Worker> {
    let (commands, rx) = tokio::sync::mpsc::channel(COMMAND_QUEUE);
    let (queue, events) = std::sync::mpsc::channel();
    #[cfg(unix)]
    let (writer, wake) = wake_pair()?;
    let tx = EventSender {
        queue,
        #[cfg(unix)]
        wake: Arc::new(writer),
    };
    let resizes = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (settle, settle_rx) = tokio::sync::mpsc::channel(4);
    let counted = resizes.clone();
    std::thread::Builder::new()
        .name("heimdall-tui-ipc".into())
        // ⟨M07 W10, job 77⟩ Control-session work: the command thread's stack, not the 2 MiB
        // default.
        .stack_size(crate::MAIN_STACK_BYTES)
        .spawn(move || run(config, rx, tx, counted, settle_rx))?;
    Ok(Worker {
        commands,
        events,
        #[cfg(unix)]
        wake,
        resizes,
        settle,
    })
}

fn run(
    config: WorkerConfig,
    mut rx: tokio::sync::mpsc::Receiver<Command>,
    tx: EventSender,
    resizes: std::sync::Arc<std::sync::atomic::AtomicU64>,
    mut settle: tokio::sync::mpsc::Receiver<std::sync::mpsc::SyncSender<()>>,
) {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        let _ = tx.send(Event::Update(Box::new(Update::Runtime(Runtime::Failed(
            "the TUI's IPC worker could not start".to_owned(),
        )))));
        return;
    };
    rt.block_on(async move {
        #[cfg(unix)]
        forward_signals(&tx, &resizes);
        #[cfg(not(unix))]
        let _ = &resizes;
        // ⟨M07; review M07-W2-R01⟩ The settle task: a task of its own, so it answers while
        // a command is being handled; it yields first, so the signal tasks that are ready
        // run (and count their resize) before the answer.
        tokio::spawn(async move {
            while let Some(ack) = settle.recv().await {
                for _ in 0..3 {
                    tokio::task::yield_now().await;
                }
                let _ = ack.send(());
            }
        });
        let mut state = State::new(config, tx);
        loop {
            let first = tokio::select! {
                Some(result) = state.checks.join_next(), if !state.checks.is_empty() => {
                    state.finish_doctor(result);
                    continue;
                }
                command = rx.recv() => match command {
                    Some(first) => first,
                    None => break,
                }
            };
            let mut batch = vec![first];
            while let Ok(more) = rx.try_recv() {
                batch.push(more);
            }
            for command in coalesce(batch) {
                state.handle(command).await;
            }
        }
    });
    rt.shutdown_background();
}

/// Merge repeated refreshes (one, re-running the doctor if any asked) and repeated
/// reads of the same operation; keep everything else in order.
fn coalesce(batch: Vec<Command>) -> Vec<Command> {
    let mut out: Vec<Command> = Vec::new();
    for c in batch {
        match &c {
            Command::Refresh { doctor } => {
                if let Some(Command::Refresh { doctor: d }) = out
                    .iter_mut()
                    .find(|o| matches!(o, Command::Refresh { .. }))
                {
                    *d |= *doctor;
                    continue;
                }
            }
            Command::Operation { id }
                if out
                    .iter()
                    .any(|o| matches!(o, Command::Operation { id: other } if other == id)) =>
            {
                continue;
            }
            _ => {}
        }
        out.push(c);
    }
    out
}

#[cfg(unix)]
fn forward_signals(tx: &EventSender, resizes: &std::sync::Arc<std::sync::atomic::AtomicU64>) {
    use tokio::signal::unix::{SignalKind, signal};
    for (kind, number) in [
        (SignalKind::hangup(), 1),
        (SignalKind::terminate(), 15),
        (SignalKind::interrupt(), 2),
        (SignalKind::window_change(), 28),
    ] {
        let Ok(mut stream) = signal(kind) else {
            continue;
        };
        let tx = tx.clone();
        let resizes = resizes.clone();
        tokio::spawn(async move {
            while stream.recv().await.is_some() {
                let event = if number == 28 {
                    // Counted before it is forwarded (review M07-W2-R01).
                    resizes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Event::Resize
                } else {
                    Event::Signal(number)
                };
                if tx.send(event).is_err() {
                    break;
                }
            }
        });
    }
}

/// The events read so far for the open operation.
struct OpEvents {
    id: String,
    cursor: Option<Cursor>,
    events: Vec<EventLine>,
}

struct State {
    config: WorkerConfig,
    tx: EventSender,
    client: Option<Client>,
    allow_start: bool,
    runtime: Option<Runtime>,
    catalog: Arc<Catalog>,
    /// ⟨M07⟩ Per [`REFRESH_SUBJECTS`] entry, the data of its last good read and when it
    /// was read; a failed read keeps it (Q4: a failed listing is never shown as empty).
    last_good: Vec<(Value, Option<Timestamp>)>,
    /// ⟨M07⟩ The same for `inspect policies` and `inspect workspace` ([`M05_SUBJECTS`]).
    m05_good: [(Value, Option<Timestamp>); 2],
    /// ⟨M07⟩ The subjects whose last read failed (into [`Catalog::failures`]).
    failures: BTreeMap<String, ListingFailure>,
    /// At most one passive check runs at a time. While it runs, a new
    /// request replaces any pending request with the latest catalog.
    checks: tokio::task::JoinSet<Doctor>,
    doctor_due: bool,
    op: Option<OpEvents>,
    /// ⟨M05⟩ The working directory the workspace status is read for (a same-user claim,
    /// ADR-0011 R2; `inspect` is read-only).
    cwd: Option<String>,
    /// ⟨M05⟩ The runtime answered an M05 `inspect` as unsupported on this connection: it does
    /// not offer `trusted-work/1`, so it is not asked again until the next connection.
    m05_unavailable: bool,
    /// ⟨M08 U2b-2; ADR-0014 §3.6 step 3⟩ The restore epoch each request ID this TUI minted was
    /// first sent with, kept with it for a resend ([`Command::Resend`]): the pair travels
    /// together, across reconnections. One entry per request the owner started here.
    kept_epochs: BTreeMap<RequestId, heimdall_contract::lifecycle::RestoreEpoch>,
}

/// What one refresh reads, in order: only `inspect` subjects (read-only, passive;
/// spec §10.2). ⟨M03⟩ U12 adds the enrollments, the owned connections and the
/// capabilities. ⟨M07⟩ U1 adds the environments (the Environments view, the overview's own
/// environment). Never `issuer`: the TUI's listings never reach the issuer, and nothing
/// here reaches a remote host.
pub(crate) const REFRESH_SUBJECTS: [InspectSubject; 10] = [
    InspectSubject::Destinations,
    InspectSubject::Profiles,
    InspectSubject::Identities,
    InspectSubject::Operations,
    InspectSubject::Decisions,
    InspectSubject::Projections,
    InspectSubject::Enrollments,
    InspectSubject::Connections,
    InspectSubject::Capabilities,
    InspectSubject::Environments,
];

/// ⟨PC4b⟩ The listings a refresh keeps reading whole although they are lists: what the TUI
/// shows of them rides only on the whole read, which no page carries. `projections`: the
/// projection `record` (its generation); its resources are not shown. (`policies`, read with
/// the workspace in [`State::read_m05`], keeps its whole read for `default_profiles`.)
pub(crate) const WHOLE_READ_SUBJECTS: [InspectSubject; 1] = [InspectSubject::Projections];

/// ⟨PC4b⟩ Whether a refresh reads `subject` by traversal: every list subject but
/// [`WHOLE_READ_SUBJECTS`].
fn traversed(subject: InspectSubject) -> bool {
    !WHOLE_READ_SUBJECTS.contains(&subject)
        && !matches!(
            subject,
            InspectSubject::Capabilities
                | InspectSubject::Issuer
                | InspectSubject::Workspace
                | InspectSubject::Export
                | InspectSubject::Request
        )
}

fn inspect(subject: InspectSubject) -> Request {
    Request::Inspect(InspectRequest {
        subject,
        preview: None,
        cwd: None,
        redact: false,
        select: None,
        page: None,
        request_id: None,
    })
}

/// ⟨M07⟩ The wire name of `subject` (`destinations`, ...).
fn subject_name(subject: InspectSubject) -> String {
    serde_json::to_value(subject)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{subject:?}"))
}

/// ⟨M07⟩ Fold one listing's answer in (Q4): a good answer replaces the subject's data
/// and clears its failure; a failed one keeps the last good data (now stale) and records
/// the failure, keeping its first time while the code and message repeat.
fn record_answer(
    last_good: &mut (Value, Option<Timestamp>),
    failures: &mut BTreeMap<String, ListingFailure>,
    subject: String,
    answer: Result<Value, (String, String)>,
    now: Timestamp,
) {
    match answer {
        Ok(data) => {
            *last_good = (data, Some(now));
            failures.remove(&subject);
        }
        Err((code, message)) => {
            let message = super::data::clean(&message);
            let since = failures
                .get(&subject)
                .filter(|f| f.code == code && f.message == message)
                .map_or(now, |f| f.since);
            failures.insert(
                subject,
                ListingFailure {
                    code,
                    message,
                    since,
                    stale_from: last_good.1,
                },
            );
        }
    }
}

/// ⟨M07⟩ The two trusted-work listings' names in the failure cache, in [`State::m05_good`]
/// order.
const M05_SUBJECTS: [&str; 2] = [
    super::data::subject::POLICIES,
    super::data::subject::WORKSPACE,
];

/// ⟨M07⟩ One listing's answer in a refresh round, for [`record_answer`] (M07-W0-R03). A
/// good answer is its data (its warnings are collected). A failed one is its code and
/// message. A transport failure (`SERVICE_UNAVAILABLE`, which drops the session, or a
/// request that could not be sent) is also kept in `lost`: the round asks nothing more,
/// and every listing it did not read fails the same way.
fn round_answer(
    lost: &mut Option<(String, String)>,
    env: Option<Envelope<Value>>,
    warnings: &mut Vec<heimdall_contract::envelope::Warning>,
) -> Result<Value, (String, String)> {
    match env {
        Some(env) if env.code.is_success() => {
            warnings.extend(env.warnings);
            Ok(env.data)
        }
        Some(env) => {
            let failure = (env.code.to_string(), message_of(&env));
            if env.code == Code::ServiceUnavailable {
                *lost = Some(failure.clone());
            }
            Err(failure)
        }
        None => {
            let failure = (
                Code::ServiceUnavailable.to_string(),
                "the runtime is not connected".to_owned(),
            );
            *lost = Some(failure.clone());
            Err(failure)
        }
    }
}

fn message_of(env: &Envelope<Value>) -> String {
    env.data
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .map_or_else(|| env.code.to_string(), super::data::clean)
}

fn outcome(env: &Envelope<Value>) -> Outcome {
    Outcome {
        ok: env.code.is_success(),
        code: env.code.to_string(),
        message: message_of(env),
        decision_ref: env
            .next
            .as_ref()
            .and_then(|n: &NextAction| n.decision_ref.clone()),
    }
}

/// The catalog as the doctor reads it: each destination's alias and definition, and
/// the adopted identity a managed one renders (an observed alias is evaluated with a
/// placeholder identity, so every entry of its own selection is reported).
fn catalog_aliases(catalog: &Catalog, config_dir: Option<&std::path::Path>) -> Vec<CatalogAlias> {
    use heimdall_contract::doctor::AliasDefinition;
    let mut by_id = HashMap::with_capacity(catalog.identities.len());
    for identity in &catalog.identities {
        by_id.entry(identity.id.as_str()).or_insert(identity);
    }
    catalog
        .destinations
        .iter()
        .map(|d| {
            let identity = if d.is_managed() {
                d.identity_id
                    .as_deref()
                    .and_then(|id| by_id.get(id))
                    .map(|i| CatalogIdentity {
                        public_key_path: config_dir.map_or_else(PathBuf::new, |c| {
                            c.join(heimdall_localenv::materialize::key_file_path(
                                &i.fingerprint,
                            ))
                        }),
                        fingerprint: Some(i.fingerprint.clone()),
                        interaction: serde_json::from_value::<InteractionKind>(Value::String(
                            i.interaction.clone(),
                        ))
                        .unwrap_or(InteractionKind::Unknown),
                        endpoint: i.endpoint.as_deref().and_then(|e| {
                            heimdall_localenv::agents::locator_for(e, Platform::current())
                        }),
                    })
            } else {
                Some(CatalogIdentity {
                    public_key_path: PathBuf::new(),
                    fingerprint: None,
                    interaction: InteractionKind::Unknown,
                    endpoint: None,
                })
            };
            CatalogAlias {
                alias: d.alias.clone(),
                definition: if d.is_managed() {
                    AliasDefinition::Managed
                } else {
                    AliasDefinition::Observed
                },
                identity,
            }
        })
        .collect()
}

/// The report when the static pass cannot run at all: one problem, so the overview
/// needs attention instead of reading as Ready over nothing (fail closed).
fn unavailable_report(message: &str) -> DoctorReport {
    DoctorReport {
        levels_performed: BTreeSet::new(),
        levels_declined: BTreeSet::new(),
        clients: Vec::new(),
        config_files: Vec::new(),
        aliases: Vec::new(),
        providers: Vec::new(),
        projection: None,
        git: None,
        findings: vec![Finding {
            code: "static_pass_unavailable".to_owned(),
            severity: FindingSeverity::Problem,
            subject: ResourceRef {
                kind: "configuration".to_owned(),
                id: None,
            },
            level: ProbeLevel::Static,
            provenance: None,
            message: message.to_owned(),
            next: NextAction::for_code(Code::UsageError),
            reason: None,
        }],
        probes: Vec::new(),
    }
}

impl State {
    fn new(config: WorkerConfig, tx: EventSender) -> Self {
        Self {
            config,
            tx,
            client: None,
            allow_start: false,
            runtime: None,
            catalog: Arc::default(),
            last_good: vec![(Value::Null, None); REFRESH_SUBJECTS.len()],
            m05_good: [(Value::Null, None), (Value::Null, None)],
            failures: BTreeMap::new(),
            checks: tokio::task::JoinSet::new(),
            doctor_due: true,
            op: None,
            cwd: std::env::current_dir()
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
                .filter(|c| WorkContext { cwd: c.clone() }.validate().is_ok()),
            m05_unavailable: false,
            kept_epochs: BTreeMap::new(),
        }
    }

    fn send(&self, update: Update) {
        let _ = self.tx.send(Event::Update(Box::new(update)));
    }

    fn set_runtime(&mut self, r: Runtime) {
        if self.runtime.as_ref() != Some(&r) {
            // The refresh that connects already reads the listings. Repeat
            // the static pass on reconnect without queuing another refresh.
            self.doctor_due |= r == Runtime::Connected;
            self.runtime = Some(r.clone());
            self.send(Update::Runtime(r));
        }
    }

    async fn session(&mut self) -> Option<&mut Client> {
        if self.client.is_none() {
            match connect_as(
                &self.config.ctx,
                self.allow_start,
                &[],
                InteractionMode::Interactive,
            )
            .await
            {
                Ok(c) => {
                    self.client = Some(c);
                    self.m05_unavailable = false;
                    self.set_runtime(Runtime::Connected);
                }
                Err(env) => {
                    let message = env.data.error.message.clone();
                    let r = if message.starts_with("no runtime is running") {
                        Runtime::NotRunning
                    } else {
                        Runtime::Failed(message)
                    };
                    self.set_runtime(r);
                    return None;
                }
            }
        }
        self.client.as_mut()
    }

    /// Send `request`; a transport failure drops the session (the next refresh
    /// reconnects).
    async fn request(&mut self, request: Request) -> Option<Envelope<Value>> {
        let env = self.session().await?.request(request).await;
        if env.code == Code::ServiceUnavailable {
            self.client = None;
            self.set_runtime(Runtime::Failed(message_of(&env)));
        }
        Some(env)
    }

    /// ⟨PC4b⟩ One listing of a refresh round. A list subject is read whole by traversal
    /// (`client::traverse_request`, ADR-0013 §6.1), answered as its whole read was, with the
    /// hello's environment ID for the environments; [`WHOLE_READ_SUBJECTS`] and the subjects
    /// that are not lists keep their whole read. A refused page (or a transport failure) is
    /// the listing's failure: nothing partial is shown. A transport failure drops the session,
    /// as [`Self::request`] does.
    async fn read_listing(&mut self, subject: InspectSubject) -> Option<Envelope<Value>> {
        if !traversed(subject) {
            return self.request(inspect(subject)).await;
        }
        let client = self.session().await?;
        let own = client.server().environment_id.clone();
        let whole = crate::client::traversal_of(subject);
        let env = crate::client::traverse_request(client, whole, Some(&own))
            .await
            .unwrap_or_else(|refused| *refused);
        if env.code == Code::ServiceUnavailable {
            self.client = None;
            self.set_runtime(Runtime::Failed(message_of(&env)));
        }
        Some(env)
    }

    /// `Attend` first; `Err` carries the refusal.
    async fn attend(&mut self) -> Result<(), Outcome> {
        let Some(client) = self.session().await else {
            return Err(Outcome {
                ok: false,
                code: Code::ServiceUnavailable.to_string(),
                message: "the runtime is not connected; nothing was sent".to_owned(),
                decision_ref: None,
            });
        };
        let env = client.attend().await;
        if env.code.is_success() {
            Ok(())
        } else {
            Err(outcome(&env))
        }
    }

    async fn handle(&mut self, command: Command) {
        match command {
            Command::Refresh { doctor } => self.refresh(doctor).await,
            Command::StartRuntime => {
                self.allow_start = true;
                self.client = None;
                self.refresh(true).await;
                self.allow_start = false;
            }
            Command::Operation { id } => self.operation(id).await,
            Command::Decide { id, verdict } => {
                let Some(request) = decide_request(&id, verdict) else {
                    self.send(Update::Decided {
                        id,
                        outcome: invalid_id(),
                    });
                    return;
                };
                let result = match self.attend().await {
                    Err(o) => o,
                    Ok(()) => match self.request(request).await {
                        Some(env) => outcome(&env),
                        None => not_sent(),
                    },
                };
                // ⟨M07⟩ M07-W0-R07: with the decision's ID, so a stale answer is matched
                // with its own modal and its own originating request.
                self.send(Update::Decided {
                    id,
                    outcome: result,
                });
            }
            Command::Cancel { id } => {
                let Some(request) = cancel_request(&id) else {
                    self.send(Update::Done {
                        what: format!("cancel {id}"),
                        outcome: invalid_id(),
                    });
                    return;
                };
                let result = match self.request(request).await {
                    Some(env) => outcome(&env),
                    None => not_sent(),
                };
                self.send(Update::Done {
                    what: format!("cancel {id}"),
                    outcome: result,
                });
            }
            // ⟨M05⟩ One narrowing action of the stop menu as the CLI sends it; a cutoff
            // attends first (it may become a widening record), `pause`, `stop` and a work
            // stop never do (they create no decision).
            Command::Stop(action) => {
                let (what, attends) = (action.what(), action.attends());
                self.originate(what, attends, |id| action.request(id)).await;
            }
            // ⟨M07⟩ One Settings change as the CLI sends it: a widening attends first (the
            // runtime answers it with a decision, which the decision modal then shows); a
            // narrowing and the default profile never do.
            Command::Setting(action) => {
                let (what, attends) = (action.what(), action.attends());
                self.originate(what, attends, |id| action.request(id)).await;
            }
            // ⟨M07⟩ M07-W0-R07: the same request again, for a decision that went stale.
            Command::Resend { origin, replaces } => {
                let outcome = self.send_origin(&origin).await;
                self.send(Update::Sent {
                    origin,
                    outcome,
                    replaces: Some(replaces),
                });
            }
            Command::PrepareProbe { alias, level } => self.prepare_probe(alias, level),
            Command::Probe {
                alias,
                level,
                allow_config_commands,
            } => self.probe(alias, level, allow_config_commands),
            Command::PreviewRepair { operation, repair } => {
                let plan = self.preview_repair(&operation, repair).await;
                self.send(Update::RepairPlan {
                    operation,
                    repair,
                    plan,
                });
            }
            Command::SubmitRepair {
                operation,
                repair,
                plan_digest,
            } => {
                let what = format!("{} {operation}", repair.name());
                let Ok(plan_digest) = PlanDigest::parse(&plan_digest) else {
                    self.send(Update::Done {
                        what,
                        outcome: not_sent(),
                    });
                    return;
                };
                self.originate(what, true, |id| submit_repair_request(plan_digest, id))
                    .await;
            }
        }
    }

    async fn refresh(&mut self, doctor: bool) {
        if self.session().await.is_some() {
            let mut warnings = Vec::new();
            // ⟨M07⟩ M07-W0-R03: a transport failure ends the round's reads. The listings
            // not read keep their last good data and are recorded as failed too, and the
            // round is published either way: the failure is never lost with the session.
            let mut lost: Option<(String, String)> = None;
            for (i, s) in REFRESH_SUBJECTS.into_iter().enumerate() {
                let answer = match lost.clone() {
                    Some(failure) => Err(failure),
                    None => {
                        let env = self.read_listing(s).await;
                        round_answer(&mut lost, env, &mut warnings)
                    }
                };
                record_answer(
                    &mut self.last_good[i],
                    &mut self.failures,
                    subject_name(s),
                    answer,
                    Timestamp::now(),
                );
            }
            // ⟨M05⟩ The policies and the working directory's workspace, through the same
            // failure cache.
            let m05 = self.read_m05(&mut lost).await;
            self.publish(m05, &warnings);
        } else {
            // ⟨M07⟩ M07-W0-R03: not connected. What was read before is still shown, so it
            // is published as stale (every listing failed with why the runtime is not
            // reachable); with nothing ever read there is nothing to mark.
            if self.ever_read() {
                let why = (
                    Code::ServiceUnavailable.to_string(),
                    match &self.runtime {
                        Some(Runtime::Failed(m)) => super::data::clean(m),
                        _ => "no runtime is running".to_owned(),
                    },
                );
                let now = Timestamp::now();
                for (i, s) in REFRESH_SUBJECTS.into_iter().enumerate() {
                    record_answer(
                        &mut self.last_good[i],
                        &mut self.failures,
                        subject_name(s),
                        Err(why.clone()),
                        now,
                    );
                }
                for (slot, name) in self.m05_good.iter_mut().zip(M05_SUBJECTS) {
                    if slot.1.is_some() {
                        record_answer(
                            slot,
                            &mut self.failures,
                            name.to_owned(),
                            Err(why.clone()),
                            now,
                        );
                    }
                }
                let m05 = super::m05::Listings::of(&self.m05_good[0].0, &self.m05_good[1].0);
                self.publish(m05, &[]);
            }
            // ⟨M03⟩ F14: with no runtime, the pending chores come from the store, read
            // only (worker U's reader; the runtime is never started).
            let ctx = self.config.ctx.clone();
            if let Ok(lines) = tokio::task::spawn_blocking(move || {
                crate::doctor_cmd::pending_chores(&ctx)
                    .iter()
                    .map(super::m03::chore_line)
                    .collect::<Vec<_>>()
            })
            .await
            {
                self.send(Update::OfflineChores(lines));
            }
        }
        self.doctor_due |= doctor;
        self.start_doctor_if_due();
    }

    /// ⟨M07⟩ Whether any listing has ever been read (so something stale can be on screen).
    fn ever_read(&self) -> bool {
        self.last_good
            .iter()
            .chain(&self.m05_good)
            .any(|(_, at)| at.is_some())
    }

    /// ⟨M07⟩ Build the catalog from each listing's last good data with the recorded
    /// failures, and send it: after every round, whether its reads succeeded or not.
    fn publish(
        &mut self,
        m05: super::m05::Listings,
        warnings: &[heimdall_contract::envelope::Warning],
    ) {
        let answers = &self.last_good;
        let mut catalog = Catalog::from_answers(
            &answers[0].0,
            &answers[1].0,
            &answers[2].0,
            &answers[3].0,
            &answers[4].0,
            &answers[5].0,
            Timestamp::now(),
        );
        // ⟨M03⟩ U12: the enrollments, the owned connections, the capabilities' lock
        // report, and the time warning any answer carried.
        catalog.m03 =
            super::m03::Listings::of(&answers[6].0, &answers[7].0, &answers[8].0, warnings);
        // ⟨M07⟩ Every environment the runtime knows, its own first.
        catalog.environments = super::m07::Environments::of(&answers[9].0);
        catalog.m05 = m05;
        catalog.failures = self.failures.clone();
        // The passive check and the UI both read this exact snapshot.
        self.doctor_due |= !self.catalog.same_doctor_inputs(&catalog);
        self.catalog = Arc::new(catalog);
        self.send(Update::Catalog(Arc::clone(&self.catalog)));
    }

    /// ⟨M05⟩ `inspect policies` and `inspect workspace` for the working directory. A runtime
    /// that does not offer `trusted-work/1` answers `SCHEMA_UNSUPPORTED` (or
    /// `CAPABILITY_UNAVAILABLE`): that reads as "not available" and is not asked again on this
    /// connection. Both are read-only and contact nothing outside the runtime.
    ///
    /// ⟨M07⟩ M07-W0-R03: any other failed answer goes through the listings' failure cache
    /// ([`record_answer`], under `policies` and `workspace`): the last good answer is kept
    /// and marked stale, and one never read is reported as not read, so Settings never
    /// shows "none set" for a default profile it could not read. `lost` is the round's
    /// transport failure, if the session dropped.
    async fn read_m05(&mut self, lost: &mut Option<(String, String)>) -> super::m05::Listings {
        let not_served = |state: &mut Self| {
            state.m05_unavailable = true;
            state.m05_good = [(Value::Null, None), (Value::Null, None)];
            for name in M05_SUBJECTS {
                state.failures.remove(name);
            }
            super::m05::Listings::default()
        };
        if self.m05_unavailable {
            return not_served(self);
        }
        let unserved = |env: &Envelope<Value>| {
            matches!(
                env.code,
                Code::SchemaUnsupported | Code::CapabilityUnavailable
            )
        };
        // ⟨PC4b⟩ The policies keep their whole read: Settings shows `default_profiles`, which
        // only the whole read carries (no page does).
        let mut requests = vec![(0, inspect(InspectSubject::Policies))];
        if let Some(cwd) = self.cwd.clone() {
            requests.push((
                1,
                Request::Inspect(InspectRequest {
                    subject: InspectSubject::Workspace,
                    preview: None,
                    cwd: Some(cwd),
                    redact: false,
                    select: None,
                    page: None,
                    request_id: None,
                }),
            ));
        }
        for (i, request) in requests {
            let answer = match lost.clone() {
                Some(failure) => Err(failure),
                None => match self.request(request).await {
                    Some(env) if unserved(&env) => return not_served(self),
                    env => round_answer(lost, env, &mut Vec::new()),
                },
            };
            record_answer(
                &mut self.m05_good[i],
                &mut self.failures,
                M05_SUBJECTS[i].to_owned(),
                answer,
                Timestamp::now(),
            );
        }
        super::m05::Listings::of(&self.m05_good[0].0, &self.m05_good[1].0)
    }

    /// ⟨M07⟩ M07-W0-R07: send one of the TUI's own requests that the runtime may answer
    /// with a decision, and report it with the request itself ([`Update::Sent`]): the
    /// model keeps it while that decision is pending, so a stale decision can be retried
    /// with exactly this request, request ID included.
    async fn originate(
        &mut self,
        what: String,
        attends: bool,
        request: impl FnOnce(RequestId) -> Request,
    ) {
        let Ok(request_id) = crate::cli::fresh_request_id() else {
            self.send(Update::Done {
                what,
                outcome: Outcome {
                    ok: false,
                    code: Code::InternalError.to_string(),
                    message: "randomness unavailable; nothing was sent".to_owned(),
                    decision_ref: None,
                },
            });
            return;
        };
        let origin = Origin {
            what,
            request: Box::new(request(request_id)),
            attends,
        };
        let outcome = self.send_origin(&origin).await;
        self.send(Update::Sent {
            origin,
            outcome,
            replaces: None,
        });
    }

    /// Send `origin`'s request as it is, attending first when it did.
    ///
    /// ⟨M08 U2b-2; ADR-0014 §3.6 step 3⟩ With the epoch its request ID was first sent with:
    /// a resend carries that kept epoch, so a request from before a restore is refused
    /// (`REQUEST_STALE`) and never re-stamped, and a runtime that does not offer
    /// `request-epoch/1` gets nothing (`SCHEMA_UNSUPPORTED`). The first send binds the
    /// session's epoch, which is kept from the answer (`request_epoch`).
    async fn send_origin(&mut self, origin: &Origin) -> Outcome {
        if origin.attends
            && let Err(refused) = self.attend().await
        {
            return refused;
        }
        let request = (*origin.request).clone();
        let kept = kept_epoch(&self.kept_epochs, &request);
        let request_id = request.request_id().cloned();
        let Some(client) = self.session().await else {
            return not_sent();
        };
        let bound = kept.or_else(|| client.bound_epoch());
        let env = client.request_kept(request, kept).await;
        if env.code == Code::ServiceUnavailable {
            self.client = None;
            self.set_runtime(Runtime::Failed(message_of(&env)));
        }
        keep_epoch(
            &mut self.kept_epochs,
            request_id,
            env.request_epoch.or(bound),
        );
        outcome(&env)
    }

    fn start_doctor_if_due(&mut self) {
        if !self.doctor_due || !self.checks.is_empty() {
            return;
        }
        self.doctor_due = false;
        let config = self.config.clone();
        let catalog = Arc::clone(&self.catalog);
        self.checks.spawn_blocking(move || {
            let mut local = config.local_context(&catalog);
            if let Some(l) = &mut local {
                l.managed = crate::doctor_cmd::managed_facts(
                    &config.ctx,
                    crate::doctor_cmd::open_store_read_only,
                );
            }
            let taken_at = Timestamp::now();
            let report = match local {
                Some(l) => heimdall_localenv::doctor::run(&l, &DoctorRequest::passive()),
                None => unavailable_report(
                    "the account home cannot be resolved, so your SSH configuration was not read",
                ),
            };
            Doctor { report, taken_at }
        });
    }

    fn finish_doctor(&mut self, result: Result<Doctor, tokio::task::JoinError>) {
        if self.doctor_due {
            // The old result may concern a different identity or projection.
            // Only a check of the latest inputs can mark the new list ready.
            self.start_doctor_if_due();
            return;
        }
        let doctor = result.unwrap_or_else(|_| Doctor {
            report: unavailable_report("the static check stopped before it finished"),
            taken_at: Timestamp::now(),
        });
        self.send(Update::Doctor(Box::new(doctor)));
    }

    fn prepare_probe(&self, alias: String, level: ProbeLevel) {
        let config = self.config.clone();
        let catalog = Arc::clone(&self.catalog);
        let tx = self.tx.clone();
        tokio::task::spawn_blocking(move || {
            let local = config.local_context(&catalog);
            let update = match local {
                Some(l) => {
                    let version =
                        resolve_clients(&l.env, &l.paths, &l.clients, LocalQueries::Enabled)
                            .selected(ClientKind::Ssh)
                            .and_then(|c| c.version);
                    let pass = heimdall_localenv::probe::static_pass(&l, &alias, version);
                    Update::ProbePrepared {
                        alias,
                        level,
                        executed: pass
                            .executed
                            .iter()
                            .map(|p| format!("{}:{}", p.path_display, p.line))
                            .collect(),
                        not_fully_readable: pass.not_fully_readable,
                    }
                }
                None => Update::ProbeDone {
                    alias,
                    level,
                    report: Err("the account home cannot be resolved; nothing ran".to_owned()),
                },
            };
            let _ = tx.send(Event::Update(Box::new(update)));
        });
    }

    fn probe(&self, alias: String, level: ProbeLevel, allow_config_commands: bool) {
        let config = self.config.clone();
        let catalog = Arc::clone(&self.catalog);
        let tx = self.tx.clone();
        tokio::task::spawn_blocking(move || {
            let local = config.local_context(&catalog);
            let report = match local {
                Some(l) => {
                    let request = DoctorRequest {
                        levels: [ProbeLevel::Static, level].into_iter().collect(),
                        allow_config_commands,
                        aliases: Some(vec![alias.clone()]),
                        interactive: true,
                        local_queries: LocalQueries::Enabled,
                        redact: false,
                    };
                    Ok(Box::new(heimdall_localenv::doctor::run(&l, &request)))
                }
                None => Err("the account home cannot be resolved; nothing ran".to_owned()),
            };
            let _ = tx.send(Event::Update(Box::new(Update::ProbeDone {
                alias,
                level,
                report,
            })));
        });
    }

    async fn operation(&mut self, id: String) {
        let Ok(operation_id) = OperationId::parse(&id) else {
            return;
        };
        let mut detail = OperationDetail {
            operation: None,
            events: Vec::new(),
            error: None,
        };
        match self
            .request(Request::Observe(ObserveRequest::Operation {
                operation_id: operation_id.clone(),
                wait_ms: None,
            }))
            .await
        {
            Some(env) if env.code.is_success() => detail.operation = Operation::of(&env.data),
            Some(env) => detail.error = Some(message_of(&env)),
            None => detail.error = Some("the runtime is not connected".to_owned()),
        }
        if self.op.as_ref().is_none_or(|o| o.id != id) {
            self.op = Some(OpEvents {
                id: id.clone(),
                cursor: None,
                events: Vec::new(),
            });
        }
        let filter = EventFilter {
            operation_id: Some(operation_id),
            types: Vec::new(),
        };
        let cursor = self.op.as_ref().and_then(|o| o.cursor.clone());
        let answer = self
            .request(Request::Observe(ObserveRequest::Events {
                cursor,
                filter: filter.clone(),
                limit: Some(64),
            }))
            .await;
        let answered = answer.is_some();
        let resync = match (answer, self.op.as_mut()) {
            (Some(env), Some(op)) => fold_events(op, &env),
            _ => false,
        };
        if resync {
            // ⟨rev7; PC10⟩ A page-mode `RESYNC_REQUIRED` carries no cursor: recover from a
            // fresh whole snapshot, and continue from its cursor only.
            let snapshot = self
                .request(Request::Observe(ObserveRequest::Events {
                    cursor: None,
                    filter,
                    limit: None,
                }))
                .await;
            if let (Some(env), Some(op)) = (snapshot, self.op.as_mut()) {
                fold_events(op, &env);
            }
        }
        if let (true, Some(op)) = (answered, self.op.as_ref()) {
            detail.events.clone_from(&op.events);
        }
        self.send(Update::Operation { id, detail });
    }

    async fn preview_repair(
        &mut self,
        operation: &str,
        repair: HeldRepair,
    ) -> Result<RepairPlan, String> {
        let operation_id =
            OperationId::parse(operation).map_err(|_| "invalid operation ID".to_owned())?;
        let resolution = match repair {
            HeldRepair::Retry => RepairResolution::RetryHeld,
            HeldRepair::Keep => RepairResolution::KeepHeld,
        };
        let env = self
            .request(preview_repair_request(operation_id, resolution))
            .await
            .ok_or_else(|| "the runtime is not connected; nothing was previewed".to_owned())?;
        if !env.code.is_success() {
            return Err(format!("{}: {}", env.code, message_of(&env)));
        }
        let plan: SetupPlan = serde_json::from_value(env.data)
            .map_err(|_| "the preview could not be read".to_owned())?;
        Ok(RepairPlan {
            digest: plan.plan_digest.as_str().to_owned(),
            lines: plan_lines(&plan, repair),
        })
    }
}

/// Fold one `observe events` answer into the operation's event view: a page's events and
/// cursor, or a whole snapshot's cursor and the operation's current state (its `operation`
/// section, shown as one `snapshot` line). ⟨rev7; PC10⟩ A `RESYNC_REQUIRED` page answer
/// carries its reason and no cursor (ADR-0013 §5.3): the view records the gap, forgets its
/// cursor and returns `true`, so the caller takes a fresh whole snapshot; nothing resumes
/// from a cursor the gap invalidated.
fn fold_events(op: &mut OpEvents, env: &Envelope<Value>) -> bool {
    if env.code == Code::ResyncRequired {
        let reason = env
            .data
            .get("error")
            .and_then(|e| e.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        op.events.push(EventLine {
            kind: "resync_required".to_owned(),
            at: None,
            summary: format!("reason={reason}; restarted from a fresh snapshot"),
        });
        trim_events(&mut op.events);
        op.cursor = None;
        return true;
    }
    if !env.code.is_success() {
        return false;
    }
    let data = &env.data;
    let snapshot = data.get("snapshot");
    let next = data
        .get("cursor")
        .or_else(|| snapshot.and_then(|s| s.get("cursor")))
        .cloned()
        .and_then(|c| serde_json::from_value::<Cursor>(c).ok());
    for e in data
        .get("events")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
    {
        op.events.push(EventLine::of(e));
    }
    // After a gap, the snapshot's state is what the view shows as current.
    if let Some(current) = snapshot
        .and_then(|s| s.get("data"))
        .and_then(|d| d.get("operation"))
        .filter(|_| {
            op.events
                .last()
                .is_some_and(|l| l.kind == "resync_required")
        })
    {
        op.events.push(EventLine::of(&serde_json::json!({
            "type": "snapshot",
            "timestamp": current.get("updated_at"),
            "payload": current,
        })));
    }
    trim_events(&mut op.events);
    if next.is_some() {
        op.cursor = next;
    }
    false
}

/// Keep the newest [`MAX_EVENTS`] lines.
fn trim_events(events: &mut Vec<EventLine>) {
    if events.len() > MAX_EVENTS {
        let drop = events.len() - MAX_EVENTS;
        events.drain(..drop);
    }
}

/// ⟨M08 U2b-2; ADR-0014 §3.6 step 3⟩ The epoch a resend of `request` carries: the one its
/// request ID was first sent with, when this TUI sent it before.
fn kept_epoch(
    kept: &BTreeMap<RequestId, heimdall_contract::lifecycle::RestoreEpoch>,
    request: &Request,
) -> Option<heimdall_contract::lifecycle::RestoreEpoch> {
    request.request_id().and_then(|id| kept.get(id).copied())
}

/// ⟨M08 U2b-2⟩ Keep the epoch the first send of `request_id` was bound to (the answer's, else
/// what the session sent). A later send never replaces it: the pair is fixed at its first send.
fn keep_epoch(
    kept: &mut BTreeMap<RequestId, heimdall_contract::lifecycle::RestoreEpoch>,
    request_id: Option<RequestId>,
    epoch: Option<heimdall_contract::lifecycle::RestoreEpoch>,
) {
    if let (Some(id), Some(epoch)) = (request_id, epoch) {
        kept.entry(id).or_insert(epoch);
    }
}

/// ⟨M07⟩ `decide` of a listed decision, as `heimdall decision approve|deny <id>` sends it
/// (`Decide { decision_id, verdict }`); `None` for an ID that does not parse.
pub(crate) fn decide_request(id: &str, verdict: Verdict) -> Option<Request> {
    Some(Request::Decide(DecideRequest {
        decision_id: DecisionId::parse(id).ok()?,
        verdict,
    }))
}

/// ⟨M07⟩ `cancel`, as `heimdall operation cancel <id>` sends it; `None` for an ID that
/// does not parse.
pub(crate) fn cancel_request(id: &str) -> Option<Request> {
    Some(Request::Cancel(CancelRequest {
        operation_id: OperationId::parse(id).ok()?,
    }))
}

/// ⟨M07⟩ A held repair's preview, as `heimdall setup repair --operation <id> retry|keep`
/// previews it (`setup_cmd::repair_intent`).
pub(crate) fn preview_repair_request(
    operation: OperationId,
    resolution: RepairResolution,
) -> Request {
    Request::Setup(SetupRequest::Preview {
        intent: PreviewIntent::Repair {
            conflict: ConflictKind::ProjectionHeld,
            resolution,
            operation: Some(operation),
        },
    })
}

/// ⟨M07⟩ A previewed repair's submission by its plan digest.
pub(crate) fn submit_repair_request(plan_digest: PlanDigest, request_id: RequestId) -> Request {
    Request::Setup(SetupRequest::Repair {
        plan_digest,
        request_id,
    })
}

fn invalid_id() -> Outcome {
    Outcome {
        ok: false,
        code: Code::UsageError.to_string(),
        message: "the listed ID is not valid; nothing was sent".to_owned(),
        decision_ref: None,
    }
}

fn not_sent() -> Outcome {
    Outcome {
        ok: false,
        code: Code::ServiceUnavailable.to_string(),
        message: "nothing was sent".to_owned(),
        decision_ref: None,
    }
}

/// What a held repair's plan says, one line each (paths only, never content).
fn plan_lines(plan: &SetupPlan, repair: HeldRepair) -> Vec<String> {
    let clean = super::data::clean;
    let mut lines = Vec::new();
    if plan.files.is_empty() {
        lines.push(match repair {
            HeldRepair::Keep => "no file changes: every file stays in place as it is".to_owned(),
            HeldRepair::Retry => "no file is written by the plan itself".to_owned(),
        });
    }
    for f in &plan.files {
        let role = serde_json::to_value(f.role)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        lines.push(format!("{role} {}", clean(&f.path_display)));
    }
    for a in &plan.aliases {
        lines.push(format!("alias {}", clean(&a.alias)));
    }
    for f in &plan.findings {
        lines.push(format!("[ !] {}: {}", clean(&f.code), clean(&f.message)));
    }
    lines.push(format!(
        "decision required: {}",
        if plan.consent.decision_required {
            "yes"
        } else {
            "no"
        }
    ));
    lines
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// ⟨PC4b⟩ A refresh reads every list subject by traversal (ADR-0013 §6.1), so a catalog
    /// over one answer's budget still loads whole; only the projections (their `record`) and
    /// the subjects that are not lists keep their whole read.
    #[test]
    fn a_refresh_traverses_every_list_but_the_projections() {
        let whole: Vec<InspectSubject> = REFRESH_SUBJECTS
            .into_iter()
            .filter(|s| !traversed(*s))
            .collect();
        assert_eq!(
            whole,
            [InspectSubject::Projections, InspectSubject::Capabilities]
        );
        for s in [
            InspectSubject::Destinations,
            InspectSubject::Profiles,
            InspectSubject::Identities,
            InspectSubject::Operations,
            InspectSubject::Decisions,
            InspectSubject::Enrollments,
            InspectSubject::Connections,
            InspectSubject::Environments,
        ] {
            assert!(traversed(s), "{s:?}");
        }
    }

    /// ⟨M08 U2b-2; ADR-0014 §3.6 step 3⟩ The TUI keeps each request ID it minted with the
    /// epoch its first send was bound to, and a resend of that request carries the kept epoch,
    /// never a later one; a request it never sent has none (it is bound at send). Every request
    /// the TUI originates or decides changes something, so the runtime checks its epoch.
    #[test]
    fn clients_carry_the_epoch_with_a_kept_request_id() {
        use heimdall_contract::lifecycle::RestoreEpoch;
        let id = RequestId::parse("req-tui").unwrap();
        let repair = submit_repair_request(PlanDigest::parse(&"a".repeat(64)).unwrap(), id.clone());
        let mut kept = BTreeMap::new();
        assert_eq!(
            kept_epoch(&kept, &repair),
            None,
            "first send: bound at send"
        );
        keep_epoch(&mut kept, Some(id.clone()), Some(RestoreEpoch(4)));
        assert_eq!(kept_epoch(&kept, &repair), Some(RestoreEpoch(4)));
        // A later send (after a restore, a new hello at epoch 5) does not move the pair.
        keep_epoch(&mut kept, Some(id.clone()), Some(RestoreEpoch(5)));
        assert_eq!(kept_epoch(&kept, &repair), Some(RestoreEpoch(4)));
        // Another request ID, and a request with none, have no kept epoch.
        let other = submit_repair_request(
            PlanDigest::parse(&"b".repeat(64)).unwrap(),
            RequestId::parse("req-other").unwrap(),
        );
        assert_eq!(kept_epoch(&kept, &other), None);
        let cancel = cancel_request("op_00112233445566778899aabbccddeeff").unwrap();
        assert_eq!(kept_epoch(&kept, &cancel), None);
        keep_epoch(&mut kept, None, Some(RestoreEpoch(9)));
        assert_eq!(kept.len(), 1);
        for request in [
            repair,
            cancel,
            decide_request("dec_00112233445566778899aabbccddeeff", Verdict::Approve).unwrap(),
        ] {
            assert!(request.is_effectful(), "{}", request.kind());
        }
    }

    /// ⟨rev7; PC10⟩ A page-mode `RESYNC_REQUIRED` carries its reason and no cursor: the
    /// operation view records the gap, never resumes from a cursor, takes a fresh whole
    /// snapshot, shows the operation's current state from it and continues from the
    /// snapshot's cursor only.
    #[test]
    fn a_page_resync_recovers_from_a_fresh_snapshot_and_shows_the_current_state() {
        use crate::output::error_value;
        let op_id = "op_00112233445566778899aabbccddeeff";
        let mut op = OpEvents {
            id: op_id.to_owned(),
            cursor: None,
            events: Vec::new(),
        };
        // The first read: a whole snapshot; its cursor is kept, nothing is shown yet.
        let first = Envelope::ok(serde_json::json!({"snapshot": {
            "cursor": "c-snap-1", "taken_at": "2026-11-03T09:00:00Z",
            "data": {"environment_id": "env_1", "authority_generation": 1}
        }}));
        assert!(!fold_events(&mut op, &first));
        assert_eq!(op.cursor, Some(Cursor("c-snap-1".into())));
        assert!(op.events.is_empty());
        // A page: its events and the cursor after them.
        let page = Envelope::ok(serde_json::json!({
            "events": [{"type": "operation_state_changed", "timestamp": "2026-11-03T09:00:01Z",
                        "payload": {"state": "running"}}],
            "cursor": "c-page-1", "more": false,
        }));
        assert!(!fold_events(&mut op, &page));
        assert_eq!(op.cursor, Some(Cursor("c-page-1".into())));
        assert_eq!(op.events.len(), 1);
        // The next page answers RESYNC_REQUIRED (history trimmed), with no cursor; even a
        // cursor an old runtime would have named is never resumed from.
        for reason in ["history_trimmed", "cursor_invalid", "event_too_large"] {
            let mut gap = error_value(
                heimdall_app::OpError::new(Code::ResyncRequired, "take a fresh snapshot")
                    .with_reason(reason)
                    .into_envelope(),
            );
            if let Some(next) = gap.next.as_mut() {
                next.cursor = Some(Cursor("c-stale".into()));
            }
            let mut probe = OpEvents {
                id: op_id.to_owned(),
                cursor: op.cursor.clone(),
                events: op.events.clone(),
            };
            assert!(fold_events(&mut probe, &gap), "{reason}");
            assert_eq!(probe.cursor, None, "{reason}: no cursor survives the gap");
            let line = probe.events.last().unwrap();
            assert_eq!(line.kind, "resync_required");
            assert!(line.summary.contains(reason), "{}", line.summary);
        }
        let gap = error_value(
            heimdall_app::OpError::new(Code::ResyncRequired, "take a fresh snapshot")
                .with_reason("history_trimmed")
                .into_envelope(),
        );
        assert!(fold_events(&mut op, &gap));
        assert_eq!(op.cursor, None);
        // The fresh snapshot: the operation's current state is shown, and its cursor kept.
        let fresh = Envelope::ok(serde_json::json!({"snapshot": {
            "cursor": "c-snap-2", "taken_at": "2026-11-03T09:05:00Z",
            "data": {"environment_id": "env_1", "authority_generation": 1, "operation": {
                "operation_id": op_id, "kind": "ensure", "state": "succeeded",
                "code": "ACCESS_READY", "effect_status": "applied",
                "updated_at": "2026-11-03T09:04:00Z"
            }}
        }}));
        assert!(!fold_events(&mut op, &fresh));
        assert_eq!(op.cursor, Some(Cursor("c-snap-2".into())));
        let kinds: Vec<&str> = op.events.iter().map(|l| l.kind.as_str()).collect();
        assert_eq!(
            kinds,
            ["operation_state_changed", "resync_required", "snapshot"]
        );
        let current = op.events.last().unwrap();
        assert!(
            current.summary.contains("state=succeeded")
                && current.summary.contains("code=ACCESS_READY"),
            "{}",
            current.summary
        );
        assert_eq!(current.at, Some("2026-11-03T09:04:00Z".parse().unwrap()));
        // A later snapshot without a preceding gap adds no line.
        assert!(!fold_events(&mut op, &fresh));
        assert_eq!(op.events.len(), 3);
    }

    #[test]
    fn refreshes_and_operation_reads_coalesce_in_order() {
        let batch = vec![
            Command::Refresh { doctor: false },
            Command::Operation { id: "op_1".into() },
            Command::Cancel { id: "op_1".into() },
            Command::Refresh { doctor: true },
            Command::Operation { id: "op_1".into() },
        ];
        assert_eq!(
            coalesce(batch),
            [
                Command::Refresh { doctor: true },
                Command::Operation { id: "op_1".into() },
                Command::Cancel { id: "op_1".into() },
            ]
        );
    }

    #[test]
    fn a_static_pass_that_cannot_run_needs_attention() {
        let r = unavailable_report("unavailable");
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].severity, FindingSeverity::Problem);
    }

    /// M07-W0-R03 at the worker's fold: a failed answer is recorded and the round goes on,
    /// but a transport failure (the answer that drops the session, or a request that
    /// could not be sent) ends the round's reads: it is kept, and every listing the round
    /// did not read fails with it and keeps its last good data.
    #[test]
    fn a_transport_failure_fails_the_rest_of_the_round_and_keeps_the_data() {
        use crate::client::error;
        use crate::output::error_value;
        let t = |s: &str| -> Timestamp { s.parse().unwrap() };
        let good = |n: usize| serde_json::json!({"items": [{"alias": format!("a{n}")}]});
        // Every listing was read once.
        let mut slots: Vec<(Value, Option<Timestamp>)> = (0..REFRESH_SUBJECTS.len())
            .map(|n| (good(n), Some(t("2026-11-03T09:00:00Z"))))
            .collect();
        let mut failures = BTreeMap::new();
        // The next round: the first listing answers, the second fails in the runtime, the
        // third answer is the transport failure; nothing more is asked.
        let mut asked = 0;
        let mut lost = None;
        let mut warnings = Vec::new();
        for (i, subject) in REFRESH_SUBJECTS.into_iter().enumerate() {
            let answer = match lost.clone() {
                Some(failure) => Err(failure),
                None => {
                    asked += 1;
                    let env = match i {
                        0 => Envelope::ok(good(100)),
                        1 => error_value(error(Code::InternalError, "the store could not be read")),
                        _ => error_value(error(
                            Code::ServiceUnavailable,
                            "the runtime closed the connection",
                        )),
                    };
                    round_answer(&mut lost, Some(env), &mut warnings)
                }
            };
            record_answer(
                &mut slots[i],
                &mut failures,
                subject_name(subject),
                answer,
                t("2026-11-03T09:00:03Z"),
            );
        }
        assert_eq!(
            asked, 3,
            "a dropped session is not asked again in the round"
        );
        assert_eq!(slots[0].0, good(100), "the listing that answered is new");
        assert_eq!(failures.len(), REFRESH_SUBJECTS.len() - 1);
        for (i, subject) in REFRESH_SUBJECTS.into_iter().enumerate().skip(1) {
            let f = &failures[&subject_name(subject)];
            assert_eq!(
                f.code,
                if i == 1 {
                    "INTERNAL_ERROR"
                } else {
                    "SERVICE_UNAVAILABLE"
                },
                "{subject:?}"
            );
            assert_eq!(f.stale_from, Some(t("2026-11-03T09:00:00Z")), "{subject:?}");
            assert_eq!(slots[i].0, good(i), "{subject:?} keeps its last good data");
        }
        // A request that could not be sent at all is a transport failure too.
        let mut lost = None;
        let answer = round_answer(&mut lost, None, &mut warnings);
        assert_eq!(answer.as_ref().err(), lost.as_ref());
        assert_eq!(lost.unwrap().0, "SERVICE_UNAVAILABLE");
    }

    fn test_worker(home: &std::path::Path) -> (State, std::sync::mpsc::Receiver<Event>) {
        let (queue, rx) = std::sync::mpsc::channel();
        let tx = EventSender {
            queue,
            #[cfg(unix)]
            wake: Arc::new(wake_pair().unwrap().0),
        };
        let state = State::new(
            WorkerConfig {
                ctx: Ctx {
                    json: false,
                    non_interactive: false,
                    home: Some(home.join("hh")),
                    stdin_tty: false,
                    request_epoch: None,
                },
                ssh_paths: None,
                env: Env::capture(),
                config_dir: None,
                isolation: None,
            },
            tx,
        );
        (state, rx)
    }

    #[tokio::test]
    async fn the_latest_catalog_gets_checked_even_when_a_pass_is_in_flight() {
        let home = tempfile::tempdir().unwrap();
        let (mut state, events) = test_worker(home.path());
        state.start_doctor_if_due();
        assert_eq!(state.checks.len(), 1);
        // A finished task is still in the set until the worker processes its
        // result. Change the definition under the same alias before it does.
        for definition in ["observed", "managed"] {
            state.last_good[0] = (
                serde_json::json!({"items": [{
                    "destination_id": "dst-a", "alias": "alpha", "definition": definition
                }]}),
                Some(Timestamp::now()),
            );
            state.publish(Default::default(), &[]);
            state.start_doctor_if_due();
            assert_eq!(state.checks.len(), 1);
            assert!(state.doctor_due);
        }
        let old = state.checks.join_next().await.unwrap();
        state.finish_doctor(old);
        assert!(
            !events
                .try_iter()
                .any(|e| matches!(e, Event::Update(u) if matches!(*u, Update::Doctor(_))))
        );
        let current = state.checks.join_next().await.unwrap();
        state.finish_doctor(current);
        assert!(
            matches!(events.try_recv(), Ok(Event::Update(u)) if matches!(*u, Update::Doctor(_)))
        );
        assert!(!state.doctor_due && state.checks.is_empty());
        state.publish(Default::default(), &[]);
        assert!(!state.doctor_due, "an identical read does not queue work");
        state.set_runtime(Runtime::NotRunning);
        state.set_runtime(Runtime::Connected);
        assert!(state.doctor_due, "a reconnect repeats the passive pass");
    }

    /// M07-W0-R03 through the worker itself: when the runtime cannot be reached, a
    /// refresh still publishes. What was read before is sent again with every listing
    /// marked failed (so the views show it as stale), after the connection state. Before
    /// this, a refresh without a session published nothing and the old listings stayed on
    /// screen as if current. The home is a scratch directory with no runtime in it.
    #[test]
    fn a_refresh_without_a_runtime_publishes_what_it_has_as_stale() {
        let t = |s: &str| -> Timestamp { s.parse().unwrap() };
        let home = tempfile::tempdir().unwrap();
        let (mut state, rx) = test_worker(home.path());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Nothing was ever read: only the connection state is published.
        rt.block_on(state.refresh(false));
        let updates = |rx: &std::sync::mpsc::Receiver<Event>| -> Vec<Update> {
            rx.try_iter()
                .filter_map(|e| match e {
                    Event::Update(u) => Some(*u),
                    _ => None,
                })
                .collect()
        };
        let first = updates(&rx);
        assert!(
            first.contains(&Update::Runtime(Runtime::NotRunning)),
            "{first:?}"
        );
        assert!(
            !first.iter().any(|u| matches!(u, Update::Catalog(_))),
            "nothing to mark stale: {first:?}"
        );
        // As after a good round: the destinations and the default profile were read.
        let read_at = t("2026-11-03T09:00:00Z");
        for slot in &mut state.last_good {
            *slot = (serde_json::json!({}), Some(read_at));
        }
        state.last_good[0] = (
            serde_json::json!({"items": [
                {"destination_id": "dst-a", "alias": "alpha", "definition": "observed"}
            ]}),
            Some(read_at),
        );
        state.m05_good[0] = (
            serde_json::json!({"items": [], "default_profiles": [
                {"environment_id": "env_1", "profile_id": "dev"}
            ]}),
            Some(read_at),
        );
        rt.block_on(state.refresh(false));
        let second = updates(&rx);
        let catalogs: Vec<&Catalog> = second
            .iter()
            .filter_map(|u| match u {
                Update::Catalog(c) => Some(&**c),
                _ => None,
            })
            .collect();
        let [stale] = catalogs.as_slice() else {
            panic!("one catalog is published: {second:?}");
        };
        assert_eq!(stale.destinations.len(), 1, "the last good data is kept");
        assert_eq!(
            stale.m05.default_profiles,
            [("env_1".to_owned(), "dev".to_owned())]
        );
        let mut expected: Vec<String> = REFRESH_SUBJECTS.into_iter().map(subject_name).collect();
        expected.push(super::super::data::subject::POLICIES.to_owned());
        expected.sort();
        assert_eq!(
            stale.failures.keys().cloned().collect::<Vec<_>>(),
            expected,
            "every listing that was read is marked; the workspace never was"
        );
        for (name, f) in &stale.failures {
            assert_eq!(f.code, "SERVICE_UNAVAILABLE", "{name}");
            assert_eq!(f.stale_from, Some(read_at), "{name}");
            assert_eq!(f.message, "no runtime is running", "{name}");
        }
        // The same state again is the same publication (so it redraws nothing).
        rt.block_on(state.refresh(false));
        let third = updates(&rx);
        let again = third.iter().find_map(|u| match u {
            Update::Catalog(c) => Some(&**c),
            _ => None,
        });
        assert!(again.is_some_and(|c| c.same_listings(stale)), "{third:?}");
    }

    /// ⟨M07⟩ Q4 at the worker: a failed read keeps the last good data and says since
    /// when it is stale; a repeated failure keeps its first time (so it redraws
    /// nothing); a good read clears it.
    #[test]
    fn a_failed_listing_keeps_the_last_good_data() {
        let t = |s: &str| -> Timestamp { s.parse().unwrap() };
        let mut slot = (Value::Null, None);
        let mut failures = BTreeMap::new();
        let name = subject_name(InspectSubject::Destinations);
        assert_eq!(name, super::super::data::subject::DESTINATIONS);
        let fail = || {
            Err((
                "INTERNAL_ERROR".to_owned(),
                "response exceeds the frame limit".to_owned(),
            ))
        };
        // Never read: the failure says so.
        record_answer(
            &mut slot,
            &mut failures,
            name.clone(),
            fail(),
            t("2026-11-03T09:00:00Z"),
        );
        assert_eq!(slot.0, Value::Null);
        assert_eq!(failures[&name].stale_from, None);
        // A good read clears it.
        let good = serde_json::json!({"items": [{"alias": "alpha"}]});
        record_answer(
            &mut slot,
            &mut failures,
            name.clone(),
            Ok(good.clone()),
            t("2026-11-03T09:00:03Z"),
        );
        assert!(failures.is_empty());
        // A failure after it keeps the data, stale from the good read.
        record_answer(
            &mut slot,
            &mut failures,
            name.clone(),
            fail(),
            t("2026-11-03T09:00:06Z"),
        );
        assert_eq!(slot.0, good);
        let first = failures[&name].clone();
        assert_eq!(first.stale_from, Some(t("2026-11-03T09:00:03Z")));
        assert_eq!(first.since, t("2026-11-03T09:00:06Z"));
        assert_eq!(first.code, "INTERNAL_ERROR");
        // The same failure again: unchanged, so the catalog compares equal.
        record_answer(
            &mut slot,
            &mut failures,
            name.clone(),
            fail(),
            t("2026-11-03T09:00:09Z"),
        );
        assert_eq!(failures[&name], first);
    }
}
