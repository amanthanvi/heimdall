//! Control-endpoint client for the CLI (overview §3 "client mode"; ADR-0006 §2).
//!
//! Resolve the per-user paths (honouring `--home` / `HEIMDALL_HOME`), make sure a
//! runtime is serving (effectful commands may start one on demand through
//! `runtime::launcher`; pure inspection never does, spec §13.1), connect to the
//! owner-only control endpoint, and perform the hello. Every failure becomes an
//! error envelope with a stable code; nothing here authorizes anything.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use heimdall_contract::Code;
use heimdall_contract::envelope::{EffectStatus, Envelope, ErrorData};
use heimdall_contract::ipc::{PeerInfo, capability};
use heimdall_contract::request::{InteractionMode, Request};
use heimdall_ipc::session::{ControlClient, transport_failure_envelope};
use heimdall_runtime::Paths;
use heimdall_runtime::launcher::{self, LaunchError, LauncherConfig};
use heimdall_runtime::paths::HOME_ENV;

/// Name the CLI reports in its hello (metadata only, never authority).
pub const CLIENT_NAME: &str = "heimdall-cli";

/// Global invocation context shared by every command.
#[derive(Debug, Clone)]
pub struct Ctx {
    /// `--json`.
    pub json: bool,
    /// `--non-interactive`.
    pub non_interactive: bool,
    /// `--home` / `HEIMDALL_HOME`.
    pub home: Option<PathBuf>,
    /// Whether stdin is a terminal.
    pub stdin_tty: bool,
    /// ⟨M08 U2b-2; ADR-0014 §3.6 step 3⟩ `--request-epoch`: the restore epoch a retried
    /// request ID was first bound to. Every mutating request of this invocation carries it,
    /// and a runtime that does not offer `request-epoch/1` gets nothing (`SCHEMA_UNSUPPORTED`).
    /// `None`: each mutating request carries the epoch of this session's hello, bound at send.
    pub request_epoch: Option<heimdall_contract::lifecycle::RestoreEpoch>,
}

impl Ctx {
    /// The interactive flow is available: stdin is a TTY and
    /// `--non-interactive` is absent (m01-plan U9).
    #[must_use]
    pub fn interactive(&self) -> bool {
        self.stdin_tty && !self.non_interactive
    }

    /// The hello's interaction mode.
    #[must_use]
    pub fn interaction(&self) -> InteractionMode {
        if self.interactive() {
            InteractionMode::Interactive
        } else {
            InteractionMode::NonInteractive
        }
    }

    /// Resolve the directories without creating them. A debug build first refuses the
    /// account's real home when no explicit home was given (`dev_home_guard`; release
    /// builds have no guard): `USAGE_ERROR`, before anything is created, read or started.
    pub fn paths(&self) -> Result<Paths, Box<Envelope<ErrorData>>> {
        if let Some(message) = crate::dev_home_guard::refusal(self.home.is_some()) {
            return Err(Box::new(error(Code::UsageError, &message)));
        }
        let home = self.home.clone();
        Paths::resolve(&|name| {
            if name == HOME_ENV {
                home.clone().map(OsString::from)
            } else {
                std::env::var_os(name)
            }
        })
        .map_err(|e| {
            Box::new(error(
                Code::UsageError,
                &format!("cannot resolve the Heimdall directories: {e}"),
            ))
        })
    }
}

/// An error envelope with no effect.
#[must_use]
pub fn error(code: Code, message: &str) -> Envelope<ErrorData> {
    heimdall_app::OpError::new(code, message.to_owned())
        .with_effect(EffectStatus::None)
        .into_envelope()
}

#[cfg(unix)]
type Stream = tokio::net::UnixStream;
#[cfg(windows)]
type Stream = tokio::net::windows::named_pipe::NamedPipeClient;

/// A connected, negotiated control session.
pub struct Client {
    inner: ControlClient<Stream>,
    /// ⟨M08 U2b-2⟩ This invocation's kept epoch ([`Ctx::request_epoch`]).
    kept: Option<heimdall_contract::lifecycle::RestoreEpoch>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// Send a request; a transport failure after sending is `SERVICE_UNAVAILABLE`
    /// with effect `unknown` (the journal decides; a same-ID retry replays).
    ///
    /// ⟨M08 U2b-2; ADR-0014 §3.6 step 3⟩ A mutating request carries the kept epoch
    /// (`--request-epoch`) or, without one, this session's hello epoch, bound at send; a kept
    /// epoch the runtime cannot check is answered `SCHEMA_UNSUPPORTED` with nothing sent
    /// (`heimdall_ipc::session::ControlClient::request`).
    pub async fn request(&mut self, request: Request) -> Envelope<serde_json::Value> {
        match self.inner.request(request).await {
            Ok(env) => env,
            Err(e) => crate::output::error_value(transport_failure_envelope(&e, true)),
        }
    }

    /// Mark the session attended. Sent only on an interactive TTY session, first,
    /// before an owner-present action whose decision this session then shows
    /// and confirms (ADR-0006 §3.1, §13.6 item 7); attendance authorizes nothing
    /// by itself.
    pub async fn attend(&mut self) -> Envelope<serde_json::Value> {
        match self.inner.attend().await {
            Ok(env) => env,
            Err(e) => crate::output::error_value(transport_failure_envelope(&e, false)),
        }
    }

    /// The negotiated server hello.
    #[must_use]
    pub fn server(&self) -> &heimdall_contract::ipc::ServerHello {
        self.inner.server()
    }

    /// ⟨M08 U2b-2⟩ Send `request` carrying `kept`, the epoch a retried request ID was first
    /// bound to, instead of this invocation's (the TUI's resend of a request it keeps). `None`:
    /// [`Self::request`]'s choice for a fresh request.
    pub async fn request_kept(
        &mut self,
        request: Request,
        kept: Option<heimdall_contract::lifecycle::RestoreEpoch>,
    ) -> Envelope<serde_json::Value> {
        let invocation = self.kept;
        self.inner.keep_epoch(kept.or(invocation));
        let env = self.request(request).await;
        self.inner.keep_epoch(invocation);
        env
    }

    /// ⟨M08 U2b-2⟩ The epoch a mutating request sent now carries: the kept one, else the
    /// hello's where the runtime offers `request-epoch/1`; `None` where neither applies.
    #[must_use]
    pub fn bound_epoch(&self) -> Option<heimdall_contract::lifecycle::RestoreEpoch> {
        self.kept.or_else(|| self.inner.fresh_epoch())
    }

    /// The underlying session (subscriptions).
    pub fn raw(&mut self) -> &mut ControlClient<Stream> {
        &mut self.inner
    }
}

/// ⟨M08 W4-RF3b, item 7⟩ The runtime a client spawns ([`launcher::spawn_detached`]'s child).
#[cfg(unix)]
type Spawned = std::process::Child;
#[cfg(windows)]
type Spawned = heimdall_localenv::sys::spawn::ListedChild;

/// How often a client looks at the runtime it spawned while it waits for the advertisement.
const CHILD_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// `Some(code)` once `child` has exited (`code` is `None` for an end without one, as by a
/// signal); `None` while it runs, or when its state cannot be read.
fn exit_of(child: &mut Spawned) -> Option<Option<i32>> {
    #[cfg(unix)]
    {
        child.try_wait().ok().flatten().map(|s| s.code())
    }
    #[cfg(windows)]
    {
        child.try_wait().ok().flatten().map(Some)
    }
}

/// ⟨M08 W4-RF3b, item 7⟩ Resolves when the runtime this client spawned (in `child`, once the
/// launcher spawned it) has exited on the instance lock: it ended with the
/// `SERVICE_UNAVAILABLE` exit (5), no runtime is advertised, and the lock is held now (by a
/// running `heimdall doctor` or `heimdall support bundle` that reads the stopped store, or by
/// another runtime that has not advertised yet). It looks cheaply, at its own child's handle,
/// every [`CHILD_POLL`]. Any other exit leaves the decision to the launcher's wait, as before;
/// it never resolves while the child runs.
async fn refused_by_the_instance_lock(child: &Mutex<Option<Spawned>>, paths: &Paths) {
    loop {
        tokio::time::sleep(CHILD_POLL).await;
        let exit = match child.lock() {
            Ok(mut held) => held.as_mut().and_then(exit_of),
            Err(_) => None,
        };
        let Some(code) = exit else {
            continue;
        };
        let serving = matches!(
            heimdall_runtime::instance::InstanceInfo::read_valid(&paths.runtime_dir),
            Ok(Some(_))
        );
        if code == Some(heimdall_contract::ExitCode::Unavailable.as_i32())
            && !serving
            && crate::service_cmd::instance_holds_lock(&paths.state_dir)
        {
            return;
        }
        return std::future::pending().await;
    }
}

fn launch_error(e: &LaunchError) -> Envelope<ErrorData> {
    let message = match e {
        LaunchError::NotRunning => {
            "no runtime is running; read-only commands do not start one (effectful commands start it on demand)".to_owned()
        }
        LaunchError::Timeout => "the runtime did not become ready in time".to_owned(),
        LaunchError::Insecure(_) => {
            "the runtime advertisement is not a private file of this user; nothing was started"
                .to_owned()
        }
        LaunchError::Spawn(io) | LaunchError::Io(io) => {
            format!("the runtime could not be started: {}", io.kind())
        }
        LaunchError::Config(c) => format!("the runtime could not be started: {c}"),
    };
    heimdall_app::OpError::new(Code::ServiceUnavailable, message)
        .with_effect(EffectStatus::None)
        .with_resource("endpoint", None)
        .into_envelope()
}

/// Connect to the runtime, starting it first when `allow_start` (effectful
/// commands only) and none is serving.
pub async fn connect(ctx: &Ctx, allow_start: bool) -> Result<Client, Box<Envelope<ErrorData>>> {
    connect_requiring(ctx, allow_start, &[]).await
}

/// [`connect`], also requiring `extra` capabilities in the hello (a runtime that
/// lacks one rejects the hello with `SCHEMA_UNSUPPORTED`; `service stop` requires
/// `service-control/1`).
pub async fn connect_requiring(
    ctx: &Ctx,
    allow_start: bool,
    extra: &[&str],
) -> Result<Client, Box<Envelope<ErrorData>>> {
    connect_as(ctx, allow_start, extra, ctx.interaction()).await
}

/// [`connect_requiring`] with an explicit hello interaction mode. `run` and `connect`
/// declare `interactive` whenever the provider may interact (`--non-interactive`
/// absent, or `--allow-provider-interaction`), so the runtime's no-interaction path
/// is exactly ADR-0007 §7's; attendance still needs the terminal flow, which only an
/// interactive TTY session sends (m02-plan U8).
pub async fn connect_as(
    ctx: &Ctx,
    allow_start: bool,
    extra: &[&str],
    interaction: InteractionMode,
) -> Result<Client, Box<Envelope<ErrorData>>> {
    let paths = ctx.paths()?;
    if allow_start {
        paths.ensure().map_err(|e| {
            // ⟨M04 review-fix round⟩ An unsafe state directory is named as such, with how
            // to fix it, never as a generic start failure.
            if heimdall_runtime::paths::is_state_dir_unsafe(&e) {
                return Box::new(crate::service_cmd::state_dir_unsafe(&e));
            }
            Box::new(error(
                Code::ServiceUnavailable,
                &format!("cannot prepare the runtime directories: {e}"),
            ))
        })?;
    }
    let exe = std::env::current_exe().map_err(|e| {
        Box::new(error(
            Code::ServiceUnavailable,
            &format!("cannot locate this executable: {}", e.kind()),
        ))
    })?;
    let home = ctx.home.clone();
    let state_dir = paths.state_dir.clone();
    // ⟨M08 W4-RF3b, item 7⟩ The runtime this call spawns, kept so that its exit is seen.
    let child: Arc<Mutex<Option<Spawned>>> = Arc::default();
    let slot = Arc::clone(&child);
    // Same executable path (never a PATH lookup), no shell; an explicit `--home`
    // is passed on so the runtime uses the same directories.
    let spawn = move || {
        // ⟨M08 U2b-3b; ADR-0014 H4⟩ A store the runtime would refuse at its start (damaged,
        // newer than this build, or with a damaged request ledger) is refused here, read
        // only, before anything is started; the refusal below names the choices.
        if crate::state_cmd::quick_state_refusal(&state_dir).is_some() {
            return Err(std::io::Error::other("the state store is unavailable"));
        }
        let mut args: Vec<&OsStr> = Vec::new();
        if let Some(h) = &home {
            args.push(OsStr::new("--home"));
            args.push(h.as_os_str());
        }
        args.extend(launcher::SERVICE_ARGS.iter().map(OsStr::new));
        let spawned = launcher::spawn_detached(&exe, &args)?;
        if let Ok(mut held) = slot.lock() {
            *held = Some(spawned);
        }
        Ok(())
    };
    let ready = launcher::ensure_running_with(
        &paths.runtime_dir,
        allow_start,
        LauncherConfig::default(),
        &spawn,
    );
    // ⟨M08 W4-RF3b, item 7⟩ A runtime this call started that exits on the instance lock (held
    // by a running `heimdall doctor` or `heimdall support bundle` reading the stopped store) is
    // reported at once, with the lock's own text and `retry_after`, not after the start's wait.
    let started = tokio::select! {
        started = ready => started,
        () = refused_by_the_instance_lock(&child, &paths) => {
            return Err(Box::new(crate::service_cmd::lock_held()));
        }
    };
    started.map_err(|e| {
        // ⟨M08 U2b-3b; ADR-0014 H4⟩ No runtime serves: a damaged or newer store is named as
        // such, with its recovery choices, never as "not running" or a start timeout.
        Box::new(
            crate::state_cmd::state_refusal(&paths.state_dir).unwrap_or_else(|| launch_error(&e)),
        )
    })?;

    let stream = open_stream(&paths).await?;
    let required: BTreeSet<String> = std::iter::once(capability::OPERATIONS_V1)
        .chain(extra.iter().copied())
        .map(str::to_owned)
        .collect();
    let inner = ControlClient::handshake(
        stream,
        PeerInfo {
            name: CLIENT_NAME.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        },
        required,
        interaction,
    )
    .await
    .map_err(|e| Box::new(transport_failure_envelope(&e, false)))?;
    let mut inner = inner;
    // ⟨M08 U2b-2⟩ A retry's kept epoch travels with every mutating request it sends.
    inner.keep_epoch(ctx.request_epoch);
    Ok(Client {
        inner,
        kept: ctx.request_epoch,
    })
}

/// ⟨M06 W2⟩ A raw connection to the control endpoint of the runtime serving `home` (an
/// absolute Heimdall home named by `remote serve`'s argv, never the environment), with no
/// hello sent: the bridge originates the only hello (ADR-0012 §3.6). Never starts a runtime:
/// a runner's runtime is its user service (or the operator's), and one started from an sshd
/// session would inherit that session's environment.
///
/// # Errors
/// `USAGE_ERROR` when the directories cannot be resolved; `SERVICE_UNAVAILABLE` when no
/// runtime serves the home.
pub async fn control_stream_for_home(
    home: &std::path::Path,
) -> Result<Stream, Box<Envelope<ErrorData>>> {
    let home = home.as_os_str().to_owned();
    let paths = Paths::resolve(&|name| {
        if name == HOME_ENV {
            Some(home.clone())
        } else {
            None
        }
    })
    .map_err(|e| {
        Box::new(error(
            Code::UsageError,
            &format!("cannot resolve the Heimdall directories: {e}"),
        ))
    })?;
    open_stream(&paths).await
}

#[cfg(unix)]
async fn open_stream(paths: &Paths) -> Result<Stream, Box<Envelope<ErrorData>>> {
    let endpoints = heimdall_ipc::EndpointPaths::for_runtime(&paths.runtime_dir, "");
    heimdall_ipc::unix::connect(&endpoints.control)
        .await
        .map_err(|e| {
            Box::new(
                heimdall_app::OpError::new(
                    Code::ServiceUnavailable,
                    format!("cannot connect to the runtime: {e}"),
                )
                .with_effect(EffectStatus::None)
                .with_resource("endpoint", None)
                .into_envelope(),
            )
        })
}

#[cfg(windows)]
async fn open_stream(paths: &Paths) -> Result<Stream, Box<Envelope<ErrorData>>> {
    let unavailable = |msg: String| {
        Box::new(
            heimdall_app::OpError::new(Code::ServiceUnavailable, msg)
                .with_effect(EffectStatus::None)
                .with_resource("endpoint", None)
                .into_envelope(),
        )
    };
    let info = heimdall_runtime::instance::InstanceInfo::read_valid(&paths.runtime_dir)
        .map_err(|e| {
            unavailable(format!(
                "cannot read the runtime advertisement: {}",
                e.kind()
            ))
        })?
        .ok_or_else(|| unavailable("no runtime is running".to_owned()))?;
    heimdall_ipc::windows::connect_with_owner(
        std::path::Path::new(&info.control_endpoint),
        heimdall_ipc::windows::ServerOwner::CurrentUser,
    )
    .await
    .map_err(|e| unavailable(format!("cannot connect to the runtime: {}", e.kind())))
}
