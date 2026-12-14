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
use heimdall_contract::envelope::reason;
use heimdall_contract::envelope::{EffectStatus, Envelope, ErrorData};
use heimdall_contract::ipc::{PeerInfo, capability};
use heimdall_contract::page::{PageRequest, PageToken, Select};
use heimdall_contract::request::{InspectRequest, InspectSubject, InteractionMode, Request};
use heimdall_ipc::session::{ControlClient, transport_failure_envelope};
use heimdall_runtime::Paths;
use heimdall_runtime::instance::{Advertised, InstanceInfo};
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
    /// ⟨M07 S2-07⟩ The server's process ID, read from the verified connection.
    server_pid: u32,
    /// ⟨M07 S2-07⟩ The control endpoint this session connected to.
    control_endpoint: String,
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

    /// ⟨M07 S2-07; ADR-0013 §8⟩ The server's process ID, as the OS reports it for this
    /// connection (Linux `SO_PEERCRED`, macOS `LOCAL_PEEREPID`, Windows
    /// `GetNamedPipeServerProcessId`), never the advertisement's.
    #[must_use]
    pub fn server_pid(&self) -> u32 {
        self.server_pid
    }

    /// ⟨M07 S2-07⟩ The control endpoint this session connected to and verified.
    #[must_use]
    pub fn control_endpoint(&self) -> &str {
        &self.control_endpoint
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

    /// ⟨rev7⟩ Whether this session negotiated `pages/1` (`select` and `page` are sent only
    /// then; [`lookup`] refuses locally otherwise).
    #[must_use]
    pub fn serves_pages(&self) -> bool {
        self.inner
            .server()
            .capabilities
            .contains(capability::PAGES_V1)
    }
}

/// ⟨rev7⟩ `pages/1`'s request for `subject`: no preview, `cwd` or `redact`.
fn pages_request(
    subject: InspectSubject,
    select: Option<Select>,
    page: Option<PageRequest>,
) -> Request {
    Request::Inspect(InspectRequest {
        subject,
        preview: None,
        cwd: None,
        redact: false,
        select,
        page,
        request_id: None,
    })
}

/// ⟨rev7⟩ Every control session is a [`crate::cli::Session`]: the CLI's [`Client`] wraps
/// one, and the point lookup ([`lookup`]) runs on either.
impl<S> crate::cli::Session for ControlClient<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    async fn request(&mut self, request: Request) -> Envelope<serde_json::Value> {
        match ControlClient::request(self, request).await {
            Ok(env) => env,
            Err(e) => crate::output::error_value(transport_failure_envelope(&e, true)),
        }
    }

    async fn attend(&mut self) -> Envelope<serde_json::Value> {
        match ControlClient::attend(self).await {
            Ok(env) => env,
            Err(e) => crate::output::error_value(transport_failure_envelope(&e, false)),
        }
    }

    /// ⟨rev7⟩ A session that did not negotiate `pages/1` (an older runtime) is never sent
    /// `select` or `page`: [`lookup`] and [`traverse_on`] refuse `SCHEMA_UNSUPPORTED` without
    /// sending anything, and nothing falls back to a whole read.
    fn serves_pages(&self) -> bool {
        self.server().capabilities.contains(capability::PAGES_V1)
    }

    /// ⟨PC4c⟩ The hello's environment ID.
    fn environment_id(&self) -> Option<heimdall_contract::ids::EnvironmentId> {
        Some(self.server().environment_id.clone())
    }
}

/// ⟨PC4b⟩ The page size every in-tree enumeration reads with (ruled 2026-11-28). The page's
/// byte budget still bounds each answer; a page may come back with fewer items.
pub(crate) const ENUMERATION_PAGE_LIMIT: u32 = 500;

/// ⟨PC4b⟩ The whole read of `subject` (no preview, `cwd` or `redact`): the request a
/// traversal pages through ([`traverse_request`]).
#[must_use]
pub(crate) fn traversal_of(subject: InspectSubject) -> InspectRequest {
    InspectRequest {
        subject,
        preview: None,
        cwd: None,
        redact: false,
        select: None,
        page: None,
        request_id: None,
    }
}

/// ⟨PC4b⟩ A traversal ([`traverse_on`]): every item, by ID, the `preview` its pages carried,
/// every distinct warning, and the last page's envelope.
#[derive(Debug)]
pub struct Traversal {
    /// Every item, in page order (by ID).
    pub items: Vec<serde_json::Value>,
    /// The `preview` the pages carried, when one was asked for.
    pub preview: Option<serde_json::Value>,
    /// Every distinct warning the pages carried, in order.
    pub warnings: Vec<heimdall_contract::envelope::Warning>,
    /// The last page's envelope (its `items` taken).
    pub last: Envelope<serde_json::Value>,
}

/// ⟨PC4b⟩ Whether `env` refuses a page token (`page_token_invalid`): the token went stale (a
/// restore, a new page key) or was refused for its scope.
fn token_refused(env: &Envelope<serde_json::Value>) -> bool {
    env.code == Code::UsageError
        && env.data["error"]["reason"].as_str() == Some(reason::PAGE_TOKEN_INVALID)
}

/// One pass of [`traverse_on`]: every page of `whole`, `limit` per page, until the first page
/// with `more: false`.
async fn traverse_pass<S: crate::cli::Session>(
    s: &mut S,
    whole: &InspectRequest,
    limit: Option<u32>,
) -> Result<Traversal, Box<Envelope<serde_json::Value>>> {
    let malformed = || {
        Box::new(crate::output::error_value(error(
            Code::InternalError,
            "the runtime answered a page that breaks the page form",
        )))
    };
    let mut items = Vec::new();
    let mut warnings: Vec<heimdall_contract::envelope::Warning> = Vec::new();
    let mut token: Option<PageToken> = None;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    loop {
        let request = Request::Inspect(InspectRequest {
            select: None,
            page: Some(PageRequest {
                limit,
                token: token.clone(),
            }),
            ..whole.clone()
        });
        let mut env = s.request(request).await;
        if !env.code.is_success() {
            return Err(Box::new(env));
        }
        let more = env.data["more"].as_bool().ok_or_else(malformed)?;
        let next = match env.data.get("next_page_token") {
            None => None,
            Some(t) => {
                Some(serde_json::from_value::<PageToken>(t.clone()).map_err(|_| malformed())?)
            }
        };
        let serde_json::Value::Array(page_items) = env.data["items"].take() else {
            return Err(malformed());
        };
        items.extend(page_items);
        for w in std::mem::take(&mut env.warnings) {
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
        match (more, next) {
            (false, None) => {
                let preview = env.data.get_mut("preview").map(serde_json::Value::take);
                return Ok(Traversal {
                    items,
                    preview,
                    warnings,
                    last: env,
                });
            }
            (true, Some(next)) if seen.insert(next.as_str().to_owned()) => token = Some(next),
            _ => return Err(malformed()),
        }
    }
}

/// ⟨rev7⟩ m07-plan U3 (ADR-0013 §6.1): every item of `whole`'s subject this caller may read,
/// page by page (`limit` per page, the runtime's default when `None`; ⟨PC4b⟩ `whole`'s
/// `preview`, `cwd` and `redact` on every page), until the first page with `more: false`,
/// which may be empty. On a session without `pages/1`, `SCHEMA_UNSUPPORTED`, sent nowhere.
/// ⟨PC4b⟩ A page token refused partway (`page_token_invalid`: it went stale, as after a
/// restore) restarts the traversal once from the first page; nothing read before a refusal
/// is kept, so a partial list is never answered as a whole one.
///
/// # Errors
///
/// The first page refused (its envelope, unchanged; a second token refusal after the
/// restart), a transport failure, or a page that breaks the form (`next_page_token` present
/// exactly when `more`; a token never repeats): `INTERNAL_ERROR`.
pub async fn traverse_on<S: crate::cli::Session>(
    s: &mut S,
    whole: &InspectRequest,
    limit: Option<u32>,
) -> Result<Traversal, Box<Envelope<serde_json::Value>>> {
    if !s.serves_pages() {
        return Err(Box::new(crate::output::error_value(error(
            Code::SchemaUnsupported,
            "the runtime does not serve select or page (pages/1)",
        ))));
    }
    match traverse_pass(s, whole, limit).await {
        Err(refused) if token_refused(&refused) => traverse_pass(s, whole, limit).await,
        other => other,
    }
}

/// ⟨PC4b⟩ The enumeration of a list subject: `whole` read by traversal ([`traverse_on`],
/// [`ENUMERATION_PAGE_LIMIT`] per page),
/// answered as the whole read answered it: the last page's envelope, every distinct warning,
/// and `data` the list under the whole read's key in the whole read's order, with the
/// `preview` the pages carried ([`assemble`]). `own`, this session's environment (the hello's),
/// puts the own environment first in an environments listing and names it
/// (`environment_id`).
///
/// An item that exists for the whole traversal appears exactly once; one added or removed
/// during it may or may not appear. What a whole read carries beside its list (the operation
/// `counts`, the projection `record`, the policies' `default_profiles`, an environments
/// listing's `enrolled` and own record) no page carries, so it is not here.
///
/// # Errors
///
/// As [`traverse_on`]: nothing is answered but the complete list.
pub(crate) async fn traverse_request<S: crate::cli::Session>(
    s: &mut S,
    whole: InspectRequest,
    own: Option<&heimdall_contract::ids::EnvironmentId>,
) -> Result<Envelope<serde_json::Value>, Box<Envelope<serde_json::Value>>> {
    let subject = whole.subject;
    let pass = traverse_on(s, &whole, Some(ENUMERATION_PAGE_LIMIT)).await?;
    let mut env = pass.last;
    env.warnings = pass.warnings;
    env.data = assemble(subject, pass.items, pass.preview, own);
    Ok(env)
}

/// ⟨PC4b⟩ [`traverse_request`] of `subject`'s whole read, its data only.
///
/// # Errors
///
/// As [`traverse_on`].
pub(crate) async fn traverse_list<S: crate::cli::Session>(
    s: &mut S,
    subject: InspectSubject,
) -> Result<serde_json::Value, Box<Envelope<serde_json::Value>>> {
    traverse_request(s, traversal_of(subject), None)
        .await
        .map(|env| env.data)
}

/// A timestamp field of `item`, for ordering (an unreadable one sorts first).
fn at(item: &serde_json::Value, field: &str) -> Option<heimdall_contract::Timestamp> {
    item.get(field)
        .and_then(|v| serde_json::from_value(v.clone()).ok())
}

/// A string field of `item`.
fn text<'a>(item: &'a serde_json::Value, field: &str) -> &'a str {
    item.get(field)
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
}

/// ⟨PC4b⟩ A traversal's items (by ID) as `subject`'s whole read lists them: under its key, in
/// its order (destinations by alias, then ID; operations open before unresolved, each by
/// creation, then ID; decisions by creation, then ID; connections by start, then ID; an
/// environments listing its own environment first; every other subject by ID, as its whole
/// read), with the `preview` the pages carried.
pub(crate) fn assemble(
    subject: InspectSubject,
    mut items: Vec<serde_json::Value>,
    preview: Option<serde_json::Value>,
    own: Option<&heimdall_contract::ids::EnvironmentId>,
) -> serde_json::Value {
    let key = match subject {
        InspectSubject::Environments => {
            // The owner's listing is of views (`items`, by `environment_id`); any other role
            // reads its own environment's record alone (`environments`).
            if !items.is_empty() && items.iter().all(|i| i.get("environment_id").is_some()) {
                "items"
            } else {
                "environments"
            }
        }
        InspectSubject::Grants => "grants",
        InspectSubject::Bindings => "bindings",
        InspectSubject::Operations => "operations",
        InspectSubject::Decisions => "decisions",
        InspectSubject::Identities => "identities",
        InspectSubject::Projections => "projections",
        InspectSubject::Enrollments => "enrollments",
        InspectSubject::Connections => "connections",
        _ => "items",
    };
    match subject {
        InspectSubject::Destinations => items.sort_by(|a, b| {
            (text(a, "alias"), text(a, "destination_id"))
                .cmp(&(text(b, "alias"), text(b, "destination_id")))
        }),
        InspectSubject::Operations => items.sort_by_key(|o| {
            (
                text(o, "state") == "outcome_unknown",
                at(o, "created_at"),
                text(o, "operation_id").to_owned(),
            )
        }),
        InspectSubject::Decisions => {
            items.sort_by_key(|d| (at(d, "created_at"), text(d, "decision_id").to_owned()))
        }
        InspectSubject::Connections => {
            items.sort_by_key(|c| (at(c, "started_at"), text(c, "id").to_owned()));
        }
        InspectSubject::Environments => {
            if let Some(own) = own {
                // A stable sort: the own environment first, the rest as the pages listed them.
                items.sort_by_key(|e| text(e, "environment_id") != own.as_str());
            }
        }
        _ => {}
    }
    let mut map = serde_json::Map::new();
    if subject == InspectSubject::Environments
        && let Some(own) = own
    {
        map.insert(
            "environment_id".to_owned(),
            serde_json::Value::String(own.to_string()),
        );
    }
    map.insert(key.to_owned(), serde_json::Value::Array(items));
    if let Some(preview) = preview {
        map.insert("preview".to_owned(), preview);
    }
    serde_json::Value::Object(map)
}

/// ⟨rev7⟩ m07-plan U3 build step 1 (ADR-0013 §6.3, S3): the answer of a point lookup, the one
/// way internal resolution reads the records it needs (routes, hops, aliases, profiles,
/// identities, bindings, decisions, environments by ID). `missing` names the entries that
/// matched nothing this caller may read.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Selection {
    pub(crate) items: Vec<serde_json::Value>,
    pub(crate) missing: Vec<String>,
}

impl Selection {
    /// The selected item whose string field `field` is `value`.
    pub(crate) fn item(&self, field: &str, value: &str) -> Option<&serde_json::Value> {
        self.items
            .iter()
            .find(|i| i.get(field).and_then(serde_json::Value::as_str) == Some(value))
    }

    /// A `select` answer read as `{items, missing}`: a refusal is returned unchanged; an
    /// answer of another form is `INTERNAL_ERROR` (unreadable: never read as "absent").
    pub(crate) fn of(
        env: Envelope<serde_json::Value>,
    ) -> Result<Self, Box<Envelope<serde_json::Value>>> {
        if !env.code.is_success() {
            return Err(Box::new(env));
        }
        let malformed = || {
            Box::new(crate::output::error_value(error(
                Code::InternalError,
                "the runtime answered a point lookup that breaks the select form",
            )))
        };
        let serde_json::Value::Array(items) = env.data["items"].clone() else {
            return Err(malformed());
        };
        let missing = match env.data.get("missing") {
            None => Vec::new(),
            Some(m) => serde_json::from_value(m.clone()).map_err(|_| malformed())?,
        };
        Ok(Self { items, missing })
    }
}

/// ⟨rev7⟩ The `select` request of `ids` and `aliases` in `subject` (no preview, `cwd` or
/// `redact`).
pub(crate) fn select_request(
    subject: InspectSubject,
    ids: Vec<String>,
    aliases: Vec<String>,
) -> Request {
    pages_request(subject, Some(Select { ids, aliases }), None)
}

/// ⟨rev7⟩ m07-plan U3 build step 1 (ADR-0013 §6.3): the point lookup of `ids` and `aliases`
/// in `subject` on any control session, sent as one `select` per [`SELECT_MAX`] entries.
/// On a session that did not negotiate `pages/1`, `SCHEMA_UNSUPPORTED`, sent nowhere: never a
/// whole read instead.
///
/// # Errors
///
/// The first refusal (unchanged), or `INTERNAL_ERROR` for an answer that breaks the form.
pub(crate) async fn lookup<S: crate::cli::Session>(
    s: &mut S,
    subject: InspectSubject,
    ids: &[String],
    aliases: &[String],
) -> Result<Selection, Box<Envelope<serde_json::Value>>> {
    use heimdall_contract::page::SELECT_MAX;
    if !s.serves_pages() {
        return Err(Box::new(crate::output::error_value(error(
            Code::SchemaUnsupported,
            "the runtime does not serve select or page (pages/1)",
        ))));
    }
    let mut out = Selection::default();
    let entries: Vec<(bool, &String)> = ids
        .iter()
        .map(|i| (true, i))
        .chain(aliases.iter().map(|a| (false, a)))
        .collect();
    for chunk in entries.chunks(SELECT_MAX) {
        let (ids, aliases): (Vec<_>, Vec<_>) = chunk.iter().partition(|(id, _)| *id);
        let request = select_request(
            subject,
            ids.into_iter().map(|(_, i)| (*i).clone()).collect(),
            aliases.into_iter().map(|(_, a)| (*a).clone()).collect(),
        );
        let part = Selection::of(s.request(request).await)?;
        out.items.extend(part.items);
        out.missing.extend(part.missing);
    }
    Ok(out)
}

/// ⟨rev7⟩ Test seam: the answer a runtime gives `request` when a fake holds the whole read
/// `whole` of its subject. A `select` answers `{items, missing}` from `whole`'s list (by the
/// subject's ID field, and by `alias` for destinations); ⟨PC4b⟩ a `page` answers that list
/// by ID as one last page (`{items, more: false}`, with `whole`'s `preview`); any other
/// request gets `whole`.
#[cfg(test)]
pub(crate) fn answered(request: &Request, whole: serde_json::Value) -> serde_json::Value {
    let Request::Inspect(InspectRequest {
        subject,
        select,
        page,
        ..
    }) = request
    else {
        return whole;
    };
    let select = match (select, page) {
        (Some(select), _) => select,
        (None, Some(_)) => return one_page(*subject, &whole),
        (None, None) => return whole,
    };
    let (key, id) = listing_of(*subject, &whole);
    let list = whole[key].as_array().cloned().unwrap_or_default();
    let mut items = Vec::new();
    let mut missing = Vec::new();
    let found = |field: &str, wanted: &str| {
        list.iter()
            .find(|i| i.get(field).and_then(serde_json::Value::as_str) == Some(wanted))
            .cloned()
    };
    for wanted in &select.ids {
        match found(id, wanted) {
            Some(i) => items.push(i),
            None => missing.push(wanted.clone()),
        }
    }
    for wanted in &select.aliases {
        match found("alias", wanted) {
            Some(i) => items.push(i),
            None => missing.push(wanted.clone()),
        }
    }
    serde_json::json!({ "items": items, "missing": missing })
}

/// The subject's list key and item ID field in a whole read (test seam).
#[cfg(test)]
fn listing_of(subject: InspectSubject, whole: &serde_json::Value) -> (&'static str, &'static str) {
    match subject {
        InspectSubject::Environments if whole.get("items").is_none() => ("environments", "id"),
        InspectSubject::Environments => ("items", "environment_id"),
        InspectSubject::Profiles => ("items", "profile_id"),
        InspectSubject::Destinations => ("items", "destination_id"),
        InspectSubject::Grants => ("grants", "grant_id"),
        InspectSubject::Bindings => ("bindings", "binding_id"),
        InspectSubject::Operations => ("operations", "operation_id"),
        InspectSubject::Decisions => ("decisions", "decision_id"),
        InspectSubject::Identities => ("identities", "identity_id"),
        InspectSubject::Projections => ("projections", "id"),
        InspectSubject::Enrollments => ("enrollments", "enrollment_id"),
        InspectSubject::Connections => ("connections", "id"),
        InspectSubject::Policies => ("items", "policy_id"),
        _ => ("items", "id"),
    }
}

/// ⟨PC4b⟩ Test seam: `whole`'s list as one last page, by ID (as the runtime pages it).
#[cfg(test)]
fn one_page(subject: InspectSubject, whole: &serde_json::Value) -> serde_json::Value {
    if !whole.is_object() || whole.get("error").is_some() {
        return whole.clone();
    }
    let (key, id) = listing_of(subject, whole);
    let mut items = whole[key].as_array().cloned().unwrap_or_default();
    items.sort_by(|a, b| text(a, id).cmp(text(b, id)));
    let mut page = serde_json::json!({ "items": items, "more": false });
    if let Some(preview) = whole.get("preview") {
        page["preview"] = preview.clone();
    }
    page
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
        #[cfg(unix)]
        let spawned =
            launcher::spawn_detached_with(&exe, &args, crate::tui::winch::prepare_service)?;
        #[cfg(windows)]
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

    let info = match InstanceInfo::read_advertised(&paths.runtime_dir) {
        Ok(Advertised::Live(info)) => info,
        Ok(advertised) => return Err(not_live(&advertised)),
        Err(e) => return Err(advertisement_untrusted(&e)),
    };
    connect_advertised(ctx, &paths, &info, extra, interaction, Expect::Required).await
}

/// ⟨M07 S2-07⟩ Whether the advertisement must carry the expected environment ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expect {
    /// It must (every command but `service stop`): an advertisement without it is from an
    /// earlier build and refused `endpoint_untrusted` before any connection.
    Required,
    /// `service stop` only: an advertisement from an earlier build is still stopped (the
    /// restart guidance names `heimdall service stop`). ⟨W10B-01⟩ Whatever the
    /// advertisement's shape, the connection's verified server PID must be the advertised
    /// one before the hello, so neither `Shutdown` nor a later signal reaches a process the
    /// connection did not verify. With the field present it is also checked as under
    /// [`Expect::Required`].
    StopLegacy,
}

/// ⟨M07 S2-07; ADR-0013 §8, D12⟩ Connect to the runtime `info` advertises in `paths` and
/// complete the hello, verifying, in order and before any byte is sent: the advertisement
/// carries the expected environment ID ([`Expect`]); Windows: the control pipe is named
/// exactly `\\.\pipe\heimdall-<token>-control`; the endpoint's platform checks (Unix: the
/// private directory, our own socket, the peer's uid; Windows: the pipe namespace, the
/// owner and the server process's SID) and a known server PID. After the hello,
/// `ServerHello.environment_id` must equal the expected one. Every failed check is
/// `SERVICE_UNAVAILABLE` / `endpoint_untrusted`; an endpoint that does not answer is
/// `runtime_unreachable`.
pub(crate) async fn connect_advertised(
    ctx: &Ctx,
    paths: &Paths,
    info: &InstanceInfo,
    extra: &[&str],
    interaction: InteractionMode,
    expect: Expect,
) -> Result<Client, Box<Envelope<ErrorData>>> {
    let expected = match (&info.environment_id, expect) {
        (Some(id), _) => Some(id.as_str()),
        (None, Expect::StopLegacy) => None,
        (None, Expect::Required) => return Err(Box::new(from_another_build())),
    };
    let endpoint = control_endpoint(paths, info)?;
    let (stream, server_pid) = open_verified(&endpoint).await?;
    if server_pid != info.pid {
        if expected.is_none() {
            return Err(untrusted(
                "the runtime advertisement was written by another build and the process serving \
                 its endpoint is not the advertised one; nothing was sent",
            ));
        }
        // ⟨W10B-01⟩ `service stop` checks the PID before the hello whatever the
        // advertisement's shape; other commands keep their own later check (`service status`
        // compares it after the hello).
        if expect == Expect::StopLegacy {
            return Err(untrusted(
                "the process serving the runtime's endpoint is not the advertised one; nothing \
                 was sent",
            ));
        }
    }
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
    if let Some(expected) = expected
        && inner.server().environment_id.as_str() != expected
    {
        return Err(untrusted(
            "the runtime that answered is not the advertised environment (its hello names \
             another environment ID); no request was sent",
        ));
    }
    let mut inner = inner;
    // ⟨M08 U2b-2⟩ A retry's kept epoch travels with every mutating request it sends.
    inner.keep_epoch(ctx.request_epoch);
    Ok(Client {
        inner,
        kept: ctx.request_epoch,
        server_pid,
        control_endpoint: endpoint.to_string_lossy().into_owned(),
    })
}

/// ⟨M07 S2-07⟩ `SERVICE_UNAVAILABLE` with `reason`, effect `none`, resource `endpoint`.
fn service_unavailable(reason: &str, message: &str) -> Box<Envelope<ErrorData>> {
    Box::new(
        heimdall_app::OpError::new(Code::ServiceUnavailable, message)
            .with_reason(reason)
            .with_effect(EffectStatus::None)
            .with_resource("endpoint", None)
            .into_envelope(),
    )
}

/// ⟨M07 S2-07⟩ `SERVICE_UNAVAILABLE` / `endpoint_untrusted`.
pub(crate) fn untrusted(message: &str) -> Box<Envelope<ErrorData>> {
    service_unavailable(reason::ENDPOINT_UNTRUSTED, message)
}

/// ⟨M07 S2-07⟩ An advertisement without the expected environment ID: written by an earlier
/// build, never trusted. The way out is the existing restart: `heimdall service stop`, after
/// which the next command starts this build's runtime (there is no `service restart`).
pub(crate) fn from_another_build() -> Envelope<ErrorData> {
    *untrusted(
        "the running runtime is from another build of Heimdall: its advertisement does not \
         name its environment ID, so it cannot be verified and nothing was sent; restart it: \
         stop it (`heimdall service stop`), then any command starts this build's runtime again",
    )
}

/// ⟨M07 S2-07; ADR-0014 H14⟩ The refusal for an advertisement that is not live:
/// `runtime_not_running` (nothing advertised; the message every reader matches, "no runtime
/// is running"), `runtime_unreachable` or `endpoint_untrusted`.
pub(crate) fn not_live(advertised: &Advertised) -> Box<Envelope<ErrorData>> {
    match advertised {
        Advertised::NotRunning | Advertised::Live(_) => {
            service_unavailable(reason::RUNTIME_NOT_RUNNING, "no runtime is running")
        }
        Advertised::Unreachable(_) => service_unavailable(
            reason::RUNTIME_UNREACHABLE,
            "a runtime is advertised and its process is running, but its control endpoint does \
             not answer",
        ),
        Advertised::Untrusted(_) => untrusted(
            "the runtime advertisement names an endpoint this client may not use; nothing was \
             sent",
        ),
    }
}

/// ⟨M07 S2-07⟩ An advertisement file that is not a private regular file of this user.
pub(crate) fn advertisement_untrusted(e: &std::io::Error) -> Box<Envelope<ErrorData>> {
    untrusted(&format!(
        "the runtime advertisement is not trusted: {}",
        e.kind()
    ))
}

/// ⟨M07 S2-07⟩ The control endpoint a client connects to for `info`. Unix: the runtime
/// directory's `control.sock` (the advertisement was checked to name exactly it). Windows:
/// the advertised pipe, refused `endpoint_untrusted` unless named exactly
/// `\\.\pipe\heimdall-<token>-control`.
fn control_endpoint(
    paths: &Paths,
    info: &InstanceInfo,
) -> Result<PathBuf, Box<Envelope<ErrorData>>> {
    if cfg!(windows) {
        if !heimdall_runtime::instance::is_control_pipe_name(&info.control_endpoint) {
            return Err(untrusted(
                "the runtime advertisement names a control endpoint that is not a Heimdall \
                 control pipe; nothing was sent",
            ));
        }
        Ok(PathBuf::from(&info.control_endpoint))
    } else {
        Ok(heimdall_ipc::EndpointPaths::for_runtime(&paths.runtime_dir, "").control)
    }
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

/// The remote-serve bridge's raw stream (no hello): the endpoint's platform checks and a
/// known server PID, as every connect.
#[cfg(unix)]
async fn open_stream(paths: &Paths) -> Result<Stream, Box<Envelope<ErrorData>>> {
    let endpoints = heimdall_ipc::EndpointPaths::for_runtime(&paths.runtime_dir, "");
    open_verified(&endpoints.control)
        .await
        .map(|(stream, _)| stream)
}

#[cfg(windows)]
async fn open_stream(paths: &Paths) -> Result<Stream, Box<Envelope<ErrorData>>> {
    let info = match InstanceInfo::read_advertised(&paths.runtime_dir) {
        Ok(Advertised::Live(info)) => info,
        Ok(advertised) => return Err(not_live(&advertised)),
        Err(e) => return Err(advertisement_untrusted(&e)),
    };
    let endpoint = control_endpoint(paths, &info)?;
    open_verified(&endpoint).await.map(|(stream, _)| stream)
}

/// ⟨M07 S2-07⟩ The verified connection to `endpoint` and its server's PID. Unix: no runtime
/// listening is `runtime_unreachable`; a directory, socket or peer that fails its check
/// (an unknown PID included) is `endpoint_untrusted`.
#[cfg(unix)]
async fn open_verified(
    endpoint: &std::path::Path,
) -> Result<(Stream, u32), Box<Envelope<ErrorData>>> {
    use heimdall_ipc::unix::ConnectError;
    match heimdall_ipc::unix::connect_verified(endpoint).await {
        Ok(verified) => Ok(verified.into_parts()),
        Err(e @ ConnectError::NotRunning) => Err(service_unavailable(
            reason::RUNTIME_UNREACHABLE,
            &format!("cannot connect to the runtime: {e}"),
        )),
        Err(e) => Err(untrusted(&format!("cannot connect to the runtime: {e}"))),
    }
}

/// ⟨M07 S2-07⟩ The verified connection to `endpoint` and its server's PID. Windows: a pipe
/// that is absent or stays busy is `runtime_unreachable`; every other failure (not a pipe,
/// another owner, a server process that is not this user's or cannot be read) is
/// `endpoint_untrusted`.
#[cfg(windows)]
async fn open_verified(
    endpoint: &std::path::Path,
) -> Result<(Stream, u32), Box<Envelope<ErrorData>>> {
    match heimdall_ipc::windows::connect_with_owner_verified(
        endpoint,
        heimdall_ipc::windows::ServerOwner::CurrentUser,
    )
    .await
    {
        Ok(verified) => Ok(verified.into_parts()),
        Err(e) => {
            let message = format!("cannot connect to the runtime: {}", e.kind());
            // `ERROR_PIPE_BUSY` (231; this crate has no `windows-sys` outside its tests): every
            // instance stayed taken through `connect`'s bounded retries.
            const ERROR_PIPE_BUSY: i32 = 231;
            let busy = e.raw_os_error() == Some(ERROR_PIPE_BUSY);
            if e.kind() == std::io::ErrorKind::NotFound || busy {
                Err(service_unavailable(reason::RUNTIME_UNREACHABLE, &message))
            } else {
                Err(untrusted(&message))
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod pages_tests {
    //! ⟨rev7⟩ m07-plan U3: `pages/1` over a real session (the IPC gate, then the client's
    //! point lookup and traversal) with a dispatcher that counts what reaches it.

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use heimdall_contract::event::{Cursor, EventFilter};
    use heimdall_contract::ids::EnvironmentId;
    use heimdall_contract::ipc::{ClientHello, PrincipalInfo};
    use heimdall_contract::{PROTOCOL_VERSION, SchemaVersion};
    use heimdall_ipc::session::{
        ConnectionLimits, ControlConnection, Dispatcher, SessionInfo, SubscriptionStart,
        server_capabilities,
    };
    use tokio_util::sync::CancellationToken;

    use super::*;

    /// Answers `page` with two pages (`[1, 2]` then `[3]`) and `select` with every entry
    /// missing; counts every dispatched request.
    #[derive(Clone, Default)]
    struct Pages {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Dispatcher for Pages {
        async fn dispatch(
            &self,
            _session: &SessionInfo,
            request: Request,
        ) -> Envelope<serde_json::Value> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let Request::Inspect(r) = request else {
                return crate::output::error_value(error(Code::UsageError, "inspect only"));
            };
            let data = match (&r.select, &r.page) {
                (Some(s), None) => serde_json::json!({ "items": [], "missing": s.ids }),
                (None, Some(p)) if p.token.is_none() => {
                    serde_json::json!({ "items": [1, 2], "more": true, "next_page_token": "AAAA" })
                }
                (None, Some(_)) => serde_json::json!({ "items": [3], "more": false }),
                _ => serde_json::json!({ "items": [] }),
            };
            Envelope::ok(data)
        }

        async fn subscribe(
            &self,
            _session: &SessionInfo,
            _filter: EventFilter,
            _from: Option<Cursor>,
        ) -> Result<SubscriptionStart, Box<Envelope<ErrorData>>> {
            Err(Box::new(error(Code::UsageError, "no subscriptions")))
        }
    }

    /// ⟨PC4b⟩ Pages `[{b}, {a}]` then `[{c}]` (destinations `{destination_id, alias}`), and
    /// refuses the second page's token (`page_token_invalid`, as after a restore) the first
    /// `stale` times it is sent; counts every dispatched request.
    #[derive(Clone, Default)]
    struct Stale {
        calls: Arc<AtomicUsize>,
        stale: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Dispatcher for Stale {
        async fn dispatch(
            &self,
            _session: &SessionInfo,
            request: Request,
        ) -> Envelope<serde_json::Value> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let Request::Inspect(InspectRequest {
                page: Some(page), ..
            }) = request
            else {
                return crate::output::error_value(error(Code::UsageError, "pages only"));
            };
            let item =
                |id: &str, alias: &str| serde_json::json!({ "destination_id": id, "alias": alias });
            if page.token.is_none() {
                return Envelope::ok(serde_json::json!({
                    "items": [item("dst-a", "zeta"), item("dst-b", "alpha")],
                    "more": true,
                    "next_page_token": "AAAA",
                }));
            }
            let left = self.stale.load(Ordering::SeqCst);
            if left > 0 {
                self.stale.store(left - 1, Ordering::SeqCst);
                return crate::output::error_value(
                    heimdall_app::OpError::new(Code::UsageError, "stale".to_owned())
                        .with_reason(reason::PAGE_TOKEN_INVALID)
                        .with_effect(EffectStatus::None)
                        .into_envelope(),
                );
            }
            Envelope::ok(serde_json::json!({ "items": [item("dst-c", "mid")], "more": false }))
        }

        async fn subscribe(
            &self,
            _session: &SessionInfo,
            _filter: EventFilter,
            _from: Option<Cursor>,
        ) -> Result<SubscriptionStart, Box<Envelope<ErrorData>>> {
            Err(Box::new(error(Code::UsageError, "no subscriptions")))
        }
    }

    /// A session whose hello offers `offer`, served by `dispatcher`.
    async fn session<D: Dispatcher + 'static>(
        offer: BTreeSet<String>,
        dispatcher: D,
    ) -> ControlClient<tokio::io::DuplexStream> {
        let (server, stream) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let _ = ControlConnection::new(server, ConnectionLimits::default())
                .with_server_identity(
                    EnvironmentId::from_random_bytes([9; 16]),
                    PeerInfo {
                        name: "heimdall".into(),
                        version: "test".into(),
                    },
                )
                .serve(
                    PrincipalInfo::OsUserUnix { uid: 501 },
                    dispatcher,
                    CancellationToken::new(),
                )
                .await;
        });
        ControlClient::handshake_hello(
            stream,
            ClientHello {
                protocol: PROTOCOL_VERSION,
                schema_version: SchemaVersion::current(),
                client: PeerInfo {
                    name: "pages-test".into(),
                    version: "0".into(),
                },
                capabilities: offer,
                required: std::iter::once(capability::OPERATIONS_V1.to_owned()).collect(),
                interaction: InteractionMode::NonInteractive,
                remote_client: None,
            },
        )
        .await
        .unwrap()
    }

    fn a() -> Vec<String> {
        vec!["dst-a".into()]
    }

    fn select_one() -> Select {
        Select {
            ids: vec!["dst-a".into()],
            aliases: Vec::new(),
        }
    }

    /// `select_or_page_without_the_capability_is_schema_unsupported`: a session that did not
    /// negotiate `pages/1` sending `select` or `page` is answered `SCHEMA_UNSUPPORTED` by the
    /// session gate and never dispatched; the client's own helpers refuse it without sending.
    /// The same session still dispatches a whole read.
    #[tokio::test]
    async fn select_or_page_without_the_capability_is_schema_unsupported() {
        let mut offer = server_capabilities();
        assert!(
            offer.remove(capability::PAGES_V1),
            "the server offers pages/1"
        );
        let dispatcher = Pages::default();
        let mut client = session(offer, dispatcher.clone()).await;
        assert!(!client.server().capabilities.contains(capability::PAGES_V1));
        let forms = [
            pages_request(InspectSubject::Destinations, Some(select_one()), None),
            pages_request(
                InspectSubject::Destinations,
                None,
                Some(PageRequest::default()),
            ),
            pages_request(InspectSubject::Capabilities, Some(Select::default()), None),
        ];
        for request in forms {
            let env = client.request(request).await.unwrap();
            assert_eq!(env.code, Code::SchemaUnsupported, "{env:?}");
        }
        assert_eq!(
            dispatcher.calls.load(Ordering::SeqCst),
            0,
            "never dispatched"
        );
        let err = lookup(&mut client, InspectSubject::Destinations, &a(), &[])
            .await
            .unwrap_err();
        assert_eq!(err.code, Code::SchemaUnsupported);
        let err = traverse_on(
            &mut client,
            &traversal_of(InspectSubject::Destinations),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, Code::SchemaUnsupported);
        assert_eq!(dispatcher.calls.load(Ordering::SeqCst), 0, "nothing sent");
        let env = client
            .request(pages_request(InspectSubject::Destinations, None, None))
            .await
            .unwrap();
        assert_eq!(env.code, Code::Ok);
        assert_eq!(dispatcher.calls.load(Ordering::SeqCst), 1);
    }

    /// The CLI's and the TUI's hello (`ControlClient::handshake`, the server's set) offers
    /// `pages/1`, so their sessions negotiate it; the traversal follows `next_page_token`
    /// until the first page with `more: false`, and `select` answers `missing`.
    #[tokio::test]
    async fn traversal_follows_tokens_to_the_last_page() {
        let dispatcher = Pages::default();
        let mut client = session(server_capabilities(), dispatcher.clone()).await;
        assert!(client.server().capabilities.contains(capability::PAGES_V1));
        let items = traverse_on(
            &mut client,
            &traversal_of(InspectSubject::Destinations),
            Some(2),
        )
        .await
        .unwrap()
        .items;
        assert_eq!(items, [1, 2, 3].map(serde_json::Value::from));
        assert_eq!(dispatcher.calls.load(Ordering::SeqCst), 2);
        let selected = lookup(&mut client, InspectSubject::Destinations, &a(), &[])
            .await
            .unwrap();
        assert_eq!(selected.missing, ["dst-a"]);
    }

    /// ⟨PC4b⟩ `traversal_restarts_once_on_a_stale_token`: a page token refused partway
    /// (`page_token_invalid`) restarts the traversal from the first page, once, and it
    /// completes with every item exactly once, assembled as the whole read lists destinations
    /// (by alias, under `items`); refused again after the restart, the refusal is answered and
    /// nothing partial is.
    #[tokio::test]
    async fn traversal_restarts_once_on_a_stale_token() {
        let once = Stale::default();
        once.stale.store(1, Ordering::SeqCst);
        let mut client = session(server_capabilities(), once.clone()).await;
        let env = traverse_request(
            &mut client,
            traversal_of(InspectSubject::Destinations),
            None,
        )
        .await
        .unwrap();
        assert_eq!(env.code, Code::Ok);
        let aliases: Vec<&str> = env.data["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["alias"].as_str().unwrap())
            .collect();
        assert_eq!(aliases, ["alpha", "mid", "zeta"], "{}", env.data);
        assert_eq!(
            env.data.as_object().unwrap().len(),
            1,
            "no page field: {}",
            env.data
        );
        // First page, refused second, first again, second.
        assert_eq!(once.calls.load(Ordering::SeqCst), 4);

        let twice = Stale::default();
        twice.stale.store(2, Ordering::SeqCst);
        let mut client = session(server_capabilities(), twice.clone()).await;
        let refused = traverse_request(
            &mut client,
            traversal_of(InspectSubject::Destinations),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(refused.code, Code::UsageError);
        assert_eq!(
            refused.data["error"]["reason"],
            reason::PAGE_TOKEN_INVALID,
            "{:?}",
            refused.data
        );
        assert!(refused.data.get("items").is_none(), "nothing partial");
        assert_eq!(twice.calls.load(Ordering::SeqCst), 4, "restarted once only");
    }
}

#[cfg(test)]
#[path = "client_resolution_tests.rs"]
mod resolution_tests;
