//! The doctor (m02-plan U3; ADR-0007 §6; spec §10.2).
//!
//! The default run is **passive**: the `static` level only, plus local queries unless
//! `--no-local-exec`. It runs no configuration command, contacts no agent, provider or
//! network, and changes nothing. Every other level is explicit and recorded in a
//! `ProbeRecord`. `evaluate`, `host_verification` and `authentication` run the real
//! configuration tree, so without `allow_config_commands` they are always declined
//! (`config_commands_not_authorized`) before anything runs, and a tree the static pass
//! could not fully read declines them even with it (`config_not_fully_readable`).
//!
//! **What the static level reads:** the user and system configuration trees (through
//! `fs::BoundedSource`), `known_hosts` files, `.pub` files and private-key presence by
//! `stat` (identity selection), agent sockets by `stat` and `\\.\pipe\` by listing, the
//! Git files of §5.6, and the catalog facts the caller read from the store read-only
//! ([`LocalContext::catalog`]). With local queries: `<ssh> -V`, `ssh-keygen -F` and the
//! `git config`/`git var` queries, each contained and bounded at 10 s (`LOCAL_QUERY_TIMEOUT`).
//!
//! **Reporting rules:** paths are shown with `~` for the account home; command
//! directives (`ProxyCommand`, `LocalCommand`, `KnownHostsCommand`) are shown as
//! `<command>` with their file:line, never their text; a Git value never appears
//! (digest only). `--redact` replaces aliases with `alias-<n>` and host and user names
//! with `<redacted>`. The `executed_config_commands` of a probe record are the
//! constructs the static pass found **before** the run; they are never described as
//! complete, and [`INVENTORY_WORDING`] is the text every rendering uses.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use heimdall_contract::Timestamp;
use heimdall_contract::code::Code;
use heimdall_contract::doctor::{
    AliasDefinition, AliasObservation, ClientObservation, ClientSource as WireSource,
    ConfigFileObservation, ConfigFileRole, ConfigProvenance, Containment, DirectiveCertainty,
    DirectiveObservation, DoctorReport, Finding, FindingSeverity, GitObservation, GitScope,
    GitSshClassification, GitValueObservation, ProbeOutcome, ProbeRecord, ProjectionObservation,
    ProjectionState, finding,
};
use heimdall_contract::envelope::{NextAction, ResourceRef};
use heimdall_contract::provider::{
    EvidenceBasis, IdentityBacking, IdentitySelection, InteractionKind, ProbeLevel,
    ProviderAvailability, ProviderStatus,
};
use heimdall_contract::request::ConsumerKind;
use heimdall_contract::setup::ConflictKind;
use heimdall_sshconf::directive::{Keyword, KnownKeyword};
use heimdall_sshconf::edit::{BlockPosition, find_blocks};
use heimdall_sshconf::eval::{
    Evaluation, Invocation, OpenSshVersion, Query, Resolved, UnresolvedReason, Value, evaluate,
};
use heimdall_sshconf::include::{self, ConfigSet, Roots};
use heimdall_sshconf::limits::Limits;
use heimdall_sshconf::parse::Line;
use heimdall_sshconf::relevant::{
    Proxy, ProxyResolution, RelevantBehavior, executing_constructs, identity_selection_with_spans,
    relevant,
};

use crate::agents::{AgentEndpoint, EndpointLocator, EndpointSource, Presence, detect_agents};
use crate::clients::{ClientInventory, ClientKind, ClientSource, ClientsConfig, resolve_clients};
use crate::env::{Env, Platform};
use crate::fs::BoundedSource;
use crate::git::{
    DefaultGitSsh, MANAGED_GIT_FILE, managed_include_present, observe_global, observe_global_for,
    resolve_run_selection, winning_origin,
};
use crate::known_hosts::lookup_detailed;
use crate::local_query::{LocalQueries, version_text};
use crate::paths::SshPaths;
use crate::probe::{self, ProbeContext, ProbeHook, provenance};

/// ⟨M04 U2; ADR-0010 §1 item 5⟩ Whether Git's effective SSH client is one that cannot reach a
/// named pipe: on Windows, the Git for Windows bundled MSYS `ssh` (P-W03), which is what
/// Git runs unless `GIT_SSH_COMMAND`, `core.sshCommand` or `GIT_SSH` names another program
/// (the precedence `resolve_run_selection` applies). An override that names the bundled
/// program itself is still the bundled client. Pure: the inputs are the platform and the
/// classification already read; an undetermined reading never reports.
#[must_use]
pub fn git_client_cannot_reach_pipe(
    platform: Platform,
    classification: GitSshClassification,
) -> bool {
    platform.is_windows() && classification == GitSshClassification::BundledMsys
}

/// The wording every rendering of `executed_config_commands` uses (ADR-0007 §6; the
/// list is never complete).
pub const INVENTORY_WORDING: &str =
    "configuration commands found before the run; the run may have executed others";

/// The lowest client version M02 supports (in-box Windows 9.5p2; ADR-0004 E6).
pub const CLIENT_FLOOR: OpenSshVersion = OpenSshVersion {
    major: 9,
    minor: 5,
    portable: None,
};

/// More identity entries than this may exhaust the server's `MaxAuthTries` (default 6)
/// before the adopted key is offered.
pub const MAX_IDENTITY_ENTRIES: usize = 5;

/// Most aliases one doctor run evaluates from the configuration.
pub const MAX_ALIASES: usize = 256;

/// ⟨M08 U1b; U0-Q10⟩ The `alias_collision` message for a user `Host` line that names a managed
/// alias ([`crate::alias_collision`]). It names neither the alias (the subject does, and
/// `--redact` replaces it there) nor the line's text, and says nothing of how `ssh` matches
/// `Host` patterns.
pub const USER_HOST_LINE_MESSAGE: &str = "a Host line in your configuration, or in a file it includes, names this managed alias (compared without ASCII case); Heimdall renders its own section for the alias in its managed file, so rename or remove that line. Wildcard, negated and Match lines are not compared";

/// ⟨M08 U1b; U0-Q9⟩ The `alias_collision` message for a legacy catalog pair whose aliases
/// differ only in ASCII case (destination IDs only, never the aliases).
#[must_use]
pub fn catalog_case_pair_message(
    a: &heimdall_contract::ids::DestinationId,
    b: &heimdall_contract::ids::DestinationId,
) -> String {
    format!(
        "the catalog holds destinations {a} and {b}, whose aliases differ only in ASCII case; Heimdall's managed file cannot render both, so rename one (the catalog keeps the pair as it is and refuses any new one)"
    )
}

/// What the doctor runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorRequest {
    /// Levels requested; `static` is always performed.
    pub levels: BTreeSet<ProbeLevel>,
    /// `--allow-config-commands`: the owner's authorization for the real-tree levels.
    pub allow_config_commands: bool,
    /// `--alias`, or every alias when `None`.
    pub aliases: Option<Vec<String>>,
    /// Whether prompts are allowed.
    pub interactive: bool,
    /// `--no-local-exec` turns local queries off.
    pub local_queries: LocalQueries,
    /// `--redact`: display paths and names are redacted in the report.
    pub redact: bool,
}

impl DoctorRequest {
    /// The default passive run: `static` only, local queries on, non-interactive.
    #[must_use]
    pub fn passive() -> Self {
        Self {
            levels: BTreeSet::from([ProbeLevel::Static]),
            allow_config_commands: false,
            aliases: None,
            interactive: false,
            local_queries: LocalQueries::Enabled,
            redact: false,
        }
    }
}

/// An identity of the catalog, as the caller read it from the store read-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogIdentity {
    /// The adopted public key's path (identity selection's `adopted`).
    pub public_key_path: PathBuf,
    /// Its fingerprint (`SHA256:…`), when recorded.
    pub fingerprint: Option<String>,
    /// Its current interaction: `none` only while a live declaration covers it.
    pub interaction: InteractionKind,
    /// The provider endpoint it is used through, when recorded.
    pub endpoint: Option<EndpointLocator>,
}

/// An alias of the catalog (managed or observed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogAlias {
    /// The alias.
    pub alias: String,
    /// `managed` or `observed`.
    pub definition: AliasDefinition,
    /// Its identity, when one is adopted for it.
    pub identity: Option<CatalogIdentity>,
}

/// The local facts a doctor run reads.
#[derive(Clone)]
pub struct LocalContext {
    /// SSH configuration locations.
    pub paths: SshPaths,
    /// The environment snapshot.
    pub env: Env,
    /// The platform.
    pub platform: Platform,
    /// `config.toml` `[clients]`.
    pub clients: ClientsConfig,
    /// Read bounds.
    pub limits: Limits,
    /// Test-only probe hook (env-gated through the test configuration; `None` in
    /// production).
    pub probe_hook: Option<Arc<dyn ProbeHook>>,
    /// Test configuration only (ADR-0007 §9): the isolation arguments put on every
    /// client a probe runs (`-F <scratch config>`, the scratch known-hosts files,
    /// `BatchMode`). When set, the system file is not read, as `-F` drops it (F6).
    /// `None` in production, where ssh reads the real tree.
    pub client_isolation: Option<Vec<OsString>>,
    /// The catalog's aliases and identities, read by the caller from the store
    /// read-only; empty when the store could not be read.
    pub catalog: Vec<CatalogAlias>,
    /// The Heimdall-managed include file P, when known (its role is `managed`).
    pub managed_file: Option<PathBuf>,
    /// ⟨M06 W5 `w5o`⟩ The existing-access aliases whose destination has approved routes
    /// that only the route helper can use, read by the caller from the store read-only.
    /// Empty by default: the doctor then reports no such finding.
    pub routes_unused: std::collections::BTreeSet<String>,
    /// ⟨M03⟩ The managed facts the caller read from the store read-only and the
    /// managed directories to check (m03-plan U12; [`ManagedFacts`]). Empty by default:
    /// the doctor then reports no M03 finding.
    pub managed: ManagedFacts,
    /// ⟨M08 U1b; U0-Q9, ASK-Q9⟩ The legacy catalog pairs whose aliases differ only in ASCII
    /// case, as destination IDs (`heimdall_store::Txn::destination_alias_case_collisions`),
    /// read by the caller from the store read-only. Empty by default: the doctor then reports
    /// no such pair. Reported (`alias_collision`), never rewritten.
    pub alias_case_collisions: Vec<(
        heimdall_contract::ids::DestinationId,
        heimdall_contract::ids::DestinationId,
    )>,
}

/// ⟨M03⟩ A managed alias whose pair prefers managed certificates, whose projection is
/// applied, and whose slot no binding holds (ADR-0008 D10 item 2; §17.4 item 12): its
/// ordinary `ssh <alias>` fails closed until a binding holds the slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeSlot {
    /// The alias.
    pub alias: String,
    /// Its destination.
    pub destination: heimdall_contract::ids::DestinationId,
}

/// ⟨M03⟩ What the doctor reads for its M03 findings (m03-plan §5 item 14). The caller
/// fills it read-only (the store opened read-only; the runtime is never started), and
/// [`run`] only reports: nothing is created, changed or repaired.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManagedFacts {
    /// The managed aliases whose slot is free (`slot_free`).
    pub free_slots: Vec<FreeSlot>,
    /// The managed directory trees to check (`managed_dir_unsafe`, ADR-0008 §17.20
    /// item 15): each an anchor (the runtime or state directory) and the managed level
    /// under it (`b`, `managed`). A tree whose level does not exist is not checked.
    pub dirs: Vec<(PathBuf, String)>,
    /// ⟨§17.25 item 13⟩ The `verified` enrollments whose verification evidence is no
    /// longer fresh, or was never recorded (`enrollment_evidence_stale`).
    pub stale_evidence: Vec<EnrollmentFact>,
    /// ⟨§17.25 item 13⟩ The `verified` enrollments whose last re-verification ended
    /// inconclusive, so they kept their earlier evidence (`reverification_inconclusive`).
    pub inconclusive_reverifications: Vec<EnrollmentFact>,
    /// ⟨W-RC1, ruling 17⟩ The enrollments whose removal or rollback left an identical line
    /// without Heimdall's marker (`enrollment_unmarked_line_remains`).
    pub unmarked_lines: Vec<UnmarkedLineFact>,
}

/// ⟨W-RC1, the orchestrator's ruling 17⟩ An enrollment whose removal or rollback took out
/// Heimdall's marked line and left an identical line without the marker, which grants the
/// same access. Read from the store read-only: identifiers, the registry's display path
/// (replaced under `--redact`) and line numbers, never the line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmarkedLineFact {
    /// The enrollment.
    pub enrollment: heimdall_contract::ids::EnrollmentId,
    /// Its marker (`heimdall:<enrollment-id>`).
    pub marker: String,
    /// Its destination.
    pub destination: heimdall_contract::ids::DestinationId,
    /// Its state (`removed` or `verification_failed`).
    pub state: heimdall_contract::enrollment::EnrollmentState,
    /// The registry (display form).
    pub registry: String,
    /// The registry's lines (1-based) that are identical to the line without its marker.
    pub lines: Vec<u64>,
    /// ⟨W-RC1, ruling 21⟩ When the removal or rollback observed them (the record's last
    /// update): the finding is a dated observation, never re-checked on the server.
    pub observed_at: heimdall_contract::Timestamp,
}

/// ⟨M03⟩ One enrollment a doctor finding names (ADR-0008 §17.25 item 13), read from the
/// store read-only. It carries identifiers and times only: no host, user or alias name,
/// so `--redact` has nothing in it to replace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentFact {
    /// The enrollment.
    pub enrollment: heimdall_contract::ids::EnrollmentId,
    /// Its marker (`heimdall:<enrollment-id>`).
    pub marker: String,
    /// Its destination.
    pub destination: heimdall_contract::ids::DestinationId,
    /// Until when its recorded evidence is (or was) fresh; `None` when none is recorded.
    pub fresh_until: Option<heimdall_contract::Timestamp>,
    /// The re-verification operation, when one is named.
    pub operation: Option<heimdall_contract::ids::OperationId>,
    /// The inconclusive result's reason (`verification_inconclusive`,
    /// `destination_clock_skew`, `ca_not_held`), while its operation is still recorded.
    pub reason: Option<String>,
}

/// ⟨M03⟩ The command that re-verifies an enrollment (`heimdall enroll verify <id>`).
#[must_use]
pub fn reverify_command(enrollment: &heimdall_contract::ids::EnrollmentId) -> String {
    format!("heimdall enroll verify {enrollment}")
}

impl std::fmt::Debug for LocalContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalContext")
            .field("platform", &self.platform)
            .field("probe_hook", &self.probe_hook.is_some())
            .finish_non_exhaustive()
    }
}

impl LocalContext {
    /// A context with no hook, no test isolation, an empty catalog and no managed
    /// file.
    #[must_use]
    pub fn new(
        paths: SshPaths,
        env: Env,
        platform: Platform,
        clients: ClientsConfig,
        limits: Limits,
    ) -> Self {
        Self {
            paths,
            env,
            platform,
            clients,
            limits,
            probe_hook: None,
            client_isolation: None,
            catalog: Vec::new(),
            managed_file: None,
            routes_unused: std::collections::BTreeSet::new(),
            managed: ManagedFacts::default(),
            alias_case_collisions: Vec::new(),
        }
    }

    /// The local account name for `%u` and `Match localuser` ([`local_account`]):
    /// `None` when the account cannot be established.
    #[must_use]
    pub fn local_user(&self) -> Option<String> {
        local_account()
    }

    /// The roots ssh reads: the user file, and the system file unless the test
    /// isolation passes `-F`; P's path, when known, gives its values the `managed`
    /// role (ADR-0007 §12.15 item 3a).
    #[must_use]
    pub fn roots(&self) -> Roots {
        let roots = crate::agents::roots_for(&self.paths, self.client_isolation.is_none());
        match &self.managed_file {
            Some(p) => roots.with_managed(p.clone()),
            None => roots,
        }
    }

    /// P_git, Heimdall's managed Git file: `gitconfig` beside P in Heimdall's
    /// configuration directory (ADR-0007 §5.6). `None` when P's path is not known.
    #[must_use]
    pub fn managed_git_file(&self) -> Option<PathBuf> {
        self.managed_file
            .as_deref()
            .and_then(Path::parent)
            .map(|dir| dir.join(MANAGED_GIT_FILE))
    }

    /// The catalog alias `alias`, if any.
    #[must_use]
    pub fn catalog_alias(&self, alias: &str) -> Option<&CatalogAlias> {
        self.catalog.iter().find(|c| c.alias == alias)
    }

    /// The catalog identity adopted for `alias`, if any.
    #[must_use]
    pub fn catalog_identity(&self, alias: &str) -> Option<&CatalogIdentity> {
        self.catalog_alias(alias).and_then(|c| c.identity.as_ref())
    }

    fn source(&self) -> BoundedSource {
        BoundedSource::new(self.paths.clone(), self.env.clone(), self.limits)
    }
}

/// ADR-0007 §12.25 item 2 (T02): the local account name for `%u` and `Match
/// localuser`, from the OS account database as OpenSSH computes it
/// (`sys::account_name`, `getpwuid_r(getuid())`), never from `USER`, `USERNAME` or
/// `LOGNAME`. `None` when the account cannot be established: a failed lookup, an empty
/// name, or an unsupported platform. Every query
/// builder (projection observe and preview, the pre-launch check, the probes and the
/// doctor) then evaluates with `Query::local_user` `None`, never an empty name: only
/// the conditions that read the account (`Match localuser`, `Match user` on the local
/// account, `%u`, `%r`) are undetermined (ADR-0007 §12.28 item 3).
#[must_use]
pub fn local_account() -> Option<String> {
    #[cfg(any(unix, windows))]
    {
        crate::sys::account_name().ok().filter(|n| !n.is_empty())
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Whether the configuration `evaluation` read can depend on the local account name
/// (ADR-0007 §12.25 item 2): a `Match` line with a `localuser` or `user` criterion
/// (`Match user` compares with the local account when no `User` is in force), or an
/// `Include` argument with a `%u` or `%r` token. Read over every file the evaluation
/// visited, whatever its sections' conditions, so a line in a section that does not
/// apply still counts (the conservative reading). It decides nothing (the evaluator
/// leaves only the affected conditions undetermined, §12.28 item 3); the doctor uses it
/// to say why a selection is undetermined.
#[must_use]
pub fn reads_local_account(set: &ConfigSet, evaluation: &Evaluation) -> bool {
    evaluation.files.keys().any(|id| {
        set.file(*id).is_some_and(|file| {
            file.lines.iter().any(|line| match line {
                Line::Directive(d) => match &d.keyword {
                    Keyword::Known(KnownKeyword::Match) => d.args.iter().any(|a| {
                        let a = a.trim_start_matches('!').to_ascii_lowercase();
                        let criterion = a.split('=').next().unwrap_or_default();
                        criterion == "localuser" || criterion == "user"
                    }),
                    Keyword::Known(KnownKeyword::Include) => {
                        d.args.iter().any(|a| a.contains("%u") || a.contains("%r"))
                    }
                    _ => false,
                },
                _ => false,
            })
        })
    })
}

/// ADR-0007 §12.26 item 7: `path` for display, `~/…` when it lies under the account
/// `home`. Both are canonicalized before the comparison, so a home reached through a
/// symlink (`/var` against `/private/var`, as on macOS) still shows as `~/…`; the
/// written forms are compared too. A path outside the home is shown as given. `/`
/// separators. The account home's absolute path, and so the account name it holds,
/// never appears for a path under it.
#[must_use]
pub fn path_display(path: &Path, home: &Path) -> String {
    let text = |p: &Path| p.to_string_lossy().replace('\\', "/");
    if home.as_os_str().is_empty() {
        return text(path);
    }
    let tilde = |rest: &Path| {
        if rest.as_os_str().is_empty() {
            "~".to_owned()
        } else {
            format!("~/{}", text(rest))
        }
    };
    let canonical_home = crate::fs::canonical_path(home).ok();
    let canonical_path = crate::fs::canonical_path(path).ok();
    let candidates = [
        (Some(path), Some(home)),
        (Some(path), canonical_home.as_deref()),
        (canonical_path.as_deref(), Some(home)),
        (canonical_path.as_deref(), canonical_home.as_deref()),
    ];
    for (p, h) in candidates {
        if let (Some(p), Some(h)) = (p, h)
            && let Ok(rest) = p.strip_prefix(h)
        {
            return tilde(rest);
        }
    }
    text(path)
}

/// ADR-0007 §12.30 item 10: `path` (a path as the configuration names it) for display:
/// `~/…` under the account home, the home's canonical form included; anything else as
/// given.
fn written_display(ctx: &LocalContext, path: &Path) -> String {
    let plain = ctx.paths.display(path);
    if plain.starts_with('~') {
        plain
    } else {
        path_display(path, &ctx.paths.account_home)
    }
}

/// ADR-0007 §12.30 item 10: `span` as file:line with its file as written
/// ([`ConfigSet::written_path_of`]), never in its canonical form; a root's span keeps
/// [`provenance`]'s root path.
fn written_provenance(
    ctx: &LocalContext,
    set: &ConfigSet,
    roots: &Roots,
    span: heimdall_sshconf::parse::Span,
) -> ConfigProvenance {
    match set.written_path_of(span.source) {
        Some(path) => ConfigProvenance {
            path_display: written_display(ctx, path),
            line: span.line,
        },
        None => provenance(ctx, set, roots, span),
    }
}

/// ADR-0007 §12.26 item 7: `provenance` shown through [`path_display`]. A display
/// that already starts at `~` is kept; any other is read as the path it shows (the
/// evaluator's display of a file it could not place under the home it was given) and
/// shown again, so a home behind a symlink is still `~/…`.
pub fn redisplay(provenance: &mut ConfigProvenance, home: &Path) {
    if !provenance.path_display.starts_with('~') {
        provenance.path_display = path_display(Path::new(&provenance.path_display), home);
    }
}

/// [`redisplay`] over every provenance of `observation` (its directives and its
/// identity selection's entries).
pub fn redisplay_observation(observation: &mut AliasObservation, home: &Path) {
    for d in &mut observation.behavior {
        for p in &mut d.provenance {
            redisplay(p, home);
        }
    }
    if let Some(report) = observation.identity_selection.as_mut() {
        for p in report
            .entries
            .iter_mut()
            .filter_map(|e| e.provenance.as_mut())
        {
            redisplay(p, home);
        }
    }
}

/// ADR-0007 §12.25 item 1 (T01): `alias`'s static observation under each invocation
/// profile a launch can use, `Shell`, `Exec(None)` and `Subsystem("sftp")` (the
/// consent profile set, `Invocation::consent_profiles`), each named by
/// `Invocation::profile_name`, in that order. The doctor's static level for the alias
/// alone: passive, no local query and no client version query (the floor version), no
/// finding kept. With the local account unknown (T02) a profile whose configuration
/// reads it is undetermined; every provenance is shown through [`path_display`].
#[must_use]
pub fn alias_profiles(ctx: &LocalContext, alias: &str) -> Vec<(String, AliasObservation)> {
    let mut request = DoctorRequest::passive();
    request.aliases = Some(vec![alias.to_owned()]);
    request.local_queries = LocalQueries::Disabled;
    let mut d = Doctor {
        ctx,
        request: &request,
        findings: Vec::new(),
        probes: Vec::new(),
    };
    let mut set = ConfigSet::new();
    let catalog = ctx.catalog_alias(alias);
    Invocation::consent_profiles()
        .into_iter()
        .map(|invocation| {
            let name = invocation.profile_name();
            let (observation, _) = d.alias(&mut set, alias, catalog, None, invocation);
            (name, observation)
        })
        .collect()
}

/// Run the doctor.
#[must_use]
pub fn run(ctx: &LocalContext, request: &DoctorRequest) -> DoctorReport {
    let started_at = Timestamp::now();
    let t0 = std::time::Instant::now();
    let mut d = Doctor {
        ctx,
        request,
        findings: Vec::new(),
        probes: Vec::new(),
    };
    let inventory = resolve_clients(&ctx.env, &ctx.paths, &ctx.clients, request.local_queries);
    let clients = d.clients(&inventory);
    let ssh_version = inventory.selected(ClientKind::Ssh).and_then(|c| c.version);
    let (config_files, config_aliases) = d.config_files();
    d.catalog_case_pairs();
    d.home_mismatch();
    let projection = d.projection();
    let agents = detect_agents(&ctx.env, &ctx.paths, ctx.platform);
    let providers = d.providers(&agents);
    // Keep the catalog's iteration order and the first definition of each
    // alias, as in LocalContext::catalog_alias. Build the lookup once per pass.
    let mut catalog = HashMap::with_capacity(ctx.catalog.len());
    for entry in &ctx.catalog {
        catalog.entry(entry.alias.as_str()).or_insert(entry);
    }
    let aliases_to_check = match &request.aliases {
        Some(list) => list.iter().map(String::as_str).collect(),
        None => {
            let mut names: Vec<_> = ctx.catalog.iter().map(|c| c.alias.as_str()).collect();
            let limit = MAX_ALIASES.saturating_sub(names.len());
            names.extend(
                config_aliases
                    .iter()
                    .map(String::as_str)
                    .filter(|alias| !catalog.contains_key(*alias))
                    .take(limit),
            );
            names
        }
    };
    let mut aliases = Vec::with_capacity(aliases_to_check.len());
    // Only the explicit network probe needs an evaluation after this loop.
    let network = request.levels.contains(&ProbeLevel::Network);
    let mut evaluations = HashMap::new();
    let mut set = ConfigSet::new();
    for &alias in &aliases_to_check {
        let (obs, evaluation) = d.alias(
            &mut set,
            alias,
            catalog.get(alias).copied(),
            ssh_version,
            Invocation::Shell,
        );
        aliases.push(obs);
        if network {
            evaluations.insert(alias, evaluation);
        }
    }
    let git = d.git(&inventory, &agents);
    d.slot_free(&aliases);
    d.managed_dirs();
    d.enrollment_findings();
    // The static level's own record: nothing configured ran, nothing was contacted
    // or changed; local queries ran contained.
    let mut static_record = probe::record(ProbeLevel::Static, "*", started_at);
    static_record.duration_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    static_record.containment =
        if request.local_queries == LocalQueries::Enabled && !inventory.candidates.is_empty() {
            if cfg!(windows) {
                Containment::JobObject
            } else {
                Containment::ProcessGroup
            }
        } else {
            Containment::None
        };
    d.probes.push(static_record);
    d.explicit_levels(&aliases_to_check, &evaluations, &agents, &inventory);
    let mut levels_performed = BTreeSet::new();
    let mut levels_declined = BTreeSet::new();
    for r in &d.probes {
        if r.outcome == ProbeOutcome::Declined {
            levels_declined.insert(r.level);
        } else {
            levels_performed.insert(r.level);
        }
    }
    let mut report = DoctorReport {
        levels_performed,
        levels_declined,
        clients,
        config_files,
        aliases,
        providers,
        projection,
        git,
        findings: d.findings,
        probes: d.probes,
    };
    if request.redact {
        redact(&mut report);
    }
    report
}

struct Doctor<'a> {
    ctx: &'a LocalContext,
    request: &'a DoctorRequest,
    findings: Vec<Finding>,
    probes: Vec<ProbeRecord>,
}

/// ⟨M06 W5 `w5n`⟩ Whether P (at `managed_file`) renders `alias` through Heimdall's route
/// helper: its own `Host <alias>` section holds a `ProxyCommand` line (the helper is the
/// only `ProxyCommand` P ever renders, ADR-0012 §5.3). An unreadable or absent P: no.
#[must_use]
pub fn helper_alias(managed_file: Option<&Path>, alias: &str) -> bool {
    matches!(
        projected_pin(managed_file, alias),
        Some(ProjectedPin::Helper { .. })
    )
}

pub(crate) enum ProjectedPin {
    Helper {
        key_alias: Option<String>,
    },
    Native {
        jump: Option<String>,
        key_alias: Option<String>,
    },
    OwnerKnownHosts,
}

impl ProjectedPin {
    fn status(&self, evaluation: &Evaluation) -> heimdall_sshconf::routes::StaticPin {
        use heimdall_sshconf::routes::{
            StaticPin, native_pin_status, native_route_status, static_pin_status,
        };
        match self {
            Self::Helper { .. } => static_pin_status(evaluation),
            Self::Native { jump, .. } => native_pin_status(evaluation)
                .worse(native_route_status(evaluation, jump.as_deref())),
            Self::OwnerKnownHosts => StaticPin::Holds,
        }
    }

    pub(crate) fn has_approved_key(&self, managed_file: Option<&Path>) -> bool {
        let (Self::Native {
            key_alias: Some(name),
            ..
        }
        | Self::Helper {
            key_alias: Some(name),
        }) = self
        else {
            return true;
        };
        managed_file
            .and_then(Path::parent)
            .and_then(|dir| {
                let file = dir.join("keys").join(crate::projection::HOST_PINS_FILE);
                crate::fs::read_bounded(&file, Limits::default().file_bytes).ok()
            })
            .is_some_and(|source| {
                source.bytes.split(|byte| *byte == b'\n').any(|line| {
                    line.split(|byte| byte.is_ascii_whitespace()).next() == Some(name.as_bytes())
                })
            })
    }

    pub(crate) fn status_with_jump(
        &self,
        evaluation: &Evaluation,
        managed_file: Option<&Path>,
        evaluate_jump: impl FnOnce(&str) -> Evaluation,
    ) -> heimdall_sshconf::routes::StaticPin {
        use heimdall_sshconf::routes::StaticPin;
        let status = self.status(evaluation);
        if status == StaticPin::Holds
            && let Self::Native {
                jump: Some(jump), ..
            } = self
        {
            match projected_pin(managed_file, jump) {
                Some(pin @ Self::Native { jump: None, .. })
                    if pin.has_approved_key(managed_file) =>
                {
                    pin.status(&evaluate_jump(jump))
                }
                _ => StaticPin::Defeated("proxyjump"),
            }
        } else {
            status
        }
    }
}

pub(crate) fn projected_pin(managed_file: Option<&Path>, alias: &str) -> Option<ProjectedPin> {
    let bytes = crate::fs::read_bounded(managed_file?, Limits::default().file_bytes)
        .ok()?
        .bytes;
    let text = std::str::from_utf8(&bytes).ok()?;
    let mut inside = false;
    let mut helper = false;
    let mut key_alias = None;
    let mut jump = None;
    let mut managed_slot = false;
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("Host ") {
            if inside {
                break;
            }
            inside = name.trim() == alias;
        } else if inside {
            let line = line.trim_start();
            helper |= line.starts_with("ProxyCommand ");
            if let Some(alias) = line.strip_prefix("ProxyJump ") {
                jump = Some(alias.to_owned());
            }
            if let Some(name) = line.strip_prefix("HostKeyAlias ")
                && name.starts_with(heimdall_sshconf::routes::HOST_KEY_ALIAS_PREFIX)
            {
                key_alias = Some(name.to_owned());
            }
            managed_slot |= line.starts_with("IdentityFile ")
                && line.contains("/managed/")
                && line.ends_with("/cert.pub\"");
            managed_slot |= line.starts_with("CertificateFile ");
        }
    }
    if helper {
        Some(ProjectedPin::Helper { key_alias })
    } else if key_alias.is_some() || managed_slot {
        Some(ProjectedPin::Native { jump, key_alias })
    } else {
        inside.then_some(ProjectedPin::OwnerKnownHosts)
    }
}

pub(crate) fn catalog_host_trust_finding(alias: &str, subject_id: &str, required: bool) -> Finding {
    let reason = heimdall_contract::envelope::reason::HOST_TRUST_UNDETERMINED;
    let (severity, message) = if required {
        (
            FindingSeverity::Problem,
            format!(
                "`{alias}` is not ready because its host key is not approved in Heimdall's catalog. Approve or verify the destination's host key."
            ),
        )
    } else {
        (
            FindingSeverity::Info,
            format!(
                "`{alias}` has no approved host key in Heimdall's catalog. Your own `known_hosts` verifies it."
            ),
        )
    };
    Finding {
        code: reason.to_owned(),
        severity,
        subject: subject("destination", Some(subject_id)),
        level: ProbeLevel::Static,
        provenance: None,
        message,
        next: next("review_host_trust"),
        reason: Some(reason.to_owned()),
    }
}

fn subject(kind: &str, id: Option<&str>) -> ResourceRef {
    ResourceRef {
        kind: kind.to_owned(),
        id: id.map(str::to_owned),
    }
}

fn next(action: &str) -> NextAction {
    NextAction {
        action: action.to_owned(),
        ..NextAction::default()
    }
}

impl Doctor<'_> {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        code: &str,
        severity: FindingSeverity,
        subject: ResourceRef,
        level: ProbeLevel,
        provenance: Option<ConfigProvenance>,
        message: impl Into<String>,
        action: &str,
        reason: Option<&str>,
    ) {
        self.findings.push(Finding {
            code: code.to_owned(),
            severity,
            subject,
            level,
            provenance,
            message: message.into(),
            next: next(action),
            reason: reason.map(str::to_owned),
        });
    }

    fn clients(&mut self, inventory: &ClientInventory) -> Vec<ClientObservation> {
        let home = &self.ctx.paths.account_home;
        let out: Vec<ClientObservation> = inventory
            .candidates
            .iter()
            .map(|c| ClientObservation {
                consumer: match c.kind {
                    ClientKind::Ssh => ConsumerKind::Ssh,
                    ClientKind::Scp => ConsumerKind::Scp,
                    ClientKind::Sftp => ConsumerKind::Sftp,
                    ClientKind::Git => ConsumerKind::Git,
                    ClientKind::SshKeygen => ConsumerKind::SshKeygen,
                },
                path_display: crate::paths::display_path(home, &c.path),
                source: match c.source {
                    ClientSource::Path => WireSource::Path,
                    ClientSource::System32 => WireSource::System32,
                    ClientSource::GitBundled => WireSource::GitBundled,
                    ClientSource::Configured => WireSource::Configured,
                },
                version: c
                    .version
                    .as_ref()
                    .map(|v| format!("OpenSSH_{}", version_text(v))),
                sha256: c.sha256.clone(),
                selected: c.selected,
            })
            .collect();
        match inventory.selected(ClientKind::Ssh) {
            None => self.add(
                finding::CLIENT_NOT_FOUND,
                FindingSeverity::Problem,
                subject("executable", Some("ssh")),
                ProbeLevel::Static,
                None,
                "no ssh client was found on PATH or in config.toml [clients]",
                "change_client",
                None,
            ),
            Some(ssh) => {
                if let Some(v) = ssh.version
                    && v < CLIENT_FLOOR
                {
                    self.add(
                        finding::CLIENT_UNSUPPORTED_VERSION,
                        FindingSeverity::Problem,
                        subject("executable", Some("ssh")),
                        ProbeLevel::Static,
                        None,
                        format!(
                            "the selected ssh is OpenSSH {}, below the supported floor 9.5",
                            version_text(&v)
                        ),
                        "change_client",
                        None,
                    );
                }
            }
        }
        out
    }

    /// Read both trees once: the file inventory (role, readability, digest, size),
    /// the encoding, permission, missing-include and bound findings, and the literal
    /// `Host` aliases.
    fn config_files(&mut self) -> (Vec<ConfigFileObservation>, Vec<String>) {
        let ctx = self.ctx;
        let source = ctx.source();
        let digesting = probe::snapshot::Digesting::new(&source);
        let roots = ctx.roots();
        let mut set = ConfigSet::new();
        let record = include::record(&mut set, &digesting, &roots, &ctx.limits, &|_| None);
        let digests = digesting.into_digests();
        let managed = ctx
            .managed_file
            .as_ref()
            .and_then(|p| crate::fs::canonical_path(p).ok());
        let mut files: Vec<ConfigFileObservation> = Vec::new();
        let mut seen = BTreeSet::new();
        let mut aliases: Vec<String> = Vec::new();
        let mut seen_aliases = HashSet::new();
        for visit in &record.visits {
            if !seen.insert(visit.canonical.clone()) {
                continue;
            }
            let role = if managed.as_ref() == Some(&visit.canonical) {
                ConfigFileRole::Managed
            } else if visit.depth > 0 {
                ConfigFileRole::Included
            } else if visit.origin == include::Origin::System {
                ConfigFileRole::System
            } else {
                ConfigFileRole::User
            };
            // ADR-0007 §12.30 item 10: the path as the configuration names it (the
            // written path), never its canonical form.
            let display = written_display(
                ctx,
                set.written_path_of(visit.source)
                    .unwrap_or(visit.canonical.as_path()),
            );
            let (sha, bytes) = digests
                .get(&visit.canonical)
                .map_or((None, None), |(d, n)| (Some(d.clone()), Some(*n)));
            files.push(ConfigFileObservation {
                path_display: display.clone(),
                role,
                readable: true,
                sha256: sha,
                bytes,
            });
            if let Some(file) = set.file(visit.source) {
                if file.had_bom {
                    self.add(
                        finding::UNSUPPORTED_ENCODING,
                        FindingSeverity::Warning,
                        subject("config", Some(&display)),
                        ProbeLevel::Static,
                        Some(ConfigProvenance {
                            path_display: display.clone(),
                            line: 1,
                        }),
                        "the file starts with a UTF-8 byte-order mark, which OpenSSH reads as part of the first keyword",
                        "review_config",
                        Some("byte_order_mark"),
                    );
                }
                if role != ConfigFileRole::Managed {
                    for line in &file.lines {
                        if let Line::Directive(dir) = line
                            && matches!(dir.keyword, Keyword::Known(KnownKeyword::Host))
                        {
                            for pat in &dir.args {
                                if aliases.len() < MAX_ALIASES
                                    && !pat.contains(['*', '?', '!', '%'])
                                    && probe::alias_is_usable(pat)
                                    && seen_aliases.insert(pat.as_str())
                                {
                                    aliases.push(pat.clone());
                                }
                            }
                        }
                    }
                }
            }
            self.permissions(&visit.canonical, &display, visit.origin);
        }
        for failure in &record.failures {
            let display = written_display(ctx, &failure.path);
            if seen.insert(failure.path.clone()) {
                files.push(ConfigFileObservation {
                    path_display: display.clone(),
                    role: if failure.at.is_none() {
                        if failure.origin == include::Origin::System {
                            ConfigFileRole::System
                        } else {
                            ConfigFileRole::User
                        }
                    } else {
                        ConfigFileRole::Included
                    },
                    readable: false,
                    sha256: None,
                    bytes: None,
                });
            }
            let prov = failure
                .at
                .map(|span| written_provenance(ctx, &set, &roots, span));
            let (code, reason) = if failure.error.is_bound() {
                (finding::BOUND_EXCEEDED, None)
            } else {
                (finding::INCLUDE_MISSING, Some("unreadable"))
            };
            self.add(
                code,
                FindingSeverity::Problem,
                subject("config", Some(&display)),
                ProbeLevel::Static,
                prov,
                "a configuration file could not be read within the bounds; probes that run the real tree are declined",
                "review_config",
                reason,
            );
        }
        for inc in &record.includes {
            let literal = inc
                .arg
                .pattern
                .as_ref()
                .is_some_and(|p| !p.to_string_lossy().contains(['*', '?', '[']));
            let prov = written_provenance(ctx, &set, &roots, inc.span);
            match &inc.arg.matches {
                Ok(m) if m.is_empty() && literal => self.add(
                    finding::INCLUDE_MISSING,
                    FindingSeverity::Warning,
                    subject("config", Some(&prov.path_display)),
                    ProbeLevel::Static,
                    Some(prov),
                    "an Include names a file that does not exist; ssh skips it",
                    "review_config",
                    None,
                ),
                Err(e) => {
                    let bound = matches!(e, include::ArgError::Glob(g) if g.is_bound());
                    self.add(
                        if bound {
                            finding::BOUND_EXCEEDED
                        } else {
                            finding::INCLUDE_MISSING
                        },
                        FindingSeverity::Problem,
                        subject("config", Some(&prov.path_display)),
                        ProbeLevel::Static,
                        Some(prov),
                        "an Include path could not be expanded statically",
                        "review_config",
                        Some("unresolved"),
                    );
                }
                Ok(_) => {}
            }
        }
        // ⟨M08 U1b; U0-Q10⟩ A user `Host` line, in the user's configuration or a file it
        // includes, that names a managed alias as an exact literal, compared without ASCII
        // case (`crate::alias_collision`; wildcards and `Match` lines are out of scope).
        let managed: Vec<&str> = ctx
            .catalog
            .iter()
            .filter(|c| c.definition == AliasDefinition::Managed)
            .map(|c| c.alias.as_str())
            .collect();
        for line in crate::alias_collision::user_host_lines(&set, &record, &managed) {
            let prov = written_provenance(ctx, &set, &roots, line.span);
            self.add(
                finding::ALIAS_COLLISION,
                FindingSeverity::Warning,
                subject("destination", Some(&line.alias)),
                ProbeLevel::Static,
                Some(prov),
                USER_HOST_LINE_MESSAGE,
                "review_config",
                None,
            );
        }
        (files, aliases)
    }

    /// ⟨M08 U1b; U0-Q9, ASK-Q9⟩ `alias_collision` for each legacy catalog pair whose aliases
    /// differ only in ASCII case ([`LocalContext::alias_case_collisions`]): Heimdall's renderer
    /// refuses such a pair, so the projection cannot be rendered until one is renamed.
    /// Reported only; the catalog is never rewritten.
    fn catalog_case_pairs(&mut self) {
        for (a, b) in self.ctx.alias_case_collisions.clone() {
            self.add(
                finding::ALIAS_COLLISION,
                FindingSeverity::Problem,
                subject("destination", Some(a.as_str())),
                ProbeLevel::Static,
                None,
                catalog_case_pair_message(&a, &b),
                "review_config",
                None,
            );
        }
    }

    #[cfg(unix)]
    fn permissions(&mut self, path: &Path, display: &str, origin: include::Origin) {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = std::fs::metadata(path) else {
            return;
        };
        let foreign_owner = meta.uid() != crate::sys::current_uid() && meta.uid() != 0;
        if origin == include::Origin::User && (meta.mode() & 0o022 != 0 || foreign_owner) {
            self.add(
                finding::CONFIG_PERMISSIONS_UNSAFE,
                FindingSeverity::Problem,
                subject("config", Some(display)),
                ProbeLevel::Static,
                None,
                "the file is writable by another user or not owned by you; ssh refuses such a user configuration",
                "review_config",
                None,
            );
        }
    }

    #[cfg(not(unix))]
    fn permissions(&mut self, _path: &Path, _display: &str, _origin: include::Origin) {}

    /// ADR-0007 §12.17 item 9: reported exactly when an `Include`'s `~` (and a relative
    /// user `Include`) would follow a `HOME` other than the account home, which makes
    /// those includes undetermined (`crate::fs::include_home_for`).
    fn home_mismatch(&mut self) {
        if crate::fs::include_home_for(&self.ctx.env, &self.ctx.paths.account_home).is_none() {
            self.add(
                finding::HOME_MISMATCH,
                FindingSeverity::Warning,
                subject("environment", Some("HOME")),
                ProbeLevel::Static,
                None,
                "HOME differs from the account's home: ssh reads ~/.ssh/config and expands %d from the account's home, but an Include's ~ and a relative Include follow HOME, so those includes are undetermined",
                "review_config",
                None,
            );
        }
    }

    fn projection(&mut self) -> Option<ProjectionObservation> {
        let ctx = self.ctx;
        let bytes = crate::fs::read_bounded(&ctx.paths.user_config, ctx.limits.file_bytes)
            .ok()
            .map(|r| r.bytes);
        let blocks = bytes.as_deref().map(find_blocks).unwrap_or_default();
        if blocks.is_empty() && ctx.managed_file.is_none() {
            return None;
        }
        let display = ctx.paths.display(&ctx.paths.user_config);
        let state = match blocks.as_slice() {
            [] => ProjectionState::Absent,
            [one] if !one.intact => {
                self.add(
                    finding::MARKER_EDITED,
                    FindingSeverity::Problem,
                    subject("projection", None),
                    ProbeLevel::Static,
                    None,
                    "the Heimdall include block was edited",
                    "review_config",
                    None,
                );
                ProjectionState::Conflict
            }
            [one] => match one.position {
                BlockPosition::BeforeFirstSection => ProjectionState::Healthy,
                BlockPosition::Conditional(span) => {
                    self.add(
                        finding::INCLUDE_CONDITIONAL,
                        FindingSeverity::Problem,
                        subject("projection", None),
                        ProbeLevel::Static,
                        Some(ConfigProvenance {
                            path_display: display.clone(),
                            line: span.line,
                        }),
                        "the Heimdall include block is inside a Host or Match section, so it applies conditionally",
                        "review_config",
                        None,
                    );
                    ProjectionState::Conditional
                }
            },
            _ => {
                self.add(
                    finding::MARKER_EDITED,
                    FindingSeverity::Problem,
                    subject("projection", None),
                    ProbeLevel::Static,
                    None,
                    "the Heimdall include block appears more than once",
                    "review_config",
                    Some("marker_duplicated"),
                );
                ProjectionState::Conflict
            }
        };
        let conflict = match (state, blocks.len()) {
            (ProjectionState::Conflict, 1) => Some(ConflictKind::MarkerEdited),
            (ProjectionState::Conflict, _) => Some(ConflictKind::MarkerDuplicated),
            (ProjectionState::Conditional, _) => Some(ConflictKind::IncludeConditional),
            _ => None,
        };
        Some(ProjectionObservation {
            state,
            generation: None,
            conflict,
        })
    }

    fn providers(&mut self, agents: &[AgentEndpoint]) -> Vec<ProviderStatus> {
        let now = Timestamp::now();
        let home = self.ctx.paths.account_home.clone();
        let mut out = Vec::new();
        for a in agents {
            let availability = match a.presence {
                Presence::Present | Presence::Unknown => ProviderAvailability::Unknown,
                Presence::Absent | Presence::ForeignOwner => ProviderAvailability::Unavailable,
            };
            out.push(ProviderStatus {
                provider: a.provider,
                availability,
                interaction: InteractionKind::Unknown,
                observed_level: ProbeLevel::Static,
                observed_at: now,
                basis: EvidenceBasis::Inferred,
            });
            let display = a.locator.display(&home);
            let prov = match &a.source {
                EndpointSource::IdentityAgent(p) => Some(p.clone()),
                _ => None,
            };
            match a.presence {
                Presence::Absent => self.add(
                    finding::AGENT_ENDPOINT_MISSING,
                    FindingSeverity::Warning,
                    subject("endpoint", Some(&display)),
                    ProbeLevel::Static,
                    prov,
                    "an agent endpoint is named but nothing is there",
                    "review_config",
                    None,
                ),
                Presence::ForeignOwner => self.add(
                    finding::AGENT_ENDPOINT_FOREIGN_OWNER,
                    FindingSeverity::Problem,
                    subject("endpoint", Some(&display)),
                    ProbeLevel::Static,
                    prov,
                    "the agent socket is owned by another user; it is never contacted",
                    "review_config",
                    None,
                ),
                Presence::Present | Presence::Unknown => {}
            }
        }
        out
    }

    fn observe(
        &self,
        set: &ConfigSet,
        evaluation: &Evaluation,
        roots: &Roots,
        name: &str,
        r: &Resolved,
    ) -> DirectiveObservation {
        let command = matches!(name, "ProxyCommand" | "LocalCommand" | "KnownHostsCommand");
        let shown = |v: &Value| -> String {
            if v.args.is_empty() {
                "<unreadable>".to_owned()
            } else if command {
                "<command>".to_owned()
            } else {
                v.args.join(" ")
            }
        };
        // ADR-0007 §12.28 item 6: each file as the configuration names it.
        let prov = |v: &Value| probe::provenance_in(self.ctx, set, evaluation, roots, v.span);
        match r {
            Resolved::Unset => DirectiveObservation {
                directive: name.to_owned(),
                values: Vec::new(),
                certainty: DirectiveCertainty::Unset,
                provenance: Vec::new(),
            },
            Resolved::Determined(v) => DirectiveObservation {
                directive: name.to_owned(),
                values: vec![shown(v)],
                certainty: DirectiveCertainty::Determined,
                provenance: vec![prov(v)],
            },
            Resolved::Undetermined(vs) => DirectiveObservation {
                directive: name.to_owned(),
                values: vs.iter().map(shown).collect(),
                certainty: DirectiveCertainty::Undetermined,
                provenance: vs.iter().map(prov).collect(),
            },
        }
    }

    fn behavior(
        &self,
        set: &ConfigSet,
        evaluation: &Evaluation,
        roots: &Roots,
        b: &RelevantBehavior,
    ) -> Vec<DirectiveObservation> {
        let mut out = Vec::new();
        let first: [(&str, &Resolved); 4] = [
            ("HostName", &b.hostname),
            ("Port", &b.port),
            ("User", &b.user),
            ("IdentityAgent", &b.identity_agent),
        ];
        for (n, r) in first {
            out.push(self.observe(set, evaluation, roots, n, r));
        }
        for (name, list) in [
            ("IdentityFile", &b.identity_files),
            ("CertificateFile", &b.certificate_files),
        ] {
            let certain = list.iter().all(|c| c.determined);
            out.push(DirectiveObservation {
                directive: name.to_owned(),
                values: list
                    .iter()
                    .map(|c| {
                        if c.value.args.is_empty() {
                            "<unreadable>".to_owned()
                        } else {
                            c.value.args.join(" ")
                        }
                    })
                    .collect(),
                certainty: if list.is_empty() {
                    DirectiveCertainty::Unset
                } else if certain {
                    DirectiveCertainty::Determined
                } else {
                    DirectiveCertainty::Undetermined
                },
                provenance: list
                    .iter()
                    .map(|c| probe::provenance_in(self.ctx, set, evaluation, roots, c.value.span))
                    .collect(),
            });
        }
        out.push(self.observe(set, evaluation, roots, "IdentitiesOnly", &b.identities_only));
        fn proxy_values(p: &Proxy) -> Option<(String, &Value)> {
            match p {
                Proxy::None => None,
                Proxy::Jump(v) => Some((format!("ProxyJump {}", v.args.join(" ")), v)),
                Proxy::Command(v) => Some(("ProxyCommand <command>".to_owned(), v)),
            }
        }
        let (values, provs, certainty) = match &b.proxy {
            ProxyResolution::Determined(p) => match proxy_values(p) {
                Some((s, v)) => (
                    vec![s],
                    vec![probe::provenance_in(
                        self.ctx, set, evaluation, roots, v.span,
                    )],
                    DirectiveCertainty::Determined,
                ),
                None => (Vec::new(), Vec::new(), DirectiveCertainty::Unset),
            },
            ProxyResolution::Undetermined(ps) => {
                let mut vals = Vec::new();
                let mut provs = Vec::new();
                for p in ps {
                    match proxy_values(p) {
                        Some((s, v)) => {
                            vals.push(s);
                            provs.push(probe::provenance_in(
                                self.ctx, set, evaluation, roots, v.span,
                            ));
                        }
                        None => vals.push("none".to_owned()),
                    }
                }
                (vals, provs, DirectiveCertainty::Undetermined)
            }
        };
        out.push(DirectiveObservation {
            directive: "Proxy".to_owned(),
            values,
            certainty,
            provenance: provs,
        });
        let rest: [(&str, &Resolved); 14] = [
            ("ControlMaster", &b.control_master),
            ("ControlPath", &b.control_path),
            ("ControlPersist", &b.control_persist),
            ("ForwardAgent", &b.forward_agent),
            ("StrictHostKeyChecking", &b.strict_host_key_checking),
            ("UserKnownHostsFile", &b.user_known_hosts_file),
            ("GlobalKnownHostsFile", &b.global_known_hosts_file),
            ("HostKeyAlias", &b.host_key_alias),
            ("CanonicalizeHostname", &b.canonicalize_hostname),
            ("PermitLocalCommand", &b.permit_local_command),
            ("LocalCommand", &b.local_command),
            ("KnownHostsCommand", &b.known_hosts_command),
            ("AddKeysToAgent", &b.add_keys_to_agent),
            ("PKCS11Provider", &b.pkcs11_provider),
        ];
        for (n, r) in rest {
            out.push(self.observe(set, evaluation, roots, n, r));
        }
        out.push(self.observe(
            set,
            evaluation,
            roots,
            "SecurityKeyProvider",
            &b.security_key_provider,
        ));
        out
    }

    /// Statically evaluate one alias under `invocation`, with its findings. The local
    /// account comes from the account database (ADR-0007 §12.25 item 2): when it cannot
    /// be established, only the conditions that read it are undetermined (§12.28 item
    /// 3), and an undetermined selection of a configuration that reads it says so in
    /// its `identity_selection_undetermined` finding.
    fn alias(
        &mut self,
        set: &mut ConfigSet,
        alias: &str,
        catalog: Option<&CatalogAlias>,
        version: Option<OpenSshVersion>,
        invocation: Invocation,
    ) -> (AliasObservation, Evaluation) {
        let ctx = self.ctx;
        let source = ctx.source();
        let roots = ctx.roots();
        let query = probe::query_with(ctx, alias, version, invocation);
        set.begin_evaluation();
        let evaluation = evaluate(set, &source, &roots, &query, &ctx.limits);
        let account_unknown = query.local_user.is_none() && reads_local_account(set, &evaluation);
        let behavior = relevant(&evaluation);
        let subj = || subject("destination", Some(alias));
        for u in &evaluation.unresolved {
            let prov = probe::provenance_in(ctx, set, &evaluation, &roots, u.span);
            match &u.reason {
                UnresolvedReason::MatchExec | UnresolvedReason::MatchLocalNetwork => self.add(
                    finding::DYNAMIC_MATCH_UNRESOLVED,
                    FindingSeverity::Warning,
                    subj(),
                    ProbeLevel::Static,
                    Some(prov),
                    "a Match condition cannot be decided without running something; the values it guards are undetermined",
                    "review_config",
                    Some(if u.reason == UnresolvedReason::MatchExec {
                        "match_exec"
                    } else {
                        "match_localnetwork"
                    }),
                ),
                UnresolvedReason::BoundExceeded => self.add(
                    finding::BOUND_EXCEEDED,
                    FindingSeverity::Problem,
                    subj(),
                    ProbeLevel::Static,
                    Some(prov),
                    "a read bound was exceeded; the tree is not fully readable",
                    "review_config",
                    None,
                ),
                _ => {}
            }
        }
        let match_exec: BTreeSet<_> = evaluation
            .unresolved
            .iter()
            .filter(|u| u.reason == UnresolvedReason::MatchExec)
            .map(|u| u.span)
            .collect();
        for span in executing_constructs(&evaluation) {
            if match_exec.contains(&span) {
                continue;
            }
            let prov = probe::provenance_in(ctx, set, &evaluation, &roots, span);
            self.add(
                finding::EXECUTABLE_DIRECTIVE_PRESENT,
                FindingSeverity::Info,
                subj(),
                ProbeLevel::Static,
                Some(prov),
                "a directive runs a command when ssh uses this alias; it was not run",
                "none",
                None,
            );
        }
        for inv in &evaluation.invalid {
            let prov = probe::provenance_in(ctx, set, &evaluation, &roots, inv.span);
            let code = if inv.reason == "byte_order_mark" {
                finding::UNSUPPORTED_ENCODING
            } else {
                finding::CONFIG_INVALID
            };
            self.add(
                code,
                FindingSeverity::Problem,
                subj(),
                ProbeLevel::Static,
                Some(prov),
                "ssh would refuse this line",
                "review_config",
                Some(&inv.reason),
            );
        }
        if let Resolved::Determined(v) = &behavior.strict_host_key_checking
            && v.args.first().is_some_and(|a| {
                matches!(a.to_ascii_lowercase().as_str(), "no" | "off" | "accept-new")
            })
        {
            let prov = probe::provenance_in(ctx, set, &evaluation, &roots, v.span);
            self.add(
                finding::STRICT_HOST_KEY_CHECKING_WEAK,
                FindingSeverity::Warning,
                subj(),
                ProbeLevel::Static,
                Some(prov),
                "StrictHostKeyChecking accepts unknown host keys for this alias",
                "review_host_trust",
                None,
            );
        }
        // ⟨M06 W5 `w5n`; ADR-0012 §5.2⟩ An alias P renders through the route helper must
        // hold its destination's catalog pin: every pin setting decided by P's own section.
        // Static, like the rest of this level (nothing runs); the helper itself checks
        // with `ssh -G` before every connection.
        let projected = projected_pin(ctx.managed_file.as_deref(), alias).or_else(|| {
            (ctx.managed_file.is_some()
                && catalog.is_some_and(|a| a.definition == AliasDefinition::Managed))
            .then_some(ProjectedPin::Native {
                jump: None,
                key_alias: None,
            })
        });
        let helper = matches!(projected, Some(ProjectedPin::Helper { .. }));
        if matches!(projected, Some(ProjectedPin::OwnerKnownHosts)) {
            self.findings
                .push(catalog_host_trust_finding(alias, alias, false));
        } else if let Some(pin) = projected {
            if !pin.has_approved_key(ctx.managed_file.as_deref()) {
                self.findings
                    .push(catalog_host_trust_finding(alias, alias, true));
            }
            use heimdall_sshconf::routes::StaticPin;
            let status = pin.status_with_jump(&evaluation, ctx.managed_file.as_deref(), |jump| {
                let jump_query = Query {
                    host: jump.to_owned(),
                    invocation: Invocation::ForwardOnly,
                    ..query.clone()
                };
                evaluate(set, &source, &roots, &jump_query, &ctx.limits)
            });
            match status {
                StaticPin::Holds => {}
                StaticPin::Defeated(setting) => self.add(
                    heimdall_contract::envelope::reason::HOST_PIN_DEFEATED,
                    FindingSeverity::Problem,
                    subj(),
                    ProbeLevel::Static,
                    None,
                    format!(
                        "the SSH configuration decides `{setting}` for `{alias}` outside \
                         Heimdall's own section, so the destination's catalog host-key pin \
                         does not hold (host_pin_defeated: {setting}); `{alias}` is not ready"
                    ),
                    "review_host_trust",
                    Some(heimdall_contract::envelope::reason::HOST_PIN_DEFEATED),
                ),
                // ⟨M06 W5 `w5o`; ADR-0012 §5 ⟨2026-11-22⟩⟩ The static level cannot decide:
                // said as such, never as a defeat. The helper's `ssh -G` check decides.
                StaticPin::Undetermined(setting) => self.add(
                    finding::DYNAMIC_MATCH_UNRESOLVED,
                    if helper { FindingSeverity::Warning } else { FindingSeverity::Problem },
                    subj(),
                    ProbeLevel::Static,
                    None,
                    if helper {
                        format!(
                            "`{alias}`: host-key pin status: undetermined for `{setting}`. \
                             Heimdall's route helper checks the effective configuration before connecting"
                        )
                    } else {
                        format!("`{alias}` is not ready because the effective `{setting}` is undetermined")
                    },
                    "review_host_trust",
                    None,
                ),
            }
        }
        if !helper && ctx.routes_unused.contains(alias) {
            // ⟨M06 W5 `w5o`; ADR-0012 §5 ⟨2026-11-22⟩⟩ An existing-access alias keeps its
            // native rendering: its destination's approved routes are not used by
            // ordinary `ssh`.
            self.add(
                crate::projection::plan::ROUTES_NOT_USED_BY_ORDINARY_SSH,
                FindingSeverity::Warning,
                subj(),
                ProbeLevel::Static,
                None,
                crate::projection::plan::routes_unused_message(alias),
                "none",
                None,
            );
        }
        let mut identity_report = None;
        if let Some(identity) = catalog.and_then(|c| c.identity.as_ref()) {
            let (mut report, spans) =
                identity_selection_with_spans(&evaluation, &identity.public_key_path, &source);
            for (entry, span) in report.entries.iter_mut().zip(spans) {
                if entry.provenance.is_none()
                    && let Some(span) = span
                {
                    entry.provenance =
                        Some(probe::provenance_in(ctx, set, &evaluation, &roots, span));
                }
            }
            match report.selection {
                IdentitySelection::Exclusive => {}
                IdentitySelection::NotExclusive => self.add(
                    finding::IDENTITY_SELECTION_NOT_EXCLUSIVE,
                    FindingSeverity::Warning,
                    subj(),
                    ProbeLevel::Static,
                    report
                        .entries
                        .iter()
                        .find_map(|e| e.provenance.clone()),
                    "ssh may offer other identities than the adopted key for this alias: an inherited IdentityFile or CertificateFile, a default identity, or every key in the agent without IdentitiesOnly yes. Remedy: set IdentitiesOnly yes for the alias and remove or scope the inherited IdentityFile and CertificateFile lines listed in identity_selection",
                    "review_config",
                    None,
                ),
                IdentitySelection::Undetermined => self.add(
                    finding::IDENTITY_SELECTION_UNDETERMINED,
                    FindingSeverity::Warning,
                    subj(),
                    ProbeLevel::Static,
                    None,
                    if account_unknown {
                        "the configuration reads the local account name, which cannot be established from the account database, so the identities ssh offers for this alias are undetermined"
                    } else {
                        "which identities ssh offers for this alias depends on something static evaluation cannot decide"
                    },
                    "review_config",
                    None,
                ),
                _ => {}
            }
            if report.entries.len() > MAX_IDENTITY_ENTRIES {
                self.add(
                    finding::TOO_MANY_IDENTITIES,
                    FindingSeverity::Warning,
                    subj(),
                    ProbeLevel::Static,
                    None,
                    "more identities than a server's default MaxAuthTries allows may be offered before the adopted key",
                    "review_config",
                    None,
                );
            }
            for e in &report.entries {
                if e.fingerprint.is_none() && e.backing == IdentityBacking::Unknown {
                    self.add(
                        finding::IDENTITY_PUBLIC_KEY_UNKNOWN,
                        FindingSeverity::Warning,
                        subj(),
                        ProbeLevel::Static,
                        e.provenance.clone(),
                        "an identity's public key is unknown (no .pub file); it is never read from the private key",
                        "review_config",
                        None,
                    );
                }
            }
            if let (Some(endpoint), Resolved::Determined(v)) =
                (&identity.endpoint, &behavior.identity_agent)
            {
                let expanded = v
                    .args
                    .first()
                    .and_then(|a| crate::agents::expand_agent_value(a, &source, &ctx.env))
                    .and_then(|s| crate::agents::locator_for(&s, ctx.platform));
                if expanded.as_ref() != Some(endpoint) {
                    let prov = probe::provenance_in(ctx, set, &evaluation, &roots, v.span);
                    self.add(
                        finding::IDENTITY_AGENT_OVERRIDDEN,
                        FindingSeverity::Warning,
                        subj(),
                        ProbeLevel::Static,
                        Some(prov),
                        "the effective IdentityAgent for this alias is not the identity's provider endpoint",
                        "review_config",
                        None,
                    );
                }
            }
            identity_report = Some(report);
        }
        self.known_host_static(alias, &behavior);
        let mut obs = AliasObservation {
            alias: alias.to_owned(),
            definition: catalog.map_or(AliasDefinition::UserOnly, |c| c.definition),
            behavior: self.behavior(set, &evaluation, &roots, &behavior),
            identity_selection: identity_report,
        };
        redisplay_observation(&mut obs, &ctx.paths.account_home);
        (obs, evaluation)
    }

    fn known_host_static(&mut self, alias: &str, b: &RelevantBehavior) {
        // Only the default files are looked up; a configured file is the probe's.
        if !matches!(b.user_known_hosts_file, Resolved::Unset)
            || !matches!(b.global_known_hosts_file, Resolved::Unset)
        {
            return;
        }
        let Some((host, port)) = destination(alias, b) else {
            return;
        };
        let name = match &b.host_key_alias {
            Resolved::Determined(v) => v.args.first().cloned().unwrap_or(host),
            Resolved::Unset => host,
            Resolved::Undetermined(_) => return,
        };
        let keygen =
            crate::clients::selected_path(&self.ctx.env, &self.ctx.clients, ClientKind::SshKeygen);
        let look = lookup_detailed(
            &self.ctx.paths,
            &name,
            port,
            self.request.local_queries,
            keygen.as_deref(),
        );
        if look.complete && look.keys.iter().all(|k| k.revoked) {
            self.add(
                finding::KNOWN_HOST_MISSING,
                FindingSeverity::Info,
                subject("destination", Some(alias)),
                ProbeLevel::Static,
                None,
                "no known_hosts entry was found for this destination in the default files",
                "review_host_trust",
                None,
            );
        }
    }

    fn git(
        &mut self,
        inventory: &ClientInventory,
        agents: &[AgentEndpoint],
    ) -> Option<GitObservation> {
        inventory.selected(ClientKind::Git)?;
        let ctx = self.ctx;
        let q = self.request.local_queries;
        // ADR-0007 §12.37 item 1: Heimdall's own P_git is not a user's value. A value
        // reached once through an intact B_git is the projection's Git selection (the
        // run-time selection below reports it); every other value is a user's and is
        // reported with its origin.
        let p_git = ctx.managed_git_file();
        let mut obs = match &p_git {
            Some(p) => observe_global_for(&ctx.env, inventory, q, p),
            None => observe_global(&ctx.env, inventory, q),
        };
        // ⟨W4A-2⟩ The scan met a file on a remote path: Git is asked nothing more, since any
        // query would open that file as it starts (passive doctor reaches no share).
        // ⟨T03A-06⟩ So too when the scan left a file or include unread (a bound, an include
        // it could not resolve): one of them, or a file it includes, may be on a share.
        let q = if obs.remote_path || !obs.unreadable.is_empty() {
            LocalQueries::Disabled
        } else {
            q
        };
        let own = std::mem::take(&mut obs.own_values);
        let own = match &p_git {
            Some(p)
                if !own.is_empty()
                    && managed_include_present(&ctx.env, p, ctx.platform.is_windows()) =>
            {
                own
            }
            // No intact B_git links the file in: whatever it holds is present like any
            // other value (fail closed, as the setup preview takes it).
            _ => {
                obs.values.extend(own);
                Vec::new()
            }
        };
        let root = if cfg!(windows) {
            PathBuf::from(r"C:\")
        } else {
            PathBuf::from("/")
        };
        let selection = resolve_run_selection(&root, &ctx.env, inventory, q);
        if !obs.values.is_empty() {
            self.add(
                finding::GIT_SSH_COMMAND_PRESENT,
                FindingSeverity::Info,
                subject("config", Some("core.sshCommand")),
                ProbeLevel::Static,
                None,
                "core.sshCommand is set in the system or global Git configuration (values are never shown)",
                "none",
                None,
            );
        }
        if let [own] = own.as_slice() {
            self.git_user_value_shadowed(inventory, q, own, &obs.values);
        }
        if obs.file.is_none() && ctx.env.get("GIT_CONFIG_GLOBAL").is_some() {
            self.add(
                finding::GIT_GLOBAL_REDIRECTED,
                FindingSeverity::Info,
                subject("environment", Some("GIT_CONFIG_GLOBAL")),
                ProbeLevel::Static,
                None,
                "GIT_CONFIG_GLOBAL redirects the global Git configuration",
                "none",
                None,
            );
        }
        if !obs.unreadable.is_empty() {
            self.add(
                finding::GIT_CONFIG_UNREADABLE,
                FindingSeverity::Warning,
                subject("config", Some("git")),
                ProbeLevel::Static,
                None,
                if obs.remote_path {
                    format!(
                        "{} Git configuration file(s) or include(s) could not be read: at least one is on a remote path, or behind a link Heimdall could not resolve, which Heimdall does not read, so it asked Git nothing either",
                        obs.unreadable.len()
                    )
                } else {
                    format!(
                        "{} Git configuration file(s) or include(s) could not be read within the bounds, so Heimdall asked Git nothing more about this configuration",
                        obs.unreadable.len()
                    )
                },
                "review_config",
                None,
            );
        }
        if matches!(obs.default_ssh, DefaultGitSsh::BundledMsys(_))
            && agents
                .iter()
                .any(|a| matches!(a.locator, EndpointLocator::NamedPipe(_)))
        {
            self.add(
                finding::GIT_SSH_UNREACHABLE_AGENT,
                FindingSeverity::Warning,
                subject("executable", Some("git")),
                ProbeLevel::Static,
                None,
                "Git's bundled ssh cannot reach a named-pipe agent",
                "change_client",
                None,
            );
        }
        // ⟨M04 U2; ADR-0010 §1 item 5⟩ Git's effective client cannot reach a named pipe at
        // all (P-W03): no Git claim is made for this configuration.
        if git_client_cannot_reach_pipe(ctx.platform, selection.classification) {
            self.add(
                heimdall_contract::doctor::finding::GIT_CLIENT_CANNOT_REACH_PIPE,
                FindingSeverity::Info,
                subject("executable", Some("git")),
                ProbeLevel::Static,
                None,
                "Git's effective ssh is Git for Windows' bundled client, which cannot reach a named pipe; Heimdall makes no Git claim for this configuration",
                "change_client",
                None,
            );
        }
        Some(GitObservation {
            selection,
            values: obs.values,
        })
    }

    /// ADR-0007 §12.37 item 2, §5.6 "Residual, disclosed": `git_user_value_shadowed`.
    /// B_git sits in the first-read global file at the time of the apply. A user
    /// `core.sshCommand` in the *other* global file that Git reads earlier (an XDG file
    /// created after the apply, while B_git is in `~/.gitconfig`) loses to Heimdall's value,
    /// because Git's last occurrence wins. It is reported when Heimdall's own value is the
    /// effective one (`git config --show-origin --get-all`, whose last entry is Git's
    /// choice) and a user value is global; when the user's value wins there is nothing to
    /// report, and without a local query nobody can say who wins. Origins and value
    /// digests only: a value is never shown.
    fn git_user_value_shadowed(
        &mut self,
        inventory: &ClientInventory,
        queries: LocalQueries,
        own: &GitValueObservation,
        user: &[GitValueObservation],
    ) {
        let shadowed: Vec<String> = user
            .iter()
            .filter(|v| v.scope == GitScope::Global && v.origin_display != own.origin_display)
            .map(|v| {
                format!(
                    "{} (sha256 {}{})",
                    v.origin_display.as_deref().unwrap_or("an unknown file"),
                    v.value_sha256,
                    if v.conditional { ", conditional" } else { "" }
                )
            })
            .collect();
        let Some(own_origin) = own.origin_display.as_deref() else {
            return;
        };
        if shadowed.is_empty()
            || winning_origin(&self.ctx.env, inventory, queries).as_deref() != Some(own_origin)
        {
            return;
        }
        self.add(
            finding::GIT_USER_VALUE_SHADOWED,
            FindingSeverity::Warning,
            subject("config", Some("core.sshCommand")),
            ProbeLevel::Static,
            None,
            format!(
                "Heimdall's core.sshCommand in {own_origin} (sha256 {}) takes effect over a user \
                 value in {} (values are never shown); move the value into the file that holds \
                 Heimdall's include, or roll back the Git item",
                own.value_sha256,
                shadowed.join("; ")
            ),
            "review_config",
            None,
        );
    }

    fn explicit_levels(
        &mut self,
        aliases: &[&str],
        evaluations: &HashMap<&str, Evaluation>,
        agents: &[AgentEndpoint],
        inventory: &ClientInventory,
    ) {
        let ctx = self.ctx;
        let mut pctx = ProbeContext::new(
            ctx,
            self.request.allow_config_commands,
            self.request.interactive,
        );
        pctx.inventory = Some(inventory);
        let levels: Vec<ProbeLevel> = self
            .request
            .levels
            .iter()
            .copied()
            .filter(|l| *l != ProbeLevel::Static)
            .collect();
        for level in levels {
            let before = self.probes.len();
            match level {
                ProbeLevel::Evaluate => {
                    for alias in aliases {
                        self.probes.push(probe::evaluate::ssh_g(&pctx, alias));
                    }
                }
                ProbeLevel::HostVerification => {
                    for alias in aliases {
                        let (r, class) = probe::host::verify_observed(&pctx, alias);
                        self.probes.push(r);
                        self.host_findings(alias, class);
                    }
                }
                ProbeLevel::Authentication => {
                    for alias in aliases {
                        let (r, refusal) = probe::auth::authenticate_observed(&pctx, alias);
                        self.probes.push(r);
                        if let Some(why) = refusal {
                            self.add(
                                finding::INTERACTION_UNKNOWN,
                                FindingSeverity::Warning,
                                subject("destination", Some(alias)),
                                ProbeLevel::Authentication,
                                None,
                                "a non-interactive authentication was refused before anything ran",
                                "interact",
                                Some(why.as_str()),
                            );
                        }
                    }
                }
                ProbeLevel::Network => {
                    for alias in aliases {
                        let Some(eval) = evaluations.get(alias) else {
                            continue;
                        };
                        let b = relevant(eval);
                        let direct = matches!(b.proxy, ProxyResolution::Determined(Proxy::None));
                        match (direct, destination(alias, &b)) {
                            (true, Some((host, port))) => {
                                self.probes.push(probe::network::banner(&pctx, &host, port));
                            }
                            _ => {
                                // Routed through a proxy, or not decided statically:
                                // reported undetermined, never probed.
                                self.probes.push(probe::refused(
                                    ProbeLevel::Network,
                                    alias,
                                    Code::CapabilityUnavailable,
                                ));
                            }
                        }
                    }
                }
                ProbeLevel::Agent => {
                    let mut targets: Vec<EndpointLocator> = Vec::new();
                    for a in agents {
                        if a.presence == Presence::Present && !targets.contains(&a.locator) {
                            targets.push(a.locator.clone());
                        }
                    }
                    for c in &ctx.catalog {
                        if let Some(e) = c.identity.as_ref().and_then(|i| i.endpoint.clone())
                            && !targets.contains(&e)
                        {
                            targets.push(e);
                        }
                    }
                    for t in targets {
                        let (r, listing) = probe::agent::list_identities_observed(&pctx, &t);
                        self.probes.push(r);
                        if let Ok(listing) = listing {
                            self.listing_findings(&t, &listing);
                        }
                    }
                }
                _ => {}
            }
            if self.probes.len() == before {
                self.probes.push(probe::refused(level, "*", Code::NotFound));
            }
        }
    }

    fn host_findings(&mut self, alias: &str, class: Option<probe::host::HostVerification>) {
        use probe::host::HostVerification as H;
        match class {
            Some(H::Missing) => self.add(
                finding::KNOWN_HOST_MISSING,
                FindingSeverity::Warning,
                subject("destination", Some(alias)),
                ProbeLevel::HostVerification,
                None,
                "the host presented a key that no known_hosts entry vouches for",
                "review_host_trust",
                None,
            ),
            Some(H::Mismatch) => self.add(
                finding::KNOWN_HOST_MISMATCH,
                FindingSeverity::Problem,
                subject("destination", Some(alias)),
                ProbeLevel::HostVerification,
                None,
                "the host presented a key that differs from the known_hosts entry",
                "review_host_trust",
                None,
            ),
            _ => {}
        }
    }

    fn listing_findings(
        &mut self,
        endpoint: &EndpointLocator,
        listing: &heimdall_ipc::agent_client::AgentListing,
    ) {
        let listed: BTreeSet<&str> = listing
            .identities
            .iter()
            .map(|i| i.fingerprint.as_str())
            .collect();
        let missing: Vec<String> = self
            .ctx
            .catalog
            .iter()
            .filter_map(|c| {
                let id = c.identity.as_ref()?;
                (id.endpoint.as_ref() == Some(endpoint)
                    && id
                        .fingerprint
                        .as_deref()
                        .is_some_and(|f| !listed.contains(f)))
                .then(|| c.alias.clone())
            })
            .collect();
        for alias in missing {
            self.add(
                finding::IDENTITY_NOT_LISTED,
                FindingSeverity::Warning,
                subject("destination", Some(&alias)),
                ProbeLevel::Agent,
                None,
                "the agent does not list the adopted identity",
                "interact",
                None,
            );
        }
    }
}

/// The statically known destination of an alias: its determined `HostName` (or the
/// alias when unset; `%h` is the alias) and its determined `Port` (22 when unset).
fn destination(alias: &str, b: &RelevantBehavior) -> Option<(String, u16)> {
    let host = match &b.hostname {
        Resolved::Unset => alias.to_owned(),
        Resolved::Determined(v) => {
            let h = v.args.first()?;
            if h.contains('%') {
                h.replace("%h", alias).replace("%%", "%")
            } else {
                h.clone()
            }
        }
        Resolved::Undetermined(_) => return None,
    };
    if host.contains('%') {
        return None;
    }
    let port = match &b.port {
        Resolved::Unset => 22,
        Resolved::Determined(v) => v.args.first()?.parse().ok()?,
        Resolved::Undetermined(_) => return None,
    };
    Some((host, port))
}

// --- ⟨M03⟩ findings (m03-plan U12, §5 item 14) -----------------------------------------

impl Doctor<'_> {
    /// `slot_free` for each managed alias whose slot is free (ADR-0008 D10 item 2;
    /// §17.4 item 12), with the command that holds one: the same finding as the
    /// `ApplyProjection` preview's disclosure
    /// ([`crate::projection::plan::slot_free_disclosure`]). Under `--redact` the alias
    /// in the text is the report's `alias-<n>` (or `<redacted>`), as [`redact`] names it.
    fn slot_free(&mut self, aliases: &[AliasObservation]) {
        for free in &self.ctx.managed.free_slots {
            let shown = if self.request.redact {
                aliases
                    .iter()
                    .position(|a| a.alias == free.alias)
                    .map_or_else(|| "<redacted>".to_owned(), |i| format!("alias-{}", i + 1))
            } else {
                free.alias.clone()
            };
            self.findings
                .push(crate::projection::plan::slot_free_disclosure(
                    &shown,
                    &free.destination,
                ));
        }
    }

    /// `managed_dir_unsafe` (ADR-0008 §17.20 item 15): each managed directory that is
    /// not owner-only, a symlink or reparse point, or not a directory, opened read-only
    /// through [`crate::sys::ManagedDir`] (never created, followed or repaired). Binding
    /// clears refuse until the owner removes it.
    fn managed_dirs(&mut self) {
        let home = self.ctx.paths.account_home.clone();
        let mut unsafe_dirs: Vec<(PathBuf, &'static str)> = Vec::new();
        for (anchor, level) in &self.ctx.managed.dirs {
            check_managed_tree(anchor, level, &mut unsafe_dirs);
        }
        for (path, why) in unsafe_dirs {
            let display = path_display(&path, &home);
            self.add(
                finding::MANAGED_DIR_UNSAFE,
                FindingSeverity::Problem,
                subject("directory", Some(&display)),
                ProbeLevel::Static,
                None,
                format!(
                    "{display} is unsafe ({why}): Heimdall's binding clears refuse `managed_dir_unsafe` until it is removed; nothing was repaired"
                ),
                "review_config",
                Some(crate::sys::MANAGED_DIR_UNSAFE),
            );
        }
    }

    /// ⟨ADR-0008 §17.25 item 13⟩ `enrollment_evidence_stale` and
    /// `reverification_inconclusive`, one per enrollment the caller read from the store
    /// ([`ManagedFacts`]), each naming the enrollment, its marker and destination, and
    /// the command that re-verifies it. Reported only: nothing is verified or changed.
    fn enrollment_findings(&mut self) {
        let subject_of = |f: &EnrollmentFact| subject("enrollment", Some(f.enrollment.as_str()));
        for f in self.ctx.managed.stale_evidence.clone() {
            let when = f.fresh_until.map_or_else(
                || "no verification evidence is recorded for it".to_owned(),
                |t| format!("its verification evidence was fresh until {t}"),
            );
            self.add(
                finding::ENROLLMENT_EVIDENCE_STALE,
                FindingSeverity::Warning,
                subject_of(&f),
                ProbeLevel::Static,
                None,
                format!(
                    "enrollment {} ({}, destination {}) is verified, but {when}; the managed report shows its evidence as unknown until it is re-verified: run `{}`",
                    f.enrollment,
                    f.marker,
                    f.destination,
                    reverify_command(&f.enrollment)
                ),
                "none",
                None,
            );
        }
        for f in self.ctx.managed.inconclusive_reverifications.clone() {
            let why = f
                .reason
                .as_deref()
                .map_or_else(String::new, |r| format!(" ({r})"));
            let op = f
                .operation
                .as_ref()
                .map_or_else(String::new, |o| format!(", operation {o}"));
            let fresh = f.fresh_until.map_or_else(
                || "no earlier evidence is recorded".to_owned(),
                |t| format!("its earlier evidence stays, fresh until {t}"),
            );
            self.add(
                finding::REVERIFICATION_INCONCLUSIVE,
                FindingSeverity::Warning,
                subject_of(&f),
                ProbeLevel::Static,
                None,
                format!(
                    "the last re-verification of enrollment {} ({}, destination {}{op}) was inconclusive{why}; the enrollment stays verified and {fresh}; run `{}` to try again",
                    f.enrollment,
                    f.marker,
                    f.destination,
                    reverify_command(&f.enrollment)
                ),
                "none",
                None,
            );
        }
        // ⟨W-RC1, ruling 17⟩ `enrollment_unmarked_line_remains`: named, never removed.
        for f in self.ctx.managed.unmarked_lines.clone() {
            let registry = if self.request.redact {
                "<redacted>".to_owned()
            } else {
                f.registry.clone()
            };
            let lines: Vec<String> = f.lines.iter().map(u64::to_string).collect();
            let noun = if lines.len() == 1 { "line" } else { "lines" };
            self.add(
                finding::ENROLLMENT_UNMARKED_LINE_REMAINS,
                FindingSeverity::Warning,
                subject("enrollment", Some(f.enrollment.as_str())),
                ProbeLevel::Static,
                None,
                format!(
                    "at the {} of enrollment {} ({}, destination {}) on {}, an identical line without Heimdall's marker remained ({registry}, {noun} {}) and granted the same access; Heimdall did not write it and did not remove it. This is not re-checked: if the line is not yours and is still there, delete it by hand",
                    if f.state.as_str() == "removed" { "removal" } else { "rollback" },
                    f.enrollment,
                    f.marker,
                    f.destination,
                    f.observed_at,
                    lines.join(", ")
                ),
                "none",
                None,
            );
        }
    }
}

/// Check the managed tree `anchor/level` and each directory directly in it, pushing
/// each refused directory with its nonsecret reason. Only `ManagedDirError::Unsafe`
/// is reported: a failed platform call proves nothing either way.
fn check_managed_tree(anchor: &Path, level: &str, out: &mut Vec<(PathBuf, &'static str)>) {
    use crate::sys::{ManagedDir, ManagedDirError};
    // Only an installation that has the managed level is checked (an M02 one has none).
    if std::fs::symlink_metadata(anchor.join(level)).is_err() {
        return;
    }
    let root = match ManagedDir::open_root(anchor) {
        Ok(Some(root)) => root,
        Ok(None) | Err(ManagedDirError::Sys(_)) => return,
        Err(ManagedDirError::Unsafe(why)) => {
            out.push((anchor.to_path_buf(), why));
            return;
        }
    };
    let dir = match root.child(level, false) {
        Ok(Some(dir)) => dir,
        Ok(None) | Err(ManagedDirError::Sys(_)) => return,
        Err(ManagedDirError::Unsafe(why)) => {
            out.push((anchor.join(level), why));
            return;
        }
    };
    let Ok(names) = dir.names() else {
        return;
    };
    for name in names {
        // A file is not a level; a symlink is (it is where a directory must be).
        let is_level = match std::fs::symlink_metadata(anchor.join(level).join(&name)) {
            Ok(m) => m.is_dir() || m.file_type().is_symlink(),
            Err(_) => false,
        };
        if !is_level {
            continue;
        }
        if let Err(ManagedDirError::Unsafe(why)) = dir.child(&name, false) {
            out.push((anchor.join(level).join(&name), why));
        }
    }
}

/// `--redact`: aliases become `alias-<n>`; host names, user names and host key aliases
/// become `<redacted>`.
fn redact(report: &mut DoctorReport) {
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    for (i, a) in report.aliases.iter().enumerate() {
        names.insert(a.alias.clone(), format!("alias-{}", i + 1));
    }
    let swap = |s: &str| names.get(s).cloned();
    for a in &mut report.aliases {
        if let Some(n) = swap(&a.alias) {
            a.alias = n;
        }
        for d in &mut a.behavior {
            if matches!(
                d.directive.as_str(),
                "HostName" | "User" | "HostKeyAlias" | "Proxy"
            ) {
                for v in &mut d.values {
                    *v = "<redacted>".to_owned();
                }
            }
        }
    }
    for f in &mut report.findings {
        if let Some(id) = f.subject.id.as_deref().and_then(swap) {
            f.subject.id = Some(id);
        }
    }
    for p in &mut report.probes {
        if let Some(n) = swap(&p.target) {
            p.target = n;
        } else if p.level == ProbeLevel::Network
            && let Some((_, port)) = p.target.rsplit_once(':')
        {
            p.target = format!("<redacted>:{port}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn destination_uses_the_alias_and_default_port_when_unset() {
        let unset = RelevantBehavior {
            hostname: Resolved::Unset,
            port: Resolved::Unset,
            ..relevant(&Evaluation::default())
        };
        assert_eq!(
            destination("a.example", &unset),
            Some(("a.example".to_owned(), 22))
        );
    }

    /// ⟨M04 U2⟩ Only the bundled MSYS client on Windows is reported; the verified client, any
    /// other program, an undetermined reading and every other platform are not.
    #[test]
    fn git_client_cannot_reach_pipe_only_for_the_bundled_client_on_windows() {
        use GitSshClassification::{BundledMsys, Other, Undetermined, VerifiedClient};
        for platform in [
            Platform::Windows,
            Platform::Linux,
            Platform::MacOs,
            Platform::OtherUnix,
        ] {
            for classification in [VerifiedClient, BundledMsys, Other, Undetermined] {
                assert_eq!(
                    git_client_cannot_reach_pipe(platform, classification),
                    platform == Platform::Windows && classification == BundledMsys,
                    "{platform:?} {classification:?}"
                );
            }
        }
    }

    #[test]
    fn passive_request_is_static_only() {
        let r = DoctorRequest::passive();
        assert_eq!(r.levels, BTreeSet::from([ProbeLevel::Static]));
        assert!(!r.allow_config_commands);
        assert_eq!(r.local_queries, LocalQueries::Enabled);
    }

    /// A scratch home whose user file is `text`, evaluated for `alias` with no local
    /// account (as a builder does when the account cannot be established).
    #[cfg(unix)]
    fn reads(text: &str) -> bool {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(home.join(".ssh").join("config"), text).unwrap();
        std::fs::write(home.join("other.conf"), "Host x\n  Match localuser a\n").unwrap();
        let paths = SshPaths::with_test_override(home.clone(), dir.path().join("etc-ssh"));
        let source = BoundedSource::new(paths.clone(), Env::default(), Limits::default());
        let roots = Roots::new(Some(paths.user_config.clone()), None);
        let query = heimdall_sshconf::eval::Query {
            host: "alias".to_owned(),
            user: None,
            local_user: None,
            client_version: OpenSshVersion::MINIMUM,
            invocation: Invocation::Shell,
        };
        let mut set = ConfigSet::new();
        let evaluation = evaluate(&mut set, &source, &roots, &query, &Limits::default());
        reads_local_account(&set, &evaluation)
    }

    /// ADR-0007 §12.25 item 2 (T02): with the local account not established, a
    /// configuration reads it through `Match localuser` (negated or not, any case, in
    /// a section that does not apply too), `Match user` (compared with the local
    /// account when no `User` is in force), or an `Include` argument with `%u` or
    /// `%r`; through a file it includes as well. Anything else does not.
    #[cfg(unix)]
    #[test]
    fn a_configuration_reads_the_local_account_only_through_its_tokens_and_criteria() {
        for text in [
            "Match localuser someone\n  IdentityFile ~/k\n",
            "Match !LocalUser someone\n  IdentityFile ~/k\n",
            "Host nothing-applies\nMatch user someone\n  IdentityFile ~/k\n",
            "Match host x user someone\n  Port 2\n",
            "Include ~/%u.conf\n",
            "Include ~/conf.d/%r\n",
            "Include ~/other.conf\n",
        ] {
            assert!(reads(text), "{text:?}");
        }
        for text in [
            "",
            "Host alias\n  User someone\n  IdentityFile ~/k\n",
            "Match host alias\n  Port 2\n",
            "Include ~/conf.d/%h\n",
            "Host alias\n  IdentityFile ~/.ssh/%u\n",
        ] {
            assert!(!reads(text), "{text:?}");
        }
    }

    /// ADR-0007 §12.26 item 7: a home reached through a symlink (the configured home is
    /// the link; the evaluator reports canonical file paths) still shows as `~/…`, from
    /// either side; the home itself is `~`; a path outside it is shown as given, and so
    /// is a sibling that only shares the home's name as a prefix.
    #[cfg(unix)]
    #[test]
    fn path_display_canonicalizes_the_home_and_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real").join("hm-fixture-account-name");
        std::fs::create_dir_all(real.join(".ssh")).unwrap();
        std::fs::write(real.join(".ssh").join("config"), "").unwrap();
        let link = dir.path().join("home");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let canonical = std::fs::canonicalize(&real).unwrap();
        let file = canonical.join(".ssh").join("config");
        assert_eq!(path_display(&file, &link), "~/.ssh/config");
        assert_eq!(
            path_display(&link.join(".ssh").join("config"), &link),
            "~/.ssh/config"
        );
        assert_eq!(
            path_display(&link.join(".ssh").join("config"), &canonical),
            "~/.ssh/config"
        );
        assert_eq!(path_display(&canonical, &link), "~");
        assert_eq!(
            path_display(Path::new("/hm-fixture-outside/x"), &link),
            "/hm-fixture-outside/x"
        );
        let sibling = dir.path().join("homework");
        assert_eq!(path_display(&sibling, &link), sibling.display().to_string());
        let mut p = ConfigProvenance {
            path_display: file.display().to_string(),
            line: 3,
        };
        redisplay(&mut p, &link);
        assert_eq!(p.path_display, "~/.ssh/config");
        let mut kept = ConfigProvenance {
            path_display: "~/x".to_owned(),
            line: 1,
        };
        redisplay(&mut kept, &link);
        assert_eq!(kept.path_display, "~/x");
    }

    /// ⟨T03A-06⟩ Passive doctor starts no Git process when the global Git walk stops at a
    /// bound (the file budget, the byte bound) or leaves an include unresolved: Git applies
    /// none of those bounds and would open what the walk did not read, a share included.
    /// The Git item reports the unread files instead. The control shows that the trace Git
    /// writes for every process it runs sees the doctor's queries when the walk is complete.
    #[test]
    fn passive_doctor_starts_no_git_when_the_git_walk_is_incomplete() {
        let git = heimdall_testkit::home::find_program("git").expect("git on PATH");
        let doctor = |write: &dyn Fn(&Path)| {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            std::fs::create_dir_all(&home).unwrap();
            write(&home);
            let trace = dir.path().join("trace");
            let mut path = vec![git.parent().unwrap().to_path_buf()];
            if cfg!(unix) {
                path.extend([PathBuf::from("/usr/bin"), PathBuf::from("/bin")]);
            }
            let mut vars: Vec<(OsString, OsString)> = vec![
                ("PATH".into(), std::env::join_paths(path).unwrap()),
                ("HOME".into(), home.clone().into_os_string()),
                (
                    "XDG_CONFIG_HOME".into(),
                    home.join(".config").into_os_string(),
                ),
                ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
                ("GIT_TRACE".into(), trace.clone().into_os_string()),
            ];
            // Windows programs need `SystemRoot` (a machine-wide value).
            if cfg!(windows)
                && let Some(root) = std::env::var_os("SystemRoot")
            {
                vars.push(("SystemRoot".into(), root));
            }
            let ctx = LocalContext::new(
                SshPaths::with_test_override(home.clone(), dir.path().join("etc-ssh")),
                Env::from_vars(vars),
                Platform::current(),
                ClientsConfig::default(),
                Limits::default(),
            );
            let mut request = DoctorRequest::passive();
            request.local_queries = LocalQueries::Enabled;
            request.aliases = Some(Vec::new());
            let report = run(&ctx, &request);
            let ran = std::fs::read(&trace).is_ok_and(|t| !t.is_empty());
            let unreadable = report
                .findings
                .iter()
                .any(|f| f.code == finding::GIT_CONFIG_UNREADABLE);
            (ran, unreadable)
        };
        let locals = |home: &Path| {
            let mut cfg = String::from("[include]\n");
            for i in 0..crate::git::GIT_WALK_FILES - 1 {
                let name = format!("local-{i}.conf");
                std::fs::write(home.join(&name), "# local\n").unwrap();
                cfg.push_str(&format!("\tpath = {name}\n"));
            }
            cfg
        };

        let control = doctor(&|home| {
            std::fs::write(home.join(".gitconfig"), "[user]\n\tname = fixture\n").unwrap();
        });
        assert_eq!(
            control,
            (true, false),
            "the control: Git's queries are traced"
        );

        let file_budget = doctor(&|home| {
            let mut cfg = locals(home);
            cfg.push_str("\tpath = next.conf\n");
            std::fs::write(home.join(".gitconfig"), cfg).unwrap();
            std::fs::write(home.join("next.conf"), "# past the budget\n").unwrap();
        });
        assert_eq!(file_budget, (false, true), "the file budget");

        let byte_bound = doctor(&|home| {
            let mut big = String::new();
            while big.len() <= crate::git::GIT_WALK_FILE_BYTES {
                big.push_str("# padding padding padding padding padding padding padding\n");
            }
            std::fs::write(home.join("big.conf"), big).unwrap();
            std::fs::write(home.join(".gitconfig"), "[include]\n\tpath = big.conf\n").unwrap();
        });
        assert_eq!(byte_bound, (false, true), "the byte bound");

        let unresolved = doctor(&|home| {
            std::fs::write(
                home.join(".gitconfig"),
                "[include]\n\tpath = ~heimdall-absent-user/x.conf\n",
            )
            .unwrap();
        });
        assert_eq!(unresolved, (false, true), "an unresolved include");
    }
}
