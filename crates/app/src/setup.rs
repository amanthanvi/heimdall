//! ⟨M02⟩ The setup driver (m02-plan U5; ADR-0007 §5): previews, the decision flow,
//! the journaled apply, rollback and repair operations, held operations and their two
//! repairs, and restart reconciliation.
//!
//! **Entry point.** [`Operations::setup`] answers every `SetupRequest`. A caller that
//! is not the owner gets `CAPABILITY_UNAVAILABLE`. A runtime without a projection
//! writer (`OperationsConfig.projection = None`) keeps the wave-0 refusal,
//! `CAPABILITY_UNAVAILABLE` with reason `driver_unavailable`, before anything is read
//! or written (m02-plan §5 item 4).
//!
//! * **Preview** is read-only and journals nothing. It builds the `ProjectionSpec`
//!   from the catalog, the projection record and the stored consent, and asks the
//!   writer. A held repair (`retry_held`, `keep_held`) is built here instead, from
//!   `ProjectionWriter::observe_held`: its digest covers the held operation's
//!   canonical observation and every held step's content fingerprint, and nothing of
//!   an observed entry's content enters the plan (M2-T03).
//! * **Apply, rollback, repair** carry the digest of a plan the caller saw. A replay
//!   or a conflicting reuse of the request ID is classified first, so a replay never
//!   recomputes anything. Otherwise the plan is recomputed from the files as they are
//!   (ADR-0007 §5.4 step 1): a digest that differs is `CONFIG_CONFLICT` ("preview is
//!   stale") and nothing is written. The intent of the digest is the one a preview of
//!   this runtime remembered, else one of the few apply and rollback intents, else a
//!   held repair of the held operation; the remembered intent only names what to
//!   recompute, and the recomputed plan must reproduce the digest. Admission is
//!   U0b's `admit` with `SetupAdmission`, so the `SetupIntent`, with every target's
//!   content, is stored in the transaction that checks for another open setup
//!   operation (`setup_in_progress`, ADR-0007 §5.7).
//!
//! **Driver** ([`drive`], also reached through `Operations::drive` at restart and
//! after a decision). Every step is one store transaction:
//! * before any write it recomputes the plan and refuses a stale one; it runs only
//!   with an approval for exactly the intent's digest, or with no decision required
//!   (M2-R07). A required decision creates an `ApplyProjection` record and moves the
//!   operation to `awaiting_approval`; an affected item with an undetermined state
//!   always takes that path (M2-R03);
//! * it mints the effect token and writes the `setup.attempt` receipt (`Attempted`,
//!   adapter `config_projection/<environment>`) in the transaction that starts the
//!   operation, then calls `ProjectionWriter::apply` once with a [`StageSink`] that
//!   writes each receipt in its own transaction. Once that receipt exists the driver
//!   only ever calls `reconcile`, never a second `apply` (R-RT-05);
//! * ⟨M02⟩ a held repair (`retry_held`, `keep_held`) records its **own**
//!   `setup.attempt` in the transaction that starts it, and only while it is still
//!   runnable, before anything is written against the held operation (ADR-0007 §12.23
//!   item 1): a cancellation after that is `OUTCOME_UNKNOWN` with `next: reconcile`,
//!   and the repair keeps its `setup_in_progress` blocker until it settles;
//! * an operation in `awaiting_approval` whose decision passed its deadline expires
//!   (ADR-0007 §12.22 item 9): `failed`, `CREDENTIAL_EXPIRED`, `next: new_work`, effect
//!   `none`, through `crate::operations::expire_awaiting_local_in`, when the driver or
//!   a replay finds it, at a `decide` of the expired record, or at the supervisor's
//!   tick. No fresh decision is issued for it: a new request is new work;
//! * it settles from the writer's item outcomes: all applied is `OK`; a held item is
//!   `OUTCOME_UNKNOWN`, reason `projection_held`, effect `unknown`, next
//!   `reconcile`, with the held repair options in the message and the `SetupResult`
//!   in the envelope's `data.setup` (ADR-0007 §12.17 item 6); when every item not
//!   applied names `verified_client_unavailable`, `CAPABILITY_UNAVAILABLE` with that
//!   reason (§12.22 item 3); anything else is `CONFIG_CONFLICT` with the conflict as
//!   its reason;
//! * files the outcome leaves to the cleaner (a committed item's target-absent steps,
//!   and an uncommitted item's written-inactive files) get their `config_projection`
//!   resource marked `desired: absent` in the settling transaction, so the
//!   supervisor's cleanup executor removes them by generation, identity and digest
//!   (ADR-0007 §5.8). A held item hands nothing over.
//!
//! **Sink** ([`StoreSink`]). `append` fixes each receipt's effect by its phase
//! (`Confirmed` for `item.committed` and `item.finished{applied}`, `Attempted` with
//! the operation's token otherwise). `commit_item` refuses an `ItemCommit` whose
//! consent names any decision but the intent's approval (ADR-0007 §12.19 item 9),
//! completes the writer's placeholders (environment, operation, commit time), merges
//! the files and, when P is unchanged, the aliases of the stored item record, and
//! writes it through `Txn::commit_projection_item` in one transaction.
//!
//! **A rollback commit removes the item** (§12.19 item 9). The store's
//! `commit_projection_item` refuses a record without the committed item at its
//! generation, and `preview` takes the next generation from the record, so the item
//! is kept as an empty record (no files, no aliases) at the committed generation: a
//! removed item that still holds the generation's high-water mark. Every reader here
//! treats such a record as absent for consent ([`load_spec`] drops its stored
//! consent, so a re-adoption always needs a decision). ADR-0007 §12.22 item 2
//! ratified this reading: an empty record is "no item".

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use heimdall_contract::canonical::canonical_json;
use heimdall_contract::doctor::{Finding, FindingSeverity};
use heimdall_contract::envelope::{EffectStatus, NextAction, ResourceRef, reason};
use heimdall_contract::event::EventType;
use heimdall_contract::ids::{EnvironmentId, IdentityId, OperationId, RequestId};
use heimdall_contract::provider::ProbeLevel;
use heimdall_contract::request::RequiredCapabilities;
use heimdall_contract::setup::{
    ConflictKind, ConsentNeed, ConsentReasonKind, FileChange, FileOutcome, FileOutcomeState,
    ItemOutcomeKind, PlanDigest, PreviewIntent, ProjectionFileRole, ProjectionItem,
    RemainingArtifact, RemainingArtifactKind, RepairResolution, SetupMode, SetupPlan, SetupRequest,
    SetupResult,
};
use heimdall_contract::{Code, OperationState, Timestamp};
use heimdall_domain::catalog::{DestinationDefinition, IdentityRecord};
use heimdall_domain::decision::{DecisionKind, DecisionRecord, DecisionState};
use heimdall_domain::idempotency::{
    HashInput, IdempotencyKey, IdempotencyOutcome, classify, compute_hash,
};
use heimdall_domain::lifecycle::OperationEvent;
use heimdall_domain::operation::{
    AdapterIdentity, EffectClass, EffectReceipt, FilePhase, ItemFinish, ItemPhase, LocalIntent,
    LocalReceipt, OperationKind, OperationRecord, StageReceipt,
};
use heimdall_domain::projection::{
    FileRole, ItemCommit, ItemId, ItemRecord, ManagedAliasSpec, ProjectionLocator, ProjectionPlan,
    ProjectionRecord, ProjectionSpec, ProjectionSummary, SetupIntent, Sha256Hex, SummaryIntent,
    Target, projection_resource_id,
};
use heimdall_domain::resource::{
    ManagedResource, OwnerRef, ResourceGeneration, ResourceKind, ResourceState,
};
use heimdall_domain::time::Instants;
use heimdall_store::{Store, StoreError, Txn};

use crate::context::Caller;
use crate::error::{Completed, OpError, OpResult};
use crate::operations::{
    LocalDriver, LocalEmit, Operations, SetupAdmission, local_approval_needed,
    local_expire_awaiting, local_op_to, local_refuse_outcome, local_settle_failed,
    local_settle_succeeded,
};
use crate::ports::{
    DistributionStart, HeldStep, ItemOutcome, PreviewError, ProjectionWriter, ReconcileError,
    SinkError, StageSink,
};

/// The mechanism of every local setup receipt's adapter identity
/// (`config_projection/<environment>`, ADR-0007 §5.7 "Receipts").
pub const PROJECTION_MECHANISM: &str = "config_projection";

/// The stage of the receipt that records the operation's effect token before the
/// writer's first call (ADR-0007 §5.4 step 2). It carries no local payload, so the
/// writer's recovery never reads it; its presence means `apply` may have run, and
/// only `reconcile` is called from then on.
pub const STAGE_SETUP_ATTEMPT: &str = "setup.attempt";

/// The domain tag of a held repair's plan digest.
const HELD_DIGEST_TAG: &str = "heimdall.held_repair.v1";

/// How many previewed intents a runtime remembers (by plan digest).
const PREVIEW_MEMORY: usize = 64;

/// A lifecycle reason: a stored receipt this build cannot read.
const UNREADABLE_RECEIPTS: &str = "unreadable_receipts";

/// A lifecycle reason: the stored setup intent is missing or invalid.
const INTENT_UNREADABLE: &str = "intent_unreadable";

// --- previewed intents ------------------------------------------------------------------

type Remembered = VecDeque<(EnvironmentId, PlanDigest, PreviewIntent)>;

fn previews() -> &'static Mutex<Remembered> {
    static PREVIEWS: OnceLock<Mutex<Remembered>> = OnceLock::new();
    PREVIEWS.get_or_init(Mutex::default)
}

/// Remember which intent produced `digest` (only to know what to recompute later; the
/// recomputed plan must reproduce the digest).
fn remember(environment: &EnvironmentId, digest: &PlanDigest, intent: &PreviewIntent) {
    let mut p = previews().lock().unwrap_or_else(PoisonError::into_inner);
    p.retain(|(e, d, _)| !(e == environment && d == digest));
    p.push_back((environment.clone(), digest.clone(), intent.clone()));
    while p.len() > PREVIEW_MEMORY {
        p.pop_front();
    }
}

fn recall(environment: &EnvironmentId, digest: &PlanDigest) -> Option<PreviewIntent> {
    previews()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .rev()
        .find(|(e, d, _)| e == environment && d == digest)
        .map(|(_, _, i)| i.clone())
}

/// The operation kind an intent is executed under.
fn kind_of(intent: &PreviewIntent) -> Option<OperationKind> {
    match intent {
        PreviewIntent::Apply { .. } => Some(OperationKind::SetupApply),
        PreviewIntent::Rollback { .. } => Some(OperationKind::SetupRollback),
        PreviewIntent::Repair { .. } => Some(OperationKind::SetupRepair),
        _ => None,
    }
}

/// The few intents of `kind` that can be recomputed without a remembered preview:
/// both applies and the six rollbacks. Other repairs need a remembered preview.
fn candidates(kind: OperationKind) -> Vec<PreviewIntent> {
    match kind {
        OperationKind::SetupApply => vec![
            PreviewIntent::Apply {
                include_git: false,
                items: BTreeSet::new(),
                distribution: None,
            },
            PreviewIntent::Apply {
                include_git: true,
                items: BTreeSet::new(),
                distribution: None,
            },
        ],
        OperationKind::SetupRollback => {
            let sets: [&[ProjectionItem]; 3] = [
                &[ProjectionItem::Ssh, ProjectionItem::Git],
                &[ProjectionItem::Ssh],
                &[ProjectionItem::Git],
            ];
            let mut out = Vec::new();
            for keep_key_files in [false, true] {
                for items in sets {
                    out.push(PreviewIntent::Rollback {
                        keep_key_files,
                        items: items.iter().copied().collect(),
                        distribution: None,
                    });
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

// --- small helpers ------------------------------------------------------------------------

fn internal(msg: &str) -> OpError {
    OpError::new(Code::InternalError, msg.to_owned())
}

fn store_conflict(msg: &str) -> StoreError {
    StoreError::GenerationConflict(msg.to_owned())
}

/// `CONFIG_CONFLICT` ("preview is stale"), effect `none` (ADR-0007 §5.4 step 1).
fn stale() -> OpError {
    OpError::new(
        Code::ConfigConflict,
        "preview is stale: the files, the catalog or the consent changed since the plan was shown; preview again",
    )
    .with_effect(EffectStatus::None)
}

/// The projection resource reference of events.
fn projection_ref(environment: &EnvironmentId) -> ResourceRef {
    ResourceRef {
        kind: "projection".to_owned(),
        id: Some(environment.to_string()),
    }
}

fn adapter_identity(environment: &EnvironmentId) -> AdapterIdentity {
    AdapterIdentity {
        mechanism: PROJECTION_MECHANISM.to_owned(),
        instance: environment.to_string(),
    }
}

fn item_name(item: ProjectionItem) -> &'static str {
    match item {
        ProjectionItem::Git => "git",
        _ => "ssh",
    }
}

fn wire_role(role: FileRole) -> Option<ProjectionFileRole> {
    match role {
        FileRole::UserSsh => Some(ProjectionFileRole::UserSsh),
        FileRole::ManagedSsh => Some(ProjectionFileRole::ManagedSsh),
        FileRole::Key => Some(ProjectionFileRole::KeyFile),
        FileRole::GitInclude => Some(ProjectionFileRole::GitInclude),
        FileRole::GitManaged => Some(ProjectionFileRole::GitManaged),
        FileRole::GitLock => None,
    }
}

/// Roles whose files are `config_projection` resources (P, the key files, P_git).
fn is_resource_role(role: FileRole) -> bool {
    matches!(
        role,
        FileRole::ManagedSsh | FileRole::Key | FileRole::GitManaged
    )
}

/// A held repair's resolution and operation, when `intent` is one.
fn held_repair(intent: &PreviewIntent) -> Option<(RepairResolution, &OperationId)> {
    match intent {
        PreviewIntent::Repair {
            resolution,
            operation: Some(target),
            ..
        } if resolution.is_held_resolution() => Some((*resolution, target)),
        _ => None,
    }
}

/// Run synchronous projection work on the blocking pool. A panic in it (an injected
/// crash) is reported as `INTERNAL_ERROR`; whatever the writer made durable stays for
/// `reconcile`.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, OpError> {
    tokio::task::spawn_blocking(f).await.map_err(|_| {
        internal("the projection writer stopped; the operation is left for reconciliation")
    })
}

fn preview_error(e: PreviewError) -> OpError {
    match e {
        PreviewError::TooLarge => OpError::new(
            Code::CapabilityUnavailable,
            "the plan exceeds the setup intent's content bounds",
        )
        .with_reason(reason::PROJECTION_TOO_LARGE)
        .with_effect(EffectStatus::None),
        other => {
            OpError::driver_unavailable(&format!("the projection cannot be previewed: {other}"))
        }
    }
}

/// Only the local receipts (what the writer reads).
fn local_only(receipts: &[StageReceipt]) -> Vec<StageReceipt> {
    receipts
        .iter()
        .filter(|r| r.local.is_some())
        .cloned()
        .collect()
}

/// The effect token of the `setup.attempt` receipt, when `apply` may have run.
fn attempt_token(receipts: &[StageReceipt]) -> Option<String> {
    receipts.iter().rev().find_map(|r| match &r.effect {
        EffectReceipt::Attempted { effect_token, .. } if r.stage == STAGE_SETUP_ATTEMPT => {
            Some(effect_token.clone())
        }
        _ => None,
    })
}

/// Whether `op` is held: `outcome_unknown` with its last local receipt `file.held`
/// (the store's admission exception uses the same rule).
fn is_held(op: &OperationRecord, receipts: &[StageReceipt]) -> bool {
    op.state == OperationState::OutcomeUnknown
        && matches!(
            receipts.iter().rev().find_map(|r| r.local.as_ref()),
            Some(LocalReceipt::File {
                phase: FilePhase::Held { .. },
                ..
            })
        )
}

/// The canonical SHA-256 of `value` as a plan digest.
fn digest_of(value: &serde_json::Value) -> Result<PlanDigest, OpError> {
    let bytes = canonical_json(value).map_err(|_| internal("the plan cannot be canonicalized"))?;
    PlanDigest::parse(Sha256Hex::of(&bytes).as_str()).map_err(|_| internal("plan digest"))
}

/// The idempotency hash of an effectful setup request: environment and plan digest
/// (m02-plan §5 item 16).
fn setup_hash(
    kind: OperationKind,
    environment: &EnvironmentId,
    digest: &PlanDigest,
) -> Result<heimdall_contract::canonical::RequestHash, OpError> {
    let scope = BTreeSet::new();
    let required = RequiredCapabilities::default();
    compute_hash(
        kind,
        &HashInput {
            environment,
            profile: None,
            profile_revision: None,
            scope: &scope,
            deadline_intent: None,
            work_id: None,
            required_capabilities: &required,
            parent_binding: None,
            extra: serde_json::json!({ "plan_digest": digest }),
        },
    )
    .map_err(|_| internal("the request cannot be hashed"))
}

/// Whether executing `plan` needs an owner decision (ADR-0007 §5.2): the plan's
/// classification, any undetermined item (M2-R03, whatever the flag says), or any
/// consent the intent would record (which only a decision may carry).
fn decision_needed(plan: &ProjectionPlan, intent: &SetupIntent) -> bool {
    held_repair(&intent.intent).is_none()
        && (plan.view.consent.decision_required
            || plan
                .view
                .consent
                .reasons
                .iter()
                .any(|r| r.kind == ConsentReasonKind::UndeterminedState)
            || !intent.consent.items.is_empty())
}

/// ⟨M02⟩ ADR-0007 §12.30 item 6: the refusal of a plan that reports a conflict but
/// changes nothing. A plan with no file step whose findings name a configuration
/// conflict (a `problem` finding whose reason is a [`ConflictKind`]: P edited by another
/// writer, an edited, duplicated or conditional block) cannot make the catalog
/// effective, remove the projection or resolve the conflict, so it is refused before
/// admission: `CONFIG_CONFLICT` with the conflict as its reason, effect `none`, and
/// nothing journaled or written. A held repair (`retry_held`, `keep_held`) is built
/// from the held operation's observation and is never refused here.
fn unchanged_conflict(plan: &ProjectionPlan) -> Option<OpError> {
    if held_repair(&plan.view.intent).is_some() || !plan.files.is_empty() {
        return None;
    }
    let (kind, message) = plan.view.findings.iter().find_map(|f| {
        if f.severity != FindingSeverity::Problem {
            return None;
        }
        let kind: ConflictKind =
            serde_json::from_value(serde_json::Value::String(f.reason.clone()?)).ok()?;
        Some((kind, f.message.clone()))
    })?;
    let name = wire_name(&kind)?;
    let next = match kind {
        ConflictKind::ManagedFileEdited => format!("; {}", managed_file_edited_resolutions()),
        _ => String::new(),
    };
    Some(
        OpError::new(
            Code::ConfigConflict,
            format!("setup cannot proceed: {message} ({name}); nothing was written{next}"),
        )
        .with_reason(&name)
        .with_effect(EffectStatus::None),
    )
}

/// ADR-0007 §12.30 item 6: how a `managed_file_edited` conflict is resolved. A
/// `rerender` never overwrites the edited file (its plan writes nothing, so it is
/// refused like this one). Only `rollback` is named: the writer's `manual_mode` plan for
/// an edited P reports the same conflict and changes nothing (escalated, W5-fix), so
/// naming it would send the owner into the same refusal.
fn managed_file_edited_resolutions() -> &'static str {
    "the edited managed file is never overwritten, by a rerender either; resolve it with a rollback, which keeps the edited file as ssh_config.hm-conflict-<generation>"
}

/// The decision summary: the plan's, or one built from its view when the writer gave
/// none. Its diff is whole: [`plan_for`] refused every plan whose full diff does not fit
/// ([`diff_exceeds_bound`]), so nothing is cut here (ADR-0007 §12.32 item 5).
fn summary_of(plan: &ProjectionPlan) -> ProjectionSummary {
    plan.summary.clone().unwrap_or_else(|| {
        let view = &plan.view;
        let intent = match view.intent {
            PreviewIntent::Rollback { .. } => SummaryIntent::Rollback,
            PreviewIntent::Repair { .. } => SummaryIntent::Repair,
            _ => SummaryIntent::Apply,
        };
        let diff: String = view.files.iter().map(|f| f.diff.as_str()).collect();
        ProjectionSummary {
            intent,
            added_aliases: Vec::new(),
            changed_aliases: view.aliases.iter().map(|a| a.alias.clone()).collect(),
            removed_aliases: Vec::new(),
            files: view.files.iter().map(|f| f.path_display.clone()).collect(),
            git: view.git.is_some(),
            restore: Vec::new(),
            diff_text: diff,
        }
    })
}

/// The most a summary line of a removed file of Heimdall's own can be (its name, a line
/// count and a SHA-256 are a few hundred bytes). A removal whose `diff` is longer is not a
/// summary, so it is shown whole and counts: nothing but a summary is exempt.
const OWN_REMOVAL_SUMMARY_MAX: usize = 1 << 10;

/// Whether `f` removes one of Heimdall's own files (P, P_git, a key file) and shows it as
/// the writer's summary line, not the removed content (ADR-0007 §12.34 item 7). A file that
/// is created or changed, however it is Heimdall's, shows its diff whole and counts.
fn removes_own_file(f: &FileChange) -> bool {
    matches!(
        f.role,
        ProjectionFileRole::ManagedSsh
            | ProjectionFileRole::KeyFile
            | ProjectionFileRole::GitManaged
    ) && f.before_sha256.is_some()
        && f.after_sha256.is_none()
        && f.diff.len() <= OWN_REMOVAL_SUMMARY_MAX
}

/// ⟨M02⟩ ADR-0007 §12.32 item 5, §12.34 item 7: whether `plan`'s diff does not fit
/// [`ProjectionSummary::MAX_DIFF_TEXT`] (`MAX_DIFF_BYTES`). Both texts a client can be sent
/// count: the plan's files' diffs together (what the preview shows and the decision
/// summary falls back to) and the writer's own summary text (which has a path header per
/// file).
///
/// What does **not** count is the removal of Heimdall's own files: each is a summary line
/// ([`OWN_REMOVAL_SUMMARY_MAX`] at most; its content was shown in full when the owner
/// approved it), so a rollback or an uninstall is never blocked by the size of a file
/// Heimdall wrote. The changes to the files the owner owns, and to Heimdall's own files
/// that are created or changed, are shown whole and alone count. A plan whose such changes
/// exceed the bound is still refused.
fn diff_exceeds_bound(plan: &ProjectionPlan) -> bool {
    let mut shown = 0_usize;
    // The summary text's share of those removals: a `--- <path>` heading and the line.
    let mut summarized = 0_usize;
    for f in &plan.view.files {
        if removes_own_file(f) {
            summarized += "--- ".len() + f.path_display.len() + 1 + f.diff.len();
        } else {
            shown += f.diff.len();
        }
    }
    shown > ProjectionSummary::MAX_DIFF_TEXT
        || plan.summary.as_ref().is_some_and(|s| {
            s.diff_text.len().saturating_sub(summarized) > ProjectionSummary::MAX_DIFF_TEXT
        })
}

/// A plan whose full diff does not fit: refused before anything is journaled or written,
/// so that no client is ever sent a truncated diff (ADR-0007 §12.32 item 5; ADR-0006 §3.1).
fn plan_too_large() -> OpError {
    OpError::new(
        Code::CapabilityUnavailable,
        format!(
            "the plan's full diff exceeds {} bytes; a diff is never shown cut, so the plan is refused and nothing was journaled or written",
            ProjectionSummary::MAX_DIFF_TEXT
        ),
    )
    .with_reason(reason::PLAN_TOO_LARGE)
    .with_effect(EffectStatus::None)
}

/// The held error (ADR-0007 §5.7 outcome H; §12.17 item 6): `OUTCOME_UNKNOWN`, reason
/// `projection_held`, effect `unknown`, next `reconcile`, naming both repairs.
fn held_error(id: &OperationId) -> OpError {
    let mut e = OpError::new(
        Code::OutcomeUnknown,
        format!(
            "setup operation {id} is held for the owner: a file it manages changed while it ran, and nothing was moved; repair it with `retry_held` (after putting the file back) or `keep_held` (keeping the files as they are), each naming operation {id}"
        ),
    )
    .with_reason(reason::PROJECTION_HELD)
    .with_effect(EffectStatus::Unknown)
    .with_resource("operation", Some(id.to_string()))
    .with_operation(id.clone());
    e.next.action = "reconcile".to_owned();
    e.next.operation_id = Some(id.clone());
    e
}

/// `{"error": …, "setup": …}`: the wire form of a failed or held setup envelope's
/// data (`heimdall_contract::envelope::ErrorData`).
fn error_data(e: &OpError, result: Option<&SetupResult>) -> serde_json::Value {
    let mut v = serde_json::json!({ "error": e.detail() });
    if let (Some(r), Some(map)) = (result, v.as_object_mut())
        && let Ok(r) = serde_json::to_value(r)
    {
        map.insert("setup".to_owned(), r);
    }
    v
}

// --- the stored state of one setup operation ---------------------------------------------

/// One setup operation as the driver reads it.
struct SetupState {
    op: OperationRecord,
    /// The stored setup intent; `None` when missing or invalid.
    intent: Option<SetupIntent>,
    /// Every receipt; `None` when one cannot be read.
    receipts: Option<Vec<StageReceipt>>,
}

async fn load_setup(ops: &Operations, id: &OperationId) -> Result<SetupState, OpError> {
    let id2 = id.clone();
    ops.local_write(move |tx, _| {
        let Some(op) = tx.operation(&id2)? else {
            return Ok(None);
        };
        let intent = match tx.recovery_intent(&id2) {
            Ok(Some(r)) => match r.local {
                Some(LocalIntent::Setup(i)) if i.validate().is_ok() => Some(i),
                _ => None,
            },
            Ok(None) | Err(StoreError::Corrupt(_)) => None,
            Err(e) => return Err(e),
        };
        let receipts = match tx.stage_receipts(&id2) {
            Ok(r) => Some(r),
            Err(StoreError::Corrupt(_)) => None,
            Err(e) => return Err(e),
        };
        Ok(Some(SetupState {
            op,
            intent,
            receipts,
        }))
    })
    .await?
    .ok_or_else(|| {
        OpError::new(Code::NotFound, "unknown operation").with_resource("operation", None)
    })
}

/// Leave `op` unresolved and untouched, and say why (`runtime_lifecycle`, the wave-0
/// E2 payload). A build or a later run that can read it reconciles it.
async fn unresolved(ops: &Operations, op: &OperationRecord, why: &str) -> Result<(), OpError> {
    let payload = serde_json::json!({
        "phase": "unresolved",
        "operation_id": op.id,
        "kind": op.kind,
        "state": op.state,
        "reason": why,
    });
    let id = op.id.clone();
    ops.local_write(move |tx, emit| {
        emit.event(
            tx,
            EventType::RuntimeLifecycle,
            Some(id.clone()),
            Some(ResourceRef {
                kind: "operation".to_owned(),
                id: Some(id.to_string()),
            }),
            payload,
        )
    })
    .await
}

// --- the spec a preview renders from ------------------------------------------------------

/// The `ProjectionSpec` of this environment: every managed destination of the catalog
/// (in alias order) with its identity's endpoint, the projection record and the
/// stored consent. Consent stored for an item whose record is empty (removed by a
/// rollback, see the module docs) is dropped, so it is never reused.
///
/// `key_file` is left empty: the key file's path is the writer's (it lives under
/// Heimdall's configuration directory and is named by the key's fingerprint,
/// `heimdall_localenv::materialize::key_file_path`), and the runtime's writer fills
/// it before rendering.
async fn load_spec(ops: &Operations, t: &ProjectionTarget) -> Result<ProjectionSpec, OpError> {
    let environment = t.namespace.clone();
    // ⟨M04 U3b⟩ A distribution's Mode A item renders no alias: only Git's SSH selection.
    let with_aliases = t.distribution.is_none();
    ops.local_write(move |tx, _| {
        let identities: BTreeMap<IdentityId, IdentityRecord> = tx
            .identities()?
            .into_iter()
            .map(|i| (i.id.clone(), i))
            .collect();
        let mut aliases = Vec::new();
        let destinations = tx.destinations()?;
        // ⟨M04 U6⟩ A route's jump alias, for `ProxyJump` (ADR-0010 §5 item 1).
        let alias_of: BTreeMap<_, _> = destinations
            .iter()
            .map(|d| (d.id.clone(), d.alias.clone()))
            .collect();
        for d in destinations.into_iter().filter(|_| with_aliases) {
            if let DestinationDefinition::Managed {
                hostname,
                port,
                account,
                identity,
                jump,
            } = d.definition
            {
                let endpoint = identities
                    .get(&identity)
                    .and_then(|i| i.source.endpoint().cloned());
                aliases.push(ManagedAliasSpec {
                    alias: d.alias,
                    destination: d.id,
                    hostname,
                    port,
                    account,
                    identity,
                    endpoint,
                    key_file: String::new(),
                    jump_alias: jump.and_then(|j| alias_of.get(&j).cloned()),
                });
            }
        }
        let record = tx.projection_record(&environment)?;
        let mut consent = tx.get_projection_consent(&environment)?;
        let removed = |item: ProjectionItem| {
            record
                .as_ref()
                .and_then(|r| r.items.get(&item))
                .is_none_or(|r| r.files.is_empty() && r.aliases.is_empty())
        };
        let ssh_removed = removed(ProjectionItem::Ssh);
        let git_removed = removed(ProjectionItem::Git);
        consent.items.retain(|id, _| {
            if *id == ItemId::git_selection() {
                !git_removed
            } else {
                !ssh_removed
            }
        });
        // ⟨M07 W10 PC4e⟩ A failed attempt's exchanged files are rows at its generation
        // that no record item carries: the preview's generation is above them too.
        let resources = tx.projection_resources(&environment)?;
        let generation_floor = resources.iter().map(|r| r.generation.0).max().unwrap_or(0);
        // ⟨M07 W10 PC4e⟩ The files handed to the cleaner and not yet deleted: a preview
        // re-stages one it keeps at the same bytes, so no kept file stays matched by a row
        // the cleaner may act on.
        let retired_paths = resources
            .iter()
            .filter(|r| r.desired == ResourceState::Absent)
            .filter_map(|r| serde_json::from_str::<ProjectionLocator>(&r.locator).ok())
            .map(|l| l.path)
            .collect();
        Ok(ProjectionSpec {
            environment,
            aliases,
            record,
            consent,
            generation_floor,
            retired_paths,
        })
    })
    .await
}

// --- ⟨M04 U3b⟩ where an intent's files are -----------------------------------------------

/// ⟨M04 U3b⟩ Where a setup intent's files are (ADR-0010 §2, §9 item 2): the writer that
/// edits them and the projection namespace their record, receipts' adapter and resources
/// are keyed by. The native session's is the runtime's own writer and environment; a WSL
/// distribution's (an intent naming `distribution`) is its helper's writer and the
/// namespace its [`heimdall_domain::environment::WslDistributionRecord`] minted. The
/// operation itself always stays in the runtime's own environment (R5-Q11).
#[derive(Clone)]
pub(crate) struct ProjectionTarget {
    writer: Arc<dyn ProjectionWriter>,
    namespace: EnvironmentId,
    distribution: Option<heimdall_contract::environment::DistributionGuid>,
    start: DistributionStart,
}

/// ⟨M04 U3b⟩ The distribution a revision-5 intent names, when it is a form this build
/// serves: `apply` or `rollback` of exactly `distribution_git` naming a distribution
/// (Mode A). `Ok(None)`: not a distribution form (the native session's, or another
/// revision-5 form the caller refuses). `distribution_projection` is Mode B's (wave 2).
///
/// # Errors
/// `USAGE_ERROR` for a `distribution_*` item without a distribution, or a distribution
/// with anything but its own items; `driver_unavailable` for `distribution_projection`.
pub(crate) fn distribution_form(
    intent: &PreviewIntent,
) -> Result<Option<heimdall_contract::environment::DistributionGuid>, OpError> {
    let (items, distribution, include_git) = match intent {
        PreviewIntent::Apply {
            items,
            distribution,
            include_git,
        } => (items, distribution, *include_git),
        PreviewIntent::Rollback {
            items,
            distribution,
            ..
        } => (items, distribution, false),
        _ => return Ok(None),
    };
    let names_dist_item = items.iter().any(|i| {
        matches!(
            i,
            ProjectionItem::DistributionGit | ProjectionItem::DistributionProjection
        )
    });
    let Some(guid) = distribution else {
        if names_dist_item {
            return Err(OpError::new(
                Code::UsageError,
                "a distribution item names its distribution",
            )
            .with_effect(EffectStatus::None));
        }
        return Ok(None);
    };
    if items.contains(&ProjectionItem::DistributionProjection) {
        return Err(OpError::driver_unavailable(
            "the distribution projection (WSL Mode B) is not available in this build",
        ));
    }
    if include_git || items.len() != 1 || !items.contains(&ProjectionItem::DistributionGit) {
        return Err(OpError::new(
            Code::UsageError,
            "an intent naming a distribution names exactly its distribution_git item",
        )
        .with_effect(EffectStatus::None));
    }
    Ok(Some(guid.clone()))
}

/// The stable reason an `Unavailable` text of the WSL host names, when it names one.
pub(crate) fn unavailable_reason(why: &str) -> &'static str {
    [
        reason::WSL_DISTRIBUTION_NOT_RUNNING,
        reason::WSL_HELPER_UNAVAILABLE,
        reason::WSL_INTEROP_DISABLED,
        reason::WSL_UNAVAILABLE,
    ]
    .into_iter()
    .find(|r| why.contains(r))
    .unwrap_or(reason::DRIVER_UNAVAILABLE)
}

/// The refusal of a WSL host's `Unavailable` text, by the reason it names.
fn wsl_refusal(why: &str) -> OpError {
    let r = unavailable_reason(why);
    let code = if r == reason::WSL_DISTRIBUTION_NOT_RUNNING {
        Code::ServiceUnavailable
    } else {
        Code::CapabilityUnavailable
    };
    OpError::new(
        code,
        format!("the distribution's files cannot be reached: {why}"),
    )
    .with_reason(r)
    .with_effect(EffectStatus::None)
}

/// ⟨M04 U3b⟩ The [`ProjectionTarget`] of `intent`. A distribution intent needs the WSL
/// host, the distribution's record with its account and namespace (Mode A enabled, for an
/// apply), and its helper; `start` says whether a stopped distribution may be started.
///
/// # Errors
/// [`distribution_form`]'s; `driver_unavailable` without a writer; `NOT_FOUND`
/// (`wsl_distribution_unknown`) for a distribution without a record; `CONFIG_CONFLICT`
/// for an apply while Mode A is not enabled; the host's refusal
/// (`wsl_distribution_not_running`, `wsl_helper_unavailable`, `wsl_unavailable`).
pub(crate) async fn target_for(
    ops: &Operations,
    intent: &PreviewIntent,
    start: DistributionStart,
) -> Result<ProjectionTarget, OpError> {
    let Some(guid) = distribution_form(intent)? else {
        let writer = ops.local_projection().ok_or_else(|| {
            OpError::driver_unavailable(
                "setup is not available in this runtime: no projection writer is configured",
            )
        })?;
        return Ok(ProjectionTarget {
            writer,
            namespace: ops.environment().clone(),
            distribution: None,
            start,
        });
    };
    let host = ops.distribution_host().ok_or_else(|| {
        OpError::new(
            Code::CapabilityUnavailable,
            "WSL is not available to this runtime",
        )
        .with_reason(reason::WSL_UNAVAILABLE)
        .with_effect(EffectStatus::None)
    })?;
    let apply = matches!(intent, PreviewIntent::Apply { .. });
    let g = guid.clone();
    let rec = ops
        .local_write(move |tx, _| tx.wsl_distribution(&g))
        .await?
        .ok_or_else(|| {
            OpError::new(
                Code::NotFound,
                "Heimdall does not serve this WSL distribution",
            )
            .with_reason(reason::WSL_DISTRIBUTION_UNKNOWN)
            .with_effect(EffectStatus::None)
        })?;
    if apply && (!rec.mode_a || rec.cleanup_pending) {
        return Err(OpError::new(
            Code::ConfigConflict,
            "Mode A is not enabled for this distribution: run `heimdall wsl enable` first",
        )
        .with_effect(EffectStatus::None));
    }
    let target = crate::operations::wsl_m04::mode_a_target(&rec).ok_or_else(|| {
        OpError::new(
            Code::ConfigConflict,
            "Mode A was never enabled for this distribution",
        )
        .with_effect(EffectStatus::None)
    })?;
    let namespace = target.namespace.clone();
    let writer = blocking(move || host.writer(&target, start))
        .await?
        .map_err(|e| match e {
            crate::ports::AdapterError::Unavailable(why) => wsl_refusal(&why),
            other => OpError::driver_unavailable(&format!(
                "the distribution's writer is not available: {other}"
            )),
        })?;
    Ok(ProjectionTarget {
        writer,
        namespace,
        distribution: Some(guid),
        start,
    })
}

/// A recomputed plan and, for a held repair, the operation it names.
struct Planned {
    plan: ProjectionPlan,
    repair_target: Option<OperationId>,
}

/// Recompute the plan of `intent` from the files and the store as they are now.
async fn plan_for(
    ops: &Operations,
    t: &ProjectionTarget,
    intent: &PreviewIntent,
) -> Result<Planned, OpError> {
    intent
        .validate()
        .map_err(|e| OpError::new(Code::UsageError, e.to_string()))?;
    if let Some((_, target)) = held_repair(intent) {
        let plan = held_plan(ops, t.start, intent, target).await?;
        return Ok(Planned {
            plan,
            repair_target: Some(target.clone()),
        });
    }
    let spec = load_spec(ops, t).await?;
    let w = Arc::clone(&t.writer);
    let i = intent.clone();
    // The writer lists `include_target_glob` as its own manual reason (ADR-0007 §12.22
    // item 8), so the plan is used as previewed.
    let plan = blocking(move || w.preview(&spec, &i))
        .await?
        .map_err(preview_error)?;
    // ADR-0007 §12.32 item 5: before the plan is shown, remembered or admitted.
    if diff_exceeds_bound(&plan) {
        return Err(plan_too_large());
    }
    Ok(Planned {
        plan,
        repair_target: None,
    })
}

/// The canonical form of a held operation's observation that a held repair's digest
/// covers (M2-T03): every held step's index, role, reason, normalized observation
/// and content fingerprint; identities, types, lengths, times and digests only.
fn held_view(steps: &[HeldStep]) -> serde_json::Value {
    serde_json::Value::Array(
        steps
            .iter()
            .map(|s| {
                serde_json::json!({
                    "step": s.step,
                    "role": s.role,
                    "reason": s.reason,
                    "observed": s.observed,
                    "fingerprint": s.fingerprint,
                })
            })
            .collect(),
    )
}

/// The digest of a held repair (ADR-0007 §5.7 "Repair path"; M2-T03).
fn held_digest(
    intent: &PreviewIntent,
    target: &OperationId,
    held: &SetupIntent,
    steps: &[HeldStep],
) -> Result<PlanDigest, OpError> {
    digest_of(&serde_json::json!({
        "tag": HELD_DIGEST_TAG,
        "intent": intent,
        "operation": target,
        "held_plan_digest": held.plan_digest,
        "generation": held.generation,
        "steps": held_view(steps),
    }))
}

/// The plan of `retry_held` or `keep_held` for `target`, from
/// `ProjectionWriter::observe_held` (passive). No decision is ever needed (QR12).
async fn held_plan(
    ops: &Operations,
    start: DistributionStart,
    intent: &PreviewIntent,
    target: &OperationId,
) -> Result<ProjectionPlan, OpError> {
    let not_held = || {
        OpError::new(
            Code::ConfigConflict,
            "the named operation is not a held setup operation of this environment",
        )
        .with_reason(reason::PROJECTION_HELD)
        .with_effect(EffectStatus::None)
        .with_resource("operation", Some(target.to_string()))
    };
    let st = match load_setup(ops, target).await {
        Ok(st) => st,
        Err(e) if e.code == Code::NotFound => return Err(not_held()),
        Err(e) => return Err(e),
    };
    let (Some(held), Some(receipts)) = (st.intent, st.receipts) else {
        return Err(not_held());
    };
    if !st.op.kind.is_setup()
        || st.op.environment != *ops.environment()
        || !is_held(&st.op, &receipts)
    {
        return Err(not_held());
    }
    // ⟨M04 U3b⟩ The held operation's own files: its intent names their writer.
    let ht = target_for(ops, &held.intent, start).await?;
    let steps = observe_held(&ht.writer, &held, &receipts).await?;
    let digest = held_digest(intent, target, &held, &steps)?;
    let findings = steps
        .iter()
        .map(|s| Finding {
            code: reason::PROJECTION_HELD.to_owned(),
            severity: FindingSeverity::Problem,
            subject: ResourceRef {
                kind: "operation".to_owned(),
                id: Some(target.to_string()),
            },
            level: ProbeLevel::Static,
            provenance: None,
            message: format!("step {} ({}) is held", s.step, s.path_display),
            next: NextAction::for_code(Code::OutcomeUnknown),
            reason: serde_json::to_value(s.reason)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned)),
        })
        .collect();
    Ok(ProjectionPlan {
        view: SetupPlan {
            plan_digest: digest,
            intent: intent.clone(),
            mode: SetupMode::Automatic,
            manual_reasons: Vec::new(),
            files: Vec::new(),
            git: None,
            aliases: Vec::new(),
            consent: ConsentNeed {
                decision_required: false,
                reasons: Vec::new(),
            },
            unaffected_names_checked: 0,
            findings,
        },
        generation: held.generation,
        consent: heimdall_domain::projection::ConsentRecord::default(),
        files: Vec::new(),
        summary: None,
        managed_pairs: Default::default(),
    })
}

async fn observe_held(
    writer: &Arc<dyn ProjectionWriter>,
    intent: &SetupIntent,
    receipts: &[StageReceipt],
) -> Result<Vec<HeldStep>, OpError> {
    let w = Arc::clone(writer);
    let i = intent.clone();
    let r = local_only(receipts);
    blocking(move || w.observe_held(&i, &r))
        .await?
        .map_err(|e| {
            OpError::driver_unavailable(&format!("the held operation cannot be observed: {e}"))
        })
}

// --- the entry point ----------------------------------------------------------------------

impl Operations {
    /// `Request::Setup` (preview, apply, rollback, repair); see the module docs.
    ///
    /// # Errors
    /// `CAPABILITY_UNAVAILABLE` for a caller that is not the owner, and with reason
    /// `driver_unavailable` while no projection writer is configured; `USAGE_ERROR`
    /// for an intent that breaks its rules; `CONFIG_CONFLICT` for a stale preview, a
    /// conflict or `setup_in_progress`; `APPROVAL_REQUIRED`/`INTERACTION_REQUIRED`
    /// with `next.decision_ref` while the owner's decision is pending; and the other
    /// codes of the effect discipline.
    pub async fn setup(&self, caller: &Caller, req: SetupRequest) -> OpResult<serde_json::Value> {
        if !caller.context.is_owner() {
            return Err(
                OpError::new(Code::CapabilityUnavailable, "setup needs the owner role")
                    .with_effect(EffectStatus::None),
            );
        }
        // ⟨M04⟩ U1: the login entry is its own setup item (preview, apply, rollback; module
        // `operations::login_entry_m04`). It needs no projection writer, so it is answered
        // before the writer check; every other request falls through.
        if let Some(answer) = self.login_entry_setup(caller, &req).await {
            return answer;
        }
        let Some(writer) = self.local_projection() else {
            return Err(OpError::driver_unavailable(
                "setup is not available in this runtime: no projection writer is configured",
            ));
        };
        // ⟨M04⟩ ADR-0006 revision 5 (joint wave 0): the WSL distribution items are M04's
        // (U3, U4); an intent naming one is refused before anything is planned or written.
        // (An effectful action names a digest of a plan only a preview produces, so the
        // preview is the one gate.) The login entry (U1) was answered above.
        //
        // ⟨M04 U3b⟩ The `distribution_git` item naming a distribution is served (Mode A,
        // through the distribution's helper); every other revision-5 form still is not.
        if let SetupRequest::Preview { intent } = &req
            && intent.uses_m04_form()
            && distribution_form(intent)?.is_none()
        {
            return Err(OpError::driver_unavailable(
                "this setup item is not available in this build",
            ));
        }
        drop(writer);
        match &req {
            SetupRequest::Preview { intent } => {
                let t = target_for(self, intent, DistributionStart::Allowed).await?;
                self.setup_preview(&t, intent).await
            }
            SetupRequest::Apply {
                plan_digest,
                request_id,
            } => {
                self.setup_effect(
                    caller,
                    OperationKind::SetupApply,
                    plan_digest,
                    request_id,
                    &req,
                )
                .await
            }
            SetupRequest::Rollback {
                plan_digest,
                request_id,
            } => {
                self.setup_effect(
                    caller,
                    OperationKind::SetupRollback,
                    plan_digest,
                    request_id,
                    &req,
                )
                .await
            }
            SetupRequest::Repair {
                plan_digest,
                request_id,
            } => {
                self.setup_effect(
                    caller,
                    OperationKind::SetupRepair,
                    plan_digest,
                    request_id,
                    &req,
                )
                .await
            }
            _ => Err(OpError::new(
                Code::UsageError,
                "this setup action is not supported by this runtime",
            )),
        }
    }

    /// Read-only preview (journals nothing).
    async fn setup_preview(
        &self,
        t: &ProjectionTarget,
        intent: &PreviewIntent,
    ) -> OpResult<serde_json::Value> {
        let planned = plan_for(self, t, intent).await?;
        remember(self.environment(), &planned.plan.view.plan_digest, intent);
        let data = serde_json::to_value(&planned.plan.view)
            .map_err(|_| internal("the plan cannot be rendered"))?;
        Ok(Completed::ok(Code::Ok, data))
    }

    /// Apply, rollback or repair a previewed plan.
    async fn setup_effect(
        &self,
        caller: &Caller,
        kind: OperationKind,
        digest: &PlanDigest,
        request_id: &RequestId,
        request: &SetupRequest,
    ) -> OpResult<serde_json::Value> {
        // ⟨M08 W4-RF3, W4C-R4⟩ The key is classified at the comparison instant; the
        // admission records the operation at the raw reading.
        let now = self.timegate().check().await?.instants();
        let environment = self.environment().clone();
        let hash = setup_hash(kind, &environment, digest)?;
        let key = IdempotencyKey {
            caller: caller.context.clone(),
            kind,
            request_id: request_id.clone(),
        };
        // Replays and conflicting reuses first: a replay never recomputes anything.
        match self.classify_key(&key, hash, now.comparison).await? {
            IdempotencyOutcome::New => {}
            IdempotencyOutcome::Replay(id) => return self.setup_respond(&id, caller).await,
            other => {
                return Err(local_refuse_outcome(&other)
                    .unwrap_or_else(|| internal("unexpected idempotency outcome")));
            }
        }
        let planned = self.find_plan(kind, digest).await?;
        // ADR-0007 §12.30 item 6: a plan that reports a conflict but changes nothing
        // is refused before admission; nothing is journaled or written. While another
        // setup operation is open (a held one above all), admission's
        // `setup_in_progress`, which names it and its repairs, answers instead.
        if let Some(e) = unchanged_conflict(&planned.plan)
            && !self.any_setup_open().await?
        {
            return Err(e);
        }
        let request_json =
            serde_json::to_value(request).map_err(|_| internal("request is not serializable"))?;
        let admission = SetupAdmission {
            environment,
            intent: LocalIntent::Setup(planned.plan.intent()),
            repair_target: planned.repair_target.clone(),
        };
        let effect_class = kind
            .m02_effect_class()
            .unwrap_or(EffectClass::LocalResources);
        let outcome = match self
            .local_admit(
                key,
                hash,
                kind,
                effect_class,
                request_json,
                now,
                Some(admission),
            )
            .await
        {
            Ok(o) => o,
            Err(e) => return Err(self.held_hint(e).await),
        };
        if let Some(e) = local_refuse_outcome(&outcome) {
            return Err(e);
        }
        let IdempotencyOutcome::Replay(id) = outcome else {
            return Err(internal("unexpected idempotency outcome"));
        };
        // ⟨M04 U3b⟩ The owner's own request: its driver may start a stopped WSL
        // distribution its intent names (ADR-0010 §9 item 2); a restart's may not.
        let allowed = self.allow_distribution_start(std::slice::from_ref(&id));
        let led = self
            .local_lead_bounded(&id, LocalDriver::Setup, self.limits().max_wait)
            .await;
        drop(allowed);
        if let Some(Err(e)) = led {
            return Err(e);
        }
        self.setup_respond(&id, caller).await
    }

    /// The idempotency classification of `key`, read-only.
    async fn classify_key(
        &self,
        key: &IdempotencyKey,
        hash: heimdall_contract::canonical::RequestHash,
        now: Timestamp,
    ) -> Result<IdempotencyOutcome, OpError> {
        let key_hash = key
            .hash()
            .map_err(|_| internal("the idempotency key cannot be hashed"))?;
        let key = key.clone();
        self.local_write(move |tx, _| {
            let record = tx.idempotency_record(&key)?;
            let marker = tx.expired_key_marker(&key_hash)?;
            Ok(classify(record.as_ref(), marker.as_ref(), hash, now))
        })
        .await
    }

    /// The recomputed plan whose digest is `digest`, or "preview is stale".
    async fn find_plan(
        &self,
        kind: OperationKind,
        digest: &PlanDigest,
    ) -> Result<Planned, OpError> {
        let environment = self.environment().clone();
        if let Some(intent) = recall(&environment, digest).filter(|i| kind_of(i) == Some(kind)) {
            let t = target_for(self, &intent, DistributionStart::Allowed).await?;
            let planned = plan_for(self, &t, &intent).await?;
            if planned.plan.view.plan_digest == *digest {
                return Ok(planned);
            }
            return Err(stale());
        }
        let mut intents = candidates(kind);
        if kind == OperationKind::SetupRepair {
            intents.extend(self.held_candidates().await?);
        }
        // The fallback intents are the native ones only: a distribution's plan must be the
        // one this runtime previewed (finding it otherwise would start every
        // distribution), so after a restart it is "preview is stale".
        for intent in intents {
            let Ok(t) = target_for(self, &intent, DistributionStart::Forbidden).await else {
                continue;
            };
            if let Ok(planned) = plan_for(self, &t, &intent).await
                && planned.plan.view.plan_digest == *digest
            {
                return Ok(planned);
            }
        }
        Err(stale())
    }

    /// Whether any setup operation of this environment is open or unresolved.
    async fn any_setup_open(&self) -> Result<bool, OpError> {
        let environment = self.environment().clone();
        self.local_write(move |tx, _| tx.open_setup_operations(&environment))
            .await
            .map(|open| !open.is_empty())
    }

    /// `retry_held` and `keep_held` for each held setup operation of this environment.
    async fn held_candidates(&self) -> Result<Vec<PreviewIntent>, OpError> {
        let environment = self.environment().clone();
        let open = self
            .local_write(move |tx, _| tx.open_setup_operations(&environment))
            .await?;
        let mut out = Vec::new();
        for id in open {
            for resolution in [RepairResolution::RetryHeld, RepairResolution::KeepHeld] {
                out.push(PreviewIntent::Repair {
                    conflict: ConflictKind::ProjectionHeld,
                    resolution,
                    operation: Some(id.clone()),
                });
            }
        }
        Ok(out)
    }

    /// `setup_in_progress` naming a held operation also names its two repairs
    /// (m02-plan U5 `held_operation_blocks_setup_except_its_repair`).
    async fn held_hint(&self, mut e: OpError) -> OpError {
        if e.reason.as_deref() != Some(reason::SETUP_IN_PROGRESS) {
            return e;
        }
        let Some(blocker) = e.next.operation_id.clone() else {
            return e;
        };
        if let Ok(st) = load_setup(self, &blocker).await
            && st.receipts.as_deref().is_some_and(|r| is_held(&st.op, r))
        {
            e.message = format!(
                "setup operation {blocker} is held for the owner and blocks every other setup operation; repair it with `retry_held` or `keep_held` naming operation {blocker}"
            );
        }
        e
    }

    /// The caller's view of a setup operation's durable state.
    async fn setup_respond(
        &self,
        id: &OperationId,
        caller: &Caller,
    ) -> OpResult<serde_json::Value> {
        let st = load_setup(self, id).await?;
        let op = st.op;
        match op.state {
            OperationState::AwaitingApproval => {
                // ⟨M08 W4-RF3, W4C-R4⟩ Whether a decision is still live: the comparison instant.
                let now = self.local_narrowing_instants().await.comparison;
                let mut pending = pending_projection_decision(self, id, now).await?;
                if pending.is_none() {
                    // No live decision. The driver expires the operation when its
                    // decision passed its deadline (ADR-0007 §12.22 item 9), issues a
                    // fresh one for a stale record from a recomputed plan, or settles a
                    // stale plan failed; answer from the state it leaves.
                    if let Some(Err(e)) = self
                        .local_lead_bounded(id, LocalDriver::Setup, self.limits().max_wait)
                        .await
                    {
                        return Err(e);
                    }
                    let now = self.local_narrowing_instants().await.comparison;
                    pending = pending_projection_decision(self, id, now).await?;
                    if pending.is_none() {
                        let op = load_setup(self, id).await?.op;
                        if op.state != OperationState::AwaitingApproval {
                            return Box::pin(self.setup_respond(id, caller)).await;
                        }
                    }
                }
                match pending {
                    Some(d) => Err(local_approval_needed(
                        caller.is_attended(),
                        d.as_str(),
                        "the projection change needs the owner's decision",
                    )
                    .with_resource("decision", Some(d.to_string()))
                    .with_operation(id.clone())),
                    None => Err(OpError::new(
                        Code::Accepted,
                        "the operation awaits a fresh decision; observe it",
                    )
                    .with_operation(id.clone())),
                }
            }
            OperationState::Succeeded => Ok(Completed {
                operation_id: Some(op.id.clone()),
                state: op.state,
                code: op.code.clone().unwrap_or(Code::Ok),
                data: op.result.clone().unwrap_or(serde_json::Value::Null),
                warnings: Vec::new(),
                next: None,
            }),
            OperationState::Failed | OperationState::Cancelled | OperationState::OutcomeUnknown => {
                error_with_setup(&op, stored_error(&op))
            }
            OperationState::Queued | OperationState::Running => Err(OpError::new(
                Code::Accepted,
                "the operation is still in progress; observe it",
            )
            .with_operation(op.id.clone())),
        }
    }
}

/// The stored error of a settled or held operation.
fn stored_error(op: &OperationRecord) -> OpError {
    let detail = op
        .result
        .as_ref()
        .and_then(|v| v.get("error"))
        .and_then(|e| serde_json::from_value(e.clone()).ok());
    match detail {
        Some(d) => OpError::from_detail(d, Some(op.id.clone())),
        None if op.state == OperationState::OutcomeUnknown => OpError::new(
            Code::OutcomeUnknown,
            "the setup operation is unresolved; it will be reconciled",
        )
        .with_operation(op.id.clone()),
        None => OpError::new(
            op.code.clone().unwrap_or(Code::InternalError),
            "the setup operation failed",
        )
        .with_effect(op.effect_status)
        .with_operation(op.id.clone()),
    }
}

/// A failed or held envelope that carries the operation's `SetupResult` in
/// `data.setup` (m02-plan §5 item 2): the exact wire form of the error envelope
/// (`ErrorData { error, setup }`, its state, code and next action), rendered from
/// the stored result. Without a stored `SetupResult` it stays the plain error.
fn error_with_setup(op: &OperationRecord, e: OpError) -> OpResult<serde_json::Value> {
    let Some(setup) = op.result.as_ref().and_then(|v| v.get("setup")).cloned() else {
        return Err(e);
    };
    let mut data = serde_json::json!({ "error": e.detail() });
    if let Some(map) = data.as_object_mut() {
        map.insert("setup".to_owned(), setup);
    }
    Ok(Completed {
        operation_id: Some(op.id.clone()),
        state: e.state(),
        code: e.code.clone(),
        data,
        warnings: Vec::new(),
        next: Some(e.next.clone()),
    })
}

/// The pending, unexpired `ApplyProjection` record of `id`, if any.
async fn pending_projection_decision(
    ops: &Operations,
    id: &OperationId,
    now: Timestamp,
) -> Result<Option<heimdall_contract::ids::DecisionId>, OpError> {
    let id = id.clone();
    ops.local_write(move |tx, _| {
        Ok(tx
            .pending_decisions()?
            .into_iter()
            .rev()
            .find(|d| {
                matches!(&d.kind, DecisionKind::ApplyProjection { operation, .. } if *operation == id)
                    && now < d.expires_at
            })
            .map(|d| d.id))
    })
    .await
}

// --- the driver ------------------------------------------------------------------------------

/// Drive setup operation `id` from its durable state (module docs). Restart recovery
/// and a decision's resume reach it through `Operations::drive`; requests through the
/// same per-operation flight.
///
/// # Errors
/// A store failure, or the writer stopping (the operation stays where it is).
pub(crate) async fn drive(ops: &Operations, id: &OperationId) -> Result<(), OpError> {
    let st = load_setup(ops, id).await?;
    if st.op.state.is_settled() {
        return Ok(());
    }
    if ops.local_projection().is_none() {
        return unresolved(ops, &st.op, reason::DRIVER_UNAVAILABLE).await;
    }
    let Some(intent) = st.intent.clone() else {
        return unresolved(ops, &st.op, INTENT_UNREADABLE).await;
    };
    let Some(receipts) = st.receipts.clone() else {
        return unresolved(ops, &st.op, UNREADABLE_RECEIPTS).await;
    };
    // ⟨M04 U3b⟩ The intent names its writer and namespace. Only the owner's request or
    // decision may start a stopped distribution (ADR-0010 §9 item 2); a restart's or the
    // supervisor's drive may not. Nothing written yet: the operation fails with the
    // refusal (effect `none`). Something written: it stays unresolved, a retained
    // obligation reconciled when the writer is reachable again (never a second `apply`).
    let start = if ops.distribution_start_allowed(id) {
        DistributionStart::Allowed
    } else {
        DistributionStart::Forbidden
    };
    let t = match target_for(ops, &intent.intent, start).await {
        Ok(t) => t,
        Err(e) if attempt_token(&receipts).is_none() && e.code != Code::InternalError => {
            return fail_unwritten(ops, &st.op.id, e.with_effect(EffectStatus::None)).await;
        }
        Err(e) => {
            let why = e
                .reason
                .clone()
                .unwrap_or_else(|| reason::DRIVER_UNAVAILABLE.to_owned());
            return unresolved(ops, &st.op, &why).await;
        }
    };
    if let Some((resolution, target)) = held_repair(&intent.intent) {
        return drive_held_repair(ops, &t, &st.op, &intent, resolution, target).await;
    }
    match (st.op.state, attempt_token(&receipts)) {
        (_, Some(token)) => reconcile_op(ops, &t, &st.op, &intent, &token).await,
        (OperationState::AwaitingApproval, None) => ensure_decision(ops, &t, &st.op, &intent).await,
        (OperationState::Queued | OperationState::Running, None) => {
            prepare_and_apply(ops, &t, &st.op, &intent).await
        }
        _ => unresolved(ops, &st.op, INTENT_UNREADABLE).await,
    }
}

/// Settle `id` failed with `e` before anything was written (effect as `e` says).
async fn fail_unwritten(ops: &Operations, id: &OperationId, e: OpError) -> Result<(), OpError> {
    let id = id.clone();
    let retention = ops.local_retention();
    let now = ops.local_narrowing_now().await;
    ops.local_write(move |tx, emit| {
        let Some(mut op) = tx.operation(&id)? else {
            return Ok(());
        };
        if op.state.is_settled() {
            return Ok(());
        }
        local_settle_failed(tx, emit, &mut op, &e, now, retention)
    })
    .await
}

/// §5.4 step 1 and M2-R07, then the decision or the single `apply`.
async fn prepare_and_apply(
    ops: &Operations,
    t: &ProjectionTarget,
    op: &OperationRecord,
    intent: &SetupIntent,
) -> Result<(), OpError> {
    let planned = match plan_for(ops, t, &intent.intent).await {
        Ok(p) => p,
        Err(e) if e.code == Code::InternalError => return Err(e),
        Err(e) => return fail_unwritten(ops, &op.id, e.with_effect(EffectStatus::None)).await,
    };
    if planned.plan.view.plan_digest != intent.plan_digest {
        return fail_unwritten(ops, &op.id, stale()).await;
    }
    // ADR-0007 §12.30 item 6, for an operation admitted before the refusal existed.
    if let Some(e) = unchanged_conflict(&planned.plan) {
        return fail_unwritten(ops, &op.id, e).await;
    }
    if decision_needed(&planned.plan, intent) {
        match op.state {
            OperationState::Queued => {
                return create_decision(ops, &op.id, intent, &planned.plan).await;
            }
            _ => {
                // M2-R07: only an approval of exactly this digest lets it run.
                let approved = intent
                    .approval
                    .as_ref()
                    .is_some_and(|a| a.plan_digest == intent.plan_digest);
                if !approved {
                    return fail_unwritten(
                        ops,
                        &op.id,
                        OpError::new(
                            Code::DecisionStale,
                            "the projection change needs an approval of exactly this plan",
                        )
                        .with_effect(EffectStatus::None),
                    )
                    .await;
                }
            }
        }
    }
    let token = crate::ids::new_effect_token()?;
    start_attempt(ops, &op.id, &token, &t.namespace).await?;
    execute(ops, t, &op.id, intent, &token).await
}

/// An `awaiting_approval` operation keeps waiting while a pending, unexpired decision
/// names it. When its decision passed its deadline it expires (ADR-0007 §12.22 item
/// 9; `crate::operations::expire_awaiting_local_in`): a new request is new work. A
/// record that left `pending` without a deadline passing (stale after a generation
/// move) gets a fresh one, from a recomputed plan that must still reproduce the
/// digest, as M01 does for a stale record.
async fn ensure_decision(
    ops: &Operations,
    t: &ProjectionTarget,
    op: &OperationRecord,
    intent: &SetupIntent,
) -> Result<(), OpError> {
    // ⟨M08 W4-RF3, W4C-R4⟩ Liveness and expiry at the comparison instant; the
    // expiry's own record time from the raw reading.
    let now = ops.local_narrowing_instants().await;
    if pending_projection_decision(ops, &op.id, now.comparison)
        .await?
        .is_some()
    {
        return Ok(());
    }
    if expire_awaiting(ops, &op.id, now).await? {
        return Ok(());
    }
    let planned = match plan_for(ops, t, &intent.intent).await {
        Ok(p) => p,
        Err(e) if e.code == Code::InternalError => return Err(e),
        Err(e) => return fail_unwritten(ops, &op.id, e.with_effect(EffectStatus::None)).await,
    };
    if planned.plan.view.plan_digest != intent.plan_digest {
        return fail_unwritten(ops, &op.id, stale()).await;
    }
    create_decision(ops, &op.id, intent, &planned.plan).await
}

/// ADR-0007 §12.22 item 9: expire `id` when it waits on a decision that passed its
/// deadline at `now` (one transaction). Returns whether it expired.
async fn expire_awaiting(
    ops: &Operations,
    id: &OperationId,
    now: Instants,
) -> Result<bool, OpError> {
    let id = id.clone();
    let retention = ops.local_retention();
    ops.local_write(move |tx, emit| {
        let Some(mut op) = tx.operation(&id)? else {
            return Ok(false);
        };
        local_expire_awaiting(tx, emit, &mut op, now, retention)
    })
    .await
}

/// Create the `ApplyProjection` record and move the operation to `awaiting_approval`
/// (one transaction).
async fn create_decision(
    ops: &Operations,
    id: &OperationId,
    intent: &SetupIntent,
    plan: &ProjectionPlan,
) -> Result<(), OpError> {
    let decision = crate::ids::new_decision_id()?;
    let summary = summary_of(plan);
    let digest = intent.plan_digest.clone();
    let lifetime = ops.limits().decision_lifetime;
    let now = ops.local_narrowing_now().await;
    let id = id.clone();
    ops.local_write(move |tx, emit| {
        let Some(mut op) = tx.operation(&id)? else {
            return Ok(());
        };
        if !matches!(
            op.state,
            OperationState::Queued | OperationState::AwaitingApproval
        ) {
            return Ok(());
        }
        let record = DecisionRecord {
            id: decision,
            kind: DecisionKind::ApplyProjection {
                operation: id.clone(),
                plan_digest: digest,
                summary,
            },
            generation: tx.authority_generation()?,
            created_at: now,
            expires_at: plus(now, lifetime),
            state: DecisionState::Pending,
            decided_at: None,
        };
        tx.insert_decision(&record)?;
        emit.decision(tx, &record, Some(&id))?;
        if op.state == OperationState::Queued {
            local_op_to(&mut op, OperationEvent::ApprovalNeeded, now)?;
            tx.update_operation(&op)?;
            emit.op(tx, &op)?;
        }
        Ok(())
    })
    .await
}

fn plus(t: Timestamp, d: std::time::Duration) -> Timestamp {
    jiff::SignedDuration::try_from(d)
        .ok()
        .and_then(|s| t.checked_add(s).ok())
        .unwrap_or(Timestamp::MAX)
}

/// Start the operation and record its effect token (`setup.attempt`, `Attempted`)
/// in one transaction, before the writer's first call.
async fn start_attempt(
    ops: &Operations,
    id: &OperationId,
    token: &str,
    namespace: &EnvironmentId,
) -> Result<(), OpError> {
    let id = id.clone();
    let token = token.to_owned();
    let environment = namespace.clone();
    let now = ops.local_narrowing_now().await;
    ops.local_write(move |tx, emit| {
        let Some(mut op) = tx.operation(&id)? else {
            return Err(store_conflict("the setup operation vanished"));
        };
        if op.state == OperationState::Queued {
            local_op_to(&mut op, OperationEvent::Start, now)?;
            tx.update_operation(&op)?;
            emit.op(tx, &op)?;
        }
        if op.state != OperationState::Running {
            return Err(store_conflict("the setup operation is not running"));
        }
        tx.append_stage_receipt(
            &id,
            &StageReceipt {
                stage: STAGE_SETUP_ATTEMPT.to_owned(),
                recorded_at: now,
                effect: EffectReceipt::Attempted {
                    adapter: adapter_identity(&environment),
                    effect_token: token,
                },
                local: None,
            },
        )
    })
    .await
}

/// The one `apply` of an operation.
async fn execute(
    ops: &Operations,
    t: &ProjectionTarget,
    id: &OperationId,
    intent: &SetupIntent,
    token: &str,
) -> Result<(), OpError> {
    let sink = StoreSink::new(ops, id, intent, token, &t.namespace);
    let w = Arc::clone(&t.writer);
    let i = intent.clone();
    let (result, wrote) = blocking(move || {
        let mut sink = sink;
        let r = w.apply(&i, &mut sink);
        (r, sink.wrote)
    })
    .await?;
    match result {
        Ok(receipt) => settle(ops, &t.namespace, id, intent, receipt.items).await,
        Err(ReconcileError::IntentInvalid(_)) if !wrote => {
            fail_unwritten(
                ops,
                id,
                OpError::new(
                    Code::InternalError,
                    "the stored setup intent does not bind its content; nothing was written",
                )
                .with_effect(EffectStatus::None),
            )
            .await
        }
        Err(ReconcileError::Unavailable(_)) if !wrote => {
            fail_unwritten(
                ops,
                id,
                OpError::driver_unavailable("the projection writer cannot act on these files"),
            )
            .await
        }
        Err(e) => uncertain(ops, id, &e).await,
    }
}

/// `reconcile` from the receipts (restart, a held operation, `retry_held`). Never
/// `apply`.
async fn reconcile_op(
    ops: &Operations,
    t: &ProjectionTarget,
    op: &OperationRecord,
    intent: &SetupIntent,
    token: &str,
) -> Result<(), OpError> {
    let st = load_setup(ops, &op.id).await?;
    let Some(receipts) = st.receipts else {
        return unresolved(ops, &st.op, UNREADABLE_RECEIPTS).await;
    };
    let sink = StoreSink::new(ops, &op.id, intent, token, &t.namespace);
    let w = Arc::clone(&t.writer);
    let i = intent.clone();
    let r = local_only(&receipts);
    let result = blocking(move || {
        let mut sink = sink;
        w.reconcile(&i, &r, &mut sink)
    })
    .await?;
    match result {
        Ok(rec) => settle(ops, &t.namespace, &op.id, intent, rec.items).await,
        Err(ReconcileError::UnreadableReceipt(_)) => {
            unresolved(ops, &st.op, UNREADABLE_RECEIPTS).await
        }
        Err(ReconcileError::IntentInvalid(_)) => unresolved(ops, &st.op, INTENT_UNREADABLE).await,
        Err(ReconcileError::Sink(_)) => Err(OpError::new(
            Code::ServiceUnavailable,
            "a setup receipt could not be made durable; the operation is reconciled again later",
        )
        .with_effect(EffectStatus::Unknown)
        .with_operation(op.id.clone())),
        // ⟨M04 U3b⟩ A distribution's writer that is not reachable now (stopped, its helper
        // unavailable) keeps the operation unresolved with that reason: a retained
        // obligation, reconciled when it is reachable again.
        Err(ReconcileError::Unavailable(why)) if t.distribution.is_some() => {
            unresolved(ops, &st.op, unavailable_reason(&why)).await
        }
        Err(_) => unresolved(ops, &st.op, reason::DRIVER_UNAVAILABLE).await,
    }
}

/// The writer stopped with receipts written (a sink failure): the effect is unknown
/// until `reconcile` (restart) establishes it.
async fn uncertain(ops: &Operations, id: &OperationId, e: &ReconcileError) -> Result<(), OpError> {
    let id2 = id.clone();
    let now = ops.local_narrowing_now().await;
    let message =
        format!("the projection change was interrupted ({e}); it is reconciled at restart");
    ops.local_write(move |tx, emit| {
        let Some(mut op) = tx.operation(&id2)? else {
            return Ok(());
        };
        if op.state != OperationState::Running {
            return Ok(());
        }
        local_op_to(&mut op, OperationEvent::EffectUncertain, now)?;
        let err = OpError::new(Code::OutcomeUnknown, message).with_operation(id2.clone());
        op.code = Some(Code::OutcomeUnknown);
        op.effect_status = EffectStatus::Unknown;
        op.result = Some(error_data(&err, None));
        tx.update_operation(&op)?;
        emit.op(tx, &op)
    })
    .await
}

// --- settlement -------------------------------------------------------------------------------

fn outcome_item(o: &ItemOutcome) -> ProjectionItem {
    match o {
        ItemOutcome::Applied { item, .. }
        | ItemOutcome::NotApplied { item, .. }
        | ItemOutcome::Restored { item, .. }
        | ItemOutcome::ConflictPreserved { item }
        | ItemOutcome::Held { item, .. } => *item,
    }
}

/// Per step of an intent, what its receipts say.
#[derive(Default, Clone)]
struct StepTrace {
    staged: Option<heimdall_domain::projection::FileIdentity>,
    exchanged: bool,
    restored: bool,
    settled: bool,
}

fn traces(intent: &SetupIntent, receipts: &[StageReceipt]) -> Vec<StepTrace> {
    let mut out = vec![StepTrace::default(); intent.files.len()];
    for r in receipts {
        if let Some(LocalReceipt::File { step, phase }) = &r.local
            && let Some(t) = out.get_mut(usize::from(*step))
        {
            match phase {
                FilePhase::Staged { identity } => t.staged = Some(identity.clone()),
                FilePhase::Exchanged => t.exchanged = true,
                FilePhase::Restored => t.restored = true,
                FilePhase::Settled { .. } | FilePhase::SettleConflict { .. } => t.settled = true,
                _ => {}
            }
        }
    }
    out
}

/// The wire result of an outcome.
fn setup_result(
    intent: &SetupIntent,
    outcomes: &[ItemOutcome],
    receipts: &[StageReceipt],
    preserved: bool,
) -> SetupResult {
    let traces = traces(intent, receipts);
    let mut remaining = Vec::new();
    let mut items = Vec::new();
    for o in outcomes {
        let item = outcome_item(o);
        let held: BTreeMap<u16, &HeldStep> = match o {
            ItemOutcome::Held { steps, .. } => steps.iter().map(|s| (s.step, s)).collect(),
            _ => BTreeMap::new(),
        };
        let kind = match o {
            ItemOutcome::Applied { .. } => ItemOutcomeKind::Applied,
            ItemOutcome::NotApplied { .. } => ItemOutcomeKind::NotApplied,
            ItemOutcome::Restored { .. } => ItemOutcomeKind::Restored,
            ItemOutcome::ConflictPreserved { .. } => ItemOutcomeKind::ConflictPreserved,
            ItemOutcome::Held { .. } => {
                if preserved {
                    ItemOutcomeKind::ConflictPreserved
                } else {
                    ItemOutcomeKind::Held
                }
            }
        };
        let mut files = Vec::new();
        for (idx, step) in intent.files.iter().enumerate() {
            let Some(role) = wire_role(step.role) else {
                continue;
            };
            if step.role.item() != item {
                continue;
            }
            let t = traces.get(idx).cloned().unwrap_or_default();
            let index = u16::try_from(idx).unwrap_or(u16::MAX);
            let (state, path_display) = if let Some(h) = held.get(&index) {
                let state = if preserved {
                    FileOutcomeState::ConflictPreserved
                } else {
                    FileOutcomeState::Held
                };
                if preserved {
                    remaining.push(RemainingArtifact {
                        kind: RemainingArtifactKind::ConflictFile,
                        path_display: h.path_display.clone(),
                        sensitivity: None,
                    });
                }
                (state, h.path_display.clone())
            } else {
                let absent = matches!(step.target, Target::Absent);
                let state = match o {
                    ItemOutcome::Applied { .. } if absent => FileOutcomeState::Removed,
                    ItemOutcome::Applied { .. } if t.staged.is_some() => FileOutcomeState::Applied,
                    ItemOutcome::Applied { .. } => continue,
                    // An exchange the run undid (the user file's restore, an inactive
                    // file rolled back).
                    _ if t.restored => FileOutcomeState::Restored,
                    _ if t.exchanged && !t.settled && is_resource_role(step.role) => {
                        FileOutcomeState::WrittenInactive
                    }
                    ItemOutcome::ConflictPreserved { .. } | ItemOutcome::Held { .. }
                        if t.exchanged =>
                    {
                        FileOutcomeState::Applied
                    }
                    _ => FileOutcomeState::NotApplied,
                };
                (state, step.path.clone())
            };
            files.push(FileOutcome {
                role,
                path_display,
                state,
            });
        }
        // ⟨M04 U3b⟩ Inside a distribution's namespace the writer's item is `git` (its
        // record and receipts); the caller asked for, and is answered with,
        // `distribution_git`.
        let wire_item = if item == ProjectionItem::Git
            && matches!(distribution_form(&intent.intent), Ok(Some(_)))
        {
            ProjectionItem::DistributionGit
        } else {
            item
        };
        items.push(heimdall_contract::setup::ItemOutcome {
            item: wire_item,
            outcome: kind,
            files,
        });
    }
    if preserved {
        let mut dirs = BTreeSet::new();
        for o in outcomes {
            if let ItemOutcome::Held { steps, .. } = o {
                for s in steps {
                    if let Some(parent) = std::path::Path::new(&s.path_display).parent() {
                        dirs.insert(parent.join(".hm-quarantine").display().to_string());
                    }
                }
            }
        }
        for d in dirs {
            remaining.push(RemainingArtifact {
                kind: RemainingArtifactKind::Quarantine,
                path_display: d,
                sensitivity: None,
            });
        }
    }
    SetupResult {
        generation: intent.generation,
        items,
        remaining,
    }
}

/// The `resource_changed` change of an item outcome.
fn change_of(intent: &PreviewIntent, o: &ItemOutcome) -> &'static str {
    match o {
        ItemOutcome::Applied { .. } => match intent {
            PreviewIntent::Rollback { .. } => "rolled_back",
            PreviewIntent::Repair { .. } => "repaired",
            _ => "applied",
        },
        ItemOutcome::Restored { .. } => "restored",
        ItemOutcome::Held { .. } => "held",
        ItemOutcome::NotApplied { .. } | ItemOutcome::ConflictPreserved { .. } => "conflict",
    }
}

/// The settled error of outcomes that are not all applied (and hold nothing).
///
/// ADR-0007 §12.22 item 3: a missing verified client cannot be fixed by retrying and
/// is not a configuration conflict. When every item that was not applied names
/// `ConflictKind::VerifiedClientUnavailable`, the error is `CAPABILITY_UNAVAILABLE`
/// with reason `verified_client_unavailable`. Any other conflict stays
/// `CONFIG_CONFLICT`, with the first reason other than `verified_client_unavailable`
/// that an outcome names (none when no outcome names one): a configuration conflict
/// needs the owner's review whatever else failed beside it.
fn not_applied_error(outcomes: &[ItemOutcome]) -> OpError {
    let unavailable = Some(ConflictKind::VerifiedClientUnavailable);
    let reasons: Vec<Option<ConflictKind>> = outcomes
        .iter()
        .filter_map(|o| match o {
            ItemOutcome::Applied { .. } => None,
            ItemOutcome::NotApplied { reason, .. } | ItemOutcome::Restored { reason, .. } => {
                Some(*reason)
            }
            ItemOutcome::ConflictPreserved { .. } | ItemOutcome::Held { .. } => Some(None),
        })
        .collect();
    if !reasons.is_empty() && reasons.iter().all(|r| *r == unavailable) {
        return OpError::new(
            Code::CapabilityUnavailable,
            "the projection change was not applied: a check it needs cannot run without a verified client (for Git, a verified git); make one available, then preview again",
        )
        .with_reason(reason::VERIFIED_CLIENT_UNAVAILABLE);
    }
    let mut e = OpError::new(
        Code::ConfigConflict,
        "the projection change was not applied: a file changed or a check failed; preview again",
    );
    if let Some(name) = reasons
        .iter()
        .flatten()
        .find(|k| **k != ConflictKind::VerifiedClientUnavailable)
        .and_then(wire_name)
    {
        e = e.with_reason(&name);
    }
    e
}

fn wire_name<T: serde::Serialize>(v: &T) -> Option<String> {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
}

/// Settle `id` from the writer's outcomes, hand the files it leaves to the cleaner,
/// and publish one `resource_changed` per item (one transaction).
async fn settle(
    ops: &Operations,
    namespace: &EnvironmentId,
    id: &OperationId,
    intent: &SetupIntent,
    outcomes: Vec<ItemOutcome>,
) -> Result<(), OpError> {
    let id = id.clone();
    let intent = intent.clone();
    let environment = namespace.clone();
    let retention = ops.local_retention();
    let now = ops.local_narrowing_now().await;
    ops.local_write(move |tx, emit| {
        let Some(mut op) = tx.operation(&id)? else {
            return Ok(());
        };
        if op.state.is_settled() {
            return Ok(());
        }
        let receipts = tx.stage_receipts(&id)?;
        let result = setup_result(&intent, &outcomes, &receipts, false);
        let held = outcomes
            .iter()
            .any(|o| matches!(o, ItemOutcome::Held { .. }));
        if held {
            to_held(tx, emit, &mut op, &result, now)?;
        } else if outcomes
            .iter()
            .all(|o| matches!(o, ItemOutcome::Applied { .. }))
        {
            let data = serde_json::to_value(&result)
                .map_err(|_| store_conflict("the setup result cannot be rendered"))?;
            local_settle_succeeded(tx, emit, &mut op, Code::Ok, data, now, retention)?;
        } else {
            let applied = outcomes.iter().any(|o| {
                matches!(
                    o,
                    ItemOutcome::Applied { .. } | ItemOutcome::ConflictPreserved { .. }
                )
            });
            let e = not_applied_error(&outcomes).with_effect(if applied {
                EffectStatus::Partial
            } else {
                EffectStatus::None
            });
            local_settle_failed(tx, emit, &mut op, &e, now, retention)?;
            op.result = Some(error_data(&e.with_operation(id.clone()), Some(&result)));
            tx.update_operation(&op)?;
        }
        if !held {
            hand_to_cleaner(tx, &environment, &id, &intent, &outcomes, &receipts, now)?;
        }
        for o in &outcomes {
            emit.event(
                tx,
                EventType::ResourceChanged,
                Some(id.clone()),
                Some(projection_ref(&environment)),
                serde_json::json!({
                    "item": outcome_item(o),
                    "generation": intent.generation,
                    "change": change_of(&intent.intent, o),
                }),
            )?;
        }
        Ok(())
    })
    .await
}

/// Outcome H: `outcome_unknown`, nothing settled (the idempotency record stays open).
fn to_held(
    tx: &mut Txn<'_>,
    emit: &mut LocalEmit<'_>,
    op: &mut OperationRecord,
    result: &SetupResult,
    now: Timestamp,
) -> heimdall_store::Result<()> {
    if op.state == OperationState::Running {
        local_op_to(op, OperationEvent::EffectUncertain, now)?;
    }
    if op.state != OperationState::OutcomeUnknown {
        return Err(store_conflict(
            "a held setup operation is running or unresolved",
        ));
    }
    let e = held_error(&op.id);
    op.code = Some(Code::OutcomeUnknown);
    op.effect_status = EffectStatus::Unknown;
    op.result = Some(error_data(&e, Some(result)));
    op.updated_at = now;
    tx.update_operation(op)?;
    emit.op(tx, op)
}

/// ADR-0007 §5.4, §5.8: the files an outcome leaves to the cleaner. A committed
/// item's target-absent steps mark their resource `desired: absent`; only a rollback
/// plans them (its P, P_git and key files, unless `keep_key_files`). An update plans
/// none: a key file it no longer uses (an alias it drops) keeps its resource
/// `desired: present`, and `committed_record` keeps naming it, until a rollback (or
/// uninstall's rollback) retires it (PC4e (a), post-1.0). An uncommitted item's files
/// that were exchanged into place and never restored or settled (`written_inactive`)
/// get a resource at the intent's generation, `desired: absent`, bound to the staged
/// identity and the target digest. Anything else is left alone.
fn hand_to_cleaner(
    tx: &mut Txn<'_>,
    environment: &EnvironmentId,
    operation: &OperationId,
    intent: &SetupIntent,
    outcomes: &[ItemOutcome],
    receipts: &[StageReceipt],
    now: Timestamp,
) -> heimdall_store::Result<()> {
    let traces = traces(intent, receipts);
    for o in outcomes {
        let item = outcome_item(o);
        for (idx, step) in intent.files.iter().enumerate() {
            if step.role.item() != item || !is_resource_role(step.role) {
                continue;
            }
            let id = projection_resource_id(environment, step.role, &step.path);
            match (o, &step.target) {
                (ItemOutcome::Applied { .. }, Target::Absent) => {
                    let Some(stored) = tx.resource(&id)? else {
                        continue;
                    };
                    if stored.desired != ResourceState::Present {
                        continue;
                    }
                    let Ok(locator) = serde_json::from_str::<ProjectionLocator>(&stored.locator)
                    else {
                        continue;
                    };
                    let next = ManagedResource {
                        desired: ResourceState::Absent,
                        last_operation: Some(operation.clone()),
                        updated_at: now,
                        ..stored.clone()
                    };
                    tx.put_projection_resource(
                        &next,
                        Some((stored.generation, &locator.identity)),
                    )?;
                }
                (
                    ItemOutcome::NotApplied { .. } | ItemOutcome::Restored { .. },
                    Target::Present { sha256 },
                ) => {
                    let Some(t) = traces.get(idx) else {
                        continue;
                    };
                    let Some(identity) = t.staged.clone() else {
                        continue;
                    };
                    if !t.exchanged || t.restored || t.settled || tx.resource(&id)?.is_some() {
                        continue;
                    }
                    let locator = ProjectionLocator {
                        role: step.role,
                        path: step.path.clone(),
                        identity,
                        sha256: sha256.clone(),
                    };
                    let Ok(canonical) = locator.canonical() else {
                        continue;
                    };
                    tx.put_projection_resource(
                        &ManagedResource {
                            id,
                            kind: ResourceKind::ConfigProjection,
                            owner: OwnerRef::Projection {
                                environment: environment.clone(),
                            },
                            generation: ResourceGeneration(intent.generation),
                            desired: ResourceState::Absent,
                            observed: ResourceState::Present,
                            last_operation: Some(operation.clone()),
                            locator: canonical,
                            updated_at: now,
                        },
                        None,
                    )?;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

// --- held repairs (ADR-0007 §5.7 "Repair path"; QR12, QR14) -----------------------------------

/// `retry_held` reconciles the held operation inside this repair's driver and settles
/// the repair with its resulting state; `keep_held` closes it in place. Neither creates
/// a decision.
async fn drive_held_repair(
    ops: &Operations,
    t: &ProjectionTarget,
    repair: &OperationRecord,
    intent: &SetupIntent,
    resolution: RepairResolution,
    target: &OperationId,
) -> Result<(), OpError> {
    // ADR-0007 §12.23 item 1 (U01): the repair is running, with its own
    // `setup.attempt`, before anything is written against the held operation; a
    // repair that is no longer runnable (cancelled before it started, settled) does
    // nothing.
    if !start_repair(ops, &repair.id).await? {
        return Ok(());
    }
    let held = load_setup(ops, target).await?;
    let (Some(held_intent), Some(held_receipts)) = (held.intent.clone(), held.receipts.clone())
    else {
        return finish_repair(ops, &repair.id, Err(stored_error(&held.op))).await;
    };
    // ⟨M04 U3b⟩ The held operation's own writer and namespace (its intent names them).
    let ht = match target_for(ops, &held_intent.intent, t.start).await {
        Ok(ht) => ht,
        Err(e) => return finish_repair(ops, &repair.id, Err(e)).await,
    };
    if !held.op.state.is_settled() {
        match resolution {
            RepairResolution::RetryHeld => {
                let token = attempt_token(&held_receipts).unwrap_or_default();
                reconcile_op(ops, &ht, &held.op, &held_intent, &token).await?;
            }
            _ => {
                if !is_held(&held.op, &held_receipts) {
                    return finish_repair(ops, &repair.id, Err(stale())).await;
                }
                let steps = observe_held(&ht.writer, &held_intent, &held_receipts).await?;
                if held_digest(&intent.intent, target, &held_intent, &steps)? != intent.plan_digest
                {
                    return finish_repair(ops, &repair.id, Err(stale())).await;
                }
                keep(
                    ops,
                    &ht.namespace,
                    &held.op,
                    &held_intent,
                    &held_receipts,
                    steps,
                )
                .await?;
            }
        }
    }
    let after = load_setup(ops, target).await?;
    let answer = match after.op.state {
        OperationState::Succeeded => Ok(after.op.result.clone().unwrap_or(serde_json::Value::Null)),
        OperationState::OutcomeUnknown => Err((
            OpError::new(
                Code::ConfigConflict,
                format!("setup operation {target} is still held; nothing was moved"),
            )
            .with_reason(reason::PROJECTION_HELD)
            .with_effect(EffectStatus::None)
            .with_resource("operation", Some(target.to_string())),
            after.op.result.clone(),
        )),
        _ => Err((stored_error(&after.op), after.op.result.clone())),
    };
    match (resolution, answer) {
        // `keep_held` closed the held operation: the repair itself succeeded.
        (RepairResolution::KeepHeld, Err((e, result)))
            if after.op.state == OperationState::Failed =>
        {
            let mut data = result.unwrap_or_else(|| error_data(&e, None));
            if let Some(map) = data.as_object_mut() {
                map.insert("operation".to_owned(), serde_json::json!(target));
            }
            finish_repair(ops, &repair.id, Ok(data)).await
        }
        (_, Ok(data)) => finish_repair(ops, &repair.id, Ok(data)).await,
        (_, Err((e, _))) => finish_repair(ops, &repair.id, Err(e)).await,
    }
}

/// ADR-0007 §12.23 item 1 (U01): in **one** transaction, and only while the repair
/// is still runnable (`queued`, or `running` again after a restart), move it to
/// `running` and record its `setup.attempt` receipt (`Attempted`, adapter
/// `config_projection/<environment>`, a fresh effect token) unless it already has
/// one. Returns whether the repair may proceed.
///
/// It runs before any reconcile or closure receipt is written against the held
/// operation, so from the moment the driver can touch the held operation the repair
/// carries an attempt: a cancellation is then `OUTCOME_UNKNOWN` with `next:
/// reconcile` (§12.22 item 1, `cancel_local_in`), and the repair stays an open setup
/// operation, keeping its `setup_in_progress` blocker until it settles (a second
/// repair of the same held operation is refused while it runs). A repair cancelled
/// before this transaction (`cancelled`, effect `none`) is not runnable and nothing
/// is done for it.
async fn start_repair(ops: &Operations, id: &OperationId) -> Result<bool, OpError> {
    let id = id.clone();
    let token = crate::ids::new_effect_token()?;
    let environment = ops.environment().clone();
    let now = ops.local_narrowing_now().await;
    ops.local_write(move |tx, emit| {
        let Some(mut op) = tx.operation(&id)? else {
            return Ok(false);
        };
        match op.state {
            OperationState::Queued => {
                local_op_to(&mut op, OperationEvent::Start, now)?;
                tx.update_operation(&op)?;
                emit.op(tx, &op)?;
            }
            OperationState::Running => {}
            _ => return Ok(false),
        }
        if attempt_token(&tx.stage_receipts(&id)?).is_none() {
            tx.append_stage_receipt(
                &id,
                &StageReceipt {
                    stage: STAGE_SETUP_ATTEMPT.to_owned(),
                    recorded_at: now,
                    effect: EffectReceipt::Attempted {
                        adapter: adapter_identity(&environment),
                        effect_token: token,
                    },
                    local: None,
                },
            )?;
        }
        Ok(true)
    })
    .await
}

async fn finish_repair(
    ops: &Operations,
    id: &OperationId,
    answer: Result<serde_json::Value, OpError>,
) -> Result<(), OpError> {
    let id = id.clone();
    let retention = ops.local_retention();
    let now = ops.local_narrowing_now().await;
    ops.local_write(move |tx, emit| {
        let Some(mut op) = tx.operation(&id)? else {
            return Ok(());
        };
        if op.state.is_settled() {
            return Ok(());
        }
        match answer {
            Ok(data) => local_settle_succeeded(tx, emit, &mut op, Code::Ok, data, now, retention),
            Err(e) => local_settle_failed(tx, emit, &mut op, &e, now, retention),
        }
    })
    .await
}

/// `keep_held`: through the held operation's sink, `item.finished{applied}` for each
/// open item that has `item.committed` and `item.finished{conflict_preserved}` for the
/// others; then settle it failed (`CONFIG_CONFLICT`, effect `partial`) with every
/// entry it left in `remaining`. No file moves; nothing goes to the cleaner.
async fn keep(
    ops: &Operations,
    namespace: &EnvironmentId,
    held: &OperationRecord,
    intent: &SetupIntent,
    receipts: &[StageReceipt],
    steps: Vec<HeldStep>,
) -> Result<(), OpError> {
    let mut committed = BTreeSet::new();
    let mut finished = BTreeSet::new();
    for r in receipts {
        if let Some(LocalReceipt::Item { item, phase }) = &r.local {
            match phase {
                ItemPhase::Committed { .. } => {
                    committed.insert(*item);
                }
                ItemPhase::Finished { .. } => {
                    finished.insert(*item);
                }
                _ => {}
            }
        }
    }
    let items: BTreeSet<ProjectionItem> = intent.files.iter().map(|s| s.role.item()).collect();
    let token = attempt_token(receipts).unwrap_or_default();
    let mut closing = Vec::new();
    let mut outcomes = Vec::new();
    for item in items {
        if finished.contains(&item) {
            continue;
        }
        let outcome = if committed.contains(&item) {
            ItemFinish::Applied
        } else {
            ItemFinish::ConflictPreserved
        };
        closing.push(LocalReceipt::Item {
            item,
            phase: ItemPhase::Finished {
                outcome,
                reason: None,
            },
        });
        let mine: Vec<HeldStep> = steps
            .iter()
            .filter(|s| s.role.item() == item)
            .cloned()
            .collect();
        outcomes.push(ItemOutcome::Held { item, steps: mine });
    }
    let mut sink = StoreSink::new(ops, &held.id, intent, &token, namespace);
    blocking(move || closing.iter().try_for_each(|r| sink.append(r)))
        .await?
        .map_err(|e| {
            OpError::new(
                Code::ServiceUnavailable,
                format!("the held operation cannot be closed: {e}"),
            )
            .with_effect(EffectStatus::None)
        })?;
    let result = setup_result(intent, &outcomes, receipts, true);
    let id = held.id.clone();
    let retention = ops.local_retention();
    let now = ops.local_narrowing_now().await;
    let environment = namespace.clone();
    let generation = intent.generation;
    ops.local_write(move |tx, emit| {
        let Some(mut op) = tx.operation(&id)? else {
            return Ok(());
        };
        if op.state.is_settled() {
            return Ok(());
        }
        let e = OpError::new(
            Code::ConfigConflict,
            "the held setup operation was closed by the owner with the files kept as they are; preview again",
        )
        .with_reason(reason::PROJECTION_HELD)
        .with_effect(EffectStatus::Partial);
        local_settle_failed(tx, emit, &mut op, &e, now, retention)?;
        op.result = Some(error_data(&e.with_operation(id.clone()), Some(&result)));
        tx.update_operation(&op)?;
        for item in result.items.iter().map(|i| i.item) {
            emit.event(
                tx,
                EventType::ResourceChanged,
                Some(id.clone()),
                Some(projection_ref(&environment)),
                serde_json::json!({ "item": item, "generation": generation, "change": "conflict" }),
            )?;
        }
        Ok(())
    })
    .await
}

// --- the sink over the store -----------------------------------------------------------------

/// The writer's `StageSink` over the store (module docs). Each call is one synchronous
/// store transaction; it runs on the blocking pool with the writer.
pub(crate) struct StoreSink {
    store: Arc<Store>,
    clock: Arc<dyn heimdall_domain::time::Clock>,
    operation: OperationId,
    environment: EnvironmentId,
    intent: SetupIntent,
    token: String,
    /// Whether any receipt was made durable through this sink.
    wrote: bool,
}

impl StoreSink {
    fn new(
        ops: &Operations,
        operation: &OperationId,
        intent: &SetupIntent,
        token: &str,
        namespace: &EnvironmentId,
    ) -> Self {
        Self {
            store: ops.local_store(),
            clock: ops.local_clock(),
            operation: operation.clone(),
            environment: namespace.clone(),
            intent: intent.clone(),
            token: token.to_owned(),
            wrote: false,
        }
    }

    /// The effect a local receipt's phase fixes (ADR-0007 §5.7 "Receipts").
    fn effect(&self, local: &LocalReceipt) -> EffectReceipt {
        let adapter = adapter_identity(&self.environment);
        if local.effect_is_confirmed() {
            let (item, generation) = match local {
                LocalReceipt::Item {
                    item,
                    phase: ItemPhase::Committed { generation },
                } => (*item, *generation),
                LocalReceipt::Item { item, .. } => (*item, self.intent.generation),
                LocalReceipt::File { .. } => (ProjectionItem::Ssh, self.intent.generation),
            };
            EffectReceipt::Confirmed {
                adapter,
                credential_ref: format!("projection/{}/{generation}", item_name(item)),
            }
        } else {
            EffectReceipt::Attempted {
                adapter,
                effect_token: self.token.clone(),
            }
        }
    }
}

/// The environment's projection record after `commit` (module docs): placeholders
/// completed, the stored record's other items kept, the item's files merged (stored
/// files this intent neither rewrote nor removed stay), its aliases merged when P is
/// unchanged, and a rollback's item emptied.
fn committed_record(
    stored: Option<ProjectionRecord>,
    commit: &ItemCommit,
    intent: &SetupIntent,
    environment: &EnvironmentId,
    operation: &OperationId,
    at: Timestamp,
) -> ProjectionRecord {
    let mut record = stored.unwrap_or_else(|| ProjectionRecord {
        environment: environment.clone(),
        items: BTreeMap::new(),
    });
    record.environment = environment.clone();
    let previous = record.items.get(&commit.item).cloned();
    let given = commit.record.items.get(&commit.item).cloned();
    let item = if matches!(intent.intent, PreviewIntent::Rollback { .. }) {
        ItemRecord {
            generation: commit.generation,
            files: Vec::new(),
            aliases: Vec::new(),
            include_file: None,
            operation: operation.clone(),
            committed_at: at,
        }
    } else {
        let written: Vec<ProjectionLocator> = given
            .as_ref()
            .map_or_else(|| commit.resources.clone(), |g| g.files.clone());
        let removed: BTreeSet<&str> = intent
            .files
            .iter()
            .filter(|s| s.role.item() == commit.item && matches!(s.target, Target::Absent))
            .map(|s| s.path.as_str())
            .collect();
        let mut files: Vec<ProjectionLocator> = previous
            .as_ref()
            .map(|p| {
                p.files
                    .iter()
                    .filter(|f| {
                        !removed.contains(f.path.as_str())
                            && !written.iter().any(|w| w.role == f.role && w.path == f.path)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        files.extend(written.iter().cloned());
        files.sort_by(|a, b| (a.role, &a.path).cmp(&(b.role, &b.path)));
        let p_written = written.iter().any(|w| w.role == FileRole::ManagedSsh);
        // ADR-0007 §12.37 item 3: the file B_git went into. An intent that wrote B_git
        // names it; an update of P_git alone keeps what the previous generation recorded.
        let include_file = given
            .as_ref()
            .and_then(|g| g.include_file.clone())
            .or_else(|| previous.as_ref().and_then(|p| p.include_file.clone()));
        let aliases = if p_written || previous.is_none() {
            given.map(|g| g.aliases).unwrap_or_default()
        } else {
            previous.map(|p| p.aliases).unwrap_or_default()
        };
        ItemRecord {
            generation: commit.generation,
            files,
            aliases,
            include_file,
            operation: operation.clone(),
            committed_at: at,
        }
    };
    record.items.insert(commit.item, item);
    record
}

/// ⟨M03 wave 4, round 2 (R2-F)⟩ The preference switch (ADR-0008 D5 §6.6; m03-plan U0b
/// row 9): in the SSH item's commit transaction, a pair whose preference is
/// `managed_certificate` is recorded `projection: applied { generation }` exactly when
/// the committed plan rendered its managed section ([`SetupIntent::managed_pairs`],
/// computed with the rendering at preview; never the preference read here alone), and
/// `pending` when the committed P does not render it (a rollback, an apply that renders
/// its existing-access block or no longer renders the alias). A block repair
/// (`remove_duplicate_markers`, `move_include_to_top`) leaves P as it is, so it changes
/// nothing here. Store reads only for an M02 intent.
///
/// ⟨§17.22 item 16 (R2F-Q1)⟩ A stored preference that is `existing` is recorded
/// `applied { generation }` when the committed P renders the pair's **existing-access**
/// block: its alias is among the aliases the committed SSH item renders (`aliases`, P's
/// as committed) and the plan did not render it as a managed certificate; otherwise
/// (a rollback, an alias P no longer renders, a managed rendering) it is `pending`.
/// **No row is ever created:** a pair without a stored preference (every M02 pair) is
/// skipped. ⟨R2F-Q4⟩ A `manual_mode` plan (P written, the owner inserts the include
/// block) is M02's journaled apply of P, so it counts as applied like any other apply;
/// its manual-include diagnostic and the slot disclosure stay in the plan.
fn record_managed_projection(
    tx: &mut Txn<'_>,
    intent: &SetupIntent,
    aliases: &[String],
    generation: u64,
    at: Timestamp,
) -> heimdall_store::Result<()> {
    use heimdall_contract::managed::PreferredMechanism;
    use heimdall_contract::setup::RepairResolution as R;
    use heimdall_domain::enrollment::ProjectionStatus;
    use heimdall_domain::scope::AccessPair;
    let none = BTreeSet::new();
    let rendered = match &intent.intent {
        PreviewIntent::Repair {
            resolution: R::RemoveDuplicateMarkers | R::MoveIncludeToTop,
            ..
        } => return Ok(()),
        PreviewIntent::Apply { .. }
        | PreviewIntent::Repair {
            resolution: R::Rerender | R::ManualMode,
            ..
        } => Some(&intent.managed_pairs),
        // A rollback removes P; any other intent renders no section.
        _ => None,
    };
    let managed = rendered.unwrap_or(&none);
    let mut pairs: BTreeMap<AccessPair, Option<String>> =
        managed.iter().map(|p| (p.clone(), None)).collect();
    for d in tx.destinations()? {
        if let DestinationDefinition::Managed { account, .. } = d.definition {
            pairs.insert(
                AccessPair {
                    destination: d.id,
                    account,
                },
                Some(d.alias),
            );
        }
    }
    for (pair, alias) in pairs {
        let Some(mut preference) = tx.pair_preference(&pair)? else {
            continue;
        };
        let next = match preference.mechanism {
            PreferredMechanism::ManagedCertificate if managed.contains(&pair) => {
                ProjectionStatus::Applied { generation }
            }
            PreferredMechanism::Existing
                if rendered.is_some()
                    && !managed.contains(&pair)
                    && alias.is_some_and(|a| aliases.contains(&a)) =>
            {
                ProjectionStatus::Applied { generation }
            }
            PreferredMechanism::ManagedCertificate | PreferredMechanism::Existing => {
                ProjectionStatus::Pending
            }
            _ => continue,
        };
        if preference.projection != next {
            preference.projection = next;
            tx.set_pair_preference(&preference, at)?;
        }
    }
    Ok(())
}

impl StageSink for StoreSink {
    fn append(&mut self, receipt: &LocalReceipt) -> Result<(), SinkError> {
        let stage = StageReceipt {
            stage: receipt.stage().to_owned(),
            recorded_at: self.clock.wall(),
            effect: self.effect(receipt),
            local: Some(receipt.clone()),
        };
        let op = &self.operation;
        self.store
            .transaction(|tx| tx.append_stage_receipt(op, &stage))
            .map_err(|e| SinkError(format!("receipt not durable: {e}")))?;
        self.wrote = true;
        Ok(())
    }

    fn commit_item(&mut self, commit: ItemCommit) -> Result<(), SinkError> {
        // ADR-0007 §12.19 item 9: consent is recorded only under the decision that
        // approved exactly this intent.
        let approved = self.intent.approval.as_ref().map(|a| &a.decision);
        if commit
            .consent
            .items
            .values()
            .any(|c| Some(&c.decision) != approved)
        {
            return Err(SinkError(
                "the commit's consent names a decision other than the intent's approval".to_owned(),
            ));
        }
        let now = self.clock.wall();
        let local = LocalReceipt::Item {
            item: commit.item,
            phase: ItemPhase::Committed {
                generation: commit.generation,
            },
        };
        let receipt = StageReceipt {
            stage: local.stage().to_owned(),
            recorded_at: now,
            effect: self.effect(&local),
            local: Some(local),
        };
        let (op, env, intent) = (&self.operation, &self.environment, &self.intent);
        self.store
            .transaction(|tx| {
                let stored = tx.projection_record(env)?;
                let record = committed_record(stored, &commit, intent, env, op, now);
                let full = ItemCommit {
                    record,
                    ..commit.clone()
                };
                tx.commit_projection_item(op, &full, &receipt)?;
                if commit.item == ProjectionItem::Ssh {
                    let aliases = full
                        .record
                        .items
                        .get(&ProjectionItem::Ssh)
                        .map(|i| i.aliases.clone())
                        .unwrap_or_default();
                    record_managed_projection(tx, intent, &aliases, commit.generation, now)?;
                }
                Ok(())
            })
            .map_err(|e| SinkError(format!("commit not durable: {e}")))?;
        self.wrote = true;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn not_applied(item: ProjectionItem, reason: Option<ConflictKind>) -> ItemOutcome {
        ItemOutcome::NotApplied { item, reason }
    }

    /// A plan with one file change per diff, and a writer summary of `summary` bytes (or
    /// none).
    fn plan_with(diffs: &[usize], summary: Option<usize>) -> ProjectionPlan {
        use heimdall_contract::setup::{ConsentNeed, FileChange, ProjectionFileRole, SetupPlan};
        ProjectionPlan {
            view: SetupPlan {
                plan_digest: PlanDigest::from_sha256([1; 32]),
                intent: PreviewIntent::Apply {
                    include_git: false,
                    distribution: None,
                    items: Default::default(),
                },
                mode: SetupMode::Automatic,
                manual_reasons: Vec::new(),
                files: diffs
                    .iter()
                    .map(|n| FileChange {
                        role: ProjectionFileRole::ManagedSsh,
                        path_display: "~/p".to_owned(),
                        before_sha256: None,
                        after_sha256: None,
                        diff: "+".repeat(*n),
                    })
                    .collect(),
                git: None,
                aliases: Vec::new(),
                consent: ConsentNeed {
                    decision_required: false,
                    reasons: Vec::new(),
                },
                unaffected_names_checked: 0,
                findings: Vec::new(),
            },
            generation: 1,
            consent: heimdall_domain::projection::ConsentRecord::default(),
            files: Vec::new(),
            summary: summary.map(|n| ProjectionSummary {
                intent: SummaryIntent::Apply,
                added_aliases: Vec::new(),
                changed_aliases: Vec::new(),
                removed_aliases: Vec::new(),
                files: Vec::new(),
                git: false,
                restore: Vec::new(),
                diff_text: "+".repeat(n),
            }),
            managed_pairs: Default::default(),
        }
    }

    /// ADR-0007 §12.32 item 5: a diff of exactly `MAX_DIFF_BYTES` fits and is carried
    /// whole; one byte more, in the files' diffs together or in the writer's summary, is
    /// refused (`CAPABILITY_UNAVAILABLE`, `plan_too_large`, effect `none`); and a
    /// summary built from a fitting plan is never cut.
    #[test]
    fn a_diff_is_refused_one_byte_over_the_bound_and_never_cut() {
        let max = ProjectionSummary::MAX_DIFF_TEXT;
        assert!(!diff_exceeds_bound(&plan_with(&[], None)));
        assert!(!diff_exceeds_bound(&plan_with(&[max], None)));
        assert!(!diff_exceeds_bound(&plan_with(&[max - 10, 10], Some(max))));
        assert!(diff_exceeds_bound(&plan_with(&[max + 1], None)));
        assert!(
            diff_exceeds_bound(&plan_with(&[max - 10, 11], None)),
            "the files' diffs count together"
        );
        assert!(
            diff_exceeds_bound(&plan_with(&[10], Some(max + 1))),
            "so does the writer's own summary text"
        );
        let e = plan_too_large();
        assert_eq!(e.code, Code::CapabilityUnavailable);
        assert_eq!(e.reason.as_deref(), Some(reason::PLAN_TOO_LARGE));
        assert_eq!(e.effect_status, EffectStatus::None);
        // A fitting plan's summary carries every byte of its diff.
        let fitting = plan_with(&[max / 2, max / 2], None);
        assert_eq!(summary_of(&fitting).diff_text.len(), max / 2 * 2);
        let with_summary = plan_with(&[1], Some(max));
        assert_eq!(summary_of(&with_summary).diff_text.len(), max);
        // `plan_for` is what refuses an oversize plan; `summary_of` itself never cuts one
        // (a silent cut here once hid the rest of a diff from the owner's decision).
        let over = plan_with(&[max + 10], None);
        assert_eq!(summary_of(&over).diff_text.len(), max + 10);
        let over = plan_with(&[1], Some(max + 10));
        assert_eq!(summary_of(&over).diff_text.len(), max + 10);
    }

    /// A file change of `role` that has a file before (`before`) and after (`after`), with
    /// a diff of `n` bytes.
    fn change_of(role: ProjectionFileRole, before: bool, after: bool, n: usize) -> FileChange {
        FileChange {
            role,
            path_display: "~/f".to_owned(),
            before_sha256: before.then(|| "a".repeat(64)),
            after_sha256: after.then(|| "b".repeat(64)),
            diff: "x".repeat(n),
        }
    }

    /// `plan_with`'s plan, over these changes and the writer's summary text built the way
    /// the writer builds it (a `--- <path>` heading, then the diff, per change).
    fn plan_of(changes: Vec<FileChange>) -> ProjectionPlan {
        let mut plan = plan_with(&[], None);
        let text: String = changes
            .iter()
            .map(|c| format!("--- {}\n{}", c.path_display, c.diff))
            .collect();
        plan.view.files = changes;
        plan.summary = Some(ProjectionSummary {
            intent: SummaryIntent::Rollback,
            added_aliases: Vec::new(),
            changed_aliases: Vec::new(),
            removed_aliases: Vec::new(),
            files: Vec::new(),
            git: false,
            restore: Vec::new(),
            diff_text: text,
        });
        plan
    }

    /// ADR-0007 §12.34 item 7: the removal of Heimdall's own files (P, P_git, a key file)
    /// is a summary line that does not count toward the bound; the changes to the owner's
    /// files, and to Heimdall's own files that are created or changed, are shown whole and
    /// alone count. So a rollback is never refused for the size of a file Heimdall wrote,
    /// while a too-large owner-file change still is. Only a summary is exempt: a removal
    /// whose text is longer than a summary line is content and counts.
    #[test]
    fn only_owner_files_and_whole_diffs_count_toward_the_bound() {
        use ProjectionFileRole as R;
        let max = ProjectionSummary::MAX_DIFF_TEXT;
        let cap = OWN_REMOVAL_SUMMARY_MAX;
        let heading = "--- ~/f\n".len();
        // The owner's file fills the bound exactly; the summary lines of the three kinds of
        // Heimdall's own removal beside it do not add to it, in the files or in the text.
        for role in [R::ManagedSsh, R::KeyFile, R::GitManaged] {
            let plan = plan_of(vec![
                change_of(R::UserSsh, true, true, max - heading),
                change_of(role, true, false, 200),
                change_of(role, true, false, cap),
            ]);
            assert!(!diff_exceeds_bound(&plan), "{role:?} summary is exempt");
            // The same removal as content (one byte past a summary) counts: refused.
            let plan = plan_of(vec![
                change_of(R::UserSsh, true, true, max - cap),
                change_of(role, true, false, cap + 1),
            ]);
            assert!(
                diff_exceeds_bound(&plan),
                "{role:?}: only a summary is exempt"
            );
        }
        // The owner's files count, removal or change, at exactly the bound and one over.
        for role in [R::UserSsh, R::GitInclude] {
            for (before, after) in [(true, false), (true, true), (false, true)] {
                let at = plan_of(vec![change_of(role, before, after, max - heading)]);
                assert!(!diff_exceeds_bound(&at), "{role:?} at the bound fits");
                let over = plan_of(vec![change_of(role, before, after, max + 1)]);
                assert!(diff_exceeds_bound(&over), "{role:?} one over is refused");
                // A summary-sized removal beside the owner's file is exempt, but an owner's
                // file that is a summary's size is still the owner's: it counts.
                let beside = plan_of(vec![
                    change_of(role, before, after, max - heading),
                    change_of(R::ManagedSsh, true, false, 200),
                ]);
                assert!(!diff_exceeds_bound(&beside), "{role:?}");
                let small = plan_of(vec![
                    change_of(role, before, after, 200),
                    change_of(R::KeyFile, true, false, 200),
                ]);
                assert!(!diff_exceeds_bound(&small));
            }
            let together = plan_of(vec![
                change_of(R::UserSsh, true, true, max / 2),
                change_of(role, true, true, max / 2 + 1),
            ]);
            assert!(diff_exceeds_bound(&together), "the owner's changes add up");
        }
        // Heimdall's own file that is created or changed is shown whole, so it counts,
        // whatever its size.
        for (before, after) in [(false, true), (true, true)] {
            let plan = plan_of(vec![change_of(R::ManagedSsh, before, after, max + 1)]);
            assert!(diff_exceeds_bound(&plan), "created or changed P counts");
            let plan = plan_of(vec![change_of(R::ManagedSsh, before, after, 200)]);
            assert!(!diff_exceeds_bound(&plan));
        }
        // A rollback of P, key files and P_git beside owner changes that fit, fits ...
        let rollback = plan_of(vec![
            change_of(R::UserSsh, true, true, max / 2),
            change_of(R::ManagedSsh, true, false, 300),
            change_of(R::KeyFile, true, false, 300),
            change_of(R::GitInclude, true, true, max / 4),
            change_of(R::GitManaged, true, false, 300),
        ]);
        assert!(!diff_exceeds_bound(&rollback));
        // ... but a too-large owner-file change beside them is still refused, by the files
        // and by the writer's text alone.
        let mut refused = rollback.clone();
        refused.view.files[0].diff = "x".repeat(max + 1);
        assert!(diff_exceeds_bound(&refused));
        let mut refused = rollback.clone();
        let summary = refused.summary.as_mut().unwrap();
        summary.diff_text.push_str(&"x".repeat(max));
        assert!(
            diff_exceeds_bound(&refused),
            "the writer's text counts what is not a removal"
        );
    }

    /// ADR-0007 §12.22 item 3 (W3b-gaps): only outcomes whose every unapplied item
    /// names `verified_client_unavailable` are `CAPABILITY_UNAVAILABLE` with that
    /// reason; any other conflict beside it, with or without a reason, stays
    /// `CONFIG_CONFLICT` and never carries `verified_client_unavailable`.
    #[test]
    fn verified_client_unavailable_alone_is_capability_unavailable() {
        let vcu = Some(ConflictKind::VerifiedClientUnavailable);
        let applied = ItemOutcome::Applied {
            item: ProjectionItem::Ssh,
            generation: 1,
        };
        let e = not_applied_error(&[applied.clone(), not_applied(ProjectionItem::Git, vcu)]);
        assert_eq!(e.code, Code::CapabilityUnavailable);
        assert_eq!(
            e.reason.as_deref(),
            Some(reason::VERIFIED_CLIENT_UNAVAILABLE)
        );
        let e = not_applied_error(&[ItemOutcome::Restored {
            item: ProjectionItem::Git,
            reason: vcu,
        }]);
        assert_eq!(e.code, Code::CapabilityUnavailable);

        let cases: [(Vec<ItemOutcome>, Option<&str>); 6] = [
            (
                vec![
                    ItemOutcome::Restored {
                        item: ProjectionItem::Ssh,
                        reason: None,
                    },
                    not_applied(ProjectionItem::Git, Some(ConflictKind::GitConfigLocked)),
                ],
                Some("git_config_locked"),
            ),
            (
                vec![
                    not_applied(ProjectionItem::Ssh, Some(ConflictKind::UserConfigChanged)),
                    not_applied(ProjectionItem::Git, vcu),
                ],
                Some("user_config_changed"),
            ),
            (
                vec![
                    not_applied(ProjectionItem::Git, vcu),
                    ItemOutcome::Restored {
                        item: ProjectionItem::Ssh,
                        reason: Some(ConflictKind::ConcurrentWriter),
                    },
                ],
                Some("concurrent_writer"),
            ),
            (
                vec![
                    ItemOutcome::Restored {
                        item: ProjectionItem::Ssh,
                        reason: None,
                    },
                    not_applied(ProjectionItem::Git, vcu),
                ],
                None,
            ),
            (
                vec![
                    ItemOutcome::ConflictPreserved {
                        item: ProjectionItem::Ssh,
                    },
                    not_applied(ProjectionItem::Git, vcu),
                ],
                None,
            ),
            (
                vec![
                    applied,
                    not_applied(ProjectionItem::Git, Some(ConflictKind::GitConfigLocked)),
                ],
                Some("git_config_locked"),
            ),
        ];
        for (outcomes, expected) in cases {
            let e = not_applied_error(&outcomes);
            assert_eq!(e.code, Code::ConfigConflict, "{outcomes:?}");
            assert_eq!(e.reason.as_deref(), expected, "{outcomes:?}");
        }
        let e = not_applied_error(&[not_applied(ProjectionItem::Ssh, None)]);
        assert_eq!((e.code, e.reason), (Code::ConfigConflict, None));
    }

    /// ADR-0007 §12.37 item 3: the file B_git was written into is kept on the Git item's
    /// record. The commit that wrote it names it; an update of P_git alone names none and
    /// keeps the previous generation's; a rollback empties the record, path included; and
    /// the SSH item never carries one.
    #[test]
    fn the_git_record_keeps_the_file_b_git_was_written_into() {
        use heimdall_domain::projection::ConsentRecord;
        let env = EnvironmentId::from_random_bytes([1; 16]);
        let op = OperationId::from_random_bytes([2; 16]);
        let now = Timestamp::now();
        let intent = |intent: PreviewIntent, generation: u64| SetupIntent {
            plan_digest: PlanDigest::from_sha256([3; 32]),
            intent,
            generation,
            approval: None,
            consent: ConsentRecord::default(),
            files: Vec::new(),
            managed_pairs: Default::default(),
        };
        let commit = |item: ProjectionItem, generation: u64, include_file: Option<&str>| {
            let record = ProjectionRecord {
                environment: env.clone(),
                items: [(
                    item,
                    ItemRecord {
                        generation,
                        files: Vec::new(),
                        aliases: Vec::new(),
                        include_file: include_file.map(str::to_owned),
                        operation: op.clone(),
                        committed_at: now,
                    },
                )]
                .into_iter()
                .collect(),
            };
            ItemCommit {
                item,
                generation,
                resources: Vec::new(),
                record,
                consent: ConsentRecord::default(),
            }
        };
        let apply = PreviewIntent::Apply {
            include_git: true,
            distribution: None,
            items: Default::default(),
        };
        let git =
            |record: &ProjectionRecord| record.items[&ProjectionItem::Git].include_file.clone();

        // The apply that wrote B_git records its file.
        let first = committed_record(
            None,
            &commit(ProjectionItem::Git, 1, Some("/scratch/home/.gitconfig")),
            &intent(apply.clone(), 1),
            &env,
            &op,
            now,
        );
        assert_eq!(git(&first).as_deref(), Some("/scratch/home/.gitconfig"));
        // An update that did not touch B_git names no file and keeps the recorded one.
        let update = committed_record(
            Some(first.clone()),
            &commit(ProjectionItem::Git, 2, None),
            &intent(apply.clone(), 2),
            &env,
            &op,
            now,
        );
        assert_eq!(git(&update).as_deref(), Some("/scratch/home/.gitconfig"));
        // A commit that wrote B_git again names its file, which replaces the old one.
        let moved = committed_record(
            Some(update.clone()),
            &commit(
                ProjectionItem::Git,
                3,
                Some("/scratch/home/.config/git/config"),
            ),
            &intent(apply.clone(), 3),
            &env,
            &op,
            now,
        );
        assert_eq!(
            git(&moved).as_deref(),
            Some("/scratch/home/.config/git/config")
        );
        // The SSH item's commit carries none, and leaves the Git item's alone.
        let ssh = committed_record(
            Some(update),
            &commit(ProjectionItem::Ssh, 4, None),
            &intent(apply, 4),
            &env,
            &op,
            now,
        );
        assert_eq!(ssh.items[&ProjectionItem::Ssh].include_file, None);
        assert_eq!(git(&ssh).as_deref(), Some("/scratch/home/.gitconfig"));
        // A rollback empties the item: no files, no aliases, no path.
        let rollback = PreviewIntent::Rollback {
            keep_key_files: true,
            items: [ProjectionItem::Git].into_iter().collect(),
            distribution: None,
        };
        let rolled = committed_record(
            Some(ssh),
            &commit(ProjectionItem::Git, 5, None),
            &intent(rollback, 5),
            &env,
            &op,
            now,
        );
        let item = &rolled.items[&ProjectionItem::Git];
        assert!(item.files.is_empty() && item.aliases.is_empty());
        assert_eq!(item.include_file, None);
    }
}
