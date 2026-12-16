//! The client-executed steps (ADR-0008 D5 §6.3, §6.4, §6.7, §6.8): `Enrollment::Step`
//! issues the next stage with its receipt written first, `Enrollment::StepResult`
//! classifies the CLI's result and records the outcome with the enrollment's
//! transition in one transaction, and `Enrollment::Reconcile` drives an uncertain
//! step through `inspect` and `fence`.

use heimdall_contract::enrollment::{ApprovedTarget, EnrollmentForm, EnrollmentState, RemoteStage};
use heimdall_contract::envelope::{EffectStatus, reason};
use heimdall_contract::ids::OperationId;
use heimdall_contract::request::InteractionMode;
use heimdall_contract::{Code, OperationState, Timestamp};
use heimdall_domain::enrollment::{
    EnrollmentEventKind, EnrollmentHold, EnrollmentRecord, HoldKind, HoldReason, LateWrite,
    RecoveryPurpose,
};
use heimdall_domain::lifecycle::OperationEvent;
use heimdall_domain::operation::{EffectReceipt, OperationKind, OperationRecord, enrollment_stage};
use heimdall_registry::classify::{
    Expected, Inspection, NotAppliedReason, StepClass, StepResult as RegistryStepResult,
    classify_step,
};
use heimdall_registry::fence::{
    FenceReading, FenceView, LockView, Observation, OurLock, ReconcileClass, ReconcileExpected,
    ReconcilePurpose, UnresolvedReason, classify_reconcile_after_append,
};
use heimdall_registry::hm1;
use heimdall_registry::step::{self, StageInput, StepEnv, StepTarget};
use heimdall_store::Txn;

use super::super::{Emit, Operations, internal, op_to};
use super::{
    adapter, journal_of, move_record, new_step_token, next, pair_of, put_journal, receipt, refuse,
    result_for, settle_ok, settle_open, store_conflict,
};
use crate::context::Caller;
use crate::enrollment::{
    FenceFact, InspectFact, IssuedStep, Journal, ReconcileFact, StepAnswer, StepPurpose,
    StepRecorded, UncertainStep, endpoint_of, known_hosts_line, registry_canonical, route_matches,
};
use crate::error::{Completed, OpError, OpResult};

/// An enrollment operation with everything its steps need.
#[derive(Debug, Clone)]
pub(super) struct Ctx {
    pub(super) op: OperationRecord,
    pub(super) journal: Journal,
    pub(super) record: EnrollmentRecord,
    pub(super) alias: String,
    pub(super) ca_key: String,
    pub(super) mechanism: String,
    pub(super) identity_public: Option<String>,
    /// A foreign removal (D4 item 5): `record` is then its in-memory image (the
    /// bundle's marker, line digest, registry and form; the local alias's existing
    /// access; the freshly evaluated target), never stored as an enrollment.
    pub(super) foreign: Option<heimdall_domain::enrollment::ForeignRemovalRecord>,
}

/// The in-memory enrollment image of a foreign removal (module docs of [`Ctx`]).
fn foreign_image(
    tx: &mut Txn<'_>,
    f: &heimdall_domain::enrollment::ForeignRemovalRecord,
    journal: &Journal,
) -> heimdall_store::Result<Option<(EnrollmentRecord, String, Option<String>)>> {
    let t = &f.target;
    let Some(id) = t
        .marker
        .strip_prefix("heimdall:")
        .and_then(|i| heimdall_contract::ids::EnrollmentId::parse(i).ok())
    else {
        return Ok(None);
    };
    let Ok(destination) = heimdall_contract::ids::DestinationId::parse(&t.bundle_destination_id)
    else {
        return Ok(None);
    };
    let Some(ca) = crate::issuance_ro::subject_fingerprint(&t.ca_public_key)
        .and_then(|fp| heimdall_contract::ids::CaFingerprint::parse(&fp).ok())
    else {
        return Ok(None);
    };
    let Some(local) = tx.destination_by_alias(&t.local_alias)? else {
        return Ok(None);
    };
    let heimdall_domain::catalog::DestinationDefinition::Managed { identity, .. } =
        &local.definition
    else {
        return Ok(None);
    };
    let Some(identity) = tx.identity(identity)? else {
        return Ok(None);
    };
    let Some(target) = journal.fresh_target.clone() else {
        return Ok(None);
    };
    let public_key_file = match &identity.source {
        heimdall_domain::catalog::IdentitySource::PublicKeyFile { path } => {
            Some(path.replace('\\', "/"))
        }
        _ => None,
    };
    // ⟨round 5, Y-W⟩ The concrete rendering an own record stores (the catalog's
    // `\\.\pipe\<name>` is `//./pipe/<name>`), re-validated before every step.
    let endpoint = crate::enrollment::foreign_endpoint(&identity.source);
    let record = EnrollmentRecord {
        id,
        destination,
        account: t.account.clone(),
        ca_fingerprint: ca,
        form: t.form,
        marker: t.marker.clone(),
        registry: heimdall_contract::enrollment::RegistryRef {
            path_display: t
                .registry
                .path
                .clone()
                .unwrap_or_else(|| heimdall_registry::plan::REMOTE_HOME_DISPLAY.to_owned()),
            resolved_by: t.registry.resolved_by,
        },
        registry_canonical: t.registry.clone(),
        line_sha256: t.line_sha256.clone(),
        target,
        existing_access: heimdall_domain::enrollment::ExistingAccessRecord {
            identity: identity.id.clone(),
            endpoint,
            public_key_file,
        },
        hold: None,
        removal_origin: f.removal_origin.clone(),
        late_write: None,
        unmarked_lines: Vec::new(),
        state: f.state,
        verified_at: None,
        evidence: None,
        created_at: f.created_at,
        updated_at: f.created_at,
    };
    Ok(Some((
        record,
        identity.source.mechanism().to_owned(),
        Some(identity.public_key),
    )))
}

/// Apply `kind` to the context's record (own: the enrollment table; foreign: the
/// foreign removal table), with the mutable fields of `updated`.
pub(super) fn move_ctx(
    tx: &mut Txn<'_>,
    emit: &mut Emit,
    ctx: &mut Ctx,
    kind: EnrollmentEventKind,
    updated: &EnrollmentRecord,
) -> heimdall_store::Result<()> {
    if let Some(f) = ctx.foreign.clone() {
        let mut uf = f.clone();
        uf.removal_origin = updated.removal_origin.clone();
        let moved = tx
            .transition_foreign_removal(f.state, kind, &uf)?
            .map_err(|e| store_conflict(&e.to_string()))?;
        ctx.record.state = moved.state;
        ctx.record.removal_origin = moved.removal_origin.clone();
        // ⟨W-RC1, ruling 17⟩ The result's note (the foreign record does not keep it).
        ctx.record
            .unmarked_lines
            .clone_from(&updated.unmarked_lines);
        ctx.foreign = Some(moved);
        return Ok(());
    }
    ctx.record = move_record(tx, emit, ctx.record.state, kind, updated, Some(&ctx.op.id))?;
    Ok(())
}

/// Load `id`'s context (`Err`: unknown or not an enrollment operation).
pub(super) fn load_ctx(
    tx: &mut Txn<'_>,
    id: &OperationId,
) -> heimdall_store::Result<Result<Ctx, OpError>> {
    let Some(op) = tx.operation(id)? else {
        return Ok(Err(super::unknown_operation()));
    };
    if !op.kind.is_enrollment() {
        return Ok(Err(super::unknown_operation()));
    }
    let receipts = tx.stage_receipts(id)?;
    let Some(journal) = journal_of(&receipts) else {
        return Ok(Err(internal("the enrollment operation has no journal")));
    };
    if let Some(fid) = journal.foreign.clone() {
        let Some(f) = tx.foreign_removal(&fid)? else {
            return Ok(Err(super::unknown_enrollment()));
        };
        let Some((record, mechanism, identity_public)) = foreign_image(tx, &f, &journal)? else {
            return Ok(Err(internal("the foreign removal cannot be rebuilt")));
        };
        return Ok(Ok(Ctx {
            op,
            journal,
            alias: f.target.local_alias.clone(),
            ca_key: f.target.ca_public_key.clone(),
            mechanism,
            identity_public,
            record,
            foreign: Some(f),
        }));
    }
    let Some(eid) = journal.enrollment.clone() else {
        return Ok(Err(internal(
            "the enrollment operation names no enrollment",
        )));
    };
    let Some(record) = tx.enrollment(&eid)? else {
        return Ok(Err(super::unknown_enrollment()));
    };
    let alias = tx
        .destination(&record.destination)?
        .map(|d| d.alias)
        .unwrap_or_default();
    let ca_key = super::ca_public_key(tx, &record.ca_fingerprint)?.unwrap_or_default();
    let identity = tx.identity(&record.existing_access.identity)?;
    let mechanism = identity
        .as_ref()
        .map_or("native_agent", |i| i.source.mechanism())
        .to_owned();
    let identity_public = identity.map(|i| i.public_key);
    Ok(Ok(Ctx {
        op,
        journal,
        record,
        alias,
        ca_key,
        mechanism,
        identity_public,
        foreign: None,
    }))
}

/// What the next `Step` issues.
#[derive(Debug, Clone)]
enum Next {
    /// A remote stage.
    Issue {
        stage: RemoteStage,
        purpose: StepPurpose,
        terminate: bool,
        removal: Option<(Vec<u8>, Vec<u8>)>,
    },
    /// The removal found nothing of ours: confirmed without a remote change.
    AlreadyRemoved,
    /// The removal found a damaged line: `held`.
    RemovalDamaged,
    /// The initial verification runs now (runtime-side).
    Verify,
    /// Nothing to do now (the operation's answer).
    Nothing,
}

/// The fresh inspection a mutation may rest on: not consumed, same boot, younger
/// than `enrollment_inspect_max_age`.
fn fresh_inspection<'a>(
    j: &'a Journal,
    boot: &str,
    now_ms: u64,
    max_age_ms: u64,
) -> Option<&'a InspectFact> {
    j.inspection.as_ref().filter(|i| {
        !i.consumed
            && i.boot_id == boot
            && now_ms.saturating_sub(i.read_continuous_ms) <= max_age_ms
            && i.exit_status == 0
    })
}

/// The (minimized) inspection reading of a stored fact (§17.21 item 4: Heimdall's
/// own marker lines only; never the registry's preimage).
fn parsed(i: &InspectFact) -> Option<Inspection> {
    i.inspection()
}

/// The stored fact of a full `inspect` reading: the registry's digest and the
/// reading minimized to Heimdall's exact canonical `line` plus parsed facts of every
/// other marker-bearing line (§17.21 item 4, §17.22 item 2).
fn inspect_fact(
    reading: &Inspection,
    marker: &str,
    line: Option<&str>,
    r: &Recording<'_>,
) -> InspectFact {
    InspectFact {
        registry: reading
            .preimage_digest()
            .map(|d| crate::enrollment::RegistryDigest::from(&d)),
        reading: crate::enrollment::StoredReading::of(reading, marker, line),
        exit_status: r.exit_status,
        read_continuous_ms: r.c_read,
        read_wall: r.now,
        boot_id: r.boot.to_owned(),
        remote_now: reading.remote_now,
        consumed: false,
        // ⟨W-RC1, ruling 17⟩ Named by a removal's or rollback's reconcile.
        unmarked_lines: match (reading.preimage(), line) {
            (Some(content), Some(line)) => lines_u64(
                heimdall_registry::post_image::unmarked_copy_lines(content, line),
            ),
            _ => Vec::new(),
        },
    }
}

/// Line numbers as the journal and the record keep them.
fn lines_u64(lines: Vec<usize>) -> Vec<u64> {
    lines
        .into_iter()
        .map(|n| u64::try_from(n).unwrap_or(u64::MAX))
        .collect()
}

/// The exact line of a record (rebuilt from the CA key; digest-checked).
pub(super) fn line_of(ctx: &Ctx) -> Option<String> {
    let principal =
        heimdall_registry::line::principal(&ctx.record.destination, &ctx.record.account).ok()?;
    let line =
        heimdall_registry::line::expected_line(&ctx.ca_key, &principal, &ctx.record.marker).ok()?;
    (heimdall_domain::projection::Sha256Hex::of(line.as_bytes()).as_str() == ctx.record.line_sha256)
        .then_some(line)
}

/// The stage the operation needs next (pure; D5 §6.4 table). `full` is this
/// runtime's memory of the fresh reading's registry bytes (digest-checked), which a
/// removal's post-image needs; without it the removal inspects again.
fn next_of(
    ctx: &Ctx,
    boot: &str,
    now_ms: u64,
    max_age_ms: u64,
    approval_valid: bool,
    full: Option<&[u8]>,
) -> Next {
    use EnrollmentState as S;
    let j = &ctx.journal;
    // ⟨ADR-0008 §17.28 item 3⟩ The `late_write` absence check reads, once per step,
    // until it settles (`verify::record_late_write_check`).
    if super::verify::late_write_ctx(ctx) {
        return if ctx.op.state.is_settled() {
            Next::Nothing
        } else {
            Next::Issue {
                stage: RemoteStage::Inspect,
                purpose: StepPurpose::Reconcile,
                terminate: false,
                removal: None,
            }
        };
    }
    if let Some(r) = &j.reconcile {
        // A fence the last classification asked for (`Fence`, or `Terminate` past the
        // holder's not-after), on the same unconsumed reading.
        if let Some(FenceFact::Alive {
            not_after_passed,
            terminated: false,
        }) = r.fence
            && j.inspection.as_ref().is_some_and(|i| !i.consumed)
        {
            return Next::Issue {
                stage: RemoteStage::Fence,
                purpose: StepPurpose::Reconcile,
                terminate: not_after_passed,
                removal: None,
            };
        }
        return Next::Issue {
            stage: RemoteStage::Inspect,
            purpose: StepPurpose::Reconcile,
            terminate: false,
            removal: None,
        };
    }
    let fresh = fresh_inspection(j, boot, now_ms, max_age_ms);
    match ctx.record.state {
        S::Applying => match fresh.and_then(parsed) {
            None => Next::Issue {
                stage: RemoteStage::Inspect,
                purpose: StepPurpose::Append,
                terminate: false,
                removal: None,
            },
            Some(i)
                if i.dir == heimdall_registry::classify::DirState::Absent && !j.bootstrap_done =>
            {
                Next::Issue {
                    stage: RemoteStage::Bootstrap,
                    purpose: StepPurpose::Append,
                    terminate: false,
                    removal: None,
                }
            }
            Some(_) => Next::Issue {
                stage: RemoteStage::Append,
                purpose: StepPurpose::Append,
                terminate: false,
                removal: None,
            },
        },
        S::RollbackPending | S::Removing => {
            let purpose = if ctx.record.state == S::RollbackPending {
                StepPurpose::Rollback
            } else {
                StepPurpose::Removal
            };
            let inspect = Next::Issue {
                stage: RemoteStage::Inspect,
                purpose,
                terminate: false,
                removal: None,
            };
            let Some(i) = fresh.and_then(parsed) else {
                return inspect;
            };
            match removal_step(&i, line_of(ctx).as_deref(), full) {
                RemovalStep::Inspect => inspect,
                RemovalStep::AlreadyRemoved => Next::AlreadyRemoved,
                RemovalStep::Damaged => Next::RemovalDamaged,
                RemovalStep::Remove { pre, post } => Next::Issue {
                    stage: RemoteStage::Remove,
                    purpose,
                    terminate: false,
                    removal: Some((pre, post)),
                },
            }
        }
        S::AppliedUnverified
            if ctx.op.kind == OperationKind::EnrollmentApply
                && approval_valid
                && !ctx.op.state.is_settled() =>
        {
            Next::Verify
        }
        _ => Next::Nothing,
    }
}

/// What a removal or rollback does with its fresh reading.
#[derive(Debug, PartialEq, Eq)]
enum RemovalStep {
    /// Read again (the full bytes are not in this runtime's memory).
    Inspect,
    /// Nothing of ours is left.
    AlreadyRemoved,
    /// A damaged line: `held`.
    Damaged,
    /// Rename this post-image over this preimage.
    Remove { pre: Vec<u8>, post: Vec<u8> },
}

/// The removal's decision (pure; D5 §6.8), one path for an explicit removal and a
/// rollback: `i` is the stored reading (only our marker lines), `line` the record's exact
/// line and `full` this runtime's memory of the same reading's bytes (digest-checked).
///
/// ⟨M09 T03A-01⟩ No marker line is not enough for "already removed": a short append can
/// leave the line's options and CA key with its marker cut or missing, which the stored
/// reading does not keep. So every outcome but "damaged" rests on the full bytes, and a
/// reading with no marker line but an unmarked copy of the line is damaged (`held` for
/// targeted repair).
///
/// ⟨W-RC1, the orchestrator's rulings 17 and 19⟩ With our marked line there, the
/// post-image takes out only that line
/// ([`heimdall_registry::post_image::post_image_without_marked`]) and keeps every unmarked
/// copy, which the confirmed removal names (`EnrollmentRecord::unmarked_lines`): the
/// apply-side holds stop a cut copy of ours before activation, and the removal is an
/// atomic rename, so a copy beside our verified marked line is not this enrollment's
/// write.
fn removal_step(i: &Inspection, line: Option<&str>, full: Option<&[u8]>) -> RemovalStep {
    use heimdall_registry::post_image::{
        post_image_without, post_image_without_marked, unmarked_copy_lines,
    };
    let (Some(ours), Some(line)) = (i.preimage(), line) else {
        return RemovalStep::Damaged;
    };
    // `ours` holds only our marker lines: enough to decide damaged.
    if post_image_without(ours, line).is_err() {
        return RemovalStep::Damaged;
    }
    // Absence and the post-image need the full bytes: from memory, or inspect again.
    let Some(pre) = full else {
        return RemovalStep::Inspect;
    };
    match post_image_without_marked(pre, line) {
        Ok(_) if i.marker_lines == 0 && unmarked_copy_lines(pre, line).is_empty() => {
            RemovalStep::AlreadyRemoved
        }
        // No marked line, but an unmarked copy: possibly our cut append. Held.
        Ok(_) if i.marker_lines == 0 => RemovalStep::Damaged,
        Ok(post) => RemovalStep::Remove {
            pre: pre.to_vec(),
            post,
        },
        Err(_) => RemovalStep::Damaged,
    }
}

/// ⟨M09 T03A-04⟩ Whether a removal or rollback's step result leaves the registry for the
/// owner to edit by hand (`held`, `registry_not_rewritable`): the script refused the
/// rewrite, or the registry is over the size bound that both `inspect` and `remove`
/// refuse (`registry_too_large`), which no retry can change.
fn removal_not_rewritable(stage: RemoteStage, class: StepClass) -> bool {
    matches!(
        (stage, class),
        (
            RemoteStage::Remove,
            StepClass::NotApplied(NotAppliedReason::Refused) | StepClass::Held,
        ) | (
            RemoteStage::Inspect | RemoteStage::Remove,
            StepClass::NotApplied(NotAppliedReason::TooLarge),
        )
    )
}

/// The removal's `registry_not_rewritable` hold (manual deletion instructions).
fn not_rewritable_error() -> OpError {
    held_error(
        reason::REGISTRY_NOT_REWRITABLE,
        "the registry cannot be rewritten safely: delete the line by hand, then reconcile",
    )
}

/// ⟨M09 T03A-01⟩ The digest of the preimage the append `token` rested on: the inspection
/// in the journal its issue wrote (receipts are append-only, so it outlives the
/// reconcile's own readings). `None` when no such journal is found.
fn append_preimage(
    receipts: &[heimdall_domain::operation::StageReceipt],
    token: &str,
) -> Option<heimdall_registry::post_image::ImageDigest> {
    receipts.iter().find_map(|r| match (&r.stage, &r.effect) {
        (s, EffectReceipt::Confirmed { credential_ref, .. }) if s == super::JOURNAL_STAGE => {
            let j: Journal = serde_json::from_str(credential_ref).ok()?;
            let issued = j.outstanding?;
            (issued.stage == RemoteStage::Append && issued.token == token)
                .then_some(j.inspection?.registry?.image())
        }
        _ => None,
    })
}

/// The step's target: a removal of a held host-key change uses the freshly
/// evaluated target the decision carried (D5 §6.8).
fn effective_target(ctx: &Ctx) -> ApprovedTarget {
    match (&ctx.journal.fresh_target, ctx.op.kind) {
        (Some(t), OperationKind::EnrollmentRemove) => t.clone(),
        _ => ctx.record.target.clone(),
    }
}

fn class_name(c: StepClass) -> &'static str {
    match c {
        StepClass::Confirmed => "confirmed",
        StepClass::AlreadyPresent => "already_present",
        StepClass::NotApplied(_) => "not_applied",
        StepClass::Uncertain => "uncertain",
        StepClass::HostTrustChanged => "host_trust_changed",
        StepClass::ProviderLocked => "provider_locked",
        StepClass::InteractionRequired => "interaction_required",
        StepClass::Held => "held",
        _ => "unknown",
    }
}

/// The refusal of a step that ran nothing remote (before `HM1 ready`, or a lock
/// refusal), for the record's `failed_unwritten` settlement.
fn unwritten_error(class: StepClass) -> OpError {
    let (code, why, msg) = match class {
        StepClass::HostTrustChanged => (
            Code::HostTrustChanged,
            reason::ENROLLMENT_HOST_KEY_MISMATCH,
            "the destination's host key is not the approved one; nothing was written",
        ),
        StepClass::ProviderLocked => (
            Code::ProviderLocked,
            "provider_locked",
            "the existing-access provider is locked; nothing was written",
        ),
        StepClass::InteractionRequired => (
            Code::InteractionRequired,
            "interaction_required",
            "the existing access needs the owner's interaction; nothing was written",
        ),
        StepClass::NotApplied(NotAppliedReason::NotAfterPassed) => (
            Code::CapabilityUnavailable,
            "not_after_passed",
            "the step's remote not-after had passed; nothing was written",
        ),
        StepClass::NotApplied(NotAppliedReason::ParentAbsent) => (
            Code::CapabilityUnavailable,
            reason::REGISTRY_PARENT_ABSENT,
            "the registry's parent directory is absent; nothing was written",
        ),
        StepClass::NotApplied(NotAppliedReason::NoProcessGroup) => (
            Code::CapabilityUnavailable,
            reason::NO_PROCESS_GROUP,
            "the remote shell is not its own process-group leader; nothing was written",
        ),
        StepClass::NotApplied(NotAppliedReason::TooLarge) => (
            Code::ConfigConflict,
            reason::REGISTRY_TOO_LARGE,
            "the registry is too large; nothing was written",
        ),
        StepClass::NotApplied(NotAppliedReason::Busy) => (
            Code::ConfigConflict,
            reason::REGISTRY_BUSY,
            "the registry stayed locked; nothing was written",
        ),
        _ => (
            Code::CapabilityUnavailable,
            reason::REGISTRY_UNSUPPORTED,
            "the registry is not manageable, or the remote shell is not POSIX; nothing was written",
        ),
    };
    OpError::new(code, msg)
        .with_reason(why)
        .with_effect(EffectStatus::None)
}

fn held_error(reason_name: &str, msg: &str) -> OpError {
    OpError::new(Code::ConfigConflict, msg)
        .with_reason(reason_name)
        .with_effect(EffectStatus::Unknown)
}

impl Operations {
    /// The safe wall time (or the raw wall time when time is uncertain, with
    /// `false`: approvals are then not valid, failing closed). ⟨M08 W4-RF3, W4C-R4⟩ Its
    /// callers ask whether an approval's validity has ended: the comparison instant.
    pub(super) async fn safe_now(&self) -> (Timestamp, bool) {
        match self.timegate().check().await {
            Ok(s) => (s.comparison_wall(), true),
            Err(_) => (self.narrowing_now().await, false),
        }
    }

    /// `Enrollment::Step` (ADR-0008 D5 §6.3 item 1; m03-plan U10 `next_step`).
    pub(super) async fn enroll_step(&self, id: &OperationId) -> Result<StepAnswer, OpError> {
        // R4: an unwired runtime refuses before anything (the time reads persist anchors).
        let _ = self.enrollment_ports()?;
        for _ in 0..4 {
            let oid = id.clone();
            let ctx = self.write(move |tx, _| load_ctx(tx, &oid)).await??;
            if ctx.op.state.is_settled() || ctx.op.state == OperationState::AwaitingApproval {
                return self.done_answer(&ctx).await;
            }
            if ctx.journal.outstanding.is_some() {
                return Err(OpError::new(
                    Code::RequestConflict,
                    "a step of this enrollment is outstanding; send its result first",
                )
                .with_reason(reason::STEP_OUTSTANDING)
                .with_operation(id.clone()));
            }
            let clock = self.clock();
            let (boot, now_ms) = (clock.boot_id().0, ms(clock.continuous()));
            let (safe, safe_ok) = self.safe_now().await;
            let validity = self.limits().enrollment_approval_validity;
            let approval_valid = safe_ok && ctx.journal.approval_valid(safe, validity);
            let max_age = ms(self.limits().enrollment_inspect_max_age);
            let full = ctx
                .journal
                .inspection
                .as_ref()
                .and_then(|i| i.registry.as_ref())
                .and_then(|d| self.enrollment_state().inspected(&ctx.op.id, d));
            match next_of(
                &ctx,
                &boot,
                now_ms,
                max_age,
                approval_valid,
                full.as_deref(),
            ) {
                Next::Issue {
                    stage,
                    purpose,
                    terminate,
                    removal,
                } => {
                    let issued = self.issue(&ctx, stage, purpose, terminate, removal).await;
                    if let Err(e) = &issued
                        && e.code != Code::RequestConflict
                        && super::verify::late_write_ctx(&ctx)
                    {
                        // ⟨§17.28 item 3⟩ A check whose read cannot be issued (route or
                        // endpoint changed, no client) ends with that refusal, keeping
                        // the residual; the owner runs it again.
                        self.settle_late_write_check(&ctx.op.id, e).await?;
                    }
                    return issued.map(|s| StepAnswer::Step { step: Box::new(s) });
                }
                Next::Verify => {
                    self.start_initial_verification(id).await?;
                    self.verify_operation(id).await?;
                }
                Next::AlreadyRemoved => self.removal_without_step(&ctx, true).await?,
                Next::RemovalDamaged => self.removal_without_step(&ctx, false).await?,
                Next::Nothing => return self.done_answer(&ctx).await,
            }
        }
        let oid = id.clone();
        let ctx = self.write(move |tx, _| load_ctx(tx, &oid)).await??;
        self.done_answer(&ctx).await
    }

    /// What `Step` answers when no step is needed: the stored result, or the error
    /// the operation's state stands for.
    async fn done_answer(&self, ctx: &Ctx) -> Result<StepAnswer, OpError> {
        match ctx.op.state {
            OperationState::Succeeded => {
                let result = ctx
                    .op
                    .result
                    .clone()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_else(|| result_for(&ctx.record, Some(&ctx.alias), None));
                Ok(StepAnswer::Done {
                    result: Box::new(result),
                })
            }
            OperationState::OutcomeUnknown if ctx.journal.reconcile.is_none() => Err(OpError::new(
                Code::OutcomeUnknown,
                "the remote step may or may not have applied; reconcile",
            )
            .with_reason(if ctx.op.kind == OperationKind::EnrollmentRemove {
                reason::REMOVE_OUTCOME_UNKNOWN
            } else {
                reason::REGISTRY_OUTCOME_UNKNOWN
            })
            .with_next(next("reconcile", Some(&ctx.op.id)))
            .with_operation(ctx.op.id.clone())),
            OperationState::Running | OperationState::OutcomeUnknown => Ok(StepAnswer::Done {
                result: Box::new(result_for(&ctx.record, Some(&ctx.alias), None)),
            }),
            _ => {
                let caller = Caller::unattended(ctx.op.key.caller.clone());
                match self.enrollment_respond(&ctx.op.id, &caller).await {
                    Ok(c) => {
                        Ok(StepAnswer::Done {
                            result: Box::new(serde_json::from_value(c.data).unwrap_or_else(|_| {
                                result_for(&ctx.record, Some(&ctx.alias), None)
                            })),
                        })
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    /// Issue `stage` (route re-evaluation, endpoint re-validation, the generated
    /// files, the one-time `ssh -G` check, then the receipt and the journal in one
    /// transaction).
    async fn issue(
        &self,
        ctx: &Ctx,
        stage: RemoteStage,
        purpose: StepPurpose,
        terminate: bool,
        removal: Option<(Vec<u8>, Vec<u8>)>,
    ) -> Result<heimdall_contract::enrollment::RemoteStep, OpError> {
        let ports = self.enrollment_ports()?;
        let client = ports
            .host
            .client()
            .ok_or_else(|| OpError::driver_unavailable("no verified client"))?;
        let target = effective_target(ctx);
        // §17.1 item 2: the route re-evaluated before every dispatch.
        let evaluator = ports
            .wiring
            .target
            .as_ref()
            .ok_or_else(|| OpError::driver_unavailable("no target evaluator"))?;
        if !route_matches(&target, &evaluator.evaluate(&ctx.alias)) {
            return Err(refuse(
                Code::CapabilityUnavailable,
                reason::ROUTE_CHANGED,
                "the alias no longer evaluates to the approved target; a new enrollment decision is needed",
            )
            .with_operation(ctx.op.id.clone()));
        }
        let endpoint =
            endpoint_of(&ctx.record).ok_or_else(|| internal("the enrollment names no endpoint"))?;
        if !ports.host.endpoint_valid(&endpoint) {
            return Err(refuse(
                Code::CapabilityUnavailable,
                reason::EXISTING_ACCESS_CHANGED,
                "the approved existing-access endpoint changed; a new enrollment decision is needed",
            )
            .with_operation(ctx.op.id.clone()));
        }
        let tag = ctx
            .journal
            .tag
            .clone()
            .unwrap_or_else(|| crate::enrollment::tag_of(&ctx.record.id));
        let identity_public = if ctx.record.existing_access.public_key_file.is_none() {
            ctx.identity_public.as_deref()
        } else {
            None
        };
        let paths = ports
            .host
            .write_files(&tag, &known_hosts_line(&tag, &target), identity_public)
            .map_err(|_| {
                OpError::driver_unavailable("the enrollment files could not be written")
            })?;
        let identity_file = ctx
            .record
            .existing_access
            .public_key_file
            .clone()
            .unwrap_or_else(|| paths.identity_file.clone());
        let host_trust =
            step::trust_pins(&target, &paths.trust).map_err(|_| internal("the host-trust pins"))?;
        let access = step::access_pins(&endpoint, &identity_file)
            .map_err(|_| internal("the existing-access pins"))?;
        let host_trust = step::render_pairs(&host_trust);
        let invocation = step::render_invocation(&access);
        let registry = registry_canonical(&ctx.record);
        let line = line_of(ctx).ok_or_else(|| internal("the registry line cannot be rebuilt"))?;
        let st = StepTarget {
            alias: &ctx.alias,
            target: &target,
            host_trust: &host_trust,
            invocation: &invocation,
            registry: &registry,
            line: &line,
        };
        let interactive = ctx
            .journal
            .reconcile
            .as_ref()
            .map_or(ctx.journal.interactive, |r| r.interactive);
        let limits = *self.limits();
        let timeout = if interactive {
            limits.enrollment_step_timeout_interactive
        } else {
            limits.enrollment_step_timeout
        };
        let clock = self.clock();
        let c_issue = clock.continuous();
        let boot = clock.boot_id().0;
        let wall = clock.wall();
        let hard = heimdall_registry::fence::step_hard_deadline(c_issue, timeout)
            .ok_or_else(|| internal("deadline overflow"))?;
        let mutating = matches!(stage, RemoteStage::Append | RemoteStage::Remove);
        let not_after = if mutating {
            let i = ctx
                .journal
                .inspection
                .as_ref()
                .ok_or_else(|| internal("a mutation without an inspection"))?;
            Some(
                heimdall_registry::fence::not_after_remote(
                    i.remote_now,
                    std::time::Duration::from_millis(i.read_continuous_ms),
                    c_issue,
                    timeout,
                )
                .map_err(|_| internal("the remote not-after"))?,
            )
        } else {
            None
        };
        let token = new_step_token()?;
        let input = match (&stage, &removal) {
            (RemoteStage::Inspect, _) => StageInput::Inspect,
            (RemoteStage::Bootstrap, _) => StageInput::Bootstrap,
            (RemoteStage::Append, _) => StageInput::Append,
            (RemoteStage::Remove, Some((pre, post))) => StageInput::Remove {
                preimage: pre,
                post_image: post,
            },
            (RemoteStage::Fence, _) => StageInput::Fence { terminate },
            _ => return Err(internal("unknown stage")),
        };
        let gssapi = ctx.journal.effective_checked.unwrap_or(false);
        let timeout_ms = ms(timeout);
        let hard_ms = ms(hard);
        // ⟨round 2⟩ D5 §6.7: `fence` fences the **uncertain step's** lock (its token
        // is in the holder record); the fence step keeps its own step token, which
        // its result must carry.
        let script_token = match stage {
            RemoteStage::Fence => ctx
                .journal
                .uncertain
                .as_ref()
                .map(|u| u.token.clone())
                .ok_or_else(|| internal("a fence without an uncertain step"))?,
            _ => token.clone(),
        };
        let build = |gss: bool| {
            step::remote_step_for(
                input,
                &st,
                &script_token,
                hard_ms,
                not_after,
                &StepEnv {
                    client: &client,
                    timeout_ms,
                    interactive,
                    gssapi_key_exchange: gss,
                },
            )
            .map(|mut s| {
                s.step_token.clone_from(&token);
                s
            })
            .map_err(|_| internal("the remote step cannot be built"))
        };
        let mut remote = build(gssapi)?;
        // ⟨D5 §6.3⟩ The effective configuration is checked once per operation (Q23).
        let mut checked = ctx.journal.effective_checked;
        if checked.is_none() {
            let unpinnable = || {
                refuse(
                    Code::CapabilityUnavailable,
                    reason::HOST_TRUST_UNPINNABLE,
                    "the client's effective configuration does not have every host-trust pin",
                )
                .with_operation(ctx.op.id.clone())
            };
            // ⟨M08 W4 records; the RF4b ruling⟩ The host's refusal (fixed, nonsecret text, such
            // as the debug test-configuration guard naming the missing variable) is carried in
            // the message, so the diagnostic says why the check could not run.
            let host_refused = |e: crate::enrollment::HostError| {
                refuse(
                    Code::CapabilityUnavailable,
                    reason::HOST_TRUST_UNPINNABLE,
                    &format!(
                        "the client's effective configuration could not be checked ({})",
                        e.0
                    ),
                )
                .with_operation(ctx.op.id.clone())
            };
            let mut out = ports.host.effective_config(&remote).map_err(host_refused)?;
            let mut gss = false;
            if step::client_lists_gssapi_kex(&out) {
                gss = true;
                remote = build(true)?;
                out = ports.host.effective_config(&remote).map_err(host_refused)?;
            }
            step::check_effective(&out, &remote.pins).map_err(|_| unpinnable())?;
            checked = Some(gss);
        }
        // ⟨§17.25 item 3⟩ Test configuration, debug builds only: the test form's pause
        // points, inserted into the release script the runtime just built (the pins,
        // the command and the token are unchanged). Before anything is written, so an
        // unusable directory or a failed insertion refuses the step, never runs it
        // unpaused.
        #[cfg(debug_assertions)]
        if let Some(pause) = self.script_pause() {
            let dir = pause.map_err(|()| {
                OpError::driver_unavailable(
                    "the test configuration's script pause directory is not usable",
                )
            })?;
            remote.script =
                heimdall_registry::script::test_form::insert_pause_points(&remote.script, &dir)
                    .map_err(|_| internal("the test form's pause points cannot be inserted"))?;
        }
        let issued = IssuedStep {
            stage,
            token: token.clone(),
            purpose,
            issued_continuous_ms: ms(c_issue),
            issued_wall: wall,
            boot_id: boot,
            timeout_ms,
            hard_deadline_ms: hard_ms,
            hard_deadline_wall: super::super::plus(wall, hard.saturating_sub(c_issue)),
            not_after_remote: not_after,
            terminate,
            preimage: removal
                .as_ref()
                .map(|(p, _)| crate::enrollment::RegistryDigest::of(p)),
            post_image: removal
                .as_ref()
                .map(|(_, p)| crate::enrollment::RegistryDigest::of(p)),
            // ⟨W-RC1, ruling 17⟩ The unmarked copies the post-image keeps.
            unmarked_lines: match (&removal, line_of(ctx)) {
                (Some((_, post)), Some(line)) => lines_u64(
                    heimdall_registry::post_image::unmarked_copy_lines(post, &line),
                ),
                _ => Vec::new(),
            },
        };
        let (oid, expected_state, marker, eid) = (
            ctx.op.id.clone(),
            ctx.record.state,
            ctx.record.marker.clone(),
            ctx.record.id.to_string(),
        );
        let now = wall;
        self.write(move |tx, _| {
            let fresh = match load_ctx(tx, &oid)? {
                Ok(c) => c,
                Err(e) => return Ok(Err(e)),
            };
            let mut j = fresh.journal;
            if j.outstanding.is_some() || fresh.record.state != expected_state {
                return Ok(Err(OpError::new(
                    Code::RequestConflict,
                    "a step of this enrollment is outstanding; send its result first",
                )
                .with_reason(reason::STEP_OUTSTANDING)));
            }
            // The stage receipt first (D5 §6.3 item 1).
            let effect = |suffix: &str| EffectReceipt::Attempted {
                adapter: adapter(&eid),
                effect_token: format!("{marker}{suffix}"),
            };
            let (name, effect) = match (stage, purpose) {
                (RemoteStage::Inspect, _) => (
                    enrollment_stage::INSPECT_STARTED,
                    EffectReceipt::NotAttempted,
                ),
                (RemoteStage::Bootstrap, _) => (enrollment_stage::BOOTSTRAP, effect(":dir")),
                (RemoteStage::Append, _) => (enrollment_stage::APPEND, effect("")),
                (RemoteStage::Remove, StepPurpose::Rollback) => {
                    (enrollment_stage::ROLLBACK, effect(":rm"))
                }
                (RemoteStage::Remove, _) => (enrollment_stage::REMOVE, effect(":rm")),
                _ => ("enroll.fence", EffectReceipt::NotAttempted),
            };
            tx.append_stage_receipt(&oid, &receipt(name, now, effect))?;
            j.outstanding = Some(issued);
            j.effective_checked = checked;
            put_journal(tx, &oid, &j, now)?;
            Ok(Ok(()))
        })
        .await??;
        Ok(remote)
    }

    /// `Enrollment::StepResult` (ADR-0008 D5 §6.3 items 2–3; m03-plan U10
    /// `record_step_result`).
    pub(super) async fn enroll_step_result(
        &self,
        id: &OperationId,
        token: &str,
        exit_status: i32,
        stdout: String,
        stderr_excerpt: String,
    ) -> Result<StepRecorded, OpError> {
        let _ = self.enrollment_ports()?;
        let oid = id.clone();
        let ctx = self.write(move |tx, _| load_ctx(tx, &oid)).await??;
        let Some(issued) = ctx.journal.outstanding.clone().filter(|s| s.token == token) else {
            return Err(OpError::new(
                Code::RequestConflict,
                "this step token is not the outstanding step's; nothing was recorded",
            )
            .with_reason(reason::STEP_TOKEN_MISMATCH)
            .with_operation(id.clone()));
        };
        let limits = *self.limits();
        let stdout = if stdout.len() > limits.remote_stdout_max {
            String::new()
        } else {
            stdout
        };
        let stderr_excerpt: String = stderr_excerpt
            .chars()
            .take(limits.remote_stderr_excerpt)
            .collect();
        let line = line_of(&ctx);
        // §17.21 item 4: the checks take the images by their digests.
        let preimage_digest = match issued.stage {
            RemoteStage::Remove => issued.preimage.as_ref(),
            _ => ctx
                .journal
                .inspection
                .as_ref()
                .and_then(|i| i.registry.as_ref()),
        };
        let expected = Expected {
            marker: ctx.record.marker.clone(),
            line: line.clone(),
            preimage: None,
            post_image: None,
            preimage_digest: preimage_digest.map(crate::enrollment::RegistryDigest::image),
            post_image_digest: issued
                .post_image
                .as_ref()
                .map(crate::enrollment::RegistryDigest::image),
        };
        if issued.stage == RemoteStage::Inspect {
            // The full bytes stay in this runtime's memory only (§17.21 item 4).
            if let Some(content) = hm1::parse(stdout.as_bytes())
                .ok()
                .and_then(|rec| Inspection::from_record(&rec, &ctx.record.marker).ok())
                .and_then(|i| i.preimage().map(<[u8]>::to_vec))
            {
                self.enrollment_state().remember_inspected(id, content);
            }
        }
        let result = RegistryStepResult {
            exit_status,
            stdout: stdout.clone(),
            stderr_excerpt,
        };
        let class = classify_step(issued.stage, &result, &expected);
        let clock = self.clock();
        let (c_read, boot, wall) = (ms(clock.continuous()), clock.boot_id().0, clock.wall());
        let (safe, safe_ok) = self.safe_now().await;
        let approval_valid = safe_ok
            && ctx
                .journal
                .approval_valid(safe, limits.enrollment_approval_validity);
        let retention = self.retention();
        let busy_retries = limits.enrollment_busy_retries;
        let token_owned = token.to_owned();
        let oid = id.clone();
        let issued_stage = issued.stage;
        let verify_after = self
            .write(move |tx, emit| {
                let fresh = load_ctx(tx, &oid)?;
                let Ok(mut ctx) = fresh else {
                    return Ok(Err(internal("the operation vanished")));
                };
                if ctx.journal.outstanding.as_ref().map(|s| s.token.as_str())
                    != Some(token_owned.as_str())
                {
                    return Ok(Err(OpError::new(
                        Code::RequestConflict,
                        "this step token is not the outstanding step's; nothing was recorded",
                    )
                    .with_reason(reason::STEP_TOKEN_MISMATCH)));
                }
                ctx.journal.outstanding = None;
                let rec = Recording {
                    issued: &issued,
                    class,
                    stdout: &stdout,
                    exit_status,
                    c_read,
                    boot: &boot,
                    now: wall,
                    approval_valid,
                    retention,
                    busy_retries,
                };
                record_result(tx, emit, &mut ctx, &rec).map(Ok)
            })
            .await??;
        // ⟨ADR-0008 §17.28 item 1, §17.31 item 2 (W5-C02)⟩ The result above is recorded
        // durably whatever the fence. Its effectful follow-through (the initial
        // verification: certificates, the verifier's login) is new work: admitted only
        // while no uninstall holds the fence or is acquiring it, and held to its end.
        // Refused, it is deferred: the record stays `applied_unverified` with its apply
        // operation running and no step outstanding (the existing state, nothing new
        // stored), so a purge never runs it, and after the fence is lifted the next
        // `enroll step` (its `Next::Verify`) or `enroll reconcile` runs it.
        if verify_after {
            match self.uninstall_fence_admit() {
                Ok(_admission) => {
                    self.start_initial_verification(id).await?;
                    self.verify_operation(id).await?;
                }
                Err(_) => tracing::info!(
                    operation = %id,
                    "step result recorded; the initial verification waits until the uninstall fence is lifted"
                ),
            }
        }
        let oid = id.clone();
        let ctx = self.write(move |tx, _| load_ctx(tx, &oid)).await??;
        let settled = ctx.op.state.is_settled();
        let more = !settled
            && matches!(
                ctx.record.state,
                EnrollmentState::Applying
                    | EnrollmentState::RollbackPending
                    | EnrollmentState::Removing
            )
            || ctx.journal.reconcile.is_some();
        let succeeded = ctx.op.state == OperationState::Succeeded;
        let result = succeeded.then(|| {
            Box::new(
                ctx.op
                    .result
                    .clone()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_else(|| result_for(&ctx.record, Some(&ctx.alias), None)),
            )
        });
        let error = (settled && !succeeded)
            .then(|| ctx.op.result.as_ref().and_then(|v| v.get("error").cloned()))
            .flatten();
        Ok(StepRecorded {
            stage: issued_stage,
            class: class_name(class).to_owned(),
            state: ctx.record.state,
            more,
            result,
            error,
        })
    }

    /// Move a running `applied_unverified` apply to `verifying` (E4 starts).
    pub(super) async fn start_initial_verification(&self, id: &OperationId) -> Result<(), OpError> {
        let oid = id.clone();
        let now = self.narrowing_now().await;
        self.write(move |tx, emit| {
            let Ok(ctx) = load_ctx(tx, &oid)? else {
                return Ok(());
            };
            if ctx.record.state != EnrollmentState::AppliedUnverified {
                return Ok(());
            }
            let mut updated = ctx.record.clone();
            updated.updated_at = now;
            move_record(
                tx,
                emit,
                EnrollmentState::AppliedUnverified,
                EnrollmentEventKind::StartVerification,
                &updated,
                Some(&oid),
            )?;
            Ok(())
        })
        .await
    }

    /// A removal whose inspect showed nothing of ours (confirmed with no remote
    /// change) or a damaged line (`held`).
    async fn removal_without_step(&self, ctx: &Ctx, absent: bool) -> Result<(), OpError> {
        let oid = ctx.op.id.clone();
        let expected = ctx.record.state;
        let retention = self.retention();
        let now = self.narrowing_now().await;
        self.write(move |tx, emit| {
            let Ok(mut ctx) = load_ctx(tx, &oid)? else {
                return Ok(());
            };
            // ⟨ADR-0008 §17.32 item 4; converge⟩ Once per operation: a concurrent caller
            // that already finished it (the record moved on, or the operation settled)
            // leaves nothing to do here; this caller answers its outcome.
            if ctx.record.state != expected || ctx.op.state.is_settled() {
                return Ok(());
            }
            if absent {
                // Nothing of ours and no unmarked copy (`RemovalStep::AlreadyRemoved`).
                removal_confirmed(tx, emit, &mut ctx, Vec::new(), now, retention)
            } else {
                hold(
                    tx,
                    emit,
                    &mut ctx,
                    EnrollmentEventKind::RemovalHeld,
                    HoldReason::RegistryLineDamaged,
                    held_error(
                        reason::REGISTRY_LINE_DAMAGED,
                        "the registry holds a damaged, repeated or unmarked copy of Heimdall's line; check it by hand",
                    ),
                    now,
                    retention,
                )
            }
        })
        .await
    }

    /// `Enrollment::Reconcile` (ADR-0008 D5 §6.7; F20): owner role (checked by the
    /// caller). An uncertain step enters the reconcile, whose `inspect` and `fence`
    /// are client-executed (`enroll step`); an `applied_unverified` record under a
    /// valid approval retries its initial verification here.
    pub(super) async fn enroll_reconcile(
        &self,
        caller: &Caller,
        id: &OperationId,
        interaction: InteractionMode,
        after_manual_recovery: bool,
    ) -> OpResult<serde_json::Value> {
        let _ = self.enrollment_ports()?;
        let oid = id.clone();
        let ctx = self.write(move |tx, _| load_ctx(tx, &oid)).await??;
        use EnrollmentState as S;
        let (safe, safe_ok) = self.safe_now().await;
        let approval_valid = safe_ok
            && ctx
                .journal
                .approval_valid(safe, self.limits().enrollment_approval_validity);
        let uncertain_state = matches!(
            ctx.record.state,
            S::OutcomeUnknown | S::RollbackUnknown | S::RemoveUnknown
        );
        let manual = ctx.record.state == S::Held
            && ctx.record.hold.map(|h| h.kind()) == Some(HoldKind::LockHolderUnresolved)
            && after_manual_recovery
            && ctx.record.form == EnrollmentForm::Account;
        if ctx.record.state == S::AppliedUnverified
            && ctx.op.kind == OperationKind::EnrollmentApply
            && !ctx.op.state.is_settled()
        {
            if !approval_valid {
                // B R2-06: after the approval lapsed the retry is `enroll verify`.
                let oid = id.clone();
                let retention = self.retention();
                let now = self.narrowing_now().await;
                self.write(move |tx, emit| {
                    let Some(mut op) = tx.operation(&oid)? else {
                        return Ok(());
                    };
                    let err = OpError::new(
                        Code::DecisionStale,
                        "the enrollment's approval lapsed: verify it with `enroll verify`",
                    )
                    .with_reason(reason::APPROVAL_LAPSED)
                    .with_effect(EffectStatus::Applied);
                    settle_open(tx, emit, &mut op, &err, now, retention)
                })
                .await?;
                return self.enrollment_respond(id, caller).await;
            }
            self.start_initial_verification(id).await?;
            self.verify_operation(id).await?;
            return self.enrollment_respond(id, caller).await;
        }
        if !(uncertain_state || manual) || ctx.journal.uncertain.is_none() {
            if matches!(
                ctx.record.state,
                S::Applying | S::RollbackPending | S::Removing
            ) && !ctx.op.state.is_settled()
            {
                return Ok(Completed::ok(
                    Code::Accepted,
                    serde_json::json!({ "next": "step", "operation_id": id }),
                )
                .with_operation(id.clone()));
            }
            return Err(refuse(
                Code::ConfigConflict,
                "nothing_to_reconcile",
                "this enrollment operation has no uncertain step to reconcile",
            )
            .with_operation(id.clone()));
        }
        let attended = caller.is_attended();
        let interactive = interaction == InteractionMode::Interactive;
        let oid = id.clone();
        let now = self.narrowing_now().await;
        self.write(move |tx, _| {
            let receipts = tx.stage_receipts(&oid)?;
            let Some(mut j) = journal_of(&receipts) else {
                return Ok(());
            };
            if j.outstanding.is_some() {
                return Ok(());
            }
            j.reconcile = Some(ReconcileFact {
                attended,
                interactive,
                after_manual_recovery,
                fence: None,
            });
            if let Some(i) = j.inspection.as_mut() {
                i.consumed = true;
            }
            put_journal(tx, &oid, &j, now)
        })
        .await?;
        Ok(Completed::ok(
            Code::Accepted,
            serde_json::json!({ "next": "step", "operation_id": id }),
        )
        .with_operation(id.clone()))
    }
}

/// The facts of one step result.
struct Recording<'a> {
    issued: &'a IssuedStep,
    class: StepClass,
    stdout: &'a str,
    exit_status: i32,
    c_read: u64,
    boot: &'a str,
    now: Timestamp,
    approval_valid: bool,
    retention: std::time::Duration,
    busy_retries: u32,
}

/// ⟨C6 A2, ruling 81⟩ The names of a step's `xattrs_not_reproduced` (HM1), if it
/// reported any: what a rename did not carry over to the new registry file.
fn xattrs_not_reproduced(stdout: &str) -> Option<Vec<String>> {
    let record = hm1::parse(stdout.as_bytes()).ok()?;
    let value = record.single(hm1::Hm1Key::XattrsNotReproduced).ok()??;
    Some(value.split(',').map(str::to_owned).collect())
}

/// Record one step result with its transition (one transaction). Returns whether
/// the initial verification runs next.
fn record_result(
    tx: &mut Txn<'_>,
    emit: &mut Emit,
    ctx: &mut Ctx,
    r: &Recording<'_>,
) -> heimdall_store::Result<bool> {
    let now = r.now;
    let eid = ctx.record.id.to_string();
    let marker = ctx.record.marker.clone();
    if super::verify::late_write_ctx(ctx) {
        super::verify::record_late_write_check(
            tx,
            emit,
            ctx,
            r.issued.stage,
            r.class,
            r.stdout,
            now,
            r.retention,
        )?;
        return Ok(false);
    }
    // ⟨C6 A2; ADR-0005 rev. 2026-12-16, rulings 80 and 81⟩ A rename (a removal, or a
    // reconcile's rollback) that did not carry the registry's allowlisted extended
    // attributes says so; the journal (this operation's receipts) keeps the names.
    if r.issued.stage == RemoteStage::Remove
        && let Some(names) = xattrs_not_reproduced(r.stdout)
    {
        ctx.journal.xattrs_not_reproduced = names;
    }
    if ctx.journal.reconcile.is_some() {
        return record_reconcile(tx, emit, ctx, r);
    }
    match r.issued.stage {
        RemoteStage::Inspect => {
            tx.append_stage_receipt(
                &ctx.op.id,
                &receipt(
                    enrollment_stage::INSPECT_OBSERVED,
                    now,
                    EffectReceipt::NotAttempted,
                ),
            )?;
            match r.class {
                StepClass::Confirmed => {
                    let reading = hm1::parse(r.stdout.as_bytes())
                        .ok()
                        .and_then(|rec| Inspection::from_record(&rec, &marker).ok());
                    let Some(reading) = reading else {
                        put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                        return Ok(false);
                    };
                    // The E2 reading is the initial verification's known offset: the
                    // remote clock minus local time, within 1 s plus the round trip.
                    let local_ms = i128::from(now.as_millisecond());
                    let remote_ms = i128::from(reading.remote_now).saturating_mul(1000);
                    let offset = i64::try_from(remote_ms - local_ms).unwrap_or(i64::MIN);
                    let rtt = r.c_read.saturating_sub(r.issued.issued_continuous_ms);
                    ctx.journal.remote_offset = Some((offset, rtt.saturating_add(1000)));
                    ctx.journal.inspection =
                        Some(inspect_fact(&reading, &marker, line_of(ctx).as_deref(), r));
                    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                    Ok(false)
                }
                c @ (StepClass::HostTrustChanged
                | StepClass::ProviderLocked
                | StepClass::InteractionRequired
                | StepClass::NotApplied(_)) => {
                    // A read that wrote nothing: for an initial append, the record is
                    // `failed_unwritten` (D5 §6.10: refused before any write); for a
                    // removal it stays, and the owner retries.
                    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                    if ctx.record.state == EnrollmentState::Applying {
                        unwritten(tx, emit, ctx, unwritten_error(c), now, r.retention)?;
                    } else if matches!(
                        ctx.record.state,
                        EnrollmentState::RollbackPending | EnrollmentState::Removing
                    ) && removal_not_rewritable(RemoteStage::Inspect, c)
                    {
                        hold(
                            tx,
                            emit,
                            ctx,
                            EnrollmentEventKind::RemovalHeld,
                            HoldReason::RegistryNotRewritable,
                            not_rewritable_error(),
                            now,
                            r.retention,
                        )?;
                    }
                    Ok(false)
                }
                _ => {
                    // A read can be retried.
                    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                    Ok(false)
                }
            }
        }
        RemoteStage::Bootstrap => match r.class {
            StepClass::Confirmed | StepClass::AlreadyPresent => {
                tx.append_stage_receipt(
                    &ctx.op.id,
                    &receipt(
                        enrollment_stage::BOOTSTRAP,
                        now,
                        EffectReceipt::Confirmed {
                            adapter: adapter(&eid),
                            credential_ref: "dir_present".to_owned(),
                        },
                    ),
                )?;
                ctx.journal.bootstrap_done = true;
                put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                let mut updated = ctx.record.clone();
                updated.updated_at = now;
                move_ctx(
                    tx,
                    emit,
                    ctx,
                    EnrollmentEventKind::BootstrapConfirmed,
                    &updated,
                )?;
                Ok(false)
            }
            StepClass::Uncertain => {
                uncertain(
                    tx,
                    emit,
                    ctx,
                    r,
                    &format!("{marker}:dir"),
                    enrollment_stage::BOOTSTRAP,
                )?;
                Ok(false)
            }
            c => {
                tx.append_stage_receipt(
                    &ctx.op.id,
                    &receipt(
                        enrollment_stage::BOOTSTRAP,
                        now,
                        EffectReceipt::NotAttempted,
                    ),
                )?;
                put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                unwritten(tx, emit, ctx, unwritten_error(c), now, r.retention)?;
                Ok(false)
            }
        },
        RemoteStage::Append => {
            if let Some(i) = ctx.journal.inspection.as_mut() {
                i.consumed = true;
            }
            match r.class {
                StepClass::Confirmed | StepClass::AlreadyPresent => {
                    tx.append_stage_receipt(
                        &ctx.op.id,
                        &receipt(
                            enrollment_stage::APPEND,
                            now,
                            EffectReceipt::Confirmed {
                                adapter: adapter(&eid),
                                credential_ref: marker.clone(),
                            },
                        ),
                    )?;
                    ctx.journal.busy = 0;
                    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                    let mut updated = ctx.record.clone();
                    updated.updated_at = now;
                    move_ctx(
                        tx,
                        emit,
                        ctx,
                        EnrollmentEventKind::AppendConfirmed,
                        &updated,
                    )?;
                    Ok(r.approval_valid)
                }
                StepClass::Uncertain => {
                    uncertain(tx, emit, ctx, r, &marker, enrollment_stage::APPEND)?;
                    Ok(false)
                }
                StepClass::Held => {
                    tx.append_stage_receipt(
                        &ctx.op.id,
                        &receipt(
                            enrollment_stage::APPEND,
                            now,
                            EffectReceipt::Uncertain {
                                adapter: adapter(&eid),
                                effect_token: marker.clone(),
                            },
                        ),
                    )?;
                    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                    hold(
                        tx,
                        emit,
                        ctx,
                        EnrollmentEventKind::PostWriteCheckFailed,
                        HoldReason::PostWriteCheckFailed,
                        held_error(
                            reason::REGISTRY_LINE_DAMAGED,
                            "the post-write check failed: check the registry's exact bytes by hand",
                        ),
                        now,
                        r.retention,
                    )?;
                    Ok(false)
                }
                StepClass::NotApplied(NotAppliedReason::Busy) => {
                    ctx.journal.busy = ctx.journal.busy.saturating_add(1);
                    tx.append_stage_receipt(
                        &ctx.op.id,
                        &receipt(enrollment_stage::APPEND, now, EffectReceipt::NotAttempted),
                    )?;
                    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                    if ctx.journal.busy >= r.busy_retries {
                        unwritten(tx, emit, ctx, unwritten_error(r.class), now, r.retention)?;
                    } else {
                        let mut updated = ctx.record.clone();
                        updated.updated_at = now;
                        move_ctx(tx, emit, ctx, EnrollmentEventKind::StepBusy, &updated)?;
                    }
                    Ok(false)
                }
                StepClass::NotApplied(NotAppliedReason::DirAbsent)
                    if !ctx.journal.bootstrap_done =>
                {
                    // The directory vanished after the inspect: inspect again.
                    tx.append_stage_receipt(
                        &ctx.op.id,
                        &receipt(enrollment_stage::APPEND, now, EffectReceipt::NotAttempted),
                    )?;
                    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                    Ok(false)
                }
                c => {
                    tx.append_stage_receipt(
                        &ctx.op.id,
                        &receipt(enrollment_stage::APPEND, now, EffectReceipt::NotAttempted),
                    )?;
                    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                    unwritten(tx, emit, ctx, unwritten_error(c), now, r.retention)?;
                    Ok(false)
                }
            }
        }
        RemoteStage::Remove => {
            if let Some(i) = ctx.journal.inspection.as_mut() {
                i.consumed = true;
            }
            let stage_name = if ctx.record.state == EnrollmentState::RollbackPending {
                enrollment_stage::ROLLBACK
            } else {
                enrollment_stage::REMOVE
            };
            match r.class {
                StepClass::Confirmed | StepClass::AlreadyPresent => {
                    tx.append_stage_receipt(
                        &ctx.op.id,
                        &receipt(
                            stage_name,
                            now,
                            EffectReceipt::Confirmed {
                                adapter: adapter(&eid),
                                credential_ref: format!("{marker}:rm"),
                            },
                        ),
                    )?;
                    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                    let kept = r.issued.unmarked_lines.clone();
                    removal_confirmed(tx, emit, ctx, kept, now, r.retention)?;
                    Ok(false)
                }
                StepClass::Uncertain => {
                    uncertain(tx, emit, ctx, r, &format!("{marker}:rm"), stage_name)?;
                    Ok(false)
                }
                StepClass::NotApplied(NotAppliedReason::ChangedSinceRead) => {
                    ctx.journal.changed = ctx.journal.changed.saturating_add(1);
                    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                    if ctx.journal.changed >= 3 {
                        hold(
                            tx,
                            emit,
                            ctx,
                            EnrollmentEventKind::RemovalHeld,
                            HoldReason::RegistryChanged,
                            held_error(
                                reason::REGISTRY_CHANGED,
                                "the registry changed during the removal three times",
                            ),
                            now,
                            r.retention,
                        )?;
                    }
                    Ok(false)
                }
                c if removal_not_rewritable(RemoteStage::Remove, c) => {
                    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                    hold(
                        tx,
                        emit,
                        ctx,
                        EnrollmentEventKind::RemovalHeld,
                        HoldReason::RegistryNotRewritable,
                        not_rewritable_error(),
                        now,
                        r.retention,
                    )?;
                    Ok(false)
                }
                _ => {
                    // Nothing changed (busy, host trust, provider, not-after): the
                    // removal stays, and the owner retries the step.
                    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                    Ok(false)
                }
            }
        }
        _ => {
            put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
            Ok(false)
        }
    }
}

/// An uncertain mutation (lost, timed out, or ambiguous): `Uncertain` receipt, the
/// record's `*_unknown` state and the operation `outcome_unknown` (D5 §6.4).
fn uncertain(
    tx: &mut Txn<'_>,
    emit: &mut Emit,
    ctx: &mut Ctx,
    r: &Recording<'_>,
    effect_token: &str,
    stage_name: &str,
) -> heimdall_store::Result<()> {
    mark_uncertain(tx, emit, ctx, r.issued, effect_token, stage_name, r.now)
}

/// [`uncertain`] for the step-timeout pass too.
pub(super) fn mark_uncertain(
    tx: &mut Txn<'_>,
    emit: &mut Emit,
    ctx: &mut Ctx,
    issued: &IssuedStep,
    effect_token: &str,
    stage_name: &str,
    now: Timestamp,
) -> heimdall_store::Result<()> {
    let eid = ctx.record.id.to_string();
    tx.append_stage_receipt(
        &ctx.op.id,
        &receipt(
            stage_name,
            now,
            EffectReceipt::Uncertain {
                adapter: adapter(&eid),
                effect_token: effect_token.to_owned(),
            },
        ),
    )?;
    ctx.journal.outstanding = None;
    ctx.journal.uncertain = Some(UncertainStep {
        stage: issued.stage,
        token: issued.token.clone(),
        not_after_remote: issued.not_after_remote,
        purpose: issued.purpose,
        hard_deadline_ms: issued.hard_deadline_ms,
        hard_deadline_wall: issued.hard_deadline_wall,
        boot_id: issued.boot_id.clone(),
    });
    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
    let event = match ctx.record.state {
        EnrollmentState::Applying => EnrollmentEventKind::AppendOutcomeLost,
        _ => EnrollmentEventKind::RemovalOutcomeLost,
    };
    let mut updated = ctx.record.clone();
    updated.updated_at = now;
    move_ctx(tx, emit, ctx, event, &updated)?;
    if ctx.op.state == OperationState::Running {
        op_to(&mut ctx.op, OperationEvent::EffectUncertain, now)?;
        ctx.op.code = Some(Code::OutcomeUnknown);
        ctx.op.effect_status = EffectStatus::Unknown;
        tx.update_operation(&ctx.op)?;
        emit.op(tx, &ctx.op)?;
    }
    Ok(())
}

/// The record `failed_unwritten` and the operation failed with `err`.
fn unwritten(
    tx: &mut Txn<'_>,
    emit: &mut Emit,
    ctx: &mut Ctx,
    err: OpError,
    now: Timestamp,
    retention: std::time::Duration,
) -> heimdall_store::Result<()> {
    if ctx.record.state == EnrollmentState::Applying {
        let mut updated = ctx.record.clone();
        updated.updated_at = now;
        move_ctx(
            tx,
            emit,
            ctx,
            EnrollmentEventKind::RefusedBeforeWrite,
            &updated,
        )?;
    }
    settle_open(tx, emit, &mut ctx.op, &err, now, retention)
}

/// The record `held` with `reason` (event `kind`), the operation failed with `err`.
#[allow(clippy::too_many_arguments)]
fn hold(
    tx: &mut Txn<'_>,
    emit: &mut Emit,
    ctx: &mut Ctx,
    kind: EnrollmentEventKind,
    why: HoldReason,
    err: OpError,
    now: Timestamp,
    retention: std::time::Duration,
) -> heimdall_store::Result<()> {
    let mut updated = ctx.record.clone();
    updated.updated_at = now;
    updated.hold = Some(EnrollmentHold {
        reason: why,
        evidence_based: false,
    });
    move_ctx(tx, emit, ctx, kind, &updated)?;
    settle_open(tx, emit, &mut ctx.op, &err, now, retention)
}

/// A removal or rollback removed the line: `removed` / `verification_failed`, the
/// CA leaves the pair's issuing set, and the operation settles.
///
/// ⟨W-RC1, rulings 17 and 19⟩ `unmarked`: the lines of the registry, as the removal left
/// it, that are identical to the line without its marker. The record keeps them for the
/// result's note and the doctor; a rollback's error names them too.
fn removal_confirmed(
    tx: &mut Txn<'_>,
    emit: &mut Emit,
    ctx: &mut Ctx,
    unmarked: Vec<u64>,
    now: Timestamp,
    retention: std::time::Duration,
) -> heimdall_store::Result<()> {
    let rollback = ctx.record.state == EnrollmentState::RollbackPending;
    let event = match ctx.record.state {
        EnrollmentState::RollbackUnknown | EnrollmentState::RemoveUnknown => {
            EnrollmentEventKind::ReconcileApplied
        }
        _ => EnrollmentEventKind::RemovalConfirmed,
    };
    let rollback = rollback || ctx.record.state == EnrollmentState::RollbackUnknown;
    let mut updated = ctx.record.clone();
    updated.updated_at = now;
    updated.hold = None;
    updated.unmarked_lines = unmarked;
    finish_removal(tx, emit, ctx, event, updated, now)?;
    if rollback {
        let mut message = "the verification failed and the line was rolled back: the registry is probably not the server's authoritative one, or certificates are unsupported".to_owned();
        if let Some(text) = unmarked_copy_sentence(&ctx.record) {
            message.push_str("; ");
            message.push_str(&text);
        }
        let err = OpError::new(Code::CapabilityUnavailable, message)
            .with_reason(reason::VERIFICATION_FAILED)
            .with_effect(EffectStatus::Applied);
        settle_open(tx, emit, &mut ctx.op, &err, now, retention)
    } else {
        let data = serde_json::to_value(result_for(&ctx.record, Some(&ctx.alias), None))
            .map_err(|_| store_conflict("result"))?;
        settle_ok(tx, emit, &mut ctx.op, data, now, retention)
    }
}

/// ⟨W-RC1, ruling 17⟩ The unmarked copies the reconcile's latest full reading holds.
fn reconcile_unmarked(journal: &Journal) -> Vec<u64> {
    journal
        .inspection
        .as_ref()
        .map(|i| i.unmarked_lines.clone())
        .unwrap_or_default()
}

/// ⟨W-RC1, ruling 19⟩ The sentence a rollback's error adds when it left an identical line
/// without the marker: the registry and the line numbers, never the line.
fn unmarked_copy_sentence(record: &EnrollmentRecord) -> Option<String> {
    if record.unmarked_lines.is_empty() {
        return None;
    }
    let lines: Vec<String> = record.unmarked_lines.iter().map(u64::to_string).collect();
    let noun = if lines.len() == 1 { "line" } else { "lines" };
    Some(format!(
        "an identical line without Heimdall's marker remains ({}, {noun} {}) and grants the same access; Heimdall did not write it and did not remove it",
        record.registry.path_display,
        lines.join(", ")
    ))
}

/// ⟨ADR-0008 §17.31 item 3; W5-C03⟩ The one post-removal finalization every route to a
/// confirmed removal of the line uses (the removal and rollback steps, a removal that
/// found nothing to remove, reconcile's `applied`, and manual recovery's line absent),
/// each with its own `event` and `updated` record, in the caller's transaction:
/// * ⟨§17.29 item 2, §17.30 items 2-3⟩ a removal admitted from `withdrawn` or
///   `abandoned` (its persisted removal origin, §17.30 item 5) clears the `late_write`
///   residual in the same transaction as the record's move, when the removal's own
///   reading settles it (D5 §6.7; `verify::removal_settles_late_write`); otherwise the
///   residual is kept;
/// * the record moves (`event`);
/// * ⟨§17.29 items 9-10⟩ the CA leaves the pair's issuing set unless another enrollment
///   of the pair under it is still `verified` or `reverifying`.
fn finish_removal(
    tx: &mut Txn<'_>,
    emit: &mut Emit,
    ctx: &mut Ctx,
    event: EnrollmentEventKind,
    mut updated: EnrollmentRecord,
    now: Timestamp,
) -> heimdall_store::Result<()> {
    if ctx.foreign.is_none()
        && let Some(residual) = &ctx.record.late_write
        && ctx.record.removal_origin.as_ref().is_some_and(|o| {
            matches!(
                o.state,
                EnrollmentState::Withdrawn | EnrollmentState::Abandoned
            )
        })
        && super::verify::removal_settles_late_write(&ctx.journal, residual)
    {
        updated.late_write = None;
    }
    move_ctx(tx, emit, ctx, event, &updated)?;
    if ctx.foreign.is_none() {
        let pair = pair_of(&ctx.record);
        let still_trusted = tx.enrollments_for_pair(&pair)?.iter().any(|o| {
            o.id != ctx.record.id
                && o.ca_fingerprint == ctx.record.ca_fingerprint
                && matches!(
                    o.state,
                    EnrollmentState::Verified | EnrollmentState::Reverifying
                )
        });
        if !still_trusted {
            tx.remove_issuing_ca(&pair, &ctx.record.ca_fingerprint, now)?;
        }
    }
    Ok(())
}

/// The reconcile's purpose for the uncertain step.
fn reconcile_purpose(u: &UncertainStep) -> ReconcilePurpose {
    match (u.stage, u.purpose) {
        (RemoteStage::Bootstrap, _) => ReconcilePurpose::Bootstrap,
        (_, StepPurpose::Rollback) => ReconcilePurpose::Rollback,
        (_, StepPurpose::Removal) => ReconcilePurpose::Removal,
        _ => ReconcilePurpose::Append,
    }
}

fn lock_view(f: Option<FenceFact>) -> LockView {
    match f {
        None => LockView::None,
        Some(FenceFact::None) => LockView::None,
        Some(FenceFact::Other) => LockView::Other,
        Some(FenceFact::Gone) => LockView::Ours(OurLock::Gone),
        Some(FenceFact::Alive {
            not_after_passed,
            terminated,
        }) => LockView::Ours(OurLock::Alive {
            not_after_passed,
            terminated,
        }),
        Some(FenceFact::Unproven { .. }) => LockView::Ours(OurLock::Unproven {
            signals: heimdall_registry::fence::FenceSignals::None,
        }),
    }
}

fn fence_fact(v: LockView) -> FenceFact {
    match v {
        LockView::Ours(OurLock::Gone) => FenceFact::Gone,
        LockView::Ours(OurLock::Alive {
            not_after_passed,
            terminated,
        }) => FenceFact::Alive {
            not_after_passed,
            terminated,
        },
        LockView::Ours(OurLock::Unproven { signals }) => FenceFact::Unproven {
            terminated: signals.any(),
        },
        LockView::Other => FenceFact::Other,
        _ => FenceFact::None,
    }
}

/// A reconcile step's result (D5 §6.7: fencing first, then the table).
fn record_reconcile(
    tx: &mut Txn<'_>,
    emit: &mut Emit,
    ctx: &mut Ctx,
    r: &Recording<'_>,
) -> heimdall_store::Result<bool> {
    let now = r.now;
    let marker = ctx.record.marker.clone();
    let Some(rec_fact) = ctx.journal.reconcile.clone() else {
        return Ok(false);
    };
    let Some(u) = ctx.journal.uncertain.clone() else {
        ctx.journal.reconcile = None;
        put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
        return Ok(false);
    };
    let Some(line) = line_of(ctx) else {
        return Err(store_conflict("the registry line"));
    };
    let mut fence = rec_fact.fence;
    // ⟨M09 T03A-01⟩ This step's full reading, when it is an inspect: the stored reading
    // keeps only our marker lines, and an unmarked copy of the line must be seen.
    let mut fresh_full: Option<Inspection> = None;
    match r.issued.stage {
        RemoteStage::Inspect => {
            tx.append_stage_receipt(
                &ctx.op.id,
                &receipt(
                    enrollment_stage::INSPECT_OBSERVED,
                    now,
                    EffectReceipt::NotAttempted,
                ),
            )?;
            let reading = (r.class == StepClass::Confirmed)
                .then(|| {
                    hm1::parse(r.stdout.as_bytes())
                        .ok()
                        .and_then(|rec| Inspection::from_record(&rec, &marker).ok())
                })
                .flatten();
            if let Some(reading) = reading {
                ctx.journal.inspection =
                    Some(inspect_fact(&reading, &marker, line_of(ctx).as_deref(), r));
                fresh_full = Some(reading);
            }
        }
        RemoteStage::Fence => {
            let reading = hm1::parse(r.stdout.as_bytes())
                .ok()
                .and_then(|rec| FenceReading::from_record(&rec, r.exit_status).ok());
            // §17.10 item 4: the audit keeps what the fence decided and sent.
            let audit = serde_json::json!({
                "lock_token": u.token,
                "terminate": r.issued.terminate,
                "exit_status": r.exit_status,
                "decisions": reading.as_ref().map(|f| f.decisions.iter().map(|d| format!("{d:?}").to_ascii_lowercase()).collect::<Vec<_>>()),
                "signals": reading.as_ref().map(|f| f.signals.as_str()),
                "holder": reading.as_ref().and_then(|f| f.holder.as_ref().map(heimdall_registry::classify::HolderRecord::render)),
            });
            tx.append_stage_receipt(
                &ctx.op.id,
                &receipt(
                    "enroll.fence",
                    now,
                    EffectReceipt::Confirmed {
                        adapter: adapter("fence"),
                        credential_ref: audit.to_string(),
                    },
                ),
            )?;
            let view = match &reading {
                Some(f) => f.lock_view(r.issued.terminate),
                None => LockView::Ours(OurLock::Unproven {
                    signals: heimdall_registry::fence::FenceSignals::TermKill,
                }),
            };
            fence = Some(fence_fact(view));
            if matches!(view, LockView::Ours(OurLock::Gone)) {
                // Gone: the link is removed; the next read is classified (inspect again).
                if let Some(i) = ctx.journal.inspection.as_mut() {
                    i.consumed = true;
                }
                ctx.journal.reconcile = Some(ReconcileFact { fence, ..rec_fact });
                put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
                return Ok(false);
            }
        }
        _ => {}
    }
    let stored = ctx.journal.inspection.as_ref().filter(|i| !i.consumed);
    let observation = match (stored, fresh_full) {
        (Some(_), Some(full)) => Observation::Inspected(Box::new(full)),
        (Some(i), None) => match parsed(i) {
            Some(p) => Observation::Inspected(Box::new(p)),
            None => Observation::Unavailable,
        },
        (None, _) => Observation::Unavailable,
    };
    // ⟨M09 T03A-01⟩ An uncertain append's own preimage tells the owner's copy of the
    // line (already there) from a short write of ours (after it).
    let preimage = if u.stage == RemoteStage::Append {
        append_preimage(&tx.stage_receipts(&ctx.op.id)?, &u.token)
    } else {
        None
    };
    let expected = ReconcileExpected {
        purpose: reconcile_purpose(&u),
        line: &line,
        step_token: &u.token,
        not_after_remote: u.not_after_remote,
        approval_valid: r.approval_valid,
        attended: rec_fact.attended,
        route_unchanged: true,
        after_manual_recovery: rec_fact.after_manual_recovery,
    };
    let view = FenceView {
        lock: lock_view(fence),
        attempts: ctx.journal.fence_attempts,
    };
    let class = classify_reconcile_after_append(&observation, &expected, view, preimage.as_ref());
    if class.counts_attempt() {
        ctx.journal.fence_attempts = ctx.journal.fence_attempts.saturating_add(1);
    }
    let mut updated = ctx.record.clone();
    updated.updated_at = now;
    let op_id = ctx.op.id.clone();
    let end_reconcile = |j: &mut Journal| {
        j.reconcile = None;
    };
    match class {
        ReconcileClass::Fence | ReconcileClass::Terminate => {
            let terminate = class == ReconcileClass::Terminate;
            ctx.journal.reconcile = Some(ReconcileFact {
                fence: Some(FenceFact::Alive {
                    not_after_passed: terminate,
                    terminated: false,
                }),
                ..rec_fact
            });
            // The next step is the fence on the same reading.
            put_journal(tx, &op_id, &ctx.journal, now)?;
            Ok(false)
        }
        ReconcileClass::Applied => {
            end_reconcile(&mut ctx.journal);
            ctx.journal.uncertain = None;
            put_journal(tx, &op_id, &ctx.journal, now)?;
            match expected.purpose {
                ReconcilePurpose::Append => {
                    // D5 §6.7: "Applied → `Confirmed`, then `applied_unverified`": the
                    // append's confirmation receipt, which the initial verification's
                    // own authority requires (§17.21 item 5).
                    append_confirmed(tx, ctx, now)?;
                    move_ctx(
                        tx,
                        emit,
                        ctx,
                        EnrollmentEventKind::ReconcileApplied,
                        &updated,
                    )?;
                    if !r.approval_valid {
                        let data = serde_json::to_value({
                            let mut res = result_for(&ctx.record, Some(&ctx.alias), None);
                            res.commands =
                                vec![format!("heimdall enroll verify {}", ctx.record.id)];
                            res
                        })
                        .map_err(|_| store_conflict("result"))?;
                        settle_ok(tx, emit, &mut ctx.op, data, now, r.retention)?;
                        return Ok(false);
                    }
                    Ok(true)
                }
                ReconcilePurpose::Bootstrap => {
                    // Present and checked: continue at E3 (no record event needed
                    // beyond leaving `outcome_unknown` through a redispatch).
                    ctx.journal.bootstrap_done = true;
                    move_ctx(
                        tx,
                        emit,
                        ctx,
                        EnrollmentEventKind::ReconcileRedispatch,
                        &updated,
                    )?;
                    put_journal(tx, &op_id, &ctx.journal, now)?;
                    Ok(false)
                }
                _ => {
                    // ⟨W-RC1, ruling 17⟩ The marked line is gone: removed. Any unmarked
                    // copy in this reading is named, never damage.
                    let kept = reconcile_unmarked(&ctx.journal);
                    removal_confirmed(tx, emit, ctx, kept, now, r.retention)?;
                    Ok(false)
                }
            }
        }
        ReconcileClass::Redispatch => {
            end_reconcile(&mut ctx.journal);
            ctx.journal.uncertain = None;
            ctx.journal.busy = 0;
            put_journal(tx, &op_id, &ctx.journal, now)?;
            move_ctx(
                tx,
                emit,
                ctx,
                EnrollmentEventKind::ReconcileRedispatch,
                &updated,
            )?;
            Ok(false)
        }
        ReconcileClass::Damaged => {
            end_reconcile(&mut ctx.journal);
            put_journal(tx, &op_id, &ctx.journal, now)?;
            hold(
                tx,
                emit,
                ctx,
                EnrollmentEventKind::ReconcileDamaged,
                HoldReason::RegistryLineDamaged,
                held_error(
                    reason::REGISTRY_LINE_DAMAGED,
                    "the registry holds a damaged, repeated or unmarked copy of Heimdall's line; check its exact bytes by hand",
                ),
                now,
                r.retention,
            )?;
            Ok(false)
        }
        ReconcileClass::ApprovalLapsed => {
            end_reconcile(&mut ctx.journal);
            put_journal(tx, &op_id, &ctx.journal, now)?;
            if let Some(n) = u.not_after_remote {
                updated.late_write = Some(LateWrite {
                    step_token: u.token.clone(),
                    not_after_remote: n,
                });
            }
            move_ctx(
                tx,
                emit,
                ctx,
                EnrollmentEventKind::ReconcileApprovalLapsed,
                &updated,
            )?;
            let err = OpError::new(
                Code::DecisionStale,
                "the line is absent and the enrollment's approval lapsed: the enrollment is withdrawn",
            )
            .with_reason(reason::APPROVAL_LAPSED)
            .with_effect(EffectStatus::None);
            settle_open(tx, emit, &mut ctx.op, &err, now, r.retention)?;
            Ok(false)
        }
        ReconcileClass::HolderUnresolved => {
            end_reconcile(&mut ctx.journal);
            put_journal(tx, &op_id, &ctx.journal, now)?;
            updated.hold = Some(EnrollmentHold {
                reason: HoldReason::LockHolderUnresolved,
                evidence_based: false,
            });
            move_ctx(
                tx,
                emit,
                ctx,
                EnrollmentEventKind::HolderUnresolved,
                &updated,
            )?;
            Ok(false)
        }
        ReconcileClass::ManualRecoveryLinePresent | ReconcileClass::ManualRecoveryLineAbsent => {
            end_reconcile(&mut ctx.journal);
            ctx.journal.uncertain = None;
            put_journal(tx, &op_id, &ctx.journal, now)?;
            let purpose = match expected.purpose {
                ReconcilePurpose::Rollback => RecoveryPurpose::Rollback,
                ReconcilePurpose::Removal => RecoveryPurpose::Removal,
                _ => RecoveryPurpose::Append,
            };
            let present = class == ReconcileClass::ManualRecoveryLinePresent;
            let event = if present {
                EnrollmentEventKind::ManualRecoveryLinePresent {
                    hold: HoldKind::LockHolderUnresolved,
                    purpose,
                }
            } else {
                EnrollmentEventKind::ManualRecoveryLineAbsent {
                    hold: HoldKind::LockHolderUnresolved,
                    purpose,
                }
            };
            if !present
                && purpose == RecoveryPurpose::Append
                && let Some(n) = u.not_after_remote
            {
                updated.late_write = Some(LateWrite {
                    step_token: u.token.clone(),
                    not_after_remote: n,
                });
            }
            if present && purpose == RecoveryPurpose::Append {
                updated.hold = None;
                append_confirmed(tx, ctx, now)?;
            }
            if !present && purpose != RecoveryPurpose::Append {
                // ⟨§17.31 item 3⟩ The line of a removal or rollback is absent: the
                // shared post-removal finalization, with manual recovery's own event.
                // ⟨W-RC1, ruling 17⟩ Any unmarked copy left is named.
                updated.unmarked_lines = reconcile_unmarked(&ctx.journal);
                finish_removal(tx, emit, ctx, event, updated, now)?;
            } else {
                move_ctx(tx, emit, ctx, event, &updated)?;
            }
            let data = serde_json::to_value(result_for(&ctx.record, Some(&ctx.alias), None))
                .map_err(|_| store_conflict("result"))?;
            if ctx.record.state.is_final() || ctx.record.state == EnrollmentState::AppliedUnverified
            {
                settle_ok(tx, emit, &mut ctx.op, data, now, r.retention)?;
            }
            Ok(false)
        }
        ReconcileClass::Unresolved(why) => {
            end_reconcile(&mut ctx.journal);
            put_journal(tx, &op_id, &ctx.journal, now)?;
            let _ = why;
            if matches!(
                ctx.record.state,
                EnrollmentState::OutcomeUnknown
                    | EnrollmentState::RollbackUnknown
                    | EnrollmentState::RemoveUnknown
            ) {
                move_ctx(
                    tx,
                    emit,
                    ctx,
                    EnrollmentEventKind::ReconcileUnresolved,
                    &updated,
                )?;
            }
            Ok(false)
        }
        _ => {
            end_reconcile(&mut ctx.journal);
            put_journal(tx, &op_id, &ctx.journal, now)?;
            Ok(false)
        }
    }
}

/// The `enroll.append` `Confirmed` receipt (effect = the marker) of a line found
/// present by a reconcile.
fn append_confirmed(tx: &mut Txn<'_>, ctx: &Ctx, now: Timestamp) -> heimdall_store::Result<()> {
    tx.append_stage_receipt(
        &ctx.op.id,
        &receipt(
            enrollment_stage::APPEND,
            now,
            EffectReceipt::Confirmed {
                adapter: adapter(&ctx.record.id.to_string()),
                credential_ref: ctx.record.marker.clone(),
            },
        ),
    )
}

/// Milliseconds of a duration (saturating).
pub(super) fn ms(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// `UnresolvedReason`'s registered answer, for the reconcile's caller.
#[allow(dead_code)]
fn unresolved_error(why: UnresolvedReason) -> OpError {
    match why {
        UnresolvedReason::Unreachable => OpError::new(
            Code::DestinationUnreachable,
            "the destination could not be read; the step stays uncertain",
        ),
        UnresolvedReason::NotAttended => OpError::new(
            Code::InteractionRequired,
            "a redispatch of the append needs an attended session",
        ),
        _ => OpError::new(
            Code::OutcomeUnknown,
            "the step stays uncertain; reconcile again later",
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::enrollment::StoredReading;
    use heimdall_registry::post_image::ImageDigest;

    const CA: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOv0";
    const MARKER: &str = "heimdall:enr_00112233445566778899aabbccddeeff";

    fn line() -> String {
        heimdall_registry::line::expected_line(CA, "hm:dst_1:deploy", MARKER).unwrap()
    }

    /// A full `inspect` reading of `content` (no lock).
    fn full(content: &[u8]) -> Inspection {
        let hex = hm1::encode_hex;
        let raw = format!(
            "HM1 ready\nHM1 v=1\nHM1 path_hex={}\nHM1 remote_now=200\nHM1 lock=none\n\
             HM1 dir=present\nHM1 dir_mode=drwx------\nHM1 dir_owner_self=yes\n\
             HM1 file=regular\nHM1 links=1\nHM1 mode=-rw-------\nHM1 owner_self=yes\n\
             HM1 size={}\nHM1 last_byte_newline={}\nHM1 marker_lines={}\n\
             HM1 content_hex={}\nHM1 status=ok\n",
            hex(b"/home/u/.ssh/authorized_keys"),
            content.len(),
            if content.ends_with(b"\n") {
                "yes"
            } else {
                "no"
            },
            heimdall_registry::line::marker_lines(content, MARKER),
            hex(content),
        );
        Inspection::from_record(&hm1::parse(raw.as_bytes()).unwrap(), MARKER).unwrap()
    }

    /// The stored (minimized) form of the same reading, as the journal keeps it.
    fn stored(content: &[u8]) -> Inspection {
        StoredReading::of(&full(content), MARKER, Some(&line()))
            .inspection(200)
            .unwrap()
    }

    /// ⟨M09 T03A-01⟩ A removal whose stored reading shows no marker line is not "already
    /// removed" on that alone: the stored reading drops an unmarked copy of the line (a
    /// short append write), so the decision waits for the full bytes, and a copy there with
    /// no marked line holds the removal (damaged) instead of confirming it. ⟨W-RC1, rulings
    /// 17 and 19⟩ With our marked line there, the removal (and the rollback, the same path)
    /// takes out only that line and keeps the copy. The reconcile classifies its own
    /// inspect on the full reading for the same reason: the stored one would read the copy
    /// as absent.
    #[test]
    fn a_removal_never_reads_an_unmarked_copy_as_removed() {
        let line = line();
        let auth = heimdall_registry::post_image::authorization_part(&line).unwrap();
        let pre = "# owner\n";
        let short = format!("{pre}{auth} heimdall:enr_0011\n");
        assert_eq!(
            removal_step(&stored(short.as_bytes()), Some(&line), None),
            RemovalStep::Inspect
        );
        assert_eq!(
            removal_step(
                &stored(short.as_bytes()),
                Some(&line),
                Some(short.as_bytes())
            ),
            RemovalStep::Damaged
        );
        let owners = format!("{pre}{auth}\n");
        assert_eq!(
            removal_step(
                &stored(owners.as_bytes()),
                Some(&line),
                Some(owners.as_bytes())
            ),
            RemovalStep::Damaged,
            "no marked line and an unmarked copy: held"
        );
        // ⟨W-RC1, ruling 17⟩ Our marked line beside an unmarked copy (the owner's, or one
        // that is not this enrollment's write): only the marked line goes.
        for kept in [&short, &owners] {
            let with_ours = format!("{kept}{line}\n");
            assert_eq!(
                removal_step(
                    &stored(with_ours.as_bytes()),
                    Some(&line),
                    Some(with_ours.as_bytes())
                ),
                RemovalStep::Remove {
                    pre: with_ours.clone().into_bytes(),
                    post: kept.as_bytes().to_vec(),
                }
            );
        }
        // Nothing of ours: removed. Our exact line: removed by a post-image.
        assert_eq!(
            removal_step(&stored(pre.as_bytes()), Some(&line), Some(pre.as_bytes())),
            RemovalStep::AlreadyRemoved
        );
        let ours = format!("{pre}{line}\n");
        assert_eq!(
            removal_step(&stored(ours.as_bytes()), Some(&line), Some(ours.as_bytes())),
            RemovalStep::Remove {
                pre: ours.clone().into_bytes(),
                post: pre.as_bytes().to_vec(),
            }
        );
        // The stored form loses the copy; the full one keeps it.
        let expected = ReconcileExpected {
            purpose: ReconcilePurpose::Append,
            line: &line,
            step_token: "0123456789abcdef0123456789abcdef",
            not_after_remote: Some(100),
            approval_valid: true,
            attended: true,
            route_unchanged: true,
            after_manual_recovery: false,
        };
        let view = FenceView {
            lock: LockView::Ours(OurLock::Gone),
            attempts: 0,
        };
        let classify = |i: Inspection| {
            classify_reconcile_after_append(
                &Observation::Inspected(Box::new(i)),
                &expected,
                view,
                None,
            )
        };
        assert_eq!(
            classify(stored(short.as_bytes())),
            ReconcileClass::Redispatch
        );
        assert_eq!(classify(full(short.as_bytes())), ReconcileClass::Damaged);
    }

    /// ⟨M09 T03A-01⟩ The append's preimage is found in the journal its issue wrote, by the
    /// append's token, whatever later journals (the reconcile's readings) hold.
    #[test]
    fn the_append_preimage_comes_from_its_issue_journal() {
        let now: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
        let pre = b"# owner\n";
        let fact = |content: &[u8]| InspectFact {
            registry: Some(crate::enrollment::RegistryDigest::of(content)),
            reading: StoredReading::of(&full(content), MARKER, Some(&line())),
            exit_status: 0,
            read_continuous_ms: 1,
            read_wall: now,
            boot_id: "b".into(),
            remote_now: 200,
            consumed: false,
            unmarked_lines: Vec::new(),
        };
        let issued = |stage: RemoteStage, token: &str| IssuedStep {
            stage,
            token: token.into(),
            purpose: StepPurpose::Append,
            issued_continuous_ms: 2,
            issued_wall: now,
            boot_id: "b".into(),
            timeout_ms: 1,
            hard_deadline_ms: 3,
            hard_deadline_wall: now,
            not_after_remote: Some(300),
            terminate: false,
            preimage: None,
            post_image: None,
            unmarked_lines: Vec::new(),
        };
        let journal = |j: &Journal| {
            receipt(
                super::super::JOURNAL_STAGE,
                now,
                EffectReceipt::Confirmed {
                    adapter: adapter("journal"),
                    credential_ref: serde_json::to_string(j).unwrap(),
                },
            )
        };
        let mut j = Journal {
            inspection: Some(fact(pre)),
            ..Journal::default()
        };
        let mut receipts = vec![journal(&j)];
        j.outstanding = Some(issued(RemoteStage::Inspect, "aa"));
        receipts.push(journal(&j));
        j.outstanding = Some(issued(RemoteStage::Append, "bb"));
        receipts.push(journal(&j));
        receipts.push(receipt(
            enrollment_stage::APPEND,
            now,
            EffectReceipt::NotAttempted,
        ));
        // The reconcile's reading replaces the journal's inspection.
        j.outstanding = Some(issued(RemoteStage::Inspect, "cc"));
        j.inspection = Some(fact(b"# owner\ncert-authority"));
        receipts.push(journal(&j));
        assert_eq!(append_preimage(&receipts, "bb"), Some(ImageDigest::of(pre)));
        assert_eq!(append_preimage(&receipts, "aa"), None);
        assert_eq!(append_preimage(&receipts, "dd"), None);
    }

    /// ⟨M09 T03A-04⟩ A removal or rollback that meets a registry over the size bound
    /// (`inspect` or `remove` exit 31) is held for deletion by hand, as a refused rewrite
    /// is; other results leave the removal to retry.
    #[test]
    fn a_too_large_registry_holds_the_removal_as_not_rewritable() {
        let too_large = StepClass::NotApplied(NotAppliedReason::TooLarge);
        assert!(removal_not_rewritable(RemoteStage::Inspect, too_large));
        assert!(removal_not_rewritable(RemoteStage::Remove, too_large));
        assert!(removal_not_rewritable(
            RemoteStage::Remove,
            StepClass::NotApplied(NotAppliedReason::Refused)
        ));
        assert!(removal_not_rewritable(RemoteStage::Remove, StepClass::Held));
        assert!(!removal_not_rewritable(
            RemoteStage::Inspect,
            StepClass::NotApplied(NotAppliedReason::Refused)
        ));
        assert!(!removal_not_rewritable(
            RemoteStage::Remove,
            StepClass::NotApplied(NotAppliedReason::Busy)
        ));
        assert!(!removal_not_rewritable(
            RemoteStage::Remove,
            StepClass::Uncertain
        ));
        let err = not_rewritable_error();
        assert_eq!(err.reason.as_deref(), Some(reason::REGISTRY_NOT_REWRITABLE));
    }

    /// ⟨C6 A2, ruling 81⟩ A removal's `xattrs_not_reproduced` names reach the journal;
    /// a step without the key leaves nothing, and a malformed stdout is no report.
    #[test]
    fn a_rename_s_unreproduced_attributes_are_read_from_its_output() {
        let out = "HM1 ready\nHM1 v=1\nHM1 xattrs_not_reproduced=com.apple.provenance\nHM1 status=renamed\n";
        assert_eq!(
            xattrs_not_reproduced(out),
            Some(vec!["com.apple.provenance".to_owned()])
        );
        assert_eq!(
            xattrs_not_reproduced("HM1 ready\nHM1 v=1\nHM1 status=renamed\n"),
            None
        );
        assert_eq!(xattrs_not_reproduced("garbage"), None);
        let journal = crate::enrollment::Journal {
            xattrs_not_reproduced: vec!["com.apple.provenance".to_owned()],
            ..Default::default()
        };
        let text = serde_json::to_string(&journal).unwrap();
        assert!(text.contains("\"xattrs_not_reproduced\":[\"com.apple.provenance\"]"));
        let back: crate::enrollment::Journal = serde_json::from_str(&text).unwrap();
        assert_eq!(back, journal);
        // An older journal without the field reads as empty.
        let old: crate::enrollment::Journal = serde_json::from_str("{}").unwrap();
        assert!(old.xattrs_not_reproduced.is_empty());
    }
}
