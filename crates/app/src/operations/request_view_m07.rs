//! ⟨rev7; M07 W10 Q7; ADR-0006 §19.5 Q7⟩ What became of a request: `inspect request
//! <REQUEST_ID>` (`RequestView`) and the selector of `release --request-ref`, both answered from
//! the caller's own idempotency records.
//!
//! * **Scope:** the caller's exact idempotency namespace (the key's `CallerContext`, role
//!   included), never the ownership check: the local owner's global access does not apply, so
//!   the view is no oracle. Another caller's request ID answers `not_found`.
//! * **Bounded:** one primary-key lookup per journaled kind (`Txn::idempotency_record`) and one
//!   per fence digest (`Txn::request_fence`); no scan.
//! * **Which record** (a request ID names one request per kind plus the marked launch pairing,
//!   §19.5 Q2): with a marked first step (an `ensure` or `delegate` with `launch_step`), the
//!   `bind` record if there is one, else that first step's; otherwise the most recently created
//!   record (its stored `created_at`), ties by operation ID. `state`, `code` and
//!   `operation_id` come from that one record.
//! * A record past its retention (`expires_at <= now`, purged or not) is absent; a fenced key
//!   (`request_fences`, answered) is `completed` with the fence's code (`REQUEST_STALE`); a key
//!   whose fence answers as expired is absent too.
//! * A request forwarded to a runner is keyed only there: on the controller it is absent.

use heimdall_contract::Timestamp;
use heimdall_contract::envelope::EffectStatus;
use heimdall_contract::ids::{BindingId, OperationId, RequestId};
use heimdall_contract::lifecycle::RestoreEpoch;
use heimdall_contract::request_state::{RequestState, RequestView};
use heimdall_contract::{Code, OperationState};
use heimdall_domain::idempotency::IdempotencyKey;
use heimdall_domain::operation::{OperationKind, OperationRecord};
use heimdall_domain::principal::CallerContext;
use heimdall_store::Txn;
use heimdall_store::fence::{FenceVerdict, idempotency_digest};

use super::OpError;

/// The kinds a request ID is journaled under: every [`OperationKind`] except the four that are
/// never journaled (`cancel`, `release`, `policy`, `probe`).
const JOURNALED: [OperationKind; 11] = [
    OperationKind::Ensure,
    OperationKind::Bind,
    OperationKind::Delegate,
    OperationKind::Revoke,
    OperationKind::SetupApply,
    OperationKind::SetupRollback,
    OperationKind::SetupRepair,
    OperationKind::Catalog,
    OperationKind::EnrollmentApply,
    OperationKind::EnrollmentVerify,
    OperationKind::EnrollmentRemove,
];

/// One live record of the caller's request ID, of one kind.
#[derive(Debug, Clone)]
pub(super) struct Found {
    kind: OperationKind,
    /// The operation the record names (`None` only for a fence whose key has no record).
    op: Option<OperationRecord>,
    /// The record's creation time (a fence with no record: the fence's).
    created_at: Timestamp,
    /// The fence's code when the key is fenced and the fence answers.
    fenced: Option<Code>,
    /// The epoch the request ID is held under.
    epoch: RestoreEpoch,
    /// Whether it is a launch's marked first step.
    marked: bool,
}

impl Found {
    fn operation_id(&self) -> Option<&OperationId> {
        self.op.as_ref().map(|o| &o.id)
    }

    /// Creation order: the stored `created_at`, then the operation ID.
    fn order(&self) -> (Timestamp, Option<&str>) {
        (
            self.created_at,
            self.operation_id().map(OperationId::as_str),
        )
    }
}

/// The record the rule selects, and the launch's marked first step when there is one.
#[derive(Debug, Clone)]
pub(super) struct Selected {
    chosen: Found,
    first_step: Option<Found>,
}

/// Every live record of `request_id` in `caller`'s exact namespace, and the one the rule
/// selects. `None`: none (never received by this caller, or past retention).
///
/// # Errors
/// A store error.
pub(super) fn select(
    tx: &mut Txn<'_>,
    caller: &CallerContext,
    request_id: &RequestId,
    now: Timestamp,
) -> heimdall_store::Result<Option<Selected>> {
    let mut found = Vec::new();
    for kind in JOURNALED {
        let key = IdempotencyKey {
            caller: caller.clone(),
            kind,
            request_id: request_id.clone(),
        };
        let record = tx.idempotency_record(&key)?;
        let fence = tx.request_fence(&idempotency_digest(&key)?)?;
        let fenced = match fence.as_ref().map(|f| f.verdict(now)) {
            Some(FenceVerdict::Answer(detail)) => Some(detail.code),
            // Past the fenced key's retention: as any expired key.
            Some(FenceVerdict::Expired) => continue,
            Some(FenceVerdict::Lapsed) | None => None,
        };
        let live = record
            .as_ref()
            .filter(|r| fenced.is_some() || r.expires_at.is_none_or(|e| e > now));
        let op = match live {
            Some(r) => tx.operation(&r.operation_id)?,
            None => None,
        };
        let (created_at, epoch) = match (fence.as_ref().filter(|_| fenced.is_some()), live, &op) {
            (Some(f), r, _) => (r.map_or(f.created_at, |r| r.created_at), f.epoch),
            (None, Some(r), Some(_)) => (
                r.created_at,
                tx.idempotency_request_epoch(&key)?
                    .unwrap_or(RestoreEpoch(0)),
            ),
            (None, _, _) => continue,
        };
        let marked = matches!(kind, OperationKind::Ensure | OperationKind::Delegate)
            && match &op {
                Some(o) => tx.recovery_intent(&o.id)?.is_some_and(|i| {
                    i.request
                        .get(heimdall_domain::idempotency::LAUNCH_STEP_EXTRA)
                        == Some(&serde_json::Value::Bool(true))
                }),
                None => false,
            };
        found.push(Found {
            kind,
            op,
            created_at,
            fenced,
            epoch,
            marked,
        });
    }
    Ok(choose(found))
}

/// The rule over the live records: a marked first step selects the `bind` if there is one,
/// else itself; otherwise the most recently created record, ties by operation ID.
fn choose(found: Vec<Found>) -> Option<Selected> {
    let latest =
        |it: &mut dyn Iterator<Item = &Found>| it.max_by(|a, b| a.order().cmp(&b.order())).cloned();
    if let Some(first) = latest(&mut found.iter().filter(|f| f.marked)) {
        let chosen = found
            .iter()
            .find(|f| f.kind == OperationKind::Bind)
            .cloned()
            .unwrap_or_else(|| first.clone());
        return Some(Selected {
            chosen,
            first_step: Some(first),
        });
    }
    latest(&mut found.iter()).map(|chosen| Selected {
        chosen,
        first_step: None,
    })
}

/// `inspect request`'s view of `selected`; `current` is the store's epoch, a `not_found`
/// answer's.
pub(super) fn view(selected: Option<&Selected>, current: RestoreEpoch) -> RequestView {
    let Some(s) = selected else {
        return RequestView {
            state: RequestState::NotFound,
            operation_id: None,
            code: None,
            request_epoch: current,
        };
    };
    let f = &s.chosen;
    let (state, code) = match (&f.fenced, &f.op) {
        (Some(code), _) => (RequestState::Completed, Some(code.clone())),
        (None, Some(op)) if op.state.is_settled() => (RequestState::Completed, op.code.clone()),
        (None, _) => (RequestState::InProgress, None),
    };
    RequestView {
        state,
        operation_id: f.operation_id().cloned(),
        code,
        request_epoch: f.epoch,
    }
}

/// `release --request-ref`'s target: the binding the request under the ID made (a launch's: its
/// marked first step's binding, which its `bind` names; an `ensure`'s or `delegate`'s: its
/// binding). Every refusal is `NOT_FOUND` with effect `none` (ADR-0006 §19.5 Q7).
///
/// # Errors
/// `NOT_FOUND`: no record, or another caller's (no reason: no oracle); reason
/// `request_in_progress` (next `observe` with its operation) while the request runs; reason
/// `request_made_no_binding` (next `fix_request`) for a kind that makes no binding (a raw
/// `bind` included: release that binding by its ID), a first step that never completed or
/// was fenced, or one that completed without a binding.
pub(super) fn release_target(selected: Option<&Selected>) -> Result<BindingId, OpError> {
    let Some(s) = selected else {
        return Err(OpError::new(
            Code::NotFound,
            "no request under this request ID was found, or it is not visible",
        )
        .with_resource("request", None)
        .with_effect(EffectStatus::None));
    };
    let f = s.first_step.as_ref().unwrap_or(&s.chosen);
    if !matches!(f.kind, OperationKind::Ensure | OperationKind::Delegate) {
        return Err(made_no_binding(
            "the request under this request ID made no binding; release the binding by its ID",
        ));
    }
    let op = match (&f.fenced, &f.op) {
        (None, Some(op)) => op,
        _ => {
            return Err(made_no_binding(
                "the request under this request ID never completed, so it made no binding",
            ));
        }
    };
    if !op.state.is_settled() {
        return Err(OpError::new(
            Code::NotFound,
            "the request under this request ID is still in progress; observe its operation",
        )
        .with_reason(heimdall_contract::envelope::reason::REQUEST_IN_PROGRESS)
        .with_next(heimdall_contract::envelope::NextAction {
            action: "observe".to_owned(),
            ..heimdall_contract::envelope::NextAction::default()
        })
        .with_operation(op.id.clone())
        .with_resource("operation", Some(op.id.to_string()))
        .with_effect(EffectStatus::None));
    }
    op.result
        .as_ref()
        .filter(|_| op.state == OperationState::Succeeded)
        .and_then(|r| r.get("binding_id"))
        .and_then(serde_json::Value::as_str)
        .and_then(|b| BindingId::parse(b).ok())
        .ok_or_else(|| made_no_binding("the request under this request ID did not make a binding"))
}

/// ⟨M07 W10 Q7; ADR-0006 §19.5 Q7⟩ The refusal of a release selector whose request made no
/// binding to release: `NOT_FOUND`, reason `request_made_no_binding`, next `fix_request` (the
/// code's default), effect `none`.
fn made_no_binding(message: &str) -> OpError {
    OpError::new(Code::NotFound, message.to_owned())
        .with_reason(heimdall_contract::envelope::reason::REQUEST_MADE_NO_BINDING)
        .with_effect(EffectStatus::None)
}

/// ⟨M07 W10 Q7⟩ The current epoch and the selection, read together.
///
/// # Errors
/// A store error.
pub(super) fn read_view(
    tx: &mut Txn<'_>,
    caller: &CallerContext,
    request_id: &RequestId,
    now: Timestamp,
) -> heimdall_store::Result<RequestView> {
    let selected = select(tx, caller, request_id, now)?;
    let current = tx.restore_epoch()?;
    Ok(view(selected.as_ref(), current))
}
