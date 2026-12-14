//! Passive access listings. An owner sees the environment's grants, but
//! paired owners still see only their client's bindings (ADR-0012 §3.7).
//! No binding or request ID confers authority.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use heimdall_contract::ids::GrantId;
use heimdall_contract::{GrantState, Timestamp};
use heimdall_domain::binding::{BindingRecord, may_act_on};
use heimdall_domain::grant::GrantSnapshot;
use heimdall_domain::principal::CallerContext;
use heimdall_domain::revocation::{PendingRemoteRevocation, RemoteObligation, RemotePendingReason};
use heimdall_store::{Result, Txn};
use serde_json::{Value, json};

use super::pages_m07::{Rows, keyset_map};

pub(super) fn bindings(tx: &Txn<'_>, caller: &CallerContext, rows: Rows) -> Result<Value> {
    let visible = |b: &BindingRecord| may_act_on(b, caller);
    let bindings = match rows {
        Rows::All => tx
            .live_grant_bindings()?
            .into_iter()
            .filter(visible)
            .collect(),
        Rows::Pick { ids, .. } => tx
            .selected_live_grant_bindings(&ids)?
            .into_iter()
            .filter(visible)
            .collect(),
        Rows::After { after, take } => keyset_map(
            after.as_deref(),
            take,
            |after, take| tx.live_grant_bindings_after(after, take),
            |b| b.id.to_string(),
            |b| Ok(visible(&b).then_some(b)),
        )?,
    };
    let mut items = Vec::with_capacity(bindings.len());
    for b in bindings {
        let mut item = json!({
            "binding_id": b.id,
            "grant_id": b.grant,
            "work_id": b.work_id,
            "profile": b.profile,
            "profile_revision": b.profile_revision,
            "state": b.state,
            "created_at": b.created_at,
        });
        // M07 W10 Q7: inspect request uses the exact caller, including role.
        if b.owner == *caller
            && let Some(rid) = b.request_id
        {
            item["request_id"] = json!(rid);
        }
        items.push(item);
    }
    Ok(list("bindings", items))
}

pub(super) fn grants(tx: &Txn<'_>, caller: &CallerContext, rows: Rows) -> Result<Value> {
    let mut remote: BTreeMap<GrantId, RemoteView> = BTreeMap::new();
    for record in tx.remote_revocations()? {
        for grant in &record.grants {
            let view = RemoteView::of(&record, grant);
            let view = match remote.remove(grant) {
                Some(seen) => seen.combine(view),
                None => view,
            };
            remote.insert(grant.clone(), view);
        }
    }
    let cleanup: BTreeSet<_> = tx.cleanup_intents()?.into_iter().map(|i| i.grant).collect();

    let pending = remote
        .keys()
        .chain(cleanup.iter().filter(|id| !remote.contains_key(*id)));
    let pending: Vec<_> = pending.cloned().collect();
    let listed = grant_rows(tx, rows, &pending, caller)?;
    let mut items = Vec::with_capacity(listed.len());
    for g in listed {
        let mut item = json!({
            "grant_id": g.id,
            "state": g.state,
            "expires_at": g.deadline.effective,
            "parent": g.parent,
            "scope": g.scope,
        });
        if g.state == GrantState::Degraded
            && let Some(reason) = tx.grant_degradation(&g.id)?
        {
            item["degraded_reason"] = serde_json::to_value(reason)?;
        }
        if let Some(r) = remote.get(&g.id) {
            item["remote_pending"] = Value::Bool(true);
            if !r.reasons.is_empty() {
                item["remote_pending_reasons"] = serde_json::to_value(&r.reasons)?;
            }
            item["remote_retries"] = json!({
                "attempts": r.attempts,
                "last_attempt_at": r.last_attempt_at,
                "stopped": r.stopped,
            });
        }
        if cleanup.contains(&g.id) {
            item["cleanup_pending"] = Value::Bool(true);
        }
        items.push(item);
    }
    Ok(list("grants", items))
}

/// For a limited role, check only the bindings of this batch. Keep each
/// hidden row's ID until the page cursor has advanced past it.
fn check_limited_grants(
    tx: &Txn<'_>,
    caller: &CallerContext,
    grants: Vec<GrantSnapshot>,
) -> Result<Vec<(GrantSnapshot, bool)>> {
    let ids: Vec<_> = grants.iter().map(|g| &g.id).collect();
    let visible: HashSet<_> = tx
        .referenced_bindings(&ids)?
        .into_iter()
        .filter(|b| may_act_on(b, caller))
        .map(|b| b.grant)
        .collect();
    Ok(grants
        .into_iter()
        .map(|g| {
            let allowed = visible.contains(&g.id);
            (g, allowed)
        })
        .collect())
}

/// Include ended grants with pending work (ADR-0006 §13.13, §13.20).
/// Whole reads keep the original order of live, remote, then cleanup only.
/// A page continues past hidden grants until it fills or reaches the end.
fn grant_rows(
    tx: &Txn<'_>,
    rows: Rows,
    pending: &[GrantId],
    caller: &CallerContext,
) -> Result<Vec<GrantSnapshot>> {
    let listed = match rows {
        Rows::After { after, take } => {
            if caller.is_owner() {
                return tx.listed_grants_after(after.as_deref(), take, pending);
            }
            return keyset_map(
                after.as_deref(),
                take,
                |after, take| {
                    check_limited_grants(tx, caller, tx.listed_grants_after(after, take, pending)?)
                },
                |(g, _)| g.id.to_string(),
                |(g, allowed)| Ok(allowed.then_some(g)),
            );
        }
        Rows::All => {
            let mut listed = tx.live_grants()?;
            for id in pending {
                if let Some(g) = tx.grant(id)?
                    && g.state.is_terminal()
                {
                    listed.push(g);
                }
            }
            listed
        }
        Rows::Pick { ids, .. } => {
            let mut listed = Vec::new();
            for id in ids.into_iter().collect::<BTreeSet<_>>() {
                if let Ok(id) = GrantId::parse(&id)
                    && let Some(g) = tx.grant(&id)?
                    && (!g.state.is_terminal() || pending.contains(&id))
                {
                    listed.push(g);
                }
            }
            listed
        }
    };
    if caller.is_owner() {
        return Ok(listed);
    }
    Ok(check_limited_grants(tx, caller, listed)?
        .into_iter()
        .filter_map(|(g, allowed)| allowed.then_some(g))
        .collect())
}

fn list(key: &str, items: Vec<Value>) -> Value {
    let mut result = json!({});
    result[key] = Value::Array(items);
    result
}

/// ⟨r2.10⟩ What `inspect grants` shows of one grant's pending remote part: its own
/// obligations' highest attempt count (ADR-0006 §13.13 item 3), the record's last
/// round, whether its retries stopped (the record, or every obligation of the
/// grant at its cap) and why its obligations are still pending.
///
/// ⟨r2.12⟩ ADR-0006 §13.15 item 2 (review round 5 U01): a grant can be covered by
/// several records (a delegated child is in its own root's record and in an
/// ancestor's); its view combines all of them ([`RemoteView::combine`]).
struct RemoteView {
    attempts: u32,
    last_attempt_at: Timestamp,
    stopped: bool,
    /// Every reason present, each once, in first-seen order.
    reasons: Vec<RemotePendingReason>,
}

impl RemoteView {
    /// The view of `grant` from the one record `r` that covers it.
    fn of(r: &PendingRemoteRevocation, grant: &GrantId) -> Self {
        let own: Vec<&RemoteObligation> =
            r.obligations.iter().filter(|o| &o.grant == grant).collect();
        let mut reasons = Vec::new();
        for reason in own.iter().filter_map(|o| o.reason) {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
        Self {
            attempts: own
                .iter()
                .map(|o| r.obligation_attempts(o))
                .max()
                .unwrap_or(r.attempts),
            last_attempt_at: r.last_attempt_at,
            stopped: r.stopped || (!own.is_empty() && own.iter().all(|o| o.stopped)),
            reasons,
        }
    }

    /// ⟨r2.12⟩ §13.15 item 2: two records' views of one grant, combined: stopped
    /// only if every remaining obligation of both is, every reason of either, the
    /// highest attempt count and the latest round.
    fn combine(mut self, other: Self) -> Self {
        self.attempts = self.attempts.max(other.attempts);
        self.last_attempt_at = self.last_attempt_at.max(other.last_attempt_at);
        self.stopped = self.stopped && other.stopped;
        for reason in other.reasons {
            if !self.reasons.contains(&reason) {
                self.reasons.push(reason);
            }
        }
        self
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// ⟨r2.12⟩ ADR-0006 §13.15 item 2: combining the views of the records that
    /// cover one grant is independent of their order: stopped only if both are,
    /// every reason of either (each once), the highest count and the latest round.
    #[test]
    fn remote_views_combine_whatever_the_record_order() {
        let at = |s: &str| -> Timestamp { s.parse().unwrap() };
        let view = |attempts, last: &str, stopped, reasons: &[RemotePendingReason]| RemoteView {
            attempts,
            last_attempt_at: at(last),
            stopped,
            reasons: reasons.to_vec(),
        };
        let unavailable = RemotePendingReason::AdapterUnavailable;
        let capped = || view(3, "2026-10-02T00:00:10Z", true, &[]);
        let retryable = || view(1, "2026-10-02T00:01:00Z", false, &[unavailable]);
        for v in [capped().combine(retryable()), retryable().combine(capped())] {
            assert_eq!(v.attempts, 3);
            assert_eq!(v.last_attempt_at, at("2026-10-02T00:01:00Z"));
            assert!(!v.stopped, "one obligation remains retryable");
            assert_eq!(v.reasons, vec![unavailable]);
        }
        let both = capped().combine(view(2, "2026-10-02T00:00:01Z", true, &[unavailable]));
        assert!(both.stopped, "every obligation stopped");
        let twice = retryable().combine(retryable());
        assert_eq!(twice.reasons, vec![unavailable], "each reason once");
    }
}
