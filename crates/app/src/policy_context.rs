//! ⟨M05⟩ Policy resolution by context on every path (ADR-0011 §10 item 1; ADR-0006
//! revision 5 §17 item 3). The pure rule is `heimdall_domain::policy::{applicable_policies,
//! resolve_policy}`; this module reads its inputs from the store for a grant and for the
//! environment-level (personal) paths, so no caller selects policies by ID or across
//! contexts.

use std::collections::{HashMap, HashSet};

use heimdall_contract::ids::{EnvironmentId, ProfileId};
use heimdall_contract::managed::ConnectionPolicy;
use heimdall_domain::grant::GrantOrigin;
use heimdall_domain::policy::{
    PolicyContext, StandingPolicy, applicable_policies, strictest_connection_policy,
};
use heimdall_domain::scope::AccessPair;
use heimdall_store::Txn;

/// The context a grant was resolved in: its origin's recorded workspace, personal when
/// absent (every M01–M03 grant) or when the origin is missing.
#[must_use]
pub fn grant_context(origin: Option<&GrantOrigin>) -> PolicyContext {
    PolicyContext::of_recorded(origin.and_then(|o| o.workspace.as_ref()))
}

/// The standing policies applicable to a grant: those naming its origin's profile and the
/// grant's **own** environment (ADR-0010 §9 item 1: per environment), filtered to its
/// recorded context. Empty without an origin.
///
/// # Errors
/// A store error.
pub fn grant_policies(
    tx: &Txn<'_>,
    environment: &EnvironmentId,
    origin: Option<&GrantOrigin>,
) -> heimdall_store::Result<Vec<StandingPolicy>> {
    let Some(o) = origin else {
        return Ok(Vec::new());
    };
    let all = tx.policies_for(&o.profile, environment)?;
    Ok(applicable_policies(&all, &grant_context(origin)))
}

/// The policies applicable to `profile` in `context` in `environment`.
///
/// # Errors
/// A store error.
pub fn policies_in(
    tx: &mut Txn<'_>,
    profile: &ProfileId,
    environment: &EnvironmentId,
    context: &PolicyContext,
) -> heimdall_store::Result<Vec<StandingPolicy>> {
    let all = tx.policies_for(profile, environment)?;
    Ok(applicable_policies(&all, context))
}

/// The personal policies for currently defined profiles in this environment,
/// in ID order. Pinned snapshots of removed profiles do not count (ADR-0011 §5.2).
pub(crate) fn environment_level_policies(
    tx: &Txn<'_>,
    environment: &EnvironmentId,
) -> heimdall_store::Result<Vec<StandingPolicy>> {
    let profiles: HashSet<_> = tx.profiles()?.into_iter().map(|p| p.id).collect();
    if profiles.is_empty() {
        return Ok(Vec::new());
    }
    let mut policies = tx.policies()?;
    policies.retain(|p| profiles.contains(&p.profile) && p.environments.contains(environment));
    Ok(applicable_policies(&policies, &PolicyContext::Personal))
}

/// Effective connection settings for ordinary SSH aliases, shared by the
/// setup preview and destination listing (ADR-0008 §17.25 item 19).
/// Read the policies once and keep only pairs needed by this page. A pair
/// with no covering policy has no entry. The first policy supplies both
/// fields, since starting with the default would always disable multiplexing.
///
/// # Errors
/// Returns a store error if the profiles or policies cannot be read.
pub fn pair_connection_policies<'a>(
    tx: &Txn<'_>,
    environment: &EnvironmentId,
    pairs: impl IntoIterator<Item = &'a AccessPair>,
) -> heimdall_store::Result<HashMap<AccessPair, ConnectionPolicy>> {
    let requested: HashSet<_> = pairs.into_iter().collect();
    let mut merged = HashMap::new();
    if requested.is_empty() {
        return Ok(merged);
    }
    for policy in environment_level_policies(tx, environment)? {
        for pair in policy.scope.pairs {
            if requested.contains(&pair) {
                merged
                    .entry(pair)
                    .and_modify(|current| {
                        *current = strictest_connection_policy(*current, policy.connection)
                    })
                    .or_insert(policy.connection);
            }
        }
    }
    Ok(merged)
}
