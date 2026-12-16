#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use heimdall_contract::GrantState::{self, *};
use heimdall_contract::request::DeadlineIntent;
use heimdall_domain::evidence::EnforcementEvidence;
use heimdall_domain::grant::AuthorizationSource;
use heimdall_domain::policy::PolicyRevision;
use heimdall_domain::scope::Scope;
use heimdall_domain::time::Deadline;
use rusqlite::StatementStatus::{Run, VmStep};

use super::*;
use ext_m07::{LISTED_GRANTS_AFTER_SQL, LIVE_GRANT_BINDINGS_AFTER_SQL};
use heimdall_contract::ids::{BindingId, ProfileId, WorkId};
use heimdall_domain::binding::{BindingRecord, BindingState};
use heimdall_domain::principal::{CallerContext, ClientRole, PrincipalRef};
use layout::stategen::{GenerationName, Operation, Plan, RealFs, StateDir};

#[derive(Debug, PartialEq, Eq)]
struct DocReads {
    rows: usize,
    vm_steps: i32,
}

fn now() -> Timestamp {
    "2026-11-25T00:00:00Z".parse().unwrap()
}

fn environment() -> EnvironmentId {
    EnvironmentId::from_random_bytes([1; 16])
}

fn snapshot(n: u128, state: GrantState, deadline: Timestamp) -> GrantSnapshot {
    let starts_at = "2026-11-24T00:00:00Z".parse().unwrap();
    GrantSnapshot {
        id: GrantId::from_random_bytes(n.to_be_bytes()),
        environment: environment(),
        scope: Scope::empty(),
        starts_at,
        deadline: Deadline {
            intent: DeadlineIntent::Absolute(deadline.to_string()),
            resolved_at: starts_at,
            effective: deadline,
        },
        parent: None,
        source: AuthorizationSource::StandingPolicy {
            revision: PolicyRevision(1),
        },
        generation: AuthorityGeneration(0),
        state,
        enforcement: EnforcementEvidence::unknown(),
    }
}

fn seed_v14(db: &Path) -> Result<Vec<GrantSnapshot>> {
    let store = Store::open_at_schema_version(db, Arc::new(NoFaults), 14)?;
    let states = [
        Requested,
        AwaitingApproval,
        Preparing,
        Active,
        Degraded,
        Revoking,
        Revoked,
        Expired,
        Released,
        Denied,
        Cancelled,
        Failed,
    ];
    let grants: Vec<_> = states
        .into_iter()
        .enumerate()
        .map(|(i, state)| snapshot(i as u128, state, now()))
        .collect();
    store.transaction(|tx| {
        tx.init_self_environment(&environment())?;
        for grant in &grants {
            tx.insert_grant(grant)?;
        }
        Ok(())
    })?;
    Ok(grants)
}

fn assert_backfill(root: &Path, opened: &layout::Opened, grants: &[GrantSnapshot]) {
    // ⟨M08 U2b-3a⟩ Migrated to this build's schema (15 and, since then, 16 in one open).
    assert_eq!(
        opened.store.schema_version().unwrap(),
        crate::migrations::SCHEMA_VERSION
    );
    let state = StateDir::new(RealFs, root);
    let notes = state.migrations(&opened.current).unwrap();
    assert_eq!(
        notes.last().map(|note| (note.from, note.to)),
        Some((14, crate::migrations::SCHEMA_VERSION))
    );
    opened
        .store
        .transaction(|tx| {
            let mut live: Vec<_> = grants
                .iter()
                .filter(|grant| !grant.state.is_terminal())
                .cloned()
                .collect();
            live.sort_by(|a, b| a.id.cmp(&b.id));
            assert_eq!(tx.live_grants()?, live);
            assert_eq!(tx.grants_due(now())?, live);
            for grant in grants {
                let generated: bool = tx.tx.query_row(
                    "SELECT is_live FROM grants WHERE id = ?1",
                    [grant.id.as_str()],
                    |row| row.get(0),
                )?;
                assert_eq!(generated, !grant.state.is_terminal(), "{:?}", grant.state);
                assert_eq!(tx.grant(&grant.id)?.as_ref(), Some(grant));
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn schema_15_backfills_grants_after_adopting_a_flat_v14_store() {
    let root = tempfile::tempdir().unwrap();
    let flat = layout::db_path(root.path()).unwrap();
    let grants = seed_v14(&flat).unwrap();
    let opened =
        layout::open_locked(root.path(), &RealFs, Arc::new(NoFaults), &|| None, now()).unwrap();
    assert_eq!(opened.began, layout::Began::Adopted { schema_version: 14 });
    assert_ne!(opened.db, flat);
    assert_backfill(root.path(), &opened, &grants);
}

#[test]
fn schema_15_backfills_grants_in_an_existing_v14_generation() {
    let root = tempfile::tempdir().unwrap();
    let state = StateDir::new(RealFs, root.path());
    let mut grants = Vec::new();
    let current = state
        .publish(
            Plan {
                name: GenerationName::parse("g-v14").unwrap(),
                operation: Operation::Install,
                created_at: now(),
                backup_sha256: None,
                environment_id: environment().as_str().to_owned(),
                restore_epoch: 0,
            },
            |dir| -> Result<Vec<String>> {
                grants = seed_v14(&dir.join(layout::DB_FILE))?;
                Ok(vec![layout::DB_FILE.to_owned()])
            },
        )
        .unwrap();
    let opened =
        layout::open_locked(root.path(), &RealFs, Arc::new(NoFaults), &|| None, now()).unwrap();
    assert_eq!(opened.began, layout::Began::Served);
    assert_eq!(opened.current.name, current.name);
    assert_backfill(root.path(), &opened, &grants);
}

#[test]
fn ending_a_grant_updates_both_live_reads_in_the_same_transaction() {
    let store = Store::open_in_memory(Arc::new(NoFaults)).unwrap();
    let mut grant = snapshot(1, Active, now());
    store
        .transaction(|tx| {
            tx.insert_grant(&grant)?;
            for state in [Active, Revoking, Revoked] {
                if state != grant.state {
                    grant.state = state;
                    tx.update_grant_state(&grant)?;
                }
                let expected = if state.is_terminal() {
                    &[][..]
                } else {
                    std::slice::from_ref(&grant)
                };
                assert_eq!(tx.live_grants()?, expected);
                assert_eq!(tx.grants_due(now())?, expected);
                assert_eq!(tx.grant(&grant.id)?.as_ref(), Some(&grant));
            }
            Ok(())
        })
        .unwrap();
}

fn seed_live(store: &Store) -> Vec<GrantSnapshot> {
    let grants = vec![
        snapshot(3, Revoking, "2026-11-24T23:00:00Z".parse().unwrap()),
        snapshot(2, Preparing, now()),
        snapshot(1, Active, "2026-11-26T00:00:00Z".parse().unwrap()),
    ];
    store
        .transaction(|tx| {
            for grant in grants.iter().rev() {
                tx.insert_grant(grant)?;
            }
            Ok(())
        })
        .unwrap();
    grants
}

fn seed_history(store: &Store, from: u128, to: u128) {
    store
        .transaction(|tx| {
            for i in from..to {
                let grant = snapshot(10 + i, Expired, now());
                tx.insert_grant(&grant)?;
                // ⟨W-INT.1⟩ WINT-R02: each ended grant leaves its released binding behind.
                tx.insert_binding(&binding(10 + i, &grant.id, BindingState::Released))?;
            }
            Ok(())
        })
        .unwrap();
}

/// A binding numbered `n` on `grant` (IDs sort by `n`).
fn binding(n: u128, grant: &GrantId, state: BindingState) -> BindingRecord {
    BindingRecord {
        id: BindingId::from_random_bytes(n.to_be_bytes()),
        environment: environment(),
        grant: grant.clone(),
        work_id: WorkId::parse(&format!("work-{n}")).unwrap(),
        owner: CallerContext {
            principal: PrincipalRef::UnixUser { uid: 501 },
            role: ClientRole::LimitedConsumer,
            remote_client: None,
        },
        profile: ProfileId::parse("ops").unwrap(),
        profile_revision: 1,
        scope: Scope::empty(),
        mechanism: "fake_agent".into(),
        parent: None,
        created_at: "2026-11-24T00:00:00Z".parse().unwrap(),
        released_at: (state == BindingState::Released)
            .then(|| "2026-11-24T01:00:00Z".parse().unwrap()),
        state,
        request_id: None,
    }
}

/// ⟨W-INT.1⟩ One active binding on each live grant, in ID order.
fn seed_live_bindings(store: &Store, live: &[GrantSnapshot]) -> Vec<BindingRecord> {
    let mut bindings: Vec<BindingRecord> = live
        .iter()
        .enumerate()
        .map(|(i, g)| binding(1 + i as u128, &g.id, BindingState::Active))
        .collect();
    store
        .transaction(|tx| {
            for b in &bindings {
                tx.insert_binding(b)?;
            }
            Ok(())
        })
        .unwrap();
    bindings.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    bindings
}

/// The page size of the page reads (an `inspect` page and its look-ahead row).
const PAGE: usize = 51;

fn counted_read<T: PartialEq + std::fmt::Debug>(
    store: &Store,
    sql: &str,
    params: impl rusqlite::Params,
    read: impl FnOnce(&mut Txn<'_>) -> Result<Vec<T>>,
    expected: &[T],
) -> DocReads {
    store
        .transaction(|tx| {
            {
                let stmt = tx.tx.prepare_cached(sql)?;
                stmt.reset_status(Run);
                stmt.reset_status(VmStep);
            }
            assert_eq!(read(tx)?, expected);
            let mut stmt = tx.tx.prepare_cached(sql)?;
            // Check the accessor ran this statement and capture its actual VM work.
            // Counting only its returned rows would miss a SQL scan of history.
            assert_eq!(stmt.get_status(Run), 1);
            let vm_steps = stmt.get_status(VmStep);
            assert!(vm_steps > 0);
            // Count raw rows crossing into Rust with the same SQL and parameters,
            // independently of any decoding or filtering the accessor might do.
            let mut query = stmt.query(params)?;
            let mut rows = 0;
            while query.next()?.is_some() {
                rows += 1;
            }
            assert_eq!(rows, expected.len());
            Ok(DocReads { rows, vm_steps })
        })
        .unwrap()
}

fn counted_live(store: &Store, expected: &[GrantSnapshot]) -> DocReads {
    counted_read(store, LIVE_GRANTS_SQL, [], |tx| tx.live_grants(), expected)
}

fn counted_due(store: &Store, deadline: Timestamp, expected: &[GrantSnapshot]) -> DocReads {
    counted_read(
        store,
        GRANTS_DUE_SQL,
        [codec::ts(deadline)],
        |tx| tx.grants_due(deadline),
        expected,
    )
}

/// ⟨W-INT.1⟩ WINT-R02: the first page of `inspect grants`, no pending IDs.
fn counted_grants_page(store: &Store, expected: &[GrantSnapshot]) -> DocReads {
    let none: &[GrantId] = &[];
    counted_read(
        store,
        LISTED_GRANTS_AFTER_SQL,
        rusqlite::params!["", codec::doc(none).unwrap(), PAGE as i64],
        |tx| tx.listed_grants_after(None, PAGE, none),
        expected,
    )
}

/// ⟨W-INT.1⟩ WINT-R02: the first page of `inspect bindings`.
fn counted_bindings_page(store: &Store, expected: &[BindingRecord]) -> DocReads {
    counted_read(
        store,
        LIVE_GRANT_BINDINGS_AFTER_SQL,
        rusqlite::params!["", PAGE as i64],
        |tx| tx.live_grant_bindings_after(None, PAGE),
        expected,
    )
}

/// The live grants in ID order (a page's order).
fn by_id(live: &[GrantSnapshot]) -> Vec<GrantSnapshot> {
    let mut v = live.to_vec();
    v.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    v
}

/// ⟨W-INT.1⟩ WINT-R02: the grants and bindings pages read the same rows and do the same
/// VM work whatever the ended history, and a pending ended grant is still listed.
#[test]
fn grant_and_binding_pages_ignore_terminal_history() {
    let store = Store::open_in_memory(Arc::new(NoFaults)).unwrap();
    let live = seed_live(&store);
    let bindings = seed_live_bindings(&store, &live);
    let page = by_id(&live);
    let grants_baseline = counted_grants_page(&store, &page);
    let bindings_baseline = counted_bindings_page(&store, &bindings);
    seed_history(&store, 0, 5_000);
    assert_eq!(counted_grants_page(&store, &page), grants_baseline);
    assert_eq!(counted_bindings_page(&store, &bindings), bindings_baseline);
    // An ended grant with pending work is listed in ID order with the live ones, once,
    // and a pending ID that is still live is not listed twice.
    let ended = snapshot(10 + 2_500, Expired, now());
    let pending = [ended.id.clone(), live[0].id.clone()];
    let mut expected = by_id(&[live.clone(), vec![ended]].concat());
    let listed = store
        .transaction(|tx| tx.listed_grants_after(None, PAGE, &pending))
        .unwrap();
    assert_eq!(listed, expected);
    // The keyset: after the second row, the rest.
    let after = expected[1].id.to_string();
    let rest = store
        .transaction(|tx| tx.listed_grants_after(Some(&after), PAGE, &pending))
        .unwrap();
    assert_eq!(rest, expected.split_off(2));
    let after = bindings[0].id.to_string();
    let rest = store
        .transaction(|tx| tx.live_grant_bindings_after(Some(&after), PAGE))
        .unwrap();
    assert_eq!(rest, bindings[1..]);
}

#[test]
fn live_and_due_grant_read_work_ignores_terminal_history_and_future_deadlines() {
    let store = Store::open_in_memory(Arc::new(NoFaults)).unwrap();
    let live = seed_live(&store);
    let live_baseline = counted_live(&store, &live);
    let due_baseline = counted_due(&store, now(), &live[..2]);
    seed_history(&store, 0, 5_000);
    assert_eq!(counted_live(&store, &live), live_baseline);
    assert_eq!(counted_due(&store, now(), &live[..2]), due_baseline);
    store
        .transaction(|tx| {
            for i in 10_000..12_000 {
                tx.insert_grant(&snapshot(i, Requested, live[2].deadline.effective))?;
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(counted_due(&store, now(), &live[..2]), due_baseline);
}

#[test]
#[ignore = "run with tools/benchmarks/m08/run-soak.sh --grant-history-growth"]
#[allow(clippy::print_stdout)] // One JSON sample per operation and history size.
fn grant_history_growth() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("grants.sqlite"), Arc::new(NoFaults)).unwrap();
    let live = seed_live(&store);
    let bindings = seed_live_bindings(&store, &live);
    let page = by_id(&live);
    let deadline = now();
    let due = |tx: &mut Txn<'_>| tx.grants_due(deadline);
    let none: &[GrantId] = &[];
    let baseline = [
        counted_live(&store, &live),
        counted_due(&store, deadline, &live[..2]),
        counted_grants_page(&store, &page),
        counted_bindings_page(&store, &bindings),
    ];
    let mut history = 0;
    for terminal_rows in [0, 1_000, 10_000, 100_000] {
        seed_history(&store, history, terminal_rows);
        history = terminal_rows;
        let reads = [
            counted_live(&store, &live),
            counted_due(&store, deadline, &live[..2]),
            counted_grants_page(&store, &page),
            counted_bindings_page(&store, &bindings),
        ];
        let mut live_ns = Vec::new();
        let mut due_ns = Vec::new();
        let mut grants_page_ns = Vec::new();
        let mut bindings_page_ns = Vec::new();
        for _ in 0..1_000 {
            let start = Instant::now();
            let result = store.transaction(|tx| tx.live_grants()).unwrap();
            live_ns.push(start.elapsed().as_nanos());
            assert_eq!(result.len(), live.len());

            let start = Instant::now();
            let result = store.transaction(due).unwrap();
            due_ns.push(start.elapsed().as_nanos());
            assert_eq!(result.len(), 2);

            let start = Instant::now();
            let result = store
                .transaction(|tx| tx.listed_grants_after(None, PAGE, none))
                .unwrap();
            grants_page_ns.push(start.elapsed().as_nanos());
            assert_eq!(result.len(), live.len());

            let start = Instant::now();
            let result = store
                .transaction(|tx| tx.live_grant_bindings_after(None, PAGE))
                .unwrap();
            bindings_page_ns.push(start.elapsed().as_nanos());
            assert_eq!(result.len(), bindings.len());
        }
        for ((operation, mut times), reads) in [
            ("live_grants", live_ns),
            ("grants_due", due_ns),
            ("listed_grants_after", grants_page_ns),
            ("live_grant_bindings_after", bindings_page_ns),
        ]
        .into_iter()
        .zip(&reads)
        {
            times.sort_unstable();
            println!(
                "{}",
                serde_json::json!({
                    "workload": "grant_history_growth",
                    "operation": operation,
                    "terminal_rows": terminal_rows,
                    "samples": times.len(),
                    "document_rows_per_operation": reads.rows,
                    "sqlite_vm_steps_per_operation": reads.vm_steps,
                    "p50_ns": times[(times.len() - 1) / 2],
                    "p95_ns": times[(times.len() * 95).div_ceil(100) - 1],
                })
            );
        }
        // Printed first, so a growing read shows its numbers before it fails.
        assert_eq!(reads, baseline, "{terminal_rows} terminal grants");
    }
}
