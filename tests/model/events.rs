//! M01-U5 event model suite (spec §11.5, §17 A19 event cases; ADR-0006 §8;
//! review F08).
//!
//! Exercises `heimdall_app::events::{EventPublisher, cursor}` and
//! `Operations::observe` over `Store::open_in_memory` and the production
//! publisher: snapshots with cursor boundaries, reader-scoped cursors, backlog
//! replay, resync on expired/foreign/malformed cursors, at-least-once delivery
//! deduplicated by `event_id`, a mutation during the snapshot and a publish during
//! replay-to-live delivered exactly once, lag past the 256-event buffer, and
//! retention that removes an undelivered event ⇒ an explicit resync, never a
//! silent gap (ADR-0006 §13.8 item 3; review R03).
//!
//! The session's merge (backlog, then live events with `seq > boundary_seq`, lag
//! ⇒ one `ResyncRequired`) is the IPC layer's (U6b); [`Consumer`] below applies
//! exactly that rule to what `subscribe` returns, so these tests check the
//! application's half of the contract. Interleavings are made deterministic with
//! the production store `FaultHook` (a publish injected at the boundary
//! transaction's `BeforeTransaction`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use heimdall_app::ensure::NoStageHook;
use heimdall_app::events::{
    CursorParts, EventPublisher, SequencedEvent, SubscribeRefusal, SubscriptionStart, cursor,
};
use heimdall_app::operations::Limits;
use heimdall_app::ports::{
    AdapterDescriptor, CredentialAdapter, InteractionRequirement, LockContinuity, PrepareOutcome,
};
use heimdall_app::{Caller, Operations, OperationsConfig};
use heimdall_contract::event::{BACKLOG_MAX, Cursor, Event, EventFilter, EventType, ResyncReason};
use heimdall_contract::ids::{
    AccountName, DestinationId, DeviceId, EnvironmentId, PolicyId, ProfileId, RequestId, WorkId,
};
use heimdall_contract::request::{
    EnsureRequest, InteractionMode, ObserveRequest, RefreshDependency, RequiredCapabilities,
    WaitMode,
};
use heimdall_contract::{Code, ExitCode, Timestamp};
use heimdall_domain::environment::{EnvironmentKind, EnvironmentPermissions, EnvironmentRecord};
use heimdall_domain::evidence::EnforcementEvidence;
use heimdall_domain::operation::AdapterIdentity;
use heimdall_domain::policy::{PauseState, PolicyRevision, PolicySource, StandingPolicy};
use heimdall_domain::principal::{CallerContext, ClientRole, PrincipalRef};
use heimdall_domain::profile::ProfileDefinition;
use heimdall_domain::scope::{AccessPair, Capability, Scope};
use heimdall_domain::time::{SyncStatus, TimePolicy};
use heimdall_store::{FaultAction, FaultHook, FaultPoint, Store};
use heimdall_testkit::{
    CANARY_PREFIX, FakeCredentialAdapter, FakeStep, ScriptedTimeSync, VirtualClock,
    assert_no_canary,
};
use tokio::sync::broadcast::error::TryRecvError;

const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);

fn t0() -> Timestamp {
    "2026-10-02T09:00:00Z".parse().unwrap()
}

fn env_id() -> EnvironmentId {
    EnvironmentId::from_random_bytes([7; 16])
}

fn reader(uid: u32) -> CallerContext {
    CallerContext {
        principal: PrincipalRef::UnixUser { uid },
        role: ClientRole::Owner,
        remote_client: None,
    }
}

fn pair(d: &str, a: &str) -> AccessPair {
    AccessPair {
        destination: DestinationId::parse(d).unwrap(),
        account: AccountName::parse(a).unwrap(),
    }
}

fn scope() -> Scope {
    Scope {
        pairs: [pair("h1", "deploy")].into_iter().collect(),
        capabilities: [Capability::SshAuthentication].into_iter().collect(),
    }
}

fn outcome() -> PrepareOutcome {
    PrepareOutcome {
        usable_until: t0()
            .checked_add(jiff::SignedDuration::from_hours(12))
            .unwrap(),
        offline_until: t0()
            .checked_add(jiff::SignedDuration::from_hours(1))
            .unwrap(),
        refresh_dependency: RefreshDependency::None,
        enforcement: EnforcementEvidence::unknown(),
        credential_ref: format!("{CANARY_PREFIX}events_fixture"),
        availability: Default::default(),
        provider: None,
        integration: Default::default(),
        managed: None,
    }
}

fn seed(store: &Store) {
    store
        .transaction(|tx| {
            tx.init_self_environment(&env_id())?;
            tx.upsert_environment(&EnvironmentRecord {
                id: env_id(),
                device: DeviceId::from_random_bytes([8; 16]),
                kind: EnvironmentKind::NativeSession,
                label: None,
                permissions: EnvironmentPermissions {
                    automatic_activation: true,
                    managed_signing: true,
                    issuer_access: true,
                },
            })?;
            tx.upsert_profile(&ProfileDefinition {
                id: ProfileId::parse("dev").unwrap(),
                revision: 1,
                scope: scope(),
                label: None,
            })?;
            tx.upsert_policy(
                &StandingPolicy {
                    id: PolicyId::parse("pol").unwrap(),
                    revision: PolicyRevision(1),
                    profile: ProfileId::parse("dev").unwrap(),
                    workspace: None,
                    scope: scope(),
                    environments: [env_id()].into_iter().collect(),
                    max_window: 2 * HOUR,
                    pause: PauseState::Active,
                    cutoff_at: None,
                    source: PolicySource::SetupDefault,
                    // M03 wave 0 (A1): fail closed until U0b
                    lock_behavior: Default::default(),
                    connection: Default::default(),
                    default: false,
                },
                false,
            )?;
            Ok(())
        })
        .unwrap();
}

/// Production `FaultHook` that, once armed, publishes one event at the next
/// `BeforeTransaction` (before the store lock is taken), i.e. between a
/// subscription creating its live receiver and reading its boundary. It also
/// fails the next `fail_commits` transactions at `BeforeCommit` (transient store
/// faults, e.g. during the publisher's catch-up read; review A05).
#[derive(Default)]
struct PublishDuringBoundary {
    armed: AtomicBool,
    publisher: OnceLock<EventPublisher>,
    injected: std::sync::Mutex<Option<SequencedEvent>>,
    fail_commits: AtomicUsize,
    /// ⟨PC1⟩ Run once at the next `BeforeTransaction` (a change committed between the live
    /// receiver and the boundary read); its event is kept in `acted`.
    action: std::sync::Mutex<Option<Box<dyn FnOnce() -> SequencedEvent + Send>>>,
    acted: std::sync::Mutex<Option<SequencedEvent>>,
}

impl FaultHook for PublishDuringBoundary {
    fn at(&self, point: FaultPoint) -> FaultAction {
        if point == FaultPoint::BeforeCommit
            && self
                .fail_commits
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            return FaultAction::Fail;
        }
        if point == FaultPoint::BeforeTransaction {
            let action = self.action.lock().unwrap().take();
            if let Some(f) = action {
                *self.acted.lock().unwrap() = Some(f());
            }
        }
        if point == FaultPoint::BeforeTransaction
            && self.armed.swap(false, Ordering::SeqCst)
            && let Some(p) = self.publisher.get()
        {
            let e = p
                .publish(
                    EventType::ResourceChanged,
                    None,
                    serde_json::json!({ "injected": "during_boundary" }),
                )
                .unwrap();
            *self.injected.lock().unwrap() = Some(e);
        }
        FaultAction::Continue
    }
}

struct World {
    store: Arc<Store>,
    clock: Arc<VirtualClock>,
    ops: Operations,
    hook: Arc<PublishDuringBoundary>,
}

impl World {
    async fn new() -> Self {
        let hook = Arc::new(PublishDuringBoundary::default());
        let store = Arc::new(Store::open_in_memory(hook.clone()).unwrap());
        seed(&store);
        let clock = VirtualClock::at(t0());
        let descriptor = AdapterDescriptor {
            identity: AdapterIdentity {
                mechanism: "fake_agent".into(),
                instance: "fixture-1".into(),
            },
            capabilities: [Capability::SshAuthentication].into_iter().collect(),
            external_side_effects: false,
            interaction: InteractionRequirement::None,
            enforcement: EnforcementEvidence::unknown(),
            lock_continuity: LockContinuity::Unknown,
            remote_credential_effect: false, // M03 wave 0 (A2)
        };
        let fake = FakeCredentialAdapter::new(descriptor, [FakeStep::Prepare(outcome())]);
        let ops = Operations::start(OperationsConfig {
            store: store.clone(),
            clock: clock.clone(),
            time_sync: ScriptedTimeSync::new(SyncStatus::Synchronized),
            time_policy: TimePolicy::default(),
            environment: env_id(),
            adapters: vec![fake as Arc<dyn CredentialAdapter>],
            stage_hook: Arc::new(NoStageHook),
            limits: Limits::default(),
            default_window: 12 * HOUR,
            projection: None,
        })
        .await
        .unwrap();
        let _ = hook.publisher.set(ops.events().clone());
        Self {
            store,
            clock,
            ops,
            hook,
        }
    }

    fn publisher(&self) -> &EventPublisher {
        self.ops.events()
    }

    fn publish(&self, n: usize) -> Vec<SequencedEvent> {
        (0..n)
            .map(|i| {
                self.publisher()
                    .publish(
                        EventType::ResourceChanged,
                        None,
                        serde_json::json!({ "n": i }),
                    )
                    .unwrap()
            })
            .collect()
    }

    async fn ensure(&self, rid: &str) {
        let r = self
            .ops
            .ensure(
                &Caller::unattended(reader(501)),
                EnsureRequest {
                    profile: Some(ProfileId::parse("dev").unwrap()),
                    profile_revision: None,
                    scope: BTreeSet::new(),
                    environment: None,
                    work_id: WorkId::parse(&format!("work-{rid}")).unwrap(),
                    until: None,
                    required_capabilities: RequiredCapabilities::default(),
                    request_id: RequestId::parse(rid).unwrap(),
                    interaction: InteractionMode::NonInteractive,
                    wait: WaitMode::default(),
                    // M03 wave 0 (A1): fail closed until U0b
                    connection: None,
                    context: None,
                    covered_only: false,
                    pair_issuers: Vec::new(),
                    launch_step: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(r.code, Code::AccessReady);
    }
}

/// The session-side merge rule applied to a `SubscriptionStart` (ADR-0006 §8):
/// backlog first, then live events strictly after the boundary, personalized for
/// the reader. ⟨rev7; PC6, PC9⟩ Every gap ends the stream (ADR-0013 §5.4): a lag becomes
/// one `ResyncRequired` (`subscriber_lagged`), a live trim marker above the boundary one
/// `ResyncRequired` (`history_trimmed`), each carrying the last delivered cursor, and
/// nothing is delivered after it.
struct Consumer {
    start: SubscriptionStart,
    delivered: Vec<Event>,
    last_cursor: Cursor,
    resyncs: usize,
    /// The reason of the gap that ended the stream.
    ended: Option<ResyncReason>,
}

impl Consumer {
    fn new(start: SubscriptionStart) -> Self {
        let mut c = Self {
            last_cursor: start.cursor.clone(),
            delivered: Vec::new(),
            resyncs: 0,
            ended: None,
            start,
        };
        let backlog = std::mem::take(&mut c.start.backlog);
        for e in backlog {
            c.last_cursor = e.cursor.clone();
            c.delivered.push(e);
        }
        c
    }

    fn drain(&mut self) {
        while self.ended.is_none() {
            match self.start.live.try_recv() {
                Ok(ev) => {
                    if ev.seq <= self.start.boundary_seq {
                        continue; // overlap with the snapshot/backlog: drop
                    }
                    if ev.event.event_type == EventType::ResyncRequired {
                        // A trim marker: the gap ends the stream.
                        self.resyncs += 1;
                        self.ended = Some(
                            serde_json::from_value(ev.event.payload["reason"].clone()).unwrap(),
                        );
                        assert_eq!(ev.event.payload["subscription_ended"], true);
                        return;
                    }
                    let mut e = ev.event.clone();
                    e.cursor = (self.start.cursor_for)(ev.seq);
                    self.last_cursor = e.cursor.clone();
                    self.delivered.push(e);
                }
                Err(TryRecvError::Lagged(_)) => {
                    // Backlog dropped; the stream ends; the consumer resubscribes.
                    self.resyncs += 1;
                    self.ended = Some(ResyncReason::SubscriberLagged);
                    return;
                }
                Err(TryRecvError::Empty | TryRecvError::Closed) => return,
            }
        }
    }

    fn ids(&self) -> Vec<String> {
        self.delivered
            .iter()
            .map(|e| e.event_id.to_string())
            .collect()
    }
}

fn scan(events: &[Event]) {
    for e in events {
        assert_no_canary(&serde_json::to_string(e).unwrap());
    }
}

#[tokio::test]
async fn subscribe_without_a_cursor_starts_from_a_consistent_snapshot() {
    let w = World::new().await;
    w.ensure("req-1").await;
    let start = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), None, false)
        .await
        .unwrap();
    let snapshot = start.snapshot.clone().expect("snapshot when no cursor");
    assert_eq!(snapshot.cursor, start.cursor);
    assert_no_canary(&serde_json::to_string(&snapshot).unwrap());
    let parts = cursor::decode(&start.cursor).unwrap();
    assert_eq!(parts.reader_tag, cursor::reader_tag(&reader(501)));
    assert_eq!(parts.environment, env_id());
    assert_eq!(parts.seq, start.boundary_seq);
    assert!(start.backlog.is_empty());
    let mut c = Consumer::new(start);
    w.ensure("req-2").await;
    c.drain();
    assert!(!c.delivered.is_empty(), "live events after the boundary");
    assert!(
        c.delivered
            .iter()
            .all(|e| cursor::decode(&e.cursor).unwrap().seq > c.start.boundary_seq)
    );
    scan(&c.delivered);
}

#[tokio::test]
async fn subscribe_from_a_cursor_replays_the_backlog_personalized_for_the_reader() {
    let w = World::new().await;
    let from = w.publisher().head_cursor(&reader(501)).unwrap();
    let published = w.publish(5);
    let start = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), Some(from), true)
        .await
        .unwrap();
    assert!(start.snapshot.is_none());
    assert_eq!(start.backlog.len(), 5);
    for (e, p) in start.backlog.iter().zip(&published) {
        assert_eq!(e.event_id, p.event.event_id);
        let parts = cursor::decode(&e.cursor).unwrap();
        assert_eq!(parts.seq, p.seq);
        assert_eq!(parts.reader_tag, cursor::reader_tag(&reader(501)));
    }
    assert_eq!(start.boundary_seq, published.last().unwrap().seq);
}

#[tokio::test]
async fn foreign_malformed_and_expired_cursors_require_a_resync() {
    let w = World::new().await;
    w.publish(3);
    let mine = w.publisher().head_cursor(&reader(501)).unwrap();
    // Another reader's cursor.
    let foreign = w
        .publisher()
        .subscribe(
            &reader(502),
            EventFilter::default(),
            Some(mine.clone()),
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(foreign, SubscribeRefusal::ResyncRequired);
    // A lenient start falls back to a fresh snapshot instead.
    let lenient = w
        .publisher()
        .subscribe(
            &reader(502),
            EventFilter::default(),
            Some(mine.clone()),
            false,
        )
        .await
        .unwrap();
    assert!(lenient.snapshot.is_some());
    assert_eq!(lenient.resync_reason, Some(ResyncReason::CursorInvalid));
    // Malformed, oversize and wrong-environment cursors.
    for bad in [
        Cursor("!!".into()),
        Cursor("A".repeat(400)),
        cursor::encode(&CursorParts {
            reader_tag: cursor::reader_tag(&reader(501)),
            environment: EnvironmentId::from_random_bytes([1; 16]),
            seq: 1,
        }),
    ] {
        let r = w
            .publisher()
            .subscribe(&reader(501), EventFilter::default(), Some(bad), true)
            .await;
        assert_eq!(r.unwrap_err(), SubscribeRefusal::ResyncRequired);
    }
    // Expired: retention trims the log past the cursor (tick after 8 days).
    let old = w.publisher().cursor_at(&reader(501), 1);
    w.clock.advance(8 * DAY);
    w.publish(1);
    w.ops.tick().await.unwrap();
    let expired = w
        .publisher()
        .subscribe(
            &reader(501),
            EventFilter::default(),
            Some(old.clone()),
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(expired, SubscribeRefusal::ResyncRequired);
    // Through `observe`: RESYNC_REQUIRED with its reason and no cursor (⟨rev7; PC10⟩
    // ADR-0013 §5.3); the recovery is a fresh whole snapshot, and only its cursor is used.
    let caller = Caller::unattended(reader(501));
    let e = w
        .ops
        .observe(
            &caller,
            ObserveRequest::Events {
                cursor: Some(old),
                filter: EventFilter::default(),
                limit: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, Code::ResyncRequired);
    assert_eq!(e.code.exit_code(), ExitCode::Conflict);
    assert_eq!(e.next.action, "resync");
    assert_eq!(e.next.cursor, None, "a page-mode resync carries no cursor");
    let env = serde_json::to_value(e.into_envelope()).unwrap();
    assert_eq!(env["data"]["error"]["reason"], "history_trimmed");
    assert!(
        env["next"].get("cursor").is_none() && env["data"]["error"]["next"].get("cursor").is_none()
    );
    assert_no_canary(&env.to_string());
    let fresh = w
        .ops
        .observe(
            &caller,
            ObserveRequest::Events {
                cursor: None,
                filter: EventFilter::default(),
                limit: None,
            },
        )
        .await
        .unwrap();
    let usable: Cursor = serde_json::from_value(fresh.data["snapshot"]["cursor"].clone()).unwrap();
    let page = w
        .ops
        .observe(
            &caller,
            ObserveRequest::Events {
                cursor: Some(usable),
                filter: EventFilter::default(),
                limit: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(page.code, Code::Ok);
}

#[tokio::test]
async fn observe_pages_events_after_a_cursor_in_order_without_gaps() {
    let w = World::new().await;
    let caller = Caller::unattended(reader(501));
    let snap = w
        .ops
        .observe(
            &caller,
            ObserveRequest::Events {
                cursor: None,
                filter: EventFilter::default(),
                limit: None,
            },
        )
        .await
        .unwrap();
    let mut c: Cursor = serde_json::from_value(snap.data["snapshot"]["cursor"].clone()).unwrap();
    let published = w.publish(5);
    let mut seen = Vec::new();
    for _ in 0..10 {
        let page = w
            .ops
            .observe(
                &caller,
                ObserveRequest::Events {
                    cursor: Some(c.clone()),
                    filter: EventFilter::default(),
                    limit: Some(2),
                },
            )
            .await
            .unwrap();
        let events: Vec<Event> = serde_json::from_value(page.data["events"].clone()).unwrap();
        scan(&events);
        assert!(events.len() <= 2);
        seen.extend(events);
        c = serde_json::from_value(page.data["cursor"].clone()).unwrap();
        if page.data["more"] == false {
            break;
        }
    }
    let ids: Vec<_> = seen.iter().map(|e| e.event_id.clone()).collect();
    let expected: Vec<_> = published.iter().map(|p| p.event.event_id.clone()).collect();
    assert_eq!(ids, expected);
}

#[tokio::test]
async fn duplicate_delivery_is_deduplicated_by_event_id() {
    let w = World::new().await;
    let from = w.publisher().head_cursor(&reader(501)).unwrap();
    w.publish(4);
    // At-least-once: the same cursor resumed twice delivers the same events.
    let a = Consumer::new(
        w.publisher()
            .subscribe(
                &reader(501),
                EventFilter::default(),
                Some(from.clone()),
                true,
            )
            .await
            .unwrap(),
    );
    let b = Consumer::new(
        w.publisher()
            .subscribe(&reader(501), EventFilter::default(), Some(from), true)
            .await
            .unwrap(),
    );
    assert_eq!(a.ids(), b.ids());
    let union: BTreeSet<String> = a.ids().into_iter().chain(b.ids()).collect();
    assert_eq!(union.len(), a.ids().len());
}

#[tokio::test]
async fn a_mutation_during_the_snapshot_is_not_lost_and_not_duplicated() {
    let w = World::new().await;
    w.publish(2);
    // The publish lands after the live receiver exists and before the boundary
    // is read.
    w.hook.armed.store(true, Ordering::SeqCst);
    let start = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), None, false)
        .await
        .unwrap();
    let injected = w
        .hook
        .injected
        .lock()
        .unwrap()
        .clone()
        .expect("injected publish");
    // Reflected in the snapshot (at or below its boundary) ...
    assert!(injected.seq <= start.boundary_seq);
    let mut c = Consumer::new(start);
    let after = w.publish(1);
    c.drain();
    // ... and therefore not delivered again live; what follows is delivered.
    let ids = c.ids();
    assert!(!ids.contains(&injected.event.event_id.to_string()));
    assert_eq!(ids, vec![after[0].event.event_id.to_string()]);
}

#[tokio::test]
async fn a_publish_during_replay_to_live_is_delivered_exactly_once() {
    let w = World::new().await;
    let from = w.publisher().head_cursor(&reader(501)).unwrap();
    let before = w.publish(2);
    w.hook.armed.store(true, Ordering::SeqCst);
    let start = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), Some(from), true)
        .await
        .unwrap();
    let injected = w
        .hook
        .injected
        .lock()
        .unwrap()
        .clone()
        .expect("injected publish");
    let mut c = Consumer::new(start);
    let after = w.publish(1);
    c.drain();
    let expected: Vec<String> = before
        .iter()
        .chain(std::iter::once(&injected))
        .chain(&after)
        .map(|e| e.event.event_id.to_string())
        .collect();
    // Backlog (incl. the injected event) then live; the injected event also sat
    // in the live channel and was dropped as overlap.
    assert_eq!(c.ids(), expected);
    assert_eq!(c.resyncs, 0);
}

#[tokio::test]
async fn lag_past_the_256_event_buffer_yields_one_resync_required() {
    let w = World::new().await;
    let start = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), None, false)
        .await
        .unwrap();
    let mut c = Consumer::new(start);
    assert_eq!(heimdall_contract::ipc::EVENT_BUFFER_PER_SUBSCRIPTION, 256);
    w.publish(257);
    c.drain();
    assert_eq!(c.resyncs, 1, "one ResyncRequired, backlog dropped");
    // ⟨rev7; PC6, PC9⟩ A lag, told apart from a trim; the stream ends there.
    assert_eq!(c.ended, Some(ResyncReason::SubscriberLagged));
    assert!(c.delivered.is_empty());
    w.publish(1);
    c.drain();
    assert!(c.delivered.is_empty(), "nothing after the gap");
    assert_eq!(c.resyncs, 1);
    // At exactly the buffer size nothing is lost.
    let start = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), None, false)
        .await
        .unwrap();
    let mut d = Consumer::new(start);
    w.publish(256);
    d.drain();
    assert_eq!(d.resyncs, 0);
    assert_eq!(d.delivered.len(), 256);
}

#[tokio::test]
async fn operations_publish_ordered_redacted_events_per_environment() {
    let w = World::new().await;
    w.ensure("req-ev").await;
    let page = w
        .store
        .transaction(|tx| tx.stored_events_after(&env_id(), 0, &EventFilter::default(), 1000))
        .unwrap();
    let seqs: Vec<u64> = page.events.iter().map(|e| e.seq).collect();
    assert!(
        seqs.windows(2).all(|p| p[0] < p[1]),
        "monotonic per environment"
    );
    let types: Vec<EventType> = page.events.iter().map(|e| e.event.event_type).collect();
    assert!(types.contains(&EventType::RuntimeLifecycle));
    assert!(types.contains(&EventType::OperationStateChanged));
    assert!(types.contains(&EventType::GrantStateChanged));
    for e in &page.events {
        assert_eq!(e.event.environment_id, env_id());
        assert_no_canary(&serde_json::to_string(&e.event).unwrap());
    }
    let ids: BTreeSet<_> = page
        .events
        .iter()
        .map(|e| e.event.event_id.clone())
        .collect();
    assert_eq!(ids.len(), page.events.len(), "event IDs are unique");
    // Filtering by operation type.
    let only_ops = w
        .publisher()
        .subscribe(
            &reader(501),
            EventFilter {
                operation_id: None,
                types: vec![EventType::GrantStateChanged],
            },
            Some(w.publisher().cursor_at(&reader(501), 0)),
            true,
        )
        .await
        .unwrap();
    assert!(!only_ops.backlog.is_empty());
    assert!(
        only_ops
            .backlog
            .iter()
            .all(|e| e.event_type == EventType::GrantStateChanged)
    );
}

#[test]
fn cursors_round_trip_and_are_reader_scoped() {
    let parts = CursorParts {
        reader_tag: cursor::reader_tag(&reader(501)),
        environment: env_id(),
        seq: 9,
    };
    let c = cursor::encode(&parts);
    assert_eq!(cursor::decode(&c), Some(parts));
    assert_ne!(
        cursor::reader_tag(&reader(501)),
        cursor::reader_tag(&reader(502))
    );
}

/// Gap G06 (ADR-0006 §8): two writers commit `N` then `N + 1` but announce in
/// reverse order (announcements happen after commit, from different tasks). A
/// live subscriber still receives `N` before `N + 1`, exactly once each, and
/// resuming from the last delivered cursor loses nothing.
#[tokio::test]
async fn live_events_are_delivered_in_sequence_order_when_announced_in_reverse() {
    let w = World::new().await;
    let start = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), None, false)
        .await
        .unwrap();
    let mut c = Consumer::new(start);
    let p = w.publisher().clone();
    let commit = |n: u32| {
        w.store
            .transaction(|tx| {
                p.append_in(
                    tx,
                    EventType::ResourceChanged,
                    None,
                    None,
                    serde_json::json!({ "writer": n }),
                )
            })
            .unwrap()
    };
    let first = commit(1);
    let second = commit(2);
    assert!(first.seq < second.seq);
    // Writer 2 announces first, writer 1 second.
    w.publisher().announce(second.clone());
    w.publisher().announce(first.clone());
    c.drain();
    assert_eq!(
        c.ids(),
        vec![
            first.event.event_id.to_string(),
            second.event.event_id.to_string()
        ],
        "delivered in seq order, each exactly once"
    );
    assert_eq!(c.resyncs, 0);
    scan(&c.delivered);
    // Resume from the latest delivered cursor: nothing was skipped before it,
    // and nothing after it is pending.
    let resumed = w
        .publisher()
        .subscribe(
            &reader(501),
            EventFilter::default(),
            Some(c.last_cursor.clone()),
            true,
        )
        .await
        .unwrap();
    assert!(resumed.backlog.is_empty());
    assert_eq!(resumed.boundary_seq, second.seq);
    // A later announcement continues in order.
    let third = commit(3);
    w.publisher().announce(third.clone());
    c.drain();
    assert_eq!(c.delivered.len(), 3);
    assert_eq!(
        c.delivered[2].event_id.to_string(),
        third.event.event_id.to_string()
    );
}

/// Review A05 (ADR-0006 §8): commit `N` and `N + 1`, announce `N + 1` first while
/// the publisher's catch-up read of `N` hits a one-shot store fault. The live
/// stream must not advance past the gap: `N + 1` is held back (no cursor beyond
/// `N - 1` is handed out), a resume from the last delivered cursor recovers both
/// events, the later announcement of `N` delivers `N` then `N + 1` in order and
/// exactly once, and a resume from the then-latest cursor has nothing pending.
#[tokio::test]
async fn failed_catch_up_read_never_advances_the_live_stream_past_a_gap() {
    let w = World::new().await;
    let start = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), None, false)
        .await
        .unwrap();
    let mut c = Consumer::new(start);
    let p = w.publisher().clone();
    let commit = |n: u32| {
        w.store
            .transaction(|tx| {
                p.append_in(
                    tx,
                    EventType::ResourceChanged,
                    None,
                    None,
                    serde_json::json!({ "writer": n }),
                )
            })
            .unwrap()
    };
    let first = commit(1);
    let second = commit(2);
    assert!(first.seq < second.seq);
    // One transient store fault, consumed by the catch-up read for `first`.
    w.hook.fail_commits.store(1, Ordering::SeqCst);
    w.publisher().announce(second.clone());
    assert_eq!(
        w.hook.fail_commits.load(Ordering::SeqCst),
        0,
        "the catch-up read hit the injected fault"
    );
    c.drain();
    assert!(
        c.delivered.is_empty(),
        "nothing past the unread gap is delivered live: {:?}",
        c.ids()
    );
    // The delivered cursor still precedes the gap, so a resume recovers both.
    let recovering = w
        .publisher()
        .subscribe(
            &reader(501),
            EventFilter::default(),
            Some(c.last_cursor.clone()),
            true,
        )
        .await
        .unwrap();
    assert_eq!(
        recovering
            .backlog
            .iter()
            .map(|e| e.event_id.to_string())
            .collect::<Vec<_>>(),
        vec![
            first.event.event_id.to_string(),
            second.event.event_id.to_string()
        ]
    );
    // The missing event is announced later: both arrive, in order, once each.
    w.publisher().announce(first.clone());
    c.drain();
    assert_eq!(
        c.ids(),
        vec![
            first.event.event_id.to_string(),
            second.event.event_id.to_string()
        ],
        "delivered in seq order, each exactly once"
    );
    assert_eq!(c.resyncs, 0);
    scan(&c.delivered);
    // Late duplicate announcements are dropped.
    w.publisher().announce(second.clone());
    w.publisher().announce(first.clone());
    c.drain();
    assert_eq!(c.delivered.len(), 2);
    // Resume from the latest delivered cursor: nothing skipped, nothing pending.
    let resumed = w
        .publisher()
        .subscribe(
            &reader(501),
            EventFilter::default(),
            Some(c.last_cursor.clone()),
            true,
        )
        .await
        .unwrap();
    assert!(resumed.backlog.is_empty());
    assert_eq!(resumed.boundary_seq, second.seq);
}

/// Review A05, persistent fault: while catch-up reads keep failing, a contiguous
/// announcement (`N` right after the last delivered sequence) is still delivered,
/// a held-back later event is never delivered ahead of an unread one, and the
/// first successful announcement afterwards delivers everything held back, in
/// order.
#[tokio::test]
async fn held_back_events_are_delivered_in_order_once_the_store_is_readable() {
    let w = World::new().await;
    let start = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), None, false)
        .await
        .unwrap();
    let mut c = Consumer::new(start);
    let p = w.publisher().clone();
    let commit = |n: u32| {
        w.store
            .transaction(|tx| {
                p.append_in(
                    tx,
                    EventType::ResourceChanged,
                    None,
                    None,
                    serde_json::json!({ "writer": n }),
                )
            })
            .unwrap()
    };
    let e1 = commit(1);
    let e2 = commit(2);
    let e3 = commit(3);
    let e4 = commit(4);
    // Every catch-up read fails while the fault lasts.
    w.hook.fail_commits.store(usize::MAX, Ordering::SeqCst);
    w.publisher().announce(e3.clone());
    c.drain();
    assert!(c.delivered.is_empty(), "e3 is held back behind e1 and e2");
    // e1 is contiguous with the last delivered sequence: delivered without a read.
    w.publisher().announce(e1.clone());
    c.drain();
    assert_eq!(c.ids(), vec![e1.event.event_id.to_string()]);
    // e2 is contiguous too; e3 stays held back until it can be read in order.
    w.publisher().announce(e2.clone());
    c.drain();
    assert_eq!(
        c.ids(),
        vec![e1.event.event_id.to_string(), e2.event.event_id.to_string()]
    );
    // An explicit retry while the store is still unreadable delivers nothing.
    assert!(!w.publisher().retry_held(), "e3 is still held back");
    c.drain();
    assert_eq!(c.delivered.len(), 2);
    // The store recovers; the next announcement (e4) catches up e3 first.
    w.hook.fail_commits.store(0, Ordering::SeqCst);
    w.publisher().announce(e4.clone());
    c.drain();
    assert_eq!(
        c.ids(),
        [&e1, &e2, &e3, &e4]
            .iter()
            .map(|e| e.event.event_id.to_string())
            .collect::<Vec<_>>()
    );
    assert_eq!(c.resyncs, 0);
    scan(&c.delivered);
    assert!(w.publisher().retry_held(), "nothing is held back any more");
}

/// Commit one event through `w`'s publisher without announcing it.
fn commit_unannounced(w: &World, n: u32) -> SequencedEvent {
    let p = w.publisher().clone();
    w.store
        .transaction(|tx| {
            p.append_in(
                tx,
                EventType::ResourceChanged,
                None,
                None,
                serde_json::json!({ "writer": n }),
            )
        })
        .unwrap()
}

/// Retention boundary of the fixture environment.
fn retained_tail(w: &World) -> u64 {
    w.store
        .transaction(|tx| tx.stored_events_after(&env_id(), 0, &EventFilter::default(), 1))
        .unwrap()
        .tail_seq
}

/// After an explicit resync the subscriber's last delivered cursor is not a
/// resume point past the gap: a strict resume from it is refused, never answered
/// with a backlog that silently skips the trimmed event.
async fn assert_resume_is_refused(w: &World, c: &Consumer) {
    let r = w
        .publisher()
        .subscribe(
            &reader(501),
            EventFilter::default(),
            Some(c.last_cursor.clone()),
            true,
        )
        .await;
    assert_eq!(r.unwrap_err(), SubscribeRefusal::ResyncRequired);
}

/// ADR-0006 §13.8 item 3 (review R03, the review's probe): commit `N` and
/// `N + 1`; announce `N + 1` while the catch-up read of `N` fails, so `N + 1` is
/// held back; retention then removes `N` (row cap) before `retry_held`. The retry
/// must not claim continuity: the subscriber gets an explicit resync carrying its
/// last delivered cursor (before `N`) and `N + 1` is never delivered as if `N`
/// had been.
#[tokio::test]
async fn r03_retention_between_a_failed_catch_up_and_its_retry_requires_a_resync() {
    let w = World::new().await;
    let start = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), None, false)
        .await
        .unwrap();
    let mut c = Consumer::new(start);
    let before_gap = c.last_cursor.clone();
    let n = commit_unannounced(&w, 1);
    let n1 = commit_unannounced(&w, 2);
    w.hook.fail_commits.store(1, Ordering::SeqCst);
    w.publisher().announce(n1.clone());
    assert_eq!(w.hook.fail_commits.load(Ordering::SeqCst), 0);
    c.drain();
    assert!(c.delivered.is_empty(), "N + 1 is held back behind N");
    // Retention removes N (one row kept: N + 1).
    let tail = w
        .store
        .transaction(|tx| tx.trim_events(&env_id(), t0(), 1))
        .unwrap();
    assert!(tail >= n.seq && tail < n1.seq);
    w.publisher().retry_held();
    c.drain();
    assert_eq!(
        (c.delivered.len(), c.resyncs),
        (0, 1),
        "explicit resync, nothing delivered past the trimmed event: {:?}",
        c.ids()
    );
    // ⟨rev7; PC6, PC9⟩ A trim, told apart from a lag, and the stream ends.
    assert_eq!(c.ended, Some(ResyncReason::HistoryTrimmed));
    assert_eq!(c.last_cursor, before_gap, "the last delivered cursor");
    assert_resume_is_refused(&w, &c).await;
    // A started-after subscriber is past the gap: later announcements reach it, and
    // the trimmed history is never reported again. The ended stream gets nothing more.
    let after = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), None, false)
        .await
        .unwrap();
    let mut d = Consumer::new(after);
    assert!(w.publisher().retry_held(), "nothing is held back any more");
    let n2 = commit_unannounced(&w, 3);
    w.publisher().announce(n2.clone());
    c.drain();
    d.drain();
    assert!(c.delivered.is_empty());
    assert_eq!(c.resyncs, 1);
    assert_eq!(d.ids(), vec![n2.event.event_id.to_string()]);
    assert_eq!((d.resyncs, d.ended), (0, None));
}

/// §13.8 item 3 through the runtime's relay: ⟨rev7; PC6⟩ the retention gap reaches every
/// session's receiver as one `history_trimmed` marker above its boundary (which the session
/// turns into one `ResyncRequired` at its last delivered cursor, ending the stream), never
/// as a lag and never as the surviving event.
#[tokio::test]
async fn r03_retention_gap_reaches_session_receivers_through_the_relay_as_a_trim() {
    use tokio::sync::broadcast::error::TryRecvError as SessionRecv;
    let w = World::new().await;
    let shutdown = tokio_util::sync::CancellationToken::new();
    let relay = heimdall_runtime::dispatch::EventRelay::spawn(&w.ops, shutdown.clone());
    let mut session = relay.subscribe();
    let boundary = w.publisher().head_cursor(&reader(501)).unwrap();
    let boundary = cursor::decode(&boundary).unwrap().seq;
    let n = commit_unannounced(&w, 1);
    let n1 = commit_unannounced(&w, 2);
    w.hook.fail_commits.store(1, Ordering::SeqCst);
    w.publisher().announce(n1.clone());
    w.store
        .transaction(|tx| tx.trim_events(&env_id(), t0(), 1))
        .unwrap();
    assert!(retained_tail(&w) >= n.seq);
    w.publisher().retry_held();
    // Let the relay task run (current-thread runtime).
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let mut lagged = false;
    let mut markers = Vec::new();
    let mut after_boundary = Vec::new();
    loop {
        match session.try_recv() {
            Ok(e) if e.seq > boundary && e.event.event_type == EventType::ResyncRequired => {
                markers.push(e);
            }
            Ok(e) if e.seq > boundary => after_boundary.push(e.event.event_id.to_string()),
            Ok(_) => {}
            Err(SessionRecv::Lagged(_)) => lagged = true,
            Err(SessionRecv::Empty | SessionRecv::Closed) => break,
        }
    }
    shutdown.cancel();
    assert!(!lagged, "a trim is never forced through a lag");
    assert_eq!(markers.len(), 1, "one trim marker");
    assert_eq!(markers[0].event.payload["reason"], "history_trimmed");
    assert_eq!(markers[0].event.payload["subscription_ended"], true);
    assert!(
        markers[0].seq >= n.seq,
        "the marker covers the trimmed event"
    );
    assert!(
        after_boundary.is_empty(),
        "nothing past the gap is relayed: {after_boundary:?}"
    );
}

/// §13.8 item 3, age retention between announcements: `N` and `N + 1` are
/// committed, retention by age removes `N` before anything is announced, then
/// `N + 1` is announced. The catch-up read sees the retained tail beyond the
/// delivery boundary in its own transaction and requires a resync.
#[tokio::test]
async fn r03_age_retention_before_an_announcement_requires_a_resync() {
    let w = World::new().await;
    let start = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), None, false)
        .await
        .unwrap();
    let mut c = Consumer::new(start);
    let before_gap = c.last_cursor.clone();
    let n = commit_unannounced(&w, 1);
    // Events committed from here on are newer than the age cut.
    w.clock.advance(HOUR);
    let n1 = commit_unannounced(&w, 2);
    let cut = t0()
        .checked_add(jiff::SignedDuration::from_mins(30))
        .unwrap();
    assert!(n.event.timestamp < cut && n1.event.timestamp >= cut);
    let tail = w
        .store
        .transaction(|tx| tx.trim_events(&env_id(), cut, u64::MAX))
        .unwrap();
    assert!(tail >= n.seq && tail < n1.seq);
    w.publisher().announce(n1.clone());
    c.drain();
    assert_eq!((c.delivered.len(), c.resyncs), (0, 1), "{:?}", c.ids());
    assert_eq!(c.ended, Some(ResyncReason::HistoryTrimmed));
    assert_eq!(c.last_cursor, before_gap);
    assert!(retained_tail(&w) > cursor::decode(&before_gap).unwrap().seq);
    assert_resume_is_refused(&w, &c).await;
    // A late announcement of the trimmed event is not delivered either.
    w.publisher().announce(n.clone());
    c.drain();
    assert!(c.delivered.is_empty());
    assert_eq!(c.resyncs, 1);
}

/// §13.8 item 3, no false alarm: retention that removes only events already
/// delivered never causes a resync, and an event trimmed after its contiguous
/// announcement was fanned out (it was never missing) is delivered normally.
#[tokio::test]
async fn retention_of_delivered_history_needs_no_resync() {
    let w = World::new().await;
    let start = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), None, false)
        .await
        .unwrap();
    let mut c = Consumer::new(start);
    let e1 = commit_unannounced(&w, 1);
    w.publisher().announce(e1.clone());
    let e2 = commit_unannounced(&w, 2);
    let e3 = commit_unannounced(&w, 3);
    // Retention removes e1 (delivered) and e2 (committed, not yet announced).
    w.store
        .transaction(|tx| tx.trim_events(&env_id(), t0(), 1))
        .unwrap();
    // e2 is the very next position: delivered as announced, no read needed.
    w.publisher().announce(e2.clone());
    w.publisher().announce(e3.clone());
    c.drain();
    assert_eq!(c.resyncs, 0);
    assert_eq!(
        c.ids(),
        [&e1, &e2, &e3]
            .iter()
            .map(|e| e.event.event_id.to_string())
            .collect::<Vec<_>>()
    );
}

// =====================================================================================
// Property (review A05; ADR-0006 §13.8 item 3, review R03): for any announcement
// order, any transient catch-up read faults, and retention (by rows and by age)
// between a failure and its retry and between announcements, the live stream is a
// gap-free, strictly increasing prefix of the committed events until, at most, one
// explicit resync; a resync happens only when retention removed an event that was
// not delivered, and after it the last delivered cursor is never a resume point
// past the gap. Every run ends in either complete delivery or an explicit resync.
// =====================================================================================

mod props_announce {
    use super::*;
    use heimdall_domain::time::Clock;
    use proptest::prelude::*;
    use proptest::test_runner::{FileFailurePersistence, RngSeed};

    /// 256 cases, fixed seed unless `PROPTEST_RNG_SEED` is set (reproduces).
    fn config() -> ProptestConfig {
        let mut c = ProptestConfig {
            cases: 256,
            failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
                "proptest-regressions",
            ))),
            ..ProptestConfig::default()
        };
        if matches!(c.rng_seed, RngSeed::Random) {
            c.rng_seed = RngSeed::Fixed(0x4130_3545_5645_4e54);
        }
        c
    }

    /// Fails the next `fail_commits` transactions at `BeforeCommit`.
    #[derive(Default)]
    struct Faults {
        fail_commits: AtomicUsize,
    }

    impl FaultHook for Faults {
        fn at(&self, point: FaultPoint) -> FaultAction {
            if point == FaultPoint::BeforeCommit
                && self
                    .fail_commits
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok()
            {
                return FaultAction::Fail;
            }
            FaultAction::Continue
        }
    }

    /// One step of a trace.
    #[derive(Debug, Clone)]
    enum Step {
        /// Announce committed event `index` while the next `fail` store reads
        /// fail (0 = readable).
        Announce { index: usize, fail: usize },
        /// `retry_held` while the next `fail` store reads fail.
        Retry { fail: usize },
        /// Retention by row cap: keep at most `max_rows` events.
        TrimRows { max_rows: u64 },
        /// Retention by age: remove every event older than committed event
        /// `before` (one minute apart).
        TrimAge { before: usize },
    }

    /// An optional step inserted after an announcement: nothing (most often), a
    /// retry, or retention.
    fn extra(n: usize) -> impl Strategy<Value = Option<Step>> {
        prop_oneof![
            4 => Just(None),
            2 => (0usize..=2).prop_map(|fail| Some(Step::Retry { fail })),
            1 => (0..=n as u64).prop_map(|max_rows| Some(Step::TrimRows { max_rows })),
            1 => (0..=n).prop_map(|before| Some(Step::TrimAge { before })),
        ]
    }

    /// Trace plan: every committed event announced once in a shuffled order plus
    /// duplicates, each announcement with a fault count and up to two extra steps
    /// after it (so "fail, trim, retry" and "trim between announcements" occur).
    fn plan() -> impl Strategy<Value = (usize, Vec<Step>)> {
        (1usize..=10).prop_flat_map(|n| {
            let order = Just((0..n).collect::<Vec<_>>()).prop_shuffle();
            let dups = prop::collection::vec(0..n, 0..4);
            (order, dups).prop_flat_map(move |(order, dups)| {
                let all: Vec<usize> = order.into_iter().chain(dups).collect();
                let len = all.len();
                (
                    Just(n),
                    prop::collection::vec((0usize..=2, extra(n), extra(n)), len).prop_map(
                        move |per| {
                            let mut steps = Vec::new();
                            for (&index, (fail, a, b)) in all.iter().zip(per) {
                                steps.push(Step::Announce { index, fail });
                                steps.extend(a);
                                steps.extend(b);
                            }
                            steps
                        },
                    ),
                )
            })
        })
    }

    /// The live receiver as a subscriber sees it: deliveries until the trim marker,
    /// which is the explicit resync (⟨rev7; PC6, PC9⟩ the session turns it into one
    /// `ResyncRequired`, `history_trimmed`, at the last delivered cursor and ends the
    /// stream). A trace this short never lags, so a lag would be a trim forced through it.
    struct Live {
        rx: tokio::sync::broadcast::Receiver<Arc<SequencedEvent>>,
        delivered: Vec<SequencedEvent>,
        resynced: bool,
        lagged: bool,
    }

    impl Live {
        fn drain(&mut self) {
            loop {
                match self.rx.try_recv() {
                    Ok(_) if self.resynced => {}
                    Ok(e) if e.event.event_type == EventType::ResyncRequired => {
                        assert_eq!(e.event.payload["reason"], "history_trimmed");
                        self.resynced = true;
                    }
                    Ok(e) => self.delivered.push((*e).clone()),
                    Err(TryRecvError::Lagged(_)) => self.lagged = true,
                    Err(TryRecvError::Empty) => return,
                    Err(e) => panic!("unexpected receiver state: {e:?}"),
                }
            }
        }
    }

    fn tail(store: &Store) -> u64 {
        store
            .transaction(|tx| tx.stored_events_after(&env_id(), 0, &EventFilter::default(), 1))
            .unwrap()
            .tail_seq
    }

    async fn trace(n: usize, steps: Vec<Step>) -> Result<(), TestCaseError> {
        let faults = Arc::new(Faults::default());
        let store = Arc::new(Store::open_in_memory(faults.clone()).unwrap());
        seed(&store);
        let clock = VirtualClock::at(t0());
        let publisher = EventPublisher::new(store.clone(), env_id()).with_clock(clock.clone());
        let mut live = Live {
            rx: publisher.live_receiver(),
            delivered: Vec::new(),
            resynced: false,
            lagged: false,
        };
        let committed: Vec<SequencedEvent> = (0..n)
            .map(|i| {
                clock.advance(Duration::from_secs(60));
                store
                    .transaction(|tx| {
                        publisher.append_in(
                            tx,
                            EventType::ResourceChanged,
                            None,
                            None,
                            serde_json::json!({ "writer": i }),
                        )
                    })
                    .unwrap()
            })
            .collect();
        let me = reader(501);
        let baseline = committed[0].seq - 1;
        let position = |live: &Live| {
            live.delivered
                .last()
                .map_or(baseline, |e: &SequencedEvent| e.seq)
        };
        let mut max_announced = 0u64;
        // The position the subscriber held when its resync arrived.
        let mut resynced_at: Option<u64> = None;
        for step in steps {
            let readable = match step {
                Step::Announce { index, fail } => {
                    faults.fail_commits.store(fail, Ordering::SeqCst);
                    let event = committed[index].clone();
                    max_announced = max_announced.max(event.seq);
                    publisher.announce(event);
                    faults.fail_commits.store(0, Ordering::SeqCst);
                    fail == 0
                }
                Step::Retry { fail } => {
                    faults.fail_commits.store(fail, Ordering::SeqCst);
                    publisher.retry_held();
                    faults.fail_commits.store(0, Ordering::SeqCst);
                    fail == 0
                }
                Step::TrimRows { max_rows } => {
                    store
                        .transaction(|tx| tx.trim_events(&env_id(), t0(), max_rows))
                        .unwrap();
                    false
                }
                Step::TrimAge { before } => {
                    let keep_after = committed
                        .get(before)
                        .map_or_else(|| Clock::wall(&*clock), |e| e.event.timestamp);
                    store
                        .transaction(|tx| tx.trim_events(&env_id(), keep_after, u64::MAX))
                        .unwrap();
                    false
                }
            };
            let was_resynced = live.resynced;
            live.drain();
            prop_assert!(!live.lagged, "a trim is forced through a lag");
            // Until the resync: a gap-free, strictly increasing prefix of the
            // committed events, never beyond what was announced.
            prop_assert!(live.delivered.len() <= committed.len());
            prop_assert_eq!(&live.delivered[..], &committed[..live.delivered.len()]);
            prop_assert!(live.delivered.last().is_none_or(|e| e.seq <= max_announced));
            if live.resynced && !was_resynced {
                // Justified: retention removed an event after the delivered
                // position (and continuity from there is never offered).
                let at = position(&live);
                prop_assert!(tail(&store) > at, "resync without a trimmed gap");
                resynced_at = Some(at);
            }
            if readable && !live.resynced {
                // A readable store catches up through everything announced.
                prop_assert_eq!(position(&live), max_announced);
            }
        }
        let at = position(&live);
        let strict_resume = || {
            publisher.subscribe(
                &me,
                EventFilter::default(),
                Some(publisher.cursor_at(&me, at)),
                true,
            )
        };
        if !live.resynced {
            // Before the final retry: a resume from the latest delivered position
            // recovers exactly the rest, or is refused because retention removed
            // part of it; it never skips a trimmed event silently.
            match strict_resume().await {
                Ok(resumed) => {
                    let rest: Vec<String> = committed[live.delivered.len()..]
                        .iter()
                        .map(|e| e.event.event_id.to_string())
                        .collect();
                    prop_assert_eq!(
                        resumed
                            .backlog
                            .iter()
                            .map(|e| e.event_id.to_string())
                            .collect::<Vec<_>>(),
                        rest
                    );
                }
                Err(refusal) => {
                    prop_assert_eq!(refusal, SubscribeRefusal::ResyncRequired);
                    prop_assert!(tail(&store) > at);
                }
            }
        }
        // The store is readable: an explicit retry finishes the run.
        prop_assert!(publisher.retry_held());
        let was_resynced = live.resynced;
        live.drain();
        if live.resynced {
            // Explicit resync: justified, and its cursor is not a resume point.
            let at = resynced_at.unwrap_or_else(|| position(&live));
            prop_assert!(was_resynced || tail(&store) > at);
            let refused = publisher
                .subscribe(
                    &me,
                    EventFilter::default(),
                    Some(publisher.cursor_at(&me, at)),
                    true,
                )
                .await;
            prop_assert_eq!(refused.unwrap_err(), SubscribeRefusal::ResyncRequired);
        } else {
            // Complete delivery, in order, each event once.
            prop_assert_eq!(&live.delivered[..], &committed[..]);
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(config())]

        #[test]
        fn live_stream_never_passes_a_gap_under_catch_up_faults_and_retention(
            (n, steps) in plan()
        ) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(trace(n, steps))?;
        }
    }
}

/// Gap G18 (ADR-0006 §8 `Subscribed.cursor`, contract doc of
/// `ServerMessage::Subscribed`): when resuming from a cursor, the subscription's
/// cursor is the **head boundary** read in the subscription transaction (the
/// cursor after the backlog), never the client's cursor; with a snapshot it is
/// the snapshot's boundary. The last backlog event carries the same position.
#[tokio::test]
async fn subscribed_cursor_is_the_head_boundary_not_the_clients_cursor() {
    let w = World::new().await;
    let from = w.publisher().head_cursor(&reader(501)).unwrap();
    let published = w.publish(3);
    let start = w
        .publisher()
        .subscribe(
            &reader(501),
            EventFilter::default(),
            Some(from.clone()),
            true,
        )
        .await
        .unwrap();
    assert_ne!(start.cursor, from, "not the client's cursor");
    let head = published.last().unwrap().seq;
    assert_eq!(start.boundary_seq, head);
    assert_eq!(cursor::decode(&start.cursor).unwrap().seq, head);
    assert_eq!(start.backlog.last().unwrap().cursor, start.cursor);
    // Without a cursor: the snapshot's boundary, identical to `cursor`.
    let snap = w
        .publisher()
        .subscribe(&reader(501), EventFilter::default(), None, false)
        .await
        .unwrap();
    let s = snap.snapshot.as_ref().unwrap();
    assert_eq!(s.cursor, snap.cursor);
    assert_eq!(cursor::decode(&snap.cursor).unwrap().seq, head);
}

// --- ⟨rev7; ADR-0013 §5.5, D4; PC1⟩ whole-or-refuse snapshots --------------------------------

/// An open operation of `caller`, `n`th of its kind, in this world's environment, optionally
/// with a result document of `pad` bytes (so its stored document is that much larger).
fn open_op(
    n: u32,
    caller: &CallerContext,
    pad: usize,
) -> (
    heimdall_domain::operation::OperationRecord,
    heimdall_domain::idempotency::IdempotencyRecord,
) {
    use heimdall_contract::canonical::RequestHash;
    use heimdall_contract::envelope::EffectStatus;
    use heimdall_domain::idempotency::{IdempotencyKey, IdempotencyRecord};
    use heimdall_domain::operation::{
        EffectClass, OperationKind, OperationRecord, RecoveryMetadata,
    };
    let mut bytes = [0x60; 16];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    let key = IdempotencyKey {
        caller: caller.clone(),
        kind: OperationKind::Ensure,
        request_id: RequestId::parse(&format!("snap-{n}")).unwrap(),
    };
    let op = OperationRecord {
        id: heimdall_contract::ids::OperationId::from_random_bytes(bytes),
        kind: OperationKind::Ensure,
        environment: env_id(),
        key: key.clone(),
        request_hash: RequestHash([7; 32]),
        effect_class: EffectClass::Local,
        state: heimdall_contract::OperationState::AwaitingApproval,
        code: None,
        effect_status: EffectStatus::None,
        result: (pad > 0).then(|| serde_json::json!({ "pad": " ".repeat(pad) })),
        created_at: t0(),
        updated_at: t0(),
        cancellation: None,
        recovery: RecoveryMetadata::default(),
    };
    let idem = IdempotencyRecord {
        key,
        request_hash: op.request_hash,
        operation_id: op.id.clone(),
        created_at: t0(),
        expires_at: None,
    };
    (op, idem)
}

/// A pending `confirm_time` decision, `n`th of its kind.
fn pending_decision(n: u32) -> heimdall_domain::decision::DecisionRecord {
    use heimdall_domain::decision::{DecisionKind, DecisionRecord, DecisionState};
    let mut bytes = [0x70; 16];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    DecisionRecord {
        id: heimdall_contract::ids::DecisionId::from_random_bytes(bytes),
        kind: DecisionKind::ConfirmTime {
            boot_id: heimdall_domain::time::BootId("boot-snapshot".into()),
            observed_wall: t0(),
        },
        generation: heimdall_domain::policy::AuthorityGeneration(0),
        created_at: t0(),
        expires_at: "2026-10-02T09:15:00Z".parse().unwrap(),
        state: DecisionState::Pending,
        decided_at: None,
    }
}

impl World {
    fn insert_ops(
        &self,
        ops: &[(u32, CallerContext, usize)],
    ) -> Vec<heimdall_contract::ids::OperationId> {
        self.store
            .transaction(|tx| {
                let mut ids = Vec::new();
                for (n, caller, pad) in ops {
                    let (op, idem) = open_op(*n, caller, *pad);
                    tx.insert_operation(&op, &idem)?;
                    ids.push(op.id);
                }
                Ok(ids)
            })
            .unwrap()
    }

    fn insert_decisions(&self, n: u32) {
        self.store
            .transaction(|tx| {
                for i in 0..n {
                    tx.insert_decision(&pending_decision(i))?;
                }
                Ok(())
            })
            .unwrap();
    }

    /// The cursorless `observe events` for `caller` with `filter`: its snapshot `data`, or its
    /// refusal.
    async fn observe_snapshot(
        &self,
        caller: &CallerContext,
        filter: EventFilter,
    ) -> Result<serde_json::Value, heimdall_app::OpError> {
        self.ops
            .observe(
                &Caller::unattended(caller.clone()),
                ObserveRequest::Events {
                    cursor: None,
                    filter,
                    limit: None,
                },
            )
            .await
            .map(|done| done.data["snapshot"]["data"].clone())
    }

    /// The subscribe's snapshot `data` for `caller` with `filter`, or its refusal.
    async fn subscribe_snapshot(
        &self,
        caller: &CallerContext,
        filter: EventFilter,
    ) -> Result<serde_json::Value, SubscribeRefusal> {
        self.publisher()
            .subscribe(caller, filter, None, false)
            .await
            .map(|start| {
                start
                    .snapshot
                    .expect("a cursorless start has a snapshot")
                    .data
            })
    }
}

fn types(t: &[EventType]) -> EventFilter {
    EventFilter {
        operation_id: None,
        types: t.to_vec(),
    }
}

fn only_op(id: &heimdall_contract::ids::OperationId, t: &[EventType]) -> EventFilter {
    EventFilter {
        operation_id: Some(id.clone()),
        types: t.to_vec(),
    }
}

/// Both paths refuse with `USAGE_ERROR` / `response_too_large`, effect `none`, next
/// `narrow_request`, naming `section` and `narrow`, and send nothing else: no head, no
/// snapshot, no partial marker.
async fn assert_refused(
    w: &World,
    caller: &CallerContext,
    filter: EventFilter,
    section: &str,
    narrow: &str,
) {
    use heimdall_app::events::SnapshotTooLarge;
    use heimdall_contract::envelope::{EffectStatus, reason};
    match w.subscribe_snapshot(caller, filter.clone()).await {
        Err(SubscribeRefusal::TooLarge(SnapshotTooLarge {
            section: s,
            narrow: n,
        })) => {
            assert_eq!((s, n), (section, narrow), "subscribe {filter:?}");
        }
        other => panic!("subscribe {filter:?}: {other:?}"),
    }
    let refused = w
        .observe_snapshot(caller, filter.clone())
        .await
        .expect_err("observe refuses");
    let env = refused.into_envelope();
    assert_eq!(env.code, Code::UsageError);
    assert_eq!(env.operation_id, None);
    let doc = serde_json::to_value(&env).unwrap();
    assert!(
        doc["data"].get("snapshot").is_none(),
        "nothing partial: {doc}"
    );
    let e = &env.data.error;
    assert_eq!(e.reason.as_deref(), Some(reason::RESPONSE_TOO_LARGE));
    assert_eq!(e.effect_status, EffectStatus::None);
    assert_eq!(e.next.action, "narrow_request");
    assert_eq!(e.section.as_deref(), Some(section), "observe {filter:?}");
    assert_eq!(e.narrow.as_deref(), Some(narrow), "observe {filter:?}");
    // ⟨PC4⟩ The budget the snapshot exceeded rides on the refusal.
    assert_eq!(
        e.limit_bytes,
        Some(heimdall_contract::event::SNAPSHOT_BUDGET_BYTES as u64),
        "observe {filter:?}"
    );
    assert_eq!(env.state, heimdall_contract::OperationState::Failed);
}

/// ⟨PC1⟩ Each of the three caps (operations ≤ 1,000, pending decisions ≤ 256, the serialized
/// document ≤ 768 KiB) refuses the subscribe and the cursorless `observe events`, naming the
/// section and the filter to use; the narrowing it names then answers whole.
#[tokio::test]
async fn snapshot_over_a_cap_refuses_naming_section_and_filter() {
    use heimdall_contract::event::{SNAPSHOT_DECISIONS_MAX, SNAPSHOT_OPERATIONS_MAX};
    let me = reader(501);
    // Operations: one over the count cap.
    let w = World::new().await;
    let max = u32::try_from(SNAPSHOT_OPERATIONS_MAX).unwrap();
    let ids = w.insert_ops(&(0..=max).map(|n| (n, me.clone(), 0)).collect::<Vec<_>>());
    assert_refused(
        &w,
        &me,
        EventFilter::default(),
        "operations",
        "filter.operation_id",
    )
    .await;
    assert_refused(
        &w,
        &me,
        types(&[EventType::OperationStateChanged]),
        "operations",
        "filter.operation_id",
    )
    .await;
    let one = w
        .subscribe_snapshot(&me, only_op(&ids[7], &[]))
        .await
        .unwrap();
    assert_eq!(one["operation"]["operation_id"], ids[7].as_str());
    let without = w
        .observe_snapshot(&me, types(&[EventType::Decision]))
        .await
        .unwrap();
    assert!(without.get("operations").is_none());
    assert_eq!(without["pending_decisions"], serde_json::json!([]));
    // Exactly at the cap: whole.
    let w = World::new().await;
    w.insert_ops(&(0..max).map(|n| (n, me.clone(), 0)).collect::<Vec<_>>());
    let whole = w
        .subscribe_snapshot(&me, EventFilter::default())
        .await
        .unwrap();
    assert_eq!(
        whole["operations"].as_array().unwrap().len(),
        SNAPSHOT_OPERATIONS_MAX
    );

    // Pending decisions: one over the count cap.
    let w = World::new().await;
    let max = u32::try_from(SNAPSHOT_DECISIONS_MAX).unwrap();
    w.insert_decisions(max + 1);
    assert_refused(
        &w,
        &me,
        EventFilter::default(),
        "pending_decisions",
        "filter.types",
    )
    .await;
    assert_refused(
        &w,
        &me,
        types(&[EventType::Decision]),
        "pending_decisions",
        "filter.types",
    )
    .await;
    let narrowed = w
        .subscribe_snapshot(&me, types(&[EventType::OperationStateChanged]))
        .await
        .unwrap();
    assert!(narrowed.get("pending_decisions").is_none());
    // A limited reader's snapshot has no decision section, so no decision cap.
    let limited = CallerContext {
        role: ClientRole::LimitedConsumer,
        ..reader(502)
    };
    let theirs = w
        .subscribe_snapshot(&limited, EventFilter::default())
        .await
        .unwrap();
    assert!(theirs.get("pending_decisions").is_none());
    let w = World::new().await;
    w.insert_decisions(max);
    let whole = w
        .observe_snapshot(&me, EventFilter::default())
        .await
        .unwrap();
    assert_eq!(
        whole["pending_decisions"].as_array().unwrap().len(),
        SNAPSHOT_DECISIONS_MAX
    );

    // The serialized budget: two operations whose stored documents sum past 768 KiB, far
    // under the count cap; one of them alone answers whole.
    let w = World::new().await;
    let ids = w.insert_ops(&[(1, me.clone(), 400 << 10), (2, me.clone(), 400 << 10)]);
    assert_refused(
        &w,
        &me,
        EventFilter::default(),
        "operations",
        "filter.operation_id",
    )
    .await;
    let one = w
        .observe_snapshot(&me, only_op(&ids[1], &[]))
        .await
        .unwrap();
    assert_eq!(one["operation"]["operation_id"], ids[1].as_str());
    assert!(
        one["operation"].get("result").is_none(),
        "the item is not the operation view"
    );
    // One operation alone over the budget: its own section is refused, by type.
    let w = World::new().await;
    let ids = w.insert_ops(&[(1, me.clone(), 800 << 10)]);
    assert_refused(&w, &me, only_op(&ids[0], &[]), "operation", "filter.types").await;
    let other = w
        .observe_snapshot(&me, only_op(&ids[0], &[EventType::Decision]))
        .await
        .unwrap();
    assert!(other.get("operation").is_none());
    // Operations and decisions together past the budget: the decisions are refused, and
    // leaving them out answers whole.
    let w = World::new().await;
    w.insert_ops(&[(1, me.clone(), 760 << 10)]);
    w.store
        .transaction(|tx| {
            for i in 0..200 {
                tx.insert_decision(&pending_decision(i))?;
            }
            Ok(())
        })
        .unwrap();
    assert_refused(
        &w,
        &me,
        EventFilter::default(),
        "pending_decisions",
        "filter.types",
    )
    .await;
    let ops_only = w
        .subscribe_snapshot(&me, types(&[EventType::OperationStateChanged]))
        .await
        .unwrap();
    assert_eq!(ops_only["operations"].as_array().unwrap().len(), 1);
}

/// ⟨PC1⟩ The sections follow the filter and the reader, on both paths, and the data is the typed
/// `event-snapshot` with no `boundary_seq`.
#[tokio::test]
async fn snapshot_sections_follow_the_filter() {
    use heimdall_contract::event::EventSnapshotData;
    let w = World::new().await;
    let me = reader(501);
    let ids = w.insert_ops(&[(1, me.clone(), 0), (2, reader(502), 0)]);
    w.insert_decisions(1);
    let keys =
        |v: &serde_json::Value| -> Vec<String> { v.as_object().unwrap().keys().cloned().collect() };
    let base = ["authority_generation", "environment_id"];
    let with = |extra: &[&str]| -> Vec<String> {
        let mut k: Vec<String> = base.iter().chain(extra).map(|s| (*s).to_owned()).collect();
        k.sort();
        k
    };
    let limited = CallerContext {
        role: ClientRole::LimitedConsumer,
        ..reader(501)
    };
    let stranger = CallerContext {
        role: ClientRole::LimitedConsumer,
        ..reader(503)
    };
    let cases: Vec<(&str, &CallerContext, EventFilter, Vec<String>, usize)> = vec![
        (
            "no filter",
            &me,
            EventFilter::default(),
            with(&["operations", "pending_decisions"]),
            2,
        ),
        (
            "operations",
            &me,
            types(&[EventType::OperationStateChanged]),
            with(&["operations"]),
            2,
        ),
        (
            "decisions",
            &me,
            types(&[EventType::Decision]),
            with(&["pending_decisions"]),
            0,
        ),
        (
            "neither",
            &me,
            types(&[EventType::ResourceChanged]),
            with(&[]),
            0,
        ),
        (
            "both",
            &me,
            types(&[EventType::Decision, EventType::OperationStateChanged]),
            with(&["operations", "pending_decisions"]),
            2,
        ),
        (
            "one operation",
            &me,
            only_op(&ids[0], &[]),
            with(&["operation"]),
            0,
        ),
        (
            "one operation, its type",
            &me,
            only_op(&ids[0], &[EventType::OperationStateChanged]),
            with(&["operation"]),
            0,
        ),
        (
            "one operation, another type",
            &me,
            only_op(&ids[0], &[EventType::Decision]),
            with(&[]),
            0,
        ),
        // A limited role: its own operations (same principal), no decision section.
        (
            "limited",
            &limited,
            EventFilter::default(),
            with(&["operations"]),
            1,
        ),
        (
            "limited, decisions only",
            &limited,
            types(&[EventType::Decision]),
            with(&[]),
            0,
        ),
        (
            "stranger",
            &stranger,
            EventFilter::default(),
            with(&["operations"]),
            0,
        ),
        // Another caller's operation is not this reader's to see: the section is omitted.
        (
            "stranger, one operation",
            &stranger,
            only_op(&ids[0], &[]),
            with(&[]),
            0,
        ),
    ];
    for (what, caller, filter, want, operations) in cases {
        let sub = w.subscribe_snapshot(caller, filter.clone()).await.unwrap();
        let obs = w.observe_snapshot(caller, filter).await.unwrap();
        for (path, data) in [("subscribe", &sub), ("observe", &obs)] {
            assert_eq!(keys(data), want, "{what} ({path}): {data}");
            assert!(data.get("boundary_seq").is_none(), "{what} ({path})");
            let typed: EventSnapshotData = serde_json::from_value(data.clone()).unwrap();
            assert_eq!(
                serde_json::to_value(&typed).unwrap(),
                *data,
                "{what} ({path})"
            );
            assert_eq!(typed.environment_id, env_id());
            if let Some(ops) = &typed.operations {
                assert_eq!(ops.len(), operations, "{what} ({path})");
            }
            if let Some(decisions) = &typed.pending_decisions {
                assert_eq!(decisions.len(), 1, "{what} ({path})");
                assert!(decisions[0].decision_id.is_some());
            }
            if let Some(op) = &typed.operation {
                assert_eq!(op.operation_id, ids[0]);
                assert_eq!(
                    op.state,
                    heimdall_contract::OperationState::AwaitingApproval
                );
                assert_eq!(op.code, None);
            }
        }
        assert_eq!(sub, obs, "{what}: both paths answer the same snapshot");
    }
}

/// ⟨PC1⟩ The snapshot is one transaction: an operation changed concurrently with the
/// subscribe is either in the snapshot, its event then not delivered again, or delivered
/// after it; never lost, never doubled.
#[tokio::test]
async fn snapshot_is_one_transaction_with_its_boundary() {
    let me = reader(501);
    for before_boundary in [true, false] {
        let w = World::new().await;
        let ids = w.insert_ops(&[(1, me.clone(), 0)]);
        let id = ids[0].clone();
        let change = {
            let store = w.store.clone();
            let publisher = w.publisher().clone();
            let id = id.clone();
            move || {
                let event = store
                    .transaction(|tx| {
                        let mut op = tx.operation(&id)?.unwrap();
                        op.state = heimdall_contract::OperationState::Running;
                        tx.update_operation(&op)?;
                        Ok(publisher
                            .publish_in(
                                tx,
                                EventType::OperationStateChanged,
                                Some(id.clone()),
                                serde_json::json!({ "state": "running" }),
                            )
                            .unwrap())
                    })
                    .unwrap();
                publisher.announce(event.clone());
                event
            }
        };
        let (start, event) = if before_boundary {
            // Committed after the live receiver exists and before the boundary is read.
            *w.hook.action.lock().unwrap() = Some(Box::new(change));
            let start = w
                .publisher()
                .subscribe(&me, EventFilter::default(), None, false)
                .await
                .unwrap();
            let event = w
                .hook
                .acted
                .lock()
                .unwrap()
                .clone()
                .expect("the change ran");
            (start, event)
        } else {
            let start = w
                .publisher()
                .subscribe(&me, EventFilter::default(), None, false)
                .await
                .unwrap();
            let event = change();
            (start, event)
        };
        let data = start.snapshot.clone().unwrap().data;
        let ops = data["operations"].as_array().unwrap();
        assert_eq!(ops.len(), 1);
        let mut c = Consumer::new(start);
        c.drain();
        let delivered = c.ids().contains(&event.event.event_id.to_string());
        if before_boundary {
            assert_eq!(ops[0]["state"], "running", "in the snapshot");
            assert!(!delivered, "and not delivered again");
        } else {
            assert_eq!(ops[0]["state"], "awaiting_approval", "not in the snapshot");
            assert!(delivered, "so delivered after it");
        }
        assert_eq!(
            c.delivered
                .iter()
                .filter(|e| e.event_id == event.event.event_id)
                .count(),
            usize::from(!before_boundary),
            "never doubled"
        );
    }
}

// =====================================================================================
// ⟨rev7; ADR-0013 §5.3, §5.4, D6; PC6, PC9⟩ Every gap ends the stream, lag and trim apart
// on the wire; `Subscribed.backlog` exact; `Subscribed.resync_reason` names the restart.
// =====================================================================================

/// `backlog` is exactly the visible, filter-matching events after the cursor, up to
/// [`BACKLOG_MAX`]; past it, and for every other cursor a backlog cannot serve, the start is
/// a whole snapshot whose `resync_reason` says why.
#[tokio::test]
async fn subscribe_backlog_is_exact_and_capped_and_a_restart_names_its_reason() {
    let w = World::new().await;
    let me = reader(501);
    let start = |from: Cursor, filter: EventFilter| {
        let p = w.publisher().clone();
        let me = me.clone();
        async move { p.subscribe(&me, filter, Some(from), false).await.unwrap() }
    };
    let from = w.publisher().head_cursor(&me).unwrap();
    w.publish(7);
    let s = start(from.clone(), EventFilter::default()).await;
    assert!(s.snapshot.is_none());
    assert_eq!((s.backlog.len(), s.resync_reason), (7, None), "N behind: N");
    // Only the filter's events count.
    let s = start(from.clone(), types(&[EventType::OperationStateChanged])).await;
    assert!(s.snapshot.is_none());
    assert_eq!((s.backlog.len(), s.resync_reason), (0, None));
    // Exactly BACKLOG_MAX behind: still a backlog start.
    let from = w.publisher().head_cursor(&me).unwrap();
    w.publish(BACKLOG_MAX as usize);
    let s = start(from.clone(), EventFilter::default()).await;
    assert!(s.snapshot.is_none());
    assert_eq!(s.backlog.len(), BACKLOG_MAX as usize);
    // One more: a whole snapshot, `backlog_too_long`.
    w.publish(1);
    let s = start(from, EventFilter::default()).await;
    assert!(s.snapshot.is_some() && s.backlog.is_empty());
    assert_eq!(s.resync_reason, Some(ResyncReason::BacklogTooLong));
    // Beyond the head, another reader's, malformed: `cursor_invalid`.
    let head = cursor::decode(&w.publisher().head_cursor(&me).unwrap())
        .unwrap()
        .seq;
    for bad in [
        w.publisher().cursor_at(&me, head + 5),
        w.publisher().head_cursor(&reader(502)).unwrap(),
        Cursor("!!".into()),
    ] {
        let s = start(bad, EventFilter::default()).await;
        assert!(s.snapshot.is_some() && s.backlog.is_empty());
        assert_eq!(s.resync_reason, Some(ResyncReason::CursorInvalid));
    }
    // An event that does not fit one frame in the backlog: `event_too_large`, never a
    // backlog that would end at it.
    let from = w.publisher().head_cursor(&me).unwrap();
    w.publish(1);
    w.publisher()
        .publish(
            EventType::ResourceChanged,
            None,
            serde_json::json!({ "pad": "x".repeat(heimdall_contract::ipc::MAX_CONTROL_FRAME_BYTES) }),
        )
        .unwrap();
    let s = start(from.clone(), EventFilter::default()).await;
    assert!(s.snapshot.is_some() && s.backlog.is_empty());
    assert_eq!(s.resync_reason, Some(ResyncReason::EventTooLarge));
    // The events before it are not enough to make it a backlog start, and a strict
    // caller is refused.
    let strict = w
        .publisher()
        .subscribe(&me, EventFilter::default(), Some(from), true)
        .await;
    assert_eq!(strict.unwrap_err(), SubscribeRefusal::ResyncRequired);
    // Below the retained tail: `history_trimmed`.
    let old = w.publisher().cursor_at(&me, 1);
    w.store
        .transaction(|tx| tx.trim_events(&env_id(), t0(), 1))
        .unwrap();
    assert!(retained_tail(&w) > 1);
    let s = start(old, EventFilter::default()).await;
    assert!(s.snapshot.is_some() && s.backlog.is_empty());
    assert_eq!(s.resync_reason, Some(ResyncReason::HistoryTrimmed));
    // No cursor: a snapshot start with no reason.
    let s = w
        .publisher()
        .subscribe(&me, EventFilter::default(), None, false)
        .await
        .unwrap();
    assert!(s.snapshot.is_some());
    assert_eq!(s.resync_reason, None);
}

mod wire_gaps {
    use super::*;
    use heimdall_contract::ipc::{PeerInfo, PrincipalInfo};
    use heimdall_ipc::session::{
        ConnectionLimits, ControlClient, ControlConnection, SubscribeOutcome,
    };
    use heimdall_runtime::dispatch::{EventRelay, OperationsDispatcher};
    use tokio_util::sync::CancellationToken;

    /// A real session over a duplex stream, served by the runtime's dispatcher and relay
    /// on `w`'s publisher (so retention and lag reach it exactly as in the service).
    async fn session(
        w: &World,
        stop: &CancellationToken,
    ) -> ControlClient<tokio::io::DuplexStream> {
        let relay = EventRelay::spawn(&w.ops, stop.clone());
        let dispatcher = OperationsDispatcher::new(w.ops.clone(), relay, w.clock.clone());
        let (server, stream) = tokio::io::duplex(4 << 20);
        let stop = stop.clone();
        tokio::spawn(async move {
            let _ = ControlConnection::new(server, ConnectionLimits::default())
                .with_server_identity(
                    env_id(),
                    PeerInfo {
                        name: "heimdall".into(),
                        version: "test".into(),
                    },
                )
                .serve(PrincipalInfo::OsUserUnix { uid: 501 }, dispatcher, stop)
                .await;
        });
        ControlClient::handshake(
            stream,
            PeerInfo {
                name: "heimdall-pc6-test".into(),
                version: "0".into(),
            },
            BTreeSet::new(),
            InteractionMode::NonInteractive,
        )
        .await
        .unwrap()
    }

    /// Subscribe; the handle, the head cursor, and the backlog count.
    async fn subscribe(
        c: &mut ControlClient<tokio::io::DuplexStream>,
        from: Option<Cursor>,
    ) -> (u64, Cursor, Option<u32>, Option<ResyncReason>) {
        match c.subscribe(EventFilter::default(), from).await.unwrap() {
            SubscribeOutcome::Subscribed {
                subscription,
                cursor,
                backlog,
                resync_reason,
                ..
            } => (subscription, cursor, backlog, resync_reason),
            SubscribeOutcome::Refused(env) => panic!("refused: {env:?}"),
        }
    }

    /// Let the relay and the session run (current-thread runtime).
    async fn settle() {
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
    }

    /// The gap ended the stream: nothing more for `ended` (an event published now goes only
    /// to a fresh subscription, which is the next frame on the wire), and `Unsubscribe` of it
    /// answers `NOT_FOUND`.
    async fn assert_ended(w: &World, c: &mut ControlClient<tokio::io::DuplexStream>, ended: u64) {
        assert_eq!(c.unsubscribe(ended).await.unwrap().code, Code::NotFound);
        let (fresh, _, _, _) = subscribe(c, None).await;
        let later = w.publish(1);
        let (sub, ev) = c.next_event().await.unwrap();
        assert_eq!(sub, fresh, "nothing was sent for the ended subscription");
        assert_eq!(ev.event_id, later[0].event.event_id);
    }

    /// The ruled test: with a subscriber behind, retention trims past its position; the
    /// stream delivers exactly one `resync_required` with reason `history_trimmed` and
    /// `subscription_ended: true` at its last delivered cursor, then nothing.
    #[tokio::test]
    async fn a_trim_ends_the_stream_visibly() {
        let w = World::new().await;
        let stop = CancellationToken::new();
        let mut c = session(&w, &stop).await;
        let (subscription, head, _, _) = subscribe(&mut c, None).await;
        // The subscriber is behind `N`: `N + 1` is held back while `N` cannot be read,
        // then retention removes `N` before the retry.
        let n = commit_unannounced(&w, 1);
        let n1 = commit_unannounced(&w, 2);
        w.hook.fail_commits.store(1, Ordering::SeqCst);
        w.publisher().announce(n1.clone());
        w.store
            .transaction(|tx| tx.trim_events(&env_id(), t0(), 1))
            .unwrap();
        assert!(retained_tail(&w) >= n.seq);
        w.publisher().retry_held();
        settle().await;
        let (sub, ev) = c.next_event().await.unwrap();
        assert_eq!(sub, subscription);
        assert_eq!(ev.event_type, EventType::ResyncRequired);
        assert_eq!(
            ev.payload,
            serde_json::json!({ "reason": "history_trimmed", "subscription_ended": true }),
            "a trim, never forced through a lag"
        );
        assert_eq!(ev.cursor, head, "the last delivered cursor");
        assert_eq!(ev.environment_id, env_id());
        assert_no_canary(&serde_json::to_string(&ev).unwrap());
        assert_ended(&w, &mut c, subscription).await;
        // Resuming from the frozen cursor restarts from a whole snapshot, and says why.
        let (_, _, backlog, reason) = subscribe(&mut c, Some(head)).await;
        assert_eq!(
            (backlog, reason),
            (None, Some(ResyncReason::HistoryTrimmed))
        );
        stop.cancel();
    }

    /// A lagging subscriber (its buffer overflows) gets exactly one `resync_required` with
    /// reason `subscriber_lagged`, `dropped` and `subscription_ended: true`, and the stream
    /// ends.
    #[tokio::test]
    async fn a_lag_ends_the_stream_told_apart_from_a_trim() {
        let w = World::new().await;
        let stop = CancellationToken::new();
        let mut c = session(&w, &stop).await;
        let (subscription, _, _, _) = subscribe(&mut c, None).await;
        let first = w.publish(1);
        let (_, ev) = c.next_event().await.unwrap();
        assert_eq!(ev.event_id, first[0].event.event_id);
        let delivered = ev.cursor;
        // 300 events with no yield: the 256-event buffer overflows.
        w.publish(300);
        settle().await;
        let (sub, ev) = c.next_event().await.unwrap();
        assert_eq!(sub, subscription);
        assert_eq!(ev.event_type, EventType::ResyncRequired);
        assert_eq!(ev.payload["reason"], "subscriber_lagged");
        assert_eq!(ev.payload["subscription_ended"], true);
        assert!(ev.payload["dropped"].as_u64().unwrap() >= 300 - 256);
        assert_eq!(ev.cursor, delivered, "the last delivered cursor");
        assert_ended(&w, &mut c, subscription).await;
        stop.cancel();
    }

    /// `Subscribed.backlog` on the wire: exactly the frames that follow before live ones.
    #[tokio::test]
    async fn the_backlog_count_is_the_frames_that_follow() {
        let w = World::new().await;
        let stop = CancellationToken::new();
        let mut c = session(&w, &stop).await;
        let from = w.publisher().head_cursor(&reader(501)).unwrap();
        let missed = w.publish(5);
        let (subscription, head, backlog, reason) = subscribe(&mut c, Some(from)).await;
        assert_eq!((backlog, reason), (Some(5), None));
        let live = w.publish(1);
        let mut got = Vec::new();
        for _ in 0..6 {
            let (sub, ev) = c.next_event().await.unwrap();
            assert_eq!(sub, subscription);
            got.push(ev);
        }
        let ids: Vec<_> = got.iter().map(|e| e.event_id.clone()).collect();
        let expected: Vec<_> = missed
            .iter()
            .chain(&live)
            .map(|e| e.event.event_id.clone())
            .collect();
        assert_eq!(ids, expected);
        assert_eq!(
            got[4].cursor, head,
            "the head is the last backlog event's cursor"
        );
        stop.cancel();
    }
}

/// ⟨rev7; PC5, PC10⟩ One `observe events` page after `cursor` (ADR-0013 §5.6).
async fn page_after(
    w: &World,
    me: &CallerContext,
    cursor: Cursor,
    limit: Option<u32>,
) -> Result<serde_json::Value, heimdall_app::OpError> {
    w.ops
        .observe(
            &Caller::unattended(me.clone()),
            ObserveRequest::Events {
                cursor: Some(cursor),
                filter: EventFilter::default(),
                limit,
            },
        )
        .await
        .map(|done| done.data)
}

/// Publish one `resource_changed` event whose payload pads it to about `bytes`.
fn publish_padded(w: &World, bytes: usize) -> SequencedEvent {
    w.publisher()
        .publish(
            EventType::ResourceChanged,
            None,
            serde_json::json!({ "pad": "x".repeat(bytes) }),
        )
        .unwrap()
}

/// The events of a page, and the sum of their serialized lengths.
fn page_events(page: &serde_json::Value) -> (Vec<Event>, usize) {
    let events: Vec<Event> = serde_json::from_value(page["events"].clone()).unwrap();
    let bytes = events
        .iter()
        .map(|e| serde_json::to_vec(e).unwrap().len())
        .sum();
    (events, bytes)
}

/// The cursor a page names.
fn page_cursor(page: &serde_json::Value) -> Cursor {
    serde_json::from_value(page["cursor"].clone()).unwrap()
}

/// A page-mode `RESYNC_REQUIRED`: its reason, and no cursor anywhere in the envelope.
fn assert_page_resync(e: heimdall_app::OpError, reason: ResyncReason) {
    assert_eq!(e.code, Code::ResyncRequired, "{reason:?}");
    assert_eq!(e.next.action, "resync");
    assert_eq!(e.next.cursor, None, "{reason:?}: no cursor");
    let env = serde_json::to_value(e.into_envelope()).unwrap();
    assert_eq!(env["code"], "RESYNC_REQUIRED");
    assert_eq!(env["data"]["error"]["reason"], reason.as_str());
    assert!(env["next"].get("cursor").is_none(), "{env}");
    assert!(
        env["data"]["error"]["next"].get("cursor").is_none(),
        "{env}"
    );
    assert_no_canary(&env.to_string());
}

/// ⟨rev7; PC10⟩ ADR-0013 §5.3: a page-mode `RESYNC_REQUIRED` carries its reason and no
/// cursor, for every reason a page can meet: `cursor_invalid` (another reader's, another
/// environment's, malformed, beyond the head), `history_trimmed` (below the retained tail)
/// and `event_too_large` (§5.6). The recovery is a fresh whole snapshot, whose cursor pages on.
#[tokio::test]
async fn page_mode_resync_names_its_reason_and_carries_no_cursor() {
    let w = World::new().await;
    let me = reader(501);
    w.publish(3);
    let head = cursor::decode(&w.publisher().head_cursor(&me).unwrap())
        .unwrap()
        .seq;
    for bad in [
        w.publisher().head_cursor(&reader(502)).unwrap(),
        cursor::encode(&CursorParts {
            reader_tag: cursor::reader_tag(&me),
            environment: EnvironmentId::from_random_bytes([1; 16]),
            seq: 1,
        }),
        Cursor("!!".into()),
        w.publisher().cursor_at(&me, head + 5),
    ] {
        let e = page_after(&w, &me, bad, None).await.unwrap_err();
        assert_page_resync(e, ResyncReason::CursorInvalid);
    }
    // Below the retained tail.
    let old = w.publisher().cursor_at(&me, 1);
    w.store
        .transaction(|tx| tx.trim_events(&env_id(), t0(), 1))
        .unwrap();
    assert!(retained_tail(&w) > 1);
    let e = page_after(&w, &me, old, None).await.unwrap_err();
    assert_page_resync(e, ResyncReason::HistoryTrimmed);
    // The first event after the cursor does not fit one frame.
    let before = w.publisher().head_cursor(&me).unwrap();
    publish_padded(&w, heimdall_contract::ipc::MAX_CONTROL_FRAME_BYTES);
    let e = page_after(&w, &me, before, None).await.unwrap_err();
    assert_page_resync(e, ResyncReason::EventTooLarge);
    // Recovery: a fresh whole snapshot, then pages from its cursor only.
    let fresh = w
        .ops
        .observe(
            &Caller::unattended(me.clone()),
            ObserveRequest::Events {
                cursor: None,
                filter: EventFilter::default(),
                limit: None,
            },
        )
        .await
        .unwrap();
    let from: Cursor = serde_json::from_value(fresh.data["snapshot"]["cursor"].clone()).unwrap();
    let after = w.publish(1);
    let page = page_after(&w, &me, from, None).await.unwrap();
    let (events, _) = page_events(&page);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_id, after[0].event.event_id);
    assert_eq!(page["more"], false);
}

/// ⟨rev7; PC5⟩ ADR-0013 §5.6: a page holds up to `limit` events and at most the 768 KiB
/// budget, and stops before the event that would exceed it; a first event over the budget
/// but within a frame comes alone (a singleton page); an event that does not fit one frame
/// is never paged past silently: the page before it stops, and the page that would start at
/// it answers `RESYNC_REQUIRED` / `event_too_large` with no cursor. Every page carries `more`
/// and the cursor after its last event, so a traversal misses nothing.
#[tokio::test]
async fn event_pages_are_bounded_by_bytes_and_a_large_first_event_comes_alone() {
    use heimdall_app::events::{EVENT_PAGE_BUDGET_BYTES, fits_one_page_frame};
    let w = World::new().await;
    let me = reader(501);
    let kib = 1 << 10;
    // Six 200 KiB events: three fit the budget, the fourth would pass it.
    let from = w.publisher().head_cursor(&me).unwrap();
    let six: Vec<_> = (0..6).map(|_| publish_padded(&w, 200 * kib)).collect();
    let first = page_after(&w, &me, from, None).await.unwrap();
    let (events, bytes) = page_events(&first);
    assert_eq!(
        events.len(),
        3,
        "the page stops before the event over the budget"
    );
    assert!(bytes <= EVENT_PAGE_BUDGET_BYTES, "{bytes}");
    let next = serde_json::to_vec(&six[3].event).unwrap().len();
    assert!(bytes + next > EVENT_PAGE_BUDGET_BYTES);
    assert_eq!(first["more"], true);
    assert_eq!(
        page_cursor(&first),
        events[2].cursor,
        "the cursor after its last event"
    );
    let second = page_after(&w, &me, page_cursor(&first), None)
        .await
        .unwrap();
    let (rest, bytes) = page_events(&second);
    assert!(bytes <= EVENT_PAGE_BUDGET_BYTES);
    let ids: Vec<_> = events
        .iter()
        .chain(&rest)
        .map(|e| e.event_id.clone())
        .collect();
    let expected: Vec<_> = six.iter().map(|p| p.event.event_id.clone()).collect();
    assert_eq!(ids, expected, "no event is skipped or repeated");
    assert_eq!(second["more"], false);

    // A small event, then one over the budget but within a frame, then a small one: the
    // first page stops before the large one, which then comes alone.
    let from = page_cursor(&second);
    let small = publish_padded(&w, kib);
    let large = publish_padded(&w, 900 * kib);
    let large_len = serde_json::to_vec(&large.event).unwrap().len() + 200;
    assert!(large_len > EVENT_PAGE_BUDGET_BYTES && fits_one_page_frame(large_len));
    let tail = publish_padded(&w, kib);
    let a = page_after(&w, &me, from, None).await.unwrap();
    let (events, _) = page_events(&a);
    assert_eq!(
        events.iter().map(|e| &e.event_id).collect::<Vec<_>>(),
        [&small.event.event_id]
    );
    assert_eq!(a["more"], true);
    let b = page_after(&w, &me, page_cursor(&a), None).await.unwrap();
    let (events, bytes) = page_events(&b);
    assert_eq!(events.len(), 1, "a singleton page");
    assert_eq!(events[0].event_id, large.event.event_id);
    assert!(bytes > EVENT_PAGE_BUDGET_BYTES);
    assert_eq!(b["more"], true);
    assert_eq!(page_cursor(&b), events[0].cursor);
    let c = page_after(&w, &me, page_cursor(&b), None).await.unwrap();
    let (events, _) = page_events(&c);
    assert_eq!(
        events.iter().map(|e| &e.event_id).collect::<Vec<_>>(),
        [&tail.event.event_id]
    );
    assert_eq!(c["more"], false);

    // A small event, then one that does not fit one frame: the page before it stops, and
    // the next one is the explicit gap.
    let from = page_cursor(&c);
    let small = publish_padded(&w, kib);
    publish_padded(&w, heimdall_contract::ipc::MAX_CONTROL_FRAME_BYTES);
    publish_padded(&w, kib);
    let d = page_after(&w, &me, from, None).await.unwrap();
    let (events, _) = page_events(&d);
    assert_eq!(
        events.iter().map(|e| &e.event_id).collect::<Vec<_>>(),
        [&small.event.event_id]
    );
    assert_eq!(d["more"], true);
    let e = page_after(&w, &me, page_cursor(&d), None)
        .await
        .unwrap_err();
    assert_page_resync(e, ResyncReason::EventTooLarge);
}

/// ⟨rev7⟩ ADR-0013 §5.6 bounds a page at `limit` ≤ 500 events (`Limits::max_event_page`);
/// ⟨ruled 2026-11-27⟩ a `limit` of 0 or over 500 is refused `USAGE_ERROR` (next
/// `fix_request`), never clamped, as for inspect pages; 1 and 500 are served.
#[tokio::test]
async fn an_event_page_limit_of_0_or_over_500_is_refused() {
    let w = World::new().await;
    let me = reader(501);
    let from = w.publisher().head_cursor(&me).unwrap();
    w.publish(502);
    for limit in [0, 501, 10_000] {
        let e = page_after(&w, &me, from.clone(), Some(limit))
            .await
            .unwrap_err();
        assert_eq!(e.code, Code::UsageError, "limit {limit}");
        assert_eq!(e.next.action, "fix_request", "limit {limit}");
    }
    let page = page_after(&w, &me, from.clone(), Some(500)).await.unwrap();
    assert_eq!(page_events(&page).0.len(), 500);
    assert_eq!(page["more"], true);
    let page = page_after(&w, &me, from, Some(1)).await.unwrap();
    assert_eq!(page_events(&page).0.len(), 1);
}
