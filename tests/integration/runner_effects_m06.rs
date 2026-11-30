//! ⟨M06 U4, U4b⟩ Resynchronization over a management session, the paired dispatch path, and
//! the second controller (m06-plan U4 "adapter", U4b; ADR-0012 §7.4–§7.5, §8; M06-T06).
//!
//! The runner is its real store, operations, runner runtime and sync service; a controller is
//! its real outbox, resynchronization and issuer barrier over its own store
//! (`runner_sync_fixture_m06`). Disposable state only.
//!
//! **Adapter rows (A07's runner rows):**
//! * a reconnect with uncertain time on the runner still applies tombstones and policy
//!   revisions, and issuance stays gated;
//! * the issuing controller reconnects after the other controller revoked its grant: its
//!   issuer marks the grant revoked and counts the residual before any reserve;
//! * a changed host key, a substituted environment ID or client gives `held`, with nothing
//!   sent and nothing reset;
//! * the paired dispatch path: `runner.deliver_effect` and `runner.authority_report` reach
//!   the sync service through `PairedRunner::runner_request`.
//!
//! **T06 (the second controller):** wrong role, invitation replay, route substitution, an
//! untrusted issuer, renewal without an issuer.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

#[path = "runner_fixture_m06.rs"]
mod fixture;
#[path = "runner_sync_fixture_m06.rs"]
mod sync_fixture;

use std::sync::Arc;
use std::time::Duration;

use fixture::*;
use heimdall_app::OpError;
use heimdall_app::context::Caller;
use heimdall_app::remote_env_second::{IssuerStanding, issuer_standing, narrow};
use heimdall_app::remote_status::{
    IssuanceGate, Narrowing, TimeSample, is_held, note_open_failure,
};
use heimdall_app::remote_status_barrier::{
    BarrierRefusal, CountedResidual, authentication_residual_of, counted_residual,
    residual_statement,
};
use heimdall_contract::code::Code;
use heimdall_contract::envelope::reason;
use heimdall_contract::ids::{EnvironmentId, GrantId, KeyFingerprint};
use heimdall_contract::managed::DestinationClock;
use heimdall_contract::remote::{
    Connectivity, EffectTarget, ManagementPolicy, Role, RunnerRequest,
};
use heimdall_contract::trust::PolicyTarget;
use heimdall_contract::{GrantState, Timestamp};
use heimdall_domain::decision::DecisionState;
use heimdall_domain::issuance::IssuanceState;
use heimdall_domain::policy::PauseState;
use heimdall_domain::principal::{CallerContext, ClientRole, PrincipalRef};
use heimdall_domain::time::Clock;
use heimdall_remote::invitations::{Invitations, JoinRequest, NewInvitation, TimeReading};
use heimdall_remote::line::{PublicKeyText, ServeCommand};
use heimdall_remote::testing::MemoryLines;
use heimdall_runtime::paired::{PairedRunner, RunnerOptions};
use heimdall_runtime::runner::RunnerRuntime;
use heimdall_runtime::runner::issuance::IssuanceFailure;
use heimdall_store::ext_effects::{AppliedRecord, AuthorityReport, EffectAck};
use heimdall_store::ext_m06::ClientState;
use sync_fixture::*;

const MINUTE: Duration = Duration::from_secs(60);

fn revoke_of(r: &Rig) -> Narrowing {
    Narrowing::RevokeGrant {
        grant: r.w.grant.clone(),
        grant_generation: r.w.generation(),
    }
}

/// Prepare the fixture grant for controller A, take a good sample, install one certificate
/// for `h1` valid for an hour. Returns its `valid_before`.
fn issue_from_a(r: &Rig) -> Timestamp {
    let w = &r.w;
    w.trust(&w.ca_a, &controller_a());
    let g = w.generation();
    let prepared = w
        .runner
        .issuance()
        .prepare(&controller_a(), &w.grant, g)
        .unwrap();
    w.good_sample();
    let valid_before = Timestamp::from_second(plus(w.clock.wall(), HOUR).as_second()).unwrap();
    let cert = w.sign(&w.ca_a, &prepared, &pair("h1"), valid_before);
    w.runner
        .issuance()
        .install(&controller_a(), &w.grant, g, &cert)
        .unwrap();
    valid_before
}

fn reason_of(e: &OpError) -> Option<&str> {
    e.reason.as_deref()
}

// --- adapter rows ----------------------------------------------------------------------------

/// The runner's time is uncertain at the reconnect. Narrowing does not wait for it: the
/// revoke, the pause and the cutoff are all applied and acknowledged, in the order they were
/// produced and before the report. Issuance stays gated: the runner's time is not bounded.
#[tokio::test]
async fn reconnect_with_uncertain_time_still_applies_tombstones_and_policy_revisions() {
    let r = rig().await;
    let b = controller(&r, &controller_b(), Role::Owner);
    let at = plus(b.now(), 6 * HOUR);
    let keys = [
        b.produce(&revoke_of(&r)).unwrap(),
        b.produce(&Narrowing::PausePolicy {
            policy: policy_id(),
        })
        .unwrap(),
        b.produce(&Narrowing::Cutoff {
            scope: PolicyTarget::All,
            at,
        })
        .unwrap(),
    ];
    assert_eq!(b.pending(), 3);

    r.make_time_uncertain().await;
    let mut s = r.session(&controller_b());
    let out = b.resync(&mut s).await.unwrap();

    // All three, in order, each acknowledged under its own key.
    assert_eq!(
        out.acknowledged.iter().map(|a| &a.key).collect::<Vec<_>>(),
        keys.iter().collect::<Vec<_>>()
    );
    assert_eq!(b.pending(), 0);
    // The tombstone and both revisions are durable on the runner.
    let (tombstone, rows) =
        r.w.store
            .transaction(|tx| Ok((tx.tombstone(&r.w.grant)?, tx.remote_policy_revisions()?)))
            .unwrap();
    assert!(tombstone.is_some());
    assert_eq!(rows.len(), 2);
    assert_ne!(r.grant_state(), GrantState::Active);
    let p = r.policy();
    assert!(matches!(p.pause, PauseState::Paused { .. }));
    // Uncertain and unbounded: the future cutoff fires at once, never later than the wall
    // clock read; its row keeps the owner's instant.
    assert!(matches!(
        out.acknowledged[2].record,
        AppliedRecord::PolicyRevision { fired: true, .. }
    ));
    assert!(p.cutoff_at.is_some_and(|c| c <= r.w.clock.wall()));
    assert_eq!(rows[1].cutoff_at, Some(at));
    // The report came after the effects and shows them.
    assert_eq!(out.report.tombstones.len(), 1);
    assert_eq!(out.report.policy_revisions.len(), 2);
    assert!(!out.report.time_bounded);
    // No sample from a controller that is not the time source, no bound: gated.
    assert_eq!(out.time, TimeSample::Refused);
    assert!(!out.time_bounded);
    let other = GrantId::from_random_bytes([0x33; 16]);
    assert_eq!(
        b.reserve(&other, None, plus(b.now(), HOUR)),
        Err(BarrierRefusal::TimeUnbounded)
    );
    assert_eq!(
        BarrierRefusal::TimeUnbounded.to_error().code,
        Code::TimeUncertain
    );
}

/// Controller A issued for the grant; controller B revokes it while A is away. When A
/// reconnects, before it can reserve anything: the barrier is closed until the report is
/// read; reading it marks the grant revoked in A's ledger and counts its certificates in the
/// residual (reserved and published, until their `valid_before`); a reservation made before
/// is voided at publish; and no new one is admitted.
#[tokio::test]
async fn the_issuing_controller_reconnects_after_the_other_revoked_its_grant() {
    let r = rig().await;
    let valid_before = issue_from_a(&r);
    let a = controller(&r, &controller_a(), Role::Owner);
    // ⟨M08 W4-RF1, W4R-02⟩ A issued for the grant because it delivered it to that runner: its
    // record of the delivery is what lets the runner's report tombstone the grant in A's
    // ledger (`reconcile_in` takes a tombstone only for a grant delivered to that runner).
    let now = a.now();
    a.store
        .transaction(|tx| {
            heimdall_app::remote_status_driver::deliver_runner_grant(
                tx,
                &a.pin,
                &r.w.grant,
                &std::collections::BTreeSet::from([pair("h1")]),
                &std::collections::BTreeSet::from(["permit-pty".to_owned()]),
                deadline(),
                now,
            )
        })
        .unwrap()
        .unwrap();
    // A's counted history: the installed certificate (published) and a renewal it had
    // reserved, valid half an hour longer.
    let published = a.reserved_earlier(&r.w.grant, valid_before, true);
    let renewal_until = plus(valid_before, 30 * MINUTE);
    let reserved = a.reserved_earlier(&r.w.grant, renewal_until, false);

    // B revokes; A is not connected.
    let b = controller(&r, &controller_b(), Role::Owner);
    b.produce(&revoke_of(&r)).unwrap();
    let mut sb = r.session(&controller_b());
    let out_b = b.resync(&mut sb).await.unwrap();
    assert_eq!(out_b.acknowledged.len(), 1);
    // B holds no counted history for the grant: it reports the residual unknown.
    let unknown = b
        .store
        .transaction(|tx| counted_residual(tx, &r.w.grant))
        .unwrap();
    assert_eq!(unknown, CountedResidual::Unknown);
    assert!(out_b.revoked.is_empty(), "not B's ledger");
    let residual = authentication_residual_of(unknown, DestinationClock::Unmeasured);
    assert!(residual_statement(residual.as_ref()).starts_with("unknown"));

    // A, before its reconnect: gated.
    assert_eq!(a.status(false).issuance, IssuanceGate::AwaitingResync);
    assert_eq!(
        a.reserve(&r.w.grant, None, renewal_until),
        Err(BarrierRefusal::NotReconciled)
    );
    assert_eq!(
        a.publish(&reserved, None),
        Err(BarrierRefusal::NotReconciled)
    );
    assert_eq!(
        a.entry_state(&reserved),
        IssuanceState::Reserved,
        "a transient refusal keeps the reservation counted"
    );

    // A reconnects and reads the report.
    let mut sa = r.session(&controller_a());
    let out = a.resync(&mut sa).await.unwrap();
    assert_eq!(out.revoked.len(), 1);
    let revoked = &out.revoked[0];
    assert_eq!(revoked.grant, r.w.grant);
    assert!(revoked.marked_now, "the ledger's tombstone is written now");
    // The residual: the latest counted `valid_before`, the reserved renewal included.
    assert_eq!(revoked.residual, CountedResidual::Until(renewal_until));
    assert!(
        a.store
            .transaction(|tx| tx.tombstone(&r.w.grant))
            .unwrap()
            .is_some()
    );
    // Stated with the destination clock's error, never a bare deadline.
    let unmeasured = authentication_residual_of(revoked.residual, DestinationClock::Unmeasured);
    assert_eq!(
        unmeasured
            .as_ref()
            .unwrap()
            .latest_possible_credential_expiry,
        Some(renewal_until)
    );
    assert!(
        residual_statement(unmeasured.as_ref())
            .contains("plus an unmeasured destination-clock error")
    );

    // Nothing new, and the earlier reservation is voided at publish (then no longer counted).
    assert_eq!(out.time, TimeSample::Accepted);
    assert_eq!(
        a.reserve(&r.w.grant, None, renewal_until),
        Err(BarrierRefusal::GrantRevoked)
    );
    assert_eq!(
        a.publish(&reserved, None),
        Err(BarrierRefusal::GrantRevoked)
    );
    assert_eq!(a.entry_state(&reserved), IssuanceState::Voided);
    assert_eq!(a.entry_state(&published), IssuanceState::Published);
    assert_eq!(
        a.store
            .transaction(|tx| counted_residual(tx, &r.w.grant))
            .unwrap(),
        CountedResidual::Until(valid_before),
        "the published certificate counts until its valid_before"
    );
    // The runner dropped the key and the certificate at the revoke.
    assert!(out.report.certificates.is_empty());
    // A second report changes nothing in the ledger.
    let mut again = r.session(&controller_a());
    let out = a.resync(&mut again).await.unwrap();
    assert!(!out.revoked[0].marked_now);
}

/// `held`: a changed host key (refused by the session opener), an environment ID or a client
/// that does not match the pin. Nothing is sent, the pin and the outbox are untouched, the
/// barrier is closed, and only a session that matches the pin again clears it.
#[tokio::test]
async fn a_changed_host_key_gives_held_with_no_reset() {
    let r = rig().await;
    let a = controller(&r, &controller_a(), Role::Owner);
    let pin_before = a.pin.clone();
    // A good first contact.
    let mut s = r.session(&controller_a());
    a.resync(&mut s).await.unwrap();
    assert_eq!(a.status(true).connectivity, Connectivity::Connected);
    assert_eq!(a.status(true).issuance, IssuanceGate::Reconciled);
    let key = a.produce(&revoke_of(&r)).unwrap();

    // The host key changed: the opener refuses before any hello.
    r.w.clock.advance(MINUTE);
    let refused = OpError::new(Code::HostTrustChanged, "the host key is not the pinned key");
    let seen =
        note_open_failure(&a.store, &a.barrier, &a.pin.environment, &refused, a.now()).unwrap();
    assert_eq!(
        seen,
        Connectivity::Unreachable {
            reason: reason::ENVIRONMENT_IDENTITY_MISMATCH.into()
        }
    );
    let contact = a
        .store
        .transaction(|tx| tx.remote_contact(&a.pin.environment))
        .unwrap();
    assert!(is_held(&contact));
    assert!(
        contact.last_seen_at.is_some(),
        "the last good contact is kept"
    );
    assert_eq!(a.status(false).issuance, IssuanceGate::AwaitingResync);
    assert_eq!(a.pending(), 1, "the effect waits");

    // A session that answers with another environment ID, then one bound to another client:
    // held, and not one request is sent.
    let mut substituted = r.session(&controller_a());
    substituted.environment = EnvironmentId::from_random_bytes([0x66; 16]);
    let e = a.resync(&mut substituted).await.unwrap_err();
    assert_eq!(e.code, Code::CapabilityUnavailable);
    assert_eq!(reason_of(&e), Some(reason::ENVIRONMENT_IDENTITY_MISMATCH));
    assert_eq!(substituted.sent(), 0);
    let mut other_client = r.session(&controller_a());
    other_client.reported_client = Some(controller_b());
    let e = a.resync(&mut other_client).await.unwrap_err();
    assert_eq!(reason_of(&e), Some(reason::ENVIRONMENT_IDENTITY_MISMATCH));
    assert_eq!(other_client.sent(), 0);

    // No reset: the pin is what it was, the effect is still pending, the runner has not
    // received it, and issuance is gated.
    assert_eq!(a.pin, pin_before);
    assert_eq!(a.pending(), 1);
    assert!(
        r.w.store
            .transaction(|tx| tx.remote_effect_ack(&key))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        a.reserve(&r.w.grant, None, plus(a.now(), HOUR)),
        Err(BarrierRefusal::NotReconciled)
    );
    assert!(matches!(
        a.status(false).connectivity,
        Connectivity::Unreachable { reason } if reason == reason::ENVIRONMENT_IDENTITY_MISMATCH
    ));

    // The pinned identity again: the hold clears and the effect is delivered.
    let mut good = r.session(&controller_a());
    let out = a.resync(&mut good).await.unwrap();
    assert_eq!(out.acknowledged.len(), 1);
    assert_eq!(a.status(true).connectivity, Connectivity::Connected);
    drop(good);
    heimdall_app::remote_status::session_ended(&a.barrier, &a.pin.environment);
    assert!(matches!(
        a.status(false).connectivity,
        Connectivity::Disconnected { .. }
    ));
    assert_eq!(a.status(false).issuance, IssuanceGate::AwaitingResync);
}

/// The dispatch path: a paired owner's `runner.deliver_effect` and `runner.authority_report`
/// are served through `PairedRunner::runner_request` (after the role table and the
/// pre-dispatch rules, which `integration_remote_runtime_m06` covers), and a redelivery
/// answers the recorded acknowledgement.
#[tokio::test]
async fn paired_runner_requests_reach_the_sync_service() {
    let r = rig().await;
    let runtime = Arc::new(RunnerRuntime::new(
        r.w.store.clone(),
        r.w.clock.clone(),
        Arc::new(heimdall_credential::vault::KeyVault::new()),
        heimdall_runtime::runner::time::RunnerTimePolicy::default(),
        heimdall_contract::remote::RunnerLifetime::Unknown,
    ));
    let paired = PairedRunner::new(
        r.w.store.clone(),
        r.ops.clone(),
        r.w.clock.clone(),
        RunnerOptions::default(),
    )
    .with_runtime(runtime);
    let caller = Rig::caller(&controller_b());
    let request = RunnerRequest::DeliverEffect {
        effect: effect(4),
        target: EffectTarget::GrantRevoke {
            grant: r.w.grant.clone(),
            grant_generation: r.w.generation(),
        },
    };
    let first = paired.runner_request(&caller, 3, request.clone()).await;
    assert_eq!(first.code, Code::Ok, "{first:?}");
    let ack: EffectAck = serde_json::from_value(first.data.clone()).unwrap();
    assert_eq!(ack.key.producer, controller_b(), "the session's client");
    assert!(
        r.w.store
            .transaction(|tx| tx.tombstone(&r.w.grant))
            .unwrap()
            .is_some()
    );
    let again = paired.runner_request(&caller, 3, request).await;
    assert_eq!(
        again.data, first.data,
        "a redelivery answers the same acknowledgement"
    );

    let report = paired
        .runner_request(&caller, 3, RunnerRequest::AuthorityReport)
        .await;
    assert_eq!(report.code, Code::Ok);
    let report: AuthorityReport = serde_json::from_value(report.data).unwrap();
    assert_eq!(report.environment, r.w.env);
    assert_eq!(report.tombstones.len(), 1);

    // A local caller (no paired client) is not a producer.
    let local = Caller::unattended(CallerContext {
        principal: PrincipalRef::UnixUser { uid: 1000 },
        role: ClientRole::Owner,
        remote_client: None,
    });
    let refused = paired
        .runner_request(&local, 3, RunnerRequest::AuthorityReport)
        .await;
    assert_eq!(refused.code, Code::CapabilityUnavailable);
}

// --- T06: the second controller --------------------------------------------------------------

/// T06 "wrong role": only an owner delivers narrowing effects or reads the authority report.
/// A limited client is refused on the runner with nothing recorded; a controller whose pin is
/// not an owner's produces nothing and has no issuer standing.
#[tokio::test]
async fn t06_wrong_role_delivers_nothing() {
    let r = rig().await;
    // A requester client in the runner's role table, enrolled by invitation.
    let requester = enroll(&r, Role::Requester, 7);
    let target = EffectTarget::GrantRevoke {
        grant: r.w.grant.clone(),
        grant_generation: r.w.generation(),
    };
    for caller in [
        // Its own, limited, session.
        Caller::unattended(CallerContext {
            principal: PrincipalRef::UnixUser { uid: 1000 },
            role: ClientRole::LimitedConsumer,
            remote_client: Some(requester.clone()),
        }),
        // A session that claims the owner role for a client the table does not give it to.
        Rig::caller(&requester),
        // A client the role table does not know.
        Rig::caller(&client(0x77)),
    ] {
        let e = r
            .sync
            .deliver(r.w.runner.as_ref(), &caller, &effect(1), &target)
            .await
            .unwrap_err();
        assert_eq!(e.code, Code::CapabilityUnavailable, "{caller:?}");
        assert_eq!(reason_of(&e), Some(reason::ROLE_INSUFFICIENT));
        let e = r
            .sync
            .authority_report(r.w.runner.as_ref(), &caller)
            .await
            .unwrap_err();
        assert_eq!(reason_of(&e), Some(reason::ROLE_INSUFFICIENT));
    }
    assert_eq!(r.grant_state(), GrantState::Active);
    assert!(
        r.w.store
            .transaction(|tx| tx.tombstones())
            .unwrap()
            .is_empty()
    );

    // The controller side: a device that is a requester on that runner.
    let limited = controller(&r, &requester, Role::Requester);
    let now = limited.now();
    let e = limited
        .store
        .transaction(|tx| narrow(tx, &limited.pin, &revoke_of(&r), now))
        .unwrap()
        .unwrap_err();
    assert_eq!(reason_of(&e), Some(reason::ROLE_INSUFFICIENT));
    assert_eq!(limited.pending(), 0);
    let ca = r.w.ca_b.fingerprint().unwrap();
    let e = issuer_standing(&limited.pin, Some(&ca), None).unwrap_err();
    assert_eq!(reason_of(&e), Some(reason::ROLE_INSUFFICIENT));
}

/// Standard base64 (padded), enough for a fixture key blob.
fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A disposable Ed25519 public key (fixed bytes; public text only, never a private key).
fn key(n: u8) -> (String, KeyFingerprint) {
    let mut blob = Vec::new();
    blob.extend_from_slice(&11u32.to_be_bytes());
    blob.extend_from_slice(b"ssh-ed25519");
    blob.extend_from_slice(&32u32.to_be_bytes());
    let mut k = [0x5au8; 32];
    k[0] = n;
    blob.extend_from_slice(&k);
    let text = format!("ssh-ed25519 {}", b64(&blob));
    let fp = PublicKeyText::parse(&text).unwrap().fingerprint();
    (text, fp)
}

/// Enroll a client with `role` and fixture key `n` by invitation and join (the runner's
/// sshd policy counted as verified, so a limited role may enroll).
fn enroll(r: &Rig, role: Role, n: u8) -> heimdall_contract::ids::ClientId {
    let lines = MemoryLines::default_pair();
    let command = ServeCommand::new("/opt/heimdall/bin/heimdall", "/srv/runner/heimdall").unwrap();
    let serial = heimdall_remote::invitations::LineSerial::default();
    let invitations = Invitations {
        store: &r.w.store,
        lines: &lines,
        environment: &r.w.env,
        command: &command,
        clock: r.w.clock.as_ref(),
        serial: &serial,
    };
    let now = TimeReading::safe(&r.w.clock.observe());
    let (public_key, fingerprint) = key(n);
    let invited = invitations
        .invite(
            &NewInvitation {
                role,
                public_key: &public_key,
                key_fingerprint: &fingerprint,
                lifetime: 10 * MINUTE,
                iroh_admission: false,
            },
            ManagementPolicy::Verified,
            &now,
        )
        .unwrap();
    let client = invited.client.client.clone();
    invitations
        .join(
            &client,
            &JoinRequest {
                environment: r.w.env.clone(),
                invitation: invited.invitation.invitation.clone(),
                role,
                generation: invited.invitation.generation,
                iroh_endpoint: None,
                probe: None,
            },
            &now,
        )
        .unwrap();
    client
}

/// T06 "invitation replay": a second owner is enrolled by invitation with its own key. The
/// invitation is consumed once: the joining device's retry reads the recorded result, and
/// any other session presenting it (another client, or the same invitation at another
/// generation) enrolls nobody.
#[tokio::test]
async fn t06_a_second_owner_joins_once_and_the_invitation_cannot_be_replayed() {
    let r = rig().await;
    let lines = MemoryLines::default_pair();
    let command = ServeCommand::new("/opt/heimdall/bin/heimdall", "/srv/runner/heimdall").unwrap();
    let serial = heimdall_remote::invitations::LineSerial::default();
    let invitations = Invitations {
        store: &r.w.store,
        lines: &lines,
        environment: &r.w.env,
        command: &command,
        clock: r.w.clock.as_ref(),
        serial: &serial,
    };
    let now = || TimeReading::safe(&r.w.clock.observe());
    let (second_key, second_fp) = key(2);
    let invited = invitations
        .invite(
            &NewInvitation {
                role: Role::Owner,
                public_key: &second_key,
                key_fingerprint: &second_fp,
                lifetime: 10 * MINUTE,
                iroh_admission: false,
            },
            ManagementPolicy::OwnerOnly,
            &now(),
        )
        .unwrap();
    let second = invited.client.client.clone();
    assert_eq!(invited.client.state, ClientState::Pending);
    let request = JoinRequest {
        environment: r.w.env.clone(),
        invitation: invited.invitation.invitation.clone(),
        role: Role::Owner,
        generation: invited.invitation.generation,
        iroh_endpoint: None,
        probe: None,
    };

    // Before the join, the pending client is no producer.
    let target = EffectTarget::PolicyPause {
        policy: policy_id(),
        revision: 1,
    };
    let e = r.deliver(&second, &effect(1), &target).await.unwrap_err();
    assert_eq!(reason_of(&e), Some(reason::ROLE_INSUFFICIENT));

    // Another client presents the invitation first: refused, and it stays consumable.
    assert!(invitations.join(&controller_b(), &request, &now()).is_err());
    let joined = invitations.join(&second, &request, &now()).unwrap();
    assert!(!joined.replayed);
    let row =
        r.w.store
            .transaction(|tx| tx.remote_client(&second))
            .unwrap()
            .unwrap();
    assert_eq!((row.state, row.role), (ClientState::Active, Role::Owner));
    assert_eq!(row.key_fingerprint, second_fp, "its own K_mgmt");

    // Replays: the device's own retry reads the recorded result; anyone else, or a changed
    // generation, enrolls nobody.
    let clients_before =
        r.w.store
            .transaction(|tx| tx.remote_clients())
            .unwrap()
            .len();
    let retry = invitations.join(&second, &request, &now()).unwrap();
    assert!(retry.replayed);
    assert_eq!(retry.join, joined.join);
    assert!(invitations.join(&controller_b(), &request, &now()).is_err());
    assert!(invitations.join(&client(0x99), &request, &now()).is_err());
    let mut other_generation = request.clone();
    other_generation.generation += 1;
    assert!(
        invitations
            .join(&second, &other_generation, &now())
            .is_err()
    );
    assert_eq!(
        r.w.store
            .transaction(|tx| tx.remote_clients())
            .unwrap()
            .len(),
        clients_before
    );

    // The second owner now delivers any typed narrowing effect, for a grant it did not issue.
    let ack = r.deliver(&second, &effect(1), &target).await.unwrap();
    assert_eq!(ack.key.producer, second);
    assert!(matches!(r.policy().pause, PauseState::Paused { .. }));
}

/// T06 "route substitution": the second controller's session lands on something that is not
/// the pinned runner (another environment ID), or is bound to another client. It is held:
/// its narrowing effect is not sent there, and nothing is reset.
#[tokio::test]
async fn t06_route_substitution_is_held() {
    let r = rig().await;
    let b = controller(&r, &controller_b(), Role::Owner);
    let now = b.now();
    b.store
        .transaction(|tx| narrow(tx, &b.pin, &revoke_of(&r), now))
        .unwrap()
        .unwrap();
    let mut substituted = r.session(&controller_b());
    substituted.environment = EnvironmentId::from_random_bytes([0xee; 16]);
    let e = b.resync(&mut substituted).await.unwrap_err();
    assert_eq!(reason_of(&e), Some(reason::ENVIRONMENT_IDENTITY_MISMATCH));
    assert_eq!(
        substituted.sent(),
        0,
        "nothing reaches the substituted endpoint"
    );
    assert_eq!(b.pending(), 1);
    assert_eq!(r.grant_state(), GrantState::Active);
    let contact = b
        .store
        .transaction(|tx| tx.remote_contact(&b.pin.environment))
        .unwrap();
    assert!(is_held(&contact));
    assert_eq!(
        contact.last_seen_at, None,
        "a substituted endpoint is not a contact"
    );

    // The pinned runner: delivered, from B's own client.
    let mut good = r.session(&controller_b());
    let out = b.resync(&mut good).await.unwrap();
    assert_eq!(out.acknowledged[0].key.producer, controller_b());
    assert_ne!(r.grant_state(), GrantState::Active);
}

/// A second grant on the runner (as a runner-local confirmation would create it), under the
/// same policy.
fn second_grant(r: &Rig) -> GrantId {
    let id = GrantId::from_random_bytes([0x62; 16]);
    let first = r.w.grant.clone();
    r.w.store
        .transaction(|tx| {
            let mut g = tx.grant(&first)?.unwrap();
            let origin = tx.grant_origin(&first)?.unwrap();
            g.id = id.clone();
            g.generation = tx.authority_generation()?;
            tx.insert_grant(&g)?;
            tx.set_grant_origin(&id, &origin)
        })
        .unwrap();
    id
}

/// T06 "an untrusted issuer": the second controller's CA is not in the runner's
/// `issuer_trust`, so the runner prepares nothing for it. After the runner-local trust
/// change it can issue for a **separate** grant, which is then pinned to it; the first
/// controller's grant stays pinned to the first controller, and neither issues for the
/// other's.
#[tokio::test]
async fn t06_an_untrusted_issuer_is_refused_until_trusted_runner_locally() {
    let r = rig().await;
    let w = &r.w;
    issue_from_a(&r);
    let separate = second_grant(&r);
    let g = w.generation();

    // B's CA is not trusted: nothing is prepared for B, on either grant.
    for grant in [&separate, &w.grant] {
        let e = w
            .runner
            .issuance()
            .prepare(&controller_b(), grant, g)
            .unwrap_err();
        let e = e.to_error();
        assert_eq!(e.code, Code::CapabilityUnavailable);
        assert_eq!(reason_of(&e), Some(reason::ISSUER_UNTRUSTED));
    }
    assert!(w.runner.issuance().keys().public_key(&separate).is_none());

    // The runner-local `issuer_trust` change (`heimdall remote issuer-trust add`, attended).
    w.trust(&w.ca_b, &controller_b());
    let prepared = w
        .runner
        .issuance()
        .prepare(&controller_b(), &separate, g)
        .unwrap();
    let key_b = w.runner.issuance().keys().public_key(&separate).unwrap().1;
    let valid_before = Timestamp::from_second(plus(w.clock.wall(), HOUR).as_second()).unwrap();
    // A certificate from A's CA for B's grant is not B's to install.
    let wrong_ca = w.sign_with(
        &w.ca_a,
        &key_b,
        &prepared,
        &pair("h1"),
        valid_before,
        &["permit-pty"],
        None,
    );
    assert!(matches!(
        w.runner
            .issuance()
            .install(&controller_b(), &separate, g, &wrong_ca),
        Err(IssuanceFailure::IssuerUntrusted | IssuanceFailure::Refused(_))
    ));
    let cert = w.sign_with(
        &w.ca_b,
        &key_b,
        &prepared,
        &pair("h1"),
        valid_before,
        &["permit-pty"],
        None,
    );
    w.runner
        .issuance()
        .install(&controller_b(), &separate, g, &cert)
        .unwrap();

    // Each grant is pinned to its own issuer; neither controller is served the other's.
    let pins = w.store.transaction(|tx| tx.remote_grant_issuers()).unwrap();
    let pin_of = |grant: &GrantId| pins.iter().find(|p| p.grant == *grant).unwrap();
    assert_eq!(pin_of(&separate).issuer_client, controller_b());
    assert_eq!(pin_of(&w.grant).issuer_client, controller_a());
    for (controller, grant) in [(controller_b(), &w.grant), (controller_a(), &separate)] {
        let e = w
            .runner
            .issuance()
            .prepare(&controller, grant, w.generation())
            .unwrap_err()
            .to_error();
        assert_eq!(e.code, Code::CapabilityUnavailable);
        assert_eq!(reason_of(&e), Some(reason::ISSUER_UNTRUSTED));
    }

    // The controller's own view of its standing.
    let b = controller(&r, &controller_b(), Role::Owner);
    let ca_a = w.ca_a.fingerprint().unwrap();
    let ca_b = w.ca_b.fingerprint().unwrap();
    assert_eq!(
        issuer_standing(&b.pin, Some(&ca_b), Some((&controller_b(), &ca_b))).unwrap(),
        IssuerStanding::Pinned
    );
    assert_eq!(
        issuer_standing(&b.pin, Some(&ca_b), None).unwrap(),
        IssuerStanding::Unpinned
    );
    let e = issuer_standing(&b.pin, Some(&ca_b), Some((&controller_a(), &ca_a))).unwrap_err();
    assert_eq!(reason_of(&e), Some(reason::ISSUER_UNTRUSTED));
    // The report tells each controller who issued what.
    let mut s = r.session(&controller_b());
    let out = b.resync(&mut s).await.unwrap();
    let issuers: Vec<_> = out
        .report
        .certificates
        .iter()
        .map(|c| (c.grant.clone(), c.issuer.clone()))
        .collect();
    assert!(issuers.contains(&(separate.clone(), controller_b())));
    assert!(issuers.contains(&(w.grant.clone(), controller_a())));
}

/// T06 "renewal without an issuer": the first controller is gone. The second controller can
/// still deliver any narrowing effect, but it cannot renew the first controller's grant: the
/// runner serves a pinned grant only to its issuer, and a controller with no issuer of its
/// own has nothing to renew with (`CAPABILITY_UNAVAILABLE`). The grant runs to its bound.
#[tokio::test]
async fn t06_renewal_without_an_issuer_is_capability_unavailable() {
    let r = rig().await;
    let w = &r.w;
    let valid_before = issue_from_a(&r);
    // The first controller leaves for good; the second has no issuer of its own.
    let b = controller(&r, &controller_b(), Role::Owner);
    let e = issuer_standing(
        &b.pin,
        None,
        Some((&controller_a(), &w.ca_a.fingerprint().unwrap())),
    )
    .unwrap_err();
    assert_eq!(e.code, Code::CapabilityUnavailable);
    assert_eq!(
        e.effect_status,
        heimdall_contract::envelope::EffectStatus::None
    );
    // Even with a trusted CA of its own, the pinned grant is not its to renew.
    w.trust(&w.ca_b, &controller_b());
    let renewal = w
        .runner
        .issuance()
        .prepare(&controller_b(), &w.grant, w.generation())
        .unwrap_err()
        .to_error();
    assert_eq!(renewal.code, Code::CapabilityUnavailable);
    // And the first controller's own key and certificate are untouched by the attempt.
    let certs = w.runner.issuance().keys().certificates(&w.grant);
    assert_eq!(certs[&pair("h1")].valid_before, valid_before);

    // The grant runs to its bound: the report shows the certificate until then, and the
    // second controller's last-known readiness computes it forward.
    let mut s = r.session(&controller_b());
    let out = b.resync(&mut s).await.unwrap();
    assert_eq!(out.report.certificates.len(), 1);
    assert_eq!(out.report.certificates[0].issuer, controller_a());
    let status = b.status(true);
    assert_eq!(status.last_known_readiness[0].offline_until, valid_before);
    assert_eq!(
        serde_json::to_value(status.last_known_readiness[0].state).unwrap(),
        "within_bound"
    );
    w.clock.advance(2 * HOUR);
    let later = b.status(false);
    assert_eq!(
        serde_json::to_value(later.last_known_readiness[0].state).unwrap(),
        "bound_passed"
    );
    // B has no counted history for A's grant: its residual is unknown, never a guess.
    assert_eq!(
        b.store
            .transaction(|tx| counted_residual(tx, &w.grant))
            .unwrap(),
        CountedResidual::Unknown
    );

    // Narrowing needs no issuer: the second controller can still cut everything off.
    let now = b.now();
    b.store
        .transaction(|tx| {
            narrow(
                tx,
                &b.pin,
                &Narrowing::Cutoff {
                    scope: PolicyTarget::All,
                    at: now,
                },
                now,
            )
        })
        .unwrap()
        .unwrap();
    let mut s = r.session(&controller_b());
    let out = b.resync(&mut s).await.unwrap();
    assert_eq!(out.acknowledged.len(), 1);
    assert_eq!(r.policy().cutoff_at, Some(now));
}

// --- ⟨M06 W5 `w5l`⟩ lifting on a policy-less runner; two owner controllers ---------------------

/// The runner's own owner, attended at the runner.
fn runner_owner(r: &Rig) -> Caller {
    Caller {
        context: CallerContext::local(PrincipalRef::UnixUser { uid: 501 }, ClientRole::Owner),
        attendance: heimdall_app::Attendance::Attended {
            since: r.w.clock.wall(),
        },
        interaction: heimdall_contract::request::InteractionMode::Interactive,
    }
}

fn clear_every_cutoff() -> heimdall_contract::request::PolicyAction {
    heimdall_contract::request::PolicyAction::ClearCutoff {
        policy_id: None,
        target: Some(PolicyTarget::All),
    }
}

/// The attended local `policy clear-cutoff --all` at the runner, approved by its owner.
async fn clear_cutoff_at_the_runner(r: &Rig) {
    let owner = runner_owner(r);
    let pending = r
        .ops
        .policy(&owner, clear_every_cutoff())
        .await
        .unwrap_err();
    assert_eq!(pending.code, Code::ApprovalRequired, "{}", pending.message);
    let decision =
        heimdall_contract::ids::DecisionId::parse(pending.next.decision_ref.as_deref().unwrap())
            .unwrap();
    r.ops
        .decide(
            &owner,
            heimdall_contract::request::DecideRequest {
                decision_id: decision,
                verdict: heimdall_contract::request::Verdict::Approve,
            },
        )
        .await
        .unwrap();
}

/// A rig whose runner holds **no** standing policy, with bounded time.
async fn policy_less_rig() -> Rig {
    let r = rig().await;
    r.w.store
        .transaction(|tx| tx.delete_policy(&policy_id()))
        .unwrap();
    r.w.good_sample();
    r
}

/// An owner controller of `r` that holds its record of the runner.
fn owner_controller(r: &Rig, client: &heimdall_contract::ids::ClientId) -> Controller {
    let c = controller(r, client, Role::Owner);
    c.store
        .transaction(|tx| {
            tx.put_remote_environment_pin(
                &c.pin.environment,
                &c.pin.destination,
                &c.pin.route.runner.account,
                &c.pin.key_fingerprint,
                &serde_json::to_string(&c.pin).unwrap(),
                t0(),
            )
        })
        .unwrap();
    c
}

/// Reconnect `c` and ask its barrier whether it may reserve for a fresh grant.
async fn may_issue(r: &Rig, c: &Controller, n: u8) -> Result<(), BarrierRefusal> {
    let mut s = r.session(&c.pin.client);
    c.resync(&mut s).await.unwrap();
    let grant = GrantId::from_random_bytes([n; 16]);
    c.reserve(&grant, None, plus(c.now(), HOUR)).map(|_| ())
}

/// The owner of controller `c` acknowledges the lift of `key` (attended).
fn acknowledge(c: &Controller, key: &heimdall_store::ext_effects::EffectKey) {
    let done = heimdall_app::remote_status_driver::resume_issuance_named(
        &c.store,
        &c.pin.environment,
        std::slice::from_ref(&key.effect),
        true,
        c.now(),
    )
    .unwrap();
    assert_eq!(done["acknowledged"].as_array().unwrap().len(), 1, "{done}");
}

/// The in-force flags of the runner's delivered revisions, as its report states them.
fn in_force(r: &Rig) -> Vec<bool> {
    r.w.store
        .transaction(|tx| tx.authority_report())
        .unwrap()
        .unwrap()
        .policy_revisions
        .iter()
        .map(|row| row.in_force)
        .collect()
}

/// ⟨ADR-0012 §7.4 ⟨2026-11-22⟩ "The in-force flag"; ADR-0006 §18.9 item 4⟩ A runner with no
/// standing policy. With nothing delivered, the attended `clear-cutoff --all` answers as
/// before (`policy_target_empty`). A delivered cutoff of every policy blocks the delivering
/// controller; its owner's acknowledgement alone resumes nothing. A paired session's
/// `clear_cutoff` lifts nothing. The runner's own attended `clear-cutoff --all` then
/// succeeds for the empty set and clears that revision's flag, and issuance resumes. A
/// second clear answers as before again.
#[tokio::test]
async fn a_policy_less_runner_is_lifted_by_its_owners_clear_cutoff_and_the_ack() {
    let r = policy_less_rig().await;
    let a = owner_controller(&r, &controller_a());
    assert_eq!(may_issue(&r, &a, 0x41).await, Ok(()));

    // Nothing delivered: the local form answers as before.
    let owner = runner_owner(&r);
    let empty = r
        .ops
        .policy(&owner, clear_every_cutoff())
        .await
        .unwrap_err();
    assert_eq!(empty.code, Code::NotFound);
    assert_eq!(reason_of(&empty), Some(reason::POLICY_TARGET_EMPTY));

    let cutoff = a
        .produce(&Narrowing::Cutoff {
            scope: PolicyTarget::All,
            at: a.now(),
        })
        .unwrap();
    assert_eq!(
        may_issue(&r, &a, 0x42).await,
        Err(BarrierRefusal::PolicyCutoff)
    );
    assert_eq!(in_force(&r), vec![true]);

    // The owner's acknowledgement alone: still blocked, the runner reports it in force.
    acknowledge(&a, &cutoff);
    assert_eq!(
        may_issue(&r, &a, 0x43).await,
        Err(BarrierRefusal::PolicyCutoff),
        "the acknowledgement alone resumed issuance on a runner nobody lifted"
    );
    assert_eq!(in_force(&r), vec![true]);

    // A paired session lifts nothing, and a resume is not a cutoff's lift.
    let paired = r
        .ops
        .policy(&Rig::caller(&controller_a()), clear_every_cutoff())
        .await
        .unwrap_err();
    assert_eq!(reason_of(&paired), Some(reason::POLICY_TARGET_EMPTY));
    let resume = r
        .ops
        .policy(
            &owner,
            heimdall_contract::request::PolicyAction::Resume {
                policy_id: None,
                target: Some(PolicyTarget::All),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(reason_of(&resume), Some(reason::POLICY_TARGET_EMPTY));
    assert_eq!(in_force(&r), vec![true]);

    // The runner's own owner lifts it: the flag clears, and issuance resumes.
    clear_cutoff_at_the_runner(&r).await;
    assert_eq!(in_force(&r), vec![false]);
    assert_eq!(may_issue(&r, &a, 0x44).await, Ok(()));

    // Nothing in force any more: the local form answers as before.
    let again = r
        .ops
        .policy(&owner, clear_every_cutoff())
        .await
        .unwrap_err();
    assert_eq!(reason_of(&again), Some(reason::POLICY_TARGET_EMPTY));
}

/// A standing policy `id` of the runner with no pause and no cutoff, written as its owner
/// would add one.
fn add_policy(r: &Rig, id: &str) {
    let mut p = policy(r.ops.environment(), None, 1);
    p.id = heimdall_contract::ids::PolicyId::parse(id).unwrap();
    r.w.store
        .transaction(|tx| tx.upsert_policy(&p, false))
        .unwrap();
}

/// The delivered effects the pending decision `decision` names, as the owner is shown them
/// (`inspect decisions`, `lifted_effects`).
async fn lifted_effects_shown(r: &Rig, decision: &str) -> serde_json::Value {
    let listed = r
        .ops
        .inspect(
            &runner_owner(r),
            heimdall_contract::request::InspectRequest {
                subject: heimdall_contract::request::InspectSubject::Decisions,
                preview: None,
                cwd: None,
                redact: false,
                select: None,
                page: None,
                request_id: None,
            },
        )
        .await
        .unwrap();
    listed.data["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["decision_id"] == decision)
        .unwrap_or_else(|| panic!("the decision is not listed: {}", listed.data))["lifted_effects"]
        .clone()
}

/// ⟨M06 W5 `w5m` L1 (i), L2; the ruling on `w5l` Q2, Q3⟩ A policy-less runner gets an `all`
/// cutoff; its owner later adds a policy. The target of `clear-cutoff --all` is then not
/// empty, and the policy it names carries no cutoff: without the local lift the request
/// changes nothing and the delivered effect stays in force for good. With it, the attended
/// local `clear-cutoff --all` is a decision that names the delivered effect (its scope, the
/// controller that delivered it and when), and approving it clears the flag; a paired
/// session's request and the owner's acknowledgement alone lift nothing; `--all` does not
/// lift an effect delivered for another scope.
#[tokio::test]
async fn a_policy_added_after_an_all_cutoff_does_not_keep_the_cutoff_in_force() {
    let r = policy_less_rig().await;
    let a = owner_controller(&r, &controller_a());
    let cutoff = a
        .produce(&Narrowing::Cutoff {
            scope: PolicyTarget::All,
            at: a.now(),
        })
        .unwrap();
    let cut = Err(BarrierRefusal::PolicyCutoff);
    assert_eq!(may_issue(&r, &a, 0x71).await, cut);
    assert_eq!(in_force(&r), vec![true]);
    add_policy(&r, "pol-later");
    acknowledge(&a, &cutoff);
    assert_eq!(
        may_issue(&r, &a, 0x72).await,
        cut,
        "the ack alone lifted it"
    );

    // A paired session's `clear_cutoff --all`: the later policy is unchanged, nothing lifts.
    let paired = r
        .ops
        .policy(&Rig::caller(&controller_a()), clear_every_cutoff())
        .await
        .unwrap();
    assert_eq!(paired.data["changed"], false, "{}", paired.data);
    assert_eq!(in_force(&r), vec![true]);
    // The local owner naming another scope lifts nothing either (exact scope only).
    let other_scope = r
        .ops
        .policy(
            &runner_owner(&r),
            heimdall_contract::request::PolicyAction::ClearCutoff {
                policy_id: None,
                target: Some(PolicyTarget::Profile { profile: profile() }),
            },
        )
        .await
        .unwrap();
    assert_eq!(other_scope.data["changed"], false, "{}", other_scope.data);
    assert_eq!(in_force(&r), vec![true]);

    // The local owner's `clear-cutoff --all`: a decision that names the delivered effect.
    let owner = runner_owner(&r);
    let pending = r
        .ops
        .policy(&owner, clear_every_cutoff())
        .await
        .unwrap_err();
    assert_eq!(pending.code, Code::ApprovalRequired, "{}", pending.message);
    let decision = pending.next.decision_ref.clone().unwrap();
    let shown = lifted_effects_shown(&r, &decision).await;
    assert_eq!(shown.as_array().map(Vec::len), Some(1), "{shown}");
    assert_eq!(shown[0]["scope"]["kind"], "all", "{shown}");
    assert_eq!(shown[0]["scope_key"], "all", "{shown}");
    assert_eq!(shown[0]["kind"], "cutoff", "{shown}");
    assert_eq!(shown[0]["controller"], controller_a().as_str(), "{shown}");
    assert_eq!(shown[0]["effect"], cutoff.effect.as_str(), "{shown}");
    assert!(shown[0]["delivered_at"].is_string(), "{shown}");
    assert_eq!(in_force(&r), vec![true], "a pending decision lifted it");
    clear_cutoff_at_the_runner(&r).await;
    assert_eq!(in_force(&r), vec![false]);
    assert_eq!(may_issue(&r, &a, 0x73).await, Ok(()));
    // Nothing is in force any more: the same request changes nothing and asks nothing.
    let again = r.ops.policy(&owner, clear_every_cutoff()).await.unwrap();
    assert_eq!(again.data["changed"], false, "{}", again.data);
}

/// ⟨M06 W5 `w5m` L1 (ii); the ruling on `w5l` Q2⟩ A delivered `all` cutoff applied to the
/// runner's one policy. That policy is then removed and another one exists. The runner can
/// no longer read a lift from the policy the effect applied to, and the policy that exists
/// carries no cutoff: without the local lift the effect stays in force for good. With it,
/// the attended local `clear-cutoff --all` lifts it.
#[tokio::test]
async fn an_effect_whose_policies_were_all_removed_is_lifted_by_the_local_clear() {
    let r = rig().await;
    r.w.good_sample();
    let a = owner_controller(&r, &controller_a());
    let cutoff = a
        .produce(&Narrowing::Cutoff {
            scope: PolicyTarget::All,
            at: a.now(),
        })
        .unwrap();
    let cut = Err(BarrierRefusal::PolicyCutoff);
    assert_eq!(may_issue(&r, &a, 0x81).await, cut);
    assert!(
        r.policy().cutoff_at.is_some(),
        "the cutoff applied to the policy"
    );
    r.w.store
        .transaction(|tx| tx.delete_policy(&policy_id()))
        .unwrap();
    add_policy(&r, "pol-other");
    acknowledge(&a, &cutoff);
    assert_eq!(may_issue(&r, &a, 0x82).await, cut);
    assert_eq!(in_force(&r), vec![true]);

    clear_cutoff_at_the_runner(&r).await;
    assert_eq!(in_force(&r), vec![false]);
    assert_eq!(may_issue(&r, &a, 0x83).await, Ok(()));
}

/// T06 ⟨ADR-0012 §7.4 ⟨2026-11-22⟩ "Two owner controllers"⟩ Controller A's cutoff of every
/// policy blocks controller B while the runner reports it in force. After the runner-local
/// lift B resumes with no acknowledgement of its own (the effect is not B's); A, which
/// delivered it, stays blocked until its own owner acknowledges the lift.
#[tokio::test]
async fn t06_another_controllers_lifted_cutoff_does_not_block_the_second_controller() {
    let r = policy_less_rig().await;
    let a = owner_controller(&r, &controller_a());
    let b = owner_controller(&r, &controller_b());
    let cutoff = a
        .produce(&Narrowing::Cutoff {
            scope: PolicyTarget::All,
            at: a.now(),
        })
        .unwrap();
    let cut = Err(BarrierRefusal::PolicyCutoff);
    assert_eq!(may_issue(&r, &a, 0x51).await, cut);
    assert_eq!(
        may_issue(&r, &b, 0x52).await,
        cut,
        "in force: B is blocked too"
    );

    clear_cutoff_at_the_runner(&r).await;
    assert_eq!(
        may_issue(&r, &b, 0x53).await,
        Ok(()),
        "B is still blocked by A's cutoff that the runner reports lifted"
    );
    assert_eq!(
        may_issue(&r, &a, 0x54).await,
        cut,
        "A resumed without its own owner's acknowledgement"
    );
    // B cannot acknowledge an effect it did not deliver.
    let not_bs = heimdall_app::remote_status_driver::resume_issuance_named(
        &b.store,
        &b.pin.environment,
        std::slice::from_ref(&cutoff.effect),
        true,
        b.now(),
    )
    .unwrap_err();
    assert_eq!(not_bs.code, Code::NotFound);

    acknowledge(&a, &cutoff);
    assert_eq!(may_issue(&r, &a, 0x55).await, Ok(()));
    assert_eq!(may_issue(&r, &b, 0x56).await, Ok(()));
}

/// ⟨ADR-0012 §7.4 ⟨2026-11-22⟩ "The in-force flag"⟩ A delivered pause names one policy. On
/// a runner that does not hold it, the attended `resume` of that policy (the form
/// `access resume --policy` sends) lifts the delivered pause; a `resume` of another policy
/// answers as before (`NOT_FOUND`), and so does a paired session's.
#[tokio::test]
async fn a_delivered_pause_of_a_policy_the_runner_does_not_hold_is_lifted_by_resume() {
    use heimdall_contract::request::PolicyAction;
    let r = policy_less_rig().await;
    let a = owner_controller(&r, &controller_a());
    let paused = a
        .produce(&Narrowing::PausePolicy {
            policy: policy_id(),
        })
        .unwrap();
    let grant = |n: u8| GrantId::from_random_bytes([n; 16]);
    let mut s = r.session(&controller_a());
    a.resync(&mut s).await.unwrap();
    assert_eq!(
        a.reserve(&grant(0x61), Some(&policy_id()), plus(a.now(), HOUR)),
        Err(BarrierRefusal::PolicyPaused)
    );
    acknowledge(&a, &paused);
    assert_eq!(in_force(&r), vec![true]);

    let owner = runner_owner(&r);
    let resume = |policy: &str| PolicyAction::Resume {
        policy_id: Some(heimdall_contract::ids::PolicyId::parse(policy).unwrap()),
        target: None,
    };
    let other = r.ops.policy(&owner, resume("other")).await.unwrap_err();
    assert_eq!(other.code, Code::NotFound);
    let paired = r
        .ops
        .policy(&Rig::caller(&controller_a()), resume("pol"))
        .await
        .unwrap_err();
    assert_eq!(paired.code, Code::NotFound);
    assert_eq!(in_force(&r), vec![true]);

    let pending = r.ops.policy(&owner, resume("pol")).await.unwrap_err();
    assert_eq!(pending.code, Code::ApprovalRequired, "{}", pending.message);
    let decision =
        heimdall_contract::ids::DecisionId::parse(pending.next.decision_ref.as_deref().unwrap())
            .unwrap();
    r.ops
        .decide(
            &owner,
            heimdall_contract::request::DecideRequest {
                decision_id: decision,
                verdict: heimdall_contract::request::Verdict::Approve,
            },
        )
        .await
        .unwrap();
    assert_eq!(in_force(&r), vec![false]);
    let mut s = r.session(&controller_a());
    a.resync(&mut s).await.unwrap();
    // The runner still lists no such policy, so an answer naming it is not held by a pause.
    assert_ne!(
        a.reserve(&grant(0x62), Some(&policy_id()), plus(a.now(), HOUR)),
        Err(BarrierRefusal::PolicyPaused)
    );
}

// --- ⟨M06 W5 `w5s`, M06-W5-R01⟩ every lift is named by the approval and bound to it -----------

fn resume_pol() -> heimdall_contract::request::PolicyAction {
    heimdall_contract::request::PolicyAction::Resume {
        policy_id: Some(policy_id()),
        target: None,
    }
}

async fn approve(r: &Rig, decision: &str) -> heimdall_app::OpResult<serde_json::Value> {
    r.ops
        .decide(
            &runner_owner(r),
            heimdall_contract::request::DecideRequest {
                decision_id: heimdall_contract::ids::DecisionId::parse(decision).unwrap(),
                verdict: heimdall_contract::request::Verdict::Approve,
            },
        )
        .await
}

/// Ask `action` as the runner's attended owner: the decision it answers with.
async fn pending_of(r: &Rig, action: heimdall_contract::request::PolicyAction) -> String {
    let pending = r.ops.policy(&runner_owner(r), action).await.unwrap_err();
    assert_eq!(pending.code, Code::ApprovalRequired, "{}", pending.message);
    pending.next.decision_ref.clone().unwrap()
}

/// ⟨ADR-0012 §7.4 ⟨2026-11-22⟩ "The in-force flag"; the ruling on M06-W5-R01⟩ Controller A
/// pauses the policy the runner **holds**. The runner owner's `access resume --policy`
/// (the untargeted form) is a decision whose view names A's delivered pause (scope,
/// controller, effect, when). A second delivered pause arriving before the approval is
/// not named, so the approval is refused `DECISION_STALE` (⟨w5u⟩ the rulings of
/// 2026-11-23), naming the extra lift, with nothing lifted and the policy still paused;
/// asked again, the record names both, and its approval lifts exactly those two.
#[tokio::test]
async fn resume_of_a_held_policy_names_the_delivered_pause_and_binds_it_to_the_approval() {
    let r = rig().await;
    r.w.good_sample();
    let a = owner_controller(&r, &controller_a());
    let b = owner_controller(&r, &controller_b());
    let paused = a
        .produce(&Narrowing::PausePolicy {
            policy: policy_id(),
        })
        .unwrap();
    let mut s = r.session(&controller_a());
    a.resync(&mut s).await.unwrap();
    assert!(matches!(r.policy().pause, PauseState::Paused { .. }));
    assert_eq!(in_force(&r), vec![true]);

    let decision = pending_of(&r, resume_pol()).await;
    let shown = lifted_effects_shown(&r, &decision).await;
    assert_eq!(shown.as_array().map(Vec::len), Some(1), "{shown}");
    assert_eq!(
        shown[0]["scope_key"],
        format!("policy:{}", policy_id()),
        "{shown}"
    );
    assert_eq!(shown[0]["kind"], "pause", "{shown}");
    assert_eq!(shown[0]["controller"], controller_a().as_str(), "{shown}");
    assert_eq!(shown[0]["effect"], paused.effect.as_str(), "{shown}");
    assert!(shown[0]["delivered_at"].is_string(), "{shown}");
    assert_eq!(in_force(&r), vec![true], "a pending decision lifted it");

    // B's pause arrives after the record was made: the approval would lift it unnamed.
    let second = b
        .produce(&Narrowing::PausePolicy {
            policy: policy_id(),
        })
        .unwrap();
    let mut s = r.session(&controller_b());
    b.resync(&mut s).await.unwrap();
    assert_eq!(in_force(&r), vec![true, true]);
    let refused = approve(&r, &decision).await.unwrap_err();
    assert_eq!(refused.code, Code::DecisionStale, "{}", refused.message);
    assert_eq!(reason_of(&refused), None, "{}", refused.message);
    assert!(
        refused.message.contains(&format!(
            "a pause of policy:{} delivered by {}",
            policy_id(),
            controller_b()
        )),
        "{}",
        refused.message
    );
    assert!(matches!(r.policy().pause, PauseState::Paused { .. }));
    assert_eq!(in_force(&r), vec![true, true]);
    assert_eq!(state_of(&r, &decision), DecisionState::Pending);

    let again = pending_of(&r, resume_pol()).await;
    let shown = lifted_effects_shown(&r, &again).await;
    let mut effects: Vec<_> = shown
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["effect"].as_str().unwrap().to_owned())
        .collect();
    effects.sort();
    let mut want = vec![
        paused.effect.as_str().to_owned(),
        second.effect.as_str().to_owned(),
    ];
    want.sort();
    assert_eq!(effects, want, "{shown}");
    approve(&r, &again).await.unwrap();
    assert_eq!(r.policy().pause, PauseState::Active);
    assert_eq!(in_force(&r), vec![false, false]);
}

/// ⟨the ruling on M06-W5-R01⟩ A cutoff delivered for the policy's **profile** is lifted by
/// `clear-cutoff --policy` of the one policy it applied to: the record names it with its own
/// scope key, and its approval clears it. The targeted `clear-cutoff --all` names it too
/// (another scope than the one it was delivered for).
#[tokio::test]
async fn clear_cutoff_of_a_policy_names_a_cutoff_delivered_for_its_profile() {
    use heimdall_contract::request::PolicyAction;
    let r = rig().await;
    r.w.good_sample();
    let a = owner_controller(&r, &controller_a());
    let cutoff = a
        .produce(&Narrowing::Cutoff {
            scope: PolicyTarget::Profile { profile: profile() },
            at: a.now(),
        })
        .unwrap();
    let mut s = r.session(&controller_a());
    a.resync(&mut s).await.unwrap();
    assert!(r.policy().cutoff_at.is_some());
    assert_eq!(in_force(&r), vec![true]);

    for action in [
        PolicyAction::ClearCutoff {
            policy_id: None,
            target: Some(PolicyTarget::All),
        },
        PolicyAction::ClearCutoff {
            policy_id: Some(policy_id()),
            target: None,
        },
    ] {
        let decision = pending_of(&r, action).await;
        let shown = lifted_effects_shown(&r, &decision).await;
        assert_eq!(shown.as_array().map(Vec::len), Some(1), "{shown}");
        assert_eq!(
            shown[0]["scope_key"],
            format!("profile:{}", profile()),
            "{shown}"
        );
        assert_eq!(shown[0]["kind"], "cutoff", "{shown}");
        assert_eq!(shown[0]["effect"], cutoff.effect.as_str(), "{shown}");
    }
    let decision = pending_of(
        &r,
        PolicyAction::ClearCutoff {
            policy_id: Some(policy_id()),
            target: None,
        },
    )
    .await;
    approve(&r, &decision).await.unwrap();
    assert_eq!(r.policy().cutoff_at, None);
    assert_eq!(in_force(&r), vec![false]);
}

/// ⟨the ruling on M06-W5-R01⟩ A record that names no delivered effect (made before the
/// effect arrived) is never approved into an unnamed lift: refused `DECISION_STALE`
/// (⟨w5u⟩), nothing lifted.
#[tokio::test]
async fn a_record_made_before_the_delivered_pause_does_not_lift_it_unnamed() {
    let r = rig().await;
    r.w.good_sample();
    // The runner's owner pauses locally and asks to resume: nothing delivered yet.
    r.ops
        .policy(
            &runner_owner(&r),
            heimdall_contract::request::PolicyAction::Pause {
                policy_id: Some(policy_id()),
                target: None,
            },
        )
        .await
        .unwrap();
    let decision = pending_of(&r, resume_pol()).await;
    assert!(lifted_effects_shown(&r, &decision).await.is_null());
    let a = owner_controller(&r, &controller_a());
    a.produce(&Narrowing::PausePolicy {
        policy: policy_id(),
    })
    .unwrap();
    let mut s = r.session(&controller_a());
    a.resync(&mut s).await.unwrap();
    assert_eq!(in_force(&r), vec![true]);
    let refused = approve(&r, &decision).await.unwrap_err();
    assert_eq!(refused.code, Code::DecisionStale, "{}", refused.message);
    assert!(matches!(r.policy().pause, PauseState::Paused { .. }));
    assert_eq!(in_force(&r), vec![true]);
}

// --- ⟨M06 W5 `w5u`⟩ the rulings of 2026-11-23 on M06-W5-R01 ------------------------------------

fn state_of(r: &Rig, decision: &str) -> DecisionState {
    let id = heimdall_contract::ids::DecisionId::parse(decision).unwrap();
    r.w.store
        .transaction(|tx| tx.decision(&id))
        .unwrap()
        .unwrap()
        .state
}

fn pending_count(r: &Rig) -> usize {
    r.w.store
        .transaction(|tx| tx.pending_decisions())
        .unwrap()
        .len()
}

/// ⟨ADR-0012 §7.4 ⟨2026-11-23⟩⟩ A paired session's `resume` (untargeted) or targeted
/// `clear-cutoff --all` whose approval would lift a delivered effect is refused at request
/// time, `CAPABILITY_UNAVAILABLE` / `role_insufficient`, naming the command the runner's
/// local owner runs, and no decision record is created; nothing is lifted.
#[tokio::test]
async fn a_paired_sessions_request_that_would_lift_a_delivered_effect_is_refused_with_no_record() {
    use heimdall_contract::request::PolicyAction;
    let r = rig().await;
    r.w.good_sample();
    let a = owner_controller(&r, &controller_a());
    a.produce(&Narrowing::PausePolicy {
        policy: policy_id(),
    })
    .unwrap();
    a.produce(&Narrowing::Cutoff {
        scope: PolicyTarget::Profile { profile: profile() },
        at: a.now(),
    })
    .unwrap();
    let mut s = r.session(&controller_a());
    a.resync(&mut s).await.unwrap();
    assert_eq!(in_force(&r), vec![true, true]);
    let before = pending_count(&r);

    let paired = Rig::caller(&controller_a());
    for (action, command) in [
        (resume_pol(), "`heimdall access resume`"),
        (
            PolicyAction::ClearCutoff {
                policy_id: None,
                target: Some(PolicyTarget::All),
            },
            "`heimdall access cutoff --clear`",
        ),
    ] {
        let refused = r.ops.policy(&paired, action).await.unwrap_err();
        assert_eq!(
            refused.code,
            Code::CapabilityUnavailable,
            "{}",
            refused.message
        );
        assert_eq!(reason_of(&refused), Some(reason::ROLE_INSUFFICIENT));
        assert!(
            refused
                .message
                .contains("only the local owner on the runner")
                && refused.message.contains(command),
            "{}",
            refused.message
        );
        assert_eq!(pending_count(&r), before, "a decision record was created");
    }
    assert!(matches!(r.policy().pause, PauseState::Paused { .. }));
    assert!(r.policy().cutoff_at.is_some());
    assert_eq!(in_force(&r), vec![true, true]);
}

/// ⟨the rulings of 2026-11-23⟩ The delivered-after-issuance race: the runner's owner cuts
/// the policy off locally and asks `clear-cutoff --policy` (a decision naming nothing);
/// controller A's cutoff for the policy's profile is then delivered; the approval is
/// `DECISION_STALE`, naming that cutoff, with nothing written: the cutoff stays, the
/// delivered one stays in force, and the record is left pending (not consumed).
#[tokio::test]
async fn a_cutoff_delivered_after_the_decision_was_issued_makes_its_approval_stale() {
    use heimdall_contract::request::PolicyAction;
    let r = rig().await;
    r.w.good_sample();
    r.ops
        .policy(
            &runner_owner(&r),
            PolicyAction::Cutoff {
                policy_id: Some(policy_id()),
                target: None,
                at: r.w.clock.wall(),
            },
        )
        .await
        .unwrap();
    let clear = PolicyAction::ClearCutoff {
        policy_id: Some(policy_id()),
        target: None,
    };
    let decision = pending_of(&r, clear).await;
    assert!(lifted_effects_shown(&r, &decision).await.is_null());

    let a = owner_controller(&r, &controller_a());
    a.produce(&Narrowing::Cutoff {
        scope: PolicyTarget::Profile { profile: profile() },
        at: a.now(),
    })
    .unwrap();
    let mut s = r.session(&controller_a());
    a.resync(&mut s).await.unwrap();
    assert_eq!(in_force(&r), vec![true]);
    let cutoff_before = r.policy().cutoff_at;
    assert!(cutoff_before.is_some());

    let refused = approve(&r, &decision).await.unwrap_err();
    assert_eq!(refused.code, Code::DecisionStale, "{}", refused.message);
    assert!(
        refused.message.contains(&format!(
            "a cutoff of profile:{} delivered by {}",
            profile(),
            controller_a()
        )),
        "{}",
        refused.message
    );
    assert_eq!(r.policy().cutoff_at, cutoff_before);
    assert_eq!(in_force(&r), vec![true]);
    assert_eq!(state_of(&r, &decision), DecisionState::Pending);
}

// --- ⟨M06 W5 `w5w`, M06-W5-RC01⟩ removing or narrowing a policy never lifts a delivered effect ---

/// `pol` and `pol-b` in one profile; controller A delivers `scope`'s cutoff (cutting both),
/// and then `pol-b` alone carries no cutoff, with `pol` still cut. The flag is in force and B
/// is blocked.
///
/// ⟨M08 W4-RF3, W4C-R1⟩ The runner's attended owner can no longer clear `pol-b` alone: that
/// lifts only part of the delivered cutoff, and is refused (`DECISION_STALE`). A store an
/// earlier build wrote can still hold that state (an approved clear of `pol-b` that named no
/// lift), so it is written directly.
async fn cutoff_of_two_policies_one_cleared(
    scope: PolicyTarget,
) -> (
    Rig,
    Controller,
    Controller,
    heimdall_contract::ids::PolicyId,
) {
    use heimdall_contract::request::PolicyAction;
    let r = rig().await;
    r.w.good_sample();
    add_policy(&r, "pol-b");
    let pol_b = heimdall_contract::ids::PolicyId::parse("pol-b").unwrap();
    let a = owner_controller(&r, &controller_a());
    let b = owner_controller(&r, &controller_b());
    a.produce(&Narrowing::Cutoff { scope, at: a.now() })
        .unwrap();
    let mut s = r.session(&controller_a());
    a.resync(&mut s).await.unwrap();
    assert_eq!(in_force(&r), vec![true]);
    let refused = r
        .ops
        .policy(
            &runner_owner(&r),
            PolicyAction::ClearCutoff {
                policy_id: Some(pol_b.clone()),
                target: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, Code::DecisionStale, "{}", refused.message);
    assert!(
        refused.message.contains("must be lifted as a whole"),
        "{}",
        refused.message
    );
    r.w.store
        .transaction(|tx| {
            let mut p = tx.policy(&pol_b)?.unwrap();
            p.revision.0 += 1;
            p.cutoff_at = None;
            tx.upsert_policy(&p, false)
        })
        .unwrap();
    assert!(r.policy().cutoff_at.is_some(), "`pol` is still cut");
    assert_eq!(
        in_force(&r),
        vec![true],
        "clearing `pol-b` alone lifts nothing"
    );
    (r, a, b, pol_b)
}

/// B's barrier, for a fresh grant naming `policy` (or none).
async fn b_may_issue(
    r: &Rig,
    b: &Controller,
    policy: Option<&heimdall_contract::ids::PolicyId>,
    n: u8,
) -> Result<(), BarrierRefusal> {
    let mut s = r.session(&b.pin.client);
    b.resync(&mut s).await.unwrap();
    let grant = GrantId::from_random_bytes([n; 16]);
    b.reserve(&grant, policy, plus(b.now(), HOUR)).map(|_| ())
}

/// `caller` removes `pol` (a narrowing: no decision, no record).
async fn remove_pol(r: &Rig, caller: &Caller) {
    let pending = pending_count(r);
    r.ops
        .policy(
            caller,
            heimdall_contract::request::PolicyAction::Remove {
                policy_id: policy_id(),
            },
        )
        .await
        .unwrap();
    assert_eq!(pending_count(r), pending, "a removal needs no decision");
}

/// The reviewer's probe (an `all` cutoff): a paired owner controller's `policy remove` of
/// the one policy still cut does not make A's delivered cutoff read lifted, and B's barrier
/// stays closed for the policy the owner cleared. Only the local owner's exact-scope lift
/// (`clear-cutoff --all`, which names it) clears it.
#[tokio::test]
async fn a_paired_policy_remove_does_not_lift_another_controllers_all_cutoff() {
    let (r, _a, b, pol_b) = cutoff_of_two_policies_one_cleared(PolicyTarget::All).await;
    let cut = Err(BarrierRefusal::PolicyCutoff);
    assert_eq!(b_may_issue(&r, &b, Some(&pol_b), 0xc1).await, cut);
    remove_pol(&r, &Rig::caller(&controller_b())).await;
    assert_eq!(
        in_force(&r),
        vec![true],
        "a removal lifted a delivered cutoff"
    );
    assert_eq!(
        b_may_issue(&r, &b, Some(&pol_b), 0xc2).await,
        cut,
        "B issued past a cutoff no approval lifted"
    );
    // The runner's own owner lifts it by its exact scope; the decision names it.
    clear_cutoff_at_the_runner(&r).await;
    assert_eq!(in_force(&r), vec![false]);
    assert_eq!(b_may_issue(&r, &b, Some(&pol_b), 0xc3).await, Ok(()));
}

/// The reviewer's first probe (a `profile` cutoff): the same, for B's grant that names no
/// policy.
#[tokio::test]
async fn a_paired_policy_remove_does_not_lift_another_controllers_profile_cutoff() {
    let scope = PolicyTarget::Profile { profile: profile() };
    let (r, _a, b, _pol_b) = cutoff_of_two_policies_one_cleared(scope.clone()).await;
    let blocked = b_may_issue(&r, &b, None, 0xd1).await;
    assert!(blocked.is_err(), "{blocked:?}");
    remove_pol(&r, &Rig::caller(&controller_b())).await;
    assert_eq!(
        in_force(&r),
        vec![true],
        "a removal lifted a delivered cutoff"
    );
    assert_eq!(
        b_may_issue(&r, &b, None, 0xd2).await,
        blocked,
        "B issued past a cutoff no approval lifted"
    );
    // The local owner's `clear-cutoff --profile` names it, and its approval lifts it.
    let decision = pending_of(
        &r,
        heimdall_contract::request::PolicyAction::ClearCutoff {
            policy_id: None,
            target: Some(scope),
        },
    )
    .await;
    assert_ne!(
        lifted_effects_shown(&r, &decision).await,
        serde_json::Value::Null
    );
    approve(&r, &decision).await.unwrap();
    assert_eq!(in_force(&r), vec![false]);
    assert_eq!(b_may_issue(&r, &b, None, 0xd3).await, Ok(()));
}

/// The runner owner's own `policy remove` (attended, at the runner) is a narrowing too: it
/// lifts no delivered effect either.
#[tokio::test]
async fn the_runner_owners_own_policy_remove_does_not_lift_a_delivered_cutoff() {
    let (r, _a, b, pol_b) = cutoff_of_two_policies_one_cleared(PolicyTarget::All).await;
    remove_pol(&r, &runner_owner(&r)).await;
    assert_eq!(
        in_force(&r),
        vec![true],
        "a removal lifted a delivered cutoff"
    );
    assert_eq!(
        b_may_issue(&r, &b, Some(&pol_b), 0xe1).await,
        Err(BarrierRefusal::PolicyCutoff)
    );
}

/// ⟨M08 W4 SEC-3a, S2-02; ADR-0012 §3.11, §4.4, §7.4⟩ Once the designated time-source
/// controller is revoked, cleared, or replaced by another controller, the runner forgets its
/// sample: `bounded()` is false, `sample()` and `now_upper_bound()` are `None`, certificate
/// installation treats time as uncertain (`TIME_UNCERTAIN`), and a delivered cutoff at "now"
/// fires when the runner's wall clock is ahead of the old source's bound.
#[tokio::test]
async fn s2_02_time_sample_is_forgotten_on_revocation_clear_and_switch() {
    use heimdall_contract::ids::RequestId;
    use heimdall_contract::remote::RunnerLocalRequest;
    use heimdall_contract::request::Request;
    use heimdall_remote::sync::RunnerSide as _;
    use heimdall_runtime::dispatch::{EventRelay, OperationsDispatcher};

    #[derive(Clone, Copy)]
    enum Transition {
        RevokeViaPairedRunner,
        ClearViaPairedRunner,
        SwitchViaPairedRunner,
        RevokeInStore,
        ClearInStore,
        SwitchInStore,
    }

    let cases = [
        (
            "revoke_via_paired_runner",
            Transition::RevokeViaPairedRunner,
        ),
        ("clear_via_paired_runner", Transition::ClearViaPairedRunner),
        (
            "switch_via_paired_runner",
            Transition::SwitchViaPairedRunner,
        ),
        ("revoke_in_store", Transition::RevokeInStore),
        ("clear_in_store", Transition::ClearInStore),
        ("switch_in_store", Transition::SwitchInStore),
    ];

    for (label, transition) in cases {
        let r = rig().await;
        let paired = PairedRunner::new(
            Arc::clone(&r.w.store),
            r.ops.clone(),
            r.w.clock.clone(),
            RunnerOptions::default(),
        )
        .with_runtime(Arc::clone(&r.w.runner));
        let stop = tokio_util::sync::CancellationToken::new();
        let dispatcher = OperationsDispatcher::new(
            r.ops.clone(),
            EventRelay::spawn(&r.ops, stop.clone()),
            r.w.clock.clone(),
        )
        .with_runner(Arc::new(paired));
        let _stop = stop.drop_guard();

        r.w.trust(&r.w.ca_a, &controller_a());
        r.w.trust(&r.w.ca_b, &controller_b());
        r.w.designate(&controller_a());

        // Keep the runner wall clock below its high-water mark, then move it ahead
        // of the last accepted sample without advancing the continuous clock.
        r.make_time_uncertain().await;
        r.w.good_sample();
        r.w.clock.set_wall(plus(r.w.clock.wall(), MINUTE));
        let now = r.w.clock.wall();
        assert!(r.w.runner.time().bounded(), "{label}: baseline sample");
        assert!(
            r.w.runner.now_upper_bound().is_some_and(|u| u < now),
            "{label}: the old source bounds time below the adjusted wall clock"
        );

        let local_unattended = Caller::unattended(CallerContext::local(
            PrincipalRef::UnixUser { uid: 1000 },
            ClientRole::Owner,
        ));
        let local_attended = Caller {
            context: CallerContext::local(PrincipalRef::UnixUser { uid: 1000 }, ClientRole::Owner),
            attendance: heimdall_app::Attendance::Attended { since: now },
            interaction: heimdall_contract::request::InteractionMode::Interactive,
        };

        match transition {
            Transition::RevokeViaPairedRunner => {
                let ans = dispatcher
                    .handle_as(
                        &local_unattended,
                        Request::RemoteEnvironment(
                            heimdall_contract::remote::RemoteEnvironmentRequest::RevokeClient {
                                environment: r.w.env.clone(),
                                client: controller_a(),
                            },
                        ),
                    )
                    .await;
                assert_eq!(ans.code, Code::Ok, "{label}: {ans:?}");
            }
            Transition::ClearViaPairedRunner => {
                let ans = dispatcher
                    .handle_as(
                        &local_unattended,
                        Request::RunnerLocal(RunnerLocalRequest::ClearTimeSource),
                    )
                    .await;
                assert_eq!(ans.code, Code::Ok, "{label}: {ans:?}");
                assert_eq!(ans.data["cleared"], true, "{label}: {ans:?}");
            }
            Transition::SwitchViaPairedRunner => {
                let ans = dispatcher
                    .handle_as(
                        &local_attended,
                        Request::RunnerLocal(RunnerLocalRequest::DesignateTimeSource {
                            client: controller_b(),
                            request_id: RequestId::parse("s2-02-switch").unwrap(),
                        }),
                    )
                    .await;
                assert_eq!(ans.code, Code::Ok, "{label}: {ans:?}");
            }
            Transition::RevokeInStore => {
                r.w.store
                    .transaction(|tx| {
                        tx.revoke_remote_client(
                            &controller_a(),
                            heimdall_store::ext_m06::RevocationCause::Revoked,
                            now,
                        )
                        .map(drop)
                    })
                    .unwrap();
            }
            Transition::ClearInStore => {
                r.w.store
                    .transaction(|tx| tx.clear_time_source().map(drop))
                    .unwrap();
            }
            Transition::SwitchInStore => {
                r.w.designate(&controller_b());
            }
        }

        // 1. bounded() is false and every reader sees no sample.
        assert!(
            !r.w.runner.time().bounded(),
            "{label}: bounded() remained true after time source change"
        );
        assert!(
            r.w.runner.time().sample().is_none(),
            "{label}: sample() still returned old source's sample"
        );
        assert!(
            r.w.runner.now_upper_bound().is_none(),
            "{label}: now_upper_bound() still used old source's sample"
        );

        // 2. Issuance treats time as uncertain (`TIME_UNCERTAIN`).
        let generation = r.w.generation();
        let prepared =
            r.w.runner
                .issuance()
                .prepare(&controller_b(), &r.w.grant, generation)
                .unwrap();
        let valid_before =
            Timestamp::from_second(plus(r.w.clock.wall(), HOUR).as_second()).unwrap();
        let cert = r.w.sign(&r.w.ca_b, &prepared, &pair("h1"), valid_before);
        let install =
            r.w.runner
                .issuance()
                .install(&controller_b(), &r.w.grant, generation, &cert);
        assert_eq!(
            install,
            Err(IssuanceFailure::TimeUncertain),
            "{label}: install did not treat time as uncertain"
        );

        // 3. A cutoff at "now" fires immediately under uncertain time.
        let ack = r
            .deliver(
                &controller_b(),
                &effect(0x52),
                &EffectTarget::PolicyCutoff {
                    scope: PolicyTarget::All,
                    at: now,
                    revision: 1,
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(
                ack.record,
                AppliedRecord::PolicyRevision { fired: true, .. }
            ),
            "{label}: cutoff at now did not fire: {ack:?}"
        );

        if matches!(transition, Transition::SwitchInStore) {
            r.w.clock.advance(MINUTE);
            r.w.designate(&controller_a());
            assert!(
                r.w.runner.time().sample().is_none(),
                "re-designation revived a sample from an earlier designation"
            );
            r.w.designate(&controller_b());
        }

        // Positive control for Switch: a fresh sample from controller B bounds time again.
        if matches!(
            transition,
            Transition::SwitchViaPairedRunner | Transition::SwitchInStore
        ) {
            let fresh_now = r.w.clock.wall();
            r.w.exchange(&controller_b(), 2, Duration::from_millis(20), fresh_now)
                .unwrap();
            assert!(
                r.w.runner.time().bounded(),
                "{label}: fresh sample from new designated source B must bound time"
            );
        }
    }
}
