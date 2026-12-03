//! E4 and E5 (ADR-0008 D5 §6.4, §6.5; m03-plan U10 `run_verification`): the
//! verification runs **in the runtime**. Its endpoint comes from
//! `VerificationEndpoints::create(op, plan)` with a fresh K_verify; both certificates
//! are reserved and published through `Operations` and signed through `IssuerPort`;
//! the Verifier installs each one just before its attempt; the session is dropped
//! (zeroizing K_verify) on **every** exit path, because it lives only inside
//! [`Operations::run_verification`]'s scope. The verdict is
//! `heimdall_domain::verification::classify`'s, and the record moves in one
//! transaction with the outcome receipt; a pass commits E5 there too.

use std::collections::BTreeSet;
use std::time::Duration;

use heimdall_contract::enrollment::{
    EnrollmentForm, EnrollmentNext, EnrollmentState, RemoteStage, VerifyMode,
};
use heimdall_contract::envelope::{EffectStatus, reason};
use heimdall_contract::ids::OperationId;
use heimdall_contract::managed::ClockMeasurement;
use heimdall_contract::{Code, Timestamp};
use heimdall_domain::enrollment::{
    EnrollmentEventKind, EnrollmentEvidence, EnrollmentHold, EnrollmentRecord, HoldReason,
    LateWrite, ReverifyFrom,
};
use heimdall_domain::issuance::principal_for;
use heimdall_domain::operation::{EffectReceipt, OperationKind, OperationRecord, enrollment_stage};
use heimdall_domain::verification::{
    ClassifyContext, InconclusiveReason, KnownOffset, VerificationPhase, VerificationPurpose,
    VerificationRefusal, VerificationVerdict,
};
use heimdall_registry::classify::{Inspection, StepClass};
use heimdall_registry::hm1;
use heimdall_store::Txn;

use super::super::{Emit, Operations, internal};
use super::steps::{Ctx, load_ctx};
use super::{
    adapter, emit_record, move_record, pair_of, put_journal, receipt, record_preference,
    result_for, settle_ok, settle_open, store_conflict,
};
use crate::enrollment::{Journal, plan_of_record};
use crate::error::OpError;
use crate::operations::VerificationRequest;
use crate::ports::{IssuanceRef, IssuanceTable, IssuerError, IssuerRefusal, VerificationOutcome};

/// ⟨revision 5; M03 wave 6 I-8(2)⟩ The refusal of a verification certificate the issuer
/// did not sign: a **refusal** by a running issuer is `issuer_refused`, naming it (a
/// rate limit `issuer_rate_limited`, retryable); only an issuer that is not running,
/// locked, restarting, silent or garbled is `issuer_unavailable`.
fn sign_error(e: &IssuerError) -> OpError {
    match e {
        IssuerError::Refused(IssuerRefusal::RateLimited) => OpError::new(
            Code::Backpressure,
            "the issuer's signature rate limit was reached; retry the verification later",
        )
        .with_reason(reason::ISSUER_RATE_LIMITED),
        IssuerError::Refused(refusal) => OpError::new(
            Code::CapabilityUnavailable,
            format!("the issuer refused the verification certificate: {refusal}"),
        )
        .with_reason(reason::ISSUER_REFUSED),
        IssuerError::Unavailable(_) | IssuerError::Timeout | IssuerError::Protocol(_) => {
            OpError::new(
                Code::CapabilityUnavailable,
                "the issuer did not sign the verification certificate",
            )
            .with_reason(reason::ISSUER_UNAVAILABLE)
        }
    }
}

/// What a verification run observed.
#[derive(Debug, Clone)]
pub(super) struct Observed {
    pub(super) outcome: VerificationOutcome,
    pub(super) clock: Option<ClockMeasurement>,
}

fn plus(t: Timestamp, d: Duration) -> Timestamp {
    super::super::plus(t, d)
}

fn minus(t: Timestamp, d: Duration) -> Timestamp {
    super::super::minus(t, d)
}

/// A 32-hex nonce for the negative principal.
fn nonce() -> Result<String, OpError> {
    super::new_step_token()
}

impl Operations {
    /// ⟨ADR-0008 §17.32 item 4; W5-D04⟩ [`Self::verify_once`], single-flight per
    /// operation in this runtime: every route that runs an operation's verification
    /// (a step result's follow-through, `enroll step`'s `Next::Verify`, `enroll
    /// reconcile`, a verify or target-change decision, the re-verification pass and
    /// `reverify_due`'s resume) joins the operation's one flight, the existing
    /// per-operation `flights` of [`Operations`] (enrollment operations are never driven
    /// by `lead`, so the key is free). A concurrent caller follows the leader and
    /// returns its outcome; it never starts a second verifier. A caller that arrives
    /// after the leader finished leads a new flight, which finds the record past the
    /// verification's state and does nothing.
    ///
    /// ⟨audit A8⟩ The leader's work runs in its own task, which owns the flight (and a
    /// counted extension of the caller's uninstall-fence admission, if it holds one):
    /// cancelling the caller (a dropped request) never releases the flight while that
    /// verification, its reservations or its result write are still pending, so a
    /// follower that takes over only ever follows it and never starts a second verifier.
    pub(super) async fn verify_operation(&self, id: &OperationId) -> Result<(), OpError> {
        use crate::singleflight::{Flight, follow};
        for _ in 0..3 {
            match self.inner.flights.join_or_lead(id.clone()) {
                Err(_) => {
                    return Err(
                        OpError::new(Code::Backpressure, "too many operations in flight")
                            .with_retry_after(super::super::BACKPRESSURE_RETRY_MS),
                    );
                }
                Ok(Flight::Lead(tx)) => {
                    let ops = self.clone();
                    let key = id.clone();
                    let extension = self.inner.uninstall_fence.write_extension();
                    // ⟨ADR-0008 §17.33 item 1 (W5-E03)⟩ The leader carries the
                    // caller's holder lease, if it runs under one (the holder's own
                    // verification); other callers' leaders carry none.
                    let leader = super::super::uninstall_fence_m03::spawn_with_lease(async move {
                        let r = ops.verify_once(&key).await;
                        let _ = tx.send(Some(r.clone()));
                        ops.inner.flights.finish(&key);
                        drop(extension);
                        r
                    });
                    return leader
                        .await
                        .unwrap_or_else(|_| Err(internal("the verification task ended")));
                }
                Ok(Flight::Follow(rx)) => match follow(rx).await {
                    Ok(r) => return r,
                    Err(_) => continue,
                },
            }
        }
        Err(internal("the verification's flight did not settle"))
    }

    /// Run the verification `id`'s record is at (`verifying`, `reverifying`,
    /// `removal_verifying`) and record its outcome. Nothing happens for a record in
    /// any other state. Only [`Self::verify_operation`] calls it.
    async fn verify_once(&self, id: &OperationId) -> Result<(), OpError> {
        let oid = id.clone();
        let (ctx, started, catalog_jump) = self
            .write(move |tx, _| {
                let ctx = match load_ctx(tx, &oid)? {
                    Ok(c) => c,
                    Err(e) => return Ok(Err(e)),
                };
                let started = Started {
                    state: ctx.record.state,
                    outcomes: verdicts_recorded(tx, &oid)?,
                };
                // ⟨M04-W1-R01⟩ Whether the catalog names a jump for the destination.
                let catalog_jump = tx.destination(&ctx.record.destination)?.is_some_and(|d| {
                    matches!(
                        d.definition,
                        heimdall_domain::catalog::DestinationDefinition::Managed {
                            jump: Some(_),
                            ..
                        }
                    )
                });
                Ok(Ok((ctx, started, catalog_jump)))
            })
            .await??;
        let phase = match ctx.record.state {
            EnrollmentState::Verifying => VerificationPhase::Initial,
            EnrollmentState::Reverifying => VerificationPhase::Reverify,
            EnrollmentState::RemovalVerifying => VerificationPhase::Initial,
            _ => return Ok(()),
        };
        let absence = ctx.record.state == EnrollmentState::RemovalVerifying;
        let evaluation = self.evaluation_of(&ctx);
        // ⟨round 3⟩ ADR-0008 §17.22 item 7 (D5 §6.5): a re-verification of the
        // approved target (no proposed target: not an `ApproveTargetChange`) whose
        // alias now evaluates to another host key for the approved host is recorded as
        // the host-key mismatch it is, from the evaluation alone: no session, no
        // certificate, no login. ⟨M04-W1-R01⟩ Through whatever route the alias takes.
        if phase == VerificationPhase::Reverify
            && ctx.journal.proposed_target.is_none()
            && evaluation
                .as_ref()
                .is_some_and(|e| crate::enrollment::host_key_changed(&ctx.record.target, e))
        {
            let observed = Observed {
                outcome: host_key_mismatch_outcome(),
                clock: None,
            };
            return self
                .record_verification(&ctx, started, phase, absence, &observed)
                .await;
        }
        // ⟨M04-W1-R01; ADR-0010 §5 item 5, §10⟩ The verification's `ssh` goes to the
        // approved `HostName` and `Port` directly. Over any other route it would connect
        // outside the route the owner approved, so it opens no session, mints no
        // certificate and ends `inconclusive` (the run never reached a login).
        if !crate::enrollment::verification_may_connect(evaluation.as_ref(), catalog_jump) {
            let observed = Observed {
                outcome: VerificationOutcome {
                    not_run: true,
                    ..VerificationOutcome::default()
                },
                clock: None,
            };
            return self
                .record_verification(&ctx, started, phase, absence, &observed)
                .await;
        }
        let observed = self.run_verification(&ctx, absence).await;
        let observed = match observed {
            Ok(o) => o,
            Err(e) if e.code == Code::InternalError => return Err(e),
            // ⟨ADR-0008 §17.31 item 8 (Q-G8-2)⟩ a fence refusal says nothing about the
            // remote: it is returned, and the enrollment's evidence and state stay as
            // they are (never recorded as an inconclusive verification).
            Err(e) if is_fence_refusal(&e) => return Err(e),
            // ⟨I-8 (1)⟩ the run never reached a login (the issuer refused the
            // certificate, or no session could be built): `unclassified`.
            Err(_) => Observed {
                outcome: VerificationOutcome {
                    not_run: true,
                    ..VerificationOutcome::default()
                },
                clock: None,
            },
        };
        self.record_verification(&ctx, started, phase, absence, &observed)
            .await
    }

    /// ⟨ADR-0008 §17.28 item 3⟩ End a `late_write` absence check whose read could not
    /// be issued with `err` (no step outstanding; the residual is kept).
    pub(super) async fn settle_late_write_check(
        &self,
        id: &OperationId,
        err: &OpError,
    ) -> Result<(), OpError> {
        let (oid, err) = (id.clone(), err.clone());
        let retention = self.retention();
        let now = self.narrowing_now().await;
        self.write(move |tx, emit| {
            let Ok(mut ctx) = load_ctx(tx, &oid)? else {
                return Ok(());
            };
            if !late_write_ctx(&ctx) || ctx.journal.outstanding.is_some() {
                return Ok(());
            }
            let err = err.with_effect(EffectStatus::None);
            settle_open(tx, emit, &mut ctx.op, &err, now, retention)
        })
        .await
    }

    /// The runtime's fresh evaluation of `ctx`'s alias (`None` without an evaluator or
    /// an alias).
    fn evaluation_of(&self, ctx: &Ctx) -> Option<heimdall_domain::enrollment::TargetEvaluation> {
        let ports = self.verification_ports().ok()?;
        let t = ports.wiring.target.as_ref()?;
        (!ctx.alias.is_empty()).then(|| t.evaluate(&ctx.alias))
    }

    /// E4 (module docs). The session exists only in this function's scope, so it is
    /// dropped on every exit path (an early return, an error, a panic unwinding).
    pub(super) async fn run_verification(
        &self,
        ctx: &Ctx,
        absence: bool,
    ) -> Result<Observed, OpError> {
        let ports = self.verification_ports()?;
        let (Some(endpoints), Some(runner), Some(issuer)) = (
            ports.wiring.verification_endpoints.clone(),
            ports.wiring.verification_runner.clone(),
            ports.wiring.issuer.clone(),
        ) else {
            return Err(OpError::driver_unavailable("verification is not available"));
        };
        let target = ctx
            .journal
            .proposed_target
            .clone()
            .unwrap_or_else(|| ctx.record.target.clone());
        let tag = ctx
            .journal
            .tag
            .clone()
            .unwrap_or_else(|| crate::enrollment::tag_of(&ctx.record.id));
        let paths = ports
            .host
            .paths(&tag)
            .ok_or_else(|| OpError::driver_unavailable("the enrollment files are unavailable"))?;
        let plan = plan_of_record(
            &ctx.record,
            &target,
            &ctx.alias,
            &ctx.ca_key,
            &ctx.mechanism,
            &paths,
        )
        .ok_or_else(|| internal("the enrollment's plan cannot be rebuilt"))?;
        // `enroll.verify.started`: the attempt counts (at most 3 per operation).
        let (oid, now) = (ctx.op.id.clone(), self.narrowing_now().await);
        self.write(move |tx, _| {
            tx.append_stage_receipt(
                &oid,
                &receipt(
                    enrollment_stage::VERIFY_STARTED,
                    now,
                    EffectReceipt::NotAttempted,
                ),
            )
        })
        .await?;
        let session = endpoints
            .create(&ctx.op.id, &plan)
            .await
            .map_err(|e| OpError::from_adapter_for(&e, "verification"))?;
        let subject = session.public_key().to_owned();
        let subject_fp = crate::issuance_ro::subject_fingerprint(&subject)
            .ok_or_else(|| internal("the verification key is unreadable"))?;
        let pair = pair_of(&ctx.record);
        let wall = self.clock().wall();
        let max_validity = self.limits().verification_max_validity;
        let negative_principal = format!(
            "{}{}",
            heimdall_domain::verification::NEGATIVE_PRINCIPAL_PREFIX,
            nonce()?
        );
        let mut certs = Vec::new();
        for (purpose, principal) in [
            (VerificationPurpose::Positive, principal_for(&pair)),
            (VerificationPurpose::Negative, negative_principal),
        ] {
            if absence && purpose == VerificationPurpose::Negative {
                // The absence check needs only the positive certificate (§6.9); the
                // Verifier still runs a negative attempt, with the positive line.
                break;
            }
            let req = VerificationRequest {
                operation: ctx.op.id.clone(),
                enrollment: ctx.record.id.clone(),
                pair: pair.clone(),
                ca_fingerprint: ctx.record.ca_fingerprint.clone(),
                purpose,
                principal,
                valid_after: minus(wall, heimdall_domain::verification::BACKDATE),
                valid_before: plus(wall, max_validity),
                extensions: BTreeSet::new(),
                subject_fingerprint: subject_fp.clone(),
                subject_registered: true,
            };
            let entry = match self.reserve_verification(req).await? {
                Ok(e) => e,
                Err(refused) => {
                    return Err(OpError::new(
                        Code::CapabilityUnavailable,
                        format!("the verification certificate was refused: {refused}"),
                    )
                    .with_reason(reason::VERIFICATION_INCONCLUSIVE));
                }
            };
            let signed = issuer
                .sign(
                    IssuanceRef {
                        table: IssuanceTable::Verification,
                        id: entry.id.clone(),
                    },
                    &subject,
                )
                .await;
            let line = match signed {
                Ok(l) => l,
                Err(e) => {
                    let _ = self
                        .void_verification(&entry.id, VerificationRefusal::OperationNotVerifying)
                        .await;
                    return Err(sign_error(&e));
                }
            };
            match self.publish_verification(&entry.id, true).await? {
                Ok(_) => certs.push(line),
                Err(refused) => {
                    return Err(OpError::new(
                        Code::CapabilityUnavailable,
                        format!("the verification certificate was not published: {refused}"),
                    )
                    .with_reason(reason::VERIFICATION_INCONCLUSIVE));
                }
            }
        }
        let positive = certs.first().cloned().unwrap_or_default();
        let negative = certs.get(1).cloned().unwrap_or_else(|| positive.clone());
        let t1 = self.clock().wall();
        let outcome = runner
            .run(&plan, &positive, &negative, session.as_ref())
            .await;
        let t2 = self.clock().wall();
        drop(session);
        // A conservative measurement: t1 before the run started and t2 after it
        // ended bound the Verifier's own reading from both sides (decision A-D2).
        let clock = outcome.positive.remote_now.and_then(|remote| {
            let t2_ms = i128::from(t2.as_millisecond());
            let behind = (t2_ms - i128::from(remote).saturating_mul(1000) + 1000).max(0);
            let rtt = (t2_ms - i128::from(t1.as_millisecond())).max(0);
            Some(ClockMeasurement {
                behind_upper_ms: u64::try_from(behind).ok()?,
                rtt_ms: u64::try_from(rtt).ok()?,
                measured_at: t2,
            })
        });
        Ok(Observed { outcome, clock })
    }

    /// Record a verification outcome (one transaction; D5 §6.2 `verifying`,
    /// `reverifying` and `removal_verifying` rows, §6.5 tables, E5).
    async fn record_verification(
        &self,
        ctx: &Ctx,
        started: Started,
        phase: VerificationPhase,
        absence: bool,
        observed: &Observed,
    ) -> Result<(), OpError> {
        let limits = *self.limits();
        let offset = match phase {
            VerificationPhase::Initial => ctx.journal.remote_offset.map(|(o, u)| KnownOffset {
                remote_minus_local_ms: o,
                uncertainty_ms: u,
            }),
            _ => ctx
                .record
                .evidence
                .as_ref()
                .and_then(|e| e.clock.as_ref())
                .map(|c| KnownOffset {
                    remote_minus_local_ms: -i64::try_from(c.behind_upper_ms).unwrap_or(i64::MAX),
                    uncertainty_ms: c.rtt_ms.saturating_add(1000),
                }),
        };
        let cctx = ClassifyContext {
            unrecorded: observed.outcome.unrecorded,
            not_run: observed.outcome.not_run,
            offset,
            skew_lag_ms: super::steps::ms(limits.verification_skew_lag),
            skew_lead_ms: super::steps::ms(limits.verification_skew_lead),
        };
        let verdict = heimdall_domain::verification::classify(
            &observed.outcome.positive,
            &observed.outcome.negative,
            phase,
            ctx.record.form,
            &cctx,
        );
        let absent = absence
            && heimdall_domain::verification::absence_verified(&observed.outcome.positive, &cctx);
        let (safe, safe_ok) = self.safe_now().await;
        let approval_valid = safe_ok
            && ctx
                .journal
                .approval_valid(safe, limits.enrollment_approval_validity);
        let retention = self.retention();
        let now = self.clock().wall();
        let freshness = limits.enrollment_evidence_freshness;
        let evidence = EnrollmentEvidence {
            client: observed.outcome.client.clone().unwrap_or_default(),
            server: observed
                .outcome
                .positive
                .trace
                .server_version
                .clone()
                .unwrap_or_default(),
            operation: ctx.op.id.clone(),
            verified_at: now,
            fresh_until: plus(now, freshness),
            clock: observed.clock,
        };
        let oid = ctx.op.id.clone();
        let write = move |tx: &mut Txn<'_>, emit: &mut Emit| {
            let Ok(mut ctx) = load_ctx(tx, &oid)? else {
                return Ok(false);
            };
            // ⟨ADR-0008 §17.32 item 4 (audit A8)⟩ Compare-and-swap on the start: the
            // result is recorded only while the record is still in the state this
            // verification started from, its operation open, and no verdict has been
            // recorded for the operation since; otherwise another run's verdict
            // stands and this one is discarded (nothing written).
            if ctx.record.state != started.state
                || ctx.op.state.is_settled()
                || verdicts_recorded(tx, &oid)? != started.outcomes
            {
                return Ok(false);
            }
            tx.append_stage_receipt(
                &oid,
                &receipt(
                    enrollment_stage::VERIFY_OUTCOME,
                    now,
                    EffectReceipt::Confirmed {
                        adapter: adapter("verification"),
                        credential_ref: serde_json::to_string(&verdict)
                            .map_err(|_| store_conflict("verdict"))?,
                    },
                ),
            )?;
            let mut updated = ctx.record.clone();
            updated.updated_at = now;
            let from = ctx.record.state;
            if absence {
                let origin = ctx
                    .record
                    .removal_origin
                    .as_ref()
                    .map_or(EnrollmentState::Verified, |o| o.state);
                let event = if absent {
                    EnrollmentEventKind::AbsenceVerified { origin }
                } else {
                    EnrollmentEventKind::AbsenceNotVerified
                };
                if absent {
                    updated.removal_origin = None;
                    updated.evidence = None;
                    updated.verified_at = None;
                }
                ctx.record = move_record(tx, emit, from, event, &updated, Some(&oid))?;
                if absent {
                    tx.remove_issuing_ca(&pair_of(&ctx.record), &ctx.record.ca_fingerprint, now)?;
                    let data =
                        serde_json::to_value(result_for(&ctx.record, Some(&ctx.alias), None))
                            .map_err(|_| store_conflict("result"))?;
                    settle_ok(tx, emit, &mut ctx.op, data.clone(), now, retention)?;
                    // The manual removal's own operation settles with it.
                    for mut open in super::open_removals_of(tx, &ctx.record.id)? {
                        settle_ok(tx, emit, &mut open, data.clone(), now, retention)?;
                    }
                } else {
                    let err = OpError::new(
                            Code::CapabilityUnavailable,
                            "the absence check did not verify that the trust is gone; the lines may still be installed",
                        )
                        .with_reason(reason::VERIFICATION_INCONCLUSIVE)
                        .with_effect(EffectStatus::None);
                    settle_open(tx, emit, &mut ctx.op, &err, now, retention)?;
                }
                put_journal(tx, &oid, &ctx.journal, now)?;
                return Ok(false);
            }
            let mut degrade = false;
            let event = match from {
                EnrollmentState::Verifying => EnrollmentEventKind::VerificationResult {
                    verdict,
                    approval_valid,
                },
                _ => EnrollmentEventKind::ReverificationResult {
                    from: ctx.journal.reverify_from.unwrap_or(ReverifyFrom::Verified),
                    verdict,
                },
            };
            match verdict {
                VerificationVerdict::Passed => {
                    updated.evidence = Some(evidence.clone());
                    updated.verified_at = Some(now);
                    updated.hold = None;
                    if let Some(p) = &ctx.journal.proposed_target {
                        // §17.7 item 5: the proposed target replaces the approved
                        // one only on a pass, with the move to `verified`.
                        updated.target = p.clone();
                    }
                }
                VerificationVerdict::HostKeyMismatch => {
                    if ctx.journal.proposed_target.is_none() {
                        updated.hold = Some(EnrollmentHold {
                            reason: HoldReason::HostKeyChanged,
                            evidence_based: false,
                        });
                    }
                }
                VerificationVerdict::PrincipalsNotEnforced
                | VerificationVerdict::PositiveRefused => {
                    let to_hold = !(from == EnrollmentState::Verifying
                        && ctx.record.form == EnrollmentForm::Account
                        && approval_valid)
                        && !(from == EnrollmentState::Verifying
                            && ctx.record.form == EnrollmentForm::System
                            && verdict == VerificationVerdict::PositiveRefused);
                    if to_hold && ctx.journal.proposed_target.is_none() {
                        updated.hold = Some(EnrollmentHold {
                            reason: if verdict == VerificationVerdict::PositiveRefused {
                                HoldReason::PositiveRefused
                            } else {
                                HoldReason::PrincipalsNotEnforced
                            },
                            evidence_based: true,
                        });
                    }
                }
                _ => {}
            }
            ctx.record = move_record(tx, emit, from, event, &updated, Some(&oid))?;
            let to = ctx.record.state;
            put_journal(tx, &oid, &ctx.journal, now)?;
            match to {
                EnrollmentState::Verified if verdict == VerificationVerdict::Passed => {
                    // E5: the CA joins the pair's issuing set; the preference moves
                    // to `managed_certificate` + `projection: pending` only when the
                    // pair is not already managed with an applied projection (F05).
                    let pending = record_preference(
                        tx,
                        &pair_of(&ctx.record),
                        &ctx.record.ca_fingerprint,
                        now,
                    )?;
                    let next = (pending && from == EnrollmentState::Verifying)
                        .then_some(EnrollmentNext::SetupApply);
                    let data =
                        serde_json::to_value(result_for(&ctx.record, Some(&ctx.alias), next))
                            .map_err(|_| store_conflict("result"))?;
                    settle_ok(tx, emit, &mut ctx.op, data, now, retention)?;
                }
                EnrollmentState::Verified => {
                    // Re-verification inconclusive from `verified`: unchanged
                    // freshness, a doctor finding (`reverification_inconclusive`).
                    let err = verdict_error(verdict);
                    settle_open(tx, emit, &mut ctx.op, &err, now, retention)?;
                }
                EnrollmentState::RollbackPending => {
                    // The rollback runs through the operation's next steps.
                }
                EnrollmentState::AppliedUnverified if approval_valid => {
                    // B R2-06: the retry runs through `enroll reconcile`, under the
                    // still-open `enrollment.apply`.
                }
                EnrollmentState::Held => {
                    degrade = from == EnrollmentState::Reverifying;
                    let err = verdict_error(verdict);
                    settle_open(tx, emit, &mut ctx.op, &err, now, retention)?;
                }
                _ => {
                    let err = verdict_error(verdict);
                    settle_open(tx, emit, &mut ctx.op, &err, now, retention)?;
                }
            }
            Ok(degrade && ctx.journal.reverify_from == Some(ReverifyFrom::Verified))
        };
        let degrade = self.result_write(write).await?;
        if degrade {
            // §6.5: a re-verification failure degrades the grants under that CA for
            // that pair (`pair_unenrolled`), through the narrowing protocol.
            self.degrade_grants_under_ca(&ctx.record.ca_fingerprint, &pair_of(&ctx.record))
                .await?;
        }
        Ok(())
    }
}

/// ⟨ADR-0008 §17.32 item 4 (audit A8)⟩ Where a verification run started: the record's
/// state and how many verdicts its operation had recorded then.
#[derive(Debug, Clone, Copy)]
struct Started {
    state: EnrollmentState,
    outcomes: usize,
}

/// The verdicts `op` has recorded (`enroll.verify.outcome` receipts).
fn verdicts_recorded(tx: &mut Txn<'_>, op: &OperationId) -> heimdall_store::Result<usize> {
    Ok(tx
        .stage_receipts(op)?
        .iter()
        .filter(|r| r.stage == enrollment_stage::VERIFY_OUTCOME)
        .count())
}

impl Operations {
    /// The verification result's store write. ⟨debug builds⟩ With
    /// [`Self::debug_pause_next_verification_result_write`] armed, the write is handed
    /// off first and runs only when resumed, whether or not this caller is still
    /// waiting: as a real write does once the blocking pool has it.
    async fn result_write<F>(&self, write: F) -> Result<bool, OpError>
    where
        F: FnOnce(&mut Txn<'_>, &mut Emit) -> heimdall_store::Result<bool> + Send + 'static,
    {
        #[cfg(debug_assertions)]
        {
            let pause = self
                .enrollment_state()
                .result_write_pause
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(p) = pause {
                let ops = self.clone();
                let handed = tokio::spawn(async move {
                    let _ = p.reached.send(());
                    let _ = p.resume.await;
                    ops.write(write).await
                });
                return handed
                    .await
                    .unwrap_or_else(|_| Err(internal("the verification result write ended")));
            }
        }
        self.write(write).await
    }

    /// ⟨debug builds only; tests; ADR-0008 §17.32 item 4 (audit A8)⟩ Pause the next
    /// verification result write after it is handed off, until the returned control's
    /// `resume` is sent or dropped; the caller's future may be cancelled meanwhile.
    /// Release builds have no pause.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn debug_pause_next_verification_result_write(
        &self,
    ) -> super::VerificationWritePauseControl {
        let (reached_tx, reached) = tokio::sync::oneshot::channel();
        let (resume, resume_rx) = tokio::sync::oneshot::channel();
        *self
            .enrollment_state()
            .result_write_pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(super::VerificationWritePause {
                reached: reached_tx,
                resume: resume_rx,
            });
        super::VerificationWritePauseControl { reached, resume }
    }

    /// ⟨debug builds only; tests; audit A8⟩ [`Self::verify_operation`] (the flight) for
    /// `id`, as a route that passed its state check before another caller started the
    /// verification does (a concurrent `enroll step`, reconcile, decision or pass): a
    /// test can place such a caller deterministically, after the leader started.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub async fn debug_verify_operation(&self, id: &OperationId) -> Result<(), OpError> {
        self.verify_operation(id).await
    }

    /// ⟨debug builds only; tests; audit A8⟩ The initial verification of `id` without
    /// the per-operation flight (its start, then one run), so a test can drive two runs
    /// at once and check that the result write's compare-and-swap records only one.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub async fn debug_verify_without_flight(&self, id: &OperationId) -> Result<(), OpError> {
        self.start_initial_verification(id).await?;
        self.verify_once(id).await
    }
}

// --- ⟨ADR-0008 §17.28 item 3⟩ the `late_write` residual's absence check -------------
//
// D5 §6.7: the residual clears only when an `inspect` whose **destination clock
// reading** (the HM1 record's `remote_now`, epoch seconds on the destination) is
// strictly past the residual's `not_after_remote` (also destination-clock seconds,
// from `heimdall_registry::fence::not_after_remote`) shows no marker line and no lock
// with the residual's token. That is exactly `heimdall_registry::fence::late_write_cleared`
// (⟨M09 T03A-01⟩ through `late_write_cleared_for_line`: nor an unmarked copy of the line);
// no local or safe wall time, and no drift allowance (`RESIDUAL_DRIFT_PPM` belongs to
// the revocation residual), enters it. The runtime Verifier's certificate check sees
// neither the lock nor the marker line, so it is not used here.
//
// `enroll verify <enrollment> --absence` on an account-form record carrying the
// residual (whatever its state: `withdrawn`, `abandoned`, and an abandoned record's
// later states) admits an `enrollment.verify` operation (attended callers only) that
// issues one client-executed `inspect` and settles with its result; the record's state
// never moves. Only an observed absence clears the residual, in the same transaction
// as the operation's result; every other outcome keeps it.

/// Whether `record` takes the `late_write` absence check (account form, carrying the
/// residual; the system form's absence check is §6.9's, from `manual_removal_pending`).
pub(super) fn late_write_checkable(record: &EnrollmentRecord) -> bool {
    record.form == EnrollmentForm::Account && record.late_write.is_some()
}

/// Whether `op` (with its journal) is a `late_write` absence check of an own record.
pub(super) fn is_late_write_check(op: &OperationRecord, j: &Journal) -> bool {
    op.kind == OperationKind::EnrollmentVerify
        && j.mode == Some(VerifyMode::Absence)
        && j.foreign.is_none()
}

/// Whether `ctx` is a `late_write` absence check (an absence verification of an
/// account-form record; the system form's never is).
pub(super) fn late_write_ctx(ctx: &Ctx) -> bool {
    ctx.foreign.is_none()
        && ctx.record.form == EnrollmentForm::Account
        && is_late_write_check(&ctx.op, &ctx.journal)
}

/// The answer of a check that kept the residual.
fn kept(msg: String) -> OpError {
    OpError::new(Code::CapabilityUnavailable, msg)
        .with_reason(reason::VERIFICATION_INCONCLUSIVE)
        .with_effect(EffectStatus::None)
}

/// ⟨ADR-0008 §17.29 item 2⟩ The definite answer of a check, after the residual's
/// not-after, with no lock of the uncertain step and a readable registry, that observed
/// the marker line **present**: the uncertain append landed and trust of ours remains.
/// `CONFIG_CONFLICT` / `late_write_present`; the residual is kept, and the next step is
/// the removal of exactly that line by marker.
fn late_write_present(id: &str) -> OpError {
    OpError::new(
        Code::ConfigConflict,
        format!(
            "the registry holds this enrollment's marker line after the residual's not-after: the uncertain append landed and trust of ours remains; the late_write residual is kept. Next: `{}`",
            late_write_present_next(id)
        ),
    )
    .with_reason(reason::LATE_WRITE_PRESENT)
    .with_effect(EffectStatus::None)
}

/// The next step a `late_write_present` result names.
fn late_write_present_next(id: &str) -> String {
    format!("heimdall enroll remove {id}")
}

/// Why `reading` does not clear `residual` (the first unmet condition of
/// `late_write_cleared`, in its order).
fn kept_because(
    reading: &Inspection,
    residual: &LateWrite,
    marker: &str,
    line: Option<&str>,
    id: &str,
) -> OpError {
    use heimdall_registry::classify::{FileKind, LockReading};
    if reading.remote_now <= residual.not_after_remote {
        return kept(format!(
            "the residual's not-after (remote time {}) has not passed on the destination's clock (remote time {}); the late_write residual is kept: run `heimdall enroll verify {id} --absence` again after it",
            residual.not_after_remote, reading.remote_now
        ));
    }
    let lock_ours = match &reading.lock {
        LockReading::None => false,
        LockReading::Held(h) => h.token == residual.step_token,
        _ => true,
    };
    if lock_ours {
        return kept(
            "the uncertain append's lock (or an unreadable lock record) is still present; the late_write residual is kept".to_owned(),
        );
    }
    if !matches!(reading.file, FileKind::Regular | FileKind::Absent) {
        return kept(
            "the registry could not be read as a regular file; the late_write residual is kept"
                .to_owned(),
        );
    }
    let present = reading.marker_lines > 0
        || reading
            .preimage()
            .is_none_or(|c| heimdall_registry::line::marker_lines(c, marker) > 0);
    if present {
        return late_write_present(id);
    }
    // ⟨M09 T03A-01⟩ A copy of the line without its marker (a late write cut short).
    if let (Some(l), Some(c)) = (line, reading.preimage())
        && heimdall_registry::post_image::unmarked_copies(c, l) > 0
    {
        return kept(
            "the registry holds a copy of this enrollment's line without its marker (a write cut short): trust of ours may remain; the late_write residual is kept: delete that line by hand, then run the check again".to_owned(),
        );
    }
    kept("the inspection did not establish absence; the late_write residual is kept".to_owned())
}

/// ⟨ADR-0008 §17.29 item 2; D5 §6.7⟩ Whether a confirmed removal of the marker line
/// settles `residual`: the removal's own inspection (`journal.inspection`, the reading
/// the removal or its reconcile ran on) is past the residual's not-after on the
/// destination's clock, the registry was readable, and no lock of the uncertain step
/// (nor an unreadable one) was present. After the not-after a script that had not taken
/// its lock fails its own not-after check, and one that had would still hold it; with
/// the line removed, nothing of the uncertain append remains. Otherwise the residual is
/// kept (the absence check can clear it later).
pub(super) fn removal_settles_late_write(journal: &Journal, residual: &LateWrite) -> bool {
    use heimdall_registry::classify::{FileKind, LockReading};
    let Some(reading) = journal
        .inspection
        .as_ref()
        .and_then(crate::enrollment::InspectFact::inspection)
    else {
        return false;
    };
    let lock_clear = match &reading.lock {
        LockReading::None => true,
        LockReading::Held(h) => h.token != residual.step_token,
        _ => false,
    };
    reading.remote_now > residual.not_after_remote
        && lock_clear
        && matches!(reading.file, FileKind::Regular | FileKind::Absent)
}

/// The answer of an inspection that did not complete.
fn not_inspected(class: StepClass) -> OpError {
    let (code, why) = match class {
        StepClass::HostTrustChanged => {
            (Code::HostTrustChanged, reason::ENROLLMENT_HOST_KEY_MISMATCH)
        }
        StepClass::ProviderLocked => (Code::ProviderLocked, "provider_locked"),
        StepClass::InteractionRequired => (Code::InteractionRequired, "interaction_required"),
        _ => (
            Code::CapabilityUnavailable,
            reason::VERIFICATION_INCONCLUSIVE,
        ),
    };
    OpError::new(
        code,
        "the registry inspection did not complete; the late_write residual is kept",
    )
    .with_reason(why)
    .with_effect(EffectStatus::None)
}

/// Record the check's step result (one transaction, the caller's): an absence observed
/// after the not-after clears the residual and settles the operation succeeded; any
/// other result keeps it and settles the operation failed. A settled operation (a
/// superseded check) records nothing more.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_late_write_check(
    tx: &mut Txn<'_>,
    emit: &mut Emit,
    ctx: &mut Ctx,
    stage: RemoteStage,
    class: StepClass,
    stdout: &str,
    now: Timestamp,
    retention: Duration,
) -> heimdall_store::Result<()> {
    if stage == RemoteStage::Inspect {
        tx.append_stage_receipt(
            &ctx.op.id,
            &receipt(
                enrollment_stage::INSPECT_OBSERVED,
                now,
                EffectReceipt::NotAttempted,
            ),
        )?;
    }
    put_journal(tx, &ctx.op.id, &ctx.journal, now)?;
    if ctx.op.state.is_settled() {
        return Ok(());
    }
    let marker = ctx.record.marker.clone();
    let id = ctx.record.id.to_string();
    let reading = (stage == RemoteStage::Inspect && class == StepClass::Confirmed)
        .then(|| {
            hm1::parse(stdout.as_bytes())
                .ok()
                .and_then(|rec| Inspection::from_record(&rec, &marker).ok())
        })
        .flatten();
    let Some(reading) = reading else {
        return settle_open(tx, emit, &mut ctx.op, &not_inspected(class), now, retention);
    };
    let Some(residual) = ctx.record.late_write.clone() else {
        // Already cleared (by an earlier check): nothing more to observe.
        let data = serde_json::to_value(result_for(&ctx.record, Some(&ctx.alias), None))
            .map_err(|_| store_conflict("result"))?;
        return settle_ok(tx, emit, &mut ctx.op, data, now, retention);
    };
    // ⟨M09 T03A-01⟩ Against the expected line: an unmarked copy of it is not absence.
    let line = super::steps::line_of(ctx);
    let cleared = line.as_deref().is_some_and(|l| {
        heimdall_registry::fence::late_write_cleared_for_line(&reading, &residual, l)
    });
    if !cleared {
        let err = kept_because(&reading, &residual, &marker, line.as_deref(), &id);
        return settle_open(tx, emit, &mut ctx.op, &err, now, retention);
    }
    let Some(cleared) =
        tx.clear_late_write(&ctx.record.id, ctx.record.state, &residual.step_token, now)?
    else {
        let err = OpError::new(
            Code::ConfigConflict,
            "the enrollment changed during the check; the late_write residual is kept: run the check again",
        )
        .with_reason("enrollment_state")
        .with_effect(EffectStatus::None);
        return settle_open(tx, emit, &mut ctx.op, &err, now, retention);
    };
    emit_record(tx, emit, &cleared, Some(&ctx.op.id))?;
    ctx.record = cleared;
    let data = serde_json::to_value(result_for(&ctx.record, Some(&ctx.alias), None))
        .map_err(|_| store_conflict("result"))?;
    settle_ok(tx, emit, &mut ctx.op, data, now, retention)
}

/// ⟨round 3⟩ The outcome of a re-verification that never ran because the evaluation
/// already shows a host-key change: a host-key failure, no client, no signature
/// (`classify` reads it as `HostKeyMismatch`).
fn host_key_mismatch_outcome() -> VerificationOutcome {
    let attempt = heimdall_domain::verification::AttemptResult {
        trace: heimdall_domain::verification::TraceEvents {
            host_key_failure: true,
            ..Default::default()
        },
        ..Default::default()
    };
    VerificationOutcome {
        positive: attempt.clone(),
        negative: attempt,
        client: None,
        unrecorded: false,
        not_run: false,
    }
}

/// The answer a verdict that is not a pass stands for.
pub(super) fn verdict_error(v: VerificationVerdict) -> OpError {
    let (code, why, msg) = match v {
        VerificationVerdict::PrincipalsNotEnforced => (
            Code::CapabilityUnavailable,
            reason::PRINCIPALS_NOT_ENFORCED,
            "the negative certificate was accepted: the server does not enforce principals",
        ),
        VerificationVerdict::PositiveRefused => (
            Code::CapabilityUnavailable,
            reason::VERIFICATION_FAILED,
            "the positive certificate was refused: the registry is probably not the server's authoritative one, or certificates are unsupported",
        ),
        VerificationVerdict::HostKeyMismatch => (
            Code::HostTrustChanged,
            reason::ENROLLMENT_HOST_KEY_MISMATCH,
            "the destination's host key is not the approved one; review the host trust",
        ),
        VerificationVerdict::Inconclusive {
            reason: InconclusiveReason::DestinationClockSkew,
        } => (
            Code::CapabilityUnavailable,
            reason::DESTINATION_CLOCK_SKEW,
            "the refusal may come from the destination's clock skew; nothing was rolled back",
        ),
        VerificationVerdict::Inconclusive {
            reason: InconclusiveReason::CaNotHeld,
        } => (
            Code::CapabilityUnavailable,
            reason::CA_NOT_HELD,
            "this device holds no key of the removed CA; the absence cannot be verified",
        ),
        _ => (
            Code::CapabilityUnavailable,
            reason::VERIFICATION_INCONCLUSIVE,
            "the verification was inconclusive",
        ),
    };
    OpError::new(code, msg)
        .with_reason(why)
        .with_effect(EffectStatus::None)
}

/// ⟨ADR-0008 §17.31 item 8⟩ Whether `e` is the uninstall fence's refusal
/// (`SERVICE_UNAVAILABLE`, `uninstall_in_progress`).
fn is_fence_refusal(e: &OpError) -> bool {
    e.code == Code::ServiceUnavailable
        && e.reason.as_deref() == Some(heimdall_contract::envelope::reason::UNINSTALL_IN_PROGRESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⟨revision 5; M03 wave 6 I-8(2)⟩ An issuer that refuses a verification certificate
    /// (`ceiling_exceeded` here) is reported as a refusal, never as an unavailable issuer;
    /// an unavailable or silent issuer stays `issuer_unavailable`.
    #[test]
    fn issuer_refusal_of_a_verification_certificate_is_not_issuer_unavailable() {
        let refused = sign_error(&IssuerError::Refused(IssuerRefusal::CeilingExceeded));
        assert_eq!(refused.code, Code::CapabilityUnavailable);
        assert_eq!(refused.reason.as_deref(), Some(reason::ISSUER_REFUSED));
        assert!(
            refused.message.contains("ceiling exceeded"),
            "{}",
            refused.message
        );
        let limited = sign_error(&IssuerError::Refused(IssuerRefusal::RateLimited));
        assert_eq!(
            (limited.code, limited.reason.as_deref()),
            (Code::Backpressure, Some(reason::ISSUER_RATE_LIMITED))
        );
        for unavailable in [
            IssuerError::Unavailable("issuer_restarting".into()),
            IssuerError::Timeout,
            IssuerError::Protocol("frame".into()),
        ] {
            assert_eq!(
                sign_error(&unavailable).reason.as_deref(),
                Some(reason::ISSUER_UNAVAILABLE),
                "{unavailable:?}"
            );
        }
    }
}
