//! The reconcile classification and fencing view (ADR-0008 D5 §6.3, §6.7; m03-plan
//! U5): [`classify_reconcile`], [`not_after_remote`] and [`late_write_cleared`].
//!
//! **Fencing first** (D5 §6.7). The reconcile reads the lock in the latest `inspect`
//! before it reads the marker:
//! * no lock, or another enrollment's lock (or a record that is not a holder record):
//!   classify directly; that lock is never touched;
//! * a lock carrying **this** step's token: [`ReconcileClass::Fence`] until `fence` has
//!   run. Its result ([`FenceView`]) decides: `gone` (the link was removed) → classify
//!   the next inspect; `alive` before the step's not-after → wait (nothing decided, no
//!   attempt counted); `alive` after it → [`ReconcileClass::Terminate`]; still `alive`
//!   after `--terminate`, or `unproven` → the attempt counts, and after
//!   [`HOLDER_TERMINATION_ATTEMPTS`] reconciles the record is `held`
//!   (`lock_holder_unresolved`). **`unproven` (exit 44) never unlocks, never signals
//!   again and never redispatches**; the signals it already sent stay in its
//!   [`FenceSignals`].
//!
//! **The observation table** (after fencing; for a removal or rollback "marker absent"
//! means applied; §17.15 X-Q2: §6.7's "damaged" applies to a removal too):
//!
//! | Observation | Append | Removal / rollback |
//! |---|---|---|
//! | exactly one marker line, equal to the line | `Applied` | redispatch when proven gone |
//! | no marker line | redispatch only when proven gone, approval valid, attended, route unchanged; `ApprovalLapsed` when the approval lapsed | `Applied` |
//! | a marker line differs, or more than one | `Damaged` | `Damaged` |
//! | ⟨M09 T03A-01⟩ an unmarked copy of the line (its exact options and key, the marker cut or missing) | `Damaged` | ⟨W-RC1, ruling 17⟩ not counted: the marker lines decide, and the caller names the copy |
//! | no usable reading | `Unresolved` | `Unresolved` |
//!
//! **Proven gone** means: `fence` removed this step's lock, or the latest inspect
//! shows no lock of this step **and** its remote clock reading is past the step's
//! not-after (the script can no longer pass its own checks). An absence read alone
//! never authorizes a redispatch. `--after-manual-recovery` classifies only (one exact
//! line, or none), never fences and never redispatches.
//!
//! ⟨M09 T03A-01⟩ **Unmarked copies.** A short write can keep our line's options and CA key
//! and lose the marker comment after them (`crate::post_image::is_unmarked_copy`). After an
//! append such a line is never "no marker line": it is `Damaged` (held for targeted
//! repair), so it is never redispatched over. Ownership comes from the expected line; only
//! [`classify_reconcile_after_append`], given the append's inspected preimage digest,
//! leaves out a copy the preimage already held (the owner's own line stays theirs).
//! Without that evidence every copy counts, failing closed.
//!
//! ⟨W-RC1, the orchestrator's ruling 17⟩ A removal's or rollback's reconcile does not count
//! unmarked copies: its step was issued only on a reading that held our marked line, and
//! it removes only that line by an atomic rename, so "marker absent" is "removed" and any
//! unmarked copy left is reported by the caller (never damage, never removed).

use std::time::Duration;

use heimdall_contract::Timestamp;
use heimdall_domain::enrollment::LateWrite;

use crate::classify::{FileKind, HolderRecord, Inspection, LockReading, ReadingError, token_ok};
use crate::hm1::{ExitCode, Hm1Key, Hm1Record};
use crate::line::{lines, marker_lines, marker_of};
use crate::post_image::{ImageDigest, unmarked_copies_after};

/// Reconciles that try to prove a holder gone before the record is `held`
/// (`holder_termination_attempts`; m03-plan §5 item 17).
pub const HOLDER_TERMINATION_ATTEMPTS: u32 = 3;

/// A mutating step needs a remote reading younger than this
/// (`enrollment_inspect_max_age`).
pub const INSPECT_MAX_AGE: Duration = Duration::from_secs(10 * 60);

/// Added to the step timeout for the remote not-after
/// (`enrollment_not_after_allowance`).
pub const NOT_AFTER_ALLOWANCE: Duration = Duration::from_secs(60);

/// Added to timeout + allowance for the hard deadline
/// (`enrollment_step_hard_deadline`).
pub const HARD_DEADLINE_MARGIN: Duration = Duration::from_secs(30);

// --- the fence's own reading ----------------------------------------------------------

/// One `fence=` decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FenceDecision {
    /// The holder's process group is proven gone.
    Gone,
    /// The holder's group is live by agreement.
    Alive,
    /// Not proven either way.
    Unproven,
    /// No lock.
    None,
}

/// The signals a `fence --terminate` already sent (`fence_signals`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FenceSignals {
    /// None.
    #[default]
    None,
    /// `TERM`.
    Term,
    /// `TERM,KILL`.
    TermKill,
}

impl FenceSignals {
    /// The wire value (``, `TERM`, `TERM,KILL`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            FenceSignals::None => "",
            FenceSignals::Term => "TERM",
            FenceSignals::TermKill => "TERM,KILL",
        }
    }

    /// Whether any signal was sent.
    #[must_use]
    pub fn any(self) -> bool {
        self != FenceSignals::None
    }
}

/// A `fence` result: the decisions in order (the last is final), the signals sent,
/// the holder record, the remote clock and the exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceReading {
    /// Every `fence=` decision, in order.
    pub decisions: Vec<FenceDecision>,
    /// The signals sent (kept in the step result and the `enrollment.fence` audit
    /// event, whatever the decision).
    pub signals: FenceSignals,
    /// The holder record the fence read.
    pub holder: Option<HolderRecord>,
    /// The remote clock reading.
    pub remote_now: Option<i64>,
    /// The exit code (`None`: not one of the protocol's).
    pub exit: Option<ExitCode>,
}

impl FenceReading {
    /// Read a `fence` record and its exit status.
    ///
    /// # Errors
    /// [`ReadingError`] for a repeated `fence_signals`, `lock_holder` or `remote_now`,
    /// or a value that does not parse.
    pub fn from_record(rec: &Hm1Record, exit_status: i32) -> Result<FenceReading, ReadingError> {
        let once = |key| rec.single(key).map_err(|_| ReadingError::Repeated(key));
        let decisions = rec
            .all(Hm1Key::Fence)
            .map(|v| match v {
                "gone" => FenceDecision::Gone,
                "alive" => FenceDecision::Alive,
                "none" => FenceDecision::None,
                _ => FenceDecision::Unproven,
            })
            .collect();
        let signals = match once(Hm1Key::FenceSignals)? {
            None | Some("") => FenceSignals::None,
            Some("TERM") => FenceSignals::Term,
            Some(_) => FenceSignals::TermKill,
        };
        let holder = match once(Hm1Key::LockHolder)? {
            Some(text) => Some(
                HolderRecord::parse(text).ok_or(ReadingError::Inconsistent(Hm1Key::LockHolder))?,
            ),
            None => None,
        };
        let remote_now = match once(Hm1Key::RemoteNow)? {
            Some(v) => Some(
                v.parse::<i64>()
                    .map_err(|_| ReadingError::Inconsistent(Hm1Key::RemoteNow))?,
            ),
            None => None,
        };
        Ok(FenceReading {
            decisions,
            signals,
            holder,
            remote_now,
            exit: ExitCode::from_status(exit_status),
        })
    }

    /// The final decision.
    #[must_use]
    pub fn decision(&self) -> Option<FenceDecision> {
        self.decisions.last().copied()
    }

    /// What the reconcile knows about this step's lock after this fence run.
    /// `terminate` says whether the run was `--terminate`. Fail closed: an exit code
    /// that does not match its decision is [`OurLock::Unproven`].
    #[must_use]
    pub fn lock_view(&self, terminate: bool) -> LockView {
        let not_after_passed = match (&self.holder, self.remote_now) {
            (Some(h), Some(now)) => now > h.not_after,
            _ => false,
        };
        match (self.exit, self.decision()) {
            (Some(ExitCode::Ok), Some(FenceDecision::Gone)) => LockView::Ours(OurLock::Gone),
            (Some(ExitCode::Ok), Some(FenceDecision::None)) => LockView::None,
            (Some(ExitCode::Busy), _) if !self.signals.any() => LockView::Other,
            (Some(ExitCode::HolderAlive), Some(FenceDecision::Alive)) => {
                LockView::Ours(OurLock::Alive {
                    not_after_passed,
                    terminated: terminate && self.signals.any(),
                })
            }
            _ => LockView::Ours(OurLock::Unproven {
                signals: self.signals,
            }),
        }
    }
}

// --- the fencing view -----------------------------------------------------------------

/// This step's lock, as the fence runs of this reconcile left it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OurLock {
    /// `fence` has not run on it yet.
    Unfenced,
    /// `fence` proved the holder gone and removed the link.
    Gone,
    /// The holder is alive.
    Alive {
        /// The holder's not-after has passed on the remote clock.
        not_after_passed: bool,
        /// `--terminate` already sent its signals in this reconcile.
        terminated: bool,
    },
    /// The proof failed (exit 44): no unlock, no further signal.
    Unproven {
        /// What was already sent.
        signals: FenceSignals,
    },
}

/// The lock as the reconcile knows it (m03-plan U5 `FenceView.lock`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LockView {
    /// No lock.
    #[default]
    None,
    /// Another enrollment's lock (or a record that is not a holder record).
    Other,
    /// This step's lock.
    Ours(OurLock),
}

/// The fencing facts of one reconcile (m03-plan U5 `FenceView { lock, attempts }`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct FenceView {
    /// The lock.
    pub lock: LockView,
    /// Earlier reconciles of this operation that ended without a proof.
    pub attempts: u32,
}

impl FenceView {
    /// The lock an inspect shows, before any fence run: this step's (by token),
    /// another's, or none.
    #[must_use]
    pub fn shown(inspection: &Inspection, step_token: &str) -> LockView {
        match &inspection.lock {
            LockReading::None => LockView::None,
            LockReading::Held(h) if h.token == step_token => LockView::Ours(OurLock::Unfenced),
            _ => LockView::Other,
        }
    }
}

// --- the classification ---------------------------------------------------------------

/// Which step is being reconciled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReconcilePurpose {
    /// An append (`outcome_unknown`).
    Append,
    /// A failed verification's rollback (`rollback_unknown`).
    Rollback,
    /// An explicit removal (`remove_unknown`), own or foreign.
    Removal,
    /// An uncertain bootstrap (D5 §6.4 E2b): present and checked continues at E3;
    /// absent may run again.
    Bootstrap,
}

/// What the reconcile expects, and the redispatch conditions (Q7 as amended).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileExpected<'a> {
    /// The step's purpose.
    pub purpose: ReconcilePurpose,
    /// The exact registry line (its last field is the marker).
    pub line: &'a str,
    /// The uncertain step's token.
    pub step_token: &'a str,
    /// The uncertain step's remote not-after (`None`: no lock was taken, bootstrap).
    pub not_after_remote: Option<i64>,
    /// The approval is within its validity (24 h, safe time).
    pub approval_valid: bool,
    /// The session is attended (F20).
    pub attended: bool,
    /// The route re-evaluation found the same approved target, endpoint and effect.
    pub route_unchanged: bool,
    /// `--after-manual-recovery`: classify only.
    pub after_manual_recovery: bool,
}

/// What reconcile observed (the latest `inspect`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Observation {
    /// Unreachable, authentication failed, the provider locked, or no usable reading.
    Unavailable,
    /// An `inspect` reading.
    Inspected(Box<Inspection>),
}

/// Why nothing was decided (the state stays).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnresolvedReason {
    /// No usable reading.
    Unreachable,
    /// The registry cannot be read (a symlink, another kind, an inconsistent count).
    Unreadable,
    /// The fence view and the reading disagree; inspect and fence again.
    Inconsistent,
    /// This step's holder is alive and its not-after has not passed: next reconcile
    /// after the hard deadline.
    HolderAlive,
    /// The holder is still alive after `--terminate` (counted).
    StillAlive,
    /// The proof failed (counted).
    Unproven,
    /// The marker shows not applied, but the holder is not proven gone yet.
    HolderNotProvenGone,
    /// The route, endpoint or effect changed (`route_changed`).
    RouteChanged,
    /// A redispatch of an append needs an attended session.
    NotAttended,
    /// After manual recovery, this step's lock is still there.
    LockStillHeld,
    /// The bootstrap's directory exists but is not private or not ours.
    NotManageable,
}

/// The reconcile class (D5 §6.7; m03-plan U5 `ReconcileClass`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReconcileClass {
    /// Applied (event `ReconcileApplied`).
    Applied,
    /// A redispatch is authorized (event `ReconcileRedispatch`).
    Redispatch,
    /// Damaged: `held`, `registry_line_damaged` (event `ReconcileDamaged`).
    Damaged,
    /// Append not applied after fencing and the approval lapsed: `withdrawn` with the
    /// `late_write` residual (`DECISION_STALE`, `approval_lapsed`).
    ApprovalLapsed,
    /// Run `fence` on this step's lock.
    Fence,
    /// Run `fence --terminate` (alive past its not-after).
    Terminate,
    /// `lock_holder_unresolved` after the attempts: `held` (event `HolderUnresolved`).
    HolderUnresolved,
    /// Manual recovery found one exact line.
    ManualRecoveryLinePresent,
    /// Manual recovery found no marker line.
    ManualRecoveryLineAbsent,
    /// Nothing decided; the state stays (event `ReconcileUnresolved`).
    Unresolved(UnresolvedReason),
}

impl ReconcileClass {
    /// Whether this class authorizes a redispatch.
    #[must_use]
    pub fn redispatches(self) -> bool {
        self == ReconcileClass::Redispatch
    }

    /// Whether this reconcile counts toward [`HOLDER_TERMINATION_ATTEMPTS`].
    #[must_use]
    pub fn counts_attempt(self) -> bool {
        matches!(
            self,
            ReconcileClass::Unresolved(UnresolvedReason::Unproven | UnresolvedReason::StillAlive)
                | ReconcileClass::HolderUnresolved
        )
    }
}

/// The marker state of a reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineState {
    Exact,
    Absent,
    Damaged,
    Unreadable,
}

fn line_state(
    inspection: &Inspection,
    line: &str,
    purpose: ReconcilePurpose,
    preimage: Option<&ImageDigest>,
) -> LineState {
    let Some(marker) = marker_of(line) else {
        return LineState::Unreadable;
    };
    let Some(content) = inspection.preimage() else {
        return LineState::Unreadable;
    };
    let count = marker_lines(content, marker);
    if u64::try_from(count).ok() != Some(inspection.marker_lines) {
        return LineState::Unreadable;
    }
    // ⟨M09 T03A-01⟩ After an append, an unmarked copy of our line (module docs) is damage,
    // never absence. ⟨W-RC1, ruling 17⟩ A removal's or rollback's step was issued only on a
    // reading with our marked line: its marker absent means removed, and an unmarked copy
    // it kept is reported, never damage.
    if purpose == ReconcilePurpose::Append && unmarked_copies_after(content, line, preimage) > 0 {
        return LineState::Damaged;
    }
    let exact = lines(content).filter(|l| *l == line.as_bytes()).count();
    match (count, exact) {
        (0, _) => LineState::Absent,
        (1, 1) => LineState::Exact,
        _ => LineState::Damaged,
    }
}

fn failed_attempt(view: FenceView, reason: UnresolvedReason) -> ReconcileClass {
    if view.attempts.saturating_add(1) >= HOLDER_TERMINATION_ATTEMPTS {
        ReconcileClass::HolderUnresolved
    } else {
        ReconcileClass::Unresolved(reason)
    }
}

/// Classify a reconcile (module docs: fencing first, then the D5 §6.7 table). Every
/// unmarked copy of the line counts as damage (module docs).
#[must_use]
pub fn classify_reconcile(
    observation: &Observation,
    expected: &ReconcileExpected<'_>,
    fence: FenceView,
) -> ReconcileClass {
    classify_reconcile_after_append(observation, expected, fence, None)
}

/// ⟨M09 T03A-01⟩ [`classify_reconcile`] with the digest of the preimage the uncertain
/// append rested on (`None`: not an append, or not known). An unmarked copy of the line
/// that the preimage already held is the owner's and is not counted (module docs); any
/// other copy is damage.
#[must_use]
pub fn classify_reconcile_after_append(
    observation: &Observation,
    expected: &ReconcileExpected<'_>,
    fence: FenceView,
    append_preimage: Option<&ImageDigest>,
) -> ReconcileClass {
    let append_preimage = append_preimage.filter(|_| expected.purpose == ReconcilePurpose::Append);
    use ReconcileClass as C;
    use UnresolvedReason as U;
    let Observation::Inspected(inspection) = observation else {
        return C::Unresolved(U::Unreachable);
    };
    if !token_ok(expected.step_token) {
        return C::Unresolved(U::Inconsistent);
    }
    let shown = FenceView::shown(inspection, expected.step_token);
    let ours_shown = matches!(shown, LockView::Ours(_));

    if expected.after_manual_recovery {
        if ours_shown {
            return C::Unresolved(U::LockStillHeld);
        }
        return match (
            expected.purpose,
            line_state(inspection, expected.line, expected.purpose, append_preimage),
        ) {
            (ReconcilePurpose::Bootstrap, _) => C::Unresolved(U::Inconsistent),
            (_, LineState::Exact) => C::ManualRecoveryLinePresent,
            (_, LineState::Absent) => C::ManualRecoveryLineAbsent,
            (_, LineState::Damaged) => C::Damaged,
            (_, LineState::Unreadable) => C::Unresolved(U::Unreadable),
        };
    }

    // Fencing first.
    let proven_gone = if ours_shown {
        return match fence.lock {
            LockView::None | LockView::Other | LockView::Ours(OurLock::Unfenced) => C::Fence,
            LockView::Ours(OurLock::Gone) => C::Unresolved(U::Inconsistent),
            LockView::Ours(OurLock::Alive {
                not_after_passed: false,
                terminated: false,
            }) => C::Unresolved(U::HolderAlive),
            LockView::Ours(OurLock::Alive {
                not_after_passed: true,
                terminated: false,
            }) => C::Terminate,
            LockView::Ours(OurLock::Alive {
                terminated: true, ..
            }) => failed_attempt(fence, U::StillAlive),
            LockView::Ours(OurLock::Unproven { .. }) => failed_attempt(fence, U::Unproven),
        };
    } else {
        match fence.lock {
            LockView::Ours(OurLock::Gone) => true,
            // The fence saw this step's holder alive or unproven, and the lock has
            // since gone: never read as proof.
            LockView::Ours(OurLock::Alive { .. } | OurLock::Unproven { .. }) => {
                return C::Unresolved(U::Inconsistent);
            }
            // ⟨integrator, wave-1 review finding 3⟩ A held lock whose record cannot be
            // read (`HeldForeign`) may be this step's, rendered differently: its holder
            // could be paused past its final re-check, so the not-after alone never
            // proves it gone (as in `late_write_cleared`).
            LockView::None | LockView::Other | LockView::Ours(OurLock::Unfenced) => {
                !matches!(inspection.lock, LockReading::HeldForeign)
                    && expected
                        .not_after_remote
                        .is_some_and(|na| inspection.remote_now > na)
            }
        }
    };

    if expected.purpose == ReconcilePurpose::Bootstrap {
        let checked = inspection.dir_mode.as_deref() == Some("drwx------")
            && inspection.dir_owner_self == Some(true);
        return match inspection.dir {
            crate::classify::DirState::Present if checked => C::Applied,
            crate::classify::DirState::Present => C::Unresolved(U::NotManageable),
            _ if !expected.approval_valid => C::ApprovalLapsed,
            _ if !expected.route_unchanged => C::Unresolved(U::RouteChanged),
            _ if !expected.attended => C::Unresolved(U::NotAttended),
            _ => C::Redispatch,
        };
    }

    let state = line_state(inspection, expected.line, expected.purpose, append_preimage);
    match (expected.purpose, state) {
        (_, LineState::Unreadable) => C::Unresolved(U::Unreadable),
        (_, LineState::Damaged) => C::Damaged,
        (ReconcilePurpose::Append, LineState::Exact) => C::Applied,
        (ReconcilePurpose::Append, LineState::Absent) => {
            if !expected.approval_valid {
                C::ApprovalLapsed
            } else if !proven_gone {
                C::Unresolved(U::HolderNotProvenGone)
            } else if !expected.route_unchanged {
                C::Unresolved(U::RouteChanged)
            } else if !expected.attended {
                C::Unresolved(U::NotAttended)
            } else {
                C::Redispatch
            }
        }
        (_, LineState::Absent) => C::Applied,
        (_, LineState::Exact) => {
            if !proven_gone {
                C::Unresolved(U::HolderNotProvenGone)
            } else if !expected.route_unchanged {
                C::Unresolved(U::RouteChanged)
            } else {
                C::Redispatch
            }
        }
    }
}

// --- the not-after and the late-write residual ----------------------------------------

/// Why no not-after was computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum NotAfterError {
    /// The reading arrived after the issue instant (the inputs are swapped).
    #[error("the remote reading arrived after the step was issued")]
    ReadingAfterIssue,
    /// The reading is older than [`INSPECT_MAX_AGE`]: inspect first.
    #[error("the remote reading is older than the inspect maximum age")]
    StaleReading,
    /// The reading is negative, or the sum overflows.
    #[error("the remote not-after is out of range")]
    OutOfRange,
}

/// The step's remote not-after (D5 §6.3): `T + (c_issue − c_read) + timeout + 60 s`,
/// with `T` the latest inspect's remote reading (epoch seconds), `c_read` the local
/// continuous time its reading arrived and `c_issue` the step's issue time. The
/// elapsed time and the timeout are rounded **down** to seconds, so the not-after is
/// never later than the formula; the remote clock passes it by the hard deadline
/// ([`step_hard_deadline`]) with at least 30 s to spare.
///
/// # Errors
/// [`NotAfterError`].
pub fn not_after_remote(
    inspect_reading: i64,
    c_read: Duration,
    c_issue: Duration,
    timeout: Duration,
) -> Result<i64, NotAfterError> {
    let age = c_issue
        .checked_sub(c_read)
        .ok_or(NotAfterError::ReadingAfterIssue)?;
    if age > INSPECT_MAX_AGE {
        return Err(NotAfterError::StaleReading);
    }
    if inspect_reading < 0 {
        return Err(NotAfterError::OutOfRange);
    }
    let add = age
        .as_secs()
        .checked_add(timeout.as_secs())
        .and_then(|s| s.checked_add(NOT_AFTER_ALLOWANCE.as_secs()))
        .and_then(|s| i64::try_from(s).ok())
        .ok_or(NotAfterError::OutOfRange)?;
    inspect_reading
        .checked_add(add)
        .ok_or(NotAfterError::OutOfRange)
}

/// The step's hard deadline on the continuous clock: issue + timeout + 60 s + 30 s
/// (`None` on overflow).
#[must_use]
pub fn step_hard_deadline(c_issue: Duration, timeout: Duration) -> Option<Duration> {
    c_issue
        .checked_add(timeout)?
        .checked_add(NOT_AFTER_ALLOWANCE)?
        .checked_add(HARD_DEADLINE_MARGIN)
}

/// A step's hard deadline as persisted (D5 §6.3 "Bounds"; B R2-11): the continuous
/// value, the wall-clock deadline and the boot it was taken in.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HardDeadline {
    /// The deadline on the runtime's continuous clock.
    pub continuous: Duration,
    /// The wall-clock deadline.
    pub wall: Timestamp,
    /// The local boot ID the continuous value belongs to.
    pub boot_id: String,
}

/// The local clocks now, for [`hard_deadline_passed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeadlineNow<'a> {
    /// The local boot ID.
    pub boot_id: &'a str,
    /// The continuous clock.
    pub continuous: Duration,
    /// **Safe** wall time (`None` until `time confirm` after a reboot; Q13).
    pub safe_wall: Option<Timestamp>,
}

/// Whether a hard deadline has passed (D5 §6.3): in the same boot, on the continuous
/// clock; after a reboot the continuous value is void, and the deadline passes only
/// once **safe** wall time is past the wall deadline. Without safe time it has not
/// passed.
#[must_use]
pub fn hard_deadline_passed(deadline: &HardDeadline, now: &DeadlineNow<'_>) -> bool {
    if !deadline.boot_id.is_empty() && now.boot_id == deadline.boot_id {
        now.continuous > deadline.continuous
    } else {
        now.safe_wall.is_some_and(|wall| wall > deadline.wall)
    }
}

/// Whether `inspect` clears the `late_write` residual (D5 §6.7): its remote clock
/// reading is past the residual's not-after, the registry is readable and no line
/// contains `marker`, and no lock with the residual's token (nor an unreadable lock
/// record, which could be it) is present.
#[must_use]
pub fn late_write_cleared(inspect: &Inspection, residual: &LateWrite, marker: &str) -> bool {
    if inspect.remote_now <= residual.not_after_remote {
        return false;
    }
    let lock_clear = match &inspect.lock {
        LockReading::None => true,
        LockReading::Held(h) => h.token != residual.step_token,
        LockReading::HeldForeign => false,
    };
    let readable = matches!(inspect.file, FileKind::Regular | FileKind::Absent);
    let absent = inspect
        .preimage()
        .is_some_and(|c| marker_lines(c, marker) == 0)
        && inspect.marker_lines == 0;
    lock_clear && readable && absent
}

/// ⟨M09 T03A-01⟩ [`late_write_cleared`] for the residual's expected `line`: also no
/// unmarked copy of the line (its exact options and CA key with the marker cut or
/// missing, `crate::post_image::is_unmarked_copy`) is left. A late write that was cut
/// short is trust of ours without the marker, never absence. `false` when `line` carries
/// no valid marker or the reading has no content.
#[must_use]
pub fn late_write_cleared_for_line(inspect: &Inspection, residual: &LateWrite, line: &str) -> bool {
    let Some(marker) = marker_of(line) else {
        return false;
    };
    late_write_cleared(inspect, residual, marker)
        && inspect
            .preimage()
            .is_some_and(|c| unmarked_copies_after(c, line, None) == 0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn not_after_and_hard_deadline() {
        let t = 1_700_000_000;
        let na = not_after_remote(
            t,
            Duration::from_millis(1_000),
            Duration::from_millis(3_999),
            Duration::from_secs(120),
        )
        .unwrap();
        assert_eq!(na, t + 2 + 120 + 60);
        assert_eq!(
            not_after_remote(
                t,
                Duration::from_secs(5),
                Duration::from_secs(1),
                Duration::ZERO
            ),
            Err(NotAfterError::ReadingAfterIssue)
        );
        assert_eq!(
            not_after_remote(
                t,
                Duration::ZERO,
                INSPECT_MAX_AGE + Duration::from_secs(1),
                Duration::ZERO
            ),
            Err(NotAfterError::StaleReading)
        );
        assert_eq!(
            step_hard_deadline(Duration::from_secs(10), Duration::from_secs(120)),
            Some(Duration::from_secs(220))
        );
    }

    const CA: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOv0";
    const MARKER: &str = "heimdall:enr_00112233445566778899aabbccddeeff";
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    /// An `inspect` reading of `content` (no lock, past every not-after).
    fn reading(content: &[u8]) -> Observation {
        let hex = crate::hm1::encode_hex;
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
            marker_lines(content, MARKER),
            hex(content),
        );
        let rec = crate::hm1::parse(raw.as_bytes()).unwrap();
        Observation::Inspected(Box::new(Inspection::from_record(&rec, MARKER).unwrap()))
    }

    fn classify(
        content: &[u8],
        purpose: ReconcilePurpose,
        line: &str,
        pre: Option<&ImageDigest>,
    ) -> ReconcileClass {
        classify_reconcile_after_append(
            &reading(content),
            &ReconcileExpected {
                purpose,
                line,
                step_token: TOKEN,
                not_after_remote: Some(100),
                approval_valid: true,
                attended: true,
                route_unchanged: true,
                after_manual_recovery: false,
            },
            FenceView {
                lock: LockView::Ours(OurLock::Gone),
                attempts: 0,
            },
            pre,
        )
    }

    /// ⟨M09 T03A-01⟩ The `late_write` residual's absence check: a late write that kept
    /// the line's options and CA key but lost its marker is not absence, so it does not
    /// clear the residual; with no copy left it clears as before.
    #[test]
    fn an_unmarked_copy_does_not_clear_the_late_write_residual() {
        let line = crate::line::expected_line(CA, "hm:dst_1:deploy", MARKER).unwrap();
        let auth = crate::post_image::authorization_part(&line).unwrap();
        let residual = LateWrite {
            step_token: TOKEN.into(),
            not_after_remote: 100,
        };
        let inspection = |content: &[u8]| match reading(content) {
            Observation::Inspected(i) => *i,
            _ => unreachable!(),
        };
        let clean = inspection(b"# owner\n");
        assert!(late_write_cleared_for_line(&clean, &residual, &line));
        for short in [format!("{auth} heimdall:enr_00"), auth.to_owned()] {
            let i = inspection(format!("# owner\n{short}\n").as_bytes());
            assert!(
                late_write_cleared(&i, &residual, MARKER),
                "marker-only reads it absent"
            );
            assert!(
                !late_write_cleared_for_line(&i, &residual, &line),
                "{short:?}"
            );
        }
        assert!(!late_write_cleared_for_line(&clean, &residual, "no marker"));
    }

    /// ⟨M09 T03A-01⟩ A short append write that keeps the line's options and CA key but
    /// cuts or loses the marker comment leaves CA trust sshd accepts. An append's reconcile
    /// holds it (`Damaged`, targeted repair) instead of reading "no marker line" as absent
    /// (which redispatched the append). A copy the append's preimage already held is the
    /// owner's: the reconcile given that preimage leaves it out (redispatch, the owner's
    /// line kept); without that evidence every copy counts. ⟨W-RC1, ruling 17⟩ A removal's
    /// or rollback's reconcile is decided by the marked line alone (absent: removed;
    /// present: redispatch), and its post-image keeps and names every unmarked copy.
    #[test]
    fn an_unmarked_copy_of_the_line_is_damaged_never_absent() {
        use crate::post_image::{PostImageError, post_image_without};
        let line = crate::line::expected_line(CA, "hm:dst_1:deploy", MARKER).unwrap();
        let auth = format!("cert-authority,principals=\"hm:dst_1:deploy\" {CA}");
        let pre = "# owner\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwn user@laptop\n";
        let pre_digest = ImageDigest::of(pre.as_bytes());
        for short in [
            format!("{auth} heimdall:enr_0011"), // cut inside the marker
            format!("{auth} "),                  // cut before the marker
            auth.clone(),                        // cut at the end of the key
        ] {
            let after_write = format!("{pre}{short}");
            assert_eq!(
                classify(
                    after_write.as_bytes(),
                    ReconcilePurpose::Append,
                    &line,
                    None
                ),
                ReconcileClass::Damaged,
                "{short:?}"
            );
            // ⟨W-RC1, ruling 17⟩ A removal's or rollback's reconcile (its step issued on a
            // reading with our marked line): the marker absent is removed, never damage;
            // the copy is the caller's to name.
            for purpose in [ReconcilePurpose::Removal, ReconcilePurpose::Rollback] {
                assert_eq!(
                    classify(after_write.as_bytes(), purpose, &line, None),
                    ReconcileClass::Applied,
                    "{purpose:?} {short:?}"
                );
            }
            // The append's own preimage does not hold it: still ours, still damaged.
            assert_eq!(
                classify(
                    after_write.as_bytes(),
                    ReconcilePurpose::Append,
                    &line,
                    Some(&pre_digest)
                ),
                ReconcileClass::Damaged,
                "{short:?}"
            );
            // A retry that wrote the full line after it: the strict post-image selects the
            // unmarked copy and refuses. ⟨W-RC1, ruling 17⟩ A removal's or rollback's
            // reconcile reads our marked line still there: redispatch (the removal takes
            // out only that line and names the copy).
            let after_retry = format!("{after_write}\n{line}\n");
            assert!(
                matches!(
                    post_image_without(after_retry.as_bytes(), &line),
                    Err(PostImageError::UnmarkedCopy { line_numbers }) if line_numbers == [3]
                ),
                "{short:?}"
            );
            for purpose in [ReconcilePurpose::Removal, ReconcilePurpose::Rollback] {
                assert_eq!(
                    classify(after_retry.as_bytes(), purpose, &line, None),
                    ReconcileClass::Redispatch,
                    "{purpose:?} {short:?}"
                );
            }
        }
        // A copy with another comment, or after leading blanks, is a copy too.
        let renamed = format!("{pre}  {auth} someone-else\n");
        assert_eq!(
            classify(renamed.as_bytes(), ReconcilePurpose::Append, &line, None),
            ReconcileClass::Damaged
        );
        // Not a copy: other options, another principal, or a key that is cut short.
        for other in [
            format!("cert-authority {CA}\n"),
            format!("cert-authority,principals=\"hm:dst_1:other\" {CA}\n"),
            format!("{}\n", &auth[..auth.len() - 2]),
            format!("{auth}x\n"),
        ] {
            assert_eq!(
                classify(
                    format!("{pre}{other}").as_bytes(),
                    ReconcilePurpose::Append,
                    &line,
                    None
                ),
                ReconcileClass::Redispatch,
                "{other:?}"
            );
        }
        // The owner's own identical line, in the preimage before Heimdall's append: it
        // stays theirs. Given the preimage, the reconcile redispatches (the line written
        // after it carries the marker). ⟨W-RC1, ruling 17⟩ A removal's reconcile counts no
        // unmarked copy, with or without that evidence.
        let owners = format!("{pre}{auth}\n");
        let owners_digest = ImageDigest::of(owners.as_bytes());
        assert_eq!(
            classify(
                owners.as_bytes(),
                ReconcilePurpose::Append,
                &line,
                Some(&owners_digest)
            ),
            ReconcileClass::Redispatch
        );
        // Without the newline the append writes first, the boundary still holds.
        let unterminated = format!("{pre}{auth}");
        assert_eq!(
            classify(
                format!("{unterminated}\n{line}\n").as_bytes(),
                ReconcilePurpose::Append,
                &line,
                Some(&ImageDigest::of(unterminated.as_bytes()))
            ),
            ReconcileClass::Applied
        );
        assert_eq!(
            classify(owners.as_bytes(), ReconcilePurpose::Append, &line, None),
            ReconcileClass::Damaged,
            "without the preimage evidence, every copy counts"
        );
        for pre in [None, Some(&owners_digest)] {
            assert_eq!(
                classify(owners.as_bytes(), ReconcilePurpose::Removal, &line, pre),
                ReconcileClass::Applied,
                "the marked line gone is removed; the owner's line is not damage"
            );
            assert_eq!(
                classify(
                    format!("{owners}{line}\n").as_bytes(),
                    ReconcilePurpose::Removal,
                    &line,
                    pre
                ),
                ReconcileClass::Redispatch
            );
        }
        let changed = ImageDigest::of(b"# another preimage\n");
        assert_eq!(
            classify(
                owners.as_bytes(),
                ReconcilePurpose::Append,
                &line,
                Some(&changed)
            ),
            ReconcileClass::Damaged,
            "a preimage that is not a prefix proves nothing"
        );
        assert!(matches!(
            post_image_without(format!("{owners}{line}\n").as_bytes(), &line),
            Err(PostImageError::UnmarkedCopy { .. })
        ));
        // ⟨W-RC1, ruling 17⟩ The removal's post-image takes out only the marked line and
        // keeps the owner's, which it names by line number.
        let removed = crate::post_image::post_image_without_marked(
            format!("{owners}{line}\n").as_bytes(),
            &line,
        )
        .unwrap();
        assert_eq!(removed, owners.as_bytes());
        assert_eq!(crate::post_image::unmarked_copy_lines(&removed, &line), [3]);
    }
}
