//! `heimdall uninstall [--keep-remote-enrollments] [--purge-state [--bundle <file>]]`
//! (m02-plan U9; ADR-0007 §5.5; Q6 as qualified by §12.2 item 11).
//!
//! **⟨M03⟩ Remote enrollments and the K_ca store items** (m03-plan U0b row 18, U12;
//! ADR-0008 D4 item 6). Before anything else, uninstall reads the state database
//! read-only ([`Inventory`]): the enrollments that are not final, every enrollment's last
//! change, and each registered CA's store item.
//! * **Every uninstall lists the enrollments that are not final**, each with its marker,
//!   destination and state, and offers `heimdall enroll remove <enrollment>` first. A
//!   plain `uninstall` then needs an acknowledgement to leave them enrolled (ADR-0008
//!   §17.25 item 11, [`confirm_plain`]): a typed `yes`, or `--keep-remote-enrollments`
//!   (the explicit acknowledgement for a scripted uninstall; the state is kept). Without
//!   either, on no terminal or with `--non-interactive`, it ends with exit 3 and nothing
//!   was changed.
//! * **`--purge-state`** is refused while any remain (`CONFIG_CONFLICT`, exit 6,
//!   [`enrollment_refusal`]), unless `--keep-remote-enrollments` comes with a **fresh**
//!   recovery bundle (`--bundle <file>`, §17.25 item 8, [`check_bundle`]): an unredacted
//!   `heimdall-recovery-bundle/1` created no earlier than the last enrollment or CA
//!   change, listing every CA and every remaining enrollment in its current state,
//!   **and** whose SHA-256 equals a digest this installation recorded when its CLI
//!   confirmed writing a bundle (`Txn::bundle_digest_recorded_at`, read-only); its path
//!   is shown in the result, never recorded. A hand-made, foreign, stale or partial file
//!   is refused `bundle_required` (`CAPABILITY_UNAVAILABLE`, exit 4); a redacted one is
//!   `bundle_redacted` (exit 4).
//! * **The K_ca store item's fate is stated** on every outcome
//!   (`heimdall_issuer::retire::uninstall_store_plan`): kept while any enrollment under
//!   its CA is not final, naming the item and the reason; otherwise deletion is offered
//!   (the retirement steps run to `retired`, behind the `RetireIssuer` typed
//!   confirmation), with the reminder to destroy the offline backup. ⟨§17.25 item 9⟩
//!   Uninstall runs the one retire entry (`issuer_cmd::retire_to_retired`) inline, before
//!   the runtime stops ([`retire_offered`]); without a terminal or under
//!   `--non-interactive` it is not run and `heimdall issuer retire <fingerprint>` is
//!   offered. An item whose locator was never recorded is kept, as Heimdall cannot
//!   delete it by exact identity.
//!
//! 1. With no state store there is nothing to roll back: nothing is started, and what
//!    remains is reported.
//! 2. Otherwise the rollback of every item (`setup rollback`'s flow: preview, show,
//!    confirmation contract when it needs a decision, the plan digest). Uninstall is a
//!    setup operation, so a held operation refuses it (`setup_in_progress`, naming the
//!    held operation and both repair commands) and nothing else happens.
//! 3. Empty `.hm-quarantine` directories are removed with `rmdir`; non-empty ones stay,
//!    listed with their entries (`kind: quarantine`).
//! 4. The runtime stops gracefully (`Request::Shutdown`), which removes its endpoints and
//!    `instance.json`.
//! 5. What remains is listed: the state store (kept by default), snapshots under
//!    `<state>/backups`, `*.hm-conflict-*` files, non-empty quarantine directories, and
//!    an include block still present (manual mode).
//!
//! **Incomplete rollback** (a conflict, a block still present, a conflict file, a
//! non-empty quarantine): `CONFIG_CONFLICT`, effect `partial`, everything kept and
//! listed, including the recovery records. **`--purge-state`** refuses with
//! `CONFIG_CONFLICT` (exit 6) while the rollback is incomplete or any projection
//! resource is not confirmed absent; only then does it delete the state store and the
//! snapshots. It never reports an unresolved cleanup as success.
//!
//! **⟨ADR-0008 §17.31 item 1 (W5-C01)⟩ The deletion is excluded from every writer.** A
//! purge runs only after the runtime's stop is **confirmed**; a refused or failed
//! shutdown, or one whose connection is lost, refuses it (`SERVICE_UNAVAILABLE`, exit 5,
//! retryable, no reason; effect `partial`), deleting nothing. After the stop and before
//! its final inventory and bundle read, the CLI takes the runtime's own exclusive
//! instance lock (`<state>/service.lock`, which runtime start-up takes before it opens
//! the state database) and holds it through the deletion ([`purge_locked`]); a
//! replacement runtime holding it refuses the purge the same way. The lock file is kept
//! and released last.
//!
//! **Purging needs its own attended confirmation** (ADR-0007 §12.31 item 1, Q6). Before
//! anything is started or changed, `--purge-state` shows what it will discard (the state
//! database with its counts of operations, grants, decisions, catalog records, events and
//! idempotency records, the backups, and the conflict and quarantine copies it leaves
//! alone) and asks for a typed `y`/`yes`. A non-TTY stdin, `--non-interactive` (which
//! never stands in for the typed answer, unlike `doctor --allow-config-commands`), end of
//! input, an interruption, the prompt timeout and any other answer end the command at
//! once with exit 3 `INTERACTION_REQUIRED` (raised by this client, so with no
//! `decision_ref`): nothing was changed and everything is kept.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use heimdall_contract::Timestamp;
use heimdall_contract::enrollment::{EnrollmentView, TargetSummary};
use heimdall_contract::envelope::{EffectStatus, Envelope, reason};
use heimdall_contract::ids::CaFingerprint;
use heimdall_contract::issuer::{CaState, RECOVERY_BUNDLE_SCHEMA, RecoveryBundle, StoreKind};
use heimdall_contract::request::{InspectSubject, Request, ShutdownRequest, UninstallFenceRequest};
use heimdall_contract::setup::{
    RemainingArtifact, RemainingArtifactKind, RemainingArtifactSensitivity,
};
use heimdall_contract::{Code, ExitCode};
use heimdall_domain::enrollment::{EnrollmentRecord, ForeignRemovalRecord};
use heimdall_issuer::retire::{KeepReason, StoreFate, uninstall_store_plan};
use heimdall_issuer::store::{SecretStoreKind, StoreItemRef};
use heimdall_store::ext::TableCounts;
use heimdall_store::{NoFaults, OpenEnrollmentOperation, Store, StoreError};

use crate::cli::{Prompter, TerminalPrompt, UninstallArgs};
use crate::client::Ctx;
use crate::output;
use crate::prompt::Answer;
use crate::setup_cmd::{
    Outcome, block, entries, inspect, non_interactive_reason, request_id, rollback_intent, shown,
};

/// How long uninstall waits for the cleaner to confirm the projection resources absent.
const CLEANUP_WAIT: Duration = Duration::from_secs(15);

/// How long uninstall waits for the runtime to remove its advertisement.
const STOP_WAIT: Duration = Duration::from_secs(20);

/// Handle `uninstall` (module docs).
pub(crate) fn run(ctx: &Ctx, args: UninstallArgs) -> ExitCode {
    block(ctx, uninstall(ctx, &args, &mut TerminalPrompt))
}

/// The largest recovery bundle read (bytes): anything larger is not a bundle.
const BUNDLE_MAX: u64 = 16 * 1024 * 1024;

/// The command offered for each enrollment that is not final.
const ENROLL_REMOVE: &str = "heimdall enroll remove <enrollment>";

/// One K_ca store item and its fate (D4 item 6).
#[derive(Debug, Clone, PartialEq, Eq)]
struct StoreItem {
    /// The CA.
    ca: CaFingerprint,
    /// Its state.
    state: CaState,
    /// The platform store.
    store_kind: StoreKind,
    /// The exact locator this installation recorded, if any.
    locator: Option<String>,
    /// When the offline backup was made.
    backup_created_at: Timestamp,
    /// What uninstall does with it.
    fate: Fate,
    /// ⟨§17.25 item 9⟩ How the inline retirement of an offered item went, once tried.
    retire: Option<RetireRun>,
}

/// The inline retirement of a store item whose deletion is offered (ADR-0008 §17.25
/// item 9), when it did not reach `retired`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RetireRun {
    /// Not run (no terminal, or `--non-interactive`): why.
    NotRun(String),
    /// Run, and stopped before `retired` (declined, refused, or the issuer did not
    /// confirm in time): its code, reason and message.
    Stopped {
        /// The envelope code.
        code: Code,
        /// The error reason, if any.
        reason: Option<String>,
        /// The message.
        message: String,
    },
}

/// What uninstall does with a K_ca store item.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fate {
    /// Kept: enrollments under the CA are not final (their markers).
    KeptLive(Vec<String>),
    /// Kept: no locator was recorded, so it cannot be deleted by exact identity.
    KeptUnrecorded,
    /// Deletion offered: run inline before the runtime stops, behind the retirement's
    /// own typed confirmation; until it ran, `heimdall issuer retire`, with the backup
    /// reminder.
    DeletionOffered,
    /// Deleted: the inline retirement ran to `retired` (the item was deleted by its
    /// exact locator).
    Retired,
}

/// What uninstall reads from the state database before anything else, read-only:
/// ⟨ADR-0008 §17.27 item 1⟩ every outstanding remote obligation
/// (`Txn::outstanding_obligations`), the CAs and their store items.
#[derive(Debug, Default, Clone)]
struct Inventory {
    /// The outstanding enrollments, oldest first: every one that is not final, and
    /// every one in any state whose `late_write` residual is unresolved (W5-R02).
    open: Vec<EnrollmentRecord>,
    /// ⟨W5-R01⟩ The foreign removals that are not final (an abandoned system-form
    /// one, still `pending_until_line_removed`, included), oldest first.
    foreign: Vec<ForeignRemovalRecord>,
    /// The enrollment operations open or `outcome_unknown` (an enrollment in flight
    /// is itself an obligation, §17.27 item 2), oldest first.
    operations: Vec<OpenEnrollmentOperation>,
    /// ⟨ADR-0008 §17.28 item 1⟩ The enrollment operations with a dispatched step
    /// without its result, or an uncertain mutation (remote effect unknown), oldest
    /// first (`heimdall_app::operations::unresolved_remote_steps`).
    unresolved_steps: Vec<heimdall_contract::ids::OperationId>,
    /// The last enrollment or CA change: any enrollment record's `updated_at` (final
    /// ones included), any foreign removal's creation, and any CA's registration,
    /// backup and retirement times.
    last_change: Option<Timestamp>,
    /// Every registered CA (retired ones included) and its state, which a fresh bundle
    /// lists as it is now (a CA's state changes carry no time of their own).
    cas: Vec<(CaFingerprint, CaState)>,
    /// Each registered CA's store item that may still exist.
    items: Vec<StoreItem>,
    /// ⟨ADR-0008 §17.32 item 1 (W5-D01)⟩ Every recovery-relevant record, as read in the
    /// same transaction ([`RecoverySnapshot`]): the confirmation's read and the purge's
    /// final read under the lock both produce it.
    snapshot: RecoverySnapshot,
    /// ⟨ADR-0008 §17.32 item 7⟩ The access-grant revocations whose remote part is still
    /// pending (`Txn::remote_revocations`): unfinished security actions on a remote
    /// system, which a purge would lose with no retry.
    remote_revocations: Vec<heimdall_domain::revocation::PendingRemoteRevocation>,
    /// ⟨M06 W3; ADR-0006 §18.7 item 18⟩ A remote runner's owner-only downgrade, when its
    /// row stands: the cause token and when it was recorded (no time for a row that cannot
    /// be read). The row itself is in the snapshot (`META_RECOVERY`) and compared; this is
    /// its listing.
    runner_downgrade: Option<(String, Option<Timestamp>)>,
    /// ⟨M08 U2b-4; ADR-0014 §3.4⟩ Paired remote runner environments recorded on a controller
    /// (`remote_environment_pins`), with their label if recorded.
    remote_environments: Vec<(heimdall_contract::ids::EnvironmentId, Option<String>)>,
    /// ⟨M08 U2b-4; ADR-0014 §3.4⟩ Non-revoked paired remote clients recorded on a runner
    /// (`remote_clients`).
    remote_clients: Vec<(
        heimdall_contract::ids::ClientId,
        heimdall_contract::remote::Role,
        heimdall_store::ext_m06::ClientState,
    )>,
    /// ⟨M08 W4-RF4; ruling on W4B-4⟩ On a remote runner, its own environment ID: the one a
    /// controller revokes one of its clients under. `None` off a runner.
    runner_environment: Option<heimdall_contract::ids::EnvironmentId>,
    /// ⟨ruling on W4B-4⟩ Every client a runner records, revoked ones included: whose
    /// management lines [`LeftLines`] names.
    runner_client_ids: Vec<heimdall_contract::ids::ClientId>,
    /// ⟨ruling on W4B-4⟩ The management lines left in the account's `authorized_keys`,
    /// when this inventory was read for the listing ([`Inventory::read_listed`]); never
    /// compared.
    left_lines: Option<LeftLines>,
}

/// ⟨M08 W4-RF4; ruling on W4B-4⟩ The management lines a remote runner leaves in the file its
/// runtime writes them to, the account's `~/.ssh/authorized_keys` (ADR-0012 §3.5): each line
/// marked `heimdall-mgmt:<client>` for a client the state records. Uninstall names them (the
/// file, each line's number and its key's fingerprint, never the key) and never edits the
/// file; removing them is post-1.0.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LeftLines {
    /// The file, for display.
    file: String,
    /// Each line's number (from 1), its client and its key's fingerprint. `None`: the file
    /// could not be read (it is read as the runtime reads it: bounded, a regular file only,
    /// never through a link).
    lines: Option<
        Vec<(
            usize,
            heimdall_contract::ids::ClientId,
            heimdall_contract::ids::KeyFingerprint,
        )>,
    >,
}

impl LeftLines {
    /// Read the account's `authorized_keys` (the debug test home's under
    /// `HEIMDALL_TEST_SSH_HOME`) for the lines marked for `clients`. Read-only.
    fn read(clients: &[heimdall_contract::ids::ClientId]) -> Self {
        use heimdall_remote::line::{ManagementLines as _, parse_key_line};
        let user_dir = crate::testcfg::launch_hooks(&|n| std::env::var_os(n))
            .ok()
            .and_then(|hooks| match hooks.ssh_home {
                Some(h) => Some(
                    heimdall_localenv::paths::SshPaths::with_test_override(
                        h.clone(),
                        h.join("etc-ssh"),
                    )
                    .user_dir,
                ),
                None => heimdall_localenv::paths::SshPaths::resolve()
                    .ok()
                    .map(|p| p.user_dir),
            });
        let Some(file) = user_dir.map(|d| d.join("authorized_keys")) else {
            return Self {
                file: "~/.ssh/authorized_keys".to_owned(),
                lines: None,
            };
        };
        let lines = heimdall_runtime::paired_lines::AuthorizedKeysFiles::new(vec![file.clone()])
            .and_then(|files| files.read_all().ok())
            .map(|read| {
                read.iter()
                    .flat_map(|f| f.text.lines())
                    .enumerate()
                    .filter_map(|(i, raw)| {
                        let line = parse_key_line(raw)?;
                        let client = clients.iter().find(|c| line.is_marked_for(c))?;
                        Some((i + 1, client.clone(), line.fingerprint()))
                    })
                    .collect()
            });
        Self {
            file: shown(&file, &home()),
            lines,
        }
    }

    /// Whether there is anything to name: a line, or a file that could not be read.
    fn any(&self) -> bool {
        self.lines.as_ref().is_none_or(|l| !l.is_empty())
    }

    fn json(&self) -> serde_json::Value {
        let lines = self.lines.as_ref().map(|lines| {
            lines
                .iter()
                .map(|(n, client, fingerprint)| {
                    serde_json::json!({
                        "line": n,
                        "client_id": client.as_str(),
                        "key_fingerprint": fingerprint.as_str(),
                    })
                })
                .collect::<Vec<_>>()
        });
        serde_json::json!({
            "path_display": self.file,
            "lines": lines,
            "note": LEFT_LINES_NOTE,
        })
    }

    fn text(&self) -> String {
        match &self.lines {
            Some(lines) => {
                let mut out = format!(
                    "    Management lines left in {} ({LEFT_LINES_NOTE}):\n",
                    self.file
                );
                for (n, client, fingerprint) in lines {
                    out.push_str(&format!(
                        "        line {n}: client {} (key {})\n",
                        client.as_str(),
                        fingerprint.as_str()
                    ));
                }
                out
            }
            None => format!(
                "    Management lines may be left in {}, which could not be read ({LEFT_LINES_NOTE}).\n",
                self.file
            ),
        }
    }
}

/// What the owner does about [`LeftLines`].
const LEFT_LINES_NOTE: &str = "uninstall never edits this file; a line's key can still log in here to run its forced command until you remove the line by hand (each ends `heimdall-mgmt:<client>`)";

/// ⟨ADR-0008 §17.32 item 1 (W5-D01; audit A2, A4, A5)⟩ Every recovery-relevant record of
/// the state database, as [`heimdall_store::ext_m03::TABLE_RECOVERY`] classifies its
/// tables:
/// * every row and column of each `Rows` table (`issuers`: every CA with its state,
///   store locator and displaced items, the `orphan_store_items`; `enrollments`: every
///   enrollment in every state, with its residual (`late_write` and its token), origin
///   and hold; `foreign_removals`: every one in every state; `pair_preferences`: each
///   pair's issuing set), so a column a later migration adds is compared too;
/// * the `Part`s: each open or unresolved enrollment operation whole, with a digest of
///   its journal (its stage receipts) and its outstanding step token, and their
///   unresolved remote steps (`operations`, kinds by [`OPERATION_RECOVERY`]); the
///   pending decisions of the kinds [`DECISION_RECOVERY`] includes, whole
///   (`decisions`); the `meta` keys `META_RECOVERY` includes; and the projection
///   resources not confirmed absent (`resources`).
///
/// The purge deletes only when its final snapshot, read under the instance lock, is the
/// confirmed one but for this uninstall's own changes ([`Inventory::unchanged_but_for`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct RecoverySnapshot {
    /// The `meta` rows `META_RECOVERY` includes (the installation's environment).
    meta: Vec<(String, String)>,
    /// Each `Rows` table's rows ([`heimdall_store::Txn::recovery_rows`]).
    rows: Vec<(&'static str, Vec<heimdall_store::ext_m03::RecoveryRow>)>,
    /// The open or unresolved enrollment operations, each whole with its journal.
    operations: Vec<OperationSnapshot>,
    /// Their unresolved remote steps.
    unresolved_steps: Vec<heimdall_contract::ids::OperationId>,
    /// The pending decisions of an included kind, each whole (its JSON), by ID.
    decisions: Vec<String>,
    /// The projection resources not confirmed absent (desired and observed), by ID.
    projections_not_absent: Vec<String>,
}

/// ⟨audit A5⟩ One open or unresolved enrollment operation in the snapshot.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct OperationSnapshot {
    /// The operation record, whole (its JSON).
    record: String,
    /// The SHA-256 of its stage receipts in order (its journal), as JSON.
    journal_sha256: String,
    /// The token of the step its current journal has outstanding, if any.
    outstanding_token: Option<String>,
}

/// The stage of the enrollment journal's receipts (`heimdall_app`'s `JOURNAL_STAGE`);
/// the digest covers every receipt whatever its stage, this only names the token.
const JOURNAL_STAGE: &str = "enroll.journal";

impl RecoverySnapshot {
    /// Read it in the caller's transaction (read-only).
    fn read(
        tx: &mut heimdall_store::Txn<'_>,
        operations: &[OpenEnrollmentOperation],
        unresolved_steps: &[heimdall_contract::ids::OperationId],
    ) -> heimdall_store::Result<RecoverySnapshot> {
        use heimdall_domain::operation::EffectReceipt;
        use heimdall_domain::resource::ResourceState;
        use heimdall_store::ext_m03::{RecoveryClass, TABLE_RECOVERY};
        let mut rows = Vec::new();
        for (name, class) in TABLE_RECOVERY {
            if *class == RecoveryClass::Rows {
                rows.push((*name, tx.recovery_rows(name)?));
            }
        }
        let mut ops = Vec::new();
        for o in operations.iter().filter(|o| operation_in_snapshot(o.kind)) {
            let record = tx.operation(&o.id)?;
            let receipts = tx.stage_receipts(&o.id)?;
            let outstanding_token = receipts
                .iter()
                .rev()
                .find_map(|r| match &r.effect {
                    EffectReceipt::Confirmed { credential_ref, .. } if r.stage == JOURNAL_STAGE => {
                        serde_json::from_str::<heimdall_app::enrollment::Journal>(credential_ref)
                            .ok()
                    }
                    _ => None,
                })
                .and_then(|j| j.outstanding.map(|s| s.token));
            ops.push(OperationSnapshot {
                record: serde_json::to_string(&record).unwrap_or_default(),
                journal_sha256: heimdall_issuer::backup::sha256_hex(
                    serde_json::to_string(&receipts)
                        .unwrap_or_default()
                        .as_bytes(),
                ),
                outstanding_token,
            });
        }
        let mut decisions: Vec<(String, String)> = tx
            .pending_decisions()?
            .into_iter()
            .filter(|d| decision_in_snapshot(&d.kind))
            .map(|d| {
                (
                    d.id.as_str().to_owned(),
                    serde_json::to_string(&d).unwrap_or_default(),
                )
            })
            .collect();
        decisions.sort();
        let projections_not_absent = match tx.self_environment()? {
            Some(env) => tx
                .projection_resources(&env)?
                .into_iter()
                .filter(|r| {
                    !(r.desired == ResourceState::Absent && r.observed == ResourceState::Absent)
                })
                .map(|r| r.id.as_str().to_owned())
                .collect(),
            None => Vec::new(),
        };
        Ok(RecoverySnapshot {
            meta: tx.recovery_meta()?,
            rows,
            operations: ops,
            unresolved_steps: unresolved_steps.to_vec(),
            decisions: decisions.into_iter().map(|(_, d)| d).collect(),
            projections_not_absent,
        })
    }

    /// The snapshot without the projection resources (they move with the rollback and
    /// the cleaner; the purge requires them absent under the lock instead).
    fn records(&self) -> RecoverySnapshot {
        RecoverySnapshot {
            projections_not_absent: Vec::new(),
            ..self.clone()
        }
    }

    /// ⟨ADR-0008 §17.41⟩ This snapshot with every `remote_revocation:` row reduced by
    /// [`without_round_bookkeeping`] (a row that does not parse is kept as it is).
    fn without_round_bookkeeping(mut self) -> RecoverySnapshot {
        for (key, value) in &mut self.meta {
            if key.starts_with(REMOTE_REVOCATION_PREFIX)
                && let Some(reduced) = without_round_bookkeeping(value)
            {
                *value = reduced;
            }
        }
        self
    }
}

/// The `meta` key prefix of a pending remote revocation ([`remote_revocation_key`]).
const REMOTE_REVOCATION_PREFIX: &str = "remote_revocation:";

/// ⟨ADR-0008 §17.41⟩ A stored `PendingRemoteRevocation` without the fields a supervisor
/// retry round writes: the record's `attempts`, `last_attempt_at`, `claimed_at`,
/// `claim_seq` and `stopped`, and each obligation's `attempts`, `stopped` and `reason`.
/// The root, grants, each obligation's grant, adapter and kind, its effect round and
/// sequence, the re-arm history and the cap are kept. `None` when `stored` is not such
/// a record (the caller then compares it as it is).
fn without_round_bookkeeping(stored: &str) -> Option<String> {
    let mut r: heimdall_domain::revocation::PendingRemoteRevocation =
        serde_json::from_str(stored).ok()?;
    r.attempts = 0;
    r.last_attempt_at = Timestamp::UNIX_EPOCH;
    r.claimed_at = None;
    r.claim_seq = None;
    r.stopped = false;
    for o in &mut r.obligations {
        o.attempts = None;
        o.stopped = false;
        o.reason = None;
    }
    serde_json::to_string(&r).ok()
}

/// ⟨audit A2, A4⟩ How the recovery snapshot treats a **pending** decision, by kind
/// ([`decision_kind_name`]): `None` when it is in the snapshot, whole, otherwise why
/// not. A settled decision is in none: what its approval did is in the records it
/// wrote (the CAs, enrollments and operations compared). **A new `DecisionKind` is
/// classified here**: [`decision_kind_name`] matches without a wildcard (a new kind
/// does not compile until it is named), and `decision_kinds_are_classified_for_the_snapshot`
/// fails on a named kind that is not listed.
const DECISION_RECOVERY: &[(&str, Option<&str>)] = &[
    // Its `store_locator` (and a restore's `expected_store_locator`) can be the only
    // record of a K_ca store item already written.
    ("register_issuer", None),
    (
        "retire_issuer",
        Some("its approval's effect is the CA's state and store item, compared in `issuers`"),
    ),
    (
        "enroll_account",
        Some(
            "it waits on an open enrollment operation, compared with its journal; its approval's effect is in the enrollment records",
        ),
    ),
    (
        "enroll_system_form",
        Some(
            "it waits on an open enrollment operation, compared with its journal; its approval's effect is in the enrollment records",
        ),
    ),
    (
        "remove_enrollment",
        Some(
            "it waits on an open enrollment operation, compared with its journal; its approval's effect is in the enrollment and foreign-removal records",
        ),
    ),
    (
        "approve_target_change",
        Some(
            "its held enrollment is compared whole; its approval's effect is in the enrollment record",
        ),
    ),
    (
        "approve_authority",
        Some("access-grant authority (ADR-0008 §17.32 item 6: out)"),
    ),
    ("widen_policy", Some("a local standing-policy action")),
    ("confirm_time", Some("the local time")),
    (
        "apply_projection",
        Some(
            "a local projection change; this uninstall's own rollback asks one, and the projection resources are checked absent under the lock",
        ),
    ),
    ("declare_interaction", Some("a local catalog declaration")),
    // ⟨M04⟩ U5: a container environment's approval writes the `managed_environments` row
    // (a `Rows` recovery class), which is compared as rows; its directory is under the
    // runtime directory's `c` tree, which the purge removes with the other runtime trees.
    (
        "add_environment",
        Some("a local environment record, compared in `managed_environments`"),
    ),
    // ⟨M05⟩ Revision 5 (joint wave 0): local trust records; none is created before M05
    // U2, and their approval's effect is in `workspaces` (compared as rows).
    ("trust_workspace", Some("a local workspace trust decision")),
    (
        "reconcile_workspace",
        Some("a local workspace trust decision"),
    ),
    // ⟨M06 W2⟩ A pending runner-local widening record grants nothing; its key and any
    // recorded result are compared in `remote_widening` (rows), and an approved invite's
    // effect in `remote_clients` and `remote_invitations`.
    (
        "remote_widening",
        Some("a pending runner-local request that grants nothing; compared in `remote_widening`"),
    ),
];

/// The name of a decision's kind in [`DECISION_RECOVERY`]. No wildcard: a new kind
/// does not compile until it is named, and then fails the classification test until it
/// is listed.
fn decision_kind_name(kind: &heimdall_domain::decision::DecisionKind) -> &'static str {
    use heimdall_domain::decision::DecisionKind as D;
    match kind {
        D::ApproveAuthority { .. } => "approve_authority",
        D::WidenPolicy { .. } => "widen_policy",
        D::ConfirmTime { .. } => "confirm_time",
        D::ApplyProjection { .. } => "apply_projection",
        D::DeclareInteraction { .. } => "declare_interaction",
        D::RegisterIssuer { .. } => "register_issuer",
        D::AddEnvironment { .. } => "add_environment",
        D::RetireIssuer { .. } => "retire_issuer",
        D::EnrollAccount { .. } => "enroll_account",
        D::EnrollSystemForm { .. } => "enroll_system_form",
        D::RemoveEnrollment { .. } => "remove_enrollment",
        D::ApproveTargetChange { .. } => "approve_target_change",
        D::TrustWorkspace { .. } => "trust_workspace",
        D::ReconcileWorkspace { .. } => "reconcile_workspace",
        D::RemoteWidening(_) => "remote_widening",
    }
}

/// Whether a pending decision of `kind` is in the recovery snapshot
/// ([`DECISION_RECOVERY`]; an unlisted kind is, fail closed).
fn decision_in_snapshot(kind: &heimdall_domain::decision::DecisionKind) -> bool {
    let name = decision_kind_name(kind);
    DECISION_RECOVERY
        .iter()
        .find(|(k, _)| *k == name)
        .is_none_or(|(_, why)| why.is_none())
}

/// ⟨ADR-0008 §17.32 items 1, 6⟩ How the recovery snapshot treats an open operation, by
/// kind: `None` when its open or unresolved operations are in the snapshot, otherwise
/// why not. **A new [`OperationKind`](heimdall_domain::operation::OperationKind) is
/// classified here**: `operation_kinds_are_classified_for_the_snapshot` fails on a kind
/// of `OperationKind::ALL` that is not listed.
const OPERATION_RECOVERY: &[(heimdall_domain::operation::OperationKind, Option<&str>)] = {
    use heimdall_domain::operation::OperationKind as K;
    const GRANT: &str = "access grants: their certificate issuance records are short-lived and create no new remote obligation; the lasting remote trust is the CA enrollment";
    &[
        (K::EnrollmentApply, None),
        (K::EnrollmentVerify, None),
        // A foreign removal runs as `enrollment.remove`, and is covered as its record too.
        (K::EnrollmentRemove, None),
        (K::Ensure, Some(GRANT)),
        (K::Bind, Some(GRANT)),
        (K::Delegate, Some(GRANT)),
        (
            K::Revoke,
            Some("a local grant revocation; no remote obligation"),
        ),
        (K::Cancel, Some("declared, never journaled")),
        (K::Release, Some("declared, never journaled")),
        (
            K::Policy,
            Some("declared, never journaled; standing policies are local"),
        ),
        (K::Probe, Some("reserved, never journaled")),
        (
            K::SetupApply,
            Some("local resources; the projection resources are checked absent under the lock"),
        ),
        (
            K::SetupRollback,
            Some("local resources; this uninstall's own rollback is one"),
        ),
        (
            K::SetupRepair,
            Some("local resources; the projection resources are checked absent under the lock"),
        ),
        (K::Catalog, Some("local catalog records")),
        // Issuer work (registration, retirement, restore) has no operation kind: it has
        // no remote effect, and its store items are covered by the CA, locator and
        // orphan-item entries of `issuers`.
    ]
};

/// Whether `kind`'s open operations are in the recovery snapshot ([`OPERATION_RECOVERY`];
/// an unlisted kind is, fail closed).
fn operation_in_snapshot(kind: heimdall_domain::operation::OperationKind) -> bool {
    OPERATION_RECOVERY
        .iter()
        .find(|(k, _)| *k == kind)
        .is_none_or(|(_, why)| why.is_none())
}

/// ⟨audit A3⟩ A CA as this uninstall's session observed it (`issuer.status`): its
/// state, recorded store locator and displaced store locators (sorted).
#[derive(Debug, Clone, PartialEq, Eq)]
struct CaObserved {
    /// Its state.
    state: CaState,
    /// Its recorded store locator.
    locator: Option<String>,
    /// Its displaced store locators, sorted.
    displaced: Vec<String>,
}

/// ⟨audit A3⟩ A retirement this uninstall ran that changed its CA: the CA as its own
/// session observed it just before and just after the run (under the uninstall fence,
/// so no other connection could retire it or approve its decision meanwhile). Only a
/// run with both observations and a difference between them is recorded; a declined
/// or refused run that changed nothing admits no change at all.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnRetirement {
    /// The CA.
    ca: CaFingerprint,
    /// Before the run.
    before: CaObserved,
    /// After it.
    after: CaObserved,
}

/// What this uninstall itself changed between its confirmation and the purge: its
/// retirement runs as observed, and its one retry of each pending remote revocation as
/// the runtime answered it. The purge's final check admits exactly these.
#[derive(Debug, Clone, Default)]
struct OwnChanges {
    /// The retirement runs that changed their CA.
    retirements: Vec<OwnRetirement>,
    /// The retry's answer per pending remote revocation.
    retries: Vec<RemoteRetry>,
}

/// The `meta` key of a pending remote revocation (`heimdall_store`'s
/// `remote_revocation:` prefix and the root grant).
fn remote_revocation_key(root: &str) -> String {
    format!("{REMOTE_REVOCATION_PREFIX}{root}")
}

/// ⟨ADR-0008 §17.32 item 7; §17.33 item 3 (W5-E01)⟩ The `meta` rows are the confirmed
/// ones but for this uninstall's own retry: for each record it retried (and had
/// confirmed), the row now holds **exactly** the record the retry returned, byte for
/// byte in the store's form (`serde_json::to_string`, the store's `codec::doc`), or is
/// gone when the retry returned none. Anything else in it (a new obligation, another
/// count, stop, kind, effect or claim sequence, re-arm history or cap) is a difference,
/// and so is every change to any other row.
fn meta_unchanged_but_for(
    before: &[(String, String)],
    after: &[(String, String)],
    retries: &[RemoteRetry],
) -> bool {
    // ⟨audit B1⟩ A failed round admits nothing: its row must be the confirmed bytes.
    let retries: Vec<&RemoteRetry> = retries.iter().filter(|r| r.outcome != "failed").collect();
    let retried = |k: &str| {
        retries
            .iter()
            .find(|r| remote_revocation_key(&r.root_grant) == k)
    };
    let others = |rows: &[(String, String)]| -> Vec<(String, String)> {
        rows.iter()
            .filter(|(k, _)| retried(k).is_none())
            .cloned()
            .collect()
    };
    if others(before) != others(after) {
        return false;
    }
    retries.iter().all(|r| {
        let key = remote_revocation_key(&r.root_grant);
        let row = |rows: &[(String, String)]| {
            rows.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone())
        };
        if row(before).is_none() {
            return false;
        }
        match (&r.record, row(after)) {
            (None, None) => true,
            (Some(record), Some(stored)) => {
                serde_json::to_string(record).is_ok_and(|canonical| canonical == stored)
            }
            _ => false,
        }
    })
}

/// ⟨§17.32 item 7⟩ The retry's result in the report: `remote_revocation_retries` (each
/// record's outcome and whether it is still pending), or the reason it was not made.
fn with_retries(out: &mut Outcome, retried: &Result<Vec<RemoteRetry>, String>) {
    let (json, human) = match retried {
        Ok(r) if r.is_empty() => return,
        Ok(r) => (
            serde_json::to_value(r).unwrap_or(serde_json::Value::Null),
            r.iter()
                .map(|t| {
                    format!(
                        "    grant {}: {} ({} -> {} round(s)){}\n",
                        t.root_grant,
                        t.outcome,
                        t.attempts_before,
                        t.attempts_after,
                        if t.pending {
                            ", still pending"
                        } else {
                            ", done"
                        }
                    )
                })
                .collect::<String>(),
        ),
        Err(why) => (
            serde_json::json!({ "attempted": false, "message": why }),
            format!("    not made: {why}\n"),
        ),
    };
    if let serde_json::Value::Object(map) = &mut out.env.data {
        map.insert("remote_revocation_retries".to_owned(), json);
    }
    out.human.push_str(&format!(
        "Remote revocation retries (one attempt each):\n{human}"
    ));
}

/// The CA `ca` in an `issuer.status` answer, if readable.
fn observe_ca(env: &Envelope<serde_json::Value>, ca: &CaFingerprint) -> Option<CaObserved> {
    let st = crate::issuer_cmd::status_of(env)?;
    let row = st.cas.iter().find(|c| c.fingerprint == *ca)?;
    let mut displaced: Vec<String> = crate::issuer_cmd::displaced_of(&st, ca)
        .filter_map(|o| o.locator.clone())
        .collect();
    displaced.sort();
    Some(CaObserved {
        state: row.state,
        locator: row.store_locator.clone(),
        displaced,
    })
}

/// An `issuers` row taken apart: the row without its `state`, `retired_at` and
/// `record_json`'s `state`, `retired_at` and `displaced_store_locators`; the CA as
/// observed (state, recorded locator, sorted displaced locators); and whether
/// `retired_at` is set. `None` when the row is not well formed.
fn ca_parts(
    row: &[(String, String)],
) -> Option<(heimdall_store::ext_m03::RecoveryRow, CaObserved, bool)> {
    let mut state = None;
    let mut retired_at = false;
    let mut locator = None;
    let mut displaced = Vec::new();
    let mut out = Vec::new();
    for (c, v) in row {
        match c.as_str() {
            "state" => {
                state =
                    serde_json::from_value::<CaState>(serde_json::Value::String(v.clone())).ok();
            }
            "retired_at" => retired_at = v != "NULL",
            "record_json" => {
                let mut doc: serde_json::Value = serde_json::from_str(v).ok()?;
                let map = doc.as_object_mut()?;
                map.remove("state");
                map.remove("retired_at");
                if let Some(d) = map.remove("displaced_store_locators") {
                    displaced = serde_json::from_value(d).ok()?;
                }
                locator = map
                    .get("store_locator")
                    .and_then(|l| l.as_str())
                    .map(str::to_owned);
                out.push((c.clone(), doc.to_string()));
            }
            _ => out.push((c.clone(), v.clone())),
        }
    }
    displaced.sort();
    Some((
        out,
        CaObserved {
            state: state?,
            locator,
            displaced,
        },
        retired_at,
    ))
}

/// The CA fingerprint of an `issuers` row.
fn row_ca(row: &[(String, String)]) -> Option<&str> {
    row.iter()
        .find(|(c, _)| c == "ca_fingerprint")
        .map(|(_, v)| v.as_str())
}

/// The view `uninstall_store_plan` reads (it uses the CA, marker and state only).
fn view(r: &EnrollmentRecord) -> EnrollmentView {
    EnrollmentView {
        enrollment_id: r.id.clone(),
        destination_id: r.destination.clone(),
        account: r.account.clone(),
        form: r.form,
        ca_fingerprint: r.ca_fingerprint.clone(),
        marker: r.marker.clone(),
        state: r.state,
        registry: r.registry.clone(),
        verified_at: r.verified_at,
        evidence_fresh_until: None,
        pair_residual_until: None,
        destination_clock: heimdall_contract::managed::DestinationClock::default(),
        residual_status: None,
        approved_target: TargetSummary {
            hostname: r.target.hostname.clone(),
            port: r.target.port,
            user: r.target.user.clone(),
            host_key_fingerprint: r.target.host_key.fingerprint.clone(),
        },
        removal_purpose: r.removal_purpose(),
        live_grants: Vec::new(),
        open_operation_id: None,
        possible_late_write: r.late_write.is_some(),
        hold: None,
    }
}

impl Inventory {
    /// Read the database at `db` read-only (U0b row 18; verify-doc E12). A file older
    /// than the enrollment schema has none; a file that cannot be read says so (the
    /// purge is then refused).
    fn read(db: &Path) -> Result<Inventory, &'static str> {
        read_family_no_write(db, Self::read_opened)
    }

    /// [`Inventory::read`] from a store already opened read-only (the purge's final read
    /// of the quarantined database).
    fn read_opened(opened: Result<Store, StoreError>) -> Result<Inventory, &'static str> {
        let store = match opened {
            Ok(store) => store,
            Err(StoreError::OlderSchema { .. }) => return Ok(Inventory::default()),
            Err(_) => return Err("the database could not be opened read-only"),
        };
        Self::read_store(&store)
    }

    /// [`Inventory::read`] from an open store.
    fn read_store(store: &Store) -> Result<Inventory, &'static str> {
        store
            .transaction(|tx| {
                let outstanding = tx.outstanding_obligations()?;
                let unresolved = heimdall_app::operations::unresolved_remote_steps(tx)?;
                let issuers = tx.issuers()?;
                let mut all = outstanding.enrollments.clone();
                let mut locators = Vec::new();
                for i in &issuers {
                    for r in tx.enrollments_for_ca(&i.ca_fingerprint)? {
                        // Each record once: the open ones are already in.
                        if all.iter().all(|a| a.id != r.id) {
                            all.push(r);
                        }
                    }
                    locators.push(tx.issuer_store_locator(&i.ca_fingerprint)?);
                }
                let mut remote_environments = Vec::new();
                for (env_id, _pin) in tx.remote_environment_pins()? {
                    let label = tx.environment(&env_id)?.and_then(|e| e.label);
                    remote_environments.push((env_id, label));
                }
                let all_clients = tx.remote_clients()?;
                let runner = (
                    if tx.is_runner_store()? {
                        tx.self_environment()?
                    } else {
                        None
                    },
                    all_clients.iter().map(|c| c.client.clone()).collect(),
                );
                let remote_clients: Vec<_> = all_clients
                    .into_iter()
                    .filter(|c| c.state != heimdall_store::ext_m06::ClientState::Revoked)
                    .map(|c| (c.client, c.role, c.state))
                    .collect();
                let snapshot = (
                    RecoverySnapshot::read(tx, &outstanding.operations, &unresolved)?,
                    tx.remote_revocations()?,
                    // A row that cannot be read is still a downgrade, and is listed as one.
                    match tx.runner_downgrade() {
                        Ok(d) => d.map(|d| (d.cause, Some(d.recorded_at))),
                        Err(_) => Some(("unreadable".to_owned(), None)),
                    },
                    remote_environments,
                    remote_clients,
                    runner,
                );
                Ok((outstanding, unresolved, all, issuers, locators, snapshot))
            })
            .map(
                |(
                    outstanding,
                    unresolved,
                    all,
                    issuers,
                    locators,
                    (
                        snapshot,
                        remote_revocations,
                        runner_downgrade,
                        remote_environments,
                        remote_clients,
                        (runner_environment, runner_client_ids),
                    ),
                )| {
                    let views: Vec<EnrollmentView> = all.iter().map(view).collect();
                    let cas = issuers
                        .iter()
                        .map(|i| (i.ca_fingerprint.clone(), i.state))
                        .collect();
                    let ca_change = issuers
                        .iter()
                        .flat_map(|i| [Some(i.created_at), Some(i.backup_created_at), i.retired_at])
                        .flatten()
                        .max();
                    let items = issuers
                        .into_iter()
                        .zip(locators)
                        .filter(|(i, _)| !matches!(i.state, CaState::Deleted | CaState::Retired))
                        .map(|(i, locator)| {
                            let item = StoreItemRef {
                                kind: SecretStoreKind::Product(i.store_kind),
                                fingerprint: i.ca_fingerprint.clone(),
                                locator: locator.clone().unwrap_or_default(),
                            };
                            let fate = match uninstall_store_plan(&views, &item) {
                                StoreFate::Keep(KeepReason::LiveEnrollments(markers)) => {
                                    Fate::KeptLive(markers)
                                }
                                _ if locator.is_none() => Fate::KeptUnrecorded,
                                _ => Fate::DeletionOffered,
                            };
                            StoreItem {
                                ca: i.ca_fingerprint,
                                state: i.state,
                                store_kind: i.store_kind,
                                locator,
                                backup_created_at: i.backup_created_at,
                                fate,
                                retire: None,
                            }
                        })
                        .collect();
                    Inventory {
                        last_change: all
                            .iter()
                            .map(|r| r.updated_at)
                            .chain(outstanding.foreign_removals.iter().map(|f| f.created_at))
                            .chain(ca_change)
                            .max(),
                        cas,
                        open: outstanding.enrollments,
                        foreign: outstanding.foreign_removals,
                        operations: outstanding.operations,
                        unresolved_steps: unresolved,
                        items,
                        snapshot,
                        remote_revocations,
                        runner_downgrade,
                        remote_environments,
                        remote_clients,
                        runner_environment,
                        runner_client_ids,
                        left_lines: None,
                    }
                },
            )
            .map_err(|_| "the enrollments could not be read")
    }

    /// ⟨ruling on W4B-4⟩ [`Inventory::read`] for the listing uninstall shows: on a runner, with
    /// the management lines left in `authorized_keys` ([`LeftLines::read`]).
    fn read_listed(db: &Path) -> Result<Inventory, &'static str> {
        let mut inv = Self::read(db)?;
        if !inv.runner_client_ids.is_empty() {
            inv.left_lines = Some(LeftLines::read(&inv.runner_client_ids));
        }
        Ok(inv)
    }

    /// ⟨§17.27 item 1⟩ Whether no remote obligation is outstanding.
    fn clear(&self) -> bool {
        self.open.is_empty() && self.foreign.is_empty() && self.operations.is_empty()
    }

    /// How many remote obligations are outstanding.
    fn count(&self) -> usize {
        self.open.len() + self.foreign.len() + self.operations.len()
    }

    /// ⟨§17.27 item 2⟩ Whether `now` is the inventory the owner confirmed: the same
    /// outstanding obligations in the same states, the same CAs in the same states,
    /// and the same last change.
    /// ⟨§17.32 item 1⟩ And every recovery-relevant record ([`RecoverySnapshot`], but
    /// the projection resources).
    /// ⟨ADR-0012 §3.2 "How the downgrade is kept"⟩ This inventory without the runner's
    /// owner-only downgrade row (the one record a restore carries forward instead of
    /// comparing: [`restored_is_original`]).
    fn without_downgrade(&self) -> Inventory {
        let mut out = self.clone();
        out.snapshot
            .meta
            .retain(|(key, _)| key != heimdall_store::ext_runner::META_RUNNER_OWNER_ONLY);
        out
    }

    fn same_as(&self, now: &Inventory) -> bool {
        self.open == now.open
            && self.foreign == now.foreign
            && self.operations == now.operations
            && self.unresolved_steps == now.unresolved_steps
            && self.cas == now.cas
            && self.last_change == now.last_change
            && self.remote_environments == now.remote_environments
            && self.remote_clients == now.remote_clients
            && self.snapshot.records() == now.snapshot.records()
    }

    /// ⟨ADR-0008 §17.41⟩ The fence-time check of a **plain** uninstall (no `--purge-state`):
    /// [`Inventory::same_as`], except that each pending remote revocation is compared
    /// without what a supervisor retry round writes ([`without_round_bookkeeping`]).
    /// Those rounds run for about a minute after every revoke; their counters and stops
    /// are not a change to what the owner confirmed (§17.27 item 2; §17.32 item 7).
    /// Everything else stays exact: which records exist, each record's root, grants,
    /// obligations (grant, adapter, kind), effect sequence, re-arm history and cap, and
    /// every other snapshot row. A purge keeps [`Inventory::same_as`] and its final exact
    /// comparison (§17.33 item 3, W5-E01).
    fn same_obligations_as(&self, now: &Inventory) -> bool {
        self.open == now.open
            && self.foreign == now.foreign
            && self.operations == now.operations
            && self.unresolved_steps == now.unresolved_steps
            && self.cas == now.cas
            && self.last_change == now.last_change
            && self.remote_environments == now.remote_environments
            && self.remote_clients == now.remote_clients
            && self.snapshot.records().without_round_bookkeeping()
                == now.snapshot.records().without_round_bookkeeping()
    }

    /// ⟨ADR-0008 §17.32 item 1 (W5-D01; audit A3)⟩ The purge's final check, under the
    /// instance lock: `now` is this (confirmed) inventory but for this uninstall's own
    /// changes, and every projection resource is confirmed absent. The only change
    /// admitted is exactly what one of this uninstall's retirement runs (`own`) was
    /// observed to do to its CA: the CA was as observed before the run, and is now as
    /// observed after it (state, recorded locator, displaced locators; `retired_at`
    /// set exactly when it is `retired`), every other field unchanged. Anything else (a
    /// CA, store locator, enrollment, residual, foreign removal, issuing set, pending
    /// registration, operation or its journal added, removed or replaced, by a runtime
    /// that started and stopped meanwhile or otherwise) is a difference.
    fn unchanged_but_for(&self, now: &Inventory, own: &OwnChanges) -> bool {
        let (a, b) = (&self.snapshot, &now.snapshot);
        if !b.projections_not_absent.is_empty()
            || !meta_unchanged_but_for(&a.meta, &b.meta, &own.retries)
            || a.operations != b.operations
            || a.unresolved_steps != b.unresolved_steps
            || a.decisions != b.decisions
            || a.rows.len() != b.rows.len()
        {
            return false;
        }
        let run = |row: &[(String, String)]| {
            row_ca(row).and_then(|ca| own.retirements.iter().find(|o| o.ca.as_str() == ca))
        };
        for ((ta, ra), (tb, rb)) in a.rows.iter().zip(&b.rows) {
            if ta != tb || ra.len() != rb.len() {
                return false;
            }
            if *ta != "issuers" {
                if ra != rb {
                    return false;
                }
                continue;
            }
            // Pair each confirmed CA with the one now, by fingerprint.
            for before in ra {
                let Some(after) = rb.iter().find(|r| row_ca(r) == row_ca(before)) else {
                    return false;
                };
                let Some(o) = run(before) else {
                    if before != after {
                        return false;
                    }
                    continue;
                };
                let (Some((nb, ob, _)), Some((na, oa, retired_at))) =
                    (ca_parts(before), ca_parts(after))
                else {
                    return false;
                };
                if nb != na
                    || ob != o.before
                    || oa != o.after
                    || retired_at != (oa.state == CaState::Retired)
                {
                    return false;
                }
            }
        }
        true
    }

    /// The `enrollments` listing (marker, destination, state, and the unresolved
    /// `late_write` residual when there is one).
    fn enrollments_json(&self) -> serde_json::Value {
        serde_json::Value::Array(
            self.open
                .iter()
                .map(|e| {
                    let mut v = serde_json::json!({
                        "marker": e.marker,
                        "destination_id": e.destination.as_str(),
                        "state": e.state.as_str(),
                    });
                    if let (Some(l), serde_json::Value::Object(map)) = (&e.late_write, &mut v) {
                        map.insert(
                            "late_write".to_owned(),
                            serde_json::json!({ "not_after_remote": l.not_after_remote }),
                        );
                    }
                    v
                })
                .collect(),
        )
    }

    /// ⟨W5-R01⟩ The `foreign_removals` listing: each by its public removal descriptor
    /// (never foreign bytes) and state.
    fn foreign_json(&self) -> serde_json::Value {
        serde_json::Value::Array(
            self.foreign
                .iter()
                .map(|f| {
                    serde_json::json!({
                        "marker": f.target.marker,
                        "local_alias": f.target.local_alias,
                        "account": f.target.account.as_str(),
                        "form": f.target.form,
                        "line_sha256": f.target.line_sha256,
                        "state": f.state.as_str(),
                    })
                })
                .collect(),
        )
    }

    /// The `enrollment_operations` listing (operation, kind, state).
    fn operations_json(&self) -> serde_json::Value {
        serde_json::Value::Array(
            self.operations
                .iter()
                .map(|o| {
                    serde_json::json!({
                        "operation_id": o.id.as_str(),
                        "kind": o.kind.as_str(),
                        "state": o.state,
                    })
                })
                .collect(),
        )
    }

    /// Insert the inventory's listings into `map`: `enrollments` (unless present),
    /// `foreign_removals` and `enrollment_operations` when any.
    fn insert_listing(&self, map: &mut serde_json::Map<String, serde_json::Value>) {
        if !map.contains_key("enrollments") {
            map.insert("enrollments".to_owned(), self.enrollments_json());
        }
        if !self.foreign.is_empty() {
            map.insert("foreign_removals".to_owned(), self.foreign_json());
        }
        if !self.operations.is_empty() {
            map.insert("enrollment_operations".to_owned(), self.operations_json());
        }
        if !self.remote_revocations.is_empty() {
            map.insert(
                "pending_remote_revocations".to_owned(),
                self.remote_revocations_json(),
            );
        }
        if let Some(listing) = self.runner_downgrade_json() {
            map.insert(RUNNER_OWNER_ONLY.to_owned(), listing);
        }
        if self.has_remote_pairings() && !map.contains_key("remote_pairings") {
            map.insert("remote_pairings".to_owned(), self.remote_pairings_json());
        }
        if !self.unresolved_steps.is_empty() {
            map.insert(
                "unresolved_steps".to_owned(),
                serde_json::Value::Array(
                    self.unresolved_steps
                        .iter()
                        .map(|o| serde_json::Value::String(o.as_str().to_owned()))
                        .collect(),
                ),
            );
        }
    }

    /// ⟨§17.32 item 7⟩ The `pending_remote_revocations` listing: each revoked root grant,
    /// the grants it covers, the rounds attempted and whether the retries stopped.
    fn remote_revocations_json(&self) -> serde_json::Value {
        serde_json::Value::Array(
            self.remote_revocations
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "root_grant": r.root.as_str(),
                        "grants": r.grants.iter().map(|g| g.as_str()).collect::<Vec<_>>(),
                        "attempts": r.attempts,
                        "stopped": r.stopped,
                    })
                })
                .collect(),
        )
    }

    /// ⟨M06 W3; ADR-0006 §18.7 item 18⟩ The `runner_owner_only` listing: the downgrade's
    /// cause and when it was recorded. `None` when the runner is not downgraded.
    fn runner_downgrade_json(&self) -> Option<serde_json::Value> {
        self.runner_downgrade
            .as_ref()
            .map(|(cause, at)| serde_json::json!({ "cause": cause, "recorded_at": at }))
    }

    /// ⟨M08 U2b-4; ADR-0014 §3.4⟩ Whether any M06 remote pairing (a paired runner environment
    /// on a controller, or a non-revoked paired client on a runner) is recorded.
    fn has_remote_pairings(&self) -> bool {
        !self.remote_environments.is_empty()
            || !self.remote_clients.is_empty()
            || self.left_lines.as_ref().is_some_and(LeftLines::any)
    }

    /// ⟨ruling on W4B-4⟩ The controller's command that revokes `client` on this runner,
    /// with this runner's environment ID when it is recorded.
    fn revoke_client_command(&self, client: &heimdall_contract::ids::ClientId) -> String {
        format!(
            "heimdall environment revoke-client {} {}",
            self.runner_environment
                .as_ref()
                .map_or("<ENVIRONMENT>", |e| e.as_str()),
            client.as_str()
        )
    }

    /// ⟨M08 U2b-4; ADR-0014 §3.4⟩ The `remote_pairings` listing (paired runner environments
    /// and non-revoked paired clients), with the removal command for each and the explicit
    /// offline-target note. ⟨ruling on W4B-4⟩ A client's command runs on a controller
    /// (`run_on`), and a runner's management lines left in `authorized_keys` are named.
    fn remote_pairings_json(&self) -> serde_json::Value {
        let environments: Vec<serde_json::Value> = self
            .remote_environments
            .iter()
            .map(|(id, label)| {
                serde_json::json!({
                    "environment_id": id.as_str(),
                    "label": label,
                    "command": format!("heimdall environment remove {}", id.as_str()),
                })
            })
            .collect();
        let clients: Vec<serde_json::Value> = self
            .remote_clients
            .iter()
            .map(|(id, role, state)| {
                serde_json::json!({
                    "client_id": id.as_str(),
                    "role": role,
                    "state": state,
                    "command": self.revoke_client_command(id),
                    "run_on": "controller",
                })
            })
            .collect();
        let mut listing = serde_json::json!({
            "environments": environments,
            "clients": clients,
            "note": "Remote removal is never promised for an offline target.",
        });
        if let (Some(left), serde_json::Value::Object(map)) = (&self.left_lines, &mut listing) {
            map.insert("authorized_keys".to_owned(), left.json());
        }
        listing
    }

    /// Human lines for M06 remote pairings (empty when none).
    fn remote_pairings_text(&self) -> String {
        if !self.has_remote_pairings() {
            return String::new();
        }
        let mut out =
            String::from("Remote pairings (removal is never promised for an offline target):\n");
        for (id, label) in &self.remote_environments {
            match label {
                Some(label) => out.push_str(&format!(
                    "    environment {} ({label}) — `heimdall environment remove {}`\n",
                    id.as_str(),
                    id.as_str()
                )),
                None => out.push_str(&format!(
                    "    environment {} — `heimdall environment remove {}`\n",
                    id.as_str(),
                    id.as_str()
                )),
            }
        }
        for (id, role, state) in &self.remote_clients {
            let role_str = serde_json::to_value(role)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let state_str = serde_json::to_value(state)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            out.push_str(&format!(
                "    client {} ({role_str}, {state_str}) — on the controller, run `{}`\n",
                id.as_str(),
                self.revoke_client_command(id)
            ));
        }
        if let Some(left) = self.left_lines.as_ref().filter(|l| l.any()) {
            out.push_str(&left.text());
        }
        out
    }

    /// The human line for the runner's owner-only downgrade (empty when none).
    fn runner_downgrade_text(&self) -> String {
        match &self.runner_downgrade {
            Some((cause, at)) => format!(
                "  This remote runner is owner-only (its sshd policy proved unverifiable: {cause}{}). That downgrade is part of this state.\n",
                at.map(|t| format!(", recorded {t}")).unwrap_or_default()
            ),
            None => String::new(),
        }
    }

    /// ⟨§17.32 item 7⟩ The human lines for the pending remote revocations (empty when
    /// none).
    fn remote_revocations_text(&self) -> String {
        if self.remote_revocations.is_empty() {
            return String::new();
        }
        let mut out = format!("  {REMOTE_REVOCATIONS}:\n");
        for r in &self.remote_revocations {
            out.push_str(&format!(
                "    grant {} (covering {}): {} round(s) attempted{}\n",
                r.root.as_str(),
                r.grants
                    .iter()
                    .map(|g| g.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                r.attempts,
                if r.stopped { ", retries stopped" } else { "" }
            ));
        }
        out
    }

    /// The `store_items` listing, each with its fate.
    fn store_items_json(&self) -> serde_json::Value {
        serde_json::Value::Array(
            self.items
                .iter()
                .map(|i| {
                    let (fate, why, markers) = match &i.fate {
                        Fate::KeptLive(m) => ("kept", Some("live_enrollments"), m.clone()),
                        Fate::KeptUnrecorded => ("kept", Some("locator_unrecorded"), Vec::new()),
                        Fate::DeletionOffered => ("deletion_offered", None, Vec::new()),
                        Fate::Retired => ("retired", None, Vec::new()),
                    };
                    let mut v = serde_json::json!({
                        "ca_fingerprint": i.ca.as_str(),
                        "ca_state": i.state,
                        "store_kind": i.store_kind,
                        "locator": i.locator,
                        "fate": fate,
                        "reason": why,
                        "markers": markers,
                        "message": item_line(i),
                    });
                    if i.fate == Fate::DeletionOffered
                        && let serde_json::Value::Object(map) = &mut v
                    {
                        map.insert(
                            "command".to_owned(),
                            serde_json::Value::String(retire_command(&i.ca)),
                        );
                        if let Some(run) = &i.retire {
                            map.insert(
                                "retire".to_owned(),
                                match run {
                                    RetireRun::NotRun(why) => {
                                        serde_json::json!({ "ran": false, "why": why })
                                    }
                                    RetireRun::Stopped {
                                        code,
                                        reason,
                                        message,
                                    } => serde_json::json!({
                                        "ran": true,
                                        "code": code,
                                        "reason": reason,
                                        "message": message,
                                    }),
                                },
                            );
                        }
                    }
                    v
                })
                .collect(),
        )
    }

    /// The human lines for the store items.
    fn store_items_text(&self) -> String {
        let mut out = String::new();
        if self.items.is_empty() {
            return out;
        }
        out.push_str("CA key (K_ca) store items:\n");
        for i in &self.items {
            out.push_str(&format!("    {}\n", item_line(i)));
        }
        out
    }
}

/// `heimdall issuer retire <fingerprint>`.
fn retire_command(ca: &CaFingerprint) -> String {
    format!("heimdall issuer retire {}", ca.as_str())
}

/// One store item's fate, named (D4 item 6).
fn item_line(i: &StoreItem) -> String {
    let kind = serde_json::to_value(i.store_kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let name = match &i.locator {
        Some(l) => format!("the {kind} item {l} of CA {}", i.ca.as_str()),
        None => format!(
            "the {kind} item of CA {} (locator not recorded)",
            i.ca.as_str()
        ),
    };
    match &i.fate {
        Fate::KeptLive(markers) => format!(
            "kept: {name}, because enrollments under this CA are not final ({}); remove them first with `{ENROLL_REMOVE}`",
            markers.join(", ")
        ),
        Fate::KeptUnrecorded => format!(
            "kept: {name}, because its exact locator was never recorded, so Heimdall cannot delete it; a later `heimdall issuer init` reports it as an orphan"
        ),
        Fate::DeletionOffered => {
            let run = match &i.retire {
                None => String::new(),
                Some(RetireRun::NotRun(why)) => {
                    format!(" Uninstall did not run it ({why}): it runs inline only on a terminal.")
                }
                Some(RetireRun::Stopped { message, .. }) => {
                    format!(" Uninstall ran it, and it stopped: {message}.")
                }
            };
            format!(
                "deletion offered: {name}; every enrollment under it is final, so the retirement steps delete it (run to `retired`, after a typed yes): uninstall runs them before the runtime stops, or run `{}`; then destroy the offline backup made {} yourself.{run}",
                retire_command(&i.ca),
                i.backup_created_at
            )
        }
        Fate::Retired => format!(
            "deleted: {name}; this uninstall retired the CA and deleted the item by its exact locator; destroy the offline backup made {} yourself",
            i.backup_created_at
        ),
    }
}

/// ⟨§17.27 item 1⟩ One line per outstanding remote obligation: each enrollment
/// (marker, destination, state, and its unresolved late write), each foreign removal
/// (marker, alias, account, form, state) and each enrollment operation in flight.
fn obligation_lines(inv: &Inventory) -> String {
    let mut out = String::new();
    for e in &inv.open {
        out.push_str(&format!(
            "    {} {} {}",
            e.marker,
            e.destination.as_str(),
            e.state.as_str()
        ));
        if let Some(l) = &e.late_write {
            out.push_str(&format!(
                " (late_write: an uncertain append may still land until remote time {}; its absence after that is not yet observed)",
                l.not_after_remote
            ));
        }
        out.push('\n');
    }
    for f in &inv.foreign {
        let form = serde_json::to_value(f.target.form)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let pending = if f.state == heimdall_contract::enrollment::EnrollmentState::Abandoned {
            " (pending_until_line_removed: its line may still trust the CA)"
        } else {
            ""
        };
        out.push_str(&format!(
            "    foreign removal {} via {} account {} ({form} form) {}{pending}\n",
            f.target.marker,
            f.target.local_alias,
            f.target.account.as_str(),
            f.state.as_str()
        ));
    }
    for o in &inv.operations {
        let state = serde_json::to_value(o.state)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        out.push_str(&format!(
            "    operation {} {} {state}\n",
            o.id.as_str(),
            o.kind.as_str()
        ));
    }
    out
}

/// ⟨M06 W3; ADR-0006 §18.7 item 18⟩ The inventory key of a runner's owner-only downgrade.
const RUNNER_OWNER_ONLY: &str = "runner_owner_only";

/// The heading of the obligation listing.
const OBLIGATIONS: &str = "Outstanding remote obligations (enrollments that are not final or whose late write is unresolved, foreign removals that are not final, enrollment operations in flight)";

/// Add the inventory to `out`: `enrollments` (when any are not final and the key is
/// not there yet), `store_items` and, when one was accepted, `bundle`; and the same in
/// the human text.
fn annotate(mut out: Outcome, inv: &Inventory, bundle: Option<&str>) -> Outcome {
    let mut human = String::new();
    if let serde_json::Value::Object(map) = &mut out.env.data {
        if !inv.clear() && !map.contains_key("enrollments") {
            inv.insert_listing(map);
            human.push_str(&format!(
                "{OBLIGATIONS}; they stay:\n{}",
                obligation_lines(inv)
            ));
        }
        if !inv.items.is_empty() {
            map.insert("store_items".to_owned(), inv.store_items_json());
        }
        if !inv.remote_revocations.is_empty() && !map.contains_key("pending_remote_revocations") {
            map.insert(
                "pending_remote_revocations".to_owned(),
                inv.remote_revocations_json(),
            );
            human.push_str(&inv.remote_revocations_text());
        }
        if let (Some(listing), false) = (
            inv.runner_downgrade_json(),
            map.contains_key(RUNNER_OWNER_ONLY),
        ) {
            map.insert(RUNNER_OWNER_ONLY.to_owned(), listing);
            human.push_str(&inv.runner_downgrade_text());
        }
        if inv.has_remote_pairings() && !map.contains_key("remote_pairings") {
            map.insert("remote_pairings".to_owned(), inv.remote_pairings_json());
            human.push_str(&inv.remote_pairings_text());
        }
        if let Some(b) = bundle {
            map.insert(
                "bundle".to_owned(),
                serde_json::json!({ "path_display": b }),
            );
            human.push_str(&format!(
                "Recovery bundle recording the enrollments that stay: {b}\n"
            ));
        }
    }
    human.push_str(&inv.store_items_text());
    out.human.push_str(&human);
    out
}

/// A refusal with effect `none` carrying the `enrollments` listing.
fn enrollment_error(inv: &Inventory, error: heimdall_app::OpError, message: &str) -> Outcome {
    let mut env = output::error_value(error.with_effect(EffectStatus::None).into_envelope());
    if let serde_json::Value::Object(map) = &mut env.data {
        inv.insert_listing(map);
    }
    let human = format!("{OBLIGATIONS} ({message}):\n{}", obligation_lines(inv));
    Outcome::of(env).with_human(human)
}

/// `bundle_required` (or `bundle_redacted`): `CAPABILITY_UNAVAILABLE`, exit 4.
fn bundle_refusal(inv: &Inventory, why: &str, reason: &'static str) -> Outcome {
    enrollment_error(
        inv,
        heimdall_app::OpError::new(
            Code::CapabilityUnavailable,
            format!(
                "--purge-state --keep-remote-enrollments needs a fresh recovery bundle (--bundle <file>, written by this installation's `heimdall issuer bundle --out <file>` after the last enrollment or CA change): {why}; nothing was changed"
            ),
        )
        .with_reason(reason),
        "keeping them needs a fresh recovery bundle",
    )
}

/// How uninstall asks whether this installation recorded a bundle's SHA-256 (ADR-0008
/// §17.25 item 8; `Txn::bundle_digest_recorded_at` on the state database opened
/// read-only): `Ok(Some(created_at))` when recorded, `Ok(None)` when not, `Err` when the
/// record cannot be read.
type DigestRecord<'a> = &'a dyn Fn(&str) -> Result<Option<Timestamp>, ()>;

/// The digest record of the state database at `db`, read-only (nothing is created,
/// migrated or written).
fn recorded_digest(db: &Path, sha256: &str) -> Result<Option<Timestamp>, ()> {
    read_family_no_write(db, |store| {
        store
            .map_err(|_| ())?
            .transaction(|tx| tx.bundle_digest_recorded_at(sha256))
            .map_err(|_| ())
    })
}

/// Whether the file at `path` is a fresh recovery bundle for `inv` (D4 item 6, as
/// ADR-0008 §17.25 item 8 rules). Content: a `heimdall-recovery-bundle/1` document, not
/// redacted, created no earlier than the last enrollment or CA change, listing every
/// registered CA and every enrollment that is not final in its current state. Origin:
/// its SHA-256 (of the exact bytes read) equals a digest this installation recorded when
/// its CLI confirmed writing a bundle (`recorded`). A hand-made, foreign, stale or partial
/// file is `bundle_required`; a redacted one is `bundle_redacted`. `Err` is the refusal
/// with its reason.
fn check_bundle(
    inv: &Inventory,
    path: &Path,
    recorded: DigestRecord<'_>,
) -> Result<(), (String, &'static str)> {
    use std::io::Read as _;
    let required = |why: &str| Err((why.to_owned(), reason::BUNDLE_REQUIRED));
    // ⟨M05; review M05-W4-R02⟩ A regular file only, opened without waiting (a FIFO refuses).
    let Ok(file) = crate::input_file::open_regular(path) else {
        return required("the bundle file cannot be read");
    };
    let mut bytes = Vec::new();
    if file.take(BUNDLE_MAX + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > BUNDLE_MAX
    {
        return required("the bundle file cannot be read");
    }
    let Ok(bundle) = serde_json::from_slice::<RecoveryBundle>(&bytes) else {
        return required("the file is not a recovery bundle");
    };
    if bundle.schema != RECOVERY_BUNDLE_SCHEMA {
        return required("the file is not a recovery bundle");
    }
    if bundle.redacted {
        return Err((
            "the bundle is redacted, so it cannot guide a later removal".to_owned(),
            reason::BUNDLE_REDACTED,
        ));
    }
    if inv.last_change.is_some_and(|t| bundle.created_at < t) {
        return required("the bundle predates the last enrollment or CA change");
    }
    for (ca, state) in &inv.cas {
        if !bundle
            .cas
            .iter()
            .any(|b| b.fingerprint == *ca && b.state == *state)
        {
            return required("the bundle does not list every CA as it is now");
        }
    }
    for e in &inv.open {
        let late = e.late_write.as_ref().map(|l| l.not_after_remote);
        if !bundle.enrollments.iter().any(|b| {
            b.marker == e.marker
                && b.state == e.state
                && b.late_write.map(|l| l.not_after_remote) == late
        }) {
            return required("the bundle does not list every remaining enrollment as it is now");
        }
    }
    // ⟨§17.27 item 1 (W5-R01)⟩ every outstanding foreign removal, by its descriptor
    // and state.
    for f in &inv.foreign {
        let t = &f.target;
        if !bundle.foreign_removals.iter().any(|b| {
            b.marker == t.marker
                && b.local_alias == t.local_alias
                && b.account == t.account
                && b.line_sha256 == t.line_sha256
                && b.form == t.form
                && b.state == f.state
        }) {
            return required(
                "the bundle does not list every outstanding foreign removal as it is now",
            );
        }
    }
    match recorded(&heimdall_issuer::backup::sha256_hex(&bytes)) {
        Ok(Some(_)) => Ok(()),
        Ok(None) => required(
            "this installation recorded no bundle with that SHA-256, so it is not one this installation wrote (hand-made, foreign, or changed since)",
        ),
        Err(()) => required("this installation's record of the bundles it wrote cannot be read"),
    }
}

/// The refusal of `--purge-state` while remote enrollments remain (U0b row 18; ADR-0008
/// D4 item 6). `Ok(None)`: the purge may go on to its own confirmation; `Ok(Some(path))`:
/// it may, keeping the enrollments recorded in the fresh bundle at that (displayed)
/// path. Nothing has been changed when it answers.
///
/// * none remain: no refusal (`--keep-remote-enrollments` is then moot);
/// * some remain: `CONFIG_CONFLICT` (exit 6), listing each marker, destination and state;
/// * `--keep-remote-enrollments` without `--bundle`, or with one that is not fresh
///   ([`check_bundle`]): `CAPABILITY_UNAVAILABLE` (`bundle_required`, exit 4; a redacted
///   one `bundle_redacted`).
fn enrollment_refusal(
    inv: &Inventory,
    args: &UninstallArgs,
    db: &Path,
) -> Result<Option<String>, Outcome> {
    enrollment_refusal_with(inv, args, &|sha| recorded_digest(db, sha))
}

/// [`enrollment_refusal`] with the digest record read through `recorded` (the purge's
/// final check: the quarantined database).
fn enrollment_refusal_with(
    inv: &Inventory,
    args: &UninstallArgs,
    recorded: DigestRecord<'_>,
) -> Result<Option<String>, Outcome> {
    if inv.clear() {
        return Ok(None);
    }
    if args.keep_remote_enrollments {
        let Some(path) = &args.bundle else {
            return Err(bundle_refusal(
                inv,
                "no bundle was given",
                reason::BUNDLE_REQUIRED,
            ));
        };
        return match check_bundle(inv, path, recorded) {
            Ok(()) => Ok(Some(heimdall_localenv::paths::display_path(&home(), path))),
            Err((why, r)) => Err(bundle_refusal(inv, &why, r)),
        };
    }
    Err(enrollment_error(
        inv,
        heimdall_app::OpError::new(
            Code::ConfigConflict,
            format!(
                "--purge-state refused: {} remote obligation(s) are outstanding (enrollments not final or with an unresolved late write, foreign removals not final, enrollment operations in flight); remove them with `{ENROLL_REMOVE}`, or keep them with --keep-remote-enrollments and a fresh recovery bundle; nothing was changed",
                inv.count()
            ),
        ),
        "remove them first",
    ))
}

/// ⟨ADR-0008 §17.32 item 7⟩ The heading of the pending remote revocations.
const REMOTE_REVOCATIONS: &str = "Access-grant revocations whose remote part is still pending (unfinished security actions on a remote system; before the runtime stops, uninstall makes one retry attempt for each; a purge then discards whatever is still pending with the state)";

/// ⟨ADR-0008 §17.32 item 7 (Q-I-R10-1)⟩ One record's answer to
/// `uninstall_fence.retry_remote_revocations` (the runtime's `RemoteRetry`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct RemoteRetry {
    /// The revoked root grant.
    root_grant: String,
    /// `completed`, `attempted_still_pending`, `not_attempted` or `failed`.
    outcome: String,
    /// Rounds before the attempt.
    attempts_before: u32,
    /// After it.
    attempts_after: u32,
    /// Whether its retries are stopped now.
    stopped: bool,
    /// Whether it is still pending.
    pending: bool,
    /// ⟨§17.33 item 3⟩ The complete record as stored right after the retry, or none
    /// once it is gone: the only change the final check admits for it.
    #[serde(default)]
    record: Option<heimdall_domain::revocation::PendingRemoteRevocation>,
}

/// ⟨ADR-0008 §17.32 item 7⟩ Make the one retry attempt per pending remote revocation on
/// uninstall's own session, which holds the fence, before the stop
/// (`uninstall_fence.retry_remote_revocations`). `Ok` with the runtime's answer per
/// record (none sent when nothing is pending); `Err` with the refusal's message when the
/// request failed (the attempt was not made).
async fn retry_remote_revocations<S: crate::cli::Session>(
    s: &mut S,
    inv: &Inventory,
) -> Result<Vec<RemoteRetry>, String> {
    if inv.remote_revocations.is_empty() {
        return Ok(Vec::new());
    }
    let env = s
        .request(Request::UninstallFence(
            UninstallFenceRequest::RetryRemoteRevocations,
        ))
        .await;
    if !env.code.is_success() {
        return Err(env
            .data
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("the runtime refused the retry")
            .to_owned());
    }
    env.data
        .get("remote_revocations")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .ok_or_else(|| "the runtime's answer to the retry could not be read".to_owned())
}

/// ⟨§17.32 item 7⟩ The inventory's pending remote revocations as the retry left them:
/// the ones the retry returned carry their counts now; ⟨ADR-0008 §17.35 item 4
/// (W5-G04)⟩ a record leaves the listing only for a `completed` answer that is no longer
/// pending. A `failed` answer, or any still-pending one without a replacement record,
/// keeps the confirmed record listed.
fn apply_retries(inv: &mut Inventory, retries: &[RemoteRetry]) {
    inv.remote_revocations.retain_mut(|r| {
        match retries.iter().find(|t| t.root_grant == r.root.as_str()) {
            Some(t) => match &t.record {
                Some(record) => {
                    *r = record.clone();
                    true
                }
                None => !(t.outcome == "completed" && !t.pending),
            },
            None => true,
        }
    });
}

/// The purge's refusal when the one retry attempt could not be made.
const RETRY_NOT_MADE: &str = "--purge-state refused: the one retry attempt of the pending remote revocations could not be made before the runtime stopped, so they would be discarded unretried; nothing was purged: the state database, the backups and every recovery record are kept. Run `heimdall uninstall --purge-state` again";

/// The refusal when the state database cannot be read for a purge.
/// ⟨M08 W4 U2b-3a; the ruling of 2026-11-25 on U2b-1 (W3-R04)⟩ The refusal of a purge while
/// the state store's pointer is damaged. A purge that stopped while it removed the store's
/// layout leaves a pointer without its store (`crate::purge_sweep`'s named residual), and a
/// second purge cannot read what the first left: the refusal names the way out, the attended
/// `heimdall state reset`.
fn pointer_damaged() -> Outcome {
    Outcome::of(output::error_value(
        heimdall_app::OpError::new(
            Code::ConfigConflict,
            format!("--purge-state refused: {POINTER_DAMAGED}"),
        )
        .with_effect(EffectStatus::None)
        .into_envelope(),
    ))
}

/// [`pointer_damaged`]'s reason and way out.
const POINTER_DAMAGED: &str = "the state store's pointer is damaged, so the remaining remote \
     enrollments are unknown; nothing was changed. A purge that stopped while it removed the \
     state store leaves it so: recover the state directory at this machine with `heimdall state \
     reset`";

fn unreadable(why: &str) -> Outcome {
    Outcome::of(output::error_value(
        heimdall_app::OpError::new(
            Code::ConfigConflict,
            format!(
                "--purge-state refused: {why}, so the remaining remote enrollments are unknown; nothing was changed"
            ),
        )
        .with_effect(EffectStatus::None)
        .into_envelope(),
    ))
}

/// The prompt of a plain `uninstall` while enrollments are not final (D4 item 6).
fn plain_ack_text(inv: &Inventory) -> String {
    format!(
        "{OBLIGATIONS}:\n{}Their lines stay on the destinations, and the state database (kept) still records them. To remove them first, answer no and run `{ENROLL_REMOVE}` for each.\n{}Uninstall anyway and leave them enrolled?\n",
        obligation_lines(inv),
        inv.store_items_text()
    )
}

/// The acknowledgement of a plain `uninstall` while enrollments are not final (ADR-0008
/// §17.25 item 11): `--keep-remote-enrollments` is the explicit acknowledgement (so a
/// scripted uninstall can go on; the state is kept, so nothing is lost); otherwise only a
/// typed `yes` goes on, and anything else, a non-TTY stdin and `--non-interactive` end it
/// with exit 3 (raised by this client, so with no `decision_ref`), nothing changed.
async fn confirm_plain<P: Prompter>(
    ctx: &Ctx,
    p: &mut P,
    inv: &Inventory,
    acknowledged: bool,
) -> Result<(), Outcome> {
    if acknowledged {
        return Ok(());
    }
    let refused = |why: &str| {
        enrollment_error(
            inv,
            heimdall_app::OpError::new(
                Code::InteractionRequired,
                format!(
                    "uninstall not confirmed ({why}): {} remote obligation(s) are outstanding; remove them first with `{ENROLL_REMOVE}`, or leave them enrolled by typing yes to `heimdall uninstall` on a terminal or by running `heimdall uninstall --keep-remote-enrollments`; nothing was changed",
                    inv.count()
                ),
            ),
            "remove them first",
        )
    };
    if !ctx.interactive() {
        return Err(refused(non_interactive_reason(ctx)));
    }
    let answer = p.ask(&plain_ack_text(inv)).await;
    if answer == Answer::Yes {
        Ok(())
    } else {
        Err(refused(answer.reason()))
    }
}

/// ⟨ADR-0008 §17.25 item 9⟩ Run the one retire entry (`issuer_cmd::retire_to_retired`:
/// the decision, its typed `yes`, the wait for `unloaded`, the exact-locator deletion and
/// the `deleted_locator` confirmation) inline, on the session uninstall holds and before
/// the runtime stops, for each store item whose deletion is offered. It is behind the
/// retirement's own typed confirmation, so without a terminal or under
/// `--non-interactive` nothing is sent (no decision is left pending) and the item stays
/// offered with `heimdall issuer retire <fingerprint>`.
///
/// ⟨audit A3⟩ Returns what each run did to its CA ([`OwnRetirement`]): the CA as this
/// session's `issuer.status` shows it just before and just after the run, recorded only
/// when both are readable and differ.
async fn retire_offered<S: crate::cli::Session, P: Prompter>(
    s: &mut S,
    p: &mut P,
    ctx: &Ctx,
    inv: &mut Inventory,
) -> Vec<OwnRetirement> {
    use heimdall_contract::issuer::IssuerRequest;
    let mut own = Vec::new();
    for item in inv
        .items
        .iter_mut()
        .filter(|i| i.fate == Fate::DeletionOffered)
    {
        if !ctx.interactive() {
            item.retire = Some(RetireRun::NotRun(non_interactive_reason(ctx).to_owned()));
            continue;
        }
        // ⟨ADR-0008 §17.27 item 3⟩ The item's fate and the backup reminder reach the
        // terminal (stderr) before the retirement's own confirmation, whatever the
        // output mode.
        crate::output::prompt(&format!("{}\n", item_line(item)));
        let before = observe_ca(
            &s.request(Request::Issuer(IssuerRequest::Status)).await,
            &item.ca,
        );
        let out = crate::issuer_cmd::retire_to_retired(s, p, ctx, &item.ca).await;
        let after = observe_ca(
            &s.request(Request::Issuer(IssuerRequest::Status)).await,
            &item.ca,
        );
        if let (Some(before), Some(after)) = (before, after)
            && before != after
        {
            own.push(OwnRetirement {
                ca: item.ca.clone(),
                before,
                after,
            });
        }
        if out.env.code.is_success() {
            item.fate = Fate::Retired;
            item.retire = None;
        } else {
            let error = out.env.data.get("error");
            let text = |k: &str| {
                error
                    .and_then(|e| e.get(k))
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            };
            item.retire = Some(RetireRun::Stopped {
                code: out.env.code.clone(),
                reason: text("reason"),
                message: text("message")
                    .unwrap_or_else(|| "the retirement did not finish".to_owned()),
            });
        }
    }
    own
}

/// The directories whose `*.hm-conflict-*` files and `.hm-quarantine` directories
/// uninstall and `setup status` report: the user's `~/.ssh`, Heimdall's configuration
/// directory and its `keys/`, and the Git homes (`~` and `$XDG_CONFIG_HOME/git`).
pub(crate) fn artifact_dirs(ctx: &Ctx) -> Result<Vec<PathBuf>, String> {
    let hooks = crate::testcfg::launch_hooks(&|n| std::env::var_os(n))?;
    let ssh = match &hooks.ssh_home {
        Some(h) => {
            heimdall_localenv::paths::SshPaths::with_test_override(h.clone(), h.join("etc-ssh"))
        }
        None => heimdall_localenv::paths::SshPaths::resolve().map_err(|e| e.0)?,
    };
    let heimdall = ctx.paths().map_err(|_| "paths".to_owned())?;
    let mut dirs = vec![
        ssh.user_dir.clone(),
        heimdall.config_dir.clone(),
        heimdall.config_dir.join("keys"),
        ssh.account_home.clone(),
        ssh.account_home.join(".config").join("git"),
    ];
    dirs.dedup();
    Ok(dirs)
}

/// The account home for display.
fn home() -> PathBuf {
    crate::testcfg::launch_hooks(&|n| std::env::var_os(n))
        .ok()
        .and_then(|h| h.ssh_home)
        .or_else(|| {
            heimdall_localenv::paths::SshPaths::resolve()
                .ok()
                .map(|p| p.account_home)
        })
        .unwrap_or_default()
}

/// Every non-empty `.hm-quarantine` directory under `dirs`, with its entries; with
/// `remove_empty`, empty ones are removed with `rmdir` first (it cannot remove an
/// entry). Each entry names the file it came from (the slot name's role) and why it
/// stayed: `modified_after_exchange` for the user's own regular file (Heimdall keeps a
/// moved entry only when its content changed after the move, ADR-0007 §5.3 step 8.4),
/// `foreign` otherwise.
pub(crate) fn quarantine_listing(dirs: &[PathBuf], remove_empty: bool) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let home = PathBuf::new();
    for dir in dirs {
        let q = dir.join(heimdall_localenv::sys::QUARANTINE_NAME);
        if !q.is_dir() {
            continue;
        }
        let items = entries(&q);
        if items.is_empty() {
            if remove_empty {
                let _ = std::fs::remove_dir(&q);
            }
            continue;
        }
        let listed: Vec<serde_json::Value> = items
            .iter()
            .map(|e| {
                let name = e
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let role = name.split('-').next().unwrap_or("").to_owned();
                let from = match role.as_str() {
                    "user_ssh" => dir.join("config"),
                    "managed_ssh" => dir.join("ssh_config"),
                    "git_include" => dir.join(".gitconfig"),
                    "git_managed" => dir.join("gitconfig"),
                    _ => dir.join(&role),
                };
                let regular = std::fs::symlink_metadata(e).is_ok_and(|m| m.file_type().is_file());
                serde_json::json!({
                    "name": name,
                    "from": shown(&from, &home),
                    "reason": if regular { "modified_after_exchange" } else { "foreign" },
                })
            })
            .collect();
        out.push(serde_json::json!({
            "path_display": shown(&q, &home),
            "entries": listed,
        }));
    }
    out
}

/// ⟨M08 U2b-4 and SEC-3b-F; ADR-0014 §3.4⟩ The class and human disposal guidance for each
/// kind uninstall reports. Preserved configuration may contain user-supplied secrets.
const RESIDUE: &[(RemainingArtifactKind, RemainingArtifactSensitivity, &str)] = {
    use RemainingArtifactKind::*;
    use RemainingArtifactSensitivity::{AuthorityRecords, Identifiers, Public, SecretMaterial};

    &[
        (
            MigrationBackup,
            AuthorityRecords,
            "old state with public metadata (no private keys); removed by `heimdall uninstall --purge-state` or by hand",
        ),
        (
            EarlierStoreGeneration,
            AuthorityRecords,
            "full earlier state generation with its operation record (public metadata and history; no private keys); removed by `heimdall uninstall --purge-state` or by hand",
        ),
        (
            PreviousBinary,
            Public,
            "previous executable kept by an update (no secrets or user data); removed by the next update or by hand",
        ),
        (
            GitBlockMoved,
            Identifiers,
            "Heimdall Git include block still in a global Git file: moved there by hand, or left by a rollback in manual mode (path reference only; no secrets); remove by hand",
        ),
        (
            StateStore,
            AuthorityRecords,
            "state database with public metadata, catalog and history (no private keys); removed by `heimdall uninstall --purge-state`",
        ),
        (
            Backup,
            SecretMaterial,
            "snapshot of your original SSH or Git configuration file; removed by `heimdall uninstall --purge-state` or by hand",
        ),
        (
            ConflictFile,
            SecretMaterial,
            "preserved copy of an edited configuration file; remove by hand",
        ),
        (
            Quarantine,
            SecretMaterial,
            "preserved copies moved aside during setup; inspect and remove by hand",
        ),
        (
            ManualBlock,
            Identifiers,
            "Heimdall include block remaining in your SSH configuration (path reference only); remove by hand",
        ),
        (
            RecoveryRecord,
            AuthorityRecords,
            "recovery records kept in the state database because uninstall did not finish",
        ),
        (
            Log,
            Identifiers,
            "Heimdall's log (redacted diagnostics; no secrets or key material); removed by `heimdall uninstall --purge-state` when it is in the state directory or beside it, otherwise by hand",
        ),
    ]
};

fn residue_description(artifact: &RemainingArtifact) -> &'static str {
    RESIDUE
        .iter()
        .find_map(|&(kind, sensitivity, description)| {
            (artifact.sensitivity == Some(sensitivity) && artifact.kind == kind)
                .then_some(description)
        })
        .unwrap_or("local artifact left for review")
}

/// Previous executable files (and Windows WSL helper backup directory) beside `exe_dir`, as
/// `install.sh` and `install.ps1` name them (ADR-0014 §3.4, §4.3). Uses `symlink_metadata` so
/// links are never followed.
fn previous_binaries_in(exe_dir: &Path) -> Vec<PathBuf> {
    #[cfg(windows)]
    let names: &[&str] = &["heimdall.previous.exe", "linux-x86_64.previous"];
    #[cfg(not(windows))]
    let names: &[&str] = &["heimdall.previous"];
    let mut out = Vec::new();
    for name in names {
        let candidate = exe_dir.join(name);
        if std::fs::symlink_metadata(&candidate).is_ok() {
            out.push(candidate);
        }
    }
    out
}

/// Global Git configuration files for this installation (`~/.gitconfig` and
/// `$XDG_CONFIG_HOME/git/config`), respecting `HEIMDALL_TEST_SSH_HOME` in debug builds.
fn global_git_files(ctx: &Ctx) -> Vec<PathBuf> {
    let mut vars: Vec<(String, String)> = Vec::new();
    if let Ok(hooks) = crate::testcfg::launch_hooks(&|n| std::env::var_os(n))
        && let Some(h) = hooks.ssh_home
    {
        let h_str = h.to_string_lossy().into_owned();
        vars.push(("HOME".to_owned(), h_str.clone()));
        vars.push(("USERPROFILE".to_owned(), h_str));
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            vars.push((
                "XDG_CONFIG_HOME".to_owned(),
                xdg.to_string_lossy().into_owned(),
            ));
        }
        let env = heimdall_localenv::env::Env::from_vars(vars);
        let files = heimdall_localenv::git::global_files(&env);
        let mut out: Vec<PathBuf> = files.xdg.into_iter().chain(files.home).collect();
        out.sort();
        out.dedup();
        return out;
    }
    let _ = ctx;
    let env = heimdall_localenv::env::Env::capture();
    let files = heimdall_localenv::git::global_files(&env);
    let mut out: Vec<PathBuf> = files.xdg.into_iter().chain(files.home).collect();
    out.sort();
    out.dedup();
    out
}

/// Every artifact left for the owner (module docs, step 5; ADR-0014 §3.4, H6), shown under
/// `home`.
fn remaining(ctx: &Ctx, dirs: &[PathBuf], purged: bool) -> Vec<RemainingArtifact> {
    let home = home();
    let mut out = Vec::new();
    let push = |out: &mut Vec<RemainingArtifact>, kind, p: &Path| {
        out.push(RemainingArtifact {
            kind,
            path_display: shown(p, &home),
            sensitivity: None,
        });
    };
    for dir in dirs {
        for e in entries(dir) {
            if e.file_name()
                .is_some_and(|n| n.to_string_lossy().contains(".hm-conflict-"))
            {
                push(&mut out, RemainingArtifactKind::ConflictFile, &e);
            }
        }
        let q = dir.join(heimdall_localenv::sys::QUARANTINE_NAME);
        if q.is_dir() && !entries(&q).is_empty() {
            push(&mut out, RemainingArtifactKind::Quarantine, &q);
        }
    }
    if let Some(user) = dirs.first().map(|d| d.join("config"))
        && let Ok(bytes) = std::fs::read(&user)
        && !heimdall_sshconf_blocks(&bytes)
    {
        push(&mut out, RemainingArtifactKind::ManualBlock, &user);
    }
    // ⟨M08 U2b-4; H6⟩ A Heimdall Git include block still present in a global Git file (for
    // example moved by the owner to the other global Git file; ADR-0014 §3.4). ⟨W4B-9⟩ This
    // listing cannot tell a moved block from one a manual-mode rollback left in place (that
    // needs the Git item's recorded file), so its description names both; the kind stays the
    // contract's only Git block kind.
    for git_file in global_git_files(ctx) {
        if let Ok(file) = crate::input_file::open_regular(&git_file) {
            use std::io::Read as _;
            let mut bytes = Vec::new();
            if file.take((1 << 20) + 1).read_to_end(&mut bytes).is_ok()
                && bytes.len() <= (1 << 20)
                && !heimdall_sshconf::gitedit::find_blocks(&bytes).is_empty()
            {
                push(&mut out, RemainingArtifactKind::GitBlockMoved, &git_file);
            }
        }
    }
    if let Ok(paths) = ctx.paths()
        && !purged
    {
        for b in entries(&paths.state_dir.join("backups")) {
            push(&mut out, RemainingArtifactKind::Backup, &b);
        }
        // ⟨M08 U2b-1⟩ The store the pointer names.
        if let Ok(db) = heimdall_store::layout::db_path(&paths.state_dir)
            && db.exists()
        {
            push(&mut out, RemainingArtifactKind::StateStore, &db);
        }
        // ⟨M08 U2b-4; H6⟩ Pre-migration backups and earlier store generations (ADR-0014 §3.4).
        let (earlier, migration_backups) = state_residue(&paths.state_dir);
        for gen_dir in &earlier {
            push(
                &mut out,
                RemainingArtifactKind::EarlierStoreGeneration,
                gen_dir,
            );
        }
        for backup in &migration_backups {
            push(&mut out, RemainingArtifactKind::MigrationBackup, backup);
        }
    }
    if let Ok(paths) = ctx.paths() {
        // ⟨W4B-3; ADR-0014 §3.4, "logs"⟩ Heimdall's logs, whatever was purged: a purge deletes
        // them in the state directory (the Unix default layout) and beside it (the log
        // directory anchored as a third root: `HEIMDALL_HOME` and Windows), so after a purge
        // what is listed was kept (the report names why).
        for log in entries(&paths.log_dir) {
            push(&mut out, RemainingArtifactKind::Log, &log);
        }
        // ⟨W4B-3⟩ A migration backup still there after a purge (the pre-release flat layout's,
        // at the top of the state directory, which the purge deletes) is listed too.
        if purged {
            for backup in &state_residue(&paths.state_dir).1 {
                push(&mut out, RemainingArtifactKind::MigrationBackup, backup);
            }
        }
    }
    // ⟨M08 U2b-4; H6⟩ The previous binary kept by an update (`heimdall.previous`), beside the
    // running executable: sits outside `state_dir`, so it remains listed even after a purge.
    if let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
    {
        for prev in previous_binaries_in(&exe_dir) {
            push(&mut out, RemainingArtifactKind::PreviousBinary, &prev);
        }
    }
    out
}

/// ⟨M08 U2b-4; H6; W4B-3⟩ The earlier store generations of `state_dir`, and every migration
/// backup in `state_dir` itself (the pre-release flat layout's), in the current generation and
/// in the earlier ones (ADR-0014 §3.4). Read only.
fn state_residue(state_dir: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    use heimdall_store::layout::stategen::generations::Startup;
    use heimdall_store::layout::stategen::{RealFs, StateDir};
    if !state_dir.is_dir() {
        return (Vec::new(), Vec::new());
    }
    let state = StateDir::new(RealFs, state_dir);
    let mut backup_dirs = std::collections::BTreeSet::new();
    backup_dirs.insert(state_dir.to_path_buf());
    if let Ok(Startup::Serving(current)) = state.inspect() {
        backup_dirs.insert(current.dir);
    }
    let residue = state.residue().unwrap_or_default();
    let generation_dir = |r: &heimdall_store::layout::stategen::generations::Residue| {
        state_dir.join("generations").join(&r.name)
    };
    // ⟨W4B-9⟩ Only an entry with a complete operation record is an earlier store generation
    // (the contract's `earlier_store_generation`: "the old state in full, with its operation
    // record"). A generation directory without one (a staged leftover or a damaged
    // generation) or a stray file is not listed as one; it stays inside the state directory,
    // which a purge deletes. Migration backups are still looked for in every entry.
    let mut earlier: Vec<PathBuf> = residue
        .iter()
        .filter(|r| r.record.is_some())
        .map(generation_dir)
        .collect();
    earlier.sort();
    earlier.dedup();
    backup_dirs.extend(residue.iter().map(generation_dir));
    let mut migration_backups = Vec::new();
    for dir in backup_dirs {
        for entry in entries(&dir) {
            if heimdall_store::restore::is_own_backup(state_dir, &entry) {
                migration_backups.push(entry);
            }
        }
    }
    migration_backups.sort();
    migration_backups.dedup();
    (earlier, migration_backups)
}

/// Whether the user file holds no Heimdall include block (`true`: none).
fn heimdall_sshconf_blocks(bytes: &[u8]) -> bool {
    heimdall_sshconf::edit::find_blocks(bytes).is_empty()
}

/// Whether every projection resource is confirmed absent (desired and observed).
fn resources_absent(data: &serde_json::Value) -> bool {
    data.get("projections")
        .and_then(|p| p.as_array())
        .is_none_or(|items| {
            items.iter().all(|r| {
                r.get("desired").and_then(|v| v.as_str()) == Some("absent")
                    && r.get("observed").and_then(|v| v.as_str()) == Some("absent")
            })
        })
}

/// Whether any setup operation is open or unresolved (`inspect operations`).
fn open_setup(data: &serde_json::Value) -> bool {
    data.get("operations")
        .and_then(|o| o.as_array())
        .is_some_and(|ops| {
            ops.iter().any(|o| {
                o.get("kind")
                    .and_then(|k| k.as_str())
                    .is_some_and(|k| k.starts_with("setup."))
                    && matches!(
                        o.get("state").and_then(|s| s.as_str()),
                        Some("queued" | "running" | "awaiting_approval" | "outcome_unknown")
                    )
            })
        })
}

/// Whether the projection record holds anything to roll back.
fn installed(data: &serde_json::Value) -> bool {
    data.get("record")
        .and_then(|r| r.get("items"))
        .and_then(|i| i.as_object())
        .is_some_and(|items| {
            items.values().any(|item| {
                item.get("files")
                    .and_then(|f| f.as_array())
                    .is_some_and(|f| !f.is_empty())
                    || item
                        .get("aliases")
                        .and_then(|a| a.as_array())
                        .is_some_and(|a| !a.is_empty())
            })
        })
}

/// What `--purge-state` discards, read before anything is changed.
#[derive(Debug)]
struct Discard {
    /// The state database, as displayed.
    database: String,
    /// Its size in bytes.
    bytes: u64,
    /// The record counts, or why they could not be read.
    counts: Result<TableCounts, &'static str>,
    /// The snapshots under `<state>/backups`, as displayed.
    backups: Vec<String>,
    /// ⟨W4B-3; ADR-0014 §3.4⟩ The migration backups the purge deletes, as displayed.
    migration_backups: Vec<String>,
    /// ⟨W4B-3; ADR-0014 §3.4⟩ Heimdall's logs, as displayed, and whether the purge deletes
    /// them (they are in the state directory, the Unix default layout, or beside it, the
    /// `HEIMDALL_HOME` and Windows layouts) or they stay.
    logs: (Vec<String>, bool),
    /// Conflict files and non-empty quarantine directories: never removed by a purge
    /// (their presence makes it refuse), listed so the owner sees what stays.
    kept: Vec<String>,
    /// ⟨M03⟩ The remote enrollments a `--keep-remote-enrollments` purge leaves, with
    /// the fresh bundle that records them (D4 item 6).
    kept_remote: Option<String>,
    /// ⟨M03⟩ The K_ca store items' fates (D4 item 6).
    store_items: String,
    /// ⟨ADR-0008 §17.32 item 7⟩ The access-grant revocations whose remote part is still
    /// pending: discarded with the state, so confirmed knowingly.
    remote_revocations: String,
}

/// Count the rows of the database at `db`, table by table, whatever each row's state
/// ([`TableCounts`], ADR-0007 §12.32 item 7). Read-only: nothing is created, migrated or
/// repaired, and no runtime is started. `Err` names the failure's class, never a path
/// or the store's own text.
fn read_counts(db: &Path) -> Result<TableCounts, &'static str> {
    read_family_no_write(db, |store| {
        store
            .map_err(|_| "the database could not be opened read-only")?
            .transaction(|tx| tx.table_counts())
            .map_err(|_| "the records could not be read")
    })
}

impl Discard {
    /// Read what a purge of `state_dir` would discard.
    fn read(ctx: &Ctx, state_dir: &Path, dirs: &[PathBuf]) -> Discard {
        let home = home();
        // ⟨M08 U2b-1⟩ The store the pointer names; a damaged layout names none.
        let located = heimdall_store::layout::db_path(state_dir);
        let db = located
            .as_ref()
            .map_or_else(|_| state_dir.to_path_buf(), Clone::clone);
        Discard {
            database: shown(&db, &home),
            bytes: located
                .as_ref()
                .ok()
                .and_then(|db| std::fs::metadata(db).ok())
                .map_or(0, |m| m.len()),
            counts: located
                .map_err(|_| "the state store's pointer is damaged")
                .and_then(|db| read_counts(&db)),
            backups: entries(&state_dir.join("backups"))
                .iter()
                .map(|b| shown(b, &home))
                .collect(),
            migration_backups: state_residue(state_dir)
                .1
                .iter()
                .map(|b| shown(b, &home))
                .collect(),
            logs: ctx.paths().map_or_else(
                |_| (Vec::new(), false),
                |paths| {
                    (
                        entries(&paths.log_dir)
                            .iter()
                            .map(|l| shown(l, &home))
                            .collect(),
                        crate::purge_sweep::purge_deletes_logs(state_dir, &paths.log_dir),
                    )
                },
            ),
            kept: remaining(ctx, dirs, false)
                .into_iter()
                .filter(|r| {
                    matches!(
                        r.kind,
                        RemainingArtifactKind::ConflictFile | RemainingArtifactKind::Quarantine
                    )
                })
                .map(|r| r.path_display)
                .collect(),
            kept_remote: None,
            store_items: String::new(),
            remote_revocations: String::new(),
        }
    }

    /// The text shown before the typed confirmation: everything the purge discards.
    fn text(&self) -> String {
        let mut out = String::from(
            "--purge-state permanently deletes Heimdall's state. None of it can be recovered.\n",
        );
        out.push_str(&format!(
            "  State database: {} ({} bytes)\n",
            self.database, self.bytes
        ));
        match &self.counts {
            Ok(c) => out.push_str(&format!(
                "    operations: {} (all states)\n    grants: {} (all states)\n    decisions: {} (all states)\n    catalog records: {} identities, {} destinations, {} profiles\n    events: {}\n    idempotency records: {}\n",
                c.operations,
                c.grants,
                c.decisions,
                c.identities,
                c.destinations,
                c.profiles,
                c.events,
                c.idempotency
            )),
            Err(why) => out.push_str(&format!(
                "    operations, grants, decisions, catalog records, events and idempotency records: not counted ({why}); they are discarded with it\n"
            )),
        }
        out.push_str(
            "    It also holds the standing policies, the tombstones and the recovery records, and the records this uninstall adds; all of them go too.\n",
        );
        if self.backups.is_empty() {
            out.push_str("  Backups of your original files: none\n");
        } else {
            out.push_str(&format!(
                "  Backups of your original files ({}):\n",
                self.backups.len()
            ));
            for b in &self.backups {
                out.push_str(&format!("    {b}\n"));
            }
        }
        if self.migration_backups.is_empty() {
            out.push_str("  Migration backups of the state: none\n");
        } else {
            out.push_str(&format!(
                "  Migration backups of the state (old state with public metadata) ({}):\n",
                self.migration_backups.len()
            ));
            for b in &self.migration_backups {
                out.push_str(&format!("    {b}\n"));
            }
        }
        match &self.logs {
            (logs, _) if logs.is_empty() => out.push_str("  Logs: none\n"),
            (logs, true) => {
                out.push_str(&format!("  Logs ({}):\n", logs.len()));
                for l in logs {
                    out.push_str(&format!("    {l}\n"));
                }
            }
            (logs, false) => {
                out.push_str(&format!(
                    "  Logs, kept (they are neither in the state directory nor beside it, where a purge deletes them; remove them by hand) ({}):\n",
                    logs.len()
                ));
                for l in logs {
                    out.push_str(&format!("    {l}\n"));
                }
            }
        }
        if self.kept.is_empty() {
            out.push_str(
                "  Conflict and quarantine copies: none (a purge removes none, and is refused while any exist)\n",
            );
        } else {
            out.push_str(
                "  Conflict and quarantine copies, kept (a purge removes none, and is refused while any exist):\n",
            );
            for k in &self.kept {
                out.push_str(&format!("    {k}\n"));
            }
        }
        if let Some(k) = &self.kept_remote {
            out.push_str(k);
        }
        out.push_str(&self.store_items);
        out.push_str(&self.remote_revocations);
        out.push_str("Discard the state database and the backups?\n");
        out
    }
}

/// Exit 3 `INTERACTION_REQUIRED`, raised by this client (so with no `decision_ref`):
/// `--purge-state` was not confirmed and nothing was changed.
fn purge_not_confirmed(why: &str) -> Outcome {
    Outcome::of(output::error_value(
        heimdall_app::OpError::new(
            Code::InteractionRequired,
            format!(
                "--purge-state not confirmed ({why}): nothing was changed; the state database, the backups and every other record are kept. Run `heimdall uninstall --purge-state` on a terminal and type yes to purge, or `heimdall uninstall` to keep the state"
            ),
        )
        .with_effect(EffectStatus::None)
        .into_envelope(),
    ))
}

/// The attended confirmation of `--purge-state` (module docs). Without a terminal, or
/// with `--non-interactive`, nothing is read and nothing is asked; otherwise what
/// `read` finds is displayed and only a typed `y`/`yes` passes.
async fn confirm_purge<P: Prompter>(
    ctx: &Ctx,
    p: &mut P,
    read: impl FnOnce() -> Discard,
) -> Result<(), Outcome> {
    if !ctx.interactive() {
        return Err(purge_not_confirmed(&format!(
            "{}; it needs a typed yes on a terminal, which --non-interactive does not replace",
            non_interactive_reason(ctx)
        )));
    }
    let answer = p.ask(&read().text()).await;
    if answer == Answer::Yes {
        Ok(())
    } else {
        Err(purge_not_confirmed(answer.reason()))
    }
}

/// ⟨ADR-0008 §17.35 item 7 (audit D1, D2)⟩ `heimdall uninstall`: an interrupted purge's
/// quarantine is handled **first** ([`recover_quarantine`]), never as foreign; then the
/// uninstall as before, its report naming what was renamed back.
async fn uninstall<P: Prompter>(ctx: &Ctx, args: &UninstallArgs, prompt: &mut P) -> Outcome {
    let trusted_top = match crate::testcfg::purge_trusted_top(&|n| std::env::var_os(n)) {
        Ok(t) => t,
        Err(m) => return crate::setup_cmd::usage(&m),
    };
    let paths = match ctx.paths() {
        Ok(p) => p,
        Err(e) => return Outcome::of(output::error_value(*e)),
    };
    let recovered = match recover_quarantine(&paths, trusted_top.as_deref()).await {
        Ok(r) => r,
        Err(refused) => return refused,
    };
    let mut out = uninstall_after_recovery(ctx, args, prompt).await;
    if !recovered.is_empty() {
        let home = home();
        let shown: Vec<String> = recovered
            .iter()
            .map(|p| heimdall_localenv::paths::display_path(&home, p))
            .collect();
        if let serde_json::Value::Object(map) = &mut out.env.data {
            map.insert(
                "recovered_from_quarantine".to_owned(),
                serde_json::json!(shown),
            );
        }
        out.human.insert_str(
            0,
            &format!(
                "Restored first, from an interrupted purge's quarantine (renamed back to their names):\n{}",
                shown.iter().map(|p| format!("    {p}\n")).collect::<String>()
            ),
        );
    }
    out
}

/// ⟨ADR-0008 §17.35 item 7 (audit D1, D2)⟩ An interrupted purge's quarantine (a crash
/// between its moves, or during a restore), handled before anything else under the
/// instance lock: each quarantined database family is **restored** (rejoined by its
/// record under §17.35 item 1's rule: none of its original names occupied by anything
/// but its own members, the database first), and each quarantined tree renamed back to
/// its free name. A restore deletes nothing and loses nothing, so nothing is asked: the
/// report lists what was renamed back. `Err` (`SERVICE_UNAVAILABLE`,
/// `uninstall_quarantine_present`) naming exactly what is left, as it is on disk, when
/// anything cannot be restored.
async fn recover_quarantine(
    paths: &heimdall_runtime::paths::Paths,
    top: Option<&Path>,
) -> Result<Vec<PathBuf>, Outcome> {
    use heimdall_runtime::service::STATE_DB_FILE;
    if !crate::purge_sweep::leftovers_present(
        &paths.state_dir,
        &paths.runtime_dir,
        &paths.log_dir,
        STATE_DB_FILE,
    ) {
        return Ok(Vec::new());
    }
    let refuse = |why: String| {
        Outcome::of(output::error_value(
            heimdall_app::OpError::new(Code::ServiceUnavailable, why)
                .with_reason(heimdall_contract::envelope::reason::UNINSTALL_QUARANTINE_PRESENT)
                .with_effect(EffectStatus::None)
                .into_envelope(),
        ))
    };
    let Ok(anchors) = crate::purge_sweep::Anchors::open(
        &paths.state_dir,
        &paths.runtime_dir,
        &paths.log_dir,
        top,
    ) else {
        return Err(refuse(format!(
            "{QUARANTINE_FOUND} could not be restored: {}",
            ROOTS_REFUSED.trim_start_matches("--purge-state refused: ")
        )));
    };
    let _lock = match anchored_lock(&anchors, LOCK_WAIT).await {
        Ok(lock) => lock,
        Err(why) => {
            return Err(refuse(format!(
                "{QUARANTINE_FOUND} could not be restored: {}",
                why.trim_start_matches("--purge-state refused: ")
            )));
        }
    };
    // ⟨§17.36 item 1⟩ The store's side: a read-only connection, the recovery copy from
    // it, and the confirmation that the restored database is the original family's.
    let open = |p: &Path| -> Box<dyn std::any::Any> {
        Box::new(Store::open_read_only_no_write(p, Arc::new(NoFaults)))
    };
    let copy = |s: &dyn std::any::Any, out: &Path| {
        s.downcast_ref::<Result<Store, StoreError>>()
            .and_then(|s| s.as_ref().ok())
            .is_some_and(|s| s.vacuum_into(out).is_ok())
    };
    let ops = crate::purge_sweep::RecoverOps {
        open: &open,
        copy: &copy,
        confirm: &restored_is_original,
        check: &copy_reads,
    };
    let rec = anchors.recover(STATE_DB_FILE, &ops);
    if rec.left.is_empty() {
        return Ok(rec.restored);
    }
    let home = home();
    let lines = |ps: &[PathBuf], describe: bool| {
        ps.iter()
            .filter(|p| std::fs::symlink_metadata(p).is_ok())
            .map(|p| {
                let shown = heimdall_localenv::paths::display_path(&home, p);
                if describe {
                    format!("{shown} ({})", describe_left(p))
                } else {
                    shown
                }
            })
            .collect::<Vec<String>>()
    };
    let mut why = format!(
        "{QUARANTINE_FOUND} could not all be restored (a name it would take back is occupied, or an entry is not one the purge put there), so nothing else was done; left as they are on disk: {}",
        lines(&rec.left, true).join("; ")
    );
    let back = lines(&rec.restored, false);
    if !back.is_empty() {
        why.push_str(&format!("; renamed back: {}", back.join(", ")));
    }
    // ⟨ADR-0008 §17.39 item 1⟩ A file at the state database's name that failed its check
    // against the deletion mark (the original family above is kept).
    let unverified = lines(&rec.unverified, false);
    if !unverified.is_empty() {
        why.push_str(&format!(
            "; at the state database's name, a file that does not match the recovery copy the deletion mark binds (not verified; not the confirmed database): {}",
            unverified.join(", ")
        ));
    }
    why.push_str(". Move each quarantine directory's files back to the state directory together (the database first) once their names are free, or remove them, then run `heimdall uninstall` again");
    Err(refuse(why))
}

/// ⟨§17.34 item 1; audit C1; §17.35 item 8 (audit D4)⟩ The refusal for entries left at
/// quarantine names (a refusal whose rename-back failed, or a deletion that failed
/// part-way): only what is on disk now, each described as it is.
fn quarantine_report(
    out: Outcome,
    message: &'static str,
    paths: &[PathBuf],
    renamed_back: &[PathBuf],
) -> Outcome {
    // ⟨§17.34 item 1; audit C1⟩ These are left at quarantine names (a refusal whose
    // rename-back failed, or a deletion that failed part-way).
    let home = home();
    // ⟨§17.35 item 8 (audit D4)⟩ Only what is on disk now, each as it is.
    let on_disk = |ps: &[PathBuf]| -> Vec<PathBuf> {
        ps.iter()
            .filter(|p| std::fs::symlink_metadata(p).is_ok())
            .cloned()
            .collect()
    };
    let (paths, renamed_back) = (on_disk(paths), on_disk(renamed_back));
    let shown: Vec<String> = paths
        .iter()
        .map(|p| heimdall_localenv::paths::display_path(&home, p))
        .collect();
    let described: Vec<String> = paths
        .iter()
        .zip(&shown)
        .map(|(p, s)| format!("{s} ({})", describe_left(p)))
        .collect();
    let back: Vec<String> = renamed_back
        .iter()
        .map(|p| heimdall_localenv::paths::display_path(&home, p))
        .collect();
    let mut refused = not_purged(out, message);
    if let serde_json::Value::Object(map) = &mut refused.env.data {
        map.insert("left_in_quarantine".to_owned(), serde_json::json!(shown));
        map.insert("renamed_back".to_owned(), serde_json::json!(back));
    }
    if !back.is_empty() {
        refused.human.push_str(&format!(
            "Renamed back to their names:\n{}",
            back.iter()
                .map(|p| format!("    {p}\n"))
                .collect::<String>()
        ));
    }
    if !described.is_empty() {
        refused.human.push_str(&format!(
                "Left in quarantine, as each is on disk now (move a quarantine directory's files back to the state directory together, the database first; rename any other entry back to the name after its `.hm-purge-<hex>-` prefix):\n{}",
                described.iter().map(|p| format!("    {p}\n")).collect::<String>()
            ));
    }
    refused
}

/// ⟨ADR-0008 §17.36 item 1⟩ After a refusal that restored the state database as its
/// recovery copy: the original files kept in quarantine (JSON `kept_in_quarantine`, and
/// the human text, each as it is on disk), for the next `heimdall uninstall` to delete
/// once the restored database is confirmed.
fn with_kept(mut out: Outcome, kept: &[PathBuf]) -> Outcome {
    let home = home();
    let shown: Vec<(String, String)> = kept
        .iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok())
        .map(|p| {
            (
                heimdall_localenv::paths::display_path(&home, p),
                describe_left(p),
            )
        })
        .collect();
    if shown.is_empty() {
        return out;
    }
    if let serde_json::Value::Object(map) = &mut out.env.data {
        map.insert(
            "kept_in_quarantine".to_owned(),
            serde_json::json!(shown.iter().map(|(p, _)| p).collect::<Vec<_>>()),
        );
    }
    out.human.push_str(&format!(
        "The state database was restored from its recovery copy; the original files are kept in quarantine until `heimdall uninstall` (run it next; the runtime does not start until then) confirms the restored database and removes them:\n{}",
        shown
            .iter()
            .map(|(p, d)| format!("    {p} ({d})\n"))
            .collect::<String>()
    ));
    out
}

/// ⟨ADR-0008 §17.36 item 1 (audit E3)⟩ Open the database family at `db` for a
/// validating read that writes **none** of its files, and run `read` on that store.
/// With its `-wal` and `-shm` both present: in place, `mode=ro&readonly_shm=1`
/// ([`Store::open_read_only_no_write`]). Otherwise (a runtime stopped cleanly leaves
/// none; nothing is live then): a copy of the database and its `-wal` in a fresh
/// owner-only scratch directory (`heimdall_runtime::platform::private_scratch_dir`) is read
/// and removed, so no file is created beside the owner's database.
fn read_family_no_write<T>(db: &Path, read: impl FnOnce(Result<Store, StoreError>) -> T) -> T {
    let with = |sfx: &str| {
        let mut p = db.as_os_str().to_owned();
        p.push(sfx);
        PathBuf::from(p)
    };
    // ⟨§17.37 item 6 (F2)⟩ In place only with both companions; otherwise a copy.
    if std::fs::symlink_metadata(with("-shm")).is_ok()
        && std::fs::symlink_metadata(with("-wal")).is_ok()
    {
        return read(Store::open_read_only_no_write(db, Arc::new(NoFaults)));
    }
    // ⟨W4B-11⟩ Owner-only on every platform, the stop preview's helper.
    let scratch = heimdall_runtime::platform::private_scratch_dir("hm-read");
    let copied = scratch.as_ref().map_err(|_| ()).and_then(|dir| {
        let copy = dir.join("state.db");
        std::fs::copy(db, &copy).map_err(|_| ())?;
        if std::fs::symlink_metadata(with("-wal")).is_ok() {
            std::fs::copy(with("-wal"), dir.join("state.db-wal")).map_err(|_| ())?;
        }
        Ok(copy)
    });
    let out = match copied {
        Ok(copy) => read(Store::open_read_only(&copy, Arc::new(NoFaults))),
        Err(()) => read(Err(StoreError::Corrupt(
            "the state database could not be copied for its read".to_owned(),
        ))),
    };
    if let Ok(dir) = scratch {
        let _ = std::fs::remove_dir_all(dir);
    }
    out
}

/// ⟨W5-I01 (§17.38)⟩ The database at `path` opens read-only on its own (no file written
/// beside it), passes `PRAGMA integrity_check` and the schema check, and its recovery
/// snapshot reads.
fn copy_reads(path: &Path) -> bool {
    Store::open_read_only_no_write(path, Arc::new(NoFaults))
        .ok()
        .is_some_and(|store| Inventory::read_store(&store).is_ok())
}

/// ⟨ADR-0008 §17.36 item 1⟩ "Confirmed": the restored database (`restored`) opens
/// read-only (schema and integrity checked) and its whole recovery snapshot equals the
/// one read, read-only, from the original family's database (`original`, in its
/// quarantine directory).
///
/// ⟨ADR-0012 §3.2 "How the downgrade is kept"⟩ **A restore carries the downgrade forward,
/// and both directions converge on owner-only.** When the two differ only in the runner's
/// owner-only downgrade:
/// * the original (the database the restore replaces) has it set: the row and its epoch
///   are written into the restored database in one transaction
///   ([`carry_downgrade_forward`]: set-only, never lowering an epoch; the caller holds the
///   instance lock), and the restored database is read again. It is confirmed only with a
///   row standing in it;
/// * the restored database has it and the original lacks it, or the restored one's is the
///   later event: accepted as it is (the more restrictive state; nothing is written and
///   the row is never cleared or lowered).
///
/// So the restored database is owner-only if either side says so, and is never confirmed
/// without the row when the original has one. Any other difference refuses as before,
/// with nothing written.
fn restored_is_original(restored: &Path, original: &Path) -> bool {
    let (Ok(now), Ok(was)) = (Inventory::read(restored), Inventory::read(original)) else {
        return false;
    };
    if was.same_as(&now) {
        return true;
    }
    if !was.without_downgrade().same_as(&now.without_downgrade()) {
        return false;
    }
    let standing = read_family_no_write(original, |opened| {
        opened.and_then(|store| store.transaction(|tx| tx.runner_downgrade()))
    });
    match standing {
        // Only the restored database says owner-only: the more restrictive state stands.
        Ok(None) => now.runner_downgrade.is_some(),
        // The original says so: the restored database has the row, at no earlier an epoch,
        // once the carry is through (a row of its own from a later event is kept).
        Ok(Some(standing)) => {
            carry_downgrade_forward(restored, &standing)
                && Inventory::read(restored).is_ok_and(|now| {
                    now.runner_downgrade.is_some()
                        && was.without_downgrade().same_as(&now.without_downgrade())
                })
        }
        Err(_) => false,
    }
}

/// Write `standing` into the restored database at `restored`, in one transaction
/// (`Txn::carry_runner_downgrade`: set-only, never lowering an epoch). `false` when the
/// database cannot be opened or written.
fn carry_downgrade_forward(
    restored: &Path,
    standing: &heimdall_store::ext_runner::RunnerDowngrade,
) -> bool {
    Store::open(restored, Arc::new(NoFaults))
        .and_then(|store| store.transaction(|tx| tx.carry_runner_downgrade(standing)))
        .is_ok()
}

/// ⟨§17.35 item 7⟩ The opening of the refusal when a quarantine is found.
const QUARANTINE_FOUND: &str = "an interrupted uninstall left the state database's files or other entries in quarantine, and they";

/// ⟨ADR-0008 §17.35 item 8 (audit D4)⟩ What a path left in quarantine is, as it is on
/// disk now (never what it was meant to hold).
fn describe_left(p: &Path) -> String {
    use heimdall_runtime::service::STATE_DB_FILE;
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => {
            let mut names: Vec<String> = std::fs::read_dir(p)
                .map(|es| {
                    es.flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            if names.iter().any(|n| n == STATE_DB_FILE) {
                format!(
                    "a quarantine directory holding the state database: {}",
                    names.join(", ")
                )
            } else if names.is_empty() {
                "an empty quarantine directory; the state database is not in it".to_owned()
            } else {
                format!(
                    "a quarantine directory holding {}; the state database is not in it",
                    names.join(", ")
                )
            }
        }
        Ok(_) if p.file_name() == Some(std::ffi::OsStr::new(STATE_DB_FILE)) => {
            "the state database".to_owned()
        }
        Ok(_) => "a file".to_owned(),
        Err(_) => "absent".to_owned(),
    }
}

async fn uninstall_after_recovery<P: Prompter>(
    ctx: &Ctx,
    args: &UninstallArgs,
    prompt: &mut P,
) -> Outcome {
    // ⟨ADR-0008 §17.33 item 14⟩ The debug-only trusted top of the purge's secure-path
    // check; a release build refuses the variable (exit 2) before anything else.
    let trusted_top = match crate::testcfg::purge_trusted_top(&|n| std::env::var_os(n)) {
        Ok(t) => t,
        Err(m) => return crate::setup_cmd::usage(&m),
    };
    let purge = args.purge_state;
    let paths = match ctx.paths() {
        Ok(p) => p,
        Err(e) => return Outcome::of(output::error_value(*e)),
    };
    let dirs = artifact_dirs(ctx).unwrap_or_default();
    // ⟨M08 U2b-1⟩ The store the pointer names (the flat store before its adoption). A
    // damaged layout is an unreadable state store.
    let db = match heimdall_store::layout::db_path(&paths.state_dir) {
        Ok(db) => db,
        Err(_) if purge => return pointer_damaged(),
        Err(_) => paths.state_dir.clone(),
    };
    if !db.exists() {
        let _ = quarantine_listing(&dirs, true);
        let left = remaining(ctx, &dirs, false);
        let mut out = report(true, false, false, None, left, Vec::new());
        // ⟨M04 U1⟩ Even with no state store, Heimdall's own login entry goes (by exact data).
        with_login_entry(&mut out, &remove_login_entry(ctx, &paths));
        return out;
    }
    // M03 (U0b row 18; D4 item 6): the enrollments and the store items, read-only first.
    // A purge is refused while remote enrollments remain (unless kept with a fresh
    // bundle), so the owner is not asked to type yes for something that will not happen;
    // a plain uninstall lists them and offers `enroll remove` first.
    let (mut inv, known) = match Inventory::read_listed(&db) {
        Ok(inv) => (inv, true),
        Err(why) if purge => return unreadable(why),
        Err(_) => (Inventory::default(), false),
    };
    let mut bundle = None;
    if purge {
        match enrollment_refusal(&inv, args, &db) {
            Ok(b) => bundle = b,
            Err(refused) => return annotate(refused, &inv, None),
        }
    } else if !inv.clear()
        && let Err(refused) = confirm_plain(ctx, prompt, &inv, args.keep_remote_enrollments).await
    {
        return annotate(refused, &inv, None);
    }
    // Before anything is started or changed (ADR-0007 §12.31 item 1): a purge is shown
    // and confirmed first, so any answer but a typed yes leaves everything as it was.
    if purge
        && let Err(refused) = confirm_purge(ctx, prompt, || {
            let mut d = Discard::read(ctx, &paths.state_dir, &dirs);
            d.kept_remote = (!inv.clear()).then(|| {
                format!(
                    "  {OBLIGATIONS}, kept (recorded in {}):\n{}",
                    bundle.as_deref().unwrap_or_default(),
                    obligation_lines(&inv)
                )
            });
            d.store_items = inv.store_items_text();
            // The runner's owner-only downgrade is discarded with the state too: listed with
            // the other authority records the purge prompt names.
            d.remote_revocations = inv.remote_revocations_text()
                + &inv.runner_downgrade_text()
                + &inv.remote_pairings_text();
            d
        })
        .await
    {
        return annotate(refused, &inv, bundle.as_deref());
    }
    // ⟨ADR-0008 §17.27 item 2 (W5-S01)⟩ One session for the whole uninstall, with
    // `service-control/1`: it holds the uninstall fence from here until the runtime
    // stops (or this process ends), and asks for the stop itself.
    let mut client = match crate::client::connect_requiring(
        ctx,
        true,
        &[heimdall_contract::ipc::capability::SERVICE_CONTROL_V1],
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return Outcome::of(output::error_value(*e)),
    };
    // ⟨M08 U2b-1⟩ The runtime this session started may have adopted the flat store into a
    // generation: from here the store is the one the pointer names now.
    let db = match heimdall_store::layout::db_path(&paths.state_dir) {
        Ok(db) => db,
        Err(_) if purge => return pointer_damaged(),
        Err(_) => db,
    };
    // Close admission, then revalidate against the state about to be changed: an
    // inventory (or a bundle) that no longer matches what the owner confirmed lifts
    // the fence and stops here, with nothing deleted. ⟨§17.41⟩ A plain uninstall
    // compares the pending remote revocations without their retry rounds.
    if let Err(refused) = fence_and_revalidate(&mut client, &db, &inv, known, args).await {
        return refused;
    }
    let confirmed = inv.clone();
    let projections = match inspect(&mut client, InspectSubject::Projections).await {
        Ok(d) => d,
        Err(o) => return o,
    };
    // ⟨PC4b⟩ An open setup operation: a search by state over a traversal.
    let open =
        match crate::setup_cmd::traverse_inspect(&mut client, InspectSubject::Operations).await {
            Ok(d) => open_setup(&d),
            Err(o) => return o,
        };
    let mut rollback = None;
    let mut complete = true;
    // An open or held setup operation refuses the rollback (`setup_in_progress`), so
    // uninstall goes through the admission whenever one exists, even with nothing
    // committed (ADR-0007 §5.5: uninstall is a setup operation).
    if installed(&projections) || open {
        let rid = match request_id(None) {
            Ok(r) => r,
            Err(o) => return o,
        };
        let out =
            crate::setup_cmd::setup_flow(&mut client, prompt, ctx, &rollback_intent(false), rid)
                .await;
        let why = out
            .env
            .data
            .get("error")
            .and_then(|e| e.get("reason"))
            .and_then(|r| r.as_str())
            .map(str::to_owned);
        // A refusal before anything ran (a held operation, a decision not confirmed, a
        // runtime that cannot serve setup) ends uninstall here: nothing else changes.
        if out.env.code == Code::InteractionRequired
            || out.env.code == Code::ApprovalRequired
            || why.as_deref() == Some(reason::SETUP_IN_PROGRESS)
            || why.as_deref() == Some(reason::DRIVER_UNAVAILABLE)
            || out.env.code == Code::UsageError
        {
            return out;
        }
        complete = out.env.code.is_success();
        rollback = Some(if out.env.code.is_success() {
            out.env.data.clone()
        } else {
            out.env
                .data
                .get("setup")
                .cloned()
                .unwrap_or(serde_json::Value::Null)
        });
    }
    // ⟨M04 U3b⟩ WSL Mode A distributions (ADR-0010 §2 item 2: "removed by `wsl disable`
    // and by uninstall"): each one's Git item is rolled back as `wsl disable` does, never
    // starting a distribution. A stopped one keeps its rollback as a retained, reported
    // obligation, and uninstall stays incomplete, so the state store that holds the
    // obligation is kept (ADR-0010 §9 item 2: ownership is never dropped).
    let wsl = crate::wsl_cmd::uninstall_distributions(&mut client, prompt, ctx).await;
    if wsl.iter().any(|d| d["outcome"] != "disabled") {
        complete = false;
    }
    // The cleaner removes P and the key files; wait (bounded) for it to confirm.
    let deadline = Instant::now() + CLEANUP_WAIT;
    let mut absent = false;
    loop {
        // ⟨PC4b⟩ Every projection resource, by traversal (the record is not needed here).
        if let Ok(data) =
            crate::setup_cmd::traverse_inspect(&mut client, InspectSubject::Projections).await
        {
            absent = resources_absent(&data);
        }
        if absent || !complete || Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let quarantine = quarantine_listing(&dirs, true);
    let mut left = remaining(ctx, &dirs, false);
    if left.iter().any(|r| {
        matches!(
            r.kind,
            RemainingArtifactKind::ConflictFile
                | RemainingArtifactKind::Quarantine
                | RemainingArtifactKind::ManualBlock
        )
    }) {
        complete = false;
    }
    // §17.25 item 9: the offered K_ca store items are retired inline, behind the
    // retirement's own typed confirmation, while the runtime still runs.
    let retirements = retire_offered(&mut client, prompt, ctx, &mut inv).await;
    // ⟨§17.32 item 7⟩ One retry attempt per pending remote revocation, on this session
    // (the fence holder), before the stop.
    let retried = retry_remote_revocations(&mut client, &inv).await;
    let own = OwnChanges {
        retirements,
        retries: retried.clone().unwrap_or_default(),
    };
    if let Ok(r) = &retried {
        apply_retries(&mut inv, r);
    }
    // ⟨M04 U1; ADR-0010 §1 item 2, §6⟩ Heimdall's own login entry is removed by uninstall,
    // by its exact data, after the rollback and before the stop (so the entry never starts
    // a runtime that uninstall is stopping). A foreign entry is never touched.
    let login = remove_login_entry(ctx, &paths);
    // Stop the runtime gracefully (it removes its endpoints and advertisement); the
    // fence ends with it.
    let stopped = stop_runtime(ctx, client).await;
    let mut purged = false;
    let mut refused_purge = false;
    // ⟨§17.27 item 2; §17.31 item 1 (W5-C01)⟩ The last check, only after a confirmed
    // stop and under the runtime's own instance lock ([`purge_locked`]): the
    // outstanding obligations are still exactly the confirmed ones (work admitted
    // before the fence and still running could have moved them), and no runtime can
    // start and write between that read and the deletion; or nothing is deleted.
    let mut changed = None;
    let mut unavailable = None;
    let mut stuck: Option<(&'static str, Vec<PathBuf>)> = None;
    let mut renamed_back: Vec<PathBuf> = Vec::new();
    let mut kept: Vec<PathBuf> = Vec::new();
    let mut bundle_now = None;
    // ⟨W4B-3⟩ Why the purge kept the logs beside the state directory, when it did.
    let mut logs_kept: Option<String> = None;
    if purge && retried.is_err() {
        unavailable = Some(RETRY_NOT_MADE);
    } else if purge {
        // ⟨§17.32 item 1; audit A3⟩ What this uninstall's own retirement runs were
        // observed to do: the only change it made to the records.
        let end = purge_after_stop(
            stopped,
            complete && absent,
            (
                &paths.state_dir,
                &paths.runtime_dir,
                &paths.log_dir,
                trusted_top.as_deref(),
            ),
            (&confirmed, &own),
            args,
            LOCK_WAIT,
            || {},
        )
        .await;
        // ⟨§17.36 item 1⟩ A refusal after the recovery copy: the database restored as
        // that copy, the original family kept in quarantine (reported).
        let end = match end {
            PurgeEnd::Kept(end, paths) => {
                kept = paths;
                *end
            }
            end => end,
        };
        match end {
            PurgeEnd::Purged(Ok(()), logs) => {
                purged = true;
                logs_kept = logs;
                left = remaining(ctx, &dirs, purged);
            }
            PurgeEnd::Purged(Err(e), _) => {
                stuck = Some((QUARANTINE_PARTIAL, e.stuck));
                renamed_back = e.restored;
            }
            PurgeEnd::Stuck(paths) => stuck = Some((QUARANTINE_STUCK, paths)),
            PurgeEnd::Incomplete => refused_purge = true,
            PurgeEnd::Changed(now) => changed = Some(now),
            PurgeEnd::Bundle(out) => bundle_now = Some(out),
            PurgeEnd::Unavailable(message) => unavailable = Some(message),
            PurgeEnd::Kept(..) => unavailable = Some(QUARANTINE_STUCK),
        }
    }
    if !complete {
        left.push(RemainingArtifact {
            kind: RemainingArtifactKind::RecoveryRecord,
            path_display: shown(&db, &home()),
            sensitivity: None,
        });
    }
    let mut out = report(
        complete && !refused_purge,
        stopped,
        purged,
        rollback,
        left,
        quarantine,
    );
    with_retries(&mut out, &retried);
    with_login_entry(&mut out, &login);
    if !wsl.is_empty()
        && let Some(map) = out.env.data.as_object_mut()
    {
        map.insert(
            "wsl_distributions".to_owned(),
            serde_json::Value::Array(wsl),
        );
    }
    if purge {
        with_swept(&mut out, &paths.state_dir, &paths.runtime_dir);
    }
    if let Some(why) = &logs_kept {
        with_logs_kept(&mut out, &paths.log_dir, why);
    }
    if let Some(now) = changed {
        return with_kept(
            inventory_changed(Some(out), &now, EffectStatus::Partial),
            &kept,
        );
    }
    if let Some((message, paths)) = stuck {
        let refused = quarantine_report(out, message, &paths, &renamed_back);
        return with_kept(annotate(refused, &inv, bundle.as_deref()), &kept);
    }
    if let Some(message) = unavailable {
        return with_kept(
            annotate(not_purged(out, message), &inv, bundle.as_deref()),
            &kept,
        );
    }
    if let Some(refused) = bundle_now {
        return with_kept(
            annotate(after_stop(out, refused), &inv, bundle.as_deref()),
            &kept,
        );
    }
    if refused_purge {
        let message = if complete {
            "--purge-state refused: a projection resource is not confirmed absent yet; nothing was purged"
        } else {
            "--purge-state refused: the rollback is incomplete; the state store, the recovery records, the backups and every conflict file are kept"
        };
        out = refuse(out, message);
    } else if !complete {
        out = refuse(
            out,
            "uninstall is incomplete: the rollback did not finish; the state store, the recovery records, the backups and every conflict file are kept",
        );
    }
    annotate(out, &inv, bundle.as_deref())
}

/// ⟨ADR-0008 §17.27 item 2 (W5-S01)⟩ After the owner's confirmation and before any
/// destructive step: close admission of new enrollment, CA and issuance work
/// (`UninstallFence::Acquire`, held by this session until it ends), re-read the
/// inventory and, for a purge, repeat the guard and the bundle check against the state
/// about to be destroyed. An inventory other than the confirmed one is
/// `uninstall_inventory_changed` (exit 4); any refusal lifts the fence first. Nothing
/// is deleted on any `Err`. A plain uninstall whose first read failed (`known`
/// false) has no confirmed inventory to compare, and keeps the state anyway.
async fn fence_and_revalidate<S: crate::cli::Session>(
    s: &mut S,
    db: &Path,
    confirmed: &Inventory,
    known: bool,
    args: &UninstallArgs,
) -> Result<(), Outcome> {
    let held = s
        .request(Request::UninstallFence(UninstallFenceRequest::Acquire))
        .await;
    if !held.code.is_success() {
        return Err(Outcome::of(held));
    }
    let refuse = async |s: &mut S, out: Outcome| {
        let _ = s
            .request(Request::UninstallFence(UninstallFenceRequest::Release))
            .await;
        Err(out)
    };
    if !known && !args.purge_state {
        return Ok(());
    }
    let now = match Inventory::read_listed(db) {
        Ok(now) => now,
        Err(why) => return refuse(s, unreadable(why)).await,
    };
    // ⟨ADR-0008 §17.41⟩ A plain uninstall is not refused for retry rounds on unchanged
    // obligations; a purge compares exactly.
    let unchanged = if args.purge_state {
        confirmed.same_as(&now)
    } else {
        confirmed.same_obligations_as(&now)
    };
    if !unchanged {
        return refuse(s, inventory_changed(None, &now, EffectStatus::None)).await;
    }
    // ⟨ADR-0008 §17.28 item 1⟩ a dispatched step without its result (or an uncertain
    // mutation): its remote effect is unknown, so nothing is purged.
    if args.purge_state && !now.unresolved_steps.is_empty() {
        return refuse(s, step_unresolved(&now)).await;
    }
    if args.purge_state
        && let Err(refused) = enrollment_refusal(&now, args, db)
    {
        return refuse(s, annotate(refused, &now, None)).await;
    }
    Ok(())
}

/// `uninstall_remote_step_unresolved` (`CAPABILITY_UNAVAILABLE`, exit 4; ADR-0008
/// §17.28 item 1): under the fence, an enrollment operation still has a dispatched step
/// without its result (its remote effect is unknown); listed, nothing deleted.
fn step_unresolved(now: &Inventory) -> Outcome {
    let ops: Vec<&str> = now.unresolved_steps.iter().map(|o| o.as_str()).collect();
    let mut env = output::error_value(
        heimdall_app::OpError::new(
            Code::CapabilityUnavailable,
            format!(
                "--purge-state refused: enrollment operation(s) {} have a remote step dispatched without its result, so its remote effect is unknown; nothing was changed. Let the step finish (or reconcile the operation), then run `heimdall uninstall` again",
                ops.join(", ")
            ),
        )
        .with_reason(reason::UNINSTALL_REMOTE_STEP_UNRESOLVED)
        .with_effect(EffectStatus::None)
        .into_envelope(),
    );
    if let serde_json::Value::Object(map) = &mut env.data {
        now.insert_listing(map);
        map.insert(
            "next_command".to_owned(),
            serde_json::Value::String("heimdall uninstall".to_owned()),
        );
    }
    let human = format!(
        "{OBLIGATIONS}:\n{}Remote steps without a result: {}\nRun `heimdall uninstall` again once they are resolved.\n",
        obligation_lines(now),
        ops.join(", ")
    );
    Outcome::of(env).with_human(human)
}

/// `uninstall_inventory_changed` (`CAPABILITY_UNAVAILABLE`, exit 4; ADR-0008 §17.27
/// item 2): the outstanding obligations differ from the ones the owner confirmed.
/// Lists them as they are `now`; `base` (a later check's report) is kept under the
/// error; `effect` says what already happened (`none` before any destructive step).
fn inventory_changed(base: Option<Outcome>, now: &Inventory, effect: EffectStatus) -> Outcome {
    let done = if effect == EffectStatus::None {
        "nothing was changed"
    } else {
        "the state database, the backups and every recovery record are kept (nothing was purged)"
    };
    let mut env = output::error_value(
        heimdall_app::OpError::new(
            Code::CapabilityUnavailable,
            format!(
                "uninstall refused: the outstanding remote obligations changed since you confirmed them (an enrollment, removal or CA changed meanwhile); {done}. Run `heimdall uninstall` again to review them as they are now"
            ),
        )
        .with_reason(reason::UNINSTALL_INVENTORY_CHANGED)
        .with_effect(effect)
        .into_envelope(),
    );
    let mut human = String::new();
    if let Some(b) = base {
        if let (serde_json::Value::Object(map), serde_json::Value::Object(data)) =
            (&mut env.data, b.env.data)
        {
            for (k, v) in data {
                map.entry(k).or_insert(v);
            }
        }
        human = b.human;
    }
    if let serde_json::Value::Object(map) = &mut env.data {
        now.insert_listing(map);
        map.insert(
            "next_command".to_owned(),
            serde_json::Value::String("heimdall uninstall".to_owned()),
        );
    }
    human.push_str(&format!(
        "{OBLIGATIONS}, as they are now:\n{}Run `heimdall uninstall` again.\n",
        obligation_lines(now)
    ));
    Outcome::of(env).with_human(human)
}

/// `CONFIG_CONFLICT`, effect `partial`, keeping `out`'s data under the error.
fn refuse(out: Outcome, message: &str) -> Outcome {
    let mut env = output::error_value(
        heimdall_app::OpError::new(Code::ConfigConflict, message.to_owned())
            .with_effect(EffectStatus::Partial)
            .into_envelope(),
    );
    if let (serde_json::Value::Object(map), serde_json::Value::Object(data)) =
        (&mut env.data, out.env.data.clone())
    {
        for (k, v) in data {
            map.insert(k, v);
        }
    }
    Outcome::of(env).with_human(out.human)
}

/// ⟨M04 U1⟩ What uninstall did with Heimdall's login entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LoginRemoval {
    /// The entry kind (`run_value`, `launch_agent`, `systemd_user`, `none`).
    kind: &'static str,
    /// Where it lives, when this host has one.
    location: Option<String>,
    /// Heimdall's own entry was removed.
    removed: bool,
    /// A non-owned entry is at Heimdall's name and was left untouched.
    conflict: bool,
    /// Removing it failed (a fixed sentence); the entry is still there.
    error: Option<String>,
}

/// Remove Heimdall's own login entry by exact data (`LoginEntryPort::remove`): a foreign
/// entry, even of a similar name, is never read as ours and is left alone.
fn remove_login_entry(ctx: &Ctx, paths: &heimdall_runtime::Paths) -> LoginRemoval {
    use heimdall_app::ports::{LoginEntryEffect, LoginEntryFailure, LoginEntryPort};
    let none = |error: Option<String>| LoginRemoval {
        kind: "none",
        location: None,
        removed: false,
        conflict: false,
        error,
    };
    let port = match crate::service_cmd::login_port(ctx, paths) {
        Ok(Some(p)) => p,
        Ok(None) => return none(None),
        Err(m) => return none(Some(m)),
    };
    let kind = match port.kind() {
        heimdall_contract::environment::LoginStartKind::RunValue => "run_value",
        heimdall_contract::environment::LoginStartKind::LaunchAgent => "launch_agent",
        heimdall_contract::environment::LoginStartKind::SystemdUser => "systemd_user",
        _ => "none",
    };
    let mut r = LoginRemoval {
        kind,
        location: Some(port.location()),
        removed: false,
        conflict: false,
        error: None,
    };
    match port.remove() {
        Ok(LoginEntryEffect::Removed) => r.removed = true,
        Ok(_) | Err(LoginEntryFailure::NoUserManager) => {}
        Err(LoginEntryFailure::Conflict) => r.conflict = true,
        Err(LoginEntryFailure::Failed(msg)) => r.error = Some(msg),
    }
    r
}

/// Add the login entry's fate to an uninstall result: the `login_entry` object in its
/// data, and one human line when something happened or was left.
fn with_login_entry(out: &mut Outcome, r: &LoginRemoval) {
    if let serde_json::Value::Object(map) = &mut out.env.data {
        map.insert(
            "login_entry".to_owned(),
            serde_json::json!({
                "kind": r.kind,
                "location": r.location,
                "removed": r.removed,
                "conflict": r.conflict,
                "error": r.error,
            }),
        );
    }
    let at = r.location.as_deref().unwrap_or_default();
    if r.removed {
        out.human
            .push_str(&format!("Login entry removed: {} at {at}\n", r.kind));
    } else if r.conflict {
        out.human.push_str(&format!(
            "Login entry left in place: another entry is at Heimdall's name ({at}), and Heimdall does not touch what it did not write\n"
        ));
    } else if let Some(e) = &r.error {
        out.human.push_str(&format!(
            "Login entry NOT removed ({at}): {e}; remove it with `heimdall service autostart disable`\n"
        ));
    }
}

fn report(
    _complete: bool,
    stopped: bool,
    purged: bool,
    rollback: Option<serde_json::Value>,
    mut left: Vec<RemainingArtifact>,
    quarantine: Vec<serde_json::Value>,
) -> Outcome {
    let mut human = String::new();
    if let Some(r) = &rollback {
        human.push_str(&output::render_setup_result(r));
    }
    human.push_str(&format!(
        "Runtime stopped: {stopped}\nState purged: {purged}\n"
    ));
    if !left.is_empty() {
        human.push_str("Remaining:\n");
        for r in &mut left {
            r.sensitivity = RESIDUE
                .iter()
                .find_map(|&(kind, sensitivity, _)| (r.kind == kind).then_some(sensitivity));
            human.push_str(&format!(
                "    {} {} — {}\n",
                serde_json::to_value(r.kind)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default(),
                r.path_display,
                residue_description(r),
            ));
        }
    }
    let env = Envelope::ok(serde_json::json!({
        "rollback": rollback,
        "runtime_stopped": stopped,
        "purged": purged,
        "remaining": left,
        "quarantine": quarantine,
    }));
    Outcome::of(env).with_human(human)
}

/// `Request::Shutdown` on uninstall's own session (it negotiated `service-control/1`
/// and holds the uninstall fence until the runtime closes it), then wait (bounded)
/// until the advertisement is gone.
/// `false` unless the stop is confirmed: a refused or failed request, or a connection
/// lost before its answer (a `SERVICE_UNAVAILABLE` transport failure), is not a stop.
async fn stop_runtime<S: crate::cli::Session>(ctx: &Ctx, mut c: S) -> bool {
    let env = c.request(Request::Shutdown(ShutdownRequest {})).await;
    drop(c);
    if env.code != Code::Ok {
        return false;
    }
    let Ok(paths) = ctx.paths() else {
        return false;
    };
    // The endpoints close before the runtime removes its advertisement (instance.json),
    // so "no live instance" alone can be seen while the process is still finishing. A
    // graceful stop is the advertisement gone; an instance that stopped being live but
    // left its advertisement (it died) counts as stopped only once the wait is over.
    let deadline = Instant::now() + STOP_WAIT;
    let mut not_live = false;
    while Instant::now() < deadline {
        let dir = &paths.runtime_dir;
        if matches!(
            heimdall_runtime::instance::InstanceInfo::read_file(dir),
            Ok(None)
        ) {
            return true;
        }
        not_live = matches!(
            heimdall_runtime::instance::InstanceInfo::read_valid(dir),
            Ok(None)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    not_live
}

/// How the purge's last step ended ([`purge_after_stop`]).
enum PurgeEnd {
    /// The rollback is incomplete or a projection resource is not confirmed absent:
    /// not attempted (the existing `CONFIG_CONFLICT` refusals).
    Incomplete,
    /// ⟨ADR-0008 §17.31 item 1 (W5-C01)⟩ Refused, nothing deleted: the runtime's stop
    /// was not confirmed, or its instance lock could not be taken
    /// (`SERVICE_UNAVAILABLE`, [`not_purged`]; the message).
    Unavailable(&'static str),
    /// Refused under the lock, nothing deleted: the outstanding obligations are not
    /// the confirmed ones (or could not be read: listed as none).
    Changed(Inventory),
    /// Refused under the lock, nothing deleted: the bundle no longer passes its check.
    Bundle(Outcome),
    /// Every check passed under the lock; the deletion's own result (⟨audit C1⟩ on a
    /// failure part-way, the entries left at quarantine names), and ⟨W4B-3⟩ why the logs
    /// beside the state directory were kept, when they were
    /// ([`crate::purge_sweep::Anchors::logs_kept`]).
    Purged(
        Result<(), crate::purge_sweep::QuarantineError>,
        Option<String>,
    ),
    /// ⟨ADR-0008 §17.34 item 1⟩ Refused, nothing deleted, but these entries could not be
    /// renamed back from quarantine (their exact paths).
    Stuck(Vec<PathBuf>),
    /// ⟨ADR-0008 §17.36 item 1⟩ Refused as the inner end says, the state database
    /// restored as its recovery copy, the original family kept in quarantine (these
    /// paths).
    Kept(Box<PurgeEnd>, Vec<PathBuf>),
}

/// The stop was not confirmed (the request was refused or failed, the connection was
/// lost before its answer, or the runtime was still live at the end of the wait).
const NOT_STOPPED: &str = "--purge-state refused: the runtime did not confirm its shutdown (the shutdown request failed or its connection was lost), so it could still be writing; nothing was purged: the state database, the backups and every recovery record are kept. Stop the runtime (`heimdall service stop`) or wait for it to stop, then run `heimdall uninstall` again";

/// Another process (a replacement runtime) holds the instance lock.
const LOCK_HELD: &str = "--purge-state refused: a runtime started again while uninstall was running and holds this installation's instance lock, so it could be writing; nothing was purged: the state database, the backups and every recovery record are kept. Stop the runtime (`heimdall service stop`) or wait for it to stop, then run `heimdall uninstall` again";

/// The instance lock could not be taken (I/O).
const LOCK_FAILED: &str = "--purge-state refused: this installation's instance lock could not be taken, so a runtime could start and write; nothing was purged: the state database, the backups and every recovery record are kept. Run `heimdall uninstall --purge-state` again";

/// How long the purge waits for the runtime's instance lock after the confirmed stop:
/// a stopping runtime removes its advertisement before it releases the lock, so the
/// lock can still be held briefly; a lock still held at the end is a replacement.
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// The directories a purge sweeps: `<state>`, `<run>`, ⟨W4B-3⟩ the layout's log
/// directory, and the debug-only trusted top.
type PurgeDirs<'a> = (&'a Path, &'a Path, &'a Path, Option<&'a Path>);

/// ⟨ADR-0008 §17.31 item 1 (W5-C01)⟩ The purge's last step. Not attempted while the
/// rollback is incomplete (`ready` false); refused, deleting nothing, unless the
/// runtime's stop was confirmed (`stopped`); otherwise [`purge_locked`].
async fn purge_after_stop(
    stopped: bool,
    ready: bool,
    dirs: PurgeDirs<'_>,
    (confirmed, own): (&Inventory, &OwnChanges),
    args: &UninstallArgs,
    wait: Duration,
    paused: impl FnOnce(),
) -> PurgeEnd {
    if !ready {
        return PurgeEnd::Incomplete;
    }
    if !stopped {
        return PurgeEnd::Unavailable(NOT_STOPPED);
    }
    purge_locked(dirs, confirmed, own, args, wait, paused).await
}

/// ⟨ADR-0008 §17.31 item 1 (W5-C01)⟩ Under the runtime's own exclusive instance lock
/// (`<state>/service.lock`, [`heimdall_runtime::InstanceLock`], the lock runtime
/// start-up takes before it opens the store): the final inventory read, compared in
/// full with the confirmed one but for this uninstall's `own` retirements
/// ([`Inventory::unchanged_but_for`], §17.32 item 1), and the bundle's re-check, then
/// the deletion, then the release. While it is held no
/// runtime can start (start-up fails `AlreadyRunning` before it touches the state
/// database), so nothing can be written between the final read and the deletion; a
/// replacement runtime already holding it refuses the purge, deleting nothing.
///
/// The bundle is re-checked against the `confirmed` inventory (the file read again,
/// its digest looked up again in the database about to be deleted): this uninstall's
/// own retirements legitimately changed the CAs since.
///
/// The lock file itself is never deleted, and the lock is released only after the
/// deletion: unlinking a held lock file would let a start-up create a fresh file at
/// the same path and lock that one while this process still held the old one. After
/// the release a start-up finds no state database and begins a new installation.
///
/// `paused` runs between the final read and the deletion, with the lock held: tests
/// schedule a competing start-up there; the command passes a no-op (no test variable
/// reaches it).
async fn purge_locked(
    (state_dir, runtime_dir, log_dir, top): PurgeDirs<'_>,
    confirmed: &Inventory,
    own: &OwnChanges,
    args: &UninstallArgs,
    wait: Duration,
    paused: impl FnOnce(),
) -> PurgeEnd {
    use heimdall_runtime::service::STATE_DB_FILE;
    // ⟨§17.33 item 10 (audit B3)⟩ One anchored `<state>` (and `<run>`) for the lock, the
    // final read, the bundle check and the deletion. ⟨M08 U2b-1⟩ With the store's family
    // where the pointer names it (the current generation), anchored too.
    // ⟨W4B-3⟩ The log directory beside `<state>` too, anchored as a third root, or its logs
    // kept with the reason.
    let Ok(mut anchors) = crate::purge_sweep::Anchors::open(state_dir, runtime_dir, log_dir, top)
    else {
        return PurgeEnd::Unavailable(ROOTS_REFUSED);
    };
    let lock = match anchored_lock(&anchors, wait).await {
        Ok(lock) => lock,
        Err(why) => return PurgeEnd::Unavailable(why),
    };
    if anchors.verify(STATE_DB_FILE).is_err() {
        return PurgeEnd::Unavailable(ROOTS_REFUSED);
    }
    // ⟨§17.34 item 1 (W5-F01, F02)⟩ Quarantine every entry the purge removes (renamed to
    // random names in its anchored directory, each checked against its inspection), then
    // read and check the **quarantined** database, then delete only the quarantine names.
    let mut q = match anchors.quarantine(STATE_DB_FILE, || {}) {
        Ok(q) => q,
        Err(e) if !e.stuck.is_empty() => return PurgeEnd::Stuck(e.stuck),
        // ⟨§17.36 item 1⟩ A rollback journal: refused, nothing moved.
        Err(e) if e.cause.kind() == std::io::ErrorKind::InvalidData => {
            return PurgeEnd::Unavailable(JOURNAL_REFUSED);
        }
        Err(_) => return PurgeEnd::Unavailable(SWEEP_REFUSED),
    };
    // ⟨§17.36 item 1⟩ The database restored as its recovery copy alone (once written),
    // the original family kept; before the copy exists, the family stays in quarantine.
    let back = |q: crate::purge_sweep::Quarantine<'_>, end: PurgeEnd| {
        let (restored, left) = q.restore();
        if left.is_empty() {
            end
        } else if restored.iter().any(|p| p.ends_with(STATE_DB_FILE)) {
            PurgeEnd::Kept(Box::new(end), left)
        } else {
            PurgeEnd::Stuck(left)
        }
    };
    // ⟨audit C0⟩ One store, bound to the quarantined database (its `-wal` and `-shm`
    // held), for the final read and the bundle check; the read is confirmed to have
    // used exactly the held files before the store is dropped.
    #[cfg(test)]
    tests::final_read_hook(false);
    let read = q.read_db(
        |path| {
            let opened = Store::open_read_only_no_write(path, Arc::new(NoFaults));
            #[cfg(test)]
            tests::final_read_hook(true);
            opened
        },
        |store| final_checks(store, confirmed, own, args),
        // ⟨§17.36 item 1⟩ The recovery copy, from the same confirmed read-only connection.
        |store, out| store.as_ref().is_ok_and(|s| s.vacuum_into(out).is_ok()),
    );
    match read {
        Ok(None) => return back(q, PurgeEnd::Changed(Inventory::default())),
        Ok(Some((Some(end), _))) => return back(q, end),
        Ok(Some((None, Ok(())))) => {}
        Ok(Some((None, Err(_)))) => {
            return back(q, PurgeEnd::Unavailable(ROOTS_REFUSED));
        }
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            return back(q, PurgeEnd::Unavailable(JOURNAL_REFUSED));
        }
        Err(_) => return back(q, PurgeEnd::Unavailable(ROOTS_REFUSED)),
    }
    paused();
    // The roots still named, every quarantined entry still what was inspected: then
    // only the quarantine names are removed.
    if anchors.verify(STATE_DB_FILE).is_err() || q.validate().is_err() {
        return back(q, PurgeEnd::Unavailable(ROOTS_REFUSED));
    }
    // ⟨W5-I01 (§17.38)⟩ The recovery copy opens read-only on its own and reads before
    // any original is deleted.
    let deleted = q.delete(&copy_reads);
    // ⟨M08 U2b-1; ADR-0014 §3.6⟩ Then, still under the lock, every generation, the fenced
    // flat family, the intent and the pointer (last).
    let deleted = deleted.and_then(|()| anchors.remove_layout());
    drop(lock);
    PurgeEnd::Purged(deleted, anchors.logs_kept().map(str::to_owned))
}

/// The final read's checks on the quarantined database: `None` when they pass, else the
/// refusal (an unreadable database is listed as holding no obligations).
fn final_checks(
    store: &Result<Store, StoreError>,
    confirmed: &Inventory,
    own: &OwnChanges,
    args: &UninstallArgs,
) -> Option<PurgeEnd> {
    let Ok(store) = store else {
        return Some(PurgeEnd::Changed(Inventory::default()));
    };
    match Inventory::read_store(store) {
        Ok(now) if confirmed.unchanged_but_for(&now, own) => {}
        Ok(now) => return Some(PurgeEnd::Changed(now)),
        Err(_) => return Some(PurgeEnd::Changed(Inventory::default())),
    }
    let recorded = |sha: &str| {
        store
            .transaction(|tx| tx.bundle_digest_recorded_at(sha))
            .map_err(|_| ())
    };
    enrollment_refusal_with(confirmed, args, &recorded)
        .err()
        .map(PurgeEnd::Bundle)
}

/// ⟨ADR-0008 §17.33 item 11 (audit B6)⟩ Name the directories the purge swept (human and
/// JSON `purge_roots`): it sweeps this CLI's resolved `<state>` and `<run>`, so files a
/// runtime left under another runtime directory (another `XDG_RUNTIME_DIR`) stay, and
/// the owner can find them.
fn with_swept(out: &mut Outcome, state_dir: &Path, runtime_dir: &Path) {
    let home = home();
    let (state, run) = (shown(state_dir, &home), shown(runtime_dir, &home));
    if let serde_json::Value::Object(map) = &mut out.env.data {
        map.insert(
            "purge_roots".to_owned(),
            serde_json::json!({ "state_dir": state, "runtime_dir": run }),
        );
    }
    out.human.push_str(&format!(
        "Purge roots: state {state}, runtime {run} (files a runtime left under another runtime directory are not swept)\n"
    ));
}

/// ⟨W4B-3; ADR-0014 §3.4⟩ The purge kept the logs beside the state directory (`log_dir`)
/// because the directory failed a check (`why`): the human text names the reason. The logs
/// themselves are listed under what remains (`log`).
fn with_logs_kept(out: &mut Outcome, log_dir: &Path, why: &str) {
    out.human.push_str(&format!(
        "Logs kept in {}: {why}; nothing in it was deleted. Remove the logs by hand\n",
        shown(log_dir, &home())
    ));
}

/// ⟨ADR-0008 §17.34 item 1⟩ The purge refused and some entries could not be renamed back
/// from quarantine (listed with the refusal).
const QUARANTINE_STUCK: &str = "--purge-state refused: an entry changed between its inspection and its deletion, so nothing was deleted; some entries could not be renamed back from their quarantine names and are listed below. Rename each back, then run `heimdall uninstall --purge-state` again";

/// ⟨audit C1⟩ The deletion failed part-way: what was not yet deleted (the state database
/// among it) was renamed back, and what could not be is listed.
const QUARANTINE_PARTIAL: &str = "--purge-state stopped part-way: a deletion failed after some entries were deleted. The entries listed below as renamed back are at their names again; the entries listed as left in quarantine are there now, each described as it is on disk. Move what is left back, or remove it, then run `heimdall uninstall --purge-state` again";

/// ⟨ADR-0008 §17.36 item 1⟩ The state database has a rollback journal.
const JOURNAL_REFUSED: &str = "--purge-state refused: the state database has a rollback journal (`state.db-journal`), which Heimdall's WAL-mode store never leaves, so it may hold changes that were never validated; nothing was purged and no connection rolled it back: the state database and its files are kept as they are. Find out what wrote it, move it aside, then run `heimdall uninstall --purge-state` again";

/// ⟨ADR-0008 §17.33 item 10⟩ The anchored roots could not be established or changed.
const ROOTS_REFUSED: &str = "--purge-state refused: the state or runtime directory, or one of its parent directories, is a link, is not this user's, or was replaced while uninstall was running; nothing was purged: the state database, the backups and every recovery record are kept. Run `heimdall uninstall --purge-state` again";

/// ⟨ADR-0008 §17.33 items 4, 10⟩ The sweep refused (a link or reparse point, a database
/// file that is not a regular file) or failed.
const SWEEP_REFUSED: &str = "--purge-state refused: the deletion met a link, a reparse point or an unexpected file inside the state or runtime directory and stopped; it never follows one. Remove it, then run `heimdall uninstall --purge-state` again";

/// Take `service.lock` through the anchored `<state>`, waiting at most `wait` while
/// another process holds it ([`LOCK_WAIT`]).
async fn anchored_lock(
    anchors: &crate::purge_sweep::Anchors,
    wait: Duration,
) -> Result<crate::purge_sweep::LockGuard, &'static str> {
    let deadline = Instant::now() + wait;
    loop {
        match anchors.try_lock() {
            Ok(Some(lock)) => return Ok(lock),
            Ok(None) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok(None) => return Err(LOCK_HELD),
            Err(_) => return Err(LOCK_FAILED),
        }
    }
}

/// Take the runtime's instance lock for `state_dir` by path, waiting at most `wait` while
/// another process holds it (tests: whether the purge released it).
#[cfg(test)]
async fn instance_lock(
    state_dir: &Path,
    wait: Duration,
) -> Result<heimdall_runtime::InstanceLock, &'static str> {
    use heimdall_runtime::instance::InstanceError;
    let deadline = Instant::now() + wait;
    loop {
        match heimdall_runtime::InstanceLock::try_acquire(state_dir) {
            Ok(lock) => return Ok(lock),
            Err(InstanceError::AlreadyRunning) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(InstanceError::AlreadyRunning) => return Err(LOCK_HELD),
            Err(InstanceError::Io(_)) => return Err(LOCK_FAILED),
        }
    }
}

/// `SERVICE_UNAVAILABLE` (exit 5, retryable; no reason), effect `partial` (the
/// rollback and the stop happened; nothing was purged), keeping `out`'s report under
/// the error, with `heimdall uninstall --purge-state` as the next command.
fn not_purged(out: Outcome, message: &str) -> Outcome {
    // ⟨ADR-0008 §17.31 item 6⟩ an unconfirmed stop and a replacement runtime holding the
    // instance lock share the reason and the next step (the owner does the same thing);
    // the message says which case it was. A lock I/O failure stays reasonless.
    let unconfirmed_stop = message == NOT_STOPPED || message == LOCK_HELD;
    let mut error = heimdall_app::OpError::new(Code::ServiceUnavailable, message.to_owned())
        .with_effect(EffectStatus::Partial);
    if unconfirmed_stop {
        error = error.with_reason(reason::UNINSTALL_SHUTDOWN_UNCONFIRMED);
    }
    let refused =
        Outcome::of(output::error_value(error.into_envelope())).with_human(format!("{message}\n"));
    let mut refused = after_stop(out, refused);
    if let serde_json::Value::Object(map) = &mut refused.env.data {
        let (command, step) = if unconfirmed_stop {
            ("heimdall service stop", Some(SHUTDOWN_UNCONFIRMED_NEXT))
        } else {
            ("heimdall uninstall --purge-state", None)
        };
        map.insert(
            "next_command".to_owned(),
            serde_json::Value::String(command.to_owned()),
        );
        if let Some(step) = step {
            map.insert(
                "next_step".to_owned(),
                serde_json::Value::String(step.to_owned()),
            );
        }
    }
    refused
}

/// ⟨ADR-0008 §17.31 item 6⟩ The next step of `uninstall_shutdown_unconfirmed`.
const SHUTDOWN_UNCONFIRMED_NEXT: &str = "stop the runtime (`heimdall service stop`) or wait for it to stop, then run `heimdall uninstall` again";

/// A refusal raised after the stop: its effect is `partial` (the rollback and the stop
/// happened; nothing was purged), with `out`'s report (and human text) kept under it.
fn after_stop(out: Outcome, mut refused: Outcome) -> Outcome {
    if let serde_json::Value::Object(map) = &mut refused.env.data {
        if let Some(serde_json::Value::Object(error)) = map.get_mut("error") {
            error.insert(
                "effect_status".to_owned(),
                serde_json::to_value(EffectStatus::Partial).unwrap_or(serde_json::Value::Null),
            );
        }
        if let serde_json::Value::Object(data) = out.env.data {
            for (k, v) in data {
                map.entry(k).or_insert(v);
            }
        }
    }
    let human = std::mem::take(&mut refused.human);
    refused.with_human(format!("{}{human}", out.human))
}

/// ⟨ADR-0008 §17.32 item 7⟩ The directory of the environment's pair slots under the
/// state directory (`heimdall_localenv::projection::content::managed_slot_paths`:
/// `<state>/managed/<destination>/{key.pub,cert.pub}`).
#[cfg(test)]
const SLOT_DIR: &str = "managed";

/// ⟨ADR-0008 §17.32 item 7⟩ The binding endpoints' directory under the runtime
/// directory (`heimdall_credential::endpoints::BINDING_DIR`:
/// `<run>/b/<tag>/{agent.sock,key.pub,cert-*.pub,.generation}`).
#[cfg(test)]
const BINDING_DIR: &str = "b";

#[cfg(test)]
mod tests {
    use super::*;

    type FinalReadHook = Option<Box<dyn FnMut(bool)>>;

    thread_local! {
        static FINAL_READ_HOOK: std::cell::RefCell<FinalReadHook> =
            const { std::cell::RefCell::new(None) };
    }

    /// Called just before (`false`) and after (`true`) the purge's final read.
    pub(super) fn final_read_hook(after: bool) {
        FINAL_READ_HOOK.with(|h| {
            if let Some(f) = h.borrow_mut().as_mut() {
                f(after);
            }
        });
    }

    /// Scripted answers; an exhausted script is end of input.
    struct Script {
        answers: Vec<Answer>,
        shown: Vec<String>,
    }

    impl Prompter for Script {
        async fn ask(&mut self, text: &str) -> Answer {
            self.shown.push(text.to_owned());
            if self.answers.is_empty() {
                Answer::Eof
            } else {
                self.answers.remove(0)
            }
        }
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|_| unreachable!())
            .block_on(f)
    }

    fn ctx(stdin_tty: bool, non_interactive: bool) -> Ctx {
        Ctx {
            json: true,
            non_interactive,
            home: None,
            stdin_tty,
            request_epoch: None,
        }
    }

    fn discard() -> Discard {
        Discard {
            database: "~/state/state.db".to_owned(),
            bytes: 4096,
            counts: Ok(TableCounts {
                operations: 7,
                grants: 2,
                decisions: 1,
                identities: 3,
                destinations: 4,
                profiles: 5,
                events: 11,
                idempotency: 6,
            }),
            backups: vec!["~/state/backups/ssh_config.20260101T000000Z.orig".to_owned()],
            migration_backups: vec!["~/state/state.db.v12.backup".to_owned()],
            logs: (vec!["~/state/log/heimdall.log".to_owned()], true),
            kept: vec!["~/.ssh/config.hm-conflict-1".to_owned()],
            kept_remote: None,
            store_items: String::new(),
            remote_revocations: String::new(),
        }
    }

    /// ADR-0007 §12.31 item 1: only a typed yes confirms. Every other outcome of the
    /// prompt (no, end of input, an interruption, the timeout, unreadable input) is
    /// exit 3 `INTERACTION_REQUIRED` raised by this client: no `decision_ref`, effect
    /// `none`, and the message says everything is kept.
    #[test]
    fn purge_is_confirmed_only_by_a_typed_yes() {
        let attended = ctx(true, false);
        let mut yes = Script {
            answers: vec![Answer::Yes],
            shown: Vec::new(),
        };
        assert!(block_on(confirm_purge(&attended, &mut yes, discard)).is_ok());
        assert_eq!(yes.shown.len(), 1);
        for answer in [
            Answer::No,
            Answer::Eof,
            Answer::Interrupted,
            Answer::TimedOut,
            Answer::Unreadable,
        ] {
            let mut p = Script {
                answers: vec![answer],
                shown: Vec::new(),
            };
            let Err(out) = block_on(confirm_purge(&attended, &mut p, discard)) else {
                panic!("{answer:?} confirmed a purge");
            };
            assert_eq!(out.exit, ExitCode::InteractionRequired, "{answer:?}");
            assert_eq!(out.env.code, Code::InteractionRequired, "{answer:?}");
            assert!(
                out.env
                    .next
                    .as_ref()
                    .is_none_or(|n| n.decision_ref.is_none()),
                "{answer:?}: client-side, no decision_ref"
            );
            assert_eq!(out.env.data["error"]["effect_status"], "none", "{answer:?}");
            let message = out.env.data["error"]["message"]
                .as_str()
                .unwrap_or_default();
            assert!(
                message.contains("nothing was changed") && message.contains(answer.reason()),
                "{answer:?}: {message}"
            );
        }
    }

    /// A non-TTY stdin and `--non-interactive` (which is no stand-in for the typed
    /// answer here) refuse without reading the state or asking anything.
    #[test]
    fn purge_without_a_terminal_or_with_non_interactive_is_refused_unread_and_unasked() {
        for (tty, ni, why) in [
            (false, false, "stdin is not a terminal"),
            (true, true, "--non-interactive"),
            (false, true, "--non-interactive"),
        ] {
            let mut p = Script {
                answers: vec![Answer::Yes],
                shown: Vec::new(),
            };
            let read = std::cell::Cell::new(false);
            let result = block_on(confirm_purge(&ctx(tty, ni), &mut p, || {
                read.set(true);
                discard()
            }));
            let Err(out) = result else {
                panic!("tty={tty} ni={ni}: a purge was confirmed");
            };
            assert_eq!(out.exit, ExitCode::InteractionRequired);
            assert!(p.shown.is_empty(), "nothing is asked");
            assert!(!read.get(), "nothing is read");
            let message = out.env.data["error"]["message"]
                .as_str()
                .unwrap_or_default();
            assert!(message.contains(why), "{message}");
        }
    }

    /// The prompt lists everything the purge discards: the database with its size and
    /// every count, each backup, and the conflict and quarantine copies it leaves.
    #[test]
    fn the_purge_prompt_lists_the_database_counts_backups_and_kept_copies() {
        let text = discard().text();
        for needle in [
            "~/state/state.db (4096 bytes)",
            "operations: 7 (all states)",
            "grants: 2 (all states)",
            "decisions: 1 (all states)",
            "3 identities, 4 destinations, 5 profiles",
            "events: 11",
            "idempotency records: 6",
            "Backups of your original files (1):",
            "~/state/backups/ssh_config.20260101T000000Z.orig",
            "kept (a purge removes none",
            "~/.ssh/config.hm-conflict-1",
            "standing policies, the tombstones",
            // ⟨W4B-3⟩ The migration backups and the logs a purge deletes.
            "Migration backups of the state (old state with public metadata) (1):",
            "~/state/state.db.v12.backup",
            "Logs (1):",
            "~/state/log/heimdall.log",
        ] {
            assert!(text.contains(needle), "{needle}: {text}");
        }
        // ⟨W4B-3⟩ Logs outside the state directory are kept, with the reason.
        let mut outside = discard();
        outside.logs = (vec!["~/hh/log/heimdall.log".to_owned()], false);
        assert!(
            outside.text().contains(
                "Logs, kept (they are neither in the state directory nor beside it, where a purge deletes them; remove them by hand) (1):"
            ),
            "{}",
            outside.text()
        );
        let mut bare = discard();
        bare.backups.clear();
        bare.migration_backups.clear();
        bare.logs.0.clear();
        bare.kept.clear();
        bare.counts = Err("the records could not be read");
        let text = bare.text();
        assert!(
            text.contains("Backups of your original files: none"),
            "{text}"
        );
        assert!(
            text.contains("Conflict and quarantine copies: none"),
            "{text}"
        );
        assert!(
            text.contains(
                "operations, grants, decisions, catalog records, events and idempotency records: not counted (the records could not be read); they are discarded with it"
            ),
            "{text}"
        );
    }

    /// The counts come from the store read-only: a fresh store counts nothing, a
    /// missing or foreign file is reported by class without opening a writer.
    #[test]
    fn counts_are_read_from_the_store_without_writing() {
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let db = d.path().join("state.db");
        assert!(read_counts(&db).is_err(), "a missing file is not created");
        assert!(!db.exists());
        drop(Store::open(&db, Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}")));
        let before = std::fs::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_counts(&db), Ok(TableCounts::default()));
        assert_eq!(
            std::fs::read(&db).unwrap_or_else(|e| panic!("{e}")),
            before,
            "the read changed nothing"
        );
        std::fs::write(&db, b"not a database, not even close").unwrap_or_else(|e| panic!("{e}"));
        assert!(read_counts(&db).is_err());
    }

    #[test]
    fn resources_are_absent_only_when_desired_and_observed_absent() {
        let r =
            |d: &str, o: &str| serde_json::json!({"projections": [{"desired": d, "observed": o}]});
        assert!(resources_absent(&r("absent", "absent")));
        assert!(!resources_absent(&r("absent", "present")));
        assert!(!resources_absent(&r("absent", "unknown")));
        assert!(resources_absent(&serde_json::json!({"projections": []})));
    }

    #[test]
    fn an_empty_record_is_not_installed() {
        assert!(!installed(&serde_json::json!({"record": null})));
        assert!(!installed(
            &serde_json::json!({"record": {"items": {"ssh": {"files": [], "aliases": []}}}})
        ));
        assert!(installed(
            &serde_json::json!({"record": {"items": {"ssh": {"files": [{}], "aliases": []}}}})
        ));
    }

    #[test]
    fn quarantine_listing_removes_empty_dirs_and_lists_kept_entries() {
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let empty = d.path().join("a");
        let kept = d.path().join("b");
        std::fs::create_dir_all(empty.join(".hm-quarantine")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(kept.join(".hm-quarantine")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(kept.join(".hm-quarantine/managed_ssh-4-0011"), b"x")
            .unwrap_or_else(|e| panic!("{e}"));
        let listed = quarantine_listing(&[empty.clone(), kept.clone()], true);
        assert!(
            !empty.join(".hm-quarantine").exists(),
            "rmdir of the empty one"
        );
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["entries"][0]["reason"], "modified_after_exchange");
        assert!(
            listed[0]["entries"][0]["from"]
                .as_str()
                .unwrap_or("")
                .ends_with("ssh_config")
        );
    }

    /// A record of enrollment `n` in `state`, changed at `t0 + n` seconds.
    fn record(n: u8, state: heimdall_contract::enrollment::EnrollmentState) -> EnrollmentRecord {
        use heimdall_contract::ids::{AccountName, DestinationId, EnrollmentId, IdentityId};
        use heimdall_domain::enrollment::{
            ApprovedHostKey, ApprovedTarget, EnrollmentForm, ExistingAccessRecord, NoProxy,
            RegistryCanonical, RegistryRef, RegistryResolvedBy, marker_for,
        };
        let id = EnrollmentId::from_random_bytes([n; 16]);
        let account = AccountName::parse("deploy").unwrap_or_else(|e| panic!("{e}"));
        let at = t0()
            .checked_add(Duration::from_secs(u64::from(n)))
            .unwrap_or_else(|_| panic!("time"));
        EnrollmentRecord {
            marker: marker_for(&id),
            id,
            destination: DestinationId::parse(&format!("dst-lab{n}"))
                .unwrap_or_else(|e| panic!("{e}")),
            account: account.clone(),
            ca_fingerprint: ca(),
            form: EnrollmentForm::Account,
            registry: RegistryRef {
                path_display: "~/.ssh/authorized_keys".into(),
                resolved_by: RegistryResolvedBy::RemoteHome,
            },
            registry_canonical: RegistryCanonical {
                path: None,
                resolved_by: RegistryResolvedBy::RemoteHome,
            },
            line_sha256: "ab".repeat(32),
            target: ApprovedTarget {
                hostname: "example.invalid".into(),
                port: 22,
                user: account,
                proxy: NoProxy::None,
                host_key: ApprovedHostKey {
                    algorithm: "ssh-ed25519".into(),
                    key: "AAAAC3NzaC1lZDI1NTE5AAAAIhostfixture".into(),
                    fingerprint: "SHA256:hostfixture".into(),
                },
            },
            existing_access: ExistingAccessRecord {
                identity: IdentityId::from_random_bytes([n; 16]),
                endpoint: None,
                public_key_file: None,
            },
            hold: None,
            removal_origin: None,
            late_write: None,
            unmarked_lines: Vec::new(),
            state,
            verified_at: None,
            evidence: None,
            created_at: at,
            updated_at: at,
        }
    }

    fn t0() -> Timestamp {
        "2026-11-01T00:00:00Z"
            .parse()
            .unwrap_or_else(|_| panic!("timestamp"))
    }

    fn ca() -> CaFingerprint {
        CaFingerprint::parse(&format!("SHA256:{}", "A".repeat(43)))
            .unwrap_or_else(|e| panic!("{e}"))
    }

    fn inventory(open: Vec<EnrollmentRecord>) -> Inventory {
        Inventory {
            last_change: open.iter().map(|r| r.updated_at).max(),
            cas: vec![(ca(), CaState::Active)],
            open,
            ..Inventory::default()
        }
    }

    /// A bundle created at `at`, listing `records` (each in its state).
    fn bundle(at: Timestamp, records: &[EnrollmentRecord], redacted: bool) -> Vec<u8> {
        bundle_with(at, records, &[], redacted)
    }

    /// [`bundle`] with `foreign` removals too (each by its descriptor and state).
    fn bundle_with(
        at: Timestamp,
        records: &[EnrollmentRecord],
        foreign: &[ForeignRemovalRecord],
        redacted: bool,
    ) -> Vec<u8> {
        let foreign_removals: Vec<serde_json::Value> = foreign
            .iter()
            .map(|f| {
                serde_json::json!({
                    "marker": f.target.marker,
                    "local_alias": f.target.local_alias,
                    "bundle_destination_id": f.target.bundle_destination_id,
                    "hostname": f.target.bundle_hostname,
                    "port": f.target.bundle_port,
                    "account": f.target.account.as_str(),
                    "ca_public_key": f.target.ca_public_key,
                    "line_sha256": f.target.line_sha256,
                    "registry": f.target.registry,
                    "form": f.target.form,
                    "state": f.state.as_str(),
                })
            })
            .collect();
        let enrollments: Vec<serde_json::Value> = records
            .iter()
            .map(|r| {
                let mut v = serde_json::json!({
                    "marker": r.marker,
                    "destination_id": r.destination.as_str(),
                    "alias": "lab",
                    "account": "deploy",
                    "registry": {"resolved_by": "remote_home"},
                    "registry_path_display": "~/.ssh/authorized_keys",
                    "form": "account",
                    "state": r.state.as_str(),
                    "ca_fingerprint": r.ca_fingerprint.as_str(),
                    "ca_public_key": "ssh-ed25519 AAAA",
                    "line_sha256": r.line_sha256,
                });
                if let (Some(l), serde_json::Value::Object(map)) = (&r.late_write, &mut v) {
                    map.insert(
                        "late_write".to_owned(),
                        serde_json::json!({ "not_after_remote": l.not_after_remote }),
                    );
                }
                v
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({
            "schema": RECOVERY_BUNDLE_SCHEMA,
            "created_at": at,
            "redacted": redacted,
            "cas": [{
                "fingerprint": ca().as_str(),
                "public_key": "ssh-ed25519 AAAA",
                "backup_sha256": "00".repeat(32),
                "backup_created_at": t0(),
                "state": "active",
            }],
            "enrollments": enrollments,
            "foreign_removals": foreign_removals,
            "instructions": [],
        }))
        .unwrap_or_default()
    }

    /// §17.25 item 8: a bundle is fresh only when its content is (written at or after
    /// the last change, every CA and remaining enrollment in its state, unredacted) and
    /// its SHA-256 is one this installation recorded. A stale, partial, other-state or
    /// redacted one is refused whatever the record; an unrecorded or unreadable record
    /// refuses a fresh one.
    #[test]
    fn a_bundle_is_fresh_only_with_fresh_content_and_a_recorded_digest() {
        use heimdall_contract::enrollment::EnrollmentState as S;
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let live = record(1, S::Verified);
        let other = record(2, S::AppliedUnverified);
        let inv = inventory(vec![live.clone(), other.clone()]);
        let late = t0()
            .checked_add(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("time"));
        let write = |name: &str, bytes: Vec<u8>| {
            let p = d.path().join(name);
            std::fs::write(&p, &bytes).unwrap_or_else(|e| panic!("{e}"));
            (p, heimdall_issuer::backup::sha256_hex(&bytes))
        };
        let any = |_: &str| Ok(Some(t0()));
        let none = |_: &str| Ok(None);
        let broken = |_: &str| Err(());
        let (fresh, digest) = write("fresh", bundle(late, &[live.clone(), other.clone()], false));
        let exact = |sha: &str| Ok((sha == digest).then(t0));
        assert_eq!(check_bundle(&inv, &fresh, &exact), Ok(()));
        for (record, why) in [
            (
                &none as DigestRecord<'_>,
                "recorded no bundle with that SHA-256",
            ),
            (&broken, "cannot be read"),
        ] {
            let Err((w, r)) = check_bundle(&inv, &fresh, record) else {
                panic!("an unrecorded digest was accepted");
            };
            assert_eq!(r, reason::BUNDLE_REQUIRED);
            assert!(w.contains(why), "{w}");
        }
        // The same content with one byte changed is another file: not recorded.
        let mut edited = std::fs::read(&fresh).unwrap_or_else(|e| panic!("{e}"));
        edited.push(b'\n');
        let (edited, _) = write("edited", edited);
        assert!(
            check_bundle(&inv, &edited, &exact).is_err_and(|(_, r)| r == reason::BUNDLE_REQUIRED)
        );
        let (at_change, _) = write(
            "at",
            bundle(other.updated_at, &[live.clone(), other.clone()], false),
        );
        assert_eq!(check_bundle(&inv, &at_change, &any), Ok(()));
        let (stale, _) = write(
            "stale",
            bundle(live.updated_at, &[live.clone(), other.clone()], false),
        );
        assert!(
            check_bundle(&inv, &stale, &any)
                .is_err_and(|(w, r)| { r == reason::BUNDLE_REQUIRED && w.contains("predates") })
        );
        let (partial, _) = write("partial", bundle(late, std::slice::from_ref(&live), false));
        assert!(
            check_bundle(&inv, &partial, &any).is_err_and(|(_, r)| r == reason::BUNDLE_REQUIRED)
        );
        let mut moved = other.clone();
        moved.state = S::Removing;
        let (wrong, _) = write("wrong", bundle(late, &[live.clone(), moved], false));
        assert!(check_bundle(&inv, &wrong, &any).is_err_and(|(_, r)| r == reason::BUNDLE_REQUIRED));
        // A CA whose state changed since (no time of its own): partial.
        let mut retiring = inventory(vec![live.clone(), other.clone()]);
        retiring.cas = vec![(ca(), CaState::Retiring)];
        assert!(
            check_bundle(&retiring, &fresh, &any)
                .is_err_and(|(w, r)| { r == reason::BUNDLE_REQUIRED && w.contains("every CA") })
        );
        let (redacted, _) = write("redacted", bundle(late, &[live, other], true));
        assert!(
            check_bundle(&inv, &redacted, &any).is_err_and(|(_, r)| r == reason::BUNDLE_REDACTED)
        );
        let big = d.path().join("big");
        let f = std::fs::File::create(&big).unwrap_or_else(|e| panic!("{e}"));
        f.set_len(BUNDLE_MAX + 1).unwrap_or_else(|e| panic!("{e}"));
        assert!(check_bundle(&inv, &big, &any).is_err_and(|(w, _)| w.contains("cannot be read")));
    }

    /// D4 item 6: a plain uninstall with enrollments that are not final goes on only
    /// after a typed yes; the prompt lists each marker and offers `enroll remove`.
    /// Every other answer, a non-TTY stdin and `--non-interactive` refuse (exit 3, no
    /// `decision_ref`), listing them.
    #[test]
    fn a_plain_uninstall_with_live_enrollments_needs_a_typed_yes() {
        use heimdall_contract::enrollment::EnrollmentState as S;
        let live = record(1, S::Verified);
        let inv = inventory(vec![live.clone()]);
        let mut yes = Script {
            answers: vec![Answer::Yes],
            shown: Vec::new(),
        };
        assert!(block_on(confirm_plain(&ctx(true, false), &mut yes, &inv, false)).is_ok());
        assert!(yes.shown[0].contains(&live.marker), "{}", yes.shown[0]);
        assert!(yes.shown[0].contains(ENROLL_REMOVE), "{}", yes.shown[0]);
        for (c, answers) in [
            (ctx(true, false), vec![Answer::No]),
            (ctx(true, false), vec![Answer::Eof]),
            (ctx(true, false), vec![Answer::Interrupted]),
            (ctx(true, false), vec![Answer::TimedOut]),
            (ctx(false, false), vec![Answer::Yes]),
            (ctx(true, true), vec![Answer::Yes]),
        ] {
            let mut p = Script {
                answers,
                shown: Vec::new(),
            };
            let Err(out) = block_on(confirm_plain(&c, &mut p, &inv, false)) else {
                panic!("acknowledged without a typed yes");
            };
            assert_eq!(out.exit, ExitCode::InteractionRequired);
            assert!(
                out.env
                    .next
                    .as_ref()
                    .is_none_or(|n| n.decision_ref.is_none())
            );
            assert_eq!(
                out.env.data["enrollments"][0]["marker"],
                live.marker.as_str()
            );
            assert!(out.human.contains(&live.marker));
            assert!(
                out.env.data["error"]["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("--keep-remote-enrollments")),
                "the scripted acknowledgement is named"
            );
        }
        // §17.25 item 11: `--keep-remote-enrollments` is the explicit acknowledgement,
        // with no terminal and under `--non-interactive`; nothing is asked.
        for c in [ctx(false, false), ctx(true, true), ctx(false, true)] {
            let mut p = Script {
                answers: Vec::new(),
                shown: Vec::new(),
            };
            assert!(block_on(confirm_plain(&c, &mut p, &inv, true)).is_ok());
            assert!(p.shown.is_empty(), "nothing is asked");
        }
    }

    /// D4 item 6: the store item's fate lines name the item and the reason, or the
    /// deletion command with the backup reminder.
    #[test]
    fn store_item_lines_name_the_item_and_the_fate() {
        let item = |fate, locator: Option<&str>| StoreItem {
            ca: ca(),
            state: CaState::Active,
            store_kind: StoreKind::MacosLoginKeychain,
            locator: locator.map(str::to_owned),
            backup_created_at: t0(),
            fate,
            retire: None,
        };
        let kept = item_line(&item(
            Fate::KeptLive(vec!["heimdall:enr_x".into()]),
            Some("L1"),
        ));
        assert!(
            kept.starts_with("kept: the macos_login_keychain item L1 of CA SHA256:"),
            "{kept}"
        );
        assert!(
            kept.contains("heimdall:enr_x") && kept.contains("not final"),
            "{kept}"
        );
        let offered = item_line(&item(Fate::DeletionOffered, Some("L1")));
        assert!(
            offered.contains("heimdall issuer retire SHA256:"),
            "{offered}"
        );
        assert!(offered.contains("destroy the offline backup"), "{offered}");
        let unrecorded = item_line(&item(Fate::KeptUnrecorded, None));
        assert!(unrecorded.contains("locator not recorded"), "{unrecorded}");
        let retired = item_line(&item(Fate::Retired, Some("L1")));
        assert!(
            retired.starts_with("deleted: the macos_login_keychain item L1"),
            "{retired}"
        );
        assert!(retired.contains("destroy the offline backup"), "{retired}");
    }

    /// A session that records what it is sent and refuses everything.
    #[derive(Default)]
    struct Recorder {
        sent: Vec<String>,
    }

    impl crate::cli::Session for Recorder {
        async fn request(&mut self, request: Request) -> Envelope<serde_json::Value> {
            self.sent.push(request.kind().to_owned());
            crate::setup_cmd::failure(Code::ServiceUnavailable, "fixture: refused", None)
        }
        async fn attend(&mut self) -> Envelope<serde_json::Value> {
            self.sent.push("attend".to_owned());
            crate::setup_cmd::failure(Code::ServiceUnavailable, "fixture: refused", None)
        }
    }

    /// ADR-0008 §17.25 item 9: an offered item is retired inline through the one retire
    /// entry on an interactive terminal (here the entry's first step, `Attend`, is sent
    /// and refused, so the item stays offered with the entry's own stop); without a
    /// terminal or under `--non-interactive`, nothing is sent and the item stays offered
    /// with the reason. Kept items are never touched.
    #[test]
    fn offered_store_items_are_retired_inline_only_on_a_terminal() {
        let item = |fate| StoreItem {
            ca: ca(),
            state: CaState::Active,
            store_kind: StoreKind::MacosLoginKeychain,
            locator: Some("L1".to_owned()),
            backup_created_at: t0(),
            fate,
            retire: None,
        };
        let inv = || Inventory {
            items: vec![
                item(Fate::DeletionOffered),
                item(Fate::KeptLive(vec!["heimdall:enr_x".into()])),
            ],
            ..Inventory::default()
        };
        for (c, why) in [
            (ctx(false, false), "stdin is not a terminal"),
            (ctx(true, true), "--non-interactive"),
        ] {
            let mut s = Recorder::default();
            let mut p = Script {
                answers: vec![Answer::Yes],
                shown: Vec::new(),
            };
            let mut inv = inv();
            block_on(retire_offered(&mut s, &mut p, &c, &mut inv));
            assert!(s.sent.is_empty(), "nothing is sent: {:?}", s.sent);
            assert!(p.shown.is_empty());
            assert!(
                matches!(&inv.items[0].retire, Some(RetireRun::NotRun(w)) if w.contains(why)),
                "{:?}",
                inv.items[0]
            );
            assert_eq!(inv.items[0].fate, Fate::DeletionOffered);
            assert!(inv.items[1].retire.is_none());
            let json = inv.store_items_json();
            assert_eq!(json[0]["retire"]["ran"], false);
            assert_eq!(
                json[0]["command"],
                format!("heimdall issuer retire {}", ca().as_str())
            );
        }
        let mut s = Recorder::default();
        let mut p = Script {
            answers: vec![Answer::Yes],
            shown: Vec::new(),
        };
        let mut inv = inv();
        let own = block_on(retire_offered(&mut s, &mut p, &ctx(true, false), &mut inv));
        // ⟨audit A3⟩ The run is observed before and after (`issuer.status`); both
        // unreadable here, so no own change is recorded.
        assert_eq!(
            s.sent,
            vec![
                "issuer.status".to_owned(),
                "attend".to_owned(),
                "issuer.status".to_owned()
            ],
            "the entry ran inline, observed before and after"
        );
        assert!(own.is_empty());
        let Some(RetireRun::Stopped { code, message, .. }) = &inv.items[0].retire else {
            panic!("{:?}", inv.items[0]);
        };
        assert_eq!(*code, Code::ServiceUnavailable);
        assert!(message.contains("fixture: refused"), "{message}");
        assert_eq!(inv.items[0].fate, Fate::DeletionOffered);
        assert!(inv.items[1].retire.is_none(), "a kept item is not retired");
        assert_eq!(inv.store_items_json()[0]["retire"]["ran"], true);
    }

    /// A foreign system-form removal `n`, `planned` (its public descriptor only).
    fn foreign(n: u8) -> ForeignRemovalRecord {
        use heimdall_contract::enrollment::{
            EnrollmentForm, EnrollmentState, ForeignRemovalTarget, RegistryCanonical,
        };
        use heimdall_contract::ids::{AccountName, ForeignRemovalId, OperationId};
        use heimdall_domain::enrollment::RegistryResolvedBy;
        ForeignRemovalRecord {
            id: ForeignRemovalId::from_random_bytes([n; 16]),
            target: ForeignRemovalTarget {
                local_alias: format!("lab{n}"),
                bundle_destination_id: format!("dst-other{n}"),
                bundle_hostname: "example.invalid".into(),
                bundle_port: 22,
                account: AccountName::parse("deploy").unwrap_or_else(|e| panic!("{e}")),
                marker: format!("heimdall:enr_{}", "f".repeat(32)),
                ca_public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIforeign".into(),
                line_sha256: "cd".repeat(32),
                registry: RegistryCanonical {
                    path: None,
                    resolved_by: RegistryResolvedBy::RemoteHome,
                },
                form: EnrollmentForm::System,
            },
            state: EnrollmentState::Planned,
            operation: OperationId::from_random_bytes([n; 16]),
            created_at: t0(),
            removal_origin: None,
        }
    }

    /// A fresh state database in `d` with `seed` applied.
    fn database(
        d: &Path,
        seed: impl FnOnce(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()>,
    ) -> PathBuf {
        let db = d.join("state.db");
        let store = Store::open(&db, Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store.transaction(seed).unwrap_or_else(|e| panic!("{e}"));
        db
    }

    /// A purge with no acknowledgement and no bundle.
    fn plain_purge() -> UninstallArgs {
        UninstallArgs {
            keep_remote_enrollments: false,
            purge_state: true,
            bundle: None,
        }
    }

    /// `uninstall_purge_refuses_abandoned_foreign_system_form_removal` (ADR-0008 §17.27
    /// item 1, W5-R01, the reviewer's probe): a foreign system-form removal moved to
    /// `manual_removal_pending` and then abandoned (still `pending_until_line_removed`)
    /// is read by the real inventory and refuses a purge without the acknowledgement
    /// (`CONFIG_CONFLICT`) or without a bundle (`bundle_required`), listed by its
    /// descriptor.
    #[test]
    fn uninstall_purge_refuses_abandoned_foreign_system_form_removal() {
        use heimdall_contract::enrollment::EnrollmentState as S;
        use heimdall_domain::enrollment::EnrollmentEventKind as K;
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let f = foreign(4);
        let db = database(d.path(), |tx| {
            tx.insert_foreign_removal(&f)?;
            let mut r = tx
                .transition_foreign_removal(S::Planned, K::ManualRemovalConfirmed, &f)?
                .unwrap_or_else(|e| panic!("{e:?}"));
            r = tx
                .transition_foreign_removal(r.state, K::OwnerAbandon, &r)?
                .unwrap_or_else(|e| panic!("{e:?}"));
            assert_eq!(r.state, S::Abandoned);
            Ok(())
        });
        let inv = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(inv.foreign.len(), 1, "{inv:?}");
        assert!(!inv.clear());
        let Err(out) = enrollment_refusal(&inv, &plain_purge(), &db) else {
            panic!("an abandoned foreign removal let a purge through");
        };
        assert_eq!(out.env.code, Code::ConfigConflict);
        assert_eq!(
            out.env.data["foreign_removals"][0]["marker"],
            f.target.marker.as_str()
        );
        assert_eq!(out.env.data["foreign_removals"][0]["state"], "abandoned");
        assert!(
            out.human.contains("pending_until_line_removed"),
            "{}",
            out.human
        );
        let keep = UninstallArgs {
            keep_remote_enrollments: true,
            ..plain_purge()
        };
        let Err(out) = enrollment_refusal(&inv, &keep, &db) else {
            panic!("no bundle was needed");
        };
        assert_eq!(out.env.data["error"]["reason"], reason::BUNDLE_REQUIRED);
    }

    /// `uninstall_purge_refuses_withdrawn_late_write` (ADR-0008 §17.27 item 1, W5-R02,
    /// the reviewer's probe): a `withdrawn` record (final) whose `late_write` residual
    /// is unresolved, with a remote not-after still ahead and one already passed with no
    /// absence observed since, is outstanding: listed with its residual and refusing a
    /// purge without acknowledgement or bundle. A final record without it is not.
    #[test]
    fn uninstall_purge_refuses_withdrawn_late_write() {
        use heimdall_contract::enrollment::EnrollmentState as S;
        use heimdall_domain::enrollment::LateWrite;
        let now = Timestamp::now().as_second();
        for not_after in [now + 3600, now - 3600] {
            let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
            let mut late = record(1, S::Withdrawn);
            late.late_write = Some(LateWrite {
                step_token: "ab".repeat(16),
                not_after_remote: not_after,
            });
            let quiet = record(2, S::Withdrawn);
            let db = database(d.path(), |tx| {
                tx.insert_issuer(&issuer())?;
                tx.seed_enrollment(&late)?;
                tx.seed_enrollment(&quiet)
            });
            let inv = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(
                inv.open.iter().map(|r| &r.marker).collect::<Vec<_>>(),
                vec![&late.marker],
                "only the unresolved residual is outstanding"
            );
            let Err(out) = enrollment_refusal(&inv, &plain_purge(), &db) else {
                panic!("a withdrawn record with a late write let a purge through");
            };
            assert_eq!(out.env.code, Code::ConfigConflict);
            assert_eq!(
                out.env.data["enrollments"][0]["late_write"]["not_after_remote"],
                not_after
            );
            assert!(out.human.contains("late_write"), "{}", out.human);
        }
    }

    fn issuer() -> heimdall_store::IssuerRecord {
        heimdall_store::IssuerRecord {
            ca_fingerprint: ca(),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIfixture0".into(),
            state: CaState::Active,
            store_kind: StoreKind::LinuxSecretService,
            backup_sha256: "00".repeat(32),
            backup_created_at: t0(),
            restored_without_log: false,
            created_at: t0(),
            retired_at: None,
        }
    }

    /// ADR-0008 §17.27 item 1: the bundle's content check covers the outstanding
    /// foreign removals (descriptor and state) and each unresolved late write.
    #[test]
    fn a_bundle_lists_outstanding_foreign_removals_and_late_writes() {
        use heimdall_contract::enrollment::EnrollmentState as S;
        use heimdall_domain::enrollment::LateWrite;
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let mut late = record(1, S::Withdrawn);
        late.late_write = Some(LateWrite {
            step_token: "ab".repeat(16),
            not_after_remote: 1_900_000_000,
        });
        let mut abandoned = foreign(3);
        abandoned.state = S::Abandoned;
        let mut inv = inventory(vec![late.clone()]);
        inv.foreign = vec![abandoned.clone()];
        let at = t0()
            .checked_add(Duration::from_secs(60))
            .unwrap_or_else(|_| panic!("time"));
        let any = |_: &str| Ok(Some(t0()));
        let write = |name: &str, bytes: Vec<u8>| {
            let p = d.path().join(name);
            std::fs::write(&p, &bytes).unwrap_or_else(|e| panic!("{e}"));
            p
        };
        let full = write(
            "full",
            bundle_with(
                at,
                std::slice::from_ref(&late),
                std::slice::from_ref(&abandoned),
                false,
            ),
        );
        assert_eq!(check_bundle(&inv, &full, &any), Ok(()));
        let no_foreign = write("nf", bundle(at, std::slice::from_ref(&late), false));
        assert!(
            check_bundle(&inv, &no_foreign, &any)
                .is_err_and(|(w, r)| r == reason::BUNDLE_REQUIRED && w.contains("foreign removal"))
        );
        let mut planned = abandoned.clone();
        planned.state = S::Planned;
        let other_state = write(
            "os",
            bundle_with(at, std::slice::from_ref(&late), &[planned], false),
        );
        assert!(check_bundle(&inv, &other_state, &any).is_err());
        let mut quiet = late.clone();
        quiet.late_write = None;
        let no_late = write("nl", bundle_with(at, &[quiet], &[abandoned], false));
        assert!(
            check_bundle(&inv, &no_late, &any)
                .is_err_and(|(w, _)| w.contains("every remaining enrollment"))
        );
    }

    /// A session answering the fence's requests (`acquire`: `acquired`), recording
    /// every request kind it is sent.
    struct FenceSession {
        acquired: Envelope<serde_json::Value>,
        sent: Vec<String>,
        /// Run once, between the fence's acquisition and the inventory's re-read.
        between: Option<Box<dyn FnOnce()>>,
    }

    impl crate::cli::Session for FenceSession {
        async fn request(&mut self, request: Request) -> Envelope<serde_json::Value> {
            self.sent.push(request.kind().to_owned());
            match request {
                Request::UninstallFence(UninstallFenceRequest::Acquire) => {
                    if let Some(f) = self.between.take() {
                        f();
                    }
                    self.acquired.clone()
                }
                _ => Envelope::ok(serde_json::json!({ "fence": "released" })),
            }
        }
        async fn attend(&mut self) -> Envelope<serde_json::Value> {
            Envelope::ok(serde_json::json!({}))
        }
    }

    /// `uninstall_revalidates_under_the_fence` (ADR-0008 §17.27 item 2, W5-S01): after
    /// the confirmation the fence is acquired first; an inventory that changed since
    /// (here an enrollment admitted while the owner was reading the prompt) is
    /// `uninstall_inventory_changed` (`CAPABILITY_UNAVAILABLE`, exit 4, effect `none`,
    /// listing it as it is now, naming `heimdall uninstall`), and the fence is released.
    /// An unchanged inventory goes on with the fence held; a refused acquisition stops
    /// with nothing else sent.
    #[test]
    fn uninstall_revalidates_under_the_fence() {
        use heimdall_contract::enrollment::EnrollmentState as S;
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let db = database(d.path(), |tx| tx.insert_issuer(&issuer()));
        let confirmed = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert!(confirmed.clear());
        let ok = || Envelope::ok(serde_json::json!({ "fence": "held" }));
        // Unchanged: on, fence held (no release sent).
        let mut s = FenceSession {
            acquired: ok(),
            sent: Vec::new(),
            between: None,
        };
        assert!(
            block_on(fence_and_revalidate(
                &mut s,
                &db,
                &confirmed,
                true,
                &plain_purge()
            ))
            .is_ok()
        );
        assert_eq!(s.sent, vec!["uninstall_fence.acquire".to_owned()]);
        // An enrollment admitted after the confirmation: refused, released.
        let admitted = record(5, S::Planned);
        let db2 = db.clone();
        let r2 = admitted.clone();
        let mut s = FenceSession {
            acquired: ok(),
            sent: Vec::new(),
            between: Some(Box::new(move || {
                let store = Store::open(&db2, Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
                store
                    .transaction(|tx| tx.seed_enrollment(&r2))
                    .unwrap_or_else(|e| panic!("{e}"));
            })),
        };
        let Err(out) = block_on(fence_and_revalidate(
            &mut s,
            &db,
            &confirmed,
            true,
            &plain_purge(),
        )) else {
            panic!("a changed inventory was not refused");
        };
        assert_eq!(out.exit, ExitCode::Denied, "exit 4");
        assert_eq!(out.env.code, Code::CapabilityUnavailable);
        assert_eq!(
            out.env.data["error"]["reason"],
            reason::UNINSTALL_INVENTORY_CHANGED
        );
        assert_eq!(out.env.data["error"]["effect_status"], "none");
        assert_eq!(
            out.env.data["enrollments"][0]["marker"],
            admitted.marker.as_str()
        );
        assert_eq!(out.env.data["next_command"], "heimdall uninstall");
        assert_eq!(
            s.sent,
            vec![
                "uninstall_fence.acquire".to_owned(),
                "uninstall_fence.release".to_owned()
            ],
            "the fence is lifted after the refusal"
        );
        // A refused acquisition (another uninstall holds it): nothing else is sent.
        let mut s = FenceSession {
            acquired: crate::setup_cmd::failure(
                Code::ServiceUnavailable,
                "another uninstall holds the fence",
                Some(reason::UNINSTALL_IN_PROGRESS),
            ),
            sent: Vec::new(),
            between: None,
        };
        let Err(out) = block_on(fence_and_revalidate(
            &mut s,
            &db,
            &confirmed,
            true,
            &plain_purge(),
        )) else {
            panic!("a refused fence went on");
        };
        assert_eq!(out.env.code, Code::ServiceUnavailable);
        assert_eq!(s.sent, vec!["uninstall_fence.acquire".to_owned()]);
    }

    // --- ADR-0008 §17.31 item 1 (W5-C01): the purge holds the runtime's instance lock ---

    /// A disposable state directory (owner-only, whatever the umask) with a fresh state
    /// database holding one CA, and the inventory the owner confirmed.
    fn state_dir() -> (tempfile::TempDir, PathBuf, Inventory) {
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap_or_else(|e| panic!("{e}"));
        }
        let state = d.path().join("state");
        // The runtime directory beside it, owner-only as `Paths::ensure` makes it.
        let run = d.path().join("run");
        // ⟨M08 W3; PC job 63⟩ On Windows the directories come from `Paths::ensure` itself,
        // so the state directory gets its protected owner-only DACL. A plain `create_dir`
        // inherits TEMP's ACL, which on a host whose TEMP grants another principal access is
        // refused by the runtime's start check (`state_dir_unsafe`), correctly.
        #[cfg(windows)]
        heimdall_runtime::Paths {
            config_dir: d.path().join("config"),
            state_dir: state.clone(),
            runtime_dir: run.clone(),
            log_dir: d.path().join("log"),
        }
        .ensure()
        .unwrap_or_else(|e| panic!("{e}"));
        #[cfg(not(windows))]
        for dir in [&state, &run] {
            std::fs::create_dir(dir).unwrap_or_else(|e| panic!("{e}"));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                    .unwrap_or_else(|e| panic!("{e}"));
            }
        }
        let db = database(&state, |tx| tx.insert_issuer(&issuer()));
        std::fs::create_dir(state.join("backups")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(state.join("backups").join("ssh_config.orig"), b"Host x\n")
            .unwrap_or_else(|e| panic!("{e}"));
        let confirmed = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert!(confirmed.clear());
        (d, state, confirmed)
    }

    fn db_of(state: &Path) -> PathBuf {
        // ⟨M08 U2b-1⟩ The store the pointer names (the flat one before any runtime start).
        heimdall_store::layout::db_path(state).unwrap_or_else(|e| panic!("{e}"))
    }

    /// The runtime directory beside a test's state directory.
    fn run_of(state: &Path) -> PathBuf {
        state.parent().unwrap_or(state).join("run")
    }

    /// ⟨W4B-3⟩ The log directory beside a test's state directory (the `HEIMDALL_HOME`
    /// layout).
    fn log_of(state: &Path) -> PathBuf {
        state.parent().unwrap_or(state).join("log")
    }

    /// The purge's last step after a confirmed stop, with a bounded lock wait; a refusal
    /// that restored the recovery copy (⟨§17.36 item 1⟩ [`PurgeEnd::Kept`]) is answered by
    /// its inner end ([`purge_kept`] keeps the wrapper).
    fn purge_now(
        state: &Path,
        confirmed: &Inventory,
        wait: Duration,
        paused: impl FnOnce(),
    ) -> PurgeEnd {
        strip_kept(purge_kept(state, confirmed, wait, paused))
    }

    /// The end inside a [`PurgeEnd::Kept`] wrapper.
    fn strip_kept(end: PurgeEnd) -> PurgeEnd {
        match end {
            PurgeEnd::Kept(end, _) => *end,
            end => end,
        }
    }

    /// [`purge_now`] with any [`PurgeEnd::Kept`] wrapper kept.
    fn purge_kept(
        state: &Path,
        confirmed: &Inventory,
        wait: Duration,
        paused: impl FnOnce(),
    ) -> PurgeEnd {
        block_on(purge_after_stop(
            true,
            true,
            (state, &run_of(state), &log_of(state), state.parent()),
            (confirmed, &OwnChanges::default()),
            &plain_purge(),
            wait,
            paused,
        ))
    }

    fn refused_unavailable(end: &PurgeEnd) -> Option<&'static str> {
        match end {
            PurgeEnd::Unavailable(m) => Some(m),
            _ => None,
        }
    }

    /// A shutdown session answering every request with `answer`, recording each kind.
    struct Stop {
        answer: Envelope<serde_json::Value>,
        sent: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }

    impl crate::cli::Session for Stop {
        async fn request(&mut self, request: Request) -> Envelope<serde_json::Value> {
            self.sent.borrow_mut().push(request.kind().to_owned());
            self.answer.clone()
        }
        async fn attend(&mut self) -> Envelope<serde_json::Value> {
            Envelope::ok(serde_json::json!({}))
        }
    }

    /// `uninstall_purge_refuses_unconfirmed_stop` (ADR-0008 §17.31 item 1, W5-C01): a
    /// shutdown whose connection is lost before its answer (the client's transport
    /// failure, `SERVICE_UNAVAILABLE`) or that the runtime refuses is not a confirmed
    /// stop, and the purge after it deletes nothing: `SERVICE_UNAVAILABLE` (exit 5,
    /// retryable, no reason), effect `partial`, the report kept under it, naming
    /// `heimdall uninstall --purge-state`.
    #[test]
    fn uninstall_purge_refuses_unconfirmed_stop() {
        let (_d, state, confirmed) = state_dir();
        let db = db_of(&state);
        let before = std::fs::read(&db).unwrap_or_else(|e| panic!("{e}"));
        for answer in [
            crate::setup_cmd::failure(
                Code::ServiceUnavailable,
                "fixture: the connection was lost",
                None,
            ),
            crate::setup_cmd::failure(Code::CapabilityUnavailable, "fixture: refused", None),
        ] {
            let sent = std::rc::Rc::default();
            let s = Stop {
                answer,
                sent: std::rc::Rc::clone(&sent),
            };
            let stopped = block_on(stop_runtime(&ctx(true, false), s));
            assert_eq!(*sent.borrow(), vec!["shutdown".to_owned()]);
            assert!(!stopped, "an unconfirmed stop counted as stopped");
            let end = block_on(purge_after_stop(
                stopped,
                true,
                (&state, &run_of(&state), &log_of(&state), state.parent()),
                (&confirmed, &OwnChanges::default()),
                &plain_purge(),
                Duration::from_millis(200),
                || panic!("nothing is read or deleted after an unconfirmed stop"),
            ));
            let end = strip_kept(end);
            let Some(message) = refused_unavailable(&end) else {
                panic!("an unconfirmed stop let the purge through");
            };
            assert_eq!(std::fs::read(&db).unwrap_or_else(|e| panic!("{e}")), before);
            assert!(state.join("backups").join("ssh_config.orig").exists());
            let out = not_purged(
                report(true, stopped, false, None, Vec::new(), Vec::new()),
                message,
            );
            assert_eq!(out.exit, ExitCode::Unavailable, "exit 5");
            assert_eq!(out.env.code, Code::ServiceUnavailable);
            let error = &out.env.data["error"];
            assert_eq!(error["retryable"], true, "{error}");
            assert_eq!(
                error["reason"], "uninstall_shutdown_unconfirmed",
                "§17.31 item 6: {error}"
            );
            assert_eq!(out.env.data["next_command"], "heimdall service stop");
            assert_eq!(out.env.data["next_step"], SHUTDOWN_UNCONFIRMED_NEXT);
            assert_eq!(error["effect_status"], "partial", "{error}");
            assert!(
                error["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("the runtime did not confirm its shutdown")
                        && m.contains("nothing was purged")),
                "{error}"
            );
            assert_eq!(out.env.data["runtime_stopped"], false);
            assert_eq!(out.env.data["purged"], false);
        }
    }

    /// The probe's options: a runtime over `root`'s state, run and log directories, with
    /// no projection and no managed wiring (nothing outside `root`, never the account's
    /// SSH files), on a virtual clock.
    fn runtime_paths(root: &Path) -> heimdall_runtime::Paths {
        heimdall_runtime::Paths {
            config_dir: root.join("config"),
            state_dir: root.join("state"),
            runtime_dir: root.join("run"),
            log_dir: root.join("log"),
        }
    }

    fn runtime_options() -> heimdall_runtime::service::ServiceOptions {
        let mut o = heimdall_runtime::service::ServiceOptions::with_clock(
            heimdall_testkit::VirtualClock::at(Timestamp::now()),
            heimdall_testkit::ScriptedTimeSync::new(heimdall_domain::time::SyncStatus::Unknown),
        );
        o.endpoint_prefix = "hmtest-".to_owned();
        o
    }

    /// A real runtime start-up over `root` on its own thread and executor: its result,
    /// the started service dropped (so its lock is released) before it returns.
    fn start_runtime(root: &Path) -> Result<(), String> {
        let paths = runtime_paths(root);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|e| panic!("{e}"));
            rt.block_on(async {
                heimdall_runtime::Service::start_with(
                    paths,
                    heimdall_runtime::Config::default(),
                    runtime_options(),
                    tokio_util::sync::CancellationToken::new(),
                )
                .await
                .map(drop)
                .map_err(|e| format!("{e:?}"))
            })
        })
        .join()
        .unwrap_or_else(|_| panic!("the start-up thread panicked"))
    }

    /// `uninstall_purge_excludes_runtime_start_while_locked` (ADR-0008 §17.31 item 1,
    /// W5-C01): at the point between the purge's final read and its deletion (the lock
    /// held), a real runtime start-up over the same state fails `AlreadyRunning` and
    /// writes nothing (the database is byte-identical); the purge then deletes the
    /// database and the backups, keeps the lock file and releases the lock, so the next
    /// start-up takes it.
    #[test]
    fn uninstall_purge_excludes_runtime_start_while_locked() {
        let (d, state, confirmed) = state_dir();
        let db = db_of(&state);
        let root = d.path().to_path_buf();
        let mut tried = None;
        let end = purge_now(&state, &confirmed, Duration::from_millis(200), || {
            // ⟨§17.34 item 1⟩ The database is in quarantine here; the refused start-up
            // must not create a new one at its name.
            tried = Some(start_runtime(&root));
            assert!(!db.exists(), "the refused start-up wrote nothing");
        });
        let tried = tried.unwrap_or_else(|| panic!("the pause point was not reached"));
        assert!(
            tried.as_ref().is_err_and(|e| e.contains("AlreadyRunning")),
            "a start-up got past the lock the purge holds: {tried:?}"
        );
        assert!(matches!(end, PurgeEnd::Purged(Ok(()), _)), "the purge ran");
        assert!(!db.exists(), "the database was deleted");
        assert!(!state.join("backups").exists(), "the backups were deleted");
        assert!(state.join("service.lock").exists(), "the lock file is kept");
        assert!(
            block_on(instance_lock(&state, Duration::from_secs(5))).is_ok(),
            "the lock is released after the deletion"
        );
    }

    /// ⟨M08 W4 U2b-3a; the ruling of 2026-11-25 on U2b-1 (W3-R04)⟩ A purge that stopped
    /// while it removed the store's layout (after the store and its generation, before the
    /// pointer) leaves a pointer without its store. A second `uninstall --purge-state` is then
    /// refused before anything is read, asked or removed, and its refusal names `heimdall state
    /// reset`, the way out. (The reset itself is the next slice's, U2b-3b.)
    #[test]
    fn a_second_purge_after_an_interrupted_layout_removal_names_state_reset() {
        use heimdall_store::layout::stategen::generations::{CURRENT, GENERATIONS};
        let (d, state, _) = state_dir();
        // A start adopts the flat store into the generation layout, as the runtime's does.
        {
            let _lock = heimdall_runtime::InstanceLock::try_acquire(&state)
                .unwrap_or_else(|e| panic!("{e}"));
            heimdall_runtime::state_store::open_locked(
                &state,
                Arc::new(NoFaults),
                Timestamp::now(),
            )
            .unwrap_or_else(|e| panic!("{e}"));
        }
        // The first purge's layout removal stopped before the pointer: the generations and
        // the flat family are gone, `CURRENT` is still there.
        std::fs::remove_dir_all(state.join(GENERATIONS)).unwrap_or_else(|e| panic!("{e}"));
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let _ = std::fs::remove_file(
                state.join(format!("{}{suffix}", heimdall_store::layout::DB_FILE)),
            );
        }
        assert!(state.join(CURRENT).exists());
        assert!(
            heimdall_store::layout::db_path(&state).is_err(),
            "state_corrupt"
        );
        let listing = |dir: &Path| {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .unwrap_or_else(|e| panic!("{e}"))
                .map(|e| {
                    e.unwrap_or_else(|e| panic!("{e}"))
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            names.sort();
            names
        };
        let before = listing(&state);
        let ctx = Ctx {
            json: true,
            non_interactive: false,
            home: Some(d.path().to_path_buf()),
            stdin_tty: true,
            request_epoch: None,
        };
        let args = UninstallArgs {
            purge_state: true,
            keep_remote_enrollments: false,
            bundle: None,
        };
        let mut prompt = Script {
            answers: vec![Answer::Yes],
            shown: Vec::new(),
        };
        let out = block_on(uninstall(&ctx, &args, &mut prompt));
        assert_eq!(out.env.code, Code::ConfigConflict, "{:?}", out.env);
        let error: heimdall_contract::envelope::ErrorData =
            serde_json::from_value(out.env.data.clone()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(error.error.effect_status, EffectStatus::None);
        assert!(
            error.error.message.contains("pointer is damaged")
                && error.error.message.contains("`heimdall state reset`"),
            "{}",
            error.error.message
        );
        assert!(
            prompt.shown.is_empty(),
            "nothing was asked: {:?}",
            prompt.shown
        );
        assert_eq!(listing(&state), before, "nothing was removed or written");
    }

    /// ⟨M08 U2b-1; ADR-0014 §3.4, §3.6⟩ `purge_removes_every_generation_under_the_lock`: a
    /// state directory in the generation layout. It was adopted from a flat store, so the
    /// fenced flat family is there too, and it holds an earlier generation beside the current
    /// one. While another process holds the instance lock, the purge refuses and deletes
    /// nothing. Under its own lock it reads the **current** generation's store (a start-up
    /// at its pause point fails `AlreadyRunning`), then removes the store's family, every
    /// generation, the fenced flat family, the intent and the pointer. The lock file stays,
    /// and the next start-up begins a new installation.
    #[test]
    fn purge_removes_every_generation_under_the_lock() {
        use heimdall_store::layout::stategen::generations::{CURRENT, GENERATIONS, INTENT};
        use heimdall_store::layout::stategen::{GenerationName, Operation, Plan, StateDir};
        let (d, state, _) = state_dir();
        let root = d.path().to_path_buf();
        // The runtime's start-up open, under the lock: the flat store is adopted.
        let first = {
            let _lock = heimdall_runtime::InstanceLock::try_acquire(&state)
                .unwrap_or_else(|e| panic!("{e}"));
            heimdall_runtime::state_store::open_locked(&state, Arc::new(NoFaults), Timestamp::now())
                .unwrap_or_else(|e| panic!("{e}"))
        };
        assert_eq!(first.current.record.operation, Operation::Adopt);
        let (first_db, first_env) = (
            first.db.clone(),
            first.current.record.environment_id.clone(),
        );
        drop(first);
        // A second generation, a copy of the first staged through SQLite (as a restore will
        // stage one), through the platform file system: it becomes current.
        let second = StateDir::new(heimdall_runtime::state_store::PlatformFs, &state)
            .publish(
                Plan {
                    name: GenerationName::fresh().unwrap_or_else(|e| panic!("{e}")),
                    operation: Operation::Restore,
                    created_at: Timestamp::now(),
                    backup_sha256: Some("ab".repeat(32)),
                    environment_id: first_env,
                    restore_epoch: 1,
                },
                |dir: &Path| -> Result<Vec<String>, StoreError> {
                    Store::open_read_only(&first_db, Arc::new(NoFaults))?
                        .vacuum_into(&dir.join(heimdall_store::layout::DB_FILE))?;
                    Ok(vec![heimdall_store::layout::DB_FILE.to_owned()])
                },
            )
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(
            db_of(&state),
            second.dir.join(heimdall_store::layout::DB_FILE)
        );
        // A start serves it (as uninstall's own session does before the purge), and the
        // owner confirms what it holds.
        {
            let _lock = heimdall_runtime::InstanceLock::try_acquire(&state)
                .unwrap_or_else(|e| panic!("{e}"));
            let served = heimdall_runtime::state_store::open_locked(
                &state,
                Arc::new(NoFaults),
                Timestamp::now(),
            )
            .unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(served.current.name, second.name);
        }
        let confirmed = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        let generations: Vec<PathBuf> = std::fs::read_dir(state.join(GENERATIONS))
            .unwrap_or_else(|e| panic!("{e}"))
            .map(|e| e.unwrap_or_else(|e| panic!("{e}")).path())
            .collect();
        assert_eq!(generations.len(), 2, "{generations:?}");
        let layout = [
            CURRENT,
            INTENT,
            GENERATIONS,
            heimdall_store::layout::DB_FILE,
        ];
        for name in layout {
            assert!(
                state.join(name).exists(),
                "{name} is there before the purge"
            );
        }

        // Another process holds the lock: refused, nothing deleted.
        let held =
            heimdall_runtime::InstanceLock::try_acquire(&state).unwrap_or_else(|e| panic!("{e}"));
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {
            panic!("nothing is read or deleted while another process holds the lock")
        });
        assert_eq!(refused_unavailable(&end), Some(LOCK_HELD));
        drop(held);
        for name in layout {
            assert!(
                state.join(name).exists(),
                "{name} is kept by the refused purge"
            );
        }
        assert!(
            generations.iter().all(|g| g.exists()),
            "every generation is kept"
        );

        // Under its own lock: a start-up between the final read and the deletion fails,
        // then every generation, the fenced flat family, the intent and the pointer go.
        let mut tried = None;
        let end = purge_now(&state, &confirmed, Duration::from_millis(200), || {
            tried = Some(start_runtime(&root));
        });
        let shown = match &end {
            PurgeEnd::Unavailable(m) => format!("unavailable: {m}"),
            PurgeEnd::Stuck(p) => format!("stuck: {p:?}"),
            PurgeEnd::Changed(_) => "changed".to_owned(),
            PurgeEnd::Purged(r, _) => format!("purged: {:?}", r.as_ref().err().map(|e| &e.stuck)),
            _ => "other".to_owned(),
        };
        let tried = tried.unwrap_or_else(|| panic!("the pause point was not reached: {shown}"));
        assert!(
            tried.as_ref().is_err_and(|e| e.contains("AlreadyRunning")),
            "a start-up got past the lock the purge holds: {tried:?}"
        );
        assert!(matches!(end, PurgeEnd::Purged(Ok(()), _)), "the purge ran");
        for name in layout
            .into_iter()
            .chain(["state.db-wal", "state.db-shm", "backups"])
        {
            assert!(!state.join(name).exists(), "{name} was removed");
        }
        assert!(state.join("service.lock").exists(), "the lock file is kept");
        // The next start-up begins a new installation.
        assert_eq!(start_runtime(&root), Ok(()));
        match heimdall_store::layout::locate(&state) {
            Ok(heimdall_store::layout::Located::Generation { current, .. }) => {
                assert_eq!(current.record.operation, Operation::Install);
            }
            other => panic!("a new installation was expected: {other:?}"),
        }
    }

    /// `uninstall_purge_refuses_replacement_runtime` (ADR-0008 §17.31 item 1, W5-C01): a
    /// replacement runtime started after the stop holds the instance lock and writes (a
    /// foreign-removal obligation): the purge waits its bound, then refuses with nothing
    /// deleted (`SERVICE_UNAVAILABLE`), and the replacement's record is kept. A lock held
    /// only briefly (a stopping runtime releasing it after its advertisement) is waited
    /// for, and the purge then runs.
    #[test]
    fn uninstall_purge_refuses_replacement_runtime() {
        let (d, state, confirmed) = state_dir();
        let db = db_of(&state);
        let paths = runtime_paths(d.path());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("{e}"));
        let service = rt
            .block_on(heimdall_runtime::Service::start_with(
                paths,
                heimdall_runtime::Config::default(),
                runtime_options(),
                tokio_util::sync::CancellationToken::new(),
            ))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let f = foreign(6);
        service
            .store()
            .transaction(|tx| tx.insert_foreign_removal(&f))
            .unwrap_or_else(|e| panic!("{e}"));
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {
            panic!("nothing is read or deleted while a replacement holds the lock")
        });
        assert_eq!(
            refused_unavailable(&end),
            Some(LOCK_HELD),
            "a replacement runtime's lock did not refuse the purge"
        );
        // ⟨§17.31 item 6⟩ the shared reason, with a message naming this case.
        let out = not_purged(
            report(true, true, false, None, Vec::new(), Vec::new()),
            LOCK_HELD,
        );
        assert_eq!(out.exit, ExitCode::Unavailable, "exit 5");
        let error = &out.env.data["error"];
        assert_eq!(error["reason"], "uninstall_shutdown_unconfirmed", "{error}");
        assert!(
            error["message"].as_str().is_some_and(|m| m
                .contains("a runtime started again while uninstall was running")
                && !m.contains("did not confirm its shutdown")),
            "{error}"
        );
        assert_eq!(out.env.data["next_command"], "heimdall service stop");
        drop(service);
        drop(rt);
        assert!(db.exists(), "the database was not deleted");
        // ⟨M08 U2b-1⟩ The replacement runtime adopted the flat store: its record is in the
        // generation the pointer names now.
        let now = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(now.foreign, vec![f], "the replacement's record is kept");
        // A briefly held lock is waited for.
        let (_d2, state2, confirmed2) = state_dir();
        let held =
            heimdall_runtime::InstanceLock::try_acquire(&state2).unwrap_or_else(|e| panic!("{e}"));
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(held);
        });
        let end = purge_now(&state2, &confirmed2, Duration::from_secs(10), || {});
        release
            .join()
            .unwrap_or_else(|_| panic!("the holder thread panicked"));
        assert!(
            matches!(end, PurgeEnd::Purged(Ok(()), _)),
            "the purge waited"
        );
        assert!(!db_of(&state2).exists());
    }

    /// `recheck_purge_must_exclude_writer_after_final_read` (the wave-5 re-check's
    /// scheduled interleaving, W5-C01; ADR-0008 §17.31 item 1): after the stop, a
    /// replacement takes the real `InstanceLock` and writes a foreign-removal obligation
    /// through a fresh `Store`; the purge refuses with nothing deleted. Scheduled at the
    /// point between the purge's final read and its deletion instead, the replacement
    /// cannot take the lock, so it cannot write there.
    #[test]
    fn recheck_purge_must_exclude_writer_after_final_read() {
        let (_d, state, confirmed) = state_dir();
        let db = db_of(&state);
        let replacement =
            heimdall_runtime::InstanceLock::try_acquire(&state).unwrap_or_else(|e| panic!("{e}"));
        let f = foreign(7);
        let store = Store::open(&db, Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store
            .transaction(|tx| tx.insert_foreign_removal(&f))
            .unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {
            panic!("the purge reached its deletion while a replacement held the lock")
        });
        assert_eq!(refused_unavailable(&end), Some(LOCK_HELD));
        assert!(
            db.exists(),
            "the database was deleted under the replacement"
        );
        let now = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(now.foreign, vec![f], "the replacement's obligation is kept");
        drop(replacement);
        // The writer scheduled after the final read: excluded.
        let (_d2, state2, confirmed2) = state_dir();
        let mut excluded = None;
        let end = purge_now(&state2, &confirmed2, Duration::from_millis(300), || {
            excluded = Some(matches!(
                heimdall_runtime::InstanceLock::try_acquire(&state2),
                Err(heimdall_runtime::instance::InstanceError::AlreadyRunning)
            ));
        });
        assert_eq!(
            excluded,
            Some(true),
            "a replacement took the lock between the final read and the deletion"
        );
        assert!(matches!(end, PurgeEnd::Purged(Ok(()), _)));
    }

    // --- ADR-0008 §17.32 item 1 (W5-D01): the final comparison covers every recovery record

    /// A second CA fingerprint (the replacement's).
    fn other_ca() -> CaFingerprint {
        CaFingerprint::parse(&format!("SHA256:{}", "B".repeat(43)))
            .unwrap_or_else(|e| panic!("{e}"))
    }

    fn other_issuer() -> heimdall_store::IssuerRecord {
        heimdall_store::IssuerRecord {
            ca_fingerprint: other_ca(),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIreplacement".into(),
            ..issuer()
        }
    }

    /// A replacement runtime's write between the stop and the purge's lock: it takes
    /// the real instance lock, writes through a fresh `Store`, and releases the lock
    /// (it stopped).
    fn replacement_writes(
        state: &Path,
        write: impl FnOnce(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()>,
    ) {
        let lock =
            heimdall_runtime::InstanceLock::try_acquire(state).unwrap_or_else(|e| panic!("{e}"));
        let store =
            Store::open(&db_of(state), Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store.transaction(write).unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        drop(lock);
    }

    /// The final read now, compared with `confirmed` but for the `retired` CAs.
    fn unchanged(state: &Path, confirmed: &Inventory, own: &[OwnRetirement]) -> bool {
        let now = Inventory::read(&db_of(state)).unwrap_or_else(|e| panic!("{e}"));
        confirmed.unchanged_but_for(
            &now,
            &OwnChanges {
                retirements: own.to_vec(),
                retries: Vec::new(),
            },
        )
    }

    /// `recheck2_purge_refuses_new_ca_from_replacement_that_already_stopped` (the second
    /// re-check's probe, W5-D01; ADR-0008 §17.32 item 1): after the confirmed stop, a
    /// replacement takes the instance lock, records a new active CA (once without, once
    /// with its exact store locator) and releases the lock; the purge then takes the
    /// lock, finds the CA it was not shown and refuses `uninstall_inventory_changed`,
    /// deleting nothing: the new CA's record is kept.
    #[test]
    fn recheck2_purge_refuses_new_ca_from_replacement_that_already_stopped() {
        for with_locator in [false, true] {
            let (_d, state, confirmed) = state_dir();
            replacement_writes(&state, |tx| {
                tx.insert_issuer(&other_issuer())?;
                if with_locator {
                    tx.set_issuer_store_locator(&other_ca(), "replacement-item")?;
                }
                Ok(())
            });
            let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {
                panic!("the purge reached its deletion over a CA it was not shown")
            });
            let PurgeEnd::Changed(now) = end else {
                panic!("a new CA ({with_locator}) was purged");
            };
            let out = inventory_changed(None, &now, EffectStatus::Partial);
            assert_eq!(out.exit, ExitCode::Denied);
            assert_eq!(
                out.env.data["error"]["reason"],
                reason::UNINSTALL_INVENTORY_CHANGED
            );
            assert!(db_of(&state).exists(), "nothing was deleted");
            assert!(state.join("backups").exists());
            let now = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
            assert!(
                now.cas.iter().any(|(c, _)| *c == other_ca()),
                "the new CA is kept"
            );
        }
    }

    /// `operation_kinds_are_classified_for_the_snapshot` (ADR-0008 §17.32 items 1, 6):
    /// every `OperationKind::ALL` kind is classified exactly once in
    /// [`OPERATION_RECOVERY`], every excluded one with its reason; the included ones are
    /// exactly the enrollment kinds, the store's open-operation read
    /// (`outstanding_obligations` keeps `is_enrollment`).
    #[test]
    fn operation_kinds_are_classified_for_the_snapshot() {
        use heimdall_domain::operation::OperationKind;
        for kind in OperationKind::ALL {
            let entries: Vec<_> = OPERATION_RECOVERY
                .iter()
                .filter(|(k, _)| *k == kind)
                .collect();
            assert_eq!(
                entries.len(),
                1,
                "operation kind `{}` is classified {} times in OPERATION_RECOVERY (exactly once: included, or excluded with its reason)",
                kind.as_str(),
                entries.len()
            );
            let (_, why) = entries[0];
            assert_eq!(
                why.is_none(),
                kind.is_enrollment(),
                "operation kind `{}`: the snapshot includes exactly the enrollment kinds",
                kind.as_str()
            );
            assert!(
                why.is_none_or(|w| !w.is_empty()),
                "a reason for `{}`",
                kind.as_str()
            );
            assert_eq!(operation_in_snapshot(kind), kind.is_enrollment());
        }
        assert_eq!(
            OPERATION_RECOVERY.len(),
            OperationKind::ALL.len(),
            "no stray entry"
        );
    }

    /// `recovery_snapshot_classifies_every_table` (ADR-0008 §17.32 item 1, the rule for
    /// later): every table of a freshly migrated database is classified exactly once in
    /// `heimdall_store::ext_m03::TABLE_RECOVERY` (a migration adding a table fails here
    /// until it is classified), every ignored column exists, and every table classified
    /// `Rows` or `Part` has a case below proving a change to it refuses the purge (a new
    /// `Rows`/`Part` entry without a case fails here too).
    #[test]
    fn recovery_snapshot_classifies_every_table() {
        use heimdall_store::ext_m03::{RECOVERY_IGNORED_COLUMNS, RecoveryClass, TABLE_RECOVERY};
        let (_d, state, _) = state_dir();
        let schema = Store::open_read_only(&db_of(&state), Arc::new(NoFaults))
            .unwrap_or_else(|e| panic!("{e}"))
            .transaction(|tx| tx.schema_tables())
            .unwrap_or_else(|e| panic!("{e}"));
        let mut classified: Vec<String> = TABLE_RECOVERY
            .iter()
            .map(|(n, _)| (*n).to_owned())
            .collect();
        classified.sort();
        let before = classified.len();
        classified.dedup();
        assert_eq!(before, classified.len(), "a table is classified twice");
        assert_eq!(
            schema, classified,
            "every schema table is classified in TABLE_RECOVERY, and only those"
        );
        let store =
            Store::open(&db_of(&state), Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store
            .transaction(|tx| {
                tx.set_pair_preference(&pair_pref(), t0())?;
                Ok(())
            })
            .unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        let rows = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        for (table, column, _) in RECOVERY_IGNORED_COLUMNS {
            let (_, r) = rows
                .snapshot
                .rows
                .iter()
                .find(|(t, _)| t == table)
                .unwrap_or_else(|| panic!("{table} is not a Rows table"));
            assert!(!r.is_empty(), "{table} seeded");
            assert!(
                !r[0].iter().any(|(c, _)| c == column),
                "{table}.{column} is ignored"
            );
        }
        for (table, class) in TABLE_RECOVERY {
            if matches!(class, RecoveryClass::Discarded(_)) {
                continue;
            }
            let cases = cases(table);
            assert!(!cases.is_empty(), "`{table}` has no case");
            for case in cases {
                assert!(
                    case_refuses(case.seed, case.change),
                    "`{table}`: {} did not refuse the purge",
                    case.what
                );
            }
        }
    }

    fn pair_pref() -> heimdall_domain::enrollment::PairPreference {
        use heimdall_contract::ids::{AccountName, DestinationId};
        heimdall_domain::enrollment::PairPreference {
            destination: DestinationId::parse("dst-lab1").unwrap_or_else(|e| panic!("{e}")),
            account: AccountName::parse("deploy").unwrap_or_else(|e| panic!("{e}")),
            mechanism: heimdall_contract::managed::PreferredMechanism::ManagedCertificate,
            projection: heimdall_domain::enrollment::ProjectionStatus::Pending,
            issuing_cas: std::iter::once(ca()).collect(),
        }
    }

    /// A write to the disposable database.
    type Write = Box<dyn FnOnce(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()>>;

    /// One change to a recovery-relevant record kind: `seed` before the confirmation,
    /// `change` by a replacement between the stop and the purge's lock.
    struct Case {
        what: &'static str,
        seed: Write,
        change: Write,
    }

    fn case(
        what: &'static str,
        seed: impl FnOnce(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> + 'static,
        change: impl FnOnce(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> + 'static,
    ) -> Case {
        Case {
            what,
            seed: Box::new(seed),
            change: Box::new(change),
        }
    }

    fn nothing(_: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        Ok(())
    }

    /// In a fresh disposable database: `seed`, the confirmation's read, `change` by a
    /// replacement holding the instance lock, then the final check. `true`: refused.
    fn case_refuses(seed: Write, change: Write) -> bool {
        let (_d, state, _) = state_dir();
        let store =
            Store::open(&db_of(&state), Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store.transaction(seed).unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        let confirmed = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        replacement_writes(&state, change);
        !unchanged(&state, &confirmed, &[])
    }

    /// A pending `RegisterIssuer` decision `n` for [`other_ca`], without a store locator.
    fn registration(n: u8, generation: u64) -> heimdall_domain::decision::DecisionRecord {
        use heimdall_domain::decision::{DecisionKind, DecisionRecord, DecisionState};
        DecisionRecord {
            id: heimdall_contract::ids::DecisionId::from_random_bytes([n; 16]),
            kind: DecisionKind::RegisterIssuer {
                ca_fingerprint: other_ca(),
                store: StoreKind::LinuxSecretService,
                backup_sha256: "11".repeat(32),
                rotation_of: None,
                restored_without_log: false,
                disclosures: Vec::new(),
                ca_public_key: Some(other_issuer().public_key),
                backup_created_at: Some(t0()),
                store_locator: None,
                expected_store_locator: None,
            },
            generation: heimdall_domain::policy::AuthorityGeneration(generation),
            created_at: t0(),
            expires_at: Timestamp::now()
                .checked_add(Duration::from_secs(3600))
                .unwrap_or_else(|_| panic!("time")),
            state: DecisionState::Pending,
            decided_at: None,
        }
    }

    /// The report a ceremony attaches to [`registration`]: the same facts with a locator.
    fn registration_report(locator: &str) -> heimdall_domain::decision::DecisionKind {
        let mut kind = registration(1, 0).kind;
        if let heimdall_domain::decision::DecisionKind::RegisterIssuer { store_locator, .. } =
            &mut kind
        {
            *store_locator = Some(locator.to_owned());
        }
        kind
    }

    /// A running `enrollment.apply` operation `n`.
    fn enrollment_op(n: u8) -> heimdall_domain::operation::OperationRecord {
        use heimdall_domain::operation::{
            EffectClass, OperationKind, OperationRecord, RecoveryMetadata,
        };
        OperationRecord {
            id: heimdall_contract::ids::OperationId::from_random_bytes([n; 16]),
            kind: OperationKind::EnrollmentApply,
            environment: heimdall_contract::ids::EnvironmentId::from_random_bytes([7; 16]),
            key: op_key(n),
            request_hash: heimdall_contract::canonical::RequestHash([n; 32]),
            effect_class: EffectClass::RemoteMutation,
            state: heimdall_contract::OperationState::Running,
            code: None,
            effect_status: EffectStatus::Unknown,
            result: None,
            created_at: t0(),
            updated_at: t0(),
            cancellation: None,
            recovery: RecoveryMetadata::default(),
        }
    }

    fn op_key(n: u8) -> heimdall_domain::idempotency::IdempotencyKey {
        use heimdall_domain::principal::{CallerContext, ClientRole, PrincipalRef};
        heimdall_domain::idempotency::IdempotencyKey {
            caller: CallerContext {
                principal: PrincipalRef::UnixUser { uid: 501 },
                role: ClientRole::Owner,
                remote_client: None,
            },
            kind: heimdall_domain::operation::OperationKind::EnrollmentApply,
            request_id: heimdall_contract::ids::RequestId::parse(&format!("p8-seed-{n}"))
                .unwrap_or_else(|e| panic!("{e}")),
        }
    }

    fn insert_op(tx: &mut heimdall_store::Txn<'_>, n: u8) -> heimdall_store::Result<()> {
        let op = enrollment_op(n);
        tx.insert_operation(
            &op,
            &heimdall_domain::idempotency::IdempotencyRecord {
                key: op.key.clone(),
                request_hash: op.request_hash,
                operation_id: op.id.clone(),
                created_at: t0(),
                expires_at: None,
            },
        )
    }

    fn receipt(stage: &str) -> heimdall_domain::operation::StageReceipt {
        heimdall_domain::operation::StageReceipt {
            stage: stage.to_owned(),
            recorded_at: t0(),
            effect: heimdall_domain::operation::EffectReceipt::NotAttempted,
            local: None,
        }
    }

    /// A projection resource of `env`, `desired`/`observed`.
    fn projection(
        env: &heimdall_contract::ids::EnvironmentId,
        desired: heimdall_domain::resource::ResourceState,
        observed: heimdall_domain::resource::ResourceState,
        generation: u64,
    ) -> heimdall_domain::resource::ManagedResource {
        use heimdall_domain::resource::{
            ManagedResource, OwnerRef, ResourceGeneration, ResourceKind,
        };
        ManagedResource {
            id: heimdall_contract::ids::ResourceId::from_random_bytes([5; 16]),
            kind: ResourceKind::ConfigProjection,
            owner: OwnerRef::Projection {
                environment: env.clone(),
            },
            generation: ResourceGeneration(generation),
            desired,
            observed,
            last_operation: None,
            locator: "fixture".to_owned(),
            updated_at: t0(),
        }
    }

    fn env7() -> heimdall_contract::ids::EnvironmentId {
        heimdall_contract::ids::EnvironmentId::from_random_bytes([7; 16])
    }

    /// ⟨M04⟩ A container environment controlled by `env7()`.
    fn managed_env(n: u8) -> heimdall_domain::environment::ManagedEnvironment {
        heimdall_domain::environment::ManagedEnvironment {
            environment: heimdall_contract::ids::EnvironmentId::from_random_bytes([n; 16]),
            controller: env7(),
            realization: heimdall_domain::environment::EnvironmentRealization::Container {
                label: "build".to_owned(),
                dir_tag: "0123456789abcdef".to_owned(),
            },
            state: heimdall_domain::environment::ManagedState::Active,
            created_at: t0(),
            updated_at: t0(),
        }
    }

    /// ⟨M04⟩ A WSL distribution record.
    fn distribution(mode_a: bool) -> heimdall_domain::environment::WslDistributionRecord {
        heimdall_domain::environment::WslDistributionRecord {
            guid: heimdall_contract::environment::DistributionGuid::parse(
                "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0",
            )
            .unwrap_or_else(|_| unreachable!()),
            name: "scratch".to_owned(),
            mode_a,
            mode_b: None,
            cleanup_pending: false,
            account: None,
            namespace: None,
            updated_at: t0(),
        }
    }

    /// ⟨M05⟩ A workspace trust record.
    fn workspace_record() -> heimdall_domain::workspace::WorkspaceRecord {
        heimdall_domain::workspace::WorkspaceRecord {
            id: heimdall_contract::ids::WorkspaceId::from_random_bytes([5; 16]),
            environment: env7(),
            root: "/scratch/w".to_owned(),
            root_identity: heimdall_domain::projection::FileIdentity::Unix {
                dev: 1,
                ino: 2,
                birth: None,
            },
            git_common_identity: None,
            decision: heimdall_contract::ids::DecisionId::from_random_bytes([6; 16]),
            created_at: t0(),
            state: heimdall_domain::workspace::WorkspaceState::Active,
        }
    }

    fn client_id() -> heimdall_contract::ids::ClientId {
        heimdall_contract::ids::ClientId::from_random_bytes([4; 16])
    }

    fn invitation_id() -> heimdall_contract::ids::InvitationId {
        heimdall_contract::ids::InvitationId::from_random_bytes([4; 16])
    }

    fn key_fingerprint() -> heimdall_contract::ids::KeyFingerprint {
        heimdall_contract::ids::KeyFingerprint::parse(&format!("SHA256:{}", "A".repeat(43)))
            .unwrap_or_else(|e| panic!("{e}"))
    }

    /// ⟨M06⟩ A pending client and its invitation (synthetic: a placeholder key).
    fn seed_invitation(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        seed_invitation_with(tx, false)
    }

    /// ⟨M06 W3⟩ [`seed_invitation`], joined, with an invitation that admitted Iroh and the
    /// client's endpoint recorded (`remote_client_endpoints`).
    fn seed_client_endpoint(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        seed_invitation_with(tx, true)?;
        tx.activate_remote_client(&join_record())?;
        tx.set_remote_client_endpoint(&client_id(), &client_endpoint('a'), t0())
            .map(drop)
    }

    /// ⟨M06 W3⟩ The bootstrap's owner client (no invitation; a placeholder key).
    fn seed_bootstrap_owner(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        use heimdall_store::ext_m06::{AppliedLine, ClientState, RemoteClientRecord};
        let owner = RemoteClientRecord {
            client: client_id(),
            role: heimdall_contract::remote::Role::Owner,
            key_fingerprint: key_fingerprint(),
            public_key: "ssh-ed25519 AAAA".to_owned(),
            state: ClientState::Active,
            invitation: None,
            revoked_generation: None,
            revocation: None,
            created_at: t0(),
            updated_at: t0(),
            line: AppliedLine::Absent,
        };
        tx.enroll_bootstrap_owner(&owner, t0()).map(drop)
    }

    fn client_endpoint(c: char) -> heimdall_contract::ids::IrohEndpointId {
        heimdall_contract::ids::IrohEndpointId::parse(&c.to_string().repeat(64))
            .unwrap_or_else(|e| panic!("{e}"))
    }

    fn seed_invitation_with(
        tx: &mut heimdall_store::Txn<'_>,
        iroh_admission: bool,
    ) -> heimdall_store::Result<()> {
        use heimdall_store::ext_m06::{
            AppliedLine, ClientState, InvitationState, RemoteClientRecord, RemoteInvitationRecord,
        };
        let role = heimdall_contract::remote::Role::Requester;
        let client = RemoteClientRecord {
            client: client_id(),
            role,
            key_fingerprint: key_fingerprint(),
            public_key: "ssh-ed25519 AAAA".to_owned(),
            state: ClientState::Pending,
            invitation: Some(invitation_id()),
            revoked_generation: None,
            revocation: None,
            created_at: t0(),
            updated_at: t0(),
            line: AppliedLine::Absent,
        };
        let invitation = RemoteInvitationRecord {
            invitation: invitation_id(),
            client: client_id(),
            role,
            key_fingerprint: key_fingerprint(),
            generation: 4,
            created_wall: t0(),
            created_boot_id: heimdall_domain::time::BootId("boot-1".to_owned()),
            created_elapsed: Duration::from_secs(100),
            expires_wall: t0()
                .checked_add(Duration::from_secs(900))
                .unwrap_or_else(|_| panic!("time")),
            elapsed_bound: Duration::from_secs(900),
            probe_nonce: "00".repeat(16),
            state: InvitationState::Pending,
            consumed_at: None,
            join: None,
            iroh_admission,
        };
        tx.insert_remote_invitation(&client, &invitation, t0())
            .map(drop)
    }

    /// ⟨M06⟩ The `join` of [`seed_invitation`]'s invitation.
    fn join_record() -> heimdall_store::ext_m06::JoinRecord {
        heimdall_store::ext_m06::JoinRecord {
            environment: env7(),
            invitation: invitation_id(),
            client: client_id(),
            role: heimdall_contract::remote::Role::Requester,
            generation: 4,
            joined_at: t0(),
        }
    }

    /// ⟨M06 W2⟩ A pending runner-local widening record (a paired client's `transport
    /// disable`-shaped request stands in: the kind's content is opaque to the snapshot).
    fn widening_decision() -> heimdall_domain::decision::DecisionRecord {
        use heimdall_domain::decision::{
            DecisionKind, DecisionRecord, DecisionState, RemoteWidening,
        };
        let request: heimdall_contract::request::Request =
            serde_json::from_str(r#"{"op":"transport","action":"disable"}"#)
                .unwrap_or_else(|e| panic!("{e}"));
        DecisionRecord {
            id: heimdall_contract::ids::DecisionId::from_random_bytes([0x5a; 16]),
            kind: DecisionKind::RemoteWidening(Box::new(RemoteWidening {
                origin: heimdall_domain::decision::WideningOrigin::Paired,
                client: Some(client_id()),
                request_kind: "transport.disable".to_owned(),
                request_id: heimdall_contract::ids::RequestId::parse("req-w2")
                    .unwrap_or_else(|e| panic!("{e}")),
                request,
                invite: None,
                exposure: None,
            })),
            generation: heimdall_domain::policy::AuthorityGeneration(0),
            created_at: t0(),
            expires_at: t0()
                .checked_add(Duration::from_secs(900))
                .unwrap_or_else(|_| panic!("time")),
            state: DecisionState::Pending,
            decided_at: None,
        }
    }

    fn seed_widening(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        tx.insert_remote_widening(&widening_decision(), &"ab".repeat(32), None)
    }

    /// ⟨M06 W5; migration 0013⟩ A pending **local** widening record: no client, its delta
    /// digest instead.
    fn local_widening_decision() -> heimdall_domain::decision::DecisionRecord {
        use heimdall_domain::decision::{DecisionKind, WideningOrigin};
        let mut record = widening_decision();
        record.id = heimdall_contract::ids::DecisionId::from_random_bytes([0x5b; 16]);
        if let DecisionKind::RemoteWidening(w) = &mut record.kind {
            w.origin = WideningOrigin::Local;
            w.client = None;
        }
        record
    }

    fn seed_local_widening(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        tx.insert_remote_widening(&local_widening_decision(), &"ab".repeat(32), Some("d1"))
    }

    /// ⟨M06 U3⟩ A runner grant's pin to its issuer (`remote_grant_issuers`).
    fn grant_pin(ca: char) -> heimdall_store::ext_runner::RemoteGrantIssuer {
        heimdall_store::ext_runner::RemoteGrantIssuer {
            grant: heimdall_contract::ids::GrantId::from_random_bytes([0x3a; 16]),
            issuer_client: client_id(),
            ca_fingerprint: heimdall_contract::ids::CaFingerprint::parse(&format!(
                "SHA256:{}",
                ca.to_string().repeat(43)
            ))
            .unwrap_or_else(|e| panic!("{e}")),
            grant_generation: 1,
            pinned_at: t0(),
        }
    }

    /// ⟨M06 U4⟩ A typed effect's key for the recovery cases: effect `n`, a cutoff of every
    /// policy at revision 1.
    fn effect_key(n: u8, at: &str) -> heimdall_store::ext_effects::EffectKey {
        heimdall_store::ext_effects::EffectKey {
            producer: client_id(),
            effect: heimdall_contract::ids::EffectId::from_random_bytes([n; 16]),
            target: heimdall_contract::remote::EffectTarget::PolicyCutoff {
                scope: heimdall_contract::trust::PolicyTarget::All,
                at: at.parse().unwrap_or_else(|e| panic!("{e}")),
                revision: 1,
            },
        }
    }

    fn effect_environment() -> heimdall_contract::ids::EnvironmentId {
        heimdall_contract::ids::EnvironmentId::from_random_bytes([0x4e; 16])
    }

    /// ⟨M06 U4⟩ The policy revision row that `effect_key(n, at)` names.
    fn effect_revision(n: u8, at: &str) -> heimdall_store::ext_effects::PolicyRevisionRecord {
        let key = effect_key(n, at);
        heimdall_store::ext_effects::PolicyRevisionRecord {
            scope_key: "all".to_owned(),
            scope: heimdall_contract::trust::PolicyTarget::All,
            producer: key.producer,
            revision: 1,
            runner_seq: 0,
            kind: heimdall_store::ext_effects::PolicyRevisionKind::Cutoff,
            effect: key.effect,
            received_at: t0(),
            cutoff_at: Some(at.parse().unwrap_or_else(|e| panic!("{e}"))),
            fired_uncertain_at: None,
            in_force: true,
        }
    }

    fn effect_ack(n: u8, fired: bool) -> heimdall_store::ext_effects::EffectAck {
        heimdall_store::ext_effects::EffectAck {
            key: effect_key(n, "2026-12-01T00:00:00Z"),
            applied_at: t0(),
            record: heimdall_store::ext_effects::AppliedRecord::PolicyRevision {
                scope_key: "all".to_owned(),
                runner_seq: 1,
                policies: Vec::new(),
                cutoff_at: Some(
                    "2026-12-01T00:00:00Z"
                        .parse()
                        .unwrap_or_else(|e| panic!("{e}")),
                ),
                fired,
            },
        }
    }

    fn seed_outbox_effect(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        tx.enqueue_remote_effect(
            &effect_environment(),
            &effect_key(1, "2026-12-01T00:00:00Z"),
            t0(),
        )
        .map(drop)
    }

    /// ⟨M06 W4⟩ An outbox effect the runner acknowledged (what a lift is acknowledged for).
    fn seed_delivered_effect(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        seed_outbox_effect(tx)?;
        tx.acknowledge_remote_effect(&effect_ack(1, false), t0())
            .map(drop)
    }

    fn seed_policy_revision(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        tx.record_remote_policy_revision(&effect_revision(1, "2026-12-01T00:00:00Z"))
            .map(drop)
    }

    fn seed_effect_ack(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        seed_policy_revision(tx)?;
        tx.record_remote_effect_ack(&effect_ack(1, false))
    }

    fn seed_grant_pin(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        tx.pin_remote_grant_issuer(&grant_pin('A')).map(drop)
    }

    fn seed_time_source(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        tx.designate_time_source(&heimdall_store::ext_runner::TimeSourceDesignation {
            client: client_id(),
            designated_at: t0(),
        })
    }

    fn seed_downgrade(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        tx.record_runner_downgrade("session_pty", t0()).map(drop)
    }

    fn seed_issuer_trust(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        tx.trust_remote_issuer(&heimdall_store::ext_runner::TrustedIssuer {
            ca_fingerprint: grant_pin('A').ca_fingerprint,
            ca_public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA".to_owned(),
            controller: client_id(),
            trusted_at: t0(),
        })
    }

    /// ⟨M06 U2⟩ A controller pin for `remote_environment_pins` (the controller's record of
    /// a runner; its document is opaque to the store).
    fn seed_pin_with(
        fingerprint: char,
        json: &str,
    ) -> impl FnOnce(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> + 'static {
        let json = json.to_owned();
        move |tx| {
            tx.put_remote_environment_pin(
                &env7(),
                &route_destination(),
                &heimdall_contract::ids::AccountName::parse("runner")
                    .unwrap_or_else(|e| panic!("{e}")),
                &heimdall_contract::ids::KeyFingerprint::parse(&format!(
                    "SHA256:{}",
                    fingerprint.to_string().repeat(43)
                ))
                .unwrap_or_else(|e| panic!("{e}")),
                &json,
                t0(),
            )
        }
    }

    fn route_destination() -> heimdall_contract::ids::DestinationId {
        heimdall_contract::ids::DestinationId::parse("dst-lab1").unwrap_or_else(|e| panic!("{e}"))
    }

    /// ⟨M06⟩ A direct route to a documentation address.
    fn route(n: u8, host: &str) -> heimdall_contract::route::DestinationRoute {
        heimdall_contract::route::DestinationRoute {
            id: heimdall_contract::ids::RouteId::from_random_bytes([n; 16]),
            route: heimdall_contract::route::RouteSpec::Direct {
                host: format!("{host}.example.invalid"),
                port: None,
            },
            exposure: None,
            consents: Vec::new(),
            identification_timeout_ms: Some(2_000),
        }
    }

    /// ⟨M06 U56⟩ An Iroh endpoint ID for the transport cases.
    fn transport_endpoint(c: char) -> heimdall_contract::ids::IrohEndpointId {
        heimdall_contract::ids::IrohEndpointId::parse(&c.to_string().repeat(64))
            .unwrap_or_else(|e| panic!("{e}"))
    }

    /// ⟨M06 U56⟩ An active K_iroh reference in a test store kind (a reference, no key).
    fn transport_key(c: char) -> heimdall_store::ext_transport::TransportKeyRecord {
        heimdall_store::ext_transport::TransportKeyRecord {
            endpoint: transport_endpoint(c),
            store_kind: "fixture_test".to_owned(),
            store_ref: format!("heimdall-iroh/{}", transport_endpoint(c).as_str()),
            state: heimdall_store::ext_transport::TransportKeyState::Active,
            created_at: t0(),
            destroyed_at: None,
        }
    }

    fn seed_transport_key(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        tx.insert_transport_key(&transport_key('a'))
    }

    /// ⟨M06 U56⟩ The serving endpoint's own exposure consent (no route).
    fn route_consent(n: u8) -> heimdall_store::ext_transport::RouteConsentRecord {
        use heimdall_contract::route::{BindScope, ExposurePolicy};
        heimdall_store::ext_transport::RouteConsentRecord {
            consent: heimdall_contract::ids::ConsentId::from_random_bytes([n; 16]),
            route: None,
            decision: heimdall_contract::ids::DecisionId::from_random_bytes([n; 16]),
            delta: heimdall_store::ext_transport::ExposureDelta {
                endpoint: Some(transport_endpoint('a')),
                serve_before: false,
                serve_after: true,
                bind_before: BindScope::Loopback,
                bind_after: BindScope::Loopback,
                relays_added: Vec::new(),
                direct_fallback_added: false,
                public_infrastructure_added: false,
                external_roost: None,
                after: ExposurePolicy::default(),
            },
            recorded_at: t0(),
        }
    }

    /// The insert, modify and delete cases of each `Rows` or `Part` table, through the
    /// database (audit A4). A delete case exists where the store can delete or settle
    /// the record; it has no delete for a CA, an enrollment, a foreign removal, a pair
    /// preference or the environment (none is ever deleted by Heimdall: a replacement
    /// can only insert or modify them). Panics for a table without cases.
    fn cases(table: &str) -> Vec<Case> {
        use heimdall_contract::enrollment::EnrollmentState as S;
        use heimdall_domain::enrollment::EnrollmentEventKind as K;
        use heimdall_domain::issuance::CaEvent;
        use heimdall_domain::resource::ResourceState as R;
        use heimdall_store::ext_m06::{AppliedLine, RevocationCause};
        match table {
            "issuers" => vec![
                case("insert a CA", nothing, |tx| {
                    tx.insert_issuer(&other_issuer())
                }),
                case("record a store locator", nothing, |tx| {
                    tx.set_issuer_store_locator(&ca(), "replacement-item")
                }),
                case("move the CA", nothing, |tx| {
                    tx.set_issuer_state(&ca(), CaState::Active, CaEvent::RetireApproved, t0())
                        .map(drop)
                }),
            ],
            "enrollments" => vec![
                case("insert a final enrollment", nothing, |tx| {
                    tx.seed_enrollment(&record(9, S::Withdrawn))
                }),
                case(
                    "move an enrollment",
                    |tx| tx.seed_enrollment(&record(8, S::Planned)),
                    |tx| {
                        tx.transition_enrollment(
                            S::Planned,
                            K::DecisionWithdrawn,
                            &record(8, S::Planned),
                        )
                        .map(drop)
                    },
                ),
            ],
            "foreign_removals" => vec![
                case("insert a foreign removal", nothing, |tx| {
                    tx.insert_foreign_removal(&foreign(9))
                }),
                case(
                    "move a foreign removal",
                    |tx| tx.insert_foreign_removal(&foreign(8)),
                    |tx| {
                        tx.transition_foreign_removal(
                            S::Planned,
                            K::ManualRemovalConfirmed,
                            &foreign(8),
                        )
                        .map(drop)
                    },
                ),
            ],
            "pair_preferences" => vec![
                case("insert a pair", nothing, |tx| {
                    tx.set_pair_preference(&pair_pref(), t0())
                }),
                case(
                    "add to an issuing set",
                    |tx| tx.set_pair_preference(&pair_pref(), t0()),
                    |tx| {
                        let mut p = pair_pref();
                        p.issuing_cas.insert(other_ca());
                        tx.set_pair_preference(&p, t0())
                    },
                ),
            ],
            // ⟨M04, M05⟩ Joint wave 0 (migrations 0007, 0008).
            "managed_environments" => vec![
                case("add a managed environment", nothing, |tx| {
                    tx.init_self_environment(&env7())?;
                    tx.insert_managed_environment(&managed_env(9))
                }),
                case(
                    "remove it (its row stays, removed)",
                    |tx| {
                        tx.init_self_environment(&env7())?;
                        tx.insert_managed_environment(&managed_env(9))
                    },
                    |tx| {
                        tx.set_managed_environment_state(
                            &managed_env(9).environment,
                            heimdall_domain::environment::ManagedState::Active,
                            heimdall_domain::environment::ManagedState::Removed,
                            t0(),
                        )
                        .map(drop)
                    },
                ),
            ],
            "wsl_distributions" => vec![
                case("add a distribution record", nothing, |tx| {
                    tx.put_wsl_distribution(&distribution(false))
                }),
                case(
                    "enable Mode A on it",
                    |tx| tx.put_wsl_distribution(&distribution(false)),
                    |tx| tx.put_wsl_distribution(&distribution(true)),
                ),
            ],
            "workspaces" => vec![
                case("trust a workspace", nothing, |tx| {
                    tx.insert_workspace(&workspace_record())
                }),
                case(
                    "list it as stale",
                    |tx| tx.insert_workspace(&workspace_record()),
                    |tx| {
                        tx.set_workspace_state(
                            &workspace_record().id,
                            heimdall_domain::workspace::WorkspaceState::Active,
                            heimdall_domain::workspace::WorkspaceState::Stale,
                        )
                        .map(drop)
                    },
                ),
            ],
            "decisions" => vec![
                case("insert a pending registration", nothing, |tx| {
                    let g = tx.authority_generation()?.0;
                    tx.insert_decision(&registration(1, g))
                }),
                case(
                    "attach a store locator to a pending registration",
                    |tx| {
                        let g = tx.authority_generation()?.0;
                        tx.insert_decision(&registration(1, g))
                    },
                    |tx| {
                        tx.attach_register_issuer_store_locator(
                            &registration(1, 0).id,
                            &registration_report("replacement-item"),
                        )
                        .map(drop)
                    },
                ),
                case(
                    "settle a pending registration",
                    |tx| {
                        let g = tx.authority_generation()?.0;
                        tx.insert_decision(&registration(1, g))
                    },
                    |tx| {
                        tx.complete_decision(
                            &registration(1, 0).id,
                            heimdall_contract::request::Verdict::Deny,
                            t0(),
                        )
                        .map(drop)
                    },
                ),
            ],
            "operations" => vec![
                case("insert an open enrollment operation", nothing, |tx| {
                    insert_op(tx, 6)
                }),
                case(
                    "change its journal, its state unchanged",
                    |tx| insert_op(tx, 6),
                    |tx| tx.append_stage_receipt(&enrollment_op(6).id, &receipt("enroll.journal")),
                ),
                case(
                    "change its state",
                    |tx| insert_op(tx, 6),
                    |tx| {
                        let mut op = enrollment_op(6);
                        op.state = heimdall_contract::OperationState::OutcomeUnknown;
                        tx.update_operation(&op)
                    },
                ),
                case(
                    "settle it (it leaves the open set)",
                    |tx| insert_op(tx, 6),
                    |tx| {
                        let mut op = enrollment_op(6);
                        op.state = heimdall_contract::OperationState::Failed;
                        tx.update_operation(&op)
                    },
                ),
            ],
            "meta" => vec![
                case("record the environment", nothing, |tx| {
                    tx.init_self_environment(&env7())
                }),
                case("insert a pending remote revocation", nothing, seed_remote),
                case("modify a pending remote revocation", seed_remote, |tx| {
                    let mut r = remote_revocation();
                    r.attempts = 3;
                    tx.set_remote_revocation(&r)
                }),
                case("remove a pending remote revocation", seed_remote, |tx| {
                    tx.clear_remote_revocation(&remote_revocation().root)
                }),
                // ⟨M06 U3⟩ The runner's designated time source and its issuer_trust.
                case("designate a time source", nothing, seed_time_source),
                case("designate another time source", seed_time_source, |tx| {
                    tx.designate_time_source(&heimdall_store::ext_runner::TimeSourceDesignation {
                        client: heimdall_contract::ids::ClientId::from_random_bytes([0x3c; 16]),
                        designated_at: t0(),
                    })
                }),
                case("clear the time source", seed_time_source, |tx| {
                    tx.clear_time_source().map(drop)
                }),
                case("trust an issuer", nothing, seed_issuer_trust),
                // ⟨M06 W3⟩ The same CA re-trusted for another controller (a replacement).
                case(
                    "re-trust it for another controller",
                    seed_issuer_trust,
                    |tx| {
                        tx.trust_remote_issuer(&heimdall_store::ext_runner::TrustedIssuer {
                            ca_fingerprint: grant_pin('A').ca_fingerprint,
                            ca_public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA".to_owned(),
                            controller: heimdall_contract::ids::ClientId::from_random_bytes(
                                [0x3c; 16],
                            ),
                            trusted_at: t0(),
                        })
                    },
                ),
                case("untrust it", seed_issuer_trust, |tx| {
                    tx.untrust_remote_issuer(&grant_pin('A').ca_fingerprint)
                        .map(drop)
                }),
                // ⟨M06 W3; ADR-0006 §18.7 item 18⟩ The runner's owner-only downgrade: set,
                // moved by a later event, and cleared are each a difference, so a database
                // without it is never taken for the one that had it.
                case("downgrade the runner", nothing, seed_downgrade),
                case("downgrade it again", seed_downgrade, seed_downgrade),
                case("clear the downgrade", seed_downgrade, |tx| {
                    tx.lift_runner_downgrade(1).map(drop)
                }),
            ],
            "resources" => vec![
                case(
                    "insert a present projection resource",
                    |tx| tx.init_self_environment(&env7()),
                    |tx| tx.upsert_resource(&projection(&env7(), R::Present, R::Present, 1), None),
                ),
                case(
                    "an absent projection resource observed present again",
                    |tx| {
                        tx.init_self_environment(&env7())?;
                        tx.upsert_resource(&projection(&env7(), R::Absent, R::Absent, 1), None)
                    },
                    |tx| {
                        tx.upsert_resource(
                            &projection(&env7(), R::Absent, R::Present, 2),
                            Some(heimdall_domain::resource::ResourceGeneration(1)),
                        )
                    },
                ),
            ],
            // ⟨M06 W1⟩ Migration 0009. The role table, an invitation and the admission
            // generation are written together by the invitation, the join and the
            // tombstone; the store has no delete for any of them (a client never leaves
            // `revoked`), so each one's last case is the tombstone.
            "remote_clients" => vec![
                case("insert a pending client", nothing, seed_invitation),
                case("activate it (a join)", seed_invitation, |tx| {
                    tx.activate_remote_client(&join_record()).map(drop)
                }),
                case(
                    "record the line written, no generation moved",
                    seed_invitation,
                    |tx| {
                        tx.set_remote_client_line(&client_id(), AppliedLine::Active)
                            .map(drop)
                    },
                ),
                case(
                    "tombstone it (no delete: the row stays, revoked)",
                    seed_invitation,
                    |tx| {
                        tx.revoke_remote_client(&client_id(), RevocationCause::Revoked, t0())
                            .map(drop)
                    },
                ),
                // ⟨M06 W3; ADR-0006 §18.7 item 8⟩ Iroh admission is the client's attribute
                // (the `iroh_admission` column): a join copies the invitation's, and the
                // bootstrap owner's is set by `remote init --iroh-endpoint`.
                case(
                    "a join copies the invitation's Iroh admission",
                    |tx| seed_invitation_with(tx, true),
                    |tx| tx.activate_remote_client(&join_record()).map(drop),
                ),
                case(
                    "admit the bootstrap owner over Iroh",
                    seed_bootstrap_owner,
                    |tx| {
                        tx.admit_bootstrap_owner_iroh(&client_id(), &client_endpoint('a'), t0())
                            .map(drop)
                    },
                ),
            ],
            "remote_invitations" => vec![
                case("insert a pending invitation", nothing, seed_invitation),
                case("consume it (a join)", seed_invitation, |tx| {
                    tx.activate_remote_client(&join_record()).map(drop)
                }),
                case(
                    "expire it (no delete: the row stays, expired)",
                    seed_invitation,
                    |tx| {
                        tx.revoke_remote_client(
                            &client_id(),
                            RevocationCause::InvitationExpired,
                            t0(),
                        )
                        .map(drop)
                    },
                ),
            ],
            "remote_widening" => vec![
                case("insert a pending widening record", nothing, seed_widening),
                case("settle it with its terminal result", seed_widening, |tx| {
                    tx.settle_remote_widening(
                        &widening_decision().id,
                        heimdall_domain::decision::DecisionState::Denied,
                        t0(),
                        Some(&serde_json::json!({"code": "CAPABILITY_UNAVAILABLE"})),
                    )
                    .map(drop)
                }),
                // ⟨M06 W5; migration 0013⟩ A local owner's record: inserted, and settled.
                case(
                    "insert a pending local widening record",
                    nothing,
                    seed_local_widening,
                ),
                case(
                    "settle a local widening record with its terminal result",
                    seed_local_widening,
                    |tx| {
                        tx.settle_remote_widening(
                            &local_widening_decision().id,
                            heimdall_domain::decision::DecisionState::Denied,
                            t0(),
                            Some(&serde_json::json!({"code": "CAPABILITY_UNAVAILABLE"})),
                        )
                        .map(drop)
                    },
                ),
            ],
            // ⟨M06 U2⟩ The controller's pinned runners: insert, re-pin (a repair), forget.
            "remote_environment_pins" => vec![
                case(
                    "record a runner",
                    nothing,
                    seed_pin_with('A', r#"{"pinned":1}"#),
                ),
                case(
                    "re-pin it (a repair through verified access)",
                    seed_pin_with('A', r#"{"pinned":1}"#),
                    seed_pin_with('B', r#"{"pinned":2}"#),
                ),
                case(
                    "forget it (environment remove)",
                    seed_pin_with('A', r#"{"pinned":1}"#),
                    |tx| tx.remove_remote_environment_pin(&env7()).map(drop),
                ),
            ],
            // ⟨M06 W3, ruling W0C-Q4⟩ Only narrowing moves it: an invitation no longer does.
            "remote_authority_generation" => vec![
                case(
                    "the first tombstone sets the generation",
                    seed_invitation,
                    |tx| {
                        tx.revoke_remote_client(&client_id(), RevocationCause::Revoked, t0())
                            .map(drop)
                    },
                ),
                case(
                    "an endpoint replacement sets it too (it is never deleted)",
                    seed_client_endpoint,
                    |tx| {
                        tx.set_remote_client_endpoint(&client_id(), &client_endpoint('b'), t0())
                            .map(drop)
                    },
                ),
            ],
            // ⟨M06 W3⟩ Migration 0011: a client's endpoint, recorded at its join, replaced by
            // its rotation, deleted with its tombstone.
            "remote_client_endpoints" => vec![
                case(
                    "record a client's endpoint",
                    |tx| {
                        seed_invitation_with(tx, true)?;
                        tx.activate_remote_client(&join_record()).map(drop)
                    },
                    |tx| {
                        tx.set_remote_client_endpoint(&client_id(), &client_endpoint('a'), t0())
                            .map(drop)
                    },
                ),
                case("replace it (rotation)", seed_client_endpoint, |tx| {
                    tx.set_remote_client_endpoint(&client_id(), &client_endpoint('b'), t0())
                        .map(drop)
                }),
                case(
                    "delete it with the client's tombstone",
                    seed_client_endpoint,
                    |tx| {
                        tx.revoke_remote_client(&client_id(), RevocationCause::Revoked, t0())
                            .map(drop)
                    },
                ),
            ],
            "destination_routes" => vec![
                case("store a route list", nothing, |tx| {
                    tx.put_destination_routes(&route_destination(), &[route(1, "a")], t0())
                }),
                case(
                    "reorder and extend the list",
                    |tx| tx.put_destination_routes(&route_destination(), &[route(1, "a")], t0()),
                    |tx| {
                        tx.put_destination_routes(
                            &route_destination(),
                            &[route(2, "b"), route(1, "a")],
                            t0(),
                        )
                    },
                ),
                case(
                    "remove the list (back to the one-element case)",
                    |tx| tx.put_destination_routes(&route_destination(), &[route(1, "a")], t0()),
                    |tx| tx.remove_destination_routes(&route_destination()).map(drop),
                ),
            ],
            // ⟨M06 U56⟩ The K_iroh references (never the key) and the exposure consents.
            "transport_keys" => vec![
                case(
                    "record an active K_iroh reference",
                    nothing,
                    seed_transport_key,
                ),
                case(
                    "withdraw it (rotation or removal; the row stays, destroyed)",
                    seed_transport_key,
                    |tx| {
                        tx.destroy_transport_key(&transport_endpoint('a'), t0())
                            .map(drop)
                    },
                ),
                case(
                    "rotate it (the old one withdrawn, a new one active)",
                    seed_transport_key,
                    |tx| tx.rotate_transport_key(&transport_key('b'), t0()).map(drop),
                ),
                case(
                    "delete a withdrawn reference (its item is gone)",
                    |tx| {
                        seed_transport_key(tx)?;
                        tx.destroy_transport_key(&transport_endpoint('a'), t0())
                            .map(drop)
                    },
                    |tx| tx.remove_transport_key(&transport_endpoint('a')).map(drop),
                ),
            ],
            "route_consents" => vec![
                case("record an exposure consent", nothing, |tx| {
                    tx.insert_route_consent(&route_consent(1))
                }),
                case(
                    "replace it (remove, then record another)",
                    |tx| tx.insert_route_consent(&route_consent(1)),
                    |tx| {
                        tx.remove_route_consents(None, t0())?;
                        tx.insert_route_consent(&route_consent(2))
                    },
                ),
                case(
                    "remove it (exposure narrowing)",
                    |tx| tx.insert_route_consent(&route_consent(1)),
                    |tx| tx.remove_route_consents(None, t0()).map(drop),
                ),
            ],
            // ⟨M06 U3⟩ A runner grant's pin to its issuing controller and CA: a first install
            // pins it, another issuer is refused (never re-pinned), the grant's purge forgets it.
            "remote_grant_issuers" => vec![
                case("pin a grant to its issuer", nothing, seed_grant_pin),
                case(
                    "re-pin it after its record was forgotten (another CA)",
                    seed_grant_pin,
                    |tx| {
                        tx.forget_remote_grant_issuer(&grant_pin('A').grant)?;
                        tx.pin_remote_grant_issuer(&grant_pin('B')).map(drop)
                    },
                ),
                case("forget it with its grant", seed_grant_pin, |tx| {
                    tx.forget_remote_grant_issuer(&grant_pin('A').grant)
                        .map(drop)
                }),
            ],
            // ⟨M06 U4⟩ The controller's outbox of typed narrowing effects: an effect produced,
            // acknowledged, or dropped between the confirmation and the purge is a changed
            // inventory (an undelivered revoke or cutoff must not be lost silently).
            "remote_effect_outbox" => vec![
                case("produce an effect", nothing, seed_outbox_effect),
                case("acknowledge it", seed_outbox_effect, |tx| {
                    tx.acknowledge_remote_effect(&effect_ack(1, false), t0())
                        .map(drop)
                }),
                case("drop the environment's effects", seed_outbox_effect, |tx| {
                    tx.forget_remote_effect_outbox(&effect_environment())
                        .map(drop)
                }),
            ],
            // ⟨M06 W4⟩ Migration 0012, the controller's lift acknowledgements: one recorded
            // (it is one of the two things that reopen issuance for a runner), and dropped
            // with the environment's effects.
            "remote_lift_acks" => vec![
                case("acknowledge a lift", seed_delivered_effect, |tx| {
                    tx.acknowledge_remote_lift(
                        &effect_environment(),
                        &effect_key(1, "2026-12-01T00:00:00Z"),
                        t0(),
                    )
                    .map(drop)
                }),
                case(
                    "drop it with the environment's effects",
                    |tx| {
                        seed_delivered_effect(tx)?;
                        tx.acknowledge_remote_lift(
                            &effect_environment(),
                            &effect_key(1, "2026-12-01T00:00:00Z"),
                            t0(),
                        )
                        .map(drop)
                    },
                    |tx| {
                        tx.forget_remote_effect_outbox(&effect_environment())
                            .map(drop)
                    },
                ),
            ],
            // ⟨M06 U4⟩ The runner's acknowledgements: a new one, and one whose enforcement
            // state a re-application rewrote.
            "remote_effect_acks" => vec![
                case("acknowledge an effect", seed_policy_revision, |tx| {
                    tx.record_remote_effect_ack(&effect_ack(1, false))
                }),
                case("rewrite its enforcement state", seed_effect_ack, |tx| {
                    tx.record_remote_effect_ack(&effect_ack(1, true))
                }),
            ],
            // ⟨M06 U4⟩ The runner's delivered policy revisions: a new revision, another
            // producer's revision of the same number, and a redelivery that shortens a cutoff.
            "remote_policy_revisions" => vec![
                case("record a delivered cutoff", nothing, seed_policy_revision),
                case(
                    "another producer's revision of the same scope",
                    seed_policy_revision,
                    |tx| {
                        // ⟨M08 W4 SEC-3b, R2⟩ Another producer's row: the same producer's next
                        // in-force revision of the same scope and kind is coalesced into its row
                        // (a shortening one changes it: the redelivery case below).
                        let mut row = effect_revision(2, "2026-12-01T00:00:00Z");
                        row.producer =
                            heimdall_contract::ids::ClientId::from_random_bytes([0x5c; 16]);
                        tx.record_remote_policy_revision(&row).map(drop)
                    },
                ),
                case("shorten it by redelivery", seed_policy_revision, |tx| {
                    tx.record_remote_policy_revision(&effect_revision(1, "2026-11-30T00:00:00Z"))
                        .map(drop)
                }),
            ],
            other => panic!(
                "`{other}` is classified Rows or Part but has no case here: add its insert, modify and delete cases"
            ),
        }
    }

    /// `decision_kinds_are_classified_for_the_snapshot` (audit A4): every
    /// `DecisionKind` variant (read from the domain source, so a new one is seen) is
    /// named by [`decision_kind_name`] and classified exactly once in
    /// [`DECISION_RECOVERY`], each excluded one with its reason; `RegisterIssuer` is
    /// included.
    #[test]
    fn decision_kinds_are_classified_for_the_snapshot() {
        let src = include_str!("../../domain/src/decision.rs");
        let body = &src[src
            .find("pub enum DecisionKind")
            .unwrap_or_else(|| panic!("no enum"))..];
        let body = &body[..body.find("\n}\n").unwrap_or_else(|| panic!("no end"))];
        let variants: Vec<String> = body
            .lines()
            .filter_map(|l| {
                let t = l.strip_prefix("    ")?;
                let first = t.chars().next()?;
                (first.is_ascii_uppercase() && !t.starts_with("///")).then(|| {
                    t.split([' ', '{', ',', '('])
                        .next()
                        .unwrap_or_default()
                        .to_owned()
                })
            })
            .collect();
        // ⟨M05⟩ Revision 5 adds `TrustWorkspace` and `ReconcileWorkspace`; ⟨M04 U5⟩
        // `AddEnvironment`; ⟨M06 W2⟩ `RemoteWidening`.
        assert_eq!(variants.len(), 15, "{variants:?}");
        let snake = |v: &str| {
            let mut out = String::new();
            for (i, c) in v.chars().enumerate() {
                if c.is_ascii_uppercase() {
                    if i > 0 {
                        out.push('_');
                    }
                    out.push(c.to_ascii_lowercase());
                } else {
                    out.push(c);
                }
            }
            out
        };
        for v in &variants {
            let name = snake(v);
            let entries: Vec<_> = DECISION_RECOVERY
                .iter()
                .filter(|(k, _)| *k == name)
                .collect();
            assert_eq!(
                entries.len(),
                1,
                "decision kind `{name}` is classified {} times in DECISION_RECOVERY (exactly once: included, or excluded with its reason)",
                entries.len()
            );
            assert!(entries[0].1.is_none_or(|w| !w.is_empty()));
        }
        assert_eq!(DECISION_RECOVERY.len(), variants.len(), "no stray entry");
        assert!(decision_in_snapshot(&registration(1, 0).kind));
        assert_eq!(
            decision_kind_name(&registration(1, 0).kind),
            "register_issuer"
        );
    }

    /// ⟨M06 W3; ADR-0006 §18.7 item 18⟩ The inventory lists a remote runner's owner-only
    /// downgrade (JSON and text), and nothing for a runner without one.
    #[test]
    fn the_inventory_lists_a_runners_owner_only_downgrade() {
        let (_d, state, _) = state_dir();
        let store =
            Store::open(&db_of(&state), Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        let read = || Inventory::read_store(&store).unwrap_or_else(|e| panic!("{e}"));
        let plain = annotate(
            report(true, true, true, None, Vec::new(), Vec::new()),
            &read(),
            None,
        );
        assert!(plain.env.data.get(RUNNER_OWNER_ONLY).is_none());
        assert!(!plain.human.contains("owner-only"), "{}", plain.human);
        store
            .transaction(seed_downgrade)
            .unwrap_or_else(|e| panic!("{e}"));
        let inv = read();
        let out = annotate(
            report(true, true, true, None, Vec::new(), Vec::new()),
            &inv,
            None,
        );
        assert_eq!(out.env.data[RUNNER_OWNER_ONLY]["cause"], "session_pty");
        assert!(out.env.data[RUNNER_OWNER_ONLY]["recorded_at"].is_string());
        assert!(
            out.human.contains("owner-only") && out.human.contains("session_pty"),
            "{}",
            out.human
        );
        // A refusal's listing carries it too.
        let mut map = serde_json::Map::new();
        inv.insert_listing(&mut map);
        assert_eq!(map[RUNNER_OWNER_ONLY]["cause"], "session_pty");
    }

    /// `meta_keys_are_classified_for_the_snapshot` (audit A4): every `META_*` key
    /// constant of the store's sources is classified in `META_RECOVERY` (exactly, or by
    /// its prefix), and no store source writes a literal key past them.
    #[test]
    fn meta_keys_are_classified_for_the_snapshot() {
        use heimdall_store::ext_m03::META_RECOVERY;
        let sources = [
            include_str!("../../store/src/lib.rs"),
            include_str!("../../store/src/ext.rs"),
            include_str!("../../store/src/ext_m03.rs"),
            // ⟨M05⟩ The trusted-work accessors' meta keys (decision bases, preferences).
            include_str!("../../store/src/ext_m05.rs"),
            // ⟨M06 U3⟩ The runner's time source and issuer_trust.
            include_str!("../../store/src/ext_runner.rs"),
            // ⟨M06 W3⟩ The recorded serve port and its bind failure (ADR-0012 §2.1).
            include_str!("../../store/src/ext_transport.rs"),
            // ⟨M06 U4⟩ The controller's contact observations of its runners (ADR-0012 §7.1).
            include_str!("../../store/src/ext_effects.rs"),
        ];
        let mut keys = Vec::new();
        for src in sources {
            // Production code only: the test modules seed literal rows of their own.
            let code = src.split("#[cfg(test)]").next().unwrap_or_default();
            for line in code.lines() {
                let t = line.trim_start();
                if let Some(rest) = t
                    .strip_prefix("const META_")
                    .or_else(|| t.strip_prefix("pub const META_"))
                    && let Some(v) = rest.split('"').nth(1)
                    && rest.contains(": &str")
                {
                    keys.push(v.to_owned());
                }
                assert!(
                    !t.contains("set_meta(\"") && !t.contains(".meta(\""),
                    "a literal meta key: {t}"
                );
            }
        }
        assert!(keys.len() >= 19, "{keys:?}");
        for k in &keys {
            let classified = META_RECOVERY.iter().filter(|(m, _)| m == k).count();
            assert_eq!(
                classified, 1,
                "meta key `{k}` is classified {classified} times in META_RECOVERY"
            );
        }
        assert_eq!(META_RECOVERY.len(), keys.len(), "no stray entry");
    }

    /// `uninstall_purge_refuses_pending_registration_locator` (the audit's
    /// `revp_probe_pending_registration_locator_is_accepted`, A2): a replacement's init
    /// writes a K_ca store item, records its locator on a pending `RegisterIssuer`
    /// decision (the only record of the item) and stops; the purge then refuses
    /// `uninstall_inventory_changed`, deleting nothing.
    #[test]
    fn uninstall_purge_refuses_pending_registration_locator() {
        for attach_to_existing in [false, true] {
            let (_d, state, _) = state_dir();
            if attach_to_existing {
                let store = Store::open(&db_of(&state), Arc::new(NoFaults))
                    .unwrap_or_else(|e| panic!("{e}"));
                store
                    .transaction(|tx| {
                        let g = tx.authority_generation()?.0;
                        tx.insert_decision(&registration(1, g))
                    })
                    .unwrap_or_else(|e| panic!("{e}"));
            }
            let confirmed = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
            replacement_writes(&state, move |tx| {
                if !attach_to_existing {
                    let g = tx.authority_generation()?.0;
                    tx.insert_decision(&registration(1, g))?;
                }
                tx.attach_register_issuer_store_locator(
                    &registration(1, 0).id,
                    &registration_report("replacement-item"),
                )
                .map(drop)
            });
            let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {
                panic!("the purge reached its deletion over a pending registration's store item")
            });
            let PurgeEnd::Changed(now) = end else {
                panic!("a pending registration's store locator was purged ({attach_to_existing})");
            };
            let out = inventory_changed(None, &now, EffectStatus::Partial);
            assert_eq!(
                out.env.data["error"]["reason"],
                reason::UNINSTALL_INVENTORY_CHANGED
            );
            assert!(db_of(&state).exists(), "nothing was deleted");
        }
    }

    /// ⟨Converge⟩ `uninstall_purge_refuses_replaced_store_locator`: a replacement's
    /// restore replaces the recorded store locator (the old one displaced): refused,
    /// even for a CA whose retirement this uninstall ran (its displaced locators may
    /// only shrink, its recorded locator never changes).
    #[test]
    fn uninstall_purge_refuses_replaced_store_locator() {
        let (_d, state, _) = state_dir();
        let store =
            Store::open(&db_of(&state), Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store
            .transaction(|tx| tx.set_issuer_store_locator(&ca(), "item-1"))
            .unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        let confirmed = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        replacement_writes(&state, |tx| {
            tx.replace_issuer_store_locator(&ca(), Some("item-1"), "item-2")
        });
        assert!(!unchanged(&state, &confirmed, &[]));
    }

    /// ⟨Converge⟩ `uninstall_purge_refuses_new_final_enrollment`: an enrollment record
    /// in a final state (no remote obligation, so the earlier obligation-only check let
    /// it through) added by a replacement is a difference.
    #[test]
    fn uninstall_purge_refuses_new_final_enrollment() {
        use heimdall_contract::enrollment::EnrollmentState as S;
        let (_d, state, confirmed) = state_dir();
        replacement_writes(&state, |tx| tx.seed_enrollment(&record(3, S::Withdrawn)));
        let now = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            now.clear(),
            "no obligation: only the full comparison sees it"
        );
        assert!(!confirmed.unchanged_but_for(&now, &OwnChanges::default()));
    }

    /// ⟨Converge⟩ `uninstall_purge_refuses_changed_issuing_set`: a pair's issuing set
    /// gaining a CA is a difference; its projection state (which the rollback changes)
    /// and its preference are not.
    #[test]
    fn uninstall_purge_refuses_changed_issuing_set() {
        let (_d, state, _) = state_dir();
        let store =
            Store::open(&db_of(&state), Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store
            .transaction(|tx| tx.set_pair_preference(&pair_pref(), t0()))
            .unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        let confirmed = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        replacement_writes(&state, |tx| {
            let mut p = pair_pref();
            p.projection = heimdall_domain::enrollment::ProjectionStatus::Applied { generation: 4 };
            p.mechanism = heimdall_contract::managed::PreferredMechanism::Existing;
            tx.set_pair_preference(
                &p,
                t0().checked_add(Duration::from_secs(9))
                    .unwrap_or_else(|_| panic!("time")),
            )
        });
        assert!(
            unchanged(&state, &confirmed, &[]),
            "projection and preference ignored"
        );
        replacement_writes(&state, |tx| {
            let mut p = pair_pref();
            p.issuing_cas.insert(other_ca());
            tx.set_pair_preference(&p, t0())
        });
        assert!(!unchanged(&state, &confirmed, &[]));
    }

    fn observed(state: CaState, locator: Option<&str>, displaced: &[&str]) -> CaObserved {
        CaObserved {
            state,
            locator: locator.map(str::to_owned),
            displaced: displaced.iter().map(|d| (*d).to_owned()).collect(),
        }
    }

    /// Move [`ca`] along the retirement steps from `active` to `to`.
    fn retire_to(tx: &mut heimdall_store::Txn<'_>, to: CaState) -> heimdall_store::Result<()> {
        use heimdall_domain::issuance::CaEvent as E;
        let mut from = CaState::Active;
        for event in [
            E::RetireApproved,
            E::UnloadConfirmed,
            E::StoreItemDeleted,
            E::RetirementRecorded,
        ] {
            if from == to {
                break;
            }
            from = tx
                .set_issuer_state(&ca(), from, event, t0())?
                .unwrap_or_else(|e| panic!("{e:?}"))
                .state;
        }
        Ok(())
    }

    /// ⟨§17.32 item 1; audit A3⟩ `uninstall_purge_admits_only_its_own_retirement`: the
    /// change one of this uninstall's retirement runs was observed to make (`active` with
    /// a displaced item → `retired` with it confirmed deleted) is admitted, exactly: the
    /// same end state without the run, a run observed to end elsewhere, or a run of
    /// another CA is a difference.
    #[test]
    fn uninstall_purge_admits_only_its_own_retirement() {
        let (_d, state, _) = state_dir();
        let store =
            Store::open(&db_of(&state), Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store
            .transaction(|tx| {
                tx.set_issuer_store_locator(&ca(), "item-1")?;
                tx.replace_issuer_store_locator(&ca(), Some("item-1"), "item-2")
            })
            .unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        let confirmed = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        replacement_writes(&state, |tx| {
            retire_to(tx, CaState::Retired)?;
            assert!(tx.resolve_displaced_store_locator(&ca(), "item-1")?);
            Ok(())
        });
        let run = |ca: CaFingerprint, to: CaState, displaced: &[&str]| OwnRetirement {
            ca,
            before: observed(CaState::Active, Some("item-2"), &["item-1"]),
            after: observed(to, Some("item-2"), displaced),
        };
        assert!(
            unchanged(&state, &confirmed, &[run(ca(), CaState::Retired, &[])]),
            "its own retirement is admitted"
        );
        assert!(!unchanged(&state, &confirmed, &[]), "anyone else's is not");
        assert!(!unchanged(
            &state,
            &confirmed,
            &[run(other_ca(), CaState::Retired, &[])]
        ));
        assert!(
            !unchanged(&state, &confirmed, &[run(ca(), CaState::Unloaded, &[])]),
            "a run observed to end at unloaded admits no later step"
        );
        assert!(
            !unchanged(
                &state,
                &confirmed,
                &[run(ca(), CaState::Retired, &["item-1"])]
            ),
            "a run observed to keep its displaced item admits no deletion"
        );
    }

    /// `uninstall_purge_refuses_foreign_change_after_declined_retire` (audit A3): a
    /// declined retirement run changes nothing and records no own change (its CA as
    /// observed before and after is the same); a later foreign change to that CA (the
    /// leftover decision approved elsewhere: `active` → `unloaded`) refuses the purge.
    #[test]
    fn uninstall_purge_refuses_foreign_change_after_declined_retire() {
        use heimdall_contract::issuer::{CaStatus, IssuerState, IssuerStatus};
        let (_d, state, confirmed) = state_dir();
        // The declined run, on a session whose status shows the CA active throughout.
        struct Declined {
            status: Envelope<serde_json::Value>,
        }
        impl crate::cli::Session for Declined {
            async fn request(&mut self, request: Request) -> Envelope<serde_json::Value> {
                match request {
                    Request::Issuer(heimdall_contract::issuer::IssuerRequest::Status) => {
                        self.status.clone()
                    }
                    _ => crate::setup_cmd::failure(
                        Code::InteractionRequired,
                        "fixture: declined",
                        None,
                    ),
                }
            }
            async fn attend(&mut self) -> Envelope<serde_json::Value> {
                Envelope::ok(serde_json::json!({}))
            }
        }
        let st = IssuerStatus {
            state: IssuerState::NotInitialized,
            reason: None,
            cas: vec![CaStatus {
                fingerprint: ca(),
                state: CaState::Active,
                store: StoreKind::LinuxSecretService,
                backup_sha256: "00".repeat(32),
                backup_created_at: t0(),
                restored_without_log: false,
                enrollments: heimdall_contract::issuer::EnrollmentCounts::default(),
                store_locator: Some("item-1".to_owned()),
            }],
            orphan_store_items: Vec::new(),
            issuer_isolation: heimdall_contract::managed::IssuerIsolation::SameUserProcess,
            bundle_stale: false,
        };
        let mut s = Declined {
            status: Envelope::ok(serde_json::to_value(&st).unwrap_or_else(|e| panic!("{e}"))),
        };
        let mut inv = confirmed.clone();
        inv.items = vec![StoreItem {
            ca: ca(),
            state: CaState::Active,
            store_kind: StoreKind::LinuxSecretService,
            locator: Some("item-1".to_owned()),
            backup_created_at: t0(),
            fate: Fate::DeletionOffered,
            retire: None,
        }];
        let mut p = Script {
            answers: vec![Answer::No],
            shown: Vec::new(),
        };
        let own = block_on(retire_offered(&mut s, &mut p, &ctx(true, false), &mut inv));
        assert!(
            own.is_empty(),
            "a declined run records no own change: {own:?}"
        );
        assert!(matches!(
            inv.items[0].retire,
            Some(RetireRun::Stopped { .. })
        ));
        replacement_writes(&state, |tx| retire_to(tx, CaState::Unloaded));
        assert!(
            !unchanged(&state, &confirmed, &own),
            "the foreign change refuses"
        );
    }

    /// `uninstall_purge_refuses_journal_change_on_unchanged_state` (audit A5): an open
    /// enrollment operation whose journal changes (a receipt appended) while its state
    /// and its enrollment stay as they were refuses the purge.
    #[test]
    fn uninstall_purge_refuses_journal_change_on_unchanged_state() {
        assert!(case_refuses(
            Box::new(|tx| insert_op(tx, 6)),
            Box::new(|tx| tx.append_stage_receipt(&enrollment_op(6).id, &receipt("enroll.journal"))),
        ));
    }

    // --- ADR-0008 §17.32 item 7: pending remote revocations; the cleanup-intent paths

    /// A pending remote revocation of a revoked root grant (one attempt made).
    fn remote_revocation() -> heimdall_domain::revocation::PendingRemoteRevocation {
        let root = heimdall_contract::ids::GrantId::from_random_bytes([3; 16]);
        heimdall_domain::revocation::PendingRemoteRevocation {
            root: root.clone(),
            grants: vec![root],
            attempts: 1,
            last_attempt_at: t0(),
            stopped: false,
            obligations: Vec::new(),
            claimed_at: None,
            rearmed_effects: Vec::new(),
            cap: None,
            claim_seq: None,
        }
    }

    /// The root's tombstone and its pending remote revocation.
    fn seed_remote(tx: &mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> {
        let r = remote_revocation();
        tx.insert_tombstone(&heimdall_domain::revocation::Tombstone {
            grant: r.root.clone(),
            cascade: Vec::new(),
            generation: heimdall_domain::policy::AuthorityGeneration(0),
            revoked_at: t0(),
            remote_pending: Vec::new(),
            cause: heimdall_domain::revocation::RevocationCause::Revoke,
        })?;
        tx.set_remote_revocation(&r)
    }

    /// A session answering the fence's retry with `answer` (and recording each kind).
    struct Retry {
        answer: Envelope<serde_json::Value>,
        sent: Vec<String>,
    }

    impl crate::cli::Session for Retry {
        async fn request(&mut self, request: Request) -> Envelope<serde_json::Value> {
            self.sent.push(request.kind().to_owned());
            self.answer.clone()
        }
        async fn attend(&mut self) -> Envelope<serde_json::Value> {
            Envelope::ok(serde_json::json!({}))
        }
    }

    /// The runtime's answer to the retry for [`remote_revocation`]: one round, still
    /// pending.
    fn retried_once() -> RemoteRetry {
        RemoteRetry {
            root_grant: remote_revocation().root.as_str().to_owned(),
            outcome: "attempted_still_pending".to_owned(),
            attempts_before: 1,
            attempts_after: 2,
            stopped: false,
            pending: true,
            record: Some(after_retry()),
        }
    }

    /// [`remote_revocation`] as the one retry left it: round 2 claimed and completed,
    /// with its adapter obligation still pending.
    fn after_retry() -> heimdall_domain::revocation::PendingRemoteRevocation {
        let mut r = remote_revocation();
        r.attempts = 2;
        r.last_attempt_at = t0()
            .checked_add(Duration::from_secs(5))
            .unwrap_or_else(|_| panic!("time"));
        r.claim_seq = Some(2);
        r.obligations = vec![obligation("fake-a")];
        r
    }

    /// A pending adapter obligation of [`remote_revocation`]'s root grant.
    fn obligation(instance: &str) -> heimdall_domain::revocation::RemoteObligation {
        heimdall_domain::revocation::RemoteObligation {
            grant: remote_revocation().root,
            adapter: heimdall_domain::operation::AdapterIdentity {
                mechanism: "fake".to_owned(),
                instance: instance.to_owned(),
            },
            reason: None,
            attempts: Some(2),
            stopped: false,
            effect_round: Some(1),
            effect_seq: Some(1),
            kind: heimdall_domain::revocation::ObligationKind::default(),
        }
    }

    // --- ADR-0008 §17.41: a plain uninstall's fence check and the retry rounds

    /// A plain uninstall (no `--purge-state`, no acknowledgement flag).
    fn plain() -> UninstallArgs {
        UninstallArgs {
            keep_remote_enrollments: false,
            purge_state: false,
            bundle: None,
        }
    }

    /// [`remote_revocation`] with its adapter obligation, as a revoke leaves it.
    fn pending_with_obligation() -> heimdall_domain::revocation::PendingRemoteRevocation {
        let mut r = remote_revocation();
        r.obligations = vec![obligation("fake-a")];
        r.claim_seq = Some(1);
        r
    }

    /// What one supervisor retry round writes to `r` (`crates/app` `plan_obligation_calls`
    /// and `stop_capped_obligations`): the record's count, time, claim and sequence, and
    /// here its cap reached (`stopped`); each obligation's count, stop and reason.
    fn after_round(
        mut r: heimdall_domain::revocation::PendingRemoteRevocation,
    ) -> heimdall_domain::revocation::PendingRemoteRevocation {
        r.attempts += 7;
        r.last_attempt_at = t0()
            .checked_add(Duration::from_secs(55))
            .unwrap_or_else(|_| panic!("time"));
        r.claimed_at = Some(r.last_attempt_at);
        r.claim_seq = Some(r.claim_seq.unwrap_or(0) + 23);
        r.stopped = true;
        for o in &mut r.obligations {
            o.attempts = Some(o.attempts.unwrap_or(0) + 7);
            o.stopped = true;
            o.reason = Some(heimdall_domain::revocation::RemotePendingReason::AdapterUnavailable);
        }
        r
    }

    /// `fence_and_revalidate` over a store holding [`pending_with_obligation`], with
    /// `change` committed between the confirmation's read and the fence's re-read.
    fn revalidate_across(
        args: &UninstallArgs,
        change: impl FnOnce(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> + 'static,
    ) -> (Result<(), Outcome>, Vec<String>) {
        revalidate_from(pending_with_obligation(), args, change)
    }

    /// [`revalidate_across`] over a store holding `seeded` (a record of
    /// [`remote_revocation`]'s root).
    fn revalidate_from(
        seeded: heimdall_domain::revocation::PendingRemoteRevocation,
        args: &UninstallArgs,
        change: impl FnOnce(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()> + 'static,
    ) -> (Result<(), Outcome>, Vec<String>) {
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let stored = seeded.clone();
        let db = database(d.path(), |tx| {
            seed_remote(tx)?;
            // A second revoked root, for a record added later (its tombstone is not in
            // the compared snapshot).
            tx.insert_tombstone(&heimdall_domain::revocation::Tombstone {
                grant: heimdall_contract::ids::GrantId::from_random_bytes([4; 16]),
                cascade: Vec::new(),
                generation: heimdall_domain::policy::AuthorityGeneration(0),
                revoked_at: t0(),
                remote_pending: Vec::new(),
                cause: heimdall_domain::revocation::RevocationCause::Revoke,
            })?;
            tx.set_remote_revocation(&stored)
        });
        let confirmed = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(confirmed.remote_revocations, vec![seeded]);
        let db2 = db.clone();
        let mut s = FenceSession {
            acquired: Envelope::ok(serde_json::json!({ "fence": "held" })),
            sent: Vec::new(),
            between: Some(Box::new(move || {
                let store = Store::open(&db2, Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
                store.transaction(change).unwrap_or_else(|e| panic!("{e}"));
            })),
        };
        let r = block_on(fence_and_revalidate(&mut s, &db, &confirmed, true, args));
        (r, s.sent)
    }

    fn refused_as_changed(r: &Result<(), Outcome>) -> bool {
        r.as_ref().is_err_and(|out| {
            out.env.data["error"]["reason"] == reason::UNINSTALL_INVENTORY_CHANGED
                && out.env.data["error"]["effect_status"] == "none"
        })
    }

    /// `plain_uninstall_passes_the_fence_across_retry_rounds` (ADR-0008 §17.41; the WSL
    /// E3 run): the supervisor's retry rounds on a pending remote revocation (counts,
    /// time, claim, sequence, stops, reason) between the owner's confirmation and the
    /// fence are not a change to what the owner confirmed, so a plain uninstall goes on
    /// with the fence held.
    #[test]
    fn plain_uninstall_passes_the_fence_across_retry_rounds() {
        let (r, sent) = revalidate_across(&plain(), |tx| {
            tx.set_remote_revocation(&after_round(pending_with_obligation()))
        });
        assert!(r.is_ok(), "retry rounds refused a plain uninstall");
        assert_eq!(
            sent,
            vec!["uninstall_fence.acquire".to_owned()],
            "the fence stays held"
        );
    }

    /// `plain_uninstall_refuses_a_changed_remote_obligation` (ADR-0008 §17.41): the plain
    /// check still refuses every change to the obligations themselves, also when the
    /// round fields changed with it: a record added, a record gone, an obligation added,
    /// an obligation re-armed (its effect sequence), a covered grant added.
    #[test]
    fn plain_uninstall_refuses_a_changed_remote_obligation() {
        let other = heimdall_contract::ids::GrantId::from_random_bytes([4; 16]);
        let o2 = other.clone();
        let (r, _) = revalidate_across(&plain(), move |tx| {
            let mut added = after_round(pending_with_obligation());
            added.root = o2.clone();
            added.grants = vec![o2.clone()];
            added.obligations[0].grant = o2;
            tx.set_remote_revocation(&added)
        });
        assert!(refused_as_changed(&r), "a new record");
        let (r, _) = revalidate_across(&plain(), |tx| {
            tx.clear_remote_revocation(&remote_revocation().root)
        });
        assert!(refused_as_changed(&r), "a record gone");
        let (r, _) = revalidate_across(&plain(), |tx| {
            let mut more = after_round(pending_with_obligation());
            more.obligations.push(obligation("fake-b"));
            tx.set_remote_revocation(&more)
        });
        assert!(refused_as_changed(&r), "an obligation added");
        let (r, _) = revalidate_across(&plain(), |tx| {
            let mut rearmed = after_round(pending_with_obligation());
            rearmed.obligations[0].effect_seq = Some(9);
            tx.set_remote_revocation(&rearmed)
        });
        assert!(refused_as_changed(&r), "an obligation re-armed");
        let (r, _) = revalidate_across(&plain(), move |tx| {
            let mut wider = after_round(pending_with_obligation());
            let mut owed = obligation("fake-a");
            owed.grant = other.clone();
            wider.grants.push(other);
            wider.obligations.push(owed);
            tx.set_remote_revocation(&wider)
        });
        assert!(refused_as_changed(&r), "a covered grant added");
    }

    /// [`remote_revocation`] as a managed revoke leaves it (E5, I-12; ADR-0008 D7 item
    /// 3): its adapter obligation turned into a `bounded_by_expiry` one, at `status`.
    fn bounded_pending(
        status: heimdall_contract::managed::ResidualStatus,
    ) -> heimdall_domain::revocation::PendingRemoteRevocation {
        let mut r = remote_revocation();
        let mut o = obligation("managed-a");
        o.adapter.mechanism = heimdall_app::operations::MANAGED_CERTIFICATE.to_owned();
        o.attempts = Some(0);
        o.effect_round = None;
        o.effect_seq = None;
        o.kind = heimdall_domain::revocation::ObligationKind::BoundedByExpiry {
            latest_valid_before: t0()
                .checked_add(Duration::from_secs(3600))
                .unwrap_or_else(|_| panic!("time")),
            clock: heimdall_contract::managed::DestinationClock::Unmeasured,
            status,
        };
        r.obligations = vec![o];
        r.claim_seq = Some(1);
        r
    }

    /// `plain_uninstall_fence_compares_bounded_obligations` (E5, I-12; ADR-0008 §17.41):
    /// the inventory reads a record of `bounded_by_expiry` obligations like any other;
    /// round fields written on it still pass the plain check, and a residual that
    /// settled since the confirmation (the obligation's kind, compared exactly) is a
    /// change, refused.
    #[test]
    fn plain_uninstall_fence_compares_bounded_obligations() {
        use heimdall_contract::managed::ResidualStatus;
        let (r, _) = revalidate_from(
            bounded_pending(ResidualStatus::PendingUntil),
            &plain(),
            |tx| {
                tx.set_remote_revocation(&after_round(bounded_pending(
                    ResidualStatus::PendingUntil,
                )))
            },
        );
        assert!(r.is_ok(), "round fields refused a plain uninstall");
        let (r, _) = revalidate_from(
            bounded_pending(ResidualStatus::PendingUntil),
            &plain(),
            |tx| tx.set_remote_revocation(&bounded_pending(ResidualStatus::BoundedComplete)),
        );
        assert!(refused_as_changed(&r), "a settled residual");
    }

    /// `purge_fence_refuses_retry_rounds_exactly` (ADR-0008 §17.33 item 3, W5-E01; §17.41):
    /// a purge keeps the exact comparison, so the same retry rounds refuse it.
    #[test]
    fn purge_fence_refuses_retry_rounds_exactly() {
        let (r, sent) = revalidate_across(&plain_purge(), |tx| {
            tx.set_remote_revocation(&after_round(pending_with_obligation()))
        });
        assert!(
            refused_as_changed(&r),
            "a purge accepted changed remote revocation records"
        );
        assert_eq!(
            sent,
            vec![
                "uninstall_fence.acquire".to_owned(),
                "uninstall_fence.release".to_owned()
            ]
        );
    }

    /// `uninstall_lists_and_confirms_pending_remote_revocations` (ADR-0008 §17.32 item
    /// 7): a pending remote revocation is read by the inventory and shown, with the one
    /// retry it gets, in the purge confirmation's typed prompt; the retry is sent on
    /// uninstall's own session (`uninstall_fence.retry_remote_revocations`); what is
    /// still pending afterwards is listed in the report (human and JSON) with the
    /// attempt's outcome; nothing refuses the purge for it (a permanently gone remote
    /// never blocks uninstall).
    #[test]
    fn uninstall_lists_and_confirms_pending_remote_revocations() {
        let (_d, state, _) = state_dir();
        let store =
            Store::open(&db_of(&state), Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store
            .transaction(seed_remote)
            .unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        let mut inv = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        let root = remote_revocation().root;
        assert_eq!(inv.remote_revocations, vec![remote_revocation()]);
        // The typed confirmation shows it.
        let mut yes = Script {
            answers: vec![Answer::Yes],
            shown: Vec::new(),
        };
        let inv2 = inv.clone();
        assert!(
            block_on(confirm_purge(&ctx(true, false), &mut yes, || {
                let mut d = discard();
                d.remote_revocations = inv2.remote_revocations_text();
                d
            }))
            .is_ok()
        );
        let shown = &yes.shown[0];
        assert!(shown.contains(REMOTE_REVOCATIONS), "{shown}");
        assert!(shown.contains(root.as_str()), "{shown}");
        assert!(shown.contains("one retry attempt"), "{shown}");
        // The one retry, on this session.
        let mut s = Retry {
            answer: Envelope::ok(serde_json::json!({ "remote_revocations": [retried_once()] })),
            sent: Vec::new(),
        };
        let retried = block_on(retry_remote_revocations(&mut s, &inv));
        assert_eq!(
            s.sent,
            vec!["uninstall_fence.retry_remote_revocations".to_owned()]
        );
        assert_eq!(retried, Ok(vec![retried_once()]));
        if let Ok(r) = &retried {
            apply_retries(&mut inv, r);
        }
        // The report lists what is still pending, with the attempt's outcome.
        let mut out = report(true, true, true, None, Vec::new(), Vec::new());
        with_retries(&mut out, &retried);
        let out = annotate(out, &inv, None);
        assert!(out.env.code.is_success(), "not refused for it");
        let listed = &out.env.data["pending_remote_revocations"][0];
        assert_eq!(listed["root_grant"], root.as_str());
        assert_eq!(listed["attempts"], 2, "the count after the retry");
        let r = &out.env.data["remote_revocation_retries"][0];
        assert_eq!(r["outcome"], "attempted_still_pending");
        assert_eq!(r["pending"], true);
        assert!(out.human.contains(REMOTE_REVOCATIONS), "{}", out.human);
        assert!(out.human.contains("still pending"), "{}", out.human);
        // Nothing pending: no retry is sent.
        let mut s = Retry {
            answer: Envelope::ok(serde_json::json!({})),
            sent: Vec::new(),
        };
        assert_eq!(
            block_on(retry_remote_revocations(&mut s, &Inventory::default())),
            Ok(Vec::new())
        );
        assert!(s.sent.is_empty());
    }

    /// `final_review_failed_retry_retains_pending_display_record` (ADR-0008 §17.35 item
    /// 4, W5-G04): a `failed` retry answer (still pending, no replacement record) keeps
    /// the confirmed record in the displayed inventory, and so does any still-pending
    /// answer without one; only a completed answer that is no longer pending removes it.
    #[test]
    fn final_review_failed_retry_retains_pending_display_record() {
        let answer = |outcome: &str, pending: bool| RemoteRetry {
            root_grant: remote_revocation().root.as_str().to_owned(),
            outcome: outcome.to_owned(),
            attempts_before: 1,
            attempts_after: 1,
            stopped: false,
            pending,
            record: None,
        };
        let listed = |t: RemoteRetry| {
            let mut inv = Inventory {
                remote_revocations: vec![remote_revocation()],
                ..Inventory::default()
            };
            apply_retries(&mut inv, &[t]);
            inv.remote_revocations
        };
        assert_eq!(
            listed(answer("failed", true)),
            vec![remote_revocation()],
            "failed retry hid the still-pending record"
        );
        assert_eq!(
            listed(answer("attempted_still_pending", true)),
            vec![remote_revocation()]
        );
        assert!(
            listed(answer("completed", false)).is_empty(),
            "completed: gone"
        );
    }

    /// `uninstall_purge_admits_exactly_its_own_retry` (ADR-0008 §17.32 item 7, §17.33
    /// item 3): the record exactly as this uninstall's one retry returned it is admitted
    /// by the final check; another record (another count), no record, or a "gone"
    /// answer while it is still stored is a difference.
    #[test]
    fn uninstall_purge_admits_exactly_its_own_retry() {
        let (_d, state, _) = state_dir();
        let store =
            Store::open(&db_of(&state), Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store
            .transaction(seed_remote)
            .unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        let confirmed = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        replacement_writes(&state, |tx| tx.set_remote_revocation(&after_retry()));
        let now = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        let own = |retries: Vec<RemoteRetry>| OwnChanges {
            retirements: Vec::new(),
            retries,
        };
        assert!(confirmed.unchanged_but_for(&now, &own(vec![retried_once()])));
        assert!(!confirmed.unchanged_but_for(&now, &own(Vec::new())));
        let mut three = retried_once();
        if let Some(r) = &mut three.record {
            r.attempts = 3;
        }
        assert!(!confirmed.unchanged_but_for(&now, &own(vec![three])));
        let mut done = retried_once();
        done.pending = false;
        done.record = None;
        assert!(
            !confirmed.unchanged_but_for(&now, &own(vec![done])),
            "answered gone, still stored"
        );
    }

    /// `retry_allowance_admits_no_recreated_record_and_nothing_on_failure` (ADR-0008
    /// §17.33 item 3, audit B1): a round answered "removed" admits only its absence (a
    /// record re-created afterwards is a difference); a failed round admits nothing (the
    /// confirmed bytes stay admitted, any change, such as a claimed attempt, is a
    /// difference).
    #[test]
    fn retry_allowance_admits_no_recreated_record_and_nothing_on_failure() {
        let (_d, state, _) = state_dir();
        let store =
            Store::open(&db_of(&state), Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store
            .transaction(seed_remote)
            .unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        let confirmed = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        let own = |r: RemoteRetry| OwnChanges {
            retirements: Vec::new(),
            retries: vec![r],
        };
        let mut completed = retried_once();
        completed.outcome = "completed".to_owned();
        completed.pending = false;
        completed.record = None;
        let mut failed = retried_once();
        failed.outcome = "failed".to_owned();
        failed.record = None;
        let unchanged = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            confirmed.unchanged_but_for(&unchanged, &own(failed.clone())),
            "a failed round admits the confirmed bytes"
        );
        assert!(
            !confirmed.unchanged_but_for(&unchanged, &own(completed.clone())),
            "answered removed, still stored (re-created)"
        );
        replacement_writes(&state, |tx| tx.set_remote_revocation(&after_retry()));
        let changed = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            !confirmed.unchanged_but_for(&changed, &own(failed)),
            "a failed round admits no change"
        );
        replacement_writes(&state, |tx| {
            tx.clear_remote_revocation(&remote_revocation().root)
        });
        let removed = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            confirmed.unchanged_but_for(&removed, &own(completed)),
            "its absence is admitted"
        );
    }

    /// `recheck3_retry_allowance_rejects_new_remote_obligation` (the third re-check's
    /// probe, W5-E01; ADR-0008 §17.33 item 3): after the one retry returned its record,
    /// a replacement takes the instance lock and writes that record with a **new**
    /// adapter obligation and another claim sequence (the record-level attempt count and
    /// stop state as answered), and releases the lock; the purge refuses
    /// `uninstall_inventory_changed`, deleting nothing.
    #[test]
    fn recheck3_retry_allowance_rejects_new_remote_obligation() {
        let (_d, state, _) = state_dir();
        let store =
            Store::open(&db_of(&state), Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store
            .transaction(|tx| {
                seed_remote(tx)?;
                tx.set_remote_revocation(&after_retry())
            })
            .unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        let mut confirmed = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        // The confirmation's read predates the retry: the record before it.
        replacement_writes(&state, |tx| tx.set_remote_revocation(&remote_revocation()));
        confirmed.snapshot = Inventory::read(&db_of(&state))
            .unwrap_or_else(|e| panic!("{e}"))
            .snapshot;
        replacement_writes(&state, |tx| {
            let mut r = after_retry();
            r.obligations.push(obligation("fake-b"));
            r.claim_seq = Some(3);
            tx.set_remote_revocation(&r)
        });
        let own = OwnChanges {
            retirements: Vec::new(),
            retries: vec![retried_once()],
        };
        let end = block_on(purge_after_stop(
            true,
            true,
            (&state, &run_of(&state), &log_of(&state), state.parent()),
            (&confirmed, &own),
            &plain_purge(),
            Duration::from_millis(300),
            || panic!("the purge reached its deletion over a new remote obligation"),
        ));
        let end = strip_kept(end);
        let PurgeEnd::Changed(now) = end else {
            panic!("a new remote obligation was purged");
        };
        let out = inventory_changed(None, &now, EffectStatus::Partial);
        assert_eq!(
            out.env.data["error"]["reason"],
            reason::UNINSTALL_INVENTORY_CHANGED
        );
        assert!(db_of(&state).exists(), "nothing was deleted");
    }

    /// `uninstall_purge_refuses_remote_revocation_added_in_window` (ADR-0008 §17.32 item
    /// 7): a replacement that leaves a pending remote revocation between the stop and
    /// the purge's lock makes the purge refuse `uninstall_inventory_changed`, deleting
    /// nothing.
    #[test]
    fn uninstall_purge_refuses_remote_revocation_added_in_window() {
        let (_d, state, confirmed) = state_dir();
        replacement_writes(&state, seed_remote);
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {
            panic!("the purge reached its deletion over a pending remote revocation")
        });
        let PurgeEnd::Changed(now) = end else {
            panic!("a pending remote revocation was purged");
        };
        assert_eq!(now.remote_revocations, vec![remote_revocation()]);
        assert!(db_of(&state).exists());
    }

    /// `uninstall_purge_removes_every_cleanup_intent_path` (ADR-0008 §17.32 item 7, the
    /// condition for leaving `cleanup_intent:` out): with a cleanup intent recorded for
    /// a managed grant, every path its effects can leave (the binding directory with its
    /// endpoint socket, key, certificate and generation marker; the pair slot's key and
    /// certificate), each built by the product's own path functions, is gone after the
    /// purge, and nothing else in the runtime directory is touched.
    #[test]
    fn uninstall_purge_removes_every_cleanup_intent_path() {
        use heimdall_adapters::managed::files::{
            BINDING_KEY_FILE, GENERATION_FILE, binding_cert_name,
        };
        use heimdall_credential::endpoints::{EndpointTag, binding_dir, binding_socket};
        assert_eq!(BINDING_DIR, heimdall_credential::endpoints::BINDING_DIR);
        let (_d, state, confirmed) = state_dir();
        let run = run_of(&state);
        let store =
            Store::open(&db_of(&state), Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store
            .transaction(|tx| {
                tx.record_cleanup_intent(&heimdall_domain::revocation::CleanupIntent {
                    grant: heimdall_contract::ids::GrantId::from_random_bytes([4; 16]),
                    operation: heimdall_contract::ids::OperationId::from_random_bytes([4; 16]),
                    adapter: None,
                    effect_token: String::new(),
                    confirmed: false,
                    in_flight: false,
                    version: 0,
                    recorded_at: t0(),
                })
                .map(drop)
            })
            .unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        let confirmed = Inventory {
            snapshot: Inventory::read(&db_of(&state))
                .unwrap_or_else(|e| panic!("{e}"))
                .snapshot,
            ..confirmed
        };
        let dest = heimdall_contract::ids::DestinationId::parse("dst-lab1")
            .unwrap_or_else(|e| panic!("{e}"));
        let tag = EndpointTag::parse("0123456789abcdef").unwrap_or_else(|| panic!("tag"));
        let bdir = binding_dir(&run, &tag);
        let slot = heimdall_localenv::projection::content::managed_slot_paths(&state, &dest)
            .unwrap_or_else(|e| panic!("{e:?}"));
        let paths = [
            binding_socket(&run, &tag),
            bdir.join(BINDING_KEY_FILE),
            bdir.join(binding_cert_name(&dest).unwrap_or_else(|e| panic!("{e:?}"))),
            bdir.join(GENERATION_FILE),
            slot.key_pub.clone(),
            slot.cert_pub.clone(),
            // ⟨§17.33 item 5⟩ `finish_slot`'s path: the slot's stable mux path, which
            // `clear_slot_path` clears.
            heimdall_localenv::projection::content::managed_mux_path(&run, &dest)
                .unwrap_or_else(|e| panic!("{e:?}")),
        ];
        for p in &paths {
            std::fs::create_dir_all(p.parent().unwrap_or(&run)).unwrap_or_else(|e| panic!("{e}"));
            std::fs::write(p, b"fixture\n").unwrap_or_else(|e| panic!("{e}"));
        }
        let keep = run.join("unrelated.txt");
        std::fs::write(&keep, b"x").unwrap_or_else(|e| panic!("{e}"));
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        assert!(matches!(end, PurgeEnd::Purged(Ok(()), _)), "the purge ran");
        for p in &paths {
            assert!(!p.exists(), "{} survived the purge", p.display());
        }
        assert!(!bdir.exists() && !state.join(SLOT_DIR).exists());
        assert!(
            keep.exists(),
            "nothing else in the runtime directory is touched"
        );
    }

    /// A managed directory that is a link is refused, never followed: the purge stops
    /// before deleting anything (the database stays).
    #[cfg(unix)]
    #[test]
    fn uninstall_purge_refuses_a_linked_managed_dir() {
        let (d, state, confirmed) = state_dir();
        let elsewhere = d.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(elsewhere.join("keep"), b"x").unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink(&elsewhere, state.join(SLOT_DIR))
            .unwrap_or_else(|e| panic!("{e}"));
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        assert!(refused_whole(&end), "refused");
        assert!(elsewhere.join("keep").exists(), "the link was not followed");
        assert!(db_of(&state).exists(), "nothing else was deleted");
    }

    /// How a purge ended, for a failure message.
    fn end_shown(end: &PurgeEnd) -> String {
        match end {
            PurgeEnd::Unavailable(m) => format!("unavailable: {m}"),
            PurgeEnd::Stuck(p) => format!("stuck: {p:?}"),
            PurgeEnd::Changed(_) => "changed".to_owned(),
            PurgeEnd::Purged(r, logs) => format!(
                "purged: {:?}, logs kept: {logs:?}",
                r.as_ref().err().map(|e| (&e.cause, &e.stuck))
            ),
            _ => "other".to_owned(),
        }
    }

    /// ⟨W4B-3⟩ The log directory beside a test's state directory, owner-only as
    /// `Paths::ensure` makes it (on Windows `state_dir` already made it), holding two logs
    /// and a directory of rotated ones.
    fn logs_beside(state: &Path) -> (PathBuf, Vec<PathBuf>) {
        let log = log_of(state);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&log)
                .unwrap_or_else(|e| panic!("{e}"));
        }
        let logs = vec![
            log.join("heimdall.log"),
            log.join("runner-downgrade-unrecorded.log"),
            log.join("rotated").join("heimdall.log.1"),
        ];
        std::fs::create_dir(log.join("rotated")).unwrap_or_else(|e| panic!("{e}"));
        for l in &logs {
            std::fs::write(l, b"redacted diagnostics").unwrap_or_else(|e| panic!("{e}"));
        }
        (log, logs)
    }

    /// ⟨W4B-3; ADR-0014 §3.4, the last row⟩ In the `HEIMDALL_HOME` layout, which the
    /// Windows default shares, the logs are in `<home>/log`, beside the state directory.
    /// The purge anchors that directory as a third root and deletes every entry in it
    /// with the rest of the state; the Discard prompt says they are deleted.
    #[test]
    fn a_heimdall_home_purge_deletes_the_logs_beside_the_state_directory() {
        let (_d, state, confirmed) = state_dir();
        let (log, logs) = logs_beside(&state);
        assert!(crate::purge_sweep::purge_deletes_logs(&state, &log));
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        let PurgeEnd::Purged(Ok(()), logs_kept) = &end else {
            panic!("the purge did not run: {}", end_shown(&end));
        };
        assert_eq!(logs_kept, &None, "the logs were kept");
        for l in &logs {
            assert!(!l.exists(), "{} survived the purge", l.display());
        }
        assert!(entries(&log).is_empty(), "{:?}", entries(&log));
        assert!(!db_of(&state).exists(), "the state was not purged");
    }

    /// ⟨W4B-3⟩ A log directory beside the state directory that is a link (on Windows a
    /// junction) is refused as a root and never followed: the state is purged, the logs
    /// and the link's target are kept as they were, and the reason is named.
    #[test]
    fn a_log_directory_that_is_a_link_is_refused_and_its_logs_kept() {
        let (d, state, confirmed) = state_dir();
        let elsewhere = d.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap_or_else(|e| panic!("{e}"));
        let keep = elsewhere.join("heimdall.log");
        std::fs::write(&keep, b"redacted diagnostics").unwrap_or_else(|e| panic!("{e}"));
        let log = log_of(&state);
        #[cfg(unix)]
        std::os::unix::fs::symlink(&elsewhere, &log).unwrap_or_else(|e| panic!("{e}"));
        #[cfg(windows)]
        {
            std::fs::remove_dir(&log).unwrap_or_else(|e| panic!("{e}"));
            let made = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&log)
                .arg(&elsewhere)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap_or_else(|e| panic!("{e}"));
            assert!(made.success(), "the junction fixture");
        }
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        let PurgeEnd::Purged(Ok(()), Some(why)) = &end else {
            panic!("expected a purge that kept the logs: {}", end_shown(&end));
        };
        let named = if cfg!(windows) {
            "reparse point"
        } else {
            "a link"
        };
        assert!(why.contains(named), "{why}");
        assert!(!db_of(&state).exists(), "the state was not purged");
        assert!(keep.exists(), "the link was followed");
        assert!(
            std::fs::symlink_metadata(&log).is_ok_and(|m| m.file_type().is_symlink()),
            "the link itself was removed"
        );
        let mut out = report(true, true, true, None, Vec::new(), Vec::new());
        with_logs_kept(&mut out, &log, why);
        assert!(out.human.contains(why.as_str()), "{}", out.human);
    }

    // --- ADR-0008 §17.33 items 4-5 (W5-E04, W5-E06): the anchored sweep ---------------

    /// A directory outside the purge's roots holding `b/marker` (what a replaced root or
    /// a nested link would point at).
    #[cfg(unix)]
    fn outside(d: &Path) -> PathBuf {
        let o = d.join("outside");
        std::fs::create_dir_all(o.join("b")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(o.join("managed")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(o.join("b").join("marker"), b"keep").unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(o.join("managed").join("marker"), b"keep").unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(o.join(heimdall_runtime::service::STATE_DB_FILE), b"keep")
            .unwrap_or_else(|e| panic!("{e}"));
        o
    }

    /// `recheck3_purge_never_follows_runtime_root_replacement` (the third re-check's
    /// probe, W5-E04; ADR-0008 §17.33 item 4): at the point between the final read and
    /// the deletion, the runtime directory is replaced by a link to a directory outside
    /// the roots; the purge refuses, deleting nothing (the state database stays) and
    /// touching nothing outside.
    #[cfg(unix)]
    #[test]
    fn recheck3_purge_never_follows_runtime_root_replacement() {
        let (d, state, confirmed) = state_dir();
        let run = run_of(&state);
        let o = outside(d.path());
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {
            std::fs::rename(&run, d.path().join("run.old")).unwrap_or_else(|e| panic!("{e}"));
            std::os::unix::fs::symlink(&o, &run).unwrap_or_else(|e| panic!("{e}"));
        });
        assert!(refused_whole(&end), "refused");
        assert!(
            o.join("b").join("marker").exists(),
            "nothing outside is touched"
        );
        assert!(db_of(&state).exists(), "nothing was deleted");
    }

    /// ⟨Converge⟩ `uninstall_purge_never_follows_state_root_replacement`: the state
    /// directory replaced by a link at the same point; its database, snapshots and slots
    /// are reached only through the anchored root, so the purge refuses and the outside
    /// directory (with a file named as the database) is untouched.
    #[cfg(unix)]
    #[test]
    fn uninstall_purge_never_follows_state_root_replacement() {
        let (d, state, confirmed) = state_dir();
        let o = outside(d.path());
        let moved = d.path().join("state.old");
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {
            std::fs::rename(&state, &moved).unwrap_or_else(|e| panic!("{e}"));
            std::os::unix::fs::symlink(&o, &state).unwrap_or_else(|e| panic!("{e}"));
        });
        assert!(refused_whole(&end), "refused");
        assert!(o.join(heimdall_runtime::service::STATE_DB_FILE).exists());
        assert!(o.join("managed").join("marker").exists());
        assert!(db_of(&moved).exists(), "the real database was not deleted");
    }

    /// `recheck3_purge_does_not_follow_nested_links` (the nested-link case, ADR-0008
    /// §17.33 item 4): a binding directory that is a link to a directory outside the
    /// roots refuses the purge in its first pass: nothing is deleted, inside or outside.
    #[cfg(unix)]
    #[test]
    fn recheck3_purge_does_not_follow_nested_links() {
        let (d, state, confirmed) = state_dir();
        let run = run_of(&state);
        let o = outside(d.path());
        std::fs::create_dir(run.join("b")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(run.join("b").join("inside"), b"x").unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink(o.join("b"), run.join("b").join("0123456789abcdef"))
            .unwrap_or_else(|e| panic!("{e}"));
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        assert!(refused_whole(&end), "refused");
        assert!(
            o.join("b").join("marker").exists(),
            "nothing outside is touched"
        );
        assert!(
            run.join("b").join("inside").exists(),
            "nothing inside was deleted"
        );
        assert!(db_of(&state).exists());
    }

    /// `recheck3_purge_removes_cleanup_mux_path` (the third re-check's probe, W5-E06;
    /// ADR-0008 §17.33 item 5): a stale socket at the slot's stable mux path
    /// (`managed_mux_path`, which `finish_slot` clears), left with its cleanup record,
    /// is gone after the purge.
    #[cfg(unix)]
    #[test]
    fn recheck3_purge_removes_cleanup_mux_path() {
        let (_d, state, confirmed) = state_dir();
        let run = run_of(&state);
        let dest = heimdall_contract::ids::DestinationId::parse("dst-lab1")
            .unwrap_or_else(|e| panic!("{e}"));
        let mux = heimdall_localenv::projection::content::managed_mux_path(&run, &dest)
            .unwrap_or_else(|e| panic!("{e:?}"));
        std::fs::create_dir_all(mux.parent().unwrap_or(&run)).unwrap_or_else(|e| panic!("{e}"));
        drop(std::os::unix::net::UnixListener::bind(&mux).unwrap_or_else(|e| panic!("{e}")));
        assert!(
            std::fs::symlink_metadata(&mux).is_ok(),
            "the stale socket exists"
        );
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        assert!(matches!(end, PurgeEnd::Purged(Ok(()), _)), "the purge ran");
        assert!(
            std::fs::symlink_metadata(&mux).is_err(),
            "the mux path was cleared"
        );
    }

    /// ⟨§17.33 item 4⟩ A runtime root that is not owner-only refuses the purge before
    /// anything is deleted.
    #[cfg(unix)]
    #[test]
    fn uninstall_purge_refuses_a_shared_runtime_root() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_d, state, confirmed) = state_dir();
        let run = run_of(&state);
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o770))
            .unwrap_or_else(|e| panic!("{e}"));
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        assert!(refused_whole(&end), "refused");
        assert!(db_of(&state).exists());
    }

    // --- ADR-0008 §17.33 items 10-11 (audit B3, B4, B6) ---------------------------------

    /// Refused with nothing deleted: before the lock (the anchoring) or by the sweep.
    #[cfg(unix)]
    fn refused_whole(end: &PurgeEnd) -> bool {
        matches!(end, PurgeEnd::Unavailable(_) | PurgeEnd::Purged(Err(_), _))
    }

    /// `uninstall_purge_refuses_a_replaced_common_parent` (ADR-0008 §17.33 item 10,
    /// after the audit's `rvprobe_purge_follows_a_replaced_ancestor`): at the point
    /// between the final read and the deletion, the directory holding both `<state>` and
    /// `<run>` is replaced by a link to another directory with its own `state.db`,
    /// `backups/` and `run/b`; the purge refuses and deletes nothing, there or here.
    #[cfg(unix)]
    #[test]
    fn uninstall_purge_refuses_a_replaced_common_parent() {
        use std::os::unix::fs::PermissionsExt as _;
        let (d, state, confirmed) = state_dir();
        let root = d.path().to_path_buf();
        let moved = root.with_extension("moved");
        let other = root.with_extension("other");
        for p in [
            other.join("state").join("backups"),
            other.join("run").join("b"),
        ] {
            std::fs::create_dir_all(&p).unwrap_or_else(|e| panic!("{e}"));
            std::fs::write(p.join("keep"), b"x").unwrap_or_else(|e| panic!("{e}"));
        }
        std::fs::write(other.join("state").join("state.db"), b"other")
            .unwrap_or_else(|e| panic!("{e}"));
        for p in [&other, &other.join("state"), &other.join("run")] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))
                .unwrap_or_else(|e| panic!("{e}"));
        }
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {
            std::fs::rename(&root, &moved).unwrap_or_else(|e| panic!("{e}"));
            std::os::unix::fs::symlink(&other, &root).unwrap_or_else(|e| panic!("{e}"));
        });
        let kept = [
            other.join("state").join("state.db"),
            other.join("state").join("backups").join("keep"),
            other.join("run").join("b").join("keep"),
        ];
        let ours = moved
            .join("state")
            .join(heimdall_runtime::service::STATE_DB_FILE);
        let (outside_kept, ours_kept) = (kept.iter().all(|p| p.exists()), ours.exists());
        // Put the scratch directory back for its own cleanup.
        std::fs::remove_file(&root).unwrap_or_else(|e| panic!("{e}"));
        std::fs::rename(&moved, &root).unwrap_or_else(|e| panic!("{e}"));
        std::fs::remove_dir_all(&other).unwrap_or_else(|e| panic!("{e}"));
        assert!(refused_whole(&end), "refused");
        assert!(outside_kept, "nothing in the other directory was deleted");
        assert!(ours_kept, "nothing of ours was deleted");
    }

    /// `uninstall_purge_refuses_a_swapped_owner_only_state` (ADR-0008 §17.33 item 10, after
    /// the audit's `rvprobe_purge_accepts_a_real_directory_root_swap`): `<state>` swapped
    /// for another real, owner-only directory with its own database between the final
    /// read and the deletion refuses: the anchored identity no longer matches the path,
    /// and nothing is deleted in either directory.
    #[cfg(unix)]
    #[test]
    fn uninstall_purge_refuses_a_swapped_owner_only_state() {
        use std::os::unix::fs::PermissionsExt as _;
        let (d, state, confirmed) = state_dir();
        let moved = d.path().join("state.moved");
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {
            std::fs::rename(&state, &moved).unwrap_or_else(|e| panic!("{e}"));
            std::fs::create_dir(&state).unwrap_or_else(|e| panic!("{e}"));
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
                .unwrap_or_else(|e| panic!("{e}"));
            std::fs::write(db_of(&state), b"another").unwrap_or_else(|e| panic!("{e}"));
        });
        assert!(refused_whole(&end), "refused");
        assert!(
            db_of(&state).exists(),
            "the swapped-in directory was not touched"
        );
        assert!(db_of(&moved).exists(), "the real database was not deleted");
        assert!(moved.join("backups").exists());
    }

    /// `uninstall_report_names_the_swept_roots` (ADR-0008 §17.33 item 11, audit B6): the
    /// report says which `<state>` and `<run>` the purge swept, in the JSON
    /// (`purge_roots`) and the human text.
    #[test]
    fn uninstall_report_names_the_swept_roots() {
        let mut out = report(true, true, true, None, Vec::new(), Vec::new());
        with_swept(&mut out, Path::new("/x/state"), Path::new("/x/run"));
        assert_eq!(out.env.data["purge_roots"]["state_dir"], "/x/state");
        assert_eq!(out.env.data["purge_roots"]["runtime_dir"], "/x/run");
        assert!(out.human.contains("runtime /x/run"), "{}", out.human);
    }

    /// `recheck4_transient_state_swap_must_keep_unconfirmed_recovery` (the fourth
    /// re-check's probe, W5-F01; ADR-0008 §17.34 item 1): a replacement adds a CA and a
    /// foreign removal the owner never confirmed; around the final read `<state>` is
    /// swapped for a decoy holding the confirmed copy, and swapped back after it. The
    /// read is of the quarantined database itself, so it sees the added records, the
    /// purge refuses, and the genuine database survives.
    #[cfg(unix)]
    #[test]
    fn recheck4_transient_state_swap_must_keep_unconfirmed_recovery() {
        use std::os::unix::fs::PermissionsExt as _;
        let (d, state, confirmed) = state_dir();
        let decoy = d.path().join("decoy");
        std::fs::create_dir(&decoy).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
        std::fs::copy(db_of(&state), db_of(&decoy)).unwrap_or_else(|e| panic!("{e}"));
        replacement_writes(&state, |tx| {
            tx.insert_issuer(&other_issuer())?;
            tx.set_issuer_store_locator(&other_ca(), "replacement-item")?;
            tx.insert_foreign_removal(&foreign(7))
        });
        let saved = d.path().join("real-state");
        let (a, b, c) = (state.clone(), decoy.clone(), saved.clone());
        FINAL_READ_HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |after| {
                if after {
                    std::fs::rename(&a, &b).unwrap_or_else(|e| panic!("{e}"));
                    std::fs::rename(&c, &a).unwrap_or_else(|e| panic!("{e}"));
                } else {
                    std::fs::rename(&a, &c).unwrap_or_else(|e| panic!("{e}"));
                    std::fs::rename(&b, &a).unwrap_or_else(|e| panic!("{e}"));
                }
            }));
        });
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        FINAL_READ_HOOK.with(|h| *h.borrow_mut() = None);
        assert!(
            matches!(end, PurgeEnd::Changed(_)),
            "the added records are seen"
        );
        assert!(
            db_of(&state).exists(),
            "an unconfirmed CA recovery record was deleted after a decoy final read"
        );
        let now = Inventory::read(&db_of(&state)).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            now.cas.iter().any(|(c, _)| *c == other_ca()),
            "restored intact"
        );
    }

    // --- the audit of the quarantine (C0) --------------------------------------------------

    /// `<db>-wal` (or another companion) of a state database path.
    fn companion(db: &Path, sfx: &str) -> PathBuf {
        let mut p = db.as_os_str().to_owned();
        p.push(sfx);
        PathBuf::from(p)
    }

    /// The quarantine path of the state database's file with suffix `sfx` (`""`, `-wal`):
    /// that file's name in the database family's quarantine directory
    /// (`.hm-purge-<tag>-database`), whether or not it exists.
    fn quarantined(state: &Path, sfx: &str) -> PathBuf {
        let dir = std::fs::read_dir(state)
            .unwrap_or_else(|e| panic!("{e}"))
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .is_some_and(|n| n.starts_with(".hm-purge-") && n.ends_with("-database"))
            })
            .unwrap_or_else(|| panic!("no quarantined database"));
        companion(&dir.join(heimdall_runtime::service::STATE_DB_FILE), sfx)
    }

    /// `write` committed only to the state database's `-wal` (the database file itself
    /// left without it, as a crash before a checkpoint leaves it): the `-wal`'s bytes.
    /// The database file is restored to its bytes before the write; no `-wal` or `-shm`
    /// is left in `state`.
    fn wal_of(
        state: &Path,
        write: impl FnOnce(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()>,
    ) -> Vec<u8> {
        let db = db_of(state);
        let before = std::fs::read(&db).unwrap_or_else(|e| panic!("{e}"));
        let lock =
            heimdall_runtime::InstanceLock::try_acquire(state).unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&db, Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        store.transaction(write).unwrap_or_else(|e| panic!("{e}"));
        let wal = std::fs::read(companion(&db, "-wal")).unwrap_or_else(|e| panic!("{e}"));
        drop(store);
        drop(lock);
        std::fs::write(&db, before).unwrap_or_else(|e| panic!("{e}"));
        for sfx in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(companion(&db, sfx));
        }
        assert!(!wal.is_empty());
        wal
    }

    /// The inventory a database file shows with `wal` as its `-wal`, read from a copy.
    /// (Its users are the Unix-only swap-during-open census probes.)
    #[cfg(unix)]
    fn read_with_wal(db: &Path, wal: &[u8]) -> Inventory {
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let copy = d.path().join("copy.db");
        std::fs::copy(db, &copy).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(companion(&copy, "-wal"), wal).unwrap_or_else(|e| panic!("{e}"));
        Inventory::read(&copy).unwrap_or_else(|e| panic!("{e}"))
    }

    /// `final_read_wal_swapped_during_open_keeps_committed_record` (the audit's
    /// `probe_c0_wal_swap_and_back_hides_committed_record`): the quarantined `-wal` holds
    /// a committed foreign-removal record the owner never confirmed. While the final read
    /// opens the database it is swapped for an empty file, and swapped back once SQLite
    /// holds that one. The census finds SQLite never opened the held `-wal`: refused,
    /// everything renamed back, the record intact.
    #[cfg(unix)]
    #[test]
    fn final_read_wal_swapped_during_open_keeps_committed_record() {
        let (d, state, confirmed) = state_dir();
        let db = db_of(&state);
        let wal = wal_of(&state, |tx| tx.insert_foreign_removal(&foreign(7)));
        assert!(
            !confirmed.unchanged_but_for(&read_with_wal(&db, &wal), &OwnChanges::default()),
            "the -wal holds the unconfirmed record"
        );
        std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
        let aside = d.path().join("aside-wal");
        let (st, a) = (state.clone(), aside.clone());
        FINAL_READ_HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |after| {
                let q = quarantined(&st, "-wal");
                if after {
                    std::fs::rename(&a, &q).unwrap_or_else(|e| panic!("{e}"));
                } else {
                    std::fs::rename(&q, &a).unwrap_or_else(|e| panic!("{e}"));
                    std::fs::write(&q, b"").unwrap_or_else(|e| panic!("{e}"));
                }
            }));
        });
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        FINAL_READ_HOOK.with(|h| *h.borrow_mut() = None);
        assert!(!matches!(end, PurgeEnd::Purged(..)), "purged");
        // Refused before any recovery copy was written (§17.36 item 1): the family stays
        // whole in its quarantine directory, its `-wal` byte for byte.
        assert!(
            quarantined(&state, "").exists() && quarantined(&state, "-wal").exists(),
            "the database and the -wal holding a committed record were deleted"
        );
        assert_eq!(
            std::fs::read(quarantined(&state, "-wal")).ok().as_deref(),
            Some(&wal[..])
        );
        assert!(!db.exists(), "no part of the family is restored alone");
    }

    /// `final_read_refuses_a_planted_wal` (audit C0): no `-wal` existed at the inspection;
    /// one planted at the quarantine name (a log that hides a record the database file
    /// holds) is never what the final read uses: the purge created and holds that name's
    /// file, so the census refuses, and nothing is deleted.
    #[cfg(unix)]
    #[test]
    fn final_read_refuses_a_planted_wal() {
        let (_d, state, _) = state_dir();
        let db = db_of(&state);
        // A log of an earlier write (record 5, an account-form foreign removal taken to
        // `removed`, final: the inventory stays clear) ...
        let planted = wal_of(&state, |tx| {
            use heimdall_contract::enrollment::{EnrollmentForm, EnrollmentState as S};
            use heimdall_domain::enrollment::EnrollmentEventKind as K;
            let mut r = foreign(5);
            r.target.form = EnrollmentForm::Account;
            tx.insert_foreign_removal(&r)?;
            for (from, kind) in [
                (S::Planned, K::RemoveEnrollmentApproved),
                (S::Removing, K::RemovalOutcomeLost),
                (S::RemoveUnknown, K::ReconcileApplied),
            ] {
                r = tx
                    .transition_foreign_removal(from, kind, &r)?
                    .unwrap_or_else(|e| panic!("{e:?}"));
            }
            assert_eq!(r.state, S::Removed);
            Ok(())
        });
        std::fs::write(companion(&db, "-wal"), &planted).unwrap_or_else(|e| panic!("{e}"));
        replacement_writes(&state, |_| Ok(()));
        let confirmed = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert!(confirmed.clear(), "{confirmed:?}");
        // ... then an unconfirmed record 7, which that log's pages hide.
        replacement_writes(&state, |tx| tx.insert_foreign_removal(&foreign(7)));
        for sfx in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(companion(&db, sfx));
        }
        let now = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert!(!confirmed.unchanged_but_for(&now, &OwnChanges::default()));
        assert!(
            confirmed.unchanged_but_for(&read_with_wal(&db, &planted), &OwnChanges::default()),
            "the planted log hides record 7"
        );
        for sfx in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(companion(&db, sfx));
        }
        let st = state.clone();
        FINAL_READ_HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |after| {
                if !after {
                    let q = quarantined(&st, "-wal");
                    let tmp = st.join("planted.tmp");
                    std::fs::write(&tmp, &planted).unwrap_or_else(|e| panic!("{e}"));
                    std::fs::rename(&tmp, &q).unwrap_or_else(|e| panic!("{e}"));
                }
            }));
        });
        let bytes = std::fs::read(&db).unwrap_or_else(|e| panic!("{e}"));
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        FINAL_READ_HOOK.with(|h| *h.borrow_mut() = None);
        assert!(!matches!(end, PurgeEnd::Purged(..)), "purged");
        // The planted log is not the purge's own file, so the unit is never restored
        // beside it (§17.35 item 1): the database stays whole in its quarantine
        // directory, reported, its bytes (record 7) intact.
        let PurgeEnd::Stuck(left) = &end else {
            panic!("the quarantined unit is not reported")
        };
        let kept = quarantined(&state, "");
        assert!(left.contains(&kept), "{left:?}");
        assert!(!db.exists(), "never restored beside the planted log");
        assert_eq!(
            std::fs::read(&kept).ok().as_deref(),
            Some(&bytes[..]),
            "the database holding record 7 was deleted"
        );
    }

    // --- ADR-0008 §17.35 items 1-2 (W5-G01, W5-G02) --------------------------------------

    /// `final_review_restore_does_not_attach_old_wal_to_new_owner_database` (ADR-0008
    /// §17.35 item 1, the re-check's probe): the inspected database has a committed record
    /// (7) only in its `-wal`; during the final read another database (record 9) is put
    /// at the original `state.db`. The purge refuses, and the restore finds a name of
    /// the unit occupied, so the whole unit (the database and its `-wal`) stays in its
    /// quarantine directory: no old log is attached to the replacement, which keeps
    /// record 9 after a normal reopen.
    #[test]
    fn final_review_restore_does_not_attach_old_wal_to_new_owner_database() {
        let (d, state, confirmed) = state_dir();
        let db = db_of(&state);
        let wal = wal_of(&state, |tx| tx.insert_foreign_removal(&foreign(7)));
        std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
        let other = d.path().join("other");
        std::fs::create_dir(&other).unwrap_or_else(|e| panic!("{e}"));
        let replacement = database(&other, |tx| tx.insert_foreign_removal(&foreign(9)));
        let has = |p: &Path, n: u8| {
            Inventory::read(p)
                .unwrap_or_else(|e| panic!("{e}"))
                .foreign
                .iter()
                .any(|f| f.id == foreign(n).id)
        };
        assert!(has(&replacement, 9));
        let (r, at) = (replacement.clone(), db.clone());
        FINAL_READ_HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |after| {
                if after {
                    std::fs::copy(&r, &at).unwrap_or_else(|e| panic!("{e}"));
                }
            }));
        });
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        FINAL_READ_HOOK.with(|h| *h.borrow_mut() = None);
        // A normal reopen (it checkpoints any log beside the database), then a read.
        replacement_writes(&state, |_| Ok(()));
        assert!(!companion(&db, "-wal").exists());
        assert!(
            has(&db, 9),
            "rename-back attached another database's WAL and lost the unvalidated record"
        );
        let PurgeEnd::Stuck(left) = &end else {
            panic!("the unit is not kept and reported")
        };
        assert!(left.contains(&quarantined(&state, "")), "{left:?}");
        assert!(left.contains(&quarantined(&state, "-wal")), "{left:?}");
        assert_eq!(
            std::fs::read(quarantined(&state, "-wal")).ok().as_deref(),
            Some(&wal[..]),
            "the old log is kept whole with its database"
        );
    }

    /// `final_review_recovery_copy_holds_every_record_by_itself` (ADR-0008 §17.36 item 1,
    /// replacing §17.35 item 2's checkpoint): the confirmed records are committed only to
    /// the `-wal`; the recovery copy (`VACUUM INTO` from the read-only connection) holds
    /// them by itself, so when the original database's deletion fails (its quarantine
    /// directory made read-only), the copy kept (restored, or in quarantine) holds every
    /// confirmed record with no log beside it.
    #[test]
    fn final_review_recovery_copy_holds_every_record_by_itself() {
        let (d, state, _) = state_dir();
        let db = db_of(&state);
        let wal = wal_of(&state, |tx| completed_removal(tx, 5));
        std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
        let confirmed = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert!(confirmed.clear());
        let alone = |p: &Path| {
            let scratch = d.path().join("alone");
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir(&scratch).unwrap_or_else(|e| panic!("{e}"));
            std::fs::copy(p, scratch.join("state.db")).unwrap_or_else(|e| panic!("{e}"));
            Inventory::read(&scratch.join("state.db")).unwrap_or_else(|e| panic!("{e}"))
        };
        assert!(
            !confirmed.unchanged_but_for(&alone(&db), &OwnChanges::default()),
            "before: the record is only in the log"
        );
        // Unix: the directory made read-only just before the original database's unlink
        // (a real OS error); Windows (no directory write bit): that deletion fails injected.
        #[cfg(unix)]
        let end = {
            use std::os::unix::fs::PermissionsExt as _;
            let st = state.clone();
            crate::purge_sweep::tests::with_unlink_hook(
                move |name| {
                    if name == std::ffi::OsStr::new(heimdall_runtime::service::STATE_DB_FILE)
                        && let Some(u) = crate::purge_sweep::tests::unit_dir(&st)
                    {
                        let _ =
                            std::fs::set_permissions(&u, std::fs::Permissions::from_mode(0o500));
                    }
                },
                || purge_now(&state, &confirmed, Duration::from_millis(300), || {}),
            )
        };
        #[cfg(windows)]
        let end = {
            crate::purge_sweep::FAIL_UNLINK.with(|f| {
                *f.borrow_mut() = Some(heimdall_runtime::service::STATE_DB_FILE.into());
            });
            let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
            crate::purge_sweep::FAIL_UNLINK.with(|f| *f.borrow_mut() = None);
            end
        };
        let unit = crate::purge_sweep::tests::unit_dir(&state);
        #[cfg(unix)]
        if let Some(u) = &unit {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(u, std::fs::Permissions::from_mode(0o700));
        }
        let PurgeEnd::Purged(Err(e), _) = &end else {
            panic!("the deletion could not succeed");
        };
        let copy = unit.map(|u| u.join(crate::purge_sweep::UNIT_COPY));
        let kept = if db.exists() {
            db.clone()
        } else {
            copy.clone().unwrap_or_else(|| panic!("no database kept"))
        };
        assert!(
            e.stuck.contains(&kept) || e.restored.contains(&kept),
            "the kept copy is reported with its exact path: {e:?}"
        );
        assert!(
            confirmed.unchanged_but_for(&alone(&kept), &OwnChanges::default()),
            "the recovery copy does not hold every confirmed record by itself"
        );
    }

    // --- ADR-0008 §17.35 items 7-8 (audit D1-D4) ------------------------------------------

    /// The paths of a test's state directory, for [`recover_quarantine`].
    fn paths_of(state: &Path) -> heimdall_runtime::paths::Paths {
        let base = state.parent().unwrap_or(state);
        heimdall_runtime::paths::Paths {
            config_dir: base.join("config"),
            state_dir: state.to_path_buf(),
            runtime_dir: run_of(state),
            log_dir: base.join("log"),
        }
    }

    /// Whether the state database shows foreign removal `n`.
    fn shows(db: &Path, n: u8) -> bool {
        Inventory::read(db)
            .unwrap_or_else(|e| panic!("{e}"))
            .foreign
            .iter()
            .any(|f| f.id == foreign(n).id)
    }

    /// A crash (the process stops, no cleanup) leaves the state as it is; the start-up
    /// check then refuses, and `heimdall uninstall`'s first step restores the unit.
    fn after_crash_start_refuses_and_uninstall_restores(state: &Path, wal: &[u8], at_name: bool) {
        after_crash(state, Some((wal, at_name)), &|db| shows(db, 7));
    }

    /// A crash leaves the state as it is: the start-up check refuses (and any `-wal` it
    /// names is kept byte for byte); `heimdall uninstall`'s first step then restores a
    /// complete database, showing foreign removal `record`.
    fn after_crash(state: &Path, wal: Option<(&[u8], bool)>, complete: &dyn Fn(&Path) -> bool) {
        let db = db_of(state);
        let left = heimdall_runtime::service::quarantine_leftovers(state)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            !left.is_empty(),
            "the runtime would start over the crash's leftovers"
        );
        if let Some((wal, at_name)) = wal {
            let log = if at_name {
                companion(&db, "-wal")
            } else {
                quarantined(state, "-wal")
            };
            assert_eq!(
                std::fs::read(&log).ok().as_deref(),
                Some(wal),
                "the -wal is kept byte for byte"
            );
        }
        let top = state.parent().map(Path::to_path_buf);
        let restored = block_on(recover_quarantine(&paths_of(state), top.as_deref()))
            .unwrap_or_else(|out| panic!("not restored: {}", out.env.data));
        assert!(!restored.is_empty(), "{restored:?}");
        assert!(
            heimdall_runtime::service::quarantine_leftovers(state)
                .unwrap_or_else(|e| panic!("{e}"))
                .is_empty()
        );
        assert!(complete(&db), "a commit is lost");
    }

    /// `final_review_crash_between_database_and_wal_moves_keeps_every_commit` (ADR-0008
    /// §17.35 item 7, audit D1): the process stops after the database moved into its
    /// quarantine directory and before its `-wal` did (record 7 is only in that log). The
    /// runtime's start-up refuses (a quarantine is present) and the `-wal` is intact;
    /// `heimdall uninstall` restores the unit with record 7.
    #[test]
    fn final_review_crash_between_database_and_wal_moves_keeps_every_commit() {
        let (_d, state, confirmed) = state_dir();
        let db = db_of(&state);
        let wal = wal_of(&state, |tx| tx.insert_foreign_removal(&foreign(7)));
        std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
        let crashed = crate::purge_sweep::tests::crashing_at("move", "state.db-wal", || {
            let _ = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        });
        assert!(crashed);
        assert!(!db.exists(), "the database moved before the crash");
        after_crash_start_refuses_and_uninstall_restores(&state, &wal, true);
    }

    /// ⟨M08 U2b-1; ADR-0014 §3.6⟩ `purge_interrupted_in_a_generation_is_restored_into_it`:
    /// the purge of a generation layout stops (a simulated crash) after the store's database
    /// moved into its quarantine directory and before its log did. Record 7 is only in that
    /// log, and the generation's record lists a database that is not there. The runtime's
    /// start-up refuses (a quarantine is present). `heimdall uninstall`'s first step finds
    /// the family's directory from the pointer alone and puts the family back there. The
    /// layout is whole again, and the store shows record 7.
    #[test]
    fn purge_interrupted_in_a_generation_is_restored_into_it() {
        let (_d, state, _) = state_dir();
        {
            let _lock = heimdall_runtime::InstanceLock::try_acquire(&state)
                .unwrap_or_else(|e| panic!("{e}"));
            heimdall_runtime::state_store::open_locked(
                &state,
                Arc::new(NoFaults),
                Timestamp::now(),
            )
            .unwrap_or_else(|e| panic!("{e}"));
        }
        let db = db_of(&state);
        assert_ne!(
            db,
            state.join(heimdall_runtime::service::STATE_DB_FILE),
            "a generation"
        );
        let confirmed = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        let wal = wal_of(&state, |tx| tx.insert_foreign_removal(&foreign(7)));
        std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
        let crashed = crate::purge_sweep::tests::crashing_at("move", "state.db-wal", || {
            let _ = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        });
        assert!(crashed);
        assert!(!db.exists(), "the database moved before the crash");
        assert!(
            heimdall_store::layout::db_path(&state).is_err(),
            "the generation's record names a database that is in quarantine"
        );
        assert!(
            !heimdall_runtime::service::quarantine_leftovers(&state)
                .unwrap_or_else(|e| panic!("{e}"))
                .is_empty(),
            "the runtime would start over the crash's leftovers"
        );
        let top = state.parent().map(Path::to_path_buf);
        let restored = block_on(recover_quarantine(&paths_of(&state), top.as_deref()))
            .unwrap_or_else(|out| panic!("not restored: {}", out.env.data));
        assert!(!restored.is_empty(), "{restored:?}");
        assert!(
            heimdall_runtime::service::quarantine_leftovers(&state)
                .unwrap_or_else(|e| panic!("{e}"))
                .is_empty()
        );
        assert_eq!(
            db_of(&state),
            db,
            "back in the generation the pointer names"
        );
        assert!(shows(&db, 7), "a commit is lost");
    }

    /// `final_review_crash_at_each_copy_step_keeps_a_complete_database` (ADR-0008 §17.36
    /// item 1): the process stops at each new step of the refusal path (record 7 is only
    /// in the `-wal` and was never confirmed): after the recovery copy is written and
    /// before it is renamed into place, and just before the copy is restored as
    /// `state.db`. Each time the start-up refuses, the `-wal` in the quarantine
    /// directory is intact, and `heimdall uninstall` restores a complete database with
    /// record 7.
    #[test]
    fn final_review_crash_at_each_copy_step_keeps_a_complete_database() {
        for step in ["copy-written", "restore"] {
            let (_d, state, confirmed) = state_dir();
            let db = db_of(&state);
            let wal = wal_of(&state, |tx| tx.insert_foreign_removal(&foreign(7)));
            std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
            let crashed = crate::purge_sweep::tests::crashing_at("step", step, || {
                let _ = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
            });
            assert!(crashed, "{step}");
            assert!(
                !db.exists(),
                "{step}: nothing was restored before the crash"
            );
            after_crash(&state, Some((&wal, false)), &|db| shows(db, 7));
        }
    }

    /// `final_review_crash_before_the_copy_is_deleted_keeps_a_complete_database`
    /// (ADR-0008 §17.36 item 1): a purge that passed every check stops after the original
    /// family was deleted and before its recovery copy was: the start-up refuses, and
    /// `heimdall uninstall` restores the copy, complete (record 5 in it).
    #[test]
    fn final_review_crash_before_the_copy_is_deleted_keeps_a_complete_database() {
        let (_d, state, _) = state_dir();
        let db = db_of(&state);
        let wal = wal_of(&state, |tx| completed_removal(tx, 5));
        std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
        let confirmed = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert!(confirmed.clear());
        let crashed = crate::purge_sweep::tests::crashing_at("step", "delete-copy", || {
            let _ = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        });
        assert!(crashed);
        assert!(!db.exists() && !quarantined(&state, "").exists());
        after_crash(&state, None, &|db| {
            Inventory::read(db).is_ok_and(|now| confirmed.same_as(&now))
        });
    }

    /// An account-form foreign removal `n` taken to `removed` (final: the inventory
    /// stays clear, the record stays in the snapshot).
    fn completed_removal(tx: &mut heimdall_store::Txn<'_>, n: u8) -> heimdall_store::Result<()> {
        use heimdall_contract::enrollment::{EnrollmentForm, EnrollmentState as S};
        use heimdall_domain::enrollment::EnrollmentEventKind as K;
        let mut r = foreign(n);
        r.target.form = EnrollmentForm::Account;
        tx.insert_foreign_removal(&r)?;
        for (from, kind) in [
            (S::Planned, K::RemoveEnrollmentApproved),
            (S::Removing, K::RemovalOutcomeLost),
            (S::RemoveUnknown, K::ReconcileApplied),
        ] {
            r = tx
                .transition_foreign_removal(from, kind, &r)?
                .unwrap_or_else(|e| panic!("{e:?}"));
        }
        Ok(())
    }

    /// `final_review_partial_report_states_only_what_is_on_disk` (ADR-0008 §17.35 item 8,
    /// audit D4): a quarantine directory left after the database in it was deleted is
    /// reported as it is (holding only what is there now), never as holding the
    /// database.
    #[test]
    fn final_review_partial_report_states_only_what_is_on_disk() {
        let d = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let unit = d
            .path()
            .join(".hm-purge-00000000000000000000000000000000-database");
        std::fs::create_dir(&unit).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(unit.join("placed"), b"x").unwrap_or_else(|e| panic!("{e}"));
        let gone = d.path().join("gone");
        let out = report(true, true, false, None, Vec::new(), Vec::new());
        let out = quarantine_report(out, QUARANTINE_PARTIAL, &[unit.clone(), gone], &[]);
        assert!(
            out.human.contains("the state database is not in it"),
            "{}",
            out.human
        );
        assert!(
            !out.human.contains("holds the state database"),
            "the report claims a database that is not there: {}",
            out.human
        );
        assert_eq!(
            out.env.data["left_in_quarantine"].as_array().map(Vec::len),
            Some(1),
            "only what exists"
        );
    }

    // --- ADR-0008 §17.36 item 1 (W5-H01, W5-H02) ------------------------------------------

    /// `r13_review_restore_race_preserves_replacement_record` (the scoped re-check's
    /// probe, W5-H01): the purge refuses (record 7, only in the `-wal`, was never
    /// confirmed) and restores the database as its recovery copy alone. Another database
    /// (record 9) appears at `state.db` just before that one rename: the no-replace
    /// rename refuses, the replacement is untouched, no old log is attached to it, and it
    /// keeps record 9 after a normal reopen.
    #[test]
    fn r13_review_restore_race_preserves_replacement_record() {
        let (d, state, confirmed) = state_dir();
        let db = db_of(&state);
        let wal = wal_of(&state, |tx| tx.insert_foreign_removal(&foreign(7)));
        std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
        let other = d.path().join("other");
        std::fs::create_dir(&other).unwrap_or_else(|e| panic!("{e}"));
        let replacement = database(&other, |tx| tx.insert_foreign_removal(&foreign(9)));
        assert!(shows(&replacement, 9));
        let (r, live) = (replacement.clone(), db.clone());
        let end = crate::purge_sweep::tests::with_step(
            "restore",
            move || {
                std::fs::copy(&r, &live).unwrap_or_else(|e| panic!("{e}"));
            },
            || purge_kept(&state, &confirmed, Duration::from_millis(300), || {}),
        );
        assert!(!matches!(end, PurgeEnd::Purged(..)));
        assert!(
            !companion(&db, "-wal").exists(),
            "an old WAL reached the replacement"
        );
        assert!(
            !heimdall_runtime::service::quarantine_leftovers(&state)
                .unwrap_or_else(|e| panic!("{e}"))
                .is_empty(),
            "the original family and its copy stay in quarantine"
        );
        replacement_writes(&state, |_| Ok(()));
        assert!(
            shows(&db, 9),
            "restore race attached an old WAL to the replacement and lost recovery record 9"
        );
        assert!(
            shows(&quarantined(&state, ""), 7),
            "the original family keeps record 7"
        );
    }

    /// A rollback journal that would turn the database file `was` (its bytes) back into
    /// itself: every page of `was` as a journal record (page number, page, checksum)
    /// after a header (magic, record count, nonce, original size in pages, sector size,
    /// page size) padded to its 512-byte sector.
    fn hot_journal_back_to(was: &[u8]) -> Vec<u8> {
        let page = usize::from(u16::from_be_bytes([was[16], was[17]]));
        let pages = u32::try_from(was.len() / page).unwrap_or(0);
        let nonce: u32 = 0x5eed_1e55;
        let mut j = vec![0u8; 512];
        j[..8].copy_from_slice(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);
        j[8..12].copy_from_slice(&pages.to_be_bytes());
        j[12..16].copy_from_slice(&nonce.to_be_bytes());
        j[16..20].copy_from_slice(&pages.to_be_bytes());
        j[20..24].copy_from_slice(&512u32.to_be_bytes());
        j[24..28].copy_from_slice(&u32::try_from(page).unwrap_or(0).to_be_bytes());
        for (n, data) in was.chunks_exact(page).enumerate() {
            j.extend_from_slice(&(u32::try_from(n).unwrap_or(0) + 1).to_be_bytes());
            j.extend_from_slice(data);
            let mut sum = nonce;
            let mut i = page.saturating_sub(200);
            while i > 0 {
                sum = sum.wrapping_add(u32::from(data[i]));
                i = i.saturating_sub(200);
            }
            j.extend_from_slice(&sum.to_be_bytes());
        }
        j
    }

    /// `r13_review_checkpoint_probe_never_replays_unvalidated_journal` (the scoped
    /// re-check's probe, W5-H02): just before the final read opens the quarantined
    /// database, a hot rollback journal appears in its quarantine directory (one that
    /// would turn the database back to before record 9). The purge refuses before any
    /// connection opens (a `-journal` is never legitimate for the WAL-mode store), and the
    /// database keeps every byte and record 9.
    #[test]
    fn r13_review_checkpoint_probe_never_replays_unvalidated_journal() {
        let (_d, state, _) = state_dir();
        let db = db_of(&state);
        replacement_writes(&state, |tx| completed_removal(tx, 5));
        let journal = hot_journal_back_to(&std::fs::read(&db).unwrap_or_else(|e| panic!("{e}")));
        replacement_writes(&state, |tx| tx.insert_foreign_removal(&foreign(9)));
        let confirmed = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert!(shows(&db, 9));
        let before = std::fs::read(&db).unwrap_or_else(|e| panic!("{e}"));
        let st = state.clone();
        FINAL_READ_HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |after| {
                if !after {
                    std::fs::write(quarantined(&st, "-journal"), &journal)
                        .unwrap_or_else(|e| panic!("{e}"));
                }
            }));
        });
        let end = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
        FINAL_READ_HOOK.with(|h| *h.borrow_mut() = None);
        assert!(
            !matches!(end, PurgeEnd::Purged(..)),
            "unvalidated journal was accepted"
        );
        let kept = if db.exists() {
            db.clone()
        } else {
            quarantined(&state, "")
        };
        assert_eq!(
            std::fs::read(&kept).ok().as_deref(),
            Some(&before[..]),
            "the database's bytes changed: a connection rolled the journal back"
        );
        let copy = std::env::temp_dir().join(format!("hm-p8-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&copy);
        std::fs::create_dir(&copy).unwrap_or_else(|e| panic!("{e}"));
        std::fs::copy(&kept, copy.join("state.db")).unwrap_or_else(|e| panic!("{e}"));
        let has9 = shows(&copy.join("state.db"), 9);
        let _ = std::fs::remove_dir_all(&copy);
        assert!(
            has9,
            "checkpoint probe replayed an unvalidated hot journal and lost recovery record 9"
        );
    }

    /// `refused_purge_keeps_the_original_until_uninstall_confirms` (ADR-0008 §17.36 item
    /// 1): a refused purge restores the database as its recovery copy alone and keeps the
    /// original family in quarantine (reported; the runtime does not start); the next
    /// `heimdall uninstall` confirms the restored database against it (it opens, its
    /// snapshot equal) and only then deletes the original family.
    #[test]
    fn refused_purge_keeps_the_original_until_uninstall_confirms() {
        let (_d, state, confirmed) = state_dir();
        let db = db_of(&state);
        let wal = wal_of(&state, |tx| tx.insert_foreign_removal(&foreign(7)));
        std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
        let end = purge_kept(&state, &confirmed, Duration::from_millis(300), || {});
        let PurgeEnd::Kept(inner, kept) = &end else {
            panic!("the original family is not kept");
        };
        assert!(matches!(**inner, PurgeEnd::Changed(_)));
        assert!(kept.contains(&quarantined(&state, "")), "{kept:?}");
        assert!(
            db.exists() && !companion(&db, "-wal").exists(),
            "the copy alone"
        );
        assert!(shows(&db, 7), "the copy holds the log's record");
        assert_eq!(
            std::fs::read(quarantined(&state, "-wal")).ok().as_deref(),
            Some(&wal[..])
        );
        assert!(
            !heimdall_runtime::service::quarantine_leftovers(&state)
                .unwrap_or_else(|e| panic!("{e}"))
                .is_empty()
        );
        let top = state.parent().map(Path::to_path_buf);
        block_on(recover_quarantine(&paths_of(&state), top.as_deref()))
            .unwrap_or_else(|out| panic!("not confirmed: {}", out.env.data));
        assert!(
            heimdall_runtime::service::quarantine_leftovers(&state)
                .unwrap_or_else(|e| panic!("{e}"))
                .is_empty(),
            "the original family is deleted once the restored database is confirmed"
        );
        assert!(shows(&db, 7));
    }

    // --- the audit of round 14 (E1, E2, E3) ------------------------------------------------

    /// `final_review_original_unlink_failure_or_crash_recovers_complete` (ADR-0008 §17.36
    /// item 1, audit E1): the confirmed records are only in the `-wal`; at each original
    /// file's deletion (`-wal`, `-shm`, `state.db`) the deletion either fails (injected)
    /// or the process stops. `heimdall uninstall`'s recovery then completes (it finishes
    /// deleting the originals, never comparing the copy with what is left of them), the
    /// start-up check passes, and the database holds every confirmed record.
    #[test]
    fn final_review_original_unlink_failure_or_crash_recovers_complete() {
        for name in ["state.db-wal", "state.db-shm", "state.db"] {
            for crash in [false, true] {
                let (_d, state, _) = state_dir();
                let db = db_of(&state);
                let wal = wal_of(&state, |tx| completed_removal(tx, 5));
                std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
                let confirmed = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
                assert!(confirmed.clear());
                let purge = || purge_now(&state, &confirmed, Duration::from_millis(300), || {});
                if crash {
                    assert!(
                        crate::purge_sweep::tests::crashing_at("unlink", name, || {
                            let _ = purge();
                        }),
                        "{name}"
                    );
                } else {
                    crate::purge_sweep::FAIL_UNLINK.with(|f| *f.borrow_mut() = Some(name.into()));
                    let end = purge();
                    crate::purge_sweep::FAIL_UNLINK.with(|f| *f.borrow_mut() = None);
                    assert!(matches!(end, PurgeEnd::Purged(Err(_), _)), "{name}");
                }
                let top = state.parent().map(Path::to_path_buf);
                block_on(recover_quarantine(&paths_of(&state), top.as_deref())).unwrap_or_else(
                    |out| panic!("{name} (crash {crash}): not recovered: {}", out.env.data),
                );
                assert!(
                    heimdall_runtime::service::quarantine_leftovers(&state)
                        .unwrap_or_else(|e| panic!("{e}"))
                        .is_empty(),
                    "{name} (crash {crash})"
                );
                let now = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
                assert!(
                    confirmed.same_as(&now),
                    "{name} (crash {crash}): a confirmed record is missing"
                );
            }
        }
    }

    /// `final_review_crash_while_vacuum_writes_recovers` (audit E2): a unit holding the
    /// incomplete copy and the rollback journal SQLite writes beside it during
    /// `VACUUM INTO` (`.part`, `.part-journal`) is recovered: both are removed as the
    /// purge's own, and the database is restored complete.
    #[test]
    fn final_review_crash_while_vacuum_writes_recovers() {
        let (_d, state, confirmed) = state_dir();
        let db = db_of(&state);
        let wal = wal_of(&state, |tx| tx.insert_foreign_removal(&foreign(7)));
        std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
        let st = state.clone();
        let crashed = crate::purge_sweep::tests::with_step(
            "copy-written",
            move || {
                if let Some(u) = crate::purge_sweep::tests::unit_dir(&st) {
                    std::fs::write(u.join("heimdall-recovery-copy.db.part-journal"), b"j")
                        .unwrap_or_else(|e| panic!("{e}"));
                }
            },
            || {
                crate::purge_sweep::tests::crashing_at("step", "copy-written", || {
                    let _ = purge_now(&state, &confirmed, Duration::from_millis(300), || {});
                })
            },
        );
        assert!(crashed);
        let u = crate::purge_sweep::tests::unit_dir(&state).unwrap_or_else(|| panic!("no unit"));
        assert!(u.join("heimdall-recovery-copy.db.part").exists());
        assert!(u.join("heimdall-recovery-copy.db.part-journal").exists());
        after_crash(&state, Some((&wal, false)), &|db| shows(db, 7));
    }

    /// A file's size and full bytes (compared whole: stronger than a hash).
    fn bytes_of(p: &Path) -> Option<(u64, Vec<u8>)> {
        let b = std::fs::read(p).ok()?;
        Some((b.len() as u64, b))
    }

    /// `final_review_validating_read_writes_no_family_file` (ADR-0008 §17.36 item 1,
    /// audit E3): a validating read of the family (`Inventory::read`, as the pre-flight,
    /// the fence's re-read and the restored database's confirmation use it) with its
    /// `-shm` absent, empty, or stale leaves `state.db`, `-wal` and `-shm` byte for byte
    /// (an absent `-shm` stays absent), and still sees a commit that is only in the
    /// `-wal`.
    #[test]
    fn final_review_validating_read_writes_no_family_file() {
        for shm in ["absent", "empty", "stale"] {
            let (_d, state, _) = state_dir();
            let db = db_of(&state);
            let wal = wal_of(&state, |tx| tx.insert_foreign_removal(&foreign(7)));
            std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
            match shm {
                "empty" => std::fs::write(companion(&db, "-shm"), b""),
                "stale" => std::fs::write(companion(&db, "-shm"), vec![7u8; 32768]),
                _ => Ok(()),
            }
            .unwrap_or_else(|e| panic!("{e}"));
            let files = ["", "-wal", "-shm"].map(|sfx| companion(&db, sfx));
            let before = files.clone().map(|p| bytes_of(&p));
            let inv = Inventory::read(&db).unwrap_or_else(|e| panic!("{shm}: {e}"));
            assert!(
                inv.foreign.iter().any(|f| f.id == foreign(7).id),
                "{shm}: the WAL-only commit is not seen"
            );
            let after = files.clone().map(|p| bytes_of(&p));
            for ((p, b), a) in files.iter().zip(&before).zip(&after) {
                assert_eq!(b, a, "{shm}: {} was written", p.display());
            }
        }
    }

    // --- W5-I01 (ADR-0008 §17.38) and F2 (§17.37 item 6) ----------------------------------

    /// A refused purge that stops just before the recovery copy is restored (record 7 only
    /// in the `-wal`, never confirmed): the unit holds the original family, its record and
    /// the checked copy. Returns the unit and the original database's and `-wal`'s bytes.
    fn unit_with_copy(state: &Path, confirmed: &Inventory) -> (PathBuf, Vec<u8>, Vec<u8>) {
        let db = db_of(state);
        let wal = wal_of(state, |tx| tx.insert_foreign_removal(&foreign(7)));
        std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
        let bytes = std::fs::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert!(crate::purge_sweep::tests::crashing_at(
            "step",
            "restore",
            || {
                let _ = purge_now(state, confirmed, Duration::from_millis(300), || {});
            }
        ));
        let u = crate::purge_sweep::tests::unit_dir(state).unwrap_or_else(|| panic!("no unit"));
        assert!(u.join(crate::purge_sweep::tests::COPY_NAME).exists());
        (u, bytes, wal)
    }

    /// ⟨ADR-0012 §3.2 "How the downgrade is kept"⟩ A restore carries the downgrade
    /// forward. The recovery copy is a snapshot from **before** the runner went owner-only
    /// (the downgrade is written to the original family after the copy was taken, twice,
    /// so its epoch is 2). Recovery restores the copy, writes the row with its epoch into
    /// it, confirms it and deletes the original family: the restored database is still
    /// owner-only, at the same epoch, with the first cause.
    #[test]
    fn a_restore_from_before_the_downgrade_is_still_owner_only() {
        let (_d, state, confirmed) = state_dir();
        let (u, _, _) = unit_with_copy(&state, &confirmed);
        let downgrade = |db: &Path| {
            read_family_no_write(db, |opened| {
                opened
                    .and_then(|s| s.transaction(|tx| tx.runner_downgrade()))
                    .unwrap_or_else(|e| panic!("{e}"))
            })
        };
        let copy = u.join(crate::purge_sweep::tests::COPY_NAME);
        assert_eq!(
            downgrade(&copy),
            None,
            "the snapshot predates the downgrade"
        );
        let original = u.join(heimdall_runtime::service::STATE_DB_FILE);
        let standing = Store::open(&original, Arc::new(NoFaults))
            .and_then(|s| {
                s.transaction(|tx| {
                    tx.record_runner_downgrade("session_pty", t0())?;
                    tx.record_runner_downgrade("probe_disagreed", t0())
                })
            })
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (standing.cause.as_str(), standing.epoch),
            ("session_pty", 2)
        );

        let top = state.parent().map(Path::to_path_buf);
        let restored = block_on(recover_quarantine(&paths_of(&state), top.as_deref()))
            .unwrap_or_else(|out| panic!("not restored: {}", out.env.data));
        assert!(restored.iter().any(|p| p == &db_of(&state)), "{restored:?}");
        assert!(
            heimdall_runtime::service::quarantine_leftovers(&state)
                .unwrap_or_else(|e| panic!("{e}"))
                .is_empty(),
            "the original family was not deleted after the carry-forward"
        );
        assert_eq!(downgrade(&db_of(&state)), Some(standing));
        assert!(shows(&db_of(&state), 7), "a commit is lost");
    }

    /// The carry-forward is only for the downgrade row, and both directions converge on
    /// owner-only: a restored database that differs in anything else is refused with
    /// nothing written into it; one whose own downgrade is the later event, or that has
    /// the row when the original lacks it, is accepted and keeps its row (never cleared,
    /// never lowered); one from before the downgrade gets the row and is accepted.
    #[test]
    fn the_restore_carries_only_the_downgrade_and_never_lowers_it() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let make = |name: &str, seed: &dyn Fn(&mut heimdall_store::Txn<'_>) -> heimdall_store::Result<()>| {
            let d = dir.path().join(name);
            std::fs::create_dir(&d).unwrap_or_else(|e| panic!("{e}"));
            database(&d, |tx| {
                tx.insert_issuer(&issuer())?;
                seed(tx)
            })
        };
        let downgrade = |db: &Path| {
            read_family_no_write(db, |opened| {
                opened
                    .and_then(|s| s.transaction(|tx| tx.runner_downgrade()))
                    .unwrap_or_else(|e| panic!("{e}"))
            })
        };
        let original = make("original", &|tx| seed_downgrade(tx));
        // Another difference beside the row: refused, the restored database untouched.
        let other = make("other", &|tx| tx.insert_foreign_removal(&foreign(7)));
        assert!(!restored_is_original(&other, &original));
        assert_eq!(
            downgrade(&other),
            None,
            "written into a database not confirmed"
        );
        // The restored database's downgrade is the later one: accepted, its row kept.
        let later = make("later", &|tx| {
            seed_downgrade(tx)?;
            seed_downgrade(tx)
        });
        assert!(restored_is_original(&later, &original));
        assert_eq!(downgrade(&later).map(|d| d.epoch), Some(2));
        assert_eq!(downgrade(&original).map(|d| d.epoch), Some(1));
        // The original has no downgrade and the restored one does: accepted (the more
        // restrictive state), its row kept; the original is not written.
        let plain = make("plain", &|_| Ok(()));
        assert!(restored_is_original(&original, &plain));
        assert_eq!(downgrade(&original).map(|d| d.epoch), Some(1));
        assert_eq!(downgrade(&plain), None);
        // That direction too only for the row: another difference still refuses.
        let lowered_other = make("lowered_other", &|tx| {
            seed_downgrade(tx)?;
            tx.insert_foreign_removal(&foreign(8))
        });
        assert!(!restored_is_original(&lowered_other, &plain));
        // From before the downgrade: carried forward, then confirmed.
        assert!(restored_is_original(&plain, &original));
        assert_eq!(downgrade(&plain), downgrade(&original));
    }

    /// After a forged mark: `heimdall uninstall`'s recovery refuses, naming what is left;
    /// the original database and `-wal` are in the unit byte for byte; the start-up check
    /// still refuses.
    fn forged_mark_keeps(state: &Path, u: &Path, bytes: &[u8], wal: &[u8], what: &str) {
        let top = state.parent().map(Path::to_path_buf);
        let rec = block_on(recover_quarantine(&paths_of(state), top.as_deref()));
        assert!(rec.is_err(), "{what}: recovery went ahead on the mark");
        assert_eq!(
            std::fs::read(u.join(heimdall_runtime::service::STATE_DB_FILE))
                .ok()
                .as_deref(),
            Some(bytes),
            "{what}: the owner's database was deleted or changed"
        );
        assert_eq!(
            std::fs::read(u.join("state.db-wal")).ok().as_deref(),
            Some(wal),
            "{what}: the owner's -wal was deleted or changed"
        );
        assert!(
            !heimdall_runtime::service::quarantine_leftovers(state)
                .unwrap_or_else(|e| panic!("{e}"))
                .is_empty(),
            "{what}: start-up would run"
        );
    }

    /// `w5_i01_planted_marker_without_copy_keeps_database` (the final review's probe): a
    /// deletion mark planted in a unit whose recovery copy is gone unlinks nothing:
    /// first the review's empty mark, then a well-formed mark binding nothing there.
    #[test]
    fn w5_i01_planted_marker_without_copy_keeps_database() {
        let (_d, state, confirmed) = state_dir();
        let (u, bytes, wal) = unit_with_copy(&state, &confirmed);
        std::fs::remove_file(u.join(crate::purge_sweep::tests::COPY_NAME))
            .unwrap_or_else(|e| panic!("{e}"));
        for mark in [
            String::new(),
            format!("copy\t1\t2\t3\t{}\n", "0".repeat(64)),
        ] {
            std::fs::write(u.join(crate::purge_sweep::tests::MARKER), &mark)
                .unwrap_or_else(|e| panic!("{e}"));
            forged_mark_keeps(
                &state,
                &u,
                &bytes,
                &wal,
                &format!("planted marker {mark:?} with no copy lost the database"),
            );
        }
    }

    /// `w5_i01_planted_marker_with_garbage_copy_keeps_database` (the final review's probe):
    /// the copy replaced by the 14 bytes `not-a-database` and a mark binding exactly that
    /// file (its identity, size and SHA-256): the copy does not open as a database, so
    /// nothing is unlinked and nothing is restored.
    #[test]
    fn w5_i01_planted_marker_with_garbage_copy_keeps_database() {
        let (_d, state, confirmed) = state_dir();
        let (u, bytes, wal) = unit_with_copy(&state, &confirmed);
        let copy = u.join(crate::purge_sweep::tests::COPY_NAME);
        std::fs::remove_file(&copy).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(&copy, b"not-a-database").unwrap_or_else(|e| panic!("{e}"));
        let mark = crate::purge_sweep::tests::marker_text_for(&copy);
        std::fs::write(u.join(crate::purge_sweep::tests::MARKER), mark)
            .unwrap_or_else(|e| panic!("{e}"));
        forged_mark_keeps(
            &state,
            &u,
            &bytes,
            &wal,
            "garbage copy under a planted marker",
        );
        assert!(
            !db_of(&state).exists(),
            "the garbage copy was restored as state.db"
        );
    }

    /// `w5_i01_marker_binding_mismatch_keeps_the_database` (W5-I01): the unit's real,
    /// readable copy, and a mark whose binding does not match it (another digest):
    /// nothing is unlinked.
    #[test]
    fn w5_i01_marker_binding_mismatch_keeps_the_database() {
        let (_d, state, confirmed) = state_dir();
        let (u, bytes, wal) = unit_with_copy(&state, &confirmed);
        let mark = crate::purge_sweep::tests::marker_text_for(
            &u.join(crate::purge_sweep::tests::COPY_NAME),
        );
        let (head, _) = mark
            .trim_end()
            .rsplit_once('\t')
            .unwrap_or_else(|| panic!("{mark}"));
        std::fs::write(
            u.join(crate::purge_sweep::tests::MARKER),
            format!("{head}\t{}\n", "f".repeat(64)),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        forged_mark_keeps(&state, &u, &bytes, &wal, "a mismatched binding");
    }

    /// `w5_i01_original_not_the_recorded_inode_keeps_the_unit` (W5-I01): a coherent mark
    /// binding the real copy, but the unit's `state.db` is another file than the record
    /// lists (same bytes, a new inode): nothing is unlinked.
    #[test]
    fn w5_i01_original_not_the_recorded_inode_keeps_the_unit() {
        let (_d, state, confirmed) = state_dir();
        let (u, bytes, wal) = unit_with_copy(&state, &confirmed);
        let original = u.join(heimdall_runtime::service::STATE_DB_FILE);
        let other = u.join("other.tmp");
        std::fs::copy(&original, &other).unwrap_or_else(|e| panic!("{e}"));
        std::fs::remove_file(&original).unwrap_or_else(|e| panic!("{e}"));
        std::fs::rename(&other, &original).unwrap_or_else(|e| panic!("{e}"));
        let mark = crate::purge_sweep::tests::marker_text_for(
            &u.join(crate::purge_sweep::tests::COPY_NAME),
        );
        std::fs::write(u.join(crate::purge_sweep::tests::MARKER), mark)
            .unwrap_or_else(|e| panic!("{e}"));
        forged_mark_keeps(
            &state,
            &u,
            &bytes,
            &wal,
            "an original not the recorded inode",
        );
    }

    /// `f2_shm_without_wal_reads_by_copy` (ADR-0008 §17.37 item 6): a `-shm` left without a
    /// `-wal` reads (through a copy) and every family file is byte for byte as before (no
    /// `-wal` appears).
    #[test]
    fn f2_shm_without_wal_reads_by_copy() {
        let (_d, state, confirmed) = state_dir();
        let db = db_of(&state);
        std::fs::write(companion(&db, "-shm"), vec![7u8; 32768]).unwrap_or_else(|e| panic!("{e}"));
        let files = ["", "-wal", "-shm"].map(|sfx| companion(&db, sfx));
        let before = files.clone().map(|p| bytes_of(&p));
        let now = Inventory::read(&db).unwrap_or_else(|e| panic!("a -shm without a -wal: {e}"));
        assert!(confirmed.same_as(&now));
        let after = files.clone().map(|p| bytes_of(&p));
        for ((p, b), a) in files.iter().zip(&before).zip(&after) {
            assert_eq!(b, a, "{} was written", p.display());
        }
    }

    // --- W5-J01 (ADR-0008 §17.39) -----------------------------------------------------------

    /// The 14 bytes the re-check wrote over the recovery copy, in place (same file, same
    /// identity): `Ok` when the write went through, the error when it was refused.
    fn overwrite_in_place(p: &Path) -> std::io::Result<()> {
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(p)
            .and_then(|mut f| f.write_all(b"not-a-database"))
    }

    /// ⟨ADR-0008 §17.39 item 3⟩ The refusal Windows gives a writer while the copy is held
    /// (`ERROR_SHARING_VIOLATION`).
    #[cfg(windows)]
    fn refused_by_the_hold(wrote: Option<&std::io::Result<()>>) -> bool {
        matches!(wrote, Some(Err(e)) if e.raw_os_error() == Some(32))
    }

    /// A purge whose confirmed records are in the `-wal` (record 5), stopped at the first
    /// original's deletion: the mark is durable, the originals and the checked copy are
    /// in the unit. Returns the unit, the confirmed inventory and the original database's
    /// and `-wal`'s bytes.
    fn unit_with_mark(state: &Path) -> (PathBuf, Inventory, Vec<u8>, Vec<u8>) {
        let db = db_of(state);
        let wal = wal_of(state, |tx| completed_removal(tx, 5));
        std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
        let bytes = std::fs::read(&db).unwrap_or_else(|e| panic!("{e}"));
        let confirmed = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert!(confirmed.clear());
        assert!(crate::purge_sweep::tests::crashing_at(
            "unlink",
            "state.db-wal",
            || {
                let _ = purge_now(state, &confirmed, Duration::from_millis(300), || {});
            }
        ));
        let u = crate::purge_sweep::tests::unit_dir(state).unwrap_or_else(|| panic!("no unit"));
        assert!(u.join(crate::purge_sweep::tests::MARKER).exists());
        assert!(u.join(crate::purge_sweep::tests::COPY_NAME).exists());
        (u, confirmed, bytes, wal)
    }

    /// The original database and `-wal` are in the unit byte for byte, and the start-up
    /// check refuses (even with a file at `state.db`). Unix only: on Windows the held copy
    /// refuses the overwrite, and the two tests assert completion instead.
    #[cfg(unix)]
    fn originals_kept(state: &Path, u: &Path, bytes: &[u8], wal: &[u8], what: &str) {
        assert_eq!(
            std::fs::read(u.join(heimdall_runtime::service::STATE_DB_FILE))
                .ok()
                .as_deref(),
            Some(bytes),
            "{what}: the owner's database was deleted or changed"
        );
        assert_eq!(
            std::fs::read(u.join("state.db-wal")).ok().as_deref(),
            Some(wal),
            "{what}: the owner's -wal was deleted or changed"
        );
        assert!(
            !heimdall_runtime::service::quarantine_leftovers(state)
                .unwrap_or_else(|e| panic!("{e}"))
                .is_empty(),
            "{what}: start-up would run"
        );
    }

    /// `w5_j01_recovery_copy_overwritten_after_recheck_keeps_originals` (the re-check's
    /// probe, ADR-0008 §17.39 item 1): a purge stopped at the first original's deletion
    /// (mark durable, originals and checked copy intact); recovery passes its checks of
    /// the copy, and then a same-user writer overwrites the copy in place. On Unix the
    /// write goes through: the copy is restored as `state.db` first, fails its
    /// verification there, and every original stays in the unit (nothing unlinked); the
    /// refusal names the unverified `state.db`; start-up keeps refusing with `state.db`
    /// present, and a second recovery keeps everything too. On Windows (item 3) the held
    /// copy refuses the writer (`ERROR_SHARING_VIOLATION`) and recovery completes with
    /// every confirmed record.
    #[test]
    fn w5_j01_recovery_copy_overwritten_after_recheck_keeps_originals() {
        let (_d, state, _) = state_dir();
        let db = db_of(&state);
        let (u, confirmed, bytes, wal) = unit_with_mark(&state);
        let copy = u.join(crate::purge_sweep::tests::COPY_NAME);
        let wrote = std::rc::Rc::new(std::cell::RefCell::new(None));
        let w = wrote.clone();
        let top = state.parent().map(Path::to_path_buf);
        let rec = crate::purge_sweep::tests::with_step(
            "recover-checked",
            move || {
                *w.borrow_mut() = Some(overwrite_in_place(&copy));
            },
            || block_on(recover_quarantine(&paths_of(&state), top.as_deref())),
        );
        #[cfg(unix)]
        {
            assert!(
                matches!(wrote.borrow().as_ref(), Some(Ok(()))),
                "the overwrite ran"
            );
            let Err(out) = rec else {
                panic!("recovery deleted the originals behind an overwritten copy")
            };
            originals_kept(
                &state,
                &u,
                &bytes,
                &wal,
                "copy overwritten after the re-check",
            );
            assert_eq!(
                std::fs::read(&db).ok().as_deref(),
                Some(&b"not-a-database"[..]),
                "the unverified file is at state.db"
            );
            assert!(
                out.env.data.to_string().contains("not verified"),
                "{}",
                out.env.data
            );
            let again = block_on(recover_quarantine(&paths_of(&state), top.as_deref()));
            assert!(again.is_err(), "a second recovery went ahead");
            originals_kept(&state, &u, &bytes, &wal, "second recovery");
            let _ = &confirmed;
        }
        #[cfg(windows)]
        {
            assert!(
                refused_by_the_hold(wrote.borrow().as_ref()),
                "the held copy was opened for writing: {:?}",
                wrote.borrow()
            );
            rec.unwrap_or_else(|out| panic!("not recovered: {}", out.env.data));
            assert!(
                heimdall_runtime::service::quarantine_leftovers(&state)
                    .unwrap_or_else(|e| panic!("{e}"))
                    .is_empty()
            );
            let now = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
            assert!(confirmed.same_as(&now), "a confirmed record is missing");
            let _ = (&u, &bytes, &wal);
        }
    }

    /// `w5_j01_copy_overwritten_after_check_keeps_originals` (the re-check's probe,
    /// ADR-0008 §17.39 item 2): a confirmed purge; after the deletion mark is written and
    /// just before the first original (`state.db-wal`) is unlinked, a same-user writer
    /// overwrites the copy in place. On Unix the re-check of the copy's binding refuses:
    /// nothing of the family is unlinked or restored, the unit (with its mark) stays,
    /// start-up refuses, and recovery keeps the unit too. On Windows (item 3) the held
    /// copy refuses the writer and the purge completes.
    #[test]
    fn w5_j01_copy_overwritten_after_check_keeps_originals() {
        let (_d, state, _) = state_dir();
        let db = db_of(&state);
        let wal = wal_of(&state, |tx| completed_removal(tx, 5));
        std::fs::write(companion(&db, "-wal"), &wal).unwrap_or_else(|e| panic!("{e}"));
        let bytes = std::fs::read(&db).unwrap_or_else(|e| panic!("{e}"));
        let confirmed = Inventory::read(&db).unwrap_or_else(|e| panic!("{e}"));
        assert!(confirmed.clear());
        let wrote = std::rc::Rc::new(std::cell::RefCell::new(None));
        let (w, st) = (wrote.clone(), state.clone());
        let end = crate::purge_sweep::tests::with_unlink_hook(
            move |n| {
                if n == "state.db-wal" && w.borrow().is_none() {
                    let u = crate::purge_sweep::tests::unit_dir(&st)
                        .unwrap_or_else(|| panic!("no unit"));
                    assert!(u.join(crate::purge_sweep::tests::MARKER).exists());
                    *w.borrow_mut() = Some(overwrite_in_place(
                        &u.join(crate::purge_sweep::tests::COPY_NAME),
                    ));
                }
            },
            || purge_now(&state, &confirmed, Duration::from_millis(300), || {}),
        );
        #[cfg(unix)]
        {
            assert!(
                matches!(wrote.borrow().as_ref(), Some(Ok(()))),
                "the overwrite ran"
            );
            let PurgeEnd::Purged(Err(e), _) = end else {
                panic!("the purge deleted the originals behind an overwritten copy")
            };
            let u =
                crate::purge_sweep::tests::unit_dir(&state).unwrap_or_else(|| panic!("no unit"));
            assert!(e.stuck.contains(&u), "{e:?}");
            assert!(e.restored.is_empty(), "the overwritten copy was restored");
            assert!(!db.exists(), "the overwritten copy was restored");
            originals_kept(&state, &u, &bytes, &wal, "copy overwritten after the mark");
            let top = state.parent().map(Path::to_path_buf);
            let rec = block_on(recover_quarantine(&paths_of(&state), top.as_deref()));
            assert!(rec.is_err(), "recovery went ahead on a mismatched copy");
            originals_kept(&state, &u, &bytes, &wal, "recovery after the refusal");
        }
        #[cfg(windows)]
        {
            assert!(
                refused_by_the_hold(wrote.borrow().as_ref()),
                "the held copy was opened for writing: {:?}",
                wrote.borrow()
            );
            assert!(matches!(end, PurgeEnd::Purged(Ok(()), _)));
            assert!(!db.exists());
            assert!(crate::purge_sweep::tests::unit_dir(&state).is_none());
            let _ = &bytes;
        }
    }

    /// Pin U2b-4's exact human report for all residue kinds.
    #[test]
    fn uninstall_residue_human_output_matches_u2b4() {
        let left = serde_json::from_value(serde_json::json!([
            {"kind": "migration_backup", "path_display": "migration.db"},
            {"kind": "earlier_store_generation", "path_display": "earlier/"},
            {"kind": "previous_binary", "path_display": "heimdall.previous"},
            {"kind": "git_block_moved", "path_display": "gitconfig"},
            {"kind": "state_store", "path_display": "state.db"},
            {"kind": "backup", "path_display": "config.backup"},
            {"kind": "conflict_file", "path_display": "config.conflict"},
            {"kind": "quarantine", "path_display": "quarantine/"},
            {"kind": "manual_block", "path_display": "config"},
            {"kind": "recovery_record", "path_display": "state.db"},
        ]))
        .unwrap_or_else(|e| panic!("{e}"));
        let out = report(true, true, false, None, left, Vec::new());
        assert_eq!(
            out.human,
            concat!(
                "Runtime stopped: true\nState purged: false\nRemaining:\n",
                "    migration_backup migration.db — old state with public metadata (no private keys); removed by `heimdall uninstall --purge-state` or by hand\n",
                "    earlier_store_generation earlier/ — full earlier state generation with its operation record (public metadata and history; no private keys); removed by `heimdall uninstall --purge-state` or by hand\n",
                "    previous_binary heimdall.previous — previous executable kept by an update (no secrets or user data); removed by the next update or by hand\n",
                "    git_block_moved gitconfig — Heimdall Git include block still in a global Git file: moved there by hand, or left by a rollback in manual mode (path reference only; no secrets); remove by hand\n",
                "    state_store state.db — state database with public metadata, catalog and history (no private keys); removed by `heimdall uninstall --purge-state`\n",
                "    backup config.backup — snapshot of your original SSH or Git configuration file; removed by `heimdall uninstall --purge-state` or by hand\n",
                "    conflict_file config.conflict — preserved copy of an edited configuration file; remove by hand\n",
                "    quarantine quarantine/ — preserved copies moved aside during setup; inspect and remove by hand\n",
                "    manual_block config — Heimdall include block remaining in your SSH configuration (path reference only); remove by hand\n",
                "    recovery_record state.db — recovery records kept in the state database because uninstall did not finish\n",
            )
        );
        let tokens: Vec<_> = out.env.data["remaining"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|item| item["sensitivity"].as_str())
            .collect();
        assert_eq!(
            tokens,
            [
                "authority_records",
                "authority_records",
                "public",
                "identifiers",
                "authority_records",
                "secret_material",
                "secret_material",
                "secret_material",
                "identifiers",
                "authority_records",
            ]
        );
    }

    /// ⟨M08 U2b-4; ADR-0014 §3.4, H6⟩ `previous_binaries_in` finds the platform's `.previous` executable beside the binary,
    /// and `Inventory` lists M06 remote pairings (controller environments and runner clients).
    #[test]
    fn previous_binary_and_remote_pairings_are_reported() {
        use heimdall_contract::ids::{
            AccountName, ClientId, DestinationId, DeviceId, EnvironmentId, KeyFingerprint,
        };
        use heimdall_contract::remote::Role;
        use heimdall_domain::environment::{
            EnvironmentKind, EnvironmentPermissions, EnvironmentRecord,
        };
        use heimdall_store::ext_m06::{AppliedLine, ClientState, RemoteClientRecord};

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        assert!(previous_binaries_in(dir.path()).is_empty());
        #[cfg(windows)]
        let prev_name = "heimdall.previous.exe";
        #[cfg(not(windows))]
        let prev_name = "heimdall.previous";
        std::fs::write(dir.path().join(prev_name), b"prev").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            previous_binaries_in(dir.path()),
            vec![dir.path().join(prev_name)]
        );

        let db = dir.path().join("state.db");
        let store = Store::open(&db, Arc::new(NoFaults)).unwrap_or_else(|e| panic!("{e}"));
        let env_id = EnvironmentId::from_random_bytes([51; 16]);
        let client_id = ClientId::from_random_bytes([52; 16]);
        let now: Timestamp = "2026-11-27T00:00:00Z"
            .parse()
            .unwrap_or_else(|e| panic!("{e}"));
        store
            .transaction(|tx| {
                tx.upsert_environment(&EnvironmentRecord {
                    id: env_id.clone(),
                    device: DeviceId::from_random_bytes([53; 16]),
                    kind: EnvironmentKind::RemoteRunner,
                    label: Some("lab-runner".into()),
                    permissions: EnvironmentPermissions::default(),
                })?;
                tx.put_remote_environment_pin(
                    &env_id,
                    &DestinationId::parse("lab").unwrap_or_else(|e| panic!("{e}")),
                    &AccountName::parse("dev").unwrap_or_else(|e| panic!("{e}")),
                    &KeyFingerprint::parse("SHA256:ddddddddddddddddddddddddddddddddddddddddddd")
                        .unwrap_or_else(|e| panic!("{e}")),
                    "{}",
                    now,
                )?;
                tx.enroll_bootstrap_owner(
                    &RemoteClientRecord {
                        client: client_id.clone(),
                        role: Role::Owner,
                        key_fingerprint: KeyFingerprint::parse(
                            "SHA256:ccccccccccccccccccccccccccccccccccccccccccc",
                        )
                        .unwrap_or_else(|e| panic!("{e}")),
                        public_key: "ssh-ed25519 AAAA test".into(),
                        state: ClientState::Active,
                        invitation: None,
                        revoked_generation: None,
                        revocation: None,
                        created_at: now,
                        updated_at: now,
                        line: AppliedLine::Absent,
                    },
                    now,
                )?;
                tx.set_remote_client_line(&client_id, AppliedLine::Active)?;
                Ok(())
            })
            .unwrap_or_else(|e| panic!("{e}"));
        let inv = Inventory::read_store(&store).unwrap_or_else(|e| panic!("{e}"));
        assert!(inv.has_remote_pairings());
        let json = inv.remote_pairings_json();
        assert_eq!(json["environments"][0]["environment_id"], env_id.as_str());
        assert_eq!(json["clients"][0]["client_id"], client_id.as_str());
        let text = inv.remote_pairings_text();
        assert!(
            text.contains(env_id.as_str())
                && text.contains(client_id.as_str())
                && text.contains("offline target"),
            "{text}"
        );
    }
}
