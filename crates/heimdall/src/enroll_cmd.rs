//! `heimdall enroll <destination>` and `enroll status|verify|remove|reconcile|abandon`
//! (m03-plan U12, §5 item 24; ADR-0008 D5).
//!
//! * **`enroll <destination>`**: `Enrollment::Preview`, shown in full (the exact line
//!   to be written, or the system form's lines the owner installs, and every
//!   disclosure); then `Apply` with that plan's digest, on a session attended first;
//!   the owner's typed `yes` on the recorded `EnrollAccount` / `EnrollSystemForm`
//!   decision (`setup_cmd::approve_request`, which refuses a recorded digest other
//!   than the one shown); then the **client-executed loop** of [`drive`]. End of input,
//!   Ctrl-C, the prompt timeout, a non-TTY stdin and `--non-interactive` send nothing
//!   more and exit 3 with `next.decision_ref`. Nothing skips the decision.
//! * **`enroll status`**: `inspect enrollments` (read-only; never starts a runtime),
//!   with each record's state and marker, a verified record's `slot_free` command, the
//!   `late_write` residual (`possible_late_write`), and a held record's reason and next
//!   step.
//! * **`enroll verify <e> [--absence | --approve-target-change]`**: `Enrollment::Verify`.
//!   A target change shows the new host key as a diff against the approved one and
//!   needs the `ApproveTargetChange` decision.
//! * **`enroll remove <e>`**: account form, the `RemoveEnrollment` decision (a held
//!   host-key change shows the freshly evaluated target as a diff), then the loop. The
//!   system form changes nothing remote: a typed confirmation, then the lines to delete;
//!   it is never called removed before `enroll verify <e> --absence` passes.
//! * **`enroll remove --from-bundle <file> --marker <m> --alias <a>`**: the bundle is
//!   read locally; a redacted one is refused (`bundle_redacted`, exit 4) before any
//!   runtime contact.
//! * **`enroll reconcile <op> [--after-manual-recovery]`**: classification; the same loop
//!   (a manual-recovery reconcile only ever runs `inspect`).
//! * **`enroll abandon <e>`**: a typed confirmation, then `Enrollment::Abandon`.
//!
//! `--json` prints exactly one envelope; prompts, the preview and step progress go to
//! stderr. When the flow stops before the operation runs (a pending decision, a refusal
//! of the prompt), the envelope's `data.plan` carries the previewed plan.
//!
//! **Test configuration.** The CLI only validates `HEIMDALL_TEST_SCRIPT_PAUSE_DIR`
//! (`testcfg::enroll_hooks`: a release build refuses it, exit 2; a debug build refuses a
//! relative value). The pause points themselves are the runtime's: in a debug build it
//! inserts them when it builds a step, from its own test configuration
//! (`ManagedOptions::script_pause_dir`; ADR-0008 §17.25 item 3), and this CLI runs the
//! script it receives unchanged.

mod drive;
mod render;

/// The enrollment plan's disclosure wording (one set for the CLI and the TUI).
#[allow(unused_imports)] // offered to the TUI (T-R1); the preview uses it in place
pub(crate) use render::disclosure_text;
/// ⟨§17.27 items 3 and 4⟩ A recorded decision request's disclosures and human form, for
/// every approval prompt (`setup_cmd::approve_request`, `cli::confirm_and_decide`).
pub(crate) use render::{carries_lock_disclosure, recorded_disclosure_prose, recorded_preview};

use std::path::Path;

use heimdall_contract::enrollment::{
    EnrollmentForm, EnrollmentNext, EnrollmentPlan, EnrollmentRequest, EnrollmentResult,
    EnrollmentSpec, EnrollmentState, ForeignRemovalTarget, RemovalTarget, TargetSummary,
    VerifyMode,
};
use heimdall_contract::envelope::{Envelope, reason};
use heimdall_contract::ids::{
    AccountName, CaFingerprint, DestinationId, EnrollmentId, OperationId, RequestId,
};
use heimdall_contract::ipc::capability;
use heimdall_contract::issuer::{IssuerStatus, RECOVERY_BUNDLE_SCHEMA, RecoveryBundle};
use heimdall_contract::request::{InspectSubject, Request, WaitMode};
use heimdall_contract::setup::{ConsentNeed, ConsentReasonKind, PreviewIntent, SetupRequest};
use heimdall_contract::{Code, ExitCode};

use crate::cli::{
    EnrollArgs, EnrollCommand, EnrollStartArgs, FormArg, Prompter, Session, TerminalPrompt,
};
use crate::client::{Client, Ctx, error};
use crate::output;
use crate::prompt::Answer;
use crate::setup_cmd::{self, Outcome};
use crate::testcfg;

/// **Switch (Q-I1 option (c); U5IO-Q3).** While
/// `heimdall_enroll::remote::INTERACTIVE_FOREGROUND_HANDOFF` is `false`, refuse up front
/// an interactive step (and an interactive enrollment's plan) whose existing access is
/// not an agent-held identity: a terminal prompt could not be answered and the step
/// would only stall until its bound.
pub(crate) const REFUSE_UNHELD_INTERACTIVE_IDENTITY: bool = true;

/// The longest recovery bundle read (bytes).
const BUNDLE_MAX: u64 = 8 * 1024 * 1024;

/// Handle `enroll`.
pub(crate) fn run(ctx: &Ctx, args: EnrollArgs) -> ExitCode {
    // Validation only (module docs): the runtime inserts the pause points.
    if let Err(msg) = testcfg::enroll_hooks(&|n| std::env::var_os(n)) {
        return Outcome::of(output::error_value(error(Code::UsageError, &msg))).emit(ctx);
    }
    // `enroll` alone names neither a destination nor a subcommand.
    if args.command.is_none() && args.start.destination.is_none() {
        return setup_cmd::usage("enroll needs a destination or a subcommand").emit(ctx);
    }
    let mut p = TerminalPrompt;
    setup_cmd::block(ctx, async move {
        match args.command {
            None => start(ctx, &mut p, args.start).await,
            Some(EnrollCommand::Status) => status(ctx).await,
            Some(EnrollCommand::Verify {
                enrollment,
                absence,
                approve_target_change,
            }) => {
                let mode = if absence {
                    VerifyMode::Absence
                } else if approve_target_change {
                    VerifyMode::TargetChange
                } else {
                    VerifyMode::Presence
                };
                verify(ctx, &mut p, &enrollment, mode).await
            }
            Some(EnrollCommand::Remove {
                enrollment,
                from_bundle,
                marker,
                alias,
            }) => match (enrollment, from_bundle, marker, alias) {
                (_, Some(file), Some(marker), Some(alias)) => {
                    remove_foreign(ctx, &mut p, &file, &marker, &alias).await
                }
                (Some(e), None, _, _) => remove(ctx, &mut p, &e).await,
                _ => setup_cmd::usage(
                    "remove needs an enrollment, or --from-bundle with --marker and --alias",
                ),
            },
            Some(EnrollCommand::Reconcile {
                operation,
                after_manual_recovery,
            }) => reconcile(ctx, &operation, after_manual_recovery).await,
            Some(EnrollCommand::Abandon { enrollment }) => abandon(ctx, &mut p, &enrollment).await,
        }
    })
}

// --- shared --------------------------------------------------------------------------

/// A session that negotiated `enrollment/1` (effectful commands start the runtime on
/// demand).
async fn session(ctx: &Ctx, allow_start: bool) -> Result<Client, Outcome> {
    crate::client::connect_requiring(ctx, allow_start, &[capability::ENROLLMENT_V1])
        .await
        .map_err(|e| Outcome::of(output::error_value(*e)))
}

/// `value` parsed as `what`, or a usage error naming it.
fn parsed<T, E>(what: &str, f: impl FnOnce(&str) -> Result<T, E>, s: &str) -> Result<T, Outcome> {
    f(s).map_err(|_| setup_cmd::usage(&format!("invalid {what}")))
}

/// `env` with `key` set in its data object (an envelope the CLI completes, as uninstall
/// adds `data.enrollments`).
fn with_data(
    mut env: Envelope<serde_json::Value>,
    key: &str,
    value: serde_json::Value,
) -> Envelope<serde_json::Value> {
    if let serde_json::Value::Object(map) = &mut env.data {
        map.insert(key.to_owned(), value);
    } else if env.data.is_null() {
        env.data = serde_json::json!({ key: value });
    }
    env
}

/// The pending decision's recorded request (`inspect decisions`), if listed. ⟨rev7⟩ By a
/// point lookup of exactly that decision (ADR-0013 §6.3).
async fn decision_request<S: Session>(s: &mut S, decision: &str) -> Option<serde_json::Value> {
    crate::client::lookup(s, InspectSubject::Decisions, &[decision.to_owned()], &[])
        .await
        .ok()?
        .item("decision_id", decision)
        .and_then(|d| d.get("request").cloned())
}

/// A typed confirmation that has no decision record (the system form's removal, an
/// abandonment): anything but `yes`, or no terminal, sends nothing (exit 3).
async fn typed_confirmation<P: Prompter>(p: &mut P, ctx: &Ctx, text: &str) -> Result<(), Outcome> {
    if !ctx.interactive() {
        return Err(Outcome::of(setup_cmd::not_confirmed(
            None,
            None,
            setup_cmd::non_interactive_reason(ctx),
        )));
    }
    let answer = p.ask(text).await;
    if answer == Answer::Yes {
        Ok(())
    } else {
        Err(Outcome::of(setup_cmd::not_confirmed(
            None,
            None,
            answer.reason(),
        )))
    }
}

/// A preface shown in human mode (stderr; the prompt's context).
fn show(ctx: &Ctx, text: &str) {
    if !ctx.json && !text.trim().is_empty() {
        output::diagnostic(text.trim_end());
    }
}

/// The answer after a decision-bearing request: on a pending decision, the owner's
/// typed `yes` on its recorded request (`preface` first, `expect_digest` checked), then
/// the same request again; otherwise the answer stands. `Err` is the outcome to report
/// (not confirmed, a pending decision without a terminal, a refusal).
async fn decided<S: Session, P: Prompter>(
    s: &mut S,
    p: &mut P,
    ctx: &Ctx,
    request: &Request,
    env: Envelope<serde_json::Value>,
    preface: &dyn Fn(Option<&serde_json::Value>) -> String,
    expect_digest: Option<&str>,
) -> Result<Envelope<serde_json::Value>, Envelope<serde_json::Value>> {
    let Some(decision) = setup_cmd::pending_decision(&env) else {
        return Ok(env);
    };
    if !ctx.interactive() {
        let recorded = decision_request(s, &decision).await;
        show(ctx, &preface(recorded.as_ref()));
        let env = match recorded {
            Some(r) => with_data(env, "decision_request", r),
            None => env,
        };
        return Err(env);
    }
    match setup_cmd::approve_request(
        s,
        p,
        ctx,
        request,
        env,
        |record| Ok(preface(record.get("request"))),
        expect_digest,
    )
    .await
    {
        Ok(decided) => Ok(s
            .request_with_wait(ctx, request.clone(), decided.operation_id.as_ref())
            .await),
        Err(env) if env.code.is_success() => Ok(env),
        Err(env) => Err(env),
    }
}

/// After the (decided) request: drive the operation when it waits on client steps,
/// render a result, or report the answer.
async fn settle<S: Session>(
    s: &mut S,
    env: Envelope<serde_json::Value>,
    mode: drive::DriveMode,
) -> Outcome {
    let wants_steps = env.code == Code::Accepted
        && (env.next.as_ref().is_some_and(|n| n.action == "step")
            || env.data.get("next").and_then(|v| v.as_str()) == Some("step"));
    if wants_steps && let Some(op) = env.operation_id.clone() {
        return output::explain_slow_wait(!mode.json, drive::drive(s, &op, mode), || {
            format!(
                "Waiting for the enrollment steps to finish (operation {op}). Ctrl-C interrupts the step. You may need to check its outcome with `heimdall enroll reconcile {op}`."
            )
        })
        .await;
    }
    if env.code.is_success()
        && let Ok(result) = serde_json::from_value::<EnrollmentResult>(env.data.clone())
    {
        return Outcome::of(env.clone()).with_human(render::result(&result, mode.form));
    }
    Outcome::of(env)
}

// --- enroll <destination> ------------------------------------------------------------

/// The catalog destination named by `wanted` (ID or alias): its ID and alias.
fn find_destination(listing: &serde_json::Value, wanted: &str) -> Option<(String, String)> {
    let text =
        |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_owned);
    listing
        .get("items")
        .and_then(|i| i.as_array())?
        .iter()
        .find(|d| {
            text(d, "alias").as_deref() == Some(wanted)
                || text(d, "destination_id").as_deref() == Some(wanted)
        })
        .and_then(|d| Some((text(d, "destination_id")?, text(d, "alias")?)))
}

async fn start<P: Prompter>(ctx: &Ctx, p: &mut P, a: EnrollStartArgs) -> Outcome {
    let Some(wanted) = a.destination else {
        return setup_cmd::usage("enroll needs a destination");
    };
    let account = match a
        .account
        .as_deref()
        .map(|s| parsed("account", AccountName::parse, s))
    {
        Some(Err(o)) => return o,
        Some(Ok(v)) => Some(v),
        None => None,
    };
    let ca = match a
        .ca
        .as_deref()
        .map(|s| parsed("CA fingerprint", CaFingerprint::parse, s))
    {
        Some(Err(o)) => return o,
        Some(Ok(v)) => Some(v),
        None => None,
    };
    let form = match a.form {
        Some(FormArg::System) => EnrollmentForm::System,
        _ => EnrollmentForm::Account,
    };
    let mut s = match session(ctx, true).await {
        Ok(c) => c,
        Err(o) => return o,
    };
    // ⟨rev7⟩ The destination by a point lookup of exactly its alias or ID (ADR-0013 §6.3).
    let listing = match setup_cmd::destination_named(&mut s, &wanted).await {
        Ok(d) => d,
        Err(o) => return o,
    };
    let id = match find_destination(&listing, &wanted) {
        Some((id, _)) => id,
        None => wanted.clone(),
    };
    let Ok(destination) = DestinationId::parse(&id) else {
        return Outcome::of(setup_cmd::failure(
            Code::NotFound,
            "no such destination",
            None,
        ));
    };
    let spec = EnrollmentSpec {
        destination,
        account,
        form,
        registry_path: a.registry_path,
        ca_fingerprint: ca,
    };
    enroll_flow(&mut s, p, ctx, spec).await
}

/// Preview, apply, decide, drive (module docs).
pub(crate) async fn enroll_flow<S: Session, P: Prompter>(
    s: &mut S,
    p: &mut P,
    ctx: &Ctx,
    spec: EnrollmentSpec,
) -> Outcome {
    let preview = s
        .request(Request::Enrollment(EnrollmentRequest::Preview {
            spec: spec.clone(),
        }))
        .await;
    if !preview.code.is_success() {
        return Outcome::of(preview);
    }
    let Ok(plan) = serde_json::from_value::<EnrollmentPlan>(preview.data.clone()) else {
        return Outcome::of(setup_cmd::failure(
            Code::InternalError,
            "the runtime's enrollment plan cannot be read; nothing was applied",
            None,
        ));
    };
    let plan_value = preview.data.clone();
    // ⟨§17.27 item 4⟩ The runtime's conditional lock text, when the plan discloses lock
    // continuity: the preview shows it (never the general sentence). Without it the
    // preview says so, and the approval prompt refuses (`setup_cmd::approve_request`).
    let lock = if plan
        .disclosures
        .contains(&heimdall_contract::enrollment::DisclosureKind::LockContinuityOnce)
    {
        crate::m03_cmd::fetch_lock_disclosure_text(s).await
    } else {
        None
    };
    let shown = render::preview(&plan, lock.as_deref());
    show(ctx, &shown);
    if REFUSE_UNHELD_INTERACTIVE_IDENTITY
        && !heimdall_enroll::remote::INTERACTIVE_FOREGROUND_HANDOFF
        && ctx.interactive()
        && !drive::invocation_agent_held(&plan.existing_access.invocation)
    {
        let env = setup_cmd::failure(
            Code::InteractionRequired,
            "the existing access is not an agent-held identity, and a prompt on this terminal cannot be answered while a remote step runs; nothing was applied. Add the key to an agent and enroll again",
            None,
        );
        return Outcome::of(with_data(env, "plan", plan_value));
    }
    let request_id = match setup_cmd::request_id(None) {
        Ok(r) => r,
        Err(o) => return o,
    };
    let request = Request::Enrollment(EnrollmentRequest::Apply {
        spec,
        plan_digest: plan.plan_digest.clone(),
        request_id,
        interaction: ctx.interaction(),
        wait: WaitMode::default(),
    });
    if let Err(refused) = setup_cmd::attend_first(s, ctx).await {
        return Outcome::of(refused);
    }
    let env = s.request_with_wait(ctx, request.clone(), None).await;
    let digest = plan.plan_digest.to_string();
    let form = plan.form;
    let preface = |recorded: Option<&serde_json::Value>| {
        // ⟨§17.27 item 3⟩ `--json` never removes the consent text from the terminal: the
        // human preview (suppressed on stderr in that mode above) heads the prompt.
        let mut t = if ctx.json {
            format!("{}\n", shown.trim_end())
        } else {
            String::new()
        };
        t.push_str(&format!(
            "You are deciding the enrollment previewed above (plan digest {digest}).\n"
        ));
        if form == EnrollmentForm::System {
            let lines = recorded
                .and_then(|r| r.get("sshd_lines"))
                .and_then(|l| {
                    serde_json::from_value::<heimdall_domain::decision::SystemFormLines>(l.clone())
                        .ok()
                })
                .unwrap_or_else(|| render::system_lines(&plan));
            t.push_str("Approving lets Heimdall issue verification certificates for this pair once you have installed, yourself:\n");
            t.push_str(&format!(
                "  TrustedUserCAKeys file line: {}\n",
                lines.trusted_user_ca_keys_line
            ));
            t.push_str(&format!(
                "  AuthorizedPrincipalsFile line: {}\n",
                lines.principals_line
            ));
            for d in &lines.sshd_directives {
                t.push_str(&format!("  sshd_config: {d}\n"));
            }
        } else {
            t.push_str(&format!(
                "Approving writes exactly this line to {}:\n  {}\n",
                plan.registry.path_display, plan.line
            ));
        }
        t
    };
    let env = match decided(s, p, ctx, &request, env, &preface, Some(&digest)).await {
        Ok(env) => env,
        Err(stopped) => return Outcome::of(with_data(stopped, "plan", plan_value)),
    };
    let mut outcome = settle(
        s,
        env,
        drive::DriveMode {
            form: Some(form),
            json: ctx.json,
            ..drive::DriveMode::default()
        },
    )
    .await;
    if outcome.env.code.is_success()
        && let Ok(mut result) = serde_json::from_value::<EnrollmentResult>(outcome.env.data.clone())
        && result.state == EnrollmentState::Verified
        && result.next == Some(EnrollmentNext::SetupApply)
    {
        let guidance = offer_projection(s, p, ctx, &plan.alias, &plan.account).await;
        if ctx.json {
            output::diagnostic(&guidance);
        } else {
            result.next = None;
            outcome.human = render::result(&result, Some(form));
            outcome.human.push_str(&guidance);
        }
    }
    outcome
}

/// Verification selected the managed preference in the catalog. Preview its
/// effect on SSH before offering to publish it there.
async fn offer_projection<S: Session, P: Prompter>(
    s: &mut S,
    p: &mut P,
    ctx: &Ctx,
    alias: &str,
    account: &AccountName,
) -> String {
    let later = "\nTo review and apply SSH setup later, run:\n  heimdall setup apply\n";
    if !ctx.interactive() {
        return later.to_owned();
    }
    let intent = PreviewIntent::Apply {
        include_git: false,
        items: Default::default(),
        distribution: None,
    };
    let preview = s
        .request(Request::Setup(SetupRequest::Preview {
            intent: intent.clone(),
        }))
        .await;
    let stopped = |env| {
        format!(
            "\nSSH setup did not finish. {}\n{later}",
            setup_cmd::refusal_text(env)
        )
    };
    if !preview.code.is_success() {
        return stopped(&preview);
    }
    let Ok(consent) = serde_json::from_value::<ConsentNeed>(preview.data["consent"].clone()) else {
        return format!(
            "\nSSH setup did not finish. The preview did not describe its approval requirements.\n{later}"
        );
    };
    // Setup prompts on the recorded request when an owner decision is required.
    if !consent.decision_required
        && !consent
            .reasons
            .iter()
            .any(|r| r.kind == ConsentReasonKind::UndeterminedState)
    {
        let text = format!(
            "Enrollment verified for {alias} ({account}).\n{}\nApply this SSH setup plan?\n",
            output::render_plan(&preview.data),
        );
        if p.ask(&text).await != Answer::Yes {
            return later.to_owned();
        }
    }
    let rid = match setup_cmd::request_id(None) {
        Ok(r) => r,
        Err(o) => return stopped(&o.env),
    };
    let applied = setup_cmd::setup_from_preview(s, p, ctx, &intent, rid, preview).await;
    if applied.exit == ExitCode::Success {
        format!("\nSSH setup for {alias} is ready.\n{}", applied.human)
    } else {
        stopped(&applied.env)
    }
}

// --- enroll status -------------------------------------------------------------------

async fn status(ctx: &Ctx) -> Outcome {
    let mut s = match session(ctx, false).await {
        Ok(c) => c,
        Err(o) => return o,
    };
    // ⟨PC4b⟩ Every enrollment record, by traversal.
    let view = match setup_cmd::traverse_inspect(&mut s, InspectSubject::Enrollments).await {
        Ok(v) => v,
        Err(o) => return o,
    };
    // ⟨rev7⟩ The listed records' destinations, by point lookups of exactly those IDs
    // (ADR-0013 §6.3); a refused lookup only leaves the aliases out, as before.
    let wanted: std::collections::BTreeSet<String> = view
        .get("enrollments")
        .and_then(|e| e.as_array())
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|e| e.get("destination_id").and_then(|v| v.as_str()))
        .map(str::to_owned)
        .collect();
    let wanted: Vec<String> = wanted.into_iter().collect();
    let listing = if wanted.is_empty() {
        crate::client::Selection::default()
    } else {
        crate::client::lookup(&mut s, InspectSubject::Destinations, &wanted, &[])
            .await
            .unwrap_or_default()
    };
    let alias_of = |dest: &str| {
        listing
            .item("destination_id", dest)
            .and_then(|d| d.get("alias").and_then(|v| v.as_str()).map(str::to_owned))
    };
    let mut human = render::status(&view, &alias_of);
    if !ctx.json
        && let Ok(data) = setup_cmd::inspect(&mut s, InspectSubject::Issuer).await
        && let Ok(st) = serde_json::from_value::<IssuerStatus>(data)
    {
        human.push_str(crate::issuer_cmd::recovery_status_guidance(&mut s, &st).await);
    }
    // The machine form: the runtime's view, and per record what the human form adds
    // (the alias, the `slot_free` command, a held record's next commands).
    let guidance: Vec<serde_json::Value> = view
        .get("enrollments")
        .and_then(|e| e.as_array())
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .map(|e| {
            let text = |k: &str| e.get(k).and_then(|v| v.as_str()).unwrap_or("").to_owned();
            let id = text("enrollment_id");
            let alias = alias_of(&text("destination_id"));
            let state = text("state");
            let mut g = serde_json::json!({ "enrollment_id": id, "alias": alias });
            if state == "verified"
                && let Some(a) = &alias
            {
                g["slot_free_command"] =
                    serde_json::json!(heimdall_localenv::projection::plan::slot_free_command(a));
            }
            if state == "held" {
                g["next_commands"] = serde_json::json!(render::held_of(e, &id).1);
            }
            g
        })
        .collect();
    let mut env = Envelope::ok(view);
    env = with_data(env, "guidance", serde_json::Value::Array(guidance));
    Outcome::of(env).with_human(human)
}

// --- enroll verify -------------------------------------------------------------------

async fn verify<P: Prompter>(ctx: &Ctx, p: &mut P, enrollment: &str, mode: VerifyMode) -> Outcome {
    let id = match parsed("enrollment ID", EnrollmentId::parse, enrollment) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let request_id = match setup_cmd::request_id(None) {
        Ok(r) => r,
        Err(o) => return o,
    };
    let mut s = match session(ctx, true).await {
        Ok(c) => c,
        Err(o) => return o,
    };
    verify_flow(&mut s, p, ctx, id, request_id, mode).await
}

/// `enroll verify` on a session.
pub(crate) async fn verify_flow<S: Session, P: Prompter>(
    s: &mut S,
    p: &mut P,
    ctx: &Ctx,
    id: EnrollmentId,
    request_id: RequestId,
    mode: VerifyMode,
) -> Outcome {
    let next_remove = format!("heimdall enroll remove {id}");
    let request = Request::Enrollment(EnrollmentRequest::Verify {
        enrollment_id: id,
        request_id,
        mode,
        wait: WaitMode::default(),
    });
    if let Err(refused) = setup_cmd::attend_first(s, ctx).await {
        return Outcome::of(refused);
    }
    let env = s.request_with_wait(ctx, request.clone(), None).await;
    let preface = |recorded: Option<&serde_json::Value>| {
        let target = |k: &str| {
            recorded.and_then(|r| r.get(k)).and_then(|t| {
                serde_json::from_value::<heimdall_contract::enrollment::ApprovedTarget>(t.clone())
                    .ok()
            })
        };
        match (target("approved"), target("proposed")) {
            (Some(a), Some(n)) => format!(
                "{}Approving re-verifies the enrollment against the new key; the approved target is replaced only if that verification passes.\n",
                render::key_diff(&a, &n)
            ),
            _ => {
                "The recorded target change could not be read; review the recorded request below.\n"
                    .to_owned()
            }
        }
    };
    let env = match decided(s, p, ctx, &request, env, &preface, None).await {
        Ok(env) => env,
        Err(stopped) => return Outcome::of(stopped),
    };
    let form = (mode == VerifyMode::Absence).then_some(EnrollmentForm::System);
    let outcome = settle(
        s,
        env,
        drive::DriveMode {
            form,
            json: ctx.json,
            ..drive::DriveMode::default()
        },
    )
    .await;
    with_late_write_next(outcome, &next_remove)
}

/// ⟨ADR-0008 §17.29 item 2⟩ A `late_write_present` result (the uncertain append landed)
/// names its next step in `data.next_command`: `heimdall enroll remove <enrollment>`,
/// the removal of exactly that line by marker. Every other outcome is unchanged.
fn with_late_write_next(mut outcome: Outcome, next: &str) -> Outcome {
    let present = outcome
        .env
        .data
        .pointer("/error/reason")
        .and_then(serde_json::Value::as_str)
        == Some(reason::LATE_WRITE_PRESENT);
    if present && let serde_json::Value::Object(map) = &mut outcome.env.data {
        map.insert(
            "next_command".to_owned(),
            serde_json::Value::String(next.to_owned()),
        );
    }
    outcome
}

// --- enroll remove -------------------------------------------------------------------

/// The listed record of `id` (`inspect enrollments`), if any.
async fn listed<S: Session>(
    s: &mut S,
    id: &EnrollmentId,
) -> Result<Option<serde_json::Value>, Outcome> {
    // ⟨rev7⟩ By a point lookup of exactly that record (ADR-0013 §6.3).
    let found = crate::client::lookup(s, InspectSubject::Enrollments, &[id.to_string()], &[])
        .await
        .map_err(|e| Outcome::of(*e))?;
    Ok(found.item("enrollment_id", id.as_str()).cloned())
}

fn system_removal_text(what: &str, verify: &str) -> String {
    format!(
        "Remove {what} (system form). Heimdall changes nothing on the destination: you delete the \
         TrustedUserCAKeys line and the principals-file line yourself (they are shown next). It is \
         recorded removed only after `heimdall enroll verify {verify} --absence` passes.\n\
         Begin the manual removal?\n"
    )
}

async fn remove<P: Prompter>(ctx: &Ctx, p: &mut P, enrollment: &str) -> Outcome {
    let id = match parsed("enrollment ID", EnrollmentId::parse, enrollment) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let request_id = match setup_cmd::request_id(None) {
        Ok(r) => r,
        Err(o) => return o,
    };
    let mut s = match session(ctx, true).await {
        Ok(c) => c,
        Err(o) => return o,
    };
    let record = match listed(&mut s, &id).await {
        Ok(r) => r,
        Err(o) => return o,
    };
    let form = record
        .as_ref()
        .and_then(|r| r.get("form"))
        .and_then(|f| serde_json::from_value::<EnrollmentForm>(f.clone()).ok());
    let approved = record
        .as_ref()
        .and_then(|r| r.get("approved_target"))
        .and_then(|t| serde_json::from_value::<TargetSummary>(t.clone()).ok());
    remove_flow(
        &mut s,
        p,
        ctx,
        RemovalTarget::Enrollment {
            enrollment_id: id.clone(),
        },
        request_id,
        form,
        approved.as_ref(),
        &format!("enrollment {id}"),
    )
    .await
}

/// `enroll remove` on a session, for a target of `form` (when known).
// The removal's facts are the request's fields plus what the listing showed; a struct
// would only rename them.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn remove_flow<S: Session, P: Prompter>(
    s: &mut S,
    p: &mut P,
    ctx: &Ctx,
    target: RemovalTarget,
    request_id: RequestId,
    form: Option<EnrollmentForm>,
    approved: Option<&TargetSummary>,
    what: &str,
) -> Outcome {
    let request = Request::Enrollment(EnrollmentRequest::Remove {
        target: target.clone(),
        request_id,
        interaction: ctx.interaction(),
        wait: WaitMode::default(),
    });
    if form == Some(EnrollmentForm::System) {
        // D5 §6.9: no decision; the request itself is the owner's typed confirmation.
        let verify = match &target {
            RemovalTarget::Enrollment { enrollment_id } => enrollment_id.to_string(),
            _ => "<enrollment>".to_owned(),
        };
        if let Err(o) = typed_confirmation(p, ctx, &system_removal_text(what, &verify)).await {
            return o;
        }
    }
    if let Err(refused) = setup_cmd::attend_first(s, ctx).await {
        return Outcome::of(refused);
    }
    let env = s.request_with_wait(ctx, request.clone(), None).await;
    let preface = |recorded: Option<&serde_json::Value>| {
        let mut t = format!("You are deciding the removal of {what}.\n");
        let Some(r) = recorded else {
            return t;
        };
        if let Some(inv) = r.get("invocation").and_then(|v| v.as_array()) {
            let args: Vec<&str> = inv.iter().filter_map(|a| a.as_str()).collect();
            t.push_str(&format!("Every remote step runs: ssh {}\n", args.join(" ")));
        }
        if let Some(g) = r.get("affected_grants").and_then(|v| v.as_array()) {
            t.push_str(&format!(
                "Live grants under this CA for the pair, degraded on approval: {}\n",
                if g.is_empty() {
                    "none".to_owned()
                } else {
                    g.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ));
        }
        if let Some(until) = r.get("pair_residual_until").and_then(|v| v.as_str()) {
            t.push_str(&format!(
                "Certificates already issued stay valid until {until} (the pair residual).\n"
            ));
        }
        if let Some(fresh) = r
            .get("fresh_target")
            .filter(|v| !v.is_null())
            .and_then(|v| {
                serde_json::from_value::<heimdall_contract::enrollment::ApprovedTarget>(v.clone())
                    .ok()
            })
        {
            t.push_str("The enrollment is held for a host-key change: the removal runs against the freshly evaluated target.\n");
            t.push_str(&render::summary_diff(approved, &fresh));
        }
        t
    };
    let env = match decided(s, p, ctx, &request, env, &preface, None).await {
        Ok(env) => env,
        Err(stopped) => return Outcome::of(stopped),
    };
    settle(
        s,
        env,
        drive::DriveMode {
            form,
            json: ctx.json,
            ..drive::DriveMode::default()
        },
    )
    .await
}

/// The bundle at `file`, refused when unreadable, oversized or not a recovery bundle.
fn read_bundle(file: &Path) -> Result<RecoveryBundle, Outcome> {
    let shown = std::env::var_os("HOME")
        .map(|h| heimdall_localenv::paths::display_path(Path::new(&h), file))
        .unwrap_or_else(|| file.display().to_string());
    let bad =
        |why: &str| setup_cmd::usage(&format!("cannot use the recovery bundle {shown}: {why}"));
    let meta = std::fs::metadata(file).map_err(|e| bad(&format!("{:?}", e.kind())))?;
    if !meta.is_file() || meta.len() > BUNDLE_MAX {
        return Err(bad("not a regular file of at most 8 MiB"));
    }
    // ⟨M05; review M05-W4-R02⟩ The checked path is opened without waiting and its handle checked
    // again (a FIFO swapped in after the check refuses at once); the read stays bounded.
    let mut bytes = Vec::new();
    {
        use std::io::Read as _;
        crate::input_file::open_regular(file)
            .and_then(|f| f.take(BUNDLE_MAX + 1).read_to_end(&mut bytes))
            .map_err(|e| bad(&format!("{:?}", e.kind())))?;
    }
    if bytes.len() as u64 > BUNDLE_MAX {
        return Err(bad("not a regular file of at most 8 MiB"));
    }
    let bundle: RecoveryBundle =
        serde_json::from_slice(&bytes).map_err(|_| bad("not a recovery bundle"))?;
    if bundle.schema != RECOVERY_BUNDLE_SCHEMA {
        return Err(bad("an unsupported bundle schema"));
    }
    Ok(bundle)
}

/// The removal descriptor of `marker` in `bundle` for `alias` (ADR-0008 D4 item 5): a
/// redacted bundle (or an entry without host and port) is refused `bundle_redacted`.
pub(crate) fn foreign_target(
    bundle: &RecoveryBundle,
    marker: &str,
    alias: &str,
) -> Result<ForeignRemovalTarget, Outcome> {
    let Some(e) = bundle.enrollments.iter().find(|e| e.marker == marker) else {
        return Err(Outcome::of(setup_cmd::failure(
            Code::NotFound,
            "the recovery bundle lists no enrollment with this marker",
            None,
        )));
    };
    let (Some(host), Some(port), false) = (e.hostname.clone(), e.port, bundle.redacted) else {
        return Err(Outcome::of(setup_cmd::failure(
            Code::CapabilityUnavailable,
            "the recovery bundle is redacted (no host name or port): a foreign removal needs an unredacted bundle; nothing was sent",
            Some(reason::BUNDLE_REDACTED),
        )));
    };
    Ok(ForeignRemovalTarget {
        local_alias: alias.to_owned(),
        bundle_destination_id: e.destination_id.clone(),
        bundle_hostname: host,
        bundle_port: port,
        account: e.account.clone(),
        marker: e.marker.clone(),
        ca_public_key: e.ca_public_key.clone(),
        line_sha256: e.line_sha256.clone(),
        registry: e.registry.clone(),
        form: e.form,
    })
}

async fn remove_foreign<P: Prompter>(
    ctx: &Ctx,
    p: &mut P,
    file: &Path,
    marker: &str,
    alias: &str,
) -> Outcome {
    // Local checks first: nothing reaches the runtime for a bundle that cannot serve.
    let bundle = match read_bundle(file) {
        Ok(b) => b,
        Err(o) => return o,
    };
    let target = match foreign_target(&bundle, marker, alias) {
        Ok(t) => t,
        Err(o) => return o,
    };
    let request_id = match setup_cmd::request_id(None) {
        Ok(r) => r,
        Err(o) => return o,
    };
    let form = target.form;
    let what = format!(
        "the foreign enrollment {} ({}@{}:{}) through {}",
        target.marker,
        target.account,
        target.bundle_hostname,
        target.bundle_port,
        target.local_alias
    );
    let mut s = match session(ctx, true).await {
        Ok(c) => c,
        Err(o) => return o,
    };
    remove_flow(
        &mut s,
        p,
        ctx,
        RemovalTarget::Foreign(target),
        request_id,
        Some(form),
        None,
        &what,
    )
    .await
}

// --- enroll reconcile ----------------------------------------------------------------

async fn reconcile(ctx: &Ctx, operation: &str, after_manual_recovery: bool) -> Outcome {
    let op = match parsed("operation ID", OperationId::parse, operation) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let mut s = match session(ctx, true).await {
        Ok(c) => c,
        Err(o) => return o,
    };
    reconcile_flow(&mut s, ctx, op, after_manual_recovery).await
}

/// `enroll reconcile` on a session: the runtime classifies; the loop runs what it asks
/// (a redispatch needs an attended session, which only an interactive terminal gives).
pub(crate) async fn reconcile_flow<S: Session>(
    s: &mut S,
    ctx: &Ctx,
    op: OperationId,
    after_manual_recovery: bool,
) -> Outcome {
    if let Err(refused) = setup_cmd::attend_first(s, ctx).await {
        return Outcome::of(refused);
    }
    if after_manual_recovery {
        show(
            ctx,
            "Manual-recovery reconcile: the registry is read and classified; nothing is redispatched.",
        );
    }
    let env = s
        .request_with_wait(
            ctx,
            Request::Enrollment(EnrollmentRequest::Reconcile {
                operation_id: op,
                interaction: ctx.interaction(),
                after_manual_recovery,
            }),
            None,
        )
        .await;
    settle(
        s,
        env,
        drive::DriveMode {
            after_manual_recovery,
            json: ctx.json,
            ..drive::DriveMode::default()
        },
    )
    .await
}

// --- enroll abandon ------------------------------------------------------------------

async fn abandon<P: Prompter>(ctx: &Ctx, p: &mut P, enrollment: &str) -> Outcome {
    let id = match parsed("enrollment ID", EnrollmentId::parse, enrollment) {
        Ok(v) => v,
        Err(o) => return o,
    };
    let text = format!(
        "Abandon enrollment {id}. Heimdall stops managing it; its trust may remain on the destination \
         (reported pending_until_line_removed, listed by uninstall and the recovery bundle).\nAbandon it?\n"
    );
    if let Err(o) = typed_confirmation(p, ctx, &text).await {
        return o;
    }
    let mut s = match session(ctx, true).await {
        Ok(c) => c,
        Err(o) => return o,
    };
    let env = s
        .request(Request::Enrollment(EnrollmentRequest::Abandon {
            enrollment_id: id,
        }))
        .await;
    settle(
        &mut s,
        env,
        drive::DriveMode {
            json: ctx.json,
            ..drive::DriveMode::default()
        },
    )
    .await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn bundle(redacted: bool, host: Option<&str>) -> RecoveryBundle {
        serde_json::from_value(serde_json::json!({
            "schema": RECOVERY_BUNDLE_SCHEMA,
            "created_at": "2026-11-01T00:00:00Z",
            "redacted": redacted,
            "cas": [],
            "enrollments": [{
                "marker": "heimdall:enr_00112233445566778899aabbccddeeff",
                "destination_id": "dst_lab",
                "alias": "lab",
                "hostname": host,
                "port": host.map(|_| 22),
                "account": "deploy",
                "registry": {"resolved_by": "remote_home"},
                "registry_path_display": "$HOME/.ssh/authorized_keys",
                "form": "account",
                "state": "verified",
                "ca_fingerprint": format!("SHA256:{}", "A".repeat(43)),
                "ca_public_key": "ssh-ed25519 AAAA",
                "line_sha256": "ab".repeat(32),
            }],
            "instructions": [],
        }))
        .unwrap()
    }

    #[test]
    fn a_redacted_bundle_is_refused_bundle_redacted() {
        let m = "heimdall:enr_00112233445566778899aabbccddeeff";
        for b in [
            bundle(true, None),
            bundle(false, None),
            bundle(true, Some("h.example.invalid")),
        ] {
            let o = foreign_target(&b, m, "lab").unwrap_err();
            assert_eq!(o.env.code, Code::CapabilityUnavailable);
            assert_eq!(o.env.data["error"]["reason"], reason::BUNDLE_REDACTED);
        }
        let Ok(t) = foreign_target(&bundle(false, Some("h.example.invalid")), m, "lab") else {
            panic!("an unredacted bundle gives a descriptor");
        };
        assert_eq!(t.bundle_hostname, "h.example.invalid");
        assert_eq!(t.local_alias, "lab");
        assert_eq!(
            foreign_target(&bundle(false, Some("h")), "heimdall:enr_other", "lab")
                .unwrap_err()
                .env
                .code,
            Code::NotFound
        );
    }

    /// A control session that records each request's kind and answers `inspect` with
    /// one pending `enroll_account` decision.
    struct Recorder {
        sent: Vec<String>,
    }

    const DEC: &str = "dec_00112233445566778899aabbccddeeff";

    #[test]
    fn enroll_then_projection_needs_two_confirmations() {
        enroll_then_projection(true);
    }

    #[test]
    fn enroll_then_projection_preserves_a_preference_changed_during_confirmation() {
        enroll_then_projection(false);
    }

    fn enroll_then_projection(decision_required: bool) {
        use heimdall_contract::catalog::CatalogRequest;
        use heimdall_contract::managed::PreferredMechanism;
        use std::cell::Cell;
        use std::collections::VecDeque;

        struct Script<'a> {
            answers: VecDeque<Answer>,
            prompts: Vec<String>,
            change_preference: Option<&'a Cell<PreferredMechanism>>,
        }
        impl Prompter for Script<'_> {
            async fn ask(&mut self, text: &str) -> Answer {
                self.prompts.push(text.to_owned());
                if self.prompts.len() == 2
                    && let Some(preference) = self.change_preference
                {
                    preference.set(PreferredMechanism::Existing);
                }
                self.answers.pop_front().expect("unexpected prompt")
            }
        }
        struct Fake<'a> {
            steps: VecDeque<(&'static str, Envelope<serde_json::Value>)>,
            sent: Vec<Request>,
            preference: &'a Cell<PreferredMechanism>,
        }
        impl Session for Fake<'_> {
            async fn request(&mut self, request: Request) -> Envelope<serde_json::Value> {
                let probe = request.clone();
                #[allow(clippy::needless_return)]
                let mut env: Envelope<serde_json::Value> = async {
                    if let Request::Catalog(CatalogRequest::SetPreference { mechanism, .. }) =
                        &request
                    {
                        self.preference.set(*mechanism);
                        self.sent.push(request);
                        return Envelope::ok(serde_json::Value::Null);
                    }
                    let (kind, result) = self.steps.pop_front().expect("unexpected request");
                    assert_eq!(request.kind(), kind);
                    let result = if kind == "setup.apply"
                        && self.preference.get() == PreferredMechanism::Existing
                    {
                        setup_cmd::failure(
                            Code::ConfigConflict,
                            "preview is stale; no files were written",
                            None,
                        )
                    } else {
                        result
                    };
                    self.sent.push(request);
                    result
                }
                .await;
                // ⟨rev7⟩ A point lookup reads the scripted listing as the runtime answers `select`.
                if env.code.is_success() {
                    env.data = crate::client::answered(&probe, env.data);
                }
                env
            }
            async fn attend(&mut self) -> Envelope<serde_json::Value> {
                Envelope::ok(serde_json::Value::Null)
            }
        }

        let enroll_digest = "ab".repeat(32);
        let setup_digest = "cd".repeat(32);
        let preview = serde_json::json!({
            "plan_digest": enroll_digest, "destination_id": "dst_lab", "alias": "lab",
            "account": "deploy", "form": "account", "line": "fixture public line",
            "line_sha256": "ab".repeat(32), "ca_fingerprint": format!("SHA256:{}", "A".repeat(43)),
            "registry": {"path_display": "fixture registry", "resolved_by": "remote_home"},
            "existing_access": {"identity_id": "idn_00112233445566778899aabbccddeeff", "mechanism": "native_agent",
                "endpoint": "/fixture.sock", "endpoint_source": "catalog_record",
                "invocation": ["IdentityAgent=/fixture.sock", "IdentitiesOnly=yes"]},
            "host_trust": [], "approved_target": {"hostname": "lab.invalid", "port": 22,
                "user": "deploy", "host_key": {"algorithm": "ssh-ed25519", "key": "fixture", "fingerprint": "fixture"}},
            "verification": {"positive_principal": "fixture", "negative": true, "max_validity_seconds": 60},
            "rollback": "compare_then_rename_by_marker", "disclosures": [],
        });
        let pending = output::error_value(
            heimdall_app::OpError::new(Code::ApprovalRequired, "confirm enrollment")
                .with_decision(DEC.to_owned())
                .into_envelope(),
        );
        const PROJECTION_DECISION: &str = "dec_ffeeddccbbaa99887766554433221100";
        let projection_pending = output::error_value(
            heimdall_app::OpError::new(Code::ApprovalRequired, "confirm projection")
                .with_decision(PROJECTION_DECISION.to_owned())
                .into_envelope(),
        );
        for second in [Answer::No, Answer::Yes] {
            let mut steps = VecDeque::from([
                ("enrollment.preview", Envelope::ok(preview.clone())),
                ("enrollment.apply", pending.clone()),
                (
                    "inspect",
                    Envelope::ok(serde_json::json!({"decisions": [{
                        "decision_id": DEC, "kind": "enroll_account", "request": {"plan_digest": enroll_digest},
                    }]})),
                ),
                ("decide", Envelope::ok(serde_json::Value::Null)),
                (
                    "enrollment.apply",
                    Envelope::ok(serde_json::json!({
                        "enrollment_id": "enr_00112233445566778899aabbccddeeff", "state": "verified", "next": "setup_apply",
                    })),
                ),
                (
                    "setup.preview",
                    Envelope::ok(serde_json::json!({
                        "plan_digest": setup_digest, "intent": {"kind": "apply"}, "mode": "automatic",
                        "aliases": [{"alias": "lab", "kind": "managed"}],
                        "files": [{"path_display": "managed SSH config", "diff": "+Host lab"}],
                        "consent": {"decision_required": decision_required},
                    })),
                ),
            ]);
            if decision_required {
                steps.extend([
                    ("setup.apply", projection_pending.clone()),
                    ("inspect", Envelope::ok(serde_json::json!({"decisions": [{
                        "decision_id": PROJECTION_DECISION, "kind": "apply_projection", "state": "pending",
                        "request": {"plan_digest": setup_digest, "diff_text": "+Host lab"},
                    }]}))),
                ]);
                if second == Answer::Yes {
                    steps.push_back(("decide", Envelope::ok(serde_json::Value::Null)));
                }
            }
            if second == Answer::Yes {
                steps.push_back(("setup.apply", Envelope::ok(serde_json::Value::Null)));
            }
            let preference = Cell::new(PreferredMechanism::ManagedCertificate);
            let mut s = Fake {
                steps,
                sent: Vec::new(),
                preference: &preference,
            };
            let mut p = Script {
                answers: [Answer::Yes, second].into(),
                prompts: Vec::new(),
                change_preference: (!decision_required).then_some(&preference),
            };
            let destination = DestinationId::parse("dst_lab").unwrap();
            let account = AccountName::parse("deploy").unwrap();
            let out = block_on(enroll_flow(
                &mut s,
                &mut p,
                &interactive(false),
                EnrollmentSpec {
                    destination,
                    account: Some(account),
                    form: EnrollmentForm::Account,
                    registry_path: None,
                    ca_fingerprint: None,
                },
            ));
            assert_eq!(out.env.data["state"], "verified");
            assert!(s.steps.is_empty());
            assert_eq!(p.prompts.len(), 2);
            assert!(p.prompts[0].contains("fixture public line"));
            assert!(p.prompts[1].contains("+Host lab"));
            if decision_required {
                assert!(p.prompts[1].contains(PROJECTION_DECISION));
            } else {
                assert!(p.prompts[1].contains("Apply this SSH setup plan?"));
                assert_eq!(preference.get(), PreferredMechanism::Existing);
                if second == Answer::Yes {
                    assert!(
                        out.human
                            .contains("preview is stale; no files were written")
                    );
                }
            }
            assert!(
                !s.sent.iter().any(|request| matches!(
                    request,
                    Request::Catalog(CatalogRequest::SetPreference { .. })
                )),
                "guided projection sent SetPreference"
            );
            let applies: Vec<_> = s
                .sent
                .iter()
                .filter_map(|request| match request {
                    Request::Setup(SetupRequest::Apply { plan_digest, .. }) => {
                        Some(plan_digest.as_str())
                    }
                    _ => None,
                })
                .collect();
            let expected_applies =
                usize::from(decision_required) + usize::from(second == Answer::Yes);
            assert_eq!(applies, vec![setup_digest.as_str(); expected_applies]);
            if second == Answer::No {
                assert!(out.human.contains("heimdall setup apply"));
            }
        }

        let preference = Cell::new(PreferredMechanism::ManagedCertificate);
        let mut s = Fake {
            steps: VecDeque::new(),
            sent: Vec::new(),
            preference: &preference,
        };
        let mut p = Script {
            answers: VecDeque::new(),
            prompts: Vec::new(),
            change_preference: None,
        };
        let text = block_on(offer_projection(
            &mut s,
            &mut p,
            &Ctx {
                non_interactive: true,
                ..interactive(false)
            },
            "lab",
            &AccountName::parse("deploy").unwrap(),
        ));
        assert!(text.contains("heimdall setup apply"));
        assert!(s.sent.is_empty() && p.prompts.is_empty());
    }

    impl Session for Recorder {
        async fn request(&mut self, request: Request) -> Envelope<serde_json::Value> {
            let probe = request.clone();
            #[allow(clippy::needless_return)]
            let mut env: Envelope<serde_json::Value> = async {
                self.sent.push(request.kind().to_owned());
                match request {
                    Request::Inspect { .. } => Envelope::ok(serde_json::json!({"decisions": [{
                        "decision_id": DEC, "kind": "enroll_account", "state": "pending",
                        "expires_at": "2026-11-03T00:15:00Z",
                        "request": {"plan_digest": "ab".repeat(32)},
                    }]})),
                    _ => Envelope::ok(serde_json::json!({})),
                }
            }
            .await;
            // ⟨rev7⟩ A point lookup reads the scripted listing as the runtime answers `select`.
            if env.code.is_success() {
                env.data = crate::client::answered(&probe, env.data);
            }
            env
        }
        async fn attend(&mut self) -> Envelope<serde_json::Value> {
            self.sent.push("attend".to_owned());
            Envelope::ok(serde_json::json!({"attended": true}))
        }
    }

    /// The terminal prompt with a reader that never answers and a short bound (the
    /// 120 s `PROMPT_TIMEOUT`, shortened; `prompt::ask_within`).
    struct NeverAnswers {
        release: Vec<std::sync::mpsc::Sender<()>>,
    }

    impl Prompter for NeverAnswers {
        async fn ask(&mut self, text: &str) -> Answer {
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            self.release.push(tx);
            let read = move || {
                let _ = rx.recv();
                Err(std::io::Error::other("released"))
            };
            crate::prompt::ask_within(text, read, std::time::Duration::from_millis(50)).await
        }
    }

    /// m03-plan U12 (ADR-0006 §3.1 N04): the typed `yes` of an enrollment decision that
    /// gets no answer within the prompt's bound is a refusal: nothing more is sent (no
    /// `decide`, the request is not repeated), and the outcome is `not_confirmed` (exit
    /// 3, `INTERACTION_REQUIRED`, the decision reference, "no answer in time").
    #[test]
    fn typed_yes_timeout_sends_nothing_and_exits_3() {
        let ctx = Ctx {
            json: true,
            non_interactive: false,
            home: None,
            stdin_tty: true,
            request_epoch: None,
        };
        let pending = output::error_value(
            heimdall_app::OpError::new(Code::ApprovalRequired, "owner approval required")
                .with_decision(DEC.to_owned())
                .into_envelope(),
        );
        let request = Request::Enrollment(EnrollmentRequest::Abandon {
            enrollment_id: EnrollmentId::parse("enr_00112233445566778899aabbccddeeff").unwrap(),
        });
        let mut s = Recorder { sent: Vec::new() };
        let mut p = NeverAnswers {
            release: Vec::new(),
        };
        let digest = "ab".repeat(32);
        let out = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(decided(
                &mut s,
                &mut p,
                &ctx,
                &request,
                pending,
                &|_| "the enrollment".to_owned(),
                Some(&digest),
            ));
        assert_eq!(p.release.len(), 1, "the owner was asked once");
        drop(p);
        let Err(env) = out else {
            panic!("a timed-out prompt never confirms");
        };
        assert!(
            s.sent.iter().all(|k| k == "inspect"),
            "nothing but the decision listing was sent: {:?}",
            s.sent
        );
        let out = Outcome::of(env);
        assert_eq!(out.exit, ExitCode::InteractionRequired);
        assert_eq!(out.exit as i32, 3);
        assert_eq!(out.env.code, Code::InteractionRequired);
        let message = out.env.data["error"]["message"].as_str().unwrap_or("");
        assert!(
            message.contains("not confirmed (no answer in time)"),
            "{:?}",
            out.env
        );
        assert_eq!(
            out.env
                .next
                .as_ref()
                .and_then(|n| n.decision_ref.as_deref()),
            Some(DEC)
        );
    }

    // --- ⟨§17.27 items 3 and 4⟩ the consent text and the runtime's lock text ----------

    const LOCK_TEXT: &str = "Approved work is designed to keep working while your screen or password manager is locked, until its end time: at most 2h after approval, under your saved policy \"pol-d3\". On this computer that has not been verified yet.";

    /// A control session answering `inspect decisions` with one pending decision of
    /// `kind` whose recorded request is `request`, and `inspect capabilities` with
    /// `capabilities`; it records every request's kind (`inspect:<subject>`).
    struct Consent {
        sent: Vec<String>,
        kind: &'static str,
        request: serde_json::Value,
        capabilities: Envelope<serde_json::Value>,
    }

    impl Session for Consent {
        async fn request(&mut self, request: Request) -> Envelope<serde_json::Value> {
            let probe = request.clone();
            #[allow(clippy::needless_return)]
            let mut env: Envelope<serde_json::Value> = async {
                match request {
                    Request::Inspect(i) => {
                        let subject = serde_json::to_value(i.subject).unwrap();
                        self.sent
                            .push(format!("inspect:{}", subject.as_str().unwrap_or("?")));
                        match i.subject {
                            InspectSubject::Capabilities => self.capabilities.clone(),
                            _ => Envelope::ok(serde_json::json!({"decisions": [{
                                "decision_id": DEC, "kind": self.kind, "state": "pending",
                                "expires_at": "2026-11-03T00:15:00Z", "expired": false,
                                "request": self.request.clone(),
                            }]})),
                        }
                    }
                    other => {
                        self.sent.push(other.kind().to_owned());
                        Envelope::ok(serde_json::json!({}))
                    }
                }
            }
            .await;
            // ⟨rev7⟩ A point lookup reads the scripted listing as the runtime answers `select`.
            if env.code.is_success() {
                env.data = crate::client::answered(&probe, env.data);
            }
            env
        }
        async fn attend(&mut self) -> Envelope<serde_json::Value> {
            self.sent.push("attend".to_owned());
            Envelope::ok(serde_json::json!({"attended": true}))
        }
    }

    /// A prompter that records each prompt's text and answers `answer`.
    struct Records {
        asked: Vec<String>,
        answer: Answer,
    }

    impl Prompter for Records {
        async fn ask(&mut self, text: &str) -> Answer {
            self.asked.push(text.to_owned());
            self.answer
        }
    }

    fn interactive(json: bool) -> Ctx {
        Ctx {
            json,
            non_interactive: false,
            home: None,
            stdin_tty: true,
            request_epoch: None,
        }
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    /// The recorded request of an `EnrollAccount` decision (`decision_view`'s shape:
    /// the kind's fields, its plan summary's disclosures).
    fn enroll_account_request() -> serde_json::Value {
        serde_json::json!({
            "kind": "enroll_account",
            "operation": "op_00112233445566778899aabbccddeeff",
            "plan_digest": "ab".repeat(32),
            "summary": {
                "destination_id": "dst_lab", "alias": "lab", "account": "deploy",
                "form": "account",
                "registry": {"path_display": "$HOME/.ssh/authorized_keys", "resolved_by": "remote_home"},
                "line_sha256": "cd".repeat(32),
                "ca_fingerprint": format!("SHA256:{}", "A".repeat(43)),
                "approved_target": {"hostname": "127.0.0.1", "port": 22, "user": "deploy",
                    "proxy": "none", "host_key": {"algorithm": "ssh-ed25519", "key": "AAAA",
                    "fingerprint": "SHA256:k"}},
                "invocation": ["-o", "IdentityAgent=/a"],
                "host_trust": ["-o", "UserKnownHostsFile=/k"],
                "bootstrap": true,
                "disclosures": ["ca_trust_blast_radius", "lock_continuity_once", "a_future_kind"],
            },
        })
    }

    fn capabilities_with(text: &str) -> Envelope<serde_json::Value> {
        Envelope::ok(serde_json::json!({"lock": {"behavior": "continue", "disclosure": text}}))
    }

    /// m03-plan U12 ⟨§17.27 item 4; W5-R05/S03; api R2⟩ The shared helper reads
    /// `inspect capabilities` `lock.disclosure`, sanitized with the ordinary renderers'
    /// sanitizer; a refusal, an absent `lock`, a non-string or an empty text is `None`.
    #[test]
    fn lock_disclosure_text_reads_the_runtimes_capabilities() {
        use crate::m03_cmd::lock_disclosure_text;
        assert_eq!(
            lock_disclosure_text(&capabilities_with(LOCK_TEXT)).as_deref(),
            Some(LOCK_TEXT)
        );
        assert_eq!(
            lock_disclosure_text(&capabilities_with("keeps \u{1b}[2J\u{1b}[Hworking\u{7}"))
                .as_deref(),
            Some("keeps working")
        );
        let refused = output::error_value(
            heimdall_app::OpError::new(Code::InternalError, "store").into_envelope(),
        );
        for env in [
            refused,
            Envelope::ok(serde_json::json!({"mechanisms": []})),
            Envelope::ok(serde_json::json!({"lock": {"behavior": "continue"}})),
            Envelope::ok(serde_json::json!({"lock": {"disclosure": 3}})),
            capabilities_with(" \u{1b}[2J "),
        ] {
            assert_eq!(lock_disclosure_text(&env), None, "{:?}", env.data);
        }
    }

    /// m03-plan U12 ⟨§17.27 item 4; W5-R05/S03⟩ On the enrollment path, an
    /// `EnrollAccount` decision carrying `lock_continuity_once` whose conditional lock
    /// text cannot be read (`inspect capabilities` refused, or without `lock`) is never
    /// approved: the owner is not asked, no `decide` is sent (so the once-only
    /// acknowledgement is not recorded), and the outcome is exit 3 with the decision
    /// reference. With the text, the prompt shows it verbatim (never the general
    /// sentence) and only then is `decide` sent.
    #[test]
    fn enrollment_approval_refused_without_the_runtimes_lock_text() {
        let pending = || {
            output::error_value(
                heimdall_app::OpError::new(Code::ApprovalRequired, "owner approval required")
                    .with_decision(DEC.to_owned())
                    .into_envelope(),
            )
        };
        let request = Request::Enrollment(EnrollmentRequest::Abandon {
            enrollment_id: EnrollmentId::parse("enr_00112233445566778899aabbccddeeff").unwrap(),
        });
        let refused = output::error_value(
            heimdall_app::OpError::new(Code::InternalError, "store").into_envelope(),
        );
        for (json, caps) in [
            (true, refused.clone()),
            (false, refused),
            (true, Envelope::ok(serde_json::json!({"mechanisms": []}))),
        ] {
            let mut s = Consent {
                sent: Vec::new(),
                kind: "enroll_account",
                request: enroll_account_request(),
                capabilities: caps,
            };
            let mut p = Records {
                asked: Vec::new(),
                answer: Answer::Yes,
            };
            let digest = "ab".repeat(32);
            let out = block_on(decided(
                &mut s,
                &mut p,
                &interactive(json),
                &request,
                pending(),
                &|_| "the enrollment".to_owned(),
                Some(&digest),
            ));
            let Err(env) = out else {
                panic!("approved without the lock text");
            };
            assert!(p.asked.is_empty(), "never asked: {:?}", p.asked);
            assert!(
                !s.sent.iter().any(|k| k == "decide"),
                "nothing was decided: {:?}",
                s.sent
            );
            assert!(
                s.sent.iter().any(|k| k == "inspect:capabilities"),
                "{:?}",
                s.sent
            );
            let out = Outcome::of(env);
            assert_eq!(out.exit as i32, 3);
            assert_eq!(out.env.code, Code::InteractionRequired);
            assert!(
                out.env.data["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("lock disclosure could not be read"),
                "{:?}",
                out.env
            );
            assert_eq!(
                out.env
                    .next
                    .as_ref()
                    .and_then(|n| n.decision_ref.as_deref()),
                Some(DEC)
            );
        }

        // With the runtime's text: shown, in words, before the prompt; then `decide`.
        let mut s = Consent {
            sent: Vec::new(),
            kind: "enroll_account",
            request: enroll_account_request(),
            capabilities: capabilities_with(LOCK_TEXT),
        };
        let mut p = Records {
            asked: Vec::new(),
            answer: Answer::Yes,
        };
        let digest = "ab".repeat(32);
        let out = block_on(decided(
            &mut s,
            &mut p,
            &interactive(true),
            &request,
            pending(),
            &|_| "the enrollment".to_owned(),
            Some(&digest),
        ));
        assert!(out.is_ok(), "{out:?}");
        assert_eq!(p.asked.len(), 1);
        let shown = &p.asked[0];
        assert!(
            shown.contains(&format!("* lock_continuity_once: {LOCK_TEXT}")),
            "{shown}"
        );
        assert!(
            shown.contains(&format!(
                "* ca_trust_blast_radius: {}",
                disclosure_text(
                    heimdall_contract::enrollment::DisclosureKind::CaTrustBlastRadius,
                    "lab",
                    None
                )
            )),
            "{shown}"
        );
        assert!(
            shown.contains(&format!(
                "* a_future_kind: {}",
                heimdall_issuer::ceremony::UNKNOWN_DISCLOSURE
            )),
            "{shown}"
        );
        assert!(
            !shown.contains("Managed signing continues while your desktop is locked"),
            "never the general sentence: {shown}"
        );
        assert!(
            shown.find(LOCK_TEXT) < shown.find("Approve exactly this request?"),
            "{shown}"
        );
        assert!(s.sent.iter().any(|k| k == "decide"), "{:?}", s.sent);
    }

    /// m03-plan U12 ⟨§17.27 items 3 and 4; W5-S02⟩ Generic decision completion
    /// (`heimdall decision approve`) of an enrollment decision shows its human form and
    /// every disclosure in words before the prompt, in `--json` mode too, and refuses to
    /// approve (exit 3, nothing sent) when the lock text cannot be read; denying it needs
    /// no lock text.
    #[test]
    fn generic_decision_completion_shows_disclosures_and_needs_the_lock_text() {
        use heimdall_contract::request::Verdict;
        let run = |caps: Envelope<serde_json::Value>, verdict: Verdict| {
            let mut s = Consent {
                sent: Vec::new(),
                kind: "enroll_account",
                request: enroll_account_request(),
                capabilities: caps,
            };
            let mut p = Records {
                asked: Vec::new(),
                answer: Answer::Yes,
            };
            let done = block_on(crate::cli::decide_flow(
                &mut s,
                &mut p,
                &interactive(true),
                DEC,
                verdict,
            ));
            (done, s.sent, p.asked)
        };
        let (done, sent, asked) = run(capabilities_with(LOCK_TEXT), Verdict::Approve);
        assert_eq!(done.env.code, Code::Ok, "{:?}", done.env);
        assert_eq!(asked.len(), 1);
        let shown = &asked[0];
        for needle in [
            "Enrollment of lab (dst_lab), account deploy, form account",
            "every remote step runs: ssh -o IdentityAgent=/a -T lab",
            "bootstrap: if the registry's directory is absent",
            &format!("* lock_continuity_once: {LOCK_TEXT}"),
            "* ca_trust_blast_radius: ",
        ] {
            assert!(shown.contains(needle), "{needle}: {shown}");
        }
        assert!(sent.iter().any(|k| k == "decide"), "{sent:?}");

        let refused = output::error_value(
            heimdall_app::OpError::new(Code::InternalError, "store").into_envelope(),
        );
        let (done, sent, asked) = run(refused.clone(), Verdict::Approve);
        assert!(asked.is_empty(), "{asked:?}");
        assert!(!sent.iter().any(|k| k == "decide"), "{sent:?}");
        assert_eq!(done.exit as i32, 3, "{:?}", done.env);
        assert_eq!(done.env.code, Code::InteractionRequired);

        let (done, sent, asked) = run(refused, Verdict::Deny);
        assert_eq!(asked.len(), 1, "a denial is still asked");
        assert!(
            asked[0].contains(render::LOCK_TEXT_UNAVAILABLE),
            "{}",
            asked[0]
        );
        assert!(sent.iter().any(|k| k == "decide"), "{sent:?}");
        assert_eq!(done.env.code, Code::Ok);
    }

    #[test]
    fn the_switches_fail_closed() {
        const {
            assert!(REFUSE_UNHELD_INTERACTIVE_IDENTITY);
            assert!(!heimdall_enroll::remote::INTERACTIVE_FOREGROUND_HANDOFF);
        }
    }
}
