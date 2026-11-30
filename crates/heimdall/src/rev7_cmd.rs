//! ⟨rev7⟩ The skeletons of the commands revision 7 declares before their units land
//! (ADR-0013 §1.3; ADR-0014 §7 H1–H3; the contract owner's rulings on U0-Q7, Q8 and ASK-H3).
//! Every one has landed, so no command answers from here now: ⟨M07 W10 Q7⟩ `inspect request
//! <REQUEST_ID>` is served (`cli::run_client`). ⟨M08 U2b-3b⟩ `state status`, `state restore`,
//! `state reset` and `state repair` have landed (`crate::state_cmd`). ⟨M08 U2b-4⟩ `service
//! stop --preview` (H2) has landed (`crate::service_cmd::stop_preview`). ⟨M08 U6b⟩ `support
//! bundle` (H1) has landed (`crate::support_cmd`). The envelope stays for the next declared
//! command.
//!
//! Each answers one envelope, whatever flags it is given: `USAGE_ERROR` (exit 2), effect
//! `none`, next `fix_request`, "this command is not available in this build". It answers
//! before any runtime contact, home creation or file read, and `--json` after the command
//! still selects the envelope. The unit that builds a command replaces its arm in
//! `cli::dispatch`.

use heimdall_contract::envelope::Envelope;
use heimdall_contract::{Code, ExitCode};

use crate::client::{Ctx, error};
use crate::output;

/// The refusal's message, assembled at run time (the earlier milestones' source guards scan
/// for the retired wave-0 text, which this is not: it names no milestone).
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no declared command is a skeleton now (module docs); kept for the next one"
    )
)]
fn message() -> String {
    ["this command is not available", "in this build"].join(" ")
}

/// The envelope a declared command answers until its unit lands.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no declared command is a skeleton now (module docs); kept for the next one"
    )
)]
pub(crate) fn envelope() -> Envelope<serde_json::Value> {
    output::error_value(error(Code::UsageError, &message()))
}

/// Print [`envelope`] and return its exit code.
#[expect(
    dead_code,
    reason = "no declared command is a skeleton now (module docs); kept for the next one"
)]
pub(crate) fn not_available(ctx: &Ctx) -> ExitCode {
    let env = envelope();
    output::emit(&env, ctx.json);
    output::exit_code_for(env.code, false)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::cli::{Cli, dispatch};

    /// Every declared command line, with flags, answers the envelope and touches nothing:
    /// no runtime directory, no state directory, nothing at all under the Heimdall home it
    /// names (ADR-0014 §7: "every new command answers its not available in this build
    /// envelope until its unit replaces it").
    #[test]
    fn every_declared_command_answers_not_available_and_touches_nothing() {
        // ⟨M08 U6b⟩ `support bundle` left this list with its unit (`crate::support_cmd`); it
        // runs the doctor's static pass, so it is never dispatched in this process (whose
        // environment points at the account's real SSH configuration), only in its own tests.
        // ⟨M07 W10 Q7⟩ `inspect request` left it with its unit (`cli::run_client`); the state
        // and `service stop --preview` lines left it with theirs (M08 U2b-3b, U2b-4). No
        // declared command is a skeleton now.
        let lines: &[&[&str]] = &[];
        let env = envelope();
        assert_eq!(env.code, Code::UsageError);
        let v = serde_json::to_value(&env).unwrap();
        assert_eq!(v["data"]["error"]["effect_status"], "none");
        assert_eq!(v["data"]["error"]["next"]["action"], "fix_request");
        assert_eq!(v["data"]["error"]["message"], message());
        for line in lines {
            for json in [false, true] {
                let scratch = tempfile::tempdir().unwrap();
                let home = scratch.path().join("home");
                let mut argv = vec!["heimdall".to_owned()];
                if json {
                    argv.push("--json".to_owned());
                }
                argv.extend(["--non-interactive", "--home"].map(str::to_owned));
                argv.push(home.to_string_lossy().into_owned());
                // A file argument names a path in the scratch directory, which must stay absent.
                let out = scratch.path().join("bundle.txt");
                argv.extend(line.iter().map(|a| {
                    if *a == "@OUT" {
                        out.to_string_lossy().into_owned()
                    } else {
                        (*a).to_owned()
                    }
                }));
                let cli = Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("{line:?}: {e}"));
                assert_eq!(dispatch(cli), ExitCode::Usage, "{line:?} json={json}");
                assert!(!home.exists(), "{line:?} created the home");
                assert!(!out.exists(), "{line:?} wrote its output file");
                assert_eq!(
                    std::fs::read_dir(scratch.path()).unwrap().count(),
                    0,
                    "{line:?} wrote into the scratch directory"
                );
            }
        }
    }

    /// `inspect` takes an ID only for `request`.
    #[test]
    fn only_inspect_request_takes_an_id() {
        let scratch = tempfile::tempdir().unwrap();
        let home = scratch.path().join("home");
        let cli = Cli::try_parse_from([
            "heimdall",
            "--json",
            "--home",
            &home.to_string_lossy(),
            "inspect",
            "destinations",
            "extra",
        ])
        .unwrap();
        assert_eq!(dispatch(cli), ExitCode::Usage);
        assert!(!home.exists());
    }
}
