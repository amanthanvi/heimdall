//! ⟨M08 RT1, test 5; ADR-0012 §4 item 2, note of 2026-11-29⟩ **Revoking one job's grant
//! leaves another job's grant signing**, with real binaries on one host and plain `ssh` (no
//! Iroh build, no route helper). Observation lines: `m06 observation: rt1 <step>: <result>`.
//!
//! Before RT1, any write that moved the runner's authority generation made the controller's
//! next pass re-issue every live grant on that runner, and the runner's prepare dropped every
//! binding attached to each: after job 2's revoke, a pass re-issued job 1's grant and emptied
//! its binding endpoint, while the grant stayed `active`. Whether the revoke's own delivery
//! pass has done so by the time `revoke-job-2` reads the endpoint depends on timing; the
//! forced pass does not (it waits for any pass in flight, then runs a whole one), so with
//! the fix reverted the journey fails at `forced-pass`.
//!
//! Driven here, one observation line each:
//!
//! * `two-jobs`: two forwarded `ensure`s, two grants the controller issued on the runner, each
//!   binding's endpoint listing its certificate; job 1 logs in at the fixture destination;
//! * `revoke-job-2`: the controller's owner revokes job 2's grant (`access revoke`): its
//!   endpoint lists nothing, and job 1's still lists its certificate;
//! * `forced-pass`: a third forwarded `ensure` forces another controller pass (a replayed one
//!   answers from its record and runs none): job 1's endpoint still lists the same
//!   certificate, and job 1 logs in through plain `ssh` with it.
//!
//! The world and its isolation are `exit_m06.rs`'s (`world::journey`).

use std::time::{Duration, Instant};

use super::m06::{blocked, forwarded_ensure, logs, observe};
use super::world::{HOUR, Journey, journey as start, listed_identities, onward_login};

const CASE: &str = "rt1";

/// A forwarded `ensure` for `work`, issued: its grant ID and its binding's endpoint.
fn issued_job(j: &Journey, work: &str, request: &str) -> (String, String) {
    let (answer, _) = forwarded_ensure(j, work, request, "1h");
    assert_eq!(answer["code"], "OK", "{work}: {answer}\n{}", logs(j));
    let grant = answer["data"]["grant_id"].as_str().unwrap().to_owned();
    let endpoint = answer["data"]["consumer"]["signing_endpoint"]
        .as_str()
        .unwrap()
        .to_owned();
    (grant, endpoint)
}

pub(crate) fn journey() {
    let Some(j) = start(|_| Vec::new(), 4 * HOUR) else {
        blocked(CASE, "no fixture sshd on this host");
        return;
    };
    let account = j.account.clone();

    // two-jobs.
    let (_, one) = issued_job(&j, "job-rt1-1", "rt1-fwd-1");
    let listed = listed_identities(&one);
    assert_eq!(listed.len(), 1, "{listed:?}");
    let dir = j.scratch.subdir("rt1-onward").unwrap();
    let (ok, out) = onward_login(&dir, &j.destination, &account, &one, &listed[0]);
    assert!(ok, "job 1's first login: {out}\n{}", logs(&j));
    let (two_grant, two) = issued_job(&j, "job-rt1-2", "rt1-fwd-2");
    assert_eq!(listed_identities(&two).len(), 1);
    assert_eq!(listed_identities(&one), listed, "job 2's issuance");
    observe(
        CASE,
        "two-jobs",
        "grants=2 issued_by=controller job1_listed=1 job2_listed=1 job1_login=ok",
    );

    // revoke-job-2: `access revoke` delivers it in a pass of its own.
    let revoked = j.controller.json(&["access", "revoke", &two_grant]);
    assert_eq!(revoked["code"], "OK", "{revoked}\n{}", logs(&j));
    let started = Instant::now();
    while !listed_identities(&two).is_empty() {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "job 2's endpoint still lists its certificate after the revoke\n{}",
            logs(&j)
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    assert_eq!(
        listed_identities(&one),
        listed,
        "job 1's endpoint after job 2's revoke\n{}",
        logs(&j)
    );
    observe(
        CASE,
        "revoke-job-2",
        "command=access_revoke job2_listed=0 job1_listed=same_certificate",
    );

    // forced-pass: a new forwarded ensure runs a pass over every grant of the runner.
    let _ = issued_job(&j, "job-rt1-3", "rt1-fwd-3");
    assert_eq!(
        listed_identities(&one),
        listed,
        "job 1's endpoint after a forced pass\n{}",
        logs(&j)
    );
    let (ok, out) = onward_login(&dir, &j.destination, &account, &one, &listed[0]);
    assert!(
        ok,
        "job 1's login after job 2's revoke: {out}\n{}",
        logs(&j)
    );
    observe(
        CASE,
        "forced-pass",
        "pass=forced_by_a_new_forwarded_ensure job1_listed=same_certificate job1_login=ok \
         client=plain_ssh",
    );
}
