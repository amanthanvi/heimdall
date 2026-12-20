blocking findings: 1

Head `30a3b0c32e03a3f1cb88b314df2a24b1f871c81e`, range `f6562dbb205fa1b9e0f3dd729f889658cc9d88aa..30a3b0c32e03a3f1cb88b314df2a24b1f871c81e`. Judged against spec.md, plan.md, ADR-0009 §2.1, ADR-0005 §3.3 as revised in this range, ADR-0014 §6.1, ADR-0008, and rulings 77–83 (ruling 84 only for the already-accepted test-cleanup nit).

## Findings

### C6R-01

- **Severity:** blocking (ADR-0009 §2.1). Lasting effect on remote trust: another account that holds `delete_child` and `add_file` on the registry directory can replace `authorized_keys`. Trigger: the owner's own directory, which already has that ACL, plus an extended attribute. Enrollment is the owner's action and must refuse this directory.
- **New or pre-existing:** pre-existing. This range changes the file check. `hm_dir_rules` is unchanged (`git diff` of `script.rs` touches `HM_MODE_IND` only in `hm_check_file`).
- **Where:** `crates/registry/src/script.rs:980` (`hm_dir_rules`). Inspect calls it at line 1218. Append and remove call it from `hm_before_lock` (line 1201), reached at lines 1342 and 1420.
- **Failure:** On this Mac, a mode-700 directory with `com.apple.provenance` and `everyone allow delete_child,add_file` is listed by `/bin/ls -ldn` as `drwx------@`, not `+`. `ls -ld@e` still prints the ACL entry ` 0: group:everyone allow delete_child,add_file`. `hm_dir_rules` refuses only when the indicator is `+`, so the `@` form is accepted. The same `@`-hides-`+` fact is why ruling 81 moved the **file** check onto `ls -ld@e` entries. Any other extended attribute on the directory (quarantine, `com.apple.macl`) produces the same `@` and the same miss. `docs/user/limitations.md:55` says Heimdall refuses a registry directory that shows an access control list. This directory has one, and inspect accepts it.
- **Evidence:** Golden `tests/contracts/golden/enroll-scripts/inspect.sh` run under `/bin/sh` with `HOME` set to a scratch directory (exit code 0 from `/bin/sh`):
  - directory ACL only (`drwx------+`): `exit=30 status=refused reason=dir_acl`
  - directory provenance plus `everyone allow delete_child,add_file` (`drwx------@`), file mode 600 with no extra attribute: `exit=0 status=ok reason=none file=regular`
  - file provenance plus `everyone allow write,delete` (`-rw-------@`): `exit=30 status=refused reason=registry_acl_or_label`
  Append and remove were not observed writing. Outside the harness they stopped at `no_process_group` or `start_identity_unavailable` before `hm_dir_rules`. Both call that same helper once identity succeeds.
- **Fix:** In `hm_dir_rules`, treat `+` and `@` the way the file check treats them: run `ls -ld@e` and refuse `dir_acl` when any ACL entry is present. An allowlisted attribute with no ACL entry can stay accepted. Add a native macOS case next to `acl_indicator_refused`: provenance (or any other xattr) plus `everyone allow delete_child,add_file` on the directory is refused by inspect, append, and remove, and the file bytes are unchanged.

### C6R-02

- **Severity:** non-blocking. The accepted name is not an ACL and not `com.apple.macl`, `com.apple.quarantine`, or `com.apple.ResourceFork`. A separate ACL line is still refused. Setting the odd name requires write access the owner already has, so this is not another account's new privilege. It does break ruling 80's "any other name is still refused" and the new sentence in `docs/user/limitations.md:57`.
- **New or pre-existing:** new. The parser is this range.
- **Where:** `crates/registry/src/script.rs:932-933`.
- **Failure:** `hm_xattr_rule` takes the text between the first two tabs as the attribute name. `/bin/ls -ld@e` prints a name that itself contains a tab as `\tcom.apple.provenance\tHIDDEN\t1`. The extracted name is `com.apple.provenance`, the extra field is ignored, and the file is accepted. A real provenance line has two tabs (`\tcom.apple.provenance\t7 `). Quarantine, `com.apple.macl`, `com.apple.ResourceFork`, a trailing-space name, a CR in the name, a different case, and a newline in the name were all refused. A newline name plus an ACL was refused. A listing containing `$(...)` did not run the command. A line `HM_XA_EOF` inside the listing did not hide a following ACL line.
- **Evidence:** Apple Python `setxattr` of the name `com.apple.provenance\tHIDDEN` on a mode-600 scratch file, then the golden inspect script: `exit=0 status=ok file=regular`. The same script refused provenance plus quarantine, `com.apple.macl`, `com.apple.ResourceFork`, and provenance plus an ACL. `cargo test -p heimdall-registry --lib` exit 0 (38 passed), including `the_xattr_rule_accepts_only_the_allowlist`, which uses injected listings and does not include a tab inside the name.
- **Fix:** Accept an attribute line only when it has exactly two tabs, the name is exactly an allowlisted name, and the remainder is a size. A name containing a tab then has three tabs and is refused.

### C6R-03

- **Severity:** non-blocking. A wrong `key_to_frame` row mis-states the benchmark. It does not change remote trust, recovery records, the owner's data, or consent.
- **New or pre-existing:** new. The three controls are this range.
- **Where:** `tools/benchmarks/m08/secret-service-probe.sh:204-208` (baseline) and `tools/benchmarks/m08/slow-store-keys.py:58-62` (samples). The comparison is `tools/benchmarks/m08/analyze.py:111`.
- **Failure:** The fast-bus baseline is `date +%s%N` around the unlock, which follows the wall clock. The background unlocks during `key_to_frame` are timed with `time.perf_counter()`, which does not. `slow_store_proven` treats any positive median as the baseline and accepts the row when the slowest sample unlock is at least 10× that median, the configured delay is 50, and the request counter grew. A backward step of the wall clock during the three baseline unlocks shrinks `baseline_ms` while the sample clock keeps real elapsed time. A 1 ms recorded baseline then lets a 15 ms unlock pass, with a counter delta of 1, and no requirement that the relay slept. The counter window itself is sound: `requests_before` / `requests_after` are append-only line counts taken at the first measured sample and after the last, and a delta that does not equal `after - before` is rejected. A missing log yields `None` and the row stays unproven.
- **Evidence:** `python3 -I tools/benchmarks/m08/analyze.py --self-test` exit 0 (`37 cases, 0 failed`). A direct call of `slow_store_proven` with `baseline_samples_ms=[1,1,1]`, `baseline_ms=1`, `requests_before=0`, `requests_after=1`, `requests_delta=1`, `successful_unlocks=1`, `successful_unlock_ms=[15]`, `delay_ms=50` returned `True`. The same function returned `False` when `requests_delta` was 99. The container probe was not run (no Docker on this pass).
- **Fix:** Time the fast-bus baseline and the background unlocks with one monotonic clock. Keep rejecting a non-positive baseline.

### C6R-04

- **Severity:** nit. Ruling 84 already accepts this and asks for the fix with the review fixes, without a revert proof.
- **New or pre-existing:** new. The test is this range.
- **Where:** `tests/integration/enroll_registry.rs:2381-2383`.
- **Failure:** `provenance_with_another_attribute_or_an_acl_refused` sets `everyone deny delete` and runs `chmod -N` only after the assertions. A failed assertion leaves that ACL on the scratch file. `native_sh::provenance_with_another_attribute_or_an_acl_refused` passed here (exit 0), so this run did not leave one.
- **Evidence:** the test body at those lines. `cargo test --test integration_enroll_registry provenance_with_another_attribute_or_an_acl_refused` exit 0.
- **Fix:** Clear the ACL in a guard that runs on every exit, including a failed assertion, then delete the file.

## What I checked

The file check does what rulings 80 and 81 require for the cases that `ls` actually prints. On `/bin/ls` (BSD; GNU `ls` is not first on `PATH`):

- Provenance alone (`-rw-------@`, one `\tname\tsize` line) is accepted. Golden inspect: `exit=0 status=ok`. `native_sh::provenance_only_registry_is_rewritten` passed, so the rename receipt and the dropped attribute hold on this host.
- Provenance plus an ACL (`everyone allow write,delete`) is refused `registry_acl_or_label`. The ACL line is ` 0: …` and does not match the tab pattern, so it sets the rule's bad flag. Quarantine, `com.apple.macl`, and `com.apple.ResourceFork` are refused the same way. ACL alone is `+` and is refused without the allowlist. A symlink is refused `registry_symlink`.
- Replacing the registry with `mv -f` of a new untagged file drops `com.apple.provenance` (`-rw-------`, no xattr). Moving the tagged file itself keeps the attribute. The script does the first of those, and the native test's receipt matches it. `docs/user/limitations.md:57` and ADR-0005 §3.3 (the 2026-12-16 revision) match that rewrite. They over-claim on C6R-02.
- `xattrs_not_reproduced` is emitted only in the remove body (`script.rs:1480-1485`). The inspect and append goldens have the rule and do not emit the key. `Hm1Key::ALL` is 27, with the new key last; `hm1_key_set_is_the_frozen_grammar` passed. The journal copies the key only when `RemoteStage::Remove` (append does not, rollback uses that stage). No new `EnrollmentNoteKind`.

A1. The decision read key is `id`, `kind`, `request`, and every content line except the first (`view.rs:3031-3038`). The first line is the recorded/expiry/expired line. `render_confirm` also folds the wrap width into the key (`view.rs:2671`), so a width change resets the read. `tui::view::tests::a_catalog_label_change_under_an_open_decision_is_read_again` and `the_age_line_alone_does_not_change_what_was_read` both passed. I did not find a drawn non-age string that stays out of that key. Lock disclosure, profile text, and pair labels are appended into `content` after the age line.

A3. `Listener::bind` still fails closed with no retry. The refusal keeps the old prefix and appends the probe outcome. `unix::tests::a_live_refusal_names_the_probe_outcome` passed. `classify_existing` calls the probe for a socket we own before it returns `LiveOurs`.

A0. Workspace version is `1.0.0-rc.2`. `heimdall-registry` and `heimdall` compiled as that version. The claims table still naming `1.0.0-rc.1` was not reviewed (ruling 84, out of scope).

A4–A6, besides C6R-03. `analyze.py --self-test` exit 0 (37 cases). `agent-delay.py self-test` exit 0 (0 failed of 13). The soak label uses a completed lane, the planned duration, and the tick count (`soak_duration`); a short plan and an unfinished run stay `REHEARSAL` in the self-test. `judge_benchmark` ignores a `slow_store` row inside `bench.json` and reads only the probe directory, and only when the probe exit is 0 and the binary digest and architecture match. Host facts no longer abort the bench script on a missing `sysctl` or `sw_vers`.

Other commands, all exit 0 unless noted: `cargo test -p heimdall-registry --lib` (38 passed); `cargo test -p heimdall-ipc --lib a_live_refusal_names_the_probe_outcome` (1 passed); `cargo test -p heimdall-app --lib enrollment` (16 passed); `cargo test -p heimdall --bin heimdall` for the two A1 tests (1 passed each); `cargo test --test integration_enroll_registry` for `native_sh::provenance_only_registry_is_rewritten`, `native_sh::provenance_with_another_attribute_or_an_acl_refused`, and `native_sh::acl_indicator_refused` (each 1 passed). The docker `acl_indicator_refused` row was ignored, as its ignore message says.

## What I did not check

`tools/validation/check.sh`. The four real-claims-table tests. Docker, the secret-service container, and any host other than this Mac. A completed append or remove write against the directory in C6R-01 (identity stopped the hand run; the shared helper is cited above). Fuzz. Linux `ls`. The owner's SSH directory, agent, keychain, and credential stores.
