open blocking: 0

Head `4f907f8046ae4686ca075a2ae82d67a86b549e64`, range `30a3b0c32e03a3f1cb88b314df2a24b1f871c81e..4f907f8046ae4686ca075a2ae82d67a86b549e64`. Judged against the C6R-01..04 findings, ruling 85 (including the 2026-12-16 amendment on size padding), ADR-0009 §2.1, and ADR-0005 §3.3 as revised in this range.

## C6R-01 — closed

On Darwin, `hm_dir_rules` still refuses `+`, and otherwise refuses `dir_acl` when `hm_dir_acl_seen` reports an ACL entry or cannot rule one out (`crates/registry/src/script.rs:1027-1030`). The helper skips the mode line and treats any later line that is not empty and not tab-prefixed as an ACL (`script.rs:972-995`). Tab-prefixed lines are not judged. The call is inside `uname -s` = `Darwin`, so the Linux path is the old `+` check only. Inspect passes `"$HM_DIR"` (`script.rs:1014`); append and remove reach the same helper through `hm_before_lock` → `hm_check_dir`, and `hm_pin_dir` passes `.` (`script.rs:1050`). All three goldens contain both call sites. ADR-0005 §3.3 and worksheet §8 say the same rule.

Evidence:

- `cargo test -p heimdall-registry --lib -- --test-threads=8` exit 0 (`39 passed; 0 failed`), including `script::tests::the_directory_acl_rule_reads_the_entries`.
- `cargo test --test integration_enroll_registry -- --test-threads=8 directory_acl_behind_an_attribute_refused provenance_only_registry_is_rewritten provenance_with_another_attribute_or_an_acl_refused acl_indicator_refused release_scripts_match_golden_and_have_no_pause_points` exit 0 (`5 passed; 0 failed; 1 ignored`). `native_sh::directory_acl_behind_an_attribute_refused` passed, so on this Mac a provenance directory (`xattr -w`) plus `everyone allow delete_child,add_file` is refused `dir_acl` by inspect, append, and remove, and the file bytes stay `# dir\n`. The row asserts the mode ends with `@`. `golden::release_scripts_match_golden_and_have_no_pause_points` passed. The docker `acl_indicator_refused` row was ignored.
- Golden `tests/contracts/golden/enroll-scripts/inspect.sh` under `/bin/sh`, `HOME` a scratch directory, `PATH=/usr/bin:/bin:/usr/sbin:/sbin`:
  - clean directory: exit 0, `status=ok`, `dir_mode=drwx------`
  - ACL only: exit 30, `status=refused`, `reason=dir_acl`, `dir_mode=drwx------+`
  - provenance only: exit 0, `status=ok`, `dir_mode=drwx------@`
  - quarantine only: exit 0, `status=ok`, `dir_mode=drwx------@` (directory attributes still not judged)
  - provenance plus `everyone allow delete_child,add_file`: exit 30, `status=refused`, `reason=dir_acl`, `dir_mode=drwx------@`; the registry file was still empty
- `/bin/ls -ld@e` on that last directory printed a tab-prefixed `\tcom.apple.provenance\t 7 ` and then ` 0: group:everyone allow add_file,delete_child`. `hm_dir_acl_seen "$(/bin/ls -ld@e …)"` returned 0. The same call on provenance alone returned 1.
- A listing passed through that helper with `$(touch …)` in an attribute line did not create the canary. A line `HM_DA_EOF` before an ACL line still returned 0 (ACL seen).
- A directory attribute name containing a newline, plus a real `everyone allow delete_child,add_file` entry, still listed the real ACL as ` 0: group:everyone allow add_file,delete_child`. `hm_dir_acl_seen` returned 0. Attribute set with `setxattr(2)` because this Apple Python has no `os.setxattr` (below).

## C6R-02 — closed

An attribute line is kept only when it has exactly two tabs, the name matches the allowlist exactly, and the size, after stripping leading and trailing ASCII spaces, is one or more digits (`script.rs:932-952`). A third tab clears the name, and an empty or non-digit size clears it, so the allowlist arm does not run. ACL lines do not start with a tab, so they still set the bad flag.

The amendment allows spaces on both sides of the size. That matches this host's `/bin/ls -ld@e`, which right-aligns the size, and it does not admit another name or an ACL:

- 173-byte provenance file: listing line `\tcom.apple.provenance\t  7 `; golden inspect exit 0, `status=ok`, `file_mode=-rw-------@`; `hm_xattr_rule` on that listing returned 0, `xattrs=com.apple.provenance`. A 6-byte file was `\tcom.apple.provenance\t7 ` and was also accepted (exit 0). `native_sh::provenance_only_registry_is_rewritten` passed.
- Provenance plus quarantine, through the same golden inspect: exit 30, `reason=registry_acl_or_label`. Provenance plus `everyone allow write,delete`: exit 30, same reason. ACL alone (`-rw-------+`): exit 30, same reason.
- Real tab-in-name attribute `com.apple.provenance<TAB>HIDDEN`, set with `/usr/bin/python3` calling `setxattr(2)` (`os.setxattr` is absent on Apple Python 3.9.6). `/bin/ls -ld@e` printed `\tcom.apple.provenance\tHIDDEN\t1 `. `hm_xattr_rule` on that listing returned 1.
- Injected listings through the helper copied from the golden script: `  7 `, `7 `, and ` 7` with the allowlisted name returned 0. `com.apple.quarantine` / `com.apple.macl` / `com.apple.ResourceFork` with the same padding, a tab inside the name, a non-digit size, an ACL line, provenance plus an ACL line, a space inside the name, three tabs, `  7 evil`, and `  7  0` all returned 1.
- `script::tests::the_xattr_rule_accepts_only_the_allowlist` passed in the lib run above.

## C6R-03 — closed

The fast-bus baseline no longer uses `date +%s%N`. `secret-service-probe.sh:201-215` times each baseline unlock with `slow-store-keys.py time-unlock`. That command and the sample loop both call `timed_unlock` (`slow-store-keys.py:34-41`, `82-83`), which uses `time.perf_counter`. The control record sets `clock` from the same module constant (`slow-store-keys.py:31`, `76-77`). `slow_store_proven` requires `clock == "time.perf_counter"` and still requires a positive baseline (`analyze.py:105-113`). A non-positive baseline stays unproven.

Evidence, all with `/usr/bin/python3` (3.9.6), not Homebrew:

- Direct `slow_store_proven`: the old shape `baseline_samples_ms=[1,1,1]`, `baseline_ms=1`, `successful_unlock_ms=[15]`, `delay_ms=50`, counter delta 1 returns `False` with no clock and `False` with `clock` `date +%s%N`. The same numbers with `clock` `time.perf_counter` return `True` (the 10× rule is unchanged once the clock is the monotonic one). `requests_delta=99` returns `False`. A zero baseline returns `False`.
- Float samples printed to three decimals, parsed back, and round-tripped through JSON still satisfy `baseline_ms == median(samples)`. `slow_store_proven` on that object returned `True`.
- The probe's shell split, run under `/bin/sh` on `0 12.346` (the `time-unlock` format), kept `rc=0` and `ms=12.346`. An empty line, a negative status, and `0 not-a-number` became `rc=1`, `ms=0`.
- `/usr/bin/python3 -I tools/benchmarks/m08/analyze.py --self-test` exit 1: `hashlib.file_digest` is missing on Python 3.9.6, inside `prepare_benchmark`, before the new cases. That call predates this range. Re-running the same file after defining `hashlib.file_digest` as a hashlib update of the same bytes printed `analyze self-test: 39 cases, 0 failed` (exit 0). 39 is the previous 37 plus the two new clock cases.

The container probe was not run.

## C6R-04 — closed

`AclCleared` calls `chmod -N` from `Drop` (`tests/integration/enroll_registry.rs:2361-2372`). The guard is created after `r` and before the ACL is applied, so a failed assertion drops it while the path still exists, and then `r` drops. It covers the file in `provenance_with_another_attribute_or_an_acl_refused` and `acl_indicator_refused`, and the directory in `directory_acl_behind_an_attribute_refused`. The old `chmod -N` that ran only after the assertions is gone.

`native_sh::provenance_with_another_attribute_or_an_acl_refused` and `native_sh::acl_indicator_refused` passed in the integration run above (exit 0). I did not force an assertion failure; the cleanup-on-panic path is the `Drop` impl.

## New findings

None.

## What I checked

The two commits, the rendered goldens, ADR-0005 §3.3, and worksheet §8. The lib suite, the four native macOS rows, and the golden byte match. Scratch-home runs of the golden inspect script for a clean directory, an ACL alone, provenance alone, quarantine alone, provenance plus the `delete_child,add_file` ACL, and the file allowlist cases above. Real `/bin/ls -ld@e` text for those objects. Injected listings for the size-padding deviation and for a command substitution inside a listing. The analyzer predicate and the baseline shell parser. No `heimdall` binary was started. ACLs set for these probes were removed with `chmod -N` before the scratch directories were deleted.

## What I did not check

`tools/validation/check.sh`. The four claims-table tests (out of scope at this head). Docker, the secret-service container, and any host other than this Mac. Linux `ls`. A hand-run append or remove outside the harness (identity stops that path; the native row above did run both). The C6R-01 revert proof (it would mean editing the tree). Fuzz. The owner's SSH directory, agent, keychain, and credential stores. There is no rc.2 release-notes file in the tree; the worksheet says those notes are written at X 3 of 3, and §8 already records C6R-01.
