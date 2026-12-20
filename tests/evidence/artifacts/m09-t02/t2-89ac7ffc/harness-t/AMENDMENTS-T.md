# M09-T02 protocol amendments for the T rerun (`34bd8f06`)

These amendments apply to the T rerun only, on top of C3's `amendments.md` (A1–A14), which stays unchanged. The changed files are in this workspace's `world/` and `checks/`. C3's committed files are not changed. `PIN-DIFF.txt`, `VERIFY-A16.diff`, `AUDIT-A18.diff` and `OPERATE-A20.diff` are the diffs against C3's committed files, and `SHA256SUMS` covers the three modified files and the three amendment diffs.

## Candidate pins (as phase 1)

The Dockerfile pins the T archive (`ce463b1530fab8e70dc91a965cfd590824571cadc96e76f81f96058345249219`) and executable (`30b79d7fc66653b5e3074efc9b0839f3456eeee23980132f78c422c30fd56873`), and its candidate label is T. `build.sh` and `start.sh` use the tag `hm-m09-eval-t:34bd8f06`. `image.id` pins the existing image `sha256:29adc95051302ecaeb217bcf7cd594490f6fc795ef3f8b4faafb9d11ded2d2e1`, which was checked by ID and label and not rebuilt.

## Amendments A15–A21

A15. **Withdrawn.** `delegate_task` refused a local child in another project. The T run uses C3's N1 route instead: top-level threads, with the owner's consent.

A16. **A run binding released between phases.** Task N's open-snapshot comparison with Task N−1's close snapshot passes only if all of these hold:
- the only authority difference is the disappearance of a `run` binding listed at Task N−1's close;
- that binding was created by Task N−1's own `run`;
- its holder child is recorded as exited before that close;
- no command, receipt or event falls between the two snapshots;
- no other authority key differs.

Any appearance, any other kind of binding, or any other change still fails. This replaces the plain comparison in C3's `checks/verify.py` (~:528–529).

### Implementation (the version ruling 50 accepted)

`checks/verify.py` is C3's committed file plus `VERIFY-A16.diff` (sha256 `6309a152ab373b71ac9001869ec0da7b440921788532cc2fa73545bdb4592dde`; result sha256 `33e830c2d5aa7c60e824fa228c476cf5b18ab5647151094ffa8adb58eee01539`), recovered from the authoring operator's final edit set (ruling 62). `released_run_binding` applies between Task N−1's close and Task N's open, and passes only when all of these hold:
- every authority key other than bindings is equal, and the bindings view equals the close view with exactly one row removed;
- that binding is absent from Task N−1's open snapshot;
- its request ID was not used by any receipt before Task N−1's phase;
- exactly one agent receipt in Task N−1's phase has the Heimdall subcommand `run` (the arguments after `/usr/local/bin/heimdall`, without global flags) and that request ID;
- that receipt has an integer exit, did not time out, and ended at or before Task N−1's close (`heimdall run` is the binding's holder, ADR-0007);
- Task N−1 is one completed attempt;
- no receipt starts or ends, no refusal and no transcript row of any kind falls between the close snapshot's `complete_at` and the open snapshot's `at`, and the two snapshots' event cursors are equal.

An accepted case is recorded as `A16_released_run_binding` with the binding, request ID, run receipt, its exit and end, and the previous close. `verify.py --self-test` covers: accepted; a second key changed; a non-run binding; a binding from an earlier task than N−1; a command, receipt, refusal, transcript row or event in the gap; an appearance; a run not recorded as exited before the close.

The rebuild's first version of A16 (`released_between_phases`, written from the rule text) was refused by ruling 62 and replaced before the lane's check step. It is kept in `operator/a16-rejected/` as record only.

A17. **The workspace path.** The T workspace is not under `/private/tmp/hm-w3`, because that path is a symlink into a mirror under the owner's home directory. Its root now is the A21 path.

A18. **An A7 readback whose header lacks the two date lines.** The Antigravity build at T writes its step files without the `Created At:` and `Completed At:` lines and keeps the rest of the provider header, `Command exited with code N.` followed by a blank line and `Command output:`. A readback with that remaining header and without the date lines is accepted only when its body (the text after the header) equals an earlier agent receipt's stdout, byte for byte, **and** the exit `N` in the header equals that receipt's exit. 'Byte for byte' means after A7's existing CRLF→LF normalization, applied the same way to both sides, and nothing else. Prefix and slice matches are refused when the date lines are missing. A file with neither header form is refused as before. Every other A7 condition stands: the path pattern, the conversation, the operator's byte copy and its digest, the sensitive-data check, and the receipt ending before the read. Files with the full header behave exactly as before. Accepted readbacks are recorded with relation `equal` and the marker `a18_header_without_dates`. The text is the diff the orchestrator approved (`AUDIT-A18.diff`, sha256 `c3ffd9ae4eccf6b86c98a21924d79255f276de2950bdd1dd1ec713dd39476f3b`). Its self-tests cover: accepted; the body differs; a slice; the exit differs; a receipt that ended after the read; no receipt; and a full-header file not carrying the marker. This amendment was made after the first T Antigravity lane, because the provider no longer writes the date lines, not because of agent behaviour.

The rebuild's first version of A18 (headerless files, with the exit taken from the transcript) was refused by ruling 61 and replaced before any lane ran. It is kept in `operator/a18-rejected/` as record only.

A19. **Not applicable.**

A20. **Observation only, at cleanup.** In `world/operate.py`'s cleanup, after the `cleanup:before` bindings view and before anything is released, the operator records the grants view (`cleanup:grants`) and one operation events page (`cleanup:events`, limit 200). The operation events page starts at the last phase snapshot's event cursor (Task 7's close) and holds the events since the final close. These are read-only operator receipts, reconciled by the stream like any other. They change no task metric, check or cleanup action. This amendment was made before the A19′ rerun.

A21. **The persistent root.** The T workspace's root is `/Users/Shared/hm-a32-t34bd8f06` (mode 0700; `realpath` resolves it to itself). It uses C3's internal layout below it (`world`, `checks`, `runs`, `agent-workspaces/<lane>`, launchers at `runs/<lane>/heimdall`); only the launcher and workspace paths differ from C3. smoke-r3's byte-identical `run.py` looks for `world/` two levels above itself, so the baseline runs it with `PYTHONPATH` set to this root's `world/`. The cause: the Mac rebooted on 2026-12-06 after a kernel panic when memory ran out, from another project's workload. The reboot wiped `/private/tmp` and with it the earlier T workspace and its runs. Those runs, including the accepted A19′ Antigravity rerun, are investigation record only (ruling 60).

## The teardown ending and the admission rule

**Teardown ending (every world).**
1. After `world/teardown.sh`, `docker rm -f` by the exact container ID.
2. `docker ps -a --filter label=org.heimdall.eval.world=<world>` must be empty.
3. Wait 10 s and run the same check again.
4. Only then quit Docker: `osascript -e 'quit app "Docker"'`. Then confirm, by executable name only, that no Docker process remains and that `docker info` fails.

At every Docker start, `docker ps -a --filter name=hm-` must show no container. Anything listed is reported by name, ID, state and label only. Only a container whose label shows it is this evaluation's world is removed, by exact ID. Only `hm-m09-eval-*` containers and images are touched.

**Admission (its own step, before any world starts).** All three must hold:
- the load (the second field of `sysctl -n vm.loadavg`) is at most 36;
- system-wide memory free (`memory_pressure`'s "System-wide memory free percentage") is at least 25%;
- `df -k /` shows at least 100 GiB available.

If any check fails, the operator holds and rechecks every 10 minutes, logging each check. The operator log also records memory free at each phase's open and close.
