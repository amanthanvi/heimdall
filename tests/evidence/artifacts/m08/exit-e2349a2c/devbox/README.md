# The devbox row at C3 (e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39), 2026-11-30/12-01

- Runner: runner-rc-c3-devbox.sh (byte copy of /tmp/hm-w1-gate/rc-c3-devbox.sh). It is run-linux-batches.sh's loop
  (the plan coverage check, the same per-batch command `HM_ONLY=<batch> HM_STAGE_MAX_KB=1258291
  tests/native/m06/run-linux.sh <root>/linux-<batch> devbox`, the same commands-log lines). It adds a 4 GiB stop
  line before each batch, a df after each batch that stops the run if the end is more than 0.2 GiB below the start,
  and a resume: a batch whose run-linux.sh line already reads exit 0 is not run again.
- List: m08-linux-batches.txt (v2). That is tests/native/m06/linux-batches.txt (6f2cc7eb) plus b14-b15 for the 13
  targets added after it, with b05-b15 split into a/b halves after b05 went over the 1.2 GiB stage cap (exit 7,
  1342564 KiB, nothing copied).
- Attempts:
  1. attempt1-coverage/: the plan-coverage refusal against the M06 list (13 targets in no batch). Nothing ran.
  2. b01-b04 exit 0, then b05 exit 7, which stops the runner (attempt2-run.exit = 7).
  3. The resume with list v2: b05a-b15b. run.exit = 101 (b07b and b14a).
- linux-r1/: one rerun of the two failing targets (integration_testkit_m03 and adversarial_alias_collision). The
  alias test failed again in the same way; faults_each_produce_the_intended_transport_failure passed.
- Same build across the invocations: the 28 build.txt files (b01-b05, b05a-b15b, r1) name 157 distinct binaries.
  112 digest lines were compared across the two runner invocations, and 0 differ. Every shared binary (the CLI,
  the iroh CLI, hm-fixture-hook, hm-pinned-ssh) has one digest across all batches.
- Guards: every batch's commands.txt has canary 0, leak 0 and the scratch removal at exit 0. Afterwards on the
  devbox: 0 ~/hm-m06-* directories, 0 heimdall processes, 0 hm-m06- processes (counts only, by exact name).
- The cross-host journey (../crosshost/) is blocked: run-crosshost.sh:1602 requires at least 5 GiB free on the
  runner, and the devbox has 4 GiB (5085008 KiB).
