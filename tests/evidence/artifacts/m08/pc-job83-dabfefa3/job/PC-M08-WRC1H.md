# W-RC1 (h) PC job at 25e815a21a52fc5d277bd03c6fd53c5bb9549687: the Windows TUI console tests and N1's revert proof

**Precondition:** `25e815a2` is pushed to `origin/m08/rc`. The orchestrator stages this file and `revert.patch`
(sha256 `c3130a2a7f524e712113d69a0d0bcde44a36b3c95827a4f7797b82cc06bbbd1c`) in `<R>\job`.

## Root and rules (binding)
- `<R>` = `%LOCALAPPDATA%\hm-m08-wrc1h`, a new root. Delete nothing outside `<R>`. Leave `hm-m00` and
  `hm-m04-exitbin-50b8c900` alone.
- **Free space:** C: has at least **40 GB** free at the start; stop if not. **Pause** if DWM goes above 600 MB or C:
  falls below 60 GB.
- **The session:** medium integrity, never elevated. Every PowerShell command uses `-NoProfile`. BelowNormal priority.
- **The toolchain:** `CARGO_BUILD_JOBS=4`, scratch `RUSTUP_HOME=<R>\rustup` and `CARGO_HOME=<R>\cargo`.
- **Never:** `heimdall.exe` by hand (release or debug; the tests start their own debug binary with scratch homes and
  fixture stores); a second account; a share, mapped drive or removable volume; `--ignored`, anywhere.
- **Network:** loopback only. Decline and report any firewall prompt.
- **The owner's load:** check before each step. Other agent threads on this PC are the owner's; never touch their
  processes.
- **Capture:** each cargo command as `cmd /c "<command> > <file> 2>&1"`, with its real exit code in `<R>\<step>.exit`.
- **Output:** sanitized only (redact `<user>`, `<host>` and the home path; no environment dumps or process command
  lines; process diagnostics give only PID, PPID, start time and the executable's name).
- **Counts:** DWM, Credential Manager count and C: free at the start and at the end; the names of new TEMP entries
  around each step.
- **The count rule:** an `--exact` row must run exactly 1 test (0 or more than 1 is a failure: report it, don't change
  the filter); every other row at least 1.

`<T>` = `Remove-Item Env:SSH_AUTH_SOCK -ErrorAction SilentlyContinue; Remove-Item Env:HEIMDALL_E2E_BIN -ErrorAction SilentlyContinue; $env:RUSTUP_HOME='<R>\rustup'; $env:CARGO_HOME='<R>\cargo'; $env:CARGO_BUILD_JOBS='4'; $env:RUST_BACKTRACE='1'; Set-Location <R>\c1`

`<NEW>` = `console::decision_yes_queued_behind_a_page_down_release_is_refused`

## 0. Pre-checks and clone (stop if any check fails)
1. C: free, not elevated, pwsh 7.2 or later; the baselines (DWM, Credential Manager count, TEMP's entry names).
2. Clone:

       pwsh -NoProfile -Command "git -c credential.helper= -c core.longpaths=true clone --quiet --no-checkout https://github.com/amanthanvi/heimdall <R>\c1; git -C <R>\c1 config core.autocrlf false; git -C <R>\c1 config core.longpaths true; git -C <R>\c1 checkout --quiet --detach 25e815a21a52fc5d277bd03c6fd53c5bb9549687; git -C <R>\c1 rev-parse HEAD; git -C <R>\c1 status --porcelain | Measure-Object -Line"

   Expected: HEAD `25e815a2…`, 0 status lines.
3. `(Get-FileHash -Algorithm SHA256 <R>\job\revert.patch).Hash` equals the sha256 above (case-insensitive), and
   `git -C <R>\c1 apply --check <R>\job\revert.patch` exits 0.

## 1. The new test alone (s1)

    cmd /c "pwsh -NoProfile -Command \"<T>; cargo test --locked -p heimdall --test e2e_tui_m02 -- --exact <NEW> --test-threads=1\" > <R>\s1-new.txt 2>&1"

Expected: exit 0, 1 passed. If the output contains `HEIMDALL_TEST_TUI_DRAIN_AWAIT: the console input held <n> of 9
records`, the console queue never held the records the test expects: report that line (with `<n>`) and continue
with step 2.

## 2. e2e_tui_m02 in full (s2)

    cmd /c "pwsh -NoProfile -Command \"<T>; cargo test --locked -p heimdall --test e2e_tui_m02 -- --test-threads=1\" > <R>\s2-m02.txt 2>&1"

## 3. e2e_tui_m07 in full (s3)

    cmd /c "pwsh -NoProfile -Command \"<T>; cargo test --locked -p heimdall --test e2e_tui_m07 -- --test-threads=1\" > <R>\s3-m07.txt 2>&1"

## 4. The TUI unit tests (s4)

    cmd /c "pwsh -NoProfile -Command \"<T>; cargo test --locked -p heimdall --bin heimdall tui\" > <R>\s4-unit.txt 2>&1"

## 5. Revert proof ×3 (s5)
1. `git -C <R>\c1 apply <R>\job\revert.patch`; then `git -C <R>\c1 diff --stat` shows only
   `crates/heimdall/src/tui/term.rs`.
2. Three runs, each captured separately:

       cmd /c "pwsh -NoProfile -Command \"<T>; cargo test --locked -p heimdall --test e2e_tui_m02 -- --exact <NEW> --test-threads=1\" > <R>\s5-revert-<n>.txt 2>&1"

   for `<n>` = 1, 2, 3. Expected each time: exit 101, with the panic
   `TUI-01 R1: a yes queued behind the PgDn release completed decision dec_…`. Any other failure message, or an exit 0,
   is reported as is.
3. Restore: `git -C <R>\c1 apply -R <R>\job\revert.patch`; then `git -C <R>\c1 status --porcelain` has 0 lines.

## Return
- every output file and its exit code (`<R>\s*.exit`);
- from s1–s4, the `test result:` lines and any failing test's name and panic message;
- from s5, the three exit codes and each panic line;
- the DWM, Credential Manager and C: figures at the start and the end; new TEMP entries' names per step;
- `<R>\DONE`, listing every step with its exit code. Leave `<R>` in place until the outputs are copied out.
