# PC job 83 run 4 at dabfefa37243b017001fd328d4bcc8101b0f30b8 ((h2)): the Windows TUI console tests and N1's revert proof

**Precondition:** `dabfefa3` is pushed to `origin/m08/rc`. The orchestrator stages this file and `revert.patch`
(sha256 `c3130a2a7f524e712113d69a0d0bcde44a36b3c95827a4f7797b82cc06bbbd1c`, the reader fix only, unchanged since run 1)
for the PC agent, which copies them into `<R>\job` once it has made `<R>`.

## Root and rules (binding)
- `<R>` = `%LOCALAPPDATA%\hm-m08-wrc1h2`, a **new root that the PC agent creates itself**, in its own medium-integrity
  session. It is not created over an elevated SSH session (ruling 29). Delete nothing outside `<R>`. Leave
  `hm-m08-wrc1h` (runs 1–3; the orchestrator copies its bundle), `hm-m00` and `hm-m04-exitbin-50b8c900` alone.
- **Free space:** C: has at least **40 GB** free at the start; stop if not. **Pause** if DWM goes above 600 MB or C:
  falls below 60 GB.
- **The session:** medium integrity, never elevated. Every PowerShell command uses `-NoProfile`. BelowNormal priority.
- **The toolchain:** `CARGO_BUILD_JOBS=4`, scratch `RUSTUP_HOME=<R>\rustup` and `CARGO_HOME=<R>\cargo`.
- **TEMP (ruling 29):** TMP and TEMP point at `<R>\tmp` for every step (see §0.3). The record states the redirect and
  why: this account's default TEMP and `%LOCALAPPDATA%` carry a sandbox group's grants, and the test kit's scratch
  homes inherit TEMP's access list, so the runtime refuses their state directories (`StateDirUnsafe`).
- **Never:**
  - `heimdall.exe` by hand, release or debug (the tests start their own debug binary with scratch homes and fixture
    stores);
  - a second account;
  - a share, mapped drive or removable volume;
  - `--ignored`, anywhere.
- **Network:** loopback only. Decline and report any firewall prompt.
- **The owner's load:** check before each step. Other agent threads on this PC are the owner's; never touch their
  processes.
- **Capture:** each command as `cmd /c "<command> > <file> 2>&1"`, with its real exit code in `<R>\<step>.exit`.
- **Output:** sanitized only. Redact `<user>`, `<host>` and the home path. No environment dumps or process command
  lines. Process diagnostics give only PID, PPID, start time and the executable's name.
- **Counts:** DWM, Credential Manager count and C: free at the start and at the end; the names of new entries in
  `<R>\tmp` around each step.
- **The count rule:**
  - An `--exact` row must run exactly 1 test. 0 or more than 1 is a failure: report it, and don't change the filter.
  - Every other row runs at least 1.

`<T>` = `Remove-Item Env:SSH_AUTH_SOCK -ErrorAction SilentlyContinue; Remove-Item Env:HEIMDALL_E2E_BIN -ErrorAction SilentlyContinue; $env:TMP='<R>\tmp'; $env:TEMP='<R>\tmp'; $env:RUSTUP_HOME='<R>\rustup'; $env:CARGO_HOME='<R>\cargo'; $env:CARGO_BUILD_JOBS='4'; $env:RUST_BACKTRACE='1'; Set-Location <R>\c1`

`<NEW>` = `console::decision_yes_queued_behind_a_page_down_release_is_refused`

## 0. Pre-checks, root, TEMP and clone (stop if any check fails)
1. C: free, not elevated (medium integrity), pwsh 7.2 or later. Record the baselines: DWM and the Credential Manager
   count.
2. Create `<R>` and `<R>\job` in this session. Copy the staged job file and `revert.patch` into `<R>\job`.
   `(Get-FileHash -Algorithm SHA256 <R>\job\revert.patch).Hash` must equal the sha256 above (case-insensitive).
3. **`<R>\tmp` with a protected DACL:**

       pwsh -NoProfile -Command "$d='<R>\tmp'; New-Item -ItemType Directory -Path $d | Out-Null; $a=New-Object System.Security.AccessControl.DirectorySecurity; $a.SetAccessRuleProtection($true,$false); $u=[System.Security.Principal.WindowsIdentity]::GetCurrent().User; foreach($s in @($u,(New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')),(New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))){ $a.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($s,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))) }; $a.SetOwner($u); Set-Acl -Path $d -AclObject $a"

   **Verify** with `Get-Acl <R>\tmp`, and record:
   - `AreAccessRulesProtected` is True;
   - exactly 3 access rules, all `Allow`, all `FullControl`, none inherited;
   - their SIDs are the current user, `S-1-5-18` and `S-1-5-32-544`;
   - the owner is the current user.

   Record the SIDs as `<user-sid>`, `S-1-5-18` and `S-1-5-32-544`. Stop if any check fails.
4. Clone:

       pwsh -NoProfile -Command "git -c credential.helper= -c core.longpaths=true clone --quiet --no-checkout https://github.com/amanthanvi/heimdall <R>\c1; git -C <R>\c1 config core.autocrlf false; git -C <R>\c1 config core.longpaths true; git -C <R>\c1 checkout --quiet --detach dabfefa37243b017001fd328d4bcc8101b0f30b8; git -C <R>\c1 rev-parse HEAD; git -C <R>\c1 status --porcelain | Measure-Object -Line"

   Expected: HEAD `dabfefa3…`, 0 status lines. Then `git -C <R>\c1 apply --check <R>\job\revert.patch` exits 0.

## 0b. The test helper (s0b)

    cmd /c "pwsh -NoProfile -Command \"<T>; cargo build --locked -p heimdall-testkit --bin hm-fixture-hook\" > <R>\s0b-hook.txt 2>&1"

Expected: exit 0. The tests name no other helper.

## 1. The new test alone (s1)

    cmd /c "pwsh -NoProfile -Command \"<T>; cargo test --locked -p heimdall --test e2e_tui_m02 -- --exact <NEW> --test-threads=1\" > <R>\s1-new.txt 2>&1"

Expected: exit 0, 1 passed. If the output contains `HEIMDALL_TEST_TUI_DRAIN_AWAIT: the console input held <n> of 9
records`, report that line and continue.

## 2. e2e_tui_m02 in full (s2)

    cmd /c "pwsh -NoProfile -Command \"<T>; cargo test --locked -p heimdall --test e2e_tui_m02 -- --test-threads=1\" > <R>\s2-m02.txt 2>&1"

## 5. Revert proof ×3 (s5)
1. Run `git -C <R>\c1 apply <R>\job\revert.patch`. Then `git -C <R>\c1 diff --stat` shows only
   `crates/heimdall/src/tui/term.rs`.
2. Three runs, each captured separately:

       cmd /c "pwsh -NoProfile -Command \"<T>; cargo test --locked -p heimdall --test e2e_tui_m02 -- --exact <NEW> --test-threads=1\" > <R>\s5-revert-<n>.txt 2>&1"

   for `<n>` = 1, 2 and 3.
   - Expected each time: exit 101, with the panic `TUI-01 R1: a yes queued behind the PgDn release completed decision dec_…`.
   - Report any other failure message, or an exit 0, as it is.
3. Restore: run `git -C <R>\c1 apply -R <R>\job\revert.patch`. Then `git -C <R>\c1 status --porcelain` has 0 lines.

(s3 `e2e_tui_m07` and s4 `--bin heimdall tui` are not rerun: their results at (h) stand, and (h2) changes only the
debug test hook's arming.)

## Return
- every output file and its exit code (`<R>\s*.exit`);
- §0.3's `Get-Acl` facts;
- from s0b, s1 and s2: the `test result:` lines, and any failing test's name and panic message;
- from s5: the three exit codes and each panic line;
- the DWM, Credential Manager and C: figures at the start and at the end, and the names of new entries in `<R>\tmp`
  for each step;
- `<R>\DONE`, listing every step with its exit code.

Leave `<R>` in place until the outputs are copied out.
