#Requires -Version 7.2
<#
.SYNOPSIS
M02 Windows local-mode runner (ADR-0007 §12.32 items 15-17): run the M02 evidence suite natively
on the Windows 11 x64 PC, launched there by an agent, and hand back one redacted results bundle.

.DESCRIPTION
Runs ON the PC (there is no remote route into WSL; §12.32 item 15). Its steps:
  1. Clone the public repository at the exit commit into a fresh scratch directory
     <ScratchRoot>\hm-m02-local-<random> (created exclusively; a reparse point is refused).
  2. Install the pinned toolchain (rust-toolchain.toml of that commit) into the scratch
     directory: RUSTUP_HOME and CARGO_HOME point there, rustup-init runs with --no-modify-path,
     so the owner's rustup, PATH and registry are never touched.
  3. Build every workspace test binary natively for x86_64-pc-windows-msvc (`cargo test
     --workspace --locked --no-run`), and heimdall.exe and hm-fixture-hook.exe.
  4. Start the fixture sshds in WSL scratch on 127.0.0.1 through wsl.exe (non-root, per-run
     host keys; tests/native/m02/remote-lib.sh): the default one (MaxAuthTries 6) and a strict
     one (MaxAuthTries 3, ADR-0007 §12.47 item 8), each with its authorized-keys file and log
     in the Windows scratch, and check that Windows reaches them (WSL's localhost forwarding;
     SSH banner).
  5. Run every test binary (the e2e suites included) with --show-output, a per-binary timeout
     and its real exit code; the inherited agent, Git, Heimdall and fixture variables are
     removed, the in-box OpenSSH is first on PATH, HEIMDALL_E2E_BIN, HM_FIXTURE_HOOK,
     HM_FIXTURE_SSHD_* (HM_FIXTURE_SSHD_STRICT_* for the strict sshd, HM_FIXTURE_SSHD_USER for
     the WSL account the sshds authenticate) and HM_REPO_ROOT (the clone) are set, TEMP/TMP
     are in scratch. ⟨M03 E5⟩ A binary's output pipes are drained for at most 60 s after it
     ends (or is stopped at its timeout): a process it started that outlives it keeps them
     open (on Windows a test's runtime inherits the test binary's pipe handles; the residual
     of spawn_detached, crates/runtime/src/launcher.rs). Then, and after a timeout, every
     heimdall*.exe whose image is under the run directory and whose parent is gone is
     recorded (PID, parent PID, creation time, role) and stopped by its exact PID, its
     creation time re-checked first: the only processes this script stops that it did not
     start itself. What was read is kept either way.
     The binaries run -Jobs at a time (default 1), each job with fixture sshds of its own, so no test shares
     a server, a registry or an authorized-keys file with a test of another job. The targets in
     $ShardTargets are split by test name, one shard per job. The targets in $SerialTargets run
     alone after the others. A leftover sweep runs only while no other binary does. tests.txt
     keeps one section per target, sorted by name, whatever order they ended in; host.txt
     records test-jobs and test-seconds, and the slowest targets as test-seconds-<target>.
  6. Record `ssh -V` (Windows in-box, Windows PATH-first, WSL), `git --version` (Windows, WSL;
     scratch HOME, GIT_CONFIG_NOSYSTEM=1), the toolchain and the OS.
  7. Redact <winuser>, <winhost> (whole words), <winhome>, the WSL user (also exported as
     HM_FIXTURE_SSHD_USER), host and home, SIDs and
     non-loopback IPv4 addresses; mask any canary value and count it; scan for leaks.
  8. Write one results bundle: the per-test files m02-evidence.py reads (tests.txt with
     "### <target>" and "### <target> exit=N", commands.txt with "exit N: <command>", host.txt
     with key=value facts, build.txt, skipped.txt, canary-scan.txt), as bundle.json, and its
     gzip+base64 rendering bundle.b64 (printed between BEGIN/END markers for transfer).
  9. Remove the build, the toolchain and the WSL scratch, and check they are gone; only the
     bundle is kept until it has been imported (import-windows-bundle.py on the build host).
     HKCU\Software\HeimdallTest, the parent of the tests' scratch registry keys, is removed only
     when it has no subkey and no value (never recursively), and host.txt records
     heimdalltest-parent=absent|empty-removed|nonempty-kept.

Nothing is elevated (an elevated session is refused), and no service, firewall rule, registry
value (beyond the tests' own scratch keys under HKCU\Software\HeimdallTest), ssh-agent, ~/.ssh
or WSL configuration is touched; there is no `wsl --shutdown`. Only
processes this script started are stopped, through their own handles (the WSL sshd by its
recorded PID, start time and configuration path). The pseudoconsole drivers
(tests/native/windows-launch) need argvdump.exe (Go); they run only when -ArgvDump names one.
Their report's `ctrl-c-inherited` fact (whether this run's process environment passed down an
"ignore Ctrl-C" attribute; the driver restores Ctrl-C processing for heimdall either way, ADR-0007
§12.44 item 2) is copied into host.txt.

.PARAMETER Commit
The exit commit (40 hexadecimal digits). The clone is checked out detached at exactly it.

.PARAMETER ScratchRoot
An existing directory (not a reparse point) under which the run directory is created.

.PARAMETER Jobs
How many test binaries run at a time (1 to 8). 1, the default, runs them one after another: use it
for exit evidence. More is for a quick check while iterating: on a busy PC, tests with short bounds
can fail beside others and pass alone, so run a failure again with -Jobs 1 before acting on it.
0 picks a quarter of the logical processors, at least 1 and at most 6.

.PARAMETER SelfTest
Run no network, toolchain, build or WSL step: exercise the redaction, masking, results and
bundle functions on synthetic data, write a synthetic bundle under -Out, print one line per
check and exit 0 only when every check passed (tests/native/m02/selftest.sh runs this).

.EXAMPLE
pwsh -NoProfile -File run-windows-local.ps1 -Commit <40-hex> -ScratchRoot $env:LOCALAPPDATA\hm-m02
#>
[CmdletBinding()]
param(
    [string]$Commit,
    [string]$ScratchRoot,
    [string]$RepoUrl = 'https://github.com/amanthanvi/heimdall',
    [int]$TimeoutSeconds = 1800,
    [string]$WslDistro = '',
    [string]$ArgvDump = '',
    [string]$Label = 'windows-11-x86_64 (native msvc, local mode)',
    # ⟨M03 wave 6⟩ The milestone run (tests/native/m03/run-windows-local.ps1 passes m03): the run
    # directory's prefix, and m03's read-only time-service fact (m03-plan §4.3). ⟨M05⟩
    # tests/native/m05/run-windows-local.ps1 passes m05 (the run directory prefix only); ⟨M04⟩
    # tests/native/m04/run-windows-local.ps1 passes m04 (the prefix and the w32tm fact).
    # ⟨M06 W5⟩ tests/native/m06/run-windows-local.ps1 passes m06 (the prefix only) and -Feature.
    [ValidateSet('m02', 'm03', 'm04', 'm06', 'm05')][string]$Milestone = 'm02',
    # ⟨M06 W5⟩ A Cargo feature (m06 passes `iroh`): after the workspace build, the test targets
    # whose required-features name it are built natively too, one `cargo test -p <package>
    # --features <feature> --test <target>... --no-run` per package, and run with the others
    # against that build's own heimdall.exe (every other target keeps the default-feature
    # one). A package whose feature build fails is recorded per target as
    # `feature-blocked-<target>=<reason>` in host.txt and in skipped.txt (the evidence row is
    # blocked on it), and the run exits 6 when nothing else failed. Empty: nothing changes.
    [ValidatePattern('^[a-z0-9-]*$')][string]$Feature = '',
    # ⟨M06 W5c⟩ Comma-separated package names (m06 passes `heimdall-transport-iroh`), with
    # -Feature: each package's own unit tests are built with the feature too (`cargo test -p
    # <package> --features <feature> --lib --no-run`) and run as `<crate>-unit` in place of
    # the default-feature build's, which holds almost none of them. A package that does not
    # build is blocked as a feature target is, and its default-feature binary is not run.
    [ValidatePattern('^[a-z0-9,-]*$')][string]$FeatureUnit = '',
    [ValidateRange(0, 8)][int]$Jobs = 1,
    [switch]$SelfTest,
    [string]$Out = ''
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$BundleFormat = 'heimdall-m02-windows-local-bundle/1'
$BeginMarker = '-----BEGIN HEIMDALL M02 WINDOWS BUNDLE-----'
$EndMarker = '-----END HEIMDALL M02 WINDOWS BUNDLE-----'
$BundleFiles = @('tests.txt', 'commands.txt', 'host.txt', 'build.txt', 'skipped.txt', 'canary-scan.txt')

# ---------------------------------------------------------------------------------------------
# Pure helpers (exercised by -SelfTest)
# ---------------------------------------------------------------------------------------------

function New-RandomHex([int]$Bytes) {
    $b = [byte[]]::new($Bytes)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($b)
    return ([System.BitConverter]::ToString($b) -replace '-', '').ToLowerInvariant()
}

function Get-Sha256Hex([byte[]]$Data) {
    return ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData($Data)) -replace '-', '').ToLowerInvariant()
}

# A redaction rule: every form of Value is replaced by Label, case-insensitively, longest first;
# a Word rule (host names) only as a whole word.
function New-RedactionRule([string]$Value, [string]$Label, [switch]$Word) {
    [pscustomobject]@{ Value = $Value; Label = $Label; Word = [bool]$Word }
}

function Get-RedactionForms($Rules) {
    $forms = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $Rules) {
        if ([string]::IsNullOrEmpty($r.Value) -or $r.Value.Length -lt 2) { continue }
        $vs = [System.Collections.Generic.HashSet[string]]::new()
        [void]$vs.Add($r.Value)
        [void]$vs.Add($r.Value.Replace('\', '\\'))
        [void]$vs.Add($r.Value.Replace('\', '/'))
        if ($r.Value.Length -gt 2 -and $r.Value[1] -eq ':' -and [char]::IsLetter($r.Value[0])) {
            [void]$vs.Add('/mnt/' + [char]::ToLowerInvariant($r.Value[0]) + $r.Value.Substring(2).Replace('\', '/'))
        }
        foreach ($v in $vs) { $forms.Add([pscustomobject]@{ Form = $v; Label = $r.Label; Word = $r.Word }) }
    }
    return @($forms | Sort-Object -Property @{ Expression = { $_.Form.Length }; Descending = $true })
}

function Invoke-Redaction([string]$Text, $Rules) {
    foreach ($f in (Get-RedactionForms $Rules)) {
        $p = [regex]::Escape($f.Form)
        if ($f.Word) { $p = '(?<![A-Za-z0-9_])' + $p + '(?![A-Za-z0-9_])' }
        $label = $f.Label
        $Text = [regex]::Replace($Text, $p, { param($m) $label }, 'IgnoreCase')
    }
    # User and domain SIDs (local and Entra accounts), and non-loopback IPv4 addresses.
    $Text = [regex]::Replace($Text, 'S-1-(5-21|12-1)(-\d+){1,6}', 'S-1-<redacted>')
    # M05 W4: a dotted quad is an address only when every part is an octet (0-255), and never in the
    # value of a version fact (`<key>=` whose key names a version or a kernel, e.g. `wsl-version=`,
    # `wsl-kernel=6.6.87.2-microsoft-standard-WSL2`): those are versions, kept as evidence.
    $source = $Text
    $Text = [regex]::Replace($Text, '(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])', {
            param($m)
            if ($m.Value.StartsWith('127.') -or $m.Value -eq '0.0.0.0') { return $m.Value }
            if (@($m.Value.Split('.') | Where-Object { [int]$_ -gt 255 }).Count -gt 0) { return $m.Value }
            # The value of a version fact: the match's line (after an optional `fact ` prefix) is
            # `<key>=<value>` with a key that ends in `version`, `kernel`, `kernel-release` or `-V`
            # (case-insensitive: `wsl-version`, `wsl-kernel`, `git-version`, `sshd-V`). Only such a
            # key: an address in any other fact (`wsl-version-note=…`) is masked. (Inline, so the
            # runners that load Invoke-Redaction by name need no other helper.)
            $start = if ($m.Index -eq 0) { 0 } else { $source.LastIndexOf("`n", $m.Index - 1) + 1 }
            $key = [regex]::Match($source.Substring($start, $m.Index - $start), '^(?:fact )?([A-Za-z0-9_.-]+)=')
            if ($key.Success -and [regex]::IsMatch($key.Groups[1].Value, '(?:version|kernel|kernel-release|-v)$', 'IgnoreCase')) { return $m.Value }
            return '<addr>'
        })
    return $Text
}

# Canary values are masked before anything leaves the PC; the count is the finding.
function Get-CanaryCount([string]$Text) { return ([regex]::Matches($Text, 'HEIMDALL_CANARY_')).Count }
function Hide-Canary([string]$Text) { return [regex]::Replace($Text, 'HEIMDALL_CANARY_[A-Za-z0-9_]*', '<canary>') }

# The number of (file, value) pairs where a value is still present (whole word for a Word rule).
function Get-LeakCount([hashtable]$Files, $Rules) {
    $n = 0
    foreach ($r in $Rules) {
        if ([string]::IsNullOrEmpty($r.Value) -or $r.Value.Length -lt 2) { continue }
        $p = [regex]::Escape($r.Value)
        if ($r.Word) { $p = '(?<![A-Za-z0-9_])' + $p + '(?![A-Za-z0-9_])' }
        foreach ($k in $Files.Keys) { if ([regex]::IsMatch($Files[$k], $p, 'IgnoreCase')) { $n++ } }
    }
    return $n
}

# The libtest output of one target in the harness format m02-evidence.py reads.
function Format-TargetOutput([string]$Target, [string]$Output, [int]$ExitCode) {
    $o = $Output -replace "`r`n", "`n"
    if ($o.Length -gt 0 -and -not $o.EndsWith("`n")) { $o += "`n" }
    return "### $Target`n$o### $Target exit=$ExitCode`n"
}

function Format-CommandLine([int]$ExitCode, [string]$What) { return "exit ${ExitCode}: $What`n" }

# bundle.json (UTF-8, LF) and its gzip+base64 rendering, wrapped at 76 columns between markers
# with the payload's sha256.
function New-Bundle([hashtable]$Files, [hashtable]$Meta) {
    $sha = [ordered]@{}
    $ordered = [ordered]@{}
    foreach ($k in ($Files.Keys | Sort-Object)) {
        $ordered[$k] = $Files[$k]
        $sha[$k] = Get-Sha256Hex ([System.Text.Encoding]::UTF8.GetBytes($Files[$k]))
    }
    $doc = [ordered]@{ format = $BundleFormat }
    foreach ($k in ($Meta.Keys | Sort-Object)) { $doc[$k] = $Meta[$k] }
    $doc['files'] = $ordered
    $doc['sha256'] = $sha
    $json = ($doc | ConvertTo-Json -Depth 6 -Compress) + "`n"
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($json)
    $ms = [System.IO.MemoryStream]::new()
    $gz = [System.IO.Compression.GZipStream]::new($ms, [System.IO.Compression.CompressionLevel]::Optimal, $true)
    $gz.Write($bytes, 0, $bytes.Length)
    $gz.Dispose()
    $packed = $ms.ToArray()
    $b64 = [Convert]::ToBase64String($packed)
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add($BeginMarker)
    $lines.Add("sha256-gzip: $(Get-Sha256Hex $packed)")
    for ($i = 0; $i -lt $b64.Length; $i += 76) { $lines.Add($b64.Substring($i, [Math]::Min(76, $b64.Length - $i))) }
    $lines.Add($EndMarker)
    return [pscustomobject]@{ Json = $json; Text = (($lines -join "`n") + "`n") }
}

# Redact, mask and leak-scan every bundle file; returns the cleaned files and the counts.
function Protect-BundleFiles([hashtable]$Raw, $Rules) {
    $clean = @{}
    $canaries = 0
    foreach ($k in $Raw.Keys) {
        $t = Invoke-Redaction ([string]$Raw[$k]) $Rules
        $canaries += Get-CanaryCount $t
        $clean[$k] = Hide-Canary $t
    }
    $leaks = Get-LeakCount $clean $Rules
    return [pscustomobject]@{ Files = $clean; Canaries = $canaries; Leaks = $leaks }
}

# ---------------------------------------------------------------------------------------------
# ADR-0007 §12.38 item 2 (L02): the bundle's metadata is protected like the file bodies
# (redacted, canaries counted and masked, leaks counted), so nothing reaches bundle.json
# unprotected and every finding counts toward the run's result.
function Get-ProtectedMetadata([string]$Label, $Rules) {
    $p = Protect-BundleFiles @{ label = $Label } $Rules
    return [pscustomobject]@{ Label = $p.Files['label']; Canaries = $p.Canaries; Leaks = $p.Leaks }
}

# The overrides of the toolchain environment (rustup-init and the Cargo builds). ADR-0007
# §12.35 item 3 (N05): the toolchain homes and every temporary directory are in this run's
# scratch (TEMP/TMP for Windows tools, TMPDIR for MSYS-style ones), and Git reads no user or
# system configuration. ADR-0007 §12.43 item 2: the native MSVC test build keeps line tables
# only (CARGO_PROFILE_DEV_DEBUG / CARGO_PROFILE_TEST_DEBUG); with full debug info the program
# database of the largest test binary (heimdall-runtime `model_operations`) exceeds the MSVC
# linker's limit (LNK1140). The cross builds on the build host keep full debug info, which
# platform-tests.py reads test symbols from.
function Get-ToolEnvironmentOverrides([string]$RustupHome, [string]$CargoHome, [string]$GitConfig, [string]$Tmp) {
    return @{ RUSTUP_HOME = $RustupHome; CARGO_HOME = $CargoHome; GIT_CONFIG_NOSYSTEM = '1'; GIT_CONFIG_GLOBAL = $GitConfig; TEMP = $Tmp; TMP = $Tmp; TMPDIR = $Tmp
        CARGO_PROFILE_DEV_DEBUG = 'line-tables-only'; CARGO_PROFILE_TEST_DEBUG = 'line-tables-only' }
}

# ⟨M04 Windows fix round; ADR-0010 §11⟩ The icacls arguments that give the run's own root the
# stock profile list, protected: full control, inherited by files and subdirectories, for the
# user, SYSTEM and Administrators only. Every directory a test creates under it (TEMP and TMP
# point inside it) then inherits what a stock %LOCALAPPDATA% gives, whatever the host profile
# carries (sandboxing tools add principals there), so the suites' results do not depend on it.
# Only the directory this run created is changed.
function Get-StockProfileGrantArguments([string]$Dir, [string]$UserSid) {
    return @($Dir, '/inheritance:r', '/grant:r', "*${UserSid}:(OI)(CI)F", '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
}

# ⟨M04 Windows fix round 5⟩ What becomes of HKCU\Software\HeimdallTest, the parent of the
# tests' scratch registry keys, at the end of a run: 'absent'; 'remove' when it has no subkey
# and no value; 'nonempty-kept' otherwise (a key another run still uses, or a value).
function Get-ScratchParentAction([bool]$Exists, [int]$SubKeyCount, [int]$ValueCount) {
    if (-not $Exists) { return 'absent' }
    if ($SubKeyCount -eq 0 -and $ValueCount -eq 0) { return 'remove' }
    return 'nonempty-kept'
}

# ⟨M04 Windows fix round 5⟩ Remove HKCU\Software\HeimdallTest when it is empty
# (Get-ScratchParentAction), never recursively: RegistryKey.DeleteSubKey (RegDeleteKeyEx)
# refuses a key that has subkeys. Returns heimdalltest-parent's value: absent, empty-removed
# or nonempty-kept.
function Remove-EmptyHeimdallTestParent {
    $software = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software', $true)
    if ($null -eq $software) { return 'absent' }
    try {
        $key = $software.OpenSubKey('HeimdallTest', $false)
        $action = if ($null -eq $key) { Get-ScratchParentAction $false 0 0 } else {
            try { Get-ScratchParentAction $true $key.SubKeyCount $key.ValueCount } finally { $key.Dispose() }
        }
        if ($action -ne 'remove') { return $action }
        try { $software.DeleteSubKey('HeimdallTest', $false) } catch { return 'nonempty-kept' }
        $left = $software.OpenSubKey('HeimdallTest', $false)
        if ($null -eq $left) { return 'empty-removed' }
        $left.Dispose()
        return 'nonempty-kept'
    } finally { $software.Dispose() }
}

# How many of the given files contain a carriage return (0 when every one is LF-only; a file
# that cannot be read counts as one).
function Get-CrlfFileCount([string[]]$Paths) {
    $n = 0
    foreach ($p in $Paths) {
        try { if ([System.Array]::IndexOf([System.IO.File]::ReadAllBytes($p), [byte]13) -ge 0) { $n++ } } catch { $n++ }
    }
    return $n
}

# What the end-of-run stop step (`echo "stop=$(hm2_stop_recorded ...)"` in WSL) answered: the
# word after `<Key>=` (default `stop=`; the strict sshd's is `stopstrict=`) on the first such
# line (`none`, `stopped`, `gone`, `mismatch` or `still-running`), or `no answer` when WSL gave
# no such line.
function Get-SshdAtEnd([string]$Output, [string]$Key = 'stop') {
    $line = ($Output -split "`n") | ForEach-Object { $_.Trim() } | Where-Object { $_ -like "$Key=*" } | Select-Object -First 1
    if ($null -eq $line) { return 'no answer' }
    $word = $line.Substring($Key.Length + 1).Trim()
    if ($word) { return $word } else { return 'no answer' }
}

# ADR-0007 §12.47 item 8 (WU-0): the fixture sshds in WSL scratch. The default one serves
# `MaxAuthTries 6`; the strict one, in its own directory with its own authorized-keys file and
# log, serves `MaxAuthTries 3` (heimdall-testkit's LoopbackSshd selects it for a config with
# max_auth_tries 3 and refuses any other value). Arguments: the WSL scratch directory, then the
# Windows paths of the authorized-keys file and log of the default and of the strict sshd.
# ⟨M03 wave 4, W4-N01⟩ The default sshd also reads the enrollment registry
# `<WSL scratch>/registry/authorized_keys` (owner-only, on the WSL file system: a drvfs path
# reads `drwxrwxrwx` and the enrollment scripts refuse it), reported as `registry=` (its
# Windows path) and `registryremote=` (as the WSL account names it), exported as
# HM_FIXTURE_SSHD_REGISTRY and HM_FIXTURE_SSHD_REGISTRY_REMOTE.
function Get-SshdStartScript {
    return @'
set -u
d=$1
ak=$(wslpath -u "$2")
lg=$(wslpath -u "$3")
aks=$(wslpath -u "$4")
lgs=$(wslpath -u "$5")
# M05 W4: the sshd logs live on the WSL file system when Windows can name them there (log= and
# strictlog=, their Windows paths): concurrent sshd children appending to one drvfs file lost
# a line (two simultaneous logins left one Accepted line). Otherwise the drvfs paths, as before.
if (umask 077 && : >"$d/sshd.log" && : >"$d/sshd_strict.log") &&
    lw=$(wslpath -w "$d/sshd.log" 2>/dev/null) && lws=$(wslpath -w "$d/sshd_strict.log" 2>/dev/null); then
    lg=$d/sshd.log
    lgs=$d/sshd_strict.log
    echo "log=$lw"
    echo "strictlog=$lws"
fi
hm2_sanitize_env >/dev/null
if hm2_sshd_start "$d/sshd" "$ak" "$lg" 6 "$d/registry/authorized_keys"; then
    p1=$HM2_SSHD_PID
    echo "port=$HM2_SSHD_PORT"
    echo "hostkey=$HM2_SSHD_HOSTKEY"
    rw=$(wslpath -w "$d/registry/authorized_keys" 2>/dev/null) && echo "registry=$rw"
    echo "registryremote=$d/registry/authorized_keys"
    p2=""
    if hm2_sshd_start "$d/sshd-strict" "$aks" "$lgs" 3; then
        p2=$HM2_SSHD_PID
        echo "strictport=$HM2_SSHD_PORT"
        echo "stricthostkey=$HM2_SSHD_HOSTKEY"
    else
        echo "strictwhy=$HM2_SSHD_WHY"
    fi
    echo "ready=1"
    wait "$p1" $p2
else
    echo "why=$HM2_SSHD_WHY"
fi
'@
}

# The end-of-run stop of both sshds, each by its recorded PID, start time and configuration
# path (hm2_stop_recorded). Argument: the WSL scratch directory.
function Get-SshdStopScript {
    return 'echo "stop=$(hm2_stop_recorded "$1/sshd")"; echo "stopstrict=$(hm2_stop_recorded "$1/sshd-strict")"'
}

# Whether the strict sshd is accounted for at the end: stopped or gone, or `none` (no record)
# when it never reported starting.
function Test-StrictSshdAtEndOk([string]$AtEnd, [bool]$Started) {
    return ((Test-SshdAtEndOk $AtEnd) -or ($AtEnd -eq 'none' -and -not $Started))
}

# An account name the fixture can write as `User <name>` unquoted (heimdall-testkit
# sshd::is_plain_account): ASCII letters, digits, `.`, `_`, `-`, not starting with `-`, at most
# 64 characters.
function Test-PlainAccount([string]$Name) {
    return ($Name -cmatch '^(?!-)[A-Za-z0-9._-]{1,64}$')
}

# M05 W4: the sshd logs the tests read. The WSL file system's (log= and strictlog=, Windows paths
# the start script reported) when both are there, since concurrent sshd children appending to
# one drvfs file lose lines; otherwise the drvfs paths under the run directory.
function Select-SshdLogs([hashtable]$Fx, [string]$Log, [string]$LogStrict) {
    if ($Fx.ContainsKey('log') -and $Fx['log'] -and $Fx.ContainsKey('strictlog') -and $Fx['strictlog']) {
        return @{ Log = $Fx['log']; Strict = $Fx['strictlog']; Fact = 'on the WSL file system (concurrent appends to a drvfs file lose lines)' }
    }
    return @{ Log = $Log; Strict = $LogStrict; Fact = 'on drvfs under the run directory (the WSL paths were not reported)' }
}

# The test environment's HM_FIXTURE_SSHD_* variables: none unless the default sshd is reachable
# from Windows; the strict sshd's only when it is reachable too; HM_FIXTURE_SSHD_USER (the WSL
# account the non-root sshds authenticate) only when it is a plain account name.
function Get-FixtureEnvironment([hashtable]$Fx, [bool]$Reachable, [bool]$StrictReachable, [string]$Ak, [string]$Log, [string]$AkStrict, [string]$LogStrict, [string]$Account) {
    $e = @{}
    if (-not $Reachable) { return $e }
    $e['HM_FIXTURE_SSHD_HOST'] = '127.0.0.1'
    $e['HM_FIXTURE_SSHD_PORT'] = $Fx['port']
    $e['HM_FIXTURE_SSHD_HOST_KEY'] = $Fx['hostkey']
    $e['HM_FIXTURE_SSHD_AUTHORIZED_KEYS'] = $Ak
    $e['HM_FIXTURE_SSHD_LOG'] = $Log
    if ($StrictReachable) {
        $e['HM_FIXTURE_SSHD_STRICT_PORT'] = $Fx['strictport']
        $e['HM_FIXTURE_SSHD_STRICT_HOST_KEY'] = $Fx['stricthostkey']
        $e['HM_FIXTURE_SSHD_STRICT_AUTHORIZED_KEYS'] = $AkStrict
        $e['HM_FIXTURE_SSHD_STRICT_LOG'] = $LogStrict
    }
    if (Test-PlainAccount $Account) { $e['HM_FIXTURE_SSHD_USER'] = $Account }
    # ⟨W4-N01⟩ The enrollment registry: both paths or neither.
    if ($Fx['registry'] -and $Fx['registryremote'] -and ([string]$Fx['registryremote']).StartsWith('/')) {
        $e['HM_FIXTURE_SSHD_REGISTRY'] = $Fx['registry']
        $e['HM_FIXTURE_SSHD_REGISTRY_REMOTE'] = $Fx['registryremote']
    }
    return $e
}

# The run's redaction rules (step 7). The WSL account is personal data like the Windows user
# (ADR-0007 §12.47 item 8): it is exported to the tests as HM_FIXTURE_SSHD_USER, so it is
# redacted as <wsluser> and leak-scanned in every saved file, as a substring.
function Get-RunRedactionRules($Wv, [string]$Run, [string]$UserProfile, [string]$UserName, [string]$ComputerName, [string]$DnsHostName) {
    $w = if ($Wv) { $Wv } else { @{} }
    return @(
        (New-RedactionRule $UserProfile '<winhome>'),
        (New-RedactionRule ([string]$w['wslhome']) '<wslhome>'),
        (New-RedactionRule $UserName '<winuser>'),
        (New-RedactionRule ([string]$w['wsluser']) '<wsluser>'),
        (New-RedactionRule $ComputerName '<winhost>' -Word),
        (New-RedactionRule $DnsHostName '<winhost>' -Word),
        (New-RedactionRule ([string]$w['wslhost']) '<wslhost>' -Word),
        (New-RedactionRule $Run '<run>')
    )
}

# Whether that answer proves no fixture sshd of this run is left running: only `stopped` (it
# was signalled and is gone) and `gone` (it had already exited). `mismatch` (the recorded
# process was not recognised, so it was not signalled), `still-running`, `none` (no usable
# record) and `no answer` all leave it unaccounted for.
function Test-SshdAtEndOk([string]$AtEnd) {
    return ($AtEnd -eq 'stopped' -or $AtEnd -eq 'gone')
}

# ADR-0007 §12.44 item 2: the Ctrl-C disposition the pseudoconsole driver inherited, from its
# report's facts."ctrl-c-inherited": `ignored` or `processed`; anything else (no report, not JSON,
# no such fact, another value) is `unknown`. The driver creates heimdall with Ctrl-C processing
# restored either way; the fact says what the run's own process environment passed down.
function Get-CtrlCInheritedFact([string]$ReportJson) {
    if ([string]::IsNullOrWhiteSpace($ReportJson)) { return 'unknown (no driver report)' }
    try { $doc = $ReportJson | ConvertFrom-Json -AsHashtable } catch { return 'unknown (the driver report is not JSON)' }
    $v = $null
    if ($doc -is [System.Collections.IDictionary] -and $doc['facts'] -is [System.Collections.IDictionary]) { $v = $doc['facts']['ctrl-c-inherited'] }
    if ($v -is [string] -and ($v -ceq 'ignored' -or $v -ceq 'processed')) { return $v }
    return 'unknown (the driver report has no ctrl-c-inherited fact)'
}

# ⟨M03 E5⟩ The bound on draining a child's stdout and stderr once it has ended (Invoke-Bounded).
$script:DrainSeconds = 60

# ⟨M03 E5⟩ Copy a pipe into memory as it arrives, so what was read survives a drain that does
# not finish (a process the child started still holds the pipe).
function Start-PipeCopy([System.IO.Stream]$Stream) {
    $buffer = [System.IO.MemoryStream]::new()
    return [pscustomobject]@{ Stream = $Stream; Buffer = $buffer; Task = $Stream.CopyToAsync($buffer) }
}

# ⟨M03 E5⟩ Wait for a pipe copy until DEADLINE (UTC); $true when it reached the end of the pipe.
function Wait-PipeCopy($Copy, [DateTime]$Deadline) {
    $ms = [Math]::Max(0, [int]($Deadline - [DateTime]::UtcNow).TotalMilliseconds)
    try { return $Copy.Task.Wait($ms) } catch { return $true }
}

# ⟨M03 E5⟩ What a pipe copy read (UTF-8), its pipe closed first when the copy is unfinished.
function Close-PipeCopy($Copy) {
    if (-not $Copy.Task.IsCompleted) {
        try { $Copy.Stream.Dispose() } catch {}
        try { [void]$Copy.Task.Wait(5000) } catch {}
    }
    return [System.Text.Encoding]::UTF8.GetString($Copy.Buffer.ToArray())
}

# ⟨M03 E5⟩ The role of a heimdall process from its command line, as a fixed word (the command
# line itself is never recorded): runtime (`service run`), issuer-child (`internal issuer`) or
# other.
function Get-HeimdallRole([string]$CommandLine) {
    if ($CommandLine -match '(^|\s)service\s+run(\s|$)') { return 'runtime' }
    if ($CommandLine -match '(^|\s)internal\s+issuer(\s|$)') { return 'issuer-child' }
    return 'other'
}

# ⟨M03 E5⟩ Whether IMAGE lies under ROOT (both full paths; case-insensitive, as on Windows).
function Test-UnderRoot([string]$Image, [string]$Root) {
    if ([string]::IsNullOrEmpty($Image) -or [string]::IsNullOrEmpty($Root)) { return $false }
    $r = $Root.TrimEnd('\', '/') + '\'
    return $Image.StartsWith($r, [StringComparison]::OrdinalIgnoreCase)
}

# ⟨M03 E5⟩ Whether a process whose parent is PARENT (a process record, or $null when no process
# has that PID) and which was created at CREATED is an orphan: no parent, or a parent created
# after it (its PID was reused).
function Test-ParentGone($Parent, [DateTime]$Created) {
    return ($null -eq $Parent) -or ($Parent.CreationDate -gt $Created)
}

# ⟨M03 E5⟩ The leftover heimdall*.exe processes of this run: image under ROOT, parent gone.
# Windows only (Win32_Process); nonsecret fields only.
function Get-LeftoverHeimdall([string]$Root) {
    if (-not $IsWindows) { return @() }
    $out = @()
    foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name LIKE 'heimdall%.exe'" -ErrorAction SilentlyContinue)) {
        if (-not (Test-UnderRoot ([string]$p.ExecutablePath) $Root)) { continue }
        $parent = Get-CimInstance Win32_Process -Filter "ProcessId = $([int]$p.ParentProcessId)" -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not (Test-ParentGone $parent $p.CreationDate)) { continue }
        $out += [pscustomobject]@{ Pid = [int]$p.ProcessId; Ppid = [int]$p.ParentProcessId; Created = $p.CreationDate; Role = (Get-HeimdallRole ([string]$p.CommandLine)) }
    }
    return $out
}

# ⟨M03 E5⟩ Stop each leftover by its exact PID after re-reading it: the same PID with the same
# creation time, else it is left alone (it ended, or the PID now names another process).
# ⟨M03 E7⟩ An empty sweep reaches here as $null (a function's empty output), which `@()`
# would turn into one $null element: only leftover records are taken. READER re-reads a PID
# (the Win32_Process record, or $null when no process has it; the self-test passes its own).
function Stop-LeftoverHeimdall($Leftovers, [scriptblock]$Reader = { param($Id) Get-CimInstance Win32_Process -Filter "ProcessId = $Id" -ErrorAction SilentlyContinue | Select-Object -First 1 }) {
    $done = @()
    foreach ($l in @($Leftovers | Where-Object { $null -ne $_ -and $null -ne $_.PSObject.Properties['Pid'] })) {
        $now = & $Reader $l.Pid
        $outcome = 'gone'
        if ($null -ne $now -and $null -ne $now.PSObject.Properties['CreationDate'] -and $now.CreationDate -eq $l.Created) {
            try { Stop-Process -Id $l.Pid -Force -ErrorAction Stop; $outcome = 'stopped' } catch { $outcome = 'stop-failed' }
        }
        $done += [pscustomobject]@{ Pid = $l.Pid; Ppid = $l.Ppid; Created = $l.Created; Role = $l.Role; Outcome = $outcome }
    }
    return $done
}

# ⟨M03 E5⟩ One leftover as recorded.
function Format-Leftover($L) {
    return "pid $($L.Pid) parent $($L.Ppid) created $($L.Created.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) $($L.Role) $($L.Outcome)"
}

# Start a program (no shell) with an environment; returns the handle the functions below take.
function Start-Bounded([string]$File, [string[]]$Arguments, [hashtable]$Environment, [string]$Cwd, [int]$Seconds, [string]$StdIn = $null) {
    $psi = [System.Diagnostics.ProcessStartInfo]::new($File)
    foreach ($a in $Arguments) { $psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true
    $psi.WorkingDirectory = $Cwd
    if ($null -ne $Environment) {
        $psi.Environment.Clear()
        foreach ($k in $Environment.Keys) { $psi.Environment[$k] = $Environment[$k] }
    }
    $began = [DateTime]::UtcNow
    $p = [System.Diagnostics.Process]::Start($psi)
    $o = Start-PipeCopy $p.StandardOutput.BaseStream
    $e = Start-PipeCopy $p.StandardError.BaseStream
    if ($null -ne $StdIn) { $p.StandardInput.Write(($StdIn -replace "`r`n", "`n")) }
    $p.StandardInput.Close()
    return [pscustomobject]@{ P = $p; O = $o; E = $e; Seconds = $Seconds; Began = $began; EndBy = $began.AddSeconds($Seconds); TimedOut = $false; DrainBy = $null }
}

# Whether the program ended and its pipes are drained, without waiting for either. At its timeout
# the process tree it started is killed through its own handle. ⟨M03 E5⟩ The drain is bounded: a
# process the child started may still hold the pipes.
function Test-BoundedReady($Handle) {
    if ($null -eq $Handle.DrainBy) {
        if (-not $Handle.P.HasExited) {
            if ([DateTime]::UtcNow -lt $Handle.EndBy) { return $false }
            $Handle.TimedOut = $true
            $Handle.P.Kill($true)
            [void]$Handle.P.WaitForExit(30000)
        }
        $Handle.DrainBy = [DateTime]::UtcNow.AddSeconds($script:DrainSeconds)
    }
    return (($Handle.O.Task.IsCompleted -and $Handle.E.Task.IsCompleted) -or [DateTime]::UtcNow -ge $Handle.DrainBy)
}

# Whether an ended program calls for a leftover sweep: it timed out, or something still holds its pipes.
function Test-BoundedNeedsSweep($Handle) {
    return ($Handle.TimedOut -or -not ($Handle.O.Task.IsCompleted -and $Handle.E.Task.IsCompleted))
}

# The result of a program Test-BoundedReady reported ended: exit code and output. With
# LEFTOVERROOT, a program that needs it gets the leftover sweep and one more bounded drain.
function Receive-Bounded($Handle, [string]$LeftoverRoot = $null) {
    $o = $Handle.O
    $e = $Handle.E
    $p = $Handle.P
    $drained = $o.Task.IsCompleted -and $e.Task.IsCompleted
    $leftovers = @()
    if ($LeftoverRoot -and (Test-BoundedNeedsSweep $Handle)) {
        $leftovers = @(Stop-LeftoverHeimdall (Get-LeftoverHeimdall $LeftoverRoot))
        if (-not $drained) {
            $deadline = [DateTime]::UtcNow.AddSeconds($script:DrainSeconds)
            $drained = (Wait-PipeCopy $o $deadline) -and (Wait-PipeCopy $e $deadline)
        }
    }
    $code = if ($Handle.TimedOut -or -not $p.HasExited) { 124 } else { $p.ExitCode }
    $text = (Close-PipeCopy $o) + (Close-PipeCopy $e)
    if ($Handle.TimedOut) { $text += "`n(timed out after $($Handle.Seconds) s; the process tree this run started was stopped)`n" }
    if (-not $drained) { $text += "`n(its output pipes were still open $($script:DrainSeconds) s after it ended: a process it started outlived it; what was read is kept)`n" }
    foreach ($l in $leftovers) { $text += "(leftover: $(Format-Leftover $l))`n" }
    $p.Dispose()
    return [pscustomobject]@{ Code = $code; Output = $text; TimedOut = $Handle.TimedOut; Drained = $drained; Leftovers = $leftovers }
}

# Run a program (no shell) with an environment and a timeout, and wait for it.
function Invoke-Bounded([string]$File, [string[]]$Arguments, [hashtable]$Environment, [string]$Cwd, [int]$Seconds, [string]$StdIn = $null, [string]$LeftoverRoot = $null) {
    $h = Start-Bounded $File $Arguments $Environment $Cwd $Seconds $StdIn
    [void]$h.P.WaitForExit($Seconds * 1000)
    if (-not (Test-BoundedReady $h)) {
        [void]((Wait-PipeCopy $h.O $h.DrainBy) -and (Wait-PipeCopy $h.E $h.DrainBy))
    }
    return Receive-Bounded $h $LeftoverRoot
}

# Parallel test jobs
# ---------------------------------------------------------------------------------------------
# Every test of these holds its job's harness sshd (its registry) for its whole run, some for
# over a minute: one thread per process keeps every wait for the harness lease short of
# LoopbackSshd's 600 s bound (M03 wave 4, W4-N01; M05 W4), and the tests are split into one
# process per job instead.
$ShardTargets = @('e2e_enroll_m03', 'e2e_exit_m05')
# These run alone. Their tests assert that something took under 1 to 3 seconds, or (integration_doctor
# and e2e_m07_powershell_hook) failed beside other targets on a busy PC and passed alone.
$SerialTargets = @('adversarial_agent_frames', 'integration_doctor', 'e2e_m07_powershell_hook', 'heimdall-unit', 'heimdall_ipc-unit', 'heimdall_localenv-unit',
    'heimdall_runtime-unit', 'heimdall_transport_iroh-unit')
# The slowest targets, slowest first (m08/exit-89ac7ffc): started first, so none is left to run
# alone at the end. An unlisted or missing name changes the order only.
$SlowTargets = @('e2e_exit_m05', 'e2e_exit_m03', 'e2e_enroll_m03', 'integration_managed_signer', 'integration_projection_git',
    'model_operations', 'integration_issuer_child', 'model_revocation', 'integration_store')

function Get-JobCount([int]$Requested, [int]$Processors) {
    if ($Requested -gt 0) { return $Requested }
    return [Math]::Max(1, [Math]::Min(6, [Math]::Floor($Processors / 4)))
}

# The test names of `<binary> --list --format terse` ("<name>: test"), in its order.
function Get-ListedTests([string]$Output) {
    return @($Output -split "`r?`n" | ForEach-Object { if ($_ -cmatch '^(\S+): test$') { $Matches[1] } })
}

# How many tests libtest said it was starting, over every `running N tests` line of OUTPUT.
function Get-StartedTestCount([string]$Output) {
    $n = 0
    foreach ($m in [regex]::Matches($Output, '(?m)^running (\d+) tests?\r?$')) { $n += [int]$m.Groups[1].Value }
    return $n
}

# NAMES dealt round-robin into at most COUNT lists, none empty: every name in exactly one.
function Split-Shards([string[]]$Names, [int]$Count) {
    $n = [Math]::Max(1, [Math]::Min($Count, $Names.Count))
    $shards = @(for ($i = 0; $i -lt $n; $i++) { , [System.Collections.Generic.List[string]]::new() })
    for ($i = 0; $i -lt $Names.Count; $i++) { $shards[$i % $n].Add($Names[$i]) }
    return , $shards
}

# Run every unit, at most one per slot, each started as soon as a slot is free. START gets
# (unit, slot index) and returns its handle; READY gets a handle and says without blocking
# whether it ended; FINISH gets (unit, handle). A handle for which NEEDSQUIET is true is
# finished only once nothing else runs, and nothing new starts before that.
function Invoke-UnitPool($Units, [int]$Slots, [scriptblock]$Start, [scriptblock]$Ready, [scriptblock]$NeedsQuiet, [scriptblock]$Finish) {
    $queue = [System.Collections.Generic.Queue[object]]::new()
    foreach ($u in $Units) { $queue.Enqueue($u) }
    $running = [object[]]::new($Slots)
    $held = [System.Collections.Generic.List[object]]::new()
    while ($true) {
        $busy = 0
        for ($i = 0; $i -lt $Slots; $i++) {
            if ($null -ne $running[$i] -and (& $Ready $running[$i].Handle)) {
                $e = $running[$i]
                $running[$i] = $null
                if (& $NeedsQuiet $e.Handle) { $held.Add($e) } else { & $Finish $e.Unit $e.Handle }
            }
            if ($null -eq $running[$i] -and $held.Count -eq 0 -and $queue.Count -gt 0) {
                $u = $queue.Dequeue()
                $running[$i] = [pscustomobject]@{ Unit = $u; Handle = (& $Start $u $i) }
            }
            if ($null -ne $running[$i]) { $busy++ }
        }
        if ($busy -eq 0) {
            foreach ($e in $held) { & $Finish $e.Unit $e.Handle }
            $held.Clear()
            if ($queue.Count -eq 0) { return }
            continue
        }
        Start-Sleep -Milliseconds 50
    }
}

# ⟨M06 W5⟩ -Feature helpers
# ---------------------------------------------------------------------------------------------

# The test targets of `cargo metadata` output whose required-features name Feature: an ordered
# map package -> [target], both sorted. A name outside [A-Za-z0-9_-] is refused.
function Get-FeatureTargets([string]$MetadataJson, [string]$Feature) {
    $out = [ordered]@{}
    $meta = $MetadataJson | ConvertFrom-Json
    foreach ($pkg in @($meta.packages | Sort-Object -Property name)) {
        $names = @()
        foreach ($t in @($pkg.targets)) {
            $req = @()
            if ($t.PSObject.Properties.Name -contains 'required-features' -and $null -ne $t.'required-features') { $req = @($t.'required-features') }
            if (@($t.kind) -contains 'test' -and $req -contains $Feature) { $names += [string]$t.name }
        }
        if ($names.Count -eq 0) { continue }
        foreach ($n in @([string]$pkg.name) + $names) { if ($n -notmatch '^[A-Za-z0-9_-]+$') { throw 'a package or target name is not [A-Za-z0-9_-]' } }
        $out[[string]$pkg.name] = @($names | Sort-Object -Unique)
    }
    return $out
}

# ⟨M06 W5c⟩ -FeatureUnit as an ordered map {package: its unit target's name, `<crate>-unit`}.
function Get-FeatureUnitNames([string]$FeatureUnit) {
    $out = [ordered]@{}
    foreach ($pkg in ($FeatureUnit -split ',' | Where-Object { $_ } | Sort-Object -Unique)) {
        if ($pkg -notmatch '^[a-z0-9][a-z0-9-]*$') { throw 'a feature unit package has an unexpected name' }
        $out[$pkg] = ($pkg -replace '-', '_') + '-unit'
    }
    return $out
}

# ⟨M06 W5c⟩ The unit-test executable of the lib target Crate in a cargo JSON build output
# ('' when the build produced none).
function Get-LibTestExecutable([string]$Output, [string]$Crate) {
    foreach ($line in ($Output -split "`n")) {
        if (-not $line.StartsWith('{')) { continue }
        $m = $null
        try { $m = $line | ConvertFrom-Json } catch { continue }
        if ($m.reason -eq 'compiler-artifact' -and $m.executable -and $m.profile.test -and $m.target.name -eq $Crate -and $m.target.kind -contains 'lib') {
            return [pscustomobject]@{ Exe = [string]$m.executable; Cwd = (Split-Path -Parent $m.manifest_path) }
        }
    }
    return $null
}

# ⟨M07 W8⟩ Observation lines (no pass/fail rule reads them): the `other keys offered: <n>` lines
# the Windows A01 and A11 rows print (ADR-0007 §12.52), as `other-keys-offered-<tag>` facts, in
# the order they appear; a tag that printed none is not listed.
function Get-OtherKeysOffered([string]$Text) {
    $facts = [ordered]@{}
    foreach ($m in [regex]::Matches($Text, '(?m)^(a01|a11) console: other keys offered: (\d+)\r?$')) {
        $facts["other-keys-offered-$($m.Groups[1].Value)"] = $m.Groups[2].Value
    }
    return $facts
}

# Why a feature build is blocked: cargo's real exit code and its first error line (one line,
# bounded), as lib.sh m02_feature_build words it.
function Get-FeatureBlockReason([string]$Feature, [string]$Package, [int]$Code, [string]$Output) {
    $first = @(($Output -replace "`r", '') -split "`n" | Where-Object { $_ -match '^error' } | Select-Object -First 1)
    $line = if ($first.Count -gt 0) { ($first[0] -replace "`t", ' ') } else { 'no error line in the build log' }
    if ($line.Length -gt 240) { $line = $line.Substring(0, 240) }
    return "the $Feature-feature build of $Package failed (cargo exit $Code): $line"
}

# ---------------------------------------------------------------------------------------------
# -SelfTest: the helpers on synthetic data (no host, no network, no toolchain)
# ---------------------------------------------------------------------------------------------

function Invoke-SelfTest([string]$OutDir) {
    $script:stPass = 0
    $script:stFail = 0
    function Check([string]$Name, [bool]$Ok) {
        if ($Ok) { Write-Host "ok   $Name"; $script:stPass++ } else { Write-Host "FAIL $Name"; $script:stFail++ }
    }
    $rules = @(
        (New-RedactionRule 'C:\Users\fixtureuser' '<winhome>'),
        (New-RedactionRule '/home/wslfixture' '<wslhome>'),
        (New-RedactionRule 'fixtureuser' '<winuser>'),
        (New-RedactionRule 'wslfixture' '<wsluser>'),
        (New-RedactionRule 'FIXTUREHOST' '<winhost>' -Word),
        (New-RedactionRule 'mac' '<wslhost>' -Word)
    )
    $text = "home C:\Users\fixtureuser\x and C:\\Users\\fixtureuser and c:/users/FIXTUREUSER/y and /mnt/c/Users/fixtureuser/z`n" +
        "wsl /home/wslfixture/a user wslfixture host FIXTUREHOST fqdn fixturehost.example`n" +
        "short host mac on macOS, mac-1, xmac`n" +
        "sid S-1-5-21-1111111111-2222222222-3333333333-1001 entra S-1-12-1-111-222-333-444 system S-1-5-18`n" +
        "addr 203.0.113.9 loop 127.0.0.1 any 0.0.0.0 version 1.2.3.4.5`n" +
        "wsl-version=WSL version: 2.6.1.0`nwsl-kernel=6.6.87.2-microsoft-standard-WSL2`nfact kernel-release=6.6.87.2`n" +
        "route=10.1.2.3 next 6.6.87.2 bad 999.1.1.1`nwsl-version-note=via 198.51.100.7`n" +
        "canary " + ("HEIMDALL_" + "CANARY_") + "selftest_value_1 end`n"
    $r = Invoke-Redaction $text $rules
    Check 'R01 the Windows home in its backslash, doubled, slash and /mnt forms, any case' (-not ($r -match '(?i)fixtureuser') -and ([regex]::Matches($r, '<winhome>')).Count -ge 4)
    Check 'R02 the WSL home and user' ($r.Contains('<wslhome>/a') -and $r.Contains('user <wsluser>'))
    Check 'R03 host names as whole words only (inside another word they stay)' ($r.Contains('host <winhost> fqdn <winhost>.example') -and $r.Contains('<wslhost> on macOS, <wslhost>-1, xmac'))
    Check 'R04 user and Entra SIDs masked, a well-known SID kept' ($r.Contains('sid S-1-<redacted>') -and $r.Contains('entra S-1-<redacted>') -and $r.Contains('S-1-5-18') -and -not $r.Contains('3333333333'))
    Check 'R05 non-loopback IPv4 masked, loopback and any kept, version numbers untouched' ($r.Contains('addr <addr>') -and $r.Contains('127.0.0.1') -and $r.Contains('0.0.0.0') -and $r.Contains('1.2.3.4.5'))
    Check 'R05b a version fact keeps its version-shaped value (WSL version, kernel release); elsewhere a dotted quad of octets is an address, one with a part over 255 is not' (
        $r.Contains("wsl-version=WSL version: 2.6.1.0`n") -and $r.Contains("wsl-kernel=6.6.87.2-microsoft-standard-WSL2`n") -and $r.Contains("fact kernel-release=6.6.87.2`n") -and
        $r.Contains('route=<addr> next <addr> bad 999.1.1.1') -and $r.Contains('wsl-version-note=via <addr>'))
    $p = Protect-BundleFiles @{ 'tests.txt' = $text } $rules
    Check 'R06 a canary is counted and its value masked' ($p.Canaries -eq 1 -and $p.Files['tests.txt'].Contains('canary <canary> end') -and -not $p.Files['tests.txt'].Contains('HEIMDALL_CANARY_'))
    Check 'R07 nothing redacted is left (leak scan 0)' ($p.Leaks -eq 0)
    Check 'R08 the leak scan finds a value that is still there' ((Get-LeakCount @{ a = 'x fixtureuser y'; b = 'macOS' } $rules) -eq 1)
    $t = (Format-TargetOutput 'model_setup' "running 2 tests`r`ntest a ... ok`r`ntest b ... FAILED`r`n" 101)
    Check 'T01 target output in the harness format, CRLF normalized' ($t -eq "### model_setup`nrunning 2 tests`ntest a ... ok`ntest b ... FAILED`n### model_setup exit=101`n")
    Check 'T02 a command line with its real exit code' ((Format-CommandLine 3 'step') -eq "exit 3: step`n")
    $files = @{}
    foreach ($f in $BundleFiles) { $files[$f] = '' }
    $files['tests.txt'] = $p.Files['tests.txt'] + $t +
        (Format-TargetOutput 'e2e_cli_m02' "running 1 test`ntest json::u ... ok`n`nsuccesses:`n`n---- json::u stdout ----`nobservation selftest=1`n" 0)
    $files['commands.txt'] = (Format-CommandLine 0 'clone at the exit commit') + (Format-CommandLine 101 'every test binary')
    $files['host.txt'] = "os=Microsoft Windows [Version 10.0.26100.1000] on FIXTUREHOST`nssh-V-inbox=OpenSSH_for_Windows_0.0p0 (exit 0)`ngit-version-windows=git version 0.0.0.windows.1`n"
    $files['canary-scan.txt'] = "canary-prefix occurrences in saved output: $($p.Canaries)`n"
    # Every file goes through the same protection as in a real run.
    $files = (Protect-BundleFiles $files $rules).Files
    Check 'R09 every result file is protected (the host name in host.txt too)' ($files['host.txt'].Contains('on <winhost>'))
    $sg = Get-StockProfileGrantArguments 'S\run' 'S-1-5-21-1-2-3-1001'
    Check 'A01 the run root''s stock list: protected, full control inherited by files and subdirectories, the user, SYSTEM and Administrators only (ADR-0010 §11)' (
        ($sg -join ' ') -ceq 'S\run /inheritance:r /grant:r *S-1-5-21-1-2-3-1001:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F')
    $te = Get-ToolEnvironmentOverrides 'S\rustup' 'S\cargo' 'S\empty.gitconfig' 'S\tmp'
    $canaryLabel = 'run ' + ('HEIMDALL_' + 'CANARY_') + 'labelvalue1 for fixtureuser'
    $pm = Get-ProtectedMetadata $canaryLabel $rules
    $pb = New-Bundle @{ 'tests.txt' = ''; 'commands.txt' = ''; 'host.txt' = ''; 'build.txt' = ''; 'skipped.txt' = ''; 'canary-scan.txt' = '' } ([ordered]@{ commit = ('0' * 40); label = $pm.Label; exit = 0 })
    Check 'E02 a canary or a user name in the label is masked, counted, and absent from the serialized bundle (ADR-0007 §12.38 L02)' ($pm.Canaries -eq 1 -and -not $pm.Label.Contains('HEIMDALL_' + 'CANARY_') -and -not ($pm.Label -match '(?i)fixtureuser') -and -not $pb.Json.Contains('HEIMDALL_' + 'CANARY_') -and -not $pb.Json.Contains('labelvalue1'))
    Check 'E01 the toolchain environment keeps TEMP, TMP and TMPDIR in the run scratch (ADR-0007 §12.35 N05)' ($te['TEMP'] -eq 'S\tmp' -and $te['TMP'] -eq 'S\tmp' -and $te['TMPDIR'] -eq 'S\tmp' -and $te['RUSTUP_HOME'] -eq 'S\rustup' -and $te['CARGO_HOME'] -eq 'S\cargo')
    Check 'E03 the native test build keeps line tables only (ADR-0007 §12.43 item 2, LNK1140)' ($te['CARGO_PROFILE_DEV_DEBUG'] -eq 'line-tables-only' -and $te['CARGO_PROFILE_TEST_DEBUG'] -eq 'line-tables-only')
    $lfDir = Join-Path ([System.IO.Path]::GetTempPath()) ('hm-selftest-eol-' + (New-RandomHex 4))
    New-Item -ItemType Directory -Path $lfDir | Out-Null
    [System.IO.File]::WriteAllBytes((Join-Path $lfDir 'lf.txt'), [byte[]](97, 10, 98, 10))
    [System.IO.File]::WriteAllBytes((Join-Path $lfDir 'crlf.txt'), [byte[]](97, 13, 10))
    Check 'G01 the line-ending sample counts files holding a CR (LF-only 0, CRLF 1, unreadable 1)' ((Get-CrlfFileCount @((Join-Path $lfDir 'lf.txt'))) -eq 0 -and (Get-CrlfFileCount @((Join-Path $lfDir 'lf.txt'), (Join-Path $lfDir 'crlf.txt'))) -eq 1 -and (Get-CrlfFileCount @((Join-Path $lfDir 'absent.txt'))) -eq 1)
    Remove-Item -LiteralPath $lfDir -Recurse -Force
    $stopOut = "created=x`r`nstop=stopped`r`n"
    Check 'S01 the end-of-run sshd stop answer is read from its stop= line (CRLF too), and only stopped or gone count as stopped' ((Get-SshdAtEnd $stopOut) -eq 'stopped' -and (Test-SshdAtEndOk 'stopped') -and (Test-SshdAtEndOk (Get-SshdAtEnd "stop=gone`n")))
    Check 'S02 mismatch, still-running, none and a missing answer are failures of the run, never a stopped sshd' ((Get-SshdAtEnd "noise`n") -eq 'no answer' -and (Get-SshdAtEnd 'stop=') -eq 'no answer' -and -not (Test-SshdAtEndOk (Get-SshdAtEnd "stop=mismatch`n")) -and -not (Test-SshdAtEndOk 'still-running') -and -not (Test-SshdAtEndOk 'none') -and -not (Test-SshdAtEndOk (Get-SshdAtEnd '')))
    $drvReport = { param($v) ([ordered]@{ suite = 'm02-u8-windows-launch'; heimdall = 'h.exe'; facts = [ordered]@{ 'ctrl-c-inherited' = $v }; rows = @() } | ConvertTo-Json -Depth 4) }
    Check 'C01 ctrl-c-inherited is copied from the pseudoconsole driver''s report (ignored, processed; ADR-0007 §12.44 item 2)' ((Get-CtrlCInheritedFact (& $drvReport 'ignored')) -eq 'ignored' -and (Get-CtrlCInheritedFact (& $drvReport 'processed')) -eq 'processed')
    Check 'C02 no report, a report that is not JSON, one without the fact, or any other value gives unknown, never ignored or processed' (
        (Get-CtrlCInheritedFact '').StartsWith('unknown') -and (Get-CtrlCInheritedFact '{not json').StartsWith('unknown') -and
        (Get-CtrlCInheritedFact '{"rows":[]}').StartsWith('unknown') -and (Get-CtrlCInheritedFact '{"facts":"ignored"}').StartsWith('unknown') -and
        (Get-CtrlCInheritedFact (& $drvReport 'Ignored')).StartsWith('unknown') -and (Get-CtrlCInheritedFact (& $drvReport 'ignored; x')).StartsWith('unknown') -and
        (Get-CtrlCInheritedFact '[1]').StartsWith('unknown'))
    # ADR-0007 §12.47 item 8 (WU-0): the account export, its redaction, the strict sshd.
    $fxBoth = @{ port = '20001'; hostkey = 'ssh-ed25519 AAAAdefault'; strictport = '20002'; stricthostkey = 'ssh-ed25519 AAAAstrict'; ready = '1' }
    $fe = Get-FixtureEnvironment $fxBoth $true $true 'S\ak' 'S\log' 'S\aks' 'S\logs' 'wslfixture'
    Check 'U01 the fixture environment exports the WSL account as HM_FIXTURE_SSHD_USER, beside both sshds'' variables' (
        $fe['HM_FIXTURE_SSHD_USER'] -ceq 'wslfixture' -and $fe['HM_FIXTURE_SSHD_HOST'] -eq '127.0.0.1' -and $fe['HM_FIXTURE_SSHD_PORT'] -eq '20001' -and
        $fe['HM_FIXTURE_SSHD_AUTHORIZED_KEYS'] -eq 'S\ak' -and $fe['HM_FIXTURE_SSHD_LOG'] -eq 'S\log' -and
        $fe['HM_FIXTURE_SSHD_STRICT_PORT'] -eq '20002' -and $fe['HM_FIXTURE_SSHD_STRICT_HOST_KEY'] -eq 'ssh-ed25519 AAAAstrict' -and
        $fe['HM_FIXTURE_SSHD_STRICT_AUTHORIZED_KEYS'] -eq 'S\aks' -and $fe['HM_FIXTURE_SSHD_STRICT_LOG'] -eq 'S\logs' -and $fe.Count -eq 10)
    $noUser = @('', '-oProxyCommand=x', 'a b', "a`nHost *", 'dom\u', ('a' * 65)) | ForEach-Object { (Get-FixtureEnvironment $fxBoth $true $true 'a' 'l' 'as' 'ls' $_).ContainsKey('HM_FIXTURE_SSHD_USER') }
    $noStrict = Get-FixtureEnvironment $fxBoth $true $false 'a' 'l' 'as' 'ls' 'wslfixture'
    # M05 W4: the sshd logs on the WSL file system when the start script reported both.
    $onWsl = Select-SshdLogs @{ log = '\\wsl.localhost\d\s\sshd.log'; strictlog = '\\wsl.localhost\d\s\sshd_strict.log' } 'S\log' 'S\logs'
    $oneOnly = Select-SshdLogs @{ log = '\\wsl.localhost\d\s\sshd.log' } 'S\log' 'S\logs'
    $none = Select-SshdLogs @{} 'S\log' 'S\logs'
    Check 'U04 the sshd logs are the WSL file system''s when both were reported, else the drvfs paths' (
        $onWsl.Log -ceq '\\wsl.localhost\d\s\sshd.log' -and $onWsl.Strict -ceq '\\wsl.localhost\d\s\sshd_strict.log' -and
        $oneOnly.Log -ceq 'S\log' -and $oneOnly.Strict -ceq 'S\logs' -and $none.Log -ceq 'S\log' -and $none.Strict -ceq 'S\logs')
    Check 'U02 no account unless it is a plain name; no strict variables unless the strict sshd is reachable; nothing unless the default one is' (
        -not ($noUser -contains $true) -and (Test-PlainAccount 'a.b_c-d') -and -not $noStrict.ContainsKey('HM_FIXTURE_SSHD_STRICT_PORT') -and
        $noStrict['HM_FIXTURE_SSHD_USER'] -ceq 'wslfixture' -and (Get-FixtureEnvironment $fxBoth $false $true 'a' 'l' 'as' 'ls' 'wslfixture').Count -eq 0)
    # ⟨M03 wave 4, W4-N01⟩ The enrollment registry: both paths or neither.
    $fxReg = $fxBoth.Clone(); $fxReg['registry'] = '\\wsl.localhost\d\h\r\authorized_keys'; $fxReg['registryremote'] = '/h/r/authorized_keys'
    $feReg = Get-FixtureEnvironment $fxReg $true $true 'a' 'l' 'as' 'ls' 'wslfixture'
    $fxHalf = $fxBoth.Clone(); $fxHalf['registry'] = 'x'
    $fxRel = $fxReg.Clone(); $fxRel['registryremote'] = 'h/r'
    Check 'U03 the enrollment registry is exported as HM_FIXTURE_SSHD_REGISTRY and _REMOTE only when both are reported (the remote one absolute)' (
        $feReg['HM_FIXTURE_SSHD_REGISTRY'] -eq '\\wsl.localhost\d\h\r\authorized_keys' -and $feReg['HM_FIXTURE_SSHD_REGISTRY_REMOTE'] -eq '/h/r/authorized_keys' -and $feReg.Count -eq 12 -and
        -not (Get-FixtureEnvironment $fxHalf $true $true 'a' 'l' 'as' 'ls' 'wslfixture').ContainsKey('HM_FIXTURE_SSHD_REGISTRY') -and
        -not (Get-FixtureEnvironment $fxRel $true $true 'a' 'l' 'as' 'ls' 'wslfixture').ContainsKey('HM_FIXTURE_SSHD_REGISTRY_REMOTE') -and
        (Get-FixtureEnvironment $fxReg $false $true 'a' 'l' 'as' 'ls' 'wslfixture').Count -eq 0)
    $runRules = Get-RunRedactionRules @{ wsluser = 'wslfixture'; wslhome = '/home/wslfixture'; wslhost = 'mac' } 'C:\S\hm-m02-local-0' 'C:\Users\fixtureuser' 'fixtureuser' 'FIXTUREHOST' 'fixturehost'
    $fixOut = "Accepted publickey for wslfixture from 127.0.0.1 port 50000 ssh2: ED25519 SHA256:x`nwslfixture@127.0.0.1: Permission denied (publickey).`nUser WSLFIXTURE`n"
    $pr = Protect-BundleFiles @{ 'tests.txt' = $fixOut } $runRules
    Check 'R10 the run''s own rules redact the WSL account in fixture output (any case) and the leak scan finds it when left' (
        $pr.Leaks -eq 0 -and -not ($pr.Files['tests.txt'] -match '(?i)wslfixture') -and $pr.Files['tests.txt'].Contains('for <wsluser> from 127.0.0.1') -and
        $pr.Files['tests.txt'].Contains('<wsluser>@127.0.0.1') -and (Get-LeakCount @{ a = 'login as wslfixture' } $runRules) -eq 1 -and
        (@($runRules | Where-Object { $_.Label -eq '<wsluser>' -and $_.Value -ceq 'wslfixture' -and -not $_.Word }).Count -eq 1))
    $runRulesNoWsl = Get-RunRedactionRules $null 'C:\S\r' 'C:\Users\fixtureuser' 'fixtureuser' 'FIXTUREHOST' 'fixturehost'
    Check 'R11 without WSL facts the run''s rules still redact the Windows user, home and host' (
        (Invoke-Redaction 'C:\Users\fixtureuser on FIXTUREHOST' $runRulesNoWsl) -eq '<winhome> on <winhost>')
    $ss = Get-SshdStartScript
    $libPath = Join-Path $PSScriptRoot 'remote-lib.sh'
    $lib = if (Test-Path -LiteralPath $libPath) { (Get-Content -LiteralPath $libPath -Raw) -replace "`r`n", "`n" } else { '' }
    Check 'X01 the start script starts a second, strict sshd (MaxAuthTries 3) in its own directory with its own keys and log, and reports it before ready' (
        $ss.Contains('hm2_sshd_start "$d/sshd" "$ak" "$lg" 6 "$d/registry/authorized_keys"; then') -and $ss.Contains('hm2_sshd_start "$d/sshd-strict" "$aks" "$lgs" 3;') -and
        $ss.IndexOf('echo "strictport=') -lt $ss.IndexOf('echo "ready=1"') -and $ss.IndexOf('echo "strictwhy=') -lt $ss.IndexOf('echo "ready=1"') -and
        $lib.Contains('MaxAuthTries ${5:-6}') -and $lib.Contains('tries=${4:-6}') -and $lib.Contains('hm2_sshd_config "$port" "$dir" "$ak" 1 "$tries"'))
    # ⟨M03 wave 4, W4-N01⟩ The default sshd's enrollment registry on the WSL file system.
    Check 'X03 the default sshd also reads the enrollment registry in its own owner-only WSL directory, reported (both paths) before ready; the strict one does not' (
        $ss.IndexOf('echo "registryremote=$d/registry/authorized_keys"') -gt 0 -and $ss.IndexOf('echo "registryremote=') -lt $ss.IndexOf('echo "ready=1"') -and
        $ss.Contains('wslpath -w "$d/registry/authorized_keys"') -and -not $ss.Contains('"$lgs" 3 "') -and
        $lib.Contains('AuthorizedKeysFile $akf') -and $lib.Contains('mkdir -m 700 -- "$(dirname -- "$reg")"') -and $lib.Contains('(umask 077 && : >"$reg")'))
    $stopOut2 = "stop=stopped`r`nstopstrict=gone`r`n"
    Check 'X02 the stop step stops both sshds; the strict one counts as stopped only when stopped or gone, or with no record when it never started' (
        (Get-SshdStopScript).Contains('hm2_stop_recorded "$1/sshd-strict"') -and (Get-SshdAtEnd $stopOut2) -eq 'stopped' -and (Get-SshdAtEnd $stopOut2 'stopstrict') -eq 'gone' -and
        (Get-SshdAtEnd "stop=stopped`n" 'stopstrict') -eq 'no answer' -and (Test-StrictSshdAtEndOk 'gone' $true) -and (Test-StrictSshdAtEndOk 'none' $false) -and
        -not (Test-StrictSshdAtEndOk 'none' $true) -and -not (Test-StrictSshdAtEndOk 'mismatch' $false) -and -not (Test-StrictSshdAtEndOk 'no answer' $true))
    Check 'K01 the scratch parent is removed only when it exists with no subkey and no value' (
        (Get-ScratchParentAction $false 0 0) -eq 'absent' -and (Get-ScratchParentAction $true 0 0) -eq 'remove' -and
        (Get-ScratchParentAction $true 1 0) -eq 'nonempty-kept' -and (Get-ScratchParentAction $true 0 1) -eq 'nonempty-kept')
    $removeText = (Get-Command Remove-EmptyHeimdallTestParent).Definition
    Check 'K02 the scratch parent''s removal is never recursive (DeleteSubKey; no DeleteSubKeyTree, -Recurse or reg delete)' (
        $removeText.Contains('.DeleteSubKey(''HeimdallTest'', $false)') -and -not $removeText.Contains('DeleteSubKeyTree') -and
        -not $removeText.Contains('-Recurse') -and -not ($removeText -match 'reg(\.exe)?\s+delete'))
    $meta = [ordered]@{ commit = ('0' * 40); label = 'windows-selftest'; started_at = '2026-11-06T00:00:00Z'; finished_at = '2026-11-06T00:00:01Z'; exit = 101 }
    $b = New-Bundle $files $meta
    Check 'B01 the bundle is framed by its markers with the payload sha256' ($b.Text.StartsWith($BeginMarker + "`nsha256-gzip: ") -and $b.Text.TrimEnd().EndsWith($EndMarker))
    $body = (($b.Text -split "`n") | Where-Object { $_ -and $_ -ne $BeginMarker -and $_ -ne $EndMarker -and -not $_.StartsWith('sha256-gzip:') }) -join ''
    $packed = [Convert]::FromBase64String($body)
    $in = [System.IO.Compression.GZipStream]::new([System.IO.MemoryStream]::new($packed), [System.IO.Compression.CompressionMode]::Decompress)
    $rd = [System.IO.StreamReader]::new($in, [System.Text.Encoding]::UTF8)
    $round = $rd.ReadToEnd() | ConvertFrom-Json -AsHashtable
    $rd.Dispose()
    Check 'B02 the gzip+base64 rendering decodes to the same files and sha256s' ($round['format'] -eq $BundleFormat -and $round['files']['tests.txt'] -eq $files['tests.txt'] -and $round['sha256']['tests.txt'] -eq (Get-Sha256Hex ([System.Text.Encoding]::UTF8.GetBytes($files['tests.txt']))))
    Check 'B03 the bundle names exactly the result files' ((@($round['files'].Keys | Sort-Object) -join ',') -eq (@($BundleFiles | Sort-Object) -join ','))
    if ($OutDir) {
        New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $OutDir 'bundle.b64'), $b.Text, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::WriteAllText((Join-Path $OutDir 'bundle.json'), $b.Json, [System.Text.UTF8Encoding]::new($false))
    }
    # ⟨M03 E5⟩ The bounded drain and the leftover sweep's pure parts.
    Check 'L01 a leftover heimdall process is named by its role only (runtime, issuer-child, other)' (
        (Get-HeimdallRole 'C:\S\run\src\target\debug\heimdall.exe service run') -eq 'runtime' -and
        (Get-HeimdallRole '"C:\S\run\tmp\.tmpAB\heimdall.exe" internal issuer') -eq 'issuer-child' -and
        (Get-HeimdallRole 'heimdall.exe --json access ensure --profile dev') -eq 'other' -and
        (Get-HeimdallRole 'heimdall.exe services running') -eq 'other')
    Check 'L02 only an image under the run directory counts (case-insensitive; a sibling directory does not)' (
        (Test-UnderRoot 'C:\S\run\src\target\debug\heimdall.exe' 'C:\S\run') -and
        (Test-UnderRoot 'c:\s\RUN\tmp\.tmpAB\heimdall.exe' 'C:\S\run\') -and
        -not (Test-UnderRoot 'C:\S\run2\heimdall.exe' 'C:\S\run') -and
        -not (Test-UnderRoot '' 'C:\S\run') -and -not (Test-UnderRoot 'C:\S\run\heimdall.exe' ''))
    $born = [DateTime]::new(2026, 11, 18, 12, 52, 50, [DateTimeKind]::Utc)
    Check 'L03 a parent is gone when no process has its PID, or the one that has it is newer (a reused PID)' (
        (Test-ParentGone $null $born) -and
        -not (Test-ParentGone ([pscustomobject]@{ CreationDate = $born.AddSeconds(-5) }) $born) -and
        (Test-ParentGone ([pscustomobject]@{ CreationDate = $born.AddSeconds(5) }) $born))
    # ⟨M03 E7⟩ The sweep's final pass on an empty result, and a leftover that vanished (or
    # whose PID now names a newer process) before it was stopped: nothing is stopped and
    # nothing throws under strict mode.
    $none = @(Stop-LeftoverHeimdall $null { param($Id) throw 'never read' })
    $empty = @(Stop-LeftoverHeimdall @() { param($Id) throw 'never read' })
    $nothing = @(Stop-LeftoverHeimdall (& { }) { param($Id) throw 'never read' })
    Check 'L04 an empty sweep (null, empty, or a function''s empty output) stops and reads nothing' ($none.Count -eq 0 -and $empty.Count -eq 0 -and $nothing.Count -eq 0)
    $ghost = [pscustomobject]@{ Pid = 999999; Ppid = 1; Created = $born; Role = 'runtime' }
    $vanished = @(Stop-LeftoverHeimdall @($ghost, $null) { param($Id) $null })
    $reused = @(Stop-LeftoverHeimdall @($ghost) { param($Id) [pscustomobject]@{ CreationDate = $born.AddSeconds(30) } })
    Check 'L05 a leftover that vanished, or whose PID now names a newer process, is recorded gone and never stopped' (
        $vanished.Count -eq 1 -and $vanished[0].Outcome -eq 'gone' -and $reused.Count -eq 1 -and $reused[0].Outcome -eq 'gone' -and
        (Format-Leftover $vanished[0]) -eq 'pid 999999 parent 1 created 2026-11-18T12:52:50Z runtime gone')
    if (-not $IsWindows) {
        $drain = {
            param([string]$Script, [int]$Bound)
            $psi = [System.Diagnostics.ProcessStartInfo]::new('/bin/sh')
            foreach ($a in @('-c', $Script)) { $psi.ArgumentList.Add($a) }
            $psi.UseShellExecute = $false
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $sp = [System.Diagnostics.Process]::Start($psi)
            $so = Start-PipeCopy $sp.StandardOutput.BaseStream
            $se = Start-PipeCopy $sp.StandardError.BaseStream
            [void]$sp.WaitForExit(10000)
            $t0 = [DateTime]::UtcNow
            $dr = (Wait-PipeCopy $so $t0.AddSeconds($Bound)) -and (Wait-PipeCopy $se $t0.AddSeconds($Bound))
            $waited = ([DateTime]::UtcNow - $t0).TotalSeconds
            $txt = Close-PipeCopy $so
            [void](Close-PipeCopy $se)
            # The holder is this check's own grandchild: stopped by the exact PID it printed.
            $holder = [regex]::Match($txt, 'holder (\d+)').Groups[1].Value
            if ($holder) { try { Stop-Process -Id ([int]$holder) -Force -ErrorAction Stop } catch {} }
            $sp.Dispose()
            return [pscustomobject]@{ Drained = $dr; Waited = $waited; Text = $txt; Holder = $holder }
        }
        $held = & $drain 'echo first; sleep 30 & echo "holder $!"; exit 0' 2
        Check 'D01 a drain that a leftover process holds ends at its bound and keeps what was read' (
            -not $held.Drained -and $held.Waited -lt 5 -and $held.Text.StartsWith('first') -and $held.Holder)
        $plain = & $drain 'echo all; exit 0' 10
        Check 'D02 a child with no leftover drains to the end of its pipes' ($plain.Drained -and $plain.Text -eq "all`n" -and $plain.Waited -lt 5)
    }
    # The bounded runner, on this PowerShell itself.
    $me = (Get-Process -Id $PID).Path
    $r = Invoke-Bounded $me @('-NoProfile', '-NonInteractive', '-Command', "'said'; exit 3") $null ([System.IO.Path]::GetTempPath()) 60
    Check 'J01 a bounded program returns its real exit code and its output' ($r.Code -eq 3 -and $r.Output.Trim() -eq 'said' -and -not $r.TimedOut -and $r.Drained)
    $t0 = [DateTime]::UtcNow
    $r = Invoke-Bounded $me @('-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep 60') $null ([System.IO.Path]::GetTempPath()) 2
    Check 'J02 a bounded program is stopped at its timeout with exit 124' ($r.Code -eq 124 -and $r.TimedOut -and $r.Output.Contains('timed out after 2 s') -and ([DateTime]::UtcNow - $t0).TotalSeconds -lt 40)
    # The test jobs.
    Check 'J03 the automatic job count is a quarter of the processors within 1 to 6; a given one is kept' (
        (Get-JobCount 0 2) -eq 1 -and (Get-JobCount 0 16) -eq 4 -and (Get-JobCount 0 64) -eq 6 -and (Get-JobCount 8 4) -eq 8)
    $listed = Get-ListedTests "a::one: test`r`nb: test`nbench: benchmark`n`n2 tests, 1 benchmark`n"
    Check 'J04 the listed tests are the test lines only' (($listed -join ',') -eq 'a::one,b')
    $many = @(1..86 | ForEach-Object { "t$_" })
    $shards = Split-Shards $many 6
    Check 'J05 shards hold every name exactly once, and none is empty' (
        $shards.Count -eq 6 -and ((@($shards | ForEach-Object { $_ }) | Sort-Object) -join ',') -eq (($many | Sort-Object) -join ',') -and
        @($shards | Where-Object { $_.Count -lt 14 }).Count -eq 0 -and (Split-Shards @('x', 'y') 6).Count -eq 2)
    Check 'J06 the started tests are summed over the shards' ((Get-StartedTestCount "running 3 tests`r`ntest a ... ok`nrunning 1 test`nnot running 9 tests`n") -eq 4)
    $trace = [pscustomobject]@{ Now = 0; Peak = 0; Slots = @{}; Clash = $false; Done = [System.Collections.Generic.List[string]]::new(); QuietWith = -1; AfterQuiet = 0 }
    $poolUnits = @(1..9 | ForEach-Object { [pscustomobject]@{ Name = "u$_"; Polls = $_ % 4; Quiet = ($_ -eq 3) } })
    Invoke-UnitPool $poolUnits 3 {
        param($Unit, $Slot)
        $trace.Now++
        $trace.Peak = [Math]::Max($trace.Peak, $trace.Now)
        if ($trace.Slots[$Slot]) { $trace.Clash = $true }
        $trace.Slots[$Slot] = $true
        [pscustomobject]@{ Unit = $Unit; Slot = $Slot; Left = $Unit.Polls }
    } {
        param($Handle)
        if ($Handle.Left-- -gt 0) { return $false }
        $trace.Slots[$Handle.Slot] = $false
        $trace.Now--
        $true
    } { param($Handle) $Handle.Unit.Quiet } {
        param($Unit, $Handle)
        if ($Unit.Quiet) { $trace.QuietWith = $trace.Now }
        $trace.Done.Add($Unit.Name)
    }
    Check 'J07 the pool runs every unit once, fills its slots, and never shares one' (
        ((@($trace.Done) | Sort-Object) -join ',') -eq 'u1,u2,u3,u4,u5,u6,u7,u8,u9' -and $trace.Peak -eq 3 -and -not $trace.Clash)
    Check 'J08 a unit that needs a leftover sweep is finished only when nothing else runs' ($trace.QuietWith -eq 0)
    # ⟨M06 W5⟩ The feature targets and the blocked reason.
    $md = '{"packages":[{"name":"pkg-b","targets":[{"name":"t_plain","kind":["test"],"required-features":[]},{"name":"t_iroh_2","kind":["test"],"required-features":["iroh"]},{"name":"t_iroh_1","kind":["test"],"required-features":["other","iroh"]},{"name":"a_bin","kind":["bin"],"required-features":["iroh"]}]},{"name":"pkg-a","targets":[{"name":"t_none","kind":["test"]},{"name":"t_a","kind":["test"],"required-features":["iroh"]}]},{"name":"pkg-c","targets":[{"name":"lib","kind":["lib"]}]}]}'
    $ft = Get-FeatureTargets $md 'iroh'
    Check 'F01 the feature targets are the test targets whose required-features name the feature, per package, sorted' (
        (@($ft.Keys) -join ',') -eq 'pkg-a,pkg-b' -and ($ft['pkg-a'] -join ',') -eq 't_a' -and ($ft['pkg-b'] -join ',') -eq 't_iroh_1,t_iroh_2')
    Check 'F02 a feature no target requires gives no package (the run then stops instead of passing)' ((Get-FeatureTargets $md 'absent').Count -eq 0)
    $badName = $false
    try { [void](Get-FeatureTargets '{"packages":[{"name":"p","targets":[{"name":"t;x","kind":["test"],"required-features":["iroh"]}]}]}' 'iroh') } catch { $badName = $true }
    Check 'F03 a target name outside [A-Za-z0-9_-] is refused' $badName
    # ⟨M06 W5c⟩ -FeatureUnit.
    $fu = Get-FeatureUnitNames 'pkg-b,heimdall-transport-iroh,pkg-b'
    Check 'F06 the feature unit packages map to their <crate>-unit names, once each, sorted' (
        (@($fu.Keys) -join ',') -eq 'heimdall-transport-iroh,pkg-b' -and $fu['heimdall-transport-iroh'] -eq 'heimdall_transport_iroh-unit' -and (Get-FeatureUnitNames '').Count -eq 0)
    $badUnit = $false
    try { [void](Get-FeatureUnitNames '-x') } catch { $badUnit = $true }
    Check 'F07 a feature unit package with an unexpected name is refused' $badUnit
    $unitOut = "   Compiling x`n" + '{"reason":"compiler-artifact","manifest_path":"C:\\s\\crates\\t\\Cargo.toml","target":{"name":"heimdall_transport_iroh","kind":["lib"]},"profile":{"test":false},"executable":null}' + "`n" +
        '{"reason":"compiler-artifact","manifest_path":"C:\\s\\crates\\o\\Cargo.toml","target":{"name":"other","kind":["lib"]},"profile":{"test":true},"executable":"C:\\s\\o.exe"}' + "`n" +
        '{"reason":"compiler-artifact","manifest_path":"C:\\s\\crates\\t\\Cargo.toml","target":{"name":"heimdall_transport_iroh","kind":["lib"]},"profile":{"test":true},"executable":"C:\\s\\t.exe"}'
    $lt = Get-LibTestExecutable $unitOut 'heimdall_transport_iroh'
    Check 'F08 the unit-test executable is the named lib target built as a test, and nothing else' (
        $null -ne $lt -and $lt.Exe -eq 'C:\s\t.exe' -and $null -eq (Get-LibTestExecutable $unitOut 'absent'))
    $why = Get-FeatureBlockReason 'iroh' 'pkg-a' 101 "   Compiling x`r`nwarning: w`nerror[E0432]: unresolved import`twith a tab`nerror: aborting"
    Check 'F04 a blocked reason keeps cargo''s exit code and its first error line, on one line' (
        $why -eq 'the iroh-feature build of pkg-a failed (cargo exit 101): error[E0432]: unresolved import with a tab')
    Check 'F05 a blocked reason without an error line says so, and a long line is bounded' (
        (Get-FeatureBlockReason 'iroh' 'p' 124 'timed out') -eq 'the iroh-feature build of p failed (cargo exit 124): no error line in the build log' -and
        (Get-FeatureBlockReason 'iroh' 'p' 1 ('error: ' + ('x' * 400))).Length -lt 300)
    $ok = Get-OtherKeysOffered ("### e2e_cli_m02`na01 console: other keys offered: 0`r`n" +
        "### e2e_run_m02`na11 console: other keys offered: 2`nnot a01 console: other keys offered: 9`n")
    Check 'O01 the other-keys-offered observation lines become one fact per row, the count as printed' (
        (@($ok.Keys) -join ',') -eq 'other-keys-offered-a01,other-keys-offered-a11' -and $ok['other-keys-offered-a01'] -eq '0' -and $ok['other-keys-offered-a11'] -eq '2')
    Check 'O02 output without the lines yields no fact (the run records "not shown")' ((Get-OtherKeysOffered "### x`ntest a ... ok`n").Count -eq 0)
    Write-Host "run-windows-local selftest: $($script:stPass) passed, $($script:stFail) failed"
}

if ($SelfTest) {
    Invoke-SelfTest $Out
    if ($script:stFail -eq 0 -and $script:stPass -gt 0) { exit 0 } else { exit 1 }
}

# ---------------------------------------------------------------------------------------------
# The real run
# ---------------------------------------------------------------------------------------------

# A usage error or a refusal before anything ran: exit 2 with one line on stderr.
function Stop-Usage([string]$Message) {
    [Console]::Error.WriteLine("run-windows-local: $Message")
    exit 2
}

if (-not $IsWindows) { Stop-Usage 'run-windows-local.ps1 runs on the Windows PC itself (use -SelfTest elsewhere)' }
if ($Commit -notmatch '^[0-9a-f]{40}$') { Stop-Usage '-Commit must be the 40-hex exit commit' }
if ([string]::IsNullOrWhiteSpace($ScratchRoot)) { Stop-Usage '-ScratchRoot is required' }
if ($TimeoutSeconds -lt 60) { Stop-Usage '-TimeoutSeconds must be at least 60' }
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Stop-Usage 'refusing to run elevated: this runner never needs administrator rights'
}
$rootItem = Get-Item -LiteralPath $ScratchRoot -Force -ErrorAction SilentlyContinue
if ($null -eq $rootItem -or -not $rootItem.PSIsContainer) { Stop-Usage '-ScratchRoot must be an existing directory' }
if ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { Stop-Usage '-ScratchRoot is a reparse point (symbolic link or junction): refused' }

$run = Join-Path $rootItem.FullName ("hm-$Milestone-local-" + (New-RandomHex 8))
# Exclusive: a directory that exists already (another run's) is never reused.
if (Test-Path -LiteralPath $run) { Stop-Usage 'the run directory exists already' }
[void][System.IO.Directory]::CreateDirectory($run)
# ⟨M04 Windows fix round⟩ The stock profile list on this run's root, before anything is created
# inside it (Get-StockProfileGrantArguments); recorded below, its SIDs redacted.
$stockOut = (& (Join-Path $env:SystemRoot 'System32\icacls.exe') @(Get-StockProfileGrantArguments $run ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)) 2>&1 | Out-String)
$stockRc = $LASTEXITCODE
$src = Join-Path $run 'src'
$tools = Join-Path $run 'toolchain'
$wtmp = Join-Path $run 'tmp'
$bundleDir = Join-Path $run 'bundle'
$sshdDir = Join-Path $run 'sshd'
foreach ($d in @($tools, $wtmp, $bundleDir, $sshdDir, (Join-Path $run 'githome'))) { [void][System.IO.Directory]::CreateDirectory($d) }
$emptyGitConfig = Join-Path $run 'githome\empty.gitconfig'
[System.IO.File]::WriteAllText($emptyGitConfig, '')

$sys32 = Join-Path $env:SystemRoot 'System32'
$wsl = Join-Path $sys32 'wsl.exe'
$inboxSsh = Join-Path $sys32 'OpenSSH\ssh.exe'
$started = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
$commands = [System.Text.StringBuilder]::new()
$hostFacts = [System.Text.StringBuilder]::new()
$tests = [System.Text.StringBuilder]::new()
$build = [System.Text.StringBuilder]::new()
$skipped = [System.Text.StringBuilder]::new()
$overall = 0
$wslDir = ''
$fixtures = [System.Collections.Generic.List[object]]::new()
$wv = @{}
$fx = @{}
$remoteLib = ''

function Add-Command([int]$Rc, [string]$What) { [void]$commands.Append((Format-CommandLine $Rc $What)) }
function Add-Fact([string]$Key, [string]$Value) { [void]$hostFacts.Append("$Key=$(($Value -replace "`r", '') -split "`n" | Select-Object -First 1)`n") }

# An environment for a child: the inherited one without agent, askpass, Git, Heimdall, fixture
# and repository variables, plus Set.
function New-ChildEnvironment([hashtable]$Set) {
    $envs = @{}
    foreach ($e in [System.Environment]::GetEnvironmentVariables().GetEnumerator()) {
        $k = [string]$e.Key
        if ($k -match '^(GIT_|HEIMDALL_|HM_FIXTURE_|HM_REPO_ROOT$|SSH_AUTH_SOCK$|SSH_AGENT_PID$|SSH_ASKPASS|RUSTUP_|CARGO)') { continue }
        $envs[$k] = [string]$e.Value
    }
    foreach ($k in $Set.Keys) { $envs[$k] = [string]$Set[$k] }
    return $envs
}

function Invoke-Wsl([string]$Script, [string[]]$ScriptArgs, [int]$Seconds = 300) {
    $a = @()
    if ($WslDistro) { $a += @('-d', $WslDistro) }
    $a += @('-e', 'bash', '-s', '--') + $ScriptArgs
    return Invoke-Bounded $wsl $a $null $run $Seconds $Script
}

# Start one job's fixture sshds (default and strict) with their files under DIR in WSL (existing,
# owner-only) and KEYDIR on Windows, and read what the start script reports for up to 60 s.
function Start-JobFixture([string]$Dir, [string]$KeyDir) {
    $f = [pscustomobject]@{
        Dir = $Dir; Proc = $null; Err = $null; Fx = @{}
        Ak = (Join-Path $KeyDir 'authorized_keys'); Log = (Join-Path $KeyDir 'sshd.log')
        AkStrict = (Join-Path $KeyDir 'authorized_keys_strict'); LogStrict = (Join-Path $KeyDir 'sshd_strict.log')
    }
    [System.IO.File]::WriteAllText($f.Ak, '')
    [System.IO.File]::WriteAllText($f.AkStrict, '')
    $start = $remoteLib + "`n" + (Get-SshdStartScript)
    $psi = [System.Diagnostics.ProcessStartInfo]::new($wsl)
    if ($WslDistro) { $psi.ArgumentList.Add('-d'); $psi.ArgumentList.Add($WslDistro) }
    foreach ($a in @('-e', 'bash', '-s', '--', $f.Dir, $f.Ak, $f.Log, $f.AkStrict, $f.LogStrict)) { $psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $f.Proc = [System.Diagnostics.Process]::Start($psi)
    # stderr is drained so a chatty sshd never blocks on a full pipe.
    $f.Err = $f.Proc.StandardError.ReadToEndAsync()
    $f.Proc.StandardInput.Write(($start -replace "`r`n", "`n"))
    $f.Proc.StandardInput.Close()
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    $pending = $null
    while ([DateTime]::UtcNow -lt $deadline -and -not ($f.Fx.ContainsKey('ready') -or $f.Fx.ContainsKey('why'))) {
        # One outstanding read at a time: a read that is still pending is waited on again.
        if ($null -eq $pending) { $pending = $f.Proc.StandardOutput.ReadLineAsync() }
        if (-not $pending.Wait(5000)) { continue }
        $line = $pending.Result
        $pending = $null
        if ($null -eq $line) { break }
        if ($line -match '^([a-z]+)=(.*)$') { $f.Fx[$Matches[1]] = $Matches[2].Trim() }
    }
    return $f
}

$gitEnv = New-ChildEnvironment @{ GIT_CONFIG_NOSYSTEM = '1'; GIT_CONFIG_GLOBAL = $emptyGitConfig; GIT_TERMINAL_PROMPT = '0'; HOME = (Join-Path $run 'githome') }
$git = (Get-Command 'git.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1)
if ($null -eq $git) { Stop-Usage 'git.exe is not on PATH' }
$git = $git.Source

try {
    # ⟨M04 Windows fix round⟩ The run root's stock profile list (set when the root was created).
    Add-Command $stockRc 'icacls: the run root gets the protected stock profile list (the user, SYSTEM, Administrators; inherited by what is created inside)'
    if ($stockRc -ne 0) { [void]$build.Append($stockOut); throw 'the run root''s list could not be set' }
    Add-Fact 'run-root-sddl' ((Get-Acl -LiteralPath $run).Sddl)
    # Facts before anything runs.
    Add-Fact 'os' ((Invoke-Bounded (Join-Path $sys32 'cmd.exe') @('/d', '/c', 'ver') $null $run 30).Output.Trim())
    $groups = (Invoke-Bounded (Join-Path $sys32 'whoami.exe') @('/groups') $null $run 30).Output
    Add-Fact 'integrity' ([regex]::Match($groups, '(Medium|High|System) Mandatory Level').Value)
    Add-Fact 'mode' 'local (run on the PC by an agent; no remote route into WSL, ADR-0007 §12.32 item 15)'
    Add-Fact 'build-target' 'x86_64-pc-windows-msvc (native build and run)'
    $dev = (Invoke-Bounded (Join-Path $sys32 'reg.exe') @('query', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock', '/v', 'AllowDevelopmentWithoutDevLicense') $null $run 30).Output
    Add-Fact 'developer-mode' ($(if ($dev -match '0x1') { 'on' } elseif ($dev -match '0x0') { 'off' } else { 'unknown' }) + ' (read only)')
    Add-Fact 'localappdata-heimdall-before' $(if (Test-Path (Join-Path $env:LOCALAPPDATA 'heimdall')) { 'present' } else { 'absent' })
    $ownerDigest = {
        $h = [System.Security.Cryptography.IncrementalHash]::CreateHash('SHA256')
        $n = 0
        foreach ($root in @((Join-Path $env:USERPROFILE '.ssh'), (Join-Path $env:USERPROFILE '.gitconfig'))) {
            foreach ($i in @(Get-Item -LiteralPath $root -Force -ErrorAction SilentlyContinue) + @(Get-ChildItem -LiteralPath $root -Force -Recurse -ErrorAction SilentlyContinue)) {
                if ($null -eq $i) { continue }
                $n++
                $len = if ($i.PSIsContainer) { 0 } else { $i.Length }
                $h.AppendData([System.Text.Encoding]::UTF8.GetBytes("$($i.FullName)|$($i.Attributes)|$len|$($i.LastWriteTimeUtc.Ticks)`n"))
            }
        }
        if ($n -eq 0) { 'absent' } else { "${n}:" + (([System.BitConverter]::ToString($h.GetHashAndReset()) -replace '-', '').ToLowerInvariant().Substring(0, 24)) }
    }
    $ownerBefore = & $ownerDigest
    Add-Fact 'owner-ssh-git-before' $ownerBefore
    Add-Fact 'ssh-V-inbox' ((Invoke-Bounded $inboxSsh @('-V') $null $run 30).Output.Trim())
    if ($Milestone -in @('m03', 'm04')) {
        # Read only (m03-plan §4.2 "Post-reboot time", Q13: an observation, never trusted).
        $w32 = (Invoke-Bounded (Join-Path $sys32 'w32tm.exe') @('/query', '/status') $null $run 30).Output
        Add-Fact 'w32tm-status' ((($w32 -split "`n") | Where-Object { $_ -match '^(Leap|Stratum|Source|Last Successful)' } | ForEach-Object { $_.Trim() }) -join '; ')
    }
    Add-Fact 'ssh-V-path-first' ((Invoke-Bounded (Join-Path $sys32 'cmd.exe') @('/d', '/c', 'ssh -V') $null $run 30).Output.Trim() + ' (candidate, not selected)')
    Add-Fact 'git-version-windows' ((Invoke-Bounded $git @('--version') $gitEnv $run 30).Output.Trim())

    # 1. The clone, at exactly the commit.
    # Git for Windows' system configuration may set core.autocrlf=true, which would check the
    # tree out with CRLF (schema exports, corpus inertness and TUI snapshots then fail), and
    # evidence paths exceed MAX_PATH: both are set for the clone and the checkout, and then
    # kept in the clone's own configuration (never the user's or the system's).
    $r = Invoke-Bounded $git @('-c', 'credential.helper=', '-c', 'core.autocrlf=false', '-c', 'core.longpaths=true', 'clone', '--quiet', '--no-checkout', $RepoUrl, $src) $gitEnv $run 1800
    Add-Command $r.Code 'git clone of the public repository into the run directory'
    [void]$build.Append($r.Output)
    if ($r.Code -ne 0) { throw 'clone failed' }
    foreach ($kv in @(@('core.autocrlf', 'false'), @('core.longpaths', 'true'))) {
        $r = Invoke-Bounded $git @('-C', $src, 'config', '--local', $kv[0], $kv[1]) $gitEnv $run 60
        Add-Command $r.Code "git config --local $($kv[0]) $($kv[1]) (the clone's own configuration)"
        if ($r.Code -ne 0) { throw "git config $($kv[0]) failed" }
    }
    $r = Invoke-Bounded $git @('-C', $src, 'checkout', '--quiet', '--detach', $Commit) $gitEnv $run 600
    Add-Command $r.Code 'git checkout --detach <exit commit>'
    if ($r.Code -ne 0) { throw 'checkout failed' }
    $crlf = Get-CrlfFileCount @('Cargo.lock', 'rust-toolchain.toml', 'tests\native\m02\remote-lib.sh', 'crates\testkit\Cargo.toml' | ForEach-Object { Join-Path $src $_ })
    Add-Fact 'git-autocrlf-clone' ((Invoke-Bounded $git @('-C', $src, 'config', '--get', 'core.autocrlf') $gitEnv $run 30).Output.Trim())
    Add-Fact 'clone-line-endings' $(if ($crlf -eq 0) { 'LF (sampled files have no CR)' } else { "CRLF in $crlf sampled files" })
    Add-Command $(if ($crlf -eq 0) { 0 } else { 1 }) 'the checked-out tree has LF line endings (core.autocrlf=false)'
    if ($crlf -ne 0) { throw 'the checkout has CRLF line endings' }
    $head = (Invoke-Bounded $git @('-C', $src, 'rev-parse', 'HEAD') $gitEnv $run 60).Output.Trim()
    Add-Command $(if ($head -eq $Commit) { 0 } else { 1 }) 'the clone is at exactly the exit commit'
    if ($head -ne $Commit) { throw 'the clone is not at the commit' }
    Add-Fact 'build-commit' $Commit

    # 2. The pinned toolchain, in scratch only.
    $toml = Get-Content -LiteralPath (Join-Path $src 'rust-toolchain.toml') -Raw
    $channel = [regex]::Match($toml, '(?m)^\s*channel\s*=\s*"([^"]+)"').Groups[1].Value
    if (-not $channel) { throw 'rust-toolchain.toml names no channel' }
    $rustupHome = Join-Path $tools 'rustup'
    $cargoHome = Join-Path $tools 'cargo'
    $init = Join-Path $tools 'rustup-init.exe'
    $base = 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe'
    Invoke-WebRequest -Uri $base -OutFile $init
    Invoke-WebRequest -Uri "$base.sha256" -OutFile "$init.sha256"
    $want = ((Get-Content -LiteralPath "$init.sha256" -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
    $have = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($init))
    Add-Command $(if ($want -eq $have) { 0 } else { 1 }) 'rustup-init.exe downloaded over HTTPS and its sha256 matches the published one'
    if ($want -ne $have) { throw 'rustup-init sha256 mismatch' }
    $toolEnv = New-ChildEnvironment (Get-ToolEnvironmentOverrides $rustupHome $cargoHome $emptyGitConfig $wtmp)
    $toolEnv['PATH'] = (Join-Path $cargoHome 'bin') + ';' + $toolEnv['PATH']
    $r = Invoke-Bounded $init @('-y', '--no-modify-path', '--profile', 'minimal', '--default-host', 'x86_64-pc-windows-msvc', '--default-toolchain', $channel) $toolEnv $run 1800
    Add-Command $r.Code "rustup-init into the run directory (RUSTUP_HOME and CARGO_HOME there, --no-modify-path, toolchain $channel)"
    [void]$build.Append($r.Output)
    if ($r.Code -ne 0) { throw 'toolchain install failed' }
    $cargo = Join-Path $cargoHome 'bin\cargo.exe'
    # The first proxy call in the clone installs the toolchain file's components (a download).
    Add-Fact 'toolchain' ((Invoke-Bounded (Join-Path $cargoHome 'bin\rustc.exe') @('-V') $toolEnv $src 1800).Output.Trim() + "; target x86_64-pc-windows-msvc; channel $channel")
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $vswhere) {
        Add-Fact 'toolchain-msvc' ((Invoke-Bounded $vswhere @('-latest', '-products', '*', '-property', 'catalog_productDisplayVersion') $null $run 60).Output.Trim() + ' (Visual Studio Build Tools, read only)')
    }

    # 3. The build.
    Add-Fact 'build-debuginfo' 'line-tables-only (CARGO_PROFILE_DEV_DEBUG/CARGO_PROFILE_TEST_DEBUG; full debug info exceeds the MSVC PDB limit, LNK1140)'
    $r = Invoke-Bounded $cargo @('test', '--workspace', '--locked', '--no-run', '--message-format=json-render-diagnostics') $toolEnv $src 7200
    Add-Command $r.Code 'cargo test --workspace --locked --no-run (native x86_64-pc-windows-msvc)'
    $bins = [System.Collections.Generic.List[object]]::new()
    $cli = ''
    $hook = ''
    $pinned = ''
    foreach ($line in ($r.Output -split "`n")) {
        if (-not $line.StartsWith('{')) { [void]$build.Append("$line`n"); continue }
        $m = $null
        try { $m = $line | ConvertFrom-Json } catch { continue }
        if ($m.reason -ne 'compiler-artifact' -or -not $m.executable) { continue }
        if ($m.profile.test) {
            $name = if ($m.target.kind -contains 'test') { $m.target.name } else { $m.target.name + '-unit' }
            $bins.Add([pscustomobject]@{ Name = $name; Exe = $m.executable; Cwd = (Split-Path -Parent $m.manifest_path) })
        } elseif ($m.target.name -eq 'heimdall' -and $m.target.kind -contains 'bin') { $cli = $m.executable }
        elseif ($m.target.name -eq 'hm-fixture-hook' -and $m.target.kind -contains 'bin') { $hook = $m.executable }
        elseif ($m.target.name -eq 'hm-pinned-ssh' -and $m.target.kind -contains 'bin') { $pinned = $m.executable }
    }
    if ($r.Code -ne 0 -or $bins.Count -eq 0 -or -not $cli -or -not $hook) { throw 'the build failed or produced no test binaries' }
    # ⟨M06 W5⟩ 3b. The targets that require -Feature. Cargo writes heimdall.exe of both builds
    # to one path, so the default-feature CLI is copied aside first and stays HEIMDALL_E2E_BIN
    # for every other target; the feature build's CLI is copied too, for its own targets.
    $featureNames = @{}
    $featureCli = ''
    $featureBlocked = $false
    if ($Feature) {
        $keep = Join-Path $tools 'cli-default'
        [void][System.IO.Directory]::CreateDirectory($keep)
        Copy-Item -LiteralPath $cli -Destination (Join-Path $keep 'heimdall.exe')
        $cli = Join-Path $keep 'heimdall.exe'
        $r = Invoke-Bounded $cargo @('metadata', '--locked', '--no-deps', '--format-version', '1') $toolEnv $src 600
        $mdLine = @(($r.Output -split "`n") | Where-Object { $_.StartsWith('{"packages"') } | Select-Object -First 1)
        if ($r.Code -ne 0 -or $mdLine.Count -eq 0) { Add-Command $(if ($r.Code -ne 0) { $r.Code } else { 1 }) "cargo metadata (the test targets that require feature $Feature)"; throw 'cargo metadata failed' }
        $ft = Get-FeatureTargets $mdLine[0] $Feature
        Add-Command $(if ($ft.Count -gt 0) { 0 } else { 2 }) "list the test targets that require feature $Feature"
        if ($ft.Count -eq 0) { throw "no test target requires feature $Feature" }
        $builtNames = @()
        foreach ($pkg in $ft.Keys) {
            $a = @('test', '--locked', '--no-run', '-p', $pkg, '--features', $Feature)
            foreach ($t in $ft[$pkg]) { $a += @('--test', $t) }
            $a += '--message-format=json-render-diagnostics'
            $r = Invoke-Bounded $cargo $a $toolEnv $src 7200
            $got = @{}
            $fcli = ''
            foreach ($line in ($r.Output -split "`n")) {
                if (-not $line.StartsWith('{')) { [void]$build.Append("$line`n"); continue }
                $m = $null
                try { $m = $line | ConvertFrom-Json } catch { continue }
                if ($m.reason -ne 'compiler-artifact' -or -not $m.executable) { continue }
                if ($m.profile.test -and $m.target.kind -contains 'test') { $got[[string]$m.target.name] = [pscustomobject]@{ Name = [string]$m.target.name; Exe = $m.executable; Cwd = (Split-Path -Parent $m.manifest_path) } }
                elseif (-not $m.profile.test -and $m.target.name -eq 'heimdall' -and $m.target.kind -contains 'bin') { $fcli = $m.executable }
            }
            $missing = @($ft[$pkg] | Where-Object { -not $got.ContainsKey($_) })
            if ($r.Code -ne 0 -or $missing.Count -gt 0) {
                $why = if ($r.Code -ne 0) { Get-FeatureBlockReason $Feature $pkg $r.Code $r.Output } else { "the $Feature-feature build of $pkg produced no test executable for it" }
                foreach ($t in $(if ($r.Code -ne 0) { $ft[$pkg] } else { $missing })) {
                    Add-Fact "feature-blocked-$t" $why
                    [void]$skipped.Append("${t}: blocked on windows: $why`n")
                }
                $featureBlocked = $true
                Add-Command 0 "record the $Feature-feature targets of $pkg that did not build as blocked (host.txt feature-blocked-<target> keeps cargo's exit code and first error)"
                if ($r.Code -ne 0) { continue }
            } else {
                Add-Command 0 "cargo test --locked --no-run -p $pkg --features $Feature --test <each target that requires it> (native x86_64-pc-windows-msvc)"
            }
            foreach ($t in $got.Keys) { $bins.Add($got[$t]); $featureNames[$t] = $true; $builtNames += $t }
            if ($fcli) {
                $fdir = Join-Path $tools 'cli-feature'
                [void][System.IO.Directory]::CreateDirectory($fdir)
                Copy-Item -LiteralPath $fcli -Destination (Join-Path $fdir 'heimdall.exe') -Force
                $featureCli = Join-Path $fdir 'heimdall.exe'
            }
        }
        # ⟨M06 W5c⟩ -FeatureUnit: those packages' own unit tests, built with the feature. The
        # default-feature binary of the same name leaves the plan first, so a blocked build
        # never runs a build without the feature under its name.
        $units = Get-FeatureUnitNames $FeatureUnit
        foreach ($pkg in $units.Keys) {
            $t = $units[$pkg]
            for ($i = $bins.Count - 1; $i -ge 0; $i--) { if ($bins[$i].Name -eq $t) { $bins.RemoveAt($i) } }
            $r = Invoke-Bounded $cargo @('test', '--locked', '--no-run', '-p', $pkg, '--features', $Feature, '--lib', '--message-format=json-render-diagnostics') $toolEnv $src 7200
            foreach ($line in ($r.Output -split "`n")) { if (-not $line.StartsWith('{')) { [void]$build.Append("$line`n") } }
            $got = if ($r.Code -eq 0) { Get-LibTestExecutable $r.Output ($t -replace '-unit$', '') } else { $null }
            if ($null -eq $got) {
                $why = if ($r.Code -ne 0) { Get-FeatureBlockReason $Feature $pkg $r.Code $r.Output } else { "the $Feature-feature build of $pkg produced no test executable for it" }
                Add-Fact "feature-blocked-$t" $why
                [void]$skipped.Append("${t}: blocked on windows: $why`n")
                $featureBlocked = $true
                Add-Command 0 "record the $Feature-feature unit tests of $pkg that did not build as blocked (host.txt feature-blocked-<target> keeps cargo's exit code and first error)"
                continue
            }
            Add-Command 0 "cargo test --locked --no-run -p $pkg --features $Feature --lib (native x86_64-pc-windows-msvc)"
            $bins.Add([pscustomobject]@{ Name = $t; Exe = $got.Exe; Cwd = $got.Cwd })
            $featureNames[$t] = $true
            $builtNames += $t
        }
        Add-Fact 'feature-targets' ("${Feature}: " + (($builtNames | Sort-Object) -join ' '))
        Add-Fact 'feature-cli' $(if ($featureCli) { "the $Feature-feature heimdall.exe (HEIMDALL_E2E_BIN for those targets only)" } else { 'none built (no selected package builds the heimdall binary)' })
        if ($featureCli) { [void]$build.Append("heimdall.exe ($Feature feature; HEIMDALL_E2E_BIN for the targets that require it) sha256: $(Get-Sha256Hex ([System.IO.File]::ReadAllBytes($featureCli)))`n") }
    }
    $bins = @($bins | Sort-Object -Property Name -Unique)
    foreach ($b in $bins) { [void]$build.Append("$($b.Name).exe sha256: $(Get-Sha256Hex ([System.IO.File]::ReadAllBytes($b.Exe)))`n") }
    [void]$build.Append("heimdall.exe (CLI for the e2e suites, HEIMDALL_E2E_BIN) sha256: $(Get-Sha256Hex ([System.IO.File]::ReadAllBytes($cli)))`n")
    [void]$build.Append("hm-fixture-hook.exe (HM_FIXTURE_HOOK) sha256: $(Get-Sha256Hex ([System.IO.File]::ReadAllBytes($hook)))`n")
    # ⟨M07 W8⟩ An observation line only: the pinned-client wrapper the Windows connect rows start.
    if ($pinned) {
        [void]$build.Append("hm-pinned-ssh.exe (the debug pinned-client wrapper) sha256: $(Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pinned)))`n")
    } else {
        [void]$build.Append("hm-pinned-ssh.exe (the debug pinned-client wrapper): not built`n")
    }

    # The run plan: case-index.json build_host_paths (a test that truly needs the build host).
    $index = Get-Content -LiteralPath (Join-Path $src 'tests\native\m02\case-index.json') -Raw | ConvertFrom-Json -AsHashtable
    $skips = @{}
    foreach ($k in $index['build_host_paths'].Keys) {
        $t, $n = $k -split '::', 2
        if ($n) { if (-not $skips.ContainsKey($t)) { $skips[$t] = @() }; $skips[$t] += $n }
        else { $skips[$t] = @('*') }
    }

    # 4. The fixture sshd in WSL scratch, reachable from Windows on 127.0.0.1.
    $remoteLib = (Get-Content -LiteralPath (Join-Path $src 'tests\native\m02\remote-lib.sh') -Raw) -replace "`r`n", "`n"
    $wname = 'hm-m02-local-' + (New-RandomHex 6)
    $r = Invoke-Wsl ($remoteLib + "`n" + 'set -u; mkdir -m 700 -- "$HOME/$1" && echo "created=$HOME/$1"; echo "wsluser=$(id -un)"; echo "wslhome=$HOME"; echo "wslhost=$(hostname)"; hm2_versions "$HOME/$1" | sed "s/^/wsl-/"' + "`n") @($wname) 120
    Add-Command $r.Code 'wsl.exe: create the WSL scratch directory exclusively'
    $wv = @{}
    foreach ($l in ($r.Output -split "`n")) { if ($l -match '^([a-zA-Z-]+)=(.*)$') { $wv[$Matches[1]] = $Matches[2].Trim() } }
    if ($r.Code -ne 0 -or -not $wv['created']) { throw 'the WSL scratch directory was not created' }
    $wslDir = $wv['created']
    Add-Fact 'ssh-V-wsl' $wv['wsl-ssh-V']
    Add-Fact 'sshd-V-wsl' $wv['wsl-sshd-V']
    Add-Fact 'git-version-wsl' $wv['wsl-git-version']
    $fixture = Start-JobFixture $wslDir $sshdDir
    $fixtures.Add($fixture)
    $fx = $fixture.Fx
    $fixtureEnv = @{}
    # Whether Windows reads an SSH banner from 127.0.0.1:<port> (WSL localhost forwarding).
    $bannerOk = {
        param($Port)
        $banner = 'unreachable'
        try {
            $c = [System.Net.Sockets.TcpClient]::new()
            $c.ReceiveTimeout = 5000
            $c.Connect('127.0.0.1', [int]$Port)
            $buf = [byte[]]::new(8)
            $n = $c.GetStream().Read($buf, 0, 8)
            $banner = [System.Text.Encoding]::ASCII.GetString($buf, 0, $n)
            $c.Close()
        } catch { $banner = 'unreachable' }
        $banner.StartsWith('SSH-2.0-')
    }
    if ($fx.ContainsKey('ready')) {
        if (& $bannerOk $fx['port']) {
            Add-Fact 'fixture-sshd' 'listening on 127.0.0.1 in WSL scratch (non-root, per-run host key)'
            Add-Fact 'fixture-sshd-from-windows' 'reachable (WSL localhost forwarding, SSH banner read)'
            Add-Command 0 'fixture sshd in WSL scratch reachable from Windows on 127.0.0.1'
            Add-Fact 'fixture-sshd-account' $(if ($wv['wsluser'] -ieq $env:USERNAME) { 'same name as the Windows user' } else { 'differs from the Windows user (a non-root sshd authenticates only its own account)' })
            # ADR-0007 §12.47 item 8 (WU-0): the strict sshd (MaxAuthTries 3) and the account.
            $strictOk = $fx.ContainsKey('strictport') -and (& $bannerOk $fx['strictport'])
            if ($strictOk) {
                Add-Fact 'fixture-sshd-strict' 'listening on 127.0.0.1 in WSL scratch (MaxAuthTries 3; HM_FIXTURE_SSHD_STRICT_*)'
                Add-Command 0 'strict fixture sshd (MaxAuthTries 3) in WSL scratch reachable from Windows on 127.0.0.1'
            } else {
                $why = if ($fx.ContainsKey('strictwhy')) { $fx['strictwhy'] } elseif ($fx.ContainsKey('strictport')) { 'not reachable from Windows' } else { 'no answer' }
                Add-Fact 'fixture-sshd-strict' "unavailable: $why; the MaxAuthTries 3 tests report the fixture unavailable"
                Add-Command 1 'strict fixture sshd (MaxAuthTries 3) in WSL scratch reachable from Windows on 127.0.0.1'
            }
            if (Test-PlainAccount $wv['wsluser']) {
                Add-Fact 'fixture-sshd-user' 'exported as HM_FIXTURE_SSHD_USER (the WSL account; redacted as <wsluser>)'
            } else {
                Add-Fact 'fixture-sshd-user' 'not exported: the WSL account is not a plain account name'
                Add-Command 1 'HM_FIXTURE_SSHD_USER exported from the WSL account'
            }
            # M05 W4: the logs on the WSL file system when the start script named them (log=).
            $logs = Select-SshdLogs $fx $fixture.Log $fixture.LogStrict
            Add-Fact 'fixture-sshd-log' $logs.Fact
            $fixtureEnv = Get-FixtureEnvironment $fx $true $strictOk $fixture.Ak $logs.Log $fixture.AkStrict $logs.Strict $wv['wsluser']
            # ⟨M03 wave 4, W4-N01⟩ The enrollment registry on the WSL file system.
            if ($fixtureEnv.ContainsKey('HM_FIXTURE_SSHD_REGISTRY')) {
                Add-Fact 'fixture-sshd-registry' 'exported as HM_FIXTURE_SSHD_REGISTRY and HM_FIXTURE_SSHD_REGISTRY_REMOTE (owner-only, WSL scratch)'
                Add-Command 0 'fixture sshd enrollment registry in WSL scratch exported'
            } else {
                Add-Fact 'fixture-sshd-registry' 'not reported; the enrollment e2e tests fail with that reason'
                Add-Command 1 'fixture sshd enrollment registry in WSL scratch exported'
            }
        } else {
            Add-Fact 'fixture-sshd-harness' 'failed: not reachable from Windows; the tests run without HM_FIXTURE_SSHD_*'
            Add-Command 1 'fixture sshd in WSL scratch reachable from Windows on 127.0.0.1'
        }
    } else {
        Add-Fact 'fixture-sshd' "unavailable: $($fx['why'])"
        Add-Command 1 'fixture sshd in WSL scratch reachable from Windows on 127.0.0.1'
    }

    # 5. Every test binary, natively, with a timeout and its real exit code.
    # Each job has fixture sshds of its own; a job whose fixtures do not answer as the first
    # job's do is not used, and the run goes on with the jobs before it.
    $wanted = Get-JobCount $Jobs ([Environment]::ProcessorCount)
    $jobFixtureEnvs = [System.Collections.Generic.List[hashtable]]::new()
    $jobFixtureEnvs.Add($fixtureEnv)
    for ($j = 1; $j -lt $wanted; $j++) {
        if ($fixtureEnv.Count -eq 0) { $jobFixtureEnvs.Add(@{}); continue }
        $jobDir = "$wslDir/job$j"
        if ((Invoke-Wsl 'mkdir -m 700 -- "$1"' @($jobDir) 60).Code -ne 0) { break }
        $jf = Start-JobFixture $jobDir ([System.IO.Directory]::CreateDirectory((Join-Path $sshdDir "job$j")).FullName)
        $fixtures.Add($jf)
        if (-not ($jf.Fx.ContainsKey('ready') -and (& $bannerOk $jf.Fx['port']))) { break }
        $jobStrict = $jf.Fx.ContainsKey('strictport') -and (& $bannerOk $jf.Fx['strictport'])
        $jobLogs = Select-SshdLogs $jf.Fx $jf.Log $jf.LogStrict
        $jobFixture = Get-FixtureEnvironment $jf.Fx $true $jobStrict $jf.Ak $jobLogs.Log $jf.AkStrict $jobLogs.Strict $wv['wsluser']
        if ((@($jobFixture.Keys | Sort-Object) -join ',') -ne (@($fixtureEnv.Keys | Sort-Object) -join ',')) { break }
        $jobFixtureEnvs.Add($jobFixture)
    }
    $jobCount = $jobFixtureEnvs.Count
    Add-Fact 'test-jobs' $(if ($jobCount -eq $wanted) { "$jobCount" } else { "$jobCount (of ${wanted}: the next job's fixture sshds did not answer)" })
    $jobEnvs = @(foreach ($je in $jobFixtureEnvs) {
            $te = New-ChildEnvironment (@{
                    HEIMDALL_E2E_BIN = $cli; HM_FIXTURE_HOOK = $hook; HM_REPO_ROOT = $src; TEMP = $wtmp; TMP = $wtmp
                } + $je)
            # The in-box OpenSSH first (the E6 baseline), as the remote harness does.
            $te['PATH'] = (Join-Path $sys32 'OpenSSH') + ';' + $te['PATH']
            $te
        })
    $testEnv = $jobEnvs[0]
    Add-Fact 'ssh-V-tests' ((Invoke-Bounded (Join-Path $sys32 'cmd.exe') @('/d', '/c', 'ssh -V') $testEnv $run 30).Output.Trim() + ' (what the tests resolve)')
    $pipes = { @([System.IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -like '*\heimdall-hmtest-*' }).Count }
    Add-Fact 'test-pipes-before' (& $pipes)
    $arc = 0
    $work = [System.Collections.Generic.List[object]]::new()
    $sharded = @{}
    foreach ($b in $bins) {
        $sk = $skips[$b.Name]
        if ($sk -and $sk -contains '*') { [void]$skipped.Append("$($b.Name): not run on windows (build_host_paths)`n"); continue }
        $a = @()
        if ($sk) { $a += '--exact'; foreach ($n in $sk) { $a += @('--skip', $n) } }
        if ($ShardTargets -contains $b.Name) {
            $a += '--test-threads=1'
            $names = @()
            if ($jobCount -gt 1) {
                $names = @(Get-ListedTests (Invoke-Bounded $b.Exe @('--list', '--format', 'terse') $testEnv $b.Cwd 120).Output | Where-Object { $sk -notcontains $_ })
            }
            if ($names.Count -gt 1) {
                $sharded[$b.Name] = $names.Count
                foreach ($shard in (Split-Shards $names $jobCount)) {
                    $work.Add([pscustomobject]@{ Bin = $b; Args = @('--exact') + @($shard) + @('--test-threads=1', '--show-output'); Result = $null; Seconds = 0.0 })
                }
                continue
            }
        }
        $work.Add([pscustomobject]@{ Bin = $b; Args = $a + @('--show-output'); Result = $null; Seconds = 0.0 })
    }
    $startUnit = {
        param($Unit, $Slot)
        # ⟨M06 W5⟩ A target that requires -Feature runs against that build's own CLI.
        $unitEnv = $jobEnvs[$Slot]
        if ($featureCli -and $featureNames.ContainsKey($Unit.Bin.Name)) { $unitEnv = $unitEnv.Clone(); $unitEnv['HEIMDALL_E2E_BIN'] = $featureCli }
        Start-Bounded $Unit.Bin.Exe $Unit.Args $unitEnv $Unit.Bin.Cwd $TimeoutSeconds
    }
    $finishUnit = {
        param($Unit, $Handle)
        $Unit.Seconds = ([DateTime]::UtcNow - $Handle.Began).TotalSeconds
        $Unit.Result = Receive-Bounded $Handle $run
    }
    $rank = { $at = [Array]::IndexOf($SlowTargets, $_.Bin.Name); if ($at -lt 0) { $SlowTargets.Count } else { $at } }
    $together = @($work | Where-Object { $SerialTargets -notcontains $_.Bin.Name } | Sort-Object -Stable -Property $rank)
    $alone = @($work | Where-Object { $SerialTargets -contains $_.Bin.Name })
    $testsBegan = [DateTime]::UtcNow
    Invoke-UnitPool $together $jobCount $startUnit ${function:Test-BoundedReady} ${function:Test-BoundedNeedsSweep} $finishUnit
    Invoke-UnitPool $alone 1 $startUnit ${function:Test-BoundedReady} ${function:Test-BoundedNeedsSweep} $finishUnit
    Add-Fact 'test-seconds' ([Math]::Round(([DateTime]::UtcNow - $testsBegan).TotalSeconds))
    foreach ($g in @($work | Group-Object { $_.Bin.Name } | Sort-Object -Descending { ($_.Group | Measure-Object Seconds -Sum).Sum } | Select-Object -First 10)) {
        Add-Fact "test-seconds-$($g.Name)" ("{0:0} in {1} process(es), longest {2:0}" -f ($g.Group | Measure-Object Seconds -Sum).Sum, $g.Count, ($g.Group | Measure-Object Seconds -Maximum).Maximum)
    }
    foreach ($b in $bins) {
        $mine = @($work | Where-Object { $_.Bin.Name -eq $b.Name })
        if ($mine.Count -eq 0) { continue }
        $text = ''
        $code = 0
        foreach ($u in $mine) {
            $text += $u.Result.Output
            if ($text.Length -gt 0 -and -not $text.EndsWith("`n")) { $text += "`n" }
            if ($u.Result.Code -ne 0) { $code = $u.Result.Code }
        }
        [void]$tests.Append((Format-TargetOutput $b.Name $text $code))
        if ($code -ne 0) { $arc = $code }
        # Shards together run exactly the listed tests: a name lost between --list and the runs is a failure.
        if ($sharded.ContainsKey($b.Name)) {
            $ran = Get-StartedTestCount $text
            if ($ran -ne $sharded[$b.Name]) {
                Add-Command 1 "$($b.Name): its $($mine.Count) shards ran $ran of the $($sharded[$b.Name]) listed tests"
                $overall = 1
            }
        }
        # ⟨M03 E5⟩ A binary that left a process holding its pipes, or leftovers a timeout found.
        foreach ($r in @($mine | ForEach-Object { $_.Result } | Where-Object { -not $_.Drained -or $_.Leftovers.Count -gt 0 })) {
            Add-Command 1 "$($b.Name): output pipes $(if ($r.Drained) { 'drained' } else { 'still open' }) after it ended; leftover heimdall processes under the run directory with their parent gone: $($r.Leftovers.Count)"
            foreach ($l in $r.Leftovers) { Add-Fact "leftover-$($b.Name)-$($l.Pid)" (Format-Leftover $l) }
            $overall = 1
        }
    }
    if ($ArgvDump) {
        $drv = Join-Path $src 'tests\native\windows-launch\Invoke-WindowsLaunch.ps1'
        $rep = Join-Path $wtmp 'windows-launch-report.json'
        # Windows PowerShell, as the remote harness runs the drivers; the execution policy is
        # bypassed for that one process only.
        $winps = Join-Path $sys32 'WindowsPowerShell\v1.0\powershell.exe'
        $r = Invoke-Bounded $winps @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $drv, '-Heimdall', $cli, '-ArgvDump', $ArgvDump, '-Out', $rep) $testEnv $run 600
        $rows = ''
        if (Test-Path $rep) {
            $repText = Get-Content -LiteralPath $rep -Raw
            Add-Fact 'ctrl-c-inherited' (Get-CtrlCInheritedFact $repText)
            foreach ($row in @(($repText | ConvertFrom-Json).rows)) {
                $rows += "test $($row.id) ... $(if ($row.verdict -eq 'pass') { 'ok' } else { 'FAILED' })`n  observed: $($row.observed | ConvertTo-Json -Compress -Depth 4)`n"
            }
        } else {
            Add-Fact 'ctrl-c-inherited' (Get-CtrlCInheritedFact '')
            $rows = "windows_launch: no report (exit $($r.Code))`n"
        }
        [void]$tests.Append((Format-TargetOutput 'windows_launch' $rows $r.Code))
        if ($r.Code -ne 0) { $arc = $r.Code }
    } else {
        [void]$skipped.Append("windows_launch: not run (the pseudoconsole drivers need argvdump.exe, built with Go; pass -ArgvDump)`n")
    }
    # ⟨M03 E5⟩ What is left after every binary and driver ran (each recorded and stopped by exact PID).
    $after = @(Stop-LeftoverHeimdall (Get-LeftoverHeimdall $run))
    Add-Fact 'leftover-heimdall-after-tests' $after.Count
    foreach ($l in $after) { Add-Fact "leftover-after-tests-$($l.Pid)" (Format-Leftover $l) }
    Add-Command $(if ($after.Count -eq 0) { 0 } else { 1 }) "no heimdall process left under the run directory with its parent gone after the tests ($($after.Count) recorded and stopped by exact PID)"
    if ($after.Count -gt 0) { $overall = 1 }
    Add-Command $arc 'every test binary natively, each under its timeout (overall exit = last failing binary''s exit, 0 if all passed)'
    if ($arc -ne 0) { $overall = 1 }
    # ⟨M07 W8⟩ Observation lines only (no pass/fail rule reads them).
    $offered = Get-OtherKeysOffered $tests.ToString()
    if ($offered.Count -eq 0) { Add-Fact 'other-keys-offered' 'not shown (the A01 and A11 rows printed no count)' }
    foreach ($k in $offered.Keys) { Add-Fact $k $offered[$k] }
    Add-Fact 'test-pipes-after' (& $pipes)
    Add-Fact 'localappdata-heimdall-after' $(if (Test-Path (Join-Path $env:LOCALAPPDATA 'heimdall')) { 'present' } else { 'absent' })
    $ownerAfter = & $ownerDigest
    Add-Fact 'owner-ssh-git-after' $ownerAfter
    Add-Command $(if ($ownerBefore -eq $ownerAfter) { 0 } else { 1 }) '%USERPROFILE%\.ssh and .gitconfig metadata unchanged by the run'
    if ($ownerBefore -ne $ownerAfter) { $overall = 1 }
    # ⟨M06 W5⟩ 6: everything that ran passed, but a feature target did not build (blocked).
    if ($featureBlocked -and $overall -eq 0) { $overall = 6 }
} catch {
    Add-Command 1 "the run stopped: $($_.Exception.Message)"
    $overall = 1
} finally {
    # Stop the sshd this run started: by its recorded PID, start time and configuration path
    # (hm2_stop_recorded), then the wsl.exe process through its own handle.
    # Each cleanup step reports its own failure and never stops the others or the bundle.
    try {
        if ($wslDir) {
            $r = Invoke-Wsl ($remoteLib + "`n" + (Get-SshdStopScript) + "`n") @($wslDir) 120
            $atEnd = Get-SshdAtEnd $r.Output
            Add-Fact 'fixture-sshd-at-end' $atEnd
            # Only `stopped` (signalled and gone) or `gone` (already exited) leaves no sshd
            # behind; `mismatch`, `still-running`, `none` or no answer at all means one may
            # still be running in WSL, and that is a failure of the run, not just a fact.
            $ended = Test-SshdAtEndOk $atEnd
            Add-Command $(if ($ended) { 0 } else { 1 }) 'wsl.exe: the recorded fixture sshd is stopped (or already gone) at the end of the run'
            if (-not $ended) { $overall = 1 }
            # The strict sshd likewise; `none` is accepted only when it never reported starting.
            $atEndStrict = Get-SshdAtEnd $r.Output 'stopstrict'
            Add-Fact 'fixture-sshd-strict-at-end' $atEndStrict
            $endedStrict = Test-StrictSshdAtEndOk $atEndStrict $fx.ContainsKey('strictport')
            Add-Command $(if ($endedStrict) { 0 } else { 1 }) 'wsl.exe: the recorded strict fixture sshd is stopped (or already gone, or never started) at the end of the run'
            if (-not $endedStrict) { $overall = 1 }
        }
        $jobsEnded = $true
        foreach ($f in @($fixtures | Select-Object -Skip 1)) {
            $r = Invoke-Wsl ($remoteLib + "`n" + (Get-SshdStopScript) + "`n") @($f.Dir) 120
            $okDefault = Test-StrictSshdAtEndOk (Get-SshdAtEnd $r.Output) $f.Fx.ContainsKey('port')
            $okStrict = Test-StrictSshdAtEndOk (Get-SshdAtEnd $r.Output 'stopstrict') $f.Fx.ContainsKey('strictport')
            if (-not ($okDefault -and $okStrict)) { $jobsEnded = $false }
        }
        if ($fixtures.Count -gt 1) {
            Add-Command $(if ($jobsEnded) { 0 } else { 1 }) 'wsl.exe: the recorded fixture sshds of the further test jobs are stopped (or already gone, or never started) at the end of the run'
            if (-not $jobsEnded) { $overall = 1 }
        }
        foreach ($f in $fixtures) {
            if (-not $f.Proc.WaitForExit(30000)) { $f.Proc.Kill($true); $f.Proc.WaitForExit() }
            [void]$f.Err.Wait(5000)
            $f.Proc.Dispose()
        }
    } catch { Add-Command 1 "stopping the fixture sshd: $($_.Exception.Message)"; $overall = 1 }
    # 9. Remove the build, the toolchain and the WSL scratch; keep the bundle.
    try {
        if ($wslDir) {
            $r = Invoke-Wsl 'set -u; case "$1" in "$HOME"/hm-m02-local-*) rm -rf -- "$1" && test ! -e "$1" ;; *) exit 2 ;; esac' @($wslDir) 300
            Add-Command $r.Code 'wsl.exe: remove exactly the WSL scratch directory, then check it is absent'
            if ($r.Code -ne 0) { $overall = 1 }
        }
    } catch { Add-Command 1 "removing the WSL scratch directory: $($_.Exception.Message)"; $overall = 1 }
    foreach ($d in @($src, $tools, $wtmp, $sshdDir, (Join-Path $run 'githome'))) {
        if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }
    $gone = -not ((Test-Path -LiteralPath $src) -or (Test-Path -LiteralPath $tools) -or (Test-Path -LiteralPath $wtmp))
    Add-Command $(if ($gone) { 0 } else { 1 }) 'remove the clone, the build and the toolchain from the run directory, then check they are absent'
    if (-not $gone) { $overall = 1 }
    # ⟨M04 Windows fix round 5⟩ The tests' scratch registry keys' parent: removed when empty
    # (never recursively), reported either way.
    try { Add-Fact 'heimdalltest-parent' (Remove-EmptyHeimdallTestParent) }
    catch { Add-Fact 'heimdalltest-parent' "unreadable ($($_.Exception.GetType().Name))" }

    # 7 and 8. Redact, mask, scan, bundle.
    $rules = Get-RunRedactionRules $wv $run $env:USERPROFILE $env:USERNAME $env:COMPUTERNAME ([System.Net.Dns]::GetHostName())
    $raw = @{ 'tests.txt' = $tests.ToString(); 'commands.txt' = $commands.ToString(); 'host.txt' = $hostFacts.ToString();
        'build.txt' = $build.ToString(); 'skipped.txt' = $skipped.ToString(); 'canary-scan.txt' = '' }
    $p = Protect-BundleFiles $raw $rules
    $m = Get-ProtectedMetadata $Label $rules
    $canaryTotal = $p.Canaries + $m.Canaries
    $leakTotal = $p.Leaks + $m.Leaks
    $files = $p.Files
    $files['canary-scan.txt'] = "canary-prefix occurrences in saved output and metadata: $canaryTotal (values masked before the bundle was written)`n"
    $files['commands.txt'] += Format-CommandLine $(if ($canaryTotal -eq 0) { 0 } else { 1 }) "canary-prefix scan over saved output and metadata (count = $canaryTotal)"
    $files['commands.txt'] += Format-CommandLine $(if ($leakTotal -eq 0) { 0 } else { 1 }) "leak scan: saved files and metadata still naming a host, a user or a home ($leakTotal)"
    if ($canaryTotal -ne 0 -or $leakTotal -ne 0) { $overall = 1 }
    $meta = [ordered]@{ commit = $Commit; label = $m.Label; started_at = $started; finished_at = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); exit = $overall }
    $b = New-Bundle $files $meta
    [System.IO.File]::WriteAllText((Join-Path $bundleDir 'bundle.json'), $b.Json, [System.Text.UTF8Encoding]::new($false))
    [System.IO.File]::WriteAllText((Join-Path $bundleDir 'bundle.b64'), $b.Text, [System.Text.UTF8Encoding]::new($false))
    Write-Output "bundle: <run>\bundle\bundle.b64 ($($b.Text.Length) characters); import it with tests/native/m02/import-windows-bundle.py"
    Write-Output $b.Text
}
exit $overall
