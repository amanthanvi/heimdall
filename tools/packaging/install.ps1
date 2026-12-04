# Install or update Heimdall for the current Windows user (m08-plan U2a; ADR-0014 section 4.3).
#
# STATUS: run on Windows. Its self-test (tests\native\m08\lifecycle\install-selftest.ps1,
# fake executables) and revert proofs pass on the PC under Windows PowerShell 5.1 and
# PowerShell 7 (jobs 31, 32 and 43), and a real Windows archive was installed, updated and
# rolled back as files (jobs 40 and 43; its executable never run). A release run in a fresh
# account (B2) or on a clean machine (B15) is still open.
#
# Usage, from inside the unpacked archive (Windows PowerShell 5.1 or PowerShell 7):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1                install or update
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Rollback      put the previous pair back
#   ... -Prefix <dir>          default: %LOCALAPPDATA%\Programs\Heimdall
#   ... -AssumeStopped         you have checked that no Heimdall runtime is running, and the
#                              installed executable cannot say so itself (it is broken)
# Exit code: 0 done; 1 refused or failed; 2 usage.
#
# BEFORE YOU RUN THIS: check the archive against SHA256SUMS from the Heimdall repository
# (docs\operations\install.md). This script cannot do that for you. It does check that the
# unpacked files match the archive's own MANIFEST.sha256.
#
# It needs no administrator rights, edits no PATH, profile or %USERPROFILE%\.ssh, starts
# nothing and contacts nothing.
#
# WHAT IT WILL AND WILL NOT TOUCH. It writes nine names in the prefix: heimdall.exe,
# heimdall.previous.exe, .heimdall.new.exe, .heimdall.swap.exe, .heimdall.updating, and the WSL helper
# directories linux-x86_64, linux-x86_64.previous, .linux-x86_64.new, .linux-x86_64.swap.
# Before any write, each must be absent or exactly what the script expects: a regular file
# for the four executables and the update marker, a real directory for the four helper
# directories. A directory
# where a file belongs, a file where a directory belongs, or a junction, symbolic link or
# other reparse point at any of them is REFUSED, and nothing is changed (review
# M08-W01-R01). It never deletes recursively: from a helper directory it removes only the
# files the archive's manifest names, then the directory if that left it empty; anything
# else found inside stops the script with the directory left as it is.
#
# THE PAIR. heimdall.exe and the helper in linux-x86_64 are one unit (review M08-W01-R02;
# M08-W1-F1). An UPDATE (the executable is not this version) keeps the whole current pair
# under the .previous names, discarding the older .previous pair first, and puts a complete
# new pair in place, so .previous always holds exactly the one pair that was in place. A
# REPAIR (the executable is this version, the helper is missing or different) replaces the
# helper in place and leaves .previous untouched. During an update a failure part-way puts
# BOTH halves back; a repair that fails leaves the executable as it was and the helper
# possibly missing, and running the script again repairs it (review M08-W1-R05). A rerun
# checks both digests against the manifest before it says "already installed". -Rollback
# refuses unless .previous holds a complete pair; it first finishes or undoes an interrupted
# rollback, and otherwise changes nothing.
#
# WINDOWS ORDER. A running executable cannot be overwritten or deleted, but it can be
# renamed, so the current pair is RENAMED aside and the staged pair renamed into place.
# Between those renames the install path holds no heimdall.exe for an instant. A failure
# there is undone. A process killed there leaves the previous executable under its
# .previous name and, if it stopped before the helper's rename, the previous helper still at
# the current name: running the same archive's script again finishes the update (review
# M08-W1-R05). (install.sh's single atomic rename is not available for a mapped image on
# NTFS.)
[CmdletBinding()]
param(
    [string]$Prefix = "",
    [switch]$Rollback,
    [switch]$AssumeStopped
)
$ErrorActionPreference = "Stop"
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    # An intermediate process can pass PowerShell 7's module paths to Windows PowerShell 5.1.
    # Load the cmdlets this script uses from 5.1's own modules before restoring the caller's path.
    $inheritedModulePath = $env:PSModulePath
    try {
        $env:PSModulePath = [System.IO.Path]::Combine($PSHOME, 'Modules')
        Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility -Scope Local
    } finally {
        $env:PSModulePath = $inheritedModulePath
    }
}
$here = $PSScriptRoot
function Say([string]$m) { Write-Host "install: $m" }
# While $script:removeStaged is set (the check of the freshly staged pair, W-RC1 ruling 17), a
# refusal also removes what this run staged, and nothing else.
$script:removeStaged = $false
function Die([string]$m) {
    Write-Host "install: $m"
    if ($script:removeStaged) { $script:removeStaged = $false; Remove-Staged }
    exit 1
}
function Sha([string]$p) { (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() }

if (-not $Prefix) {
    if (-not $env:LOCALAPPDATA) { Write-Host "install: -Prefix is required (LOCALAPPDATA is not set)"; exit 2 }
    $Prefix = Join-Path (Join-Path $env:LOCALAPPDATA "Programs") "Heimdall"
}
$helperName = "linux-x86_64"
$cur = Join-Path $Prefix "heimdall.exe"
$prev = Join-Path $Prefix "heimdall.previous.exe"
$new = Join-Path $Prefix ".heimdall.new.exe"
$swap = Join-Path $Prefix ".heimdall.swap.exe"
$curH = Join-Path $Prefix $helperName
$prevH = Join-Path $Prefix "$helperName.previous"
$newH = Join-Path $Prefix ".$helperName.new"
$swapH = Join-Path $Prefix ".$helperName.swap"
# Written just before rename 3a, only when rename 3b follows, and removed after 4b (review
# M08-W2-R01, RC01): the only evidence that an update stopped between its renames. Only its
# presence is read; the digest it holds is for a person looking at it. A leftover one is
# removed by a rerun that finds the installed pair complete and matching its manifest, and
# -Rollback refuses while one is present.
$mark = Join-Path $Prefix ".heimdall.updating"

# 'absent', 'file', 'dir' or 'link' (any reparse point: junction, symbolic link, mount point;
# a dangling link too). Nothing is followed.
# A path that cannot be inspected (access denied, an invalid name, any error other than
# "not there") is never treated as free: the script stops.
function Kind([string]$p) {
    try { $a = [System.IO.FileInfo]::new($p).Attributes }
    catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] { return 'absent' }
    catch { Die "cannot inspect $p ($($_.Exception.GetType().Name)). Nothing was changed by this step; resolve that and run this again." }
    if ([int]$a -eq -1) { return 'absent' }
    if ($a -band [System.IO.FileAttributes]::ReparsePoint) { return 'link' }
    if ($a -band [System.IO.FileAttributes]::Directory) { return 'dir' }
    return 'file'
}
# W01-R01-BEGIN (the revert proof replaces this function's body; see install-revert-proofs.ps1)
function Assert-Names {
    $pk = Kind $Prefix
    if ($pk -ne 'absent' -and $pk -ne 'dir') { Die "$Prefix is a $pk, not a directory. Nothing was changed." }
    foreach ($p in $cur, $prev, $new, $swap, $mark) {
        $k = Kind $p
        if ($k -ne 'absent' -and $k -ne 'file') { Die "$p is a $k where this script keeps a file. It was left untouched; remove or move it yourself and run this again. Nothing was changed." }
    }
    foreach ($p in $curH, $prevH, $newH, $swapH) {
        $k = Kind $p
        if ($k -ne 'absent' -and $k -ne 'dir') { Die "$p is a $k where this script keeps a directory. It was left untouched; remove or move it yourself and run this again. Nothing was changed." }
    }
}
# W01-R01-END

# A manifest name is a relative path with '/' separators and nothing else: no empty, '.' or
# '..' segment, no backslash, no colon (so no drive and no stream), no leading '/', no
# control character. Anything else is refused when the manifest is read, before any write,
# so a name can never be joined into a path outside the archive or the prefix.
function Test-ManifestName([string]$name) {
    if (-not $name -or $name.StartsWith('/') -or $name.IndexOfAny([char[]]@('\', ':')) -ge 0) { return $false }
    foreach ($c in $name.ToCharArray()) { if ([int]$c -lt 32 -or [int]$c -eq 127) { return $false } }
    foreach ($seg in $name.Split('/')) { if ($seg -eq '' -or $seg -eq '.' -or $seg -eq '..') { return $false } }
    return $true
}
# The path of `rel` under `dir`, walking one component at a time: every intermediate
# component must be a real directory. Returns $null when one is absent; stops the script
# when one is a link (junction, symbolic link, any reparse point) or a file, so nothing is
# ever read, checked or deleted THROUGH a link.
function Resolve-Under([string]$dir, [string]$rel) {
    $parts = $rel.Split('/'); $at = $dir
    for ($i = 0; $i -lt $parts.Length - 1; $i++) {
        $at = Join-Path $at $parts[$i]
        $k = Kind $at
        if ($k -eq 'absent') { return $null }
        if ($k -ne 'dir') { Die "$at is a $k inside a directory this script manages. It was left untouched; remove or move it yourself and run this again." }
    }
    return (Join-Path $at $parts[$parts.Length - 1])
}
# The files the archive's manifest names inside the helper directory (relative, with '/').
$script:helperFiles = @()
# Remove a helper directory this script owns: only the files the manifest names, then the
# directory if that left it empty. Never recursive. Anything else inside stops the script.
function Remove-OwnedHelper([string]$dir) {
    if ((Kind $dir) -eq 'absent') { return }
    foreach ($rel in $script:helperFiles) {
        $f = Resolve-Under $dir $rel
        if ($f -and (Kind $f) -eq 'file') { [System.IO.File]::Delete($f) }
    }
    # Empty subdirectories the manifest's files lived in, deepest first, non-recursively.
    $subs = $script:helperFiles | ForEach-Object { $parts = $_.Split('/'); for ($i = $parts.Length - 1; $i -ge 1; $i--) { ($parts[0..($i - 1)] -join '/') } } | Sort-Object -Unique -Descending
    foreach ($s in $subs) {
        $d = $dir
        foreach ($part in $s.Split('/')) { $d = Join-Path $d $part }
        if ((Kind $d) -eq 'dir' -and -not [System.IO.Directory]::EnumerateFileSystemEntries($d).GetEnumerator().MoveNext()) { [System.IO.Directory]::Delete($d, $false) }
    }
    if ([System.IO.Directory]::EnumerateFileSystemEntries($dir).GetEnumerator().MoveNext()) {
        Die "$dir holds something this script did not put there. It was left as it is; remove or move it yourself and run this again."
    }
    [System.IO.Directory]::Delete($dir, $false)
}

# Whether a helper directory holds only files the manifest names (and their subdirectories),
# all real files and directories. Reads only. So a removal that would stop half-way on a
# foreign file is refused before anything is removed (M08-W1-F1: the older .previous pair is
# discarded as one unit).
function Test-OwnedHelper([string]$dir) {
    if ((Kind $dir) -eq 'absent') { return $true }
    $known = @{}
    foreach ($rel in $script:helperFiles) {
        $known[$rel] = 'file'
        $parts = $rel.Split('/')
        for ($i = 1; $i -lt $parts.Length; $i++) { $known[($parts[0..($i - 1)] -join '/')] = 'dir' }
    }
    $todo = New-Object System.Collections.Queue; $todo.Enqueue('')
    while ($todo.Count -gt 0) {
        $relDir = $todo.Dequeue()
        $abs = $dir; if ($relDir) { foreach ($part in $relDir.Split('/')) { $abs = Join-Path $abs $part } }
        foreach ($entry in [System.IO.Directory]::EnumerateFileSystemEntries($abs)) {
            $name = [System.IO.Path]::GetFileName($entry)
            $rel = if ($relDir) { "$relDir/$name" } else { $name }
            $k = Kind $entry
            if (-not $known.ContainsKey($rel) -or $known[$rel] -ne $k) { return $false }
            if ($k -eq 'dir') { $todo.Enqueue($rel) }
        }
    }
    return $true
}

# Renames are recorded so a failure can put every one of them back, newest first. Two test
# switches: HM_INSTALL_TEST_FAIL_AT=<tag> makes that rename fail (an injected I/O error);
# HM_INSTALL_TEST_STOP_AFTER=<tag> exits right after it, as a killed process would.
$script:done = New-Object System.Collections.ArrayList
function Move-Recorded([string]$from, [string]$to, [string]$tag) {
    if ($env:HM_INSTALL_TEST_FAIL_AT -eq $tag) { throw "injected failure at $tag" }
    if ((Kind $from) -eq 'dir') { [System.IO.Directory]::Move($from, $to) } else { [System.IO.File]::Move($from, $to) }
    [void]$script:done.Add(@($from, $to))
    if ($env:HM_INSTALL_TEST_STOP_AFTER -eq $tag) { Say "stopped after $tag (test)"; exit 1 }
}
function Undo-Recorded {
    for ($i = $script:done.Count - 1; $i -ge 0; $i--) {
        $from = $script:done[$i][0]; $to = $script:done[$i][1]
        if ((Kind $to) -ne 'absent' -and (Kind $from) -eq 'absent') {
            if ((Kind $to) -eq 'dir') { [System.IO.Directory]::Move($to, $from) } else { [System.IO.File]::Move($to, $from) }
        }
    }
    $script:done.Clear()
}

# Is a runtime of the installed executable running? Three answers, and only 'none' lets an
# update proceed (the rule of install.sh):
#   none     the executable itself says "no runtime is running";
#   running  a runtime answered;
#   unknown  anything else: no output, an error, an advertisement it does not trust.
# And whatever it says, a live process started from the installed path refuses the update:
# the executable says "no runtime is running" for an unreachable endpoint too.
function Runtime-State {
    switch ($env:HM_INSTALL_TEST_STATUS) {   # the self-test has no real executable to ask
        "@none" { return 'none' } "@running" { return 'running' } "@empty" { $out = "" } "@error" { return 'unknown' }
        default {
            if ((Kind $cur) -eq 'absent') { return 'none' }
            try { $out = (& $cur --json --non-interactive service status 2>$null | Out-String) } catch { return 'unknown' }
        }
    }
    if ($out -match '"running":true') { return 'running' }
    if ($out -match '"message":"no runtime is running"') { return 'none' }
    return 'unknown'
}
# The full path of `p` with every symbolic link and junction in it replaced by its target
# (review M08-W1-R06), so a relative -Prefix, forward slashes, '..', or a prefix or a process
# path that passes through a link compare equal. Nothing is written; a component that cannot
# be inspected or resolved is left as it is. Not resolved, and said: a subst drive letter and
# an 8.3 short name; a process started that way is caught only by the runtime query.
function Resolve-Final([string]$p) {
    try { $p = [System.IO.Path]::GetFullPath($p) } catch { return $p }
    for ($n = 0; $n -lt 40; $n++) {
        $root = [System.IO.Path]::GetPathRoot($p)
        $parts = $p.Substring($root.Length).Split([char[]]@('\', '/'), [System.StringSplitOptions]::RemoveEmptyEntries)
        $at = $root; $moved = $false
        for ($i = 0; $i -lt $parts.Length; $i++) {
            $next = Join-Path $at $parts[$i]
            $isLink = $false
            try { $a = [System.IO.FileInfo]::new($next).Attributes; $isLink = ([int]$a -ne -1) -and ($a -band [System.IO.FileAttributes]::ReparsePoint) } catch { }
            if ($isLink) {
                $t = $null
                try { $t = (Get-Item -LiteralPath $next -Force).Target } catch { }
                if ($t -is [array]) { $t = $t[0] }
                if (-not $t) { return $p }
                if (-not [System.IO.Path]::IsPathRooted($t)) { $t = Join-Path $at $t }
                $rest = @(); if ($i + 1 -lt $parts.Length) { $rest = $parts[($i + 1)..($parts.Length - 1)] }
                foreach ($r in $rest) { $t = Join-Path $t $r }
                try { $p = [System.IO.Path]::GetFullPath($t) } catch { return $p }
                $moved = $true; break
            }
            $at = $next
        }
        if (-not $moved) { return $p }
    }
    return $p
}
function Live-FromCur {
    if ($env:HM_INSTALL_TEST_LIVE) { return @([int]$env:HM_INSTALL_TEST_LIVE) }
    $want = Resolve-Final $cur
    # The self-test hands in process paths (pid=path;...) to exercise the comparison.
    $procs = if ($env:HM_INSTALL_TEST_PROCESS_PATHS) {
        foreach ($e in $env:HM_INSTALL_TEST_PROCESS_PATHS.Split(';')) { $k = $e.Split('=', 2); [pscustomobject]@{ Id = [int]$k[0]; Path = $k[1] } }
    } else { Get-Process -ErrorAction SilentlyContinue }
    $ids = @()
    foreach ($p in $procs) {
        try { if ($p.Path -and $p.Id -ne $PID -and ((Resolve-Final $p.Path) -ieq $want)) { $ids += $p.Id } } catch { }
    }
    return $ids
}
function Require-Stopped {
    $live = @(Live-FromCur)
    if ($live.Count -gt 0) {
        Say "a process started from $cur is running (pid $($live -join ' ')). Stop it first: heimdall service stop"
        Say "(heimdall service stop --preview lists what stopping interrupts, and changes nothing)"
        Die "(-AssumeStopped does not override this: the process is there). Nothing was changed."
    }
    if ($AssumeStopped) { Say "-AssumeStopped: not asking the installed executable whether a runtime is running"; return }
    switch (Runtime-State) {
        'none' { return }
        'running' {
            Say "a Heimdall runtime is running. Stop it first: heimdall service stop"
            Say "stopping closes Heimdall's own shared SSH connections and the sessions over them; connections that connect or run started are left to their client."
            Say "To see what it would interrupt, run first: heimdall service stop --preview (it changes nothing)"
            Die "(docs\operations\update-and-rollback.md lists what else). Nothing was changed."
        }
        default {
            Say "cannot tell whether a Heimdall runtime is running: the installed executable did not answer"
            Say "'no runtime is running'. Run: heimdall service status  and  heimdall service stop"
            Die "If no heimdall process is running (check Task Manager), run this again with -AssumeStopped. Nothing was changed."
        }
    }
}

# An interrupted rollback is recognized by its spare names and settled as a unit, in the
# direction the executable shows: if the install path has no heimdall.exe, the rollback had
# not put the previous one in place, and both halves are put back as they were; otherwise it
# had, and both halves are finished.
function Settle-InterruptedRollback {
    $se = (Kind $swap) -ne 'absent'; $sh = (Kind $swapH) -ne 'absent'
    if (-not $se -and -not $sh) { return }
    # W-RC1-B7-BEGIN
    # The spare executable takes an executable name below, so it is checked as one first
    # (review M09-W-RC1 B7): another account may still be able to write it. Refused before
    # anything is moved.
    if ($se) { Test-Entry $swap 'executable' }
    # W-RC1-B7-END
    if ($se -and (Kind $cur) -eq 'absent') {
        [System.IO.File]::Move($swap, $cur)
        if ($sh -and (Kind $curH) -eq 'absent') { [System.IO.Directory]::Move($swapH, $curH) }
        elseif ($sh) { Die "an interrupted rollback left $swapH beside $curH; move one of them yourself and run this again." }
        Say "undid an interrupted rollback: the pair it was replacing is back in place"
        return
    }
    # The executable half was replaced (or finished): finish both halves.
    if ($sh) {
        if ((Kind $curH) -eq 'absent' -and (Kind $prevH) -ne 'absent') { [System.IO.Directory]::Move($prevH, $curH) }
        if ((Kind $prevH) -ne 'absent') { Die "an interrupted rollback left $swapH, $curH and $prevH; move one of them yourself and run this again." }
        [System.IO.Directory]::Move($swapH, $prevH)
    }
    if ($se) {
        if ((Kind $prev) -ne 'absent') { Die "an interrupted rollback left $swap, $cur and $prev; move one of them yourself and run this again." }
        [System.IO.File]::Move($swap, $prev)
    }
    Say "finished an interrupted rollback: the pair it replaced is kept under the .previous names"
}

# T03C-01-BEGIN
# The prefix must be protected from other accounts before this script runs anything in it
# (the runtime query starts the installed executable) or writes there (review M09-T03C-01).
# Checked, before anything else touches the prefix:
#   - the prefix, and each directory above it up to (not including) your profile directory
#     or the drive root, both as given and with its junctions and links resolved: owned by
#     you, SYSTEM, Administrators or TrustedInstaller, and no access rule that applies to it
#     lets any other account write, delete, or change its permissions or owner;
#   - in every entry checked here, no inheritable access rule (inherit-only or not) would let
#     another account do so on a file or directory created in it (W-RC1 E1): such a rule is
#     copied onto what this script stages. CREATOR OWNER becomes you on the new item and is
#     allowed; CREATOR GROUP becomes your primary group, which can have other members, and is
#     not;
#   - the prefix itself is not a junction, link or other reparse point (Assert-Names);
#   - an installed executable (heimdall.exe, heimdall.previous.exe), and a spare one an
#     interrupted rollback left before it takes one of those names: owned by you, SYSTEM,
#     Administrators or TrustedInstaller, and no other account may write it.
#   - the WSL helper directories that exist (linux-x86_64, linux-x86_64.previous,
#     .linux-x86_64.new, .linux-x86_64.swap) and everything inside them, before any of them
#     is used, kept or renamed (W-RC1 ruling 14: the runtime runs the helper from there inside
#     WSL with no digest check): the same rule as an executable;
#   - the executable and the helper directory this run stages, once staged and before either
#     is renamed into place (W-RC1 ruling 17: a new item can take an inherited rule): the same
#     rule; refused, what this run staged is removed;
#   - no path checked here contains a newline or another control character (ruling 17).
# Deny rules are not counted in your favour. A run under PowerShell 7 on macOS or Linux
# checks the owner and the mode bits instead (the self-test's rehearsal there).
$script:onWindows = ($PSVersionTable.PSEdition -eq 'Desktop') -or $IsWindows
# SYSTEM, Administrators, TrustedInstaller.
$script:systemSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
# WriteData/CreateFiles, AppendData/CreateDirectories, DeleteSubdirectoriesAndFiles,
# Delete, ChangePermissions, TakeOwnership, GENERIC_ALL, GENERIC_WRITE.
$script:writeMask = [int64]0x500D0046
if ($script:onWindows) {
    $script:meSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
} else {
    $script:meName = [System.Environment]::UserName
}
$script:createdPrefix = $false
function Refuse-Unsafe([string]$m) {
    # A prefix this run created and that turned out unsafe (an inherited rule) is removed
    # again, empty as it was made.
    if ($script:createdPrefix) { try { [System.IO.Directory]::Delete($Prefix, $false) } catch { } }
    Die "$m This script runs and replaces the executable there, so it installs only into a directory that you own and that no other account can write, below directories that are the same (the default prefix is). Choose another -Prefix, or remove the other accounts' access. Nothing was changed."
}
# A path with a control character (a newline included) is refused before it is inspected
# (W-RC1 ruling 17): this script never checks or installs into such a name. The path is shown
# with each control character replaced by '?'.
function Assert-NoControl([string]$p) {
    foreach ($c in $p.ToCharArray()) {
        if ([int]$c -lt 32 -or [int]$c -eq 127) {
            $shown = -join ($p.ToCharArray() | ForEach-Object { if ([int]$_ -lt 32 -or [int]$_ -eq 127) { '?' } else { $_ } })
            Die "$shown contains a newline or another control character, which this script does not check or install into. Choose another -Prefix. Nothing was changed."
        }
    }
}
# W-RC1-E1-BEGIN (the self-test's revert proof removes the inheritable-rule branch)
# One access rule, as plain values: what is wrong with it, or $null. Rights: the access mask;
# inherit: ContainerInherit 1, ObjectInherit 2; propagation: InheritOnly 2; type: Allow or Deny.
function Get-AceRefusal([string]$sid, [int64]$rights, [int]$inherit, [int]$propagation, [string]$type) {
    if ($type -ne 'Allow' -or ($rights -band $script:writeMask) -eq 0) { return $null }
    # You, OWNER RIGHTS (S-1-3-4: the owner, checked separately), CREATOR OWNER (S-1-3-0:
    # grants nothing itself and becomes you on a new item), SYSTEM and the like.
    if ($sid -eq $script:meSid -or $sid -eq 'S-1-3-4' -or $sid -eq 'S-1-3-0' -or ($script:systemSids -contains $sid)) { return $null }
    if (($propagation -band 2) -eq 0) { return "can be written by another account ($sid)." }
    if (($inherit -band 3) -ne 0) { return "passes write access to another account ($sid) on to every file or directory created in it (an inheritable rule)." }
    return $null
}
# W-RC1-E1-END
# Check one entry. Role: prefix, ancestor or executable.
function Test-Entry([string]$p, [string]$role) {
    Assert-NoControl $p
    $k = Kind $p
    if ($k -eq 'absent') { return }
    if ($k -eq 'link' -and $role -ne 'ancestor') { Refuse-Unsafe "$p is a junction, link or other reparse point." }
    if ($script:onWindows) {
        try {
            $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
            $fsi = if ($k -eq 'file') { [System.IO.FileInfo]::new($p) } else { [System.IO.DirectoryInfo]::new($p) }
            $acl = if ($PSVersionTable.PSEdition -eq 'Desktop') { $fsi.GetAccessControl($sections) } else { [System.IO.FileSystemAclExtensions]::GetAccessControl($fsi, $sections) }
            $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
            $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        } catch { Die "cannot read the owner and permissions of $p ($($_.Exception.GetType().Name)). Nothing was changed." }
        $ownerOk = ($owner -eq $script:meSid) -or ($script:systemSids -contains $owner)
        if (-not $ownerOk) { Refuse-Unsafe "$p is owned by another account ($owner)." }
        foreach ($r in $rules) {
            $why = Get-AceRefusal $r.IdentityReference.Value ([int64]$r.FileSystemRights) ([int]$r.InheritanceFlags) ([int]$r.PropagationFlags) ([string]$r.AccessControlType)
            if ($why) { Refuse-Unsafe "$p $why" }
        }
    } else {
        try { $item = Get-Item -LiteralPath $p -Force; $mode = [string]$item.UnixMode; $user = [string]$item.User }
        catch { Die "cannot inspect $p ($($_.Exception.GetType().Name)). Nothing was changed." }
        $ownerOk = ($user -ceq $script:meName) -or ($user -ceq 'root')
        if (-not $ownerOk) { Refuse-Unsafe "$p is owned by another account ($user)." }
        if ($k -eq 'link') { return }
        if ($mode.Length -lt 10) { Die "cannot inspect $p (mode '$mode'). Nothing was changed." }
        if ($mode[5] -eq 'w' -or $mode[8] -eq 'w') {
            # A root-owned sticky directory above the prefix (as /tmp): others can add names, not replace ours.
            if (-not ($role -eq 'ancestor' -and $user -ceq 'root' -and $mode[0] -eq 'd' -and ($mode[9] -eq 't' -or $mode[9] -eq 'T'))) { Refuse-Unsafe "$p can be written by other accounts (mode $mode)." }
        }
    }
}
# Said when a write in the prefix is refused: an earlier install from an elevated prompt
# leaves files owned by SYSTEM or Administrators.
function Permission-Hint($err) {
    $e = $err.Exception; while ($e -and -not ($e -is [System.UnauthorizedAccessException])) { $e = $e.InnerException }
    if ($e) { return " If $Prefix or the files in it belong to SYSTEM or Administrators (an earlier install from an elevated prompt), run this script again from an elevated prompt, or remove those files yourself and run it again." }
    return ""
}
function Same-Path([string]$a, [string]$b) {
    if (-not $a -or -not $b) { return $false }
    $a = $a.TrimEnd('\', '/'); $b = $b.TrimEnd('\', '/')
    if ($script:onWindows) { return $a -ieq $b } else { return $a -ceq $b }
}
# p (as role), then each directory above it, until the profile directory or the root.
function Walk-Up([string]$p, [string]$role) {
    $profileDir = if ($script:onWindows) { $env:USERPROFILE } else { $env:HOME }
    $d = [System.IO.DirectoryInfo]::new($p)
    while ($null -ne $d) {
        if ($role -ne 'prefix' -and ($null -eq $d.Parent -or (Same-Path $d.FullName $profileDir))) { return }
        Test-Entry $d.FullName $role
        $role = 'ancestor'; $d = $d.Parent
    }
}
function Assert-SafePrefix {
    Assert-NoControl $Prefix
    $full = [System.IO.Path]::GetFullPath($Prefix)
    # The same directories with their links resolved.
    $real = Resolve-Final $full
    # Both paths are checked for control characters before either walk (their ancestors are
    # parts of them).
    Assert-NoControl $full; Assert-NoControl $real
    Walk-Up $full 'prefix'
    if (-not (Same-Path $real $full)) { Walk-Up $real 'prefix' }
}
# A helper directory, and every entry below it (a link there is refused, never followed),
# checked as an executable (W-RC1 ruling 14).
function Test-HelperTree([string]$h) {
    if ((Kind $h) -eq 'absent') { return }
    Test-Entry $h 'executable'
    $todo = New-Object System.Collections.Queue; $todo.Enqueue($h)
    while ($todo.Count -gt 0) {
        foreach ($entry in [System.IO.Directory]::EnumerateFileSystemEntries($todo.Dequeue())) {
            if ((Kind $entry) -eq 'link') { Die "$entry is a link inside a directory this script manages. It was left untouched; remove or move it yourself and run this again." }
            Test-Entry $entry 'executable'
            if ((Kind $entry) -eq 'dir') { $todo.Enqueue($entry) }
        }
    }
}
# W-RC1-R14-BEGIN (the self-test's revert proof removes this function's body)
# Each helper directory that exists is checked before any of them is used, kept or renamed.
function Assert-SafeHelpers {
    foreach ($h in $curH, $prevH, $newH, $swapH) { Test-HelperTree $h }
}
# W-RC1-R14-END
# What this run staged (.heimdall.new.exe, .linux-x86_64.new) is removed on a refusal of the
# staged pair: the staged file, and from the staged helper directory only the files the
# manifest names (Remove-OwnedHelper).
function Remove-Staged {
    if ((Kind $new) -eq 'file') { [System.IO.File]::Delete($new) }
    Remove-OwnedHelper $newH
}
# The self-test's seam (HM_INSTALL_TEST_OPEN_STAGED=exe|helper|helperfile): let other
# accounts write a staged item right after it is staged, as an inherited rule on the prefix
# could (W-RC1 ruling 17). On Windows an access rule for Everyone; elsewhere the others'
# write bit.
function Open-StagedForTest([string]$what) {
    $p = switch ($what) { 'exe' { $new } 'helper' { $newH } 'helperfile' { Join-Path $newH 'heimdall' } default { return } }
    if ($script:onWindows) {
        $fsi = if ((Kind $p) -eq 'dir') { [System.IO.DirectoryInfo]::new($p) } else { [System.IO.FileInfo]::new($p) }
        $acl = if ($PSVersionTable.PSEdition -eq 'Desktop') { $fsi.GetAccessControl() } else { [System.IO.FileSystemAclExtensions]::GetAccessControl($fsi) }
        $everyone = New-Object System.Security.Principal.SecurityIdentifier 'S-1-1-0'
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($everyone, [System.Security.AccessControl.FileSystemRights]::Write, [System.Security.AccessControl.AccessControlType]::Allow)))
        if ($PSVersionTable.PSEdition -eq 'Desktop') { $fsi.SetAccessControl($acl) } else { [System.IO.FileSystemAclExtensions]::SetAccessControl($fsi, $acl) }
    } else { & chmod o+w $p }
}
# T03C-01-END

# The self-test's seam for the rule above, which the rehearsal on macOS or Linux cannot reach
# through a real ACL: HM_INSTALL_TEST_ACE holds records "sid,rights,inherit,propagation,type"
# separated by ';'. Each is judged by Get-AceRefusal (you are S-1-5-21-0-0-0-1000 off
# Windows) and the script exits without touching anything.
if ($env:HM_INSTALL_TEST_ACE) {
    if (-not $script:onWindows) { $script:meSid = 'S-1-5-21-0-0-0-1000' }
    foreach ($rec in $env:HM_INSTALL_TEST_ACE.Split(';')) {
        $f = $rec.Split(',')
        $why = Get-AceRefusal $f[0] ([Convert]::ToInt64($f[1], 16)) ([int]$f[2]) ([int]$f[3]) $f[4]
        if ($why) { Say "ace $rec`: refused: $why" } else { Say "ace $rec`: accepted" }
    }
    exit 0
}

Assert-Names
Assert-SafePrefix
if ((Kind $Prefix) -eq 'absent') { [void][System.IO.Directory]::CreateDirectory($Prefix); $script:createdPrefix = $true }
# T03C-01-AFTER-BEGIN
# Once it exists (it may have been created just now, with inherited rules), again, with an
# installed executable.
Assert-SafePrefix
foreach ($p in $cur, $prev) { if ((Kind $p) -eq 'file') { Test-Entry $p 'executable' } }
Assert-SafeHelpers
$script:createdPrefix = $false
# T03C-01-AFTER-END

if ($Rollback) {
    Settle-InterruptedRollback
    # W2-RC01-ROLLBACK-BEGIN
    # A marker means an update may have stopped part-way (review M08-W2-RC01): the pair under
    # .previous may not be the one it replaced. Its own archive's install.ps1 settles it, and
    # removes the marker once the installed pair is complete.
    if ((Kind $mark) -eq 'file') { Die "an update marker (.heimdall.updating) is present: an update may have stopped part-way. Run the install.ps1 of the archive you were updating to again first; it finishes that update, or removes the marker once the installed pair is complete. Nothing was changed." }
    # W2-RC01-ROLLBACK-END
    if ((Kind $prev) -ne 'file') { Die "there is no previous executable at $prev" }
    # W1-F1-ROLLBACK-BEGIN
    # M08-W1-F1: a rollback puts back only a complete pair. When the current install has a
    # helper, .previous must hold one too, with every helper file this archive's manifest
    # names (the names, not their digests: the previous version's digests are not known
    # here), or at least the helper executable when there is no manifest beside the script.
    if ((Kind $curH) -ne 'absent') {
        $names = @()
        $mf = Join-Path $here "MANIFEST.sha256"
        if ((Kind $mf) -eq 'file') {
            foreach ($line in [System.IO.File]::ReadAllLines($mf)) {
                if ($line -match '^[0-9a-f]{64}  (.+)$' -and (Test-ManifestName $Matches[1]) -and $Matches[1].StartsWith("$helperName/")) { $names += $Matches[1].Substring($helperName.Length + 1) }
            }
        }
        if ($names.Count -eq 0) { $names = @("heimdall") }
        $missing = @()
        if ((Kind $prevH) -ne 'dir') { $missing = @("$helperName.previous") } else {
            foreach ($rel in $names) { $f = Resolve-Under $prevH $rel; if (-not $f -or (Kind $f) -ne 'file') { $missing += "$helperName.previous/$rel" } }
        }
        if ($missing.Count -gt 0) {
            Say "the previous pair is incomplete: missing $($missing -join ', ')"
            Die "a rollback would leave the executable without its WSL helper. Nothing was changed. If an update was interrupted, run that archive's install.ps1 again to finish it. To go back to the older version, install the older archive again with its own install.ps1."
        }
    }
    # W1-F1-ROLLBACK-END
    Require-Stopped
    try {
        if ((Kind $cur) -ne 'absent') { Move-Recorded $cur $swap "ra1" }
        if ((Kind $curH) -ne 'absent') { Move-Recorded $curH $swapH "ra2" }
        Move-Recorded $prev $cur "rb1"
        if ((Kind $prevH) -ne 'absent') { Move-Recorded $prevH $curH "rb2" }
        if ((Kind $swap) -ne 'absent') { Move-Recorded $swap $prev "rc1" }
        if ((Kind $swapH) -ne 'absent') { Move-Recorded $swapH $prevH "rc2" }
    } catch {
        $why = $_.Exception.Message; $hint = Permission-Hint $_
        Undo-Recorded
        Die "the rollback failed and every step of it was undone, executable and helper together: $why$hint"
    }
    Say "the previous pair is back at $cur; the pair it replaced is now under the .previous names"
    Say "if it reports that the state is newer than it understands, see docs\operations\recovery.md"
    exit 0
}

# 0. The unpacked tree must match its own manifest (every line).
$manifest = Join-Path $here "MANIFEST.sha256"
if ((Kind $manifest) -ne 'file') { Die "MANIFEST.sha256 is missing: this is not a complete archive" }
$srcExe = Join-Path $here "heimdall.exe"
if ((Kind $srcExe) -ne 'file') { Die "the archive holds no heimdall.exe" }
$wantExe = $null
$wantHelper = @{}
foreach ($line in [System.IO.File]::ReadAllLines($manifest)) {
    if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { Die "MANIFEST.sha256 has a malformed line" }
    $want = $Matches[1]; $name = $Matches[2]
    if (-not (Test-ManifestName $name)) { Die "MANIFEST.sha256 names a path this script will not use (it must be a plain relative path). Nothing was changed." }
    $file = $here
    foreach ($part in $name.Split('/')) { $file = Join-Path $file $part }
    if ((Kind $file) -ne 'file') { Die "the archive is incomplete: $name is missing" }
    if ((Sha $file) -ne $want) { Die "the archive is damaged: $name does not match MANIFEST.sha256" }
    if ($name -eq "heimdall.exe") { $wantExe = $want }
    if ($name.StartsWith("$helperName/")) { $wantHelper[$name.Substring($helperName.Length + 1)] = $want }
}
if (-not $wantExe) { Die "MANIFEST.sha256 does not list the executable" }
$script:helperFiles = @($wantHelper.Keys | Sort-Object)

Settle-InterruptedRollback
# An update stopped between the executable's rename (3a) and the helper's (3b) leaves: no
# current executable, the previous executable, the old helper still at the current name, no
# .previous helper, and its own marker file. Only the marker tells it from a lost executable
# beside an older .previous one: a staged .heimdall.new.exe does not, because a run stopped
# after staging (or one whose cleanup could not delete it) leaves one too (review M08-W2-R01,
# reopening W1-R04).
# W2-R04-BEGIN (the revert proof replaces the marker with the leftover staged file)
$interruptedUpdate = ((Kind $mark) -eq 'file') -and ((Kind $cur) -eq 'absent') -and ((Kind $prev) -eq 'file') -and ((Kind $curH) -eq 'dir') -and ((Kind $prevH) -eq 'absent')
# W2-R04-END
# Leftovers of an interrupted install: a staged file is removed as a file; a staged helper
# directory only through Remove-OwnedHelper.
if ((Kind $new) -eq 'file') { [System.IO.File]::Delete($new); Say "removed a leftover staged file from an interrupted run" }
Remove-OwnedHelper $newH

function Exe-Ok { return ((Kind $cur) -eq 'file') -and ((Sha $cur) -eq $wantExe) }
function Helper-Ok {
    if ($wantHelper.Count -eq 0) { return ((Kind $curH) -eq 'absent') }
    if ((Kind $curH) -ne 'dir') { return $false }
    foreach ($rel in $wantHelper.Keys) {
        $f = Resolve-Under $curH $rel
        if (-not $f -or (Kind $f) -ne 'file' -or (Sha $f) -ne $wantHelper[$rel]) { return $false }
    }
    return $true
}
# W01-R02-BEGIN (the revert proof replaces the pair check with the executable alone)
$exeOk = Exe-Ok
$helperOk = Helper-Ok
# W01-R02-END
if ($exeOk -and $helperOk) {
    # W2-RC01-BEGIN
    # The installed pair is complete and matches this archive's manifest, so no update of it is
    # in progress: a leftover marker (a run stopped after 4b) is removed (review M08-W2-RC01).
    if ((Kind $mark) -eq 'file') { [System.IO.File]::Delete($mark); Say "removed a leftover update marker: the installed pair is complete and matches this archive" }
    # W2-RC01-END
    Say "this version is already installed at $cur"; exit 0
}

# An update kept the current pair under the .previous names as one unit; a process stopped
# after the executable's rename and before the helper's leaves the old helper at the current
# name, with no current executable and no .previous helper. Finish that rename first, so the
# old pair is complete under the .previous names (M08-W1-F1).
if (-not $exeOk -and $interruptedUpdate) {
    [System.IO.Directory]::Move($curH, $prevH)
    Say "finished an interrupted update: the previous pair is complete under the .previous names"
}
# A marker that no longer describes an interrupted update (its run finished or was undone) is
# removed; it is this script's own file.
if ((Kind $mark) -eq 'file') { [System.IO.File]::Delete($mark) }

# M08-W1-F1. Two kinds of run, never mixed:
#   update  the executable is not this version. The whole current pair moves to the
#           .previous names as one unit (the older .previous pair is discarded first, as one
#           unit), and a complete new pair is put in place: the helper is staged from the
#           archive even when its bytes already match. So .previous always holds exactly the
#           one pair that was in place.
#   repair  the executable is this version and the helper is missing or different: the
#           helper is replaced in place and .previous is left untouched.
# W1-F1-BEGIN (the revert proof replaces this block with the half-pair rule it fixed)
$update = -not $exeOk
$stageExe = $update
$stageHelper = ($update -or -not $helperOk) -and $wantHelper.Count -gt 0
$replaceHelper = $update -or -not $helperOk
# W1-F1-END
if ($update -and (Kind $cur) -ne 'absent') { Say "updating: the current pair will be kept under the .previous names" }
if (-not $update) { Say "the executable is this version but its helper is missing or different: repairing the helper in place (the .previous pair is not touched)" }
Require-Stopped
# Every directory this run will remove must hold only what this script put there; checked
# before any write, so a removal never stops half-way.
if ($update -and (Kind $cur) -ne 'absent' -and -not (Test-OwnedHelper $prevH)) {
    Die "$prevH holds something this script did not put there. It was left as it is; remove or move it yourself and run this again. Nothing was changed."
}
if ($replaceHelper -and -not ($update -and (Kind $cur) -ne 'absent') -and -not (Test-OwnedHelper $curH)) {
    Die "$curH holds something this script did not put there. It was left as it is; remove or move it yourself and run this again. Nothing was changed."
}

try {
    # 1. Stage the new pair (or, for a repair, the helper) beside the old one.
    if ($stageExe) { [System.IO.File]::Copy($srcExe, $new) }
    if ($stageHelper) {
        [void][System.IO.Directory]::CreateDirectory($newH)
        foreach ($rel in $wantHelper.Keys) {
            $src = Join-Path $here $helperName; $dst = $newH
            foreach ($part in $rel.Split('/')) { $src = Join-Path $src $part; $dst = Join-Path $dst $part }
            [void][System.IO.Directory]::CreateDirectory((Split-Path -Parent $dst))
            [System.IO.File]::Copy($src, $dst)
        }
    }
    if ($env:HM_INSTALL_TEST_STOP_AFTER -eq "1") { Say "stopped after 1 (test)"; exit 1 }
    # W-RC1-R17-BEGIN (the self-test's revert proof removes the checks below)
    # 2. Check the staged copies: first who may write them, then their bytes (W-RC1 E1), so
    #    the digest is read from items no other account can write.
    # The staged executable and the staged helper tree, each with every entry below it, are
    # checked as executables before anything else is touched, and so before either is renamed
    # into a live name (W-RC1 ruling 17): a fresh item can take an inherited rule from the
    # prefix that lets another account write it, which the checks above, made before it
    # existed, could not see (the prefix check also refuses an inheritable rule for another
    # account, so this one should find none). From here to the renames that promote them
    # (4a, 4b) this script only removes and renames its own names. Refused, what this run
    # staged is removed (Die) and nothing else is touched.
    if ($env:HM_INSTALL_TEST_OPEN_STAGED) { Open-StagedForTest $env:HM_INSTALL_TEST_OPEN_STAGED }
    $script:removeStaged = $true
    if ($stageExe) { Test-Entry $new 'executable' }
    if ($stageHelper) { Test-HelperTree $newH }
    $script:removeStaged = $false
    # W-RC1-R17-END
    if ($stageExe -and (Sha $new) -ne $wantExe) { throw "the staged executable does not match the manifest" }
    # The staged helper files too (ADR-0014 section 4.3 step 2; review M08-W1-R07).
    if ($env:HM_INSTALL_TEST_TAMPER_STAGED -and $stageHelper) { [System.IO.File]::AppendAllText((Join-Path $newH "heimdall"), "x") }
    # W2-R07-BEGIN
    if ($stageHelper) {
        foreach ($rel in $wantHelper.Keys) {
            $f = Resolve-Under $newH $rel
            if (-not $f -or (Kind $f) -ne 'file' -or (Sha $f) -ne $wantHelper[$rel]) { throw "the staged helper file $rel does not match the manifest" }
        }
    }
    # W2-R07-END
    if ($env:HM_INSTALL_TEST_STOP_AFTER -eq "2") { Say "stopped after 2 (test)"; exit 1 }
    # 3. Move the current pair aside, as one unit (a running image can be renamed, not
    #    overwritten). The older .previous pair is discarded first, helper then executable:
    #    it is about to be replaced. With no current executable there is no pair in place:
    #    .previous is left as it is, and a stray current helper is removed.
    if ($update -and (Kind $cur) -ne 'absent') {
        # ($replaceHelper is always true for an update; the conditions name the halves so
        # the revert proof can take the pair rule out by its marker block alone.)
        if ($replaceHelper) { Remove-OwnedHelper $prevH }
        if ((Kind $prev) -eq 'file') { [System.IO.File]::Delete($prev) }
        # The marker only when rename 3b follows: with no current helper there is no step
        # between the renames for a rerun to finish (review M08-W2-RC01).
        # W2-RC01-WRITE-BEGIN
        if ($replaceHelper -and (Kind $curH) -ne 'absent') { [System.IO.File]::WriteAllText($mark, "$wantExe`n") }
        # W2-RC01-WRITE-END
        Move-Recorded $cur $prev "3a"
        if ($replaceHelper -and (Kind $curH) -ne 'absent') { Move-Recorded $curH $prevH "3b" }
    } elseif ($replaceHelper) {
        Remove-OwnedHelper $curH
    }
    # 4. Put the staged halves in place.
    if ($stageExe) { Move-Recorded $new $cur "4a" }
    if ($stageHelper) { Move-Recorded $newH $curH "4b" }
    if ((Kind $mark) -eq 'file') { [System.IO.File]::Delete($mark) }
} catch {
    $why = $_.Exception.Message; $hint = Permission-Hint $_
    Undo-Recorded
    if ((Kind $mark) -eq 'file') { [System.IO.File]::Delete($mark) }
    if ((Kind $new) -eq 'file') { [System.IO.File]::Delete($new) }
    Remove-OwnedHelper $newH
    if (-not $update) { Die "the helper repair failed: $why. The executable is unchanged; the helper may now be missing. Run this script again to repair it.$hint" }
    Die "the update failed and was undone, executable and helper together (an older .previous pair, if there was one, had already been discarded): $why$hint"
}

Say "installed $cur"
# The message says what .previous actually holds (PC job 47): a complete pair, which
# -Rollback puts back, or an older executable alone, which -Rollback refuses.
if ((Kind $prev) -eq 'file') {
    $prevComplete = $true
    if ((Kind $curH) -ne 'absent') {
        if ((Kind $prevH) -ne 'dir') { $prevComplete = $false } else {
            foreach ($rel in $script:helperFiles) { $f = Resolve-Under $prevH $rel; if (-not $f -or (Kind $f) -ne 'file') { $prevComplete = $false } }
        }
    }
    if ($prevComplete) { Say "the previous pair is kept under the .previous names (install.ps1 -Rollback puts it back)" }
    else { Say "an older executable is kept as heimdall.previous.exe without its WSL helper; install.ps1 -Rollback will refuse it" }
}
if (-not (($env:PATH -split [System.IO.Path]::PathSeparator) -contains $Prefix)) {
    Say "to run it as 'heimdall', add this directory to your PATH yourself: $Prefix"
}
Say "next: heimdall setup    (it shows every change to your SSH configuration and asks first)"
