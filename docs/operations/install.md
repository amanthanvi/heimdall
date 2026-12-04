# Install

> **Final text for the candidate (M08 U7b, 2026-11-29),** on the command names of main `954a1512`; `tools/validation/docs_commands_check.py` checks them. Nothing here is a release claim until the candidate's claim audit (m08-plan U8).

Heimdall ships as one archive per platform. Nothing is installed system-wide, nothing needs
administrator rights, and your `~/.ssh` is not touched until you run `heimdall setup` and
confirm what it shows.

## 1. Check the archive before you unpack it

The checksum index `SHA256SUMS` lives in the Heimdall repository, under
`tests/evidence/artifacts/m08/release/<version>/`. Take it from there, not from wherever
the archive came from.

```
shasum -a 256 -c SHA256SUMS --ignore-missing      # macOS, Linux
```

On Windows, compare `Get-FileHash -Algorithm SHA256 <archive>` with the line for that file.
**If the digest differs, stop.** The install script inside the archive cannot make this
check for you: a replaced archive would carry a replaced script.

What the release does and does not carry by way of signatures is stated in the release
notes. Unsigned means unsigned.

## 2. Unpack and install

```
./install.sh              # macOS, Linux (inside the unpacked directory)
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1   # Windows (Windows PowerShell 5.1 or PowerShell 7)
```

The script checks the unpacked files against `MANIFEST.sha256`, copies the executable to a
per-user location, and prints the line you may add to your `PATH`. It does not edit your
shell profile. On Windows it also places the Linux helper that WSL support uses. The location
is `~/.local/bin` on macOS and Linux and `%LOCALAPPDATA%\Programs\Heimdall` on Windows;
`--prefix <dir>` (`-Prefix <dir>` on Windows) chooses another. That directory, and each one
above it below your home (profile) directory or the system root, must be owned by you or the
system (root; SYSTEM, Administrators or TrustedInstaller) and not writable by any other
account, and the directory itself must not be a symbolic link or junction. A group-writable
directory is accepted only on Linux, when that group's one member is you; a root-owned sticky
directory such as `/tmp` may sit above it. An installed `heimdall` or `heimdall.previous`
there must likewise belong to you or the system and be writable by no other account; on Windows, so must
the WSL helper directories (`linux-x86_64`, `linux-x86_64.previous` and the script's staging
copies) and every file in them. On macOS
and Linux, any access control list on them is refused, since one can grant another account
write access that the mode bits do not show (`chmod -N <path>` on macOS or `setfacl -b <path>`
on Linux removes it). A path with a newline or another control character in it is refused.
The script checks this before it runs or writes anything there, and refuses otherwise; on
Windows it checks the newly unpacked executable and helper the same way before it puts them in
place. On Windows a directory whose access rules let another account write into new items
created under it is refused too; a drive root chosen as the prefix usually has such a rule
(`C:\` grants it to Authenticated Users), so choose a directory below it. Do not reach the prefix through a symbolic link that sits in a directory
another account can write: the script checks the path as you give it and as it resolves, but
not the directory of every link on the way. If files
left by an earlier install as root (or from an elevated prompt) cannot be replaced, run the
script the same way again, or remove them yourself. Keep using the same one: the
login entry, the route helper and a remote runner's management lines start the executable
from that path, and on Windows WSL support uses the helper beside it. If it moves,
`heimdall doctor` names each entry left at the old path (`executable_moved`) with the command
that updates it.

## 3. Set up

```
heimdall setup
heimdall status
heimdall doctor
```

`heimdall setup` shows every change it would make to your SSH and Git configuration and asks
before making it. Ordinary `ssh` keeps working with or without Heimdall. Its summary also
shows the longest window new work can be given (`session.max_window` in `config.toml`; a
policy can set a narrower one).

## What installing does not do

- It starts nothing at login. `heimdall service autostart enable` does, after showing you
  the exact entry and asking. `heimdall setup` names that command when you have managed
  credentials and no login entry; it registers nothing itself.
- It contacts no network service and sends no usage data.
- It enrolls nothing on any remote host.
