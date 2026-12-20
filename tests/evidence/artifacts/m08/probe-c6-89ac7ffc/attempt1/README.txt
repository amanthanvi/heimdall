probe attempt 1: image build failed, no measurement (apt exit 100; dbus pins; fixed by H)
started 2026-12-17T06:23:16Z (harness wrapper pid 496022), exit=1 at 06:23:20Z; harness run_commit T2 89ac7ffc23052fd560471ab88340e43fc613a676
cause (lead, ruling 94): trixie-security published dbus 1.16.6-0+deb13u1; Dockerfile.secret-service pinned four dbus packages at 1.16.2-2 with libdbus-1-3 unpinned
H = fda98c542fd9f84605ab4719f8b5d3903bb559bf (dbus pins -> 1.16.6-0+deb13u1; the only file changed T2..H)
quiet check before it: RESULT quiet avg_not_ours=1.3% max_1min=2.6% (06:12:02-06:22:08Z); its watch: RESULT UNMEASURED (one unreadable window at 06:23:19Z)
