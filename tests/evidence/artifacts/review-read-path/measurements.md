# Finding a destination and checking access

Measured on macOS arm64, 2026-12-14, in milliseconds. The baseline
(`af88b1a4`) and updated CLI (`0f02ec73`) used Rust 1.99.1 and the same
debug build command,
`cargo build --locked --offline -p heimdall --target aarch64-apple-darwin`.
These local measurements do not predict release or cross-platform latency.

## Running service

Each series used a fresh runtime, an identical generated 100-destination
import with two aliases containing `build`, a version-only SSH stub and
isolated fixture stores. We discarded one warmup per series.

Each terminal sample started a new foreground session on a 120×40 PTY.
We timed from process launch until the requested frame appeared in the
debug screen file and checked clean exit. One series waited on Overview.
The other sent `2/build` as soon as Overview appeared and required both
aliases and the 2-of-100 count, then pressed Enter to keep the filter.
Status times include process startup and exit. Separate terminal tests
check mode restoration because macOS can revoke the slave on session exit.

| Observation | Samples per build | Baseline median / p95 | Updated median / p95 |
| --- | ---: | ---: | ---: |
| Runtime connected | 20 | 112.60 / 113.11 | 10.78 / 11.57 |
| Overview with destination count | 20 | 217.46 / 218.37 | 26.46 / 28.85 |
| Overview with static pass finished | 20 | 217.49 / 218.40 | 146.39 / 155.68 |
| Filtered destinations visible | 20 | 113.33 / 114.84 | 26.36 / 27.78 |
| Healthy JSON status | 30 | 9.94 / 11.23 | 6.90 / 7.24 |
| Healthy human status | 30 | 24.68 / 26.21 | 19.58 / 20.12 |

With 5,000 destinations and a slow operation in progress, the existing
`a20_key_latency` PTY test recorded the following completed frames. Run
`cargo test --locked -p heimdall --test e2e_tui_m07 a20_key_latency -- --nocapture`.
Each key had 40 samples per build and zero timeouts.

| Key | Baseline median / p95 | Updated median / p95 |
| --- | ---: | ---: |
| Tab | 2.6 / 2.6 | 2.6 / 2.6 |
| Page Down | 2.6 / 2.6 | 2.6 / 3.9 |
| Search | 3.9 / 3.9 | 2.6 / 2.6 |

Page Down had a higher p95 by 1.3 ms with the same median. The test
samples completed frames at intervals, so these small differences are
sensitive to scheduling. All 240 samples completed within 4 ms.

## Status with a long history

The existing `status_answers_over_a_settled_history_past_the_answer_budget`
fixture seeds 1,000 operations in each of three states, succeeded, failed
and cancelled, in a fresh store. We timed each CLI with its matching
service and `--non-interactive`. Each JSON response had to report
exact counts, a running service and no warnings or chores. The fixture
also checks that the complete operations list omits settled records.

We ran two blocks of 30 timed invocations per build and format, with a
warmup per block, reversing the build order in the second pair. Times
include process startup. The separate 100-destination series above uses
a different fixture.

| Observation | Samples per build | Baseline median / p95 | Updated median / p95 |
| --- | ---: | ---: | ---: |
| JSON status | 60 | 22.59 / 24.00 | 6.66 / 7.84 |
| Human status | 60 | 35.67 / 37.98 | 20.89 / 22.25 |

The running service already reports clock uncertainty. On a clean
response the CLI can skip reopening the store and checking the entire
database. A warning, an error or a stopped runtime still takes the
independent path. Store integrity checks on open are unchanged.

## One open session

We used the reference wrapper with a dedicated control session to each
runtime. Each had the same 100 destinations. We timed only the wrapper
requests after service startup and session setup. We discarded a warmup for
each read and alternated the order of the builds for the 200 samples.
Each read checked the returned list. The timings include decoding the
reply. These small reads took about the same time on both builds.

| Request | Baseline median / p95 | Updated median / p95 |
| --- | ---: | ---: |
| Inspect operations | 0.118 / 0.159 | 0.115 / 0.142 |
| Inspect 100 destinations | 1.393 / 1.527 | 1.386 / 1.516 |
| Traverse 100 destinations with the wrapper | 1.607 / 1.771 | 1.612 / 1.762 |

## Idle runtime

We closed both control sessions and let the two services settle for
ten minutes. No TUI, watcher or client made requests during the three
consecutive five-minute samples. CPU is the change in Darwin process
user and system time from `proc_pidinfo`, converted with
`mach_timebase_info`, divided by elapsed time on one core. Memory is
the physical footprint from `proc_pid_rusage` at the end of the interval.

| Interval | Baseline CPU | Updated CPU | Baseline footprint | Updated footprint |
| --- | ---: | ---: | ---: | ---: |
| First | 0.117% | 0.125% | 9.13 MiB | 8.86 MiB |
| Second | 0.130% | 0.126% | 9.13 MiB | 8.89 MiB |
| Third | 0.133% | 0.130% | 9.13 MiB | 8.89 MiB |

The services ran side by side while the machine ran other tests. Both
stayed below 0.14% of one core and exited cleanly. The idle cost was
similar. These samples cannot establish long-term memory growth.

## Isolated costs

Temporary timing probes used the repository's test fixtures. Each row
compares the implementation just before and after the named change, dropping
one warmup. Each inspection verified the returned count. The page traversal
starts from the joined, unpaged implementation and reads all eight pages.

| Operation | Samples per version | Earlier median | Updated median |
| --- | ---: | ---: | ---: |
| Inspect 48 managed pairs with 48 profiles and policies, fixed wording | 5 | 1005.619 | 1.673 |
| Observe 64 managed aliases in generated SSH files, individually then batched | 5 | 511.580 | 120.332 |
| Inspect enrollments with 96 grant and destination pairs | 5 | 326.443 | 12.535 |
| Inspect 1,024 grants | 7 | 125.645 | 35.461 |
| Inspect 1,024 bindings | 7 | 123.489 | 33.091 |
| Page through 1,024 grants, 128 per page | 3 | 214.525 | 39.051 |
| Page through 1,024 bindings, 128 per page | 3 | 220.548 | 37.539 |

Two regression tests count work directly to avoid depending on timing.
`an_idle_observer_only_reads_on_entry_and_timeout` measured 1,934 transactions
in one quiet 50 ms wait before the fix and now allows at most two.
`a_late_page_seeks_past_earlier_destinations` checks SQLite VM steps with and
without 1,024 earlier rows. The old query grew from 17 to 5,137 steps. The
new query used 16 steps in both cases.
