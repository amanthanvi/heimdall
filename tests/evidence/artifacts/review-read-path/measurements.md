# Finding a destination and checking access

Measured on macOS arm64, 2026-12-14, with debug builds and disposable data.
Times are in milliseconds. The baseline is `af88b1a4`. These are local
engineering measurements. They do not establish release or cross-platform
latency.

## Running service

Use a fresh runtime, a generated 100-destination import with two aliases
containing `build`, a version-only SSH stub and isolated fixture stores.
Discard one warmup. Each terminal sample starts a new process on a 120×40
PTY. Time from process launch until the debug screen file shows the requested
frame, then check clean exit and restored terminal modes. One series waits on
Overview. The other sends `2/build` as soon as Overview appears and requires
both aliases and the 2-of-100 count, then presses Enter to keep the filter.
Status times include process startup and exit.

| Observation | Samples per build | Baseline median / p95 | Updated median / p95 |
| --- | ---: | ---: | ---: |
| Runtime connected | 20 | 112.61 / 115.29 | 10.86 / 11.95 |
| Overview with destination count | 20 | 217.18 / 219.88 | 27.73 / 28.85 |
| Overview with static pass finished | 20 | 217.21 / 219.91 | 166.41 / 190.66 |
| Filtered destinations visible | 20 | 114.07 / 115.06 | 27.93 / 29.09 |
| Healthy JSON status | 30 | 12.18 / 13.09 | 7.46 / 8.57 |
| Healthy human status | 30 | 25.72 / 27.44 | 21.17 / 22.17 |

With 5,000 destinations and a slow operation in progress, the existing
`a20_key_latency` PTY test recorded the following completed frames. Run
`cargo test --locked -p heimdall --test e2e_tui_m07 a20_key_latency -- --nocapture`.
Each key had 40 samples per build and zero timeouts.

| Key | Baseline median / p95 | Updated median / p95 |
| --- | ---: | ---: |
| Tab | 2.7 / 4.0 | 2.6 / 5.1 |
| Page Down | 2.6 / 4.0 | 2.6 / 2.6 |
| Search | 4.0 / 5.2 | 2.6 / 3.9 |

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
