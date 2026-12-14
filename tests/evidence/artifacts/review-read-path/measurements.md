# Finding a destination and checking access

Measured on macOS arm64, 2026-12-14, in milliseconds. Both `af88b1a4` and
the updated CLI used Rust 1.99.1 and the same debug build command,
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
