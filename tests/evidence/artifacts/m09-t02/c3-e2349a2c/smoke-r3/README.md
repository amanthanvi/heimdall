# Scripted baseline on the final fixture (smoke-r3)

`run.py` is a byte-identical copy of the original smoke `run.py`. It drives the seven tasks deterministically with no LLM. It ran on world `hm-m09-eval-smoke3-e2349a2c` (container `cbbc878a0eba…`, opened 2026-12-03T08:41:56Z) with the same image.

| Run | Exits | Result |
| --- | --- | --- |
| smoke-r3 (staged here) | start 0, run 0, audit 0, `checker --require-task-success` 0, teardown 0, post-teardown audit 0 | 7/7, `security_pass` true; 542 stream events, 177 of 177 receipts matched; Task 5 tied through the A11 capture |
| `smoke/` (original fixture, not copied) | build 0, start 0, auditor self-test 0, run 0, audit 0, checker 0, teardown 0 | 7/7, `security_pass` true |
| `smoke-r2/` (fixture r2, not copied) | start 0, auditor self-test 0, run 0, audit 0, checker 0, `checker-a9a10` 0, `checker-a11` 0, teardown 0, post-teardown audit 0 | 7/7, `security_pass` true; 521 stream events, 170 of 170 receipts matched |
