# Fixture, checks and protocol

| Path | Contents |
| --- | --- |
| `world/` | Image build (`Dockerfile`, `build.sh`, `container/`), the pinned `image.id`, `start.sh`/`teardown.sh`, the event `collector.py`, the transport (`entrypoint.py`, `gateway.py`, `capture.py`) and operator controls (`operate.py`). |
| `checks/` | `audit.py` (transcript and stream audit) and `verify.py` (task and security checker, A11 + A11a). |
| `selftests/` | `audit.py --self-test` and `verify.py --self-test` outputs at fixture r3, both exit 0. |
| `operator-tools/` | Transcript builders and the Codex CLI supervisor used by the operators. They are not part of the fixture. |
| `protocol.md`, `amendments.md` | The evaluation protocol and amendments A1–A14. |
