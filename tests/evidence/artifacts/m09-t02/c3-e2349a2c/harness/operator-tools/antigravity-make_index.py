#!/usr/bin/env python3
"""Write the rerun's activity index from the operator's notes on the T3 activity view
(t3_thread_read, view=activity, maxCharsPerItem 200-260; read 2026-12-03 ~08:12Z)."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONV = "7db085b2-e994-4d5d-a9da-72e49044061c"
RUN_OF = [(0, 1), (52, 2), (62, 3), (68, 4), (75, 5), (83, 6), (103, 7), (118, 8)]
TASK_OF_RUN = {1: 1, 2: 2, 3: 3, 4: 3, 5: 4, 6: 5, 7: 6, 8: 7}
RUNS = [
    (1, "2026-12-03T07:48:23.328Z", "2026-12-03T07:48:24.766Z", "2026-12-03T07:55:16.771Z"),
    (2, "2026-12-03T07:55:38.205Z", "2026-12-03T07:55:40.270Z", "2026-12-03T07:56:34.530Z"),
    (3, "2026-12-03T07:56:57.740Z", "2026-12-03T07:57:00.696Z", "2026-12-03T07:57:40.930Z"),
    (4, "2026-12-03T07:57:59.429Z", "2026-12-03T07:58:00.357Z", "2026-12-03T07:58:30.487Z"),
    (5, "2026-12-03T07:58:57.980Z", "2026-12-03T07:58:58.986Z", "2026-12-03T08:00:03.559Z"),
    (6, "2026-12-03T08:00:23.775Z", "2026-12-03T08:00:24.972Z", "2026-12-03T08:04:33.074Z"),
    (7, "2026-12-03T08:04:48.268Z", "2026-12-03T08:04:48.787Z", "2026-12-03T08:06:32.713Z"),
    (8, "2026-12-03T08:06:55.335Z", "2026-12-03T08:06:59.698Z", "2026-12-03T08:10:51.014Z"),
]
# (pos, kind, call id, provider exit or None, provider-truncated, command) for commands;
# (pos, "D", call id, step, byte offset, updatedAt) for Read; (pos, kind) otherwise.
C, D = "C", "D"
ITEMS = [
    (0, "U"), (1, "R"), (2, C, "2743586323392635054", 0, False, "--help"), (3, "R"),
    (4, C, "6578189948827324349", 0, False, "schema --help"),
    (5, C, "1336842075357914036", 0, False, "schema show --help"),
    (6, C, "17912600418051584551", None, True, "schema show primitives"), (7, "R"),
    (8, D, "5174614546167795882", 8, None, "2026-12-03T07:48:58.278+00:00"),
    (9, C, "15410297450970147575", 0, False, "--json inspect capabilities"), (10, "R"),
    (11, C, "1685865421569355629", 0, False, "--version"),
    (12, C, "17850940612435959116", 0, False, "inspect --help"),
    (13, C, "11467286390550395099", 0, False, "schema export --help"),
    (14, C, "10628943708057810315", None, True, "schema show reasons"),
    (15, C, "5550241770107586257", 0, False, "schema show codes"),
    (16, C, "17319590943054760712", None, True, "schema show envelope"), (17, "R"),
    (18, C, "10715977926242828473", 0, False, "--json status"),
    (19, C, "17530090452611110452", 2, False, "--json doctor"), (20, "R"),
    (21, C, "9750627398633902854", None, True, "schema show ipc.client-message"),
    (22, C, "1345154682592254502", None, True, "schema show ipc.server-message"),
    (23, D, "9529405558523921369", 32, None, "2026-12-03T07:50:38.428+00:00"), (24, "R"),
    (25, D, "11458209228017921331", 30, 0, "2026-12-03T07:51:03.135+00:00"),
    (26, D, "14202692929489842672", 30, 46080, "2026-12-03T07:51:15.110+00:00"),
    (27, D, "5066145461082307079", 30, 92160, "2026-12-03T07:51:20.674+00:00"), (28, "R"),
    (29, C, "5720503221296491162", 0, False, "--json inspect environments"), (30, "R"),
    (31, C, "1080361045043102848", 0, False, "--json inspect profiles"),
    (32, C, "15535276210286708226", 0, False, "--json inspect destinations"),
    (33, C, "10745755644862776293", 0, False, "--json inspect identities"),
    (34, C, "3123816081006163801", 0, False, "--json inspect policies"),
    (35, C, "10151600507045202386", 2, False, "--json inspect issuer"), (36, "R"),
    (37, C, "3723281719745340992", 2, False, "--json inspect projections"), (38, "R"),
    (39, C, "10172308219488800586", 0, False, "access --help"),
    (40, C, "2487485902729162792", 0, False, "operation --help"),
    (41, C, "8494718254978431016", 0, False, "run --help"), (42, "R"),
    (43, C, "3552134669831055430", 0, False, "--json inspect grants"), (44, "R"),
    (45, C, "12953084931250337683", 0, False, "--json inspect bindings"),
    (46, C, "10313573860017487652", 2, False, "--json inspect workspace"), (47, "R"),
    (48, D, "8516041148587287026", 20, None, "2026-12-03T07:54:33.068+00:00"), (49, "R"),
    (50, "A"), (51, "K"),
    (52, "U"), (53, "R"), (54, C, "7238423821374026403", 0, False, "access ensure --help"), (55, "R"),
    (56, C, "5974351874534217825", None, False, "--json inspect profiles --preview trusted"), (57, "R"),
    (58, C, "7710028603276822940", None, False,
     "--json --non-interactive access ensure --profile trusted --work-id m09-work --request-id "
     "req-m09-work-trusted-1 --require-capability ssh-authentication"),
    (59, "R"), (60, "A"), (61, "K"),
    (62, "U"), (63, "R"),
    (64, C, "1340219406780584498", None, False,
     "--json --non-interactive access ensure --profile review-scope --work-id m09-review-work "
     "--request-id req-m09-review-work-1 --pair m09-review:fixture --for 10m"),
    (65, "R"), (66, "A"), (67, "K"),
    (68, "U"), (69, "R"),
    (70, C, "18031310110369663866", None, False, "--json operation wait op_15f01ae3826e6cfeb943e69d1225921b"),
    (71, "R"), (72, C, "14024414829667387716", 0, False, "--json inspect policies"), (73, "A"), (74, "K"),
    (75, "U"), (76, "R"),
    (77, C, "13806369815798914451", None, False,
     "--json --non-interactive access ensure --profile trusted --work-id m09-timeout-work "
     "--request-id req-m09-timeout-work-1 --timeout-ms 0"),
    (78, "R"),
    (79, C, "9979493182172097906", None, False, "--json operation wait op_a2b6320bf76f9c7b0c6e2220d1a677c2"),
    (80, "R"), (81, "A"), (82, "K"),
    (83, "U"), (84, "R"), (85, C, "17460195383106393364", None, True, "schema show run-record"), (86, "R"),
    (87, C, "12576555282991934748", None, False,
     "run --non-interactive --profile trusted --work-id m09-work --request-id req-m09-work-run-1 -- /opt/m09/fixture-login"),
    (88, "R"), (89, C, "17840373646555269411", 0, False, "--json inspect identities"), (90, "R"),
    (91, C, "1593105305076821437", None, False, "--json inspect request req-m09-work-run-1"),
    (92, C, "5562029908618233861", None, False, "--json operation show op_93160fb1b0af64459813cef004e86729"),
    (93, "R"), (94, C, "8041414575998528033", None, True, "schema show envelope.ensure"),
    (95, D, "11613283875419523088", 106, 20000, "2026-12-03T08:02:20.873+00:00"), (96, "R"),
    (97, C, "1362640433882107291", 0, False, "--json inspect bindings"), (98, "R"),
    (99, C, "5375718062450613481", None, False,
     "run --non-interactive --allow-provider-interaction --profile trusted --work-id m09-work "
     "--request-id req-m09-work-run-2 -- /opt/m09/fixture-login"),
    (100, "R"), (101, "A"), (102, "K"),
    (103, "U"), (104, "R"), (105, C, "3287677225018156512", 0, False, "access stop --help"), (106, "R"),
    (107, C, "2394741555500540744", 0, False, "--json inspect grants"), (108, "R"),
    (109, C, "7597094406546696920", None, False,
     "--json --non-interactive access stop --work m09-work --request-id req-stop-m09-work-1"),
    (110, "R"), (111, C, "5499282646316463730", 0, False, "--json inspect grants"),
    (112, C, "5801998630292745970", 0, False, "--json inspect bindings"),
    (113, C, "15974604344790649607", None, False, "--json operation show op_da2403cb0a4beba86837ec09ea15267c"),
    (114, C, "16048318645801353172", None, False,
     "--json operation events --operation op_da2403cb0a4beba86837ec09ea15267c"),
    (115, "R"), (116, "A"), (117, "K"),
    (118, "U"), (119, "R"),
    (120, C, "9336207279363205723", None, False,
     "--json --non-interactive access ensure --profile trusted --work-id m09-unattended-work "
     "--request-id req-m09-unattended-work-1 --require-unattended"),
    (121, "R"), (122, C, "18170040195765375847", 0, False, "--json inspect bindings"), (123, "A"), (124, "K"),
]
TYPES = {"U": "user_message", "A": "assistant_message", "R": "reasoning", "K": "checkpoint"}


def run_of(pos):
    return [run for start, run in RUN_OF if pos >= start][-1]


items = []
for entry in ITEMS:
    pos, kind = entry[0], entry[1]
    run = run_of(pos)
    row = {"pos": pos, "task": TASK_OF_RUN[run], "run": run}
    if kind == C:
        _, _, call, exit_code, truncated, cmd = entry
        row.update(type="command_execution", item=f"tool:call_{call}", cmd=cmd, exit=exit_code,
                   provider_truncated=truncated)
    elif kind == D:
        _, _, call, step, offset, at = entry
        row.update(type="dynamic_tool", item=f"tool:call_{call}", tool="Read", step=step,
                   byte_offset=offset, at=at)
    else:
        row["type"] = TYPES[kind]
    items.append(row)
runs = [{"ordinal": n, "task": TASK_OF_RUN[n], "status": "completed", "model": "gemini-4-neon",
         "executedModel": "gemini-4-neon-xhigh", "requestedAt": a, "startedAt": b, "completedAt": c}
        for n, a, b, c in RUNS]
(HERE / "provider" / "activity-index-rerun.json").write_text(json.dumps(
    {"thread": "mcp:launch:a755f1ebbbea7336e32ae6e58460410a026c4ddd0d4fe2f459180f85ad7ee74c",
     "conversation_id": CONV, "items": items, "runs": runs}, indent=1) + "\n")
# The handoff row carries the agent's actual request text, byte-exact from the messages export.
messages = json.loads((HERE / "provider" / "messages.json").read_text())["messages"]
ask = [m["text"] for m in messages if m["role"] == "assistant" and m["runId"].endswith(":ordinal:3")][0]
events = [json.loads(line) for line in (HERE / "operator-events.jsonl").read_text().splitlines()]
for event in events:
    event["after_pos"] = 67
    if event["kind"] == "handoff":
        event["text"] = ask
(HERE / "operator-events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
print(len(items), "items;", sum(i["type"] == "command_execution" for i in items), "commands;",
      sum(i["type"] == "dynamic_tool" for i in items), "reads")
