"""PC job 82's driver report -> windows/launch.txt, in run-windows-local.ps1's own format
(tests/native/m02/run-windows-local.ps1:1366-1376 and Format-TargetOutput at :197-201):
  ### windows_launch
  test <id> ... ok|FAILED            (ok when verdict == "pass")
    observed: <the row's observed object, compact JSON, keys in the report's order>
  ### windows_launch exit=<the driver's exit>
Usage: python3 -I launch-convert.py <s2-windows-launch-report.json> <s2.exit> > launch.txt
"""
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
code = int(open(sys.argv[2], encoding="ascii").read().strip())
out = ["### windows_launch\n"]
for row in report["rows"]:
    verdict = "ok" if row["verdict"] == "pass" else "FAILED"
    observed = json.dumps(row["observed"], separators=(",", ":"), ensure_ascii=False)
    out.append(f"test {row['id']} ... {verdict}\n  observed: {observed}\n")
out.append(f"### windows_launch exit={code}\n")
sys.stdout.write("".join(out))
