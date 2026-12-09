C5 72 h soak at T 34bd8f06 (container hm-m08-soak-c5-34bd8f06-72h), NucBox WSL2 Ubuntu 26.04.
run/            the run directory as run-soak.sh and the container wrote it (run.json, host.json, end.json, host-load.ndjson, S/, L/).
                run-soak.sh was started detached (no --block), so it wrote no host-end.json.
                host-load.ndjson: run-soak.sh's own sampler subshell died with its wsl session; the same loop was restarted
                detached (soak-sampler.sh, pid 17313) at 07:17:39Z, so 2026-12-06T07:17:01Z..07:17:39Z has no host-load line.
analysis.txt    stdout of `python3 -I tools/benchmarks/m08/analyze.py <run dir>` from the T checkout, exit 0, stderr empty.
guard-soak.log  the soak guard (pid 17314); units: *_free decimal GB, dwm MiB.
docker-inspect.txt, objects-soak-lines.txt, soak-run.txt, soak-sampler.sh: as named.
