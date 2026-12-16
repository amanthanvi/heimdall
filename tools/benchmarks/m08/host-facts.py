"""Collect the benchmark host's hardware and OS facts without host or account names."""
import json
from pathlib import Path
import re
import subprocess
import sys
import time


def command(*argv):
    """Optional probes, including WSL interop, must not block or abort the run."""
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=5, check=True)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.decode("utf-8", "replace").strip()


def field(path, pattern):
    try:
        with Path(path).open(encoding="utf-8", errors="replace") as lines:
            for line in lines:
                match = re.match(pattern, line)
                if match:
                    return match[1].strip()
    except OSError:
        pass
    return ""


def host_facts():
    facts = dict.fromkeys(("host_model", "host_cpu", "host_memory_bytes", "host_os", "host_power"))
    if sys.platform == "darwin":
        facts["host_model"] = command("sysctl", "-n", "hw.model")
        facts["host_cpu"] = command("sysctl", "-n", "machdep.cpu.brand_string")
        facts["host_memory_bytes"] = command("sysctl", "-n", "hw.memsize")
        version = command("sw_vers", "-productVersion")
        build = command("sw_vers", "-buildVersion")
        if version and build:
            facts["host_os"] = f"{version} {build}"
        power = re.search(r"Now drawing from '([^'\r\n]+)'", command("pmset", "-g", "batt"))
        if power:
            facts["host_power"] = power[1]
    elif sys.platform == "linux":
        facts["host_model"] = field("/sys/devices/virtual/dmi/id/product_name", r"(.+)")
        facts["host_cpu"] = field("/proc/cpuinfo", r"model name\s*:\s*(.+)")
        kib = field("/proc/meminfo", r"MemTotal:\s*([0-9]+)\s+kB")
        if kib:
            facts["host_memory_bytes"] = str(int(kib) * 1024)
        facts["host_os"] = field("/etc/os-release", r"PRETTY_NAME=(.+)").strip("'\"")
        facts["host_kernel"] = command("uname", "-r")
        release = field("/proc/sys/kernel/osrelease", r"(.+)")
        if re.search(r"microsoft|wsl", release, re.IGNORECASE):
            # /d disables cmd AutoRun. Keep just the build number, never startup messages.
            version = command("cmd.exe", "/d", "/c", "ver")
            build = re.search(r"\b(\d+\.\d+\.\d+(?:\.\d+)?)\b", version)
            facts["host_windows_build"] = build[1] if build else ""
            model = command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                            "(Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Model")
            if model and len(model.splitlines()) == 1:
                facts["host_model"] = model
    facts["host_shared"] = "The host runs other workloads. Host load is sampled in host-load.ndjson."
    return {key: value or "unknown" for key, value in facts.items()}


if __name__ == "__main__":
    record = host_facts()
    if sys.argv[1:]:
        name, image, harness = sys.argv[1:]
        record.update(container=name, image=image, harness_commit=harness or "unknown",
                      host_started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      limits="network none, 2 CPUs, 2 GiB, 512 pids")
    print(json.dumps(record))
