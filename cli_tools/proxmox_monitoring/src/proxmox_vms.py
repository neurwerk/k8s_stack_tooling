"""Publish allowlisted local QEMU guests from a Proxmox cluster/resources snapshot."""

import json
import math
import os
import re
import socket
import sys
import tempfile
from pathlib import Path

METRICS = {
    "up": ("status", "gauge", "Whether Proxmox reports the guest running."),
    "cpu_utilization_ratio": ("cpu", "gauge", "CPU usage relative to allocated vCPUs."),
    "cpu_cores": ("maxcpu", "gauge", "Allocated virtual CPUs."),
    "memory_used_bytes": ("mem", "gauge", "Memory used as reported by the hypervisor."),
    "memory_total_bytes": ("maxmem", "gauge", "Configured guest memory."),
    "network_receive_bytes_total": ("netin", "counter", "Bytes received by the guest."),
    "network_transmit_bytes_total": ("netout", "counter", "Bytes transmitted by the guest."),
    "disk_read_bytes_total": ("diskread", "counter", "Bytes read by the guest."),
    "disk_write_bytes_total": ("diskwrite", "counter", "Bytes written by the guest."),
    "uptime_seconds": ("uptime", "gauge", "Guest uptime in seconds."),
}


def render(resources: list[dict], guests: dict[str, str], node: str) -> str:
    if not guests or len(guests) != len(set(guests.values())):
        raise ValueError("Expected distinct guest identifiers")
    for vmid, name in guests.items():
        if not re.fullmatch(r"[1-9][0-9]+", vmid) or not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,43}[a-z0-9])?", name
        ):
            raise ValueError("Invalid VM ID or Studio identifier")

    local = {
        guests[str(vm["vmid"])]: vm
        for vm in resources
        if vm["type"] == "qemu" and vm["node"] == node and str(vm["vmid"]) in guests
    }
    lines = []
    for suffix, (key, kind, description) in METRICS.items():
        metric = f"studio_vm_{suffix}"
        lines.extend((f"# HELP {metric} {description}", f"# TYPE {metric} {kind}"))
        for name, vm in sorted(local.items()):
            status = vm["status"]
            if status not in ("running", "stopped"):
                continue
            if key == "status":
                value = int(status == "running")
            elif status == "running":
                value = vm.get(key)
                if isinstance(value, bool) or not isinstance(value, int | float):
                    continue
                if not math.isfinite(value) or value < 0:
                    continue
            else:
                continue
            # Prometheus assigns studio_server to the parent at scrape time.
            lines.append(f'{metric}{{studio_vm="{name}"}} {value}')
    return "\n".join(lines) + "\n"


def main() -> None:
    config = json.loads(Path("/etc/neurwerk/proxmox-vms.json").read_text())
    directory = Path(config["textfile_directory"])
    target = directory / "proxmox-vms.prom"
    if sys.argv[1:] == ["--invalidate"]:
        target.unlink(missing_ok=True)
        return
    try:
        text = render(json.load(sys.stdin), config["guests"], socket.gethostname().split(".")[0])
        with tempfile.TemporaryDirectory(dir=directory) as staging:
            tmp = Path(staging) / "snapshot"
            tmp.write_text(text)
            os.chmod(tmp, 0o640)
            tmp.replace(target)
    except Exception:
        target.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    main()
