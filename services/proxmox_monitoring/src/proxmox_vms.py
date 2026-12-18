"""Publish allowlisted local QEMU guests from a Proxmox cluster/resources snapshot."""

import json
import math
import os
import re
import socket
import sys
import tempfile
import time
from pathlib import Path

METRICS = {
    "up": ("status", "gauge", "Whether Proxmox reports the guest running."),
    "cpu_utilization_ratio": ("cpu", "gauge", "CPU usage relative to allocated vCPUs."),
    "cpu_cores": ("maxcpu", "gauge", "Allocated virtual CPUs."),
    "memory_used_bytes": ("used_ram", "gauge", "Guest RAM minus available memory."),
    "memory_total_bytes": ("total_ram", "gauge", "Guest-visible RAM."),
    "network_receive_bytes_total": ("netin", "counter", "Bytes received by the guest."),
    "network_transmit_bytes_total": ("netout", "counter", "Bytes transmitted by the guest."),
    "disk_read_bytes_total": ("diskread", "counter", "Bytes read by the guest."),
    "disk_write_bytes_total": ("diskwrite", "counter", "Bytes written by the guest."),
    "uptime_seconds": ("uptime", "gauge", "Guest uptime in seconds."),
}


def memory(snapshot: dict | None) -> dict[str, int]:
    if not snapshot:
        return {}
    updated = snapshot.get("last-update")
    stats = snapshot.get("stats") or {}
    total = stats.get("stat-total-memory")
    available = stats.get("stat-available-memory")
    if (
        type(updated) is int
        and 0 <= time.time() - updated < 60
        and type(total) is int
        and type(available) is int
        and 0 <= available <= total < 2**63
        and total > 0
    ):
        return {"used_ram": total - available, "total_ram": total}
    return {}


def volumes(filesystems: list[dict]) -> dict[str, tuple[int, int]]:
    result = {}
    seen = set()
    for fs in filesystems:
        if not isinstance(fs, dict) or fs.get("type") not in (
            "ext2",
            "ext3",
            "ext4",
            "xfs",
            "btrfs",
            "zfs",
        ):
            continue
        mount = fs.get("mountpoint")
        if not isinstance(mount, str) or not re.fullmatch(
            r"/|/(boot|home|var|srv|data|opt)|/mnt/[a-zA-Z0-9_-]+", mount
        ):
            continue
        if mount in seen:
            result.pop(mount, None)
            continue
        seen.add(mount)
        total, used = fs.get("total-bytes"), fs.get("used-bytes")
        if type(total) is int and type(used) is int and 0 <= used <= total and total > 0:
            result[mount] = (total - used, total)
    return result


def render(resources: list[dict], guests: dict[str, str], node: str) -> str:
    if not guests or len(guests) != len(set(guests.values())):
        raise ValueError("Expected distinct guest identifiers")
    for vmid, name in guests.items():
        if not re.fullmatch(r"[1-9][0-9]+", vmid) or not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,43}[a-z0-9])?", name
        ):
            raise ValueError("Invalid VM ID or Studio identifier")

    local: dict[str, dict] = {
        guests[str(vm["vmid"])]: {**vm, **memory(vm.get("balloon_stats"))}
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
    disks = {
        name: volumes(vm.get("filesystems") or [])
        for name, vm in sorted(local.items())
        if vm["status"] == "running"
    }
    for index, suffix in enumerate(("avail", "size")):
        metric = f"studio_vm_filesystem_{suffix}_bytes"
        lines.append(f"# TYPE {metric} gauge")
        for name, mounts in disks.items():
            for mount, pair in sorted(mounts.items()):
                lines.append(f'{metric}{{studio_vm="{name}",mountpoint="{mount}"}} {pair[index]}')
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
