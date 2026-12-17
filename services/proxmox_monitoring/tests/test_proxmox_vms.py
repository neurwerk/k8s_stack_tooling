import unittest
from unittest.mock import patch

from proxmox_vms import render


class GuestMetricsTests(unittest.TestCase):
    @patch("proxmox_vms.time.time", return_value=100)
    def test_guest_available_memory_and_non_root_capacity(self, _clock):
        stats = {"stat-total-memory": 100, "stat-available-memory": 70, "stat-free-memory": 5}
        root = {
            "type": "ext4",
            "mountpoint": "/",
            "total-bytes": 90,
            "used-bytes": 90,
            "total-bytes-privileged": 100,
        }
        vm = dict(
            type="qemu",
            node="local",
            vmid=101,
            status="running",
            mem=95,
            maxmem=110,
            balloon_stats={"last-update": 99, "stats": stats},
            filesystems=[
                root,
                dict(root, mountpoint="/data", **{"used-bytes": 80}),
                dict(root, mountpoint="/var/lib/kubelet/pods/other"),
            ],
        )
        text = render([vm], {"101": "alpha"}, "local")
        self.assertIn('studio_vm_memory_used_bytes{studio_vm="alpha"} 30', text)
        self.assertIn('studio_vm_filesystem_avail_bytes{studio_vm="alpha",mountpoint="/"} 0', text)
        self.assertIn(
            'studio_vm_filesystem_avail_bytes{studio_vm="alpha",mountpoint="/data"} 10', text
        )
        self.assertNotIn("kubelet", text)
        for snapshot in (
            None,
            {"last-update": 40, "stats": stats},
            {"last-update": 99, "stats": {}},
        ):
            text = render([dict(vm, balloon_stats=snapshot)], {"101": "alpha"}, "local")
            self.assertNotIn("memory_used_bytes{", text)
            self.assertNotIn("memory_total_bytes{", text)

    def test_only_selected_local_guests_with_live_counters(self) -> None:
        vm = {
            "type": "qemu",
            "node": "local",
            "name": "internal-name",
            "status": "running",
            "cpu": 0.25,
            "netin": 0,
        }
        snapshot = [
            dict(vm, vmid=101),
            dict(vm, vmid=102, status="stopped"),
            dict(vm, vmid=103, node="other"),
            dict(vm, vmid=104, type="lxc"),
            dict(vm, vmid=105),
        ]
        guests = {"101": "alpha", "102": "beta", "103": "gamma", "104": "delta"}
        text = render(snapshot, guests, "local")
        self.assertEqual(
            [line for line in text.splitlines() if not line.startswith("#")],
            [
                'studio_vm_up{studio_vm="alpha"} 1',
                'studio_vm_up{studio_vm="beta"} 0',
                'studio_vm_cpu_utilization_ratio{studio_vm="alpha"} 0.25',
                'studio_vm_network_receive_bytes_total{studio_vm="alpha"} 0',
            ],
        )

    def test_ambiguous_or_invalid_inventory_is_rejected(self) -> None:
        for guests in ({}, {"101": "one", "102": "one"}, {"101": 'bad"label'}):
            with self.subTest(guests=guests), self.assertRaises(ValueError):
                render([], guests, "local")
