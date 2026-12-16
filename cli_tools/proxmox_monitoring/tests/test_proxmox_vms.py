import unittest

from proxmox_vms import render


class GuestMetricsTests(unittest.TestCase):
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
