"""Both releases must be safe to change before the first live write."""

import json
import subprocess
from unittest import TestCase
from unittest.mock import patch

from monitoring_email import main as email


def release(namespace: str, name: str) -> dict:
    return {
        "metadata": {
            "namespace": namespace,
            "name": name,
            "generation": 5,
            "resourceVersion": "23",
        },
        "spec": {},
        "status": {"observedGeneration": 5, "conditions": [{"type": "Ready", "status": "True"}]},
    }


class EmailTests(TestCase):
    def test_second_preflight_failure_prevents_all_live_writes(self) -> None:
        replies = [json.dumps(release(*key)) for key in email.OVERRIDES]
        with (
            patch("sys.argv", ["monitoring-email", "disable", "--context", "fixture"]),
            patch("subprocess.check_output", side_effect=replies),
            patch(
                "subprocess.run", side_effect=[None, subprocess.CalledProcessError(1, "patch")]
            ) as run,
            self.assertRaises(subprocess.CalledProcessError),
        ):
            email.main()
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            command = call.args[0]
            self.assertIn("--context=fixture", command)
            self.assertIn("--dry-run=server", command)
            guard = json.loads(command[command.index("-p") + 1])[0]
            self.assertEqual(
                guard, {"op": "test", "path": "/metadata/resourceVersion", "value": "23"}
            )

    def test_restore_refuses_changed_override_or_stale_release(self) -> None:
        for key, (field, override) in email.OVERRIDES.items():
            with self.subTest(key=key):
                item = release(*key)
                item["metadata"]["labels"] = {email.MARKER: "disabled"}
                item["spec"][field] = {"foreign": True}
                with self.assertRaisesRegex(SystemExit, "override changed"):
                    email.plan(item, "enable")
                item["spec"][field] = override
                self.assertEqual(email.plan(item, "disable"), [])
                changes = email.plan(item, "enable")
                removed = {op["path"] for op in changes if op["op"] == "remove"}
                self.assertEqual(
                    removed, {f"/spec/{field}", "/metadata/labels/neurwerk.com~1monitoring-email"}
                )
                item["metadata"]["generation"] += 1
                with self.assertRaisesRegex(SystemExit, "not ready"):
                    email.plan(item, "enable")
