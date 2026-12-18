"""Check directory access limits and cleanup without contacting Kubernetes."""

import io
import json
import subprocess
from unittest import TestCase
from unittest.mock import patch

from ldap_directory import main as directory

SETTINGS: dict[str, object] = {
    "enabled": True,
    "connectionUrl": "ldaps://directory.example:636",
    "usersDn": "ou=users,dc=example",
    "groupsDn": "ou=groups,dc=example",
    "usernameAttribute": "uid",
    "egressCidrs": ["192.0.2.0/28"],
}


class DirectoryTests(TestCase):
    def test_rejects_plain_ldap_and_ambiguous_destinations(self) -> None:
        identity = {"data": {"schemaVersion": "1", "client": "example", "clusterId": "fixture"}}
        for change in (
            {"connectionUrl": "ldap://directory.example:389"},
            {"egressCidrs": ["192.0.2.1/28"]},
            {"enabled": "true"},
        ):
            values = {"authKeycloak": {"activeDirectory": {**SETTINGS, **change}}}
            config = {"data": {"values.yaml": json.dumps(values)}}
            with (
                self.subTest(change=change),
                patch.object(directory, "resource", side_effect=[identity, config]),
                self.assertRaises(directory.DiagnosticError),
            ):
                directory.target("fixture")

    def test_worker_failure_is_redacted_and_both_resources_are_removed(self) -> None:
        item = directory.Target("fixture", "example", SETTINGS)
        ok = subprocess.CompletedProcess(["kubectl"], 0, stdout="")
        created = subprocess.CompletedProcess(["kubectl"], 0, stdout='{"metadata":{"uid":"pod-1"}}')
        failure = subprocess.CompletedProcess(["kubectl"], 1, stderr="private-marker")
        with (
            patch("sys.argv", ["ldap-directory", "--context", "fixture"]),
            patch.object(directory, "select_target", return_value=item),
            patch.object(directory, "select_image", return_value="example/worker"),
            patch.object(directory.questionary, "select") as select,
            patch("subprocess.run", side_effect=[created, ok, ok, failure, ok, ok]) as run,
            patch("sys.stderr", new_callable=io.StringIO) as errors,
        ):
            select.return_value.ask.return_value = "Both"
            self.assertEqual(directory.main(), 1)
        self.assertNotIn("private-marker", errors.getvalue())
        calls = run.call_args_list
        pod = json.loads(calls[0].kwargs["input"])
        policy = json.loads(calls[1].kwargs["input"])
        self.assertFalse(pod["spec"]["automountServiceAccountToken"])
        self.assertEqual(policy["metadata"]["ownerReferences"][0]["uid"], "pod-1")
        self.assertIn(
            {
                "to": [{"ipBlock": {"cidr": "192.0.2.0/28"}}],
                "ports": [{"protocol": "TCP", "port": 636}],
            },
            policy["spec"]["egress"],
        )
        for call in calls:
            self.assertEqual(call.args[0][:3], ["kubectl", "--context", "fixture"])
        for call, kind in zip(calls[4:], ("pod", "networkpolicy"), strict=True):
            command = call.args[0]
            start = command.index("delete")
            self.assertEqual(command[start + 1 : start + 3], [kind, pod["metadata"]["name"]])
