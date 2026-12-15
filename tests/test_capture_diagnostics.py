"""Check diagnostic output with synthetic private canaries and a local kubectl double."""

import base64
import io
import json
import subprocess
from unittest.mock import Mock

import pytest

from k8s_stack_tooling.request_capture import diagnostics
from k8s_stack_tooling.request_capture.replay import replay


def test_diagnostics_scopes_policy_and_filters_counter_values(monkeypatch, capsys):
    client = Mock(spec=subprocess)
    monkeypatch.setattr(diagnostics, "subprocess", client)
    gateway = {
        "spec": {
            "listeners": [
                {"name": name, "hostname": host, "tls": {"mode": "Terminate"}}
                for name, host in [
                    ("business", "api.business.githubcopilot.com"),
                    ("other", "private.invalid"),
                ]
            ]
        }
    }
    client.check_output.side_effect = [
        b"",
        json.dumps(gateway),
        b"pod/copilot-forward-proxy-abc\n",
        'agentgateway_requests_total{copilot_operation="chat",copilot_stage="authentication",'
        'copilot_inner_auth="bearer",copilot_connect_proxy="missing",copilot_id="private",'
        'reason="private",copilot_connect_auth="private",status="403"} 3\n',
    ]
    diagnostics.diagnostics("fixture", 5, False)
    policy = json.loads(client.run.call_args.kwargs["input"])["spec"]
    assert [ref["sectionName"] for ref in policy["targetRefs"]] == ["business"]
    attributes = policy["frontend"]["metrics"]["attributes"]["add"]
    assert all("request.startTime < timestamp(" in row["expression"] for row in attributes)
    assert "request.body" not in str(attributes)
    diagnostics.diagnostics("fixture", None, False)
    output = capsys.readouterr().out
    assert "private" not in output
    row = json.loads(output.splitlines()[-1])
    assert (row["stage"], row["connect_proxy"], row["inner_auth"], row["status"]) == (
        "authentication",
        "missing",
        "bearer",
        "403",
    )


def test_replay_preserves_linkage_without_copying_private_keys_or_values():
    body = {
        "model": "private-model",
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "private-tool",
                    "parameters": {
                        "type": "object",
                        "properties": {"private-key": {"type": "string"}},
                        "required": ["private-key"],
                    },
                },
            }
        ],
        "messages": [
            {"role": "user", "content": "private-prompt"},
            {
                "role": "assistant",
                "tool_calls": [
                    {
                        "type": "function",
                        "id": "private-id",
                        "function": {
                            "name": "private-tool",
                            "arguments": '{"private-key":"private-value"}',
                        },
                    }
                ],
            },
            {"role": "tool", "tool_call_id": "private-id", "content": "private-result"},
        ],
    }
    record = {
        "stage": "processor-input",
        "body_state": "complete",
        "request_id": "private-id",
        "body_base64": base64.b64encode(json.dumps(body).encode()).decode(),
    }
    fixture = replay(io.BytesIO(b'{"stage":"connect"}\n' + json.dumps(record).encode()), 1)
    assert "private" not in fixture
    synthetic = json.loads(fixture)
    definition = synthetic["tools"][0]["function"]
    call = synthetic["messages"][1]["tool_calls"][0]
    assert call["id"] == synthetic["messages"][2]["tool_call_id"]
    assert call["function"]["name"] == definition["name"]
    (key,) = definition["parameters"]["required"]
    assert key in definition["parameters"]["properties"]
    assert json.loads(call["function"]["arguments"]) == {key: "Jane Doe"}
    record["body_state"] = "incomplete"
    with pytest.raises(SystemExit, match="Cannot create"):
        replay(io.BytesIO(json.dumps(record).encode()), 1)
