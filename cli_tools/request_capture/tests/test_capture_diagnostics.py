"""Check diagnostic output with synthetic private canaries and a local kubectl double."""

import base64
import io
import json
import subprocess
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from k8s_stack_tooling.request_capture import archive

from request_capture import diagnostics
from request_capture.replay import replay


def test_authenticated_mixed_archive_replays_only_selected_input(monkeypatch, tmp_path):
    key = base64.b64encode(bytes(range(32))).decode()
    monkeypatch.setattr(archive, "_transit", lambda *args: {"plaintext": key, "ciphertext": "test"})
    first = {"model": "private-model", "messages": [{"role": "user", "content": "private-first"}]}
    second = {"model": "private-model", "input": "private-second"}
    rows = [
        {
            "stage": "processor-input",
            "body_state": "complete",
            "body_base64": base64.b64encode(json.dumps(first).encode()).decode(),
        },
        {"stage": "connect", "authority": "private.example:443"},
        {
            "stage": "processor-input",
            "body_state": "masked",
            "body": second,
            "events": [{"stage": "provider", "data": {"input": "private-provider"}}],
        },
        {"stage": "processor-input", "body_state": "gap"},
        {"stage": "session", "end": "stopped", "gaps": [1, 0]},
    ]
    path = tmp_path / "session.sealed"
    archive.write_capture(
        path, (json.dumps(row).encode() + b"\n" for row in rows), address="fixture", token="fixture"
    )
    data = archive.read_capture(path, address="fixture", token="fixture")
    assert b"private" not in path.read_bytes()
    assert json.loads(replay(io.BytesIO(data), 1))["messages"] == [
        {"role": "user", "content": "Jane Doe"}
    ]
    assert json.loads(replay(io.BytesIO(data), 2)) == {
        "model": "fixture-model",
        "input": "Jane Doe",
    }
    with pytest.raises(SystemExit, match="Cannot create"):
        replay(io.BytesIO(data), 3)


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
        'reason="private",copilot_connect_auth="private",status="403"} 3\n'
        'agentgateway_requests_total{copilot_operation="unavailable",copilot_stage="upstream",'
        'copilot_inner_auth="bearer",copilot_inspection="scanned",'
        'reason="ExtProc",status="500"} 1\n'
        'agentgateway_requests_total{copilot_operation="unavailable",reason="ExtAuth"} 2\n'
        'agentgateway_requests_total{copilot_operation="unknown",reason="ExtProc"} 4\n'
        'agentgateway_requests_total{copilot_operation="off",reason="ExtProc"} 5\n'
        'agentgateway_requests_total{reason="ExtProc"} 6\n',
    ]
    earliest = datetime.now(UTC) + timedelta(hours=8, seconds=-1)
    diagnostics.diagnostics("fixture", 480, False)
    policy = json.loads(client.run.call_args.kwargs["input"])["spec"]
    assert [ref["sectionName"] for ref in policy["targetRefs"]] == ["business"]
    attributes = policy["frontend"]["metrics"]["attributes"]["add"]
    assert all("request.startTime < timestamp(" in row["expression"] for row in attributes)
    assert all(
        datetime.fromisoformat(row["expression"].split('"')[1]) >= earliest for row in attributes
    )
    assert "request.body" not in str(attributes)
    diagnostics.diagnostics("fixture", None, False)
    output = capsys.readouterr().out
    assert "private" not in output
    row, failed = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    assert failed == {
        "pod": "copilot-forward-proxy-abc",
        "count": "1",
        "operation": "unavailable",
        "reason": "ExtProc",
        "stage": "inspection",
        "status": "500",
    }
    assert (row["stage"], row["connect_proxy"], row["inner_auth"], row["status"]) == (
        "authentication",
        "missing",
        "bearer",
        "403",
    )


def test_replay_preserves_linkage_without_copying_private_keys_or_values():
    image = {"type": "image_url", "image_url": {"url": "https://private.invalid/image"}}
    thinking = {"type": "enabled", "budget_tokens": 3456}
    body = {
        "model": "private-model",
        "stream": True,
        "response_format": {"type": "json_object"},
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "private-tool",
                    "strict": True,
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "private-key": {"type": "string"},
                            "stream": {
                                "type": "boolean",
                                "default": True,
                                "examples": [True, False],
                            },
                        },
                        "required": ["private-key"],
                    },
                },
            }
        ],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "private-prompt"}, image]},
            {
                "role": "assistant",
                "tool_calls": [
                    {
                        "type": "function",
                        "id": "private-id",
                        "function": {
                            "name": "private-tool",
                            "arguments": '{"private-key":"private-value","stream":true}',
                        },
                    }
                ],
            },
            {
                "role": "tool",
                "tool_call_id": "private-id",
                "content": [image, {"thinking": thinking}],
            },
            {
                "role": "assistant",
                "content": [{"type": "tool_use", "input": {"strict": [{"stream": True}, False]}}],
            },
        ],
    }
    record: dict[str, object] = {
        "stage": "processor-input",
        "body_state": "complete",
        "request_id": "private-id",
        "body_base64": base64.b64encode(json.dumps(body).encode()).decode(),
    }
    fixture = replay(io.BytesIO(b'{"stage":"connect"}\n' + json.dumps(record).encode()), 1)
    assert "private" not in fixture
    synthetic = json.loads(fixture)
    assert synthetic["response_format"] == {"type": "json_object"}
    part = synthetic["messages"][0]["content"][1]
    assert part["type"] == "image_url"
    prefix, encoded = part["image_url"]["url"].split(",")
    assert prefix == "data:image/png;base64"
    assert base64.b64decode(encoded, validate=True).startswith(b"\x89PNG\r\n\x1a\n")
    assert fixture.count("data:image/") == 1
    assert "budget_tokens" not in fixture and synthetic["model"] == "fixture-model"
    definition = synthetic["tools"][0]["function"]
    assert synthetic["stream"] is True and definition["strict"] is True
    call = synthetic["messages"][1]["tool_calls"][0]
    assert call["id"] == synthetic["messages"][2]["tool_call_id"]
    assert call["function"]["name"] == definition["name"]
    (key,) = definition["parameters"]["required"]
    properties = definition["parameters"]["properties"]
    (flag,) = properties.keys() - {key}
    assert properties[flag]["default"] is False
    assert properties[flag]["examples"] == [False, False]
    assert json.loads(call["function"]["arguments"]) == {key: "Jane Doe", flag: False}
    tool_input = synthetic["messages"][3]["content"][0]["input"]
    assert list(tool_input.values()) == [[{flag: False}, False]]

    result = {
        "enabled": True,
        "role": "developer",
        "nested": [{"strict": True, "type": "auto"}],
        "response_format": {"type": "json_object"},
        "text": {"format": {"type": "json_schema", "strict": True}},
    }
    record["body_state"] = "masked"
    record["body"] = {
        "model": "private-model",
        "input": [
            {"type": "function_call", "call_id": "private-call", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "private-call", "output": result},
            {"role": "tool", "content": result},
            {"role": "user", "content": [{"type": "tool_result", "content": result}]},
            {"role": "user", "content": [result]},
        ],
        "private-extra": result,
        "enabled": True,
    }
    fixture = replay(io.BytesIO(json.dumps(record).encode()), 1)
    call, response, tool, block, freeform = json.loads(fixture)["input"]
    assert (call["type"], response["type"]) == ("function_call", "function_call_output")
    assert call["call_id"] == response["call_id"]
    output = response["output"]
    assert list(output.values())[:2] == [False, "Jane Doe"]
    assert tool["content"] == block["content"][0]["content"] == freeform["content"][0] == output
    assert fixture.count('"enabled"') == 1
    for token in ("private", "true", "strict", "developer", "auto", "json_object", "json_schema"):
        assert token not in fixture

    schema = {
        "name": "private-name",
        "strict": True,
        "schema": {
            "type": "object",
            "properties": {"private-key": {"type": "string", "description": "private-note"}},
            "required": ["private-key"],
        },
    }
    for request in (
        {"messages": [], "response_format": {"type": "json_schema", "json_schema": schema}},
        {"input": [], "text": {"format": {"type": "json_schema", **schema}}},
    ):
        record["body"] = {"model": "private-model", **request}
        fixture = replay(io.BytesIO(json.dumps(record).encode()), 1)
        assert "private" not in fixture
        body = json.loads(fixture)
        fmt = body["response_format"] if "messages" in request else body["text"]["format"]
        assert fmt["type"] == "json_schema"
        spec = fmt["json_schema"] if "messages" in request else fmt
        assert spec["strict"] is True and spec["name"]
        (key,) = spec["schema"]["required"]
        assert spec["schema"]["properties"][key]["description"] == "Jane Doe"

    record["body"] = {
        "model": "private-model",
        "messages": [{"role": "user", "content": "private-prompt"}],
        "thinking": thinking,
        "max_tokens": 7890,
    }
    fixture = replay(io.BytesIO(json.dumps(record).encode()), 1)
    assert "private" not in fixture
    manual = json.loads(fixture)
    assert manual["model"] == "claude-sonnet-4-5-20250929"
    assert manual["thinking"] == {"type": "enabled", "budget_tokens": 1024}
    assert manual["max_tokens"] == 2048
    record["body_state"] = "incomplete"
    with pytest.raises(SystemExit, match="Cannot create"):
        replay(io.BytesIO(json.dumps(record).encode()), 1)
