"""Produce a local, synthetic request fixture without replaying credentials or content."""

import base64
import json
from typing import BinaryIO

from k8s_stack_tooling.request_capture.archive import ARCHIVE_LIMIT, RECORD_LIMIT, decode_object

# Copy protocol vocabulary only. Never copy free text, model IDs, numeric values,
# tool names or user-defined property names from a decrypted record.
_KEYS = set(
    """
    model messages input instructions system role content type text stream stream_options
    include_usage include_obfuscation max_tokens max_output_tokens max_completion_tokens
    temperature top_p top_k n frequency_penalty presence_penalty prediction include truncation
    verbosity service_tier
    store tools tool_choice function name parameters input_schema strict tool_calls tool_call_id
    tool_use_id id arguments is_error parallel_tool_calls disable_parallel_tool_use description
    properties required items additionalProperties anyOf enum title default examples minimum
    maximum minLength maxLength minItems maxItems cache_control copilot_cache_control ttl
    thinking display output_config effort snippy enabled stop_sequences
""".split()
)
_BOOLEAN_FLAGS = {
    "stream",
    "store",
    "parallel_tool_calls",
    "include_usage",
    "include_obfuscation",
    "strict",
    "additionalProperties",
    "disable_parallel_tool_use",
    "is_error",
    "enabled",
}
_ENUMS = {
    "type": set(
        """
        message text input_text output_text function tool_use tool_result string number integer
        object array boolean null auto any tool none ephemeral adaptive disabled image image_url
        content
    """.split()
    ),
    "role": {"assistant", "system", "developer", "user", "tool"},
    "tool_choice": {"auto", "required", "none"},
    "display": {"omitted", "summarized"},
    "effort": {"low", "medium", "high", "xhigh", "max"},
    "verbosity": {"low", "medium", "high"},
    "truncation": {"auto", "disabled"},
    "include": {"reasoning.encrypted_content"},
    "service_tier": {"auto", "standard_only"},
    "ttl": {"5m", "1h"},
}


def _synthetic(body: dict) -> str:
    aliases: dict[str, str] = {}
    choices: set[str] = set()

    def alias(value: str) -> str:
        return aliases.setdefault(value, f"fixture_{len(aliases)}")

    def collect_choices(value: object) -> None:
        # History and defaults can precede their definitions in the captured JSON.
        if isinstance(value, dict):
            if isinstance(options := value.get("enum"), list):
                choices.update(v for v in options if isinstance(v, str))
            for child in value.values():
                collect_choices(child)
        elif isinstance(value, list):
            for item in value:
                collect_choices(item)

    collect_choices(body.get("tools"))

    def replace(value: object, key: str = "", *, depth: int = 0, data: bool = False) -> object:
        if depth > 32:
            raise ValueError
        if isinstance(value, dict):
            result = {}
            for name, child in value.items():
                if not isinstance(name, str):
                    raise ValueError
                # Tool properties are user data even when named "type", "arguments" or "id".
                if data or key == "properties":
                    result[alias(name)] = replace(child, depth=depth + 1, data=data)
                elif key == "hint" or (key == "thinking" and name not in {"type", "display"}):
                    result[alias(name)] = replace(child, "hint", depth=depth + 1)
                else:
                    is_data = (
                        name in {"default", "examples", "enum"}
                        or (name == "arguments" and not isinstance(child, str))
                        or (name == "input" and value.get("type") == "tool_use")
                    )
                    synthetic = name if name in _KEYS else alias(name)
                    if isinstance(child, bool) and name in _BOOLEAN_FLAGS:
                        result[synthetic] = child
                    else:
                        result[synthetic] = replace(child, name, depth=depth + 1, data=is_data)
            return result
        if isinstance(value, list):
            return [replace(item, key, depth=depth + 1, data=data) for item in value]
        if not isinstance(value, str):
            if not data and type(value) is int:
                if key in {"minLength", "minItems"}:
                    return 0
                if key in {"maxLength", "maxItems"}:
                    return 65536
            if isinstance(value, bool):
                return False
            return None if value is None else 1
        if data:
            return alias(value) if value in choices else ("Jane Doe" if value else "")
        if value in _ENUMS.get(key, ()):
            return value
        if key == "arguments":
            args = replace(decode_object(value), depth=depth + 1, data=True)
            return json.dumps(args, separators=(",", ":"))
        if key in {"name", "id", "tool_call_id", "tool_use_id", "required", "stop_sequences"}:
            return alias(value)
        if key == "hint":
            return "medium"
        if key == "model":
            # Use a fixed test target for model-gated adaptive hints, never the recorded ID.
            return "claude-sonnet-5.5" if "thinking" in body else "fixture-model"
        return "Jane Doe" if value else ""

    return json.dumps(replace(body), separators=(",", ":"))


def replay(stream: BinaryIO, record: int) -> str:
    """Select a processor input by position, never by printing request metadata."""
    try:
        if record < 1:
            raise ValueError
        fixture = None
        size = 0
        while line := stream.readline(RECORD_LIMIT + 2):
            size += len(line)
            if size > ARCHIVE_LIMIT or len(line) > RECORD_LIMIT + int(line.endswith(b"\n")):
                raise ValueError
            if fixture is not None:
                continue  # Drain the reader's output without breaking its pipe.
            row = decode_object(line)
            if row.get("stage") != "processor-input" or row.get("synthetic") is True:
                continue
            record -= 1
            if record:
                continue
            if row.get("body_state") == "complete":
                body = decode_object(base64.b64decode(row["body_base64"], validate=True))
            elif row.get("body_state") == "masked":
                body = row["body"]
            else:
                raise ValueError
            if (
                not isinstance(body, dict)
                or "model" not in body
                or not ({"messages", "input"} & body.keys())
            ):
                raise ValueError
            fixture = _synthetic(body)
        if fixture is not None:
            return fixture
    except (ValueError, KeyError, TypeError, RecursionError):
        raise SystemExit("Cannot create a fixture from this capture record.") from None
    raise SystemExit("Processor input not found.")
