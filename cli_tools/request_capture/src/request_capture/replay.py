"""Produce a local, synthetic request fixture without replaying credentials or content."""

import base64
import json
from typing import BinaryIO

from k8s_stack_tooling.request_capture.archive import ARCHIVE_LIMIT, RECORD_LIMIT, decode_object

_PIXEL = (
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwC"
    "AAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)

# Copy protocol vocabulary only. Never copy free text, model IDs, numeric values,
# tool names or user-defined property names from a decrypted record.
_KEYS = set(
    """
    model messages input output instructions system role content type text stream stream_options
    include_usage include_obfuscation max_tokens max_output_tokens max_completion_tokens
    temperature top_p top_k n frequency_penalty presence_penalty prediction include truncation
    verbosity service_tier description
    store tools tool_choice function name parameters input_schema strict tool_calls tool_call_id
    tool_use_id call_id id arguments is_error parallel_tool_calls disable_parallel_tool_use
    properties required items additionalProperties anyOf enum title default examples minimum
    maximum minLength maxLength minItems maxItems cache_control copilot_cache_control ttl
    thinking display output_config effort snippy enabled stop_sequences
""".split()
)
_BOOLEAN_FLAGS = {
    (): {"stream", "store", "parallel_tool_calls"},
    ("stream_options",): {"include_usage", "include_obfuscation"},
    ("tools", "[]"): {"strict"},
    ("tools", "[]", "function"): {"strict"},
    ("response_format", "json_schema"): {"strict"},
    ("text", "format"): {"strict"},
    ("tool_choice",): {"disable_parallel_tool_use"},
    ("snippy",): {"enabled"},
}
_CONTENT_TYPES = (
    "text",
    "input_text",
    "output_text",
    "tool_use",
    "tool_result",
    "image",
    "image_url",
)
_ENUMS = {
    "type": set(
        """
        message text input_text output_text function tool_use tool_result string number integer
        object array boolean null auto any tool none ephemeral adaptive disabled image image_url
        content function_call function_call_output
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
    format_paths: set[tuple[str, ...]] = set()
    if "messages" in body and isinstance(body.get("response_format"), dict):
        format_paths.update({("response_format",), ("response_format", "json_schema")})
        format_paths.add(("response_format", "json_schema", "schema"))
        collect_choices(body["response_format"])
    text = body.get("text")
    if "input" in body and isinstance(text, dict) and isinstance(text.get("format"), dict):
        format_paths.update({("text",), ("text", "format"), ("text", "format", "schema")})
        collect_choices(text["format"])
    overrides: dict[str, object] = {}
    thinking = body.get("thinking")
    if isinstance(thinking, dict) and thinking.get("type") == "enabled":
        overrides = {
            "model": "claude-sonnet-4-5-20250929",
            "thinking": {"type": "enabled", "budget_tokens": 1024},
            "max_tokens": 2048,
        }

    def replace(
        value: object, key: str = "", *, path: tuple[str, ...] = (), data: bool = False
    ) -> object:
        if len(path) > 32:
            raise ValueError
        if isinstance(value, dict):
            if (
                not data
                and path == ("messages", "[]", "content", "[]")
                and value.get("type") == "image_url"
            ):
                return {"type": "image_url", "image_url": {"url": _PIXEL}}
            if key == "content" and value.get("type") not in _CONTENT_TYPES:
                data = True
            tool_result = value.get("role") == "tool" or value.get("type") == "tool_result"
            result = {}
            for name, child in value.items():
                if not isinstance(name, str):
                    raise ValueError
                child_path = (*path, name)
                if not path and name in overrides:
                    result[name] = overrides[name]
                # Tool properties are user data even when named "type", "arguments" or "id".
                elif data or key == "properties":
                    result[alias(name)] = replace(child, path=child_path, data=data)
                elif key == "hint" or (key == "thinking" and name not in {"type", "display"}):
                    result[alias(name)] = replace(child, "hint", path=child_path)
                elif child_path in format_paths:
                    result[name] = replace(child, name, path=child_path)
                elif (
                    path in (("response_format",), ("text", "format"))
                    and name == "type"
                    and child in ("json_object", "json_schema")
                ):
                    result[name] = child
                elif isinstance(child, bool) and name in _BOOLEAN_FLAGS.get(path, ()):
                    result[name] = child
                else:
                    # Once inside user data, field names cannot switch back to protocol mode.
                    is_data = (
                        name not in _KEYS
                        or name in {"default", "examples", "enum", "output"}
                        or (name in {"arguments", "text"} and not isinstance(child, str))
                        or (name == "input" and bool(path))
                        or (name == "content" and (tool_result or isinstance(child, dict)))
                    )
                    synthetic = name if name in _KEYS else alias(name)
                    result[synthetic] = replace(child, name, path=child_path, data=is_data)
            return result
        if isinstance(value, list):
            return [replace(item, key, path=(*path, "[]"), data=data) for item in value]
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
            args = replace(decode_object(value), path=(*path, "{}"), data=True)
            return json.dumps(args, separators=(",", ":"))
        if key in {
            "name",
            "id",
            "call_id",
            "tool_call_id",
            "tool_use_id",
            "required",
            "stop_sequences",
        }:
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
