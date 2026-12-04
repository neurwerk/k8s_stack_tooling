"""Manual endpoint checks executed inside each remote runtime container."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import subprocess
import tempfile
import time
import wave
import zlib
from contextlib import closing
from datetime import datetime
from importlib.resources import files
from pathlib import Path
from struct import pack
from typing import Any

import questionary

from inference_runtime_manager.configuration import management_state
from inference_runtime_manager.downloader.catalog import load_catalog
from inference_runtime_manager.downloader.config import Settings
from inference_runtime_manager.installer.assignments import assigned_recipe, load_deployment
from inference_runtime_manager.installer.audio import play
from inference_runtime_manager.installer.docker import DeploymentSettings, Docker
from inference_runtime_manager.installer.streaming import chat_tokens, request_stream

LIMIT = 16 * 1024 * 1024
MAX_OCR_PROMPT_CHARS = 4096
SENTENCE = "Guten Tag. Dies ist ein kurzer Test."
DIARIZATION_SAMPLE_SHA256 = "c319b4abca767b124e41432d364fd7df006cb26bb79d09326c487d606a134e6e"

ORDER = [
    "docling-standard",
    "vlm-documents",
    "llm-general",
    "vlm-general",
    "vlm-images",
    "tts-german",
    "stt-general",
    "vad-general",
    "diarization-general",
    "ner-german",
    "ner-english",
    "ner-multilingual",
]


def model_label(preset: dict[str, Any]) -> str:
    model = load_catalog().model(preset["model_id"])
    return (
        f"{model.display_name} ({preset['model_id']}/{preset['variant_id']}, {preset['runtime']})"
    )


def describe_assignment(
    docker: Docker, alias: str, preset: dict[str, Any], running: set[str] | None = None
) -> None:
    print(f"{alias}: assigned model: {model_label(preset)}")
    print(f"Docker context: {docker.settings.docker_context}; service: {preset['service']}")
    running = running if running is not None else docker.running_services()
    if preset["service"] not in running:
        raise ValueError(
            f"{alias}: assigned service is stopped. Choose 6. Review / apply assignments "
            "to start it, then retry the test."
        )
    try:
        identity = docker.active_identity(alias, preset["service"])
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Remote active model files: could not verify ({exc})")
    else:
        expected = preset["model_id"], preset["variant_id"]
        if identity == expected:
            print("Remote active model: matches assignment")
        elif identity is not None:
            print(f"Remote active model: {identity[0]}/{identity[1]} (does not match assignment)")
        else:
            print("Remote active model: could not identify the model link")


def read_sample(path: str) -> bytes:
    with Path(path).expanduser().open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if not data or len(data) > LIMIT:
        raise ValueError("Choose a nonempty WAV of at most 16 MiB")
    return data


def read_image(path: str) -> bytes:
    with Path(path).expanduser().open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if not data or len(data) > LIMIT:
        raise ValueError("Choose a nonempty PNG or JPEG of at most 16 MiB")
    if not data.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff")):
        raise ValueError("Image OCR requires PNG or JPEG input")
    return data


def read_ocr_prompt(path: str) -> str:
    with Path(path).expanduser().open("rb") as stream:
        data = stream.read(MAX_OCR_PROMPT_CHARS * 4 + 1)
    if len(data) > MAX_OCR_PROMPT_CHARS * 4:
        raise ValueError("olmOCR prompt file is too large")
    try:
        prompt = data.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("olmOCR prompt file must be UTF-8") from exc
    return validate_ocr_prompt(prompt)


def validate_ocr_prompt(prompt: str) -> str:
    prompt = prompt.strip()
    if not 1 <= len(prompt) <= MAX_OCR_PROMPT_CHARS:
        raise ValueError(f"olmOCR prompt must contain 1–{MAX_OCR_PROMPT_CHARS} characters")
    return prompt


def sample_image() -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return pack("!I", len(data)) + kind + data + pack("!I", zlib.crc32(kind + data))

    width, height = 512, 192
    rows = [bytearray(b"\xff" * width * 3) for _ in range(height)]
    font = {
        "T": [31, 4, 4, 4, 4, 4, 4],
        "E": [31, 16, 16, 30, 16, 16, 31],
        "S": [15, 16, 16, 14, 1, 1, 30],
        " ": [0] * 7,
        "1": [4, 12, 4, 4, 4, 4, 14],
        "2": [14, 17, 1, 2, 4, 8, 31],
        "3": [30, 1, 1, 14, 1, 1, 30],
    }
    scale = 8
    for index, letter in enumerate("TEST 123"):
        for y, bits in enumerate(font[letter]):
            for x in range(5):
                if bits & (1 << (4 - x)):
                    left = (32 + index * 6 * scale + x * scale) * 3
                    for dy in range(scale):
                        rows[64 + y * scale + dy][left : left + scale * 3] = b"\0" * (scale * 3)
    pixels = b"".join(b"\0" + row for row in rows)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", pack("!2I5B", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(pixels))
        + chunk(b"IEND", b"")
    )


def image_ocr_payload(
    alias: str, image: bytes, max_tokens: int = 2048, *, prompt: str | None = None
) -> dict[str, Any]:
    """Build an image transcription request with an optional olmOCR prompt."""
    if image.startswith(b"\x89PNG\r\n\x1a\n"):
        media_type = "image/png"
    elif image.startswith(b"\xff\xd8\xff"):
        media_type = "image/jpeg"
    else:
        raise ValueError("Image OCR requires PNG or JPEG input")
    encoded = base64.b64encode(image).decode()
    content = [
        {
            "type": "image_url",
            "image_url": {"url": f"data:{media_type};base64,{encoded}"},
        }
    ]
    if prompt is not None:
        content.append({"type": "text", "text": prompt})
    return {
        "model": alias,
        "messages": [{"role": "user", "content": content}],
        "temperature": 0.2,
        "top_p": 0.9,
        "max_tokens": max_tokens,
        "stream": False,
    }


def chat_completion_text(value: object) -> str:
    """Accept one complete, nonempty OpenAI-compatible text completion."""
    if not isinstance(value, dict):
        raise ValueError("Chat response is not an object")
    choices = value.get("choices")
    if not isinstance(choices, list) or len(choices) != 1:
        raise ValueError("Chat response must contain one choice")
    choice = choices[0]
    if not isinstance(choice, dict):
        raise ValueError("Chat response is incomplete")
    if choice.get("finish_reason") != "stop":
        raise ValueError(
            f"Chat response is incomplete (finish_reason={choice.get('finish_reason')!r})"
        )
    message: object = choice.get("message")
    content: object = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Chat response has no text")
    return content.strip()


def validate_ner_predictions(value: object, instance_count: int) -> list[list[int]]:
    """Reject incomplete and non-finite token probabilities, then select class IDs."""
    if not isinstance(value, dict):
        raise ValueError("NER response is not an object")
    predictions = value.get("predictions")
    if not isinstance(predictions, list) or len(predictions) != instance_count:
        raise ValueError("NER response must contain one prediction per instance")
    sequences: list[list[int]] = []
    for prediction in predictions:
        if not isinstance(prediction, list) or not prediction:
            raise ValueError("NER prediction has no token probabilities")
        classes: list[int] = []
        for token in prediction:
            if not isinstance(token, dict) or not token:
                raise ValueError("NER token has no class probabilities")
            probabilities: dict[int, float] = {}
            for label, score in token.items():
                if not isinstance(label, str) or not label.isascii() or not label.isdecimal():
                    raise ValueError("NER prediction contains invalid token class IDs")
                if (
                    isinstance(score, bool)
                    or not isinstance(score, int | float)
                    or not math.isfinite(score)
                    or not 0 <= score <= 1
                ):
                    raise ValueError("NER prediction contains invalid class probabilities")
                probabilities[int(label)] = float(score)
            # KServe rounds each probability to four decimals.
            if abs(sum(probabilities.values()) - 1) > max(0.01, len(probabilities) * 0.0001):
                raise ValueError("NER token probabilities are not normalized")
            classes.append(max(probabilities, key=lambda label: probabilities[label]))
        sequences.append(classes)
    return sequences


def validate_gliner_entities(value: object, text: str, alias: str) -> int:
    """Validate bounded span responses without treating them as policy decisions."""
    if not isinstance(value, dict) or value.get("model") != alias:
        raise ValueError("GLiNER response has an invalid model identity")
    entities = value.get("entities")
    if not isinstance(entities, list):
        raise ValueError("GLiNER response has no entity list")
    for entity in entities:
        if not isinstance(entity, dict):
            raise ValueError("GLiNER entity is malformed")
        start, end, score = entity.get("start"), entity.get("end"), entity.get("score")
        if (
            not isinstance(start, int)
            or isinstance(start, bool)
            or not isinstance(end, int)
            or isinstance(end, bool)
            or not 0 <= start < end <= len(text)
            or isinstance(score, bool)
            or not isinstance(score, int | float)
            or not math.isfinite(score)
            or not 0 <= score <= 1
            or not isinstance(entity.get("label"), str)
            or not entity["label"]
        ):
            raise ValueError("GLiNER entity has invalid offsets, label or confidence")
    return len(entities)


def show_failure_logs(docker: Docker, service: str) -> None:
    print(f"Recent Docker logs for {service} on {docker.settings.docker_context}:")
    try:
        logs = docker.service_logs(service)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"Could not read service logs: {exc}")
    else:
        print(logs.rstrip() if logs.strip() else "(no recent logs)")


def request(
    docker: Docker,
    alias: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    audio: bytes | None = None,
    timing: dict[str, float] | None = None,
) -> bytes:
    settings = Settings()
    preset = assigned_recipe(
        management_state(settings.storage_root), docker.settings.docker_context, alias
    )
    if preset is None or not preset["enabled"]:
        raise ValueError(f"{alias} is not enabled")
    service = preset["service"]
    port = preset["internal_port"]
    transport = preset["transport"]
    request_environment = {
        **docker.environment,
        "INFERENCE_API_KEY": docker.settings.api_key_for(alias) or "",
    }
    if transport == "curl":
        if audio is not None:
            raise ValueError("llama.cpp endpoints do not accept audio")
        script = "curl -sS --max-time 300 --max-filesize 16777216 "
        if docker.settings.api_key_for(alias):
            script += '-H "Authorization: Bearer $INFERENCE_API_KEY" '
        data = b""
        if payload is not None:
            script += '-H "Content-Type: application/json" --data-binary @- '
            data = json.dumps(payload).encode()
        script += f"--write-out '\n%{{http_code}} %{{time_total}}' http://127.0.0.1:{port}{path}"
        command = docker.command + [
            "exec",
            "-T",
            "-e",
            "INFERENCE_API_KEY",
            service,
            "sh",
            "-c",
            script,
        ]
    else:
        script = r"""
import json, os, sys, time, urllib.error, urllib.request, uuid
request = json.loads(sys.stdin.buffer.readline())
headers = {}
key = os.environ.get("INFERENCE_API_KEY")
if key:
    if request["auth_header"] == "X-Api-Key":
        headers["X-Api-Key"] = key
    else:
        headers["Authorization"] = "Bearer " + key
body = None
if request["audio"] is not None:
    audio = __import__("base64").b64decode(request["audio"])
    boundary = "----irm-" + uuid.uuid4().hex
    fields = request.get("fields", {})
    parts = []
    for name, value in fields.items():
        parts.append((f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").encode())
    parts.append((f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sample.wav\"\r\nContent-Type: audio/wav\r\n\r\n").encode() + audio + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    body = b"".join(parts)
    headers["Content-Type"] = "multipart/form-data; boundary=" + boundary
elif request["payload"] is not None:
    body = json.dumps(request["payload"]).encode()
    headers["Content-Type"] = "application/json"
req = urllib.request.Request(request["url"], data=body, headers=headers)
started = time.monotonic()
try:
    with urllib.request.urlopen(req, timeout=300) as response:
        data, status = response.read(16777217), response.status
        generation = response.headers.get("X-Generation-Time-Ms")
except urllib.error.HTTPError as error:
    data, status = error.read(16777217), error.code
    generation = error.headers.get("X-Generation-Time-Ms")
elapsed_ms = (time.monotonic() - started) * 1000
metadata = {"status": status, "service_http_ms": elapsed_ms, "generation_ms": generation}
sys.stdout.buffer.write(data + b"\n" + json.dumps(metadata).encode())
"""
        fields = {"model": "stt-general"} if alias == "stt-general" else {}
        data = (
            json.dumps(
                {
                    "url": f"http://127.0.0.1:{port}{path}",
                    "auth_header": "X-Api-Key" if alias == "docling-standard" else "Authorization",
                    "payload": payload,
                    "audio": base64.b64encode(audio).decode() if audio is not None else None,
                    "fields": fields,
                }
            )
            + "\n"
        ).encode()
        command = docker.command + [
            "exec",
            "-T",
            "-e",
            "INFERENCE_API_KEY",
            service,
            transport,
            "-c",
            script,
        ]
    started = time.monotonic()
    result = subprocess.run(
        command, env=request_environment, input=data, capture_output=True, timeout=330, check=False
    )
    docker_ms = (time.monotonic() - started) * 1000
    if result.returncode:
        raise ValueError(
            f"{alias}: Docker request failed after {docker_ms:.0f} ms: "
            f"{result.stderr.decode(errors='replace')[-2000:]}"
        )
    body, _, trailer = result.stdout.rpartition(b"\n")
    status = 0
    service_ms = None
    generation_ms = None
    if transport == "curl":
        values = trailer.split()
        if len(values) == 2 and values[0].isdigit():
            status, service_ms = int(values[0]), float(values[1]) * 1000
    elif trailer:
        metadata = json.loads(trailer)
        status = metadata["status"]
        service_ms = metadata["service_http_ms"]
        generation_ms = metadata["generation_ms"]
    if timing is not None:
        timing["docker_ms"] = docker_ms
        if service_ms is not None:
            timing["service_http_ms"] = float(service_ms)
        if generation_ms is not None:
            timing["generation_ms"] = float(generation_ms)
    print(
        f"{alias} ({service}): HTTP {status or 'unavailable'}; "
        f"Docker roundtrip {docker_ms:.0f} ms"
        + (f", service HTTP {service_ms:.0f} ms" if service_ms is not None else "")
    )
    if not 200 <= status < 300:
        raise ValueError(f"HTTP {status}: {body.decode(errors='replace')[:2000]}")
    if len(body) > LIMIT:
        raise ValueError("Response exceeds 16 MiB")
    return body


def validate_wav(data: bytes) -> None:
    with wave.open(io.BytesIO(data)) as audio:
        if audio.getnframes() == 0:
            raise ValueError("TTS returned empty audio")


def diarization_pcm(data: bytes) -> bytes:
    """Validate locally before sending private audio to the selected service."""
    try:
        with wave.open(io.BytesIO(data)) as wav:
            if (
                wav.getnchannels(),
                wav.getsampwidth(),
                wav.getframerate(),
                wav.getcomptype(),
            ) != (1, 2, 16000, "NONE"):
                raise ValueError("Diarization requires 16 kHz mono PCM16 uncompressed WAV")
            frames = wav.getnframes()
            pcm = bytes(wav.readframes(frames))
    except (wave.Error, EOFError):
        raise ValueError("Diarization requires 16 kHz mono PCM16 uncompressed WAV") from None
    if not frames or len(pcm) != frames * 2 or len(data) > LIMIT:
        raise ValueError("Choose a complete, nonempty WAV of at most 16 MiB")
    return pcm


def diarization_sample() -> bytes:
    """Pinned public pyannote sample; source, RTTM and MIT notice accompany it."""
    sample = (
        files("inference_runtime_manager.resources")
        .joinpath("manual_audio", "pyannote-two-speakers.wav")
        .read_bytes()
    )
    if hashlib.sha256(sample).hexdigest() != DIARIZATION_SAMPLE_SHA256:
        raise ValueError("Bundled diarization sample checksum mismatch")
    return sample


def diarization_check(docker: Docker, preset: dict[str, Any], speech: bytes) -> dict[str, Any]:
    """Stream in memory, retaining every speaker interval, then delete the session."""
    pcm = diarization_pcm(speech)
    reference = hashlib.sha256(speech).hexdigest() == DIARIZATION_SAMPLE_SHA256
    if reference:
        print("Public pyannote reference: 30 seconds, 2 speakers, including overlapping speech.")
    check = r"""
import json, os, struct, sys, time
from collections import defaultdict
from uuid import uuid4
from websockets.sync.client import connect

pcm = sys.stdin.buffer.read()
total = len(pcm) // 2
intervals = defaultdict(list)
compute = []
events = 0
last_seq = 0
buffer_ms = None
first_activity_ms = None
started_at = time.monotonic()
failure = 'invalid_response'
gateway_key = os.environ.get('DIARIZATION_GATEWAY_API_KEY')
path = '/v1/diarization/gateway/stream' if gateway_key else '/v1/diarization/stream'
headers = {'Authorization': 'Bearer ' + (gateway_key or os.environ['API_KEY'])}
if gateway_key:
    headers['x-neurwerk-diarization-owner'] = str(uuid4())

def require(condition, reason='invalid_response'):
    global failure
    if not condition:
        failure = reason
        raise ValueError('Invalid diarization response')

def receive(ws, wanted):
    global events, last_seq, buffer_ms, first_activity_ms
    while True:
        msg = json.loads(ws.recv(timeout=30))
        kind = msg.get('type')
        if kind == 'error':
            code = msg.get('code')
            require(False, code if code in {'buffer_limit', 'session_expired',
                    'offset_mismatch', 'session_limit'} else 'server_error')
        if kind == 'activity':
            left, right = msg['start_sample'], msg['end_sample']
            speaker = msg['speaker_id']
            require(0 <= left < right <= total and msg['state'] == 'final')
            require(msg['seq'] == last_seq + 1 and msg['session_id'] == session_id)
            require(isinstance(speaker, str) and speaker.startswith('speaker_'))
            last_seq = msg['seq']
            events += 1
            if first_activity_ms is None:
                first_activity_ms = round((time.monotonic() - started_at) * 1000)
            spans = intervals[speaker]
            if spans and left <= spans[-1][1]:
                spans[-1][1] = max(right, spans[-1][1])
            else:
                spans.append([left, right])
        elif kind == 'progress':
            require(0 <= msg['finalized_through_sample'] <= msg['accepted_through_sample'] <= total)
            buffer_ms = msg['input_buffer_ms']
            if 'inference_ms' in msg:
                compute.append(msg['inference_ms'])
        if kind == wanted:
            return msg

def connection():
    return connect('ws://127.0.0.1:' + sys.argv[1] + path, additional_headers=headers,
                   open_timeout=15, close_timeout=5)

def start_session(ws):
    ws.send(json.dumps({'type': 'start', 'version': 1, 'encoding': 'pcm_s16le',
                        'sample_rate_hz': 16000, 'channels': 1}))
    opening = json.loads(ws.recv(timeout=30))
    require(opening['type'] == 'started' and opening['next_sample'] == 0)
    return opening['session_id']

try:
    with connection() as ws:
        session_id = start_session(ws)
        complete = False
        try:
            if gateway_key:
                # Check that a second track has an independent offset while the first is attached.
                with connection() as second:
                    track = start_session(second)
                    try:
                        require(track != session_id)
                        second.send(struct.pack('<Q', 0) + pcm[:2])
                        require(json.loads(second.recv(timeout=30)) == {'type': 'ack', 'next_sample': 1})
                    finally:
                        second.send(json.dumps({'type': 'delete'}))
                        while True:
                            reply = json.loads(second.recv(timeout=30))
                            if reply['type'] == 'deleted':
                                require(reply['session_id'] == track)
                                break
                            require(reply['type'] in {'activity', 'progress'})
            offset = 0
            for index in range(0, len(pcm), 10240):
                chunk = pcm[index:index + 10240]
                ws.send(struct.pack('<Q', offset) + chunk)
                offset += len(chunk) // 2
                require(receive(ws, 'ack')['next_sample'] == offset)
            ws.send(json.dumps({'type': 'flush', 'through_sample': offset,
                                'request_id': 'manual-test'}))
            final = receive(ws, 'flushed')
            require(final['next_sample'] == final['finalized_through_sample'] == total)
            elapsed_ms = round((time.monotonic() - started_at) * 1000)
            complete = True
        finally:
            try:
                ws.send(json.dumps({'type': 'delete'}))
                require(receive(ws, 'deleted')['session_id'] == session_id)
            except Exception:
                if complete:
                    raise
    edges = defaultdict(int)
    for spans in intervals.values():
        for left, right in spans:
            edges[left] += 1
            edges[right] -= 1
    overlap_samples = 0
    active = 0
    previous = 0
    for sample, change in sorted(edges.items()):
        if active > 1:
            overlap_samples += sample - previous
        active += change
        previous = sample
    print(json.dumps({'activity_intervals': events, 'samples': total,
                      'speakers': dict(intervals), 'overlap_samples': overlap_samples,
                      'inference_ms': compute, 'input_buffer_ms': buffer_ms,
                      'first_activity_ms': first_activity_ms, 'elapsed_ms': elapsed_ms,
                      'session_deleted': True}))
except Exception as error:
    # Never emit request data, session IDs, credentials or server error payloads.
    sys.exit('Diarization stream failed: ' + failure)
"""
    started = time.monotonic()
    try:
        result = subprocess.run(
            docker.command
            + [
                "exec",
                "-T",
                preset["service"],
                "python",
                "-c",
                check,
                str(preset["internal_port"]),
            ],
            env=docker.environment,
            input=pcm,
            capture_output=True,
            check=False,
            timeout=max(120, len(pcm) / 32000 * 4 + 30),
        )
    except subprocess.TimeoutExpired:
        raise ValueError(
            "Diarization test timed out; session cleanup could not be confirmed"
        ) from None
    if result.returncode:
        for code in ("buffer_limit", "session_expired", "offset_mismatch", "session_limit"):
            if result.stderr.strip() == f"Diarization stream failed: {code}".encode():
                raise ValueError(
                    f"Diarization stream failed: {code}; private request and logs omitted"
                )
        raise ValueError("Diarization stream failed; private request and logs omitted")
    report = json.loads(result.stdout)
    speakers = report["speakers"]
    duration = report["samples"] / 16000
    compute = report["inference_ms"]
    print(
        f"Diarization: {duration:.2f}s audio; {len(speakers)} detected speaker IDs; "
        f"{report['activity_intervals']} activity intervals; "
        f"{report['overlap_samples'] / 16000:.2f}s detected overlap"
    )
    for speaker, spans in sorted(speakers.items()):
        timing = ", ".join(f"{left / 16000:.2f}–{right / 16000:.2f}s" for left, right in spans[:12])
        suffix = f" (+{len(spans) - 12} more intervals)" if len(spans) > 12 else ""
        print(f"  {speaker}: {timing}{suffix}")
    print(
        f"Burst stream + flush: {report['elapsed_ms']} ms; "
        f"Docker roundtrip: {(time.monotonic() - started) * 1000:.0f} ms; "
        f"input buffering: {report['input_buffer_ms']} ms"
    )
    if compute:
        print(
            f"Reported inference (includes model-lock wait): {sum(compute)} ms total, "
            f"{min(compute)}–{max(compute)} ms/chunk; "
            f"burst real-time factor: {report['elapsed_ms'] / (duration * 1000):.2f}"
        )
    print("Burst timing is not microphone-to-result latency. Test session deleted.")
    if not speakers:
        raise ValueError("No speaker activity detected; diarization quality not demonstrated")
    if reference and len(speakers) != 2:
        raise ValueError(f"Reference has 2 speakers; model detected {len(speakers)} speaker IDs")
    if reference and not report["overlap_samples"]:
        print("Reference contains overlapping speech, but the model detected no overlap.")
    print(
        "PASS diarization stream contract"
        + (" and two-speaker count" if reference else "")
        + "; review speaker separation and timing manually."
    )
    return report


def play_saved_wav(path: Path) -> None:
    print(f"Playing {path} locally (Ctrl+C skips playback)...")
    started = time.monotonic()
    try:
        play(path)
    except KeyboardInterrupt:
        print("Playback skipped; WAV remains saved.")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Could not play WAV: {exc}. Audio remains saved at {path}")
    finally:
        print(f"Playback time: {(time.monotonic() - started) * 1000:.0f} ms")


def synthesize_tts(docker: Docker, text: str) -> bytes:
    timing: dict[str, float] = {}
    speech = request(
        docker,
        "tts-german",
        "/v1/audio/speech",
        payload={
            "model": "tts-german",
            "input": text,
            "voice": "default",
            "response_format": "wav",
            "language": "de",
        },
        timing=timing,
    )
    validate_wav(speech)
    with wave.open(io.BytesIO(speech)) as audio:
        duration = audio.getnframes() / audio.getframerate()
        channels, sample_rate, bit_depth = (
            audio.getnchannels(),
            audio.getframerate(),
            audio.getsampwidth() * 8,
        )
    generation_ms = timing.get("generation_ms")
    if generation_ms is not None:
        print(f"tts-german: model generation {generation_ms:.0f} ms (reported by runtime)")
    else:
        print("tts-german: model-only generation time unavailable from this runtime")
    elapsed_ms = (
        generation_ms
        if generation_ms is not None
        else timing.get("service_http_ms", timing["docker_ms"])
    )
    channel_label = {1: "mono", 2: "stereo"}.get(channels, f"{channels} channels")
    print(
        f"tts-german: {len(text):,} input characters → {duration:.2f}s WAV, {len(speech):,} bytes "
        f"({len(speech) / (1024 * 1024):.2f} MiB), {sample_rate:,} Hz, "
        f"{channel_label}, {bit_depth}-bit; "
        f"real-time factor {elapsed_ms / (duration * 1000):.2f} "
        f"({'generation' if generation_ms is not None else 'service HTTP'})"
    )
    return speech


def _test_service(
    docker: Docker,
    alias: str,
    speech: bytes | None,
    running: set[str] | None = None,
    *,
    image: bytes | None = None,
    prompt: str | None = None,
) -> bytes | None:
    settings = Settings()
    preset = assigned_recipe(
        management_state(settings.storage_root), docker.settings.docker_context, alias
    )
    if preset is None:
        raise ValueError(f"{alias} has no saved assignment")
    describe_assignment(docker, alias, preset, running)
    request(docker, alias, preset["health_path"])
    if alias == "docling-standard":
        result = json.loads(
            request(
                docker,
                alias,
                "/v1/convert/source",
                payload={
                    "options": {
                        "from_formats": ["image"],
                        "to_formats": ["md"],
                        "pipeline": "standard",
                        "layout_preset": "default",
                        "table_structure_preset": "default",
                        "ocr_preset": "default",
                        "do_ocr": True,
                        "do_table_structure": True,
                        "include_images": False,
                    },
                    "sources": [
                        {
                            "kind": "file",
                            "filename": "sample.png",
                            "base64_string": base64.b64encode(sample_image()).decode(),
                        }
                    ],
                },
            )
        )
        markdown = result.get("document", {}).get("md_content")
        if (
            result.get("status") != "success"
            or not isinstance(markdown, str)
            or "TEST" not in markdown.upper()
        ):
            raise ValueError("Docling Serve did not successfully convert the synthetic OCR image")
        print("Docling Serve: synthetic image converted with the server-owned standard presets.")
    elif alias in {"llm-general", "vlm-general", "vlm-images", "vlm-documents"}:
        if alias == "vlm-images":
            if prompt is not None and preset["runtime"] != "llama.cpp-ocr-proxy":
                raise ValueError("Custom prompts are supported only for olmOCR")
            value = json.loads(
                request(
                    docker,
                    alias,
                    "/v1/chat/completions",
                    payload=image_ocr_payload(
                        alias, image if image is not None else sample_image(), prompt=prompt
                    ),
                )
            )
            choices = value.get("choices") if isinstance(value, dict) else None
            choice = choices[0] if isinstance(choices, list) and choices else None
            if isinstance(choice, dict) and choice.get("finish_reason") != "stop":
                message = choice.get("message")
                partial = message.get("content") if isinstance(message, dict) else None
                if isinstance(partial, str) and partial:
                    print(f"{alias} partial output (requested max_tokens=2048):\n{partial}")
            output = chat_completion_text(value)
            if image is None and output != "TEST 123":
                raise ValueError("Image OCR did not exactly transcribe the control text")
            if isinstance(value.get("model"), str):
                print(f"{alias}: response-reported model: {value['model']} (may be an alias)")
            if image is None:
                print(f"PASS {alias} — exact printed-text transcription; receiver owns formatting.")
            else:
                print(f"{alias} output:\n{output}")
                print(f"PASS {alias} — complete response; review the output quality manually.")
            return speech
        content: str | list[dict[str, Any]] = "Say hello briefly."
        if alias != "llm-general":
            encoded_image = base64.b64encode(sample_image()).decode()
            content = [
                {
                    "type": "image_url",
                    "image_url": {"url": f"data:image/png;base64,{encoded_image}"},
                },
                {
                    "type": "text",
                    "text": "Convert this page to docling."
                    if alias == "vlm-documents"
                    else "Describe this image.",
                },
            ]
        payload = {
            "model": alias,
            "messages": [{"role": "user", "content": content}],
            "temperature": 0,
            "max_tokens": 4096 if alias == "vlm-documents" else 256,
            "stream": False,
        }
        if alias == "vlm-documents":
            payload["skip_special_tokens"] = False
        value = json.loads(request(docker, alias, "/v1/chat/completions", payload=payload))
        if not value.get("choices", [{}])[0].get("message", {}).get("content"):
            raise ValueError("Chat response has no text")
        if isinstance(value.get("model"), str):
            print(f"{alias}: response-reported model: {value['model']} (may be an alias)")
    elif alias == "tts-german":
        speech = synthesize_tts(docker, SENTENCE)
        started = time.monotonic()
        with tempfile.NamedTemporaryFile(
            prefix="inference-speech-", suffix=".wav", delete=False
        ) as file:
            file.write(speech)
            output = Path(file.name)
        print(f"tts-german: audio saved to {output}")
        print(f"WAV save time: {(time.monotonic() - started) * 1000:.0f} ms")
        play_saved_wav(output)
    elif alias == "stt-general":
        if speech is None:
            raise ValueError("No speech sample is available")
        value = json.loads(request(docker, alias, "/v1/audio/transcriptions", audio=speech))
        if not isinstance(value.get("text"), str) or not value["text"].strip():
            raise ValueError("Transcription response has no text")
    elif alias == "diarization-general":
        if speech is None:
            raise ValueError("No speech sample is available")
        diarization_check(docker, preset, speech)
        return speech
    elif alias == "vad-general":
        if speech is None:
            raise ValueError("No speech sample is available")
        value = json.loads(request(docker, alias, "/v1/audio/speech/timestamps", audio=speech))
        if (
            not isinstance(value, list)
            or not value
            or not all(
                isinstance(item, dict) and "start" in item and "end" in item for item in value
            )
        ):
            raise ValueError("VAD response has no timestamp list")
    elif alias in {"ner-german", "ner-english", "ner-multilingual"}:
        if preset["runtime"] == "gliner-cpu":
            if json.loads(request(docker, alias, "/health"))["device"] != "cpu":
                raise ValueError("GLiNER is not running on the selected CPU")
        else:
            device = subprocess.run(
                docker.command
                + [
                    "exec",
                    "-T",
                    preset["service"],
                    "python3",
                    "-c",
                    "import torch; assert torch.cuda.is_available(), 'CUDA is unavailable'; "
                    "print(torch.cuda.get_device_name(0))",
                ],
                env=docker.environment,
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            print(f"NER CUDA device: {device.stdout.strip()}")
        instances = (
            ["Anna Beispiel wohnt in Berlin.", "E-Mail: anna@example.org"]
            if alias == "ner-german"
            else ["Jane Example lives in London.", "Email: jane@example.org"]
        )
        if alias == "ner-multilingual":
            instances = [
                "Contact Jane Example at jane@example.org.",
                "Kontakt: Anna Beispiel, anna@example.org.",
            ]
        if preset["runtime"] in {"gliner", "gliner-cpu"}:
            for text in instances:
                timing: dict[str, float] = {}
                value = json.loads(
                    request(
                        docker,
                        alias,
                        "/extract",
                        payload={"text": text},
                        timing=timing,
                    )
                )
                count = validate_gliner_entities(value, text, alias)
                print(
                    f"GLiNER returned {count} spans; service HTTP {timing['service_http_ms']:.0f} ms"
                )
            print(f"PASS {alias} — GLiNER span contract; review recognition quality manually.")
            return speech
        timing: dict[str, float] = {}
        value = json.loads(
            request(
                docker,
                alias,
                f"/v1/models/{alias}:predict",
                payload={"instances": instances},
                timing=timing,
            )
        )
        sequences = validate_ner_predictions(value, len(instances))
        print(
            f"NER returned {len(sequences)} instances; token counts: {[len(s) for s in sequences]}"
        )
        print(f"NER service HTTP time: {timing['service_http_ms']:.0f} ms")
    print(f"PASS {alias} — assigned model: {model_label(preset)}; review output quality manually.")
    return speech


def test_service(
    docker: Docker,
    alias: str,
    speech: bytes | None,
    running: set[str] | None = None,
    *,
    image: bytes | None = None,
    prompt: str | None = None,
) -> bytes | None:
    """Run a manual check and show the assigned service's logs on failure."""
    preset = assigned_recipe(
        management_state(Settings().storage_root), docker.settings.docker_context, alias
    )
    try:
        return _test_service(docker, alias, speech, running, image=image, prompt=prompt)
    except (OSError, ValueError, wave.Error, subprocess.SubprocessError):
        if preset is not None and alias != "diarization-general":
            show_failure_logs(docker, preset["service"])
        raise


def enabled_docker(alias: str) -> Docker:
    settings = Settings()
    root = management_state(settings.storage_root)
    docker = Docker(DeploymentSettings())
    deployment = load_deployment(root, docker.settings.docker_context)
    assignment = deployment.assignments.get(alias)
    if assignment is None or not assignment.enabled:
        raise ValueError(f"{alias} is not enabled")
    return docker


def test_individual(alias: str) -> None:
    docker = enabled_docker(alias)
    speech = None
    image = None
    prompt = None
    if alias == "diarization-general":
        choice = questionary.select(
            "Diarization WAV test",
            choices=[
                questionary.Choice("Bundled two-speaker sample (30 seconds)", value="sample"),
                questionary.Choice("Use your own local WAV", value="local"),
                questionary.Choice("Back", value="back"),
            ],
        ).ask()
        if choice in (None, "back"):
            return
        if choice == "sample":
            speech = diarization_sample()
        else:
            sample = questionary.path("Local WAV (16 kHz, mono, PCM16; at most 16 MiB):").ask()
            if sample is None:
                return
            if not sample:
                raise ValueError("A local WAV is required")
            try:
                speech = read_sample(sample)
            except OSError:
                raise ValueError("Could not read the selected local WAV") from None
        diarization_pcm(speech)
    elif alias in {"stt-general", "vad-general"}:
        sample = questionary.path("Local WAV to test:").ask()
        if sample is None:
            return
        if not sample:
            raise ValueError(f"A local WAV is required to test {alias} individually")
        speech = read_sample(sample)
    elif alias == "vlm-images":
        choice = questionary.select(
            "Image OCR test",
            choices=[
                questionary.Choice("Standard TEST 123 image", value="standard"),
                questionary.Choice("Transcribe a local PNG or JPEG", value="local"),
            ],
        ).ask()
        if choice is None:
            return
        if choice == "local":
            path = questionary.path("Local PNG or JPEG to test:").ask()
            if path is None:
                return
            if not path:
                raise ValueError("A local PNG or JPEG is required")
            image = read_image(path)
            settings = Settings()
            preset = assigned_recipe(
                management_state(settings.storage_root), docker.settings.docker_context, alias
            )
            if preset is not None and preset["runtime"] == "llama.cpp-ocr-proxy":
                source = questionary.select(
                    "olmOCR prompt for this image",
                    choices=[
                        questionary.Choice("Built-in default", value="default"),
                        questionary.Choice("Enter custom text", value="text"),
                        questionary.Choice("Load UTF-8 text file", value="file"),
                    ],
                ).ask()
                if source is None:
                    return
                if source == "text":
                    answer = questionary.text("Prompt for this image:").ask()
                    if answer is None:
                        return
                    prompt = validate_ocr_prompt(answer)
                elif source == "file":
                    prompt_path = questionary.path("Local UTF-8 prompt file:").ask()
                    if prompt_path is None:
                        return
                    if not prompt_path:
                        raise ValueError("A local prompt file is required")
                    prompt = read_ocr_prompt(prompt_path)
    print("The request executes inside the remote service container against its loopback port.")
    test_service(docker, alias, speech, image=image, prompt=prompt)


def tts_menu() -> None:
    while True:
        action = questionary.select(
            "TTS tests",
            choices=[
                questionary.Choice("Run standard endpoint test", value="standard"),
                questionary.Choice("Generate WAV from custom text", value="custom"),
                questionary.Choice("Kokoro PCM streaming / cancellation checks", value="stream"),
                questionary.Choice("Back", value="back"),
            ],
        ).ask()
        if action in (None, "back"):
            return
        if action == "standard":
            test_individual("tts-german")
            continue
        if action == "stream":
            streaming_menu("tts-german")
            continue
        text = questionary.text("Text to synthesize:").ask()
        if text is None:
            return
        text = text.strip()
        if not text:
            print("Enter non-empty text.")
            continue

        docker = enabled_docker("tts-german")
        settings = Settings()
        preset = assigned_recipe(
            management_state(settings.storage_root),
            docker.settings.docker_context,
            "tts-german",
        )
        if preset is None:
            raise ValueError("tts-german has no saved assignment")
        try:
            describe_assignment(docker, "tts-german", preset)
            request(docker, "tts-german", preset["health_path"])
            speech = synthesize_tts(docker, text)
        except (OSError, ValueError, wave.Error, subprocess.SubprocessError):
            show_failure_logs(docker, preset["service"])
            raise
        output_directory = Path("runtime")
        output_directory.mkdir(exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        output = output_directory / f"tts-custom-{timestamp}.wav"
        started = time.monotonic()
        output.write_bytes(speech)
        print(f"tts-german: audio saved to {output.resolve()}")
        print(f"WAV save time: {(time.monotonic() - started) * 1000:.0f} ms")
        play_saved_wav(output.resolve())


def streaming_menu(alias: str = "llm-general") -> None:
    """Explicit live checks, separate from test-all and the WAV path."""
    action = questionary.select(
        f"{alias} streaming check (sends a live inference request)",
        choices=[
            questionary.Choice("Read complete stream", value="complete"),
            questionary.Choice("Cancel after first output", value="cancel"),
            questionary.Choice("Back", value="back"),
        ],
    ).ask()
    if action in (None, "back"):
        return
    docker = enabled_docker(alias)
    preset = assigned_recipe(
        management_state(Settings().storage_root), docker.settings.docker_context, alias
    )
    if preset is None:
        raise ValueError(f"{alias} has no saved assignment")
    if alias == "tts-german" and not preset["runtime"].startswith("kokoro-onnx"):
        raise ValueError("PCM streaming is supported only by the Kokoro adapter, not Chatterbox")
    describe_assignment(docker, alias, preset)
    if not questionary.confirm("Send this streaming request now?", default=False).ask():
        return
    if alias == "tts-german":
        path = "/v1/audio/speech"
        payload = {"model": alias, "input": SENTENCE, "response_format": "pcm"}
    else:
        path = "/v1/chat/completions"
        payload = {
            "model": alias,
            "messages": [{"role": "user", "content": "Say hello briefly."}],
            "stream": True,
            "max_tokens": 256,
            "temperature": 0,
        }
    started = time.monotonic()
    first = True
    audio = bytearray()
    with closing(request_stream(docker, alias, path, payload)) as chunks:
        output = chunks if alias == "tts-german" else chat_tokens(chunks)
        for part in output:
            if first:
                print(
                    f"First {'audio bytes' if alias == 'tts-german' else 'text delta'}: "
                    f"{(time.monotonic() - started) * 1000:.0f} ms (Docker included)"
                )
                first = False
            if alias == "tts-german":
                assert isinstance(part, bytes)
                audio.extend(part)
            else:
                print(part, end="", flush=True)
            if action == "cancel":
                print("\nClosing stream after first output.")
                break
    if first:
        raise ValueError("Streaming response has no output")
    if action == "cancel":
        print(
            "Cancellation sent; current ONNX work may finish. Review server logs when approved; "
            "client disconnect alone does not prove server-side cancellation."
        )
    elif alias == "tts-german":
        if len(audio) % 2 or audio.startswith(b"RIFF"):
            raise ValueError("Expected headerless 16-bit PCM")
        print(
            f"Received {len(audio)} PCM bytes; expected contract: mono, 24 kHz, s16le. "
            "Raw bytes cannot prove sample rate or channel count."
        )
    else:
        print("\nComplete SSE text stream received.")


def manual_menu() -> None:
    choices = [
        questionary.Choice("Test all enabled endpoints", value="all"),
        questionary.Choice("LLM SSE streaming / cancellation checks", value="llm-stream"),
        questionary.Separator(" "),
        questionary.Separator("── Individual Endpoints ──"),
        *[
            questionary.Choice("TTS tests", value="tts")
            if alias == "tts-german"
            else questionary.Choice(alias, value=alias)
            for alias in ORDER
        ],
        questionary.Separator(" "),
        questionary.Choice("Back", value="back"),
    ]
    while True:
        action = questionary.select("Manual tests", choices=choices).ask()
        if action in (None, "back"):
            return
        if action == "all":
            menu()
        elif action == "tts":
            tts_menu()
        elif action == "llm-stream":
            streaming_menu()
        else:
            test_individual(action)


def menu() -> None:
    settings = Settings()
    root = management_state(settings.storage_root)
    docker = Docker(DeploymentSettings())
    deployment = load_deployment(root, docker.settings.docker_context)
    enabled_set = {
        alias for alias, assignment in deployment.assignments.items() if assignment.enabled
    }
    enabled = [alias for alias in ORDER if alias in enabled_set]
    if not enabled:
        print("No enabled services.")
        return
    sample = questionary.path("Optional local WAV for STT/VAD (blank: use the TTS result):").ask()
    if sample is None:
        return
    speech = read_sample(sample) if sample else None
    if not questionary.confirm(
        f"Test {len(enabled)} enabled services on {docker.settings.docker_context}?", default=False
    ).ask():
        return
    print("Requests execute inside each remote service container against its loopback port.")
    running = docker.running_services()
    results = []
    for alias in enabled:
        preset = assigned_recipe(root, docker.settings.docker_context, alias)
        if preset is None:
            raise ValueError(f"{alias} has no saved assignment")
        identity = f"{alias} — assigned model: {model_label(preset)}"
        try:
            if alias == "diarization-general":
                test_service(docker, alias, diarization_sample(), running)
            else:
                speech = test_service(docker, alias, speech, running)
            results.append(f"PASS {identity}")
        except (OSError, ValueError, wave.Error, subprocess.SubprocessError) as exc:
            results.append(f"FAIL {identity}: {exc}")
            print(results[-1])
    print("\nSummary\n" + "\n".join(results))
    if any(result.startswith("FAIL ") for result in results):
        raise ValueError("One or more endpoint checks failed")
