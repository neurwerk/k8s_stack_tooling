"""Run bounded HTTP and streaming probes inside the selected service."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import time
from typing import Any

from inference_runtime_manager.configuration import management_state
from inference_runtime_manager.downloader.config import Settings
from inference_runtime_manager.installer.assignments import assigned_recipe
from inference_runtime_manager.installer.docker import Docker
from inference_runtime_manager.installer.probe_data import (
    DIARIZATION_SAMPLE_SHA256,
    LIMIT,
    diarization_pcm,
)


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
