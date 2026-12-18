"""Validate endpoint samples and the shapes of model responses."""

from __future__ import annotations

import base64
import hashlib
import io
import math
import wave
import zlib
from importlib.resources import files
from pathlib import Path
from struct import pack
from typing import Any

LIMIT = 16 * 1024 * 1024
MAX_OCR_PROMPT_CHARS = 4096


DIARIZATION_SAMPLE_SHA256 = "c319b4abca767b124e41432d364fd7df006cb26bb79d09326c487d606a134e6e"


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
