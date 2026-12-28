"""Short-lived processor scope. Only its random session name enters chart values."""

import hashlib
import re
import secrets
import time
from email.message import Message
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from k8s_stack_tooling.request_capture.archive import decode_object


class Selection(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)
    principal_id: str = Field(pattern=r"^[^\s\p{C}]+$", max_length=256, repr=False)
    binding: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")


class Scope(Selection):
    session: str = Field(pattern=r"^[0-9a-f]{32}$")
    nonce: str = Field(pattern=r"^[0-9a-f]{64}$", repr=False)
    expires: int
    exchange: bool
    connect: bool


class Producers:
    """Only both ready Pod UIDs with the exact same scope can open the gate."""

    def __init__(self, path: Path, session: str, expires: float, directory: Path):
        data = path.read_bytes()
        scope = Scope.model_validate(decode_object(data))
        if (
            scope.session != session
            or scope.expires != expires
            or not 0 < expires - time.time() <= 3600
        ):
            raise ValueError("Invalid capture session")
        self.scope = scope
        self.fingerprint = hashlib.sha256(data).hexdigest()
        self.directory = directory
        self.ready = directory / "ready"
        self.pods: list[str] = []
        self.seen: dict[str, float] = {}
        self.confirmed: set[str] = set()
        self.lease = ""
        self.interruptions = 0
        self.reported: dict[str, int] = {}
        self.replicas_changed = False
        self.issued: dict[str, int] = {}
        self.received: dict[str, set[int]] = {}

    def _load_gate(self) -> None:
        marker = self.directory / "arm"
        if not marker.exists() or self.pods:
            return
        lines = marker.read_text().splitlines()
        pods = lines[1:]
        if (
            lines[:1] == [self.fingerprint]
            and len(pods) == len(set(pods)) == 2
            and all(re.fullmatch("[0-9a-f-]{36}", pod) for pod in pods)
        ):
            self.pods = pods

    def live(self) -> bool:
        arm = self.directory / "arm"
        collecting = time.time() < self.scope.expires and not (self.directory / "stop").exists()
        active = (
            collecting
            and not self.replicas_changed
            and len(self.seen) == 2
            and time.monotonic() - min(self.seen.values()) < 4
            and arm.is_file()
            and arm.read_text().splitlines() == [self.fingerprint, *self.pods]
        )
        if not active and self.lease:
            if collecting:
                self.interruptions += 1
            self.lease = ""
            self.seen.clear()
            self.confirmed.clear()
            self.ready.unlink(missing_ok=True)
        return active

    def check(self, headers: Message, *, heartbeat: bool) -> int:
        if headers.get_all("X-Capture-Session") != [self.fingerprint]:
            return 403
        self._load_gate()
        if not self.pods:
            return 202 if heartbeat else 403
        names = headers.get_all("X-Capture-Producer", [])
        if len(names) != 1:
            return 403
        if names[0] not in self.pods:
            # A third processor with this exact scope invalidates the approved pair.
            if heartbeat and re.fullmatch("[0-9a-f-]{36}", names[0]):
                self.replicas_changed = True
                self.live()
            return 403
        pod = names[0]
        active = self.live()
        if heartbeat:
            counters = []
            for name in ("X-Capture-Sequence", "X-Capture-Interruptions"):
                values = headers.get_all(name, [])
                if len(values) != 1 or not re.fullmatch("[0-9]{1,9}", values[0]):
                    return 400
                counters.append(int(values[0]))
            sequence, reported = counters
            previous = self.reported.get(pod, 0)
            if sequence < self.issued.get(pod, 0) or reported < previous:
                return 403
            # A local outage can end before the receiver times out. If the shared
            # lease already ended, live() counted the interruption for both replicas.
            if pod in self.confirmed:
                self.interruptions += reported - previous
            self.reported[pod] = reported
            self.issued[pod] = sequence
            self.seen[pod] = time.monotonic()
            active = self.live()
            if active:
                if not self.lease:
                    self.lease = secrets.token_hex(16)
                self.confirmed.add(pod)
                if len(self.confirmed) == 2:
                    self.ready.touch()
        elif not self.lease or headers.get_all("X-Capture-Lease") != [self.lease]:
            return 403
        return 204 if active else 409

    def record(self, pod: str, record: dict) -> bool:
        sequence = record.get("sequence")
        if (
            pod not in self.pods
            or not self.live()
            or record.get("stage") != "processor-input"
            or record.get("binding") != self.scope.binding
            or type(record.get("producer")) is not int
            or record.get("producer") != self.pods.index(pod)
            or type(sequence) is not int
            or not 1 <= sequence <= 100_000
            or sequence in self.received.get(pod, ())
            or record.get("body_state") not in ("masked", "gap", "size-limit", "incomplete")
            or record.get("transport") not in ("http", "sse", "websocket")
            or record.get("outcome")
            not in (
                ("processed", "withheld-or-interrupted") if self.scope.exchange else ("input-only",)
            )
            or set(record)
            - {
                "stage",
                "binding",
                "producer",
                "sequence",
                "body",
                "body_state",
                "events",
                "outcome",
                "received_at",
                "transport",
            }
        ):
            return False
        if record["body_state"] == "masked":
            if not isinstance(record.get("body"), dict):
                return False
            if self.scope.exchange:
                if not isinstance(record.get("events"), list) or len(record["events"]) > 4096:
                    return False
            elif "events" in record:
                return False
        elif "body" in record or "events" in record:
            return False
        self.issued[pod] = max(sequence, self.issued.get(pod, 0))
        self.received.setdefault(pod, set()).add(sequence)
        return True

    def losses(self) -> list[int]:
        return [self.issued.get(p, 0) - len(self.received.get(p, ())) for p in self.pods]
