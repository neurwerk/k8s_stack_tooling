"""Start a bounded processor session or stop it and retrieve its sealed archive."""

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path

import yaml
from k8s_stack_tooling.api.jobs import job_api_client
from k8s_stack_tooling.request_capture.archive import decode_object
from k8s_stack_tooling.request_capture.scope import Scope, Selection

from request_capture.collector import approved_command, start_collector, stop_collector
from request_capture.diagnostics import MAX_DIAGNOSTIC_MINUTES, diagnostics
from request_capture.replay import replay

_NAMESPACE = "monitor-agentgateway-extproc"
_CONFIG = "request-capture-session"
_DEPLOYMENT = "deploy/monitor-agentgateway-extproc-deployment"
_DISABLED = {"values.yaml": '{"ingressDebug":{"requestCapture":{"enabled":false}}}'}


def _capture_config(command: list[str]) -> dict:
    return json.loads(subprocess.check_output([*command, "get", "cm", _CONFIG, "-o", "json"]))


def _replicas(command: list[str], session: str) -> list[str]:
    result = subprocess.check_output(
        [
            *command,
            "get",
            "pods",
            "-l",
            "app.kubernetes.io/name=monitor-agentgateway-extproc",
            "-ojson",
        ]
    )
    pods = [p for p in json.loads(result)["items"] if not p["metadata"].get("deletionTimestamp")]
    if len(pods) != 2 or any(
        p["metadata"].get("labels", {}).get("capture-producer") != session
        or not any(
            c["type"] == "Ready" and c["status"] == "True"
            for c in p.get("status", {}).get("conditions", [])
        )
        for p in pods
    ):
        return []
    return sorted(p["metadata"]["uid"] for p in pods)


def _arm(command: list[str], scope: Scope, data: bytes) -> None:
    deadline = min(time.monotonic() + 180, time.monotonic() + scope.expires - time.time())
    remote = [
        *command,
        "exec",
        "-i",
        f"job/request-capture-{scope.session}",
        "-c",
        "receiver",
        "--",
    ]
    approved = []
    while time.monotonic() < deadline:
        pods = _replicas(command, scope.session)
        if approved and pods != approved:
            raise SystemExit("Capture replicas changed during startup.")
        if pods and not approved:
            fingerprint = hashlib.sha256(data).hexdigest()
            check = subprocess.run(
                [
                    *remote,
                    "sh",
                    "-ec",
                    "test ! -e /capture/stop; cat > /capture/pending; "
                    "mv /capture/pending /capture/arm",
                ],
                input="\n".join([fingerprint, *pods]).encode(),
                capture_output=True,
                timeout=10,
            )
            if check.returncode == 0:
                approved = pods
        if (
            approved
            and subprocess.run(
                [
                    *remote,
                    "sh",
                    "-ec",
                    "test -e /capture/ready; test ! -e /capture/stop; "
                    "test ! -e /capture/session.sealed",
                ],
                input=b"",
                capture_output=True,
                timeout=10,
            ).returncode
            == 0
        ):
            if time.time() >= scope.expires or _replicas(command, scope.session) != approved:
                raise SystemExit("Capture expired or its replicas changed during startup.")
            return
        time.sleep(2)
    raise SystemExit("Both processors did not verify the capture scope before timeout.")


def _start(
    command: list[str], minutes: int, client: IPv4Address | None, path: Path, exchange: bool
) -> None:
    try:
        selection = Selection.model_validate(decode_object(path.read_bytes()))
    except (OSError, ValueError, RecursionError):
        raise SystemExit("Expected a scope file with principal_id and binding.") from None
    deployment = json.loads(subprocess.check_output([*command, "get", _DEPLOYMENT, "-ojson"]))
    if (
        deployment["metadata"].get("annotations", {}).get("neurwerk.com/request-capture-protocol")
        != "2"
        or deployment["spec"].get("replicas") != 2
    ):
        raise SystemExit("Install scoped capture on both processors before starting.")
    release = json.loads(
        subprocess.check_output([*command, "get", "helmrelease", "agentgateway-extproc", "-ojson"])
    )
    if not any(item["name"] == _CONFIG for item in release["spec"].get("valuesFrom", [])):
        raise SystemExit("Install the capture session platform release before starting.")
    expires = (datetime.now(UTC) + timedelta(minutes=minutes)).replace(microsecond=0)
    epoch = int(expires.timestamp())
    scope = Scope(
        **selection.model_dump(),
        expires=epoch,
        exchange=exchange,
        connect=client is not None,
        session=secrets.token_hex(16),
        nonce=secrets.token_hex(32),
    )
    settings = {
        "enabled": True,
        "expiresAt": expires.isoformat().replace("+00:00", "Z"),
        "sessionId": scope.session,
    }
    labels = {
        "reconcile.fluxcd.io/watch": "Enabled",
        "capture-session": str(epoch),
        "capture-id": scope.session,
    }
    if client:
        shared = json.loads(
            subprocess.check_output([*command, "get", "cm", "client-values", "-ojson"])
        )
        prepared = yaml.safe_load(shared["data"]["values.yaml"])
        uid = prepared.get("ingressDebug", {}).get("requestCapture", {}).get("connectClusterUID")
        if not uid:
            raise SystemExit("CONNECT discovery is not prepared for this cluster.")
        approved_command(command[2], uid)
        labels["capture-connect-cluster"] = uid
        settings["connectDiscovery"] = True
    # Verify metadata-only access before reserving a session we could not clean up.
    _check_temporary_keys(command[2], scope.session)
    config = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": _CONFIG,
            "labels": labels,
        },
        "data": {"values.yaml": json.dumps({"ingressDebug": {"requestCapture": settings}})},
    }
    created = None
    installed = False
    collecting = False
    try:
        created = json.loads(
            subprocess.check_output(
                [*command, "create", "-f", "-", "-ojson"], input=json.dumps(config).encode()
            )
        )
        print(f"Session {scope.session}; automatic stop: {settings['expiresAt']}", flush=True)
        data = scope.model_dump_json()
        owner = {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "name": _CONFIG,
            "uid": created["metadata"]["uid"],
        }
        secret = {
            "apiVersion": "v1",
            "kind": "Secret",
            "immutable": True,
            "metadata": {
                "name": f"request-capture-{scope.session}",
                "ownerReferences": [owner],
            },
            "stringData": {"scope.json": data},
        }
        result = subprocess.run(
            [*command, "create", "-f", "-"],
            input=json.dumps(secret).encode(),
            capture_output=True,
            timeout=15,
        )
        if result.returncode:
            raise SystemExit("Could not provision the private session scope.")
        installed = True
        _arm(command, scope, data.encode())
        if client:
            collecting = True
            start_collector(
                context=command[2],
                approved_cluster_uid=labels["capture-connect-cluster"],
                client=str(client),
                expires=epoch,
                session=scope.session,
            )
    except BaseException:
        if created is None:
            # The API may have accepted the create before kubectl was interrupted.
            raw = subprocess.check_output(
                [*command, "get", "cm", _CONFIG, "--ignore-not-found", "-ojson"]
            )
            created = json.loads(raw or b"{}")
            if created.get("metadata", {}).get("labels", {}).get("capture-id") != scope.session:
                raise
        if installed:
            _close_discard_gate(command, scope.session)
        if collecting:
            stop_collector(
                context=command[2],
                approved_cluster_uid=labels["capture-connect-cluster"],
                identifier=scope.session,
            )
        _remove_session(command, created)
        raise
    print("Both processor replicas verified for the requested scope.")


def _close_discard_gate(command: list[str], identifier: str) -> None:
    job = f"job/request-capture-{identifier}"
    result = subprocess.check_output([*command, "get", job, "--ignore-not-found", "-o", "json"])
    if not result.strip():
        return
    details = json.loads(result)
    conditions = details.get("status", {}).get("conditions", [])
    if any(c["type"] in ("Complete", "Failed") and c["status"] == "True" for c in conditions):
        return
    if len(identifier) == 32:
        # A v2 receiver needs an explicit exec to arm. A pod still waiting for its
        # first mount cannot have been armed, and cannot execute the stop command.
        pods = json.loads(
            subprocess.check_output(
                [*command, "get", "pods", "-l", f"capture-id={identifier}", "-ojson"]
            )
        )["items"]
        if not pods and not details.get("status", {}).get("active"):
            return
        if len(pods) == 1:
            pod = pods[0]
            status = pod.get("status", {})
            if (
                status.get("phase") == "Pending"
                and any(
                    owner["uid"] == details["metadata"]["uid"]
                    for owner in pod["metadata"].get("ownerReferences", [])
                )
                and all(
                    "waiting" in c["state"] and not c.get("lastState") and not c["restartCount"]
                    for c in status.get("containerStatuses", [])
                )
            ):
                return
    subprocess.run(
        [*command, "exec", job, "-c", "receiver", "--", "touch", "/capture/stop"],
        check=True,
    )


def _stop(
    command: list[str], output: Path | None, discard: bool, session_id: str | None = None
) -> None:
    config = _capture_config(command)
    epoch = config["metadata"]["labels"]["capture-session"]
    if not epoch.isdecimal():
        raise SystemExit("Invalid capture session identifier")
    uid = config["metadata"]["labels"].get("capture-connect-cluster")
    identifier = config["metadata"]["labels"].get("capture-id", epoch)
    if "capture-id" in config["metadata"]["labels"] and not re.fullmatch(
        "[0-9a-f]{32}", identifier
    ):
        raise SystemExit("Invalid capture session identifier")
    if session_id != config["metadata"]["labels"].get("capture-id"):
        raise SystemExit("Specify --session-id with the identifier printed at capture start.")
    if session_id and config.get("data") == _DISABLED:
        if not discard:
            raise SystemExit("Capture already disabled. Use --discard to finish cleanup.")
        _remove_session(command, config)
        print("Session cleanup verified.")
        return
    if discard:
        _close_discard_gate(command, identifier)
        if uid:
            stop_collector(context=command[2], approved_cluster_uid=uid, identifier=identifier)
        _remove_session(command, config)
        print("Session removed without retrieving an archive.")
        return
    if output is None:
        raise SystemExit("Select an output file before stopping capture.")
    remote = [*command, "exec", f"job/request-capture-{identifier}", "-c", "receiver", "--"]
    # Retrying after a transfer failure must leave the sealed copy available.
    subprocess.run(
        [
            *remote,
            "sh",
            "-ec",
            "touch /capture/stop; i=0; until test -s /capture/session.sealed; do "
            'i=$((i+1)); test "$i" -lt 30; sleep 1; done',
        ],
        check=True,
    )
    if uid:
        stop_collector(context=command[2], approved_cluster_uid=uid, identifier=identifier)
    expected = subprocess.check_output([*remote, "sha256sum", "/capture/session.sealed"]).split()[0]
    with tempfile.NamedTemporaryFile(dir=output.parent, delete_on_close=False) as temp:
        subprocess.run([*remote, "cat", "/capture/session.sealed"], stdout=temp, check=True)
        temp.flush()
        os.fsync(temp.fileno())
        temp.close()
        with Path(temp.name).open("rb") as downloaded:
            if hashlib.file_digest(downloaded, "sha256").hexdigest().encode() != expected:
                raise SystemExit("Incomplete archive; session retained for retry")
        try:
            os.link(temp.name, output)
        except FileExistsError:
            with output.open("rb") as existing:
                if hashlib.file_digest(existing, "sha256").hexdigest().encode() != expected:
                    raise SystemExit("Output exists with different contents; choose a new path")
    _remove_session(command, config)
    print(f"Capture stopped. Verified encrypted archive: {output}")


def _delete(command: list[str], resource: str, uid: str) -> None:
    # Never delete a replacement if another operator stopped this session first.
    subprocess.run(
        [
            *command,
            "delete",
            "--raw",
            f"/api/v1/namespaces/{_NAMESPACE}/{resource}",
            "-f",
            "-",
        ],
        input=json.dumps(
            {
                "apiVersion": "v1",
                "kind": "DeleteOptions",
                "preconditions": {"uid": uid},
            }
        ).encode(),
        stdout=subprocess.DEVNULL,
        check=True,
    )


def _wait_removed(command: list[str], *resources: str) -> None:
    subprocess.run(
        [*command, "wait", "--for=delete", *resources, "--timeout=420s"],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def _reconcile(command: list[str]) -> None:
    # Empty selectors cannot rule out a delayed reconcile of the original activation.
    release = "helmrelease/agentgateway-extproc"
    token = str(time.time_ns())
    subprocess.run(
        [*command, "annotate", release, f"reconcile.fluxcd.io/requestedAt={token}", "--overwrite"],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    wait = [*command, "wait", release, "--timeout=420s"]
    subprocess.run(
        [*wait, f"--for=jsonpath={{.status.lastHandledReconcileAt}}={token}"],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    # Check the acknowledgement and deployed revision on the same Ready snapshot.
    current = json.loads(subprocess.check_output([*wait, "--for=condition=Ready", "-ojson"]))
    generation = current["metadata"]["generation"]
    status = current["status"]
    history = status.get("history", [])
    if (
        status.get("lastHandledReconcileAt") != token
        or status.get("observedGeneration") != generation
        or not any(
            c["type"] == "Ready"
            and c["status"] == "True"
            and c.get("observedGeneration") == generation
            for c in status.get("conditions", [])
        )
        or not history
        or history[0]["status"] != "deployed"
        or history[0]["configDigest"] != status.get("lastAttemptedConfigDigest")
    ):
        raise SystemExit("Could not verify capture reconciliation. Retry cleanup.")


def _disable(command: list[str], config: dict, session: str) -> None:
    # Keep the name occupied until disposal is verified. A failed stop is retryable
    # without reopening the receiver or allowing a replacement to reuse the Issuers.
    if config["data"] != _DISABLED:
        patch = [
            {"op": "test", "path": "/metadata/uid", "value": config["metadata"]["uid"]},
            {"op": "test", "path": "/metadata/labels/capture-id", "value": session},
            {"op": "test", "path": "/data", "value": config["data"]},
            {"op": "replace", "path": "/data", "value": _DISABLED},
            {"op": "add", "path": "/immutable", "value": True},
        ]
        subprocess.run(
            [*command, "patch", "cm", _CONFIG, "--type=json", "-p", json.dumps(patch)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
    _reconcile(command)
    current = _capture_config(command)
    if (
        current["metadata"]["uid"] != config["metadata"]["uid"]
        or current["metadata"]["labels"].get("capture-id") != session
        or not current.get("immutable")
        or current.get("data") != _DISABLED
    ):
        raise SystemExit("Could not verify the disabled capture session.")


def _remove_secret(command: list[str], name: str, owner_path: str, owner: str) -> None:
    metadata = subprocess.check_output(
        [
            *command,
            "get",
            f"secret/{name}",
            "--ignore-not-found",
            "-o",
            "jsonpath={.metadata." + owner_path + '}{" "}{.metadata.uid}',
        ],
        stderr=subprocess.PIPE,
        text=True,
    ).split()
    if not metadata:
        return
    if len(metadata) != 2 or metadata[0] != owner:
        raise SystemExit("Cannot verify capture Secret ownership.")
    _delete(command, f"secrets/{name}", metadata[1])
    _wait_removed(command, f"secret/{name}")


def _check_temporary_keys(context: str, session: str) -> None:
    # cert-manager labels its next keys separately, without the Certificate's labels.
    # Observe only: garbage collection owns these Secrets, even after a failed issuance.
    try:
        with job_api_client(context=context) as api:
            result = api.call_api(
                f"/api/v1/namespaces/{_NAMESPACE}/secrets",
                "GET",
                query_params=[("labelSelector", "cert-manager.io/next-private-key=true")],
                header_params={
                    "Accept": "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
                },
                response_types_map={200: "object"},
                auth_settings=["BearerToken"],
                _return_http_data_only=True,
                _request_timeout=(5, 30),
            )
    except Exception:
        raise SystemExit("Could not verify temporary certificate key metadata.") from None
    names = tuple(
        f"request-capture-{role}-{session}" for role in ("ca", "processor", "receiver", "connect")
    )
    try:
        version = result["metadata"]["resourceVersion"]
        items = result["items"]
        if (
            result["apiVersion"] != "meta.k8s.io/v1"
            or result["kind"] != "PartialObjectMetadataList"
            or not isinstance(version, str)
            or not version
            or result["metadata"].get("continue")
            or (items is not None and not isinstance(items, list))
        ):
            raise ValueError
        # An empty Kubernetes metadata list can have null items. Generated names can
        # lose the separator after the session ID when the API server limits the prefix.
        for item in items or []:
            meta = item["metadata"]
            owners = meta.get("ownerReferences", [])
            labels = meta.get("labels", {})
            if not isinstance(owners, list) or not isinstance(labels, dict):
                raise ValueError
            name = meta["name"]
            parents = [owner["name"] for owner in owners]
            if not all(isinstance(n, str) and n for n in (name, *parents)):
                raise ValueError
            if (
                name.startswith(names)
                or any(parent in names for parent in parents)
                or labels.get("capture-id") == session
            ):
                raise SystemExit("Temporary capture keys still exist. Retry cleanup.")
    except (AttributeError, KeyError, TypeError, ValueError):
        raise SystemExit("Incomplete temporary certificate key metadata.") from None


def _remove_session(command: list[str], config: dict) -> None:
    labels = config["metadata"]["labels"]
    if not (session := labels.get("capture-id")):
        _delete(command, f"configmaps/{_CONFIG}", config["metadata"]["uid"])
        return
    _disable(command, config, session)
    selector = f"capture-id={session}"
    _wait_removed(command, "pod", "-l", f"capture-producer={session}")
    _wait_removed(command, "pod,job.batch,certificates.cert-manager.io", "-l", selector)
    _wait_removed(command, "certificaterequests.cert-manager.io", "-l", selector)
    _wait_removed(
        command,
        "issuer.cert-manager.io/request-capture-bootstrap",
        "issuer.cert-manager.io/request-capture",
    )
    _check_temporary_keys(command[2], session)
    names = ["ca", "processor-tls", "receiver-tls"]
    if "capture-connect-cluster" in labels:
        names.append("connect-tls")
        # The stable Traefik mount belongs to External Secrets. Only observe its disposal.
        system = [*command[:3], "-n", "kube-system"]
        _wait_removed(
            system,
            "externalsecrets.external-secrets.io/request-capture-connect-tls",
            "secret/request-capture-connect-tls",
        )
    # cert-manager can retain its outputs after the Certificate disappears.
    for role in names:
        _remove_secret(command, f"request-capture-{role}-{session}", "labels.capture-id", session)
    uid = config["metadata"]["uid"]
    _remove_secret(command, f"request-capture-{session}", "ownerReferences[*].uid", uid)
    _delete(command, f"configmaps/{_CONFIG}", uid)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    diagnose = actions.add_parser(
        "diagnostics", help="Read categorical gateway counters without capturing request bodies"
    )
    diagnose.add_argument("--context", required=True)
    mode = diagnose.add_mutually_exclusive_group()
    mode.add_argument(
        "--minutes",
        type=int,
        choices=range(1, MAX_DIAGNOSTIC_MINUTES + 1),
        metavar=f"1..{MAX_DIAGNOSTIC_MINUTES}",
        help="Enable or refresh counters on inspected Copilot listeners",
    )
    mode.add_argument("--stop", action="store_true", help="Remove the diagnostics policy")
    fixture = actions.add_parser(
        "replay",
        help="Convert one decrypted processor input from stdin to a synthetic local fixture",
    )
    fixture.add_argument("--record", type=int, default=1, help="1-based processor input number")
    start = actions.add_parser("start")
    start.add_argument("--context", required=True)
    start.add_argument(
        "--scope",
        type=Path,
        required=True,
        help="Private JSON file containing the approved principal_id and binding",
    )
    start.add_argument(
        "--exchange",
        action="store_true",
        help="Include redacted synthetic requests and replies for this investigation",
    )
    start.add_argument(
        "--client-ip", type=IPv4Address, help="Also discover CONNECT for this source IPv4."
    )
    start.add_argument("--minutes", type=int, required=True, choices=range(1, 61), metavar="1..60")
    stop = actions.add_parser("stop", aliases=["end"])
    stop.add_argument("--context", required=True)
    stop.add_argument(
        "--session-id", help="Required for scoped sessions; printed by capture start."
    )
    result = stop.add_mutually_exclusive_group(required=True)
    result.add_argument("--output", type=Path)
    result.add_argument(
        "--discard",
        action="store_true",
        help="Abandon this session even if startup or retrieval failed; no archive is saved.",
    )
    args = parser.parse_args()
    if args.action == "diagnostics":
        return diagnostics(args.context, args.minutes, args.stop)
    if args.action == "replay":
        print(replay(sys.stdin.buffer, args.record))
        return
    command = ["kubectl", "--context", args.context, "-n", _NAMESPACE]
    if args.action == "start":
        _start(command, args.minutes, args.client_ip, args.scope, args.exchange)
    else:
        _stop(command, args.output, args.discard, args.session_id)
