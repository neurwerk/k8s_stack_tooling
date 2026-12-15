"""Start a bounded processor session or stop it and retrieve its sealed archive."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path

import yaml

from k8s_stack_tooling.request_capture.collector import start_collector, stop_collector
from k8s_stack_tooling.request_capture.diagnostics import diagnostics
from k8s_stack_tooling.request_capture.replay import replay

_NAMESPACE = "monitor-agentgateway-extproc"
_CONFIG = "request-capture-session"


def _capture_config(command: list[str]) -> dict:
    return json.loads(subprocess.check_output([*command, "get", "cm", _CONFIG, "-o", "json"]))


def _start(command: list[str], minutes: int, client: IPv4Address | None) -> None:
    release = json.loads(
        subprocess.check_output([*command, "get", "helmrelease", "agentgateway-extproc", "-ojson"])
    )
    if not any(item["name"] == _CONFIG for item in release["spec"].get("valuesFrom", [])):
        raise SystemExit("Install the capture session platform release before starting.")
    expires = (datetime.now(UTC) + timedelta(minutes=minutes)).replace(microsecond=0)
    epoch = int(expires.timestamp())
    settings = {"enabled": True, "expiresAt": expires.isoformat().replace("+00:00", "Z")}
    labels = {"reconcile.fluxcd.io/watch": "Enabled", "capture-session": str(epoch)}
    if client:
        shared = json.loads(
            subprocess.check_output([*command, "get", "cm", "client-values", "-ojson"])
        )
        prepared = yaml.safe_load(shared["data"]["values.yaml"])
        uid = prepared.get("ingressDebug", {}).get("requestCapture", {}).get("connectClusterUID")
        if not uid:
            raise SystemExit("CONNECT discovery is not prepared for this cluster.")
        labels["capture-connect-cluster"] = uid
        settings["connectDiscovery"] = True
    config = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": _CONFIG,
            "labels": labels,
        },
        "immutable": True,
        "data": {"values.yaml": json.dumps({"ingressDebug": {"requestCapture": settings}})},
    }
    subprocess.run([*command, "create", "-f", "-"], input=json.dumps(config).encode(), check=True)
    print(f"Session requested; automatic stop: {settings['expiresAt']}", flush=True)
    deadline = min(time.monotonic() + 180, time.monotonic() + minutes * 60)
    while time.monotonic() < deadline:
        pods = json.loads(
            subprocess.check_output(
                [*command, "get", "pods", "-l", f"capture-session={epoch}", "-ojson"]
            )
        )["items"]
        if any(p.get("status", {}).get("phase") == "Failed" for p in pods):
            raise SystemExit("Receiver failed to start. Inspect the session before retrying.")
        if any(c.get("ready") for p in pods for c in p["status"].get("containerStatuses", [])):
            probe = (
                "import os,ssl,urllib.request;"
                f"assert os.environ['EXTPROC_REQUEST_CAPTURE_EXPIRES']=={str(epoch)!r};"
                "p='/var/run/request-capture/tls/';"
                "c=ssl.create_default_context(cafile=p+'ca.crt');"
                "c.load_cert_chain(p+'tls.crt',p+'tls.key');"
                "r=urllib.request.Request('https://request-capture."
                "monitor-agentgateway-extproc.svc:8443/records',"
                'data=b\'{"stage":"processor-input","synthetic":true}\','
                "headers={'Content-Type':'application/json'});"
                "assert urllib.request.urlopen(r,context=c,timeout=3).status==202"
            )
            result = subprocess.run(
                [
                    *command,
                    "exec",
                    "deploy/monitor-agentgateway-extproc-deployment",
                    "--",
                    "python",
                    "-c",
                    probe,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if (
                result.returncode == 0
                and subprocess.run(
                    [
                        *command,
                        "rollout",
                        "status",
                        "deploy/monitor-agentgateway-extproc-deployment",
                        "--timeout=5s",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                ).returncode
                == 0
            ):
                if client:
                    try:
                        start_collector(
                            context=command[2],
                            approved_cluster_uid=labels["capture-connect-cluster"],
                            client=str(client),
                            expires=epoch,
                        )
                    except BaseException:
                        subprocess.run(
                            [
                                *command,
                                "exec",
                                f"job/request-capture-{epoch}",
                                "-c",
                                "receiver",
                                "--",
                                "touch",
                                "/capture/stop",
                            ],
                            check=False,
                        )
                        stop_collector(
                            context=command[2],
                            approved_cluster_uid=labels["capture-connect-cluster"],
                            expires=epoch,
                        )
                        raise
                    print(f"Processor and CONNECT discovery ready for {client}.")
                else:
                    print("Processor capture ready. CONNECT discovery is not active.")
                return
        time.sleep(2)
    raise SystemExit("Session requested but not verified ready before timeout.")


def _close_discard_gate(command: list[str], epoch: str) -> None:
    job = f"job/request-capture-{epoch}"
    result = subprocess.check_output([*command, "get", job, "--ignore-not-found", "-o", "json"])
    if not result.strip():
        return
    conditions = json.loads(result).get("status", {}).get("conditions", [])
    if any(c["type"] in ("Complete", "Failed") and c["status"] == "True" for c in conditions):
        return
    # A pending Job can still start. Retain the session if its gate cannot be closed.
    subprocess.run(
        [*command, "exec", job, "-c", "receiver", "--", "touch", "/capture/stop"],
        check=True,
    )


def _stop(command: list[str], output: Path | None, discard: bool) -> None:
    config = _capture_config(command)
    epoch = config["metadata"]["labels"]["capture-session"]
    if not epoch.isdecimal():
        raise SystemExit("Invalid capture session identifier")
    uid = config["metadata"]["labels"].get("capture-connect-cluster")
    if discard:
        _close_discard_gate(command, epoch)
        if uid:
            stop_collector(context=command[2], approved_cluster_uid=uid, expires=int(epoch))
        _remove_session(command, config)
        print("Session removed without retrieving an archive.")
        return
    if output is None:
        raise SystemExit("Select an output file before stopping capture.")
    remote = [*command, "exec", f"job/request-capture-{epoch}", "-c", "receiver", "--"]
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
        stop_collector(context=command[2], approved_cluster_uid=uid, expires=int(epoch))
    expected = subprocess.check_output([*remote, "sha256sum", "/capture/session.sealed"]).split()[0]
    with tempfile.NamedTemporaryFile(dir=output.parent) as temp:
        subprocess.run([*remote, "cat", "/capture/session.sealed"], stdout=temp, check=True)
        temp.flush()
        os.fsync(temp.fileno())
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


def _remove_session(command: list[str], config: dict) -> None:
    # Never delete a replacement session if another operator stopped this one first.
    subprocess.run(
        [
            *command,
            "delete",
            "--raw",
            f"/api/v1/namespaces/{_NAMESPACE}/configmaps/{_CONFIG}",
            "-f",
            "-",
        ],
        input=json.dumps(
            {
                "apiVersion": "v1",
                "kind": "DeleteOptions",
                "preconditions": {"uid": config["metadata"]["uid"]},
            }
        ).encode(),
        stdout=subprocess.DEVNULL,
        check=True,
    )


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
        choices=range(1, 61),
        metavar="1..60",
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
        "--client-ip", type=IPv4Address, help="Also discover CONNECT for this source IPv4."
    )
    start.add_argument("--minutes", type=int, default=60, choices=range(1, 61), metavar="1..60")
    stop = actions.add_parser("stop", aliases=["end"])
    stop.add_argument("--context", required=True)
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
        _start(command, args.minutes, args.client_ip)
    else:
        _stop(command, args.output, args.discard)
