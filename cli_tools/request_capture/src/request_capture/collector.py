"""Install and verify a session-scoped CONNECT collector using the operator's kubectl."""

import json
import re
import subprocess
import time
from importlib.resources import files
from ipaddress import IPv4Address

_IMAGE = (
    "docker.io/nicolaka/netshoot@sha256:"
    "5a21d467fed653554bdc483ca5e7e866805c5b4c8f7ecb195a43f778c8d02fb8"
)
_VOLUME = "request-capture-connect-tls"


def approved_command(context: str, approved_cluster_uid: str) -> list[str]:
    """Verify the selected context's cluster before enabling any collection."""
    cmd = ["kubectl", "--context", context, "--request-timeout=8s"]
    uid = subprocess.check_output(
        [*cmd, "get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}"], text=True
    )
    if not approved_cluster_uid or uid != approved_cluster_uid:
        raise ValueError("Cluster is not approved for CONNECT collection")
    return [*cmd, "-n", "kube-system"]


def _pods(cmd: list[str]) -> list[dict]:
    result = subprocess.check_output(
        [*cmd, "get", "pods", "-l", "app.kubernetes.io/name=traefik", "-o", "json"]
    )
    return json.loads(result)["items"]


def _container(pod: dict, client: str, expires: int, session: str) -> dict:
    spec = pod["spec"]
    if any(spec.get(key) for key in ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace")):
        raise ValueError("Collector requires an isolated Traefik pod")
    if not any(
        v["name"] == _VOLUME and v.get("secret", {}).get("secretName") == _VOLUME
        for v in spec.get("volumes", [])
    ):
        raise ValueError("Missing CONNECT producer TLS volume")
    if any(
        mount["name"] == _VOLUME
        for container in [*spec.get("containers", []), *spec.get("initContainers", [])]
        for mount in container.get("volumeMounts", [])
    ):
        raise ValueError("CONNECT credentials must not be mounted in the Traefik workload")
    source, proxy = IPv4Address(client), IPv4Address(pod["status"]["podIP"])
    if source == proxy or any(
        a.is_multicast or a.is_reserved or a.is_unspecified for a in (source, proxy)
    ):
        raise ValueError("Collector requires distinct unicast IPv4 addresses")
    if not 0 < expires - time.time() <= 3600:
        raise ValueError("Collector expiry must be within the next hour")
    if not re.fullmatch("[a-f0-9]{32}", session):
        raise ValueError("Invalid session identifier")

    # The locked Tooling package owns both worker modules and the standalone decoder.
    # The pinned netshoot image supplies python3, requests (httpie), tcpdump and tshark.
    package = files("k8s_stack_tooling.request_capture")
    worker = package.joinpath("collector_worker.py").read_text(encoding="utf-8")
    decoder = package.joinpath("connect.py").read_text(encoding="utf-8")
    return {
        "name": f"connect-discovery-{session}",
        "image": _IMAGE,
        "command": [
            "python3",
            "-I",
            "-c",
            worker,
            str(source),
            str(proxy),
            str(expires),
            session,
            decoder,
        ],
        "volumeMounts": [
            {"name": _VOLUME, "mountPath": "/var/run/request-capture/tls", "readOnly": True}
        ],
        "securityContext": {
            "privileged": False,
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "runAsUser": 0,
            "runAsNonRoot": False,
            "capabilities": {"drop": ["ALL"], "add": ["NET_RAW"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        },
    }


def _exec(cmd: list[str], pod: str, name: str, *args: str) -> bool:
    return (
        subprocess.run(
            [*cmd, "exec", pod, "-c", name, "--", *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).returncode
        == 0
    )


def start_collector(
    *, context: str, approved_cluster_uid: str, client: str, expires: int, session: str
) -> tuple[str, str]:
    """Return only after the mTLS probe, offline decoder test, and filtered capture startup."""
    cmd = approved_command(context, approved_cluster_uid)
    pods = [p for p in _pods(cmd) if not p["metadata"].get("deletionTimestamp")]
    if len(pods) != 1 or pods[0].get("status", {}).get("phase") != "Running":
        raise ValueError("Expected one running Traefik pod")
    pod = pods[0]
    container = _container(pod, client, expires, session)
    meta = pod["metadata"]
    name = container["name"]
    if any(
        status["name"].startswith("connect-discovery-")
        and status["name"] != name
        and "running" in status["state"]
        for status in pod["status"].get("ephemeralContainerStatuses", [])
    ):
        raise RuntimeError("The previous CONNECT collector has not terminated")
    existing = pod["spec"].get("ephemeralContainers", [])
    current = next((e for e in existing if e["name"] == name), None)
    if current is None:
        path = "/spec/ephemeralContainers"
        append = {"op": "add", "path": path + "/-", "value": container}
        if "ephemeralContainers" not in pod["spec"]:
            append = {"op": "add", "path": path, "value": [container]}
        patch = [
            {"op": "test", "path": "/metadata/uid", "value": meta["uid"]},
            {"op": "test", "path": "/metadata/resourceVersion", "value": meta["resourceVersion"]},
            append,
        ]
        subprocess.run(
            [
                *cmd,
                "patch",
                "pod",
                meta["name"],
                "--subresource=ephemeralcontainers",
                "--type=json",
                "-p",
                json.dumps(patch),
            ],
            stdout=subprocess.DEVNULL,
            check=True,
        )
    elif any(current.get(key) != value for key, value in container.items()):
        raise RuntimeError("Existing collector differs from the requested session")
    try:
        _wait_ready(cmd, meta["name"], name, expires, session)
    except BaseException:
        # If still pulling, it cannot capture without the explicit arm below.
        # The caller also closes the receiver gate on failed startup.
        _exec(cmd, meta["name"], name, "touch", f"/dev/shm/connect-stop-{session}")
        raise
    return meta["name"], name


def _wait_ready(cmd: list[str], pod: str, name: str, expires: int, session: str) -> None:
    armed = False
    deadline = time.monotonic() + min(100, max(0, expires - time.time()))
    while time.monotonic() < deadline:
        statuses = subprocess.check_output(
            [
                *cmd,
                "get",
                "pod",
                pod,
                "-o",
                "jsonpath={.status.ephemeralContainerStatuses}",
            ]
        )
        for status in json.loads(statuses or b"[]"):
            if status["name"] != name:
                continue
            if "terminated" in status["state"]:
                raise RuntimeError("CONNECT collector terminated before readiness")
            if "running" in status["state"]:
                if not armed:
                    armed = _exec(cmd, pod, name, "touch", f"/dev/shm/connect-arm-{session}")
                if armed and _exec(
                    cmd, pod, name, "test", "-f", f"/dev/shm/connect-ready-{session}"
                ):
                    return
        time.sleep(1)
    raise TimeoutError("CONNECT collector did not become ready; close the receiver session")


def stop_collector(*, context: str, approved_cluster_uid: str, identifier: str) -> None:
    """After closing the receiver gate, signal and verify termination of this session only."""
    cmd = approved_command(context, approved_cluster_uid)
    if not re.fullmatch("[a-f0-9]{32}|[0-9]{1,12}", identifier):
        raise ValueError("Invalid session identifier")
    name = f"connect-discovery-{identifier}"
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        running = False
        for pod in _pods(cmd):
            for status in pod.get("status", {}).get("ephemeralContainerStatuses", []):
                if status["name"] == name and "running" in status["state"]:
                    running = True
                    _exec(
                        cmd,
                        pod["metadata"]["name"],
                        name,
                        "touch",
                        f"/dev/shm/connect-stop-{identifier}",
                    )
        if not running:
            # A still-pulling container checks the closed receiver gate before opening eth0.
            return
        time.sleep(0.5)
    raise TimeoutError("CONNECT collector termination could not be verified")
