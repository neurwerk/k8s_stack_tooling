"""Time-limited, categorical Copilot diagnostics on existing Agentgateway listeners."""

import json
import re
import subprocess
from datetime import UTC, datetime, timedelta

_NAMESPACE = "infra-agentgateway"
_GATEWAY = "copilot-forward-proxy"
_POLICY = "copilot-request-diagnostics"
_OWNER = "neurwerk.com/request-diagnostics"
MAX_DIAGNOSTIC_MINUTES = 8 * 60
_HOSTS = {
    f"api.{plan}githubcopilot.com" for plan in ("", "business.", "individual.", "enterprise.")
}
_FIELDS = {
    "operation": {
        "chat",
        "responses",
        "upgrade",
        "messages",
        "models",
        "meta",
        "mcp_read",
        "other",
        "unavailable",
    },
    "stage": {"authentication", "identity", "admission", "inspection", "upstream"},
    "identity": {"missing", "extra", "provider_auth", "present"},
    "inspection": {"scanned", "unconfirmed"},
}
for _field in ("connect_proxy", "connect_auth", "inner_proxy", "inner_auth"):
    _FIELDS[_field] = {"missing", "duplicate", "empty", "basic", "bearer", "other"}


def _scheme(headers: str, name: str) -> str:
    value = f'{headers}["{name}"]'
    return (
        f'!has({headers}) || !("{name}" in {headers}) ? "missing" : '
        f'size({headers}.raw()["{name}"]) != 1 ? "duplicate" : '
        f'size({value}) == 0 ? "empty" : '
        f'{value}.matches("(?i)^basic +[^ ]+$") ? "basic" : '
        f'{value}.matches("(?i)^bearer +[^ ]+$") ? "bearer" : "other"'
    )


def _attributes(expires: str) -> list[dict[str, str]]:
    # Never export arbitrary client strings (including paths, model IDs or tool names).
    labels = {
        "operation": (
            "(has(metadata.neurwerk_identity) ? metadata.neurwerk_identity.path : request.path)"
            '.with(p, p == "/chat/completions" ? "chat" : '
            'p == "/responses" && request.method == "GET" ? "upgrade" : '
            'p == "/responses" ? "responses" : p == "/v1/messages" ? "messages" : '
            'p == "/models" ? "models" : p == "/meta" ? "meta" : '
            'p == "/mcp/readonly" ? "mcp_read" : "other")'
        ),
        "connect_proxy": _scheme("source.connectHeaders", "proxy-authorization"),
        "connect_auth": _scheme("source.connectHeaders", "authorization"),
        "inner_proxy": _scheme("request.headers", "proxy-authorization"),
        "inner_auth": _scheme("request.headers", "authorization"),
        "stage": (
            'has(proxy.upstreamDuration) ? "upstream" : '
            'has(metadata.neurwerk_admission) ? "inspection" : '
            'has(metadata.neurwerk_identity) ? "admission" : '
            'has(extauthz.principal_id) ? "identity" : "authentication"'
        ),
        "identity": (
            '!has(metadata.neurwerk_identity) ? "missing" : '
            'size(metadata.neurwerk_identity.stripped_credential_headers) > 0 ? "extra" : '
            '!("authorization" in metadata.neurwerk_identity.provider_header_counts) || '
            'metadata.neurwerk_identity.provider_header_counts["authorization"] != 1 '
            '? "provider_auth" : "present"'
        ),
        "inspection": (
            'extproc != null && "neurwerk.request_context" in extproc && '
            'extproc["neurwerk.request_context"].request_text_inspection == "scanned" '
            '? "scanned" : "unconfirmed"'
        ),
    }
    # An extProc transport failure can leave only an empty request snapshot.
    # Use its completion time for expiry, never its default path or headers.
    deadline = f'timestamp("{expires}")'
    unavailable = (
        f"has(request.endTime) && request.endTime < {deadline} && "
        'has(proxy.error) && proxy.error.reason == "ExtProc" ? "unavailable" : "off"'
    )
    return [
        {
            "name": f"copilot_{key}",
            "expression": (
                f'has(request.startTime) ? (request.startTime < {deadline} ? ({expr}) : "off") '
                f": ({unavailable})"
            ),
        }
        for key, expr in labels.items()
    ]


def _report(command: list[str]) -> None:
    selector = f"gateway.networking.k8s.io/gateway-name={_GATEWAY}"
    pods = subprocess.check_output([*command, "get", "pods", "-l", selector, "-o", "name"])
    if not pods.strip():
        raise SystemExit("No Copilot gateway pods found.")
    print("Cumulative counters per replica; compare before and after the test.")
    for pod in pods.decode().splitlines():
        name = pod.removeprefix("pod/")
        if not re.fullmatch(r"copilot-forward-proxy-[a-z0-9-]+", name):
            continue
        path = f"/api/v1/namespaces/{_NAMESPACE}/pods/{name}:15020/proxy/metrics"
        metrics = subprocess.check_output([*command, "get", "--raw", path], text=True)
        for line in metrics.splitlines():
            if not line.startswith("agentgateway_requests_total{"):
                continue
            labels = dict(re.findall(r'(\w+)="([a-zA-Z0-9_-]+)"', line))
            operation = labels.get("copilot_operation")
            reason = labels.get("reason")
            if operation not in _FIELDS["operation"]:
                continue
            if operation == "unavailable":
                if reason != "ExtProc":
                    continue
                fields = {"operation": operation}
            else:
                fields = {
                    key: labels[f"copilot_{key}"]
                    for key, allowed in _FIELDS.items()
                    if labels.get(f"copilot_{key}") in allowed
                }
            if re.fullmatch(r"[1-5][0-9]{2}", labels.get("status", "")):
                fields["status"] = labels["status"]
            if reason in {"ExtAuth", "ExtProc", "Authorization", "ModelRouting", "UpstreamFailure"}:
                fields["reason"] = reason
                if reason == "ExtProc":
                    fields["stage"] = "inspection"
            count = line.rsplit(" ", 1)[-1]
            if re.fullmatch(r"[0-9]+(?:[.]0+)?", count):
                print(json.dumps({"pod": name, "count": count, **fields}))


def diagnostics(context: str, minutes: int | None, stop: bool) -> None:
    """Manage a metrics-only policy, independent of encrypted capture and auth policy."""
    command = ["kubectl", "--context", context, "-n", _NAMESPACE, "--request-timeout=15s"]
    if not stop and minutes is None:
        _report(command)
        return
    resource = "agentgatewaypolicies.agentgateway.dev"
    current = subprocess.check_output(
        [*command, "get", resource, _POLICY, "--ignore-not-found", "-ojson"]
    )
    previous = json.loads(current)["metadata"] if current else {}
    if previous and previous.get("labels", {}).get(_OWNER) != "copilot":
        raise SystemExit("Existing policy is not owned by capture diagnostics.")
    if stop:
        if not previous:
            return
        path = f"/apis/agentgateway.dev/v1alpha1/namespaces/{_NAMESPACE}/agentgatewaypolicies"
        options = {
            "apiVersion": "v1",
            "kind": "DeleteOptions",
            "preconditions": {k: previous[k] for k in ("uid", "resourceVersion")},
        }
        subprocess.run(
            [*command, "delete", "--raw", f"{path}/{_POLICY}", "-f", "-"],
            input=json.dumps(options).encode(),
            stdout=subprocess.DEVNULL,
            check=True,
        )
        return
    if minutes is None or not 1 <= minutes <= MAX_DIAGNOSTIC_MINUTES:
        raise ValueError(f"Expected 1..{MAX_DIAGNOSTIC_MINUTES} minutes")
    gateway = json.loads(subprocess.check_output([*command, "get", "gateway", _GATEWAY, "-ojson"]))
    targets = [
        {
            "group": "gateway.networking.k8s.io",
            "kind": "Gateway",
            "name": _GATEWAY,
            "sectionName": listener["name"],
        }
        for listener in gateway["spec"]["listeners"]
        if listener.get("hostname") in _HOSTS and listener.get("tls", {}).get("mode") == "Terminate"
    ]
    if not targets:
        raise SystemExit("No inspected Copilot listeners found.")
    expires = (datetime.now(UTC) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    metadata = {"name": _POLICY, "namespace": _NAMESPACE, "labels": {_OWNER: "copilot"}}
    if previous:
        metadata["resourceVersion"] = previous["resourceVersion"]
    policy = {
        "apiVersion": "agentgateway.dev/v1alpha1",
        "kind": "AgentgatewayPolicy",
        "metadata": metadata,
        "spec": {
            "targetRefs": targets,
            "frontend": {"metrics": {"attributes": {"add": _attributes(expires)}}},
        },
    }
    subprocess.run(
        [*command, "replace" if previous else "create", "-f", "-"],
        input=json.dumps(policy).encode(),
        check=True,
    )
    print(f"Requested Copilot diagnostics until {expires}. Use --stop to detach the policy.")
