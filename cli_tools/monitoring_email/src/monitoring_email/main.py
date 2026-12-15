"""Pause Alertmanager and GlitchTip email without changing shared SMTP."""

import argparse
import json
import subprocess
from typing import Any

MARKER = "neurwerk.com/monitoring-email"
RESOURCE = "helmreleases.helm.toolkit.fluxcd.io"
STACK = "monitor-kube-prometheus-stack"

# GlitchTip reads settings from envFrom. Override only EMAIL_ENABLED in both
# application containers so changing the switch also triggers a rollout.
GLITCHTIP_PATCH = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: glitchtip
spec:
  template:
    spec:
      containers:
        - name: glitchtip
          env:
            - {name: EMAIL_ENABLED, value: "false"}
        - name: ui
          env:
            - {name: EMAIL_ENABLED, value: "false"}
"""
OVERRIDES = {
    ("glitchtip", "glitchtip"): (
        "postRenderers",
        [{"kustomize": {"patches": [{"patch": GLITCHTIP_PATCH}]}}],
    ),
    (STACK, "kube-prometheus-stack"): (
        "values",
        {"monitorKubePrometheusStack": {"alerting": {"email": {"enabled": False}}}},
    ),
}


def plan(release: dict[str, Any], action: str) -> list[dict[str, Any]]:
    meta = release["metadata"]
    key = meta["namespace"], meta["name"]
    field, override = OVERRIDES[key]
    labels = meta.get("labels", {})
    paused = labels.get(MARKER) == "disabled"
    spec = release["spec"]
    if paused and spec.get(field) != override:
        raise SystemExit(f"{key[1]}: override changed; refusing to overwrite it")
    if not paused and (MARKER in labels or field in spec):
        raise SystemExit(f"{key[1]}: existing {field} or label; review before changing")
    ready = (
        any(
            c["type"] == "Ready" and c["status"] == "True"
            for c in release.get("status", {}).get("conditions", [])
        )
        and release.get("status", {}).get("observedGeneration") == meta["generation"]
    )
    state = "disabled" if paused else "chart defaults"
    print(f"{key[1]}: {state}, release {'ready' if ready else 'not ready'}")
    if action == "status" or paused == (action == "disable"):
        return []
    if spec.get("suspend") or not ready:
        raise SystemExit(f"{key[1]}: release suspended or not ready")
    marker = "/metadata/labels/" + MARKER.replace("/", "~1")
    ops = [{"op": "test", "path": "/metadata/resourceVersion", "value": meta["resourceVersion"]}]
    if paused:
        ops.extend([{"op": "remove", "path": marker}, {"op": "remove", "path": f"/spec/{field}"}])
    else:
        if "labels" not in meta:
            ops.append({"op": "add", "path": "/metadata/labels", "value": {}})
        ops.append({"op": "add", "path": marker, "value": "disabled"})
        ops.append({"op": "add", "path": f"/spec/{field}", "value": override})
    return ops


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=("status", "disable", "enable"),
        help="enable removes the pause and restores configured email settings",
    )
    parser.add_argument("--context", required=True, help="Explicit Kubernetes context")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if not args.context.strip():
        parser.error("context cannot be empty")
    changes = []
    for namespace, name in OVERRIDES:
        cmd = ["kubectl", f"--context={args.context}", "-n", namespace, "--request-timeout=30s"]
        release = json.loads(subprocess.check_output([*cmd, "get", RESOURCE, name, "-ojson"]))
        ops = plan(release, args.action)
        if ops:
            changes.append(
                [
                    *cmd,
                    "patch",
                    RESOURCE,
                    name,
                    "--field-manager=monitoring-email",
                    "--type=json",
                    "-p",
                    json.dumps(ops),
                ]
            )
    for cmd in changes:
        subprocess.run([*cmd, "--dry-run=server"], check=True)
    if not args.dry_run:
        for cmd in changes:
            subprocess.run(cmd, check=True)
        if changes:
            print("Changes submitted. Check status after Flux reconciles both releases.")
