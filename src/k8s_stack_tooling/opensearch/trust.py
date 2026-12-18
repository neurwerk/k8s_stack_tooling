"""Copy the public OpenSearch CA; only recovery may restart changed consumers."""

import hashlib
import time
from dataclasses import dataclass

from kubernetes import client, config
from kubernetes.client.rest import ApiException

from k8s_stack_tooling.api.http import log

TIMEOUT = (5, 15)
PENDING = "neurwerk.com/opensearch-ca-restart-pending"
CA_DIGEST = "neurwerk.com/opensearch-ca-sha256"


@dataclass(frozen=True)
class Consumer:
    namespace: str
    config_map: str
    workload: str
    daemon_set: bool = False
    allow_create: bool = False


CONSUMERS = (
    Consumer(
        "monitor-opensearch",
        "monitor-opensearch-ca-trust",
        "monitor-opensearch-dashboards",
        allow_create=True,
    ),
    Consumer(
        "monitor-fluent-bit",
        "monitor-fluent-bit-shared-opensearch-ca",
        "monitor-fluent-bit",
        daemon_set=True,
    ),
    Consumer(
        "frontend-studio", "frontend-studio-shared-opensearch-ca", "frontend-studio-api-deployment"
    ),
)


def _bundle(core: client.CoreV1Api, attempts: int) -> str:
    for attempt in range(1, attempts + 1):
        try:
            source = core.read_namespaced_config_map(
                "monitor-opensearch-ca-bundle", "infra-cert-manager", _request_timeout=TIMEOUT
            )
            value = (source.data or {}).get("ca.crt")
            if isinstance(value, str) and value.strip():
                return value
        except ApiException as exc:
            if exc.status != 404:
                raise
        if attempt < attempts:
            log(f"Waiting for public CA bundle ({attempt}/{attempts}).")
            time.sleep(5)
    log("ERROR: Public CA bundle unavailable.")
    raise SystemExit(1)


def _update(
    core: client.CoreV1Api, consumer: Consumer, ca: str, *, recover: bool
) -> client.V1ConfigMap | None:
    """Persist recovery intent with the new CA so a failed restart stays retryable."""
    name, namespace = consumer.config_map, consumer.namespace
    data = {"ca.crt": ca}
    annotations = {PENDING: "true"} if recover else None
    try:
        current = core.read_namespaced_config_map(name, namespace, _request_timeout=TIMEOUT)
    except ApiException as exc:
        if exc.status != 404 or not consumer.allow_create:
            raise
        return core.create_namespaced_config_map(
            namespace,
            client.V1ConfigMap(
                metadata=client.V1ObjectMeta(name=name, annotations=annotations), data=data
            ),
            _request_timeout=TIMEOUT,
        )
    previous = (current.data or {}).get("ca.crt")
    if previous == ca:
        if recover and (current.metadata.annotations or {}).get(PENDING) == "true":
            return current
        return None
    body: dict[str, object] = {"data": data}
    # A pre-upgrade sync can replace a live bundle before the recovery job runs.
    if recover or previous:
        body["metadata"] = {"annotations": {PENDING: "true"}}
    return core.patch_namespaced_config_map(name, namespace, body, _request_timeout=TIMEOUT)


def _restart(apps: client.AppsV1Api, consumer: Consumer, ca: str) -> None:
    # Repeating this patch after a lost response must not trigger a second rollout.
    annotations = {CA_DIGEST: hashlib.sha256(ca.encode()).hexdigest()}
    body = {"spec": {"template": {"metadata": {"annotations": annotations}}}}
    patch = (
        apps.patch_namespaced_daemon_set
        if consumer.daemon_set
        else apps.patch_namespaced_deployment
    )
    try:
        patch(consumer.workload, consumer.namespace, body, _request_timeout=TIMEOUT)
    except ApiException as exc:
        if exc.status != 404:
            raise


def sync(*, recover: bool) -> None:
    config.load_incluster_config()
    with client.ApiClient() as api:
        core = client.CoreV1Api(api)
        ca = _bundle(core, attempts=1 if recover else 30)
        for consumer in CONSUMERS:
            pending = _update(core, consumer, ca, recover=recover)
            if recover and pending is not None:
                _restart(client.AppsV1Api(api), consumer, ca)
                # Never acknowledge a different update that raced the workload patch.
                metadata = {
                    "resourceVersion": pending.metadata.resource_version,
                    "annotations": {PENDING: None},
                }
                core.patch_namespaced_config_map(
                    consumer.config_map,
                    consumer.namespace,
                    {"metadata": metadata},
                    _request_timeout=TIMEOUT,
                )
    log("OpenSearch CA trust synchronized.")
