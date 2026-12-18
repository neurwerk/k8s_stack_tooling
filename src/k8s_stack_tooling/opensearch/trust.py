"""Copy the public OpenSearch CA; only recovery may restart changed consumers."""

import time
from dataclasses import dataclass
from datetime import UTC, datetime

from kubernetes import client, config
from kubernetes.client.rest import ApiException

from k8s_stack_tooling.api.http import log

TIMEOUT = (5, 15)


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


def _update(core: client.CoreV1Api, consumer: Consumer, ca: str) -> bool:
    name, namespace = consumer.config_map, consumer.namespace
    data = {"ca.crt": ca}
    try:
        current = core.read_namespaced_config_map(name, namespace, _request_timeout=TIMEOUT)
    except ApiException as exc:
        if exc.status != 404 or not consumer.allow_create:
            raise
        core.create_namespaced_config_map(
            namespace,
            client.V1ConfigMap(metadata=client.V1ObjectMeta(name=name), data=data),
            _request_timeout=TIMEOUT,
        )
        return True
    if (current.data or {}).get("ca.crt") == ca:
        return False
    core.patch_namespaced_config_map(name, namespace, {"data": data}, _request_timeout=TIMEOUT)
    return True


def _restart(apps: client.AppsV1Api, consumer: Consumer) -> None:
    annotations = {
        "kubectl.kubernetes.io/restartedAt": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    }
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
            if _update(core, consumer, ca) and recover:
                _restart(client.AppsV1Api(api), consumer)
    log("OpenSearch CA trust synchronized.")
