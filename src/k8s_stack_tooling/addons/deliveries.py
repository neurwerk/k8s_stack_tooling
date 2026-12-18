"""Verify rendered Secret delivery identities and their approved reader bindings."""

import re
from dataclasses import dataclass

from .schema import Addon, ContractError, Delivery, Reader, Record

type ResourceKey = tuple[str, str]
type InputKey = tuple[str, str, str]


@dataclass(frozen=True, repr=False)
class _Bindings:
    stores: dict[ResourceKey, dict]
    accounts: set[ResourceKey]
    readers: dict[str, Reader]


def _bindings(
    addon: Addon,
    declared: dict[InputKey, str],
    objects: list[dict],
    base_resources: list[dict],
    client_resources: list[dict],
) -> _Bindings:
    stores: dict[ResourceKey, dict] = {}
    accounts: set[ResourceKey] = set()
    owners: dict[InputKey, str] = {}
    for owner, resources in (
        ("base", base_resources),
        ("client", client_resources),
        ("addon", objects),
    ):
        for resource in resources:
            kind = resource["kind"]
            if kind not in ("SecretStore", "ServiceAccount"):
                continue
            api = resource.get("apiVersion", "")
            if (kind == "SecretStore" and not api.startswith("external-secrets.io/")) or (
                kind == "ServiceAccount" and api != "v1"
            ):
                raise ContractError("store or ServiceAccount has an unsupported API identity")
            metadata = resource["metadata"]
            key = (metadata.get("namespace", ""), metadata["name"])
            identity_key = (kind, *key)
            expected = declared.get(identity_key)
            if owner == "client" and expected != "client":
                continue
            if expected is not None and expected != owner:
                raise ContractError("store or ServiceAccount differs from its declared owner")
            if identity_key in owners and owners[identity_key] != owner:
                raise ContractError("store or ServiceAccount has overlapping owners")
            owners[identity_key] = owner
            if kind == "SecretStore":
                if key in stores and stores[key].get("spec") != resource.get("spec"):
                    raise ContractError("SecretStore binding differs between rendered phases")
                stores[key] = resource
            else:
                accounts.add(key)
    return _Bindings(stores, accounts, {reader.role: reader for reader in addon.spec.setup.readers})


def _check_reader(delivery: Delivery, bindings: _Bindings) -> None:
    store = bindings.stores.get((delivery.namespace, delivery.secret_store))
    if store is None:
        raise ContractError("delivery requires an owned or declared Base/client SecretStore")
    provider = store["spec"].get("provider", {})
    vault = provider.get("vault", {})
    auth = vault.get("auth", {})
    kubernetes = auth.get("kubernetes", {})
    account = kubernetes.get("serviceAccountRef", {})
    reader = bindings.readers.get(kubernetes.get("role"))
    if (
        set(provider) != {"vault"}
        or vault.get("path") != "secret"
        or vault.get("version") != "v2"
        or vault.get("namespace")
        or set(auth) != {"kubernetes"}
        or set(kubernetes) - {"mountPath", "role", "serviceAccountRef"}
        or kubernetes.get("mountPath") != "kubernetes"
        or set(account) - {"name", "namespace", "audiences"}
        or reader is None
        or reader.namespace != delivery.namespace
        or account.get("namespace", delivery.namespace) != delivery.namespace
        or account.get("name") != reader.service_account
        or account.get("audiences") != [reader.audience]
        or (delivery.namespace, reader.service_account) not in bindings.accounts
        or not set(delivery.records) <= set(reader.records)
    ):
        raise ContractError("SecretStore binding does not match the approved reader")


def _valid_key(key: object) -> bool:
    return isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,253}", key) is not None


def _include_template_keys(
    keys: set[str], source: dict, namespace: str, resources: list[dict]
) -> None:
    if (
        not isinstance(source, dict)
        or set(source) != {"target", "configMap"}
        or source["target"] != "Data"
    ):
        raise ContractError("target template supports only ConfigMap Data/Values sources")
    reference = source["configMap"]
    if not isinstance(reference, dict) or set(reference) != {"name", "items"}:
        raise ContractError("template ConfigMap must be namespace-local with explicit items")
    matches = [
        obj
        for obj in resources
        if obj.get("apiVersion") == "v1"
        and obj.get("kind") == "ConfigMap"
        and obj.get("metadata", {}).get("namespace", "") == namespace
        and obj.get("metadata", {}).get("name") == reference["name"]
    ]
    if not matches or any(obj.get("data") != matches[0].get("data") for obj in matches):
        raise ContractError("template ConfigMap is missing or has conflicting producers")
    items = reference["items"]
    if not isinstance(items, list) or not 1 <= len(items) <= 100:
        raise ContractError("template ConfigMap items must be explicit and bounded")
    data = matches[0].get("data", {})
    for item in items:
        if (
            not isinstance(item, dict)
            or set(item) != {"key", "templateAs"}
            or item["templateAs"] != "Values"
        ):
            raise ContractError("target template supports only literal Values items")
        key = item["key"]
        value = data.get(key)
        if not _valid_key(key) or key in keys:
            raise ContractError("target template keys are invalid or collide")
        if not isinstance(value, str) or len(value) > 16384 or "{{" in value or "}}" in value:
            raise ContractError("template ConfigMap key is missing or is not a bounded literal")
        keys.add(key)


def secret_template_keys(resource: dict, resources: list[dict]) -> set[str]:
    """Prove v2 Merge/Replace keys without evaluating inline or imported template values."""
    spec = resource["spec"]
    namespace = resource["metadata"].get("namespace", "")
    template = spec.get("target", {}).get("template", {})
    inline = template.get("data", {})
    if not isinstance(inline, dict) or len(inline) > 100:
        raise ContractError("target template data must be a bounded mapping")
    keys: set[str] = set()
    for key in inline:
        if not _valid_key(key):
            raise ContractError("target template keys are invalid")
        keys.add(key)
    sources = template.get("templateFrom", [])
    if not isinstance(sources, list) or len(sources) > 100:
        raise ContractError("target template sources must be bounded")
    for source in sources:
        _include_template_keys(keys, source, namespace, resources)
    policy = template.get("mergePolicy", "Replace")
    if policy not in {"Merge", "Replace"} or template.get("engineVersion", "v2") != "v2":
        raise ContractError("target template requires v2 Merge or Replace semantics")
    if policy == "Merge" or (not inline and not sources):
        # ESO v2 preserves fetched data in Merge, and when no data template exists.
        # Template results override fetched values on overlap; only their key union is proved here.
        for entry in spec.get("data", []):
            key = entry.get("secretKey")
            if not _valid_key(key):
                raise ContractError("direct delivery keys are invalid")
            keys.add(key)
    return keys


def _delivery_target(resource: dict, deliveries: dict[ResourceKey, Delivery]) -> Delivery:
    if not resource.get("apiVersion", "").startswith("external-secrets.io/"):
        raise ContractError("ExternalSecret has an unsupported API identity")
    metadata, spec = resource["metadata"], resource["spec"]
    key = (metadata.get("namespace", ""), metadata["name"])
    delivery = deliveries.get(key)
    if delivery is None:
        raise ContractError("rendered ExternalSecret is not an active declared delivery")
    target = spec.get("target", {})
    store_ref = spec.get("secretStoreRef", {})
    if (
        target.get("name", key[1]) != delivery.target_secret
        or store_ref.get("kind", "SecretStore") != "SecretStore"
        or store_ref.get("name") != delivery.secret_store
    ):
        raise ContractError("rendered delivery target or store differs from active definition")
    if spec.get("dataFrom"):
        raise ContractError("dataFrom is unsupported for active field proof")
    return delivery


def _field_references(
    spec: dict, delivery: Delivery, paths: dict[str, Record], delivered_fields: dict[str, set[str]]
) -> tuple[tuple[str, str, str], ...]:
    references = []
    secret_keys = set()
    used_records = set()
    for entry in spec.get("data", []):
        remote = entry.get("remoteRef", {})
        record = paths.get(remote.get("key"))
        field = remote.get("property")
        secret_key = entry.get("secretKey")
        if (
            set(entry) != {"secretKey", "remoteRef"}
            or set(remote)
            - {"key", "property", "decodingStrategy", "conversionStrategy", "metadataPolicy"}
            or remote.get("decodingStrategy", "None") != "None"
            or remote.get("conversionStrategy", "Default") != "Default"
            or remote.get("metadataPolicy", "None") != "None"
            or record is None
            or record.id not in delivery.records
            or field not in record.fields
            or not _valid_key(secret_key)
            or secret_key in secret_keys
        ):
            raise ContractError("ExternalSecret field read is not an allowed active record field")
        secret_keys.add(secret_key)
        used_records.add(record.id)
        delivered_fields[record.id].add(field)
        references.append((record.path, field, secret_key))
    if used_records != set(delivery.records):
        raise ContractError("rendered delivery omits an active declared record")
    return tuple(sorted(references))


def _template_resources(
    declared: dict[InputKey, str],
    objects: list[dict],
    base_resources: list[dict],
    client_resources: list[dict],
) -> list[dict]:
    resources = list(objects)
    for owner, external in (("base", base_resources), ("client", client_resources)):
        for obj in external:
            metadata = obj.get("metadata", {})
            key = ("ConfigMap", metadata.get("namespace", ""), metadata.get("name"))
            if declared.get(key) == owner:
                resources.append(obj)
    return resources


def _check_secret_deliveries(
    addon: Addon, objects: list[dict], base_resources: list[dict], client_resources: list[dict]
) -> None:
    setup = addon.spec.setup
    if any(
        record.when or any(field.when for field in record.fields.values())
        for record in setup.records
    ) or any(delivery.when for delivery in setup.deliveries):
        raise ContractError("secret delivery checks require active expanded setup")
    records = {record.id: record for record in setup.records}
    paths = {record.path: record for record in setup.records}
    declared: dict[InputKey, str] = {
        (item.kind, item.namespace, item.name): item.owner for item in addon.spec.inputs
    }
    bindings = _bindings(addon, declared, objects, base_resources, client_resources)
    deliveries = {(delivery.namespace, delivery.name): delivery for delivery in setup.deliveries}
    if len(deliveries) != len(setup.deliveries):
        raise ContractError("duplicate active delivery identity")
    found = {}
    delivered_fields: dict[str, set[str]] = {
        record_id: set() for delivery in setup.deliveries for record_id in delivery.records
    }
    templates = None
    for resource in objects:
        if resource.get("kind") != "ExternalSecret":
            continue
        delivery = _delivery_target(resource, deliveries)
        if templates is None:
            templates = _template_resources(declared, objects, base_resources, client_resources)
        final_keys = secret_template_keys(resource, templates)
        _check_reader(delivery, bindings)
        references = _field_references(resource["spec"], delivery, paths, delivered_fields)
        key = (delivery.namespace, delivery.name)
        signature = (references, tuple(sorted(final_keys)))
        if key in found and found[key] != signature:
            raise ContractError("delivery fields differ between install and upgrade")
        found[key] = signature
    if found.keys() != deliveries.keys():
        raise ContractError("active declared delivery is missing from effective resources")
    for record_id, fields in delivered_fields.items():
        if fields != records[record_id].fields.keys():
            raise ContractError("effective deliveries omit active credential fields")


def check_secret_deliveries(
    addon: Addon,
    objects: list[dict],
    base_resources: list[dict],
    *,
    client_resources: list[dict] | None = None,
) -> None:
    """Check active ESO definitions against own or approved Base/client stores."""
    try:
        _check_secret_deliveries(addon, objects, base_resources, client_resources or [])
    except (KeyError, TypeError, AttributeError):
        raise ContractError("invalid effective delivery or Base store definition") from None


def check_verifier_reader_separation(addons: list[Addon]) -> None:
    """Composed reader roles may not combine raw key and verifier record access."""
    raw, verifiers, roles = set(), set(), {}
    for addon in addons:
        setup = addon.spec.setup
        records = {record.id: record for record in setup.records}
        for record in setup.records:
            for field in record.fields.values():
                if field.sha256 is not None:
                    raw.add(records[field.sha256.record].path)
                    verifiers.add(record.path)
        for invariant in setup.invariants:
            raw.add(records[invariant.source.record].path)
            verifiers.update(
                records[ref.record].path for ref in (invariant.primary, invariant.secondary)
            )
        for reader in setup.readers:
            roles.setdefault(reader.role, set()).update(
                records[name].path for name in reader.records
            )
    if any(paths & raw and paths & verifiers for paths in roles.values()):
        raise ContractError("composed verifier reader can access raw key records")
