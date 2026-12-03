"""Neutral metadata selection works without a product's chat or billing policy."""

from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from k8s_stack_tooling import model_metadata_refresh as refresh
from k8s_stack_tooling.gateway_catalog.catalog import GatewayCatalog
from k8s_stack_tooling.gateway_catalog.metadata import MetadataError, load_json


def catalog(*, raw=False, aggregate=False):
    # The non-chat override case: neither policy belongs in refresh.
    def entry(name):
        return {
            "id": name,
            "provider_id": "deepseek",
            "display_name": name,
            "routes": [
                {
                    "id": name,
                    "url": f"https://gateway.example.test/bindings/{name}/v1",
                    "entry_mode": "api",
                    "caller_auth_modes": ["neurwerk_bearer"],
                    "identity_header": "Authorization-Neurwerk",
                    "provider_credential_source": "override",
                }
            ],
            "destinations": [
                {
                    "id": name + "/model",
                    "kind": "model",
                    "display_name": name,
                    "endpoint_ids": [name],
                    "profile_ids": [],
                    "required_permissions": [f"model:{name}/model:invoke"],
                    "credential_modes": [{"source": "override", "required_permissions": []}],
                    "provider_id": "deepseek",
                }
            ],
        }

    document = {
        "schema_version": 3,
        "catalog_revision": "a" * 64,
        "policy_revision": "b" * 64,
        "profiles": [],
        "self-hosted-api-providers": [],
        "external-api-providers": [entry("cloud"), entry("unrequested")],
        "external-subscription-providers": [],
        "mcp-servers": [],
    }
    if aggregate:
        local = entry("local")
        local["provider_id"] = "local"
        local["routes"][0].update(
            identity_header="Authorization",
            provider_credential_source="none",
        )
        local["destinations"][0].update(
            provider_id="local",
            credential_modes=[{"source": "none", "required_permissions": []}],
        )
        document["self-hosted-api-providers"] = [
            local,
            {
                "id": "self-hosted",
                "provider_id": None,
                "display_name": "Self-hosted",
                "routes": [
                    {
                        "id": "api-self-hosted",
                        "url": "https://gateway.example.test/self-hosted/api/v1",
                        "entry_mode": "api",
                        "caller_auth_modes": ["neurwerk_bearer"],
                        "identity_header": "Authorization",
                        "provider_credential_source": "none",
                        "projection_destination_ids": ["local/model"],
                    }
                ],
                "destinations": [],
            },
        ]
    return document if raw else GatewayCatalog.model_validate(document)


def sources(binding="cloud"):
    return refresh.RefreshSources.model_validate(
        {"bindings": {binding: {"kind": "deepseek", "source": "https://api.deepseek.com/models"}}}
    )


@pytest.mark.parametrize("field", ["identity_header", "provider_credential_source"])
def test_catalog_requires_fixed_endpoint_credentials(field):
    raw = catalog().model_dump(by_alias=True)
    route = raw["external-api-providers"][0]["routes"][0]
    route.pop(field)
    with pytest.raises(ValidationError):
        GatewayCatalog.model_validate(raw)


def test_api_fixed_credentials_round_trip_without_changing_destination_modes():
    raw = catalog(raw=True)
    parsed = GatewayCatalog.model_validate(raw)
    legacy_route = parsed.external_api_providers[0].routes[0]
    assert legacy_route.identity_header == "Authorization-Neurwerk"
    assert legacy_route.projection_destination_ids == []
    assert legacy_route.model_dump() == raw["external-api-providers"][0]["routes"][0]
    assert GatewayCatalog.model_validate_json(parsed.model_dump_json(by_alias=True)) == parsed

    raw = catalog(raw=True, aggregate=True)
    parsed = GatewayCatalog.model_validate(raw)
    round_trip = GatewayCatalog.model_validate_json(parsed.model_dump_json(by_alias=True))
    assert round_trip == parsed
    local, aggregate = round_trip.self_hosted_api_providers
    assert aggregate.id == "self-hosted"
    assert aggregate.destinations == []
    assert aggregate.routes[0].id == "api-self-hosted"
    assert aggregate.routes[0].identity_header == "Authorization"
    assert aggregate.routes[0].projection_destination_ids == ["local/model"]
    assert local.id == "local"
    destination = local.destinations[0]
    assert destination.id == "local/model"
    assert destination.provider_id == local.provider_id == "local"
    assert destination.endpoint_ids == ["local"]
    assert destination.required_permissions == ["model:local/model:invoke"]
    assert [mode.model_dump() for mode in destination.credential_modes] == [
        {"source": "none", "required_permissions": []}
    ]


@pytest.mark.parametrize(
    "header", ["", "X-Neurwerk-Authorization", "Authorization", True, [], {}, "X-Other"]
)
def test_catalog_rejects_invalid_identity_header(header):
    raw = catalog().model_dump(by_alias=True)
    raw["external-api-providers"][0]["routes"][0]["identity_header"] = header
    with pytest.raises(ValidationError):
        GatewayCatalog.model_validate(raw)


def test_forward_proxy_requires_proxy_identity_header():
    raw = catalog().model_dump(by_alias=True)
    raw["external-api-providers"][0]["routes"][0].update(
        entry_mode="forward_proxy",
        caller_auth_modes=["proxy_basic"],
        identity_header="Authorization-Neurwerk",
    )
    with pytest.raises(ValidationError):
        GatewayCatalog.model_validate(raw)


@pytest.mark.parametrize("source", ["company", "caller_supplied"])
def test_catalog_rejects_legacy_modes_in_mixed_lists(source):
    raw = catalog().model_dump(by_alias=True)
    raw["external-api-providers"][0]["destinations"][0]["credential_modes"].append(
        {"source": source, "required_permissions": []}
    )
    with pytest.raises(ValidationError):
        GatewayCatalog.model_validate(raw)


def test_catalog_rejects_previous_version():
    raw = catalog().model_dump(by_alias=True)
    raw["schema_version"] = 2
    with pytest.raises(ValidationError):
        GatewayCatalog.model_validate(raw)


@pytest.mark.parametrize("source", ["none", "global", "override"])
def test_explicit_refresh_is_independent_of_chat_profile_and_billing_mode(monkeypatch, source):
    values = {
        "external-api-providers": [
            {
                "id": "cloud",
                "enabled": True,
                "providerId": "deepseek",
                "upstreamURL": "https://api.deepseek.com/v1",
                "models": [{"name": "cloud/model", "upstreamModel": "native"}],
            }
        ]
    }
    fetch = Mock(
        return_value={
            "data": [
                {
                    "id": "native",
                    "context_window": 12000,
                    "max_output_tokens": 4000,
                }
            ]
        }
    )
    monkeypatch.setattr(refresh, "fetch_json", fetch)
    raw = catalog().model_dump(by_alias=True)
    raw["external-api-providers"][0]["routes"][0].update(
        provider_credential_source=source,
        identity_header="Authorization-Neurwerk" if source == "override" else "Authorization",
    )
    primary = GatewayCatalog.model_validate(raw)
    rows, counts = refresh.refresh(primary, values, sources())
    assert [(row["binding_id"], row["public_id"]) for row in rows] == [("cloud", "cloud/model")]
    assert counts == {"selected": 1, "refreshed": 1}
    fetch.assert_called_once()
    assert refresh.source_pairs(primary, refresh.RefreshSources()) == set()


def test_unknown_source_fails_before_provider_access(monkeypatch):
    fetch = Mock()
    monkeypatch.setattr(refresh, "fetch_json", fetch)
    with pytest.raises(MetadataError, match="unknown API binding"):
        refresh.refresh(catalog(), {}, sources("absent"))
    fetch.assert_not_called()


def test_api_route_must_belong_to_selected_destination():
    raw = catalog().model_dump(by_alias=True)
    entry = raw["external-api-providers"][0]
    entry["routes"].append(
        {
            "id": "proxy",
            "url": "https://gateway.example.test/proxy",
            "entry_mode": "forward_proxy",
            "caller_auth_modes": ["proxy_basic"],
            "identity_header": "Proxy-Authorization",
            "provider_credential_source": "override",
        }
    )
    entry["destinations"][0]["endpoint_ids"] = ["proxy"]
    assert refresh.source_pairs(GatewayCatalog.model_validate(raw), sources()) == set()


@pytest.mark.parametrize(
    "mutation",
    [
        "endpoint",
        "provider",
        "duplicate",
        "schema",
        "unknown_projection",
        "duplicate_projection",
        "external_projection",
        "non_model_projection",
        "over_limit_projection",
        "global_projection",
        "forward_proxy_projection",
        "external_projection_owner",
        "owned_projection",
    ],
)
def test_catalog_reference_and_identity_rules_survive_extraction(mutation):
    raw = catalog(raw=True, aggregate=True)
    GatewayCatalog.model_validate(raw)
    entries = raw["external-api-providers"]
    local, aggregate = raw["self-hosted-api-providers"]
    route = aggregate["routes"][0]
    if mutation == "endpoint":
        entries[0]["destinations"][0]["endpoint_ids"] = ["unrequested"]
    elif mutation == "provider":
        entries[0]["destinations"][0]["provider_id"] = "other"
    elif mutation == "duplicate":
        entries.append(entries[0])
    elif mutation == "schema":
        raw["schema_version"] = True
    elif mutation == "unknown_projection":
        route["projection_destination_ids"] = ["absent/model"]
    elif mutation == "duplicate_projection":
        route["projection_destination_ids"] = ["local/model", "local/model"]
    elif mutation == "external_projection":
        route["projection_destination_ids"] = ["cloud/model"]
    elif mutation == "non_model_projection":
        local["destinations"][0]["kind"] = "application"
    elif mutation == "over_limit_projection":
        route["projection_destination_ids"] = [f"local/model-{index}" for index in range(257)]
    elif mutation == "global_projection":
        route["provider_credential_source"] = "global"
    elif mutation == "forward_proxy_projection":
        route.update(
            entry_mode="forward_proxy",
            provider_credential_source="override",
            identity_header="Proxy-Authorization",
            caller_auth_modes=["proxy_basic"],
        )
    elif mutation == "external_projection_owner":
        entries.append(raw["self-hosted-api-providers"].pop())
    elif mutation == "owned_projection":
        local["routes"][0]["projection_destination_ids"] = ["local/model"]
    with pytest.raises(ValidationError) as error:
        GatewayCatalog.model_validate(raw)
    if mutation == "over_limit_projection":
        assert error.value.errors()[0]["type"] == "too_long"


def test_metadata_document_budget_counts_utf8_bytes():
    text = '{"text":"é"}'
    assert load_json(text, max_bytes=len(text.encode())) == {"text": "é"}
    with pytest.raises(MetadataError, match="size limit"):
        load_json(text, max_bytes=len(text.encode()) - 1)
