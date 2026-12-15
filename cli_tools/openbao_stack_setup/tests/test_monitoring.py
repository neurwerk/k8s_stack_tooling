"""Verify isolation of operator-supplied host exporter credentials."""

from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from unittest.mock import MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from fake import FakeSession, StoredSecret
from test_cluster import cluster
from test_providers import client

from openbao_stack_setup import main as cli
from openbao_stack_setup.catalog import (
    MONITORING_NAMESPACE,
    monitoring_record,
    secret_operator_policy,
)
from openbao_stack_setup.client import OpenBaoError
from openbao_stack_setup.cluster import ClusterError, StackIdentity
from openbao_stack_setup.monitoring import exporter_credentials

ADDRESS = IPv4Address("10.2.3.4")
IDENTITY = StackIdentity("client", "cluster-a", "uid")


@pytest.fixture
def files(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    folder = tmp_path / ".config/neurwerk/monitoring/client/cluster-a/metal"
    folder.mkdir(mode=0o700, parents=True)
    for parent in folder.parents[:3]:
        parent.chmod(0o700)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "metal")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ADDRESS)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    (folder / "server.crt").write_bytes(cert.public_bytes(Encoding.PEM))
    (folder / "password").write_text("synthetic-value\n")
    for path in folder.iterdir():
        path.chmod(0o600)
    return folder


def test_identical_host_and_ip_cannot_cross_clients_or_clusters(files):
    root = files.parents[2]
    assert exporter_credentials(IDENTITY, "metal", ADDRESS)["username"] == "prometheus"
    for identity in (
        StackIdentity("other", "cluster-a", "uid"),
        StackIdentity("client", "cluster-b", "uid"),
        StackIdentity("../client", "cluster-a", "uid"),
    ):
        with pytest.raises(OpenBaoError):
            exporter_credentials(identity, "metal", ADDRESS)
    (root / "other").symlink_to(root / "client", target_is_directory=True)
    with pytest.raises(OpenBaoError):
        exporter_credentials(StackIdentity("other", "cluster-a", "uid"), "metal", ADDRESS)
    files.rename(root / "metal")
    with pytest.raises(OpenBaoError):
        exporter_credentials(IDENTITY, "metal", ADDRESS)


def test_unsafe_handoff_is_rejected(files):
    with pytest.raises(OpenBaoError):
        exporter_credentials(IDENTITY, "metal", IPv4Address("10.2.3.5"))
    password = files / "password"
    password.chmod(0o644)
    with pytest.raises(OpenBaoError):
        exporter_credentials(IDENTITY, "metal", ADDRESS)
    password.chmod(0o600)
    cert = files / "server.crt"
    original = cert.read_bytes()
    cert.write_bytes(original + original)
    with pytest.raises(OpenBaoError):
        exporter_credentials(IDENTITY, "metal", ADDRESS)
    cert.rename(files / "other")
    cert.symlink_to(files / "other")
    with pytest.raises(OpenBaoError):
        exporter_credentials(IDENTITY, "metal", ADDRESS)


def test_operator_scope_uses_only_staged_private_targets():
    target = cluster()
    for server, ip in (("../other", str(ADDRESS)), ("*", str(ADDRESS)), ("metal", "127.0.0.1")):
        settings = {"physicalHosts": {server: {"address": ip}}}
        with (
            patch.object(
                target, "_product_values", return_value={"monitorKubePrometheusStack": settings}
            ),
            pytest.raises(ClusterError),
        ):
            target.monitoring_hosts()
    policy = secret_operator_policy((), monitoring_hosts=("metal",))
    assert f'"secret/data/{monitoring_record("metal")}"' in policy
    assert "*" not in policy and "physical-hosts" not in secret_operator_policy(())


@pytest.mark.parametrize("conflict", [True, False])
def test_import_updates_only_approved_target_and_refreshes_after_cas(files, conflict, capsys):
    target = cluster()
    record = monitoring_record("metal")
    name = "studio-monitoring-metal"
    target.core.read_namespaced_config_map.return_value.data = {
        "values.yaml": "monitorKubePrometheusStack:\n  physicalHosts:\n"
        f"    metal:\n      address: {ADDRESS}"
    }
    password_ref = {"key": record, "property": "password"}
    data = [
        {"secretKey": "username", "remoteRef": {"key": record, "property": "username"}},
        {"secretKey": "password", "remoteRef": password_ref},
        {"secretKey": "server.crt", "remoteRef": {"key": record, "property": "serverCertificate"}},
    ]
    target.custom.get_namespaced_custom_object.return_value = {
        "spec": {
            "secretStoreRef": {
                "kind": "SecretStore",
                "name": f"{MONITORING_NAMESPACE}-openbao-secret-store",
            },
            "target": {"name": name},
            "data": data,
        }
    }
    session = FakeSession()
    session.secrets[record] = StoredSecret({"preserved": "sibling"}, 5)
    if conflict:
        session.failure = ("POST", f"secret/data/{record}", 400, {"errors": ["synthetic-value"]})
    with (
        patch.object(cli, "Cluster", return_value=target),
        patch.object(target, "identity", return_value=IDENTITY),
        patch.object(target, "force_external_secret_refresh") as refresh,
        patch.object(target, "token_request"),
        patch.object(cli, "_confirm"),
        patch.object(cli, "_openbao", return_value=nullcontext(MagicMock())),
        patch.object(cli, "OpenBaoClient", return_value=client(files, session)),
    ):
        with pytest.raises(cli.SetupError):
            cli._import_monitoring("ctx", "client", "unapproved")
        password_ref["key"] = monitoring_record("other")
        with pytest.raises(ClusterError):
            cli._import_monitoring("ctx", "client", "metal")
        assert not session.calls
        password_ref["key"] = record
        with pytest.raises(OpenBaoError) if conflict else nullcontext():
            cli._import_monitoring("ctx", "client", "metal")
    assert set(session.secrets) == {record}
    stored = session.secrets[record]
    assert stored.values["preserved"] == "sibling"
    if conflict:
        assert any(c.method == "POST" and c.path == f"secret/data/{record}" for c in session.calls)
        assert stored.version == 5
        refresh.assert_not_called()
    else:
        assert stored.version == 6 and stored.values["password"] == "synthetic-value"
        refresh.assert_called_once_with(name, MONITORING_NAMESPACE, name)
    assert "synthetic-value" not in capsys.readouterr().out
