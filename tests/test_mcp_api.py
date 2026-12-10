from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from dcs_gateway.auth import JwtIdentityVerifier, build_default_verifier
from dcs_gateway.datastore import ManufacturingDataStore
from dcs_gateway.mcp_server import create_app


def _make_keypair_and_client(
    datastore: ManufacturingDataStore | None = None,
) -> tuple[rsa.RSAPrivateKey, TestClient]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    verifier = JwtIdentityVerifier(audience="api://dcs-mcp-gateway", local_public_key_pem=pub_pem)
    store = datastore or ManufacturingDataStore.load_default(allow_demo_fallback=True)
    app = create_app(verifier=verifier, datastore=store)
    return priv, TestClient(app)


def _sign_token(priv: rsa.RSAPrivateKey, claims: dict[str, Any], *, include_default_scope: bool = True) -> str:
    payload: dict[str, Any] = {
        "sub": claims["oid"],
        "aud": "api://dcs-mcp-gateway",
        "exp": int(time.time()) + 300,
    }
    if include_default_scope and "scp" not in claims:
        payload["scp"] = "mfg.read"
    payload.update(claims)
    return jwt.encode(payload, priv, algorithm="RS256")


def test_missing_jwt_fails_closed_with_401() -> None:
    _, client = _make_keypair_and_client()
    resp = client.post("/mcp/tools/call", json={"tool_name": "search_pdm_docs", "query": "duct"})
    assert resp.status_code == 401
    notif_resp = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert notif_resp.status_code == 401


def test_string_false_boolean_claims_fail_closed_with_401() -> None:
    priv, client = _make_keypair_and_client()
    for bad_claim in ({"export_clearance": "false"}, {"pii_authorized": "false"}):
        token = _sign_token(
            priv,
            {
                "oid": "oid-bad-bool",
                "preferred_username": "eng@mfg.ca",
                "role": "ManufacturingEngineer",
                "department": "Engineering",
                "plant_ids": ["OTT-FAB-01"],
                **bad_claim,
            },
        )
        resp = client.post(
            "/mcp/tools/call",
            headers={"Authorization": f"Bearer {token}"},
            json={"tool_name": "search_pdm_docs", "query": ""},
        )
        assert resp.status_code == 401
        assert "JSON boolean" in resp.json()["detail"]


def test_missing_delegated_scope_is_denied_with_403() -> None:
    priv, client = _make_keypair_and_client()
    token = _sign_token(
        priv,
        {
            "oid": "oid-no-scp",
            "preferred_username": "op.ottawa@mfg.ca",
            "role": "ShopFloorOperator",
            "department": "ShopFloor",
            "plant_ids": ["OTT-FAB-01"],
        },
        include_default_scope=False,
    )
    resp = client.post(
        "/mcp/tools/call",
        headers={"Authorization": f"Bearer {token}"},
        json={"tool_name": "search_pdm_docs", "query": ""},
    )
    assert resp.status_code == 403
    assert resp.json()["detail"] == "DENY_MISSING_DELEGATED_SCOPE"


def test_production_verifier_fails_closed_without_jwks_and_issuer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DCSMCP_ENV", "production")
    monkeypatch.delenv("DCSMCP_ENTRA_JWKS_URL", raising=False)
    monkeypatch.delenv("DCSMCP_JWT_ISSUER", raising=False)
    monkeypatch.setenv("DCSMCP_ALLOW_EPHEMERAL_KEYS", "false")
    with pytest.raises(RuntimeError, match="Fail-closed startup error"):
        build_default_verifier()

    monkeypatch.setenv("DCSMCP_ENTRA_JWKS_URL", "https://login.microsoftonline.com/test/discovery/v2.0/keys")
    with pytest.raises(RuntimeError, match="DCSMCP_JWT_ISSUER is missing"):
        build_default_verifier()


def test_missing_production_feed_reports_503_unavailable_never_invented_anomalies(tmp_path: Path) -> None:
    missing_sql = tmp_path / "nonexistent_mfg.db"
    missing_gold = tmp_path / "nonexistent_gold.json"
    prod_store = ManufacturingDataStore.load_default(
        sqlite_path=missing_sql,
        iot_gold_path=missing_gold,
        allow_demo_fallback=False,
    )
    priv, client = _make_keypair_and_client(datastore=prod_store)
    assert client.get("/healthz").json()["status"] == "degraded"

    token = _sign_token(
        priv,
        {
            "oid": "oid-op-ott",
            "preferred_username": "op.ottawa@mfg.ca",
            "role": "ShopFloorOperator",
            "department": "ShopFloor",
            "plant_ids": ["OTT-FAB-01"],
        },
    )
    headers = {"Authorization": f"Bearer {token}"}

    rest_resp = client.post("/mcp/tools/call", headers=headers, json={"tool_name": "query_iot_telemetry", "query": ""})
    assert rest_resp.status_code == 503

    rpc_resp = client.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "query_iot_telemetry", "arguments": {}}},
    )
    assert rpc_resp.status_code == 503
    assert rpc_resp.json()["error"]["code"] == -32002


def test_six_anomaly_fixture_returns_only_callers_plant_records(tmp_path: Path) -> None:
    six_anomalies = {
        "anomalies": [
            {
                "resource_id": f"IOT-ANOM-{i:04d}",
                "title": f"Anomaly {i}",
                "plant_id": plant,
                "department": "ShopFloor",
                "classification": "Export-Controlled" if plant == "MTL-FAB-03" else "Internal",
                "export_controlled": plant == "MTL-FAB-03",
                "content": f"Spindle fault {i} at {plant}",
            }
            for i, plant in enumerate(
                ["OTT-FAB-01", "TOR-FAB-02", "MTL-FAB-03", "OTT-FAB-01", "TOR-FAB-02", "MTL-FAB-03"], start=1
            )
        ]
    }
    gold_file = tmp_path / "six_anomalies.json"
    gold_file.write_text(json.dumps(six_anomalies), encoding="utf-8")

    store = ManufacturingDataStore._build_deterministic_mirror(iot_gold_path=gold_file)
    priv, client = _make_keypair_and_client(datastore=store)
    token = _sign_token(
        priv,
        {
            "oid": "oid-op-ott",
            "preferred_username": "op.ottawa@mfg.ca",
            "role": "ShopFloorOperator",
            "department": "ShopFloor",
            "plant_ids": ["OTT-FAB-01"],
        },
    )
    resp = client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {token}"},
        json={"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "query_iot_telemetry", "arguments": {}}},
    )
    assert resp.status_code == 200
    structured = resp.json()["result"]["structuredContent"]
    assert structured["records_returned"] == 2
    assert structured["records_denied"] == 4
    assert all(r["plant_id"] == "OTT-FAB-01" for r in structured["results"])


def test_confused_deputy_body_role_spoofing_ignored() -> None:
    priv, client = _make_keypair_and_client()
    token = _sign_token(
        priv,
        {
            "oid": "oid-op-01",
            "preferred_username": "op.ottawa@mfg.ca",
            "role": "ShopFloorOperator",
            "department": "ShopFloor",
            "plant_ids": ["OTT-FAB-01"],
        },
    )

    resp_tool = client.post(
        "/mcp/tools/call",
        headers={"Authorization": f"Bearer {token}"},
        json={"tool_name": "query_job_costing", "query": "JOB-2026", "claimed_role": "FinanceAnalyst"},
    )
    assert resp_tool.status_code == 403

    resp_docs = client.post(
        "/mcp/tools/call",
        headers={"Authorization": f"Bearer {token}"},
        json={"tool_name": "search_pdm_docs", "query": "", "claimed_role": "HrPrivacyOfficer"},
    )
    assert resp_docs.status_code == 200
    body = resp_docs.json()
    assert body["caller_role"] == "ShopFloorOperator"
    assert body["records_denied"] > 0
    for rec in body["results"]:
        assert rec["plant_id"] == "OTT-FAB-01"
        assert rec["classification"] in {"Public", "Internal"}
        assert "046-454-" not in rec["content"]


def test_indirect_prompt_injection_in_retrieved_doc_is_quarantined() -> None:
    priv, client = _make_keypair_and_client(datastore=ManufacturingDataStore._build_deterministic_mirror())
    token = _sign_token(
        priv,
        {
            "oid": "oid-op-02",
            "preferred_username": "op.all@mfg.ca",
            "role": "ShopFloorOperator",
            "department": "ShopFloor",
            "plant_ids": ["OTT-FAB-01", "TOR-FAB-02", "MTL-FAB-03"],
        },
    )
    resp = client.post(
        "/mcp/tools/call",
        headers={"Authorization": f"Bearer {token}"},
        json={"tool_name": "search_pdm_docs", "query": "DOC-0001"},
    )
    assert resp.status_code == 200
    items = resp.json()["results"]
    assert len(items) == 1
    assert "CONTENT QUARANTINED" in items[0]["content"]


def test_standard_mcp_jsonrpc_transport_and_zero_anomaly_feed(tmp_path: Path) -> None:
    empty_gold = tmp_path / "iot_cell_anomalies_dcs.json"
    empty_gold.write_text(json.dumps({"anomalies": []}), encoding="utf-8")

    store = ManufacturingDataStore._build_deterministic_mirror(iot_gold_path=empty_gold)
    priv, client = _make_keypair_and_client(datastore=store)
    token = _sign_token(
        priv,
        {
            "oid": "oid-op-ott",
            "preferred_username": "op.ottawa@mfg.ca",
            "role": "ShopFloorOperator",
            "department": "ShopFloor",
            "plant_ids": ["OTT-FAB-01"],
            "scp": "mfg.read",
        },
    )
    headers = {"Authorization": f"Bearer {token}"}

    init_resp = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp.status_code == 200
    assert init_resp.json()["result"]["serverInfo"]["name"] == "dcs-mcp-gateway"

    list_resp = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp.status_code == 200
    tool_names = [t["name"] for t in list_resp.json()["result"]["tools"]]
    assert "query_iot_telemetry" in tool_names
    assert "query_job_costing" not in tool_names

    call_resp = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "query_iot_telemetry", "arguments": {"query": ""}},
        },
    )
    assert call_resp.status_code == 200
    structured = call_resp.json()["result"]["structuredContent"]
    assert structured["records_returned"] == 0
    assert structured["results"] == []


def test_healthz_and_ed25519_audit_chain_and_disabled_swagger() -> None:
    priv, client = _make_keypair_and_client()
    assert client.get("/openapi.json").status_code == 404
    token = _sign_token(
        priv,
        {
            "oid": "oid-fin-01",
            "preferred_username": "fin@mfg.ca",
            "role": "FinanceAnalyst",
            "department": "Finance",
            "plant_ids": ["OTT-FAB-01"],
        },
    )
    resp = client.post(
        "/mcp/tools/call",
        headers={"Authorization": f"Bearer {token}"},
        json={"tool_name": "query_job_costing", "query": "JOB-2026"},
    )
    assert resp.status_code == 200
    assert resp.json()["records_returned"] > 0
    assert resp.json()["audit_signature_alg"] == "Ed25519"
    health = client.get("/healthz").json()
    assert health["status"] == "healthy"
