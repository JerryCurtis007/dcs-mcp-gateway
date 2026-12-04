from __future__ import annotations

import time
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from dcs_gateway.auth import JwtIdentityVerifier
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
    app = create_app(verifier=verifier, datastore=datastore or ManufacturingDataStore.load_default())
    return priv, TestClient(app)


def _sign_token(priv: rsa.RSAPrivateKey, claims: dict[str, Any]) -> str:
    payload = {
        "sub": claims["oid"],
        "aud": "api://dcs-mcp-gateway",
        "exp": int(time.time()) + 300,
        **claims,
    }
    return jwt.encode(payload, priv, algorithm="RS256")


def test_missing_jwt_fails_closed_with_401() -> None:
    _, client = _make_keypair_and_client()
    resp = client.post("/mcp/tools/call", json={"tool_name": "search_pdm_docs", "query": "duct"})
    assert resp.status_code == 401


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

    # Operator spoofs FinanceAnalyst in body and tries to invoke query_job_costing -> MUST 403
    resp_tool = client.post(
        "/mcp/tools/call",
        headers={"Authorization": f"Bearer {token}"},
        json={"tool_name": "query_job_costing", "query": "JOB-2026", "claimed_role": "FinanceAnalyst"},
    )
    assert resp_tool.status_code == 403

    # Operator searches PDM docs spoofing HrPrivacyOfficer -> receives ONLY OTT-FAB-01 Public/ShopFloor docs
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
