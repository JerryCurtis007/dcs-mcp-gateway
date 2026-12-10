from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from dcs_gateway.audit_ledger import SignedAuditLedger
from dcs_gateway.auth import JwtIdentityVerifier
from dcs_gateway.datastore import ManufacturingDataStore
from dcs_gateway.mcp_server import create_app
from scripts.audit_pqc_cbom import VALID_CDX_PRIMITIVES, build_cyclonedx_cbom, classify_asset


def _setup_client(*, pqc_hybrid_mode: bool = False) -> tuple[rsa.RSAPrivateKey, TestClient]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    verifier = JwtIdentityVerifier(audience="api://dcs-mcp-gateway", local_public_key_pem=pub_pem)
    ledger = SignedAuditLedger(pqc_hybrid_mode=pqc_hybrid_mode)
    app = create_app(
        verifier=verifier,
        datastore=ManufacturingDataStore._build_deterministic_mirror(),
        ledger=ledger,
    )
    return priv, TestClient(app)


def _sign(priv: rsa.RSAPrivateKey, claims: dict[str, Any]) -> str:
    payload = {
        "sub": claims["oid"],
        "aud": "api://dcs-mcp-gateway",
        "exp": int(time.time()) + 300,
        "scp": "mfg.read",
        **claims,
    }
    return jwt.encode(payload, priv, algorithm="RS256")


def test_entra_agent_id_without_human_sponsor_fails_closed() -> None:
    priv, client = _setup_client()
    orphan_agent_token = _sign(
        priv,
        {
            "oid": "oid-op-ott",
            "preferred_username": "op.ottawa@mfg.ca",
            "role": "ShopFloorOperator",
            "department": "ShopFloor",
            "plant_ids": ["OTT-FAB-01"],
            "agent_id": "agent-shopfloor-copilot-01",
        },
    )
    resp = client.post(
        "/mcp/tools/call",
        headers={"Authorization": f"Bearer {orphan_agent_token}"},
        json={"tool_name": "query_iot_telemetry", "query": "SpindleTemp"},
    )
    assert resp.status_code == 401
    assert "agent_sponsor_oid" in resp.json()["detail"]


def test_entra_agent_id_queries_iot_telemetry_with_plant_and_export_abac() -> None:
    priv, client = _setup_client(pqc_hybrid_mode=True)
    agent_token = _sign(
        priv,
        {
            "oid": "oid-op-ott",
            "preferred_username": "op.ottawa@mfg.ca",
            "role": "ShopFloorOperator",
            "department": "ShopFloor",
            "plant_ids": ["OTT-FAB-01"],
            "agent_id": "agent-shopfloor-copilot-01",
            "agent_blueprint_id": "bp-mfg-ops-v2",
            "agent_sponsor_oid": "oid-plant-mgr-ott",
        },
    )
    resp = client.post(
        "/mcp/tools/call",
        headers={"Authorization": f"Bearer {agent_token}"},
        json={"tool_name": "query_iot_telemetry", "query": "FAULT_OVERHEAT"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["auth_mode"] == "entra_agent_id_obo"
    assert body["agent_id"] == "agent-shopfloor-copilot-01"
    assert body["records_returned"] > 0
    assert body["records_denied"] > 0
    assert "Ed25519+" in body["audit_signature_alg"]
    for item in body["results"]:
        assert item["plant_id"] == "OTT-FAB-01"
        assert item["classification"] != "Export-Controlled"


def test_hybrid_pqc_audit_ledger_detects_tampering() -> None:
    ledger = SignedAuditLedger(pqc_hybrid_mode=True)
    entry = ledger.record(
        caller_oid="oid-eng-exp",
        caller_upn="eng.export@mfg.ca",
        caller_role="ManufacturingEngineer",
        tool_name="query_iot_telemetry",
        decision="ALLOW",
        policy_version="abac-v0.2.0",
        resource_ids_allowed=["IOT-ANOM-0003"],
        resource_ids_denied=[],
        pii_redactions=0,
    )
    assert "pqc_signature_b64" in entry
    ok, _ = ledger.verify_chain()
    assert ok is True

    ledger._entries[0]["pqc_signature_b64"] = "AAAA"
    ok_after, reason = ledger.verify_chain()
    assert ok_after is False
    assert "Hybrid PQC" in reason


def test_two_concurrent_gateway_instances_restart_and_key_rotation_verify_in_one_chain(tmp_path: Path) -> None:
    shared_db = tmp_path / "shared_audit.db"
    key_a = tmp_path / "replica_a.pem"
    key_b = tmp_path / "replica_b.pem"
    key_rotated = tmp_path / "rotated_v2.pem"

    replica1 = SignedAuditLedger(key_path=key_a, key_id="key-replica-a-v1", db_path=shared_db)  # gitleaks:allow
    replica2 = SignedAuditLedger(key_path=key_b, key_id="key-replica-b-v1", db_path=shared_db)  # gitleaks:allow

    def write_batch(instance: SignedAuditLedger, prefix: str) -> None:
        for i in range(10):
            instance.record(
                caller_oid=f"{prefix}-{i}",
                caller_upn=f"{prefix}.{i}@mfg.ca",
                caller_role="ShopFloorOperator",
                tool_name="search_pdm_docs",
                decision="ALLOW",
                policy_version="abac-v0.2.0",
                resource_ids_allowed=["DOC-0001"],
                resource_ids_denied=[],
                pii_redactions=0,
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(write_batch, replica1, "rep1")
        f2 = pool.submit(write_batch, replica2, "rep2")
        f1.result()
        f2.result()

    # Both instances restart; one retains key_a, the other rotates to a brand-new signing key
    restarted1 = SignedAuditLedger(key_path=key_a, key_id="key-replica-a-v1", db_path=shared_db)  # gitleaks:allow
    rotated2 = SignedAuditLedger(key_path=key_rotated, key_id="key-rotated-v2", db_path=shared_db)  # gitleaks:allow

    restarted1.record(
        caller_oid="post-restart-1",
        caller_upn="restart1@mfg.ca",
        caller_role="FinanceAnalyst",
        tool_name="query_job_costing",
        decision="ALLOW",
        policy_version="abac-v0.2.0",
        resource_ids_allowed=["COST-JOB-2026-0001"],
        resource_ids_denied=[],
        pii_redactions=0,
    )
    rotated2.record(
        caller_oid="post-rotation-2",
        caller_upn="rotated2@mfg.ca",
        caller_role="FinanceAnalyst",
        tool_name="query_job_costing",
        decision="ALLOW",
        policy_version="abac-v0.2.0",
        resource_ids_allowed=["COST-JOB-2026-0002"],
        resource_ids_denied=[],
        pii_redactions=0,
    )

    assert len(rotated2.entries) == 22
    ok, detail = rotated2.verify_chain()
    assert ok is True, detail


def test_audit_ledger_and_real_feeds_survive_replica_replacement_on_mounted_volume(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Simulates Container App replica replacement backed by persistent /mnt/dcsdata Azure Files SMB volume."""
    mnt_dir = tmp_path / "mnt_dcsdata"
    mnt_dir.mkdir(parents=True, exist_ok=True)

    # 1. Populate real canonical SQLite + Gold IoT feeds on the persistent mount (DCSMCP_DEMO_MODE=false)
    sql_path = mnt_dir / "mfg_canonical.db"
    conn = sqlite3.connect(sql_path)
    conn.execute(
        "CREATE TABLE PdmDocuments (DocId TEXT, Title TEXT, PlantId TEXT, Department TEXT, "
        "Classification TEXT, ExportControlled INTEGER, SummaryText TEXT)"
    )
    conn.execute(
        "INSERT INTO PdmDocuments VALUES ('DOC-LIVE-01', 'Ottawa Duct Spec', 'OTT-FAB-01', 'ShopFloor', 'Internal', 0, 'Released spec')"
    )
    conn.execute(
        "CREATE TABLE JobCosting (JobNum TEXT, PlantId TEXT, MachineLine TEXT, EstimatedMaterialCad REAL, "
        "ActualMaterialCad REAL, ScrapPct REAL, MarginImpactCad REAL, Classification TEXT)"
    )
    conn.execute(
        "CREATE TABLE EmployeesPii (EmployeeId TEXT, FullName TEXT, PlantId TEXT, Department TEXT, "
        "Email TEXT, SyntheticSin TEXT, SyntheticRamq TEXT, HourlyRateCad REAL, Classification TEXT)"
    )
    conn.commit()
    conn.close()

    gold_path = mnt_dir / "iot_cell_anomalies_dcs.json"
    gold_path.write_text(
        json.dumps(
            {
                "anomalies": [
                    {
                        "resource_id": "IOT-LIVE-0001",
                        "title": "Ottawa Spindle Overheat",
                        "plant_id": "OTT-FAB-01",
                        "department": "ShopFloor",
                        "classification": "Internal",
                        "export_controlled": False,
                        "content": "SpindleTemp=91.4C on PrimaPower-ShearGenius-OTT-01",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    audit_db = mnt_dir / "dcs_audit_ledger.db"
    audit_key = mnt_dir / "audit_signing_key.pem"
    monkeypatch.setenv("DCSMCP_DEMO_MODE", "false")
    monkeypatch.setenv("DCSMCP_SHARED_DB_PATH", str(sql_path))
    monkeypatch.setenv("DCSMCP_IOT_GOLD_PATH", str(gold_path))
    monkeypatch.setenv("DCSMCP_AUDIT_DB_PATH", str(audit_db))
    monkeypatch.setenv("DCSMCP_AUDIT_KEY_PATH", str(audit_key))
    monkeypatch.setenv("DCSMCP_AUDIT_JOURNAL_MODE", "DELETE")

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    verifier = JwtIdentityVerifier(audience="api://dcs-mcp-gateway", local_public_key_pem=pub_pem)
    token = _sign(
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

    # 2. Replica 1 handles a live MCP JSON-RPC call against mounted feeds and records audit entry #1
    replica1_app = create_app(verifier=verifier)
    replica1_client = TestClient(replica1_app)
    r1_health = replica1_client.get("/healthz").json()
    assert r1_health["status"] == "healthy"
    assert r1_health["demo_mode"] is False
    r1_kid = r1_health["audit_signing_key_id"]

    r1_call = replica1_client.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "query_iot_telemetry", "arguments": {}}},
    )
    assert r1_call.status_code == 200
    assert r1_call.json()["result"]["structuredContent"]["records_returned"] == 1
    assert len(replica1_app.state.audit_ledger.entries) == 1

    # 3. Simulate full Container App replica replacement: discard Replica 1, boot brand-new Replica 2
    del replica1_client, replica1_app
    replica2_app = create_app(verifier=verifier)
    replica2_client = TestClient(replica2_app)
    r2_health = replica2_client.get("/healthz").json()
    assert r2_health["status"] == "healthy"
    assert r2_health["demo_mode"] is False
    assert r2_health["audit_signing_key_id"] == r1_kid

    # Entry written BEFORE replacement MUST still exist and verify on Replica 2
    ok_before, detail_before = replica2_app.state.audit_ledger.verify_chain()
    assert ok_before is True, detail_before
    assert len(replica2_app.state.audit_ledger.entries) == 1

    # Replica 2 appends entry #2 -> both pre-replacement and post-replacement entries verify in one chain
    r2_call = replica2_client.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_pdm_docs", "arguments": {}}},
    )
    assert r2_call.status_code == 200
    assert r2_call.json()["result"]["structuredContent"]["records_returned"] == 1
    assert len(replica2_app.state.audit_ledger.entries) == 2
    ok_after, detail_after = replica2_app.state.audit_ledger.verify_chain()
    assert ok_after is True, detail_after


def test_pqc_classifier_evaluates_functions_separately_and_avoids_aes_sha_false_positives() -> None:
    # 1. Classical ECDHE/RSA paired with AES-256 and SHA-384 MUST be flagged for migration (not masked by AES-256/SHA-384!)
    tls_classical = classify_asset(
        {
            "asset_id": "tls-ecdhe-rsa-sha384",
            "cloud": "Azure",
            "service": "Azure Front Door",
            "purpose": "External HTTPS ingress",
            "algorithm": "TLS1.2-ECDHE-RSA-AES-256-GCM-SHA-384",
            "key_type": "tls-transport",
            "data_confidentiality_years": 10,
            "estimated_migration_years": 2,
            "internet_exposed": True,
            "criticality": "CRITICAL",
        }
    )
    assert tls_classical["quantum_safe"] is False
    assert tls_classical["itsm_40_001_tier"] == "ITSM.40.001_PRIORITY_2031"
    assert tls_classical["function_assessment"]["key_establishment"] == "quantum_vulnerable"
    assert tls_classical["function_assessment"]["signature_auth"] == "quantum_vulnerable"
    assert tls_classical["function_assessment"]["symmetric_protection"] == "quantum_safe"
    assert tls_classical["nist_quantum_security_level"] == 0

    # 2. ML-DSA-65 -> identified as post-quantum signature at NIST Level 3
    mldsa = classify_asset(
        {
            "asset_id": "aws-kms-mldsa65",
            "cloud": "AWS",
            "service": "AWS KMS",
            "purpose": "Root audit signing",
            "algorithm": "ML-DSA-65",
            "key_type": "pqc-signature",
            "data_confidentiality_years": 20,
            "estimated_migration_years": 0,
            "internet_exposed": False,
            "criticality": "HIGH",
        }
    )
    assert mldsa["quantum_safe"] is True
    assert mldsa["cdx_primitive"] == "signature"
    assert mldsa["function_assessment"]["signature_auth"] == "quantum_safe"
    assert mldsa["function_assessment"]["key_establishment"] == "not_applicable"
    assert mldsa["nist_quantum_security_level"] == 3

    # 3. AES-256 symmetric wrap -> NIST Level 5 symmetric only, makes NO claim about key exchange
    aes_wrap = classify_asset(
        {
            "asset_id": "az-kv-aes256-wrap",
            "cloud": "Azure",
            "service": "Azure Key Vault HSM",
            "purpose": "At-rest symmetric key wrap",
            "algorithm": "AES-256-GCM",
            "key_type": "symmetric-wrap",
            "data_confidentiality_years": 15,
            "estimated_migration_years": 0,
            "internet_exposed": False,
            "criticality": "HIGH",
        }
    )
    assert aes_wrap["quantum_safe"] is True
    assert aes_wrap["nist_quantum_security_level"] == 5
    assert aes_wrap["function_assessment"]["key_establishment"] == "not_applicable"
    assert "no claim about transport key exchange" in aes_wrap["recommended_remediation"]

    # 4. TLS connection listing ONLY AES-256 without KEX/auth details -> reported UNKNOWN_INCOMPLETE_SPEC
    incomplete_tls = classify_asset(
        {
            "asset_id": "incomplete-tls-aes-only",
            "cloud": "Azure",
            "service": "Custom Gateway",
            "purpose": "TLS connection with missing KEX details",
            "algorithm": "AES-256-GCM",
            "key_type": "tls-transport",
            "data_confidentiality_years": 10,
            "estimated_migration_years": 1,
            "internet_exposed": True,
            "criticality": "HIGH",
        }
    )
    assert incomplete_tls["quantum_safe"] is False
    assert incomplete_tls["itsm_40_001_tier"] == "UNKNOWN_INCOMPLETE_SPEC"
    assert incomplete_tls["function_assessment"]["key_establishment"] == "unknown"
    assert incomplete_tls["nist_quantum_security_level"] is None

    # 5. Static RSA TLS & hybrid-KEM with classical ECDSA MUST be flagged vulnerable (never masked!)
    static_rsa_tls = classify_asset(
        {
            "asset_id": "tls-static-rsa",
            "cloud": "Azure",
            "service": "Legacy Gateway",
            "purpose": "Legacy TLS 1.2 static RSA",
            "algorithm": "TLS1.2-RSA-AES-256-GCM-SHA-384",
            "key_type": "tls-transport",
            "data_confidentiality_years": 10,
            "estimated_migration_years": 1,
            "internet_exposed": True,
            "criticality": "HIGH",
        }
    )
    assert static_rsa_tls["quantum_safe"] is False
    assert static_rsa_tls["function_assessment"]["key_establishment"] == "quantum_vulnerable"
    assert static_rsa_tls["function_assessment"]["signature_auth"] == "quantum_vulnerable"
    assert static_rsa_tls["nist_quantum_security_level"] == 0

    mixed_kem_ecdsa = classify_asset(
        {
            "asset_id": "mlkem-with-ecdsa",
            "cloud": "Azure",
            "service": "Hybrid Endpoint",
            "purpose": "ML-KEM-768 paired with classical ECDSA",
            "algorithm": "ML-KEM-768-ECDSA-P256",
            "key_type": "kem",
            "data_confidentiality_years": 10,
            "estimated_migration_years": 1,
            "internet_exposed": True,
            "criticality": "HIGH",
        }
    )
    assert mixed_kem_ecdsa["quantum_safe"] is False
    assert mixed_kem_ecdsa["function_assessment"]["key_establishment"] == "quantum_safe"
    assert mixed_kem_ecdsa["function_assessment"]["signature_auth"] == "quantum_vulnerable"
    assert mixed_kem_ecdsa["nist_quantum_security_level"] == 0

    # 6. ECDHE with missing sig spec -> known KEX vulnerability takes precedence over unknown sig
    ecdhe_missing_sig = classify_asset(
        {
            "asset_id": "tls-ecdhe-nosig",
            "cloud": "Azure",
            "service": "Edge Proxy",
            "purpose": "TLS with ECDHE and unspecified cert sig",
            "algorithm": "TLS1.3-ECDHE-P256-AES-256-GCM",
            "key_type": "tls-transport",
            "data_confidentiality_years": 10,
            "estimated_migration_years": 1,
            "internet_exposed": True,
            "criticality": "HIGH",
        }
    )
    assert ecdhe_missing_sig["quantum_safe"] is False
    assert ecdhe_missing_sig["itsm_40_001_tier"] == "ITSM.40.001_PRIORITY_2031"
    assert ecdhe_missing_sig["function_assessment"]["key_establishment"] == "quantum_vulnerable"
    assert ecdhe_missing_sig["function_assessment"]["signature_auth"] == "unknown"
    assert ecdhe_missing_sig["nist_quantum_security_level"] == 0


def test_itsm_40_001_cyclonedx_cbom_is_schema_clean_and_emits_companion_benchmark(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    dump_path = repo_root / "eval" / "dumps" / "multicloud_crypto_inventory_dump.json"
    out_cbom = tmp_path / "cbom.cdx.json"
    cbom = build_cyclonedx_cbom(dump_path, out_cbom, benchmark_iters=25)

    allowed_top_level = {"bomFormat", "specVersion", "serialNumber", "version", "metadata", "components"}
    assert set(cbom.keys()) == allowed_top_level
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"

    for comp in cbom["components"]:
        prim = comp["cryptoProperties"]["algorithmProperties"]["primitive"]
        assert prim in VALID_CDX_PRIMITIVES, f"Non-schema primitive: {prim}"

    props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    assert props["summary.total_assets"] == "6"
    assert props["summary.quantum_safe"] == "2"
    assert props["summary.priority_2031"] == "3"
    assert props["summary.standard_2035"] == "1"
    assert props["summary.unknown_incomplete"] == "0"
    assert props["pqc.mtu.hybrid_mldsa65_tcp_segments"] == "3"

    bench_path = out_cbom.with_name(f"{out_cbom.stem}.benchmark.json")
    assert bench_path.exists()
    bench = json.loads(bench_path.read_text(encoding="utf-8"))
    assert bench["summary"]["total_assets"] == 6
