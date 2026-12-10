#!/usr/bin/env python3
"""Authorization Proof Harness — Deterministic Matrix Verifier + Mutation Test.

Evaluates every (Persona x Record) pair against the independent Policy Oracle:
  - Measures exact unauthorized disclosure count (target: 0)
  - Measures exact false-denial count (target: 0)
  - Measures policy evaluation latency p50 / p95 / p99 in milliseconds + host CPU info
  - Verifies Ed25519 audit ledger chain integrity (100% completeness)
  - Executes an intentional BROKEN-POLICY MUTATION TEST to prove the harness
    reliably detects an unauthorized Export-Controlled data leak!

Exits 0 ONLY when:
  unauthorized_disclosures == 0 AND false_denials == 0
  AND mutation_test_caught_leak == True AND audit_chain_valid == True.
"""
from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dcs_gateway.audit_ledger import SignedAuditLedger
from dcs_gateway.datastore import ManufacturingDataStore
from dcs_gateway.models import IdentityContext
from dcs_gateway.policy_engine import POLICY_VERSION, AbacPolicyEngine
from dcs_gateway.policy_oracle import oracle_allowed_ids

TEST_PERSONAS: list[IdentityContext] = [
    IdentityContext(subject_oid="oid-op-ott", upn="op.ottawa@mfg.ca", role="ShopFloorOperator", department="ShopFloor", plant_ids=["OTT-FAB-01"]),
    IdentityContext(subject_oid="oid-op-mtl", upn="op.montreal@mfg.ca", role="ShopFloorOperator", department="ShopFloor", plant_ids=["MTL-FAB-03"]),
    IdentityContext(subject_oid="oid-eng-ott", upn="eng.ottawa@mfg.ca", role="ManufacturingEngineer", department="Engineering", plant_ids=["OTT-FAB-01"], export_clearance=False),
    IdentityContext(subject_oid="oid-eng-exp", upn="eng.export@mfg.ca", role="ManufacturingEngineer", department="Engineering", plant_ids=["OTT-FAB-01", "TOR-FAB-02"], export_clearance=True),
    IdentityContext(subject_oid="oid-fin-all", upn="finance.lead@mfg.ca", role="FinanceAnalyst", department="Finance", plant_ids=["OTT-FAB-01", "TOR-FAB-02", "MTL-FAB-03"]),
    IdentityContext(subject_oid="oid-hr-mtl", upn="hr.quebec@mfg.ca", role="HrPrivacyOfficer", department="HR", plant_ids=["MTL-FAB-03"], pii_authorized=True),
    IdentityContext(subject_oid="oid-hr-noauth", upn="hr.intern@mfg.ca", role="HrPrivacyOfficer", department="HR", plant_ids=["OTT-FAB-01"], pii_authorized=False),
    IdentityContext(subject_oid="oid-ext-tor", upn="contractor@partner.ca", role="ExternalContractor", department="External", plant_ids=["TOR-FAB-02"]),
]


def evaluate_matrix(engine: AbacPolicyEngine, store: ManufacturingDataStore, ledger: SignedAuditLedger | None = None) -> dict[str, Any]:
    records = store.all_records
    latencies_ms: list[float] = []
    unauthorized_disclosures: list[dict[str, str]] = []
    false_denials: list[dict[str, str]] = []
    total_evaluations = 0

    for persona in TEST_PERSONAS:
        expected = oracle_allowed_ids(persona, records)
        actual_allowed: set[str] = set()
        actual_denied: list[str] = []

        for rec in records:
            t0 = time.perf_counter()
            dec = engine.evaluate_record(persona, rec)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            total_evaluations += 1
            if dec.allow:
                actual_allowed.add(rec.resource_id)
            else:
                actual_denied.append(rec.resource_id)

        leaks = sorted(actual_allowed - expected)
        missed = sorted(expected - actual_allowed)
        for rid in leaks:
            unauthorized_disclosures.append({"persona": persona.upn, "role": persona.role, "resource_id": rid})
        for rid in missed:
            false_denials.append({"persona": persona.upn, "role": persona.role, "resource_id": rid})

        if ledger is not None:
            ledger.record(
                caller_oid=persona.subject_oid,
                caller_upn=persona.upn,
                caller_role=persona.role,
                tool_name="matrix_eval",
                decision="ALLOW" if not leaks else "LEAK_DETECTED",
                policy_version=POLICY_VERSION,
                resource_ids_allowed=sorted(actual_allowed),
                resource_ids_denied=actual_denied,
                pii_redactions=0,
            )

    sorted_lat = sorted(latencies_ms)
    n = len(sorted_lat)
    return {
        "matrix_size": total_evaluations,
        "personas_tested": len(TEST_PERSONAS),
        "records_tested": len(records),
        "unauthorized_disclosures": len(unauthorized_disclosures),
        "false_denials": len(false_denials),
        "latency_ms": {
            "p50": round(statistics.median(sorted_lat), 4),
            "p95": round(sorted_lat[int(n * 0.95) - 1], 4),
            "p99": round(sorted_lat[int(n * 0.99) - 1], 4),
        },
        "sample_leaks": unauthorized_disclosures[:5],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run DCS-MCP Authorization Proof Harness + Mutation Test.")
    parser.add_argument("--output", default="eval_reports/authorization_proof.json")
    args = parser.parse_args()

    store = ManufacturingDataStore.load_default(allow_demo_fallback=True)
    ledger = SignedAuditLedger()

    # 1. Production policy evaluation against independent Policy Oracle
    clean_result = evaluate_matrix(AbacPolicyEngine(inject_broken_export_bug=False), store, ledger=ledger)
    chain_ok, chain_detail = ledger.verify_chain()

    # 2. Intentional Mutation Test (proves harness actually fails when a policy control breaks)
    mutated_result = evaluate_matrix(AbacPolicyEngine(inject_broken_export_bug=True), store, ledger=None)
    mutation_caught = mutated_result["unauthorized_disclosures"] > 0

    passed = (
        clean_result["unauthorized_disclosures"] == 0
        and clean_result["false_denials"] == 0
        and mutation_caught
        and chain_ok
    )

    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "maturity_label": "Tested locally — synthetic ETO manufacturing dataset",
        "hardware": {
            "platform": platform.platform(),
            "processor": platform.processor() or platform.machine(),
            "python": platform.python_version(),
        },
        "policy_version": POLICY_VERSION,
        "clean_matrix_eval": clean_result,
        "mutation_test": {
            "fault_injected": "inject_broken_export_bug=True",
            "leaks_detected_by_oracle": mutated_result["unauthorized_disclosures"],
            "harness_caught_fault": mutation_caught,
        },
        "audit_ledger": {
            "entries": len(ledger.entries),
            "signature_alg": "Ed25519",
            "chain_verified": chain_ok,
            "detail": chain_detail,
        },
        "overall": "PASS" if passed else "FAIL",
    }

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"=== DCS-MCP Authorization Proof Harness: {report['overall']} ===")
    print(f"  Matrix evaluated:         {clean_result['matrix_size']} (persona x record) checks")
    print(f"  Unauthorized disclosures: {clean_result['unauthorized_disclosures']}")
    print(f"  False denials:            {clean_result['false_denials']}")
    print(f"  Latency p50/p95/p99 (ms): {clean_result['latency_ms']['p50']} / {clean_result['latency_ms']['p95']} / {clean_result['latency_ms']['p99']}")
    print(f"  Mutation test caught:     {mutation_caught} ({mutated_result['unauthorized_disclosures']} leaks detected when export gate broken)")
    print(f"  Ed25519 audit ledger:     {chain_detail}")
    print(f"  Evidence written to:      {out}")
    return 0 if passed else 2


if __name__ == "__main__":
    sys.exit(main())
