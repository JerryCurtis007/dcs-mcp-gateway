from __future__ import annotations

from dcs_gateway.audit_ledger import SignedAuditLedger


def test_ed25519_audit_ledger_verifies_valid_chain_and_detects_tampering() -> None:
    ledger = SignedAuditLedger()
    ledger.record(
        caller_oid="oid-1",
        caller_upn="eng@mfg.ca",
        caller_role="ManufacturingEngineer",
        tool_name="search_pdm_docs",
        decision="ALLOW",
        policy_version="abac-v0.1.0",
        resource_ids_allowed=["DOC-0002"],
        resource_ids_denied=["DOC-0010"],
        pii_redactions=0,
    )
    ledger.record(
        caller_oid="oid-2",
        caller_upn="op@mfg.ca",
        caller_role="ShopFloorOperator",
        tool_name="query_job_costing",
        decision="DENY_EXCESSIVE_AGENCY_TOOL",
        policy_version="abac-v0.1.0",
        resource_ids_allowed=[],
        resource_ids_denied=[],
        pii_redactions=0,
    )

    ok, detail = ledger.verify_chain()
    assert ok is True
    assert "Verified 2" in detail

    # Tamper with first entry after signing -> verification MUST fail
    ledger._entries[0]["decision"] = "ALLOW_TAMPERED"
    ok_after, reason = ledger.verify_chain()
    assert ok_after is False
    assert "Tampered" in reason
