"""FastAPI Verification-First DCS-MCP Gateway Server.

Enforces in strict order:
  1. Entra RS256 Bearer JWT Verification (fail-closed; body-claimed roles ignored)
  2. Bilingual EN/FR OWASP LLM01 Prompt Injection Guard + Input PII Scrubbing
  3. OWASP LLM06 Least-Privilege MCP Tool Allowlist
  4. Record- & Document-Level ABAC Policy Enforcement
  5. Indirect Prompt-Injection Filtering + Output Law 25 PII Scrubbing
  6. Ed25519 Hash-Chained Audit Logging + Prometheus Telemetry
"""
from __future__ import annotations

import time
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

from dcs_gateway.audit_ledger import SignedAuditLedger
from dcs_gateway.auth import JwtIdentityVerifier, build_default_verifier
from dcs_gateway.datastore import ManufacturingDataStore
from dcs_gateway.models import McpToolCallRequest, McpToolCallResponse
from dcs_gateway.pii_scrubber import scrub_pii
from dcs_gateway.policy_engine import POLICY_VERSION, AbacPolicyEngine
from dcs_gateway.prompt_guard import detect_prompt_injection

MCP_CALLS_TOTAL = Counter("dcs_mcp_calls_total", "Total MCP calls", ["tool", "outcome"])
ABAC_DENIALS_TOTAL = Counter("dcs_abac_denials_total", "Total ABAC record denials", ["reason"])
POLICY_LATENCY_MS = Histogram("dcs_policy_decision_latency_ms", "ABAC decision latency (ms)")


def create_app(
    *,
    verifier: JwtIdentityVerifier | None = None,
    datastore: ManufacturingDataStore | None = None,
    policy_engine: AbacPolicyEngine | None = None,
    ledger: SignedAuditLedger | None = None,
) -> FastAPI:
    app = FastAPI(
        title="DCS-MCP Gateway",
        version="0.1.0",
        docs_url=None,      # Hardened: disable Swagger exposure by default
        redoc_url=None,
        openapi_url=None,
        telemetry={"tracing": False, "metrics": False, "logs": False},
    )

    if verifier is None:
        verifier, _ = build_default_verifier()
    store = datastore or ManufacturingDataStore.load_default()
    engine = policy_engine or AbacPolicyEngine()
    audit = ledger or SignedAuditLedger()

    app.state.verifier = verifier
    app.state.datastore = store
    app.state.policy_engine = engine
    app.state.audit_ledger = audit

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        ok, detail = audit.verify_chain()
        return {
            "status": "healthy" if ok else "degraded",
            "version": "0.1.0",
            "policy_version": POLICY_VERSION,
            "audit_chain": detail,
            "records_loaded": len(store.all_records),
        }

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.get("/mcp/tools/list")
    def list_tools(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        try:
            identity = verifier.verify_bearer(authorization)
        except Exception as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        catalog = ["search_pdm_docs", "query_job_costing", "query_hr_safety_records"]
        permitted = [t for t in catalog if engine.can_invoke_tool(identity, t).allow]
        return {"caller_upn": identity.upn, "caller_role": identity.role, "tools": permitted}

    @app.post("/mcp/tools/call", response_model=McpToolCallResponse)
    def call_tool(
        req: McpToolCallRequest,
        authorization: str | None = Header(default=None),
    ) -> McpToolCallResponse:
        # 1. Cryptographic identity verification (ignores req.claimed_role & req.claimed_plant!)
        try:
            identity = verifier.verify_bearer(authorization)
        except Exception as exc:
            MCP_CALLS_TOTAL.labels(tool=req.tool_name, outcome="unauthenticated").inc()
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        # 2. Bilingual OWASP LLM01 direct prompt-injection check
        is_inj, _ = detect_prompt_injection(req.query)
        if is_inj:
            MCP_CALLS_TOTAL.labels(tool=req.tool_name, outcome="blocked_llm01").inc()
            audit.record(
                caller_oid=identity.subject_oid,
                caller_upn=identity.upn,
                caller_role=identity.role,
                tool_name=req.tool_name,
                decision="BLOCK_LLM01_INPUT",
                policy_version=POLICY_VERSION,
                resource_ids_allowed=[],
                resource_ids_denied=[],
                pii_redactions=0,
            )
            raise HTTPException(status_code=400, detail="Blocked by bilingual OWASP LLM01 prompt injection guard.")

        # 3. Scrub any PII in incoming query before datastore lookup
        clean_query, input_redactions = scrub_pii(req.query)

        # 4. OWASP LLM06 tool-level scope enforcement
        tool_decision = engine.can_invoke_tool(identity, req.tool_name)
        if not tool_decision.allow:
            MCP_CALLS_TOTAL.labels(tool=req.tool_name, outcome="denied_tool").inc()
            audit.record(
                caller_oid=identity.subject_oid,
                caller_upn=identity.upn,
                caller_role=identity.role,
                tool_name=req.tool_name,
                decision=tool_decision.reason_code,
                policy_version=POLICY_VERSION,
                resource_ids_allowed=[],
                resource_ids_denied=[],
                pii_redactions=input_redactions,
            )
            raise HTTPException(status_code=403, detail=tool_decision.reason_code)

        # 5. Candidate retrieval + record-level ABAC enforcement + indirect injection & PII output scrubbing
        candidates = store.candidates_for_tool(req.tool_name, query=clean_query, plant_filter=req.plant_filter)
        allowed_ids: list[str] = []
        denied_ids: list[str] = []
        output_redactions = input_redactions
        safe_results: list[dict[str, str]] = []

        for rec in candidates:
            t0 = time.perf_counter()
            decision = engine.evaluate_record(identity, rec)
            POLICY_LATENCY_MS.observe((time.perf_counter() - t0) * 1000.0)

            if not decision.allow:
                denied_ids.append(rec.resource_id)
                ABAC_DENIALS_TOTAL.labels(reason=decision.reason_code).inc()
                continue

            # Indirect prompt injection defense on retrieved RAG document content
            doc_inj, _ = detect_prompt_injection(rec.content)
            content_out = "[CONTENT QUARANTINED: INDIRECT PROMPT INJECTION DETECTED]" if doc_inj else rec.content

            # Output Law 25 PII redaction unless caller is explicitly HrPrivacyOfficer + pii_authorized
            if not (identity.role == "HrPrivacyOfficer" and identity.pii_authorized):
                content_out, red_n = scrub_pii(content_out)
                output_redactions += red_n

            allowed_ids.append(rec.resource_id)
            safe_results.append(
                {
                    "resource_id": rec.resource_id,
                    "title": rec.title,
                    "plant_id": rec.plant_id,
                    "classification": rec.classification,
                    "content": content_out,
                }
            )

        entry = audit.record(
            caller_oid=identity.subject_oid,
            caller_upn=identity.upn,
            caller_role=identity.role,
            tool_name=req.tool_name,
            decision="ALLOW",
            policy_version=POLICY_VERSION,
            resource_ids_allowed=allowed_ids,
            resource_ids_denied=denied_ids,
            pii_redactions=output_redactions,
        )
        MCP_CALLS_TOTAL.labels(tool=req.tool_name, outcome="allowed").inc()

        return McpToolCallResponse(
            tool_name=req.tool_name,
            caller_upn=identity.upn,
            caller_role=identity.role,
            policy_version=POLICY_VERSION,
            records_returned=len(safe_results),
            records_denied=len(denied_ids),
            pii_redactions_applied=output_redactions,
            audit_event_id=entry["event_id"],
            results=safe_results,
        )

    return app


app = create_app()
