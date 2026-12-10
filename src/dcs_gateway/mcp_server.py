"""FastAPI Verification-First DCS-MCP Gateway Server.

Supports BOTH:
  - Standard MCP Streamable HTTP JSON-RPC 2.0 transport (`POST /mcp`: initialize, tools/list, tools/call, ping)
  - Direct REST diagnostic routes (`GET /mcp/tools/list`, `POST /mcp/tools/call`)

Enforces in strict order on EVERY tool request:
  1. Entra RS256 Bearer JWT + Agent ID Sponsor Verification (fail-closed; body-claimed roles ignored)
  2. Bilingual EN/FR OWASP LLM01 Prompt Injection Guard + Input PII Scrubbing
  3. OWASP LLM06 Least-Privilege MCP Tool Allowlist + Delegated Scope (`scp`) Check
  4. Record- & Document-Level ABAC Policy Enforcement
  5. Indirect Prompt-Injection Filtering + Output Law 25 PII Scrubbing
  6. Ed25519 / Hybrid PQC Hash-Chained Audit Logging + Prometheus Telemetry
"""
from __future__ import annotations

import json
import os
import time
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

from dcs_gateway.audit_ledger import SignedAuditLedger
from dcs_gateway.auth import JwtIdentityVerifier, build_default_verifier
from dcs_gateway.datastore import DataSourceUnavailableError, ManufacturingDataStore
from dcs_gateway.models import McpToolCallRequest, McpToolCallResponse
from dcs_gateway.pii_scrubber import scrub_pii
from dcs_gateway.policy_engine import POLICY_VERSION, AbacPolicyEngine
from dcs_gateway.prompt_guard import detect_prompt_injection

MCP_PROTOCOL_VERSION = "2025-03-26"
MCP_CALLS_TOTAL = Counter("dcs_mcp_calls_total", "Total MCP calls", ["tool", "outcome"])
ABAC_DENIALS_TOTAL = Counter("dcs_abac_denials_total", "Total ABAC record denials", ["reason"])
POLICY_LATENCY_MS = Histogram("dcs_policy_decision_latency_ms", "ABAC decision latency (ms)")

TOOL_DEFINITIONS: dict[str, dict[str, Any]] = {
    "search_pdm_docs": {
        "name": "search_pdm_docs",
        "description": "Search plant-scoped SOLIDWORKS PDM engineering documents under pre-retrieval ABAC.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search keywords"},
                "plant_filter": {"type": "string", "description": "Optional plant ID filter (e.g., OTT-FAB-01)"},
            },
            "additionalProperties": False,
        },
    },
    "query_job_costing": {
        "name": "query_job_costing",
        "description": "Query Confidential-Finance manufacturing job costing records (FinanceAnalyst role required).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Job number or search keywords"},
                "plant_filter": {"type": "string", "description": "Optional plant ID filter"},
            },
            "additionalProperties": False,
        },
    },
    "query_hr_safety_records": {
        "name": "query_hr_safety_records",
        "description": "Query Quebec Law 25 HR safety records (HrPrivacyOfficer with pii_authorized required).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search keywords"},
                "plant_filter": {"type": "string", "description": "Optional plant ID filter"},
            },
            "additionalProperties": False,
        },
    },
    "query_iot_telemetry": {
        "name": "query_iot_telemetry",
        "description": "Query Gold shop-floor CNC machine anomaly alerts under plant and export-control ABAC.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Machine, job, or fault keywords"},
                "plant_filter": {"type": "string", "description": "Optional plant ID filter"},
            },
            "additionalProperties": False,
        },
    },
}


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def create_app(
    *,
    verifier: JwtIdentityVerifier | None = None,
    datastore: ManufacturingDataStore | None = None,
    policy_engine: AbacPolicyEngine | None = None,
    ledger: SignedAuditLedger | None = None,
) -> FastAPI:
    app = FastAPI(
        title="DCS-MCP Gateway",
        version="0.3.0",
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

    def _execute_tool_call(
        req: McpToolCallRequest,
        authorization: str | None,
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

        # 4. OWASP LLM06 tool-level allowlist & delegated scope enforcement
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
        try:
            candidates = store.candidates_for_tool(req.tool_name, query=clean_query, plant_filter=req.plant_filter)
        except DataSourceUnavailableError as exc:
            MCP_CALLS_TOTAL.labels(tool=req.tool_name, outcome="datasource_unavailable").inc()
            audit.record(
                caller_oid=identity.subject_oid,
                caller_upn=identity.upn,
                caller_role=identity.role,
                tool_name=req.tool_name,
                decision="DATA_SOURCE_UNAVAILABLE",
                policy_version=POLICY_VERSION,
                resource_ids_allowed=[],
                resource_ids_denied=[],
                pii_redactions=input_redactions,
            )
            raise HTTPException(status_code=503, detail=str(exc)) from exc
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
            audit_signature_alg=entry["signature_alg"],
            auth_mode=identity.auth_mode,
            agent_id=identity.agent_id,
            results=safe_results,
        )

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        ok, detail = audit.verify_chain()
        healthy = ok and store.is_healthy
        return {
            "status": "healthy" if healthy else "degraded",
            "version": "0.3.0",
            "policy_version": POLICY_VERSION,
            "mcp_protocol_version": MCP_PROTOCOL_VERSION,
            "demo_mode": store.demo_mode,
            "datastore_healthy": store.is_healthy,
            "unavailable_sources": store.unavailable_reasons,
            "audit_signature_alg": audit.signature_alg,
            "audit_signing_key_id": audit.signing_key_id,
            "audit_chain": detail,
            "records_loaded": len(store.all_records),
        }

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.post("/mcp")
    async def mcp_jsonrpc_endpoint(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> Response:
        """Standard MCP Streamable HTTP JSON-RPC 2.0 endpoint."""
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(_jsonrpc_error(None, -32700, "Parse error: invalid JSON"), status_code=400)

        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0" or "method" not in body:
            return JSONResponse(
                _jsonrpc_error(body.get("id") if isinstance(body, dict) else None, -32600, "Invalid JSON-RPC 2.0 request"),
                status_code=400,
            )

        req_id = body.get("id")
        method = str(body["method"])
        params = body.get("params") or {}

        # Authenticate every MCP RPC method and notification via Entra RS256 Bearer JWT
        try:
            identity = verifier.verify_bearer(authorization)
        except Exception as exc:
            return JSONResponse(_jsonrpc_error(req_id, -32001, str(exc)), status_code=401)

        # Standard MCP notifications (no id) return 202 Accepted after authentication
        if method == "notifications/initialized":
            return Response(status_code=202)

        if method == "initialize":
            return JSONResponse(
                _jsonrpc_result(
                    req_id,
                    {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "dcs-mcp-gateway", "version": "0.3.0"},
                    },
                )
            )

        if method == "ping":
            return JSONResponse(_jsonrpc_result(req_id, {}))

        if method == "tools/list":
            permitted = [
                TOOL_DEFINITIONS[name]
                for name in TOOL_DEFINITIONS
                if engine.can_invoke_tool(identity, name).allow
            ]
            return JSONResponse(_jsonrpc_result(req_id, {"tools": permitted}))

        if method == "tools/call":
            if not isinstance(params, dict) or not params.get("name"):
                return JSONResponse(_jsonrpc_error(req_id, -32602, "Invalid params: 'name' is required"), status_code=400)
            tool_name = str(params["name"])
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return JSONResponse(_jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object"), status_code=400)

            tool_req = McpToolCallRequest(
                tool_name=tool_name,
                query=str(arguments.get("query", "")),
                plant_filter=arguments.get("plant_filter"),
                claimed_role=arguments.get("claimed_role"),
                claimed_plant=arguments.get("claimed_plant"),
            )
            try:
                res = _execute_tool_call(tool_req, authorization)
            except HTTPException as exc:
                rpc_code = (
                    -32002
                    if exc.status_code == 503
                    else (-32003 if exc.status_code == 403 else (-32001 if exc.status_code == 401 else -32602))
                )
                return JSONResponse(_jsonrpc_error(req_id, rpc_code, str(exc.detail)), status_code=exc.status_code)

            payload_dict = res.model_dump()
            return JSONResponse(
                _jsonrpc_result(
                    req_id,
                    {
                        "content": [{"type": "text", "text": json.dumps(payload_dict)}],
                        "structuredContent": payload_dict,
                        "isError": False,
                    },
                )
            )

        return JSONResponse(_jsonrpc_error(req_id, -32601, f"Method not found: {method}"), status_code=404)

    @app.get("/mcp/tools/list")
    def list_tools(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        try:
            identity = verifier.verify_bearer(authorization)
        except Exception as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        permitted = [t for t in TOOL_DEFINITIONS if engine.can_invoke_tool(identity, t).allow]
        return {
            "caller_upn": identity.upn,
            "caller_role": identity.role,
            "auth_mode": identity.auth_mode,
            "agent_id": identity.agent_id,
            "tools": permitted,
        }

    @app.post("/mcp/tools/call", response_model=McpToolCallResponse)
    def call_tool(
        req: McpToolCallRequest,
        authorization: str | None = Header(default=None),
    ) -> McpToolCallResponse:
        return _execute_tool_call(req, authorization)

    return app


# Allow clean import in tests/libraries without triggering production fail-closed startup
# unless running as the live ASGI server or explicitly configured.
app: FastAPI | None = (
    create_app()
    if (
        os.getenv("DCSMCP_ENTRA_JWKS_URL")
        or os.getenv("DCSMCP_ALLOW_EPHEMERAL_KEYS", "").lower() == "true"
        or os.getenv("PYTEST_CURRENT_TEST")
    )
    else None
)
