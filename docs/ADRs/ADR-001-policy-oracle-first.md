# ADR-001: Policy Oracle First & Mutation Testing Over "Another MCP Proxy"

- **Status:** Accepted
- **Date:** 2026-12-04

## Context
Microsoft (Entra Global Secure Access), Okta/Auth0, Cloudflare, Kong, and IBM already provide commercial MCP gateways. Building a generic proxy with unverified marketing claims adds little differentiation in principal architect interviews or customer assessments.

## Decision
Build **DCS-MCP Gateway** as a **verification-first reference architecture**:
1. Implement an **independent ground-truth Policy Oracle** (`src/dcs_gateway/policy_oracle.py`) using declarative truth tables completely separate from the runtime ABAC engine (`policy_engine.py`).
2. Run a deterministic **4,000-check `(8 Personas × 500 Records)` matrix harness** (`eval/run_authorization_harness.py`) comparing actual gateway output against the oracle, measuring unauthorized disclosures, false denials, and latency (`p50`/`p95`/`p99`).
3. Include a mandatory **mutation test** (`inject_broken_export_bug=True`) in every CI run that intentionally breaks export-control enforcement and asserts the harness fails — proving the verification suite catches real policy regressions.

## Consequences
- Produces concrete, reproducible evidence usable both in Principal Security Architect interviews and as the lab foundation for a **Secure AI Adoption Assessment** consulting service.
