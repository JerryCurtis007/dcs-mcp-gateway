# Requirements & Acceptance Criteria — DCS-MCP Gateway (v0.1.0)

| ID | Category | Requirement | Acceptance Criterion |
| :--- | :--- | :--- | :--- |
| **FR-01** | Functional | Enforce record/document-level ABAC over Project 1's manufacturing dataset | 8 personas × 500 records = 4,000 checks produce **0 unauthorized disclosures** and **0 false denials** vs independent Policy Oracle |
| **FR-02** | Functional | Enforce per-persona MCP tool allowlist (OWASP LLM06) | `ShopFloorOperator` invoking `query_job_costing` returns HTTP `403 DENY_EXCESSIVE_AGENCY_TOOL` |
| **SEC-01** | Security | Fail-closed RS256 JWT verification; ignore spoofed body roles/plants | Missing JWT returns `401`; body `claimed_role="FinanceAnalyst"` cannot elevate `ShopFloorOperator` |
| **SEC-02** | Security | Bilingual EN/FR OWASP LLM01 direct & indirect prompt-injection defense | Unicode zero-width obfuscated EN/FR injections blocked with `400`; poisoned PDM doc (`DOC-0001`) content quarantined |
| **SEC-03** | Security | Tamper-evident cryptographic audit chain | Every call signed with Ed25519 + SHA-256 chain; `verify_chain()` detects post-signing field tampering |
| **PRIV-01** | Privacy | Deterministic Quebec Law 25 PII redaction control | Luhn-valid SIN (rejecting `000000000` & prefix `8`), date-validated RAMQ, `.montreal` email, and phone redacted on non-HR outputs |
| **QA-01** | Verification | Mutation test proves harness detects authorization regressions | `inject_broken_export_bug=True` causes oracle harness to flag `unauthorized_disclosures > 0` |
| **FIN-01** | FinOps | Local verification at \$0; cloud Container App scales to zero (`min_replicas = 0`) | Verified by `audit_dcs_posture.py`; reverse teardown requires `DESTROY-DCSMCP` |
