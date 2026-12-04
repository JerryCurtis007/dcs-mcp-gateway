# Executive Guide & Interview Articulation — DCS-MCP Gateway

## Commercial & Career Positioning
Incumbents (Microsoft, Okta, Kong, Cloudflare) sell commercial MCP proxies. **DCS-MCP Gateway** differentiates on **verifiable proof**: it serves both as a Principal Security Architect reference architecture and as the technical lab behind a **Secure AI Adoption Assessment** consulting engagement for Canadian manufacturing and mid-size enterprises.

## Technical Articulation Prompts (30-Second / 90-Second / 5-Minute)

### 30-Second Explanation (CIO / CISO)
> Companies want AI agents searching ERP, engineering drawings, and HR records, but most prototypes run under a shared service account — meaning a shop-floor operator's prompt can leak Finance bid margins, export-controlled blueprints, or Quebec Law 25 employee SINs. I built a verification-first MCP gateway with an independent Policy Oracle that proves mathematically across 4,000 test cases that an AI agent never retrieves more than the signed-in user is authorized to see.

### 90-Second Explanation (Cloud / Security Architect)
> Sitting directly on top of my `mfg-integration-hub` SQL and PDM dataset, `dcs-mcp-gateway` solves the AI confused-deputy problem. Every MCP tool call requires a cryptographically verified Entra RS256 Bearer JWT — spoofed body roles are ignored — and passes through a bilingual EN/FR OWASP LLM01 prompt-injection guard, a per-persona tool allowlist, record-level ABAC enforcing plant, classification, export-control, and Law 25 PII boundaries, indirect RAG injection quarantine, and an Ed25519 hash-chained audit ledger. Instead of claiming security on faith, CI runs an independent ground-truth Policy Oracle across 8 personas and 500 manufacturing records plus an intentional broken-policy mutation test that proves the harness catches real leaks.

### 5-Minute Walkthrough Structure
1. **Business problem:** Connecting AI agents to centralized ERP/PDM/costing data without violating least privilege, export controls (ITAR/CGP), or Quebec Law 25.
2. **Why Oracle + Mutation Testing (ADR-001):** Why building "another proxy" isn't differentiated; how independent oracle + mutation testing proves authorization integrity.
3. **Identity & Defense-in-Depth (ADR-002):** Entra RS256 JWT + OBO token propagation, bilingual EN/FR LLM01 direct + indirect RAG quarantine, Luhn SIN / RAMQ output scrubbing.
4. **Honesty & Pragmatism (ADR-003, ADR-004):** Delegating generic red-teaming to Promptfoo; honestly signing audits with Ed25519 today with FIPS 204 ML-DSA-65 hybrid documented on the roadmap rather than falsely claiming "PQC-Ready."
5. **Cloud FinOps:** Scale-to-zero Azure Container Apps (`min_replicas = 0`) in `canadacentral` with RBAC Key Vault and automated compliance posture verification.
