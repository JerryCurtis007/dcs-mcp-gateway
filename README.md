# DCS-MCP Gateway — Verification-First Data-Centric AI Security & PQC Assurance (v0.3.0)

> **Maturity Status:** `v0.1.0 Tested in Azure; v0.2.0/v0.3.0 Entra Agent ID + IoT Telemetry ABAC + Multi-Cloud PQC/CBOM Implemented (Awaiting WSL2 Verification)` | **Layer 3 of Enterprise Portfolio** (governs Project 1 `mfg-integration-hub` SQL/ADLS/IoT Gold data atop `cloudsecops-command`)
> **Controls & Standards:** Independent Policy Oracle (4,096 checks) + Mutation Testing • Entra Agent ID Sponsor & OBO Enforcement • Quebec Law 25 PII Redaction • Bilingual EN/FR OWASP LLM01/02/06 Defense • Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 Audit Chain • CCCS `ITSM.40.001` CycloneDX 1.6 CBOM • Strict <= \$10 CAD FinOps Cap

---

## Executive Summary

### The Business Problem
Once an enterprise integrates ERP, engineering PDM, and shop-floor job costing into Azure SQL and ADLS Gen2 (Project 1: `mfg-integration-hub`), business units immediately want AI agents and copilots to query it. Without **verifiable data-centric authorization**, an AI agent running under an over-privileged service account becomes a **confused deputy**: a shop-floor operator's prompt can silently surface Finance bid margins, export-controlled aerospace ductwork drawings, or Quebec Law 25 employee SIN/RAMQ records.

### Why Verification-First (Not "Just Another MCP Proxy")
Major incumbents (Microsoft Entra Global Secure Access, Okta, Cloudflare, Kong) already sell MCP proxies. What buyers and auditors still lack is **provable, repeatable verification** that an agent **never retrieves more data than the authenticated human identity is authorized to see**.

**DCS-MCP Gateway** solves this by pairing a hardened rootless FastAPI MCP/RAG reference gateway with an **Independent Policy Oracle & Authorization Proof Harness**:
- **Shared Enterprise Data Domain:** Queries Project 1's exact canonical manufacturing dataset (500 records: 220 PDM drawings, 250 Job Costing rows, 30 synthetic Law 25 HR/operator PII records across `OTT-FAB-01`, `TOR-FAB-02`, `MTL-FAB-03`).
- **Independent Ground-Truth Oracle + Mutation Test:** Evaluates all **4,000 `(8 Personas × 500 Records)`** access checks against an independent declarative oracle — measuring exact unauthorized-disclosure count, false denials, p50/p95/p99 latency, and running an **intentional broken-policy mutation test** to prove the harness catches leaks.
- **Real Identity & Mature Security Tooling:** Derives identity strictly from RS256 Bearer JWT claims (never request bodies), enforces bilingual EN/FR OWASP LLM01 input & indirect-RAG injection filtering, redacts Luhn SIN / date-validated RAMQ / email / phone, signs every decision in an **Ed25519** hash-chained audit ledger, and delegates generic LLM red-teaming to **Promptfoo** in CI.

---

## System Architecture

> **Editable Draw.io Diagram:** Open [docs/architecture/dcs-mcp-gateway-architecture.drawio](docs/architecture/dcs-mcp-gateway-architecture.drawio) in [app.diagrams.net](https://app.diagrams.net), draw.io Desktop, or VS Code.

```mermaid
flowchart LR
    subgraph CALLER["Authenticated Human + MCP Agent"]
        USR["Entra ID RS256 Bearer JWT<br/>(oid • upn • role • plant_ids • clearance)<br/>Spoofed Body Claims Ignored"]
    end

    subgraph GW["DCS-MCP Gateway (Rootless FastAPI UID 10001 | Azure Container App min=0)"]
        AUTH["1. RS256 JWKS / OBO Verifier<br/>(Fail-Closed • /openapi.json Disabled)"]
        GUARD["2. Bilingual EN/FR LLM01 Guard<br/>Unicode NFKC + Zero-Width Strip"]
        ABAC["3. Tool Allowlist (LLM06) +<br/>Record-Level ABAC Engine"]
        SCRUB["4. Indirect RAG Injection Quarantine +<br/>Quebec Law 25 PII Scrubber"]
        AUDIT["5. Ed25519 Hash-Chained Audit Ledger<br/>+ Prometheus /metrics"]
    end

    subgraph DATA["Project 1 Shared Manufacturing Data"]
        DB["mfg-integration-hub Dataset<br/>220 PDM Docs • 250 Costing • 30 PII<br/>(SQLite Mirror / Azure SQL)"]
    end

    subgraph PROOF["Authorization Proof Harness & CI Gate ($0)"]
        ORC["Independent Policy Oracle<br/>4,000-Check Matrix + Mutation Test"]
        PF["Promptfoo CI Gate<br/>OWASP LLM01 / LLM02 / LLM06"]
    end

    USR --> AUTH --> GUARD --> ABAC --> DB
    DB --> SCRUB --> AUDIT
    ORC -. "Proves 0 Leaks & Catches Mutated Policy" .-> ABAC
    PF -. "CI Security Gate" .-> AUTH
```

---

## Terraform Stacks & FinOps Cost Control (`canadacentral`)

| Stack | Remote State Container | Azure Resources | Lab Est. Cost |
| :--- | :--- | :--- | :---: |
| **`01-gateway-foundation`** | `tfstate-dcs-01-foundation` | RG, Log Analytics (0.5 GB/d cap), RBAC Key Vault, User-Assigned Managed Identity, Consumption Container App Env, RG Budget (\$20 CAD) | **~\$0–\$1/mo** |
| **`02-gateway-workload`** | `tfstate-dcs-02-workload` | Azure Container App (`min_replicas = 0` scale-to-zero, HTTPS-only ingress, keyless UAI) | **~\$0/mo idle** |

---

## WSL2 Quickstart & Verification Runbook

Always work inside native WSL2 ext4 (`~/dcs-mcp-gateway`), never `/mnt/c/...`.

```bash
# 1. Bootstrap WSL2 toolchain (Python 3 venv, Terraform, az CLI, Gitleaks, Checkov, Docker)
cd ~/dcs-mcp-gateway
chmod +x setup-wsl-workstation.sh dcsmcp-ctl.sh scripts/*.sh
./dcsmcp-ctl.sh setup-wsl --skip-docker
./dcsmcp-ctl.sh doctor

# 2. Run $0 pytest suite + 4,096-check Authorization Proof Harness + Mutation Test
#    (Automatically reads ../mfg-integration-hub SQLite DB & Gold IoT anomalies if present!)
./dcsmcp-ctl.sh test-oracle
# 2b. Run $0 Multi-Cloud ITSM.40.001 CycloneDX 1.6 CBOM & PQC MTU/Latency Benchmark
./dcsmcp-ctl.sh audit-cbom

# 3. Validate Terraform stacks + Bandit SAST + Checkov offline ($0)
./dcsmcp-ctl.sh validate

# 4. Ephemeral Cloud Deploy & Automated Posture Audit (~$0-$2)
az login --use-device-code
./dcsmcp-ctl.sh bootstrap-state
./dcsmcp-ctl.sh deploy
./dcsmcp-ctl.sh verify

# 5. FinOps Parking or Full Reverse Teardown
./dcsmcp-ctl.sh park      # Removes Stack 02 Container App
./dcsmcp-ctl.sh destroy   # Requires 'DESTROY-DCSMCP' confirmation (02 -> 01)
```

---

## Architecture Documentation & ADRs
- [Executive Guide & 30s/90s/5m Interview Walkthrough](docs/EXECUTIVE-GUIDE.md)
- [Requirements & Acceptance Criteria](docs/REQUIREMENTS.md)
- [STRIDE & OWASP LLM Top 10 (2025) Threat Model](docs/THREAT_MODEL.md)
- [Testing, Oracle & Mutation Methodology](docs/TESTING.md)
- **ADRs:**
  - [ADR-001: Policy Oracle First & Mutation Testing](docs/ADRs/ADR-001-policy-oracle-first.md)
  - [ADR-002: Entra ID OBO / OAuth 2.1 Identity Propagation](docs/ADRs/ADR-002-entra-obo-identity-propagation.md)
  - [ADR-003: Merging AI-ST via Promptfoo + Custom Confused-Deputy Tests](docs/ADRs/ADR-003-promptfoo-vs-custom-eval.md)
  - [ADR-004: Honest Cryptography — Ed25519 Today, FIPS 204 ML-DSA-65 Hybrid Roadmap](docs/ADRs/ADR-004-ed25519-and-pqc-roadmap.md)
  - [ADR-005: Microsoft Entra Agent ID Integration, Multi-Cloud PQC Key Custody & <= \$10 CAD FinOps](docs/ADRs/ADR-005-entra-agent-id-and-multicloud-pqc-kms.md)

## Known Limitations (Honest Scope)
- **No fake compliance or "0% ASR" headlines:** The PII scrubber is a technical redaction control supporting Law 25 obligations (not standalone compliance). Promptfoo/oracle metrics are always reported with exact test matrix size and hardware details.
- **Cryptography:** Audit signatures use **Ed25519** today; FIPS 204 ML-DSA-65 hybrid signing is planned in [ADR-004](docs/ADRs/ADR-004-ed25519-and-pqc-roadmap.md) and **not** claimed as implemented.
- **Current state:** Implemented (`v0.1.0`) — awaiting first WSL2 execution (`./dcsmcp-ctl.sh test-oracle && ./dcsmcp-ctl.sh validate`).
