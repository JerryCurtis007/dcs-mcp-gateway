# ADR-005: Microsoft Entra Agent ID Integration, Multi-Cloud PQC Key Custody & <= $10 CAD FinOps

- **Status:** Accepted | **Date:** 2026-12-09 | **Architect:** ARND
- **Aligned Standards:** NIST FIPS 203 (ML-KEM), NIST FIPS 204 (ML-DSA), CCCS ITSM.40.001 (2026–2035), CycloneDX 1.6 CBOM, OWASP LLM/Agentic Top 10

## 1. Context & Problem Statement
1. **Entra Agent ID GA (2026):** Microsoft Entra Agent ID now provides native agent principals, Agent Identity Blueprints, and human Sponsors/Owners. Building a custom identity provider for agents duplicates Microsoft's control plane; however, Entra Agent ID governs *identity*, not *row-level/time-series data authorization* inside custom SQL, ADLS, or ADX datasets.
2. **Verified Dec 2026 Multi-Cloud PQC HSM Asymmetry:**
   - **Azure Key Vault & Managed HSM** still do not expose native `ML-KEM` or `ML-DSA` key types (`RSA`, `EC`, and symmetric `AES-256` `oct-HSM` remain the native objects).
   - **`.NET 10`** (`System.Security.Cryptography.MLKem`/`MLDsa`) and **Linux OpenSSL 3.5 / `liboqs`** provide runtime PQC primitives.
   - **AWS KMS** natively supports FIPS 140-3 Level 3 HSM-backed `ML_DSA_44`, `ML_DSA_65`, and `ML_DSA_87` signing keys (integrated with AWS Private CA and IAM Roles Anywhere).
3. **Network Physics of PQC:** `ML-DSA-65` signatures (3,309 bytes) and `ML-KEM-768` key shares (1,184 bytes) push signed telemetry frames and TLS 1.3 handshakes across the 1,500-byte Ethernet MTU, causing TCP segmentation and tail-latency spikes on constrained OT/WAN links.

## 2. Architectural Decisions
1. **Fail-Closed Entra Agent ID Accountability (`src/dcs_gateway/auth.py`):**
   - Any JWT presenting `agent_id` MUST include both `agent_sponsor_oid` and `agent_blueprint_id`, or authentication fails closed with HTTP `401`.
   - Adds `query_iot_telemetry` MCP tool querying `mfg-integration-hub`'s Gold IoT anomaly feed under identical plant/export-control ABAC verified by the independent Policy Oracle.
2. **Honest Hybrid PQC Signing & Multi-Cloud Key Custody (`src/dcs_gateway/pqc_crypto.py`):**
   - Executes real `Ed25519 + ML-DSA-65` when `liboqs` is installed and honestly labels `Ed25519+FIPS204-SimProfile` otherwise (never claiming unverified PQC).
   - **Recommended Production Key Custody Pattern:**
     - *Azure-only path:* Runtime PQC in `.NET 10` / OpenSSL 3.5 compute, envelope-wrapped at rest with Azure Key Vault `AES-256` (`oct-HSM`, quantum-resistant via Grover's doubling) until Key Vault adds native `ML-DSA`.
     - *Multi-Cloud path:* Delegate high-assurance root/audit-anchor signatures to **AWS KMS `ML_DSA_65` (FIPS 140-3 L3 HSM)** via keyless OIDC federation.
3. **Automated CycloneDX 1.6 CBOM & Mosca HNDL Triage (`scripts/audit_pqc_cbom.py`):**
   - Scans synthetic multi-cloud crypto dumps (or exported CLI inventories), applies Mosca's Theorem (`X + Y > Z`), maps assets to **CCCS ITSM.40.001** (`2031 Priority` vs. `2035 Standard`), and quantifies Ethernet MTU fragmentation overhead.
4. **FinOps Cap (<= $10 CAD Tax-Inclusive):**
   - Lowered Terraform `monthly_budget_cad` default to `10` CAD; all pytest, 4,096-check Policy Oracle, CBOM, and MTU benchmarks run locally at **$0.00** using 100% synthetic dump files.
