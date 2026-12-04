# Testing, Oracle & Mutation Methodology — DCS-MCP Gateway

## Honesty & Maturity Tracking
- **Current status:** `v0.1.0 — Implemented (Pending WSL2 Execution)`. Run `./dcsmcp-ctl.sh test-oracle` on WSL2 to generate real measured evidence in `eval_reports/authorization_proof.json`.

## Verification Layers

| Layer | Command (WSL2) | Cost | Evidence Produced |
| :--- | :--- | :---: | :--- |
| **1. Unit, API & Mutation Suite** | `pytest tests/ -v` (via `test-oracle`) | \$0 | Verifies 4,000-check matrix, mutation detection, Luhn SIN/RAMQ scrubbing, EN/FR + zero-width LLM01, indirect RAG quarantine, confused deputy, and Ed25519 tamper detection |
| **2. Authorization Proof Harness** | `./dcsmcp-ctl.sh test-oracle` | \$0 | JSON evidence artifact (`eval_reports/authorization_proof.json`) with matrix size, leak count, false denials, p50/p95/p99 latency (ms), host CPU, mutation catch count, and Ed25519 chain status |
| **3. Promptfoo CI Red-Team Gate** | `./dcsmcp-ctl.sh test-redteam` | \$0 | Executes `eval/promptfooconfig.yaml` against live local gateway on `:8081` |
| **4. Offline IaC & SAST** | `./dcsmcp-ctl.sh validate` | \$0 | `terraform fmt -check`, `terraform validate`, Bandit SAST, Checkov IaC audit |
| **5. Live Azure Posture Audit** | `./dcsmcp-ctl.sh verify` | <\$2 ephemeral | Queries ARM APIs for Canada residency, RBAC Key Vault, HTTPS-only scale-to-zero Container App (`audit_reports/dcs_posture.json`; exit 2 on FAIL) |
