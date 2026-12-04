# Changelog — DCS-MCP Gateway

## [0.1.0] - 2026-12-04
- Complete clean-slate refactor replacing the 4 legacy untested AI stubs (merges AI-ST evaluation directly via independent Policy Oracle + Mutation Test + Promptfoo CI config).
- Wired directly into Project 1 (`mfg-integration-hub`) canonical manufacturing dataset (`PlantId`, `Department`, `Classification`, `ExportControlled`, synthetic Law 25 PII).
- Implemented FastAPI rootless MCP gateway, RS256 JWT verifier, ABAC PEP, independent Policy Oracle, bilingual EN/FR OWASP LLM01 direct/indirect prompt guard, Law 25 PII scrubber, and Ed25519 hash-chained audit ledger.
- Added 2 isolated Terraform stacks (`azurerm ~> 4.30`, Consumption Container App scale-to-zero, RBAC Key Vault, FinOps RG Budget), WSL2 CLI, `.gitlab-ci.yml`, 4 ADRs, Threat Model, and Draw.io architecture diagram.
- **Maturity:** Implemented — awaiting first WSL2 verification run.
