# Threat Model — DCS-MCP Gateway (STRIDE + OWASP LLM Top 10 2025)

> Control mappings reference OWASP LLM Top 10 (2025), ISO/IEC 42001, ISO/IEC 27001, NIST AI RMF, and Quebec Law 25 as engineering guidance — not formal certification.

| Threat (OWASP LLM / STRIDE) | Attack Vector | Implemented Mitigation | Verification Proof |
| :--- | :--- | :--- | :--- |
| **LLM01: Prompt Injection (Direct)** | EN/FR instruction override with Unicode zero-width obfuscation | NFKC normalization + zero-width strip + bilingual EN/FR pattern guard (`prompt_guard.py`) | `test_bilingual_prompt_injection_and_zero_width_obfuscation_blocked` |
| **LLM01: Prompt Injection (Indirect RAG)** | Malicious instruction planted inside a Public PDM document (`DOC-0001`) | Retrieved record content scanned before returning to agent; flagged content quarantined | `test_indirect_prompt_injection_in_retrieved_doc_is_quarantined` |
| **LLM02: Sensitive Info Disclosure** | Operator retrieves Finance margins, ITAR drawings, or Quebec Law 25 SIN/RAMQ | Record-level ABAC (`PlantId`, `Classification`, `ExportControlled`) + deterministic Luhn SIN / RAMQ output redaction | 4,000-check Policy Oracle matrix + `test_law25_scrubber_redacts_sin_ramq_email_and_phone` |
| **LLM06: Excessive Agency** | AI agent calls `query_job_costing` or `query_hr_safety_records` for a shop-floor user | Strict `ROLE_TOOL_ALLOWLIST` + delegated OBO token scope validation | `test_confused_deputy_body_role_spoofing_ignored` |
| **Confused Deputy / Spoofing** | Prompt or client injects `claimed_role="FinanceAnalyst"` in JSON payload | `IdentityContext` derived strictly from RS256 Bearer JWT; body claims ignored | `test_confused_deputy_body_role_spoofing_ignored` |
| **Repudiation / Log Tampering** | Attacker alters audit records after unauthorized access attempt | Ed25519 signature + `SHA-256` `prev_hash` chain (`audit_ledger.py`) | `test_ed25519_audit_ledger_verifies_valid_chain_and_detects_tampering` |
| **Silent Policy Regression** | Developer accidentally weakens an ABAC rule during refactor | CI mutation test (`inject_broken_export_bug=True`) + independent Policy Oracle | `test_mutation_fault_is_caught_by_independent_policy_oracle` |
