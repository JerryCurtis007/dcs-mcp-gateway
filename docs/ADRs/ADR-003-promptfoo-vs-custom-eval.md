# ADR-003: Merging AI Security Evaluation (AI-ST) via Promptfoo + Custom Authorization Tests

- **Status:** Accepted
- **Date:** 2026-12-04

## Context
Maintaining a standalone `AI-ST Eval Pipeline` repository duplicates mature open-source red-team frameworks (Promptfoo, Garak, PyRIT) and splits evaluation away from the gateway it tests.

## Decision
- Retire the standalone `AI-ST` repository and embed evaluation directly inside `dcs-mcp-gateway/eval/`.
- Use **Promptfoo** (`eval/promptfooconfig.yaml`) for standardized OWASP LLM01/LLM02/LLM06 CI assertions.
- Focus custom Python engineering on what generic LLM scanners cannot test: **multi-persona, multi-plant row/document ABAC oracle verification, confused-deputy body spoofing, indirect prompt injection inside manufacturing PDM records, and mutation testing**.
- Report exact matrix size, test count, and hardware — never advertise inflated "0% Attack Success Rate" slogans.
