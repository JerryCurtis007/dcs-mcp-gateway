# ADR-004: Honest Cryptography — Ed25519 Today, FIPS 204 ML-DSA-65 Hybrid Roadmap

- **Status:** Accepted
- **Date:** 2026-12-04

## Context
An earlier draft README claimed `Ed25519 (PQC-Ready ML-DSA-65)`. Ed25519 is classical elliptic-curve cryptography (quantum-vulnerable via Shor's algorithm) and is **not** post-quantum. Claiming PQC-readiness without implemented ML-DSA-65 verification fails technical scrutiny.

## Decision
1. **Current Implementation (`v0.1.0`):** Sign tamper-evident audit ledger entries with **Ed25519 (RFC 8032)** + `SHA-256` hash chaining and explicitly record `"signature_alg": "Ed25519"` in every entry and report.
2. **Future Hybrid Roadmap (Aligned with NIST FIPS 204 & CCCS ITSM.40.001):** When Python cryptography libraries (`liboqs` / `oqs` or native OpenSSL 3.5+ ML-DSA bindings) stabilize in standard Debian/Ubuntu base images, upgrade the ledger interface to **Composite/Hybrid signing (`Ed25519 + ML-DSA-65`)** where verification requires both signatures to pass — maintaining classical assurance while preparing for Canada's 2031 high-priority federal PQC milestone.
