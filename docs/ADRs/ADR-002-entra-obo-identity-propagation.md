# ADR-002: Entra ID On-Behalf-Of (OBO) / OAuth 2.1 Identity Propagation

- **Status:** Accepted
- **Date:** 2026-12-04

## Context
Most early enterprise AI agents connect to ERP/SQL/SharePoint using a static, high-privilege service account. Any user interacting with the agent inherits the service account's full blast radius (confused deputy).

## Decision
1. **Strict Cryptographic Identity Derivation:** The gateway extracts `oid`, `upn`, `role`, `plant_ids`, `export_clearance`, and `pii_authorized` exclusively from an **Entra ID RS256 Bearer JWT** verified against the tenant JWKS endpoint (`DCSMCP_ENTRA_JWKS_URL`). Any `claimed_role` or `claimed_plant` passed in JSON bodies is ignored.
2. **Downstream OBO Token Exchange (RFC 8693 / Entra OBO):** When calling downstream Azure SQL or Microsoft Graph/SharePoint APIs in production, the gateway exchanges the user's incoming JWT for a least-privilege downstream delegated token scoped to that exact user (never a blanket admin service principal).
3. **Offline Lab Parity:** For \$0 local/CI verification, `auth.py` generates an ephemeral RS256 keypair and enforces the exact same `jwt.decode(..., algorithms=["RS256"])` validation path.
