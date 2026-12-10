"""Entra ID RS256 JWKS JWT Verifier & OBO Identity Propagation Abstraction.

Derives IdentityContext STRICTLY from cryptographically verified RS256 Bearer JWTs.
Any spoofed role/plant fields sent inside JSON request bodies are ignored (mitigates Confused Deputy).
Enforces:
  - Strict boolean types for permission-bearing claims (rejects string "false"/"true" coercions)
  - Explicit delegated scope extraction (never fabricates a default read scope when scp is absent)
  - Fail-closed production initialization when Entra JWKS URL or issuer is missing
"""
from __future__ import annotations

import os
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKClient

from dcs_gateway.models import IdentityContext


def _parse_strict_bool_claim(claims: dict[str, Any], claim_name: str) -> bool:
    """Require real JSON boolean for security-sensitive claims; reject string/int coercion."""
    if claim_name not in claims or claims[claim_name] is None:
        return False
    value = claims[claim_name]
    if isinstance(value, bool):
        return value
    raise ValueError(
        f"Invalid type for security claim '{claim_name}': expected JSON boolean, got {type(value).__name__}."
    )


def _parse_string_list_claim(claims: dict[str, Any], claim_name: str) -> list[str]:
    raw = claims.get(claim_name)
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise ValueError(f"Invalid type for claim '{claim_name}': expected list[str].")
    return list(raw)


def _parse_scope_claim(claims: dict[str, Any]) -> str:
    raw = claims.get("scp")
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError("Invalid type for delegated scope claim 'scp': expected string.")
    return raw.strip()


class JwtIdentityVerifier:
    def __init__(
        self,
        *,
        jwks_url: str | None = None,
        audience: str = "api://dcs-mcp-gateway",
        issuer: str | None = None,
        local_public_key_pem: bytes | None = None,
    ) -> None:
        self._jwks_client = PyJWKClient(jwks_url) if jwks_url else None
        self._audience = audience
        self._issuer = issuer
        self._local_public_key_pem = local_public_key_pem

    def verify_bearer(self, authorization_header: str | None) -> IdentityContext:
        if not authorization_header or not authorization_header.startswith("Bearer "):
            raise ValueError("Missing or malformed Bearer Authorization header.")
        token = authorization_header.split(" ", 1)[1].strip()
        if not token:
            raise ValueError("Empty Bearer token.")

        if self._local_public_key_pem is not None:
            signing_key: Any = self._local_public_key_pem
        elif self._jwks_client is not None:
            signing_key = self._jwks_client.get_signing_key_from_jwt(token).key
        else:
            raise ValueError("Fail-closed: No Entra JWKS URL or local test public key configured.")

        options = {"require": ["exp", "sub", "aud"]}
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            audience=self._audience,
            issuer=self._issuer,
            options=options,
        )

        # Microsoft Entra Agent ID (GA 2026) fail-closed accountability enforcement:
        # Any token presenting an Entra Agent ID MUST carry an explicit human sponsor_oid
        # and an approved agent_blueprint_id so autonomous agents never operate unowned.
        agent_id = claims.get("agent_id")
        agent_blueprint_id = claims.get("agent_blueprint_id")
        agent_sponsor_oid = claims.get("agent_sponsor_oid")
        auth_mode = "human_obo"
        if agent_id is not None:
            if not agent_sponsor_oid or not agent_blueprint_id:
                raise ValueError(
                    "Fail-closed Entra Agent ID check: agent token missing mandatory agent_sponsor_oid or agent_blueprint_id."
                )
            auth_mode = "entra_agent_id_obo"

        return IdentityContext(
            subject_oid=str(claims.get("oid") or claims["sub"]),
            upn=str(claims.get("preferred_username") or claims.get("upn") or claims["sub"]),
            role=claims["role"],
            department=str(claims.get("department", "Unknown")),
            plant_ids=_parse_string_list_claim(claims, "plant_ids"),
            export_clearance=_parse_strict_bool_claim(claims, "export_clearance"),
            pii_authorized=_parse_strict_bool_claim(claims, "pii_authorized"),
            allowed_tools=_parse_string_list_claim(claims, "allowed_tools"),
            obo_scope=_parse_scope_claim(claims),
            auth_mode=auth_mode,
            agent_id=str(agent_id) if agent_id is not None else None,
            agent_blueprint_id=str(agent_blueprint_id) if agent_blueprint_id is not None else None,
            agent_sponsor_oid=str(agent_sponsor_oid) if agent_sponsor_oid is not None else None,
        )


def build_default_verifier() -> tuple[JwtIdentityVerifier, rsa.RSAPrivateKey | None]:
    """Fail-closed verifier factory.

    - In production (or whenever DCSMCP_ENTRA_JWKS_URL is set), requires BOTH
      DCSMCP_ENTRA_JWKS_URL and DCSMCP_JWT_ISSUER and NEVER falls back to ephemeral keys.
    - Generates an ephemeral RS256 keypair ONLY when explicitly enabled for local dev/tests
      (DCSMCP_ALLOW_EPHEMERAL_KEYS=true or under pytest).
    """
    jwks_url = os.getenv("DCSMCP_ENTRA_JWKS_URL")
    audience = os.getenv("DCSMCP_JWT_AUDIENCE", "api://dcs-mcp-gateway")
    issuer = os.getenv("DCSMCP_JWT_ISSUER")

    if jwks_url:
        if not issuer:
            raise RuntimeError(
                "Fail-closed configuration error: DCSMCP_ENTRA_JWKS_URL is set but DCSMCP_JWT_ISSUER is missing."
            )
        return JwtIdentityVerifier(jwks_url=jwks_url, audience=audience, issuer=issuer), None

    allow_ephemeral = (
        os.getenv("DCSMCP_ALLOW_EPHEMERAL_KEYS", "").strip().lower() == "true"
        or bool(os.getenv("PYTEST_CURRENT_TEST"))
    )
    if not allow_ephemeral or os.getenv("DCSMCP_ENV", "").strip().lower() == "production":
        raise RuntimeError(
            "Fail-closed startup error: DCSMCP_ENTRA_JWKS_URL and DCSMCP_JWT_ISSUER are required in non-local mode. "
            "Set DCSMCP_ALLOW_EPHEMERAL_KEYS=true ONLY for local offline testing."
        )

    from cryptography.hazmat.primitives import serialization

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return JwtIdentityVerifier(audience=audience, local_public_key_pem=pub_pem), priv
