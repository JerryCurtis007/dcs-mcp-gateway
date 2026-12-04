"""Entra ID RS256 JWKS JWT Verifier & OBO Identity Propagation Abstraction.

Derives IdentityContext STRICTLY from cryptographically verified RS256 Bearer JWTs.
Any spoofed role/plant fields sent inside JSON request bodies are ignored (mitigates Confused Deputy).
"""
from __future__ import annotations

import os
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKClient

from dcs_gateway.models import IdentityContext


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

        return IdentityContext(
            subject_oid=str(claims.get("oid") or claims["sub"]),
            upn=str(claims.get("preferred_username") or claims.get("upn") or claims["sub"]),
            role=claims["role"],
            department=str(claims.get("department", "Unknown")),
            plant_ids=list(claims.get("plant_ids", [])),
            export_clearance=bool(claims.get("export_clearance", False)),
            pii_authorized=bool(claims.get("pii_authorized", False)),
            allowed_tools=list(claims.get("allowed_tools", [])),
            obo_scope=str(claims.get("scp", "api://dcs-mcp-gateway/mfg.read")),
        )


def build_default_verifier() -> tuple[JwtIdentityVerifier, rsa.RSAPrivateKey | None]:
    """Production uses Entra JWKS URL; local dev/CI generates an ephemeral RS256 keypair."""
    jwks_url = os.getenv("DCSMCP_ENTRA_JWKS_URL")
    audience = os.getenv("DCSMCP_JWT_AUDIENCE", "api://dcs-mcp-gateway")
    issuer = os.getenv("DCSMCP_JWT_ISSUER")
    if jwks_url:
        return JwtIdentityVerifier(jwks_url=jwks_url, audience=audience, issuer=issuer), None

    from cryptography.hazmat.primitives import serialization

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return JwtIdentityVerifier(audience=audience, local_public_key_pem=pub_pem), priv
