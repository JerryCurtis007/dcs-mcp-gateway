"""Tamper-Evident Ed25519-Signed Audit Ledger (Sentinel-ready JSONL).

Honest cryptography label:
  Uses Ed25519 (RFC 8032) + SHA-256 hash chaining today.
  FIPS 204 ML-DSA-65 hybrid signing is a planned future milestone (see ADR-004).
"""
from __future__ import annotations

import base64
import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class SignedAuditLedger:
    def __init__(self, private_key: Ed25519PrivateKey | None = None) -> None:  # gitleaks:allow
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key: Ed25519PublicKey = self._private_key.public_key()
        self._prev_hash = "0" * 64
        self._entries: list[dict[str, Any]] = []

    @property
    def entries(self) -> list[dict[str, Any]]:
        return list(self._entries)

    def record(
        self,
        *,
        caller_oid: str,
        caller_upn: str,
        caller_role: str,
        tool_name: str,
        decision: str,
        policy_version: str,
        resource_ids_allowed: list[str],
        resource_ids_denied: list[str],
        pii_redactions: int,
    ) -> dict[str, Any]:
        payload = {
            "event_id": f"aud-{uuid.uuid4().hex[:12]}",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "prev_hash": self._prev_hash,
            "caller_oid": caller_oid,
            "caller_upn": caller_upn,
            "caller_role": caller_role,
            "tool_name": tool_name,
            "decision": decision,
            "policy_version": policy_version,
            "allowed_count": len(resource_ids_allowed),
            "denied_count": len(resource_ids_denied),
            "pii_redactions": pii_redactions,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hash = hashlib.sha256(canonical).hexdigest()
        sig = self._private_key.sign(canonical)

        signed_entry = {
            **payload,
            "entry_hash": entry_hash,
            "signature_alg": "Ed25519",
            "signature_b64": base64.b64encode(sig).decode("ascii"),
        }
        self._prev_hash = entry_hash
        self._entries.append(signed_entry)
        return signed_entry

    def verify_chain(self) -> tuple[bool, str]:
        expected_prev = "0" * 64
        for idx, entry in enumerate(self._entries):
            if entry.get("prev_hash") != expected_prev:
                return False, f"Broken hash chain at index {idx}"
            payload = {
                k: v
                for k, v in entry.items()
                if k not in {"entry_hash", "signature_alg", "signature_b64"}
            }
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            recomputed = hashlib.sha256(canonical).hexdigest()
            if recomputed != entry.get("entry_hash"):
                return False, f"Tampered payload hash at index {idx}"
            try:
                sig = base64.b64decode(entry["signature_b64"])
                self._public_key.verify(sig, canonical)
            except Exception:
                return False, f"Invalid Ed25519 signature at index {idx}"
            expected_prev = recomputed
        return True, f"Verified {len(self._entries)} chained Ed25519 audit entries"
