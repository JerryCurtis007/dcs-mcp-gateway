"""Shared Transactional Tamper-Evident Signed Audit Ledger (Multi-Writer Safe + Key Rotation).

Solves multi-replica concurrency & key-rotation continuity at $0 infrastructure cost:
  1. Shared Transactional Store (`db_path` / `DCSMCP_AUDIT_DB_PATH` via SQLite WAL `BEGIN IMMEDIATE`):
     - Stores `audit_chain_head`, `audit_entries` (`UNIQUE(seq_no)`, `UNIQUE(prev_hash)`),
       and `audit_signing_keys` (`signing_key_id` -> public verification material).
     - Appends each entry and advances `audit_chain_head` in ONE atomic transaction,
       retrying automatically on competing multi-process writes so two gateway replicas
       never fork `prev_hash`.
  2. Versioned Signing Key ID (`signing_key_id` / `kid`):
     - Every signed entry embeds its `signing_key_id` inside the signed canonical payload.
     - Verification resolves the matching public key by `signing_key_id` from the shared
       key registry, remaining 100% verifiable across restarts AND signing-key rotations.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from dcs_gateway.pqc_crypto import HybridPqcSigner

GENESIS_HASH = "0" * 64


def _load_or_create_ed25519_key(key_path: Path) -> Ed25519PrivateKey:
    if key_path.exists():
        loaded = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError(f"Expected Ed25519 private key at {key_path}, got {type(loaded).__name__}.")
        return loaded

    key_path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_path.write_bytes(pem)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return key


def _public_key_pem(pub: Ed25519PublicKey) -> str:
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def _derive_key_id(pub_pem: str, explicit_id: str | None = None) -> str:
    if explicit_id:
        return explicit_id
    digest = hashlib.sha256(pub_pem.encode("utf-8")).hexdigest()[:12]
    return f"ed25519-{digest}"


class SignedAuditLedger:
    def __init__(
        self,
        private_key: Ed25519PrivateKey | None = None,  # gitleaks:allow
        *,
        pqc_hybrid_mode: bool = False,
        key_id: str | None = None,
        key_path: Path | None = None,
        db_path: Path | None = None,
        ledger_path: Path | None = None,
    ) -> None:
        env_key = os.getenv("DCSMCP_AUDIT_KEY_PATH")
        env_db = os.getenv("DCSMCP_AUDIT_DB_PATH") or os.getenv("DCSMCP_AUDIT_LEDGER_PATH")
        resolved_key_path = key_path or (Path(env_key) if env_key else None)
        # Support both `db_path` and legacy `ledger_path` argument seamlessly via transactional SQLite
        self._db_path = db_path or ledger_path or (Path(env_db) if env_db else None)

        if private_key is not None:
            self._private_key = private_key
        elif resolved_key_path is not None:
            self._private_key = _load_or_create_ed25519_key(resolved_key_path)
        else:
            self._private_key = Ed25519PrivateKey.generate()

        self._public_key: Ed25519PublicKey = self._private_key.public_key()
        self._public_pem = _public_key_pem(self._public_key)
        self._pqc_hybrid_mode = pqc_hybrid_mode
        self._hybrid_signer = HybridPqcSigner(self._private_key) if pqc_hybrid_mode else None
        pqc_pub_for_id = self._hybrid_signer.pqc_public_key_b64 if self._hybrid_signer is not None else None
        if key_id or os.getenv("DCSMCP_AUDIT_KEY_ID"):
            self._signing_key_id = _derive_key_id(self._public_pem, key_id or os.getenv("DCSMCP_AUDIT_KEY_ID"))
        elif pqc_pub_for_id:
            combo = hashlib.sha256((self._public_pem + pqc_pub_for_id).encode("utf-8")).hexdigest()[:12]
            self._signing_key_id = f"hybrid-{combo}"
        else:
            self._signing_key_id = _derive_key_id(self._public_pem, None)

        # In-memory fallback structures (used when no shared db_path is configured)
        self._prev_hash = GENESIS_HASH
        self._entries: list[dict[str, Any]] = []
        self._key_ring: dict[str, tuple[Ed25519PublicKey, str | None]] = {
            self._signing_key_id: (
                self._public_key,
                self._hybrid_signer.pqc_public_key_b64 if self._hybrid_signer is not None else None,
            )
        }

        if self._db_path is not None:
            self._init_shared_db()

    @property
    def signing_key_id(self) -> str:
        return self._signing_key_id

    @property
    def signature_alg(self) -> str:
        if self._hybrid_signer is not None:
            return self._hybrid_signer.algorithm_label
        return "Ed25519"

    def _open_db(self) -> sqlite3.Connection:
        assert self._db_path is not None
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self._db_path, timeout=10.0, isolation_level=None)
        journal_mode = os.getenv("DCSMCP_AUDIT_JOURNAL_MODE", "WAL").strip().upper()
        if journal_mode not in {"WAL", "DELETE", "TRUNCATE", "PERSIST"}:
            journal_mode = "WAL"
        conn.execute(f"PRAGMA journal_mode={journal_mode};")
        conn.execute("PRAGMA synchronous=FULL;" if journal_mode != "WAL" else "PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_shared_db(self) -> None:
        max_attempts = 15
        pqc_pub = self._hybrid_signer.pqc_public_key_b64 if self._hybrid_signer is not None else None
        for attempt in range(1, max_attempts + 1):
            conn = self._open_db()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_signing_keys (
                        key_id TEXT PRIMARY KEY,
                        algorithm TEXT NOT NULL,
                        ed25519_public_pem TEXT NOT NULL,
                        pqc_public_b64 TEXT,
                        created_at_utc TEXT NOT NULL
                    );
                    """
                )
                key_cols = {row[1] for row in conn.execute("PRAGMA table_info(audit_signing_keys);").fetchall()}
                if "pqc_public_b64" not in key_cols:
                    conn.execute("ALTER TABLE audit_signing_keys ADD COLUMN pqc_public_b64 TEXT;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_chain_head (
                        singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                        head_seq INTEGER NOT NULL,
                        head_hash TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_entries (
                        seq_no INTEGER PRIMARY KEY,
                        prev_hash TEXT NOT NULL UNIQUE,
                        entry_hash TEXT NOT NULL UNIQUE,
                        signing_key_id TEXT NOT NULL,
                        entry_json TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    "INSERT OR IGNORE INTO audit_chain_head (singleton_id, head_seq, head_hash) VALUES (1, 0, ?)",
                    (GENESIS_HASH,),
                )
                existing_key = conn.execute(
                    "SELECT ed25519_public_pem, pqc_public_b64 FROM audit_signing_keys WHERE key_id = ?",
                    (self._signing_key_id,),
                ).fetchone()
                if existing_key is not None:
                    if str(existing_key[0]) != self._public_pem:
                        raise ValueError(
                            f"Signing key ID collision for '{self._signing_key_id}': "
                            "existing registry entry has a different Ed25519 public key."
                        )
                    if pqc_pub and existing_key[1] and str(existing_key[1]) != pqc_pub:
                        raise ValueError(
                            f"Signing key ID collision for '{self._signing_key_id}': "
                            "existing registry entry has a different ML-DSA-65 public key."
                        )
                    if pqc_pub and not existing_key[1]:
                        conn.execute(
                            "UPDATE audit_signing_keys SET pqc_public_b64 = ? WHERE key_id = ?",
                            (pqc_pub, self._signing_key_id),
                        )
                else:
                    conn.execute(
                        "INSERT INTO audit_signing_keys (key_id, algorithm, ed25519_public_pem, pqc_public_b64, created_at_utc) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            self._signing_key_id,
                            self.signature_alg,
                            self._public_pem,
                            pqc_pub,
                            datetime.now(timezone.utc).isoformat(),
                        ),
                    )
                conn.execute("COMMIT;")
                return
            except sqlite3.OperationalError:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                if attempt == max_attempts:
                    raise
                time.sleep(0.005 * attempt + random.uniform(0.0, 0.01))
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    @property
    def entries(self) -> list[dict[str, Any]]:
        if self._db_path is None:
            return list(self._entries)
        conn = self._open_db()
        try:
            rows = conn.execute("SELECT entry_json FROM audit_entries ORDER BY seq_no ASC").fetchall()
            return [json.loads(r[0]) for r in rows]
        finally:
            conn.close()

    def _build_signed_entry(self, base_fields: dict[str, Any], prev_hash: str, seq_no: int) -> dict[str, Any]:
        payload = {
            **base_fields,
            "seq_no": seq_no,
            "prev_hash": prev_hash,
            "signing_key_id": self._signing_key_id,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hash = hashlib.sha256(canonical).hexdigest()

        if self._hybrid_signer is not None:
            sig_bundle = self._hybrid_signer.sign(canonical)
            return {
                **payload,
                "entry_hash": entry_hash,
                "signature_alg": sig_bundle["signature_alg"],
                "signature_b64": sig_bundle["ed25519_sig_b64"],
                "pqc_signature_b64": sig_bundle["pqc_sig_b64"],
            }

        sig = self._private_key.sign(canonical)
        return {
            **payload,
            "entry_hash": entry_hash,
            "signature_alg": "Ed25519",
            "signature_b64": base64.b64encode(sig).decode("ascii"),
        }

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
        base_fields = {
            "event_id": f"aud-{uuid.uuid4().hex[:12]}",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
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

        if self._db_path is None:
            seq_no = len(self._entries) + 1
            signed_entry = self._build_signed_entry(base_fields, self._prev_hash, seq_no)
            self._prev_hash = str(signed_entry["entry_hash"])
            self._entries.append(signed_entry)
            return signed_entry

        # Shared transactional append with automatic retry on competing multi-replica writes
        max_attempts = 20
        for attempt in range(1, max_attempts + 1):
            conn = self._open_db()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute(
                    "SELECT head_seq, head_hash FROM audit_chain_head WHERE singleton_id = 1"
                ).fetchone()
                assert row is not None
                next_seq = int(row[0]) + 1
                prev_hash = str(row[1])

                signed_entry = self._build_signed_entry(base_fields, prev_hash, next_seq)
                entry_hash = str(signed_entry["entry_hash"])

                conn.execute(
                    "INSERT INTO audit_entries (seq_no, prev_hash, entry_hash, signing_key_id, entry_json) VALUES (?, ?, ?, ?, ?)",
                    (
                        next_seq,
                        prev_hash,
                        entry_hash,
                        self._signing_key_id,
                        json.dumps(signed_entry, sort_keys=True),
                    ),
                )
                conn.execute(
                    "UPDATE audit_chain_head SET head_seq = ?, head_hash = ? WHERE singleton_id = 1",
                    (next_seq, entry_hash),
                )
                conn.execute("COMMIT;")
                return signed_entry
            except (sqlite3.OperationalError, sqlite3.IntegrityError):
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                if attempt == max_attempts:
                    raise
                time.sleep(0.005 * attempt + random.uniform(0.0, 0.01))
            finally:
                conn.close()

        raise RuntimeError("Exhausted transactional retry budget appending to shared audit ledger.")

    def _load_key_ring(self) -> dict[str, tuple[Ed25519PublicKey, str | None]]:
        ring = dict(self._key_ring)
        if self._db_path is not None and self._db_path.exists():
            conn = self._open_db()
            try:
                key_cols = {row[1] for row in conn.execute("PRAGMA table_info(audit_signing_keys);").fetchall()}
                if "pqc_public_b64" in key_cols:
                    rows = conn.execute(
                        "SELECT key_id, ed25519_public_pem, pqc_public_b64 FROM audit_signing_keys"
                    ).fetchall()
                else:
                    rows = [
                        (r[0], r[1], None)
                        for r in conn.execute("SELECT key_id, ed25519_public_pem FROM audit_signing_keys").fetchall()
                    ]
                for kid, pem_str, pqc_pub_b64 in rows:
                    loaded = serialization.load_pem_public_key(str(pem_str).encode("ascii"))
                    if isinstance(loaded, Ed25519PublicKey):
                        ring[str(kid)] = (loaded, str(pqc_pub_b64) if pqc_pub_b64 else None)
            finally:
                conn.close()
        return ring

    def verify_chain(self) -> tuple[bool, str]:
        all_entries = self.entries
        key_ring = self._load_key_ring()
        expected_prev = GENESIS_HASH

        for idx, entry in enumerate(all_entries):
            expected_seq = idx + 1
            if entry.get("seq_no") != expected_seq:
                return False, f"Broken sequence number at index {idx} (expected {expected_seq}, got {entry.get('seq_no')})"
            if entry.get("prev_hash") != expected_prev:
                return False, f"Broken hash chain at index {idx}"

            kid = str(entry.get("signing_key_id", ""))
            key_material = key_ring.get(kid)
            if key_material is None:
                return False, f"Unknown signing_key_id '{kid}' at index {idx}"
            pub_key, pqc_pub_b64 = key_material

            payload = {
                k: v
                for k, v in entry.items()
                if k not in {"entry_hash", "signature_alg", "signature_b64", "pqc_signature_b64"}
            }
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            recomputed = hashlib.sha256(canonical).hexdigest()
            if recomputed != entry.get("entry_hash"):
                return False, f"Tampered payload hash at index {idx}"

            if "pqc_signature_b64" in entry:
                ok = HybridPqcSigner.verify_with_public_keys(
                    message=canonical,
                    ed_pub=pub_key,
                    ed25519_sig_b64=str(entry.get("signature_b64", "")),
                    pqc_sig_b64=str(entry.get("pqc_signature_b64", "")),
                    signature_alg=str(entry.get("signature_alg", "")),
                    pqc_public_b64=pqc_pub_b64,
                )
                if not ok:
                    return False, f"Invalid Hybrid PQC signature for key '{kid}' at index {idx}"
            else:
                try:
                    sig = base64.b64decode(entry["signature_b64"])
                    pub_key.verify(sig, canonical)
                except Exception:
                    return False, f"Invalid Ed25519 signature for key '{kid}' at index {idx}"

            expected_prev = recomputed

        return True, f"Verified {len(all_entries)} chained {self.signature_alg} audit entries across {len(key_ring)} registered key(s)"
