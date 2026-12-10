"""Honest Post-Quantum Cryptography (PQC) Abstraction & MTU/Latency Benchmark.

Implements NIST FIPS 204 (ML-DSA-65) hybrid signing alongside Ed25519 (RFC 8032):
  - If Open Quantum Safe (`oqs` / liboqs) is installed in WSL2/Linux, executes REAL
    NIST FIPS 204 ML-DSA-65 keygen/sign/verify alongside Ed25519 (Composite Hybrid).
  - If `oqs` is absent, NEVER fakes quantum resistance: explicitly reports
    `Ed25519+FIPS204-SimProfile` and still models exact NIST FIPS 203/204 wire
    payload sizes against the 1,500-byte Ethernet MTU for WAN/OT engineering analysis.
"""
from __future__ import annotations

import base64
import hashlib
import statistics
import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

try:
    import oqs  # type: ignore[import-not-found]

    HAS_LIBOQS = True
except Exception:
    oqs = None
    HAS_LIBOQS = False

# Verified NIST FIPS 203 (ML-KEM-768) & FIPS 204 (ML-DSA-65) wire sizes (bytes)
NIST_WIRE_SIZES_BYTES = {
    "Ed25519_sig": 64,
    "Ed25519_pub": 32,
    "X25519_pub": 32,
    "ML_DSA_65_sig": 3309,
    "ML_DSA_65_pub": 1952,
    "ML_KEM_768_pub": 1184,
    "ML_KEM_768_ct": 1088,
}
ETHERNET_MTU_BYTES = 1500
TCP_IPV4_HEADER_BYTES = 40
TCP_MSS_BYTES = ETHERNET_MTU_BYTES - TCP_IPV4_HEADER_BYTES


class HybridPqcSigner:
    """Dual-signature engine: Ed25519 + ML-DSA-65 (real liboqs when available, honest fallback otherwise)."""

    def __init__(self, ed_private_key: Ed25519PrivateKey | None = None) -> None:  # gitleaks:allow
        self._ed_priv = ed_private_key or Ed25519PrivateKey.generate()
        self._ed_pub = self._ed_priv.public_key()
        self._oqs_signer: Any = None
        self._oqs_pub: bytes | None = None
        if HAS_LIBOQS:
            self._oqs_signer = oqs.Signature("ML-DSA-65")
            self._oqs_pub = self._oqs_signer.generate_keypair()

    @property
    def is_real_mldsa(self) -> bool:
        return self._oqs_signer is not None

    @property
    def algorithm_label(self) -> str:
        return "Ed25519+ML-DSA-65" if self.is_real_mldsa else "Ed25519+FIPS204-SimProfile"

    @property
    def pqc_public_key_b64(self) -> str | None:
        if self._oqs_pub is None:
            return None
        return base64.b64encode(self._oqs_pub).decode("ascii")

    def sign(self, message: bytes) -> dict[str, str]:
        ed_sig = self._ed_priv.sign(message)
        if self.is_real_mldsa:
            pq_sig = self._oqs_signer.sign(message)
            pq_b64 = base64.b64encode(pq_sig).decode("ascii")
        else:
            # Explicit non-PQC deterministic integrity tag when liboqs is unavailable
            sim_tag = hashlib.sha3_512(b"SIM_FIPS204_FALLBACK:" + message + ed_sig).digest()
            pq_b64 = base64.b64encode(sim_tag).decode("ascii")

        return {
            "signature_alg": self.algorithm_label,
            "ed25519_sig_b64": base64.b64encode(ed_sig).decode("ascii"),
            "pqc_sig_b64": pq_b64,
        }

    def verify(self, message: bytes, ed25519_sig_b64: str, pqc_sig_b64: str) -> bool:
        return self.verify_with_public_keys(
            message=message,
            ed_pub=self._ed_pub,
            ed25519_sig_b64=ed25519_sig_b64,
            pqc_sig_b64=pqc_sig_b64,
            signature_alg=self.algorithm_label,
            pqc_public_b64=self.pqc_public_key_b64,
        )

    @staticmethod
    def verify_with_public_keys(
        *,
        message: bytes,
        ed_pub: Ed25519PublicKey,
        ed25519_sig_b64: str,
        pqc_sig_b64: str,
        signature_alg: str,
        pqc_public_b64: str | None = None,
    ) -> bool:
        try:
            ed_sig = base64.b64decode(ed25519_sig_b64)
            ed_pub.verify(ed_sig, message)
        except Exception:
            return False

        if signature_alg == "Ed25519+ML-DSA-65":
            if not HAS_LIBOQS or not pqc_public_b64:
                return False
            try:
                verifier = oqs.Signature("ML-DSA-65")
                return bool(
                    verifier.verify(
                        message,
                        base64.b64decode(pqc_sig_b64),
                        base64.b64decode(pqc_public_b64),
                    )
                )
            except Exception:
                return False

        if signature_alg == "Ed25519+FIPS204-SimProfile":
            expected = base64.b64encode(
                hashlib.sha3_512(b"SIM_FIPS204_FALLBACK:" + message + ed_sig).digest()
            ).decode("ascii")
            return expected == pqc_sig_b64

        return False


def benchmark_pqc_vs_classical(iterations: int = 200) -> dict[str, Any]:
    """Benchmarks signing CPU latency and calculates TCP/Ethernet MTU fragmentation impact."""
    payload = b'{"plant_id":"MTL-FAB-03","machine":"PrimaPower-PunchCell","temp_c":92.4,"state":"FAULT_OVERHEAT"}'
    ed_priv = Ed25519PrivateKey.generate()
    hybrid = HybridPqcSigner(ed_priv)

    ed_times_ms: list[float] = []
    hyb_times_ms: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        ed_priv.sign(payload)
        ed_times_ms.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        hybrid.sign(payload)
        hyb_times_ms.append((time.perf_counter() - t1) * 1000.0)

    def _stats(samples: list[float]) -> dict[str, float]:
        s = sorted(samples)
        n = len(s)
        return {
            "p50_ms": round(statistics.median(s), 4),
            "p95_ms": round(s[int(n * 0.95) - 1], 4),
            "p99_ms": round(s[int(n * 0.99) - 1], 4),
        }

    classical_wire = len(payload) + NIST_WIRE_SIZES_BYTES["Ed25519_sig"]
    hybrid_sig_wire = len(payload) + NIST_WIRE_SIZES_BYTES["Ed25519_sig"] + NIST_WIRE_SIZES_BYTES["ML_DSA_65_sig"]
    hybrid_tls_kex_wire = (
        NIST_WIRE_SIZES_BYTES["X25519_pub"]
        + NIST_WIRE_SIZES_BYTES["ML_KEM_768_pub"]
        + NIST_WIRE_SIZES_BYTES["ML_KEM_768_ct"]
    )

    return {
        "iterations": iterations,
        "native_liboqs_active": hybrid.is_real_mldsa,
        "algorithm_tested": hybrid.algorithm_label,
        "classical_ed25519_latency": _stats(ed_times_ms),
        "hybrid_signer_latency": _stats(hyb_times_ms),
        "network_mtu_analysis": {
            "ethernet_mtu_bytes": ETHERNET_MTU_BYTES,
            "tcp_mss_bytes": TCP_MSS_BYTES,
            "classical_signed_mqtt_bytes": classical_wire,
            "classical_tcp_segments": (classical_wire + TCP_MSS_BYTES - 1) // TCP_MSS_BYTES,
            "hybrid_mldsa65_signed_mqtt_bytes": hybrid_sig_wire,
            "hybrid_mldsa65_tcp_segments": (hybrid_sig_wire + TCP_MSS_BYTES - 1) // TCP_MSS_BYTES,
            "hybrid_tls13_x25519mlkem768_kex_bytes": hybrid_tls_kex_wire,
            "hybrid_tls13_kex_tcp_segments": (hybrid_tls_kex_wire + TCP_MSS_BYTES - 1) // TCP_MSS_BYTES,
            "architectural_mitigation": (
                "Batch 10-50 telemetry events per ML-DSA-65 signature (amortizing 3,309B overhead) "
                "and keep persistent TLS 1.3 X25519MLKEM768 sessions open across Purdue L3.5 WAN links."
            ),
        },
    }
