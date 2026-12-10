#!/usr/bin/env python3
"""Multi-Cloud Cryptographic Inventory -> Function-Aware CycloneDX 1.6 CBOM & Canada ITSM.40.001 Auditor.

Evaluates each cryptographic asset separately across its functional roles:
  1. `key_establishment` (KEM / key agreement / asymmetric key wrap)
  2. `signature_auth`    (digital signature / authentication)
  3. `symmetric_protection` (bulk encryption / symmetric wrap / hash integrity)

Key guarantees:
  - Classical ECDHE / RSA paired with AES-256 or SHA-384 (e.g., `TLS1.2-ECDHE-RSA-AES-256-GCM-SHA-384`)
    is properly flagged as QUANTUM_VULNERABLE for migration (never masked by AES-256 or SHA-384!).
  - `AES-256` alone is classified strictly as symmetric protection (NIST Level 5) and makes
    NO claim about a connection's key exchange (if a TLS/connection asset lists only AES-256
    without specifying KEX, its key establishment is reported `unknown`).
  - `ML-DSA-65` is identified as a post-quantum signature at NIST Quantum Security Level 3.
  - Emits strictly schema-valid CycloneDX 1.6 JSON (`bom-1.6.schema.json`).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dcs_gateway.pqc_crypto import benchmark_pqc_vs_classical

ASSUMED_CRQC_HORIZON_YEARS = 8  # Conservative planning horizon (~2034 vs GC 2031/2035 deadlines)

VALID_CDX_PRIMITIVES = {
    "ae",
    "authenticated-encryption",
    "block-cipher",
    "combiner",
    "drbg",
    "hash",
    "kdf",
    "kem",
    "key-agree",
    "mac",
    "other",
    "pke",
    "signature",
    "stream-cipher",
    "unknown",
    "xof",
}

PQC_KEX_PATTERNS = (
    (r"ML-KEM-1024", 5),
    (r"X25519MLKEM768|SECP256R1MLKEM768|ML-KEM-768", 3),
    (r"ML-KEM-512", 1),
)
CLASSICAL_KEX_RE = re.compile(r"\b(ECDHE|ECDH|DHE|DH|X25519|X448)\b|RSA(?:[-_ ]?\d+)?.*WRAP", re.IGNORECASE)

PQC_SIG_PATTERNS = (
    (r"ML-DSA-87|SLH-DSA-\w*256\w*", 5),
    (r"ML-DSA-65|SLH-DSA-\w*192\w*", 3),
    (r"ML-DSA-44|SLH-DSA-\w*128\w*", 2),
)
EXPLICIT_CLASSICAL_SIG_RE = re.compile(r"\b(RS256|RS384|RS512|PS256|ECDSA|ED25519|ED448|DSA)\b", re.IGNORECASE)
CLASSICAL_SIG_RE = re.compile(r"\b(RS256|RS384|RS512|PS256|ECDSA|ED25519|ED448|DSA)\b|RSA", re.IGNORECASE)

SAFE_SYM_PATTERNS = (
    (r"AES[-_ ]?256|CHACHA20", 5),
    (r"AES[-_ ]?192", 3),
)
WEAKENED_SYM_PATTERNS = (
    (r"AES[-_ ]?128", 1),
)
BROKEN_SYM_RE = re.compile(r"\b(3DES|DES|RC4|MD5|SHA[-_ ]?1)\b", re.IGNORECASE)
SAFE_HASH_RE = re.compile(r"\b(SHA[-_ ]?384|SHA[-_ ]?512|SHA3[-_ ]?256|SHA3[-_ ]?384|SHA3[-_ ]?512)\b", re.IGNORECASE)


def _match_level(text: str, patterns: tuple[tuple[str, int], ...]) -> int | None:
    for pat, lvl in patterns:
        if re.search(pat, text, re.IGNORECASE):
            return lvl
    return None


def analyze_crypto_functions(asset: dict[str, Any]) -> dict[str, Any]:
    """Assess KEX, signature, and symmetric protection independently without token leakage across roles."""
    alg = str(asset.get("algorithm", "")).strip()
    kt = str(asset.get("key_type", "")).strip().lower()
    upper_alg = alg.upper()

    is_transport = any(tok in kt for tok in ("tls", "transport", "mtls", "connection")) or "TLS" in upper_alg
    is_kex_role = is_transport or any(tok in kt for tok in ("kex", "kem", "key-agree", "asymmetric-kex"))
    is_sig_role = is_transport or any(tok in kt for tok in ("sign", "jwt", "cert", "identity", "auth"))
    is_sym_role = any(tok in kt for tok in ("symmetric", "cipher", "ae")) or (
        "wrap" in kt and "asymmetric" not in kt
    )

    # Strip hybrid KEX token temporarily when checking standalone X25519 so X25519MLKEM768 isn't misread as classical-only
    alg_without_hybrid_kem = re.sub(r"X25519MLKEM768|SECP256R1MLKEM768", "", upper_alg)

    # 1. Key Establishment assessment
    pqc_kex_lvl = _match_level(upper_alg, PQC_KEX_PATTERNS)
    if pqc_kex_lvl is not None:
        kex_status = "quantum_safe"
    elif CLASSICAL_KEX_RE.search(alg_without_hybrid_kem) or ("RSA" in upper_alg and is_kex_role):
        kex_status = "quantum_vulnerable"
    elif is_kex_role:
        kex_status = "unknown"
    else:
        kex_status = "not_applicable"

    # 2. Signature / Authentication assessment
    pqc_sig_lvl = _match_level(upper_alg, PQC_SIG_PATTERNS)
    if pqc_sig_lvl is not None:
        sig_status = "quantum_safe"
    elif EXPLICIT_CLASSICAL_SIG_RE.search(upper_alg) or ("RSA" in upper_alg and (is_sig_role or not is_kex_role)):
        sig_status = "quantum_vulnerable"
    elif is_sig_role:
        sig_status = "unknown"
    else:
        sig_status = "not_applicable"

    # 3. Symmetric / Hash assessment
    sym_lvl = _match_level(upper_alg, SAFE_SYM_PATTERNS)
    weak_sym_lvl = _match_level(upper_alg, WEAKENED_SYM_PATTERNS)
    if BROKEN_SYM_RE.search(upper_alg):
        sym_status = "quantum_vulnerable"
        sym_effective_lvl: int | None = 0
    elif sym_lvl is not None:
        sym_status = "quantum_safe"
        sym_effective_lvl = sym_lvl
    elif weak_sym_lvl is not None:
        sym_status = "quantum_weakened"
        sym_effective_lvl = weak_sym_lvl
    elif SAFE_HASH_RE.search(upper_alg):
        sym_status = "quantum_safe"
        sym_effective_lvl = 5
    elif is_sym_role:
        sym_status = "unknown"
        sym_effective_lvl = None
    else:
        sym_status = "not_applicable"
        sym_effective_lvl = None

    # Determine primary CycloneDX primitive enum
    if pqc_sig_lvl is not None or (sig_status != "not_applicable" and not is_transport and not is_kex_role):
        cdx_primitive = "signature"
    elif pqc_kex_lvl is not None or ("kem" in kt):
        cdx_primitive = "kem"
    elif is_transport or "key-agree" in kt or "ECDHE" in upper_alg:
        cdx_primitive = "key-agree"
    elif is_kex_role and "RSA" in upper_alg:
        cdx_primitive = "pke"
    elif is_sym_role or sym_lvl is not None or weak_sym_lvl is not None:
        cdx_primitive = "ae" if "GCM" in upper_alg else "block-cipher"
    elif SAFE_HASH_RE.search(upper_alg):
        cdx_primitive = "hash"
    else:
        cdx_primitive = "unknown"

    statuses = [s for s in (kex_status, sig_status, sym_status) if s != "not_applicable"]
    has_unknown = ("unknown" in statuses) or (len(statuses) == 0)
    has_vulnerable = "quantum_vulnerable" in statuses

    # Effective NIST quantum security level = weakest applicable function (0 if any known Shor-vulnerable, None if unknown)
    if has_vulnerable:
        nist_level: int | None = 0
    elif has_unknown:
        nist_level = None
    else:
        candidate_levels = [
            lvl
            for lvl in (
                pqc_kex_lvl if kex_status != "not_applicable" else None,
                pqc_sig_lvl if sig_status != "not_applicable" else None,
                sym_effective_lvl if sym_status != "not_applicable" else None,
            )
            if lvl is not None
        ]
        nist_level = min(candidate_levels) if candidate_levels else None

    return {
        "key_establishment": kex_status,
        "signature_auth": sig_status,
        "symmetric_protection": sym_status,
        "cdx_primitive": cdx_primitive if cdx_primitive in VALID_CDX_PRIMITIVES else "unknown",
        "has_unknown": has_unknown,
        "has_vulnerable": has_vulnerable,
        "quantum_safe": (not has_unknown) and (not has_vulnerable) and ("quantum_weakened" not in statuses),
        "nist_quantum_security_level": nist_level,
    }


def classify_asset(asset: dict[str, Any]) -> dict[str, Any]:
    fn = analyze_crypto_functions(asset)
    x_shelf = int(asset.get("data_confidentiality_years", 5))
    y_mig = int(asset.get("estimated_migration_years", 2))

    # HNDL affects key establishment / asymmetric encryption confidentiality directly (and unknown transport KEX)
    kex_exposed_to_hndl = fn["key_establishment"] in {"quantum_vulnerable", "unknown"} or (
        fn["has_vulnerable"] and asset.get("key_type") != "ephemeral-jwt-signing"
    )
    mosca_at_risk = (not fn["quantum_safe"]) and kex_exposed_to_hndl and ((x_shelf + y_mig) > ASSUMED_CRQC_HORIZON_YEARS)

    if fn["has_unknown"] and not fn["has_vulnerable"]:
        milestone = "UNKNOWN_INCOMPLETE_SPEC"
        recommendation = (
            "Inventory record lacks complete key-establishment or signature algorithm details; "
            "inspect TLS/endpoint configuration before claiming quantum readiness."
        )
    elif fn["quantum_safe"]:
        milestone = "QUANTUM_SAFE_COMPLIANT"
        if fn["key_establishment"] == "not_applicable" and fn["symmetric_protection"] == "quantum_safe":
            recommendation = (
                "Symmetric protection is quantum-resistant (Grover-safe); note this asset governs "
                "at-rest/wrapping protection only and makes no claim about transport key exchange."
            )
        else:
            recommendation = "Maintain cryptographic agility and verify FIPS 140-3 HSM custody."
    elif (
        (asset.get("internet_exposed") and asset.get("key_type") != "ephemeral-jwt-signing")
        or mosca_at_risk
        or asset.get("criticality") == "CRITICAL"
    ):
        milestone = "ITSM.40.001_PRIORITY_2031"
        if asset.get("cloud") == "Azure" and "Key Vault" in str(asset.get("service", "")):
            recommendation = (
                "Azure Key Vault lacks native ML-KEM/ML-DSA keys (verified Dec 2026); migrate to "
                "AES-256 (oct-HSM) envelope wrapping for .NET 10 / OpenSSL 3.5 PQC keys or AWS KMS ML-DSA-65 root signing."
            )
        elif fn["key_establishment"] == "quantum_vulnerable":
            recommendation = "Migrate classical key exchange to Hybrid TLS 1.3 X25519MLKEM768 (FIPS 203) before 2031."
        else:
            recommendation = "Migrate classical signatures to Composite Ed25519+ML-DSA-65 (FIPS 204) before 2031."
    else:
        milestone = "ITSM.40.001_STANDARD_2035"
        recommendation = "Track in annual TBS/ITSM.40.001 crypto inventory; migrate when IdP/platform enables FIPS 204."

    return {
        **asset,
        "function_assessment": {
            "key_establishment": fn["key_establishment"],
            "signature_auth": fn["signature_auth"],
            "symmetric_protection": fn["symmetric_protection"],
        },
        "cdx_primitive": fn["cdx_primitive"],
        "nist_quantum_security_level": fn["nist_quantum_security_level"],
        "quantum_safe": fn["quantum_safe"],
        "mosca_x_plus_y_years": x_shelf + y_mig,
        "mosca_hndl_at_risk": mosca_at_risk,
        "itsm_40_001_tier": milestone,
        "recommended_remediation": recommendation,
    }


def build_cyclonedx_cbom(
    dump_path: Path,
    output_path: Path,
    benchmark_iters: int = 200,
    benchmark_output_path: Path | None = None,
) -> dict[str, Any]:
    raw = json.loads(dump_path.read_text(encoding="utf-8"))
    classified = [classify_asset(a) for a in raw["assets"]]

    counts = {
        "total_assets": len(classified),
        "quantum_safe": sum(1 for a in classified if a["quantum_safe"]),
        "priority_2031": sum(1 for a in classified if a["itsm_40_001_tier"] == "ITSM.40.001_PRIORITY_2031"),
        "standard_2035": sum(1 for a in classified if a["itsm_40_001_tier"] == "ITSM.40.001_STANDARD_2035"),
        "unknown_incomplete": sum(1 for a in classified if a["itsm_40_001_tier"] == "UNKNOWN_INCOMPLETE_SPEC"),
        "mosca_hndl_at_risk": sum(1 for a in classified if a["mosca_hndl_at_risk"]),
    }
    benchmark = benchmark_pqc_vs_classical(iterations=benchmark_iters)
    mtu = benchmark["network_mtu_analysis"]

    components: list[dict[str, Any]] = []
    for a in classified:
        alg_props: dict[str, Any] = {
            "primitive": a["cdx_primitive"],
            "parameterSetIdentifier": str(a["algorithm"]),
        }
        if a["nist_quantum_security_level"] is not None:
            alg_props["nistQuantumSecurityLevel"] = a["nist_quantum_security_level"]

        fa = a["function_assessment"]
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": a["asset_id"],
                "name": f"{a['cloud']} :: {a['service']} ({a['asset_id']})",
                "description": a["purpose"],
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": alg_props,
                },
                "properties": [
                    {"name": "itsm.40.001.tier", "value": a["itsm_40_001_tier"]},
                    {"name": "pqc.function.key_establishment", "value": fa["key_establishment"]},
                    {"name": "pqc.function.signature_auth", "value": fa["signature_auth"]},
                    {"name": "pqc.function.symmetric_protection", "value": fa["symmetric_protection"]},
                    {"name": "mosca.hndl.at_risk", "value": str(a["mosca_hndl_at_risk"]).lower()},
                    {"name": "remediation", "value": a["recommended_remediation"]},
                    {"name": "source.key_type", "value": str(a["key_type"])},
                ],
            }
        )

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "name": "ARND-3Layer-Sovereign-Cloud-Platform",
                "version": "0.3.0",
            },
            "properties": [
                {"name": "source.dump", "value": str(dump_path)},
                {"name": "standard.alignment", "value": "CCCS ITSM.40.001 (2026 Inventory -> 2031 Priority -> 2035 Full)"},
                {"name": "summary.total_assets", "value": str(counts["total_assets"])},
                {"name": "summary.quantum_safe", "value": str(counts["quantum_safe"])},
                {"name": "summary.priority_2031", "value": str(counts["priority_2031"])},
                {"name": "summary.standard_2035", "value": str(counts["standard_2035"])},
                {"name": "summary.unknown_incomplete", "value": str(counts["unknown_incomplete"])},
                {"name": "summary.mosca_hndl_at_risk", "value": str(counts["mosca_hndl_at_risk"])},
                {"name": "pqc.mtu.classical_signed_mqtt_bytes", "value": str(mtu["classical_signed_mqtt_bytes"])},
                {"name": "pqc.mtu.classical_tcp_segments", "value": str(mtu["classical_tcp_segments"])},
                {"name": "pqc.mtu.hybrid_mldsa65_signed_mqtt_bytes", "value": str(mtu["hybrid_mldsa65_signed_mqtt_bytes"])},
                {"name": "pqc.mtu.hybrid_mldsa65_tcp_segments", "value": str(mtu["hybrid_mldsa65_tcp_segments"])},
            ],
        },
        "components": components,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(cbom, indent=2) + "\n", encoding="utf-8")

    bench_path = benchmark_output_path or output_path.with_name(f"{output_path.stem}.benchmark.json")
    bench_report = {
        "generated_at_utc": cbom["metadata"]["timestamp"],
        "cbom_serial_number": cbom["serialNumber"],
        "summary": counts,
        "classified_assets": classified,
        "pqc_mtu_latency_benchmark": benchmark,
    }
    bench_path.write_text(json.dumps(bench_report, indent=2) + "\n", encoding="utf-8")
    return cbom


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Function-Aware CycloneDX 1.6 CBOM & ITSM.40.001 Report.")
    parser.add_argument("--input-dump", type=Path, default=Path("eval/dumps/multicloud_crypto_inventory_dump.json"))
    parser.add_argument("--output", type=Path, default=Path("audit_reports/itsm_40_001_cbom.cdx.json"))
    parser.add_argument("--iterations", type=int, default=200)
    args = parser.parse_args()

    cbom = build_cyclonedx_cbom(args.input_dump, args.output, benchmark_iters=args.iterations)
    props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    print("=== CycloneDX 1.6 CBOM & Canada ITSM.40.001 PQC Audit Complete ===")
    print(
        f"  Assets Scanned: {props['summary.total_assets']} | Quantum-Safe: {props['summary.quantum_safe']} "
        f"| 2031 Priority: {props['summary.priority_2031']} | 2035 Standard: {props['summary.standard_2035']} "
        f"| Unknown: {props['summary.unknown_incomplete']}"
    )
    print(f"  Mosca HNDL At-Risk: {props['summary.mosca_hndl_at_risk']} assets")
    print(f"  CBOM Written To: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
