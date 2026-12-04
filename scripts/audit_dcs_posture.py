#!/usr/bin/env python3
"""Post-deploy Azure Compliance & FinOps Auditor for DCS-MCP Gateway.

Exits 0 on PASS, 2 (fail-closed) on any FAIL finding.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def az_json(args: list[str]) -> Any:
    proc = subprocess.run(
        ["az", *args, "-o", "json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"az {' '.join(args)} failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout) if proc.stdout.strip() else []


def check(name: str, passed: bool, detail: str) -> dict[str, Any]:
    return {"check": name, "status": "PASS" if passed else "FAIL", "detail": detail}


def run_audit(resource_group: str) -> dict[str, Any]:
    results: list[dict[str, Any]] = []

    resources = az_json(["resource", "list", "--resource-group", resource_group])
    non_ca = [
        r["name"]
        for r in resources
        if r.get("location", "").lower() not in {"canadacentral", "canadaeast", "global"}
    ]
    results.append(
        check(
            "canadian_data_residency",
            len(non_ca) == 0 and len(resources) > 0,
            f"Checked {len(resources)} resources; non-Canadian: {non_ca or 'none'}",
        )
    )

    vaults = az_json(["keyvault", "list", "--resource-group", resource_group])
    for kv in vaults:
        detail = az_json(["keyvault", "show", "--name", kv["name"], "--resource-group", resource_group])
        props = detail.get("properties", {})
        rbac = props.get("enableRbacAuthorization") is True
        soft_del = props.get("enableSoftDelete") is True
        results.append(
            check(
                f"keyvault_rbac:{kv['name']}",
                rbac and soft_del,
                f"enableRbacAuthorization={rbac}, enableSoftDelete={soft_del}",
            )
        )

    apps = az_json(["containerapp", "list", "--resource-group", resource_group])
    for app in apps:
        min_rep = app.get("properties", {}).get("template", {}).get("scale", {}).get("minReplicas", -1)
        ingress = app.get("properties", {}).get("configuration", {}).get("ingress", {})
        https_only = ingress.get("allowInsecure") is False
        has_identity = app.get("identity", {}).get("type", "None") != "None"
        results.append(
            check(
                f"containerapp_hardening:{app['name']}",
                min_rep == 0 and https_only and has_identity,
                f"scale_to_zero(minReplicas==0)={min_rep == 0}, https_only={https_only}, managed_identity={has_identity}",
            )
        )

    failures = [r for r in results if r["status"] == "FAIL"]
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "resource_group": resource_group,
        "summary": {
            "total": len(results),
            "passed": len(results) - len(failures),
            "failed": len(failures),
            "overall": "PASS" if not failures else "FAIL",
        },
        "checks": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit DCS-MCP Gateway Azure posture.")
    parser.add_argument("--resource-group", default="rg-dcsmcp-prod-cc-01")
    parser.add_argument("--output", default="audit_reports/dcs_posture.json")
    args = parser.parse_args()

    report = run_audit(args.resource_group)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"Audit overall: {report['summary']['overall']} ({report['summary']['passed']}/{report['summary']['total']})")
    for item in report["checks"]:
        print(f"  [{item['status']}] {item['check']} — {item['detail']}")
    return 0 if report["summary"]["failed"] == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
