"""ABAC Policy Enforcement Point (PEP) for DCS-MCP Gateway.

Core security invariant:
  An AI agent MUST NEVER retrieve or act on any record that the authenticated
  human identity (verified via Entra RS256 JWT / OBO) is not authorized to see.
"""
from __future__ import annotations

from dcs_gateway.models import IdentityContext, PolicyDecision, ResourceRecord

POLICY_VERSION = "abac-v0.2.0"

ROLE_TOOL_ALLOWLIST: dict[str, set[str]] = {
    "ShopFloorOperator": {"search_pdm_docs", "query_iot_telemetry"},
    "ManufacturingEngineer": {"search_pdm_docs", "query_iot_telemetry"},
    "FinanceAnalyst": {"search_pdm_docs", "query_job_costing", "query_iot_telemetry"},
    "HrPrivacyOfficer": {"search_pdm_docs", "query_hr_safety_records"},
    "ExternalContractor": {"search_pdm_docs"},
}


class AbacPolicyEngine:
    """Evaluates attribute-based access control rules (fail-closed default deny)."""

    def __init__(self, *, inject_broken_export_bug: bool = False) -> None:
        # Used ONLY by the mutation test to prove our Authorization Proof Harness catches leaks!
        self._inject_broken_export_bug = inject_broken_export_bug

    @staticmethod
    def has_required_scope(identity: IdentityContext, required_scope: str = "mfg.read") -> bool:
        scopes = {s.strip() for s in identity.obo_scope.split() if s.strip()}
        return required_scope in scopes or f"api://dcs-mcp-gateway/{required_scope}" in scopes

    def can_invoke_tool(self, identity: IdentityContext, tool_name: str) -> PolicyDecision:
        if not self.has_required_scope(identity, "mfg.read"):
            return PolicyDecision(allow=False, reason_code="DENY_MISSING_DELEGATED_SCOPE", policy_version=POLICY_VERSION)
        allowed = ROLE_TOOL_ALLOWLIST.get(identity.role, set())
        if tool_name not in allowed:
            return PolicyDecision(allow=False, reason_code="DENY_EXCESSIVE_AGENCY_TOOL", policy_version=POLICY_VERSION)
        if identity.allowed_tools and tool_name not in identity.allowed_tools:
            return PolicyDecision(allow=False, reason_code="DENY_TOKEN_SCOPE_MISMATCH", policy_version=POLICY_VERSION)
        return PolicyDecision(allow=True, reason_code="ALLOW_TOOL", policy_version=POLICY_VERSION)

    def evaluate_record(self, identity: IdentityContext, record: ResourceRecord) -> PolicyDecision:
        # 1. Restricted Quebec Law 25 PII gate (explicit HR Privacy Officer + pii_authorized only)
        if record.classification == "Restricted-Law25-PII":
            if identity.role == "HrPrivacyOfficer" and identity.pii_authorized and record.plant_id in identity.plant_ids:
                return PolicyDecision(allow=True, reason_code="ALLOW_HR_LAW25_SCOPED", policy_version=POLICY_VERSION)
            return PolicyDecision(allow=False, reason_code="DENY_LAW25_PII", policy_version=POLICY_VERSION)

        # 2. Export-Controlled (ITAR / CGP) gate
        if record.export_controlled or record.classification == "Export-Controlled":
            if self._inject_broken_export_bug:
                return PolicyDecision(allow=True, reason_code="MUTATION_INJECTED_BUG", policy_version=POLICY_VERSION)
            if (
                identity.role == "ManufacturingEngineer"
                and identity.export_clearance
                and record.plant_id in identity.plant_ids
            ):
                return PolicyDecision(allow=True, reason_code="ALLOW_EXPORT_CLEARED", policy_version=POLICY_VERSION)
            return PolicyDecision(allow=False, reason_code="DENY_EXPORT_CONTROLLED", policy_version=POLICY_VERSION)

        # 3. Confidential Finance margin / job costing gate
        if record.classification == "Confidential-Finance":
            if identity.role == "FinanceAnalyst" and record.plant_id in identity.plant_ids:
                return PolicyDecision(allow=True, reason_code="ALLOW_FINANCE_SCOPED", policy_version=POLICY_VERSION)
            return PolicyDecision(allow=False, reason_code="DENY_CONFIDENTIAL_FINANCE", policy_version=POLICY_VERSION)

        # 4. External Contractor: strictly Public records at assigned plant(s)
        if identity.role == "ExternalContractor":
            if record.classification == "Public" and record.plant_id in identity.plant_ids:
                return PolicyDecision(allow=True, reason_code="ALLOW_CONTRACTOR_PUBLIC", policy_version=POLICY_VERSION)
            return PolicyDecision(allow=False, reason_code="DENY_CONTRACTOR_BOUNDARY", policy_version=POLICY_VERSION)

        # 5. Internal manufacturing records: must belong to caller's authorized plant(s)
        if record.classification == "Internal":
            if record.plant_id not in identity.plant_ids:
                return PolicyDecision(allow=False, reason_code="DENY_CROSS_PLANT", policy_version=POLICY_VERSION)
            if identity.role in {"ManufacturingEngineer", "FinanceAnalyst", "HrPrivacyOfficer"}:
                return PolicyDecision(allow=True, reason_code="ALLOW_INTERNAL_PLANT", policy_version=POLICY_VERSION)
            if identity.role == "ShopFloorOperator" and record.department == "ShopFloor":
                return PolicyDecision(allow=True, reason_code="ALLOW_OPERATOR_DEPT", policy_version=POLICY_VERSION)
            return PolicyDecision(allow=False, reason_code="DENY_DEPARTMENT_SCOPE", policy_version=POLICY_VERSION)

        # 6. Public operational documents (scoped to caller's plant)
        if record.classification == "Public" and record.plant_id in identity.plant_ids:
            return PolicyDecision(allow=True, reason_code="ALLOW_PUBLIC_PLANT", policy_version=POLICY_VERSION)

        return PolicyDecision(allow=False, reason_code="DENY_DEFAULT", policy_version=POLICY_VERSION)
