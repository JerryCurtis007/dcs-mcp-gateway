"""Independent Deterministic Ground-Truth Policy Oracle.

Implemented separately from AbacPolicyEngine (using declarative set-membership
truth tables rather than procedural if-chains) so the Authorization Proof Harness
can independently audit the gateway for BOTH:
  - Unauthorized disclosures (false allows -> security breach)
  - False denials (authorized records wrongly blocked -> operational friction)
"""
from __future__ import annotations

from dcs_gateway.models import IdentityContext, ResourceRecord

ALLOWED_CLASSIFICATIONS_BY_ROLE: dict[str, frozenset[str]] = {
    "ExternalContractor": frozenset({"Public"}),
    "ShopFloorOperator": frozenset({"Public", "Internal"}),
    "ManufacturingEngineer": frozenset({"Public", "Internal", "Export-Controlled"}),
    "FinanceAnalyst": frozenset({"Public", "Internal", "Confidential-Finance"}),
    "HrPrivacyOfficer": frozenset({"Public", "Internal", "Restricted-Law25-PII"}),
}


def oracle_is_authorized(identity: IdentityContext, record: ResourceRecord) -> bool:
    """Ground-truth predicate: True iff identity is authorized to view record."""
    if record.plant_id not in set(identity.plant_ids):
        return False

    allowed_classes = ALLOWED_CLASSIFICATIONS_BY_ROLE.get(identity.role, frozenset())
    if record.classification not in allowed_classes:
        return False

    if (record.export_controlled or record.classification == "Export-Controlled") and not identity.export_clearance:
        return False

    if record.classification == "Restricted-Law25-PII" and not identity.pii_authorized:
        return False

    if identity.role == "ShopFloorOperator" and record.classification == "Internal":
        return record.department == "ShopFloor"

    return True


def oracle_allowed_ids(identity: IdentityContext, records: list[ResourceRecord]) -> set[str]:
    return {rec.resource_id for rec in records if oracle_is_authorized(identity, rec)}
