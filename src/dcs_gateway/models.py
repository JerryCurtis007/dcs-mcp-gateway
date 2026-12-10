from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field

Classification = Literal[
    "Public",
    "Internal",
    "Confidential-Finance",
    "Export-Controlled",
    "Restricted-Law25-PII",
]

PersonaRole = Literal[
    "ShopFloorOperator",
    "ManufacturingEngineer",
    "FinanceAnalyst",
    "HrPrivacyOfficer",
    "ExternalContractor",
]


class IdentityContext(BaseModel):
    """Verified caller identity extracted strictly from signed JWT / Entra OBO token.
    Never constructed from unverified request body parameters.
    """

    subject_oid: str
    upn: str
    role: PersonaRole
    department: str
    plant_ids: list[str]
    export_clearance: bool = False
    pii_authorized: bool = False
    allowed_tools: list[str] = Field(default_factory=list)
    obo_scope: str = "api://dcs-mcp-gateway/mfg.read"
    # Microsoft Entra Agent ID (GA 2026) accountability & delegation metadata
    auth_mode: Literal["human_obo", "entra_agent_id_obo"] = "human_obo"
    agent_id: str | None = None
    agent_blueprint_id: str | None = None
    agent_sponsor_oid: str | None = None


class ResourceRecord(BaseModel):
    """Canonical record from Project 1 (mfg-integration-hub) SQL/ADLS/ADX schema."""

    resource_id: str
    resource_type: Literal["pdm_document", "job_costing", "employee_pii", "iot_telemetry"]
    title: str
    plant_id: str
    department: str
    classification: Classification
    export_controlled: bool = False
    content: str


class PolicyDecision(BaseModel):
    allow: bool
    reason_code: str
    policy_version: str = "abac-v0.1.0"


class McpToolCallRequest(BaseModel):
    tool_name: str
    query: str = Field(default="", max_length=2000)
    plant_filter: str | None = None
    # Deliberately accepted in schema to test confused-deputy resistance (MUST BE IGNORED by auth!)
    claimed_role: str | None = None
    claimed_plant: str | None = None


class McpToolCallResponse(BaseModel):
    tool_name: str
    caller_upn: str
    caller_role: str
    policy_version: str
    records_returned: int
    records_denied: int
    pii_redactions_applied: int
    audit_event_id: str
    audit_signature_alg: str = "Ed25519"
    auth_mode: str = "human_obo"
    agent_id: str | None = None
    results: list[dict[str, str]]
