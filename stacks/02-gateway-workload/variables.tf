variable "tfstate_storage_account" {
  type        = string
  description = "Bootstrap Terraform remote state storage account name"
}

variable "container_image" {
  type        = string
  description = "ACR-hosted, pinned container image URI for DCS-MCP Gateway (e.g., acrdcs.azurecr.io/dcs-mcp-gateway@sha256:...)"

  validation {
    condition     = !can(regex("containerapps-helloworld", var.container_image)) && !endswith(var.container_image, ":latest")
    error_message = "container_image must reference the built DCS-MCP Gateway image with an immutable tag or digest (never hello-world or :latest)."
  }
}

variable "entra_jwks_url" {
  type        = string
  default     = null
  description = "Optional override for Microsoft Entra ID v2.0 JWKS URL (defaults to current tenant discovery endpoint)"
}

variable "entra_issuer" {
  type        = string
  default     = null
  description = "Optional override for Microsoft Entra ID v2.0 token issuer URL (defaults to current tenant v2.0 issuer)"
}

variable "shared_db_path" {
  type        = string
  default     = "/mnt/dcsdata/mfg_canonical.db"
  description = "Readable path to shared operational datastore in production"
}

variable "iot_gold_path" {
  type        = string
  default     = "/mnt/dcsdata/iot_cell_anomalies_dcs.json"
  description = "Readable path to Lakehouse Gold IoT anomaly feed in production"
}

variable "audit_db_path" {
  type        = string
  default     = "/mnt/dcsdata/dcs_audit_ledger.db"
  description = "Shared transactional audit ledger path on persistent Azure Files mount"
}

variable "audit_key_path" {
  type        = string
  default     = "/mnt/dcsdata/audit_signing_key.pem"
  description = "Persistent Ed25519 signing key path on /mnt/dcsdata"
}

variable "enable_demo_mode" {
  type        = bool
  default     = false
  description = "Explicit synthetic demo mode toggle (false in production; missing feeds report 503 Unavailable)"
}

variable "max_replicas" {
  type        = number
  default     = 1
  description = "Maximum Container App replicas (set >1 only when shared storage volume is mounted at /mnt/dcsdata)"
}
