variable "resource_group_name" { type = string }
variable "container_app_environment_id" { type = string }
variable "container_app_env_storage_name" {
  type        = string
  description = "Azure Container Apps Environment AzureFile storage mount name backing /mnt/dcsdata"
}
variable "gateway_uai_id" { type = string }
variable "gateway_uai_client_id" { type = string }
variable "key_vault_uri" { type = string }
variable "container_image" {
  type        = string
  description = "ACR-hosted, pinned container image URI for DCS-MCP Gateway"
}
variable "entra_jwks_url" {
  type        = string
  default     = null
  description = "Optional override for Entra ID JWKS URL"
}
variable "entra_issuer" {
  type        = string
  default     = null
  description = "Optional override for Entra ID issuer URL"
}
variable "shared_db_path" {
  type        = string
  default     = "/mnt/dcsdata/mfg_canonical.db"
  description = "Readable path to shared operational SQLite/mounted datastore in production"
}
variable "iot_gold_path" {
  type        = string
  default     = "/mnt/dcsdata/iot_cell_anomalies_dcs.json"
  description = "Readable path to Lakehouse Gold IoT anomaly feed in production"
}
variable "audit_db_path" {
  type        = string
  default     = "/mnt/dcsdata/dcs_audit_ledger.db"
  description = "Shared transactional SQLite audit ledger path on persistent Azure Files mount"
}
variable "audit_key_path" {
  type        = string
  default     = "/mnt/dcsdata/audit_signing_key.pem"
  description = "Persistent Ed25519 signing key path on /mnt/dcsdata so replica restarts preserve key identity"
}
variable "enable_demo_mode" {
  type        = bool
  default     = false
  description = "Explicit demo dataset toggle (false in production so missing feeds fail closed as 503 Unavailable)"
}
variable "max_replicas" {
  type        = number
  default     = 1
  description = "Maximum Container App replicas (increase to 3 when /mnt/dcsdata shared volume is attached)"
}
variable "tags" { type = map(string) }
