variable "resource_group_name" { type = string }
variable "container_app_environment_id" { type = string }
variable "gateway_uai_id" { type = string }
variable "gateway_uai_client_id" { type = string }
variable "key_vault_uri" { type = string }
variable "container_image" {
  type        = string
  default     = "mcr.microsoft.com/azuredocs/containerapps-helloworld:latest"
  description = "Container image URI (replace with your ACR-pushed dcs-mcp-gateway image URI after docker push)"
}
variable "tags" { type = map(string) }
