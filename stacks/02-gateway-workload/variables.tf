variable "tfstate_storage_account" {
  type        = string
  description = "Bootstrap Terraform remote state storage account name"
}

variable "container_image" {
  type        = string
  default     = "mcr.microsoft.com/azuredocs/containerapps-helloworld:latest"
  description = "Container image URI for DCS-MCP Gateway"
}
