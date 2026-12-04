data "terraform_remote_state" "foundation" {
  backend = "azurerm"
  config = {
    resource_group_name  = "rg-dcsmcp-tfstate-prod-cc-01"
    storage_account_name = var.tfstate_storage_account
    container_name       = "tfstate-dcs-01-foundation"
    key                  = "dcs-01-foundation.tfstate"
    use_azuread_auth     = true
  }
}

locals {
  tags = {
    Workload           = "DCS-MCP-Gateway"
    Environment        = "Lab-Reference"
    CostCenter         = "CC-300-DCS-AI-Security"
    DataClassification = "Confidential-Internal"
    Compliance         = "ISO42001-ISO27001-Law25"
  }
}

module "gateway_workload" {
  source                       = "../../modules/gateway-workload"
  resource_group_name          = data.terraform_remote_state.foundation.outputs.resource_group_name
  container_app_environment_id = data.terraform_remote_state.foundation.outputs.container_app_environment_id
  gateway_uai_id               = data.terraform_remote_state.foundation.outputs.gateway_uai_id
  gateway_uai_client_id        = data.terraform_remote_state.foundation.outputs.gateway_uai_client_id
  key_vault_uri                = data.terraform_remote_state.foundation.outputs.key_vault_uri
  container_image              = var.container_image
  tags                         = local.tags
}
