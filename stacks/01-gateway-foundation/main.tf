locals {
  tags = {
    Workload           = "DCS-MCP-Gateway"
    Environment        = "Lab-Reference"
    CostCenter         = "CC-300-DCS-AI-Security"
    DataClassification = "Confidential-Internal"
    Compliance         = "ISO42001-ISO27001-Law25"
  }
}

resource "azurerm_resource_group" "dcsmcp" {
  name     = "rg-dcsmcp-prod-cc-01"
  location = var.location
  tags     = local.tags
}

module "gateway_foundation" {
  source              = "../../modules/gateway-foundation"
  resource_group_name = azurerm_resource_group.dcsmcp.name
  resource_group_id   = azurerm_resource_group.dcsmcp.id
  location            = var.location
  alert_email         = var.alert_email
  monthly_budget_cad  = var.monthly_budget_cad
  tags                = local.tags
}
