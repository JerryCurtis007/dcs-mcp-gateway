# ==============================================================================
# Module: gateway-foundation | Log Analytics (0.5 GB/d cap), RBAC Key Vault,
# User-Assigned Managed Identity, Consumption Container App Env & RG Budget
# ==============================================================================
terraform {
  required_version = ">= 1.9.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.30"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

data "azurerm_client_config" "current" {}

resource "random_string" "suffix" {
  length  = 6
  special = false
  upper   = false
}

resource "azurerm_log_analytics_workspace" "main" {
  name                = "log-dcsmcp-prod-cc-${random_string.suffix.result}"
  location            = var.location
  resource_group_name = var.resource_group_name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  daily_quota_gb      = 0.5
  tags                = var.tags
}

resource "azurerm_key_vault" "main" {
  name                       = "kv-dcsmcp-${random_string.suffix.result}"
  location                   = var.location
  resource_group_name        = var.resource_group_name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = "standard"
  rbac_authorization_enabled = true
  soft_delete_retention_days = 7
  purge_protection_enabled   = false # Lab safeguard: allows clean teardown; set true in prod
  tags                       = var.tags
}

resource "azurerm_monitor_diagnostic_setting" "kv_audit" {
  name                       = "diag-kv-dcsmcp"
  target_resource_id         = azurerm_key_vault.main.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  enabled_log { category = "AuditEvent" }
}

resource "azurerm_user_assigned_identity" "gateway" {
  name                = "uai-dcsmcp-gateway-cc-01"
  location            = var.location
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_role_assignment" "gateway_kv_secrets_user" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.gateway.principal_id
}

# Consumption-only Azure Container Apps Environment ($0 idle when min_replicas = 0)
resource "azurerm_container_app_environment" "main" {
  name                       = "cae-dcsmcp-prod-cc-01"
  location                   = var.location
  resource_group_name        = var.resource_group_name
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id
  tags                       = var.tags
}

resource "azurerm_consumption_budget_resource_group" "finops" {
  name              = "budget-dcsmcp-monthly"
  resource_group_id = var.resource_group_id
  amount            = var.monthly_budget_cad
  time_grain        = "Monthly"

  time_period {
    start_date = "2026-12-01T00:00:00Z"
  }

  notification {
    enabled        = true
    threshold      = 80
    operator       = "GreaterThan"
    threshold_type = "Actual"
    contact_emails = [var.alert_email]
  }

  lifecycle {
    ignore_changes = [time_period]
  }
}
