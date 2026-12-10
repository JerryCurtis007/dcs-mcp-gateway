# ==============================================================================
# Module: gateway-workload | Serverless Scale-to-Zero Azure Container App
# (min_replicas = 0 -> $0 idle, HTTPS-only ingress, User-Assigned Managed Identity)
# ==============================================================================
terraform {
  required_version = ">= 1.9.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.30"
    }
  }
}

data "azurerm_client_config" "current" {}

locals {
  resolved_jwks_url = coalesce(
    var.entra_jwks_url,
    "https://login.microsoftonline.com/${data.azurerm_client_config.current.tenant_id}/discovery/v2.0/keys"
  )
  resolved_issuer = coalesce(
    var.entra_issuer,
    "https://login.microsoftonline.com/${data.azurerm_client_config.current.tenant_id}/v2.0"
  )
}

resource "azurerm_container_app" "gateway" {
  name                         = "ca-dcsmcp-gateway-cc-01"
  container_app_environment_id = var.container_app_environment_id
  resource_group_name          = var.resource_group_name
  revision_mode                = "Single"
  tags                         = var.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [var.gateway_uai_id]
  }

  template {
    min_replicas = 0 # FinOps scale-to-zero ($0 idle)
    max_replicas = var.max_replicas

    volume {
      name         = "dcsdata"
      storage_type = "AzureFile"
      storage_name = var.container_app_env_storage_name
    }

    container {
      name   = "dcs-mcp-gateway"
      image  = var.container_image
      cpu    = 0.25
      memory = "0.5Gi"

      volume_mounts {
        name = "dcsdata"
        path = "/mnt/dcsdata"
      }

      env {
        name  = "DCSMCP_ENV"
        value = "production"
      }
      env {
        name  = "DCSMCP_ALLOW_EPHEMERAL_KEYS"
        value = "false"
      }
      env {
        name  = "DCSMCP_KEY_VAULT_URI"
        value = var.key_vault_uri
      }
      env {
        name  = "AZURE_CLIENT_ID"
        value = var.gateway_uai_client_id
      }
      env {
        name  = "DCSMCP_JWT_AUDIENCE"
        value = "api://dcs-mcp-gateway"
      }
      env {
        name  = "DCSMCP_ENTRA_JWKS_URL"
        value = local.resolved_jwks_url
      }
      env {
        name  = "DCSMCP_JWT_ISSUER"
        value = local.resolved_issuer
      }
      env {
        name  = "DCSMCP_DEMO_MODE"
        value = tostring(var.enable_demo_mode)
      }
      env {
        name  = "DCSMCP_SHARED_DB_PATH"
        value = var.shared_db_path
      }
      env {
        name  = "DCSMCP_IOT_GOLD_PATH"
        value = var.iot_gold_path
      }
      env {
        name  = "DCSMCP_AUDIT_DB_PATH"
        value = var.audit_db_path
      }
      env {
        name  = "DCSMCP_AUDIT_KEY_PATH"
        value = var.audit_key_path
      }
      env {
        name  = "DCSMCP_AUDIT_JOURNAL_MODE"
        value = "DELETE" # SMB/CIFS-safe ACID journaling on Azure Files /mnt/dcsdata
      }
    }
  }

  ingress {
    allow_insecure_connections = false
    external_enabled           = true
    target_port                = 8081

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }
}
