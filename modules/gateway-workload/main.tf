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
    max_replicas = 3

    container {
      name   = "dcs-mcp-gateway"
      image  = var.container_image
      cpu    = 0.25
      memory = "0.5Gi"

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
