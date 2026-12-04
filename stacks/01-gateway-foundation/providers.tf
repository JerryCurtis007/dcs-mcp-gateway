terraform {
  required_version = ">= 1.9.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.30"
    }
  }
  backend "azurerm" {
    resource_group_name = "rg-dcsmcp-tfstate-prod-cc-01"
    container_name      = "tfstate-dcs-01-foundation"
    key                 = "dcs-01-foundation.tfstate"
    use_azuread_auth    = true
  }
}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy    = true
      recover_soft_deleted_key_vaults = true
    }
  }
  storage_use_azuread = true
}
