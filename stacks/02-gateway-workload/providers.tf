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
    container_name      = "tfstate-dcs-02-workload"
    key                 = "dcs-02-workload.tfstate"
    use_azuread_auth    = true
  }
}

provider "azurerm" {
  features {}
  storage_use_azuread = true
}
