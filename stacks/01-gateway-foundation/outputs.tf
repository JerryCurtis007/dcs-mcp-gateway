output "resource_group_name" { value = azurerm_resource_group.dcsmcp.name }
output "location" { value = azurerm_resource_group.dcsmcp.location }
output "log_analytics_workspace_id" { value = module.gateway_foundation.log_analytics_workspace_id }
output "key_vault_id" { value = module.gateway_foundation.key_vault_id }
output "key_vault_uri" { value = module.gateway_foundation.key_vault_uri }
output "gateway_uai_id" { value = module.gateway_foundation.gateway_uai_id }
output "gateway_uai_client_id" { value = module.gateway_foundation.gateway_uai_client_id }
output "container_app_environment_id" { value = module.gateway_foundation.container_app_environment_id }
