output "log_analytics_workspace_id" { value = azurerm_log_analytics_workspace.main.id }
output "key_vault_id" { value = azurerm_key_vault.main.id }
output "key_vault_uri" { value = azurerm_key_vault.main.vault_uri }
output "gateway_uai_id" { value = azurerm_user_assigned_identity.gateway.id }
output "gateway_uai_client_id" { value = azurerm_user_assigned_identity.gateway.client_id }
output "container_app_environment_id" { value = azurerm_container_app_environment.main.id }
