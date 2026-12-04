output "container_app_name" { value = azurerm_container_app.gateway.name }
output "container_app_fqdn" { value = azurerm_container_app.gateway.ingress[0].fqdn }
