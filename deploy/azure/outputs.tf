output "resource_group" {
  value = azurerm_resource_group.this.name
}

output "vm_name" {
  value = azurerm_linux_virtual_machine.this.name
}

output "vm_private_ip" {
  description = "Point the DNS name for rfwt_hostname at this address."
  value       = azurerm_network_interface.vm.private_ip_address
}

output "key_vault_name" {
  description = "Import the TLS certificate here (see README step 4)."
  value       = azurerm_key_vault.this.name
}

output "storage_account_name" {
  value = azurerm_storage_account.this.name
}

output "log_analytics_workspace" {
  value = azurerm_log_analytics_workspace.this.name
}
