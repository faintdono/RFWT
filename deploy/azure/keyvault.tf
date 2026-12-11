# Key Vault holds the TLS certificate nginx serves. People with
# key_vault_admin_principal_ids import and renew it; the VM reads it.

resource "azurerm_key_vault" "this" {
  name                = "kv-${var.name}-${local.suffix}"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  tenant_id           = data.azurerm_client_config.current.tenant_id
  sku_name            = "standard"

  rbac_authorization_enabled = true
  purge_protection_enabled   = true
  soft_delete_retention_days = 90

  network_acls {
    default_action             = "Deny"
    bypass                     = "AzureServices"
    ip_rules                   = var.admin_cidrs
    virtual_network_subnet_ids = [local.app_subnet_id]
  }

  tags = local.tags
}

resource "azurerm_role_assignment" "vm_kv" {
  scope                = azurerm_key_vault.this.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_linux_virtual_machine.this.identity[0].principal_id
}

resource "azurerm_role_assignment" "kv_admins" {
  for_each             = toset(var.key_vault_admin_principal_ids)
  scope                = azurerm_key_vault.this.id
  role_definition_name = "Key Vault Certificates Officer"
  principal_id         = each.value
}
