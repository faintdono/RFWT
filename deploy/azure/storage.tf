# Blob storage for the Litestream replica of rfwt.db and the hourly copy of
# the evidence files. Reachable only through the private endpoint.

resource "azurerm_storage_account" "this" {
  name                     = "st${var.name}${local.suffix}"
  location                 = azurerm_resource_group.this.location
  resource_group_name      = azurerm_resource_group.this.name
  account_kind             = "StorageV2"
  account_tier             = "Standard"
  account_replication_type = "LRS"
  access_tier              = "Hot"

  min_tls_version                 = "TLS1_2"
  https_traffic_only_enabled      = true
  public_network_access_enabled   = false
  allow_nested_items_to_be_public = false
  # Litestream authenticates with the account key, which the VM reads through
  # its managed identity at start-up; azcopy uses the managed identity directly.
  shared_access_key_enabled = true

  blob_properties {
    delete_retention_policy {
      days = var.blob_soft_delete_days
    }
    container_delete_retention_policy {
      days = var.blob_soft_delete_days
    }
  }

  tags = local.tags
}

resource "azurerm_storage_container" "litestream" {
  name                  = "rfwt-litestream"
  storage_account_id    = azurerm_storage_account.this.id
  container_access_type = "private"
}

resource "azurerm_storage_container" "files" {
  name                  = "rfwt-files"
  storage_account_id    = azurerm_storage_account.this.id
  container_access_type = "private"
}

resource "azurerm_private_dns_zone" "blob" {
  count               = var.blob_private_dns_zone_id == null ? 1 : 0
  name                = "privatelink.blob.core.windows.net"
  resource_group_name = azurerm_resource_group.this.name
  tags                = local.tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "blob" {
  count                 = var.blob_private_dns_zone_id == null ? 1 : 0
  name                  = "link-${local.base}"
  resource_group_name   = azurerm_resource_group.this.name
  private_dns_zone_name = azurerm_private_dns_zone.blob[0].name
  virtual_network_id    = local.vnet_id
  tags                  = local.tags
}

resource "azurerm_private_endpoint" "blob" {
  name                = "pe-${local.base}-blob"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  subnet_id           = local.endpoint_subnet_id
  tags                = local.tags

  private_service_connection {
    name                           = "blob"
    private_connection_resource_id = azurerm_storage_account.this.id
    subresource_names              = ["blob"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "blob"
    private_dns_zone_ids = [coalesce(var.blob_private_dns_zone_id, try(azurerm_private_dns_zone.blob[0].id, null))]
  }

  lifecycle {
    precondition {
      condition     = local.create_network || var.endpoint_subnet_id != null
      error_message = "Set endpoint_subnet_id when app_subnet_id is set."
    }
  }
}

# The VM copies evidence files with its managed identity ...
resource "azurerm_role_assignment" "vm_blob" {
  scope                = azurerm_storage_account.this.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_linux_virtual_machine.this.identity[0].principal_id
}

# ... and reads the account key for Litestream.
resource "azurerm_role_assignment" "vm_storage_keys" {
  scope                = azurerm_storage_account.this.id
  role_definition_name = "Storage Account Key Operator Service Role"
  principal_id         = azurerm_linux_virtual_machine.this.identity[0].principal_id
}
