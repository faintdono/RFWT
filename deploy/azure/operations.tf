# ---------------------------------------------------------------- Azure Backup
# Daily snapshot of the whole VM, both disks. The nightly `rfwt-server backup`
# on the VM runs first, so each recovery point holds a consistent database copy.

resource "azurerm_recovery_services_vault" "this" {
  count               = var.enable_vm_backup ? 1 : 0
  name                = "rsv-${local.base}"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  sku                 = "Standard"
  storage_mode_type   = "LocallyRedundant"
  tags                = local.tags
}

resource "azurerm_backup_policy_vm" "daily" {
  count               = var.enable_vm_backup ? 1 : 0
  name                = "daily-${var.vm_backup_retention_days}d"
  resource_group_name = azurerm_resource_group.this.name
  recovery_vault_name = azurerm_recovery_services_vault.this[0].name
  timezone            = "UTC"

  backup {
    frequency = "Daily"
    time      = "01:30"
  }

  retention_daily {
    count = var.vm_backup_retention_days
  }
}

resource "azurerm_backup_protected_vm" "this" {
  count               = var.enable_vm_backup ? 1 : 0
  resource_group_name = azurerm_resource_group.this.name
  recovery_vault_name = azurerm_recovery_services_vault.this[0].name
  source_vm_id        = azurerm_linux_virtual_machine.this.id
  backup_policy_id    = azurerm_backup_policy_vm.daily[0].id

  depends_on = [azurerm_virtual_machine_data_disk_attachment.data]
}

# ---------------------------------------------------------------- monitoring
# VM metrics and syslog (journald, including rfwt-server, nginx and Litestream)
# into Log Analytics. RFWT's own audit trail stays in its database.

resource "azurerm_log_analytics_workspace" "this" {
  name                = "log-${local.base}"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  sku                 = "PerGB2018"
  retention_in_days   = var.log_retention_days
  tags                = local.tags
}

resource "azurerm_virtual_machine_extension" "ama" {
  name                       = "AzureMonitorLinuxAgent"
  virtual_machine_id         = azurerm_linux_virtual_machine.this.id
  publisher                  = "Microsoft.Azure.Monitor"
  type                       = "AzureMonitorLinuxAgent"
  type_handler_version       = "1.0"
  auto_upgrade_minor_version = true
  automatic_upgrade_enabled  = true
  tags                       = local.tags
}

resource "azurerm_monitor_data_collection_rule" "vm" {
  name                = "dcr-${local.base}-vm"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  tags                = local.tags

  destinations {
    log_analytics {
      name                  = "law"
      workspace_resource_id = azurerm_log_analytics_workspace.this.id
    }
  }

  data_flow {
    streams      = ["Microsoft-Syslog", "Microsoft-Perf"]
    destinations = ["law"]
  }

  data_sources {
    syslog {
      name           = "syslog"
      streams        = ["Microsoft-Syslog"]
      facility_names = ["auth", "authpriv", "daemon", "kern", "syslog", "user"]
      log_levels     = ["Info", "Notice", "Warning", "Error", "Critical", "Alert", "Emergency"]
    }

    performance_counter {
      name                          = "perf"
      streams                       = ["Microsoft-Perf"]
      sampling_frequency_in_seconds = 60
      counter_specifiers = [
        "Processor(*)\\% Processor Time",
        "Memory(*)\\% Used Memory",
        "Logical Disk(*)\\% Used Space",
        "Logical Disk(*)\\Free Megabytes",
      ]
    }
  }
}

resource "azurerm_monitor_data_collection_rule_association" "vm" {
  name                    = "dcra-${local.base}-vm"
  target_resource_id      = azurerm_linux_virtual_machine.this.id
  data_collection_rule_id = azurerm_monitor_data_collection_rule.vm.id
}
