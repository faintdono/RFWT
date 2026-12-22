resource "azurerm_network_interface" "vm" {
  name                = "nic-${local.base}-vm"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  tags                = local.tags

  ip_configuration {
    name                          = "internal"
    subnet_id                     = local.app_subnet_id
    private_ip_address_allocation = "Dynamic"
  }
}

resource "azurerm_network_interface_security_group_association" "vm" {
  network_interface_id      = azurerm_network_interface.vm.id
  network_security_group_id = azurerm_network_security_group.vm.id
}

resource "azurerm_linux_virtual_machine" "this" {
  name                  = "vm-${local.base}"
  location              = azurerm_resource_group.this.location
  resource_group_name   = azurerm_resource_group.this.name
  size                  = var.vm_size
  network_interface_ids = [azurerm_network_interface.vm.id]

  admin_username                  = var.admin_username
  disable_password_authentication = true
  admin_ssh_key {
    username   = var.admin_username
    public_key = var.admin_ssh_public_key
  }

  # Trusted launch.
  secure_boot_enabled        = true
  vtpm_enabled               = true
  encryption_at_host_enabled = var.encryption_at_host

  os_disk {
    name                 = "osdisk-${local.base}"
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
    disk_size_gb         = var.os_disk_gb
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  identity {
    type = "SystemAssigned"
  }

  boot_diagnostics {}

  custom_data = base64encode(templatefile("${path.module}/cloud-init.yaml.tftpl", {
    hostname           = var.rfwt_hostname
    max_attachment_mb  = var.max_attachment_mb
    body_limit_mb      = var.max_attachment_mb + 2
    litestream_version = var.litestream_version
    storage_account    = azurerm_storage_account.this.name
    storage_account_id = azurerm_storage_account.this.id
    key_vault          = azurerm_key_vault.this.name
    tls_cert_name      = var.tls_certificate_name
  }))

  tags = local.tags

  lifecycle {
    # cloud-init runs once; edits to it should not rebuild a VM holding data.
    ignore_changes = [custom_data]
  }
}

resource "azurerm_managed_disk" "data" {
  name                 = "datadisk-${local.base}"
  location             = azurerm_resource_group.this.location
  resource_group_name  = azurerm_resource_group.this.name
  storage_account_type = var.data_disk_type
  create_option        = "Empty"
  disk_size_gb         = var.data_disk_gb
  tags                 = local.tags

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_virtual_machine_data_disk_attachment" "data" {
  managed_disk_id    = azurerm_managed_disk.data.id
  virtual_machine_id = azurerm_linux_virtual_machine.this.id
  lun                = 0
  caching            = "ReadOnly"
}
