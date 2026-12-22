data "azurerm_client_config" "current" {}

locals {
  base = "${var.name}-${var.environment}"
  # Storage account and Key Vault names are global; derive a stable suffix.
  suffix = substr(sha1("${var.subscription_id}/${var.name}/${var.environment}"), 0, 6)

  create_network     = var.app_subnet_id == null
  app_subnet_id      = local.create_network ? azurerm_subnet.app[0].id : var.app_subnet_id
  endpoint_subnet_id = local.create_network ? azurerm_subnet.endpoints[0].id : var.endpoint_subnet_id
  vnet_id            = local.create_network ? azurerm_virtual_network.this[0].id : replace(var.app_subnet_id, "/\\/subnets\\/[^\\/]+$/", "")

  tags = merge({ app = "rfwt", environment = var.environment }, var.tags)
}

resource "azurerm_resource_group" "this" {
  name     = "rg-${local.base}"
  location = var.location
  tags     = local.tags
}

# ---------------------------------------------------------------- network
# Created only when no platform subnet is given. No public IP anywhere:
# users reach the VM over the corporate network (peering, VPN or ExpressRoute).

resource "azurerm_virtual_network" "this" {
  count               = local.create_network ? 1 : 0
  name                = "vnet-${local.base}"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  address_space       = [var.vnet_address_space]
  tags                = local.tags
}

resource "azurerm_subnet" "app" {
  count                = local.create_network ? 1 : 0
  name                 = "snet-app"
  resource_group_name  = azurerm_resource_group.this.name
  virtual_network_name = azurerm_virtual_network.this[0].name
  address_prefixes     = [cidrsubnet(var.vnet_address_space, 2, 0)]
  # The VM reaches Key Vault over the Azure backbone through this endpoint.
  service_endpoints = ["Microsoft.KeyVault"]
}

resource "azurerm_subnet" "endpoints" {
  count                             = local.create_network ? 1 : 0
  name                              = "snet-endpoints"
  resource_group_name               = azurerm_resource_group.this.name
  virtual_network_name              = azurerm_virtual_network.this[0].name
  address_prefixes                  = [cidrsubnet(var.vnet_address_space, 3, 2)]
  private_endpoint_network_policies = "Disabled"
}

resource "azurerm_network_security_group" "vm" {
  name                = "nsg-${local.base}-vm"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  tags                = local.tags

  security_rule {
    name                       = "allow-https-users"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefixes    = var.user_cidrs
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "allow-ssh-admins"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefixes    = var.admin_cidrs
    destination_address_prefix = "*"
  }

  # Overrides the default rule that allows all traffic from the VNet.
  security_rule {
    name                       = "deny-all-other-inbound"
    priority                   = 4000
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}
