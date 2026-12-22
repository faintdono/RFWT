variable "subscription_id" {
  description = "Azure subscription to deploy into."
  type        = string
}

variable "location" {
  description = "Azure region."
  type        = string
  default     = "southeastasia"
}

variable "name" {
  description = "Short name used in resource names (lowercase letters and digits, 3-12 characters)."
  type        = string
  default     = "rfwt"

  validation {
    condition     = can(regex("^[a-z0-9]{3,12}$", var.name))
    error_message = "Use 3-12 lowercase letters or digits."
  }
}

variable "environment" {
  description = "Environment label used in names and tags, for example prod or uat."
  type        = string
  default     = "prod"
}

variable "tags" {
  description = "Tags added to every resource."
  type        = map(string)
  default     = {}
}

# ---------------------------------------------------------------- network

variable "app_subnet_id" {
  description = <<-EOT
    Existing subnet for the VM, for example one the platform team provides in a
    spoke VNet. Leave null to create a VNet and subnets here. An existing subnet
    needs the Microsoft.KeyVault service endpoint.
  EOT
  type        = string
  default     = null
}

variable "endpoint_subnet_id" {
  description = "Existing subnet for the storage private endpoint. Required when app_subnet_id is set."
  type        = string
  default     = null
}

variable "vnet_address_space" {
  description = "Address space of the VNet created when app_subnet_id is null."
  type        = string
  default     = "10.60.0.0/24"
}

variable "blob_private_dns_zone_id" {
  description = <<-EOT
    Existing privatelink.blob.core.windows.net zone, when DNS is managed
    centrally. Leave null to create the zone and link it to the VNet created here.
  EOT
  type        = string
  default     = null
}

variable "user_cidrs" {
  description = "Address ranges allowed to reach RFWT on port 443 (the corporate network)."
  type        = list(string)
}

variable "admin_cidrs" {
  description = "Address ranges allowed to SSH to the VM and to manage the Key Vault (jump hosts, admin VPN)."
  type        = list(string)
}

# ---------------------------------------------------------------- VM

variable "vm_size" {
  description = "VM size. Standard_D2as_v5 is the recommended size; Standard_B2s is the minimum."
  type        = string
  default     = "Standard_D2as_v5"
}

variable "admin_username" {
  description = "Linux administrator account."
  type        = string
  default     = "rfwtadmin"
}

variable "admin_ssh_public_key" {
  description = "SSH public key for the administrator account. Password login is disabled."
  type        = string
}

variable "os_disk_gb" {
  description = "OS disk size in GB (64 GB is a Standard SSD E6)."
  type        = number
  default     = 64
}

variable "data_disk_gb" {
  description = "Data disk for /var/lib/rfwt in GB (64 GB is a Premium SSD P6)."
  type        = number
  default     = 64
}

variable "data_disk_type" {
  description = "Data disk type: Premium_LRS (recommended) or StandardSSD_LRS (minimum)."
  type        = string
  default     = "Premium_LRS"
}

variable "encryption_at_host" {
  description = "Encrypt temp disk and caches on the host. Needs the EncryptionAtHost feature registered on the subscription."
  type        = bool
  default     = false
}

variable "rfwt_hostname" {
  description = "DNS name users open, for example rfwt.corp.example. The TLS certificate must cover it."
  type        = string
}

variable "max_attachment_mb" {
  description = "Largest evidence file in MB (RFWT_MAX_ATTACHMENT_MB, 1-200)."
  type        = number
  default     = 50
}

variable "litestream_version" {
  description = "Litestream release installed on the VM."
  type        = string
  default     = "0.3.13"
}

# ---------------------------------------------------------------- data

variable "tls_certificate_name" {
  description = "Name of the certificate in Key Vault that nginx serves. Import it after the first apply."
  type        = string
  default     = "rfwt-tls"
}

variable "key_vault_admin_principal_ids" {
  description = "Entra object IDs (people or groups) allowed to import and renew the TLS certificate."
  type        = list(string)
  default     = []
}

variable "blob_soft_delete_days" {
  description = "Days deleted blobs and containers can be recovered."
  type        = number
  default     = 14
}

variable "enable_vm_backup" {
  description = "Protect the VM with Azure Backup (off in the minimum size)."
  type        = bool
  default     = true
}

variable "vm_backup_retention_days" {
  description = "Daily Azure Backup recovery points to keep."
  type        = number
  default     = 14
}

variable "log_retention_days" {
  description = "Log Analytics retention in days."
  type        = number
  default     = 30
}
