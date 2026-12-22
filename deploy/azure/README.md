# Deploying RFWT on Azure

This folder deploys the recommended single-VM architecture: one Ubuntu 24.04
VM with no public IP, nginx for TLS, `rfwt-server` on loopback, Litestream
replicating the database to Blob storage, an hourly copy of evidence files,
nightly Azure Backup, Key Vault for the TLS certificate and Log Analytics for
VM logs. Settings and commands for RFWT itself are in
[docs/deployment.md](../../docs/deployment.md).

| File | Creates |
|---|---|
| `main.tf` | Resource group; VNet, subnets and NSG (unless you pass existing subnets) |
| `vm.tf` | VM with managed identity, OS disk, data disk for `/var/lib/rfwt` |
| `storage.tf` | Storage account, two containers, private endpoint and DNS, VM roles |
| `keyvault.tf` | Key Vault (RBAC, purge protection), roles for the VM and certificate admins |
| `operations.tf` | Recovery Services vault and daily policy; Log Analytics, Azure Monitor Agent, data collection rule |
| `cloud-init.yaml.tftpl` | VM setup: disk, `rfwt` account, nginx, Litestream, azcopy, systemd units and timers |

## What you need

- Terraform 1.6 or later and the Azure CLI, signed in (`az login`).
- On the subscription: Contributor, plus Role Based Access Control
  Administrator or User Access Administrator (the deployment assigns roles to
  the VM's identity).
- A route from your machine to the VM's subnet (VPN, peering or a jump host)
  for SSH, and from the user network for HTTPS.
- Outbound HTTPS from the VM, during setup, to the Ubuntu archive,
  `github.com` (Litestream), `aka.ms` and `azcopyvnext*.azureedge.net`
  (azcopy). Afterwards it needs `management.azure.com`,
  `login.microsoftonline.com` and the Azure Monitor endpoints. If the
  platform forces traffic through a firewall, ask for these first.
- A TLS certificate for the RFWT host name, issued by your internal CA, as a
  PEM file holding the private key and the full chain.
- An RFWT release: `rfwt-server-x86_64-unknown-linux-musl` and its
  `.sha256` file. The site is built into this binary.

## 1. Fill in the variables

```sh
cd deploy/azure
cp terraform.tfvars.example terraform.tfvars
```

Set at least `subscription_id`, `rfwt_hostname`, `user_cidrs`, `admin_cidrs`,
`admin_ssh_public_key` and `key_vault_admin_principal_ids`. To use the
platform team's spoke VNet, set `app_subnet_id`, `endpoint_subnet_id` and,
if DNS is central, `blob_private_dns_zone_id`. An existing app subnet needs
the `Microsoft.KeyVault` service endpoint.

Use a remote backend for real deployments (see `versions.tf`). The state holds
the storage account key.

## 2. Create the resources

```sh
terraform init
terraform plan -out rfwt.tfplan
terraform apply rfwt.tfplan
```

Terraform prints the VM's private IP, the Key Vault and the storage account.
cloud-init then prepares the VM for a few minutes; check it with:

```sh
ssh rfwtadmin@<vm_private_ip> 'cloud-init status --wait && systemctl list-timers "rfwt-*"'
```

## 3. Add the DNS record

Point `rfwt_hostname` at `vm_private_ip` in the internal DNS zone.

## 4. Import the TLS certificate

The certificate must be stored as PEM so nginx can read it. From a machine in
`admin_cidrs`, signed in as one of `key_vault_admin_principal_ids`:

```sh
az keyvault certificate get-default-policy \
  | jq '.secretProperties.contentType = "application/x-pem-file"' > pem-policy.json
az keyvault certificate import --vault-name <key_vault_name> --name rfwt-tls \
  --file rfwt.pem --policy @pem-policy.json
```

The VM picks it up within 12 hours; to install it now:

```sh
ssh rfwtadmin@<vm_private_ip> 'sudo systemctl start rfwt-tls-refresh.service && journalctl -u rfwt-tls-refresh -n 5'
```

To renew, import the new certificate under the same name. The VM installs it
and reloads nginx at the next refresh.

## 5. Install rfwt-server

```sh
gh release download v<version> --pattern 'rfwt-server-x86_64-unknown-linux-musl*'
sha256sum -c rfwt-server-x86_64-unknown-linux-musl.sha256
scp rfwt-server-x86_64-unknown-linux-musl rfwtadmin@<vm_private_ip>:/tmp/rfwt-server
ssh rfwtadmin@<vm_private_ip> 'sudo install -o root -g root -m 755 /tmp/rfwt-server /opt/rfwt/rfwt-server && rm /tmp/rfwt-server'
```

## 6. First start

On the VM, create the first administrator, start RFWT, then remove the
password from disk:

```sh
sudo install -m 600 /dev/null /etc/rfwt/first-admin.env
sudoedit /etc/rfwt/first-admin.env
#   RFWT_ADMIN_USERNAME=admin
#   RFWT_ADMIN_PASSWORD=<at least 12 characters>
sudo systemctl start rfwt
curl -fsS -o /dev/null -w '%{http_code}\n' --resolve <rfwt_hostname>:443:127.0.0.1 https://<rfwt_hostname>/login
```

Sign in at `https://<rfwt_hostname>`, turn on two-step sign-in, and create a
second administrator. Then:

```sh
sudo shred -u /etc/rfwt/first-admin.env
sudo systemctl restart rfwt
sudo systemctl enable --now litestream
journalctl -u litestream -n 20      # expect "initialized db" and "write snapshot"
```

## 7. Check the backups

```sh
sudo systemctl start rfwt-files-sync.service && journalctl -u rfwt-files-sync -n 5
sudo systemctl start rfwt-backup.service && ls /var/lib/rfwt/backups
```

Start the first Azure Backup job from the portal (Recovery Services vault >
Backup items > Back up now), or wait for 01:30 UTC.

| Copy | What | How often | Kept |
|---|---|---|---|
| Litestream to `rfwt-litestream` | Database | Within 10 seconds | 7 days |
| `rfwt-files-sync` to `rfwt-files` | Evidence files | Hourly | Until deleted; soft delete 14 days |
| `rfwt-backup` on the data disk | Database and files | 00:45 UTC | Latest only |
| Azure Backup | Whole VM, both disks | 01:30 UTC | 14 days |

Run a restore drill before go-live and record how long it took.

## Upgrades

Migrations run on start and save `rfwt.db.before-<version>.bak` first.

```sh
scp rfwt-server-x86_64-unknown-linux-musl rfwtadmin@<vm_private_ip>:/tmp/rfwt-server
ssh rfwtadmin@<vm_private_ip>
sudo systemctl stop rfwt
sudo install -o root -g root -m 755 /tmp/rfwt-server /opt/rfwt/rfwt-server
sudo systemctl start rfwt && journalctl -u rfwt -n 20
```

## Restore the database to a point in time

```sh
sudo systemctl stop rfwt litestream
sudo mv /var/lib/rfwt/rfwt.db /var/lib/rfwt/rfwt.db.broken
sudo rm -f /var/lib/rfwt/rfwt.db-wal /var/lib/rfwt/rfwt.db-shm
sudo systemctl start rfwt-litestream-key
sudo sh -c 'set -a; . /run/rfwt-litestream.env; litestream restore -config /etc/litestream.yml \
  -o /var/lib/rfwt/rfwt.db -timestamp 2026-12-11T03:00:00Z /var/lib/rfwt/rfwt.db'
sudo chown rfwt:rfwt /var/lib/rfwt/rfwt.db
```

Leave out `-timestamp` for the latest state. Evidence files must be from that
time or later; if the data disk was lost, copy them back first:

```sh
sudo sh -c '. /etc/rfwt/azure.env; AZCOPY_AUTO_LOGIN_TYPE=MSI azcopy copy \
  "https://$STORAGE_ACCOUNT.blob.core.windows.net/rfwt-files/*" /var/lib/rfwt/files --recursive'
sudo chown -R rfwt:rfwt /var/lib/rfwt/files
```

Then check the activity log and start again:

```sh
sudo -u rfwt sh -c 'set -a; . /etc/rfwt/rfwt.env; /opt/rfwt/rfwt-server verify'
sudo systemctl start rfwt litestream
```

## Removing it

The data disk has `prevent_destroy`, and Key Vault has purge protection, so
`terraform destroy` stops before deleting client evidence. Export or hand over
the engagements first, then remove `prevent_destroy` on purpose.
