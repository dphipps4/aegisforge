# AegisForge on Hetzner Cloud: three servers named by role, on one private network.
#
#   web       the internet's only way in (80 and 443), the console, your product
#   data      Postgres; nothing public
#   security  Wazuh, CrowdSec's engine, Vault, ntfy, alert intake; nothing public
#
# Nothing here has been applied by the people who wrote it. Read `terraform plan` first.

module "network" {
  source          = "./modules/network"
  name            = "${var.name_prefix}-net"
  ip_range        = var.network_ip_range
  subnet_ip_range = var.subnet_ip_range
}

module "firewall_web" {
  count            = var.existing_product ? 0 : 1
  source           = "./modules/firewall"
  name             = "${var.name_prefix}-fw-web"
  public_tcp_ports = ["80", "443"]
}

module "firewall_data" {
  count  = var.existing_product ? 0 : 1
  source = "./modules/firewall"
  name   = "${var.name_prefix}-fw-data"
}

module "firewall_security" {
  source = "./modules/firewall"
  name   = "${var.name_prefix}-fw-security"
}

module "web" {
  count          = var.existing_product ? 0 : 1
  source         = "./modules/server"
  name           = "${var.name_prefix}-web"
  server_type    = var.web_server_type
  location       = var.location
  ssh_key_names  = var.ssh_key_names
  network_id     = module.network.network_id
  private_ip     = var.private_ips["web"]
  firewall_id    = module.firewall_web[0].firewall_id
  admin_join_key = var.admin_join_keys["web"]
  labels         = { role = "web", managed-by = "terraform" }
  depends_on     = [module.network]
}

module "data" {
  count                    = var.existing_product ? 0 : 1
  source                   = "./modules/server"
  name                     = "${var.name_prefix}-data"
  server_type              = var.data_server_type
  location                 = var.location
  ssh_key_names            = var.ssh_key_names
  network_id               = module.network.network_id
  private_ip               = var.private_ips["data"]
  firewall_id              = module.firewall_data[0].firewall_id
  admin_join_key           = var.admin_join_keys["data"]
  volume_size              = var.data_volume_size
  volume_mount_path        = "/var/lib/aegisforge"
  volume_delete_protection = var.data_volume_delete_protection
  labels                   = { role = "data", managed-by = "terraform" }
  depends_on               = [module.network]
}

module "security" {
  source         = "./modules/server"
  name           = "${var.name_prefix}-security"
  server_type    = var.security_server_type
  location       = var.location
  ssh_key_names  = var.ssh_key_names
  network_id     = module.network.network_id
  private_ip     = var.private_ips["security"]
  firewall_id    = module.firewall_security.firewall_id
  admin_join_key = var.admin_join_keys["security"]
  # Vault's storage, Wazuh's evidence and the indexer live here. A volume keeps them across a
  # rebuild of the server itself.
  volume_size       = var.security_volume_size
  volume_mount_path = "/var/lib/aegisforge"
  labels            = { role = "security", managed-by = "terraform" }
  depends_on        = [module.network]
}
