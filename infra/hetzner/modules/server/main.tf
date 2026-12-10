# One server, fully produced by code: the machine, an optional data volume, its place on the private
# network, its firewall, and a first-boot script that installs Docker and joins the administration
# network. "The web server died" is then one command, not a runbook.
#
# cloud-init runs ONCE, at first boot. Changing the template does nothing to a live server (the
# server ignores user_data drift on purpose, so a template edit cannot quietly schedule a
# replacement). It defines what a REBUILT server looks like, which is the recovery property.

terraform {
  required_version = ">= 1.7.0"
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.52"
    }
  }
}

variable "name" {
  type        = string
  description = "Server name, also its host name. A role: web, data or security."
}

variable "server_type" {
  type        = string
  description = "Hetzner server type, for example cpx22."
}

variable "location" {
  type        = string
  description = "Hetzner location, for example fsn1."
}

variable "image" {
  type        = string
  description = "Operating system image."
  default     = "ubuntu-24.04"
}

variable "ssh_key_names" {
  type        = list(string)
  description = "Names of SSH keys already in the project. Break-glass console access only: port 22 is closed to the internet."
  default     = []
}

variable "network_id" {
  type        = string
  description = "The private network to join."
}

variable "private_ip" {
  type        = string
  description = "This server's address on the private network."
}

variable "firewall_id" {
  type        = string
  description = "The cloud firewall to attach."
}

variable "admin_join_key" {
  type        = string
  description = "A single-use, expiring key that joins this server to the administration network. Mint one per server, an hour before apply. It is consumed at first boot and useless afterwards."
  sensitive   = true
}

variable "volume_size" {
  type        = number
  description = "Size in GB of a data volume mounted at the mount path. 0 means no volume."
  default     = 0
}

variable "volume_mount_path" {
  type        = string
  description = "Where the data volume is mounted."
  default     = "/var/lib/aegisforge"
}

variable "volume_delete_protection" {
  type        = bool
  description = "Hetzner refuses to delete the volume while this is on. Set it here, never only in the console, or the next apply turns it off again."
  default     = false
}

variable "backups" {
  type        = bool
  description = "Hetzner's daily server backups. They copy the system disk and never a volume, so they protect the operating system, not the data."
  default     = false
}

variable "labels" {
  type    = map(string)
  default = {}
}

data "hcloud_ssh_keys" "all" {}

locals {
  ssh_key_ids = [
    for key in data.hcloud_ssh_keys.all.ssh_keys : key.id
    if contains(var.ssh_key_names, key.name)
  ]
}

resource "hcloud_volume" "data" {
  count             = var.volume_size > 0 ? 1 : 0
  name              = "${var.name}-data"
  size              = var.volume_size
  location          = var.location
  format            = "ext4"
  delete_protection = var.volume_delete_protection
}

resource "hcloud_server" "this" {
  name         = var.name
  server_type  = var.server_type
  location     = var.location
  image        = var.image
  ssh_keys     = local.ssh_key_ids
  labels       = var.labels
  backups      = var.backups
  firewall_ids = [var.firewall_id]

  public_net {
    ipv4_enabled = true
    ipv6_enabled = true
  }

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    hostname          = var.name
    admin_join_key    = var.admin_join_key
    volume_id         = var.volume_size > 0 ? hcloud_volume.data[0].id : ""
    volume_mount_path = var.volume_mount_path
  })

  lifecycle {
    ignore_changes = [user_data, ssh_keys]
  }
}

# The volume is attached after the server exists. cloud-init waits for the device by its stable
# by-id path and mounts it, so no automount is used.
resource "hcloud_volume_attachment" "data" {
  count     = var.volume_size > 0 ? 1 : 0
  volume_id = hcloud_volume.data[0].id
  server_id = hcloud_server.this.id
  automount = false
}

resource "hcloud_server_network" "private" {
  server_id  = hcloud_server.this.id
  network_id = var.network_id
  ip         = var.private_ip
}

output "server_id" {
  value = hcloud_server.this.id
}

output "public_ip" {
  value = hcloud_server.this.ipv4_address
}

output "private_ip" {
  value = hcloud_server_network.private.ip
}

output "volume_id" {
  value = var.volume_size > 0 ? hcloud_volume.data[0].id : null
}
