# The private network. Everything above the servers reads four values (the three private addresses
# and this range) and knows nothing else about the cloud.
#
# A cloud firewall does not filter traffic on a private network, so a server on it can still reach
# its neighbors. The network removes the internet from the data path; it does not remove the need
# for each service to authenticate (Postgres over TLS with a password, Vault with a token).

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
  description = "Network name."
}

variable "ip_range" {
  type        = string
  description = "The whole private network."
  default     = "10.0.0.0/16"
}

variable "subnet_ip_range" {
  type        = string
  description = "The subnet the three servers sit on."
  default     = "10.0.1.0/24"
}

variable "network_zone" {
  type        = string
  description = "Hetzner network zone. eu-central spans fsn1, nbg1 and hel1, which is what lets fail over land in a second location on the same private addresses."
  default     = "eu-central"
}

resource "hcloud_network" "this" {
  name     = var.name
  ip_range = var.ip_range
}

resource "hcloud_network_subnet" "servers" {
  network_id   = hcloud_network.this.id
  type         = "cloud"
  network_zone = var.network_zone
  ip_range     = var.subnet_ip_range
}

output "network_id" {
  value = hcloud_network.this.id
}

output "subnet_id" {
  value = hcloud_network_subnet.servers.id
}

output "ip_range" {
  value = var.ip_range
}
