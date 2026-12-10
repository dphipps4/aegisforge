# One cloud firewall per server, never shared: a change meant for one server must not silently
# change another.
#
# PORT 22 IS OPEN ON NONE OF THEM, and that is deliberate. An open SSH port is the first thing every
# scanner on the internet tries, and a password-guessing burst is exactly what the detectors are
# watching for. People reach each server over the administration path (a private overlay network
# that signs in with Google), and automation never needs SSH at all: releases are pulled by each
# server, never pushed to it. If the administration path is down, the break-glass way in is the
# cloud console's own terminal or rescue system, not a firewall rule. Do not add 22 here.
#
# A firewall with no inbound rules denies all public inbound. Outbound stays open, because every
# server must reach package mirrors, the image registry and the alert channels.
#
# These rules do not apply to the private network.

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
  description = "Firewall name."
}

variable "public_tcp_ports" {
  type        = list(string)
  description = "TCP ports open to the whole internet. Empty for data and security. Never 22."
  default     = []

  validation {
    condition     = !contains(var.public_tcp_ports, "22")
    error_message = "Port 22 must stay closed to the internet. See the comment at the top of this module."
  }
}

locals {
  anywhere = ["0.0.0.0/0", "::/0"]
}

resource "hcloud_firewall" "this" {
  name = var.name

  dynamic "rule" {
    for_each = toset(var.public_tcp_ports)
    content {
      direction  = "in"
      protocol   = "tcp"
      port       = rule.value
      source_ips = local.anywhere
    }
  }

  # Ping, so an outside uptime check can tell a dead server from a closed port.
  rule {
    direction  = "in"
    protocol   = "icmp"
    source_ips = local.anywhere
  }
}

output "firewall_id" {
  value = hcloud_firewall.this.id
}
