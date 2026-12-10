terraform {
  required_version = ">= 1.7.0"
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.52"
    }
  }
}

# The token comes from the environment (TF_VAR_hcloud_token) or the encrypted settings file that
# `aegis setup` writes. It is never put in a .tfvars file that is committed.
provider "hcloud" {
  token = var.hcloud_token
}
