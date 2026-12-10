variable "hcloud_token" {
  type        = string
  description = "A read and write API token for the Hetzner Cloud project."
  sensitive   = true
}

variable "admin_join_keys" {
  type        = map(string)
  description = "One single-use, expiring administration-network key per server, keyed by role: web, data, security. Mint them an hour before apply."
  sensitive   = true

  validation {
    condition     = alltrue([for role in ["web", "data", "security"] : contains(keys(var.admin_join_keys), role)])
    error_message = "admin_join_keys needs an entry for each of web, data and security (extra entries are ignored)."
  }
}

variable "existing_product" {
  type        = bool
  description = "True when the product already runs on your own servers. Only the security server is created."
  default     = false
}

variable "name_prefix" {
  type        = string
  description = "Prefix for resource names, so two installs can share a cloud project."
  default     = "aegis"
}

variable "ssh_key_names" {
  type        = list(string)
  description = "Names of SSH keys already in the cloud project, for break-glass console access. Port 22 is closed to the internet."
  default     = []
}

variable "web_server_type" {
  type        = string
  description = "Server type for web. The smallest shared type that runs Falco beside your product."
  default     = "cpx22"
}

variable "data_server_type" {
  type        = string
  description = "Server type for data."
  default     = "cpx22"
}

variable "security_server_type" {
  type        = string
  description = "Server type for security. The Wazuh indexer wants 8 GB: with 4 GB the server crawls exactly when you are investigating something."
  default     = "cpx32"
}

variable "location" {
  type        = string
  description = "Where the three servers run."
  default     = "fsn1"
}

variable "failover_location" {
  type        = string
  description = "Where the data server is rebuilt by the Fail over rung. It must share a network zone with the primary location so the private addresses still work."
  default     = "nbg1"

  validation {
    condition     = var.failover_location != var.location
    error_message = "failover_location must differ from location, or fail over would rebuild beside the loss."
  }
}

variable "network_ip_range" {
  type        = string
  description = "The private network."
  default     = "10.0.0.0/16"
}

variable "subnet_ip_range" {
  type        = string
  description = "The subnet the servers sit on."
  default     = "10.0.1.0/24"
}

variable "private_ips" {
  type        = map(string)
  description = "Private address of each server, by role. Everything above the servers reads these four values (these three and the network range)."
  default = {
    web      = "10.0.1.10"
    data     = "10.0.1.20"
    security = "10.0.1.30"
  }
}

variable "data_volume_size" {
  type        = number
  description = "Size in GB of the data server's volume, mounted at /var/lib/aegisforge. It holds Postgres and nothing that cannot be rebuilt from the offsite copy."
  default     = 40
}

variable "data_volume_delete_protection" {
  type        = bool
  description = "Refuse to delete the data volume. On by default: this is the one thing in the project that is not rebuildable from code."
  default     = true
}

variable "security_volume_size" {
  type        = number
  description = "Size in GB of the security server's volume, mounted at /var/lib/aegisforge. It holds Vault's storage, the evidence and the alert index."
  default     = 40
}
