output "private_ips" {
  description = "The three private addresses. `aegis render` reads these."
  value       = var.private_ips
}

output "network_ip_range" {
  description = "The private network, as the ladder's PRIVATE_CIDR."
  value       = var.network_ip_range
}

output "web_public_ip" {
  description = "The web server's public address: point your domain's A record here. Null when existing_product is true."
  value       = one(module.web[*].public_ip)
}

output "failover" {
  description = "What the Fail over rung needs to rebuild the data server: a second location on the same network zone, the same size and the same private address."
  value = {
    location    = var.failover_location
    server_type = var.data_server_type
    private_ip  = var.private_ips["data"]
    network_id  = module.network.network_id
  }
}
