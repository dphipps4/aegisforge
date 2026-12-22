# Vault on the security server. It holds every credential in the system and owns every database
# password, so it lives on the server that must survive an attack on the other two.
#
# File storage on the persistent volume. The listener is plain TCP INSIDE the container with TLS on;
# exposure is decided in deploy/compose/security.yml, which publishes it only on the private
# address and the administration address and never on a public one.
storage "file" {
  path = "/vault/file"
}

listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/vault/tls/server.crt"
  tls_key_file  = "/vault/tls/server.key"
}

# The container's memory lock is requested with IPC_LOCK in the compose file; this setting is off
# because some hosts refuse it inside a container.
disable_mlock = true
ui            = true

# The address other servers and the Google sign-in callback use. This is the documented default
# (network.security in your settings). If you chose another address, change it here to match.
api_addr = "https://10.0.1.30:8200"

# THE UNSEAL KEY IS NOT HERE AND IS NEVER ON THIS SERVER'S DISK. On Hetzner there is no key service
# to hold it, so the operator delivers it into memory at start (`aegis vault unseal`). That is why a
# restart of this server needs the operator once. On Amazon, a key service removes that step.
#
# The audit device is enabled by the Vault configuration step. Its log is mounted at /vault/logs,
# a SIBLING of the secrets path and never inside it: a Wazuh rule watches the secrets folder for
# any change, and a log that changes on every request must not live under it.
