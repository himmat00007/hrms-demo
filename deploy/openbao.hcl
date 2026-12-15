# OpenBao (self-hosted Vault) holding the HRMS master key. Data at rest is encrypted
# by OpenBao itself and unlocks only with 2 of the 3 unseal shares.
ui            = true
disable_mlock = true

storage "raft" {          # OpenBao's integrated storage (the old "file" backend was removed)
  path    = "/openbao/data"
  node_id = "hrms-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"   # inside the container; published on 127.0.0.1 only
  tls_disable = true             # loopback + Tailscale (WireGuard) only. Use TLS anywhere else.
}

api_addr     = "http://127.0.0.1:8200"
cluster_addr = "http://127.0.0.1:8201"

# Every request to the key service (who, which key, when) is logged. Must be declared here, not via API.
audit "file" "hrms-audit-log" {
  options {
    file_path = "/openbao/logs/audit.log"
  }
}
