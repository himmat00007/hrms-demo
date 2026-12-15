# OpenBao (self-hosted Vault) holding the HRMS master key. Data at rest is encrypted
# by OpenBao itself and unlocks only with 2 of the 3 unseal shares.
ui            = true
disable_mlock = true

storage "raft" {          # OpenBao's integrated storage (the old "file" backend was removed)
  path    = "/openbao/file"
  node_id = "hrms-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"   # inside the container; published on 127.0.0.1 only
  tls_disable = true             # loopback + Tailscale (WireGuard) only. Use TLS anywhere else.
}

api_addr     = "http://127.0.0.1:8200"
cluster_addr = "http://127.0.0.1:8201"
