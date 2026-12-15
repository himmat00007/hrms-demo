# Key custodian: rotate the master key and re-wrap data keys. Still can't export the key.
path "transit/keys/hrms-kek"              { capabilities = ["read"] }
path "transit/keys/hrms-kek/rotate"       { capabilities = ["update"] }
path "transit/rewrap/hrms-kek"            { capabilities = ["update"] }
path "transit/hmac/hrms-index/*"          { capabilities = ["update"] }
path "transit/hmac/hrms-audit/*"          { capabilities = ["update"] }
path "sys/audit"                          { capabilities = ["read", "sudo"] }
