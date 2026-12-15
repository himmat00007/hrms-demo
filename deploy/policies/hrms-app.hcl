# What the running app may do: nothing else. It can't read, export or rotate keys.
path "transit/datakey/plaintext/hrms-kek" { capabilities = ["update"] }
path "transit/decrypt/hrms-kek"           { capabilities = ["update"] }
path "transit/hmac/hrms-index/*"          { capabilities = ["update"] }
path "transit/hmac/hrms-audit/*"          { capabilities = ["update"] }
