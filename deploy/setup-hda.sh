#!/usr/bin/env bash
# One-time setup of the HRMS demo on a single Linux box with Docker + pm2.
# Creates: OpenBao (key service), a dedicated MongoDB with auth, the app's .env, and a secrets file
# for the owner (~/hrms-demo-secrets.txt) that must be moved off the box and then deleted.
set -euo pipefail
APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SECRETS="$HOME/hrms-demo-secrets.txt"
BAO_IMAGE="${BAO_IMAGE:-openbao/openbao:latest}"
MONGO_IMAGE="${MONGO_IMAGE:-mongo:8}"
rand() { openssl rand -base64 36 | tr -dc 'A-Za-z0-9' | head -c "${1:-28}"; }
bao() { docker exec -e BAO_ADDR=http://127.0.0.1:8200 ${BAO_TOKEN:+-e BAO_TOKEN="$BAO_TOKEN"} hrms-openbao bao "$@"; }
json() { python3 -c "import sys,json;d=json.load(sys.stdin);print($1)"; }

[ -e "$APP_DIR/.env" ] && { echo ".env already exists: refusing to re-initialise"; exit 1; }
umask 077
mkdir -p "$APP_DIR/openbao/data" "$APP_DIR/openbao/logs" "$APP_DIR/mongo"

echo "== OpenBao"
# The image runs as a non-root "openbao" user: hand it the data/log folders (no host sudo needed).
docker run --rm --user root --entrypoint chown -v "$APP_DIR/openbao:/o" "$BAO_IMAGE" -R openbao:openbao /o/data /o/logs
docker run -d --name hrms-openbao --restart unless-stopped \
  -p 127.0.0.1:8200:8200 \
  -v "$APP_DIR/deploy/openbao.hcl:/openbao/config/openbao.hcl:ro" \
  -v "$APP_DIR/openbao/data:/openbao/data" -v "$APP_DIR/openbao/logs:/openbao/logs" \
  "$BAO_IMAGE" server >/dev/null   # entrypoint loads /openbao/config
for i in $(seq 30); do bao status >/dev/null 2>&1 || [ $? -eq 2 ] && break; sleep 1; done

INIT=$(bao operator init -key-shares=3 -key-threshold=2 -format=json)
S1=$(echo "$INIT" | json 'd["unseal_keys_b64"][0]'); S2=$(echo "$INIT" | json 'd["unseal_keys_b64"][1]'); S3=$(echo "$INIT" | json 'd["unseal_keys_b64"][2]')
ROOT=$(echo "$INIT" | json 'd["root_token"]')
# Save the shares right away so a later failure can't lose them.
printf 'Unseal shares (setup in progress)\n%s\n%s\n%s\nInitial root token: %s\n' "$S1" "$S2" "$S3" "$ROOT" > "$SECRETS"
bao operator unseal "$S1" >/dev/null; bao operator unseal "$S2" >/dev/null

export BAO_TOKEN="$ROOT"
bao secrets enable transit >/dev/null
bao write -f transit/keys/hrms-kek type=aes256-gcm96 derived=true exportable=false allow_plaintext_backup=false >/dev/null
bao write -f transit/keys/hrms-index type=aes256-gcm96 exportable=false >/dev/null
bao write -f transit/keys/hrms-audit type=aes256-gcm96 exportable=false >/dev/null
for p in hrms-app hrms-key-admin; do
  docker exec -i -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$ROOT" hrms-openbao bao policy write "$p" - < "$APP_DIR/deploy/policies/$p.hcl" >/dev/null
done
APP_TOKEN=$(bao token create -orphan -policy=hrms-app -period=24h -display-name=hrms-app -format=json | json 'd["auth"]["client_token"]')
ADMIN_TOKEN=$(bao token create -orphan -policy=hrms-key-admin -period=720h -display-name=hrms-key-admin -format=json | json 'd["auth"]["client_token"]')
bao token revoke -self >/dev/null   # root token gone; regenerate only with 2 unseal shares
unset BAO_TOKEN ROOT

echo "== MongoDB (dedicated, auth on)"
MONGO_ROOT_PW=$(rand); APP_DB_PW=$(rand); TESTER_PW=$(rand 20)
docker run -d --name hrms-mongo --restart unless-stopped \
  -p 127.0.0.1:27020:27017 -v "$APP_DIR/mongo:/data/db" \
  -e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD="$MONGO_ROOT_PW" \
  "$MONGO_IMAGE" --auth >/dev/null
for i in $(seq 60); do docker exec hrms-mongo mongosh --quiet -u root -p "$MONGO_ROOT_PW" --eval 1 >/dev/null 2>&1 && break; sleep 1; done
docker exec hrms-mongo mongosh --quiet -u root -p "$MONGO_ROOT_PW" --eval "
  const d = db.getSiblingDB('hrms_demo');
  d.createUser({ user: 'hrms_app',    pwd: '$APP_DB_PW', roles: [{ role: 'readWrite', db: 'hrms_demo' }] });
  d.createUser({ user: 'hrms_tester', pwd: '$TESTER_PW', roles: [{ role: 'readWrite', db: 'hrms_demo' }] });" >/dev/null

HR_PW=$(rand 16); MGR_PW=$(rand 16)
cat > "$APP_DIR/.env" <<ENV
KMS=openbao
BAO_ADDR=http://127.0.0.1:8200
BAO_TOKEN=$APP_TOKEN
MONGODB_URI=mongodb://hrms_app:$APP_DB_PW@127.0.0.1:27020/hrms_demo?authSource=hrms_demo
HOST=127.0.0.1
PORT=3105
ENV

cat > "$SECRETS" <<TXT
HRMS demo secrets, created $(date -Is) on $(hostname).
Move this somewhere safe (password manager / printed), hand out the shares, then: shred -u $SECRETS

--- OpenBao unseal shares: any 2 of 3 unlock the key service after a restart. Give to 3 different people.
Share 1: $S1
Share 2: $S2
Share 3: $S3

--- OpenBao key-admin token (rotate key; cannot export it). Key custodian only.
$ADMIN_TOKEN

--- App logins that testers must NOT get
hr.admin    / $HR_PW
eng.manager / $MGR_PW

--- MongoDB root (container admin only)
root / $MONGO_ROOT_PW

--- For testers (safe to share)
Mongo:  mongodb://hrms_tester:$TESTER_PW@<hda-tailscale-ip>:27020/hrms_demo?authSource=hrms_demo
App:    http://<hda-tailscale-ip>:3105   login rohan / Emp@12345 or vikram / Emp@12345
TXT

echo "== seed"
cd "$APP_DIR" && SEED_HR_PASSWORD="$HR_PW" SEED_MANAGER_PASSWORD="$MGR_PW" node --env-file=.env scripts/seed.js
echo "Done. Secrets written to $SECRETS"
