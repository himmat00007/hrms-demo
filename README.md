# HRMS secure employee and salary module (demo)

Employee PII and salary data are stored **encrypted in MongoDB**. A person who can read or even write the database (a DBA, a leaked `mongodump`, a compromised DB user) sees only ciphertext and can't tamper without being detected. The master key lives in a separate key service (**OpenBao**, the open-source Vault). The app may use that key but can never read or export it.

Testers: see **[CHALLENGE.md](CHALLENGE.md)**.

## Run locally (key in a local file: for development only)

```bash
npm install
npm run db            # terminal 1: throwaway mongod on :27019 (or set MONGODB_URI)
npm run seed          # 6 employees + 4 logins
npm start             # http://localhost:4400
```

Local logins: `hr.admin / Hr@12345`, `eng.manager / Mgr@12345`, `rohan / Emp@12345`, `vikram / Emp@12345`.
On the shared server, the HR and manager passwords are different and private.

| Command | Shows |
|---|---|
| `npm run attacker-view` | Raw `find()` with no keys: ciphertext only, and a regex search for names or salaries finds nothing |
| `npm run tamper-test` | Swapped blobs, edited departments, edited audit entries and self-promoted user roles are all detected |
| `npm run rotate-key` | New master key version. Every data key is re-wrapped without re-encrypting the data |

## Run on a server with OpenBao (`KMS=openbao`)

`deploy/setup-hda.sh` sets up, on one Docker + pm2 box:
- an OpenBao container on 127.0.0.1:8200 with the transit engine. Keys `hrms-kek` (derived, non-exportable), `hrms-index` and `hrms-audit`. File audit log of every key use.
- **3 unseal shares, threshold 2**. After every restart the key service stays locked until two custodians unseal it, through the OpenBao UI or `bao operator unseal`.
- a root token that is revoked after setup. The app gets a token restricted by `deploy/policies/hrms-app.hcl` (create and unwrap data keys, compute HMACs, nothing else). The key custodian gets a rotate-only token.
- a dedicated MongoDB container with auth: an `hrms_app` user and an `hrms_tester` user.
- `.env` for the app, and `~/hrms-demo-secrets.txt` for the owner. Move it off the box, then shred it.

Then run `pm2 start deploy/ecosystem.config.cjs`. `hrms-forward` exposes 3105, 27020 and 8200 on the Tailscale IP only.

## How it works

```
master key (KEK)  ── outside Mongo: OpenBao transit (server) or keys/keyring.json (laptop)
   │ wraps
   ▼
per-employee data key (DEK) ── stored in Mongo only as wrappedDek
   │ AES-256-GCM
   ▼
encProfile  {name, email, phone, PAN, bank, address, designation, empCode}
encSalary   {basic, HRA, allowances, deductions, net, CTC}
```

- **AEAD bound to the document.** Each ciphertext's AAD is `emp:<_id>:<department>:<field>`, and each wrapped DEK is bound to `<_id>` (OpenBao derived-key context). Moving or swapping blobs, or editing the plaintext department, fails the integrity check.
- **Signed user records.** Each user record (role, department, employee link, password hash) carries a keyed MAC from the key service. Promoting yourself in the DB, or swapping in a known password hash, locks that login instead.
- **Blind indexes.** `empCodeIdx` and `emailIdx` are HMAC-SHA256 values computed with a separate key. You can do exact-match lookups and enforce uniqueness, but the values can't be reversed.
- **Least decryption.** Managers get their own department's names and designations. The salary blob is never decrypted for them. Employees see only their own record. HR sees everyone, with PAN, bank and phone masked. **Reveal** unmasks them, and each reveal is logged.
- **Tamper-evident audit log.** Every entry is chained with HMAC. Without the key, a DBA can't edit an entry and recompute the chain.
- Passwords use scrypt. Login is protected against NoSQL injection: only string usernames are accepted.

## Production checklist (what this demo doesn't do yet)

1. **Put the key service on a machine developers don't administer** (here OpenBao runs on the same box as the app, so a root user on that box could still reach it). Cloud equivalents: AWS KMS, GCP KMS, Azure Key Vault. Only the app's service identity may call decrypt. DBAs must not have KMS access, and app admins must not have DB access. That separation is what keeps the data safe.
2. Remove `GET /api/raw`. It exists only for the demo's side-by-side view.
3. Use real auth (SSO/JWT), keep sessions in Redis, require HTTPS, add rate limiting, and set `HttpOnly` cookies instead of Bearer tokens in JS.
4. Keep the audit log on append-only storage, or periodically anchor the latest hash somewhere else. A chain alone can't detect deleting the most recent entries.
5. Turn on Mongo-level encryption at rest and TLS as well. They protect against disk and network theft. They don't protect against DB users, which is what this module is for.
6. Alternative: MongoDB's native **Client-Side Field Level Encryption / Queryable Encryption** does the same job with driver-managed keys. It needs `mongodb-client-encryption` plus `crypt_shared`, and automatic mode needs Enterprise or Atlas.
