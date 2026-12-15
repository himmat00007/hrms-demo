// Field-level envelope encryption for the HRMS demo.
//
//   master key (KEK)  -- lives OUTSIDE MongoDB:
//                          KMS=openbao → inside OpenBao (self-hosted Vault), never exportable
//                          KMS=local   → keys/keyring.json (laptop testing only)
//        │ wraps
//        ▼
//   per-employee data key (DEK) -- stored in Mongo only in wrapped form
//        │ AES-256-GCM
//        ▼
//   profile JSON + salary JSON -- stored in Mongo as ciphertext
//
// Every ciphertext is bound to its document _id + department + field (AES-GCM associated data), and
// each wrapped DEK is bound to its _id (OpenBao derived-key context), so blobs can't be swapped and
// the plaintext department can't be edited. User records carry a keyed MAC so roles can't be edited.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const KMS = process.env.KMS || 'local';

// ---- AES-256-GCM primitives (data encryption always happens in the app) ------------
function seal(key, plaintext, aad) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
}

function open(key, blob, aad) {
  const buf = Buffer.from(blob, 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', key, buf.subarray(0, 12));
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(buf.subarray(12, 28));
  try {
    return Buffer.concat([d.update(buf.subarray(28)), d.final()]);
  } catch {
    throw new Error(`Integrity check failed for ${aad}: data was tampered with or moved`);
  }
}

const b64 = (s) => Buffer.from(s).toString('base64');

// ---- Key providers ---------------------------------------------------------------
// Both expose: newDek(id), unwrapDek(id, wrapped), rewrap(id, wrapped), hmac(keyName, inputs[]), rotate()

function localProvider() {
  const KEY_DIR = process.env.HRMS_KEY_DIR || path.resolve(import.meta.dirname, '..', 'keys');
  const FILE = path.join(KEY_DIR, 'keyring.json');
  const save = (r) => {
    fs.mkdirSync(KEY_DIR, { recursive: true, mode: 0o700 });
    fs.writeFileSync(FILE, JSON.stringify(r, null, 2), { mode: 0o600 });
  };
  let ring = fs.existsSync(FILE) ? JSON.parse(fs.readFileSync(FILE, 'utf8')) : null;
  if (!ring?.hmacKeys) {
    ring = {
      current: 'v1',
      keks: { v1: crypto.randomBytes(32).toString('base64') },
      hmacKeys: {
        'hrms-index': crypto.randomBytes(32).toString('base64'),
        'hrms-audit': crypto.randomBytes(32).toString('base64'),
      },
    };
    save(ring);
  }
  const kek = (v) => {
    if (!ring.keks[v]) throw new Error(`Unknown key version ${v}`);
    return Buffer.from(ring.keks[v], 'base64');
  };
  const wrap = (id, dek) => `local:${ring.current}:${seal(kek(ring.current), dek, `dek:${id}`)}`;
  const unwrap = (id, wrapped) => {
    const [, v, blob] = wrapped.split(':');
    return open(kek(v), blob, `dek:${id}`);
  };
  return {
    async newDek(id) {
      const dek = crypto.randomBytes(32);
      return { dek, wrapped: wrap(id, dek) };
    },
    async unwrapDek(id, wrapped) {
      return unwrap(id, wrapped);
    },
    async rewrap(id, wrapped) {
      const dek = unwrap(id, wrapped);
      const out = wrap(id, dek);
      dek.fill(0);
      return out;
    },
    async hmac(keyName, inputs) {
      const k = Buffer.from(ring.hmacKeys[keyName], 'base64');
      return inputs.map((i) => crypto.createHmac('sha256', k).update(i).digest('hex'));
    },
    async rotate() {
      const next = `v${Object.keys(ring.keks).length + 1}`;
      ring.keks[next] = crypto.randomBytes(32).toString('base64');
      ring.current = next;
      save(ring);
      return next;
    },
  };
}

// OpenBao transit engine: the KEK and HMAC keys never leave OpenBao.
// The app token may only: create data keys, decrypt data keys, compute HMACs.
function openbaoProvider() {
  const ADDR = process.env.BAO_ADDR || 'http://127.0.0.1:8200';
  const TOKEN = process.env.BAO_TOKEN;
  if (!TOKEN) throw new Error('BAO_TOKEN is not set');

  async function call(p, body) {
    let res;
    try {
      res = await fetch(`${ADDR}/v1/${p}`, {
        method: body ? 'POST' : 'GET',
        headers: { 'X-Vault-Token': TOKEN, 'Content-Type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch {
      throw Object.assign(new Error('Key service unreachable'), { kms: true });
    }
    const json = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = (json.errors || []).join('; ') || res.statusText;
      const sealed = /sealed/i.test(msg) || res.status === 503;
      throw Object.assign(new Error(sealed ? 'Key service is locked (sealed)' : `OpenBao: ${msg}`), { kms: true });
    }
    return json.data;
  }

  // The app token is periodic: renew it so it never expires while the app runs.
  if (process.env.BAO_RENEW !== '0') {
    setInterval(() => call('auth/token/renew-self', {}).catch((e) => console.warn('token renew:', e.message)), 6 * 3600_000).unref();
  }

  return {
    async newDek(id) {
      const d = await call('transit/datakey/plaintext/hrms-kek', { context: b64(`dek:${id}`) });
      return { dek: Buffer.from(d.plaintext, 'base64'), wrapped: d.ciphertext };
    },
    async unwrapDek(id, wrapped) {
      const d = await call('transit/decrypt/hrms-kek', { ciphertext: wrapped, context: b64(`dek:${id}`) });
      return Buffer.from(d.plaintext, 'base64');
    },
    async rewrap(id, wrapped) {
      return (await call('transit/rewrap/hrms-kek', { ciphertext: wrapped, context: b64(`dek:${id}`) })).ciphertext;
    },
    async hmac(keyName, inputs) {
      if (!inputs.length) return [];
      const d = await call(`transit/hmac/${keyName}/sha2-256`, { batch_input: inputs.map((i) => ({ input: b64(i) })) });
      return d.batch_results.map((r) => {
        if (r.error) throw new Error(`OpenBao: ${r.error}`);
        return r.hmac;
      });
    },
    async rotate() {
      await call('transit/keys/hrms-kek/rotate', {});
      return `v${(await call('transit/keys/hrms-kek')).latest_version}`;
    },
  };
}

const kms = KMS === 'openbao' ? openbaoProvider() : localProvider();

// ---- Public API ----------------------------------------------------------------
const FIELD = { profile: 'encProfile', salary: 'encSalary' };
const versionOf = (wrapped) => wrapped.split(':')[1]; // "vault:v3:..." or "local:v3:..."

/** Encrypt the sensitive parts of an employee. Returns the fields to store. */
const aadFor = (id, department, part) => `emp:${id}:${department}:${part}`;

export async function encryptEmployee(id, department, { profile, salary }) {
  const { dek, wrapped } = await kms.newDek(id);
  try {
    return {
      keyVersion: versionOf(wrapped),
      wrappedDek: wrapped,
      encProfile: seal(dek, Buffer.from(JSON.stringify(profile)), aadFor(id, department, 'profile')),
      encSalary: seal(dek, Buffer.from(JSON.stringify(salary)), aadFor(id, department, 'salary')),
    };
  } finally {
    dek.fill(0);
  }
}

/** Decrypt only the parts requested (['profile'], ['salary'] or both). */
export async function decryptEmployee(doc, parts = ['profile', 'salary']) {
  const dek = await kms.unwrapDek(doc._id, doc.wrappedDek);
  try {
    const out = {};
    for (const p of parts) out[p] = JSON.parse(open(dek, doc[FIELD[p]], aadFor(doc._id, doc.department, p)).toString('utf8'));
    return out;
  } finally {
    dek.fill(0);
  }
}

/** Searchable fingerprint (keyed HMAC): look up by emp code / email without storing them. */
export async function blindIndex(kind, value) {
  return (await kms.hmac('hrms-index', [`${kind}:${String(value).trim().toLowerCase()}`]))[0];
}

/** Keyed hashes for the audit chain: a DBA can't recompute the chain after editing it. */
export const auditMacs = (inputs) => kms.hmac('hrms-audit', inputs);

/** Integrity seal for a user record: editing role / password hash / employee link in the DB breaks it. */
const userPayload = (u) => `user|${JSON.stringify([u._id, u.role, u.department ?? null, u.employeeId ?? null, u.pwHash])}`;
export async function sealUser(u) {
  return { ...u, mac: (await kms.hmac('hrms-audit', [userPayload(u)]))[0] };
}
export async function userIsIntact(u) {
  if (!u?.mac) return false;
  const [expect] = await kms.hmac('hrms-audit', [userPayload(u)]);
  const h = (x) => crypto.createHash('sha256').update(String(x)).digest();
  return crypto.timingSafeEqual(h(expect), h(u.mac));
}

/** Key rotation: new KEK version, then re-wrap each DEK. Encrypted data blobs are untouched. */
export const rotateKek = () => kms.rotate();
export async function rewrapDek(doc) {
  const wrappedDek = await kms.rewrap(doc._id, doc.wrappedDek);
  return { wrappedDek, keyVersion: versionOf(wrappedDek) };
}

// ---- Passwords ------------------------------------------------------------------
export function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  return `${salt.toString('hex')}:${crypto.scryptSync(pw, salt, 32).toString('hex')}`;
}

export function verifyPassword(pw, stored) {
  const [salt, hash] = stored.split(':');
  const got = crypto.scryptSync(String(pw), Buffer.from(salt, 'hex'), 32);
  return crypto.timingSafeEqual(got, Buffer.from(hash, 'hex'));
}
