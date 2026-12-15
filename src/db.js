import { MongoClient } from 'mongodb';
import crypto from 'node:crypto';
import { encryptEmployee, decryptEmployee, blindIndex, auditMacs } from './crypto.js';

export const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27019/hrms_demo';

export const client = new MongoClient(MONGODB_URI, { serverSelectionTimeoutMS: 5000 });
await client.connect();
export const db = client.db();

export const employees = db.collection('employees');
export const users = db.collection('users');
export const auditLog = db.collection('audit_log');

/*  employees document, as stored:
    {
      _id:         "<uuid>",
      empCodeIdx:  "<HMAC>",   blind index: lets us look up by emp code without storing it
      emailIdx:    "<HMAC>",   blind index
      department:  "Engineering",   kept clear for filtering, but bound into the ciphertexts' AAD
      keyVersion:  "v1",
      wrappedDek:  "<base64>",  per-employee data key, encrypted by the master key
      encProfile:  "<base64>",  name, email, phone, PAN, bank, address, designation
      encSalary:   "<base64>",  basic, HRA, allowances, deductions, CTC
      createdAt:   Date
    }                                                                                       */
await Promise.all([
  employees.createIndex({ empCodeIdx: 1 }, { unique: true }),
  employees.createIndex({ emailIdx: 1 }, { unique: true }),
  employees.createIndex({ department: 1 }),
  auditLog.createIndex({ seq: 1 }, { unique: true }),
]);

export async function insertEmployee({ empCode, department, profile, salary }) {
  const _id = crypto.randomUUID();
  const enc = await encryptEmployee(_id, department, { profile: { ...profile, empCode }, salary });
  await employees.insertOne({
    _id,
    empCodeIdx: await blindIndex('emp_code', empCode),
    emailIdx: await blindIndex('email', profile.email),
    department,
    ...enc,
    createdAt: new Date(),
  });
  return _id;
}

export const getEmployee = (id) => employees.findOne({ _id: id });
export const allEmployees = () => employees.find().sort({ createdAt: 1 }).toArray();
export const findByEmpCode = async (code) => employees.findOne({ empCodeIdx: await blindIndex('emp_code', code) });

export { decryptEmployee };

// ---- tamper-evident audit log (keyed hash chain) ----
// Writes are serialised in-process so the chain never forks. With several app servers,
// use a single audit writer or a transaction on the last entry instead.
let auditQueue = Promise.resolve();
export function audit(actor, action, target = null) {
  auditQueue = auditQueue.then(async () => {
    const last = await auditLog.find().sort({ seq: -1 }).limit(1).next();
    const seq = (last?.seq ?? 0) + 1;
    const prevHash = last?.hash ?? 'GENESIS';
    const at = new Date().toISOString();
    const [hash] = await auditMacs([`${prevHash}|${seq}|${at}|${actor}|${action}|${target ?? ''}`]);
    await auditLog.insertOne({ seq, at, actor, action, target, prevHash, hash });
  }).catch((e) => console.error('audit write failed', e));
  return auditQueue;
}

export async function verifyAuditChain() {
  const rows = await auditLog.find().sort({ seq: 1 }).toArray();
  // Recompute every entry's MAC from its *stored* prevHash in one batch, then check the links.
  const macs = await auditMacs(rows.map((r) => `${r.prevHash}|${r.seq}|${r.at}|${r.actor}|${r.action}|${r.target ?? ''}`));
  let prev = 'GENESIS';
  for (const [i, r] of rows.entries()) {
    if (r.seq !== i + 1 || r.prevHash !== prev || r.hash !== macs[i]) return { ok: false, brokenAt: r.seq };
    prev = r.hash;
  }
  return { ok: true, entries: rows.length };
}
