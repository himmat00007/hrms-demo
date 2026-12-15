import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  employees, users, auditLog, insertEmployee, getEmployee, allEmployees, findByEmpCode,
  decryptEmployee, audit, verifyAuditChain, MONGODB_URI,
} from './db.js';
import { verifyPassword, userIsIntact } from './crypto.js';

const PORT = Number(process.env.PORT || 4400);
const HOST = process.env.HOST || '127.0.0.1';
const sessions = new Map(); // token -> { username, role, department, employee_id, exp }

// ---- helpers ------------------------------------------------------------------
const mask = (v, keep = 4) => (v ? '•'.repeat(Math.max(0, String(v).length - keep)) + String(v).slice(-keep) : v);

function send(res, status, body) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify(body));
}

async function readJson(req) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 64_000) throw new Error('Body too large');
  }
  return raw ? JSON.parse(raw) : {};
}

function auth(req) {
  const token = (req.headers.authorization || '').replace(/^Bearer /, '');
  const s = sessions.get(token);
  if (!s || s.exp < Date.now()) return null;
  return s;
}

// What each role may see. This is the ONLY place plaintext leaves the server.
async function viewFor(user, doc) {
  const own = user.employeeId === doc._id;
  const sameDept = user.role === 'manager' && user.department === doc.department;
  if (user.role !== 'hr_admin' && !own && !sameDept) return null;

  const wantSalary = user.role === 'hr_admin' || own; // managers never get salary
  const { profile, salary } = await decryptEmployee(doc, wantSalary ? ['profile', 'salary'] : ['profile']);

  const base = {
    id: doc._id,
    empCode: profile.empCode,
    name: profile.name,
    designation: profile.designation,
    department: doc.department,
  };
  if (user.role === 'manager' && !own) return base;

  return {
    ...base,
    email: profile.email,
    phone: mask(profile.phone),
    pan: mask(profile.pan),
    bankAccount: mask(profile.bankAccount),
    address: profile.address,
    salary,
  };
}

// ---- routes -------------------------------------------------------------------
const routes = {
  'POST /api/login': async (req, res) => {
    const { username, password } = await readJson(req);
    const u = typeof username === 'string' ? await users.findOne({ _id: username }) : null;
    if (u && !(await userIsIntact(u))) {
      audit(u._id, 'LOGIN_BLOCKED_TAMPERED_USER');
      return send(res, 401, { error: 'Invalid credentials' });
    }
    if (!u || !verifyPassword(String(password ?? ''), u.pwHash)) {
      audit(typeof username === 'string' ? username.slice(0, 64) : '<invalid>', 'LOGIN_FAILED');
      return send(res, 401, { error: 'Invalid credentials' });
    }
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, {
      username: u._id, role: u.role, department: u.department, employeeId: u.employeeId,
      exp: Date.now() + 30 * 60_000,
    });
    audit(u._id, 'LOGIN');
    send(res, 200, { token, username: u._id, role: u.role });
  },

  'GET /api/employees': async (req, res, user) => {
    // Managers only pull their department from the DB; everyone else is filtered after decryption rules.
    const docs = user.role === 'manager' ? await employees.find({ department: user.department }).toArray()
      : user.role === 'employee' ? await employees.find({ _id: user.employeeId }).toArray()
      : await allEmployees();
    const list = (await Promise.all(docs.map((r) => viewFor(user, r).catch((e) => {
      if (e.kms) throw e; // key service down: fail the whole request
      audit('system', 'INTEGRITY_FAILURE', r._id); // tampered document: skip it, keep serving the rest
      return null;
    })))).filter(Boolean);
    audit(user.username, 'LIST_EMPLOYEES', `${list.length} records`);
    send(res, 200, list);
  },

  'GET /api/search': async (req, res, user, url) => {
    const doc = await findByEmpCode(url.searchParams.get('code') || '');
    const v = doc && (await viewFor(user, doc));
    audit(user.username, 'SEARCH', doc?._id ?? 'no-match');
    v ? send(res, 200, v) : send(res, 404, { error: 'Not found or not permitted' });
  },

  // HR-only: unmasked PAN / bank / phone. Every reveal is logged.
  'GET /api/reveal': async (req, res, user, url) => {
    if (user.role !== 'hr_admin') return send(res, 403, { error: 'HR admin only' });
    const doc = await getEmployee(url.searchParams.get('id') || '');
    if (!doc) return send(res, 404, { error: 'Not found' });
    const { profile } = await decryptEmployee(doc, ['profile']);
    audit(user.username, 'REVEAL_PII', doc._id);
    send(res, 200, { phone: profile.phone, pan: profile.pan, bankAccount: profile.bankAccount });
  },

  'POST /api/employees': async (req, res, user) => {
    if (user.role !== 'hr_admin') return send(res, 403, { error: 'HR admin only' });
    const b = await readJson(req);
    const str = (x) => (typeof x === 'string' ? x.trim().slice(0, 200) : '');
    for (const k of ['empCode', 'name', 'email', 'department', 'phone', 'pan', 'bankAccount', 'address', 'designation']) b[k] = str(b[k]);
    if (!b.empCode || !b.name || !b.email || !b.department) return send(res, 400, { error: 'Missing fields' });
    const n = (x) => Number(x) || 0;
    const salary = {
      basic: n(b.basic), hra: n(b.hra), allowances: n(b.allowances), deductions: n(b.deductions),
    };
    salary.monthlyNet = salary.basic + salary.hra + salary.allowances - salary.deductions;
    salary.ctc = (salary.basic + salary.hra + salary.allowances) * 12;
    try {
      const id = await insertEmployee({
        empCode: b.empCode, department: b.department, salary,
        profile: {
          name: b.name, email: b.email, phone: b.phone, pan: b.pan, bankAccount: b.bankAccount,
          address: b.address, designation: b.designation,
        },
      });
      audit(user.username, 'CREATE_EMPLOYEE', id);
      send(res, 201, { id });
    } catch (e) {
      send(res, e.code === 11000 ? 409 : 500, { error: e.code === 11000 ? 'Employee code or email already exists' : 'Insert failed' });
    }
  },

  'GET /api/audit': async (req, res, user) => {
    if (user.role !== 'hr_admin') return send(res, 403, { error: 'HR admin only' });
    const rows = await auditLog.find({}, { projection: { _id: 0, seq: 1, at: 1, actor: 1, action: 1, target: 1 } })
      .sort({ seq: -1 }).limit(100).toArray();
    send(res, 200, { chain: await verifyAuditChain(), rows });
  },

  // DEMO ONLY: shows exactly what a DBA / leaked backup would see. Remove in a real system.
  'GET /api/raw': async (req, res) => {
    send(res, 200, await allEmployees());
  },
};

const PUBLIC_ROUTES = new Set(['POST /api/login', 'GET /api/raw']);

http
  .createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host}`);
    if (!url.pathname.startsWith('/api/')) {
      const html = fs.readFileSync(path.resolve(import.meta.dirname, '..', 'public', 'index.html'));
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'",
      });
      return res.end(html);
    }
    const key = `${req.method} ${url.pathname}`;
    const handler = routes[key];
    if (!handler) return send(res, 404, { error: 'No such route' });
    const user = auth(req);
    if (!PUBLIC_ROUTES.has(key) && !user) return send(res, 401, { error: 'Login required' });
    try {
      await handler(req, res, user, url);
    } catch (e) {
      console.error(e.message);
      if (e.kms) return send(res, 503, { error: e.message });
      send(res, 500, { error: 'Server error' });
    }
  })
  .listen(PORT, HOST, () => console.log(`HRMS secure demo → http://${HOST}:${PORT}  (db: ${MONGODB_URI.replace(/\/\/[^@]*@/, '//***@')})`));
