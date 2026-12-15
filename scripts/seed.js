// Wipes and seeds demo data. Run: npm run seed   (keys/ is kept, so rerunning is safe)
import { client, employees, users, auditLog, insertEmployee, audit } from '../src/db.js';
import { hashPassword, sealUser } from '../src/crypto.js';

await Promise.all([employees.deleteMany({}), users.deleteMany({}), auditLog.deleteMany({})]);

const people = [
  ['EMP001', 'Engineering', 'Aarav Mehta', 'Engineering Manager', 'aarav@demo.co', 'ABCPM1234K', 185000],
  ['EMP002', 'Engineering', 'Priya Nair', 'Senior Developer', 'priya@demo.co', 'BCDPN2345L', 140000],
  ['EMP003', 'Engineering', 'Rohan Gupta', 'Developer', 'rohan@demo.co', 'CDEPG3456M', 90000],
  ['EMP004', 'Sales', 'Sneha Kapoor', 'Sales Lead', 'sneha@demo.co', 'DEFPK4567N', 120000],
  ['EMP005', 'Sales', 'Vikram Singh', 'Account Executive', 'vikram@demo.co', 'EFGPS5678P', 75000],
  ['EMP006', 'HR', 'Neha Sharma', 'HR Head', 'neha@demo.co', 'FGHPS6789Q', 160000],
];

const ids = {};
for (const [code, dept, name, designation, email, pan, basic] of people) {
  const hra = Math.round(basic * 0.4), allowances = Math.round(basic * 0.15), deductions = Math.round(basic * 0.12);
  ids[code] = await insertEmployee({
    empCode: code, department: dept,
    profile: {
      name, designation, email, pan,
      phone: `98${Math.floor(10000000 + Math.random() * 89999999)}`,
      bankAccount: `5010${Math.floor(1e9 + Math.random() * 9e9)}`,
      address: `${Math.floor(Math.random() * 400) + 1}, Sector ${Math.floor(Math.random() * 60) + 1}, Gurugram`,
    },
    salary: {
      basic, hra, allowances, deductions,
      monthlyNet: basic + hra + allowances - deductions,
      ctc: (basic + hra + allowances) * 12,
    },
  });
}

// Demo passwords below are public (they're in the README). On a shared server, set
// SEED_HR_PASSWORD / SEED_MANAGER_PASSWORD so testers can't simply log in as HR.
const pw = (env, fallback) => process.env[env] || fallback;
await users.insertMany(await Promise.all([
  { _id: 'hr.admin', pwHash: hashPassword(pw('SEED_HR_PASSWORD', 'Hr@12345')), role: 'hr_admin', department: 'HR', employeeId: ids.EMP006 },
  { _id: 'eng.manager', pwHash: hashPassword(pw('SEED_MANAGER_PASSWORD', 'Mgr@12345')), role: 'manager', department: 'Engineering', employeeId: ids.EMP001 },
  { _id: 'rohan', pwHash: hashPassword('Emp@12345'), role: 'employee', department: 'Engineering', employeeId: ids.EMP003 },
  { _id: 'vikram', pwHash: hashPassword('Emp@12345'), role: 'employee', department: 'Sales', employeeId: ids.EMP005 },
].map(sealUser)));
await audit('system', 'SEED', `${people.length} employees`);

console.log(`Seeded ${people.length} employees + 4 logins`);
await client.close();
