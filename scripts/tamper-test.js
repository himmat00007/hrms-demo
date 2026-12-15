// Shows what a DB-WRITE attacker can't do:
//  1. copy one employee's encrypted salary onto another (e.g. give themselves the CTO's pay)
//  2. silently edit the audit log
import { client, employees, auditLog, allEmployees, getEmployee, decryptEmployee, verifyAuditChain } from '../src/db.js';

const [a, b] = await allEmployees();
console.log('Row B basic salary (via app):', (await decryptEmployee(b, ['salary'])).salary.basic);

await employees.updateOne({ _id: b._id }, { $set: { encSalary: a.encSalary } });
try {
  await decryptEmployee(await getEmployee(b._id), ['salary']);
  console.log('❌ Swapped ciphertext decrypted. This should not happen.');
} catch (e) {
  console.log(`✅ Swapped ciphertext rejected: "${e.message}"`);
} finally {
  await employees.updateOne({ _id: b._id }, { $set: { encSalary: b.encSalary } });
}

const first = await auditLog.findOne({ seq: 1 });
await auditLog.updateOne({ seq: 1 }, { $set: { actor: 'someone-else' } });
console.log('Audit chain after a DBA edits entry 1:', await verifyAuditChain());
await auditLog.updateOne({ seq: 1 }, { $set: { actor: first.actor } });
console.log('Audit chain after restoring it:      ', await verifyAuditChain());

// 3. Change an employee's (plaintext) department so another manager can see them
const deptBefore = b.department;
await employees.updateOne({ _id: b._id }, { $set: { department: 'Sales' } });
try {
  await decryptEmployee(await getEmployee(b._id), ['profile']);
  console.log('❌ Department change went unnoticed.');
} catch (e) {
  console.log(`✅ Department edit detected: "${e.message}"`);
} finally {
  await employees.updateOne({ _id: b._id }, { $set: { department: deptBefore } });
}

// 4. Promote yourself to HR admin in the users collection
const { users } = await import('../src/db.js');
const { userIsIntact } = await import('../src/crypto.js');
const rohan = await users.findOne({ _id: 'rohan' });
console.log('rohan record intact before edit:', await userIsIntact(rohan));
console.log('rohan record intact after role → hr_admin:', await userIsIntact({ ...rohan, role: 'hr_admin' }), '(login is refused)');

await client.close();
