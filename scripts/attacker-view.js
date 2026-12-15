// Simulates someone with full MongoDB access (DBA, leaked mongodump, compromised Atlas user)
// but NOT the app's keys. Uses only the raw driver: no app code, no keys/ folder.
import { MongoClient } from 'mongodb';

const uri = process.env.MONGODB_URI || 'mongodb://127.0.0.1:27019/hrms_demo';
const client = await new MongoClient(uri).connect();
const db = client.db();

console.log('=== db.employees.find() as a DBA sees it ===\n');
for (const d of await db.collection('employees').find().toArray()) {
  console.log({
    _id: d._id,
    department: d.department,
    empCodeIdx: d.empCodeIdx.slice(0, 20) + '…',
    encProfile: d.encProfile.slice(0, 48) + '…',
    encSalary: d.encSalary.slice(0, 48) + '…',
  });
}

console.log('\n=== Search for "Rohan" or salary 90000 anywhere in employees ===');
const hits = await db.collection('employees').countDocuments({
  $or: [{ encProfile: /Rohan/ }, { encSalary: /90000/ }],
});
console.log(`hits: ${hits}`);

console.log('\n=== users collection ===');
console.log(await db.collection('users').find({}, { projection: { pwHash: { $substrCP: ['$pwHash', 0, 30] }, role: 1 } }).toArray());

await client.close();
