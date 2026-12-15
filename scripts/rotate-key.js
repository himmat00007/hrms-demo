// Rotate the master key: new KEK version, then re-wrap every data key. Encrypted profile/salary are untouched.
// With KMS=openbao this needs a key-admin token (BAO_TOKEN=<key-admin token> BAO_RENEW=0), not the app token.
import { client, employees, allEmployees } from '../src/db.js';
import { rotateKek, rewrapDek } from '../src/crypto.js';

const v = await rotateKek();
let n = 0;
for (const doc of await allEmployees()) {
  await employees.updateOne({ _id: doc._id }, { $set: await rewrapDek(doc) });
  n++;
}
console.log(`Rotated to ${v}; re-wrapped ${n} data keys. Old key versions can be retired once nothing uses them.`);
await client.close();
