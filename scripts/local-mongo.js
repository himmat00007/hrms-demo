// Starts a local mongod for the demo (no install needed). Data persists in ./data.
// First run downloads the MongoDB binary (~100 MB) into ~/.cache/mongodb-binaries.
// Skip this entirely if you already have MongoDB: just set MONGODB_URI.
import fs from 'node:fs';
import path from 'node:path';
import { MongoMemoryServer } from 'mongodb-memory-server';

const dbPath = path.resolve(import.meta.dirname, '..', 'data');
fs.mkdirSync(dbPath, { recursive: true });

const server = await MongoMemoryServer.create({
  instance: { port: 27019, ip: '127.0.0.1', dbPath, storageEngine: 'wiredTiger' },
});
console.log(`Local MongoDB running → ${server.getUri()}hrms_demo   (Ctrl+C to stop)`);

const stop = async () => { await server.stop({ doCleanup: false }); process.exit(0); };
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
