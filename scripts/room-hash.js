#!/usr/bin/env node
/**
 * Prints the hashed room id (the Firestore document id, and the id stored in /feedback, /api/flag, KV and push payloads)
 * for a room code. Use it to find a room in a feedback entry, a flag record or the Firebase console WITHOUT the server
 * ever storing the code itself:
 *
 *     node scripts/room-hash.js "the room code"
 *
 * Same algorithm as roomHashId() in src/core/db-manager.js: 'r' + base64url(SHA-256('miut-room-doc-v1\0' + code)).
 * (tests/privacy.test.js checks the two never drift apart.)
 */
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

export function roomHashId(code) {
  return 'r' + createHash('sha256').update('miut-room-doc-v1\u0000' + String(code)).digest('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const code = process.argv.slice(2).join(' ');
  if (!code) { console.error('usage: node scripts/room-hash.js "<room code>"'); process.exit(1); }
  console.log(roomHashId(code));
}
