#!/usr/bin/env node
// Makes the two keys that sign the web vault's manifest (docs/web-integrity.md). The owner runs it
// once, on their own machine, with Node 26:
//
//   node .github/scripts/make-web-manifest-keys.mjs <new folder>
//
// It writes the private keys as PKCS#8 PEM, readable by their owner only, and never prints them. It
// prints the public line for docs/web-integrity.md and the extension, and how to store the keys.

import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const folder = process.argv[2];
if (!folder) {
  console.error('usage: make-web-manifest-keys.mjs <new folder>');
  process.exit(2);
}
// Fails when it is there: an earlier key is never written over
mkdirSync(folder, { mode: 0o700 });

function make(type, name, length) {
  const { privateKey, publicKey } = generateKeyPairSync(type);
  writeFileSync(join(folder, name), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' });
  return publicKey.export({ type: 'spki', format: 'der' }).subarray(-length);
}

const ed25519 = make('ed25519', 'ed25519.pem', 32);
const mldsa65 = make('ml-dsa-65', 'mldsa65.pem', 1952);
const keyId = createHash('sha256').update(Buffer.concat([ed25519, mldsa65])).digest('hex').slice(0, 32);

console.log(`Public key line, for docs/web-integrity.md and the extension's WEB_MANIFEST_KEYS:

{ keyId: '${keyId}', ed25519: '${ed25519.toString('base64')}', mldsa65: '${mldsa65.toString('base64')}' },

Store the private keys in the web-signing environment (tools/repo-settings.sh makes it):

  gh secret set WEB_MANIFEST_ED25519_KEY --env web-signing --repo Arsslensoft/Klavidor-Server < ${join(folder, 'ed25519.pem')}
  gh secret set WEB_MANIFEST_MLDSA65_KEY --env web-signing --repo Arsslensoft/Klavidor-Server < ${join(folder, 'mldsa65.pem')}

Keep two offline copies of the folder, then delete it from this machine.`);
