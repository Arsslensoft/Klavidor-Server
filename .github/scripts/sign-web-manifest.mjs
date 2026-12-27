#!/usr/bin/env node
// Signs the web vault's manifest for a release (docs/web-integrity.md, release.yml).
//
//   node .github/scripts/sign-web-manifest.mjs <web/dist> <release> <commit>
//
// The private keys come from the environment, never from arguments, and are never printed:
//   WEB_MANIFEST_ED25519_KEY   an Ed25519 private key, PKCS#8 PEM
//   WEB_MANIFEST_MLDSA65_KEY   an ML-DSA-65 private key, PKCS#8 PEM
// Make them with .github/scripts/make-web-manifest-keys.mjs. With neither set, nothing is written and
// the release goes on unsigned; with one of them, or a key that is not the one docs/web-integrity.md
// lists, it fails.
//
// First, with keys or without, it checks that the folder holds no signature already, that the manifest
// names this release and commit and lists every file of the folder with its real hashes, and that each
// compressed copy, which is what the server sends, holds the same bytes. With keys it then writes
// <web/dist>/web-manifest.sig.json and, in GitHub Actions, `signed=true` (without keys, `signed=false`).
// Node's own crypto only: no package is installed where the keys are.

import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { appendFileSync, lstatSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { brotliDecompressSync, gunzipSync } from 'node:zlib';

const PREFIX = 'klavidor-web-manifest-v1\n';
const MANIFEST = 'web-manifest.json';
const SIGNATURE = 'web-manifest.sig.json';
// Written after the manifest (web/scripts/precompress.ts), and data, not code
const UNLISTED = new Set([MANIFEST, 'web-build.json']);

const here = dirname(fileURLToPath(import.meta.url));

function fail(message) {
  console.log(`::error title=Web vault signature::${message}`);
  process.exit(1);
}

function output(line) {
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `${line}\n`);
}

/** Every file under `dir`, as paths with `/`; a link or anything else that is no file stops the run. */
function walk(dir, prefix = '') {
  return readdirSync(join(dir, prefix)).flatMap((name) => {
    const path = prefix ? `${prefix}/${name}` : name;
    const stat = lstatSync(join(dir, path));
    if (stat.isDirectory()) return walk(dir, path);
    if (!stat.isFile()) fail(`${path} is not a plain file`);
    return [path];
  });
}

const hash = (algorithm, bytes, encoding) => createHash(algorithm).update(bytes).digest(encoding);

/** The manifest's bytes, once the folder is what it says. */
function checkedManifest(dist, release, commit) {
  const files = new Set(walk(dist));
  if (files.has(SIGNATURE)) fail(`${SIGNATURE} is there already`);
  if (!files.has(MANIFEST)) fail(`${MANIFEST} is missing`);
  const bytes = readFileSync(join(dist, MANIFEST));
  const manifest = JSON.parse(bytes.toString('utf8'));
  if (manifest.version !== 1) fail(`${MANIFEST} has format ${manifest.version}, not 1`);
  if (manifest.release !== release) {
    fail(
      `The web vault says it is ${manifest.release} (web/package.json), and this release is ${release}: ` +
        'the two must be the same, a pre-release suffix included. Set the version, then tag again',
    );
  }
  if (!/^[0-9a-f]{40}$/.test(commit) || manifest.commit !== commit) {
    fail(`${MANIFEST} names commit ${manifest.commit || 'none'}, not ${commit}`);
  }

  const listed = Object.keys(manifest.files ?? {});
  if (!listed.includes('index.html')) fail(`${MANIFEST} does not list index.html`);
  for (const name of listed) {
    if (!files.has(name)) fail(`${MANIFEST} lists ${name}, which is not there`);
    const data = readFileSync(join(dist, name));
    const entry = manifest.files[name];
    if (entry.sha256 !== hash('sha256', data, 'hex') || entry.sha384 !== hash('sha384', data, 'base64')) {
      fail(`${name} does not have the hashes ${MANIFEST} gives it`);
    }
  }
  for (const name of files) {
    const compressed = /^(.*)\.(br|gz)$/.exec(name);
    if (compressed) {
      const [, original, kind] = compressed;
      if (!files.has(original)) fail(`${name} has no original`);
      const unpack = kind === 'br' ? brotliDecompressSync : gunzipSync;
      if (!unpack(readFileSync(join(dist, name))).equals(readFileSync(join(dist, original)))) {
        fail(`${name} does not hold ${original}`);
      }
    } else if (!UNLISTED.has(name) && !listed.includes(name)) {
      fail(`${name} is not listed in ${MANIFEST}`);
    }
  }
  return bytes;
}

function privateKey(variable, type) {
  let key;
  try {
    key = createPrivateKey(process.env[variable]);
  } catch {
    // Never the error itself: it may quote what it could not read
    fail(`${variable} is not a private key in PEM`);
  }
  if (key.asymmetricKeyType !== type) fail(`${variable} is not an ${type} key`);
  return key;
}

/** The raw bytes of a public key: the end of its SubjectPublicKeyInfo. */
function rawPublicKey(key, length) {
  return createPublicKey(key).export({ type: 'spki', format: 'der' }).subarray(-length);
}

const [dist, release, commit] = process.argv.slice(2);
if (!dist || !release || !commit) {
  console.error('usage: sign-web-manifest.mjs <web/dist> <release> <commit>');
  process.exit(2);
}

// Checked first, keys or none: an unsigned release embeds this folder too
const manifest = checkedManifest(dist, release, commit);

const set = ['WEB_MANIFEST_ED25519_KEY', 'WEB_MANIFEST_MLDSA65_KEY'].filter((name) => process.env[name]);
if (set.length === 0) {
  console.log('::warning title=Web vault signature::No signing keys: this release goes out with its web vault unsigned');
  output('signed=false');
  process.exit(0);
}
if (set.length !== 2) fail(`Only ${set[0]} is set: both keys sign, or neither`);

const message = Buffer.concat([Buffer.from(PREFIX, 'ascii'), manifest]);

const ed25519 = privateKey('WEB_MANIFEST_ED25519_KEY', 'ed25519');
const mldsa65 = privateKey('WEB_MANIFEST_MLDSA65_KEY', 'ml-dsa-65');
const ed25519Public = rawPublicKey(ed25519, 32);
const mldsa65Public = rawPublicKey(mldsa65, 1952);
const keyId = hash('sha256', Buffer.concat([ed25519Public, mldsa65Public]), 'hex').slice(0, 32);

// The extension knows only the keys the docs list: a signature from another would check nowhere
const listedIn = process.env.WEB_MANIFEST_KEY_LIST ?? join(here, '..', '..', 'docs', 'web-integrity.md');
const listed = readFileSync(listedIn, 'utf8');
for (const part of [keyId, ed25519Public.toString('base64'), mldsa65Public.toString('base64')]) {
  if (!listed.includes(part)) {
    fail(`The key ${keyId} is not the one docs/web-integrity.md lists: add its line there first`);
  }
}

const signatures = {
  keyId,
  ed25519: sign(null, message, ed25519).toString('base64'),
  mldsa65: sign(null, message, mldsa65).toString('base64'),
};
if (
  !verify(null, message, createPublicKey(ed25519), Buffer.from(signatures.ed25519, 'base64')) ||
  !verify(null, message, createPublicKey(mldsa65), Buffer.from(signatures.mldsa65, 'base64'))
) {
  fail('A signature just made does not verify');
}
writeFileSync(join(dist, SIGNATURE), `${JSON.stringify(signatures, null, 2)}\n`);
output('signed=true');
console.log(`Signed ${MANIFEST} of ${release} (${commit}) with key ${keyId}`);
