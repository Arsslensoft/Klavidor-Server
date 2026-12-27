// @vitest-environment node
import { spawnSync } from 'node:child_process';
import { type KeyObject, createHash, createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { brotliCompressSync, gzipSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { integrityPlugin } from '../../scripts/vite-integrity';

const here = dirname(fileURLToPath(import.meta.url));
const script = join(here, '../../../.github/scripts/sign-web-manifest.mjs');
const release = (JSON.parse(readFileSync(join(here, '../../package.json'), 'utf8')) as { version: string }).version;
const commit = 'a'.repeat(40);

const generate = generateKeyPairSync as unknown as (type: string) => { privateKey: KeyObject; publicKey: KeyObject };
const ed25519 = generate('ed25519');
const mldsa65 = generate('ml-dsa-65');
const pem = (key: KeyObject) => key.export({ type: 'pkcs8', format: 'pem' }) as string;
const raw = (key: KeyObject, length: number) => (key.export({ type: 'spki', format: 'der' }) as Buffer).subarray(-length);
const keyId = createHash('sha256')
  .update(Buffer.concat([raw(ed25519.publicKey, 32), raw(mldsa65.publicKey, 1952)]))
  .digest('hex')
  .slice(0, 32);

let root: string;
let dist: string;
let keyList: string;

function writeCompressed(name: string, data: Buffer): void {
  writeFileSync(join(dist, name), data);
  writeFileSync(join(dist, `${name}.br`), brotliCompressSync(data));
  writeFileSync(join(dist, `${name}.gz`), gzipSync(data));
}

/** A web/dist as `npm run build` leaves it: the manifest the plugin writes, and compressed copies. */
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'kemlock-web-signature-'));
  dist = join(root, 'dist');
  mkdirSync(join(dist, 'assets'), { recursive: true });
  const js = Buffer.from('console.log("kemlock-web");\n');
  writeFileSync(join(dist, 'assets/index-abc.js'), js);
  writeFileSync(join(dist, 'index.html'), '<!doctype html><script type="module" src="/assets/index-abc.js"></script>\n');
  const before = process.env.KEMLOCK_GIT_COMMIT;
  process.env.KEMLOCK_GIT_COMMIT = commit;
  (integrityPlugin().writeBundle as { handler: (opts: { dir?: string }) => void }).handler({ dir: dist });
  if (before === undefined) delete process.env.KEMLOCK_GIT_COMMIT;
  else process.env.KEMLOCK_GIT_COMMIT = before;
  for (const name of ['assets/index-abc.js', 'index.html', 'web-manifest.json']) {
    writeCompressed(name, readFileSync(join(dist, name)));
  }
  keyList = join(root, 'web-integrity.md');
  writeFileSync(
    keyList,
    `{ keyId: '${keyId}', ed25519: '${raw(ed25519.publicKey, 32).toString('base64')}', mldsa65: '${raw(mldsa65.publicKey, 1952).toString('base64')}' },\n`,
  );
});

afterEach(() => rmSync(root, { recursive: true, force: true }));

function run(keys: Record<string, string>, at = commit, tag = release) {
  return spawnSync(process.execPath, [script, dist, tag, at], {
    encoding: 'utf8',
    env: { PATH: process.env.PATH ?? '', WEB_MANIFEST_KEY_LIST: keyList, ...keys },
  });
}

const both = () => ({ WEB_MANIFEST_ED25519_KEY: pem(ed25519.privateKey), WEB_MANIFEST_MLDSA65_KEY: pem(mldsa65.privateKey) });
const signature = () => join(dist, 'web-manifest.sig.json');

describe('sign-web-manifest.mjs', () => {
  it('signs the served manifest with both keys, and prints neither', () => {
    const result = run(both());
    expect(result.status, result.stdout + result.stderr).toBe(0);
    const signed = JSON.parse(readFileSync(signature(), 'utf8')) as { keyId: string; ed25519: string; mldsa65: string };
    expect(signed.keyId).toBe(keyId);
    const message = Buffer.concat([
      Buffer.from('klavidor-web-manifest-v1\n'),
      readFileSync(join(dist, 'web-manifest.json')),
    ]);
    expect(verify(null, message, createPublicKey(ed25519.privateKey), Buffer.from(signed.ed25519, 'base64'))).toBe(true);
    expect(verify(null, message, createPublicKey(mldsa65.privateKey), Buffer.from(signed.mldsa65, 'base64'))).toBe(true);
    for (const key of [pem(ed25519.privateKey), pem(mldsa65.privateKey)]) {
      const secondLine = key.split('\n')[1] ?? '';
      expect(result.stdout + result.stderr).not.toContain(secondLine);
    }
  });

  it('leaves the release unsigned without keys, and says so', () => {
    const result = run({});
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('unsigned');
    expect(existsSync(signature())).toBe(false);
  });

  it('checks the folder without keys too, and refuses a signature that is there already', () => {
    writeFileSync(signature(), '{}');
    const result = run({});
    expect(result.status, result.stdout).not.toBe(0);
    expect(result.stdout).toContain('is there already');
  });

  it('refuses one key without the other', () => {
    expect(run({ WEB_MANIFEST_ED25519_KEY: pem(ed25519.privateKey) }).status).not.toBe(0);
    expect(existsSync(signature())).toBe(false);
  });

  it.each([
    ['a file that changed after the build', () => writeCompressed('assets/index-abc.js', Buffer.from('other();\n'))],
    ['a file the manifest does not list', () => writeFileSync(join(dist, 'assets/extra.js'), 'extra();\n')],
    ['a compressed copy that holds something else', () => writeFileSync(join(dist, 'index.html.gz'), gzipSync('other'))],
    ['a key the docs do not list', () => writeFileSync(keyList, '(none yet)\n')],
  ])('refuses %s', (_, spoil) => {
    spoil();
    const result = run(both());
    expect(result.status, result.stdout).not.toBe(0);
    expect(existsSync(signature())).toBe(false);
  });

  it('refuses a tag whose version is not web/package.json’s, a pre-release too, and says what to do', () => {
    const result = run({}, commit, `${release}-rc.1`);
    expect(result.status).not.toBe(0);
    expect(result.stdout).toContain(`and this release is ${release}-rc.1: the two must be the same`);
    expect(existsSync(signature())).toBe(false);
  });

  it('refuses a manifest of another commit', () => {
    expect(run(both(), 'b'.repeat(40)).status).not.toBe(0);
    expect(existsSync(signature())).toBe(false);
  });
});
