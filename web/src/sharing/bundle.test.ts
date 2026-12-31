// @vitest-environment node
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  checkedFingerprint,
  fingerprintBytes,
  fingerprintText,
  parseBundle,
  uuidBytes,
} from './bundle';

interface V2Vector {
  account_id: string;
  key_version: number;
  kx1_public_key: string;
  sig2_public_key: string;
  bundle: string;
  fingerprint_text: string;
}

/** The `sig2` bundle every client checks itself against (test-vectors/bundle-v2.json). */
const V2 = (
  JSON.parse(
    readFileSync(fileURLToPath(new URL('../../../test-vectors/bundle-v2.json', import.meta.url)), 'utf8'),
  ) as { cases: V2Vector[] }
).cases;

const bytesOf = (hex: string) => Uint8Array.from(Buffer.from(hex, 'hex'));
const hexOf = (bytes: Uint8Array | undefined) => Buffer.from(bytes ?? []).toString('hex');

/** `bundle` under another 17-byte label. */
function relabelled(bundle: Uint8Array, label: string): Uint8Array {
  const out = bundle.slice();
  out.set(new TextEncoder().encode(label), 0);
  return out;
}

function makeBundle(version = 1): Uint8Array {
  const label = new TextEncoder().encode('kemlock/v1/bundle');
  const out = new Uint8Array(label.length + 16 + 4 + 1600 + 1984);
  out.set(label, 0);
  out.fill(0xa1, label.length, label.length + 16);
  new DataView(out.buffer).setUint32(label.length + 16, version);
  out.fill(0x11, label.length + 20, label.length + 20 + 1600);
  out.fill(0x22, label.length + 20 + 1600);
  return out;
}

describe('bundles', () => {
  it('are split into account id, version and the two public keys', () => {
    const parsed = parseBundle(makeBundle(3));
    expect(parsed?.keyVersion).toBe(3);
    expect(parsed?.accountId).toHaveLength(16);
    expect(parsed?.kx1).toHaveLength(1600);
    expect(parsed?.kx1[0]).toBe(0x11);
    expect(parsed?.suite).toBe('sig1');
    expect(parsed?.sig).toHaveLength(1984);
    expect(parsed?.sig[0]).toBe(0x22);
  });

  it('reads a v2 bundle', () => {
    expect(V2.length).toBeGreaterThan(0);
    for (const vector of V2) {
      const parsed = parseBundle(bytesOf(vector.bundle));
      expect(parsed?.suite).toBe('sig2');
      expect(hexOf(parsed?.accountId)).toBe(vector.account_id);
      expect(parsed?.keyVersion).toBe(vector.key_version);
      expect(hexOf(parsed?.kx1)).toBe(vector.kx1_public_key);
      expect(parsed?.sig).toHaveLength(2624);
      expect(hexOf(parsed?.sig)).toBe(vector.sig2_public_key);
    }
  });

  it('the fingerprint matches the worker’s text', async () => {
    for (const vector of V2) {
      const checked = await checkedFingerprint(bytesOf(vector.bundle), async () => vector.fingerprint_text);
      expect(checked?.text).toBe(vector.fingerprint_text);
      expect(checked?.consistent).toBe(true);
    }
  });

  it('refuses a v2 label with a v1 length', () => {
    expect(parseBundle(relabelled(makeBundle(), 'kemlock/v2/bundle'))).toBeNull();
  });

  it('refuses a v1 label with a v2 length', () => {
    for (const vector of V2) {
      expect(parseBundle(relabelled(bytesOf(vector.bundle), 'kemlock/v1/bundle'))).toBeNull();
    }
  });

  it('are refused when the label or the length is wrong', () => {
    expect(parseBundle(new Uint8Array(10))).toBeNull();
    const bad = makeBundle();
    bad[0] = 0;
    expect(parseBundle(bad)).toBeNull();
  });

  it('have the SHA-512 fingerprint docs/crypto.md defines', async () => {
    const bundle = makeBundle();
    const expected = createHash('sha512')
      .update(Buffer.concat([Buffer.from('kemlock/v1/fingerprint'), Buffer.from(bundle)]))
      .digest();
    expect(Buffer.from(await fingerprintBytes(bundle)).equals(expected)).toBe(true);
  });

  it('show 12 groups of 5 digits, u40be mod 100000 each', () => {
    const bytes = new Uint8Array(64);
    bytes.set([0, 0, 0, 0, 1], 0);
    bytes.set([0xff, 0xff, 0xff, 0xff, 0xff], 5);
    const text = fingerprintText(bytes);
    const groups = text.split(' ');
    expect(groups).toHaveLength(12);
    expect(groups[0]).toBe('00001');
    expect(groups[1]).toBe(String(1099511627775 % 100000).padStart(5, '0'));
    for (const group of groups) expect(group).toMatch(/^\d{5}$/);
  });

  it('turn a UUID into its 16 bytes', () => {
    expect(Array.from(uuidBytes('00112233-4455-6677-8899-aabbccddeeff'))).toEqual([
      0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ]);
    expect(() => uuidBytes('nope')).toThrow();
  });

  it('are fingerprinted from the worker and the bytes, and a disagreement is flagged', async () => {
    const bundle = makeBundle();
    const own = fingerprintText(await fingerprintBytes(bundle));
    const agree = await checkedFingerprint(bundle, async () => own);
    expect(agree?.consistent).toBe(true);
    expect(agree?.bytes).toHaveLength(64);
    const differ = await checkedFingerprint(bundle, async () => '00000 '.repeat(12).trim());
    expect(differ?.consistent).toBe(false);
    expect(await checkedFingerprint(new Uint8Array(3), async () => '')).toBeNull();
  });
});
