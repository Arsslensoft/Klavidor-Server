// @vitest-environment node
// DPoP proofs, signed by real WebCrypto and checked the way crates/kemlock-api-kem/src/dpop.rs
// checks them: typ, alg, the jwk, htm, htu without a query, iat, jti, nonce, ath and the ES256
// signature itself.

import { describe, expect, it } from 'vitest';

import { b64urlEncode, utf8 } from './b64';
import { type SecondKeyWasm, createDpop, normaliseHtu } from './dpop';
import { type DeviceKeys, type KeyStore, sameBytes, wellFormedSecond } from './keystore';
import type { DeviceAsk, DeviceSigned } from './types';

function memoryStore() {
  let pair: DeviceKeys | undefined;
  const calls = { load: 0, save: 0, clear: 0 };
  const store: KeyStore = {
    async load() {
      calls.load++;
      return pair;
    },
    async add(p) {
      if (pair) return false;
      calls.save++;
      pair = p;
      return true;
    },
    async addSecond(second) {
      if (pair && !pair.second) pair = { ...pair, second };
    },
    async retire(publicKey) {
      const second = pair?.second;
      if (!wellFormedSecond(second) || (publicKey && sameBytes(second.publicKey, publicKey))) pair = undefined;
    },
    async clear() {
      calls.clear++;
      pair = undefined;
    },
  };
  return {
    store,
    calls,
    get record() {
      return pair;
    },
    set record(next: DeviceKeys | undefined) {
      pair = next;
    },
  };
}

/** Not ML-DSA: a public key that begins with its seed, and a signature that says what it got. */
function fakeWasm() {
  const signed: Array<{ seed: number[]; purpose: number; proof: string; subject: number[] }> = [];
  const wasm: SecondKeyWasm = {
    deviceKeyPublic(seed) {
      const publicKey = new Uint8Array(2592);
      publicKey.set(seed);
      return publicKey;
    },
    deviceKeyHash: (publicKey) => publicKey.slice(0, 32),
    deviceProofSign(seed, purpose, proof, subject) {
      signed.push({ seed: [...seed], purpose, proof, subject: [...subject] });
      return new Uint8Array([purpose]);
    },
  };
  return { wasm: async () => wasm, signed };
}

const URL_A = 'https://v.test/a';
const subject = utf8('subject');
const ask = (more: Partial<DeviceAsk> = {}): DeviceAsk => ({ purpose: 2, subject, ...more });

function hashOf(device: DeviceSigned): string {
  if (device.status !== 'signed') throw new Error(`not signed: ${device.status}`);
  return device.hash;
}

function decode(part: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8')) as Record<string, unknown>;
}

async function verify(proof: string): Promise<{ header: Record<string, unknown>; claims: Record<string, unknown>; ok: boolean }> {
  const [h, p, s] = proof.split('.') as [string, string, string];
  const header = decode(h);
  const claims = decode(p);
  const key = await crypto.subtle.importKey(
    'jwk',
    header.jwk as JsonWebKey,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  const signature = new Uint8Array(Buffer.from(s, 'base64url'));
  expect(signature.length).toBe(64);
  const ok = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    signature,
    utf8(`${h}.${p}`),
  );
  return { header, claims, ok };
}

describe('DPoP proofs', () => {
  it('are ES256 JWSs with typ dpop+jwt and the public key as jwk', async () => {
    const { store } = memoryStore();
    const dpop = createDpop({ store, now: () => 1_800_000_000_500 });
    const proof = await dpop.proof('post', 'https://vault.example.org/kem/v1/auth/token');
    expect(proof.split('.')).toHaveLength(3);
    const { header, claims, ok } = await verify(proof);
    expect(ok).toBe(true);
    expect(header.typ).toBe('dpop+jwt');
    expect(header.alg).toBe('ES256');
    expect(Object.keys(header.jwk as object).sort()).toEqual(['crv', 'kty', 'x', 'y']);
    expect(header.jwk).toMatchObject({ kty: 'EC', crv: 'P-256' });
    expect(claims.htm).toBe('POST');
    expect(claims.htu).toBe('https://vault.example.org/kem/v1/auth/token');
    expect(claims.iat).toBe(1_800_000_000);
    expect(typeof claims.jti).toBe('string');
    expect(claims).not.toHaveProperty('nonce');
    expect(claims).not.toHaveProperty('ath');
  });

  it('have the thumbprint of the proof key, as RFC 7638 computes it', async () => {
    const { store } = memoryStore();
    const dpop = createDpop({ store });
    const thumbprint = await dpop.thumbprint();
    const { header } = await verify(await dpop.proof('GET', 'https://v.test/a'));
    const { x, y } = header.jwk as JsonWebKey;
    const hash = await crypto.subtle.digest('SHA-256', utf8(`{"crv":"P-256","kty":"EC","x":"${x}","y":"${y}"}`));
    expect(thumbprint).toBe(b64urlEncode(new Uint8Array(hash)));
    expect(thumbprint).toHaveLength(43);
  });

  it('carry the nonce and the hash of the access token when given', async () => {
    const { store } = memoryStore();
    const dpop = createDpop({ store });
    const proof = await dpop.proof('GET', 'https://v.test/kem/v1/items', 'server-nonce', 'access.token');
    const { claims, ok } = await verify(proof);
    expect(ok).toBe(true);
    expect(claims.nonce).toBe('server-nonce');
    const hash = await crypto.subtle.digest('SHA-256', utf8('access.token'));
    expect(claims.ath).toBe(b64urlEncode(new Uint8Array(hash)));
  });

  it('drop the query and the fragment from htu', async () => {
    const { store } = memoryStore();
    const dpop = createDpop({ store });
    const proof = await dpop.proof('GET', 'https://V.test:443/kem/v1/items?cursor=1#top');
    expect((await verify(proof)).claims.htu).toBe('https://v.test/kem/v1/items');
    expect(normaliseHtu('http://localhost:8080/a/b?c')).toBe('http://localhost:8080/a/b');
  });

  it('refuse an htu that is not an http(s) URL', async () => {
    const { store } = memoryStore();
    const dpop = createDpop({ store });
    for (const bad of ['/kem/v1/items', 'ftp://x.test/a', 'not a url', '']) {
      await expect(dpop.proof('GET', bad)).rejects.toMatchObject({ code: 'invalid' });
    }
  });

  it('each have a fresh jti', async () => {
    const { store } = memoryStore();
    const dpop = createDpop({ store });
    const ids = new Set<unknown>();
    for (let i = 0; i < 20; i++) ids.add((await verify(await dpop.proof('GET', 'https://v.test/a'))).claims.jti);
    expect(ids.size).toBe(20);
  });

  it('use one key, made once, kept in the store and not extractable', async () => {
    const { store, calls } = memoryStore();
    const dpop = createDpop({ store });
    const first = await verify(await dpop.proof('GET', 'https://v.test/a'));
    const second = await verify(await dpop.proof('GET', 'https://v.test/b'));
    expect(second.header.jwk).toEqual(first.header.jwk);
    expect(calls.save).toBe(1);

    const stored = await store.load();
    expect(stored?.privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey('jwk', stored!.privateKey)).rejects.toThrow();
    expect(stored?.privateKey.usages).toEqual(['sign']);
  });

  it('make one key for concurrent first calls', async () => {
    const { store, calls } = memoryStore();
    const dpop = createDpop({ store });
    const proofs = await Promise.all([1, 2, 3, 4].map(() => dpop.proof('GET', 'https://v.test/a')));
    expect(calls.save).toBe(1);
    const jwks = await Promise.all(proofs.map(async (p) => (await verify(p)).header.jwk));
    expect(new Set(jwks.map((j) => JSON.stringify(j))).size).toBe(1);
  });

  it('end with one key when two tabs make their first at once', async () => {
    const { store, calls } = memoryStore();
    const [a, b] = await Promise.all(
      [createDpop({ store }), createDpop({ store })].map((tab) => tab.proof('GET', 'https://v.test/a')),
    );
    expect((await verify(a ?? '')).header.jwk).toEqual((await verify(b ?? '')).header.jwk);
    expect(calls.save).toBe(1);
  });

  it('are signed by the stored key after a restart', async () => {
    const { store, calls } = memoryStore();
    const before = await verify(await createDpop({ store }).proof('GET', 'https://v.test/a'));
    const after = await verify(await createDpop({ store }).proof('GET', 'https://v.test/a'));
    expect(after.header.jwk).toEqual(before.header.jwk);
    expect(calls.save).toBe(1);
  });

  it('start over with a new key after reset', async () => {
    const { store, calls } = memoryStore();
    const dpop = createDpop({ store });
    const before = await verify(await dpop.proof('GET', 'https://v.test/a'));
    await dpop.reset();
    expect(calls.clear).toBe(1);
    const after = await verify(await dpop.proof('GET', 'https://v.test/a'));
    expect(after.header.jwk).not.toEqual(before.header.jwk);
  });

  it('a signature does not verify under another message', async () => {
    const { store } = memoryStore();
    const proof = await createDpop({ store }).proof('GET', 'https://v.test/a');
    const [h, p, s] = proof.split('.') as [string, string, string];
    const tampered = `${h}.${Buffer.from(JSON.stringify({ ...decode(p), htm: 'DELETE' })).toString('base64url')}.${s}`;
    expect((await verify(tampered)).ok).toBe(false);
  });
});

describe('the second device key', () => {
  const sign = (dpop: ReturnType<typeof createDpop>, more: Partial<DeviceAsk> = {}) =>
    dpop.signed('POST', URL_A, undefined, undefined, ask(more));

  it('is made with a new pair, sealed, and signs over the very proof sent', async () => {
    const memory = memoryStore();
    const { wasm, signed } = fakeWasm();
    const dpop = createDpop({ store: memory.store, wasm });
    const { proof, device } = await sign(dpop);
    expect((await verify(proof)).ok).toBe(true);
    expect(signed).toEqual([{ seed: signed[0]!.seed, purpose: 2, proof, subject: [...subject] }]);
    const second = memory.record!.second!;
    expect(device).toEqual({
      status: 'signed',
      publicKey: b64urlEncode(second.publicKey),
      signature: b64urlEncode(new Uint8Array([2])),
      hash: b64urlEncode(second.publicKey.slice(0, 32)),
    });
    expect(second.wrapKey.extractable).toBe(false);
    expect(second.wrapKey.algorithm.name).toBe('AES-GCM');
    // What is stored is sealed: the seed is not in it.
    expect(second.sealed).toHaveLength(48);
    expect([...second.sealed.slice(0, 32)]).not.toEqual(signed[0]!.seed);
  });

  it('is added to a pair that has none, once for two tabs', async () => {
    const memory = memoryStore();
    const before = await verify(await createDpop({ store: memory.store }).proof('GET', URL_A));
    expect(memory.record!.second).toBeUndefined();
    const { wasm } = fakeWasm();
    const [a, b] = await Promise.all(
      [createDpop({ store: memory.store, wasm }), createDpop({ store: memory.store, wasm })].map((tab) => sign(tab)),
    );
    expect(hashOf(a!.device)).toBe(hashOf(b!.device));
    expect((await verify(a!.proof)).header.jwk).toEqual(before.header.jwk);
  });

  it('is not made for an approval, nor in place of one the server knows', async () => {
    const memory = memoryStore();
    await createDpop({ store: memory.store }).proof('GET', URL_A);
    const dpop = createDpop({ store: memory.store, wasm: fakeWasm().wasm });
    expect((await sign(dpop, { purpose: 4 })).device).toEqual({ status: 'none' });
    expect((await sign(dpop, { enrolled: 'known' })).device).toEqual({ status: 'lost' });
    expect((await sign(dpop, { required: true })).device).toEqual({ status: 'lost' });
    expect(memory.record!.second).toBeUndefined();
  });

  it('that the server knows by another hash, or that does not open, is lost', async () => {
    const memory = memoryStore();
    const { wasm } = fakeWasm();
    const known = hashOf((await sign(createDpop({ store: memory.store, wasm }))).device);
    expect((await sign(createDpop({ store: memory.store, wasm }), { enrolled: 'other' })).device).toEqual({
      status: 'lost',
    });

    const second = memory.record!.second!;
    memory.record = { ...memory.record!, second: { ...second, sealed: new Uint8Array(48) } };
    expect((await sign(createDpop({ store: memory.store, wasm }), { enrolled: known })).device).toEqual({
      status: 'lost',
    });
    expect((await sign(createDpop({ store: memory.store, wasm }))).device).toEqual({ status: 'none' });
  });

  it('is taken up from the store when another tab added it', async () => {
    const memory = memoryStore();
    const { wasm } = fakeWasm();
    const tab = createDpop({ store: memory.store, wasm });
    await createDpop({ store: memory.store }).proof('GET', URL_A);
    await tab.proof('GET', URL_A);
    const added = hashOf((await sign(createDpop({ store: memory.store, wasm }))).device);
    expect(hashOf((await sign(tab, { enrolled: added })).device)).toBe(added);
  });

  it('signs a sign-in with the key that is there, whatever a session saved', async () => {
    const memory = memoryStore();
    const dpop = createDpop({ store: memory.store, wasm: fakeWasm().wasm });
    expect((await sign(dpop, { purpose: 1, enrolled: 'other' })).device.status).toBe('signed');
  });

  it('is busy, not lost, while storage or WebAssembly fail', async () => {
    const memory = memoryStore();
    const { wasm } = fakeWasm();
    const known = hashOf((await sign(createDpop({ store: memory.store, wasm }))).device);
    const record = memory.record;

    const broken = createDpop({
      store: memory.store,
      wasm: async () => {
        throw new Error('no WebAssembly');
      },
    });
    expect((await sign(broken, { enrolled: known })).device).toEqual({ status: 'busy' });
    // A renewal that saved no hash waits too: there is a key, and signing with it failed.
    expect((await sign(broken)).device).toEqual({ status: 'busy' });
    expect((await sign(broken, { purpose: 1 })).device).toEqual({ status: 'none' });
    expect((await sign(broken, { purpose: 4 })).device).toEqual({ status: 'none' });

    const dpop = createDpop({ store: memory.store, wasm });
    await dpop.proof('GET', URL_A);
    const load = memory.store.load;
    memory.store.load = async () => {
      throw new Error('no IndexedDB');
    };
    expect((await sign(dpop, { enrolled: 'other' })).device).toEqual({ status: 'busy' });
    await dpop.retire('other');
    memory.store.load = load;
    expect(memory.record).toBe(record);
    expect(hashOf((await sign(dpop, { enrolled: known })).device)).toBe(known);
  });

  it('that could never be made holds back no renewal', async () => {
    const memory = memoryStore();
    const dpop = createDpop({
      store: memory.store,
      wasm: async () => {
        throw new Error('no WebAssembly');
      },
    });
    expect((await sign(dpop)).device).toEqual({ status: 'none' });
    expect(memory.record!.second).toBeUndefined();
  });

  it('goes with its pair after a mismatch, but never another pair', async () => {
    const memory = memoryStore();
    const { wasm } = fakeWasm();
    const dpop = createDpop({ store: memory.store, wasm });
    const used = hashOf((await sign(dpop)).device);
    const jwk = (await verify(await dpop.proof('GET', URL_A))).header.jwk;

    await dpop.retire('the key of an older pair');
    expect(memory.record).toBeDefined();
    await dpop.retire(used);
    expect(memory.record).toBeUndefined();

    const next = await sign(dpop);
    expect(hashOf(next.device)).not.toBe(used);
    expect((await verify(next.proof)).header.jwk).not.toEqual(jwk);
  });

  it('is read anew at a sign-in, which drops only a pair whose key cannot be read', async () => {
    const memory = memoryStore();
    const { wasm } = fakeWasm();
    const dpop = createDpop({ store: memory.store, wasm });
    const first = await dpop.thumbprint();
    await dpop.forSignIn();
    expect(await dpop.thumbprint()).toBe(first);

    // Another tab replaced the pair: this one must not bind its tokens to what it held.
    memory.record = undefined;
    const second = await createDpop({ store: memory.store, wasm }).thumbprint();
    expect(await dpop.thumbprint()).toBe(first);
    await dpop.forSignIn();
    expect(await dpop.thumbprint()).toBe(second);

    const stored = memory.record!.second!;
    memory.record = { ...memory.record!, second: { ...stored, sealed: new Uint8Array(48) } };
    await dpop.forSignIn();
    expect(memory.record).toBeUndefined();
    expect(await dpop.thumbprint()).not.toBe(second);
  });

  it('is dropped at a sign-in when its seed is not the one of the stored public key', async () => {
    const memory = memoryStore();
    const dpop = createDpop({ store: memory.store, wasm: fakeWasm().wasm });
    await dpop.thumbprint();
    await dpop.forSignIn();
    const stored = memory.record!.second!;
    const publicKey = stored.publicKey.slice();
    publicKey[100] = 1;
    memory.record = { ...memory.record!, second: { ...stored, publicKey } };
    await dpop.forSignIn();
    expect(memory.record).toBeUndefined();
  });
});
