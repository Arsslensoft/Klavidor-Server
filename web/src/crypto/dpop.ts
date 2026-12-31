// DPoP proofs (RFC 9449) for the kem API. The signing key is a non-extractable WebCrypto P-256 key
// kept in IndexedDB, so a stolen access token is useless without this browser profile, and a
// script that reads the page cannot read the key. The server (crates/kemlock-api-kem/src/dpop.rs)
// wants typ dpop+jwt, alg ES256 with the public key as jwk, htm, htu without a query, iat, a jti,
// the server's nonce, and on authenticated calls ath, the hash of the access token.
//
// Beside it in the same record is the second device key (docs/crypto.md, "Device proofs"): an
// ML-DSA-87 key whose seed is sealed under a non-extractable AES key made for it alone, and which
// signs in WebAssembly. Only a lost second key or a mismatch replaces the pair.

import { b64urlEncode, b64urlOfText, utf8 } from './b64';
import { type DeviceKeys, type KeyStore, type SecondKey, sameBytes, wellFormedSecond } from './keystore';
import { CryptoError, type DeviceAsk, type DeviceSigned } from './types';

/** The second key's work, done in WebAssembly (crates/kemlock-wasm/src/device_key.rs). */
export interface SecondKeyWasm {
  deviceKeyPublic(seed: Uint8Array): Uint8Array;
  deviceKeyHash(publicKey: Uint8Array): Uint8Array;
  deviceProofSign(seed: Uint8Array, purpose: number, dpopProof: string, subject: Uint8Array): Uint8Array;
}

export interface DpopDeps {
  store: KeyStore;
  subtle?: SubtleCrypto;
  /** Milliseconds since the epoch. */
  now?: () => number;
  randomId?: () => string;
  /** Without it there is no second key. */
  wasm?: () => Promise<SecondKeyWasm>;
}

export interface Dpop {
  proof(htm: string, htu: string, nonce?: string, accessToken?: string): Promise<string>;
  /** The RFC 7638 SHA-256 thumbprint of the key proofs are signed with, base64url (`jkt`). */
  thumbprint(): Promise<string>;
  /** A proof and, over that very proof, the second key's signature for what `ask` names. */
  signed(
    htm: string,
    htu: string,
    nonce: string | undefined,
    accessToken: string | undefined,
    ask: DeviceAsk,
  ): Promise<{ proof: string; device: DeviceSigned }>;
  /**
   * Before a sign-in: reads the record anew, and drops a pair whose second key can't be read or
   * whose seed is not that of the stored public key.
   */
  forSignIn(): Promise<void>;
  /**
   * After a mismatch or a loss: deletes the pair if its second key is still the one of `hash`, or
   * can't be read. Another tab's newer pair stays.
   */
  retire(hash?: string): Promise<void>;
  /** Forgets the key: the next proof makes a new one. */
  reset(): Promise<void>;
}

interface PublicJwk {
  kty: string;
  crv: string;
  x: string;
  y: string;
}

interface Held {
  pair: CryptoKeyPair;
  jwk: PublicJwk;
  second?: SecondKey;
}

/** scheme://host[:port]/path: no query, no fragment, default port dropped. */
export function normaliseHtu(htu: string): string {
  let url: URL;
  try {
    url = new URL(htu);
  } catch {
    throw new CryptoError('invalid');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new CryptoError('invalid');
  return `${url.origin}${url.pathname}`;
}

export function createDpop(deps: DpopDeps): Dpop {
  const subtle = deps.subtle ?? globalThis.crypto.subtle;
  const now = deps.now ?? (() => Date.now());
  const randomId = deps.randomId ?? (() => globalThis.crypto.randomUUID());
  const { store } = deps;
  const random = (length: number) => globalThis.crypto.getRandomValues(new Uint8Array(length));

  let loaded: Promise<Held> | undefined;

  async function publicJwk(key: CryptoKey): Promise<PublicJwk> {
    const { kty, crv, x, y } = await subtle.exportKey('jwk', key);
    if (kty !== 'EC' || crv !== 'P-256' || !x || !y) throw new CryptoError('unavailable');
    return { kty, crv, x, y };
  }

  /** A new second key, sealed before anything is stored. */
  async function makeSecond(): Promise<SecondKey | undefined> {
    if (!deps.wasm) return undefined;
    const wasm = await deps.wasm();
    const seed = random(32);
    try {
      const wrapKey = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      const iv = random(12);
      const sealed = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, wrapKey, seed));
      return { publicKey: wasm.deviceKeyPublic(seed), wrapKey, iv, sealed };
    } finally {
      seed.fill(0);
    }
  }

  /** The seed, or nothing when what is stored doesn't open: a failure that may pass is thrown. */
  async function openSeed(second: SecondKey): Promise<Uint8Array | undefined> {
    try {
      const algorithm = { name: 'AES-GCM', iv: second.iv as BufferSource };
      return new Uint8Array(await subtle.decrypt(algorithm, second.wrapKey, second.sealed as BufferSource));
    } catch (error) {
      const name = (error as { name?: unknown } | null)?.name;
      if (name === 'OperationError' || name === 'InvalidAccessError') return undefined;
      throw error;
    }
  }

  async function loadOrCreate(): Promise<Held> {
    let record = await store.load();
    if (!record) {
      const { privateKey, publicKey } = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
        'sign',
        'verify',
      ]);
      const made: DeviceKeys = { privateKey, publicKey };
      // The DPoP key does not wait for the second one: one that can't be made now is added later.
      const second = await makeSecond().catch(() => undefined);
      if (second) made.second = second;
      // Another tab may have stored its own meanwhile: tokens must be bound to the key that stays.
      record = (await store.add(made)) ? made : await store.load();
      if (!record) throw new CryptoError('unavailable');
    }
    const jwk = await publicJwk(record.publicKey);
    return { pair: record, jwk, ...(wellFormedSecond(record.second) ? { second: record.second } : {}) };
  }

  /** Takes up the second key stored beside the pair held, if that pair is still the stored one. */
  async function adopt(held: Held): Promise<DeviceKeys | undefined> {
    const record = await store.load();
    const jwk = record && (await publicJwk(record.publicKey));
    if (!jwk || jwk.x !== held.jwk.x || jwk.y !== held.jwk.y) {
      delete held.second;
      return undefined;
    }
    if (wellFormedSecond(record.second)) held.second = record.second;
    else delete held.second;
    return record;
  }

  async function signSecond(held: Held, proof: string, ask: DeviceAsk): Promise<DeviceSigned> {
    // A sign-in compares with nothing: it takes the key that is there.
    const enrolled = ask.purpose === 1 ? undefined : ask.enrolled;
    const owed = enrolled !== undefined || ask.required === true;
    const gone: DeviceSigned = { status: owed ? 'lost' : 'none' };
    if (!deps.wasm) return { status: 'none' };
    try {
      const wasm = await deps.wasm();
      const hashOf = (second: SecondKey) => b64urlEncode(wasm.deviceKeyHash(second.publicKey));
      const usable = () => held.second && (enrolled === undefined || hashOf(held.second) === enrolled);
      if (!usable()) {
        const record = await adopt(held);
        // A pair that has none yet gets one; the one then stored is used, ours or another tab's.
        if (record && record.second === undefined && !owed && ask.purpose !== 4) {
          const made = await makeSecond();
          if (made) await store.addSecond(made);
          await adopt(held);
        }
      }
      const second = held.second;
      if (!second || !usable()) return gone;
      const seed = await openSeed(second);
      if (!seed) return gone;
      try {
        const signature = wasm.deviceProofSign(seed, ask.purpose, proof, ask.subject);
        return {
          status: 'signed',
          publicKey: b64urlEncode(second.publicKey),
          signature: b64urlEncode(signature),
          hash: hashOf(second),
        };
      } finally {
        seed.fill(0);
      }
    } catch {
      // IndexedDB or WebAssembly failing now says nothing about the key. A renewal never goes
      // without a proof because signing with the key that is there failed; one with no key does.
      return { status: owed || (ask.purpose === 2 && held.second) ? 'busy' : 'none' };
    }
  }

  function key() {
    loaded ??= loadOrCreate().catch((error: unknown) => {
      loaded = undefined;
      throw error;
    });
    return loaded;
  }

  async function prove(
    { pair, jwk }: Held,
    htm: string,
    htu: string,
    nonce?: string,
    accessToken?: string,
  ): Promise<string> {
    const header = { typ: 'dpop+jwt', alg: 'ES256', jwk };
    const claims: Record<string, string | number> = {
      jti: randomId(),
      htm: htm.toUpperCase(),
      htu: normaliseHtu(htu),
      iat: Math.floor(now() / 1000),
    };
    if (nonce) claims.nonce = nonce;
    if (accessToken) {
      const hash = await subtle.digest('SHA-256', utf8(accessToken));
      claims.ath = b64urlEncode(new Uint8Array(hash));
    }
    const signingInput = `${b64urlOfText(JSON.stringify(header))}.${b64urlOfText(JSON.stringify(claims))}`;
    // WebCrypto's ECDSA output is r || s, which is what a JWS ES256 signature is.
    const signature = await subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      pair.privateKey,
      utf8(signingInput),
    );
    return `${signingInput}.${b64urlEncode(new Uint8Array(signature))}`;
  }

  return {
    async proof(htm, htu, nonce, accessToken) {
      return prove(await key(), htm, htu, nonce, accessToken);
    },

    async signed(htm, htu, nonce, accessToken, ask) {
      const held = await key();
      const proof = await prove(held, htm, htu, nonce, accessToken);
      return { proof, device: await signSecond(held, proof, ask) };
    },

    async forSignIn() {
      loaded = undefined;
      try {
        const second = (await store.load())?.second;
        if (second === undefined) return;
        if (!wellFormedSecond(second)) return await store.retire();
        const seed = await openSeed(second);
        if (seed) {
          try {
            // A seed of another key signs nothing the server can check.
            if (!deps.wasm || sameBytes((await deps.wasm()).deviceKeyPublic(seed), second.publicKey)) return;
          } finally {
            seed.fill(0);
          }
        }
        await store.retire(second.publicKey);
      } catch {
        // A failure that may pass deletes nothing.
      }
    },

    async retire(hash) {
      loaded = undefined;
      try {
        const record = await store.load();
        if (!record) return;
        const { second } = record;
        if (!wellFormedSecond(second)) return await store.retire();
        const seed = await openSeed(second);
        seed?.fill(0);
        if (seed) {
          if (hash === undefined || !deps.wasm) return;
          if (b64urlEncode((await deps.wasm()).deviceKeyHash(second.publicKey)) !== hash) return;
        }
        await store.retire(second.publicKey);
      } catch {
        // A failure that may pass deletes nothing.
      }
    },

    async thumbprint() {
      const { crv, kty, x, y } = (await key()).jwk;
      // RFC 7638: the required members only, in lexicographic order, with no white space.
      const hash = await subtle.digest('SHA-256', utf8(JSON.stringify({ crv, kty, x, y })));
      return b64urlEncode(new Uint8Array(hash));
    },

    async reset() {
      loaded = undefined;
      await store.clear();
    },
  };
}
