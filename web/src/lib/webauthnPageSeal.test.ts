// @vitest-environment node
// The second seal of the connector page's answer to the app (`v=2` with `rs`, the app's one-time
// secret): the page's own script, run over a fake window. The known answer, `webauthnSeal2.vector.json`,
// is the one kemlock-core opens too (`node scripts/webauthn-seal-vector.mjs` writes it).
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';

const SCRIPT = readFileSync(
  fileURLToPath(new URL('../../../crates/kemlock-api-kem/assets/webauthn.js', import.meta.url)),
  'utf8',
);

interface Vector {
  app_private: string;
  app_public: string;
  secret: string;
  page_private: string;
  epk: string;
  state: string;
  nonce: string;
  body: string;
  result: string;
}

const VECTOR = (
  JSON.parse(readFileSync(fileURLToPath(new URL('./webauthnSeal2.vector.json', import.meta.url)), 'utf8')) as {
    cases: [Vector];
  }
).cases[0];

const HOST = 'vault.example.com';
const EXTENSION = 'abcdefgh';
const CURVE = { name: 'ECDH', namedCurve: 'P-256' };
const SIGNER = { name: 'ECDSA', namedCurve: 'P-256' };
const APP = 'kemlock://sso';

const toB64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const fromB64 = (text: string) => new Uint8Array(Buffer.from(text, 'base64url'));
const fromHex = (text: string) => new Uint8Array(Buffer.from(text, 'hex'));
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
const utf8 = (text: string) => new Uint8Array(new TextEncoder().encode(text));

const RK = toB64(fromHex(VECTOR.app_public));
const RS = toB64(fromHex(VECTOR.secret));

/** What `credentials.create` answers so that the page writes exactly the vector's body. */
const made = () => {
  const body = JSON.parse(VECTOR.body) as { credential: object; prf: string };
  return {
    toJSON: () => structuredClone(body.credential),
    getClientExtensionResults: () => ({ prf: { results: { first: fromB64(body.prf).buffer } } }),
  };
};

/** Creation options signed as the server signs them, and the public key its page carries. */
async function signed() {
  const server = await crypto.subtle.generateKey(SIGNER, false, ['sign', 'verify']);
  const bytes = utf8(
    JSON.stringify({
      rp: { name: 'Klavidor', id: HOST },
      user: { id: 'dXNlcg', name: 'ada@example.com' },
      challenge: 'Y2hhbGxlbmdl',
      expiresAt: Math.floor(Date.now() / 1000) + 300,
    }),
  );
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    server.privateKey,
    new Uint8Array([...utf8('kemlock/v1/webauthn-create-options\n'), ...bytes]),
  );
  return {
    key: toB64(new Uint8Array(await crypto.subtle.exportKey('raw', server.publicKey))),
    options: toB64(bytes),
    sig: toB64(new Uint8Array(signature)),
  };
}

/** WebCrypto with the vector's one-time key and nonce in the page's place of random ones. */
async function vectorCrypto() {
  const point = fromHex(VECTOR.epk);
  const jwk = { kty: 'EC', crv: 'P-256', x: toB64(point.slice(1, 33)), y: toB64(point.slice(33)) };
  const pair = {
    privateKey: await crypto.subtle.importKey('jwk', { ...jwk, d: toB64(fromHex(VECTOR.page_private)) }, CURVE, false, [
      'deriveBits',
    ]),
    publicKey: await crypto.subtle.importKey('jwk', jwk, CURVE, true, []),
  };
  const subtle = new Proxy(crypto.subtle, {
    get: (real, name) => {
      if (name === 'generateKey') return async () => pair;
      const value: unknown = Reflect.get(real, name);
      return typeof value === 'function' ? value.bind(real) : value;
    },
  });
  return {
    subtle,
    getRandomValues: (out: Uint8Array) => {
      out.set(fromHex(VECTOR.nonce));
      return out;
    },
  };
}

/** Runs the page with these fragment parameters beside a signed creation request. */
async function open(extra: Record<string, string>, redirect = APP) {
  const request = await signed();
  const params = new URLSearchParams({
    mode: 'create',
    state: VECTOR.state,
    redirect,
    options: request.options,
    sig: request.sig,
    rk: RK,
    ...extra,
  });
  const calls: string[] = [];
  let sent: (address: string) => void = () => undefined;
  const address = new Promise<string>((resolve) => {
    sent = resolve;
  });
  const replace = vi.fn((url: string) => sent(url));
  const elements = { status: { textContent: '' }, retry: { hidden: false } };
  const window = {
    location: { hash: `#${params.toString()}`, hostname: HOST, pathname: '/kem/v1/webauthn', replace },
    history: {
      replaceState: (_state: unknown, _title: string, url: string) => {
        calls.push(`replaceState ${url}`);
      },
    },
    setTimeout: () => 0,
    addEventListener: () => undefined,
    opener: null,
  };
  const metas: Record<string, string> = { 'kemlock-extension-ids': EXTENSION, 'kemlock-options-key': request.key };
  const document = {
    getElementById: (id: 'status' | 'retry') => {
      calls.push(`getElementById ${id}`);
      return elements[id];
    },
    querySelector: (selector: string) => {
      calls.push('querySelector');
      const content = metas[/name="([^"]+)"/.exec(selector)?.[1] ?? ''];
      return content === undefined ? null : { getAttribute: () => content };
    },
    createElement: () => ({ removeAttribute: () => undefined }),
    body: { appendChild: () => undefined },
  };
  const create = vi.fn(async () => made());
  const fixed = await vectorCrypto();
  new Function('window', 'document', 'navigator', 'crypto', SCRIPT)(window, document, { credentials: { create } }, fixed);
  return { address, replace, create, calls, elements };
}

/** The app's side: opens `epk` and `result` with the app's private key, with `secret` or without it. */
async function openAnswer(url: string, secret: Uint8Array | null, info: string) {
  const query = new URLSearchParams(url.slice(url.indexOf('?') + 1));
  const epk = fromB64(query.get('epk') ?? '');
  const sealed = fromB64(query.get('result') ?? '');
  const rk = fromHex(VECTOR.app_public);
  const app = await crypto.subtle.importKey(
    'jwk',
    {
      kty: 'EC',
      crv: 'P-256',
      x: toB64(rk.slice(1, 33)),
      y: toB64(rk.slice(33)),
      d: toB64(fromHex(VECTOR.app_private)),
    },
    CURVE,
    false,
    ['deriveBits'],
  );
  const peer = await crypto.subtle.importKey('raw', epk, CURVE, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, app, 256));
  const base = await crypto.subtle.importKey('raw', new Uint8Array([...shared, ...(secret ?? [])]), 'HKDF', false, [
    'deriveKey',
  ]);
  const aes = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array([...epk, ...rk]), info: utf8(info) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  const text = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: sealed.slice(0, 12), additionalData: utf8(VECTOR.state) },
    aes,
    sealed.slice(12),
  );
  return new TextDecoder().decode(text);
}

describe("the connector page's second seal", () => {
  it('seals the answer to the shared vector, byte for byte, and says which seal', async () => {
    const url = await (await open({ v: '2', rs: RS })).address;

    expect(url.startsWith(`${APP}?`)).toBe(true);
    const query = new URLSearchParams(url.slice(url.indexOf('?') + 1));
    expect(query.get('v')).toBe('2');
    expect(query.get('state')).toBe(VECTOR.state);
    expect(hex(fromB64(query.get('epk') ?? ''))).toBe(VECTOR.epk);
    expect(hex(fromB64(query.get('result') ?? ''))).toBe(VECTOR.result);
    expect(await openAnswer(url, fromHex(VECTOR.secret), 'kemlock-webauthn-result-v2')).toBe(VECTOR.body);
  });

  it('does not open without the secret, or with another', async () => {
    const url = await (await open({ v: '2', rs: RS })).address;

    const other = fromHex(VECTOR.secret);
    other[0] = (other[0] ?? 0) ^ 1;
    for (const [secret, info] of [
      [null, 'kemlock-webauthn-result-v1'],
      [null, 'kemlock-webauthn-result-v2'],
      [other, 'kemlock-webauthn-result-v2'],
    ] as const) {
      await expect(openAnswer(url, secret, info)).rejects.toThrow();
    }
  });

  it('answers an app that names no secret as before', async () => {
    const url = await (await open({})).address;

    const query = new URLSearchParams(url.slice(url.indexOf('?') + 1));
    expect(query.has('v')).toBe(false);
    expect(await openAnswer(url, null, 'kemlock-webauthn-result-v1')).toBe(VECTOR.body);
  });

  it.each<[string, Record<string, string>]>([
    ['v=2 with no secret', { v: '2' }],
    ['v=2 with an empty secret', { v: '2', rs: '' }],
    ['a secret of 31 bytes', { v: '2', rs: toB64(new Uint8Array(31)) }],
    ['a secret of 33 bytes', { v: '2', rs: toB64(new Uint8Array(33)) }],
    ['a secret that is not base64url', { v: '2', rs: `${RS.slice(0, -1)}=` }],
    ['a version it does not know', { v: '3', rs: RS }],
    ['the first version named', { v: '1' }],
    ['an empty version', { v: '' }],
    ['a secret with no version', { rs: RS }],
  ])('refuses %s, and never answers under the first seal', async (_, extra) => {
    const page = await open(extra);
    await new Promise((resolve) => setTimeout(resolve, 20));

    expect(page.create).not.toHaveBeenCalled();
    expect(page.replace).not.toHaveBeenCalled();
    expect(page.elements.status.textContent).toMatch(/^This page works only when/);
  });

  it('refuses the second seal for an address it would answer unsealed', async () => {
    const page = await open({ v: '2', rs: RS }, `https://${EXTENSION}.chromiumapp.org/`);
    await new Promise((resolve) => setTimeout(resolve, 20));

    expect(page.create).not.toHaveBeenCalled();
    expect(page.replace).not.toHaveBeenCalled();
  });

  it('takes the request out of the address before anything else', async () => {
    const page = await open({ v: '2', rs: RS });
    await page.address;

    expect(page.calls[0]).toBe('replaceState /kem/v1/webauthn');
  });
});
