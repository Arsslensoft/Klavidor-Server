// @vitest-environment node
// The server's connector page script (crates/kemlock-api-kem/assets/webauthn.js), run as the page
// runs it, over a fake window: what reaches the app's callback, which any Android app can claim, for
// a new credential and for an assertion. The answer is opened with the app's half of the key.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';

const SCRIPT = readFileSync(
  fileURLToPath(new URL('../../../crates/kemlock-api-kem/assets/webauthn.js', import.meta.url)),
  'utf8',
);

const toB64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const fromB64 = (text: string) => new Uint8Array(Buffer.from(text, 'base64url'));
const utf8 = (text: string) => new Uint8Array(new TextEncoder().encode(text));

const CURVE = { name: 'ECDH', namedCurve: 'P-256' };
const OPTIONS = {
  rp: { name: 'Klavidor', id: 'vault.example.com' },
  user: { id: 'dXNlcg', name: 'ada@example.com' },
  challenge: 'Y2hhbGxlbmdl',
};

/** What `credentials.create` answers, as far as the page reads it with `prf=0`. */
const credential = (response: Record<string, string>) => ({
  toJSON: () => ({ id: 'cred', rawId: 'cred', type: 'public-key', response, clientExtensionResults: {} }),
});

const SIGNER = { name: 'ECDSA', namedCurve: 'P-256' };

/** The options signed as the server signs them, and the public key its page carries. */
async function signed(options: object) {
  const server = await crypto.subtle.generateKey(SIGNER, false, ['sign', 'verify']);
  const bytes = utf8(JSON.stringify({ expiresAt: Math.floor(Date.now() / 1000) + 300, ...options }));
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

/** Runs the page for the app's callback and opens what it sent there. */
async function visit(
  mode: 'create' | 'get',
  answered: ReturnType<typeof credential>,
  request?: { key: string; options: string; sig: string },
) {
  const server = request ?? (await signed(OPTIONS));
  const app = await crypto.subtle.generateKey(CURVE, false, ['deriveBits']);
  const rk = new Uint8Array(await crypto.subtle.exportKey('raw', app.publicKey));
  const hash = `#mode=${mode}&prf=0&state=s1&redirect=${encodeURIComponent('kemlock://sso')}&rk=${toB64(rk)}&options=${server.options}&sig=${server.sig}`;

  let sent: (address: string) => void = () => undefined;
  const address = new Promise<string>((resolve) => {
    sent = resolve;
  });
  const elements = { status: { textContent: '' }, retry: { hidden: false } };
  const window = {
    location: { hash, hostname: 'vault.example.com', pathname: '/kem/v1/webauthn', replace: sent },
    history: { replaceState: () => undefined },
    setTimeout: () => 0,
    addEventListener: () => undefined,
    opener: null,
  };
  const document = {
    getElementById: (id: 'status' | 'retry') => elements[id],
    querySelector: (selector: string) =>
      selector.includes('kemlock-options-key') ? { getAttribute: () => server.key } : null,
    createElement: () => ({ removeAttribute: () => undefined }),
    body: { appendChild: () => undefined },
  };
  const credentials = { create: vi.fn(async () => answered), get: vi.fn(async () => answered) };
  new Function('window', 'document', 'navigator', SCRIPT)(window, document, { credentials });

  const url = await address;
  expect(url.startsWith('kemlock://sso?')).toBe(true);
  const query = new URLSearchParams(url.slice(url.indexOf('?') + 1));
  const epk = fromB64(query.get('epk') ?? '');
  const sealed = fromB64(query.get('result') ?? '');
  const peer = await crypto.subtle.importKey('raw', epk, CURVE, false, []);
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, app.privateKey, 256);
  const base = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  const salt = new Uint8Array([...epk, ...rk]);
  const aes = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: utf8('kemlock-webauthn-result-v1') },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  const text = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: sealed.slice(0, 12), additionalData: utf8('s1') },
    aes,
    sealed.slice(12),
  );
  return {
    body: JSON.parse(new TextDecoder().decode(text)) as Record<string, unknown>,
    said: elements.status.textContent,
    credentials,
  };
}

describe("the connector page's answer to the app", () => {
  // As `toJSON()` writes a new credential: authenticatorData beside the attestation object.
  const created = { attestationObject: 'YXR0', authenticatorData: 'ZGF0YQ', clientDataJSON: 'e30' };
  const assertion = { authenticatorData: 'ZGF0YQ', clientDataJSON: 'e30', signature: 'c2ln' };

  it('carries a new credential', async () => {
    const { body, said } = await visit('create', credential(created));
    expect(body).toMatchObject({ state: 's1', credential: { response: created } });
    expect(body).not.toHaveProperty('error');
    expect(said).toMatch(/^Done\./);
  });

  it('never carries an assertion, even one that answered a create', async () => {
    const { body, said } = await visit('create', credential(assertion));
    expect(body).toEqual({ state: 's1', error: 'invalid' });
    expect(said).toMatch(/^That did not work\./);
  });

  it('makes nothing from options the server did not sign', async () => {
    const genuine = await signed(OPTIONS);
    const other = await signed({ ...OPTIONS, user: { id: 'bWU', name: 'eve@example.com' } });
    const { body, credentials } = await visit('create', credential(created), { ...genuine, options: other.options });
    expect(body).toEqual({ state: 's1', error: 'invalid' });
    expect(credentials.create).not.toHaveBeenCalled();
  });

  it.each([
    // Past the five minutes and the ten allowed for clocks that differ.
    ['that have expired', { ...OPTIONS, expiresAt: Math.floor(Date.now() / 1000) - 700 }],
    ['for another host', { ...OPTIONS, rp: { ...OPTIONS.rp, id: 'other.example.com' } }],
  ])('makes nothing from signed options %s', async (_, options) => {
    const { body, credentials } = await visit('create', credential(created), await signed(options));
    expect(body).toEqual({ state: 's1', error: 'invalid' });
    expect(credentials.create).not.toHaveBeenCalled();
  });

  it('refuses to ask for an assertion at all', async () => {
    const { body, credentials } = await visit('get', credential(assertion));
    expect(body).toEqual({ state: 's1', error: 'invalid' });
    expect(credentials.get).not.toHaveBeenCalled();
  });
});
