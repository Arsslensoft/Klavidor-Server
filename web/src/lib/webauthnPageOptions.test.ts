// @vitest-environment node
// Which creation options the server's connector page takes
// (crates/kemlock-api-kem/assets/webauthn.js): the page's own script, run over a fake window, with
// options signed as the server signs them.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';

const SCRIPT = readFileSync(
  fileURLToPath(new URL('../../../crates/kemlock-api-kem/assets/webauthn.js', import.meta.url)),
  'utf8',
);

const HOST = 'vault.example.com';
const EXTENSION = 'abcdefgh';
const SIGNER = { name: 'ECDSA', namedCurve: 'P-256' };

const toB64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const utf8 = (text: string) => new Uint8Array(new TextEncoder().encode(text));

const OPTIONS = {
  rp: { name: 'Klavidor', id: HOST },
  user: { id: 'dXNlcg', name: 'ada@example.com' },
  challenge: 'Y2hhbGxlbmdl',
};

const now = () => Math.floor(Date.now() / 1000);

/** A server's signing key, with the public half as its page carries it. */
async function serverKey() {
  const pair = await crypto.subtle.generateKey(SIGNER, false, ['sign', 'verify']);
  return { pair, page: toB64(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))) };
}

async function signed(key: CryptoKey, options: object, expiresAt = now() + 300) {
  const bytes = utf8(JSON.stringify({ ...options, expiresAt }));
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    new Uint8Array([...utf8('kemlock/v1/webauthn-create-options\n'), ...bytes]),
  );
  return { options: toB64(bytes), sig: toB64(new Uint8Array(signature)) };
}

/** Opens the page for an extension's address and says what it made and what it answered. */
async function visit(pageKey: string, request: { options: string; sig?: string }, hostname = HOST) {
  const hash = new URLSearchParams({
    mode: 'create',
    prf: '0',
    state: 's1',
    redirect: `https://${EXTENSION}.chromiumapp.org/`,
    options: request.options,
    ...(request.sig === undefined ? {} : { sig: request.sig }),
  });
  let sent: (address: string) => void = () => undefined;
  const address = new Promise<string>((resolve) => {
    sent = resolve;
  });
  const elements = { status: { textContent: '' }, retry: { hidden: false } };
  const window = {
    location: { hash: `#${hash}`, hostname, pathname: '/kem/v1/webauthn', replace: sent },
    history: { replaceState: () => undefined },
    opener: null,
  };
  const metas: Record<string, string> = { 'kemlock-extension-ids': EXTENSION, 'kemlock-options-key': pageKey };
  const document = {
    getElementById: (id: 'status' | 'retry') => elements[id],
    querySelector: (selector: string) => {
      const content = metas[/name="([^"]+)"/.exec(selector)?.[1] ?? ''];
      return content === undefined ? null : { getAttribute: () => content };
    },
  };
  const create = vi.fn(async (_options: { publicKey: Record<string, unknown> }) => ({
    toJSON: () => ({ id: 'cred', rawId: 'cred', type: 'public-key', response: {}, clientExtensionResults: {} }),
  }));
  new Function('window', 'document', 'navigator', SCRIPT)(window, document, { credentials: { create } });

  const url = await address;
  const fragment = new URLSearchParams(url.slice(url.indexOf('#') + 1));
  const body = JSON.parse(Buffer.from(fragment.get('result') ?? '', 'base64url').toString()) as object;
  return { body, create };
}

const refused = { state: 's1', error: 'invalid' };

describe('the creation options the connector page takes', () => {
  it('makes a credential from options its server signed', async () => {
    const server = await serverKey();
    const { body, create } = await visit(server.page, await signed(server.pair.privateKey, OPTIONS));
    expect(body).toMatchObject({ state: 's1', credential: { id: 'cred' } });
    expect(create).toHaveBeenCalledOnce();
    const made = create.mock.calls[0]?.[0].publicKey;
    expect(made).toMatchObject({ rp: { id: HOST } });
    // When the options run out is the page's to read, not the authenticator's.
    expect(made).not.toHaveProperty('expiresAt');
  });

  it('allows for a device clock that runs a few minutes fast', async () => {
    const server = await serverKey();
    const request = await signed(server.pair.privateKey, OPTIONS, now() - 300);
    const { create } = await visit(server.page, request);
    expect(create).toHaveBeenCalledOnce();
  });

  it('makes nothing from options signed by another key', async () => {
    const [server, other] = [await serverKey(), await serverKey()];
    const { body, create } = await visit(server.page, await signed(other.pair.privateKey, OPTIONS));
    expect(body).toEqual(refused);
    expect(create).not.toHaveBeenCalled();
  });

  it('makes nothing from options changed after they were signed, or with no signature', async () => {
    const server = await serverKey();
    const genuine = await signed(server.pair.privateKey, OPTIONS);
    const changed = await signed(server.pair.privateKey, { ...OPTIONS, challenge: 'b3RoZXI' });
    for (const request of [{ options: changed.options, sig: genuine.sig }, { options: genuine.options }]) {
      const { body, create } = await visit(server.page, request);
      expect(body).toEqual(refused);
      expect(create).not.toHaveBeenCalled();
    }
  });

  it('makes nothing from options that ran out', async () => {
    const server = await serverKey();
    const request = await signed(server.pair.privateKey, OPTIONS, now() - 601);
    const { body, create } = await visit(server.page, request);
    expect(body).toEqual(refused);
    expect(create).not.toHaveBeenCalled();
  });

  it('makes nothing for another origin, however well signed', async () => {
    const server = await serverKey();
    const elsewhere = { ...OPTIONS, rp: { name: 'Klavidor', id: 'other.example.com' } };
    const visits = [
      // Options that name another host than the page's.
      await visit(server.page, await signed(server.pair.privateKey, elsewhere)),
      // The page's own options, opened on another host.
      await visit(server.page, await signed(server.pair.privateKey, OPTIONS), 'other.example.com'),
    ];
    for (const { body, create } of visits) {
      expect(body).toEqual(refused);
      expect(create).not.toHaveBeenCalled();
    }
  });
});
