// @vitest-environment node
// What the second device key signs for each request, checked against test-vectors/device-proof.json,
// and what the client does with each answer about it (docs/crypto.md, "Device proofs").

import { readFileSync } from 'node:fs';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { DeviceAsk, DeviceSigned } from '@/crypto/types';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { forgetServerFeatures } from '@/lib/clientFeatures';
import { jsonResponse, problem } from '@/test/render';
import { type Tokens, createApi, tokensFromResponse } from './client';
import { deviceAsk, startsSignIn } from './deviceProof';
import { DeviceKeyBusyError, isPassing } from './errors';

interface Case {
  name: string;
  purpose: number;
  subject: string;
}

const cases = (
  JSON.parse(readFileSync(new URL('../../../test-vectors/device-proof.json', import.meta.url), 'utf8')) as {
    cases: Case[];
  }
).cases;

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
const subjectOf = (name: string) => new Uint8Array(Buffer.from(cases.find((c) => c.name === name)!.subject, 'hex'));

describe('what the second key signs', () => {
  it('is the decoded value a sign-in or a renewal presents', () => {
    const signIn = subjectOf('sign-in');
    for (const [path, member] of [
      ['/kem/v1/auth/opaque/finish', 'loginState'],
      ['/kem/v2/auth/sign-in/finish', 'loginState'],
      ['/kem/v2/auth/login/finish', 'loginStateToken'],
      ['/kem/v1/auth/passkey/verify', 'challenge'],
      ['/kem/v1/auth/sso/finish', 'code'],
      ['/kem/v1/auth/device/verify', 'challenge'],
      ['/kem/v1/auth/two-factor', 'challenge'],
      ['/kem/v1/auth/two-factor/email', 'challenge'],
      ['/kem/v1/auth/two-factor/webauthn', 'challenge'],
      ['/kem/v1/auth/two-factor/recovery', 'challenge'],
    ] as const) {
      const ask = deviceAsk('POST', path, { [member]: encodeB64(signIn) });
      expect({ path, purpose: ask?.purpose, subject: ask && hex(ask.subject) }).toEqual({
        path,
        purpose: 1,
        subject: hex(signIn),
      });
    }
    const refresh = subjectOf('refresh');
    const ask = deviceAsk('POST', '/kem/v1/auth/token', { refreshToken: encodeB64(refresh) });
    expect(ask?.purpose).toBe(2);
    expect(hex(ask!.subject)).toBe(hex(refresh));
  });

  it('is the request and the sealed key of an approval, and nothing of a denial', () => {
    const subject = subjectOf('approval');
    const id = hex(subject.slice(0, 16)).replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
    const path = `/kem/v1/devices/approvals/${id}`;
    const ask = deviceAsk('POST', path, { decision: 'approve', sealedKey: encodeB64(subject.slice(16)) });
    expect(ask?.purpose).toBe(4);
    expect(hex(ask!.subject)).toBe(hex(subject));
    expect(deviceAsk('POST', path, { decision: 'deny' })).toBeUndefined();
  });

  it('is asked by no other request', () => {
    expect(deviceAsk('POST', '/kem/v1/auth/opaque/start', { request: 'AAAA' })).toBeUndefined();
    expect(deviceAsk('PUT', '/kem/v1/account/password', { loginState: 'AAAA' })).toBeUndefined();
    expect(deviceAsk('POST', '/kem/v1/auth/two-factor/webauthn/options', { challenge: 'AAAA' })).toBeUndefined();
  });

  it('knows where a sign-in starts', () => {
    expect(startsSignIn('/kem/v2/auth/sign-in/start', true)).toBe(true);
    expect(startsSignIn('/kem/v1/auth/opaque/start', false)).toBe(true);
    expect(startsSignIn('/kem/v1/auth/opaque/start', true)).toBe(false);
    expect(startsSignIn('/kem/v2/auth/login/start', true)).toBe(false);
  });
});

const listed = () => jsonResponse({ features: ['device-proof-2'] });
const unlisted = () => jsonResponse({ features: [] });
const granted = {
  tokenType: 'DPoP',
  accessToken: 'a2',
  expiresIn: 600,
  refreshToken: 'BBBB',
  refreshExpiresIn: 6000,
  userId: 'u',
  deviceId: 'd',
  admin: false,
};
const signedAs = (hash: string): DeviceSigned => ({ status: 'signed', publicKey: 'pk', signature: 'sig', hash });
const session: Tokens = {
  access: 'a1',
  refresh: 'AAAA',
  accessExpiresAt: 2_000_000,
  refreshExpiresAt: 9_000_000,
  secondKey: 'known',
};
const { secondKey: _, ...unenrolled } = session;

function setup(responses: Response[], keys: DeviceSigned[] = [], tokens: Tokens | null = session) {
  let stored = tokens ?? undefined;
  const queue = [...responses];
  const fetch = vi.fn(async (_url: RequestInfo | URL, _init?: RequestInit) => {
    const next = queue.shift();
    if (!next) throw new Error('no response queued');
    return next;
  });
  const answers = [...keys];
  const device = {
    sign: vi.fn(
      async (_htm: string, _htu: string, _nonce: string | undefined, _access: string | undefined, _ask: DeviceAsk) => ({
        proof: 'signed-proof',
        device: answers.shift() ?? signedAs('known'),
      }),
    ),
    forSignIn: vi.fn(async () => undefined),
    retire: vi.fn(async (_hash?: string) => undefined),
  };
  const onDeviceProof = vi.fn();
  const onSessionEnded = vi.fn();
  const api = createApi({
    origin: 'https://vault.example.org',
    fetch: fetch as unknown as typeof globalThis.fetch,
    dpop: async () => 'proof',
    device,
    onDeviceProof,
    onSessionEnded,
    now: () => 1_000_000,
    clientFeatures: [],
    tokens: {
      get: () => stored,
      set: (next) => {
        stored = next;
      },
      clear: () => {
        stored = undefined;
      },
    },
  });
  const bodyOf = (call: number) => JSON.parse(String(fetch.mock.calls[call]?.[1]?.body)) as Record<string, unknown>;
  const paths = () => fetch.mock.calls.map(([url]) => String(url));
  const signIn = (next: Tokens) => {
    stored = next;
  };
  return { api, fetch, device, onDeviceProof, onSessionEnded, bodyOf, paths, signIn, tokens: () => stored };
}

beforeEach(() => forgetServerFeatures());

describe('a renewal and the second key', () => {
  it('carries the proof to a server that lists it, and keeps the key it was answered with', async () => {
    const t = setup([listed(), jsonResponse(granted)]);
    await t.api.refresh();
    expect(t.device.sign.mock.calls[0]?.[4]).toEqual({
      purpose: 2,
      subject: decodeB64('AAAA'),
      enrolled: 'known',
    });
    expect(t.bodyOf(1)['deviceProof']).toEqual({ publicKey: 'pk', signature: 'sig' });
    expect((t.fetch.mock.calls[1]?.[1]?.headers as Record<string, string>)['DPoP']).toBe('signed-proof');
    expect(t.tokens()?.secondKey).toBe('known');
  });

  it('carries none to a server that does not list it, and keeps what the session knew', async () => {
    const t = setup([unlisted(), jsonResponse(granted)]);
    await t.api.refresh();
    expect(t.device.sign).not.toHaveBeenCalled();
    expect(t.bodyOf(1)).not.toHaveProperty('deviceProof');
    expect(t.tokens()?.secondKey).toBe('known');
  });

  it('says all is well after a renewal that needed no proof', async () => {
    const t = setup([unlisted(), jsonResponse(granted)]);
    await t.api.refresh();
    expect(t.onDeviceProof).toHaveBeenLastCalledWith('ok');
  });

  it('goes again without the member a rolled-back server refuses, and stops if it then asks', async () => {
    const t = setup([
      listed(),
      problem(400, 'invalid-request'),
      unlisted(),
      problem(401, 'device-proof-required'),
    ]);
    await expect(t.api.refresh()).rejects.toMatchObject({ slug: 'device-proof-required' });
    expect(t.bodyOf(3)).not.toHaveProperty('deviceProof');
    expect(t.fetch).toHaveBeenCalledTimes(4);
    expect(t.tokens()).toEqual(session);
    expect(t.onDeviceProof).toHaveBeenLastCalledWith('refused');
  });

  it('adds the proof a server asks for, once', async () => {
    const t = setup(
      [unlisted(), problem(401, 'device-proof-required'), listed(), jsonResponse(granted)],
      [signedAs('new')],
      unenrolled,
    );
    await t.api.refresh();
    expect(t.device.sign.mock.calls[0]?.[4]).toMatchObject({ required: true });
    expect(t.bodyOf(3)).toHaveProperty('deviceProof');
    expect(t.tokens()?.secondKey).toBe('new');
  });

  it('is not sent while the config cannot be read, and the key is not blamed', async () => {
    const down = () => problem(503, 'internal');
    const t = setup([down(), down(), down()]);
    await expect(t.api.refresh()).rejects.toMatchObject({ status: 503 });
    expect(t.paths().every((path) => path.endsWith('/config'))).toBe(true);
    expect(t.device.sign).not.toHaveBeenCalled();
    expect(t.onDeviceProof).not.toHaveBeenCalled();
    expect(t.tokens()).toEqual(session);
  });

  it('reports a config it cannot read after the server asks for the proof', async () => {
    const t = setup([unlisted(), problem(401, 'device-proof-required'), problem(429, 'rate-limited')]);
    await expect(t.api.refresh()).rejects.toMatchObject({ slug: 'rate-limited' });
    expect(t.onDeviceProof).not.toHaveBeenCalled();
    expect(t.tokens()).toEqual(session);
  });

  it('signs a refused proof once more, then keeps the session and says so', async () => {
    const t = setup([listed(), problem(401, 'device-proof-invalid'), problem(401, 'device-proof-invalid')]);
    await expect(t.api.refresh()).rejects.toMatchObject({ slug: 'device-proof-invalid' });
    expect(t.device.sign).toHaveBeenCalledTimes(2);
    expect(t.tokens()).toEqual(session);
    expect(t.onSessionEnded).not.toHaveBeenCalled();
    expect(t.onDeviceProof).toHaveBeenLastCalledWith('refused');
    // A renewal keeps the pair: only a sign-in that is refused drops it.
    expect(t.device.retire).not.toHaveBeenCalled();
  });

  it('ends the session and drops the key after a mismatch', async () => {
    const t = setup([listed(), problem(401, 'device-proof-mismatch')], [signedAs('sent')]);
    await expect(t.api.refresh()).rejects.toMatchObject({ status: 401 });
    expect(t.device.retire).toHaveBeenCalledWith('sent');
    expect(t.tokens()).toBeUndefined();
    expect(t.onSessionEnded).toHaveBeenCalledTimes(1);
    expect(t.onDeviceProof).toHaveBeenLastCalledWith('lost');
  });

  it('is not sent once the key is gone, and the session ends', async () => {
    const t = setup([listed()], [{ status: 'lost' }]);
    await expect(t.api.refresh()).rejects.toMatchObject({ status: 401 });
    expect(t.fetch).toHaveBeenCalledTimes(1);
    expect(t.device.retire).toHaveBeenCalledWith('known');
    expect(t.tokens()).toBeUndefined();
    expect(t.onDeviceProof).toHaveBeenCalledWith('lost');
  });

  it('ends no newer session when the key of an older one is found gone', async () => {
    const t = setup([listed()]);
    const newer = { ...session, access: 'newer', refresh: 'CCCC' };
    t.device.sign.mockImplementationOnce(async () => {
      t.signIn(newer);
      return { proof: 'signed-proof', device: { status: 'lost' } };
    });
    await expect(t.api.refresh()).rejects.toMatchObject({ status: 401 });
    expect(t.tokens()).toEqual(newer);
    expect(t.device.retire).not.toHaveBeenCalled();
    expect(t.onSessionEnded).not.toHaveBeenCalled();
  });

  it('is not sent while the key is busy, and says after a while that it keeps failing', async () => {
    const t = setup(
      [listed()],
      Array.from({ length: 5 }, () => ({ status: 'busy' }) as const),
    );
    for (let i = 0; i < 5; i += 1) {
      const failed = await t.api.refresh().catch((error: unknown) => error);
      expect(failed).toBeInstanceOf(DeviceKeyBusyError);
      expect(isPassing(failed)).toBe(true);
    }
    expect(t.fetch).toHaveBeenCalledTimes(1);
    expect(t.tokens()).toEqual(session);
    expect(t.onDeviceProof.mock.calls.map(([state]) => state)).toEqual(['busy', 'busy', 'busy', 'busy', 'stuck']);
  });
});

describe('a sign-in and the second key', () => {
  it('reads the keys anew first, and saves the key with the tokens it is answered', async () => {
    const t = setup(
      [jsonResponse({ loginState: 'AAAA', response: 'r' }), listed(), jsonResponse({ status: 'signed_in', tokens: granted })],
      [signedAs('first')],
      null,
    );
    await t.api.opaqueStart({ email: 'a@b.c', request: 'q' });
    expect(t.device.forSignIn).toHaveBeenCalledTimes(1);
    const answer = await t.api.opaqueFinish({
      email: 'a@b.c',
      loginState: 'AAAA',
      finalization: 'f',
      device: { name: 'n', kind: 'web' },
    } as never);
    expect(t.device.sign.mock.calls[0]?.[4]).toEqual({ purpose: 1, subject: decodeB64('AAAA') });
    expect(tokensFromResponse(answer.tokens!, 0).secondKey).toBe('first');
  });

  it('drops a key refused twice, so that the next try makes a new one', async () => {
    const t = setup(
      [listed(), problem(401, 'device-proof-invalid'), problem(401, 'device-proof-invalid')],
      [signedAs('bad'), signedAs('bad')],
      null,
    );
    await expect(t.api.twoFactor({ challenge: 'AAAA', method: 'totp', code: '1' } as never)).rejects.toMatchObject({
      slug: 'device-proof-invalid',
    });
    expect(t.device.retire).toHaveBeenCalledExactlyOnceWith('bad');
    expect(t.onDeviceProof).not.toHaveBeenCalled();
  });

  it('goes without a proof when there is no key to sign with', async () => {
    const t = setup([listed(), jsonResponse(granted)], [{ status: 'none' }], null);
    const tokens = await t.api.twoFactor({ challenge: 'AAAA', method: 'totp', code: '1' } as never);
    expect(t.bodyOf(1)).not.toHaveProperty('deviceProof');
    expect(tokensFromResponse(tokens, 0)).not.toHaveProperty('secondKey');
  });
});
