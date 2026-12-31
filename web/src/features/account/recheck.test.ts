// A signed-in device and an account on `opaque2`: the re-check with the account's protocol, and the
// new record a change makes (docs/opaque2-pq-spec.md, 4.9).

import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { Prelogin } from '@/api/client';
import { createSecretKeyStore, memoryBackend } from '@/features/secretKey/store';
import { decodeB64, encodeB64, fromUtf8, utf8 } from '@/lib/b64url';
import { SignInAgainError } from '@/lib/errors';
import { crypto as fakeCrypto, fakeCalls, resetFakeCrypto } from '@/test/fake-crypto';
import { proveWithKey } from './reauth';
import { registerRecord } from './newRecord';

const EMAIL = 'ada@example.org';
const bytes = (length: number, head = 1) => {
  const out = new Uint8Array(length);
  out[0] = head;
  return encodeB64(out);
};
const kdf = { memoryKib: 65536, iterations: 3, parallelism: 4, salt: bytes(16) };
const serverKey = (epoch: number) => ({ epoch, kx1Public: bytes(1600), signature: bytes(4691) });
const stronger = {
  kdf,
  signIn: 2,
  opaqueEpoch: 3,
  serverIdentityPublic: bytes(2624),
  serverKeys: [serverKey(3), serverKey(2)],
};

function setup(account: { authProtocolVersion: number; opaqueEpoch: number }) {
  const api = {
    prelogin: vi.fn(async (): Promise<Prelogin> => ({ ...kdf, stronger })),
    accountProtocol: vi.fn(async () => account),
    opaqueStart: vi.fn(async () => ({ response: encodeB64(utf8('old')), loginState: 'state-1' })),
    loginStart2: vi.fn(async (_body: { email: string; request: string }) => ({
      response: bytes(3608),
      loginState: 'state-2',
    })),
  };
  return { api, deps: { api, crypto: fakeCrypto, secretKeys: createSecretKeyStore(memoryBackend()) } };
}

beforeEach(() => resetFakeCrypto());

describe('the re-check', () => {
  it('uses opaque1 while the account is on it, as read from the profile', async () => {
    const { api, deps } = setup({ authProtocolVersion: 1, opaqueEpoch: 3 });
    const proven = await proveWithKey(deps, EMAIL, 'pw');
    expect(proven.proof.loginState).toBe('state-1');
    expect(proven.record).toEqual({ protocol: 1 });
    expect(api.accountProtocol).toHaveBeenCalledTimes(1);
    expect(api.loginStart2).not.toHaveBeenCalled();
  });

  it('logs in with opaque2 under the key of the account’s epoch', async () => {
    const { api, deps } = setup({ authProtocolVersion: 2, opaqueEpoch: 3 });
    const proven = await proveWithKey(deps, EMAIL, 'pw');
    expect(proven.proof.loginState).toBe('state-2');
    expect(proven.record).toEqual({ protocol: 2, server: serverKey(3) });
    const sent = decodeB64(api.loginStart2.mock.calls[0]![0].request);
    expect(new DataView(sent.buffer).getUint32(0)).toBe(3);
    expect(api.opaqueStart).not.toHaveBeenCalled();
  });

  it('proves with an older epoch, under which no new record can be made', async () => {
    const { deps } = setup({ authProtocolVersion: 2, opaqueEpoch: 2 });
    const proven = await proveWithKey(deps, EMAIL, 'pw');
    expect(proven.record).toEqual({ protocol: 2, server: undefined });
  });

  it('says to sign in again when the server no longer lists the account’s epoch', async () => {
    const { api, deps } = setup({ authProtocolVersion: 2, opaqueEpoch: 1 });
    await expect(proveWithKey(deps, EMAIL, 'pw')).rejects.toBeInstanceOf(SignInAgainError);
    expect(api.loginStart2).not.toHaveBeenCalled();
    expect(fakeCalls).not.toContain('masterKey');
  });
});

describe('a new record', () => {
  const answer = { response: encodeB64(utf8('response')), ticket: 'ticket' };

  it('is registered with the protocol of the account', async () => {
    const start = vi.fn(async (_request: string) => answer);
    const secret = utf8('secret');
    const old = await registerRecord(fakeCrypto, { protocol: 1 }, EMAIL, secret, start);
    expect(fromUtf8(decodeB64(start.mock.calls[0]![0]))).toBe('reg-req:secret');
    expect(fromUtf8(decodeB64(old.upload))).toBe('upload:response');

    const made = await registerRecord(fakeCrypto, { protocol: 2, server: serverKey(3) }, EMAIL, secret, start);
    expect(fromUtf8(decodeB64(start.mock.calls[1]![0]))).toBe('reg2-req:3:secret');
    expect(fromUtf8(decodeB64(made.upload))).toBe('upload2:response');
    expect(made.ticket).toBe('ticket');
  });

  it('is not made at all when the account’s epoch is not the active one', async () => {
    const start = vi.fn(async () => answer);
    await expect(
      registerRecord(fakeCrypto, { protocol: 2, server: undefined }, EMAIL, utf8('secret'), start),
    ).rejects.toBeInstanceOf(SignInAgainError);
    expect(start).not.toHaveBeenCalled();
    expect(fakeCalls).toEqual([]);
  });
});
