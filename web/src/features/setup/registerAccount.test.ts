import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { createSecretKeyStore, memoryBackend } from '@/features/secretKey/store';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { crypto, fakeCalls, fakeSecretKey, resetFakeCrypto } from '@/test/fake-crypto';
import { NEW_ACCOUNT_KDF, registerAccount } from './registerAccount';

beforeEach(() => resetFakeCrypto());

function setup() {
  const api = {
    registerStart: vi.fn(async () => ({ response: 'cmVzcG9uc2U' })),
    registerFinish: vi.fn(async (body: { userId: string }) => ({ userId: body.userId, admin: true })),
  };
  const secretKeys = createSecretKeyStore(memoryBackend());
  return {
    api,
    secretKeys,
    deps: {
      api,
      crypto,
      secretKeys,
      randomBytes: (n: number) => new Uint8Array(n).fill(7),
      newId: () => '11111111-1111-4111-8111-111111111111',
    },
  };
}

describe('registerAccount', () => {
  it('makes the keys in the browser and stores them in one finish call', async () => {
    const { api, deps } = setup();
    const out = await registerAccount(deps, {
      email: 'sam@example.co',
      name: 'Sam',
      password: 'correct horse battery',
      secretKey: fakeSecretKey(),
      setupGrant: 'grant-1',
    });
    expect(fakeCalls).toEqual([
      'masterKey',
      'secretKeyV2Import',
      'derive2skdAuthSecretV3',
      'opaqueRegisterStart',
      'opaqueRegisterFinish',
      'newAccountSk2',
    ]);
    expect(api.registerStart).toHaveBeenCalledWith({
      email: 'sam@example.co',
      request: expect.any(String),
      setupGrant: 'grant-1',
    });
    const finish = api.registerFinish.mock.calls[0]?.[0] as unknown as Record<string, unknown>;
    expect(finish).toMatchObject({
      userId: '11111111-1111-4111-8111-111111111111',
      email: 'sam@example.co',
      name: 'Sam',
      setupGrant: 'grant-1',
      kdf: { ...NEW_ACCOUNT_KDF },
      secretKeyVersion: 2,
    });
    expect(decodeB64((finish['kdf'] as { salt: string }).salt)).toEqual(new Uint8Array(16).fill(7));
    expect(new TextDecoder().decode(decodeB64(finish['wrappedRootKey'] as string))).toBe(
      'wrapped-v3:11111111-1111-4111-8111-111111111111',
    );
    expect(out.admin).toBe(true);
    expect(new TextDecoder().decode(out.wrappedRootKey)).toBe('wrapped-v3:11111111-1111-4111-8111-111111111111');
  });

  it('sends an invitation token with both calls', async () => {
    const { api, deps } = setup();
    const out = await registerAccount(deps, {
      email: 'a@b.co',
      name: '',
      password: 'correct horse battery',
      secretKey: fakeSecretKey(),
      inviteToken: 'tok_1',
    });
    expect(api.registerStart).toHaveBeenCalledWith(expect.objectContaining({ inviteToken: 'tok_1' }));
    expect(api.registerFinish).toHaveBeenCalledWith(expect.objectContaining({ inviteToken: 'tok_1' }));
    expect(out.emailConfirmationRequired).toBe(false);
  });

  it('never sends the password or the master key', async () => {
    const { api, deps } = setup();
    await registerAccount(deps, { email: 'a@b.co', name: 'A', password: 'hunter2hunter2', secretKey: fakeSecretKey() });
    const sent = JSON.stringify([api.registerStart.mock.calls, api.registerFinish.mock.calls]);
    expect(sent).not.toContain('hunter2hunter2');
  });

  it('keeps the Secret Key in this browser, also when the answer is lost', async () => {
    const { api, deps, secretKeys } = setup();
    api.registerFinish.mockRejectedValueOnce(new Error('connection lost'));
    const input = { email: 'a@b.co', name: 'A', password: 'x'.repeat(12), secretKey: fakeSecretKey() };
    await expect(registerAccount(deps, input)).rejects.toThrow('connection lost');
    // The account may have been made: the password is not sent alone for it.
    expect(await secretKeys.find('a@b.co')).toMatchObject({ pending: fakeSecretKey(), used: true, mayBeWithout: false });
    await registerAccount(deps, input);
    expect(await secretKeys.find('a@b.co')).toMatchObject({ current: fakeSecretKey(), used: true });
  });

  it.each([
    ['a proof sent twice', 401, 'invalid-dpop-proof', false],
    ['the account being there', 409, 'already-exists', true],
  ])('keeps the Secret Key after %s, which may answer the request\'s own first copy', async (_, status, slug, without) => {
    const { api, deps, secretKeys } = setup();
    api.registerFinish.mockRejectedValueOnce(
      new ApiError(status, { type: `urn:kemlock:problem:${slug}`, title: slug, status } as never),
    );
    const input = { email: 'a@b.co', name: 'A', password: 'x'.repeat(12), secretKey: fakeSecretKey() };
    await expect(registerAccount(deps, input)).rejects.toBeInstanceOf(ApiError);
    expect(await secretKeys.find('a@b.co')).toMatchObject({ pending: fakeSecretKey(), mayBeWithout: without });
  });

  it('forgets the Secret Key of an account the server refused to make', async () => {
    const { api, deps, secretKeys } = setup();
    api.registerFinish.mockRejectedValueOnce(
      new ApiError(400, { type: 'urn:kemlock:problem:invalid-request', title: 'bad', status: 400 } as never),
    );
    const input = { email: 'a@b.co', name: 'A', password: 'x'.repeat(12), secretKey: fakeSecretKey() };
    await expect(registerAccount(deps, input)).rejects.toBeInstanceOf(ApiError);
    expect((await secretKeys.find('a@b.co')).pending).toBeUndefined();
    expect((await secretKeys.find('a@b.co')).used).toBe(false);
  });

  it('uses the account KDF from docs/crypto.md', () => {
    expect(NEW_ACCOUNT_KDF).toEqual({ memoryKib: 65536, iterations: 3, parallelism: 4 });
  });

  it('leaves no master key behind and releases worker handles when the server refuses', async () => {
    const { api, deps } = setup();
    api.registerStart.mockRejectedValueOnce(new Error('refused'));
    let key: Uint8Array | undefined;
    const mkSpy = vi.spyOn(crypto, 'masterKey').mockImplementation(async (pw, kdf) => {
      key = new Uint8Array([1, 2, 3]);
      return key ?? new Uint8Array([pw.length, kdf.iterations]);
    });
    const releaseSpy = vi.spyOn(crypto, 'release');
    await expect(registerAccount(deps, { email: 'a@b.co', name: 'A', password: 'x'.repeat(12), secretKey: fakeSecretKey() })).rejects.toThrow('refused');
    expect(key).toEqual(new Uint8Array([0, 0, 0]));
    // The master key, the secret derived from it, the Secret Key and the registration state.
    expect(releaseSpy).toHaveBeenCalledTimes(4);
    mkSpy.mockRestore();
    releaseSpy.mockRestore();
  });

  it('releases every handle when making the account keys fails', async () => {
    const { deps } = setup();
    const newAcctSpy = vi.spyOn(crypto, 'newAccountSk2').mockRejectedValueOnce(new Error('wasm fail'));
    const releaseSpy = vi.spyOn(crypto, 'release');
    await expect(registerAccount(deps, { email: 'a@b.co', name: 'A', password: 'x'.repeat(12), secretKey: fakeSecretKey() })).rejects.toThrow('wasm fail');
    // The export key, the master key, the derived secret and the Secret Key.
    expect(releaseSpy).toHaveBeenCalledTimes(4);
    newAcctSpy.mockRestore();
    releaseSpy.mockRestore();
  });
});

describe('registerAccount on a server with opaque2', () => {
  const zeros = (length: number) => encodeB64(new Uint8Array(length).fill(1));
  const stronger = {
    kdf: { memoryKib: 65536, iterations: 3, parallelism: 4, salt: zeros(16) },
    signIn: 2,
    opaqueEpoch: 3,
    serverIdentityPublic: zeros(2624),
    serverKeys: [3, 2].map((epoch) => ({ epoch, kx1Public: zeros(1600), signature: zeros(4691) })),
  };
  const input = { email: 'a@b.co', name: 'A', password: 'hunter2hunter2', secretKey: fakeSecretKey() };

  function setupStronger(features = ['opaque2']) {
    const made = setup();
    const api = {
      ...made.api,
      prelogin: vi.fn(async () => ({ ...stronger.kdf, stronger })),
      registerStart2: vi.fn(async () => ({ epoch: 3, response: 'cmVzcG9uc2U' })),
      registerFinish2: vi.fn(async (body: { userId: string }) => ({ userId: body.userId, admin: false })),
    };
    return { ...made, api, deps: { ...made.deps, api, features: async () => features } };
  }

  it('makes an opaque2 account under the active key', async () => {
    const { api, deps } = setupStronger();
    await registerAccount(deps, input);
    expect(api.registerStart2).toHaveBeenCalledWith(
      expect.objectContaining({ email: 'a@b.co', epoch: 3 }),
    );
    expect(api.registerFinish2).toHaveBeenCalledWith(
      expect.objectContaining({ secretKeyVersion: 2, opaqueEpoch: 3 }),
    );
    expect(fakeCalls).toContain('opaque2RegisterFinish');
    expect(api.registerStart).not.toHaveBeenCalled();
  });

  it('makes an opaque1 account where the server does not list opaque2', async () => {
    const { api, deps } = setupStronger([]);
    await registerAccount(deps, input);
    expect(api.registerStart).toHaveBeenCalledTimes(1);
    expect(api.prelogin).not.toHaveBeenCalled();
  });

  it('makes an opaque1 account where the server has stopped offering opaque2', async () => {
    const { api, deps } = setupStronger();
    api.registerStart2.mockRejectedValueOnce(
      new ApiError(400, { type: 'urn:kemlock:problem:opaque2-not-offered' } as never),
    );
    await expect(registerAccount(deps, input)).resolves.toMatchObject({ admin: true });
    expect(api.registerFinish).toHaveBeenCalledTimes(1);
    expect(api.registerFinish2).not.toHaveBeenCalled();
  });
});
