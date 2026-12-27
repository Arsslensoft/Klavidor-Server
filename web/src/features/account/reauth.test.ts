import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createSecretKeyStore, memoryBackend } from '@/features/secretKey/store';
import { encodeB64, utf8 } from '@/lib/b64url';
import { CredentialsError, SecretKeyInvalidError, SecretKeyRequiredError } from '@/lib/errors';
import { crypto as fakeCrypto, fakeCalls, fakeSecretKey, resetFakeCrypto } from '@/test/fake-crypto';
import { type ReauthDeps, proveWithKey, reauthenticate } from './reauth';
import { SETTLE_AFTER_MS } from '@/lib/unsureNotes';

const EMAIL = 'ada@example.org';
const BAD_SK = `${fakeSecretKey().slice(0, -5)}BAD00`;
const KDF = {
  memoryKib: 65536,
  iterations: 3,
  parallelism: 4,
  salt: encodeB64(new Uint8Array(16).fill(3)),
};

function setup() {
  const api = {
    prelogin: vi.fn(async () => KDF),
    // What a server that wants the password alone would answer: nothing reads it.
    preloginInfo: vi.fn(async () => ({ kdf: KDF, secretKeyVersion: 0, opaqueEpoch: 1 })),
    opaqueStart: vi.fn(async () => ({
      response: encodeB64(utf8('server-response')),
      loginState: 'state-2skd',
    })),
  };
  const backend = memoryBackend();
  const secretKeys = createSecretKeyStore(backend);
  const deps: ReauthDeps = { api, crypto: fakeCrypto, secretKeys };
  return { api, deps, backend, secretKeys };
}

describe('reauthenticate', () => {
  beforeEach(() => {
    resetFakeCrypto();
  });

  it('uses the Secret Key this browser holds, whatever the server says', async () => {
    const { api, deps, secretKeys } = setup();
    await secretKeys.confirm(EMAIL, fakeSecretKey());
    await reauthenticate(deps, EMAIL, 'correct horse battery');
    expect(fakeCalls).toContain('derive2skdAuthSecretV3');
    expect(api.preloginInfo).not.toHaveBeenCalled();
    expect(api.opaqueStart).toHaveBeenCalledOnce();
  });

  it('never tries the password alone once a key has been used here', async () => {
    const { api, deps, secretKeys } = setup();
    await secretKeys.confirm(EMAIL, fakeSecretKey());
    const finish = vi.spyOn(fakeCrypto, 'opaqueLoginFinish').mockRejectedValue(new Error('no'));
    await expect(reauthenticate(deps, EMAIL, 'correct horse battery')).rejects.toBeInstanceOf(CredentialsError);
    expect(api.opaqueStart).toHaveBeenCalledOnce();
    finish.mockRestore();
  });

  it('takes "shared computer" only once the password has proved right', async () => {
    const { deps, secretKeys } = setup();
    await secretKeys.confirm(EMAIL, fakeSecretKey());
    const finish = vi.spyOn(fakeCrypto, 'opaqueLoginFinish').mockRejectedValueOnce(new Error('no'));
    await expect(proveWithKey(deps, EMAIL, 'mistyped', undefined, { shared: true })).rejects.toBeInstanceOf(CredentialsError);
    expect((await secretKeys.find(EMAIL)).shared).toBe(false);
    finish.mockRestore();
    await proveWithKey(deps, EMAIL, 'correct horse battery', undefined, { shared: true });
    expect((await secretKeys.find(EMAIL)).shared).toBe(true);
  });

  it('asks for the key, and sends nothing, where one was used and none is kept', async () => {
    const { api, deps, backend, secretKeys } = setup();
    await secretKeys.setShared(EMAIL, true);
    await secretKeys.confirm(EMAIL, fakeSecretKey());
    // The page is gone, and with it what a shared computer held.
    const after: ReauthDeps = { ...deps, secretKeys: createSecretKeyStore(backend) };
    await expect(reauthenticate(after, EMAIL, 'correct horse battery')).rejects.toBeInstanceOf(
      SecretKeyRequiredError,
    );
    expect(api.opaqueStart).not.toHaveBeenCalled();
    expect(fakeCalls).not.toContain('masterKey');
  });

  it('rejects a Secret Key with a bad checksum locally', async () => {
    const { api, deps } = setup();
    await expect(reauthenticate(deps, EMAIL, 'correct horse battery', BAD_SK)).rejects.toBeInstanceOf(
      SecretKeyInvalidError,
    );
    expect(api.opaqueStart).not.toHaveBeenCalled();
    expect(fakeCalls).not.toContain('masterKey');
  });

  it('derives with a typed key, keeps it, and releases every handle', async () => {
    const { api, deps, secretKeys } = setup();
    const proof = await reauthenticate(deps, EMAIL, 'correct horse battery', fakeSecretKey());
    expect(proof.loginState).toBe('state-2skd');
    expect(proof.finalization).toBeTruthy();
    expect(api.opaqueStart).toHaveBeenCalledOnce();
    expect(fakeCalls).toEqual([
      'secretKeyV2Check',
      'masterKey',
      'secretKeyV2Import',
      'derive2skdAuthSecretV3',
      'opaqueLoginStart',
      'opaqueLoginFinish',
      'release',
      'release',
      'release',
      'release',
    ]);
    expect(await secretKeys.find(EMAIL)).toMatchObject({ current: fakeSecretKey(), used: true });
  });

  it('proves an account with no key by the password alone', async () => {
    const { deps } = setup();
    const proof = await reauthenticate(deps, EMAIL, 'correct horse battery');
    expect(proof.loginState).toBe('state-2skd');
    expect(fakeCalls).not.toContain('derive2skdAuthSecretV3');
  });

  it('sends the password alone beside a waiting key only when the person says there is none', async () => {
    const { api, deps, secretKeys } = setup();
    await secretKeys.pend(EMAIL, fakeSecretKey(), { passwordOnly: true });
    const finish = vi.spyOn(fakeCrypto, 'opaqueLoginFinish').mockRejectedValueOnce(new Error('no'));
    await expect(reauthenticate(deps, EMAIL, 'correct horse battery')).rejects.toBeInstanceOf(CredentialsError);
    expect(api.opaqueStart).toHaveBeenCalledTimes(1);
    fakeCalls.length = 0;
    await proveWithKey(deps, EMAIL, 'correct horse battery', undefined, { withoutKey: 'only' });
    expect(fakeCalls).not.toContain('derive2skdAuthSecretV3');
    // The key was sent a moment ago: the server may still take it.
    expect((await secretKeys.find(EMAIL)).pending).toBe(fakeSecretKey());
    const now = vi.spyOn(Date, 'now').mockReturnValue(Date.now() + SETTLE_AFTER_MS);
    await proveWithKey(deps, EMAIL, 'correct horse battery', undefined, { withoutKey: 'only' });
    now.mockRestore();
    expect((await secretKeys.find(EMAIL)).pending).toBeUndefined();
    expect((await secretKeys.find(EMAIL)).used).toBe(false);
    finish.mockRestore();
  });
});
