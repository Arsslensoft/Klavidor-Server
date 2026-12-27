import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { createSession } from '@/app/session';
import { createSecretKeyStore, memoryBackend } from '@/features/secretKey/store';
import { encodeB64, utf8 } from '@/lib/b64url';
import { crypto as fake, fakeCalls, fakeSecretKey, resetFakeCrypto } from '@/test/fake-crypto';
import { describePasskeySignInError } from './describeSignIn';
import { signInWithPasskey } from './passkeySignIn';

const USER = '11111111-1111-4111-8111-111111111111';

function tokens() {
  return {
    tokenType: 'DPoP' as const,
    accessToken: 'a',
    expiresIn: 60,
    refreshToken: 'r',
    refreshExpiresIn: 600,
    userId: USER,
    deviceId: '22222222-2222-4222-8222-222222222222',
    admin: false,
  };
}

const EMAIL = 'sam@example.co';
const SK = fakeSecretKey();
/** A wrap as the fake worker makes them: version 2 under the Secret Key, version 1 without. */
const wrapped = (parts: string[]) => encodeB64(utf8(JSON.stringify(parts)));
const NEW_COPY = wrapped(['prf2', 'out', `sk:${SK.replace(/-/g, '')}`, 'cred']);
const OLD_COPY = wrapped(['prf', 'out', 'cred']);

function setup(prf: boolean, answerPrf: boolean, wrapVersion: 1 | 2 = 2) {
  const session = createSession();
  const passkeys = {
    options: vi.fn(async () => ({ options: { challenge: 'x' }, challenge: 'sealed' })),
    verify: vi.fn(async () => ({
      tokens: tokens(),
      passkeyId: '33333333-3333-4333-8333-333333333333',
      prf: prf ? { wrappedKey: wrapVersion === 2 ? NEW_COPY : OLD_COPY, keyVersion: 1, wrapVersion } : null,
      keyVersion: 1,
    })),
  };
  const api = {
    accountKeys: vi.fn(async () => ({
      keyVersion: 1,
      sealedPrivateKeys: 'c2s',
      publicBundle: encodeB64(utf8(`bundle:${USER}`)),
    })),
  };
  const assert = vi.fn(async () => ({
    credential: { id: 'cred' },
    credentialId: utf8('cred'),
    ...(answerPrf ? { prfOutput: utf8('out') } : {}),
  }));
  const secretKeys = createSecretKeyStore(memoryBackend());
  const seen = new Set<string>();
  const marks = {
    has: (id: Uint8Array) => seen.has(encodeB64(id)),
    note: (id: Uint8Array) => void seen.add(encodeB64(id)),
  };
  const replace = vi.fn(async () => undefined);
  const noted = new Set<string>();
  const copyNotes = {
    has: (id: string) => noted.has(id),
    note: (id: string) => void noted.add(id),
    clear: (id: string) => void noted.delete(id),
  };
  const pinned = vi.fn(async (): Promise<{ version: number; id?: string } | undefined> => undefined);
  const prompts = {
    secretKey: vi.fn(async (): Promise<{ text: string; shared: boolean } | undefined> => undefined),
    compare: vi.fn(async () => false),
  };
  const deps = {
    passkeys,
    api: api as never,
    crypto: fake,
    session,
    device: () => ({ id: null, name: 'Web vault', kind: 'kemlock-web' as const }),
    assert,
    secretKeys,
    marks,
    copyNotes,
    pinned,
    prompts,
    replace,
    features: async () => ['prf-wrap-2'],
  };
  return { deps, session, passkeys, api, assert, secretKeys, marks, pinned, prompts, replace };
}

beforeEach(() => resetFakeCrypto());

describe('signInWithPasskey', () => {
  it('opens the vault with the PRF wrap, with no master password', async () => {
    const { deps, session, passkeys, secretKeys, prompts } = setup(true, true);
    await secretKeys.confirm(EMAIL, SK);
    fakeCalls.length = 0;
    const result = await signInWithPasskey(deps, 'sam@example.co');
    expect(result).toEqual({ status: 'unlocked', admin: false });
    expect(session.getState().status).toBe('unlocked');
    expect(session.getState().email).toBe('sam@example.co');
    expect(passkeys.verify).toHaveBeenCalledWith(
      expect.objectContaining({ challenge: 'sealed', credential: { id: 'cred' } }),
    );
    expect(fakeCalls).toEqual(expect.arrayContaining(['prfOpenRootV2', 'unlockWithRoot']));
    expect(prompts.secretKey).not.toHaveBeenCalled();
  });

  it('asks for the Secret Key on a browser without it, and keeps the one that opens', async () => {
    const { deps, secretKeys, prompts } = setup(true, true);
    prompts.secretKey
      .mockResolvedValueOnce({ text: fakeSecretKey(2), shared: false })
      .mockResolvedValueOnce({ text: SK.toLowerCase(), shared: false });
    expect((await signInWithPasskey(deps, EMAIL)).status).toBe('unlocked');
    expect(prompts.secretKey).toHaveBeenNthCalledWith(1, false);
    expect(prompts.secretKey).toHaveBeenNthCalledWith(2, true);
    expect((await secretKeys.find(EMAIL)).current).toBe(SK);
  });

  const copyOf = (key: string) => encodeB64(utf8(`sealed-sk:sk:${key.replace(/-/g, '')}`));

  it('keeps a typed key over the one held where the account’s own copy is of it', async () => {
    const { deps, api, secretKeys, prompts } = setup(true, true);
    await secretKeys.confirm(EMAIL, fakeSecretKey(3));
    api.accountKeys.mockResolvedValue({ ...(await api.accountKeys()), sealedSecretKey: copyOf(SK) } as never);
    prompts.secretKey.mockResolvedValueOnce({ text: SK, shared: false });
    expect((await signInWithPasskey(deps, EMAIL)).status).toBe('unlocked');
    expect((await secretKeys.find(EMAIL)).current).toBe(SK);
  });

  it('leaves the key held where nothing says the typed one is the account’s', async () => {
    const { deps, secretKeys, prompts } = setup(true, true);
    await secretKeys.confirm(EMAIL, fakeSecretKey(3));
    prompts.secretKey.mockResolvedValueOnce({ text: SK, shared: false });
    expect((await signInWithPasskey(deps, EMAIL)).status).toBe('unlocked');
    expect((await secretKeys.find(EMAIL)).current).toBe(fakeSecretKey(3));
  });

  it('keeps nothing under the typed address where the account’s can’t be read', async () => {
    const { deps, secretKeys, prompts } = setup(true, true);
    prompts.secretKey.mockResolvedValueOnce({ text: SK, shared: false });
    const address = vi.fn(async () => Promise.reject(new Error('offline')));
    expect((await signInWithPasskey({ ...deps, address }, 'other@example.org')).status).toBe('unlocked');
    expect((await secretKeys.find('other@example.org')).current).toBeUndefined();
  });

  it('writes down that an old copy opened the vault, renewed or not, and not that it was refused', async () => {
    const refused = setup(true, true, 1);
    await signInWithPasskey(refused.deps, EMAIL);
    expect(refused.deps.copyNotes.has(USER)).toBe(false);

    const { deps, prompts } = setup(true, true, 1);
    prompts.compare.mockResolvedValueOnce(true);
    await signInWithPasskey(deps, EMAIL);
    expect(deps.copyNotes.has(USER)).toBe(true);
  });

  it('opens an old copy the person has nothing to compare with only on their word, and says so', async () => {
    const { deps, api, prompts, replace } = setup(true, true, 1);
    // Such a browser holds no key: the new copy is made with the one the account keeps.
    api.accountKeys.mockResolvedValue({ ...(await api.accountKeys()), sealedSecretKey: copyOf(SK) } as never);
    prompts.compare.mockResolvedValueOnce('uncompared' as never);
    expect(await signInWithPasskey(deps, EMAIL)).toEqual({ status: 'unlocked', admin: false, renewed: true, uncompared: true });
    expect(replace).toHaveBeenCalled();
  });

  it('opens it with no new copy where the account has no Secret Key to make one with', async () => {
    const { deps, prompts, replace } = setup(true, true, 1);
    prompts.compare.mockResolvedValueOnce('uncompared' as never);
    expect(await signInWithPasskey(deps, EMAIL)).toEqual({ status: 'unlocked', admin: false, renewed: false, uncompared: true });
    expect(replace).not.toHaveBeenCalled();
  });

  it('lets the person take back the refusal of an old copy, after the same comparison', async () => {
    const { deps, marks, prompts } = setup(true, true, 1);
    marks.note(utf8('cred'));
    prompts.compare.mockResolvedValueOnce(true);
    const useOlder = vi.fn(async () => true);
    const result = await signInWithPasskey({ ...deps, prompts: { ...prompts, useOlder } }, EMAIL);
    expect(result.status).toBe('unlocked');
    expect(useOlder).toHaveBeenCalled();
    expect(prompts.compare).toHaveBeenCalled();
  });

  it('closes the keys again where an old copy’s keys can’t be checked', async () => {
    const { deps, session } = setup(true, true, 1);
    fakeCalls.length = 0;
    const crypto = { ...fake, ownFingerprint: async () => Promise.reject(new Error('worker')) };
    expect((await signInWithPasskey({ ...deps, crypto }, EMAIL)).status).toBe('needs-password');
    expect(fakeCalls).toContain('lock');
    expect(session.getState().status).toBe('locked');
  });

  it('signs in with the vault shut when no Secret Key is given', async () => {
    const { deps, session } = setup(true, true);
    expect(await signInWithPasskey(deps, EMAIL)).toEqual({
      status: 'needs-password',
      admin: false,
      reason: 'secretKeyNeeded',
    });
    expect(session.getState().status).toBe('locked');
  });

  it.each([
    ['of another key version than the copy', { keyVersion: 2 }],
    ['with no public bundle to hold them to', { publicBundle: '' }],
  ])('keeps the vault shut for account keys %s', async (_what, over) => {
    const { deps, session, api, secretKeys } = setup(true, true);
    await secretKeys.confirm(EMAIL, SK);
    api.accountKeys.mockResolvedValueOnce({ ...(await api.accountKeys()), ...over });
    fakeCalls.length = 0;
    expect(await signInWithPasskey(deps, EMAIL)).toEqual({ status: 'needs-password', admin: false, reason: 'keysMismatch' });
    expect(fakeCalls).not.toContain('unlockWithRoot');
    expect(session.getState().status).toBe('locked');
  });

  it('stores no new copy of an old one where the keys are not the current ones', async () => {
    const { deps, secretKeys, pinned, replace } = setup(true, true, 1);
    await secretKeys.confirm(EMAIL, SK);
    const id = await fake.fingerprint(utf8(`bundle:${USER}`));
    pinned.mockResolvedValueOnce({ version: 1, id });
    const currentKeys = vi.fn(async () => Promise.reject(new Error('replaced')));
    expect(await signInWithPasskey({ ...deps, currentKeys }, EMAIL)).toEqual({ status: 'unlocked', admin: false, renewed: false });
    expect(currentKeys).toHaveBeenCalledWith(USER, expect.any(Function));
    expect(replace).not.toHaveBeenCalled();
  });

  it('opens an old copy of known keys and replaces it with a new one', async () => {
    const { deps, secretKeys, pinned, prompts, replace } = setup(true, true, 1);
    await secretKeys.confirm(EMAIL, SK);
    const id = await fake.fingerprint(utf8(`bundle:${USER}`));
    pinned.mockResolvedValueOnce({ version: 1, id });
    expect(await signInWithPasskey(deps, EMAIL)).toEqual({ status: 'unlocked', admin: false, renewed: true });
    expect(prompts.compare).not.toHaveBeenCalled();
    expect(replace).toHaveBeenCalledWith('33333333-3333-4333-8333-333333333333', {
      wrappedKey: expect.any(String),
      keyVersion: 1,
      wrapVersion: 2,
    });
  });

  it('opens an old copy of keys this browser does not know only once they are compared', async () => {
    const { deps, session, prompts, replace } = setup(true, true, 1);
    fakeCalls.length = 0;
    expect(await signInWithPasskey(deps, EMAIL)).toEqual({
      status: 'needs-password',
      admin: false,
      reason: 'notCompared',
    });
    expect(prompts.compare).toHaveBeenCalledWith(await fake.fingerprint(utf8(`bundle:${USER}`)));
    expect(fakeCalls).toContain('lock');
    expect(replace).not.toHaveBeenCalled();
    expect(session.getState().status).toBe('locked');
  });

  it('refuses an old copy of a passkey that had a new one here', async () => {
    const { deps, marks } = setup(true, true, 1);
    marks.note(utf8('cred'));
    fakeCalls.length = 0;
    expect(await signInWithPasskey(deps, EMAIL)).toMatchObject({ reason: 'oldCopyRefused' });
    expect(fakeCalls).not.toContain('prfOpenRoot');
  });

  it('sends the device id of the account the passkey names, not of the address typed', async () => {
    const { deps } = setup(true, true);
    const device = vi.fn(deps.device);
    const handle = Uint8Array.from({ length: 16 }, () => 0x11);
    deps.assert.mockResolvedValueOnce({
      credential: { id: 'cred', response: { userHandle: encodeB64(handle) } } as never,
      credentialId: utf8('cred'),
    });
    await signInWithPasskey({ ...deps, device }, 'someone-else@example.co');
    expect(device).toHaveBeenCalledWith({ userId: '11111111-1111-1111-1111-111111111111' });
  });

  it('signs in with the vault shut when the passkey has no PRF wrap', async () => {
    const { deps, session } = setup(false, true);
    expect(await signInWithPasskey(deps, 'sam@example.co')).toEqual({
      status: 'needs-password',
      admin: false,
    });
    expect(session.getState().status).toBe('locked');
  });

  it('signs in with the vault shut when the authenticator gave no PRF output', async () => {
    const { deps, session } = setup(true, false);
    expect((await signInWithPasskey(deps, 'sam@example.co')).status).toBe('needs-password');
    expect(session.getState().status).toBe('locked');
  });

  it('signs in with the vault shut when the wrap does not open', async () => {
    const { deps, session } = setup(true, true);
    deps.assert.mockResolvedValueOnce({
      credential: { id: 'cred' },
      credentialId: utf8('other'),
      prfOutput: utf8('out'),
    });
    expect((await signInWithPasskey(deps, 'sam@example.co')).status).toBe('needs-password');
    expect(session.getState().status).toBe('locked');
  });

  it('signs nobody in when the authenticator is refused', async () => {
    const { deps, session, passkeys } = setup(true, true);
    deps.assert.mockRejectedValueOnce(new Error('cancelled'));
    await expect(signInWithPasskey(deps, 'sam@example.co')).rejects.toThrow('cancelled');
    expect(passkeys.verify).not.toHaveBeenCalled();
    expect(session.getState().status).toBe('signed-out');
  });

  it('says a security key is not a sign-in passkey, not that the password is wrong', async () => {
    // First-run setup adds a security key as a second step. The browser offers it for a passkey
    // sign-in and the server answers 401 to its verify call.
    const { deps, session, passkeys } = setup(true, true);
    passkeys.verify.mockRejectedValueOnce(
      new ApiError(401, { type: 'urn:kemlock:problem:unauthorized', title: 'no', status: 401 }),
    );
    const error = await signInWithPasskey(deps, 'sam@example.co').catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(describePasskeySignInError(error).id).toBe('signIn.passkeyRejected');
    expect(session.getState().status).toBe('signed-out');
  });

  it('asks for the passkey again when its challenge expired, with a fresh one', async () => {
    const { deps, session, passkeys, secretKeys } = setup(true, true);
    await secretKeys.confirm(EMAIL, SK);
    passkeys.verify.mockRejectedValueOnce(
      new ApiError(400, { type: 'urn:kemlock:problem:challenge-expired', title: 'expired', status: 400 }),
    );
    const error = await signInWithPasskey(deps, 'sam@example.co').catch((e: unknown) => e);
    expect(describePasskeySignInError(error).id).toBe('signIn.passkeyExpired');
    await signInWithPasskey(deps, 'sam@example.co');
    expect(passkeys.options).toHaveBeenCalledTimes(2);
    expect(session.getState().status).toBe('unlocked');
  });
});
