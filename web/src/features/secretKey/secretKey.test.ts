import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, KeyWriteUnknownError } from '@/api/errors';
import { encodeB64, utf8 } from '@/lib/b64url';
import { SecretKeyCopyError, SecretKeyDiffersError, SecretKeyReplaceError, SecretKeyStoreError } from '@/lib/errors';
import { crypto as fakeCrypto, fakeSecretKey, resetFakeCrypto, setFakeKeyVersion } from '@/test/fake-crypto';
import {
  type KeepDeps,
  type SyncDeps,
  accountSecretKey,
  keepSecretKey,
  keyToMake,
  passkeyWrapKey,
  syncSecretKey,
} from './account';
import { createSecretKeyStore, forgetKeysOnSignOut, memoryBackend } from './store';
import { createSession } from '@/app/session';
import { secretKeyCandidates } from '@/features/auth/signIn';
import { formatSecretKey, lastGroup, matchesLastGroup, readSecretKeyInput, sheetText } from './text';
import { SETTLE_AFTER_MS } from '@/lib/unsureNotes';

const EMAIL = 'ada@example.org';
const KEY = fakeSecretKey();
const NOTHING = { used: false, known: false, mayBeWithout: false, shared: false };

describe('the Secret Key as text', () => {
  it('reads the same however it was spaced and cased', () => {
    const loose = KEY.toLowerCase().replace(/-/g, ' ');
    expect(formatSecretKey(loose)).toBe(KEY);
    expect(matchesLastGroup(KEY, ` ${lastGroup(KEY).toLowerCase()} `)).toBe(true);
    expect(matchesLastGroup(KEY, 'ZZZZZ')).toBe(false);
  });

  it("takes the key, the address and the server from the sheet's QR text", () => {
    const text = sheetText('https://vault.example.org', 'ada+x@example.org', KEY);
    expect(text.startsWith('klavidor-setup:1?')).toBe(true);
    expect(readSecretKeyInput(`scanned: ${text}`)).toEqual({
      key: KEY,
      server: 'https://vault.example.org',
      email: 'ada+x@example.org',
    });
    expect(readSecretKeyInput(KEY)).toEqual({ key: KEY });
  });
});

describe('the Secret Keys a browser holds', () => {
  it('are kept encrypted, per address, under any casing of it', async () => {
    const backend = memoryBackend();
    await createSecretKeyStore(backend).confirm('Ada@Example.org', KEY);
    expect(JSON.stringify(await backend.get(`account:${EMAIL}`))).not.toContain(KEY);
    const later = createSecretKeyStore(backend);
    expect(await later.find(EMAIL)).toEqual({ current: KEY, used: true, known: true, mayBeWithout: false, shared: false });
    expect(await later.find('lee@example.org')).toEqual(NOTHING);
  });

  it('of a shared computer are gone with the page, which still remembers one was used', async () => {
    const backend = memoryBackend();
    const store = createSecretKeyStore(backend);
    await store.confirm(EMAIL, KEY);
    await store.setShared(EMAIL, true);
    expect((await store.find(EMAIL)).current).toBe(KEY);
    expect(await createSecretKeyStore(backend).find(EMAIL)).toEqual({ used: true, known: true, mayBeWithout: false, shared: true });
  });

  it('keep a key that was sent apart until it opens the account', async () => {
    const store = createSecretKeyStore(memoryBackend());
    await store.pend(EMAIL, KEY);
    expect(await store.find(EMAIL)).toEqual({ pending: KEY, used: true, known: false, mayBeWithout: false, shared: false });
    await store.confirm(EMAIL, KEY);
    expect(await store.find(EMAIL)).toEqual({ current: KEY, used: true, known: true, mayBeWithout: false, shared: false });
    await store.forget(EMAIL);
    expect(await store.find(EMAIL)).toEqual(NOTHING);
  });
});

describe('a Secret Key on its way', () => {
  it('keeps the password from being sent alone, also on a shared computer after a reload', async () => {
    const backend = memoryBackend();
    const store = createSecretKeyStore(backend);
    await store.setShared(EMAIL, true);
    await store.pend(EMAIL, KEY);
    const later = createSecretKeyStore(backend);
    expect((await secretKeyCandidates(later, EMAIL)).candidates).toEqual([]);
    expect((await later.find(EMAIL)).mayBeWithout).toBe(false);
  });

  it('brought to a new address says nothing of the account that has the address', async () => {
    const store = createSecretKeyStore(memoryBackend());
    await store.confirm(EMAIL, KEY);
    await store.carry(EMAIL, 'new@example.org');
    expect(await store.find('new@example.org')).toEqual({
      carried: KEY,
      used: true,
      known: false,
      mayBeWithout: true,
      shared: false,
    });
    expect((await secretKeyCandidates(store, 'new@example.org')).candidates).toEqual([KEY]);
    // Once it opens the account at that address, it is that account's key.
    await store.confirm('new@example.org', KEY);
    expect(await store.find('new@example.org')).toMatchObject({ current: KEY, known: true, mayBeWithout: false });
    expect((await store.find('new@example.org')).carried).toBeUndefined();
  });

  it('brought to an address that has its own key is tried after it, and changes nothing else', async () => {
    const store = createSecretKeyStore(memoryBackend());
    await store.confirm(EMAIL, KEY);
    await store.confirm('new@example.org', fakeSecretKey(2));
    await store.carry(EMAIL, 'new@example.org');
    expect((await secretKeyCandidates(store, 'new@example.org')).candidates).toEqual([fakeSecretKey(2), KEY]);
    expect((await store.find('new@example.org')).known).toBe(true);
  });
});

describe('the end of a session', () => {
  it('takes the keys the page holds, and not the word that one is in use', async () => {
    const session = createSession();
    const backend = memoryBackend();
    const store = createSecretKeyStore(backend);
    forgetKeysOnSignOut(session, store);
    await store.setShared(EMAIL, true);
    await store.confirm(EMAIL, KEY);
    session.signedIn({ email: EMAIL, userId: 'u1', deviceId: 'd1', admin: false });
    session.locked();
    expect((await store.find(EMAIL)).current).toBe(KEY);
    session.end();
    expect((await store.find(EMAIL)).current).toBeUndefined();
    expect((await store.find(EMAIL)).used).toBe(true);
  });
});

describe('the key a new record is made with', () => {
  it('is the one already sent for the address, also after a reload, else a new one', async () => {
    resetFakeCrypto();
    const backend = memoryBackend();
    const sent = fakeSecretKey(7);
    expect(await keyToMake(fakeCrypto, EMAIL, createSecretKeyStore(backend))).not.toBe(sent);
    await createSecretKeyStore(backend).pend(EMAIL, sent);
    expect(await keyToMake(fakeCrypto, EMAIL, createSecretKeyStore(backend))).toBe(sent);
    expect(await keyToMake(fakeCrypto, 'lee@example.org', createSecretKeyStore(backend))).not.toBe(sent);
  });
});

describe('storage that cannot be read', () => {
  function failing(times = Number.POSITIVE_INFINITY) {
    const backend = memoryBackend();
    let left = 0;
    const put = vi.fn(backend.put);
    const get = async (name: string) => {
      if (left > 0) {
        left -= 1;
        throw new Error('the storage is broken');
      }
      return backend.get(name);
    };
    return { backend: { ...backend, get, put }, put, fail: () => (left = times) };
  }

  it('is not taken for empty, and nothing is written over it', async () => {
    const { backend, put, fail } = failing();
    const store = createSecretKeyStore(backend);
    await store.confirm(EMAIL, KEY);
    put.mockClear();
    fail();
    await expect(store.find(EMAIL)).rejects.toBeInstanceOf(SecretKeyStoreError);
    await store.confirm(EMAIL, fakeSecretKey(2));
    await store.pend(EMAIL, fakeSecretKey(2));
    await store.dropPending(EMAIL);
    await store.setShared(EMAIL, true);
    await store.carry(EMAIL, 'new@example.org');
    expect(put).not.toHaveBeenCalled();
  });

  it('is read a second time before that is said', async () => {
    const { backend, fail } = failing(1);
    const store = createSecretKeyStore(backend);
    await store.confirm(EMAIL, KEY);
    fail();
    expect((await store.find(EMAIL)).current).toBe(KEY);
  });
});

describe('a key waiting for its answer', () => {
  it('is dropped by the tab that sent it, not by one that sent another', async () => {
    const store = createSecretKeyStore(memoryBackend());
    await store.pend(EMAIL, KEY);
    await store.pend(EMAIL, fakeSecretKey(2));
    await store.dropPending(EMAIL, KEY);
    expect((await store.find(EMAIL)).pending).toBe(fakeSecretKey(2));
    await store.dropPending(EMAIL, fakeSecretKey(2));
    expect((await store.find(EMAIL)).pending).toBeUndefined();
  });

  it.each([false, true])('is kept beside a later one and tried too (shared computer: %s)', async (shared) => {
    const backend = memoryBackend();
    const store = createSecretKeyStore(backend);
    await store.confirm(EMAIL, fakeSecretKey(3));
    await store.setShared(EMAIL, shared);
    await store.pend(EMAIL, KEY);
    await store.pend(EMAIL, fakeSecretKey(2));
    expect(await store.find(EMAIL)).toMatchObject({ pending: fakeSecretKey(2), earlier: [KEY] });
    expect((await secretKeyCandidates(store, EMAIL)).candidates).toContain(KEY);
    // The later one is refused: the earlier one waits again.
    await store.dropPending(EMAIL, fakeSecretKey(2));
    expect(await store.find(EMAIL)).toMatchObject({ pending: KEY });
    expect((await store.find(EMAIL)).earlier).toBeUndefined();
  });

  it('stays through an answer that goes without it until it has waited long enough', async () => {
    let at = 1_000_000;
    const store = createSecretKeyStore(memoryBackend(), () => crypto.subtle, () => at);
    await store.pend(EMAIL, KEY, { passwordOnly: true });
    await store.settle(EMAIL);
    expect((await store.find(EMAIL)).pending).toBe(KEY);
    at += SETTLE_AFTER_MS;
    await store.settle(EMAIL);
    expect((await store.find(EMAIL)).pending).toBeUndefined();
  });
});

describe("the account's copy of the Secret Key", () => {
  const copyOf = (key: string) => encodeB64(utf8(`sealed-sk:sk:${key.replace(/-/g, '')}`));

  beforeEach(async () => {
    resetFakeCrypto();
    await fakeCrypto.unlockV3('user-1', utf8('wrapped:user-1'), utf8('mk'), utf8('sk'), utf8('ek'));
  });

  function setup(sealedSecretKey?: string, secretKeyVersion = 2, keyVersion = 1) {
    const api = {
      accountKeys: vi.fn(async () => ({ keyVersion, ...(sealedSecretKey ? { sealedSecretKey } : {}) })),
      get: vi.fn(async () => ({ email: EMAIL, secretKeyVersion })),
      putSecretKey: vi.fn(async () => undefined),
    };
    const secretKeys = createSecretKeyStore(memoryBackend());
    const deps = {
      api,
      crypto: fakeCrypto,
      features: async () => ['secret-key'],
      secretKeys,
    } as unknown as SyncDeps;
    return { api, deps, secretKeys };
  }

  it('is opened and kept by a browser that holds no key', async () => {
    const { deps, secretKeys } = setup(copyOf(KEY));
    expect(await syncSecretKey(deps)).toBe('kept');
    expect((await secretKeys.find(EMAIL)).current).toBe(KEY);
  });

  it('never replaces the key a browser holds', async () => {
    const { deps, secretKeys } = setup(copyOf(fakeSecretKey(2)));
    await secretKeys.confirm(EMAIL, KEY);
    expect(await syncSecretKey(deps)).toBe('differs');
    expect((await secretKeys.find(EMAIL)).current).toBe(KEY);
  });

  it('that does not open is said, and no other key is made for it', async () => {
    const { deps } = setup(encodeB64(utf8('junk')));
    expect(await syncSecretKey(deps)).toBe('unreadable');
    await expect(accountSecretKey(deps, EMAIL)).rejects.toBeInstanceOf(SecretKeyCopyError);
  });

  it('that does not open counts as absent where this browser holds the key, and is written again', async () => {
    const { api, deps, secretKeys } = setup(encodeB64(utf8('junk')));
    await secretKeys.confirm(EMAIL, KEY);
    const held = { ...deps, features: async () => ['secret-key', 'prf-wrap-2'] };
    expect(await accountSecretKey(held, EMAIL)).toEqual({ key: KEY, from: 'here', differsHere: false, copyBroken: true });
    expect(await passkeyWrapKey(held, EMAIL)).toBe(KEY);
    await keepSecretKey(deps as unknown as KeepDeps, EMAIL, KEY, 'proof');
    expect(api.putSecretKey).toHaveBeenCalledWith({ sealedSecretKey: copyOf(KEY), keyVersion: 1, proof: 'proof' });
    // No other key takes its place.
    await expect(keepSecretKey(deps as unknown as KeepDeps, EMAIL, fakeSecretKey(2))).rejects.toBeInstanceOf(
      SecretKeyReplaceError,
    );
  });

  it('that does not open gets no key at all where this browser holds none', async () => {
    const { api, deps } = setup(encodeB64(utf8('junk')));
    expect(await passkeyWrapKey({ ...deps, features: async () => ['prf-wrap-2'] }, EMAIL)).toBeUndefined();
    await expect(keepSecretKey(deps as unknown as KeepDeps, EMAIL, KEY)).rejects.toBeInstanceOf(SecretKeyCopyError);
    expect(api.putSecretKey).not.toHaveBeenCalled();
  });

  it('is handed to a server that has none, but not to one that does not keep it', async () => {
    const { api, deps, secretKeys } = setup();
    await secretKeys.confirm(EMAIL, KEY);
    expect(await syncSecretKey({ ...deps, features: async () => [] })).toBe('none');
    expect(api.putSecretKey).not.toHaveBeenCalled();
    expect(await syncSecretKey(deps)).toBe('kept');
    expect(api.putSecretKey).toHaveBeenCalledWith({ sealedSecretKey: expect.any(String), keyVersion: 1 });
  });

  it('is said as not known, and kept waiting, when handing it over gets no clear answer', async () => {
    const { api, deps, secretKeys } = setup();
    api.putSecretKey.mockRejectedValueOnce(new ApiError(504, undefined));
    await expect(keepSecretKey(deps as unknown as KeepDeps, EMAIL, KEY)).rejects.toBeInstanceOf(KeyWriteUnknownError);
    expect((await secretKeys.find(EMAIL)).pending).toBe(KEY);
  });

  it('is not replaced by handing the server another key', async () => {
    const { api, deps, secretKeys } = setup(copyOf(fakeSecretKey(2)));
    await expect(keepSecretKey(deps as unknown as KeepDeps, EMAIL, KEY)).rejects.toBeInstanceOf(SecretKeyReplaceError);
    expect(api.putSecretKey).not.toHaveBeenCalled();
    expect((await secretKeys.find(EMAIL)).pending).toBeUndefined();
  });

  it('takes the place of the key held here only when it is of a later key version', async () => {
    const same = setup(copyOf(fakeSecretKey(2)), 2, 1);
    await same.secretKeys.confirm(EMAIL, KEY, 1);
    expect(await syncSecretKey(same.deps)).toBe('differs');
    expect((await same.secretKeys.find(EMAIL)).current).toBe(KEY);

    // A number the server names, above the keys the copy opened under, moves nothing.
    const named = setup(copyOf(fakeSecretKey(2)), 2, 9);
    await named.secretKeys.confirm(EMAIL, KEY, 1);
    expect(await syncSecretKey(named.deps)).toBe('differs');

    setFakeKeyVersion(2);
    const later = setup(copyOf(fakeSecretKey(2)), 2, 2);
    await later.secretKeys.confirm(EMAIL, KEY, 1);
    expect(await syncSecretKey(later.deps)).toBe('replaced');
    expect(await later.secretKeys.find(EMAIL)).toMatchObject({ current: fakeSecretKey(2), version: 2 });
    expect(await syncSecretKey(later.deps)).toBe('kept');
  });

  it('wins over a key that has waited long enough for its answer, not over one just sent', async () => {
    const { deps, secretKeys } = setup(copyOf(fakeSecretKey(2)));
    const now = vi.spyOn(Date, 'now').mockReturnValue(1_000_000);
    await secretKeys.pend(EMAIL, KEY);
    expect(await accountSecretKey(deps, EMAIL)).toEqual({ key: fakeSecretKey(2), from: 'account', differsHere: false });
    expect(await secretKeys.find(EMAIL)).toMatchObject({ current: fakeSecretKey(2), pending: KEY });
    now.mockReturnValue(1_000_000 + SETTLE_AFTER_MS);
    await accountSecretKey(deps, EMAIL);
    expect((await secretKeys.find(EMAIL)).pending).toBeUndefined();
    now.mockRestore();
  });

  it('is what is shown where the browser holds another key, which stays', async () => {
    const { deps, secretKeys } = setup(copyOf(fakeSecretKey(2)));
    await secretKeys.confirm(EMAIL, KEY);
    expect(await accountSecretKey(deps, EMAIL)).toEqual({ key: fakeSecretKey(2), from: 'account', differsHere: true });
    expect((await secretKeys.find(EMAIL)).current).toBe(KEY);
  });

  it('can be handed back without changing what this browser holds', async () => {
    const { api, deps, secretKeys } = setup(copyOf(fakeSecretKey(2)));
    await secretKeys.confirm(EMAIL, KEY);
    await keepSecretKey(deps as unknown as KeepDeps, EMAIL, fakeSecretKey(2), undefined, { here: false });
    expect(api.putSecretKey).toHaveBeenCalled();
    expect(await secretKeys.find(EMAIL)).toMatchObject({ current: KEY });
    expect((await secretKeys.find(EMAIL)).pending).toBeUndefined();
  });

  it('for a passkey is the one the account keeps now, and none where the server takes no new copy', async () => {
    setFakeKeyVersion(2);
    const { deps, secretKeys } = setup(copyOf(fakeSecretKey(2)), 2, 2);
    await secretKeys.confirm(EMAIL, KEY, 1);
    const features = async () => ['prf-wrap-2'];
    expect(await passkeyWrapKey({ ...deps, features }, EMAIL)).toBe(fakeSecretKey(2));
    expect((await secretKeys.find(EMAIL)).current).toBe(KEY);
    expect(await passkeyWrapKey({ ...deps, features: async () => [] }, EMAIL)).toBeUndefined();
  });

  it('for a passkey is none while this browser holds another of the same version', async () => {
    const { deps, secretKeys } = setup(copyOf(fakeSecretKey(2)));
    await secretKeys.confirm(EMAIL, KEY, 1);
    await expect(passkeyWrapKey({ ...deps, features: async () => ['prf-wrap-2'] }, EMAIL)).rejects.toBeInstanceOf(
      SecretKeyDiffersError,
    );
  });
});
