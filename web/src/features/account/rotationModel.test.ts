import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createApi } from '@/api/client';
import { ApiError, NetworkError, SessionRenewedError } from '@/api/errors';
import type { InstallRequest, RotationPlanDto, StagedItemDto } from '@/api/rotation';
import type { ItemDto } from '@/api/types';
import { createSession } from '@/app/session';
import { startSessionCheck } from '@/app/sessionCheck';
import { passwordLogin } from '@/features/auth/signIn';
import { type SecretKeyStore, createSecretKeyStore, memoryBackend } from '@/features/secretKey/store';
import { encodeB64, fromUtf8, utf8 } from '@/lib/b64url';
import { unsureNotes } from '@/lib/unsureNotes';
import { makeBundleB64 } from '@/test/bundles';
import { problem } from '@/test/render';
import { crypto as fakeCrypto, fakeCalls, resetFakeCrypto } from '@/test/fake-crypto';
import { SecretKeyRequiredError } from '@/lib/errors';
import type { UnsureNotes } from '@/lib/unsureNotes';
import { PasskeyError } from '@/lib/passkey';
import { registerLocalStore } from '@/local/registry';
import {
  RotationBlockedError,
  RotationCancelled,
  RotationPasswordError,
  RotationPendingError,
  RotationProofSpentError,
  RotationSupersededError,
  RotationUnknownError,
  type RotationDeps,
  recoveryKeyIn,
  readdPasskeyUnlock,
  rotateKeys,
  rotationSession,
} from './rotationModel';
import { verifiedRotationContacts } from './useRotateKeys';

const USER = '00000000-0000-4000-8000-000000000001';
const DEVICE = '00000000-0000-4000-8000-0000000000d1';
const EMAIL = 'sam@example.org';
const secretKey = (n: number) => ['KL2', ...Array<string>(10).fill('00000'), String(n).padStart(5, '0')].join('-');
const OWNER = `user:${USER}`;

function plan(overrides: Partial<RotationPlanDto> = {}): RotationPlanDto {
  return {
    keyVersion: 1,
    hasPassword: true,
    publicBundle: 'YnVuZGxl',
    kit: null,
    passkeys: [],
    deviceCopies: [],
    emergency: [],
    asContact: [],
    recovery: [],
    sends: [],
    items: { count: 2 },
    spaces: 0,
    previousKeys: null,
    ...overrides,
  };
}

function item(id: string, revision: number): ItemDto {
  return {
    id,
    owner: OWNER,
    kind: 'login',
    format: 'kem1',
    revision,
    keyVersion: 1,
    ciphertext: encodeB64(utf8(JSON.stringify([id, OWNER, 'login', revision, '{"name":"x"}']))),
    itemKey: encodeB64(utf8('item-key')),
  };
}

const A = '00000000-0000-4000-8000-00000000000a';
const B = '00000000-0000-4000-8000-00000000000b';

function incomplete(): ApiError {
  return new ApiError(409, { type: 'urn:kemlock:problem:rotation-incomplete', title: 'changed' } as never);
}

/** The server's refusal of a proof that ran out. */
function refused(): ApiError {
  return new ApiError(400, { type: 'urn:kemlock:problem:invalid-request', title: 'bad', detail: 'the code is wrong' } as never);
}

function setup(overrides: { plans?: RotationPlanDto[]; pages?: ItemDto[][]; install?: () => Promise<unknown> } = {}) {
  const plans = overrides.plans ?? [plan()];
  const pages = overrides.pages ?? [[item(A, 1), item(B, 3)]];
  const staged: Array<{ rotationId: string; toVersion: number; ids: string[]; bytes: number }> = [];
  const stagedItems: StagedItemDto[] = [];
  const installs: InstallRequest[] = [];
  let planCalls = 0;
  let syncCalls = 0;
  const api = {
    plan: vi.fn(async () => plans[Math.min(planCalls++, plans.length - 1)] as RotationPlanDto),
    stage: vi.fn(
      async (request: {
        rotationId: string;
        toVersion: number;
        items: StagedItemDto[];
      }) => {
      stagedItems.push(...request.items);
      staged.push({
        rotationId: request.rotationId,
        toVersion: request.toVersion,
        ids: request.items.map((i) => i.id),
        bytes: request.items.reduce((sum, i) => sum + i.ciphertext.length + i.itemKey.length, 0),
      });
      return { staged: request.items.length };
    }),
    abandon: vi.fn(async () => undefined),
    install: vi.fn(async (request: InstallRequest) => {
      installs.push(request);
      if (overrides.install) return (await overrides.install()) as never;
      return { keyVersion: 2, tokens: null };
    }),
    finishSpaces: vi.fn(async () => undefined),
    prelogin: vi.fn(async () => ({ memoryKib: 65536, iterations: 3, parallelism: 4, salt: encodeB64(new Uint8Array(16)) })),
    opaqueStart: vi.fn(async () => ({ response: encodeB64(utf8('resp')), loginState: 'state' })),
    sync: vi.fn(async () => {
      const page = pages[Math.min(syncCalls++, pages.length - 1)] ?? [];
      return { notModified: false as const, page: { items: page, cursor: 'c', more: false } };
    }),
  };
  const secretKeys = createSecretKeyStore(memoryBackend());
  const deps: RotationDeps = {
    secretKeys,
    api: api as unknown as RotationDeps['api'],
    sends: { list: vi.fn(async () => []) },
    crypto: fakeCrypto,
    userId: USER,
    deviceId: DEVICE,
    randomBytes: (n) => new Uint8Array(n).fill(7),
  };
  return { api, deps, staged, installs, stagedItems, secretKeys };
}

describe('rotateKeys', () => {
  beforeEach(async () => {
    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  });

  it('moves every item, stages them, proves the password and installs once', async () => {
    const { api, deps, staged, installs } = setup();
    const progress: string[] = [];
    const result = await rotateKeys(deps, { email: 'sam@example.org', password: 'correct horse', makeKit: true }, (p) =>
      progress.push(`${p.phase}:${p.done}/${p.total}`),
    );

    expect(result).toMatchObject({ keyVersion: 2, kit: { kitId: 'NEWKIT22' } });
    // The fingerprint of the new public key, which the person compares afterwards.
    expect(result.fingerprint).toBe(await fakeCrypto.fingerprint(utf8(`bundle:${USER}:v2`)));
    expect(result.kit?.pieces).toHaveLength(3);
    expect(staged).toHaveLength(1);
    expect(staged[0]?.ids.sort()).toEqual([A, B]);
    expect(staged[0]?.toVersion).toBe(2);
    expect(installs).toHaveLength(1);
    const request = installs[0];
    expect(request).toMatchObject({
      fromVersion: 1,
      toVersion: 2,
      loginState: 'state',
      kit: { kitId: 'NEWKIT22' },
      dropKit: false,
      spacesHandled: false,
    });
    expect(request?.rotationId).toBe(staged[0]?.rotationId);
    expect(fromUtf8(decodeWrapped(request?.wrappedRootKey))).toContain('wrapped:v2');
    expect(result.rewritten.map((i) => [i.id, i.revision, i.keyVersion]).sort()).toEqual([
      [A, 2, 2],
      [B, 4, 2],
    ]);
    expect(progress).toContain('items:2/2');
    // There are none: "0 of 0" says nothing
    expect(progress.filter((p) => p.startsWith('sends'))).toEqual([]);
    expect(progress.at(-1)).toBe('done:1/1');
    expect(api.abandon).not.toHaveBeenCalled();
    // The worker started, moved, and committed; it never aborted.
    expect(fakeCalls).toContain('rotationStart');
    expect(fakeCalls.filter((call) => call === 'rotationResealItem')).toHaveLength(2);
    expect(fakeCalls.indexOf('rotationCommit')).toBeGreaterThan(fakeCalls.indexOf('rotationWrapPassword'));
    expect(fakeCalls).not.toContain('rotationAbort');
  });

  it('signs each item it moves as a write of the account, by the new keys, and lists it signed', async () => {
    const { deps, stagedItems } = setup();
    const result = await rotateKeys(deps, { email: 'sam@example.org', password: 'correct horse', makeKit: false });
    expect(stagedItems).toHaveLength(2);
    for (const entry of stagedItems) {
      expect(entry.writer).toBe(USER);
      expect(entry.writerKeyVersion).toBe(2);
      expect(entry.writeSignature).toBeTruthy();
    }
    // What the keeper lists next carries the same signatures.
    expect(result.rewritten.map((i) => [i.writer, i.writerKeyVersion])).toEqual([
      [USER, 2],
      [USER, 2],
    ]);
    expect(result.rewritten.every((i) => i.writeSignature)).toBe(true);
  });

  it('always makes a new Recovery Kit for an account with no password', async () => {
    const { deps, installs } = setup({ plans: [plan({ hasPassword: false })] });
    const result = await rotateKeys(deps, { email: 'sam@example.org', password: '', makeKit: false });
    expect(installs[0]?.kit?.kitId).toBe('NEWKIT22');
    expect(result.kit?.pieces).toHaveLength(3);
  });

  it('asks for a new proof, and does not retry with the one it used, when the account changed', async () => {
    const { deps, api } = setup({
      install: async () => {
        throw incomplete();
      },
    });
    await expect(
      rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false, proof: '123456' }),
    ).rejects.toBeInstanceOf(RotationProofSpentError);
    expect(api.install).toHaveBeenCalledTimes(1);
    expect(api.abandon).toHaveBeenCalled();
  });

  it('installs nothing until the new Recovery Kit is confirmed saved', async () => {
    const { deps, api } = setup({});
    const confirmKit = vi.fn(async (_kit: { pieces: string[] }): Promise<false> => false);
    await expect(
      rotateKeys({ ...deps, confirmKit }, { email: 'sam@example.org', password: 'pw', makeKit: true }),
    ).rejects.toBeInstanceOf(RotationCancelled);
    expect(confirmKit.mock.calls[0]?.[0].pieces.length).toBeGreaterThan(0);
    expect(api.install).not.toHaveBeenCalled();
    expect(api.abandon).toHaveBeenCalled();

    const yes = setup({});
    await rotateKeys(
      { ...yes.deps, confirmKit: async () => ({}) },
      { email: 'sam@example.org', password: 'pw', makeKit: true },
    );
    expect(yes.api.install).toHaveBeenCalledTimes(1);
  });

  it('installs with the proof given beside the saved kit, and asks again beside the same kit when it ran out', async () => {
    let calls = 0;
    const { deps, installs } = setup({
      install: async () => {
        if (calls++ === 0) throw refused();
        return { keyVersion: 2, tokens: null };
      },
    });
    const proofs = ['111111', '222222'];
    const seen: Array<{ pieces: string[]; refused?: unknown }> = [];
    const result = await rotateKeys(
      {
        ...deps,
        confirmKit: async (kit) => {
          seen.push(kit);
          return { proof: proofs[seen.length - 1] as string };
        },
      },
      { email: 'sam@example.org', password: 'pw', makeKit: true },
    );
    expect(installs.map((request) => request.proof)).toEqual(proofs);
    expect(seen).toHaveLength(2);
    expect(seen[0]?.refused).toBeUndefined();
    expect(seen[1]?.refused).toBeInstanceOf(ApiError);
    expect(seen[1]?.pieces).toEqual(seen[0]?.pieces);
    expect(installs[1]?.kit).toEqual(installs[0]?.kit);
    expect(result.kit?.pieces).toEqual(seen[0]?.pieces);
  });

  it('says it is not known whether the keys were rotated when the answer to a new kit\'s install is lost', async () => {
    const { deps } = setup({
      install: async () => {
        throw new NetworkError(new Error('offline'));
      },
    });
    await expect(
      rotateKeys({ ...deps, confirmKit: async () => ({}) }, { email: 'sam@example.org', password: 'pw', makeKit: true }),
    ).rejects.toBeInstanceOf(RotationUnknownError);
  });

  it('sends the list of the items it moved with the install, signed by the new keys', async () => {
    const { deps, api } = setup({});
    const manifest = vi.fn(async (_items: ItemDto[]) => new Uint8Array([1, 2, 3]));
    await rotateKeys({ ...deps, manifest }, { email: 'sam@example.org', password: 'pw', makeKit: false });

    expect(manifest.mock.calls[0]?.[0].length).toBeGreaterThan(0);
    const request = api.install.mock.calls[0]?.[0];
    expect(request?.manifest?.manifest).toBe(encodeB64(new Uint8Array([1, 2, 3])));
    expect(request?.manifest?.signature).toBeTruthy();
  });

  it('hands the new kit over as soon as the server has the keys, before they are made the account\'s', async () => {
    const seen: Array<string | undefined> = [];
    const failing = {
      ...fakeCrypto,
      rotationCommit: vi.fn(async () => Promise.reject(new Error('the worker failed'))),
    };
    const { deps } = setup();
    await expect(
      rotateKeys(
        { ...deps, crypto: failing, onInstalled: ({ kit }) => seen.push(kit?.kitId) },
        { email: 'sam@example.org', password: 'pw', makeKit: true },
      ),
    ).rejects.toThrow('the worker failed');
    // The pieces were given before the commit that failed.
    expect(seen).toEqual(['NEWKIT22']);
  });

  it('starts nothing while the last replacement is not finished', async () => {
    const { deps, api } = setup({ plans: [plan({ previousKeys: { keyVersion: 1, sealed: 'c2VhbGVk' } })] });
    await expect(
      rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false }),
    ).rejects.toBeInstanceOf(RotationPendingError);
    expect(fakeCalls).not.toContain('rotationStart');
    expect(api.stage).not.toHaveBeenCalled();
  });

  it('forgets the previous keys where nothing is left to move to the new ones', async () => {
    const { deps } = setup();
    await rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false });
    expect(fakeCalls.indexOf('previousKeysForget')).toBeGreaterThan(fakeCalls.indexOf('rotationCommit'));
  });

  it('says a federated account is not rotated here, before the worker starts', async () => {
    const { deps, api } = setup();
    api.plan.mockRejectedValue(
      new ApiError(409, { type: 'urn:kemlock:problem:rotation-federated', title: 'federated' } as never),
    );
    await expect(
      rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false }),
    ).rejects.toMatchObject({ reason: 'federated' });
    expect(fakeCalls).not.toContain('rotationStart');
  });

  it('names a Send made while the items were moved, by reading and moving the Sends again each round', async () => {
    let attempts = 0;
    const { deps, installs } = setup({
      install: async () => {
        attempts += 1;
        if (attempts === 1) throw incomplete();
        return { keyVersion: 2, tokens: null };
      },
    });
    const send = (id: string) => ({ id, kind: 'text', sealedKey: encodeB64(utf8('key')), meta: encodeB64(utf8('meta')) });
    const list = vi
      .fn()
      .mockResolvedValueOnce([send('s1')])
      .mockResolvedValue([send('s1'), send('s2')]);
    await rotateKeys(
      { ...deps, sends: { list } as never },
      { email: 'sam@example.org', password: 'pw', makeKit: false },
    );
    expect(installs.map((request) => request.sends?.map((s) => s.id))).toEqual([['s1'], ['s1', 's2']]);
  });

  it('keeps every staging request under the body limit, however large the items', async () => {
    const big = (id: string) => {
      const base = item(id, 1);
      return {
        ...base,
        ciphertext: encodeB64(utf8(JSON.stringify([id, OWNER, 'login', 1, 'x'.repeat(700_000)]))),
      };
    };
    const ids = [A, B, '00000000-0000-4000-8000-00000000000c'];
    const { deps, staged } = setup({ pages: [ids.map(big)] });
    await rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false });
    // Each item is about 0.93 MB encoded: two would pass 1.2 MB, so each goes alone.
    expect(staged.map((request) => request.ids.length)).toEqual([1, 1, 1]);
    for (const request of staged) expect(request.bytes).toBeLessThanOrEqual(1_200_000);
  });

  it('seals again what this browser keeps for the account, after the install and before the new keys are committed', async () => {
    const order: string[] = [];
    const moved: string[] = [];
    const remove = registerLocalStore({
      name: 'test-store',
      resealAll: async (account, reseal) => {
        order.push(`reseal:${account}:${fakeCalls.includes('rotationCommit') ? 'after' : 'before'}`);
        moved.push(await reseal('anchor/one', 'v1:kept'));
      },
    });
    try {
      const { api, deps } = setup();
      api.install.mockImplementation(async () => {
        order.push('install');
        return { keyVersion: 2, tokens: null };
      });
      await rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false });
      expect(order).toEqual(['install', `reseal:${USER}:before`]);
      expect(moved).toEqual(['v2:kept']);
      expect(fakeCalls.indexOf('rotationResealLocal')).toBeLessThan(fakeCalls.indexOf('rotationCommit'));
    } finally {
      remove();
    }
  });

  it('does not seal again what this browser keeps when the install fails', async () => {
    const reseal = vi.fn(async () => undefined);
    const remove = registerLocalStore({ name: 'test-store', resealAll: reseal });
    try {
      const { deps } = setup({
        install: async () => {
          throw new ApiError(500, { type: 'urn:kemlock:problem:internal', title: 'no' } as never);
        },
      });
      // A 500 doesn't say whether the keys were replaced.
      await expect(rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false })).rejects.toBeInstanceOf(
        RotationUnknownError,
      );
      expect(reseal).not.toHaveBeenCalled();
      // With no new kit or Secret Key, the sign-in names nothing to keep.
      expect(unsureNotes.all()).toContainEqual({ email: 'sam@example.org', what: 'vaultKeyPlain' });
    } finally {
      unsureNotes.clear('sam@example.org');
      remove();
    }
  });

  it('keeps the session through a check and a refused renewal between the install and the new keys', async () => {
    const soon = Date.now() + 600_000;
    const answered = { userId: USER, deviceId: DEVICE, admin: false } as const;
    const stored = new Map<string, string>();
    const storage = {
      getItem: (key: string) => stored.get(key) ?? null,
      setItem: (key: string, value: string) => void stored.set(key, value),
      removeItem: (key: string) => void stored.delete(key),
    };
    const seal = {
      seal: async (_tab: string, _account: string, _device: string, text: string) => text,
      open: async (_tab: string, _account: string, _device: string, text: string) => text,
      reset: async () => undefined,
    };
    const page = createSession({ storage, seal });
    page.signedIn({ email: 'sam@example.org', ...answered });
    page.unlocked();
    page.tokenStore.set({ access: 'old', refresh: 'old-refresh', accessExpiresAt: soon, refreshExpiresAt: soon });

    // The server has the new keys: it refuses the old access token and the old refresh token.
    const ended = vi.fn(() => page.end());
    const client = createApi({
      origin: 'https://vault.example.org',
      tokens: page.tokenStore,
      dpop: async () => 'proof',
      fetch: async () => problem(401, 'session-ended', {}, { 'WWW-Authenticate': 'DPoP error="invalid_token"' }),
      onSessionEnded: ended,
    });
    const stop = startSessionCheck({ open: () => true, ping: () => client.accountKeys() });
    let reloaded: string | undefined;
    const remove = registerLocalStore({
      name: 'test-store',
      resealAll: async () => {
        // Inside the gap: the minute's check, and another call, both refused.
        window.dispatchEvent(new Event('focus'));
        await expect(client.accountKeys()).rejects.toBeInstanceOf(ApiError);
        expect(page.tokenStore.get()?.access).toBe('old');
        // And what a reload here takes back.
        page.leaving();
        const next = createSession({ storage: { ...storage, removeItem: () => undefined }, seal, navigationType: () => 'reload' });
        await next.restore();
        reloaded = next.tokenStore.get()?.access;
      },
    });
    try {
      const { api, deps } = setup();
      api.install.mockImplementation(async () => ({
        keyVersion: 2,
        tokens: {
          accessToken: 'new',
          refreshToken: 'new-refresh',
          tokenType: 'DPoP',
          expiresIn: 600,
          refreshExpiresIn: 600,
          ...answered,
        },
      }) as never);
      await rotateKeys(
        { ...deps, session: rotationSession(client, page) },
        { email: 'sam@example.org', password: 'pw', makeKit: false },
      );
      expect(ended).not.toHaveBeenCalled();
      expect(page.getState().status).toBe('unlocked');
      expect(reloaded).toBe('new');
      expect(page.tokenStore.get()?.access).toBe('new');
      // The hold is let go: a session ended later is ended.
      await expect(client.accountKeys()).rejects.toBeInstanceOf(ApiError);
      expect(ended).toHaveBeenCalledOnce();
    } finally {
      stop();
      remove();
    }
  });

  it('removes what it cannot re-wrap and says how much', async () => {
    const withWraps = plan({
      kit: { kitId: 'OLDKITID' },
      passkeys: [{ id: 'p1', credentialId: 'Y3JlZA' }],
      emergency: [{ id: 'g1', state: 'confirmed', granteeId: null, granteeEmail: null, granteeBundle: null }],
      recovery: [{ space: 's1', keySeq: 4 }],
      deviceCopies: [{ deviceId: DEVICE }],
    });
    const { deps, installs } = setup({ plans: [withWraps] });
    const result = await rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false });
    expect(installs[0]).toMatchObject({
      dropKit: true,
      dropPasskeys: ['p1'],
      dropEmergency: ['g1'],
      dropRecovery: ['s1'],
      deviceCopy: { protection: 'web-crypto' },
    });
    expect(installs[0]?.kit).toBeUndefined();
    expect(result.removed).toEqual({ passkeys: [{ id: 'p1', credentialId: 'Y3JlZA' }], emergency: 1, recovery: 1 });
    expect(result.kit).toBeNull();
  });

  it('seals the new root key to a contact whose signed bundle the person compared, and only to that one', async () => {
    const GRANTEE = '00000000-0000-4000-8000-0000000000c1';
    const OTHER = '00000000-0000-4000-8000-0000000000c2';
    const bundle = makeBundleB64(GRANTEE);
    const swapped = makeBundleB64(GRANTEE, 1, 0x33);
    const validSig = encodeB64(utf8('sig'));
    const grant = (
      id: string,
      granteeId: string,
      granteeBundle: string,
      granteeBundleSignature: string | null = validSig,
    ) => ({
      id,
      state: 'confirmed',
      granteeId,
      granteeEmail: `${id}@example.org`,
      granteeBundle,
      granteeBundleSignature,
    });
    const held = plan({
      emergency: [
        grant('kept', GRANTEE, bundle),
        grant('swapped', GRANTEE, swapped),
        grant('unseen', OTHER, bundle),
        grant('wrong-account', OTHER, makeBundleB64(GRANTEE)),
        grant('unsigned', GRANTEE, bundle, null),
        grant('self', USER, makeBundleB64(USER)),
      ],
    });
    const { deps, installs } = setup({ plans: [held] });
    const result = await rotateKeys(deps, {
      email: 'sam@example.org',
      password: 'pw',
      makeKit: false,
      // The person compared `bundle` for `kept`, the old bundle for `swapped`, nothing for
      // `unseen`, a wrong-account bundle, an unsigned bundle, and their own account's bundle.
      emergencyKeep: {
        kept: bundle,
        swapped: bundle,
        'wrong-account': makeBundleB64(GRANTEE),
        unsigned: bundle,
        self: makeBundleB64(USER),
      },
    });
    const request = installs[0];
    expect(request?.emergency?.map((box) => box.id)).toEqual(['kept']);
    expect(request?.dropEmergency?.sort()).toEqual(['self', 'swapped', 'unseen', 'unsigned', 'wrong-account']);
    expect(fakeCalls.filter((call) => call === 'rotationSealEmergencyKey')).toHaveLength(1);
    expect(result.removed.emergency).toBe(5);
  });

  it('refuses to seal the new root key when an emergency contact bundle signature fails verification', async () => {
    const GRANTEE = '00000000-0000-4000-8000-0000000000c1';
    const bundle = makeBundleB64(GRANTEE);
    const held = plan({
      emergency: [
        {
          id: 'forged',
          state: 'confirmed',
          granteeId: GRANTEE,
          granteeEmail: 'forged@example.org',
          granteeBundle: bundle,
          granteeBundleSignature: encodeB64(utf8('bad-sig')),
        },
      ],
    });
    const { deps } = setup({ plans: [held] });
    await expect(
      rotateKeys(deps, {
        email: 'sam@example.org',
        password: 'pw',
        makeKit: false,
        emergencyKeep: { forged: bundle },
      }),
    ).rejects.toThrow('invalid');
  });

  it('gives a fingerprint only for an emergency contact whose bundle self-signature verifies', async () => {
    const GRANTEE = '00000000-0000-4000-8000-0000000000c1';
    const OTHER = '00000000-0000-4000-8000-0000000000c2';
    const validBundle = makeBundleB64(GRANTEE);
    const validSig = encodeB64(utf8('sig'));
    const contacts = await verifiedRotationContacts(
      [
        {
          id: 'good',
          state: 'confirmed',
          granteeId: GRANTEE,
          granteeEmail: 'good@example.org',
          granteeBundle: validBundle,
          granteeBundleSignature: validSig,
        },
        {
          id: 'no-sig',
          state: 'confirmed',
          granteeId: OTHER,
          granteeEmail: 'nosig@example.org',
          granteeBundle: makeBundleB64(OTHER),
          granteeBundleSignature: null,
        },
        {
          id: 'bad-sig',
          state: 'confirmed',
          granteeId: OTHER,
          granteeEmail: 'badsig@example.org',
          granteeBundle: makeBundleB64(OTHER),
          granteeBundleSignature: encodeB64(utf8('forged')),
        },
        {
          id: 'wrong-account',
          state: 'confirmed',
          granteeId: OTHER,
          granteeEmail: 'wrong@example.org',
          granteeBundle: validBundle,
          granteeBundleSignature: validSig,
        },
        {
          id: 'self',
          state: 'confirmed',
          granteeId: USER,
          granteeEmail: 'self@example.org',
          granteeBundle: makeBundleB64(USER),
          granteeBundleSignature: validSig,
        },
      ],
      USER,
      fakeCrypto,
    );
    // Every grant is listed, so the person sees which ones the rotation removes.
    expect(contacts.map((c) => c.id)).toEqual(['good', 'no-sig', 'bad-sig', 'wrong-account', 'self']);
    expect(contacts[0]?.fingerprint).toBeTruthy();
    for (const contact of contacts.slice(1)) {
      expect(contact, contact.id).toMatchObject({ bundle: null, fingerprint: null });
    }
  });

  it('gives a fingerprint for an emergency contact whose account signs with sig2', async () => {
    const GRANTEE = '00000000-0000-4000-8000-0000000000c1';
    const bundle = makeBundleB64(GRANTEE, 1, 0x11, 'sig2');
    const contacts = await verifiedRotationContacts(
      [
        {
          id: 'good',
          state: 'confirmed',
          granteeId: GRANTEE,
          granteeEmail: 'good@example.org',
          granteeBundle: bundle,
          granteeBundleSignature: encodeB64(utf8('sig')),
        },
      ],
      USER,
      fakeCrypto,
    );
    expect(contacts[0]?.bundle).toBe(bundle);
    expect(contacts[0]?.fingerprint).toBeTruthy();
  });

  it('seals a recovery enrolment to the key a verified chain gives, and removes the others', async () => {
    const held = plan({
      recovery: [
        { space: '00000000-0000-4000-8000-0000000000e1', keySeq: 4 },
        { space: '00000000-0000-4000-8000-0000000000e2', keySeq: 9 },
      ],
    });
    const { deps, installs } = setup({ plans: [held] });
    const recoveryKeys = vi.fn(async (space: string) =>
      space.endsWith('e1') ? new Uint8Array(1600).fill(5) : undefined,
    );
    const result = await rotateKeys(
      { ...deps, recoveryKeys },
      { email: 'sam@example.org', password: 'pw', makeKit: false },
    );
    expect(installs[0]?.recovery).toEqual([
      { space: '00000000-0000-4000-8000-0000000000e1', keySeq: 4, box: expect.any(String) },
    ]);
    expect(installs[0]?.dropRecovery).toEqual(['00000000-0000-4000-8000-0000000000e2']);
    expect(recoveryKeys).toHaveBeenCalledWith('00000000-0000-4000-8000-0000000000e1', 4);
    expect(result.removed.recovery).toBe(1);
  });

  it('takes a space’s recovery key from the chain only for the record the enrolment names', () => {
    const view = { recoveryKey: 'AQID', recoveryKeySeq: 4 };
    expect(recoveryKeyIn(view, 4)).toEqual(new Uint8Array([1, 2, 3]));
    expect(recoveryKeyIn(view, 5)).toBeUndefined();
    expect(recoveryKeyIn({}, 4)).toBeUndefined();
  });

  it('asks nothing of a password an account without one does not have', async () => {
    const { api, deps, installs } = setup({ plans: [plan({ hasPassword: false })] });
    await rotateKeys(deps, { email: 'sam@example.org', password: '', makeKit: false });
    expect(api.prelogin).not.toHaveBeenCalled();
    expect(installs[0]?.loginState).toBeUndefined();
    expect(installs[0]?.wrappedRootKey).toBeUndefined();
  });

  it('refuses an account that is in a space before the worker starts', async () => {
    const { deps, api } = setup({ plans: [plan({ spaces: 2 })] });
    await expect(rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false })).rejects.toBeInstanceOf(
      RotationBlockedError,
    );
    expect(fakeCalls).not.toContain('rotationStart');
    expect(api.stage).not.toHaveBeenCalled();
  });

  it('stages what changed and installs again when the server says the account changed', async () => {
    let attempts = 0;
    const { deps, staged, installs } = setup({
      pages: [[item(A, 1), item(B, 3)], [item(A, 2), item(B, 3)]],
      install: async () => {
        attempts += 1;
        if (attempts === 1) throw incomplete();
        return { keyVersion: 2, tokens: null };
      },
    });
    const result = await rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false });
    expect(result.keyVersion).toBe(2);
    expect(installs).toHaveLength(2);
    // The item that moved on is listed at the revision it was staged again at.
    expect(result.rewritten.find((i) => i.id === A)?.revision).toBe(3);
    // Only the item that moved on is staged again.
    expect(staged.map((s) => s.ids)).toEqual([[A, B], [A]]);
    expect(fakeCalls.filter((call) => call === 'rotationCommit')).toHaveLength(1);
  });

  it('gives up after five rounds and leaves the account as it was', async () => {
    const { deps, api } = setup({
      install: async () => {
        throw incomplete();
      },
    });
    await expect(rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false })).rejects.toBeInstanceOf(
      ApiError,
    );
    expect(api.install).toHaveBeenCalledTimes(5);
    expect(api.abandon).toHaveBeenCalled();
    expect(fakeCalls).toContain('rotationAbort');
    expect(fakeCalls).not.toContain('rotationCommit');
  });

  it('says a wrong password before anything is made or asked of the person', async () => {
    const { deps, api } = setup();
    const failing = { ...fakeCrypto, opaqueLoginFinish: vi.fn(async () => Promise.reject(new Error('no'))) };
    const confirmKit = vi.fn(async () => ({}));
    await expect(
      rotateKeys({ ...deps, crypto: failing, confirmKit }, { email: 'sam@example.org', password: 'nope', makeKit: true }),
    ).rejects.toBeInstanceOf(RotationPasswordError);
    expect(fakeCalls).not.toContain('rotationStart');
    expect(confirmKit).not.toHaveBeenCalled();
    expect(api.stage).not.toHaveBeenCalled();
    expect(api.install).not.toHaveBeenCalled();
  });

  it('does not read a 401 at the install as a refusal', async () => {
    const { deps } = setup({
      install: async () => {
        throw new ApiError(401, { type: 'urn:kemlock:problem:unauthorized', title: 'no' } as never);
      },
    });
    await expect(rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false })).rejects.toBeInstanceOf(
      RotationUnknownError,
    );
  });

  it('proves a password that goes with a Secret Key and wraps the new root key with both', async () => {
    const { deps, installs } = setup();

    const result = await rotateKeys(deps, {
      email: EMAIL,
      password: 'correct horse',
      secretKey: secretKey(1),
      makeKit: false,
    });

    expect(result.keyVersion).toBe(2);
    expect(installs).toHaveLength(1);
    expect(fromUtf8(decodeWrapped(installs[0]?.wrappedRootKey))).toContain('wrapped-v3:v2:');
    // A server that doesn't list `secret-key` is not sent the copy.
    expect(installs[0]?.sealedSecretKey).toBeUndefined();
    expect(fakeCalls).toContain('derive2skdAuthSecretV3');
    expect(fakeCalls).not.toContain('rotationWrapPassword');
    expect(fakeCalls.indexOf('rotationCommit')).toBeGreaterThan(fakeCalls.indexOf('rotationWrapPasswordV3'));
  });

  it('seals the copy of the Secret Key again under the new keys where the server takes one', async () => {
    const { deps, installs } = setup();
    deps.features = async () => ['secret-key'];

    await rotateKeys(deps, { email: EMAIL, password: 'pw', secretKey: secretKey(1), makeKit: false });

    expect(fromUtf8(decodeWrapped(installs[0]?.sealedSecretKey))).toContain('sealed-sk:v2:');
    expect(installs[0]?.upload).toBeUndefined();
  });

  it('reports SecretKeyRequiredError, with nothing begun, when this browser needs the key and has none', async () => {
    const { api, deps, secretKeys } = setup();
    const used: SecretKeyStore = { ...secretKeys, find: async () => ({ used: true, known: true, mayBeWithout: false, shared: false }) };

    await expect(
      rotateKeys({ ...deps, secretKeys: used }, { email: EMAIL, password: 'correct horse', makeKit: false }),
    ).rejects.toBeInstanceOf(SecretKeyRequiredError);
    expect(api.install).not.toHaveBeenCalled();
    expect(fakeCalls).not.toContain('rotationStart');
  });
});

describe('rotateKeys with a new Secret Key', () => {
  beforeEach(async () => {
    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  });

  function withNewKey(install?: () => Promise<unknown>) {
    const made = setup(install ? { install } : {});
    made.deps.features = async () => ['secret-key', 'rotation-2'];
    Object.assign(made.api, {
      credentialsStart: vi.fn(async () => ({ response: encodeB64(utf8('resp')), ticket: 'ticket' })),
    });
    return made;
  }
  const input = { email: EMAIL, password: 'pw', secretKey: secretKey(1), newSecretKey: secretKey(2), makeKit: false };

  it('installs a new password record, the wrap and the copy made with it, and keeps the key', async () => {
    const { deps, installs, secretKeys } = withNewKey();
    await secretKeys.confirm(EMAIL, secretKey(1));

    await rotateKeys(deps, input);

    expect(installs[0]).toMatchObject({ ticket: 'ticket', secretKeyVersion: 2, loginState: 'state' });
    expect(installs[0]?.upload).toEqual(expect.any(String));
    expect(installs[0]?.kdf).toMatchObject({ memoryKib: 65536 });
    expect(fromUtf8(decodeWrapped(installs[0]?.wrappedRootKey))).toContain(secretKey(2).replace(/-/g, ''));
    expect(fromUtf8(decodeWrapped(installs[0]?.sealedSecretKey))).toContain(secretKey(2).replace(/-/g, ''));
    // Kept with the vault key version it goes with, so that a later replacement elsewhere is known.
    expect(await secretKeys.find(EMAIL)).toMatchObject({ current: secretKey(2), version: 2 });
  });

  it('keeps the old key and drops the new one when the install is refused', async () => {
    const { deps, secretKeys } = withNewKey(async () => {
      throw refused();
    });
    await secretKeys.confirm(EMAIL, secretKey(1));

    await expect(rotateKeys(deps, input)).rejects.toBeInstanceOf(ApiError);

    const held = await secretKeys.find(EMAIL);
    expect(held.current).toBe(secretKey(1));
    expect(held.pending).toBeUndefined();
  });

  /** The notes for the sign-in, kept in the test. */
  function noted() {
    const held = new Map<string, string>();
    const notes: UnsureNotes = {
      raise: (email, what) => {
        const before = held.get(email);
        held.set(email, what);
        return () => void (before === undefined ? held.delete(email) : held.set(email, before));
      },
      clear: (email) => void held.delete(email),
      all: () => [],
    };
    return { held, notes };
  }

  const answered = (status: number, slug: string) =>
    new ApiError(status, { type: `urn:kemlock:problem:${slug}`, title: slug } as never);

  it.each([
    ['a proof the browser sent twice, after a time limit', () => answered(401, 'invalid-dpop-proof')],
    ['a token the first copy ended, whose renewal is refused', () => answered(401, 'session-ended')],
    ['a session renewed for the second copy', () => new SessionRenewedError()],
  ])('keeps both keys and notes it for the sign-in after %s', async (_, failure) => {
    const { deps, secretKeys } = withNewKey(async () => {
      throw failure();
    });
    const { held: said, notes } = noted();
    await secretKeys.confirm(EMAIL, secretKey(1));

    await expect(rotateKeys({ ...deps, unsure: notes }, input)).rejects.toBeInstanceOf(RotationUnknownError);

    expect(await secretKeys.find(EMAIL)).toMatchObject({ current: secretKey(1), pending: secretKey(2) });
    expect(said.get(EMAIL)).toBe('vaultKey');
  });

  it.each([
    ['refused for its proof', () => answered(403, 'proof-refused')],
    ['taken', undefined],
  ])('leaves no note when the install is %s', async (_, failure) => {
    const { deps, secretKeys } = withNewKey(
      failure
        ? async () => {
            throw failure();
          }
        : undefined,
    );
    const { held: said, notes } = noted();
    await secretKeys.confirm(EMAIL, secretKey(1));

    await rotateKeys({ ...deps, unsure: notes }, input).catch(() => undefined);

    expect(said.size).toBe(0);
    expect((await secretKeys.find(EMAIL)).pending).toBeUndefined();
  });

  it('keeps both keys when the answer to the install never comes', async () => {
    const { deps, secretKeys } = withNewKey(async () => {
      throw new NetworkError(new Error('offline'));
    });
    await secretKeys.confirm(EMAIL, secretKey(1));

    await expect(rotateKeys(deps, input)).rejects.toBeInstanceOf(RotationUnknownError);

    const held = await secretKeys.find(EMAIL);
    expect(held.current).toBe(secretKey(1));
    expect(held.pending).toBe(secretKey(2));
  });

  it('leaves a password-only account signing in with its password when that answer never comes', async () => {
    const { deps, secretKeys } = withNewKey(async () => {
      throw new NetworkError(new Error('offline'));
    });

    await expect(rotateKeys(deps, { email: EMAIL, password: 'pw', newSecretKey: secretKey(2), makeKit: false })).rejects
      .toBeInstanceOf(RotationUnknownError);

    // The new key waits, and nothing says the account has one: the person may say it has none.
    expect(await secretKeys.find(EMAIL)).toMatchObject({ pending: secretKey(2), mayBeWithout: true });
    const login = await passwordLogin(deps, EMAIL, 'pw', undefined, { withoutKey: 'only' });
    expect(login.secretKey).toBeUndefined();
  });

  it.each([
    ['refuses', () => refused(), 1],
    ['never answers', () => new NetworkError(new Error('offline')), 0],
  ])('notes what a lost answer must not forget before the install, and takes it back only if the server %s', async (_, failure, takenBack) => {
    const takeBack = vi.fn();
    const sending = vi.fn(() => takeBack);
    const { deps, api } = withNewKey(async () => {
      expect(sending).toHaveBeenCalledWith(0);
      throw failure();
    });

    await expect(rotateKeys({ ...deps, sending }, input)).rejects.toThrow();

    expect(api.install).toHaveBeenCalledTimes(1);
    expect(takeBack).toHaveBeenCalledTimes(takenBack);
  });

  it('keeps nothing of the new key when the server cannot start its password record', async () => {
    const { deps, api, secretKeys } = withNewKey();
    Object.assign(api, {
      credentialsStart: vi.fn(async () => {
        throw new NetworkError(new Error('offline'));
      }),
    });
    await secretKeys.confirm(EMAIL, secretKey(1));

    await expect(rotateKeys(deps, input)).rejects.toBeInstanceOf(NetworkError);

    expect(api.install).not.toHaveBeenCalled();
    expect(api.abandon).toHaveBeenCalled();
    expect((await secretKeys.find(EMAIL)).pending).toBeUndefined();
  });

  it('is refused for a server that does not take one, before anything starts', async () => {
    const { deps, api } = setup();
    await expect(rotateKeys(deps, input)).rejects.toThrow('does not take');
    expect(fakeCalls).not.toContain('rotationStart');
    expect(api.stage).not.toHaveBeenCalled();
  });
});

describe('the step right before the install', () => {
  const problem = (status: number, slug: string) =>
    new ApiError(status, { type: `urn:kemlock:problem:${slug}`, title: slug } as never);
  const input = { email: EMAIL, password: 'pw', makeKit: false };
  /** An install that throws these, one a call, and then takes the request. */
  const refusing = (...errors: ApiError[]) => {
    let calls = 0;
    return async () => {
      const error = errors[calls++];
      if (error) throw error;
      return { keyVersion: 2, tokens: null };
    };
  };

  beforeEach(async () => {
    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  });

  it('asks the proof after everything else, without a kit too, and again beside the same request', async () => {
    const { deps, api, installs } = setup({ install: refusing(problem(403, 'proof-refused'), problem(429, 'too-many-requests')) });
    const asked: Array<{ proof: boolean; refused?: unknown; staged: number }> = [];
    const codes = ['111111', '222222', '333333'];
    await rotateKeys(
      {
        ...deps,
        confirmInstall: async (ask) => {
          asked.push({ ...ask, staged: api.stage.mock.calls.length });
          return { proof: codes[asked.length - 1] as string };
        },
      },
      { ...input, askProof: true },
    );
    expect(asked[0]).toEqual({ proof: true, staged: 1 });
    expect(asked[1]?.refused).toBeInstanceOf(ApiError);
    expect(asked).toHaveLength(3);
    expect(installs.map((request) => request.proof)).toEqual(codes);
  });

  it('says nothing of dropped versions once those agreed to are gone, and asks nothing more', async () => {
    const { deps, installs } = setup({
      plans: [plan({ conflicts: 1, conflictsSeen: 'A' }), plan({ conflicts: 0 })],
      install: refusing(problem(409, 'rotation-conflicts')),
    });
    deps.features = async () => ['rotation-2'];
    const confirmInstall = vi.fn(async () => ({}));

    await rotateKeys({ ...deps, confirmInstall }, { ...input, dropConflicts: 1, dropConflictsSeen: 'A' });

    expect(installs).toHaveLength(2);
    expect(installs[0]).toMatchObject({ dropConflicts: true, dropConflictsSeen: 'A' });
    expect(installs[1]).not.toHaveProperty('dropConflicts');
    expect(installs[1]).not.toHaveProperty('dropConflictsSeen');
    expect(confirmInstall).not.toHaveBeenCalled();
  });

  it('keeps the kit for a refusal of any kind that changed nothing', async () => {
    for (const refusal of [problem(429, 'too-many-requests'), problem(403, 'proof-refused'), problem(409, 'account-changed')]) {
      resetFakeCrypto();
      await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
      const { deps, installs } = setup({ install: refusing(refusal) });
      const confirmKit = vi.fn(async () => ({}));
      await rotateKeys({ ...deps, confirmKit }, { ...input, makeKit: true });
      expect(confirmKit).toHaveBeenCalledTimes(2);
      expect(installs[1]?.kit).toEqual(installs[0]?.kit);
    }
  });

  it('keeps a new Secret Key on offer where no proof is asked, and drops it only at the person\'s word', async () => {
    const { deps, api } = setup({ install: refusing(problem(429, 'too-many-requests')) });
    Object.assign(api, {
      credentialsStart: vi.fn(async () => ({ response: encodeB64(utf8('resp')), ticket: 'ticket' })),
    });
    const confirmInstall = vi.fn(async (_ask: { proof: boolean; refused?: unknown }) => false as const);
    await expect(
      rotateKeys(
        { ...deps, features: async () => ['rotation-2', 'secret-key'], confirmInstall },
        { ...input, secretKey: secretKey(1), newSecretKey: secretKey(2) },
      ),
    ).rejects.toBeInstanceOf(RotationCancelled);
    expect(confirmInstall).toHaveBeenCalledTimes(1);
    expect(confirmInstall.mock.calls[0]?.[0].refused).toBeInstanceOf(ApiError);
    expect(api.abandon).toHaveBeenCalled();
  });

  it('asks nothing and fails where there is nothing to keep', async () => {
    const { deps } = setup({ install: refusing(problem(429, 'too-many-requests')) });
    const confirmInstall = vi.fn(async () => ({}));
    await expect(rotateKeys({ ...deps, confirmInstall }, input)).rejects.toBeInstanceOf(ApiError);
    expect(confirmInstall).not.toHaveBeenCalled();
  });

  it('starts nothing while more items wait to be chosen between than were agreed to', async () => {
    const { deps } = setup({ plans: [plan({ conflicts: 2 })] });
    await expect(rotateKeys(deps, { ...input, dropConflicts: 1 })).rejects.toMatchObject({ count: 2 });
    expect(fakeCalls).not.toContain('rotationStart');
  });

  it('asks again when more items wait than were agreed to, and drops them only then', async () => {
    const { deps, installs } = setup({
      plans: [plan({ conflicts: 1 }), plan({ conflicts: 3 })],
      install: refusing(problem(409, 'rotation-incomplete')),
    });
    const asked: Array<number | undefined> = [];
    await rotateKeys(
      {
        ...deps,
        features: async () => ['rotation-2'],
        confirmInstall: async (ask) => {
          asked.push(ask.conflicts);
          return ask.conflicts ? { dropConflicts: ask.conflicts, proof: '222222' } : { proof: '111111' };
        },
      },
      { ...input, dropConflicts: 1, askProof: true },
    );
    expect(asked).toContain(3);
    expect(installs).toHaveLength(2);
  });

  it('stops without a way to ask when more items wait than were agreed to', async () => {
    const { deps, installs } = setup({
      plans: [plan({ conflicts: 1 }), plan({ conflicts: 3 })],
      install: refusing(problem(409, 'rotation-incomplete')),
    });
    await expect(
      rotateKeys({ ...deps, features: async () => ['rotation-2'] }, { ...input, dropConflicts: 1 }),
    ).rejects.toMatchObject({ name: 'RotationConflictsError', count: 3 });
    expect(installs).toHaveLength(1);
  });

  it.each([
    ['the old keys still read, as before a first copy of the request commits', [plan(), plan()], true],
    ['the keys are the ones this install sent', [plan(), plan({ keyVersion: 2, publicBundle: 'ours' })], true],
    ['another device replaced them', [plan(), plan({ keyVersion: 2 })], false],
  ])('reads the keys after a stale version: %s', async (name, plans, unknown) => {
    const { deps, installs } = setup({ plans, install: refusing(problem(409, 'rotation-stale-version')) });
    if (name.includes('this install sent')) {
      const read = deps.api.plan;
      deps.api.plan = vi.fn(async () => {
        const now = await read();
        return installs[0] ? { ...now, publicBundle: installs[0].publicBundle } : now;
      });
    }
    await expect(rotateKeys(deps, input)).rejects.toBeInstanceOf(unknown ? RotationUnknownError : RotationSupersededError);
    expect(installs).toHaveLength(1);
  });

  it('stops when another device replaced the key meanwhile', async () => {
    const { deps, installs } = setup({
      plans: [plan(), plan({ keyVersion: 2 })],
      install: refusing(problem(409, 'rotation-incomplete')),
    });
    await expect(rotateKeys(deps, input)).rejects.toBeInstanceOf(RotationSupersededError);
    expect(installs).toHaveLength(1);
  });
});

describe('rotateKeys with replicas and conflicts', () => {
  it('drops the versions the person agreed to, not as many others', async () => {
    const named = setup({ plans: [plan({ conflicts: 1, conflictsSeen: 'first' })] });
    const taking = { ...named.deps, features: async () => ['rotation-2'] };
    await expect(
      rotateKeys(taking, { email: EMAIL, password: 'pw', makeKit: false, dropConflicts: 1, dropConflictsSeen: 'other' }),
    ).rejects.toMatchObject({ name: 'RotationConflictsError', count: 1 });
    expect(named.installs).toHaveLength(0);
    await rotateKeys(taking, {
      email: EMAIL,
      password: 'pw',
      makeKit: false,
      dropConflicts: 1,
      dropConflictsSeen: 'first',
    });
    expect(named.installs[0]).toMatchObject({ dropConflicts: true, dropConflictsSeen: 'first' });
  });

  it('asks nothing more when versions only went away, and again for a new one', async () => {
    const version = (n: number) => new Array<number>(8).fill(n);
    const seen = (...of: number[]) => encodeB64(new Uint8Array(of.flatMap(version)));
    const agreed = { email: EMAIL, password: 'pw', makeKit: false, dropConflicts: 2, dropConflictsSeen: seen(1, 2) };
    const fewer = setup({ plans: [plan({ conflicts: 1, conflictsSeen: seen(2) })] });
    await rotateKeys({ ...fewer.deps, features: async () => ['rotation-2'] }, agreed);
    expect(fewer.installs[0]).toMatchObject({ dropConflicts: true, dropConflictsSeen: seen(1, 2) });

    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
    const other = setup({ plans: [plan({ conflicts: 2, conflictsSeen: seen(2, 3) })] });
    await expect(rotateKeys({ ...other.deps, features: async () => ['rotation-2'] }, agreed)).rejects.toMatchObject({
      name: 'RotationConflictsError',
    });
    expect(other.installs).toHaveLength(0);
  });

  beforeEach(async () => {
    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  });

  const replica = { serverId: 'r1', address: 'https://copy.example.org', keepsOldCopies: true };

  it('says which servers still hold old copies', async () => {
    const { deps } = setup({
      install: async () => ({ keyVersion: 2, tokens: null, pendingReplicas: [replica] }),
    });
    deps.features = async () => ['rotation-2'];
    const result = await rotateKeys(deps, { email: EMAIL, password: 'pw', makeKit: false });
    expect(result.pendingReplicas).toEqual([replica]);
  });

  it('asks to drop conflicting versions only of a server that takes it', async () => {
    const old = setup();
    await rotateKeys(old.deps, { email: EMAIL, password: 'pw', makeKit: false, dropConflicts: 1 });
    expect(old.installs[0]?.dropConflicts).toBeUndefined();

    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
    const taking = setup();
    taking.deps.features = async () => ['rotation-2'];
    await rotateKeys(taking.deps, { email: EMAIL, password: 'pw', makeKit: false, dropConflicts: 1 });
    expect(taking.installs[0]?.dropConflicts).toBe(true);
  });

  it('leaves behind an item under an older key only at the person’s word, naming it first', async () => {
    const stale = { ...item(B, 3), keyVersion: 0 };
    const { deps, staged } = setup({ pages: [[item(A, 1), stale]] });
    const reseal = deps.crypto.rotationResealItem;
    deps.crypto = {
      ...deps.crypto,
      rotationResealItem: (given) => (given.id === B ? Promise.reject(new Error('does not open')) : reseal(given)),
    };
    await expect(rotateKeys(deps, { email: EMAIL, password: 'pw', makeKit: false })).rejects.toMatchObject({
      trouble: 'older',
      items: [{ id: B, name: B }],
    });
    expect(staged).toEqual([]);
    await rotateKeys(deps, { email: EMAIL, password: 'pw', makeKit: false, goOnWithout: [B] });
    expect(staged.map((s) => s.ids)).toEqual([[A]]);
  });

  it('stops at an item only labelled with an older key: it opens under the current one', async () => {
    const relabelled = { ...item(B, 3), keyVersion: 0 };
    const { deps, staged } = setup({ pages: [[item(A, 1), relabelled]] });
    await expect(rotateKeys(deps, { email: EMAIL, password: 'pw', makeKit: false })).rejects.toMatchObject({
      trouble: 'behind',
    });
    expect(staged).toEqual([]);
  });

  it('stops before anything is written again while a sync would not take an item, or the list is behind', async () => {
    const none = { list: true, behind: [], held: [], unreadable: [], name: (id: string) => `name of ${id}` };
    for (const [found, trouble] of [
      [{ ...none, list: false }, 'list'],
      [{ ...none, behind: [{ id: B, name: 'Bank' }] }, 'behind'],
      [{ ...none, held: [A] }, 'held'],
      [{ ...none, unreadable: [A] }, 'unreadable'],
    ] as const) {
      const { deps, staged } = setup({ pages: [[item(A, 1)]] });
      deps.checkItems = async () => ({ ...found, behind: [...found.behind], held: [...found.held], unreadable: [...found.unreadable] });
      await expect(rotateKeys(deps, { email: EMAIL, password: 'pw', makeKit: false })).rejects.toMatchObject({ trouble });
      expect(staged).toEqual([]);
    }
  });

  it('reads the items again before it calls one behind a list that may be newer than they are', async () => {
    const none = { list: true, behind: [], held: [], unreadable: [], name: (id: string) => id };
    const { deps } = setup({ pages: [[item(A, 1)]] });
    const checked = vi.fn(async (_served: ItemDto[]) => ({ ...none, behind: [] as Array<{ id: string; name: string }> }));
    checked.mockResolvedValueOnce({ ...none, behind: [{ id: A, name: 'Bank' }] });
    deps.checkItems = checked;
    await rotateKeys(deps, { email: EMAIL, password: 'pw', makeKit: false });
    expect(checked.mock.calls.length).toBeGreaterThanOrEqual(2);
  });
});

describe('rotateKeys with passkeys that open the vault', () => {
  const passkeys = [
    { id: 'p1', credentialId: encodeB64(utf8('credential-1')) },
    { id: 'p2', credentialId: encodeB64(utf8('credential-2')) },
  ];
  const input = { email: EMAIL, password: 'pw', secretKey: secretKey(1), makeKit: false };

  beforeEach(async () => {
    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  });

  /** The person uses the first passkey and goes on, or stops. */
  function withPasskeys(go = true) {
    const made = setup({ plans: [plan({ passkeys })] });
    made.deps.features = async () => ['prf-wrap-2'];
    const confirm = vi.fn<NonNullable<RotationDeps['passkeys']>['confirm']>(async (offered, touch) => {
      if (offered[0]) await touch(offered[0]);
      return go;
    });
    made.deps.passkeys = {
      assert: vi.fn(async () => ({ credentialId: utf8('credential-1'), prfOutput: utf8('prf-output') })),
      confirm,
    };
    return { ...made, confirm };
  }

  it('installs the copy of the passkey that was used, made with the Secret Key, and drops the other', async () => {
    const { deps, installs } = withPasskeys();

    const result = await rotateKeys(deps, input);

    expect(installs[0]?.passkeys).toEqual([{ id: 'p1', wrappedKey: expect.any(String), wrapVersion: 2 }]);
    const wrapped = fromUtf8(decodeWrapped(installs[0]?.passkeys?.[0]?.wrappedKey));
    expect(wrapped).toContain('prf2');
    expect(wrapped).toContain(secretKey(1).replace(/-/g, ''));
    expect(installs[0]?.dropPasskeys).toEqual(['p2']);
    expect(result.removed.passkeys).toEqual([passkeys[1]]);
  });

  it('installs nothing when the person stops at the passkeys', async () => {
    const { api, deps } = withPasskeys(false);

    await expect(rotateKeys(deps, input)).rejects.toBeInstanceOf(RotationCancelled);

    expect(api.install).not.toHaveBeenCalled();
    expect(api.abandon).toHaveBeenCalledOnce();
    expect(fakeCalls).toContain('rotationAbort');
  });

  it('asks for no passkey where the server takes no such copy, and removes them all', async () => {
    const { deps, installs, confirm } = withPasskeys();
    deps.features = async () => [];

    await rotateKeys(deps, input);

    expect(confirm).not.toHaveBeenCalled();
    expect(installs[0]?.passkeys).toBeUndefined();
    expect(installs[0]?.dropPasskeys).toEqual(['p1', 'p2']);
  });
});

function decodeWrapped(value: string | undefined): Uint8Array {
  const bytes = value ? atob(value.replace(/-/g, '+').replace(/_/g, '/')) : '';
  return Uint8Array.from(bytes, (c) => c.charCodeAt(0));
}

describe('the account\'s copy of the Secret Key and the one held here', () => {
  beforeEach(async () => {
    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  });

  it('keeps the held key over an older copy, and says they differ before a passkey is asked for', async () => {
    const { deps, secretKeys } = setup({
      plans: [plan({ passkeys: [{ id: 'p1', credentialId: encodeB64(utf8('credential-1')) }] })],
    });
    await secretKeys.confirm(EMAIL, secretKey(2));
    const confirm = vi.fn(async (_passkeys: unknown, _touch: unknown, _differs: boolean) => true);

    const result = await rotateKeys(
      {
        ...deps,
        features: async () => ['rotation-2', 'secret-key', 'prf-wrap-2'],
        keptKey: async () => secretKey(1),
        passkeys: { assert: vi.fn(), confirm },
      },
      { email: EMAIL, password: 'pw', makeKit: false },
    );

    expect(confirm).toHaveBeenCalledWith(expect.anything(), expect.anything(), true);
    expect(result.keyDiffers).toBe(true);
    expect((await secretKeys.find(EMAIL)).current).toBe(secretKey(2));
  });
});

describe('readdPasskeyUnlock', () => {
  const CREDENTIAL = encodeB64(utf8('credential'));
  const wrap = { wrappedKey: expect.any(String), keyVersion: 1, wrapVersion: 2 };

  beforeEach(async () => {
    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  });

  it('touches only that passkey and keeps the new root key wrapped under its PRF output and the Secret Key', async () => {
    const putPrf = vi.fn(async () => undefined);
    const assert = vi.fn(async () => ({ credentialId: utf8('credential'), prfOutput: utf8('prf-output') }));
    await readdPasskeyUnlock({ api: { putPrf }, crypto: fakeCrypto, secretKey: secretKey(1), assert, randomBytes: (n) => new Uint8Array(n) }, { id: 'p1', credentialId: CREDENTIAL });
    expect(assert).toHaveBeenCalledWith(
      expect.objectContaining({ allowCredentials: [{ type: 'public-key', id: CREDENTIAL }] }),
    );
    const made = ['prf2', 'prf-output', `sk:${secretKey(1).replace(/-/g, '')}`, 'credential'];
    expect(putPrf).toHaveBeenCalledWith(
      'p1',
      { ...wrap, wrappedKey: encodeB64(utf8(JSON.stringify(made))) },
      undefined,
    );
  });

  it('sends the fresh proof it was given with the copy', async () => {
    const putPrf = vi.fn(async () => undefined);
    const assert = vi.fn(async () => ({ credentialId: utf8('credential'), prfOutput: utf8('prf-output') }));
    await readdPasskeyUnlock(
      { api: { putPrf }, crypto: fakeCrypto, secretKey: secretKey(1), assert, randomBytes: (n) => new Uint8Array(n) },
      { id: 'p1', credentialId: CREDENTIAL },
      '731904',
    );
    expect(putPrf).toHaveBeenCalledWith('p1', wrap, '731904');
  });

  it('refuses another passkey, or one that gives no PRF output', async () => {
    const putPrf = vi.fn(async () => undefined);
    const other = vi.fn(async () => ({ credentialId: utf8('someone-else'), prfOutput: utf8('prf') }));
    const none = vi.fn(async () => ({ credentialId: utf8('credential') }));
    for (const assert of [other, none]) {
      await expect(
        readdPasskeyUnlock({ api: { putPrf }, crypto: fakeCrypto, secretKey: secretKey(1), assert }, { id: 'p1', credentialId: CREDENTIAL }),
      ).rejects.toBeInstanceOf(PasskeyError);
    }
    expect(putPrf).not.toHaveBeenCalled();
  });

  it('calls a proof builder only after the passkey touch succeeds', async () => {
    const order: string[] = [];
    const putPrf = vi.fn(async () => {
      order.push('putPrf');
    });
    const assert = vi.fn(async () => {
      order.push('assert');
      return { credentialId: utf8('credential'), prfOutput: utf8('prf-output') };
    });
    const buildProof = vi.fn(async () => {
      order.push('proof');
      return '731904';
    });
    await readdPasskeyUnlock(
      { api: { putPrf }, crypto: fakeCrypto, secretKey: secretKey(1), assert, randomBytes: (n) => new Uint8Array(n) },
      { id: 'p1', credentialId: CREDENTIAL },
      buildProof,
    );
    expect(order).toEqual(['assert', 'proof', 'putPrf']);
    expect(putPrf).toHaveBeenCalledWith('p1', wrap, '731904');

    // When the passkey touch fails or returns no PRF output, the proof builder is never called.
    const unused = vi.fn(async () => '731904');
    await expect(
      readdPasskeyUnlock(
        {
          api: { putPrf },
          crypto: fakeCrypto,
          secretKey: secretKey(1),
          assert: vi.fn(async () => ({ credentialId: utf8('credential') })),
        },
        { id: 'p1', credentialId: CREDENTIAL },
        unused,
      ),
    ).rejects.toBeInstanceOf(PasskeyError);
    expect(unused).not.toHaveBeenCalled();
  });
});

describe('a replacement made because somebody may have a copy', () => {
  beforeEach(async () => {
    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  });
  const input = { email: EMAIL, password: 'pw', makeKit: false, mayBeCopied: true };

  it('is refused without a new Secret Key, judged by what this browser holds', async () => {
    // A server that lists nothing still can't have the old key carried over.
    const { deps, api, secretKeys } = setup();
    await secretKeys.confirm(EMAIL, secretKey(1));

    await expect(rotateKeys(deps, input)).rejects.toMatchObject({ reason: 'newKey' });

    expect(fakeCalls).not.toContain('rotationStart');
    expect(api.stage).not.toHaveBeenCalled();
    expect(api.install).not.toHaveBeenCalled();
  });

  it('installs the new Secret Key’s copy alone for an account with no password', async () => {
    const { deps, installs } = setup({ plans: [plan({ hasPassword: false })] });
    deps.features = async () => ['secret-key'];

    await rotateKeys(deps, { ...input, password: '', newSecretKey: secretKey(2) });

    expect(fromUtf8(decodeWrapped(installs[0]?.sealedSecretKey))).toContain(secretKey(2).replace(/-/g, ''));
    expect(installs[0]?.upload).toBeUndefined();
    expect(installs[0]?.loginState).toBeUndefined();
    expect(installs[0]?.wrappedRootKey).toBeUndefined();
  });
});

describe('an item whose served key no longer opens', () => {
  beforeEach(async () => {
    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  });

  it('is sealed again from the content this page still holds', async () => {
    const damaged = { ...item(B, 3), ciphertext: encodeB64(utf8('damaged')) };
    const { deps, staged } = setup({ pages: [[item(A, 1), damaged]] });
    const json = '{"name":"held"}';
    await rotateKeys(
      {
        ...deps,
        checkItems: async () => ({
          list: true,
          behind: [],
          held: [],
          unreadable: [B],
          name: (id) => id,
          content: (id, revision) => (id === B && revision === 3 ? json : undefined),
        }),
      },
      { email: EMAIL, password: 'pw', makeKit: false },
    );
    expect(staged.flatMap((batch) => batch.ids).sort()).toEqual([A, B]);
    expect(fakeCalls).toContain('sealItem');
  });
});

