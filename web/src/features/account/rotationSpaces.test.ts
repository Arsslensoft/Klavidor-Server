// The shared spaces' part of replacing the vault key, stopped at each of its steps: the account
// stays openable, and what is left is finished later from the previous keys the server keeps. The
// chain and the key boxes have their own tests; here they answer as told.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, NetworkError } from '@/api/errors';
import type { RotationPlanDto } from '@/api/rotation';
import { createSecretKeyStore, memoryBackend } from '@/features/secretKey/store';
import { acceptFirstContact, checkSpaceChain, openChainedKey } from '@/features/spaces/chain';
import { SpaceUnreachableError, openSpaceKeysRead } from '@/features/spaces/keys';
import { type SpaceDeps, loadSpaceDetail, replaceKeys } from '@/features/spaces/model';
import { encodeB64, fromUtf8, utf8 } from '@/lib/b64url';
import { crypto as fakeCrypto, fakeCalls, resetFakeCrypto } from '@/test/fake-crypto';
import { type RotationDeps, rotateKeys } from './rotationModel';
import { KEEP_LISTS_MS, SpaceNotReadyError, keepSpaceLists, resumeSpaces } from './rotationSpaces';

vi.mock('@/features/spaces/chain', () => ({
  checkSpaceChain: vi.fn(),
  openChainedKey: vi.fn(async () => undefined),
  acceptFirstContact: vi.fn(),
}));
vi.mock('@/features/spaces/model', () => ({
  loadSpaceDetail: vi.fn(),
  replaceKeys: vi.fn(),
}));
vi.mock('@/features/spaces/keys', () => ({
  openSpaceKeysRead: vi.fn(),
  SpaceUnreachableError: class extends Error {},
}));

const USER = '00000000-0000-4000-8000-000000000001';
const OTHER = '00000000-0000-4000-8000-000000000002';
const SPACE = '10000000-0000-4000-8000-000000000001';
const EMAIL = 'sam@example.org';

const chainView = {
  keys: [{ key: 'space', version: 1, sealSeq: 1, marked: false, needsList: false }],
  members: [],
};
const verified = { kind: 'verified', view: chainView } as never;

function plan(over: Partial<RotationPlanDto> = {}): RotationPlanDto {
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
    items: { count: 0 },
    spaces: 1,
    previousKeys: null,
    ...over,
  };
}

function setup(over: { role?: string; plans?: RotationPlanDto } = {}) {
  const role = over.role ?? 'owner';
  const space = { id: SPACE, name: encodeB64(utf8('n')), keyVersion: 1, keysPendingSince: null, createdAt: 0 };
  const me = { user: USER, role, state: 'confirmed', sealedSpaceKey: 'c2s', keyVersion: 1 };
  const spaceApi = {
    list: vi.fn(async () => [{ space, member: me }]),
    get: vi.fn(async () => ({ space, me, collections: [], collectionKeys: [] })),
    members: vi.fn(async () => [me]),
    appendChain: vi.fn(async (_space: string, _body: unknown) => ({ seq: 2, link: 'l' })),
    reseal: vi.fn(async (_space: string, _body: unknown) => ({ resealed: 1 })),
  };
  const spaces = {
    api: spaceApi,
    crypto: {
      ownFingerprint: async () => 'old print',
      openName: async () => 'Team',
      sealSpaceKeyTo: vi.fn(async (input: { recipientKx1: Uint8Array }) => ({
        sealed: utf8(`box:${fromUtf8(input.recipientKx1)}`),
        signature: utf8('sig'),
      })),
      sealCollectionKeyTo: vi.fn(),
    },
    account: () => USER,
  } as unknown as SpaceDeps;
  const api = {
    plan: vi.fn(async () => over.plans ?? plan()),
    stage: vi.fn(async () => ({ staged: 0 })),
    abandon: vi.fn(async () => undefined),
    install: vi.fn(async (_request: unknown) => ({ keyVersion: 2, tokens: null })),
    finishSpaces: vi.fn(async (_proof: unknown) => undefined),
    prelogin: vi.fn(async () => ({ memoryKib: 65536, iterations: 3, parallelism: 4, salt: encodeB64(new Uint8Array(16)) })),
    opaqueStart: vi.fn(async () => ({ response: encodeB64(utf8('resp')), loginState: 'state' })),
    sync: vi.fn(async () => ({ notModified: false as const, page: { items: [], cursor: 'c', more: false } })),
  };
  const secretKeys = createSecretKeyStore(memoryBackend());
  const mover = { spaces, crypto: fakeCrypto };
  const deps: RotationDeps = {
    api: api as unknown as RotationDeps['api'],
    sends: { list: vi.fn(async () => []) },
    crypto: fakeCrypto,
    userId: USER,
    deviceId: '00000000-0000-4000-8000-0000000000d1',
    randomBytes: (n) => new Uint8Array(n).fill(7),
    features: async () => ['rotation-2'],
    secretKeys,
    spaces: mover,
  };
  return { api, spaceApi, spaces, deps, mover, secretKeys };
}

const input = { email: EMAIL, password: 'pw', makeKit: false, finishWithPassword: true };

beforeEach(async () => {
  resetFakeCrypto();
  await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  vi.mocked(checkSpaceChain).mockReset().mockResolvedValue(verified);
  vi.mocked(openChainedKey).mockReset().mockResolvedValue(undefined);
  vi.mocked(acceptFirstContact).mockReset().mockResolvedValue(verified);
  vi.mocked(openSpaceKeysRead)
    .mockReset()
    .mockResolvedValue({ view: {} as never, readOnly: [] });
});

describe('replacing the vault key of an account in a space', () => {
  it('moves a space with a history and deletes the previous keys', async () => {
    const { deps, api, spaceApi } = setup();

    const result = await rotateKeys(deps, input);

    expect(api.install).toHaveBeenCalledWith(expect.objectContaining({ spacesHandled: true }));
    expect(spaceApi.appendChain).toHaveBeenCalledWith(SPACE, {
      records: [{ entry: `rekey:${SPACE}`, signature: 'sig', cosignature: 'sig' }],
      seals: [],
      names: [],
    });
    expect(result.spaces).toEqual({ moves: [{ space: SPACE, name: 'Team', status: 'moved' }], finished: true });
    expect(api.finishSpaces).toHaveBeenCalledWith(expect.objectContaining({ loginState: 'state' }));
    expect(fakeCalls.indexOf(`buildRekey:${SPACE}`)).toBeGreaterThan(fakeCalls.indexOf('rotationCommit'));
    expect(fakeCalls).toContain('previousKeysForget');
  });

  it('changes nothing for a space that cannot be checked', async () => {
    const { deps, api } = setup();
    vi.mocked(checkSpaceChain).mockResolvedValue({ kind: 'unverified', reason: 'forked', seq: null });

    await expect(rotateKeys(deps, input)).rejects.toBeInstanceOf(SpaceNotReadyError);

    expect(fakeCalls).not.toContain('rotationStart');
    expect(api.stage).not.toHaveBeenCalled();
    expect(api.install).not.toHaveBeenCalled();
  });

  it('changes nothing while a space cannot be reached', async () => {
    const { deps, api } = setup();
    vi.mocked(checkSpaceChain).mockResolvedValue({ kind: 'unverified', reason: 'unreachable', seq: null });

    await expect(rotateKeys(deps, input)).rejects.toBeInstanceOf(SpaceUnreachableError);

    expect(api.install).not.toHaveBeenCalled();
  });

  it('moves no space when the install is refused', async () => {
    const { deps, api, spaceApi } = setup();
    api.install.mockRejectedValue(
      new ApiError(409, { type: 'urn:kemlock:problem:rotation-spaces-pending', title: 'no' } as never),
    );

    await expect(rotateKeys(deps, input)).rejects.toBeInstanceOf(ApiError);

    expect(spaceApi.appendChain).not.toHaveBeenCalled();
    expect(api.finishSpaces).not.toHaveBeenCalled();
    expect(fakeCalls).not.toContain('rotationCommit');
  });

  it('keeps the previous keys when a space does not go through', async () => {
    const { deps, api, spaceApi } = setup();
    spaceApi.appendChain.mockRejectedValue(new NetworkError(new Error('offline')));

    const result = await rotateKeys(deps, input);

    expect(result.keyVersion).toBe(2);
    expect(result.spaces).toMatchObject({ moves: [{ status: 'failed' }], finished: false });
    expect(api.finishSpaces).not.toHaveBeenCalled();
    expect(fakeCalls).toContain('rotationCommit');
    expect(fakeCalls).not.toContain('previousKeysForget');
  });

  it('is replaced all the same when the spaces cannot be listed afterwards', async () => {
    const { deps, spaceApi } = setup();
    const listed = await spaceApi.list();
    spaceApi.list.mockResolvedValueOnce(listed).mockRejectedValueOnce(new NetworkError(new Error('offline')));

    const result = await rotateKeys(deps, input);

    expect(result.keyVersion).toBe(2);
    expect(result.spaces).toEqual({ moves: [], finished: false });
  });

  it('keeps the previous keys when deleting them fails', async () => {
    const { deps, api } = setup();
    api.finishSpaces.mockRejectedValue(new NetworkError(new Error('offline')));

    const result = await rotateKeys(deps, input);

    expect(result.spaces?.finished).toBe(false);
    expect(fakeCalls).not.toContain('previousKeysForget');
  });

  it('leaves deleting the previous keys to the person where a second step is asked', async () => {
    const { deps, api } = setup();

    const result = await rotateKeys(deps, { ...input, finishWithPassword: false });

    expect(result.spaces?.finished).toBe(false);
    expect(api.finishSpaces).not.toHaveBeenCalled();
  });

  it('builds again when somebody else appended meanwhile', async () => {
    const { deps, spaceApi } = setup();
    spaceApi.appendChain.mockRejectedValueOnce(
      new ApiError(409, { type: 'urn:kemlock:problem:space-chain-conflict', title: 'moved' } as never),
    );

    const result = await rotateKeys(deps, input);

    expect(spaceApi.appendChain).toHaveBeenCalledTimes(2);
    expect(result.spaces?.moves[0]?.status).toBe('moved');
  });

  it('leaves to another member a chain that records keys from before the previous ones', async () => {
    const { deps, spaceApi } = setup();
    const view = { ...chainView, members: [{ id: USER, bundle: encodeB64(utf8('older')) }] };
    vi.mocked(checkSpaceChain).mockResolvedValue({ kind: 'verified', view } as never);

    const result = await rotateKeys(deps, input);

    expect(spaceApi.appendChain).not.toHaveBeenCalled();
    expect(result.spaces).toMatchObject({ moves: [{ status: 'waits' }], finished: true });
  });

  it('seals only its own copies again in a space with no history', async () => {
    const { deps, spaceApi } = setup();
    vi.mocked(checkSpaceChain).mockResolvedValue({ kind: 'unchained' });

    const result = await rotateKeys(deps, input);

    expect(spaceApi.reseal).toHaveBeenCalledWith(SPACE, {
      members: [
        {
          user: USER,
          sealedSpaceKey: encodeB64(utf8(`box:kx1:${USER}:v2`)),
          sealedSpaceKeySignature: encodeB64(utf8('sig')),
          collectionKeys: [],
        },
      ],
    });
    expect(result.spaces?.moves[0]?.status).toBe('moved');
  });

  it('waits for an owner in a space with no history where the account is a member', async () => {
    const { deps, spaceApi } = setup({ role: 'member' });
    spaceApi.members.mockResolvedValue([{ user: OTHER, role: 'owner', state: 'confirmed' }] as never);
    vi.mocked(checkSpaceChain).mockResolvedValue({ kind: 'unchained' });

    const result = await rotateKeys(deps, input);

    expect(spaceApi.reseal).not.toHaveBeenCalled();
    expect(result.spaces).toMatchObject({ moves: [{ status: 'waits' }], finished: true });
  });

  it('changes nothing where nobody could confirm a member of a space with no history again', async () => {
    const { deps, api } = setup({ role: 'member' });
    vi.mocked(checkSpaceChain).mockResolvedValue({ kind: 'unchained' });

    await expect(rotateKeys(deps, input)).rejects.toMatchObject({ reason: 'move' });

    expect(api.install).not.toHaveBeenCalled();
  });

  it('keeps the previous keys where nobody is left to confirm a member of such a space', async () => {
    const made = setup({
      role: 'member',
      plans: plan({ previousKeys: { keyVersion: 1, sealed: encodeB64(utf8('sealed:v1')) } }),
    });
    vi.mocked(checkSpaceChain).mockResolvedValue({ kind: 'unchained' });

    const outcome = await resumeSpaces(
      { api: made.deps.api, mover: made.mover, crypto: fakeCrypto, secretKeys: made.secretKeys },
      { email: EMAIL, password: 'pw', leaveBehind: [SPACE] },
    );

    expect(outcome).toMatchObject({ finished: false, moves: [{ status: 'check', lost: true }] });
  });

  it('does not replace the key while members a restore brought back are unsettled', async () => {
    const { deps, api } = setup();
    vi.mocked(checkSpaceChain).mockResolvedValue({ kind: 'verified', view: chainView, returned: [OTHER] } as never);

    await expect(rotateKeys(deps, input)).rejects.toMatchObject({ reason: 'check', spaceName: 'Team' });

    expect(api.install).not.toHaveBeenCalled();
  });

  it('appends nothing to such a space when finishing, and names it', async () => {
    const made = setup({ plans: plan({ previousKeys: { keyVersion: 1, sealed: encodeB64(utf8('sealed:v1')) } }) });
    vi.mocked(checkSpaceChain).mockResolvedValue({ kind: 'verified', view: chainView, returned: [OTHER] } as never);

    const outcome = await resumeSpaces(
      { api: made.deps.api, mover: made.mover, crypto: fakeCrypto, secretKeys: made.secretKeys },
      { email: EMAIL, password: 'pw' },
    );

    expect(outcome).toMatchObject({ finished: false, moves: [{ name: 'Team', status: 'check' }] });
    expect(made.spaceApi.appendChain).not.toHaveBeenCalled();
  });

  it('changes nothing where only this account could seal keys it cannot open', async () => {
    const { deps, api } = setup();
    vi.mocked(checkSpaceChain).mockResolvedValue({ kind: 'unchained' });
    vi.mocked(openSpaceKeysRead).mockRejectedValue(new Error('unsigned'));

    await expect(rotateKeys(deps, input)).rejects.toBeInstanceOf(SpaceNotReadyError);

    expect(api.install).not.toHaveBeenCalled();
  });
});

describe('the signed lists of the spaces', () => {
  const lists = () => {
    const keep = vi.fn(async (space: string) => void fakeCalls.push(`keep:${space}`));
    const sign = vi.fn(async (space: string) => void fakeCalls.push(`sign:${space}`));
    return { keep, sign };
  };

  it('are kept before the install and signed again once a space has moved', async () => {
    const { deps, api, mover } = setup();
    const signed = lists();

    await rotateKeys({ ...deps, spaces: { ...mover, lists: signed } }, input);

    expect(signed.keep).toHaveBeenCalledWith(SPACE);
    expect(signed.keep.mock.invocationCallOrder[0]!).toBeLessThan(api.install.mock.invocationCallOrder[0]!);
    expect(fakeCalls.indexOf(`sign:${SPACE}`)).toBeGreaterThan(fakeCalls.indexOf(`buildRekey:${SPACE}`));
  });

  it('are read before the password is proven for the install', async () => {
    const { deps, api, mover } = setup();
    const signed = lists();

    await rotateKeys({ ...deps, spaces: { ...mover, lists: signed } }, { ...input, finishWithPassword: false });

    const proven = Math.max(...api.opaqueStart.mock.invocationCallOrder);
    expect(Math.max(...signed.keep.mock.invocationCallOrder)).toBeLessThan(proven);
  });

  it('are read side by side, and slow ones hold the install up only for a short while', async () => {
    const { mover, spaceApi } = setup();
    const [one] = await spaceApi.list();
    const second = { ...one!, space: { ...one!.space, id: '10000000-0000-4000-8000-000000000002' } };
    spaceApi.list.mockResolvedValue([one!, second]);
    const keep = vi.fn(() => new Promise<never>(() => undefined));
    vi.useFakeTimers();
    try {
      let done = false;
      const kept = keepSpaceLists({ ...mover, lists: { ...lists(), keep } }).then(() => {
        done = true;
      });
      await vi.advanceTimersByTimeAsync(KEEP_LISTS_MS - 1);
      expect(keep).toHaveBeenCalledTimes(2);
      expect(done).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await kept;
      expect(done).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it('are signed again by finishing, and a failure there leaves the space moved', async () => {
    const previousKeys = { keyVersion: 1, sealed: encodeB64(utf8('sealed:v1')) };
    const { deps, mover } = setup({ plans: plan({ previousKeys }) });
    const signed = lists();
    signed.sign.mockRejectedValue(new NetworkError(new Error('offline')));

    const outcome = await resumeSpaces(
      { api: deps.api, crypto: fakeCrypto, mover: { ...mover, lists: signed }, secretKeys: deps.secretKeys! },
      { email: EMAIL, password: 'pw', proof: '731904' },
    );

    expect(signed.sign).toHaveBeenCalledWith(SPACE);
    expect(outcome).toMatchObject({ moves: [{ status: 'moved' }], finished: true });
  });

  it('are not signed for a space another member has to move', async () => {
    const { deps, mover, spaceApi } = setup({ role: 'member' });
    spaceApi.members.mockResolvedValue([{ user: OTHER, role: 'owner', state: 'confirmed' }] as never);
    vi.mocked(checkSpaceChain).mockResolvedValue({ kind: 'unchained' });
    const signed = lists();

    const result = await rotateKeys({ ...deps, spaces: { ...mover, lists: signed } }, input);

    expect(result.spaces?.moves).toMatchObject([{ status: 'waits' }]);
    expect(signed.sign).not.toHaveBeenCalled();
  });
});

describe('finishing on any device', () => {
  const pending = () => plan({ previousKeys: { keyVersion: 1, sealed: encodeB64(utf8('sealed:v1')) } });
  const resume = (made: ReturnType<typeof setup>, over: { leaveBehind?: string[] } = {}) =>
    resumeSpaces(
      {
        api: made.deps.api,
        mover: made.mover,
        crypto: fakeCrypto,
        secretKeys: made.secretKeys,
      },
      { email: EMAIL, password: 'pw', proof: '731904', ...over },
    );

  it('opens the previous keys, moves the spaces and deletes the keys with a fresh proof', async () => {
    const made = setup({ plans: pending() });

    const outcome = await resume(made);

    expect(outcome.finished).toBe(true);
    expect(fakeCalls.indexOf('previousKeysOpen')).toBeLessThan(fakeCalls.indexOf(`buildRekey:${SPACE}`));
    expect(made.api.finishSpaces).toHaveBeenCalledWith(
      expect.objectContaining({ loginState: 'state', proof: '731904' }),
    );
  });

  it('keeps them while a space has not moved, unless the person says to delete them', async () => {
    const made = setup({ plans: pending() });
    made.spaceApi.appendChain.mockRejectedValue(new NetworkError(new Error('offline')));

    expect((await resume(made)).finished).toBe(false);
    expect(made.api.finishSpaces).not.toHaveBeenCalled();

    // A space that was not listed when the choice was made is not part of it.
    expect((await resume(made, { leaveBehind: ['another'] })).finished).toBe(false);
    expect((await resume(made, { leaveBehind: [SPACE] })).finished).toBe(true);
    expect(made.api.finishSpaces).toHaveBeenCalledOnce();
  });

  it('has nothing to do once the previous keys are gone', async () => {
    const made = setup();

    expect(await resume(made)).toEqual({ moves: [], finished: true });
    expect(made.spaceApi.list).not.toHaveBeenCalled();
  });

  it('never takes a space anew by itself, whoever there is to compare with', async () => {
    const asked = (ask: Record<string, unknown>) =>
      ({
        kind: 'first-contact',
        view: { ...chainView, members: [{ id: USER, bundle: encodeB64(utf8('previous 1')) }], firstContact: ask },
      }) as never;

    // Nobody to compare with is not the same as nobody there.
    for (const ask of [
      { kind: 'pick', owners: [], others: [OTHER] },
      { kind: 'pick', owners: [{ id: OTHER, fingerprint: '1' }], others: [OTHER] },
    ]) {
      vi.mocked(checkSpaceChain).mockResolvedValue(asked(ask));
      const made = setup({ plans: pending() });

      expect((await resume(made)).moves[0]?.status).toBe('check');

      expect(made.spaceApi.appendChain).not.toHaveBeenCalled();
      expect(made.api.finishSpaces).toHaveBeenCalledTimes(0);
    }
    expect(acceptFirstContact).not.toHaveBeenCalled();
  });

  it('opens the previous keys before it verifies a chain, and verifies it anew', async () => {
    const made = setup({ plans: pending() });
    vi.mocked(checkSpaceChain).mockImplementation(async () => {
      expect(fakeCalls).toContain('previousKeysOpen');
      return verified;
    });

    expect((await resume(made)).finished).toBe(true);

    expect(checkSpaceChain).toHaveBeenCalledWith(made.spaces, SPACE, USER, { again: true });
  });
});

describe('the previous keys and a key only this account holds', () => {
  const COLLECTION = '20000000-0000-4000-8000-000000000001';
  const pending = () => plan({ previousKeys: { keyVersion: 1, sealed: encodeB64(utf8('sealed:v1')) } });
  const resume = (made: ReturnType<typeof setup>, leaveBehind?: string[]) =>
    resumeSpaces(
      { api: made.deps.api, mover: made.mover, crypto: fakeCrypto, secretKeys: made.secretKeys },
      { email: EMAIL, password: 'pw', ...(leaveBehind ? { leaveBehind } : {}) },
    );
  const key = (name: string, over: Record<string, unknown> = {}) => ({
    key: name,
    version: 1,
    sealSeq: 1,
    marked: false,
    needsList: false,
    soleHolder: false,
    ...over,
  });
  const chainWith = (...keys: unknown[]) => ({ kind: 'verified', view: { ...chainView, keys } }) as never;
  const lostKeys = (...left: string[]) =>
    ({
      ...fakeCrypto,
      buildRekey: vi.fn(async () => ({ ok: true as const, records: [], seals: [], names: [], left })),
    }) as typeof fakeCrypto;

  it('does not replace the vault key while a key to be replaced is held by this account alone', async () => {
    const made = setup();
    vi.mocked(checkSpaceChain).mockResolvedValue(chainWith(key('space', { marked: true, soleHolder: true })));

    await expect(rotateKeys(made.deps, input)).rejects.toMatchObject({ reason: 'keys', spaceName: 'Team' });

    expect(made.api.install).not.toHaveBeenCalled();
  });

  it('does not start while the space key is to be replaced and any key is held by this account alone', async () => {
    const made = setup();
    vi.mocked(checkSpaceChain).mockResolvedValue(
      chainWith(key('space', { marked: true }), key(`collection:${COLLECTION}`, { soleHolder: true })),
    );

    await expect(rotateKeys(made.deps, input)).rejects.toMatchObject({ reason: 'keys' });

    expect(made.api.install).not.toHaveBeenCalled();
  });

  it('keeps the previous keys, whatever was chosen, while a key would be lost with them', async () => {
    const made = setup({ plans: pending() });
    made.mover.crypto = lostKeys('space');
    vi.mocked(checkSpaceChain).mockResolvedValue(chainWith(key('space', { marked: true, soleHolder: true })));

    const outcome = await resume(made, [SPACE]);

    expect(outcome).toMatchObject({ finished: false, moves: [{ status: 'check', lost: true }] });
    expect(made.api.finishSpaces).not.toHaveBeenCalled();
  });

  it('says a space did not go through when the key of a collection could not be opened', async () => {
    const made = setup({ plans: pending() });
    vi.mocked(checkSpaceChain).mockResolvedValue(chainWith(key('space'), key(`collection:${COLLECTION}`)));
    made.spaceApi.get.mockResolvedValue({
      space: { id: SPACE, name: '', keyVersion: 1, keysPendingSince: null, createdAt: 0 },
      me: { user: USER, role: 'owner', state: 'confirmed', sealedSpaceKey: 'c2s', keyVersion: 1 },
      collections: [],
      collectionKeys: [{ collection: COLLECTION, keyVersion: 1, sealed: 'Y2s' }],
    } as never);
    vi.mocked(openChainedKey).mockImplementation(async (_deps, _space, _chain, collection) => {
      if (collection !== null) throw new NetworkError(new Error('offline'));
    });

    expect(await resume(made)).toMatchObject({ finished: false, moves: [{ status: 'failed' }] });
    expect(made.api.finishSpaces).not.toHaveBeenCalled();
  });

  it('says so too when the server leaves a collection this account holds out', async () => {
    const made = setup({ plans: pending() });
    vi.mocked(checkSpaceChain).mockResolvedValue(chainWith(key('space'), key(`collection:${COLLECTION}`)));

    expect(await resume(made)).toMatchObject({ finished: false, moves: [{ status: 'failed' }] });
  });

  it('reads the space again after somebody else appended, and opens what is new there', async () => {
    const made = setup({ plans: pending() });
    vi.mocked(checkSpaceChain).mockResolvedValue(chainWith(key('space')));
    made.spaceApi.appendChain.mockRejectedValueOnce(
      new ApiError(409, { type: 'urn:kemlock:problem:space-chain-conflict', title: 'moved' } as never),
    );

    expect((await resume(made)).finished).toBe(true);

    expect(made.spaceApi.get).toHaveBeenCalledTimes(2);
    expect(openChainedKey).toHaveBeenCalledTimes(2);
  });

  it('keeps the previous keys when the server lists fewer spaces than it counts', async () => {
    const made = setup({ plans: plan({ spaces: 2, previousKeys: { keyVersion: 1, sealed: encodeB64(utf8('sealed:v1')) } }) });

    expect(await resume(made, [SPACE])).toMatchObject({ finished: false, unlisted: true });
    expect(made.api.finishSpaces).not.toHaveBeenCalled();
  });
});

describe('the keys of the spaces when somebody may have a copy', () => {
  const run = async (over: { role?: string; after?: boolean[]; replace?: () => Promise<never> } = {}) => {
    const role = over.role ?? 'owner';
    const made = setup({ role, plans: plan({ previousKeys: { keyVersion: 1, sealed: encodeB64(utf8('sealed:v1')) } }) });
    vi.mocked(loadSpaceDetail).mockReset().mockResolvedValue({
      view: { me: { user: USER, role }, space: { id: SPACE } },
      trust: verified,
    } as never);
    vi.mocked(replaceKeys).mockReset();
    // The chain says which keys the previous ones could still open.
    let replaced = false;
    vi.mocked(replaceKeys).mockImplementation(async () => {
      if (over.replace) return over.replace();
      replaced = true;
      return { rewritten: 0, held: 0 };
    });
    vi.mocked(checkSpaceChain).mockImplementation(async () => {
      const key = { key: 'space', version: 1, sealSeq: 1, marked: false, needsList: false };
      return {
        kind: 'verified',
        view: { ...chainView, keys: [{ ...key, beforeRekey: !replaced || over.after?.includes(true) === true }] },
      } as never;
    });
    const outcome = await resumeSpaces(
      { api: made.deps.api, mover: made.mover, crypto: fakeCrypto, secretKeys: made.secretKeys },
      { email: EMAIL, password: 'pw', mayBeCopied: true },
    );
    return { made, outcome };
  };

  it('replaces them where this account is an owner, and only then deletes the previous keys', async () => {
    const { made, outcome } = await run();

    expect(replaceKeys).toHaveBeenCalledWith(
      expect.anything(),
      expect.anything(),
      undefined,
      expect.any(Function),
      expect.any(Function),
      { copied: true },
    );
    expect(outcome).toMatchObject({ finished: true, moves: [{ status: 'moved' }] });
    expect(outcome.moves[0]?.askOwner).toBeUndefined();
    expect(made.api.finishSpaces).toHaveBeenCalled();
  });

  it('names the spaces where an owner has to be asked', async () => {
    const { outcome } = await run({ role: 'member' });

    expect(replaceKeys).not.toHaveBeenCalled();
    expect(outcome.moves[0]).toMatchObject({ name: 'Team', askOwner: true });
  });

  it('names a space with a key this account may not replace', async () => {
    const { outcome } = await run({ after: [true] });

    expect(outcome.moves[0]?.askOwner).toBe(true);
  });

  it('names the items that kept a space’s keys from being replaced', async () => {
    const made = setup({ plans: plan({ previousKeys: { keyVersion: 1, sealed: encodeB64(utf8('sealed:v1')) } }) });
    vi.mocked(loadSpaceDetail).mockReset().mockResolvedValue({
      view: { me: { user: USER, role: 'owner' }, space: { id: SPACE } },
      trust: verified,
    } as never);
    vi.mocked(replaceKeys).mockReset().mockImplementation(async (_deps, _detail, _progress, confirmHeld) => {
      await confirmHeld?.(['item-1']);
      throw new Error('cancelled');
    });
    const key = { key: 'space', version: 1, sealSeq: 1, marked: false, needsList: false, beforeRekey: true };
    vi.mocked(checkSpaceChain).mockResolvedValue({ kind: 'verified', view: { ...chainView, keys: [key] } } as never);
    const given = { api: made.deps.api, mover: made.mover, crypto: fakeCrypto, secretKeys: made.secretKeys };

    const outcome = await resumeSpaces(given, { email: EMAIL, password: 'pw', mayBeCopied: true });
    expect(outcome.moves).toMatchObject([{ status: 'renew', items: ['item-1'] }]);

    // Left as it was, its keys are still the ones a copy could open: an owner is to be asked.
    const left = await resumeSpaces(given, { email: EMAIL, password: 'pw', mayBeCopied: true, leaveBehind: [SPACE] });
    expect(left).toMatchObject({ finished: true, moves: [{ status: 'renew', askOwner: true }] });
  });

  it('keeps the previous keys, to try again, where the replacement did not go through', async () => {
    const { made, outcome } = await run({ replace: () => Promise.reject(new NetworkError(new Error('offline'))) });

    expect(outcome).toMatchObject({ finished: false, moves: [{ status: 'renew' }] });
    expect(made.api.finishSpaces).not.toHaveBeenCalled();
  });
});
