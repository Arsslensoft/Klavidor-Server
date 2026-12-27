// The replacement through the hook the Security page uses: what the person is asked, and when.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, renderHook, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, NetworkError } from '@/api/errors';
import type { InstallRequest, RotationPlanDto } from '@/api/rotation';
import type { ItemDto } from '@/api/types';
import { passkeyNotes } from '@/features/auth/passkeyNotes';
import { secretKeys } from '@/features/secretKey/store';
import { oldCopyNotes } from '@/lib/wrapMarks';
import { encodeB64, utf8 } from '@/lib/b64url';
import { makeBundleB64 } from '@/test/bundles';
import { crypto as fakeCrypto, fakeSecretKey, resetFakeCrypto } from '@/test/fake-crypto';
import { useRotateKeys } from './useRotateKeys';

const mocks = vi.hoisted(() => ({
  state: { userId: '00000000-0000-4000-8000-000000000001', deviceId: '00000000-0000-4000-8000-0000000000d1' },
  verify: vi.fn(async () => undefined),
  rotation: { plan: vi.fn(), stage: vi.fn(), abandon: vi.fn(), install: vi.fn(), finishSpaces: vi.fn() },
  /** What the server says it takes: nothing, unless a test says otherwise. */
  features: [] as string[],
  api: {
    send: vi.fn(),
    accountKeys: vi.fn(),
    prelogin: vi.fn(),
    opaqueStart: vi.fn(),
    sync: vi.fn(),
    holdSession: vi.fn(),
  },
}));

vi.mock('@/api/rotation', async (original) => ({
  ...(await original<typeof import('@/api/rotation')>()),
  createRotationApi: () => mocks.rotation,
}));
vi.mock('@/api/sends', () => ({ createSendsApi: () => ({ list: async () => [] }) }));
vi.mock('@/api/passkeys', () => ({ createPasskeysApi: () => ({ list: async () => [] }) }));
vi.mock('@/api/profile', () => ({
  createProfileApi: () => ({
    get: async () => ({ secretKeyVersion: 2 }),
    credentialsStart: async () => ({ response: 'cmVzcA', ticket: 'ticket' }),
  }),
}));
vi.mock('@/api/bundles', () => ({ createBundlesApi: () => ({}) }));
vi.mock('@/app/services', () => ({
  api: mocks.api,
  queryClient: {},
  reloadShare: {},
  session: {
    subscribe: () => () => undefined,
    getState: () => mocks.state,
    sealedRoot: { clear: () => undefined },
    keepForReload: () => undefined,
    tokenStore: { set: () => undefined },
  },
}));
vi.mock('@/app/persistence', () => ({ keepReloadCopy: async () => undefined }));
vi.mock('@/local/stores', () => ({}));
vi.mock('@/features/spaces/deps', () => ({ spaceDeps: {} }));
vi.mock('@/manifest/instance', () => ({
  manifestKeeper: {
    rotationManifest: async () => null,
    wrote: async () => undefined,
    flush: async () => undefined,
    verify: mocks.verify,
  },
}));
vi.mock('@/features/vault/hooks', () => ({
  checkItems: async () => ({ list: true, behind: [], held: [], unreadable: [], name: (id: string) => id }),
}));
vi.mock('@/features/secretKey/browser', () => ({ serverFeatures: async () => mocks.features }));
vi.mock('@/features/secretKey/store', async (original) => {
  const real = await original<typeof import('@/features/secretKey/store')>();
  return { ...real, secretKeys: real.createSecretKeyStore(real.memoryBackend()) };
});

const USER = mocks.state.userId;
const GRANTEE = '00000000-0000-4000-8000-0000000000c1';
const A = '00000000-0000-4000-8000-00000000000a';
const B = '00000000-0000-4000-8000-00000000000b';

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

function item(id: string, keyVersion = 1): ItemDto {
  return {
    id,
    owner: `user:${USER}`,
    kind: 'login',
    format: 'kem1',
    revision: 1,
    keyVersion,
    ciphertext: encodeB64(utf8(JSON.stringify([id, `user:${USER}`, 'login', 1, '{"name":"x"}']))),
    itemKey: encodeB64(utf8('item-key')),
  };
}

function serve(items: ItemDto[]) {
  mocks.api.sync.mockImplementation(async () => ({
    notModified: false,
    page: { items, cursor: 'c', more: false },
  }));
}

async function mounted(email: string, twoStep = false) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  );
  const hook = renderHook(() => useRotateKeys(email, twoStep), { wrapper });
  await waitFor(() => expect(hook.result.current.props.impact).toBeDefined());
  return hook;
}

type Hook = Awaited<ReturnType<typeof mounted>>;
type Start = Parameters<Hook['result']['current']['props']['actions']['start']>[0];

const INPUT: Start = { password: 'pw', makeKit: false, emergencyKeep: {} };

async function start(hook: Hook, input: Start = INPUT) {
  let outcome: unknown;
  await act(async () => {
    outcome = await hook.result.current.props.actions.start(input);
  });
  return outcome;
}

const installed = () => mocks.rotation.install.mock.calls[0]?.[0] as InstallRequest | undefined;

const spies: Array<{ mockRestore(): void }> = [];

beforeEach(async () => {
  vi.clearAllMocks();
  mocks.features = [];
  resetFakeCrypto();
  await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  mocks.rotation.plan.mockImplementation(async () => plan());
  mocks.rotation.stage.mockImplementation(async (request: { items: unknown[] }) => ({ staged: request.items.length }));
  mocks.rotation.abandon.mockImplementation(async () => undefined);
  mocks.rotation.install.mockImplementation(async () => ({ keyVersion: 2, tokens: null }));
  mocks.api.send.mockImplementation(async () => undefined);
  mocks.api.accountKeys.mockImplementation(async () => ({}));
  mocks.api.prelogin.mockImplementation(async () => ({
    memoryKib: 65536,
    iterations: 3,
    parallelism: 4,
    salt: encodeB64(new Uint8Array(16)),
  }));
  mocks.api.opaqueStart.mockImplementation(async () => ({ response: encodeB64(utf8('resp')), loginState: 'state' }));
  mocks.api.holdSession.mockImplementation(() => () => undefined);
  serve([item(A), item(B)]);
});

afterEach(() => {
  for (const spy of spies.splice(0)) spy.mockRestore();
});

describe('useRotateKeys', () => {
  it('asks for another Secret Key once the held one is refused', async () => {
    const email = 'held@example.org';
    await secretKeys.confirm(email, ['KL2', ...Array<string>(10).fill('00000'), '00001'].join('-'));
    spies.push(vi.spyOn(fakeCrypto, 'opaqueLoginFinish').mockRejectedValue(new Error('refused')));
    const hook = await mounted(email);
    expect(hook.result.current.props.usesSecretKey).toBe(false);

    expect(await start(hook)).toBe(false);

    expect(hook.result.current.props.usesSecretKey).toBe(true);
    expect(hook.result.current.error?.id).toBe('security.rotate.error.heldKey');
    expect(mocks.rotation.stage).not.toHaveBeenCalled();
  });

  it('asks for a new Secret Key while an old copy that opened the vault is written down', async () => {
    const email = 'noted@example.org';
    await secretKeys.confirm(email, ['KL2', ...Array<string>(10).fill('00000'), '00001'].join('-'));
    oldCopyNotes.note(USER);
    const hook = await mounted(email);
    expect(hook.result.current.props.impact?.oldPasskeyCopy).toBe(true);

    // Started without saying so: the note says it.
    expect(await start(hook)).toBe(false);

    expect(hook.result.current.error?.id).toBe('security.rotate.error.needsNewKey');
    expect(mocks.rotation.install).not.toHaveBeenCalled();
    oldCopyNotes.clear(USER);
  });

  it('says how many items have two versions', async () => {
    mocks.rotation.plan.mockImplementation(async () => plan({ conflicts: 2 }));
    const hook = await mounted('conflicts@example.org');

    expect(await start(hook)).toBe(false);

    expect(hook.result.current.error).toEqual({ id: 'security.rotate.error.conflictsCount', values: { n: 2 } });
  });

  it('says it is not known whether the keys were replaced when the install is answered 401', async () => {
    mocks.rotation.install.mockImplementation(async () => {
      throw new ApiError(401, { type: 'urn:kemlock:problem:unauthorized', title: 'no' } as never);
    });
    const hook = await mounted('refused@example.org');

    await start(hook);

    expect(hook.result.current.props.done).toMatchObject({ failed: true, unknown: true });
    expect(hook.result.current.error?.id).toBe('security.rotate.error.unknown');
  });

  it('asks for a code only once everything is staged, right before the install', async () => {
    const hook = await mounted('code@example.org', true);
    let started: Promise<unknown> = Promise.resolve();
    act(() => {
      started = hook.result.current.props.actions.start(INPUT);
    });
    await waitFor(() => expect(hook.result.current.props.confirming).toBeTruthy());

    expect(hook.result.current.props.confirming?.askProof).toBe(true);
    const staged = mocks.rotation.stage.mock.invocationCallOrder[0] ?? Number.POSITIVE_INFINITY;
    expect(mocks.api.send.mock.invocationCallOrder[0]).toBeGreaterThan(staged);
    expect(mocks.rotation.install).not.toHaveBeenCalled();

    await act(async () => {
      hook.result.current.props.actions.cancelKit?.();
      await started;
    });
    expect(mocks.rotation.install).not.toHaveBeenCalled();
    expect(hook.result.current.error).toBeUndefined();
  });

  it('seals nothing to a contact whose keys changed after they were compared', async () => {
    const grant = (bundle: string) => ({
      id: 'g1',
      state: 'confirmed',
      granteeId: GRANTEE,
      granteeEmail: 'ana@example.org',
      granteeBundle: bundle,
      granteeBundleSignature: encodeB64(utf8('sig')),
    });
    const compared = makeBundleB64(GRANTEE);
    mocks.rotation.plan
      .mockImplementationOnce(async () => plan({ emergency: [grant(compared)] }))
      .mockImplementation(async () => plan({ emergency: [grant(makeBundleB64(GRANTEE, 1, 0x33))] }));
    const hook = await mounted('contact@example.org');
    await waitFor(() => expect(hook.result.current.props.impact?.contacts).toHaveLength(1));
    const listed = hook.result.current.props.impact?.contacts[0]?.bundle;
    expect(listed).toBe(compared);

    await start(hook, { ...INPUT, emergencyKeep: { g1: compared } });

    expect(installed()?.emergency).toEqual([]);
    expect(installed()?.dropEmergency).toEqual(['g1']);
  });

  it('leaves an item under an older key behind only once the person has said so', async () => {
    serve([item(A), item(B, 0)]);
    const reseal = fakeCrypto.rotationResealItem.bind(fakeCrypto);
    spies.push(
      vi
        .spyOn(fakeCrypto, 'rotationResealItem')
        .mockImplementation((given) => (given.id === B ? Promise.reject(new Error('does not open')) : reseal(given))),
    );
    const hook = await mounted('older@example.org');

    expect(await start(hook)).toBe(false);
    expect(hook.result.current.props.leftBehind).toEqual([B]);
    expect(hook.result.current.error?.id).toBe('security.rotate.items.older');
    expect(mocks.rotation.install).not.toHaveBeenCalled();

    expect(await start(hook, { ...INPUT, goOnWithout: [B] })).toBe(true);
    expect(mocks.rotation.stage.mock.calls[0]?.[0]).toMatchObject({ items: [{ id: A }] });
    expect(installed()).toBeDefined();
  });
});

describe('useRotateKeys, on a server with the features', () => {
  const NEW_KEY = fakeSecretKey(3);
  const WITH_BOTH: Start = { ...INPUT, makeKit: true, newSecretKey: NEW_KEY };

  beforeEach(() => {
    mocks.features = ['secret-key', 'rotation-2', 'prf-wrap-2'];
  });

  /** Starts, types a piece of the new kit back, and waits for the end. */
  async function replace(email: string) {
    const hook = await mounted(email);
    await waitFor(() => expect(hook.result.current.props.impact?.offersNewKey).toBe(true));
    let started: Promise<unknown> = Promise.resolve();
    act(() => {
      started = hook.result.current.props.actions.start(WITH_BOTH);
    });
    await waitFor(() => expect(hook.result.current.props.confirming?.pieces.length).toBeGreaterThan(0));
    const piece = hook.result.current.props.confirming?.pieces[0] as string;
    let outcome: unknown;
    await act(async () => {
      hook.result.current.props.actions.confirmKit?.(piece);
      outcome = await started;
    });
    return { hook, outcome };
  }

  it('keeps the new Secret Key and takes back the offer once the key is replaced', async () => {
    const email = 'both@example.org';
    oldCopyNotes.note(USER);
    passkeyNotes.setOldCopy('renewed');

    const { hook, outcome } = await replace(email);

    expect(outcome).toBe(true);
    expect(installed()?.kit).toBeDefined();
    expect(hook.result.current.props.done).toMatchObject({ newKey: true });
    expect((await secretKeys.find(email)).current).toBe(NEW_KEY);
    expect(oldCopyNotes.has(USER)).toBe(false);
    expect(passkeyNotes.oldCopy()).toBeUndefined();
  });

  it('leaves the kit and the new key on screen, and the key waiting, when the answer is lost', async () => {
    const email = 'lost@example.org';
    mocks.rotation.install.mockImplementation(async () => {
      throw new NetworkError(new Error('gone'));
    });

    const { hook, outcome } = await replace(email);

    expect(outcome).toBe('ended');
    expect(hook.result.current.props.done).toMatchObject({ failed: true, unknown: true, secretKey: NEW_KEY });
    expect(hook.result.current.props.done?.kit?.pieces.length).toBeGreaterThan(0);
    expect((await secretKeys.find(email)).pending).toBe(NEW_KEY);
  });

  it('says nothing of the old kit or key when another device replaced the key meanwhile', async () => {
    mocks.rotation.install.mockImplementation(async () => {
      // The keys read afterwards are another replacement's.
      mocks.rotation.plan.mockImplementation(async () => plan({ keyVersion: 2 }));
      throw new ApiError(409, { type: 'urn:kemlock:problem:rotation-stale-version', title: 'no' } as never);
    });

    const { hook, outcome } = await replace('overtaken@example.org');

    expect(outcome).toBe(false);
    expect(hook.result.current.props).toMatchObject({ overtaken: true, kitUnused: false, keyUnused: false });
    expect(hook.result.current.error?.id).toBe('security.rotate.error.superseded');
  });

  it('has the lists judged again once the spaces were finished, so none stays called unchecked', async () => {
    const hook = await mounted('spaces@example.org');
    mocks.verify.mockClear();

    await act(async () => {
      await hook.result.current.props.actions.finishSpaces?.({});
    });

    expect(mocks.verify).toHaveBeenCalledWith(true);
  });
});
