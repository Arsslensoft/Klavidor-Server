// The app's manifest keeper: the real API, the real worker, this browser's IndexedDB.
import { createBundlesApi } from '@/api/bundles';
import { createManifestsApi } from '@/api/manifests';
import { onLeaving } from '@/app/forget';
import { api, queryClient, session } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import { checkSpaceChain } from '@/features/spaces/chain';
import { bundlePinStore, manifestHooks, spaceDeps } from '@/features/spaces/deps';
import { vaultStore } from '@/features/vault/vault';
import { spaceWritesHeld } from '@/spaces/holds';
import { createBundleHistory } from './bundleHistory';
import type { Manifest, ManifestEntry } from './format';
import { type ManifestKeeper, createManifestKeeper } from './keeper';
import { browserRecordStore } from './records';
import { createSpaceSigner } from './spaceSigner';
import { createWriteChecker, writeVerdicts } from './writes';

const accountId = () => session.getState().userId;

const spacesApi = spaceDeps.api;
const spaceSigner = createSpaceSigner({
  spaces: spacesApi,
  crypto: vaultCrypto,
  accountId,
  // A space with a chain is read from the chain the worker verified, as the space page does.
  chain: (space, me) => checkSpaceChain(spaceDeps, space, me),
  trace: { crypto: spaceDeps.crypto, pins: spaceDeps.pins },
});

/**
 * Whether nothing of the space is to be taken in or signed now: a removed member is back after a
 * restore, or its chain, which is what tells, can't be read.
 */
export async function spaceHeld(space: string): Promise<boolean> {
  const me = accountId();
  if (me === null) return false;
  const trust = await checkSpaceChain(spaceDeps, space, me).catch(() => undefined);
  return trust === undefined || trust.kind === 'unverified' || spaceWritesHeld(space);
}

/** `VaultDeps.vouches`: whether an accepted list's word counts for a copy in `collection`. */
export function listVouches(list: Manifest, collection?: string, entry?: ManifestEntry): Promise<boolean> {
  return manifestKeeper.listVouches(list, collection, entry);
}

export const manifestKeeper: ManifestKeeper = createManifestKeeper({
  held: spaceHeld,
  shown: () => {
    // What the vault holds back it says itself.
    const waiting = new Set([...vaultStore.waiting.values()].map((dto) => dto.owner));
    const owners = [...vaultStore.items.values(), ...vaultStore.unopened.values()].map((item) => item.owner);
    return [...new Set(owners)].filter((owner) => owner.startsWith('space:') && !waiting.has(owner));
  },
  // Once the sync under way, which a new one would only join, is over (the key is `vaultKey`).
  syncAgain: () =>
    void setTimeout(() => void queryClient.invalidateQueries({ queryKey: ['vault'], refetchType: 'all' }), 0),
  api: createManifestsApi(api),
  crypto: vaultCrypto,
  records: browserRecordStore(typeof indexedDB === 'undefined' ? undefined : indexedDB, spaceDeps.crypto),
  accountId,
  spaceSigner,
  uncompared: async (space) => {
    const me = accountId();
    return me !== null && (await checkSpaceChain(spaceDeps, space, me)).kind === 'first-contact';
  },
  // The spaces the account is a confirmed member of: what is checked, and where a 404 means "left".
  spaces: async () =>
    (await spacesApi.list()).filter((entry) => entry.member.state === 'confirmed').map((entry) => entry.space.id),
});

// The write signature of each item the server serves (docs/crypto.md, "Signed item writes"): the
// account's own key for its own vault, the space's vouched member for a space.
// A write names the key version it was signed under; one under a version the writer has replaced
// is checked against that version's bundle, from the server's history, when it is the one this
// browser pinned while it was current.
const bundleHistory = createBundleHistory({
  api: createBundlesApi(api),
  crypto: vaultCrypto,
  accountId,
  pins: bundlePinStore,
});

export const writeChecker = createWriteChecker({
  crypto: vaultCrypto,
  accountId,
  spaceSigner,
  history: bundleHistory,
});

// A lock, a sign-out, a hidden or closed tab: what was written is listed first. A closing page may
// not finish it; the next sync lists what the account signed and no manifest has.
onLeaving(() => manifestKeeper.publishPending());
if (typeof document !== 'undefined') {
  const publish = () => void manifestKeeper.publishPending();
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') publish();
  });
  window.addEventListener('pagehide', publish);
}

// The items a key replacement writes into a space are listed in its manifest like any other write.
manifestHooks.wrote = (items) => manifestKeeper.wrote(items);
manifestHooks.list = (spaceId) => manifestKeeper.acceptedList(`space:${spaceId}`);
manifestHooks.published = async () => {
  await manifestKeeper.settled();
  return manifestKeeper.flush();
};
manifestHooks.writeVerdicts = (items, from) => writeVerdicts(writeChecker, items, from);
// A key box its sealer signed under a key version they have since replaced is checked against that
// version's bundle, the same way a write is.
manifestHooks.pastBundle = (account, version) => bundleHistory.past(account, version);
