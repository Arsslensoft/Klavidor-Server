// The shared spaces' part of replacing the vault key (docs/crypto.md, "Rotating the root key",
// "Spaces"). A space's keys are sealed to the account's public key, which the replacement changes.
// No React in here, so it is tested with fakes.
//
//   - before the install, `prepareSpaces` opens every space's keys, and stops the replacement, with
//     nothing changed, for a space they could not be moved in afterwards;
//   - after it, `moveSpaces` appends `rekey` and `seal` in a space with a history, and seals this
//     account's own copies again in one without, then signs again the space's list of items where
//     this account had signed it (`keepSpaceLists` reads those lists while the old keys check them);
//   - `finishSpaces` then has the server delete the previous private keys.
//
// Every step can be done again, so a page that was closed on the way is finished by any device:
// `resumeSpaces` opens the previous private keys the server kept and goes over the spaces once more.
import type { BundlesApi } from '@/api/bundles';
import type { PasswordProof } from '@/api/eraseAccount';
import { isApiError } from '@/api/errors';
import type { RotationApi } from '@/api/rotation';
import type { SpaceSummaryDto, SpaceViewDto } from '@/api/spaces';
import type { Proof } from '@/api/twoStep';
import type { CryptoPort } from '@/crypto-port';
import { type ChainView, CryptoError } from '@/crypto/types';
import { signedInAccount } from '@/features/spaces/boxes';
import { checkSpaceChain, openChainedKey } from '@/features/spaces/chain';
import { SpaceUnreachableError, openSpaceKeysRead } from '@/features/spaces/keys';
import { type SpaceDeps, loadSpaceDetail, replaceKeys } from '@/features/spaces/model';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { uuidBytes } from '@/sharing/bundle';
import { spaceWritesHeld } from '@/spaces/holds';
import { type ReauthDeps, reauthenticate } from './reauth';

/**
 * What became of a space:
 *   moved   its keys are sealed to the new keys
 *   waits   another member has to seal them to this account, or confirm it again
 *   check   the person has to open the space and settle what it asks first
 *   failed  it did not go through; trying again may
 *   renew   moved, but the keys a copy of the old ones could open are still to be replaced
 */
export type SpaceMoveStatus = 'moved' | 'waits' | 'check' | 'failed' | 'renew';

export interface SpaceMove {
  space: string;
  /** The space's name, when its key opens here. */
  name: string | null;
  status: SpaceMoveStatus;
  /**
   * Deleting the previous keys now would lose a key of this space, or it can't be said that it
   * would not.
   */
  lost?: boolean;
  /** Keys of it may be copied and this account can't replace them: an owner is to be asked. */
  askOwner?: boolean;
  /** The items that kept its keys from being replaced: nothing here can vouch for them. */
  items?: string[];
}

export interface SpacesOutcome {
  moves: SpaceMove[];
  /** The server has deleted the previous keys: there is nothing left to do. */
  finished: boolean;
  /** The server listed fewer spaces than it says the account is in: nothing is deleted. */
  unlisted?: boolean;
}

/** The bundle before the replacement, as the key worker knows it. */
export interface PreviousBundle {
  keyVersion: number;
  fingerprint: string;
}

/**
 * Why a space stops the replacement before anything is changed:
 *   check   the person has to open it and settle what it asks
 *   keys    a key of it is waiting to be replaced, and only this account holds it
 *   move    it has no history, and nobody could give this account its keys again
 */
export type SpaceHindrance = 'check' | 'keys' | 'move';

/** A space whose keys could not be moved afterwards: the vault key is not replaced yet. */
export class SpaceNotReadyError extends Error {
  readonly space: string;
  readonly reason: SpaceHindrance;
  readonly spaceName: string | null;
  constructor(space: string, reason: SpaceHindrance = 'check', spaceName: string | null = null) {
    super('a shared space has to be checked before the vault key is replaced');
    this.name = 'SpaceNotReadyError';
    this.space = space;
    this.reason = reason;
    this.spaceName = spaceName;
  }
}

export interface SpaceMoverDeps {
  spaces: SpaceDeps;
  crypto: Pick<CryptoPort, 'buildRekey' | 'ownExchangeKey' | 'fingerprint'>;
  /** The server's past bundles, each taken only with the previous keys' fingerprint. */
  bundles?: Pick<BundlesApi, 'at'>;
  /** The spaces' signed lists of items, as this browser keeps them (manifest/keeper.ts). */
  lists?: {
    /** Reads the list and keeps it, if its signature checks now. */
    keep: (space: string) => Promise<unknown>;
    /** Signs it again with the account's keys, where this account signed the one kept. */
    sign: (space: string) => Promise<unknown>;
  };
}

/** Whether a space is left in a state where the previous keys may still be needed. */
export const isUnsettled = (move: SpaceMove) =>
  move.status === 'check' || move.status === 'failed' || move.status === 'renew';

export const unsettled = (moves: readonly SpaceMove[]) => moves.some(isUnsettled);

/**
 * Whether the previous keys may be deleted: every space was listed, none would lose a key, and each
 * one still unsettled is one the person chose to leave, having been shown it (`leave`).
 */
export function deletable(moves: readonly SpaceMove[], unlisted: boolean, leave: readonly string[] = []): boolean {
  return !unlisted && moves.every((move) => !isUnsettled(move) || (move.lost !== true && leave.includes(move.space)));
}

/** Whether a key this account holds is held by no other confirmed member. */
const atRisk = (chain: ChainView) => chain.keys.some((key) => key.soleHolder === true);

const sameFingerprint = (a: string, b: string) => a.replace(/\s/g, '') === b.replace(/\s/g, '');

const seals = (role: string) => role === 'owner' || role === 'admin';

/** Whether members a restored server brought back are still to be settled. */
const heldBack = (spaceId: string, trust: { returned?: string[] }) =>
  (trust.returned?.length ?? 0) > 0 || spaceWritesHeld(spaceId);

/** The spaces whose keys this account holds. */
async function confirmedSpaces(deps: SpaceMoverDeps): Promise<SpaceSummaryDto[]> {
  return (await deps.spaces.api.list()).filter((summary) => summary.member.state === 'confirmed');
}

/** Whether another confirmed member could seal the space's keys to this account again. */
async function othersCanSeal(deps: SpaceMoverDeps, spaceId: string, me: string): Promise<boolean> {
  const members = await deps.spaces.api.members(spaceId);
  return members.some((member) => member.user !== me && member.state === 'confirmed' && seals(member.role));
}

/**
 * Opens every key the chain has sealed to this account. `space` says the space key was one of them,
 * `complete` that none which a move would seal again was missing or failed to open.
 */
async function openChain(
  deps: SpaceMoverDeps,
  spaceId: string,
  chain: ChainView,
  view: SpaceViewDto,
): Promise<{ space: boolean; complete: boolean }> {
  let space = false;
  let complete = true;
  for (const key of chain.keys) {
    if (key.sealSeq === undefined) continue;
    const collection = key.key === 'space' ? null : key.key.slice('collection:'.length);
    const copy =
      collection === null
        ? view.me.sealedSpaceKey
          ? { sealed: view.me.sealedSpaceKey, keyVersion: view.me.keyVersion ?? view.space.keyVersion }
          : undefined
        : view.collectionKeys.find((c) => c.collection === collection);
    const opened = copy
      ? await openChainedKey(deps.spaces, spaceId, chain, collection, copy.keyVersion, copy.sealed).then(
          () => true,
          () => false,
        )
      : false;
    if (opened && collection === null) space = true;
    // A key marked for replacement is never sealed again, so it does not matter to the move.
    if (!opened && !key.marked) complete = false;
  }
  return { space, complete };
}

/**
 * Before the install, while the account's keys are the ones the spaces know: opens each space's
 * keys, which stay open in the key worker afterwards. Throws {@link SpaceNotReadyError}, with
 * nothing changed, for a space that could not be moved.
 */
export async function prepareSpaces(deps: SpaceMoverDeps, keyVersion: number): Promise<PreviousBundle> {
  for (const summary of await confirmedSpaces(deps)) {
    const spaceId = summary.space.id;
    const view = await deps.spaces.api.get(spaceId);
    const me = signedInAccount(deps.spaces, view.me.user);
    const trust = await checkSpaceChain(deps.spaces, spaceId, me);
    if (trust.kind === 'unverified' && trust.reason === 'unreachable') throw new SpaceUnreachableError();
    if (trust.kind === 'verified') {
      // After a restore nothing is written for the space until the person settles who came back:
      // moving it would seal its keys to them.
      if (heldBack(spaceId, trust)) throw new SpaceNotReadyError(spaceId, 'check', await spaceName(deps, summary));
      await openChain(deps, spaceId, trust.view, view);
      // Nothing is sealed while such a key, or the space key, waits to be replaced, and a key only
      // this account holds would be lost with the old private keys.
      const { keys } = trust.view;
      const spaceMarked = keys.some((key) => key.key === 'space' && key.marked);
      if (keys.some((key) => key.soleHolder === true && (key.marked || spaceMarked))) {
        throw new SpaceNotReadyError(spaceId, 'keys', await spaceName(deps, summary));
      }
      continue;
    }
    if (trust.kind !== 'unchained') throw new SpaceNotReadyError(spaceId, 'check', await spaceName(deps, summary));
    const opened = await openSpaceKeysRead(deps.spaces, spaceId, view).catch(() => null);
    const sealable = opened !== null && opened.readOnly.length === 0 && view.space.keysPendingSince === null;
    // With no history, only an owner or admin seals keys again: this account, where it is one and
    // can open every key, or else another who can confirm it afterwards.
    if (!(sealable && seals(view.me.role)) && !(await othersCanSeal(deps, spaceId, me))) {
      throw new SpaceNotReadyError(spaceId, 'move', await spaceName(deps, summary));
    }
  }
  return { keyVersion, fingerprint: await deps.spaces.crypto.ownFingerprint() };
}

/** How long the install waits for the spaces' lists, all of them together. */
export const KEEP_LISTS_MS = 5_000;

/**
 * Before the install: each space's list as it is now is kept while its signature can still be
 * checked, so that it can be signed again with the new keys. They are read side by side, and one that
 * can't be read, or not in time, stops nothing: a code the person typed is good for a short while.
 */
export async function keepSpaceLists(deps: SpaceMoverDeps): Promise<void> {
  const { lists } = deps;
  if (!lists) return;
  const kept = confirmedSpaces(deps)
    .then((spaces) => Promise.all(spaces.map((summary) => lists.keep(summary.space.id).catch(() => undefined))))
    .catch(() => undefined);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, KEEP_LISTS_MS);
  });
  await Promise.race([kept, late]);
  clearTimeout(timer);
}

/**
 * The space dependencies for after the replacement: a box this account signed with its previous
 * key is checked against the previous bundle, taken from the server only with that fingerprint.
 */
function withPreviousBundle(deps: SpaceMoverDeps, me: string, previous: PreviousBundle): SpaceDeps {
  const { bundles } = deps;
  if (!bundles) return deps.spaces;
  return {
    ...deps.spaces,
    pastBundle: async (account, version) => {
      if (account === me && version === previous.keyVersion) {
        const served = await bundles.at(account, version);
        if (served) {
          const bundle = decodeB64(served.publicBundle);
          if (sameFingerprint(await deps.crypto.fingerprint(bundle), previous.fingerprint)) return bundle;
        }
      }
      return (await deps.spaces.pastBundle?.(account, version)) ?? null;
    },
  };
}

/** A space with no history: this account's own copies of its keys, sealed and signed again. */
async function resealOwn(
  deps: SpaceMoverDeps,
  view: SpaceViewDto,
  me: string,
  previous: PreviousBundle,
): Promise<SpaceMoveStatus> {
  const spaceId = view.space.id;
  // An owner or admin confirms this account again; the server takes no copy from anyone else.
  if (!seals(view.me.role)) return (await othersCanSeal(deps, spaceId, me)) ? 'waits' : 'check';
  const opened = await openSpaceKeysRead(withPreviousBundle(deps, me, previous), spaceId, view).catch(() => null);
  if (!opened || opened.readOnly.length > 0 || view.space.keysPendingSince !== null) {
    return (await othersCanSeal(deps, spaceId, me)) ? 'waits' : 'check';
  }
  const recipientKx1 = await deps.crypto.ownExchangeKey();
  const recipientId = uuidBytes(me);
  const space = await deps.spaces.crypto.sealSpaceKeyTo({ spaceId, recipientKx1, recipientId });
  const collectionKeys = [];
  // A collection waiting for its key to be replaced takes no copy; the replacement seals it anew.
  const stale = new Set(view.collections.filter((c) => c.staleSince !== null).map((c) => c.id));
  for (const copy of view.collectionKeys.filter((c) => !stale.has(c.collection))) {
    const box = await deps.spaces.crypto.sealCollectionKeyTo({
      spaceId,
      collectionId: copy.collection,
      recipientKx1,
      recipientId,
    });
    collectionKeys.push({
      collection: copy.collection,
      sealed: encodeB64(box.sealed),
      signature: encodeB64(box.signature),
    });
  }
  await deps.spaces.api.reseal(spaceId, {
    members: [
      {
        user: me,
        sealedSpaceKey: encodeB64(space.sealed),
        sealedSpaceKeySignature: encodeB64(space.signature),
        collectionKeys,
      },
    ],
  });
  // A copy left out stays under the old keys: another member has to be able to give it again.
  if (view.collectionKeys.some((c) => stale.has(c.collection)) && !(await othersCanSeal(deps, spaceId, me))) {
    return 'check';
  }
  return 'moved';
}

async function moveSpace(
  deps: SpaceMoverDeps,
  spaceId: string,
  previous: PreviousBundle,
): Promise<Pick<SpaceMove, 'status' | 'lost'>> {
  // Until the space says which keys only this account holds, the previous keys may be needed.
  let lost = true;
  const as = (status: SpaceMoveStatus) =>
    lost && (status === 'check' || status === 'failed') ? { status, lost } : { status };
  try {
    let view = await deps.spaces.api.get(spaceId);
    const me = signedInAccount(deps.spaces, view.me.user);
    // Verified anew, now that the previous keys are open: a chain this account alone wrote comes
    // back trusted then. Any other is for the person to compare under Spaces, never taken here.
    let trust = await checkSpaceChain(deps.spaces, spaceId, me, { again: true });
    if (trust.kind === 'unchained') {
      lost = !(await othersCanSeal(deps, spaceId, me));
      return as(await resealOwn(deps, view, me, previous));
    }
    for (let attempt = 0; ; attempt++) {
      if (trust.kind !== 'verified') {
        if (trust.kind === 'first-contact') lost = atRisk(trust.view);
        return as(trust.kind === 'unverified' && trust.reason === 'unreachable' ? 'failed' : 'check');
      }
      lost = atRisk(trust.view);
      if (heldBack(spaceId, trust)) return as('check');
      // A chain still at keys from before the previous ones can't be handed over by this account
      // any more: another member confirms it again.
      const recorded = trust.view.members.find((member) => member.id === me)?.bundle;
      if (recorded !== undefined) {
        const print = await deps.crypto.fingerprint(decodeB64(recorded));
        const known = [previous.fingerprint, await deps.spaces.crypto.ownFingerprint()];
        if (!known.some((one) => sameFingerprint(print, one))) return as('waits');
      }
      const opened = await openChain(deps, spaceId, trust.view, view);
      const at = (deps.spaces.now ?? (() => Math.floor(Date.now() / 1000)))();
      // It throws `invalid` for a chain that records neither these keys nor the previous ones.
      const built = await deps.crypto.buildRekey(spaceId, at).catch((error: unknown) => {
        if (error instanceof CryptoError && error.code === 'invalid') return null;
        throw error;
      });
      if (!built?.ok) return as('check');
      // Nothing to append: an earlier attempt, here or on another device, did what could be done.
      if (built.records.length > 0) {
        try {
          await deps.spaces.api.appendChain(spaceId, {
            records: built.records,
            seals: built.seals,
            names: built.names,
          });
        } catch (error) {
          if (attempt > 0 || !isApiError(error, 'space-chain-conflict')) throw error;
          // Somebody else appended meanwhile, maybe a new key: read it all again and build on it.
          view = await deps.spaces.api.get(spaceId);
          trust = await checkSpaceChain(deps.spaces, spaceId, me, { again: true });
          continue;
        }
        // Verified again, which keeps the anchor at the new head.
        if ((await checkSpaceChain(deps.spaces, spaceId, me)).kind !== 'verified') return as('check');
      }
      lost = built.left.length > 0;
      if (lost) return as('check');
      if (!opened.complete) return as('failed');
      return as(opened.space ? 'moved' : 'waits');
    }
  } catch {
    return as('failed');
  }
}

async function spaceName(deps: SpaceMoverDeps, summary: SpaceSummaryDto): Promise<string | null> {
  try {
    return await deps.spaces.crypto.openName({
      spaceId: summary.space.id,
      keyVersion: summary.space.keyVersion,
      kind: 'space',
      id: summary.space.id,
      ciphertext: decodeB64(summary.space.name),
    });
  } catch {
    return null;
  }
}

/**
 * After a replacement made because somebody may have a copy: the space's keys they could open with
 * it are replaced, as after removing a member. Nothing is held back without the person, so a space
 * with items nobody vouches for is left to try again or for another owner.
 */
async function renewKeys(
  deps: SpaceMoverDeps,
  spaceId: string,
  previous: PreviousBundle,
): Promise<'renewed' | 'owner' | { blocked: string[] }> {
  const blocked: string[] = [];
  // Nothing is held back without the person: the items are named instead.
  const refuse = async (ids: string[]) => {
    blocked.push(...ids);
    return false;
  };
  try {
    const served = await deps.spaces.api.get(spaceId);
    const me = signedInAccount(deps.spaces, served.me.user);
    const spaces = withPreviousBundle(deps, me, previous);
    const detail = await loadSpaceDetail(spaces, spaceId);
    // Without a history there is no record that replaces a key.
    if (!seals(detail.view.me.role) || detail.trust?.kind === 'unchained') return 'owner';
    await replaceKeys(spaces, detail, undefined, refuse, refuse, { copied: true });
    const after = await checkSpaceChain(spaces, spaceId, me);
    if (after.kind !== 'verified') return { blocked };
    // What is left is what this account may not replace.
    return after.view.keys.some((key) => key.beforeRekey === true) ? 'owner' : 'renewed';
  } catch {
    return { blocked };
  }
}

/**
 * Moves every space to the new keys, one at a time. A space that fails doesn't stop the others.
 * `expected` is how many the server says the account is in: it says whether one was not listed.
 */
export async function moveSpaces(
  deps: SpaceMoverDeps,
  previous: PreviousBundle,
  expected: number,
  /** Somebody may have a copy of the old keys: the spaces' own keys are replaced too. */
  renew = false,
): Promise<{ moves: SpaceMove[]; unlisted: boolean }> {
  const listed = await deps.spaces.api.list();
  // The server's count takes an invitation accepted and not yet confirmed too: no key of it is
  // held, so nothing is moved there.
  const member = listed.filter((s) => s.member.state === 'accepted' || s.member.state === 'confirmed');
  const moves: SpaceMove[] = [];
  for (const summary of member.filter((s) => s.member.state === 'confirmed')) {
    const space = summary.space.id;
    const moved = await moveSpace(deps, space, previous);
    // The space's list still carries the replaced key: it is signed again before anything else reads
    // it. Should that fail, a browser that holds the list signs it later.
    if (moved.status === 'moved') await deps.lists?.sign(space).catch(() => undefined);
    // The name is read before its key is replaced: the list's copy is under the old one.
    const move: SpaceMove = { space, name: await spaceName(deps, summary), ...moved };
    if (renew && (move.status === 'moved' || move.status === 'waits')) {
      const renewed = move.status === 'moved' ? await renewKeys(deps, space, previous) : 'owner';
      if (renewed === 'owner') move.askOwner = true;
      else if (renewed !== 'renewed') {
        move.status = 'renew';
        if (renewed.blocked.length > 0) move.items = renewed.blocked;
      }
    }
    moves.push(move);
  }
  return { moves, unlisted: member.length < expected };
}

export interface FinishSpacesDeps extends Omit<ReauthDeps, 'crypto'> {
  api: ReauthDeps['api'] & Pick<RotationApi, 'finishSpaces'>;
  crypto: ReauthDeps['crypto'] & Pick<CryptoPort, 'previousKeysForget'>;
}

export interface FinishSpacesInput {
  email: string;
  hasPassword: boolean;
  password?: string;
  secretKey?: string;
  /** The second step's fresh proof, or with no password a passkey's answer. */
  proof?: Proof;
}

/** Has the server delete the previous private keys, proving the account as a rotation does. */
export async function finishSpaces(deps: FinishSpacesDeps, input: FinishSpacesInput): Promise<void> {
  const password: PasswordProof | undefined = input.hasPassword
    ? await reauthenticate(deps, input.email, input.password ?? '', input.secretKey)
    : undefined;
  await deps.api.finishSpaces({
    ...password,
    ...(input.proof !== undefined ? { proof: input.proof } : {}),
  });
  await deps.crypto.previousKeysForget().catch(() => undefined);
}

export interface ResumeSpacesDeps {
  api: FinishSpacesDeps['api'] & Pick<RotationApi, 'plan'>;
  mover: SpaceMoverDeps;
  crypto: FinishSpacesDeps['crypto'] & Pick<CryptoPort, 'previousKeysOpen'>;
  secretKeys?: FinishSpacesDeps['secretKeys'];
}

/**
 * Finishes what a replacement left to do, on this device or another: the previous keys the server
 * kept are opened, the spaces moved, and the previous keys deleted once no key would be lost with
 * them. `leaveBehind` names the unsettled spaces the person chose not to wait for; none of them may
 * lose a key by it.
 */
export async function resumeSpaces(
  deps: ResumeSpacesDeps,
  input: Omit<FinishSpacesInput, 'hasPassword'> & { leaveBehind?: readonly string[]; mayBeCopied?: boolean },
): Promise<SpacesOutcome> {
  const plan = await deps.api.plan();
  if (!plan.previousKeys) {
    // Another device finished it: this session has no further use for them.
    await deps.crypto.previousKeysForget().catch(() => undefined);
    return { moves: [], finished: true };
  }
  const previous = await deps.crypto.previousKeysOpen(
    decodeB64(plan.previousKeys.sealed),
    plan.previousKeys.keyVersion,
  );
  const { moves, unlisted } = await moveSpaces(deps.mover, previous, plan.spaces, input.mayBeCopied);
  if (!deletable(moves, unlisted, input.leaveBehind)) {
    return { moves, finished: false, ...(unlisted ? { unlisted } : {}) };
  }
  await finishSpaces(deps, { ...input, hasPassword: plan.hasPassword });
  // One left as it was had no keys replaced here: where a copy may be out, an owner has to.
  return {
    moves: moves.map((move) => (input.mayBeCopied && isUnsettled(move) ? { ...move, askOwner: true } : move)),
    finished: true,
  };
}
