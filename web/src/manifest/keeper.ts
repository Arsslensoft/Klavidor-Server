// The web vault's use of the signed manifest (docs/crypto.md, "Signed manifest"). No React in here,
// so it is tested with fakes.
//
// What it does, for the account's own vault and for each space the account's items come from:
//
//   - keeps a ledger of what the server served of each item: its revision and the hash of its
//     ciphertext, tombstones included (`served`, from the vault as it takes in each sync page,
//     with whether the envelope opened; `wrote`, from this browser's own writes);
//   - after a sync (`verify`), fetches the owner's manifest, checks its signature (the account's
//     own sig1 key for its own vault; the signer's bundle for a space, through `spaceSigner`) and
//     its counter against the highest this browser has seen (`records`), and sorts the ledger
//     against it (compare.ts). A lower counter, a manifest that doesn't verify or one that has
//     gone missing, items older than their entry, missing items and deleted items that came back
//     are reported in `getWarning()`. A list read after a sync may name what another device wrote
//     since, so what the comparison finds is said only when a sync that began after the list was
//     read disagrees too (`syncAgain`), and it goes when a later check agrees. The server does not
//     decide whether that word is ever said: it is said after `CONFIRM_WITHIN_MS` by this browser's
//     own clock at the latest, and at once when the sync or the list read for it fails. Until then
//     the item is not written over (`checking`), and a sync from scratch (`restart`) keeps it;
//   - after this browser's own writes (`wrote`), and only then, signs and `PUT`s the next manifest:
//     the last one accepted, with each opened item served at a higher revision taken in, at a
//     counter one above the highest known (compare.ts, `mergeEntries`, says what is never taken
//     in: a rollback, a hidden item, a tombstone the server made, a resurrection, anything flagged).
//
// The manifest is a floor, not a list the server must match exactly: other apps write items too,
// and what they write is newer than, or absent from, the last manifest, which is accepted.
import { isApiError } from '@/api/errors';
import { type ManifestDto, type ManifestsApi, currentCounter } from '@/api/manifests';
import type { ItemDto } from '@/api/types';
import type { CryptoPort } from '@/crypto-port';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import {
  MAX_JUMP,
  type DeletedRecord,
  type Finding,
  tombstoneExpired,
  type Ledger,
  type Served,
  compareLedger,
  mergeEntries,
  recordDeleted,
  sameEntries,
} from './compare';
import {
  type Manifest,
  type ManifestEntry,
  TOMBSTONE_HASH,
  ciphertextHash,
  decodeManifest,
  encodeManifest,
  isBlank,
} from './format';
import type { WriteVerdict } from './writes';
import type { ManifestRecord, RecordStore } from './records';

/** What is wrong with a whole manifest. */
export type ManifestProblem =
  /** The server served a lower counter than this browser has seen, or another manifest at the same one. */
  | 'rolled-back'
  /** The one it served is not a manifest of this owner, or its signature does not verify. */
  | 'invalid'
  /** The server has none, though this browser has seen one. */
  | 'dropped'
  /**
   * A space's list is signed by someone who may write there no more, and the space has gone on
   * since. It clears when a member who may write syncs a change; a restore of the server would not
   * help.
   */
  | 'former-signer'
  /**
   * The space waits for first contact in this browser: until a person has compared its fingerprint
   * here nobody's signature counts, so its list can't be checked. Nothing speaks against the
   * server. Nothing of the space is taken in or signed, as for a list that is refused.
   */
  | 'uncompared';

/** What the page shows: nothing at all when everything matches. */
export interface ManifestWarning {
  /** After a restore: what the list to be signed would leave out, until the person agrees. */
  leftOut?: Array<{ owner: string; ids: string[] }>;
  /** Owners whose list the server has not let this browser read: nothing of theirs was checked. */
  unread?: string[];
  manifests: Array<{ owner: string; problem: ManifestProblem }>;
  items: Array<Finding & { owner: string }>;
  /**
   * Revisions kept aside only because their space isn't checked in this browser yet, so their
   * signatures can't be: said calmly, and apart from `items`. They are held like any other, and
   * nothing is said of the server, for better or worse.
   */
  unchecked?: Array<Finding & { owner: string }>;
  /**
   * Found, and not said yet: a sync that began after the list was read has to disagree too.
   * Nothing is shown of them, and what would write or delete over this browser's copy waits for
   * them as for `items`.
   */
  unconfirmed?: Array<Finding & { owner: string }>;
  /**
   * This browser could not store the signed list it made after a write (too big for the server,
   * a counter it would not go above, no network): until one is stored, a rollback or a hidden
   * item may go unseen.
   */
  publishFailed: boolean;
}

export const NO_WARNING: ManifestWarning = { manifests: [], items: [], publishFailed: false };

/** The most bytes a manifest may hold: the server refuses more (docs/crypto.md, "What the server checks"). */
export const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;

/**
 * The bundle of the member who signed a space's manifest, or null when the space does not vouch
 * for that member. This is where the space chain's verified state plugs in: for a chained space
 * the answer must be the bundle the chain records for the signer, who must be `confirmed` with
 * `edit` on at least one collection (docs/crypto.md, "Using the state", Manifest). Until the
 * chain is verified in the web vault, `spaceSigner.ts` answers from the member list the server
 * serves, which is the server's word.
 */
export interface SpaceSigner {
  (
    space: string,
    signer: string,
    /**
     * For a write signature: a member taken out since, or one who has since lost the right to edit
     * `collection`, signed what they signed before.
     */
    options?: {
      former?: boolean;
      collection?: string | undefined;
      manifest?: { holdsOne: boolean } | undefined;
      /** Only a signer who may edit every collection of the space. */
      every?: boolean;
    },
  ): Promise<Uint8Array | null>;
  /**
   * Whether the bundle it answers for a member other than this account is vouched: by the verified
   * space chain, or by keys this browser can trace to a confirmation. A signer that is only the
   * server's member list is not, and nothing is pinned from it (`writes.ts`): a pin would hold the
   * server to a bundle it made up.
   */
  vouched?: boolean;
  /**
   * Whether it answered for nobody in `space` last time because the space waits for first contact
   * in this browser: a write there can't be checked until a person has compared its fingerprint.
   */
  unchecked?: (space: string) => boolean;
  /**
   * Whether the signer it last answered for in `space` (and `collection`) may still write there
   * (`member`) or not any more (`removed`: taken out, or their edit gone). A write signed by the
   * latter counts only up to what this browser accepted before (`writes.ts`, `vault.ts`). Left out,
   * every signer is a member.
   */
  standing?: (space: string, signer: string, collection?: string) => 'member' | 'removed' | 'never' | undefined;
  /**
   * After a writer was answered for: the bundle the space's chain records for them at an earlier key
   * version, when it has one.
   */
  pastBundle?: (space: string, signer: string, version: number) => Uint8Array | undefined;
  /** All of those bundles, after a writer was answered for. */
  pastBundles?: (space: string, signer: string) => Uint8Array[];
  /**
   * After a former signer of a space's list was answered for: per collection of the chain, the first
   * key version made since they could write. Undefined while the space key hasn't been replaced
   * since.
   */
  formerSince?: (space: string, signer: string) => Record<string, number> | undefined;
}

export interface KeeperDeps {
  api: Pick<ManifestsApi, 'get' | 'put'>;
  crypto: Pick<CryptoPort, 'manifestSign' | 'manifestVerifyOwn' | 'manifestVerify'>;
  records: RecordStore;
  /** The signed-in account's id, or null. */
  accountId: () => string | null;
  spaceSigner: SpaceSigner;
  /**
   * The ids of the spaces the account is a confirmed member of now. Their manifests are checked
   * whether or not the sync served any item of them (a server that withholds all of a space's
   * items would otherwise go unseen), and a space not on the list is one the account has left: a
   * 404 for it is no manifest dropped. Without it, only spaces that served items are checked.
   */
  spaces?: () => Promise<string[]>;
  /**
   * Whether a removed member is back in the space after a restore: nothing of it is checked or
   * signed then (kemlock-core stops the run before it reads any item).
   */
  held?: (space: string) => Promise<boolean>;
  /**
   * The spaces the vault shows items of (`space:<id>`), those it holds back aside. It took them in
   * by its own answers of the server, so each is checked or said, whatever this check is told.
   */
  shown?: () => string[];
  /** Whether the space waits for first contact in this browser: no signer of it can be named yet. */
  uncompared?: (space: string) => Promise<boolean>;
  now?: () => number;
  /**
   * Asks for one more sync of the vault. With it, what a comparison finds older, missing or apart
   * is said only once a sync begun after the list was read has been taken in and disagrees too;
   * without it, at once.
   */
  syncAgain?: () => void;
  /** Milliseconds of a clock of this browser that nothing can set back; `performance.now`'s by default. */
  monotonic?: () => number;
  /** Whether this browser has a network at all: a person who is offline is told nothing of the server. */
  online?: () => boolean;
  /** The most bytes a manifest may hold; the server's limit when left out. */
  maxBytes?: number;
  /** Runs `run` after `ms` and returns what cancels it. */
  schedule?: (run: () => void, ms: number) => () => void;
}

/** The longest a finding waits for the sync that is to bear it out (`KeeperDeps.syncAgain`). */
export const CONFIRM_WITHIN_MS = 60_000;
/** How long after a list first failed to be read it is said; a read that hangs fails after as long. */
export const UNREAD_AFTER_MS = 30_000;
/** How long without a change in the ledger before a sync is checked again anyway. */
export const VERIFY_EVERY_MS = 5 * 60_000;
/** How long after a write the next manifest is signed, so a burst of writes is one manifest. */
export const PUBLISH_AFTER_MS = 2_000;
/** The longest wait before another try at storing a manifest. */
const RETRY_MAX_MS = 60_000;

function defaultSchedule(run: () => void, ms: number): () => void {
  const timer = setTimeout(run, ms);
  return () => clearTimeout(timer);
}

const isOwnVault = (owner: string): boolean => owner.startsWith('user:');

/** What the server served of an item, or null for one this can not vouch for. */
async function servedOf(
  dto: ItemDto,
  opened: boolean,
  own: boolean,
  verdict?: WriteVerdict | 'older' | 'sibling',
): Promise<Served | null> {
  // This browser's own writes are signed by it; what the server served is signed when its write
  // signature verified (writes.ts).
  const signed = own || verdict === 'signed';
  const under = {
    ...(dto.collectionId ? { collection: dto.collectionId, keyVersion: dto.keyVersion } : {}),
    ...(verdict === 'signed' && dto.writer ? { writer: dto.writer } : {}),
  };
  if (dto.deleted) {
    return { ...under, revision: dto.revision, hash: TOMBSTONE_HASH, deleted: true, opened: false, own, signed };
  }
  if (!dto.ciphertext) return null;
  try {
    const hash = await ciphertextHash(decodeB64(dto.ciphertext));
    return { ...under, revision: dto.revision, hash, deleted: false, opened: opened || own, own, signed };
  } catch {
    return null;
  }
}

/** The manifest this browser accepted last, from its record; null when it has none or can't read it. */
function recordedManifest(record: ManifestRecord | undefined): Manifest | null {
  if (!record) return null;
  try {
    return decodeManifest(decodeB64(record.manifest));
  } catch {
    return null;
  }
}

/** The served manifest is refused: nothing is signed over it until the person says why. */
class ManifestHeld extends Error {
  constructor() {
    super('the served manifest is refused');
    this.name = 'ManifestHeld';
  }
}

/** The list to be signed over a refused one would leave items out: the person is asked first. */
class LeftOut extends ManifestHeld {}

/** Nothing is signed for the space now: it is tried again when something of it changes. */
class Waiting extends ManifestHeld {}

/** The last list of `owner` that is good, and what of it vouches for an item. */
export interface AcceptedList {
  /** Why the served list is refused; then there is no list to go by. */
  problem?: ManifestProblem;
  manifest: Manifest | null;
  /** The list was signed by a member who may no longer write. */
  byFormer: boolean;
  /** The entries that vouch by themselves: all of them, but for a former writer's list. */
  vouched: ManifestEntry[];
  /**
   * Whether the list's word counts for a copy it names of an item of those collections: its signer
   * may edit them all, or a list by someone who may has named that very copy before.
   */
  vouches: (entry: ManifestEntry, collections: string[]) => Promise<boolean>;
  /** The ids this browser saw deleted. */
  deleted: DeletedRecord;
}

interface Checked {
  /** When the served list was read. */
  listAt: number;
  /** What to compare against and to build on: the newest manifest known to be good. */
  accepted: Manifest | undefined;
  /** The bytes of `accepted`, base64url. */
  acceptedBytes: string | undefined;
  /** Whether `accepted` is newer than the record: it must be stored. */
  fresh: boolean;
  /** The highest counter known, which the next manifest goes above. */
  floor: number;
  problem: ManifestProblem | undefined;
  record: ManifestRecord | undefined;
  key: string;
  /** The signature the server serves with the list. */
  signature?: string;
  /** Whose signature on the accepted list was checked, here or when it was recorded. */
  provenSigner?: string | undefined;
  /** What this browser saw deleted, a restore forgetting the record included. */
  deleted: DeletedRecord;
  /** Whether `accepted` was signed by a former writer. */
  byFormer: boolean;
  /** What is remembered from before `accepted` (`ManifestRecord.copies`). */
  trusted: string | undefined;
  /** The entries of a list that is signed over after a restore, for what can be carried of it. */
  refusedEntries: ManifestEntry[];
}

/** A list's entries by id, from its bytes; none when there are none or they can't be read. */
function entriesOf(bytes: string | undefined): Map<string, ManifestEntry> {
  let list: Manifest | null = null;
  try {
    list = bytes ? decodeManifest(decodeB64(bytes)) : null;
  } catch {
    list = null;
  }
  return new Map((list?.entries ?? []).map((entry) => [entry.id, entry]));
}

const listBytes = (owner: string, counter: number, entries: ManifestEntry[]): string =>
  encodeB64(encodeManifest({ owner, counter, entries }));

/** For each blank entry of `list`, what `before` said of that revision: it was accepted here. */
function knownFor(list: Manifest, before: ReadonlyMap<string, ManifestEntry>): string | undefined {
  const known = list.entries.flatMap((entry) => {
    const was = before.get(entry.id);
    return isBlank(entry) && was && !was.deleted && !isBlank(was) && was.revision === entry.revision ? [was] : [];
  });
  return known.length > 0 ? listBytes(list.owner, list.counter, known) : undefined;
}

/**
 * The entries of `checked` that vouch by themselves. A former writer's vouch for nothing that
 * wasn't accepted before them (kemlock-core); a blank entry vouches for the copy this browser was
 * told of at its revision before.
 */
function vouchedEntries(checked: Pick<Checked, 'accepted' | 'byFormer' | 'trusted'>): ManifestEntry[] {
  const entries = checked.accepted?.entries ?? [];
  const known = entriesOf(checked.trusted);
  if (!checked.byFormer) {
    return entries.map((entry) => {
      const was = known.get(entry.id);
      return isBlank(entry) && was && !was.deleted && was.revision === entry.revision ? was : entry;
    });
  }
  return entries.filter((entry) => {
    const old = known.get(entry.id);
    return old?.revision === entry.revision && old.hash === entry.hash && old.deleted === entry.deleted;
  });
}

/**
 * The accepted list as what is served is compared against it. A former writer's list never takes
 * an item off: a deletion only it names counts for nothing.
 */
function comparedWith(checked: Checked): Manifest | undefined {
  const { accepted } = checked;
  if (!accepted || !checked.byFormer) return accepted;
  const vouched = new Set(vouchedEntries(checked).map((entry) => entry.id));
  return { ...accepted, entries: accepted.entries.filter((entry) => !entry.deleted || vouched.has(entry.id)) };
}

/**
 * What the next list starts from: what `checked` vouches for, and a blank entry for every other
 * item a former writer's names, so that none drops off it because this browser didn't take it in.
 * The former writer's own entry is never copied, and where theirs says deleted the last trusted
 * one stands (an accepted copy is listed as it is served, `mergeEntries`).
 */
function carriedEntries(checked: Checked): ManifestEntry[] {
  const vouched = vouchedEntries(checked);
  if (!checked.byFormer) return vouched;
  const kept = new Set(vouched.map((entry) => entry.id));
  const trusted = entriesOf(checked.trusted);
  const rest = (checked.accepted?.entries ?? [])
    .filter((entry) => !kept.has(entry.id))
    .flatMap((entry) => {
      if (!entry.deleted) return [{ ...entry, hash: TOMBSTONE_HASH }];
      const was = trusted.get(entry.id);
      return was ? [was] : [];
    });
  return [...vouched, ...rest];
}

/** What this browser keeps of an accepted list. */
function recordOf(checked: Checked, manifest: string, counter: number, deleted: DeletedRecord): ManifestRecord {
  return {
    manifest,
    counter,
    deleted,
    ...(checked.byFormer ? { byFormer: true } : {}),
    version: 2,
    ...(checked.trusted ? { copies: checked.trusted } : {}),
    ...(checked.provenSigner ? { signer: checked.provenSigner } : {}),
    ...(checked.record?.proved ? { proved: checked.record.proved } : {}),
    ...(checked.record?.healedAt !== undefined ? { healedAt: checked.record.healedAt } : {}),
  };
}

/** How often a space's list is signed again for the sake of a device that is new to it. */
const HEAL_EVERY_MS = 24 * 3600 * 1000;

/** What a proof says of an item: the revision and copy a list named. */
const proofOf = (item: { revision: number; hash: string; deleted: boolean }): string =>
  `${item.revision}:${item.hash}:${item.deleted ? 1 : 0}`;

/**
 * Whether `proved` has that very copy, and as an item of `collections` where the record says of
 * which: one a version before wrote says of none.
 */
function provedCopy(
  proved: Record<string, string> | undefined,
  entry: { id: string; revision: number; hash: string; deleted: boolean },
  collections: ReadonlyArray<string | undefined> = [],
): boolean {
  const value = proved?.[entry.id];
  const proof = proofOf(entry);
  if (value === proof) return true;
  if (!value?.startsWith(`${proof}:`)) return false;
  const noted = value.slice(proof.length + 1);
  return collections.every((collection) => collection === undefined || collection === noted);
}

/** The collection an item of a space is served in, and the one it was accepted in where it differs. */
const collectionsOf = (item: Served): string[] =>
  item.collection ? [...new Set([item.collection, item.from ?? item.collection])] : [];

/**
 * A space's record as this version reads it. The versions before took in whatever their list named,
 * whoever had signed it: what such a record vouched for is what was accepted here, so that nothing
 * a person saw goes with an update.
 */
function upgraded(owner: string, record: ManifestRecord | undefined): ManifestRecord | undefined {
  if (!record || record.version || !owner.startsWith('space:')) return record;
  const accepted = recordedManifest(record);
  if (!accepted) return record;
  const { trusted } = record;
  const proved = { ...record.proved };
  for (const entry of vouchedEntries({ accepted, byFormer: record.byFormer === true, trusted })) {
    if (!isBlank(entry)) proved[entry.id] ??= proofOf(entry);
  }
  return { ...record, ...(trusted ? { copies: trusted } : {}), proved };
}

/** A finding that waits for another sync, or has been borne out by one. */
interface Suspect {
  owner: string;
  /** When the list it was first found against was read. */
  since: number;
  finding: Finding;
  confirmed?: boolean;
}

/**
 * Whether what a later sync left in the ledger still disagrees with what `was` was found against:
 * an item still short of the revision that list named, or the same disagreement again.
 */
function stillAgainst(was: Finding, is: Finding): boolean {
  const short = (verdict: Finding['verdict']) => verdict === 'rolled-back' || verdict === 'missing';
  if (short(was.verdict)) return short(is.verdict) && (is.revision ?? 0) < (was.manifestRevision ?? 0);
  if (is.verdict !== was.verdict) return false;
  return was.verdict !== 'conflict' || is.manifestRevision === was.manifestRevision;
}

/** How far above the stored list's counter a rotation signs its own. */
const ROTATION_ROOM = 1_000;

export function createManifestKeeper(deps: KeeperDeps) {
  const now = deps.now ?? (() => Date.now());
  const monotonic = deps.monotonic ?? (() => performance.now());
  const schedule = deps.schedule ?? defaultSchedule;
  let ledgers = new Map<string, Ledger>();
  const online = deps.online ?? (() => typeof navigator === 'undefined' || navigator.onLine !== false);
  /** The last sync did not get through: the server can't be reached at all. */
  let syncDown = false;
  /**
   * By owner: reads of its list that failed since one last got through. `floor`: what the list this
   * browser last accepted names, which nothing older is written over meanwhile.
   */
  const unread = new Map<
    string,
    { failures: number; said: boolean; floor: Map<string, number>; cancel: () => void; unlisted?: boolean }
  >();
  /** Spaces the person left: what the vault still shows of them until its next sync is not missed. */
  const departed = new Set<string>();
  const isShown = (owner: string): boolean => deps.shown?.().includes(owner) === true;
  /** For a list answered by `acceptedManifest`: its proven signer, and what was proven before. */
  const answered = new WeakMap<Manifest, Pick<Checked, 'provenSigner' | 'record'>>();
  /** Items the server served lower than it already had, this session: `owner|id`. */
  /**
   * `unchecked`: held only for want of the space being checked here (`ManifestWarning.unchecked`).
   * `since`: said only once a sync begun after that has been taken in (`syncAgain`).
   */
  const anomalies = new Map<
    string,
    Finding & { owner: string; refused?: boolean; unchecked?: boolean; since?: number }
  >();
  /**
   * `findings`: everything the last check found; `said`: those of them that are a warning yet.
   * `stale`: of what was read before a sync from scratch, so it vouches for nothing any more.
   */
  const results = new Map<
    string,
    { problem?: ManifestProblem; findings: Finding[]; said: Finding[]; stale?: boolean }
  >();
  const suspects = new Map<string, Suspect>();
  /** By owner: when something of it was first found and not said, and what ends that wait. */
  const clocks = new Map<string, { since: number; cancel: () => void }>();
  /** Orders syncs, this browser's writes and the reads of lists. */
  let clock = 0;
  /** When the sync under way began, and when the last one that was taken in whole did. */
  let openSync: number | undefined;
  let synced = 0;
  /** When the sync that served an item began. */
  const answeredAt = new WeakMap<ItemDto, number>();
  /** By `owner|id`: the latest write of this browser, or sync, that said something of the item. */
  const latestAt = new Map<string, { at: number; revision: number }>();
  const pending = new Set<string>();
  /** Owners the server refused our manifest for (not allowed to write); not asked again. */
  const refused = new Set<string>();
  /** Spaces whose list is to be signed again as it is: its signer may write no more. */
  const resign = new Set<string>();
  /** Spaces whose list is to be signed again if, when it comes to it, no current key checks it. */
  const outdated = new Set<string>();
  /** Of those, the ones signed again for a new device's sake, to be noted when they are. */
  const healing = new Set<string>();
  /** Owners whose last manifest could not be stored. */
  const failed = new Set<string>();
  /**
   * `account|owner` the person said were restored from a backup, until a manifest is stored again:
   * what is served is taken as the base. Kept across `reset`: the full sync that follows resets.
   */
  const restored = new Set<string>();
  /** With `restored`: what the record held before it was dropped, to carry over. */
  const before = new Map<string, ManifestEntry[]>();
  /**
   * With `restored`: by owner, what the list to be signed would leave out, and what was agreed
   * to.
   */
  const leftOut = new Map<string, string[]>();
  const agreed = new Map<string, Set<string>>();
  let complete = false;
  /** Whether a space's list waits to be signed until the first sync is over. */
  let unready = false;
  /** The owners something changed for since their last check. */
  const dirty = new Set<string>();
  let lastVerify = 0;
  /** Bumped by `reset`: work that began before it drops what it found. */
  let epoch = 0;
  let warning: ManifestWarning = NO_WARNING;
  let cancelTimer: (() => void) | undefined;
  /** Flushes in a row that left something unstored: the wait before the next try grows with it. */
  let misses = 0;
  /** Writes told and not yet in the ledger, and flushes not yet done: what a lock waits for. */
  let writing = 0;
  let flushing = 0;
  let queue: Promise<void> = Promise.resolve();
  /** Ledger updates, in the order the server served them; hashing runs ahead of it, in parallel. */
  let ledgerTail: Promise<void> = Promise.resolve();
  const listeners = new Set<() => void>();

  function setWarning(next: ManifestWarning): void {
    warning = next;
    for (const listener of listeners) listener();
  }

  function publishWarning(): void {
    const manifests: ManifestWarning['manifests'] = [];
    const items: ManifestWarning['items'] = [];
    const unconfirmed: ManifestWarning['items'] = [];
    for (const [owner, result] of results) {
      if (result.problem) manifests.push({ owner, problem: result.problem });
      // With nobody's signature to count yet, an item that isn't vouched for says nothing.
      if (result.problem === 'uncompared') continue;
      const said = new Set(result.said.map((finding) => finding.id));
      for (const finding of result.findings) (said.has(finding.id) ? items : unconfirmed).push({ ...finding, owner });
    }
    const seen = new Set(items.map((item) => `${item.owner}|${item.id}`));
    const unchecked: ManifestWarning['items'] = [];
    for (const [key, finding] of anomalies) {
      if (finding.unchecked) unchecked.push(finding);
      else if (!seen.has(key) && (results.get(finding.owner)?.problem !== 'uncompared' || finding.verdict === 'forged')) {
        (finding.since !== undefined && synced <= finding.since ? unconfirmed : items).push(finding);
      }
    }
    const publishFailed = failed.size > 0;
    const unlisted = [...leftOut].map(([owner, ids]) => ({ owner, ids }));
    const notRead = [...unread].filter(([, held]) => held.said).map(([owner]) => owner);
    setWarning(
      manifests.length === 0 &&
        items.length === 0 &&
        unconfirmed.length === 0 &&
        unchecked.length === 0 &&
        unlisted.length === 0 &&
        notRead.length === 0 &&
        !publishFailed
        ? NO_WARNING
        : {
            manifests,
            items,
            publishFailed,
            ...(unconfirmed.length > 0 ? { unconfirmed } : {}),
            ...(unchecked.length > 0 ? { unchecked } : {}),
            ...(unlisted.length > 0 ? { leftOut: unlisted } : {}),
            ...(notRead.length > 0 ? { unread: notRead } : {}),
          },
    );
  }

  /** Whether something of `owner` is found and not said yet. */
  const hasWaiting = (owner: string): boolean =>
    [...suspects.values()].some((suspect) => suspect.owner === owner && !suspect.confirmed) ||
    [...anomalies.values()].some(
      (anomaly) => anomaly.owner === owner && anomaly.since !== undefined && synced <= anomaly.since,
    );

  /**
   * Starts the owner's wait, unless it runs already: another item, revision or answer does not
   * start it again, nor does one that agreed in between. Whether its time is up.
   */
  function overdue(owner: string): boolean {
    const held = clocks.get(owner);
    const late = held !== undefined && monotonic() - held.since >= CONFIRM_WITHIN_MS;
    if (held && (!late || hasWaiting(owner))) return late;
    held?.cancel();
    clocks.set(owner, { since: monotonic(), cancel: schedule(() => say(owner), CONFIRM_WITHIN_MS) });
    return false;
  }

  /** What waits for another sync is said: its time is up, or that sync is not to be had. */
  function say(owner?: string): void {
    const of = (name: string) => owner === undefined || name === owner;
    let said = false;
    for (const suspect of suspects.values()) {
      if (suspect.confirmed || !of(suspect.owner)) continue;
      suspect.confirmed = true;
      said = true;
    }
    for (const anomaly of anomalies.values()) {
      if (anomaly.since === undefined || !of(anomaly.owner)) continue;
      delete anomaly.since;
      said = true;
    }
    if (!said) return;
    for (const [name, result] of results) if (of(name)) result.said = result.findings;
    publishWarning();
  }

  /**
   * Which of a check's findings are said (`KeeperDeps.syncAgain`). `after`: the last sync it holds.
   * `refusedList`: the list just read can't be gone by, so nothing is left to wait for.
   */
  function confirmed(
    owner: string,
    findings: Finding[],
    listAt: number,
    after: number,
    refusedList: boolean,
  ): { findings: Finding[]; said: Finding[] } {
    if (!deps.syncAgain) return { findings, said: findings };
    const found = new Set<string>();
    const all = [...findings];
    const said = findings.filter((finding) => {
      // No order of reads and writes explains such a revision.
      if (finding.verdict === 'implausible') return true;
      const key = `${owner}|${finding.id}`;
      found.add(key);
      const suspect = suspects.get(key);
      if (suspect?.confirmed) return true;
      const late = overdue(owner) || refusedList;
      // No sync begun after that list yet: a newer list does not put it off.
      if (suspect && after <= suspect.since && !late) return false;
      const borne = late || (suspect !== undefined && stillAgainst(suspect.finding, finding));
      if (suspect && borne) suspect.confirmed = true;
      else suspects.set(key, { owner, since: listAt, finding, ...(borne ? { confirmed: true } : {}) });
      return borne;
    });
    for (const [key, suspect] of suspects) {
      if (suspect.owner !== owner || found.has(key)) continue;
      if (refusedList) {
        suspect.confirmed = true;
        all.push(suspect.finding);
        said.push(suspect.finding);
      } else suspects.delete(key);
    }
    return { findings: all, said };
  }

  function sayUnread(owner: string): void {
    const held = unread.get(owner);
    if (!held || held.said || !online() || syncDown) return;
    // Left out of the check only while the vault shows it.
    if (held.unlisted && !isShown(owner)) return;
    held.said = true;
    publishWarning();
  }

  /** The list of `owner` could not be read: said after a second time, or a while after the first. */
  async function listFailed(owner: string, account: string, mine: number, unlisted = false): Promise<void> {
    let held = unread.get(owner);
    if (!held) {
      held = { failures: 0, said: false, floor: new Map(), cancel: schedule(() => sayUnread(owner), UNREAD_AFTER_MS) };
      unread.set(owner, held);
    }
    held.failures += 1;
    held.unlisted = unlisted;
    // Read again at the next sync.
    dirty.add(owner);
    const record = await deps.records.get(`${account}|${owner}`).catch(() => undefined);
    if (mine !== epoch) return;
    for (const entry of recordedManifest(record)?.entries ?? []) {
      if (!entry.deleted) held.floor.set(entry.id, entry.revision);
    }
    if (held.failures >= 2) sayUnread(owner);
  }

  function listRead(owner: string): void {
    unread.get(owner)?.cancel();
    unread.delete(owner);
  }

  function forgetSuspects(owner: string): void {
    for (const [key, suspect] of suspects) if (suspect.owner === owner) suspects.delete(key);
  }

  /** One more sync while something waits for one that began after it was found. */
  function askAgain(): void {
    if (!deps.syncAgain) return;
    const waits =
      [...suspects.values()].some((suspect) => !suspect.confirmed && synced <= suspect.since) ||
      [...anomalies.values()].some((anomaly) => anomaly.since !== undefined && synced <= anomaly.since);
    if (waits) deps.syncAgain();
  }

  /**
   * Whether `dto` comes from a sync that began before this browser wrote the item, or before a
   * later sync said something of it: what it lacks since then says nothing of the server.
   */
  function overtaken(dto: ItemDto): boolean {
    const at = answeredAt.get(dto);
    const latest = latestAt.get(`${dto.owner}|${dto.id}`);
    return at !== undefined && latest !== undefined && at < latest.at && dto.revision <= latest.revision;
  }

  /** Runs `task` after everything queued before it, whatever became of that. */
  function serially(task: () => Promise<void>): Promise<void> {
    const next = queue.then(task, task);
    queue = next.catch(() => undefined);
    return next;
  }

  function ledgerOf(owner: string): Ledger {
    let ledger = ledgers.get(owner);
    if (!ledger) {
      ledger = new Map();
      ledgers.set(owner, ledger);
    }
    return ledger;
  }

  /** Whether an item of the space was served under a key made since `since`. */
  function newerThan(owner: string, since: Record<string, number>): boolean {
    for (const item of ledgers.get(owner)?.values() ?? []) {
      if (!item.collection || item.keyVersion === undefined) continue;
      const first = since[item.collection];
      if (first !== undefined && item.keyVersion >= first) return true;
    }
    return false;
  }

  /**
   * A manifest the server served, if it is one of `owner`'s with a good signature, or the very bytes
   * this browser accepted before (`record`); else null, or `former-signer` when a former writer
   * signed it and it can't be taken any more (kemlock-core's `checkSpaceManifest`).
   */
  async function read(
    owner: string,
    dto: ManifestDto,
    record: ManifestRecord | undefined,
  ): Promise<{ manifest: Manifest; bytes: Uint8Array; byFormer: boolean; signer?: string | undefined } | 'former-signer' | null> {
    let bytes: Uint8Array;
    let signature: Uint8Array;
    let manifest: Manifest | null;
    try {
      bytes = decodeB64(dto.manifest);
      signature = decodeB64(dto.signature);
      manifest = decodeManifest(bytes);
    } catch {
      return null;
    }
    if (!manifest || manifest.owner !== owner || manifest.counter !== dto.counter) return null;
    // Verified when it was recorded; its signer may have lost the right to sign since.
    if (record && encodeB64(bytes) === record.manifest) {
      const signer = record.signer ?? (await whoSigned(owner, dto, bytes, signature));
      return { manifest, bytes, byFormer: record.byFormer === true, signer };
    }
    if (isOwnVault(owner)) {
      // The account's own key, never a bundle the server served.
      if (!(await deps.crypto.manifestVerifyOwn(bytes, signature))) return null;
      return { manifest, bytes, byFormer: false, signer: owner.slice('user:'.length) };
    }
    // A failure to reach the member list is not a verdict: it propagates.
    const space = owner.slice('space:'.length);
    const signed = async (bundle: Uint8Array | null): Promise<boolean> =>
      bundle !== null && (await deps.crypto.manifestVerify(bundle, bytes, signature));
    // The key of a member who may write now first: what it verifies is theirs as a writer.
    if (await signed(await deps.spaceSigner(space, dto.signer))) {
      return { manifest, bytes, byFormer: false, signer: dto.signer };
    }
    // The last list may be signed by someone who may write no more: there may be no other, and the
    // server takes none while the space key is marked (spaceSigner.ts says when theirs counts).
    const former = (holdsOne: boolean) =>
      deps.spaceSigner(space, dto.signer, { former: true, manifest: { holdsOne } });
    if (!(await signed(await former(record !== undefined)))) {
      // A good signature, and only the right is gone: a restore of the server would not help.
      if (record !== undefined && manifest.counter >= record.counter && (await signed(await former(false)))) {
        return 'former-signer';
      }
      return null;
    }
    if (record === undefined) {
      // With nothing to compare it with, a former writer's list is believed only where a key
      // replacement that stopped would leave the space: nothing under a key made since.
      const since = deps.spaceSigner.formerSince?.(space, dto.signer);
      if (since && (!complete || newerThan(owner, since))) return 'former-signer';
    }
    return { manifest, bytes, byFormer: true, signer: dto.signer };
  }

  /**
   * The signer of a list recorded before signers were kept: the one the server names, and only when
   * their key checks the signature. For another member that is their key as it is now or as they
   * left with it. For the account's own it is its key as it is now: an earlier one may be in other
   * hands.
   */
  async function whoSigned(
    owner: string,
    dto: ManifestDto,
    bytes: Uint8Array,
    signature: Uint8Array,
  ): Promise<string | undefined> {
    if (isOwnVault(owner)) return owner.slice('user:'.length);
    try {
      if (dto.signer === deps.accountId()) {
        return (await deps.crypto.manifestVerifyOwn(bytes, signature)) ? dto.signer : undefined;
      }
      const space = owner.slice('space:'.length);
      const checks = async (bundle: Uint8Array | null): Promise<boolean> =>
        bundle !== null && (await deps.crypto.manifestVerify(bundle, bytes, signature));
      if (await checks(await deps.spaceSigner(space, dto.signer))) return dto.signer;
      const former = { former: true, manifest: { holdsOne: false } };
      return (await checks(await deps.spaceSigner(space, dto.signer, former))) ? dto.signer : undefined;
    } catch {
      return undefined;
    }
  }

  /** Where the deletions of `key` wait while a restore has its record forgotten. */
  const carriedKey = (key: string) => `${key}|deleted`;

  /** What two records saw deleted, each id at its higher revision. */
  function bothDeleted(a: DeletedRecord = {}, b: DeletedRecord = {}): DeletedRecord {
    const out: DeletedRecord = { ...a };
    for (const [id, seen] of Object.entries(b)) {
      const had = out[id];
      if (!had || had.revision <= seen.revision) out[id] = seen;
    }
    return out;
  }

  async function check(owner: string, account: string): Promise<Checked> {
    const key = `${account}|${owner}`;
    const record = upgraded(owner, await deps.records.get(key));
    const local = recordedManifest(record);
    const served = await deps.api.get(owner);
    const checked: Checked = {
      listAt: (clock += 1),
      accepted: local ?? undefined,
      acceptedBytes: local ? record?.manifest : undefined,
      fresh: false,
      floor: Math.max(local?.counter ?? 0, record?.counter ?? 0),
      problem: undefined,
      record,
      key,
      deleted: bothDeleted((await deps.records.get(carriedKey(key)).catch(() => undefined))?.deleted, record?.deleted),
      byFormer: record?.byFormer === true,
      trusted: record?.copies,
      refusedEntries: [],
    };
    if (!served) {
      if (record) checked.problem = 'dropped';
      return checked;
    }
    checked.signature = served.signature;
    const verified = await read(owner, served, record);
    if (verified === 'former-signer') {
      checked.problem = 'former-signer';
      return checked;
    }
    if (!verified) {
      // Restored, on the person's word: a list that can't be read is signed over, above its counter.
      if (restored.has(key) && served.counter <= checked.floor + MAX_JUMP) {
        checked.floor = Math.max(checked.floor, served.counter);
        checked.refusedEntries = recordedManifest({ manifest: served.manifest, counter: 0, deleted: {} })?.entries ?? [];
        return checked;
      }
      const space = isOwnVault(owner) ? undefined : owner.slice('space:'.length);
      checked.problem = space !== undefined && (await deps.uncompared?.(space)) ? 'uncompared' : 'invalid';
      return checked;
    }
    // Counters go up by one a write: one far above any this browser has seen is a server trying to
    // use up the counter so that nothing can be signed above it.
    if (verified.manifest.counter > (record?.counter ?? 0) + MAX_JUMP) {
      checked.problem = 'invalid';
      return checked;
    }
    const encoded = encodeB64(verified.bytes);
    if (
      record &&
      (verified.manifest.counter < record.counter ||
        (verified.manifest.counter === record.counter && encoded !== record.manifest))
    ) {
      checked.problem = 'rolled-back';
      return checked;
    }
    checked.accepted = verified.manifest;
    checked.acceptedBytes = encoded;
    checked.byFormer = verified.byFormer;
    checked.provenSigner = verified.signer;
    // What was accepted before is kept: all of it beside a former writer's list, else the copies a
    // newer one only names.
    // A list whose signer may write no more, the same bytes or not, keeps all of what was accepted
    // before it; a newer list keeps the copies it only names.
    const turned = verified.byFormer && record?.byFormer !== true;
    if (turned || (!verified.byFormer && encoded !== record?.manifest)) {
      // Of a space, only what this browser accepted for itself goes on: the rest was the word of
      // the signer of the list held, and the one that takes its place doesn't say it.
      const before = (
        local && record
          ? vouchedEntries({ accepted: local, byFormer: record.byFormer === true, trusted: record.copies })
          : []
      ).filter(isOwnVault(owner) ? () => true : acceptedHere(owner, record?.copies, record?.proved));
      if (turned) {
        checked.trusted = local ? listBytes(owner, local.counter, before) : undefined;
      } else {
        const known = new Map([...entriesOf(record?.copies), ...before.map((entry) => [entry.id, entry] as const)]);
        checked.trusted = knownFor(verified.manifest, known);
      }
    }
    checked.fresh = !record || verified.manifest.counter > record.counter;
    checked.floor = Math.max(checked.floor, verified.manifest.counter);
    return checked;
  }

  /** What `owner`'s refused items are, so that none of their tombstones is taken for a deletion. */
  function heldOf(owner: string): Set<string> {
    const held = new Set<string>();
    for (const anomaly of anomalies.values()) {
      if (anomaly.owner !== owner) continue;
      if (anomaly.verdict === 'unsigned' || anomaly.verdict === 'forged' || anomaly.verdict === 'after-removal') {
        held.add(anomaly.id);
      }
    }
    return held;
  }

  /** Whether who signed the list was just proven, for a record that names nobody. */
  const signerFound = ({ record, provenSigner, acceptedBytes }: Checked): boolean =>
    record !== undefined && !record.signer && provenSigner !== undefined && acceptedBytes === record.manifest;

  /** Keeps a list items are about to be taken in on: its counter is one the server is held to. */
  async function remember(checked: Checked): Promise<void> {
    if (!(checked.fresh || signerFound(checked)) || !checked.acceptedBytes || !checked.accepted) return;
    await deps.records.put(
      checked.key,
      recordOf(checked, checked.acceptedBytes, checked.accepted.counter, checked.deleted),
    );
  }

  /**
   * Whether the signer of a space's list may write no more, and this account may sign it in their
   * place: a browser with no copy of its own takes next to nothing on a former writer's list.
   */
  async function signerLeft(owner: string, account: string, checked: Checked): Promise<boolean> {
    const { provenSigner: signer } = checked;
    if (!owner.startsWith('space:') || !checked.accepted || !signer || signer === account) {
      return false;
    }
    const space = owner.slice('space:'.length);
    if (await deps.spaceSigner(space, signer)) return false;
    return (await deps.spaceSigner(space, account)) !== null;
  }

  /**
   * A space's list and signature, when what is served is byte for byte the list accepted here and
   * the signer's key as it stands now does not check it. Null otherwise, and for a signer who may
   * write no more (`signerLeft`).
   */
  async function staleSignature(
    owner: string,
    account: string,
    checked: Checked,
  ): Promise<{ list: Uint8Array; signature: Uint8Array } | null> {
    const { provenSigner: signer, record } = checked;
    if (checked.problem || !owner.startsWith('space:') || !signer || !checked.signature) return null;
    if (!record || checked.acceptedBytes !== record.manifest) return null;
    const list = decodeB64(record.manifest);
    const signature = decodeB64(checked.signature);
    const stale = { list, signature };
    if (signer === account) return (await deps.crypto.manifestVerifyOwn(list, signature)) ? null : stale;
    const current = await deps.spaceSigner(owner.slice('space:'.length), signer);
    return current && !(await deps.crypto.manifestVerify(current, list, signature)) ? stale : null;
  }

  /**
   * Whether the signer of a space's list has replaced the key it is signed with, and this account
   * may sign the next. A browser with no record of the list does not take it, so one that has the
   * record signs it again. For another member, a signature that no bundle of theirs in the verified
   * chain checks says nothing of a replacement. For the account's own list its key is enough, in a
   * space with no chain too: the bytes are the ones accepted here, so signing them adds nothing.
   */
  async function keyReplaced(owner: string, account: string, checked: Checked): Promise<boolean> {
    const stale = await staleSignature(owner, account, checked);
    const { provenSigner: signer } = checked;
    if (!stale || !signer) return false;
    const space = owner.slice('space:'.length);
    if (signer === account) return (await deps.spaceSigner(space, account)) !== null;
    // Answering for the signer is also what reads their earlier bundles.
    if (!(await deps.spaceSigner(space, signer))) return false;
    for (const past of deps.spaceSigner.pastBundles?.(space, signer) ?? []) {
      if (await deps.crypto.manifestVerify(past, stale.list, stale.signature)) {
        return (await deps.spaceSigner(space, account)) !== null;
      }
    }
    return false;
  }

  /**
   * `known`, and every item of a space that `entries`, a list signed by `signer`, names as served
   * where the signer may edit its collection now.
   */
  async function provedBy(
    owner: string,
    signer: string | undefined,
    entries: ManifestEntry[],
    known: Record<string, string> | undefined,
  ): Promise<Record<string, string> | undefined> {
    if (!owner.startsWith('space:') || !signer) return known;
    const space = owner.slice('space:'.length);
    const edits = new Map<string, boolean>();
    const mayEdit = async (collection: string): Promise<boolean> => {
      let may = edits.get(collection);
      if (may === undefined) {
        may = (await deps.spaceSigner(space, signer, { collection })) !== null;
        edits.set(collection, may);
      }
      return may;
    };
    let proved = known;
    for (const entry of entries) {
      const item = ledgers.get(owner)?.get(entry.id);
      if (!item?.collection || proofOf(item) !== proofOf(entry)) continue;
      const proof = `${proofOf(entry)}:${item.collection}`;
      if (proved?.[entry.id] === proof || proved?.[entry.id] === proofOf(entry)) continue;
      let may = true;
      for (const collection of collectionsOf(item)) may &&= await mayEdit(collection);
      if (may) proved = { ...proved, [entry.id]: proof };
    }
    return proved;
  }

  /**
   * Whether the list of a space is to be signed again: this browser accepted an item, or a deletion,
   * that only a list can vouch for (no signature, or a former writer's), in a collection the list's
   * signer may not edit and the account may. `now` when no list of an editor ever named it as it is
   * served. `daily` when one did: then only a device new to the space needs it, and two editors of
   * different collections must not sign in turn without end.
   */
  async function unvouched(
    owner: string,
    account: string,
    checked: Checked,
    proved: Record<string, string> | undefined,
  ): Promise<'now' | 'daily' | undefined> {
    const { provenSigner: signer } = checked;
    if (!owner.startsWith('space:') || !checked.accepted || !signer || signer === account) return undefined;
    const space = owner.slice('space:'.length);
    const held = heldOf(owner);
    let daily = false;
    for (const [id, item] of ledgers.get(owner) ?? []) {
      const { collection } = item;
      if (!collection || (item.signed && !item.former) || held.has(id) || !(item.opened || item.deleted)) continue;
      const named = provedCopy(proved, { id, ...item }, [item.collection]);
      if (named && daily) continue;
      if (await deps.spaceSigner(space, signer, { collection })) continue;
      if (!(await deps.spaceSigner(space, account, { collection }))) continue;
      if (!named) return 'now';
      daily = true;
    }
    return daily ? 'daily' : undefined;
  }

  /**
   * Whether this browser accepted that very copy of an item of a space for itself: it kept it as
   * such (`copies`), a list signed by someone who may edit there named it (`proved`), or it took
   * the item in as it is served.
   */
  function acceptedHere(
    owner: string,
    copies: string | undefined,
    proved: Record<string, string> | undefined,
  ): (entry: ManifestEntry) => boolean {
    const kept = entriesOf(copies);
    return (entry) => {
      const proof = proofOf(entry);
      const was = kept.get(entry.id);
      const item = ledgers.get(owner)?.get(entry.id);
      if (was && proofOf(was) === proof) return true;
      if (provedCopy(proved, entry, item ? collectionsOf(item) : [])) return true;
      return item !== undefined && proofOf(item) === proof && (item.opened || item.own || item.signed === true);
    };
  }

  /**
   * The entries of a space's list that are not signed on, for under this account's signature they
   * would pass: this browser never accepted that copy, and the list's signer may not edit there. A
   * signer that could not be proven vouches for nothing. `taken` says this browser took the item in
   * at another revision or copy, which is then listed as it is served.
   */
  async function notToSignOn(
    owner: string,
    account: string,
    checked: Checked,
    entries: ManifestEntry[],
  ): Promise<Map<string, { taken: boolean }>> {
    const out = new Map<string, { taken: boolean }>();
    const { provenSigner: signer } = checked;
    if (!owner.startsWith('space:') || signer === account) return out;
    const space = owner.slice('space:'.length);
    const accepted = acceptedHere(owner, checked.trusted, checked.record?.proved);
    // One lookup for each collection asked about, however many entries there are.
    const answers = new Map<string, boolean>();
    const mayEdit = async (collection: string | undefined): Promise<boolean> => {
      if (signer === undefined) return false;
      let may = answers.get(collection ?? '');
      if (may === undefined) {
        const options = collection === undefined ? { every: true } : { collection };
        may = (await deps.spaceSigner(space, signer, options)) !== null;
        answers.set(collection ?? '', may);
      }
      return may;
    };
    for (const entry of entries) {
      const item = ledgers.get(owner)?.get(entry.id);
      // A blank entry of an item that isn't served has nothing to lose.
      if (accepted(entry) || (!item && isBlank(entry))) continue;
      // Of an item that isn't served, or served without its collection, nothing says where it
      // sits, so its signer has to edit everywhere: a deletion too.
      let may = true;
      for (const collection of item?.collection ? collectionsOf(item) : [undefined]) may &&= await mayEdit(collection);
      if (may) continue;
      out.set(entry.id, { taken: item !== undefined && (item.opened || item.own || item.signed === true) });
    }
    return out;
  }

  /**
   * `list` without the deletions that are not signed on (`notToSignOn`): none of those is one to
   * remember, or it would be listed again as one this browser accepted.
   */
  async function deletionsCounted(
    owner: string,
    account: string,
    checked: Checked,
    list: Manifest | undefined,
  ): Promise<Manifest | undefined> {
    if (!list) return undefined;
    const tombstones = list.entries.filter((entry) => entry.deleted);
    const refused = await notToSignOn(owner, account, checked, tombstones);
    if (refused.size === 0) return list;
    return { ...list, entries: list.entries.filter((entry) => !entry.deleted || !refused.has(entry.id)) };
  }

  /**
   * Whether this browser accepted a copy of an item of a space that the list names older, or not at
   * all, and whose writer may edit there no more, so it is not for them to list it: the account then
   * does, where it may edit. A list by someone who never took that copy would else leave the older
   * one standing.
   */
  async function writerCannotList(owner: string, account: string, checked: Checked): Promise<boolean> {
    if (!owner.startsWith('space:') || !checked.accepted) return false;
    const space = owner.slice('space:'.length);
    const listed = new Map(checked.accepted.entries.map((entry) => [entry.id, entry]));
    for (const [id, item] of ledgers.get(owner) ?? []) {
      const { collection, writer } = item;
      if (!collection || !writer || writer === account || item.deleted || !item.opened) continue;
      const entry = listed.get(id);
      if ((entry && entry.revision >= item.revision) || anomalies.has(`${owner}|${id}`)) continue;
      if (await deps.spaceSigner(space, writer, { collection })) continue;
      if (await deps.spaceSigner(space, account, { collection })) return true;
    }
    return false;
  }

  /**
   * The one rule for a space's list and a copy it names: its word counts where its signer may edit
   * the collections asked about, or `proved` has that very copy.
   */
  async function wordCounts(
    owner: string,
    { provenSigner: signer, record }: Pick<Checked, 'provenSigner' | 'record'>,
    entry: ManifestEntry | undefined,
    collections: ReadonlyArray<string | undefined>,
  ): Promise<boolean> {
    if (entry && provedCopy(record?.proved, entry, collections)) return true;
    if (!signer) return false;
    for (const collection of collections) {
      if (!(await deps.spaceSigner(owner.slice('space:'.length), signer, { collection }))) return false;
    }
    return true;
  }

  /** Whether the list leaves out a deletion this browser accepted and is still served. */
  function deletionLeftOut(owner: string, list: Manifest | undefined, deleted: DeletedRecord): boolean {
    if (!list) return false;
    const listed = new Set(list.entries.map((entry) => entry.id));
    return [...(ledgers.get(owner) ?? [])].some(([id, item]) => {
      const seen = deleted[id];
      return (
        item.deleted && !listed.has(id) && seen !== undefined && seen.revision === item.revision && !tombstoneExpired(seen, now())
      );
    });
  }

  async function verifyOwner(
    owner: string,
    account: string,
    mine: number,
    knownMember: boolean,
    after: number,
  ): Promise<void> {
    const checked = await check(owner, account);
    if (mine !== epoch) return;
    // Without the list of spaces, a space with no manifest may be one the account has just left.
    if (!knownMember && checked.problem === 'dropped') checked.problem = undefined;
    const ledger = ledgers.get(owner) ?? new Map<string, Served>();
    const deletedBefore = checked.deleted;
    const list = comparedWith(checked);
    const findings = list ? compareLedger(list, deletedBefore, ledger, now()) : [];
    let proved = checked.record?.proved;
    if (checked.accepted && checked.acceptedBytes) {
      const counted = await deletionsCounted(owner, account, checked, list);
      if (mine !== epoch) return;
      const deleted = recordDeleted(deletedBefore, counted, ledger, now(), heldOf(owner));
      proved = await provedBy(owner, checked.provenSigner, checked.accepted.entries, proved);
      if (mine !== epoch) return;
      const changed = checked.fresh || signerFound(checked) || proved !== checked.record?.proved;
      if (changed || JSON.stringify(deleted) !== JSON.stringify(deletedBefore)) {
        await deps.records.put(checked.key, {
          ...recordOf(checked, checked.acceptedBytes, checked.accepted.counter, deleted),
          ...(proved ? { proved } : {}),
        });
      }
    }
    if (mine !== epoch) return;
    const judged = confirmed(owner, findings, checked.listAt, after, checked.problem !== undefined);
    const { said } = judged;
    results.set(owner, { ...(checked.problem ? { problem: checked.problem } : {}), ...judged });
    // What the account itself signed and no manifest lists (a tab closed before it could, a phone
    // that stopped after its write) is listed now: the apps hold an unlisted item back.
    if (checked.problem || refused.has(owner)) return;
    // A blank entry vouches for no copy: one naming an item that isn't there, or a revision above
    // what is served, can't be borne out, and the person may sign without it.
    if (!restored.has(checked.key)) {
      const unborne = new Set(
        said.filter((finding) => finding.verdict === 'missing' || finding.verdict === 'rolled-back').map((finding) => finding.id),
      );
      const stale = vouchedEntries(checked)
        .filter((entry) => isBlank(entry) && unborne.has(entry.id))
        .map((entry) => entry.id);
      if (stale.length > 0) leftOut.set(owner, stale.sort());
      else leftOut.delete(owner);
    }
    const listed = new Map(vouchedEntries(checked).map((entry) => [entry.id, entry.revision]));
    const flagged = new Set(findings.map((finding) => finding.id));
    const blank = new Map(
      (checked.accepted?.entries ?? []).filter(isBlank).map((entry) => [entry.id, entry.revision]),
    );
    // A blank entry whose item was taken in is signed with its hash.
    const behind = [...ledger].some(
      ([id, item]) =>
        !flagged.has(id) &&
        ((item.mine === true && (item.opened || item.deleted) && (listed.get(id) ?? 0) < item.revision) ||
          (item.opened && blank.get(id) === item.revision)),
    );
    const left = await signerLeft(owner, account, checked);
    // Not reaching the chain for this is no verdict on the list, which was accepted already.
    const replaced = !left && (await keyReplaced(owner, account, checked).catch(() => false));
    const why = left ? undefined : await unvouched(owner, account, checked, proved);
    const outran = !left && (await writerCannotList(owner, account, checked).catch(() => false));
    if (mine !== epoch) return;
    // A time ahead of this browser's clock holds nothing back.
    const healedAt = checked.record?.healedAt;
    const due = why === 'daily' && (healedAt === undefined || now() < healedAt || now() - healedAt >= HEAL_EVERY_MS);
    if (due) healing.add(owner);
    const unproved = why === 'now' || due;
    if (left || unproved) resign.add(owner);
    if (replaced) outdated.add(owner);
    if (behind || outran || left || replaced || unproved || deletionLeftOut(owner, list, deletedBefore)) {
      pending.add(owner);
      planPublish();
    }
  }

  const isHeld = async (owner: string): Promise<boolean> =>
    owner.startsWith('space:') && deps.held !== undefined && (await deps.held(owner.slice('space:'.length)));

  /** Checks every owner (`all`), or only those something changed for. */
  async function runVerify(all: boolean, after: number): Promise<void> {
    const account = deps.accountId();
    if (!account || !complete) return;
    const mine = epoch;
    const own = `user:${account}`;
    // A change that lands while this runs makes the next sync check again.
    const changed = new Set(dirty);
    dirty.clear();
    // What was found is compared again after each later sync, until that agrees.
    for (const suspect of suspects.values()) if (after > suspect.since) changed.add(suspect.owner);
    if (!all && changed.size === 0) return;
    let member: Set<string> | null = null;
    if (all || [...changed].some((owner) => owner !== own)) {
      try {
        const listed = await deps.spaces?.();
        if (listed) member = new Set(listed.map((id) => `space:${id}`));
      } catch {
        // No list: spaces that served items are checked, and a missing manifest says nothing.
      }
    }
    const every = new Set([own, ...(member ?? [...ledgers.keys()])]);
    if (member) {
      for (const owner of results.keys()) {
        if (every.has(owner)) continue;
        // That the account has left it is the server's word: what waits is said, not dropped.
        if ([...suspects.values()].some((suspect) => suspect.owner === owner && !suspect.confirmed)) {
          say(owner);
          continue;
        }
        // Still on the screen: it vouches for nothing now, and is counted below.
        const last = results.get(owner);
        if (last && isShown(owner)) {
          last.stale = true;
          continue;
        }
        // What was said stays: a server that leaves the space out for a moment takes nothing back.
        const result = results.get(owner);
        if (result && (result.said.length > 0 || (result.problem && result.problem !== 'uncompared'))) continue;
        results.delete(owner);
        forgetSuspects(owner);
        listRead(owner);
      }
      for (const owner of member) departed.delete(owner);
      // The vault shows what this answer leaves out: nothing of it can be checked.
      for (const owner of deps.shown?.() ?? []) {
        if (member.has(owner) || departed.has(owner)) continue;
        await listFailed(owner, account, mine, true);
        if (mine !== epoch) return;
      }
      // Once the vault has dropped such items there is nothing left to check.
      for (const [owner, missed] of unread) if (missed.unlisted && !isShown(owner)) listRead(owner);
    }
    const owners = all ? every : [...changed].filter((owner) => every.has(owner));
    for (const owner of owners) {
      try {
        if (await isHeld(owner)) {
          results.delete(owner);
          forgetSuspects(owner);
          // Held for this check and not for the vault, which shows its items.
          if (isShown(owner)) await listFailed(owner, account, mine, true);
          else listRead(owner);
          continue;
        }
        await verifyOwner(owner, account, mine, member !== null || owner === own, after);
        if (mine === epoch) listRead(owner);
      } catch {
        // The server or the member list could not be reached: what was found before stands, and
        // where this was the read after the confirming sync, it waits no longer.
        const waited = [...suspects.values()].some((suspect) => suspect.owner === owner && after > suspect.since);
        if (mine === epoch && waited) say(owner);
        if (mine === epoch) await listFailed(owner, account, mine);
      }
      if (mine !== epoch) return;
    }
    if (all) lastVerify = now();
    publishWarning();
    askAgain();
  }

  async function publish(owner: string, account: string, mine: number): Promise<void> {
    let above = 0;
    if (await isHeld(owner)) throw new Waiting();
    if (owner.startsWith('space:')) {
      // Until the first sync is over, an item that isn't in the ledger may only not have arrived.
      if (!complete) {
        unready = true;
        throw new Waiting();
      }
      await ledgerTail;
    }
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const checked = await check(owner, account);
      if (mine !== epoch) return;
      // Signing over a rolled-back, missing or unreadable list would make the loss permanent, and
      // leave out what this browser can't open: the warning asks first.
      if (checked.problem) {
        const last = results.get(owner);
        results.set(owner, { problem: checked.problem, findings: last?.findings ?? [], said: last?.said ?? [] });
        pending.add(owner);
        throw new ManifestHeld();
      }
      const accepted = checked.accepted;
      const ledger = ledgers.get(owner) ?? new Map<string, Served>();
      const restoring = restored.has(checked.key);
      // Signed over a list that can't be trusted, after a restore.
      const over = restoring && !checked.accepted;
      // Another browser may have signed the list since it was found to be due.
      if (outdated.has(owner) && !(await staleSignature(owner, account, checked))) outdated.delete(owner);
      if (mine !== epoch) return;
      const again = resign.has(owner) || outdated.has(owner);
      if (!ledgers.has(owner) && !over && !again) {
        // The served list reads and nothing is to be added: a restore asks for no more.
        if (accepted) restored.delete(checked.key);
        return;
      }
      // What the check flags, and what this device saw deleted, is not signed in: a write of the
      // person's own must not make a rollback, a hidden item or a resurrection permanent.
      const list = comparedWith(checked);
      const counted = await deletionsCounted(owner, account, checked, list);
      if (mine !== epoch) return;
      const deleted = recordDeleted(checked.deleted, counted, ledger, now(), heldOf(owner));
      const skip = new Set<string>((list ? compareLedger(list, deleted, ledger, now()) : []).map((finding) => finding.id));
      // Blank entries the person said to sign without: what is served of them is listed as it is.
      const without = over ? undefined : agreed.get(checked.key);
      const dropped = new Set(
        without ? carriedEntries(checked).filter((entry) => isBlank(entry) && without.has(entry.id)).map((entry) => entry.id) : [],
      );
      for (const id of dropped) skip.delete(id);
      for (const anomaly of anomalies.values()) if (anomaly.owner === owner) skip.add(anomaly.id);
      // What a former writer's list names is never signed on: only what was accepted before it.
      const carried = over ? [...(before.get(checked.key) ?? []), ...checked.refusedEntries] : [];
      const base = over
        ? carried.filter((entry) => {
            const item = ledger.get(entry.id);
            return (
              item?.revision === entry.revision && item.hash === entry.hash && item.deleted === entry.deleted
            );
          })
        : carriedEntries(checked).filter((entry) => !dropped.has(entry.id));
      const distrusted = await notToSignOn(owner, account, checked, base);
      if (mine !== epoch) return;
      for (const [id, { taken }] of distrusted) if (!taken) skip.add(id);
      // Named without vouching for a copy, so that it still can't be hidden; a deletion only that
      // signer lists is left off.
      const proved = base.flatMap((entry) => {
        if (!distrusted.has(entry.id)) return [entry];
        return entry.deleted ? [] : [{ ...entry, hash: TOMBSTONE_HASH }];
      });
      const entries = mergeEntries(
        proved,
        ledger,
        deleted,
        skip,
        now(),
        over || checked.byFormer,
        owner.startsWith('space:'),
      );
      if (over) {
        const signing = new Set(entries.map((entry) => entry.id));
        const lost = new Set(
          [
            ...[...ledger].filter(([, item]) => !item.deleted).map(([id]) => id),
            ...carried.filter((entry) => !entry.deleted).map((entry) => entry.id),
          ].filter((id) => !signing.has(id)),
        );
        if ([...lost].some((id) => !agreed.get(checked.key)?.has(id))) {
          leftOut.set(owner, [...lost].sort());
          throw new LeftOut();
        }
      }
      if (accepted ? !again && sameEntries(entries, accepted.entries) : entries.length === 0) {
        restored.delete(checked.key);
        return;
      }
      const counter = Math.max(checked.floor, above) + 1;
      const next: Manifest = { owner, counter, entries };
      const bytes = encodeManifest(next);
      if (bytes.length > (deps.maxBytes ?? MAX_MANIFEST_BYTES)) throw new Error('size');
      const signature = await deps.crypto.manifestSign(bytes);
      try {
        await deps.api.put(owner, { manifest: encodeB64(bytes), signature: encodeB64(signature) });
      } catch (error) {
        if (isApiError(error) && error.status === 409) {
          // Another device wrote first, or the server holds a counter this browser never saw:
          // go above whatever it says.
          const held = currentCounter(error) ?? counter;
          // A counter far above any known is not adopted: nothing could be signed above it.
          if (held > Math.max(checked.floor, above) + MAX_JUMP) throw new Error('counter');
          above = Math.max(above, held);
          continue;
        }
        if (isApiError(error) && (error.status === 403 || error.status === 404)) {
          refused.add(owner);
          // Nothing of this browser's will be stored over the list: it is no longer waived.
          restored.delete(checked.key);
        }
        throw error;
      }
      // What was just signed without its copy is not remembered with it either.
      const vouched = vouchedEntries(checked).filter((entry) => !distrusted.has(entry.id));
      const known = knownFor(
        next,
        new Map([...entriesOf(checked.trusted), ...vouched.map((entry) => [entry.id, entry] as const)]),
      );
      // What this browser's own list names is proven by it, where the account may edit.
      const proofs = await provedBy(owner, account, next.entries, checked.record?.proved).catch(
        () => checked.record?.proved,
      );
      await deps.records.put(checked.key, {
        manifest: encodeB64(bytes),
        signer: account,
        version: 2,
        counter,
        deleted: recordDeleted(deleted, next, ledger, now(), heldOf(owner)),
        ...(known ? { copies: known } : {}),
        ...(proofs ? { proved: proofs } : {}),
        // Noted once it is signed: a publish that fails is not the day's one.
        ...(healing.has(owner)
          ? { healedAt: now() }
          : checked.record?.healedAt !== undefined
            ? { healedAt: checked.record.healedAt }
            : {}),
      });
      healing.delete(owner);
      resign.delete(owner);
      outdated.delete(owner);
      restored.delete(checked.key);
      before.delete(checked.key);
      agreed.delete(checked.key);
      leftOut.delete(owner);
      return;
    }
    // Other devices wrote first every time.
    throw new Error('contended');
  }

  function planPublish(delay = PUBLISH_AFTER_MS): void {
    cancelTimer?.();
    cancelTimer = schedule(() => void flush(), delay);
  }

  /** A random wait that grows with each miss, so that devices that collided don't again. */
  function retryDelay(): number {
    misses += 1;
    const ceiling = Math.min(RETRY_MAX_MS, PUBLISH_AFTER_MS * 2 ** Math.min(misses, 6));
    return Math.round(ceiling * (0.5 + Math.random() / 2));
  }

  /**
   * Signs and stores the next manifest of every owner written to, now. False when one of them
   * couldn't be stored.
   */
  function flush(): Promise<boolean> {
    cancelTimer?.();
    cancelTimer = undefined;
    const owners = [...pending].filter((owner) => !refused.has(owner));
    pending.clear();
    const account = deps.accountId();
    // Nothing new: whatever is being stored now is still waited for.
    if (!account || owners.length === 0) return queue.then(() => failed.size === 0);
    const mine = epoch;
    let stored = true;
    let again = false;
    flushing += 1;
    return serially(async () => {
      for (const owner of owners) {
        try {
          await publish(owner, account, mine);
          failed.delete(owner);
        } catch (error) {
          // Not allowed to write a space's manifest is no failure. Anything else (too big, a
          // counter it would not go above, no network) is shown, and the next write tries again.
          stored = false;
          // 423: the space waits for new keys, and the list is signed after them.
          if (error instanceof LeftOut || error instanceof Waiting || (isApiError(error) && error.status === 423)) {
            if (mine === epoch) pending.add(owner);
          } else if (!(isApiError(error) && (error.status === 403 || error.status === 404))) {
            failed.add(owner);
            // Still to be listed. A refused list waits for the person, not for a timer.
            if (mine === epoch) {
              pending.add(owner);
              if (!(error instanceof ManifestHeld)) again = true;
            }
          }
        }
        if (mine !== epoch) {
          stored = false;
          return;
        }
      }
      if (again) planPublish(retryDelay());
      else if (stored) misses = 0;
      publishWarning();
    })
      .finally(() => {
        flushing -= 1;
      })
      .then(() => stored);
  }

  function verify(force: boolean): Promise<void> {
    if (!complete) return Promise.resolve();
    return serially(async () => {
      // Taken before the wait: every sync up to it is in the ledger once that is over.
      const after = synced;
      // What a sync has just served counts as a change once it is in the ledger, not before.
      await ledgerTail;
      await runVerify(force || now() - lastVerify >= VERIFY_EVERY_MS, after);
    }).catch(() => undefined);
  }

  /** Drops what was taken in from the server: the next sync starts from scratch. */
  function startOver(): void {
    epoch += 1;
    ledgers = new Map();
    ledgerTail = Promise.resolve();
    latestAt.clear();
    openSync = undefined;
    pending.clear();
    refused.clear();
    failed.clear();
    leftOut.clear();
    resign.clear();
    outdated.clear();
    healing.clear();
    misses = 0;
    cancelTimer?.();
    cancelTimer = undefined;
    complete = false;
    unready = false;
    dirty.clear();
    lastVerify = 0;
  }

  return {
    /** Forgets everything but what is stored: the vault locks, or the person has it read anew. */
    reset(): void {
      startOver();
      anomalies.clear();
      results.clear();
      suspects.clear();
      for (const clock of clocks.values()) clock.cancel();
      clocks.clear();
      for (const held of unread.values()) held.cancel();
      unread.clear();
      departed.clear();
      syncDown = false;
      setWarning(NO_WARNING);
    },

    /**
     * A sync starts from scratch in this session, on the server's word (410): what was found, said
     * or waiting, and since when, stays. Otherwise the server would choose what is forgotten.
     */
    restart(): void {
      startOver();
      for (const result of results.values()) result.stale = true;
      publishWarning();
    },

    /**
     * Takes in an item the server served in a sync, as the vault takes it in (`opened`: its
     * envelope opened). Hashing starts at once and runs in parallel; the ledger is updated in the
     * order the items were served. Anything served lower than before is flagged. A tombstone is
     * recorded as served, but never signed in for an item this browser did not delete.
     */
    served(
      dto: ItemDto,
      opened: boolean,
      verdict?: WriteVerdict | 'older' | 'sibling',
      former?: boolean,
      /** The collection of the copy accepted before, where `dto` names another. */
      from?: string,
    ): void {
      const mine = epoch;
      const hashing = servedOf(dto, opened, false, verdict);
      const bySelf = verdict === 'signed' && dto.writer === deps.accountId();
      const key = `${dto.owner}|${dto.id}`;
      const at = answeredAt.get(dto);
      const latest = latestAt.get(key);
      const stale = at !== undefined && latest !== undefined && at < latest.at;
      if (at !== undefined && !stale) latestAt.set(key, { at, revision: dto.revision });
      ledgerTail = ledgerTail.then(async () => {
        const hashed = await hashing;
        if (!hashed || mine !== epoch) return;
        const served: Served = {
          ...hashed,
          ...(bySelf ? { mine: true } : {}),
          ...(former ? { former: true } : {}),
          // A copy taken in is accepted where it is now.
          ...(from !== undefined && !opened ? { from } : {}),
        };
        const ledger = ledgerOf(dto.owner);
        const have = ledger.get(dto.id);
        // Kept across a sync from scratch: served as high as the finding wants, it is over.
        const kept = have ? undefined : anomalies.get(key);
        if (kept && !kept.refused) {
          const high = kept.manifestRevision ?? 0;
          const agrees =
            served.revision > high ||
            (served.revision === high &&
              (kept.verdict === 'rolled-back' || (kept.verdict === 'resurrected' && served.deleted)));
          if (agrees) {
            anomalies.delete(key);
            publishWarning();
          }
        }
        if (have) {
          const lower = served.revision < have.revision;
          const back = served.revision <= have.revision && have.deleted && !served.deleted;
          const differs =
            served.revision === have.revision &&
            (served.deleted !== have.deleted || served.hash !== have.hash);
          // A signed copy that says something else at the same revision is a sibling: it takes
          // the ledger's place (compare.ts). One that isn't signed is a conflict.
          const sibling = differs && served.signed === true && !back;
          const conflict = differs && !sibling;
          // Served before what the ledger holds was written or served: only old, not the server's
          // going back.
          if (stale && (lower || back || differs)) return;
          if (lower || back || conflict) {
            anomalies.set(key, {
              owner: dto.owner,
              id: dto.id,
              verdict: have.deleted && !served.deleted ? 'resurrected' : conflict ? 'conflict' : 'rolled-back',
              revision: served.revision,
              manifestRevision: have.revision,
            });
            publishWarning();
          } else {
            // Served as high as before again, and the same: that warning is over.
            const found = anomalies.get(key);
            if (found && !found.refused && served.revision >= (found.manifestRevision ?? 0)) {
              anomalies.delete(key);
              publishWarning();
            }
          }
          if (served.revision <= have.revision && !sibling) {
            // The same revision again, saying more: opened now where it was held or unopened, or
            // its signature verified now that the writer's keys are known (a deletion opens
            // nothing, so that is all that tells). It may be listed from here on.
            const more = (served.opened && !have.opened) || (served.signed === true && have.signed !== true);
            if (served.revision === have.revision && !differs && more) {
              const { from: before, ...rest } = have;
              ledger.set(dto.id, {
                ...rest,
                ...(before !== undefined && !served.opened ? { from: before } : {}),
                opened: have.opened || served.opened,
                signed: have.signed === true || served.signed === true,
                ...(served.mine ? { mine: true } : {}),
                ...(served.former ? { former: true } : {}),
                ...(served.writer ? { writer: served.writer } : {}),
              });
              dirty.add(dto.owner);
            }
            return;
          }
        }
        // A newer copy that is held (or opens nothing) doesn't replace the accepted one in the list.
        const took =
          have && !have.deleted && (have.opened || have.own)
            ? { revision: have.revision, hash: have.hash }
            : have?.kept;
        ledger.set(dto.id, !served.opened && !served.deleted && took ? { ...served, kept: took } : served);
        dirty.add(dto.owner);
      });
    },

    /**
     * Takes note of a revision the vault served and did not take in because of its write signature
     * (`invalid`: one came and fails; `unsigned` or `unknown`: the owner's writes are signed and this
     * one isn't or can't be checked), and shows it.
     */
    rejected(dto: ItemDto, verdict: Exclude<WriteVerdict, 'signed'> | 'older' | 'sibling'): void {
      const said = {
        invalid: 'forged',
        former: 'after-removal',
        unsigned: 'unsigned',
        unknown: 'unsigned',
        older: 'rolled-back',
        sibling: 'conflict',
      } as const;
      // No verdict because nobody's signature counts in this space yet, not because of the write.
      const unchecked =
        verdict === 'unknown' &&
        dto.owner.startsWith('space:') &&
        deps.spaceSigner.unchecked?.(dto.owner.slice('space:'.length)) === true;
      if (overtaken(dto)) return;
      const key = `${dto.owner}|${dto.id}`;
      // Older or apart, by a list that may have been read after the sync: another sync says. What
      // was said of the item already is not taken back for that.
      const was = anomalies.get(key);
      const saidBefore = was !== undefined && !(was.since !== undefined && synced <= was.since);
      const same = was?.verdict === said[verdict] && was.revision === dto.revision;
      const waits =
        deps.syncAgain !== undefined &&
        !unchecked &&
        !saidBefore &&
        (said[verdict] === 'rolled-back' || said[verdict] === 'conflict') &&
        !overdue(dto.owner);
      const since = same && was.since !== undefined ? was.since : (clock += 1);
      anomalies.set(key, {
        owner: dto.owner,
        id: dto.id,
        verdict: said[verdict],
        revision: dto.revision,
        refused: true,
        ...(unchecked ? { unchecked } : {}),
        ...(waits ? { since } : {}),
      });
      publishWarning();
    },

    /**
     * The vault took a revision in: a warning that one of this item's was not taken in, at this
     * revision or an earlier one, is over.
     */
    taken(dto: ItemDto): void {
      const key = `${dto.owner}|${dto.id}`;
      const finding = anomalies.get(key);
      if (finding?.refused && dto.revision >= (finding.revision ?? 0)) {
        anomalies.delete(key);
        publishWarning();
      }
    },

    /**
     * Before a write to the account's own vault while it has no list at all: signs one of what is
     * there. The write is signed, and of an owner seen to sign an unsigned item is taken in only
     * when a list names it, so a tab closed between the first write and its list would leave every
     * other item held. Never throws: the write goes on without it.
     */
    listFirst(owner: string): Promise<void> {
      const account = deps.accountId();
      if (!account || owner !== `user:${account}` || !complete) return Promise.resolve();
      const mine = epoch;
      return serially(async () => {
        await ledgerTail;
        const key = `${account}|${owner}`;
        // In the middle of a restore there is no record either: the list is signed once the person
        // has answered for what the backup brought back, or it would vouch for all of it.
        if (mine !== epoch || restored.has(key) || (await deps.records.get(key))) return;
        await publish(owner, account, mine);
      }).catch(() => undefined);
    },

    /** Takes in what this browser just wrote, and plans the manifest that lists it. */
    wrote(items: ItemDto[]): Promise<void> {
      const mine = epoch;
      const hashing = items.map((dto) => servedOf(dto, true, true));
      for (const dto of items) latestAt.set(`${dto.owner}|${dto.id}`, { at: (clock += 1), revision: dto.revision });
      writing += 1;
      ledgerTail = ledgerTail.then(async () => {
        const all = await Promise.all(hashing).finally(() => {
          writing -= 1;
        });
        items.forEach((dto, index) => {
          const served = all[index];
          if (!served || mine !== epoch) return;
          const ledger = ledgerOf(dto.owner);
          const have = ledger.get(dto.id);
          if (have && have.revision > served.revision) return;
          ledger.set(dto.id, served);
          // Written by the person since a revision of it was refused: that warning is over.
          const key = `${dto.owner}|${dto.id}`;
          const finding = anomalies.get(key);
          if (finding?.refused && served.revision >= (finding.revision ?? 0)) {
            anomalies.delete(key);
            publishWarning();
          }
          pending.add(dto.owner);
          dirty.add(dto.owner);
        });
        if (pending.size > 0 && mine === epoch) planPublish();
      });
      return ledgerTail;
    },

    /**
     * The last manifest of `owner` that is good: the server's, fetched and checked as a sync's is
     * (its signature, its signer, its counter against the highest seen), or null when there is
     * none or something is wrong with it. What an item has to match to be taken as accepted: of a
     * former writer's list (`byFormer`) only what was accepted before it is in there.
     * Throws when the server or the member list can't be reached.
     */
    async acceptedManifest(owner: string): Promise<(Manifest & { byFormer?: boolean }) | null> {
      const account = deps.accountId();
      if (!account) return null;
      const checked = await check(owner, account);
      if (checked.problem || !checked.accepted) return null;
      await remember(checked);
      const list = {
        ...checked.accepted,
        entries: vouchedEntries(checked),
        ...(checked.byFormer ? { byFormer: true } : {}),
      };
      answered.set(list, checked);
      return list;
    },

    /**
     * Whether a list `acceptedManifest` answered vouches for `entry`, a copy it names, as an item
     * of `collection` (`AcceptedList.vouches`).
     */
    async listVouches(list: Manifest, collection?: string, entry?: ManifestEntry): Promise<boolean> {
      if (!list.owner.startsWith('space:')) return true;
      const by = answered.get(list);
      return by !== undefined && wordCounts(list.owner, by, entry, [collection]);
    },

    /** As `acceptedManifest`, with why there is none and what a key replacement also asks. */
    async acceptedList(owner: string): Promise<AcceptedList> {
      const account = deps.accountId();
      const nothing = { manifest: null, byFormer: false, vouched: [], vouches: async () => false };
      if (!account) return { ...nothing, problem: 'invalid', deleted: {} };
      const checked = await check(owner, account);
      const deleted = checked.deleted;
      if (checked.problem) return { ...nothing, problem: checked.problem, deleted };
      await remember(checked);
      return {
        vouches: (entry, collections) => wordCounts(owner, checked, entry, collections),
        manifest: checked.accepted ?? null,
        byFormer: checked.byFormer,
        vouched: vouchedEntries(checked),
        deleted,
      };
    },

    /**
     * Which of `items`, unsigned revisions this browser opened, no signed list names and none says
     * are older or gone: what the person may be asked to keep (features/vault/repair.ts). Null while
     * the owner's signed list is refused, which is settled first.
     */
    async repairable(
      owner: string,
      items: Array<{ id: string; revision: number; hash?: string }>,
    ): Promise<ReadonlySet<string> | null> {
      const account = deps.accountId();
      if (!account) return null;
      const checked = await check(owner, account);
      if (checked.problem) return null;
      const listed = new Map(vouchedEntries(checked).map((entry) => [entry.id, entry]));
      const deleted = checked.deleted;
      return new Set(
        items
          .filter(({ id, revision, hash }) => {
            const flagged = anomalies.get(`${owner}|${id}`)?.verdict;
            if (flagged === 'rolled-back' || flagged === 'resurrected' || flagged === 'conflict') return false;
            const entry = listed.get(id);
            const seen = deleted[id];
            // Written over a deletion, or an id made again long after one: the person may keep it.
            if (entry?.deleted && revision <= entry.revision && !(seen && tombstoneExpired(seen, now()))) return false;
            if (seen && revision <= seen.revision && !tombstoneExpired(seen, now())) return false;
            // `hash` is a held copy's: named just so, and held for want of anyone here to say it.
            return (
              !entry ||
              entry.revision < revision ||
              (entry.revision === revision && (isBlank(entry) || (!entry.deleted && entry.hash === hash)))
            );
          })
          .map((item) => item.id),
      );
    },

    /**
     * The list of the account's own vault as it will be once a root-key rotation installs
     * `rewritten`, for the install to store with them. Null when nothing should be signed: the
     * served list is refused, or the next would be too big.
     */
    async rotationManifest(rewritten: ItemDto[]): Promise<Uint8Array | null> {
      const account = deps.accountId();
      if (!account) return null;
      const owner = `user:${account}`;
      await ledgerTail;
      const checked = await check(owner, account);
      if (checked.problem) return null;
      const base = checked.accepted;
      // Recorded, so that it is still read here if the server keeps it past the change of keys.
      await remember(checked);
      const ledger: Ledger = new Map(ledgers.get(owner) ?? []);
      const deleted = recordDeleted(checked.deleted, base, ledger, now(), heldOf(owner));
      const skip = new Set<string>();
      for (const anomaly of anomalies.values()) if (anomaly.owner === owner) skip.add(anomaly.id);
      const listed = new Map((base?.entries ?? []).map((entry) => [entry.id, entry]));
      for (const dto of rewritten) {
        const entry = listed.get(dto.id);
        const next = await servedOf(dto, true, true);
        // A rewrite of a copy older than the list, or of an item said to be gone, is not signed in.
        const gone = deleted[dto.id] !== undefined && !entry && dto.revision <= deleted[dto.id]!.revision;
        if (!next || entry?.deleted || gone || (entry && entry.revision >= dto.revision)) {
          skip.add(dto.id);
        } else {
          ledger.set(dto.id, next);
        }
      }
      if (base) {
        for (const finding of compareLedger(base, deleted, ledger, now())) {
          if (finding.verdict !== 'missing') skip.add(finding.id);
        }
      }
      const bytes = encodeManifest({
        owner,
        // Room for the lists this browser's other tabs sign before the install takes this one: it
        // must still be above the stored one then, or the second-step proof is asked for again.
        counter: checked.floor + ROTATION_ROOM,
        entries: mergeEntries(carriedEntries(checked), ledger, deleted, skip, now()),
      });
      return bytes.length > (deps.maxBytes ?? MAX_MANIFEST_BYTES) ? null : bytes;
    },

    /** Resolves once every item told to `served` and `wrote` so far is in the ledger. */
    settled: (): Promise<void> => ledgerTail,

    /** A request of a sync is about to be sent. What it answers with is told by `syncAnswered`. */
    syncStarted(): number {
      clock += 1;
      openSync ??= clock;
      return clock;
    },

    /** The items a request begun at `at` was answered with, before they are taken in. */
    syncAnswered(at: number, items: readonly ItemDto[]): void {
      for (const dto of items) answeredAt.set(dto, at);
    },

    /** The sync under way will not be finished: the next one counts from its own start. */
    syncFailed(): void {
      openSync = undefined;
      syncDown = true;
      // What waited for this sync does not wait for the next.
      say();
    },

    /** The ledger now holds everything the server serves: a check can say what is missing. */
    markComplete(): void {
      // A sync got through, one that had nothing new included.
      syncDown = false;
      complete = true;
      if (unready) {
        unready = false;
        planPublish();
      }
      if (openSync === undefined) return;
      synced = openSync;
      openSync = undefined;
      if ([...anomalies.values()].some((anomaly) => anomaly.since !== undefined)) publishWarning();
      askAgain();
    },

    /**
     * Checks the ledger against the manifests: of the owners something changed for, and of every one
     * when it has been a while (or `force`). Never throws: a server that can't be reached leaves the
     * last answer standing.
     */
    verify(force = false): Promise<void> {
      return verify(force);
    },

    /**
     * Checks one owner's list again, after a change that touched no other: an account with many spaces
     * would otherwise ask the server for all of their lists at every change inside one.
     */
    recheck(owner: string): Promise<void> {
      dirty.add(owner);
      return verify(false);
    },

    flush,

    /**
     * Stores what is still to be listed, before the keys or the page go; undefined when there is
     * nothing, so that a lock with nothing to do doesn't wait.
     */
    publishPending(): Promise<boolean> | undefined {
      const waiting = [...pending].some((owner) => !refused.has(owner));
      if (writing === 0 && flushing === 0 && !waiting) return undefined;
      return ledgerTail.then(() => flush());
    },

    /** The deletions this browser remembers of `owner` (compare.ts `recordDeleted`). */
    async deletionsSeen(owner: string): Promise<DeletedRecord> {
      const account = deps.accountId();
      if (!account) return {};
      const key = `${account}|${owner}`;
      const [record, carried] = await Promise.all(
        [key, carriedKey(key)].map((at) => deps.records.get(at).catch(() => undefined)),
      );
      return bothDeleted(carried?.deleted, record?.deleted);
    },

    /**
     * The person said the server was restored from a backup: what it serves for `owner` is the new
     * base, whatever this browser saw before (docs/crypto.md, "Sync cursor"). What it saw deleted
     * is kept. Returns those the restore may bring back and is to delete again, each with its
     * tombstone's revision and when it was first seen.
     */
    async acceptServed(owner: string): Promise<DeletedRecord> {
      const account = deps.accountId();
      const gone: DeletedRecord = {};
      if (!account) return gone;
      await serially(async () => {
        const key = `${account}|${owner}`;
        const record = await deps.records.get(key).catch(() => undefined);
        const held = recordedManifest(record);
        if (held) before.set(key, held.entries);
        const live = new Map(held?.entries.filter((entry) => !entry.deleted).map((entry) => [entry.id, entry.revision]));
        const carried = await deps.records.get(carriedKey(key)).catch(() => undefined);
        // In a space every deletion seen is made again (kemlock-core). In the account's own vault
        // one the server keeps no tombstone of may have been undone on purpose since: it is only
        // kept, and a copy of it is held for the person.
        const space = owner.startsWith('space:');
        const keep: DeletedRecord = {};
        for (const [id, seen] of Object.entries(bothDeleted(carried?.deleted, record?.deleted))) {
          // Listed live above it, the item was made again.
          if ((live.get(id) ?? 0) > seen.revision) continue;
          keep[id] = seen;
          if (!live.has(id) && (space || !tombstoneExpired(seen, now()))) gone[id] = seen;
        }
        await deps.records.put(carriedKey(key), { manifest: '', counter: 0, deleted: keep });
        await deps.records.remove(key);
        restored.add(key);
        agreed.delete(key);
        leftOut.delete(owner);
        results.delete(owner);
        forgetSuspects(owner);
        failed.delete(owner);
        pending.delete(owner);
        for (const [id, anomaly] of anomalies) if (anomaly.owner === owner) anomalies.delete(id);
        publishWarning();
      });
      return gone;
    },

    /**
     * Lets go of these deletions: after a restore the server holds the items again, and the
     * deletions are made anew from what the restore put by (kemlock-core drops them the same way,
     * before it compares).
     */
    forgetDeletions(owner: string, ids: string[]): Promise<void> {
      const account = deps.accountId();
      if (!account) return Promise.resolve();
      return serially(async () => {
        const key = `${account}|${owner}`;
        for (const at of [key, carriedKey(key)]) {
          const record = await deps.records.get(at);
          if (!record || !ids.some((id) => record.deleted[id])) continue;
          const deleted = { ...record.deleted };
          for (const id of ids) delete deleted[id];
          await deps.records.put(at, { ...record, deleted });
        }
      });
    },

    /** Whether the last check found nothing wrong with `owner`'s signed list itself. */
    listed(owner: string): boolean {
      const result = results.get(owner);
      return result !== undefined && !result.problem && !result.stale;
    },

    /** Whether the last check found `owner`'s signed list and what is served to agree. */
    clean(owner: string): boolean {
      const result = results.get(owner);
      return (
        result !== undefined &&
        !result.problem &&
        !result.stale &&
        result.findings.length === 0 &&
        ![...anomalies.values()].some((anomaly) => anomaly.owner === owner)
      );
    },

    /** What was found before vouches for nothing of what is read from here on; it stays said. */
    forgetResults(): void {
      for (const result of results.values()) result.stale = true;
    },

    /**
     * Whether something of the item is found and not said yet: until then it is not written over,
     * moved, shared or deleted for good.
     */
    checking(owner: string, id: string): boolean {
      const key = `${owner}|${id}`;
      // Served older than the list this browser accepted, and the server's list can't be had.
      const floor = unread.get(owner)?.floor.get(id);
      if (floor !== undefined && (ledgers.get(owner)?.get(id)?.revision ?? floor) < floor) return true;
      const anomaly = anomalies.get(key);
      if (anomaly?.since !== undefined && synced <= anomaly.since) return true;
      const suspect = suspects.get(key);
      return suspect !== undefined && !suspect.confirmed;
    },

    /** The person left the space: what was said of it goes with it. */
    left(owner: string): void {
      departed.add(owner);
      results.delete(owner);
      forgetSuspects(owner);
      listRead(owner);
      for (const [key, anomaly] of anomalies) if (anomaly.owner === owner) anomalies.delete(key);
      publishWarning();
    },

    /** The person has seen what the list leaves out and says to sign it without them. */
    agreeLeftOut(owner: string): Promise<boolean> {
      const account = deps.accountId();
      const ids = leftOut.get(owner);
      if (!account || !ids) return Promise.resolve(true);
      agreed.set(`${account}|${owner}`, new Set(ids));
      leftOut.delete(owner);
      // Signed again even where nothing else changed.
      resign.add(owner);
      pending.add(owner);
      publishWarning();
      return flush();
    },

    /**
     * After the account's keys were replaced: signs the list of a space again where this account is
     * proven to have signed it and the new keys don't check it, over what was accepted here before.
     * False when it is not stored yet; it is then tried again, or a later check finds it due.
     */
    async signAfterReplacement(owner: string): Promise<boolean> {
      const account = deps.accountId();
      if (!account) return false;
      let due: boolean;
      try {
        const checked = await check(owner, account);
        due =
          checked.provenSigner === account &&
          (await staleSignature(owner, account, checked)) !== null &&
          // A viewer signs nothing.
          (await deps.spaceSigner(owner.slice('space:'.length), account)) !== null;
      } catch {
        // Not reachable now, so who signed it isn't known either: the next check decides.
        return false;
      }
      if (!due) return true;
      outdated.add(owner);
      pending.add(owner);
      return flush();
    },

    /** Signs the list of `owner` as this browser now has it, after a restore. */
    republish(owner: string): Promise<boolean> {
      pending.add(owner);
      return flush();
    },

    getWarning: (): ManifestWarning => warning,
    subscribe(listener: () => void): () => void {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}

export type ManifestKeeper = ReturnType<typeof createManifestKeeper>;
