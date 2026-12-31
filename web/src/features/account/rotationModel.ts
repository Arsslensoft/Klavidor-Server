// Rotating the account's root key, from the browser's side (docs/crypto.md, "Rotating the root key").
// No React in here, so it is tested with fakes.
//
// The key worker makes the new root key and key pair, moves every item and Send to them, and wraps
// the new root key for every way in the person keeps; this only carries what the server stores.
// The order matters:
//
//   1. read the plan, and refuse an account the web vault can't rotate safely;
//   2. start the rotation in the worker;
//   3. move every live item and stage it in batches, with progress; nothing a device can see changes;
//   4. move the Sends, make the new kit and this browser's copy;
//   5. prove the password again and wrap the new root key under it, then install, all at once
//      (the server checks everything in one transaction and writes it, or nothing);
//   6. on `rotation-incomplete` (another device wrote meanwhile) stage what changed and try again;
//   7. make the new keys the account's in the worker;
//   8. move the shared spaces to the new keys (rotationSpaces.ts).
//
// With a new Secret Key, the install carries a new password record made with it. The key is kept in
// this browser as waiting before the install is sent, so that a lost answer doesn't lose it.
//
// What the web vault re-wraps: an emergency contact's box, to the bundle the person compared with the
// contact's own screen (a contact not compared is removed and confirmed again later), a space
// recovery enrolment, to the recovery key a verified chain gives (`recoveryKeys`), and a passkey's
// copy of the key, for each passkey the person uses (with the Secret Key beside it). One not used is
// removed and the page offers to add it back after the install (`removed.passkeys` says which). A
// server without `rotation-2` takes neither an account that is in a space nor one with replicas, and
// both are refused here or there.
import { ApiError, isApiError, keysMayHaveChanged } from '@/api/errors';
import { type Api, renewedTokens } from '@/api/client';
import type { Session } from '@/app/session';
import type { Proof } from '@/api/twoStep';
import type {
  InstallRequest,
  ReplicaDto,
  RotationApi,
  RotationPlanDto,
  Rotated,
  StagedItemDto,
} from '@/api/rotation';
import type { ProfileApi } from '@/api/profile';
import type { PasskeysApi } from '@/api/passkeys';
import type { SendsApi } from '@/api/sends';
import type { ItemDto, TokenResponse } from '@/api/types';
import type { CryptoPort } from '@/crypto-port';
import type { ChainView } from '@/crypto/types';
import {
  type PasswordKeyCrypto,
  type RecheckApi,
  type RecordProtocol,
  derivePasswordAuthKeys,
  passwordLogin,
} from '@/features/auth/signIn';
import { type ServerFeatures, PRF_WRAP_FEATURE, SECRET_KEY_FEATURE, serverTakes } from '@/features/secretKey/account';
import { type SecretKeyStore, secretKeys as browserSecretKeys } from '@/features/secretKey/store';
import { readSecretKeyInput } from '@/features/secretKey/text';
import { NEW_ACCOUNT_KDF } from '@/features/setup/registerAccount';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { CredentialsError } from '@/lib/errors';
import { PasskeyError } from '@/lib/passkey';
import { type UnsureNotes, unsureNotes } from '@/lib/unsureNotes';
import { type WrapMarks, wrapMarks } from '@/lib/wrapMarks';
import { localReady, replacingKeys } from '@/local/gate';
import { resealLocalStores } from '@/local/registry';
import { resealJournal } from '@/local/resealJournal';
import { parseBundle, uuidBytes } from '@/sharing/bundle';
import {
  type PreviousBundle,
  type SpaceMoverDeps,
  type SpacesOutcome,
  deletable,
  finishSpaces,
  keepSpaceLists,
  moveSpaces,
  prepareSpaces,
} from './rotationSpaces';
import { type RecordCrypto, assertCanRecord, registerRecord } from './newRecord';

/** What the server lists when it replaces the key of an account in spaces or with replicas. */
export const ROTATION_FEATURE = 'rotation-2';

/** The page can't rotate this account. */
export class RotationBlockedError extends Error {
  readonly reason: 'spaces' | 'federated' | 'unsupported-items' | 'newKey';
  constructor(reason: 'spaces' | 'federated' | 'unsupported-items' | 'newKey') {
    super(`Keys can't be rotated here: ${reason}`);
    this.name = 'RotationBlockedError';
    this.reason = reason;
  }
}

/**
 * The account changed while the keys were being rotated, after a one-time second-step proof had
 * been given, which the server may have spent. Nothing was changed; the person starts again with a
 * new proof.
 */
export class RotationProofSpentError extends Error {
  constructor() {
    super('The account changed meanwhile; a new proof is needed');
    this.name = 'RotationProofSpentError';
  }
}

/**
 * The install was sent and no answer says what became of it: the server may or may not have the new
 * keys, so a new Recovery Kit that was saved may or may not be the one that works.
 */
export class RotationUnknownError extends Error {
  constructor(cause: unknown) {
    super('It is not known whether the keys were rotated');
    this.name = 'RotationUnknownError';
    this.cause = cause;
  }
}

/** An earlier replacement's shared spaces are not finished: no new one starts before they are. */
export class RotationPendingError extends Error {
  constructor() {
    super('the last replacement is not finished');
    this.name = 'RotationPendingError';
  }
}

/** More items wait to be chosen between than the person agreed to drop. */
export class RotationConflictsError extends Error {
  constructor(readonly count: number) {
    super('items wait to be chosen between');
    this.name = 'RotationConflictsError';
  }
}

export interface NamedItem {
  id: string;
  name: string;
}

/**
 * Why items stop a replacement: the signed list can't be checked (`list`); the server serves less,
 * or older, than it or than the items say (`behind`); a sync would hold them (`held`); they don't
 * open (`unreadable`); or they are under an older key nothing here has (`older`), which alone can be
 * left behind at the person's word.
 */
export type ItemTrouble = 'list' | 'behind' | 'held' | 'unreadable' | 'older';

export class RotationItemsError extends Error {
  constructor(
    readonly trouble: ItemTrouble,
    readonly items: NamedItem[],
  ) {
    super(`items stop the replacement: ${trouble}`);
    this.name = 'RotationItemsError';
  }
}

/** What the vault makes of the items the server serves for a replacement. */
export interface ItemCheck {
  /** False when the signed list is refused. */
  list: boolean;
  /** Listed there at a higher revision than served, or not served at all. */
  behind: NamedItem[];
  /** Those a sync would not take in. */
  held: string[];
  unreadable: string[];
  name: (id: string) => string;
  /** The plaintext this page still holds of that revision of an item; undefined where it has none. */
  content?: (id: string, revision: number) => string | undefined;
}

/** The vault key was replaced elsewhere while this replacement ran. */
export class RotationSupersededError extends Error {
  constructor() {
    super('the vault key was replaced elsewhere');
    this.name = 'RotationSupersededError';
  }
}

/** What the person is asked right before the install, and again after a try that changed nothing. */
export interface InstallAsk {
  /** What stopped the last try. */
  refused?: unknown;
  /** The items that now wait to be chosen between, when more than were agreed to. */
  conflicts?: number;
}

/** False drops the replacement. */
export type InstallAnswer = false | { proof?: Proof; dropConflicts?: number };

/** The password, or the Secret Key tried beside it, was not it. */
export class RotationPasswordError extends Error {
  /** `held` when the Secret Key this browser holds was tried: it may have been replaced elsewhere. */
  readonly tried: CredentialsError['tried'];
  constructor(tried?: CredentialsError['tried']) {
    super('The master password is wrong');
    this.name = 'RotationPasswordError';
    this.tried = tried;
  }
}

export type RotationPhase = 'plan' | 'items' | 'sends' | 'install' | 'spaces' | 'done';

export interface RotationProgress {
  phase: RotationPhase;
  done: number;
  total: number;
}

/** How a rotation treats the page's session (`RotationDeps.session`). */
export function rotationSession(
  api: Pick<Api, 'holdSession'>,
  session: Pick<Session, 'sealedRoot' | 'keepForReload' | 'tokenStore'>,
  now: () => number = () => Date.now(),
) {
  return {
    hold: () => api.holdSession(),
    keep: (tokens: TokenResponse) => {
      // Sealed for the old key version: a reload asks for the master password.
      session.sealedRoot.clear();
      session.keepForReload(renewedTokens(tokens, now(), session.tokenStore.get()));
    },
    use: (tokens: TokenResponse) =>
      session.tokenStore.set(renewedTokens(tokens, now(), session.tokenStore.get())),
  };
}

export interface RotationDeps {
  api: RotationApi &
    RecheckApi &
    Pick<Api, 'sync'> &
    Partial<Pick<ProfileApi, 'credentialsStart'>>;
  sends: Pick<SendsApi, 'list'>;
  crypto: PasswordKeyCrypto &
    Pick<
      CryptoPort,
      | 'masterKey'
      | 'opaqueLoginStart'
      | 'opaqueLoginFinish'
      | 'release'
      | 'rotationStart'
      | 'rotationResealItem'
      | 'rotationResealSend'
      | 'rotationSignManifest'
      | 'rotationWrapPassword'
      | 'rotationKitMake'
      | 'rotationDeviceCopySeal'
      | 'rotationSealRootKey'
      | 'rotationSealEmergencyKey'
      | 'sealItem'
      | 'rotationResealLocal'
      | 'rotationCommit'
      | 'rotationAbort'
      | 'previousKeysForget'
      | 'fingerprint'
    > &
    Partial<
      Pick<
        CryptoPort,
        | 'rotationWrapPasswordV3'
        | 'rotationSecretKeyCopySeal'
        | 'rotationPrfWrapV2'
        | 'opaqueRegisterStart'
        | 'opaqueRegisterFinish'
      >
    >;
  /** What the server lists in `features`: nothing new is sent to one that doesn't list it. */
  features?: ServerFeatures;
  /** The Secret Keys this browser holds; the browser's own store by default. */
  secretKeys?: SecretKeyStore;
  /** Moves the shared spaces; without it an account in a space is refused. */
  spaces?: SpaceMoverDeps;
  /** The Secret Key the server's copy opens to; used where this browser holds none. */
  keptKey?: () => Promise<string | undefined>;
  /** Makes each passkey's copy of the new key; without it every such copy is removed. */
  passkeys?: PasskeyRewrapDeps;
  /** The passkeys this browser has seen with a version 2 copy. */
  marks?: WrapMarks;
  /** Where an outcome this browser doesn't know is noted for the next sign-in; its own by default. */
  unsure?: UnsureNotes;
  /** The signed-in account and device. */
  userId: string;
  deviceId: string;
  /**
   * The recovery key (kx1 public key) a verified chain gives for a space, for the `seq` of the record
   * that set it; undefined when it can't be said. The enrolment is then removed, not re-sealed.
   */
  recoveryKeys?: (space: string, keySeq: number) => Promise<Uint8Array | undefined>;
  randomBytes?: (length: number) => Uint8Array;
  /**
   * Called right before the install is sent, with the number of spaces it leaves to finish: what
   * must not be forgotten should the answer be lost. What it returns is called when the server
   * plainly refused the install.
   */
  sending?: (spaces: number) => () => void;
  /**
   * Called as soon as the server has the new keys, before they are made the account's here: the
   * page shows the new Recovery Kit from this, so that a failure after it does not lose the pieces.
   */
  onInstalled?: (installed: { kit: { kitId: string; pieces: string[] } | null; fingerprint: string }) => void;
  /**
   * The page's session, whose tokens the install ends: until the function `hold` returns is called,
   * a refused renewal does not end it; `keep` stores the new tokens for a reload of the tab
   * without using them, and `use` uses them from then on.
   */
  session?: ReturnType<typeof rotationSession>;
  /** Keeps each local value's copy under the new keys until the normal resealing is done. */
  journal?: Pick<typeof resealJournal, 'prepare' | 'forget'>;
  /**
   * Judges the served items as a sync would, before they are written again; left out, nothing is
   * compared.
   */
  checkItems?: (served: ItemDto[]) => Promise<ItemCheck>;
  /**
   * The vault's signed list as the install of `rewritten` leaves it (manifest/keeper.ts); null or
   * left out, the install carries none.
   */
  manifest?: (rewritten: ItemDto[]) => Promise<Uint8Array | null>;
  /**
   * Shows the new Recovery Kit and resolves once the person has typed a piece back; false stops the
   * rotation before anything is installed. The fresh proof the install needs is given with the
   * answer, so that the time spent saving the pieces is not taken from its short life. After a try
   * that changed nothing it is called again, with the same kit.
   */
  confirmKit?: (kit: InstallAsk & { kitId: string; pieces: string[] }) => Promise<InstallAnswer>;
  /**
   * The same step where there is no kit: asked right before the install when `askProof` says a proof
   * is needed, and after a try that changed nothing while the person still holds something made for
   * this replacement (a new sheet, a touched passkey, a proof).
   */
  confirmInstall?: (ask: InstallAsk & { proof: boolean }) => Promise<InstallAnswer>;
}

export interface RotationInput {
  email: string;
  password: string;
  /** The Secret Key as typed, where this browser holds none. */
  secretKey?: string;
  /** A new Secret Key to change to, whose emergency sheet the person has saved. */
  newSecretKey?: string;
  /** The items under an older key the person agreed to leave behind. */
  goOnWithout?: readonly string[];
  /** How many items with two versions the person agreed to drop the other version of. */
  dropConflicts?: number;
  /** The plan's `conflictsSeen` when the person agreed to that. */
  dropConflictsSeen?: string;
  /** The account has no second step: the password alone ends the spaces' part. */
  finishWithPassword?: boolean;
  /** The second step's fresh proof, where the caller already has it. */
  proof?: Proof;
  /** Somebody may have a copy of the old keys: the keys of the spaces this account runs go too. */
  mayBeCopied?: boolean;
  /** A second step is on: its proof is asked right before the install. */
  askProof?: boolean;
  /** Makes a new Recovery Kit; one the account has is replaced either way, or dropped without it. */
  makeKit: boolean;
  /**
   * The emergency contacts the person compared: grant id to the bundle (base64url) whose fingerprint
   * they compared. A box is sealed only to exactly that bundle, and only if the server still names it.
   */
  emergencyKeep?: Record<string, string>;
}

/** What a rotation leaves for the person: the new kit to save, and what it removed. */
export interface RotationResult {
  keyVersion: number;
  fingerprint: string;
  kit: { kitId: string; pieces: string[] } | null;
  /** The live items as they are now, re-encrypted: what the next signed manifest lists. */
  rewritten: ItemDto[];
  tokens: Rotated['tokens'];
  /** What was removed and is to be set up again; the passkeys can be added back from here. */
  removed: {
    passkeys: Array<{ id: string; credentialId: string }>;
    emergency: number;
    recovery: number;
  };
  /** Servers holding copies that haven't had the new keys yet: they still hold the old ones. */
  pendingReplicas: ReplicaDto[];
  /** What became of the shared spaces; null when there was nothing to move. */
  spaces: SpacesOutcome | null;
  /** The account's copy of the Secret Key was not the one this browser holds, which was used. */
  keyDiffers?: boolean;
}

/** A passkey that opens the vault, as the plan names it. */
export interface PlanPasskey {
  id: string;
  credentialId: string;
}

export interface PasskeyRewrapDeps {
  /** Asks the authenticator for its PRF output (`assertWithPasskeyAndPrf`). */
  assert: PasskeyAssert;
  /**
   * Shows the passkeys and resolves once the person is done: `touch` asks for one of them and makes
   * its copy. False stops the replacement before anything is installed.
   */
  confirm: (
    passkeys: PlanPasskey[],
    touch: (passkey: PlanPasskey) => Promise<void>,
    /** The account's copy of the Secret Key is not the one this browser holds, which is used. */
    keyDiffers: boolean,
  ) => Promise<boolean>;
}

type PasskeyAssert = (
  options: Record<string, unknown>,
) => Promise<{ credentialId: Uint8Array; prfOutput?: Uint8Array }>;

/**
 * The person touches `passkey`, and `wrap` makes its copy of a root key from the PRF output and the
 * Secret Key. Throws a `PasskeyError` when the authenticator gives no PRF output or is another
 * passkey.
 */
async function touchAndWrap<T>(
  deps: {
    assert: PasskeyAssert;
    crypto: Pick<PasswordKeyCrypto, 'secretKeyV2Import' | 'release'>;
    randomBytes?: ((length: number) => Uint8Array) | undefined;
  },
  passkey: PlanPasskey,
  secretKey: string,
  wrap: (prfOutput: Uint8Array, credentialId: Uint8Array, secretKey: Uint8Array) => Promise<T>,
): Promise<T> {
  const random = deps.randomBytes ?? ((n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)));
  const answer = await deps.assert({
    challenge: encodeB64(random(32)),
    allowCredentials: [{ type: 'public-key', id: passkey.credentialId }],
    userVerification: 'preferred',
    timeout: 60_000,
  });
  const asked = decodeB64(passkey.credentialId);
  const same = answer.credentialId.length === asked.length && answer.credentialId.every((byte, i) => byte === asked[i]);
  if (!answer.prfOutput || !same) throw new PasskeyError('unavailable');
  let handle: Uint8Array | undefined;
  try {
    if (!deps.crypto.secretKeyV2Import) throw new Error('the Secret Key crypto is unavailable');
    handle = await deps.crypto.secretKeyV2Import(secretKey);
    return await wrap(answer.prfOutput, answer.credentialId, handle);
  } finally {
    answer.prfOutput.fill(0);
    if (handle) await deps.crypto.release?.(handle).catch(() => undefined);
  }
}

/** Items per staging request, and the most encoded bytes one request carries (the body limit is 2 MiB). */
const BATCH_ITEMS = 200;
const BATCH_BYTES = 1_200_000;
/** Rounds of "stage what changed, install again" before giving up. */
const MAX_ROUNDS = 5;

type Resealed = Awaited<ReturnType<RotationDeps['crypto']['rotationResealItem']>>;

/** Every live item of the account's own vault, as the server serves it now. */
export async function liveItems(deps: Pick<RotationDeps, 'api' | 'userId'>): Promise<ItemDto[]> {
  const owner = `user:${deps.userId}`;
  const items = new Map<string, ItemDto>();
  let since: string | undefined;
  for (;;) {
    const result = await deps.api.sync(since, 500);
    if (result.notModified) break;
    for (const item of result.page.items) {
      if (item.owner !== owner) continue;
      if (item.deleted) items.delete(item.id);
      else items.set(item.id, item);
    }
    since = result.page.cursor;
    if (!result.page.more) break;
  }
  return [...items.values()];
}

/**
 * The items to write again. Throws `RotationItemsError` while one would be written again that
 * nothing vouches for, or would be lost with the old keys without the person knowing. An item said
 * to be under an older key that opens under the current one was relabelled. Only after
 * `rotationStart`.
 */
async function judgeItems(
  deps: RotationDeps,
  served: ItemDto[],
  keyVersion: number,
  goOnWithout: readonly string[],
): Promise<ItemDto[]> {
  let found = await deps.checkItems?.(served);
  if (found?.list && found.behind.length > 0) {
    // The list may name what was written after the items were read: read them again, and only
    // what is behind a second time is behind.
    const first = new Set(found.behind.map((item) => item.id));
    served = await liveItems(deps);
    const again = await deps.checkItems?.(served);
    found = again && { ...again, behind: again.behind.filter((item) => first.has(item.id)) };
  }
  const named = (id: string): NamedItem => ({ id, name: found?.name(id) ?? id });
  if (found && !found.list) throw new RotationItemsError('list', []);
  if (found && found.behind.length > 0) throw new RotationItemsError('behind', found.behind);
  /** Whether the served envelope opens under the current keys. */
  const opens = async (item: ItemDto) =>
    item.ciphertext !== undefined &&
    item.ciphertext !== null &&
    (await deps.crypto
      .rotationResealItem({
        id: item.id,
        owner: item.owner,
        kind: item.kind,
        revision: item.revision,
        keyVersion,
        ciphertext: decodeB64(item.ciphertext),
        itemKey: decodeB64(item.itemKey ?? ''),
      })
      .then(
        () => true,
        () => false,
      ));
  const relabelled: NamedItem[] = [];
  const older: NamedItem[] = [];
  for (const item of served) {
    if (item.keyVersion === keyVersion) continue;
    ((await opens(item)) ? relabelled : older).push(named(item.id));
  }
  if (relabelled.length > 0) throw new RotationItemsError('behind', relabelled);
  const troubled = new Set([...(found?.held ?? []), ...(found?.unreadable ?? [])]);
  const here: ItemDto[] = [];
  /** Sealed again from what this page holds: the served copy no longer opens. */
  const restored = new Set<string>();
  for (const item of served) {
    if (item.keyVersion !== keyVersion) continue;
    const json = troubled.has(item.id) ? found?.content?.(item.id, item.revision) : undefined;
    if (json === undefined || (await opens(item))) {
      here.push(item);
      continue;
    }
    const sealed = await deps.crypto.sealItem({
      id: item.id,
      owner: item.owner,
      kind: item.kind,
      revision: item.revision,
      json,
    });
    restored.add(item.id);
    here.push({ ...item, ciphertext: encodeB64(sealed.ciphertext), itemKey: encodeB64(sealed.itemKey) });
  }
  const ids = new Set(here.map((item) => item.id));
  for (const trouble of ['held', 'unreadable'] as const) {
    const stopping = (found?.[trouble] ?? []).filter((id) => ids.has(id) && !restored.has(id));
    if (stopping.length > 0) throw new RotationItemsError(trouble, stopping.map(named));
  }
  if (older.some((item) => !goOnWithout.includes(item.id))) throw new RotationItemsError('older', older);
  return here;
}

/** The Secret Key's copy under the new keys, base64url; undefined where it can't be made. */
async function sealedCopyOf(deps: RotationDeps, handle: Uint8Array): Promise<string | undefined> {
  if (!deps.crypto.rotationSecretKeyCopySeal || !(await serverTakes(deps.features, SECRET_KEY_FEATURE))) {
    return undefined;
  }
  return encodeB64(await deps.crypto.rotationSecretKeyCopySeal(handle));
}

/** The same from a key's text, for an account with no password. */
async function sealedCopyOfText(deps: RotationDeps, secretKey: string | undefined) {
  if (secretKey === undefined || !deps.crypto.secretKeyV2Import) return undefined;
  const handle = await deps.crypto.secretKeyV2Import(secretKey);
  try {
    return await sealedCopyOf(deps, handle);
  } finally {
    await deps.crypto.release?.(handle).catch(() => undefined);
  }
}

/** A new password record made with a new Secret Key, and the new root key's wrap under it. */
async function newCredential(
  deps: RotationDeps,
  password: string,
  secretKey: string,
  salt: Uint8Array,
  account: { record: RecordProtocol; email: string },
) {
  const { opaqueRegisterStart, opaqueRegisterFinish, rotationWrapPasswordV3, rotationSecretKeyCopySeal } =
    deps.crypto;
  const { credentialsStart } = deps.api;
  if (
    !opaqueRegisterStart ||
    !opaqueRegisterFinish ||
    !rotationWrapPasswordV3 ||
    !rotationSecretKeyCopySeal ||
    !credentialsStart
  ) {
    throw new Error('the Secret Key crypto is unavailable');
  }
  const { record } = account;
  assertCanRecord(record);
  const keys = await derivePasswordAuthKeys(deps.crypto, password, { ...NEW_ACCOUNT_KDF, salt }, secretKey);
  let exportKey: Uint8Array | undefined;
  let wrapped = false;
  try {
    if (!keys.secretKey) throw new Error('the Secret Key crypto is unavailable');
    const registered = await registerRecord(
      deps.crypto as RecordCrypto,
      record,
      account.email,
      keys.opaqueKey,
      (request) =>
        record.protocol === 2 ? credentialsStart(request, undefined, 2) : credentialsStart(request),
    );
    exportKey = registered.exportKey;
    const wrap = await rotationWrapPasswordV3(keys.passwordKey, keys.secretKey, exportKey);
    wrapped = true;
    return {
      ticket: registered.ticket,
      upload: registered.upload,
      kdf: { ...NEW_ACCOUNT_KDF, salt: encodeB64(salt) },
      secretKeyVersion: 2 as const,
      wrappedRootKey: encodeB64(wrap),
      sealedSecretKey: encodeB64(await rotationSecretKeyCopySeal(keys.secretKey)),
    };
  } finally {
    if (keys.opaqueKey !== keys.passwordKey) {
      await deps.crypto.release(keys.opaqueKey).catch(() => undefined);
    }
    if (keys.secretKey) await deps.crypto.release(keys.secretKey).catch(() => undefined);
    if (!wrapped) {
      await deps.crypto.release(keys.passwordKey).catch(() => undefined);
      await deps.crypto.release(exportKey).catch(() => undefined);
    }
  }
}

async function logIn(deps: RotationDeps, input: RotationInput) {
  try {
    // The password alone too, where an earlier try may have left a new key waiting that the server
    // never took: the account then still has none.
    return await passwordLogin(deps, input.email, input.password, input.secretKey, { withoutKey: 'also' });
  } catch (error) {
    if (error instanceof CredentialsError) throw new RotationPasswordError(error.tried);
    throw error;
  }
}

/**
 * The password, and the Secret Key beside it, are tried once before anything is made or asked of
 * the person, so that a mistyped one costs nothing. The key that did is kept in this browser.
 */
async function checkPassword(deps: RotationDeps, input: RotationInput): Promise<void> {
  const { keys, exportKey, record } = await logIn(deps, input);
  if (keys.opaqueKey !== keys.passwordKey) await deps.crypto.release(keys.opaqueKey).catch(() => undefined);
  if (keys.secretKey) await deps.crypto.release(keys.secretKey).catch(() => undefined);
  await deps.crypto.release(keys.passwordKey).catch(() => undefined);
  await deps.crypto.release(exportKey).catch(() => undefined);
  // Said now rather than once everything is staged: a new Secret Key needs a new record.
  if (input.newSecretKey !== undefined) assertCanRecord(record);
}

/**
 * The proof of the password and the new root key's wrap under it, from one fresh login. With it,
 * `passwordOnly`: the password alone answered that login, so the account has no Secret Key.
 */
async function proveAndWrap(deps: RotationDeps, input: RotationInput, random: (n: number) => Uint8Array) {
  const login = await logIn(deps, input);
  const passwordOnly = login.secretKey === undefined;
  const { keys, exportKey } = login;
  const proof = { loginState: login.loginState, finalization: encodeB64(login.finalization) };
  let wrapped = false;
  try {
    if (input.newSecretKey !== undefined) {
      const made = await newCredential(deps, input.password, input.newSecretKey, random(16), {
        record: login.record,
        email: input.email,
      });
      return { passwordOnly, fields: { ...proof, ...made } };
    }
    if (keys.secretKey) {
      if (!deps.crypto.rotationWrapPasswordV3) throw new Error('the Secret Key crypto is unavailable');
      const wrap = await deps.crypto.rotationWrapPasswordV3(keys.passwordKey, keys.secretKey, exportKey);
      wrapped = true;
      const sealedSecretKey = await sealedCopyOf(deps, keys.secretKey);
      const fields = { ...proof, wrappedRootKey: encodeB64(wrap), ...(sealedSecretKey ? { sealedSecretKey } : {}) };
      return { passwordOnly, fields };
    }
    const wrap = await deps.crypto.rotationWrapPassword(keys.passwordKey, exportKey);
    wrapped = true;
    return { passwordOnly, fields: { ...proof, wrappedRootKey: encodeB64(wrap) } };
  } finally {
    if (keys.opaqueKey !== keys.passwordKey) {
      await deps.crypto.release(keys.opaqueKey).catch(() => undefined);
    }
    if (keys.secretKey) await deps.crypto.release(keys.secretKey).catch(() => undefined);
    if (!wrapped) {
      await deps.crypto.release(keys.passwordKey).catch(() => undefined);
      await deps.crypto.release(exportKey).catch(() => undefined);
    }
  }
}

/** Moves `items` to the new keys and stages them in batches. Returns the revision of each staged. */
async function stageItems(
  deps: RotationDeps,
  rotationId: string,
  toVersion: number,
  items: ItemDto[],
  staged: Map<string, number>,
  rewritten: Map<string, ItemDto>,
  report: (done: number, total: number) => void,
): Promise<void> {
  let batch: StagedItemDto[] = [];
  let bytes = 0;
  let done = 0;
  const flush = async () => {
    if (batch.length === 0) return;
    await deps.api.stage({ rotationId, toVersion, items: batch });
    for (const item of batch) staged.set(item.id, item.baseRevision);
    batch = [];
    bytes = 0;
  };
  for (const item of items) {
    if (!item.ciphertext || !item.itemKey) continue;
    const moved: Resealed = await deps.crypto.rotationResealItem({
      id: item.id,
      owner: item.owner,
      kind: item.kind,
      revision: item.revision,
      keyVersion: item.keyVersion,
      ciphertext: decodeB64(item.ciphertext),
      itemKey: decodeB64(item.itemKey),
    });
    // The re-encrypted item is a write of the account, signed by the new keys: a vault that takes
    // signed writes only is installed with every item signed, and the signature is kept with it.
    const entry: StagedItemDto = {
      id: item.id,
      baseRevision: item.revision,
      ciphertext: encodeB64(moved.ciphertext),
      itemKey: encodeB64(moved.itemKey),
      writer: moved.writer,
      writerKeyVersion: moved.writerKeyVersion,
      writeSignature: moved.writeSignature,
    };
    rewritten.set(item.id, {
      id: item.id,
      owner: item.owner,
      kind: item.kind,
      format: 'kem1',
      revision: moved.revision,
      keyVersion: moved.keyVersion,
      ciphertext: entry.ciphertext,
      itemKey: entry.itemKey,
      writer: moved.writer,
      writerKeyVersion: moved.writerKeyVersion,
      writeSignature: moved.writeSignature,
    });
    // Keep the request under the body limit: send what is held before this item would pass it.
    const size = entry.ciphertext.length + entry.itemKey.length + 120;
    if (batch.length > 0 && bytes + size > BATCH_BYTES) await flush();
    batch.push(entry);
    bytes += size;
    done += 1;
    if (batch.length >= BATCH_ITEMS) await flush();
    report(done, items.length);
  }
  await flush();
}

/** The 8 bytes of a number, big endian: a `keySeq` in the recovery box's aad. */
function u64be(value: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value));
  return out;
}

/**
 * The new root key sealed to what the person verified: each emergency contact whose bundle they
 * compared (and the server still serves unchanged), each recovery enrolment whose key a verified
 * chain gives. What can't be sealed is named as dropped, for the server to remove.
 */
async function sealBoxes(deps: RotationDeps, input: RotationInput, plan: RotationPlanDto) {
  const emergency: NonNullable<InstallRequest['emergency']> = [];
  const dropEmergency: string[] = [];
  for (const grant of plan.emergency) {
    const verified = input.emergencyKeep?.[grant.id];
    const parsed =
      verified !== undefined &&
      verified === grant.granteeBundle &&
      grant.granteeId &&
      grant.granteeBundleSignature
        ? parseBundle(decodeB64(verified))
        : null;
    const grantee = grant.granteeId ? uuidBytes(grant.granteeId) : null;
    const same =
      parsed &&
      grantee &&
      grant.granteeId !== deps.userId &&
      parsed.accountId.every((byte, i) => byte === grantee[i]);
    if (!parsed || !grantee || !same || !grant.granteeId || !grant.granteeBundleSignature) {
      dropEmergency.push(grant.id);
      continue;
    }
    const box = await deps.crypto.rotationSealEmergencyKey(
      decodeB64(verified as string),
      decodeB64(grant.granteeBundleSignature),
      grant.granteeId,
    );
    emergency.push({ id: grant.id, sealedKey: encodeB64(box) });
  }
  const recovery: NonNullable<InstallRequest['recovery']> = [];
  const dropRecovery: string[] = [];
  for (const enrolment of plan.recovery) {
    const key = await deps.recoveryKeys?.(enrolment.space, enrolment.keySeq);
    if (!key) {
      dropRecovery.push(enrolment.space);
      continue;
    }
    const aad = new Uint8Array(40);
    aad.set(uuidBytes(enrolment.space), 0);
    aad.set(uuidBytes(deps.userId), 16);
    aad.set(u64be(enrolment.keySeq), 32);
    const box = await deps.crypto.rotationSealRootKey(key, 'account-recovery', aad);
    recovery.push({ space: enrolment.space, keySeq: enrolment.keySeq, box: encodeB64(box) });
  }
  return { emergency, dropEmergency, recovery, dropRecovery };
}

/**
 * The recovery key a space's verified chain records, when the record that set it is the one the
 * enrolment was made for (`recoveryKeys`).
 */
export function recoveryKeyIn(
  view: Pick<ChainView, 'recoveryKey' | 'recoveryKeySeq'>,
  keySeq: number,
): Uint8Array | undefined {
  return view.recoveryKey && view.recoveryKeySeq === keySeq ? decodeB64(view.recoveryKey) : undefined;
}

/** Whether the server said what changed since the plan was read. */
/**
 * Whether `seen`, a plan's `conflictsSeen`, names no version that `agreed` lacks. Each version is 8
 * bytes of the decoded value; a value not made of those is compared whole.
 */
export function namesNothingNew(seen: string | undefined, agreed: string | undefined): boolean {
  if (seen === agreed) return true;
  if (seen === undefined || agreed === undefined) return false;
  const now = versionsNamed(seen);
  const before = versionsNamed(agreed);
  return now !== null && before !== null && now.every((version) => before.includes(version));
}

function versionsNamed(value: string): string[] | null {
  try {
    const bytes = decodeB64(value);
    if (bytes.length === 0 || bytes.length % 8 !== 0) return null;
    return Array.from({ length: bytes.length / 8 }, (_, at) => encodeB64(bytes.subarray(at * 8, at * 8 + 8)));
  } catch {
    return null;
  }
}

/**
 * Whether a refusal of an install that was sent leaves the old keys standing. It can also answer a
 * second copy of the request that lost to the first, so the keys are read before anything of the
 * new ones is given up. `ours` is the bundle that was sent.
 */
async function oldKeysStand(
  api: Pick<RotationApi, 'plan'>,
  refusal: unknown,
  fromVersion: number,
  ours: string,
): Promise<boolean> {
  const now = await api.plan().catch(() => undefined);
  if (!now) return false;
  // Another replacement's keys: ours were never the account's.
  const anothers = now.keyVersion !== fromVersion && now.publicBundle !== ours;
  // The version moved while the request was on its way: only another bundle shows it was not ours.
  if (isApiError(refusal, 'rotation-stale-version')) return anothers;
  return now.keyVersion === fromVersion || anothers;
}

function isIncomplete(error: unknown): boolean {
  return error instanceof ApiError && error.status === 409 && error.slug === 'rotation-incomplete';
}

/** Another device stored a list while the items moved: build the next one above it. */
function isStaleManifest(error: unknown): boolean {
  return error instanceof ApiError && error.status === 409 && error.slug === 'stale-manifest';
}

/** The person did not save the new Recovery Kit: nothing was installed. */
export class RotationCancelled extends Error {
  constructor() {
    super('the rotation was cancelled');
    this.name = 'RotationCancelled';
  }
}

/**
 * Rotates the account's root key. Throws {@link RotationBlockedError} for an account this page or
 * server can't rotate, `SpaceNotReadyError` for one in a space that has to be checked first,
 * {@link RotationPasswordError} for a wrong password, and the server's error otherwise; on any
 * failure before the install the worker forgets the new keys and the staged items are dropped, so
 * the account is as it was. After the install nothing of the spaces' part is thrown: the result says
 * what is left of it.
 */
export async function rotateKeys(
  deps: RotationDeps,
  input: RotationInput,
  onProgress: (progress: RotationProgress) => void = () => undefined,
): Promise<RotationResult> {
  const random = deps.randomBytes ?? ((n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)));
  onProgress({ phase: 'plan', done: 0, total: 1 });
  let plan: RotationPlanDto = await deps.api.plan().catch((error: unknown) => {
    if (error instanceof ApiError && error.slug === 'rotation-federated') {
      throw new RotationBlockedError('federated');
    }
    throw error;
  });
  const rotation2 = await serverTakes(deps.features, ROTATION_FEATURE);
  const mover = rotation2 ? deps.spaces : undefined;
  if (plan.previousKeys) throw new RotationPendingError();
  if (plan.spaces > 0 && !mover) throw new RotationBlockedError('spaces');
  // What the person agreed to drop, which another device can add to while this runs.
  let accepted = input.dropConflicts ?? 0;
  let acceptedSeen = input.dropConflictsSeen;
  /** Whether the plan holds versions the person has not agreed to drop: more of them, or new ones. */
  const unsettled = (at: RotationPlanDto): boolean => {
    const count = at.conflicts ?? 0;
    return count > accepted || (count > 0 && at.conflictsSeen !== undefined && !namesNothingNew(at.conflictsSeen, acceptedSeen));
  };
  if (unsettled(plan)) throw new RotationConflictsError(plan.conflicts ?? 0);
  if (input.newSecretKey !== undefined && !(await serverTakes(deps.features, SECRET_KEY_FEATURE))) {
    throw new Error('the server does not take a new Secret Key');
  }
  const store = deps.secretKeys ?? browserSecretKeys;
  // Where somebody may have a copy, the Secret Key goes too. Judged by what this browser holds, not
  // by the version the server names.
  if (input.mayBeCopied && input.newSecretKey === undefined) {
    const here = await store.find(input.email);
    const holds = here.used || here.current !== undefined || here.pending !== undefined || input.secretKey !== undefined;
    if (holds || (await serverTakes(deps.features, SECRET_KEY_FEATURE)) || (await deps.keptKey?.()) !== undefined) {
      throw new RotationBlockedError('newKey');
    }
  }
  if (plan.hasPassword) await checkPassword(deps, input);
  // The spaces' keys open while the old keys are still the account's; a space that can't be moved
  // stops it all here, before anything is changed.
  let previous: PreviousBundle | undefined =
    mover && plan.spaces > 0 ? await prepareSpaces(mover, plan.keyVersion) : undefined;
  // The key this browser holds is the account's: with a password it has just opened it. The copy
  // the server keeps may be an older one, and never takes its place.
  const held = (await store.find(input.email)).current;
  const kept = input.newSecretKey === undefined ? await deps.keptKey?.() : undefined;
  const keyDiffers = held !== undefined && kept !== undefined && held !== kept;
  const accountKey = held ?? kept;
  // With no password there is no record to make: the Secret Key's copy goes by itself.
  const heldKey = input.newSecretKey ?? (plan.hasPassword ? undefined : accountKey);
  // What is written again is what a sync would take, and nothing is left behind unsaid.
  const current = async () => judgeItems(deps, await liveItems(deps), plan.keyVersion, input.goOnWithout ?? []);

  const rotationId = encodeB64(random(16));
  const started = await deps.crypto.rotationStart();
  const toVersion = started.keyVersion;
  const fromVersion = plan.keyVersion;
  // Read before the install: nothing is asked of the worker for it afterwards.
  const fingerprint = await deps.crypto.fingerprint(started.publicBundle).catch(() => '');
  const staged = new Map<string, number>();
  const rewritten = new Map<string, ItemDto>();
  let installed = false;
  const reseal = (label: string, sealed: string) => deps.crypto.rotationResealLocal(label, sealed);
  const journal = deps.journal ?? resealJournal;
  // From the install on, this session's tokens are dead and the new ones not yet in use.
  let release: (() => void) | undefined;
  try {
    // The items.
    let items = await current();
    onProgress({ phase: 'items', done: 0, total: items.length });
    await stageItems(deps, rotationId, toVersion, items, staged, rewritten, (done, total) =>
      onProgress({ phase: 'items', done, total }),
    );

    // The Sends are read and moved each round: one made or edited while the items were moved is
    // one the server holds now, and the install must name every one it holds.
    const moveSends = async (report: (done: number, total: number) => void) => {
      const sends = await deps.sends.list();
      if (sends.length > 0) report(0, sends.length);
      const moved: NonNullable<InstallRequest['sends']> = [];
      for (const send of sends) {
        const again = await deps.crypto.rotationResealSend({
          id: send.id,
          kind: send.kind === 'file' ? 'file' : 'text',
          sealedKey: decodeB64(send.sealedKey),
          meta: decodeB64(send.meta),
        });
        moved.push({ id: send.id, sealedKey: encodeB64(again.sealedKey), meta: encodeB64(again.meta) });
        report(moved.length, sends.length);
      }
      return moved;
    };
    let sendsNow = await moveSends((done, total) => onProgress({ phase: 'sends', done, total }));
    // The kit and this browser's copy do not change between rounds.
    // An account with no password has the kit and its devices as its ways back in: it always gets
    // a new kit, since the old one's pieces open nothing after the rotation.
    const kit = input.makeKit || !plan.hasPassword ? await deps.crypto.rotationKitMake() : null;
    let stepProof = input.proof;
    // A passkey's copy of the new key needs the person, and the Secret Key beside it. Asked before
    // the kit and its proof, which are short lived.
    const wraps = new Map<string, string>();
    const typed = input.secretKey?.trim() ? readSecretKeyInput(input.secretKey).key : undefined;
    let wrapKey: string | undefined;
    const asked = deps.passkeys;
    const { rotationPrfWrapV2 } = deps.crypto;
    if (asked && rotationPrfWrapV2 && plan.passkeys.length > 0 && (await serverTakes(deps.features, PRF_WRAP_FEATURE))) {
      wrapKey = input.newSecretKey ?? typed ?? accountKey;
    }
    if (asked && rotationPrfWrapV2 && wrapKey !== undefined) {
      const key = wrapKey;
      const touch = async (passkey: PlanPasskey) => {
        const made = await touchAndWrap(
          { assert: asked.assert, crypto: deps.crypto, randomBytes: deps.randomBytes },
          passkey,
          key,
          (prfOutput, credentialId, secretKey) => rotationPrfWrapV2(prfOutput, credentialId, secretKey),
        );
        wraps.set(passkey.id, encodeB64(made.wrappedKey));
      };
      const offered = plan.passkeys.map(({ id, credentialId }) => ({ id, credentialId }));
      if (!(await asked.confirm(offered, touch, keyDiffers))) throw new RotationCancelled();
    }
    let removedPasskeys: PlanPasskey[] = [];
    // Before the server has it: after the install an answer that is lost, a lock or a reload would
    // take the only copy of the pieces, and for an account with no password the vault with them.
    const kitScreen = kit && deps.confirmKit ? deps.confirmKit : undefined;
    const canAsk = kitScreen !== undefined || deps.confirmInstall !== undefined;
    const ask = async (refused?: unknown) => {
      const request: InstallAsk = {
        ...(refused !== undefined ? { refused } : {}),
        ...(unsettled(plan) ? { conflicts: plan.conflicts ?? 0 } : {}),
      };
      const shown = plan.conflictsSeen;
      const answer =
        kit && kitScreen
          ? await kitScreen({ kitId: kit.kitId, pieces: kit.pieces, ...request })
          : await deps.confirmInstall?.({ proof: input.askProof === true, ...request });
      if (answer === undefined) return;
      if (!answer) throw new RotationCancelled();
      if (answer.proof !== undefined) stepProof = answer.proof;
      if (answer.dropConflicts !== undefined) {
        accepted = answer.dropConflicts;
        acceptedSeen = shown;
      }
    };
    // Read while the person is at the next screen: the read before the install then has less to do.
    if (mover && plan.spaces > 0) void keepSpaceLists(mover);
    if (kitScreen || input.askProof) await ask();
    let deviceCopy: InstallRequest['deviceCopy'];
    if (plan.deviceCopies.some((copy) => copy.deviceId === deps.deviceId)) {
      const copy = await deps.crypto.rotationDeviceCopySeal(deps.userId, deps.deviceId, toVersion);
      deviceCopy = { wrappedKey: encodeB64(copy), protection: 'web-crypto' };
    }

    // The install, again as often as another device's write makes it incomplete. A try that changed
    // nothing drops nothing the person has saved, touched or proven: they are asked to try again.
    onProgress({ phase: 'install', done: 0, total: 1 });
    let rotated: Rotated | undefined;
    let dropped = { emergency: 0, recovery: 0 };
    let automatic = 0;
    for (let attempt = 0; !rotated; attempt++) {
      // Whether this try got as far as the install, and so could have changed something.
      let sent = false;
      let refusedAfterAll: (() => void) | undefined;
      let putNoteBack: (() => void) | undefined;
      try {
        if (attempt > 0) {
          plan = await deps.api.plan();
          if (plan.previousKeys || plan.keyVersion !== fromVersion) throw new RotationSupersededError();
          if (plan.spaces > 0 && !mover) throw new RotationBlockedError('spaces');
          items = await current();
          const changed = items.filter((item) => staged.get(item.id) !== item.revision);
          await stageItems(deps, rotationId, toVersion, changed, staged, rewritten, () => undefined);
          sendsNow = await moveSends(() => undefined);
        }
        if (unsettled(plan)) throw new RotationConflictsError(plan.conflicts ?? 0);
        // What the person was shown above may have taken a while: the spaces' lists are read again,
        // before anything is proven.
        if (mover && plan.spaces > 0) await keepSpaceLists(mover);
        const proof = plan.hasPassword ? await proveAndWrap(deps, input, random) : undefined;
        const sealedSecretKey = plan.hasPassword ? undefined : await sealedCopyOfText(deps, heldKey);
        const boxes = await sealBoxes(deps, input, plan);
        // A copy made with another Secret Key than the account's would never open: the one the
        // password just proved is the account's.
        const fits =
          !plan.hasPassword ||
          input.newSecretKey !== undefined ||
          (wraps.size > 0 && (await store.find(input.email)).current === wrapKey);
        const rewrapped = plan.passkeys.flatMap((passkey) => {
          const wrappedKey = fits ? wraps.get(passkey.id) : undefined;
          return wrappedKey === undefined ? [] : [{ id: passkey.id, wrappedKey, wrapVersion: 2 }];
        });
        removedPasskeys = plan.passkeys.filter((passkey) => !rewrapped.some((kept) => kept.id === passkey.id));
        // Signed now and stored with the items: a list the old key signed would stop every app.
        const list = await deps.manifest?.(items.flatMap((item) => rewritten.get(item.id) ?? []));
        const manifest = list
          ? {
              manifest: encodeB64(list),
              signature: encodeB64(await deps.crypto.rotationSignManifest(list)),
            }
          : undefined;
        const request: InstallRequest = {
          rotationId,
          fromVersion: plan.keyVersion,
          toVersion,
          publicBundle: encodeB64(started.publicBundle),
          bundleSignature: encodeB64(started.bundleSignature),
          sealedPrivateKeys: encodeB64(started.sealedPrivateKeys),
          sealedPreviousPrivateKeys: encodeB64(started.sealedPreviousPrivateKeys),
          ...(proof ? proof.fields : {}),
          ...(sealedSecretKey ? { sealedSecretKey } : {}),
          // Not said where the server counts none: there is nothing to drop. One that doesn't count
          // them still gets the agreement.
          ...(rotation2 && accepted > 0 && plan.conflicts !== 0
            ? { dropConflicts: true, ...(acceptedSeen !== undefined ? { dropConflictsSeen: acceptedSeen } : {}) }
            : {}),
          ...(stepProof !== undefined ? { proof: stepProof } : {}),
          ...(kit ? { kit: { kitId: kit.kitId, wrappedKey: encodeB64(kit.wrappedKey) } } : {}),
          dropKit: !kit && plan.kit !== null,
          ...(deviceCopy ? { deviceCopy } : {}),
          // A passkey that was not used loses its copy; it can be added back after the install.
          ...(rewrapped.length > 0 ? { passkeys: rewrapped } : {}),
          dropPasskeys: removedPasskeys.map((passkey) => passkey.id),
          emergency: boxes.emergency,
          dropEmergency: boxes.dropEmergency,
          recovery: boxes.recovery,
          dropRecovery: boxes.dropRecovery,
          sends: sendsNow,
          spacesHandled: mover !== undefined,
          ...(manifest ? { manifest } : {}),
        };
        dropped = { emergency: boxes.dropEmergency.length, recovery: boxes.dropRecovery.length };
        // Once the server has the keys, a reload, a lock or a crash takes the old ones with it.
        // One cut short before is finished first: this journal takes its place.
        await localReady(deps.userId);
        await journal.prepare(deps.userId, reseal).catch(() => undefined);
        // A space joined meanwhile is moved too, and needs the old bundle's fingerprint.
        if (mover && plan.spaces > 0 && !previous) {
          previous = { keyVersion: plan.keyVersion, fingerprint: await mover.spaces.crypto.ownFingerprint() };
        }
        // Kept before it is sent: a lost answer must not lose the key the account may now need.
        if (input.newSecretKey !== undefined) {
          await store.pend(input.email, input.newSecretKey, { passwordOnly: proof?.passwordOnly === true });
        }
        release = deps.session?.hold();
        refusedAfterAll = deps.sending?.(plan.spaces);
        // With no new kit or Secret Key there is nothing the person has to keep.
        const toKeep = kit !== null || input.newSecretKey !== undefined;
        putNoteBack = (deps.unsure ?? unsureNotes).raise(input.email, toKeep ? 'vaultKey' : 'vaultKeyPlain');
        sent = true;
        rotated = await deps.api.install(request);
      } catch (error) {
        release?.();
        release = undefined;
        if (sent) {
          // Anything but a refusal of the request leaves it open whether the server did it: the
          // journal, the new Secret Key and the note for the sign-in stay.
          if (keysMayHaveChanged(error) || !(await oldKeysStand(deps.api, error, fromVersion, encodeB64(started.publicBundle)))) {
            throw new RotationUnknownError(error);
          }
          // Refused, so the old keys stand and there is nothing to carry over.
          refusedAfterAll?.();
          putNoteBack?.();
          await journal.forget(deps.userId).catch(() => undefined);
          if (input.newSecretKey !== undefined) {
            await store.dropPending(input.email, input.newSecretKey).catch(() => undefined);
          }
        }
        if (error instanceof ApiError && error.slug === 'rotation-stale-version') throw new RotationSupersededError();
        if (error instanceof RotationSupersededError || error instanceof RotationBlockedError) throw error;
        // Asking again changes nothing of them: the person settles them in the vault first.
        if (error instanceof RotationItemsError) throw error;
        // Versions to choose between came or went since the plan: it is read again, and the person
        // is asked only about ones they have not agreed to.
        const moved = error instanceof ApiError && error.status === 409 && error.slug === 'rotation-conflicts';
        if (moved) plan = await deps.api.plan().catch(() => plan);
        const changedMeanwhile = isIncomplete(error) || isStaleManifest(error) || (moved && !unsettled(plan));
        const anotherRound = changedMeanwhile && automatic < MAX_ROUNDS - 1;
        // No one-time proof was used up: once more, without asking anything.
        if (anotherRound && stepProof === undefined) {
          automatic += 1;
          continue;
        }
        const holds =
          kitScreen !== undefined || input.newSecretKey !== undefined || wraps.size > 0 || stepProof !== undefined;
        if (canAsk && holds) {
          await ask(error);
          continue;
        }
        // A one-time proof may be spent: a new one is needed, it is not sent again.
        if (isIncomplete(error) && stepProof !== undefined) throw new RotationProofSpentError();
        if (!anotherRound) throw error;
        automatic += 1;
      }
    }
    if (!rotated) throw new Error('the rotation was not installed');
    installed = true;
    (deps.unsure ?? unsureNotes).clear(input.email);
    // The server has the new keys. The kit's pieces exist only here: hand them over before anything
    // that could fail.
    deps.onInstalled?.({ kit: kit ? { kitId: kit.kitId, pieces: kit.pieces } : null, fingerprint });
    if (input.newSecretKey !== undefined) {
      await store.confirm(input.email, input.newSecretKey, toVersion).catch(() => undefined);
    }
    // From now on an older copy of a passkey that has a new one is refused here.
    for (const passkey of plan.passkeys) {
      if (removedPasskeys.every((gone) => gone.id !== passkey.id)) {
        (deps.marks ?? wrapMarks).note(decodeB64(passkey.credentialId));
      }
    }
    // A reload from here on signs in with these.
    if (rotated.tokens) deps.session?.keep(rotated.tokens);

    // What this browser keeps sealed under the old keys (space anchors and pins, and whatever else
    // registers in `local/`) moves to the new ones now, while the worker holds both. A store that
    // fails keeps values the old keys sealed, which it reads as "ask again".
    // No other tab is at the stores meanwhile, and one with the old keys locks at its next look.
    const committed = await replacingKeys(deps.userId, toVersion, async () => {
      await resealLocalStores(deps.userId, reseal);
      // The server has the new keys: make them the account's here.
      return deps.crypto.rotationCommit();
    });
    await journal.forget(deps.userId).catch(() => undefined);
    // Only now: a sync with the new tokens before this would read items the old keys can't open.
    if (rotated.tokens) deps.session?.use(rotated.tokens);
    release?.();
    release = undefined;
    let spaces: SpacesOutcome | null = null;
    if (mover && previous && plan.spaces > 0) {
      onProgress({ phase: 'spaces', done: 0, total: plan.spaces });
      spaces = await finishRotatedSpaces(deps, input, mover, previous, plan);
    } else {
      // Nothing was sealed to the previous keys: the worker has no further use for them.
      await deps.crypto.previousKeysForget().catch(() => undefined);
    }
    onProgress({ phase: 'done', done: 1, total: 1 });
    return {
      keyVersion: committed.keyVersion,
      fingerprint: committed.fingerprint,
      kit: kit ? { kitId: kit.kitId, pieces: kit.pieces } : null,
      rewritten: items.flatMap((item) => rewritten.get(item.id) ?? []),
      tokens: rotated.tokens,
      removed: {
        passkeys: removedPasskeys.map(({ id, credentialId }) => ({ id, credentialId })),
        emergency: dropped.emergency,
        recovery: dropped.recovery,
      },
      pendingReplicas: rotated.pendingReplicas ?? [],
      spaces,
      ...(keyDiffers ? { keyDiffers } : {}),
    };
  } finally {
    release?.();
    if (!installed) {
      await deps.crypto.rotationAbort().catch(() => undefined);
      await deps.api.abandon().catch(() => undefined);
    }
  }
}

/**
 * The spaces' part, after the install: moves them and, where the password is proof enough and no
 * space may still need them, deletes the previous keys. Never throws; what is left is finished from
 * the previous keys the server keeps.
 */
async function finishRotatedSpaces(
  deps: RotationDeps,
  input: RotationInput,
  mover: SpaceMoverDeps,
  previous: PreviousBundle,
  plan: Pick<RotationPlanDto, 'hasPassword' | 'spaces'>,
): Promise<SpacesOutcome> {
  const { hasPassword } = plan;
  const moved = await moveSpaces(mover, previous, plan.spaces, input.mayBeCopied).catch(() => null);
  if (!moved) return { moves: [], finished: false };
  const { moves, unlisted } = moved;
  if (!deletable(moves, unlisted) || !hasPassword || !input.finishWithPassword) {
    return { moves, finished: false, ...(unlisted ? { unlisted } : {}) };
  }
  const secretKey = input.newSecretKey ?? input.secretKey;
  const finished = await finishSpaces(deps, {
    email: input.email,
    hasPassword,
    password: input.password,
    ...(secretKey !== undefined ? { secretKey } : {}),
  }).then(
    () => true,
    () => false,
  );
  return { moves, finished };
}

export interface PasskeyUnlockDeps {
  api: Pick<PasskeysApi, 'putPrf'>;
  crypto: Pick<CryptoPort, 'prfWrapRootV2' | 'secretKeyV2Import' | 'release'>;
  /** The account's Secret Key: the wrap needs it beside the passkey. */
  secretKey: string;
  /** Asks the authenticator for its PRF output (`assertWithPasskeyAndPrf`). */
  assert: PasskeyAssert;
  randomBytes?: (length: number) => Uint8Array;
  marks?: WrapMarks;
}

/**
 * Adds a passkey's unlock back after a rotation removed it: the person touches that passkey, it
 * answers with its PRF output, the worker wraps the new root key under it and the Secret Key, and
 * the server keeps the wrap. Throws a `PasskeyError` when the authenticator gives no PRF output or
 * is another passkey.
 */
export async function readdPasskeyUnlock(
  deps: PasskeyUnlockDeps,
  passkey: PlanPasskey,
  proof?: Proof | (() => Promise<Proof | undefined>),
): Promise<void> {
  const wrap = await touchAndWrap(deps, passkey, deps.secretKey, (prfOutput, credentialId, secretKey) =>
    deps.crypto.prfWrapRootV2(prfOutput, credentialId, secretKey),
  );
  const resolvedProof = typeof proof === 'function' ? await proof() : proof;
  await deps.api.putPrf(
    passkey.id,
    { wrappedKey: encodeB64(wrap.wrappedKey), keyVersion: wrap.keyVersion, wrapVersion: 2 },
    resolvedProof,
  );
  (deps.marks ?? wrapMarks).note(decodeB64(passkey.credentialId));
}
