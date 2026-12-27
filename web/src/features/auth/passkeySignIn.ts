// Signing in with a passkey (docs/crypto.md, "The passkey PRF wrap of the root key"). No React in
// here, so it is tested with fakes.
//
//   1. the server's options (a discoverable credential, so no account is named) go to the
//      authenticator with the PRF extension asked for;
//   2. its answer, bound to this browser's DPoP key by the challenge, is traded for tokens;
//   3. with a PRF output, the passkey's copy of the root key and the Secret Key, the worker opens the
//      root key and the vault opens, with no master password;
//   4. without them (a passkey made with no PRF, an authenticator that gave none, or a browser that
//      is not given the Secret Key) the person is signed in with the vault shut, and the master
//      password opens it.
//
// An older copy takes the PRF output alone, which others may have seen. It opens the vault only if
// the account's keys are the ones this browser already knows, or the person compares their
// fingerprint, or says there is nothing to compare it with; it is then replaced by a new copy at
// once. A passkey seen once with a new copy is opened with an old one again only where the person
// says so, after the same comparison.
import type { Api } from '@/api/client';
import { tokensFromResponse } from '@/api/client';
import type { PasskeySignInApi, PasskeySignInResponse, PrfWrapDto } from '@/api/passkeys';
import type { DeviceDto } from '@/api/types';
import type { Session } from '@/app/session';
import type { CryptoPort } from '@/crypto-port';
import { type ServerFeatures, passkeyWrapKey } from '@/features/secretKey/account';
import { type SecretKeyStore, secretKeys } from '@/features/secretKey/store';
import { readSecretKeyInput } from '@/features/secretKey/text';
import { type KeyMark, withKeys } from '@/local/gate';
import { resealJournal } from '@/local/resealJournal';
import { decodeB64, encodeB64, wipe } from '@/lib/b64url';
import { type DeviceAccount, rememberAddress, rememberDeviceId } from '@/lib/device';
import { KeysMismatchError } from '@/lib/errors';
import type { PasskeyAnswer } from '@/lib/passkey';
import { type WrapMarks, wrapMarks, type CopyNotes, oldCopyNotes } from '@/lib/wrapMarks';
import { openWithRoot } from './openWithRoot';
import type { PasskeyNotOpened } from './passkeyNotes';
import { unsureNotes } from '@/lib/unsureNotes';

/** What the sign-in may have to ask the person. */
export interface PasskeyPrompts {
  /**
   * This browser has no Secret Key that opens the passkey's copy: the person types or scans one.
   * `wrong` says the last one did not open it. Undefined goes on with the vault shut.
   */
  secretKey: (wrong: boolean) => Promise<{ text: string; shared: boolean } | undefined>;
  /**
   * An older copy: the person compares the account's fingerprint; true when it is the same, and
   * `uncompared` where they have nothing to compare it with and go on all the same.
   */
  compare: (fingerprint: string) => Promise<boolean | 'uncompared'>;
  /** The server gave an older copy than this passkey had here: whether to look at it at all. */
  useOlder?: () => Promise<boolean>;
}

export interface PasskeySignInDeps {
  passkeys: PasskeySignInApi;
  api: Pick<Api, 'accountKeys'>;
  crypto: Pick<
    CryptoPort,
    | 'prfOpenRoot'
    | 'prfOpenRootV2'
    | 'prfWrapRootV2'
    | 'secretKeyV2Import'
    | 'openSecretKey'
    | 'ownKeyVersion'
    | 'ownFingerprint'
    | 'unlockWithRoot'
    | 'release'
    | 'lock'
  >;
  session: Session;
  device: (account?: DeviceAccount) => DeviceDto;
  /** Asks the authenticator, with the PRF extension. */
  assert: (options: Record<string, unknown>) => Promise<PasskeyAnswer>;
  now?: () => number;
  prompts?: PasskeyPrompts;
  /** The account's address as the server holds it: the Secret Key kept here goes by it. */
  address?: () => Promise<string>;
  /** Stores the new copy that replaces an old one. */
  replace?: (passkeyId: string, wrap: PrfWrapDto) => Promise<unknown>;
  features?: ServerFeatures;
  secretKeys?: SecretKeyStore;
  marks?: WrapMarks;
  /** Where it stays written down that an old copy opened the vault. */
  copyNotes?: CopyNotes;
  /** The account's keys as this browser saw them last. */
  pinned?: (userId: string) => Promise<KeyMark | undefined>;
  /** Runs a step only while the account's keys are its current ones (`withKeys`). */
  currentKeys?: <T>(userId: string, run: () => Promise<T>) => Promise<T>;
}

export type PasskeySignInResult =
  /** The vault is open. `renewed` is there where an old copy opened it: whether a new one took its place. */
  | { status: 'unlocked'; admin: boolean; renewed?: boolean; uncompared?: true }
  /** Signed in, the vault shut: the master password opens it. */
  | { status: 'needs-password'; admin: boolean; reason?: PasskeyNotOpened };

/** The account a discoverable credential names: its user handle is the account id's 16 bytes. */
function userIdOf(credential: Record<string, unknown>): string | undefined {
  const response = credential['response'] as { userHandle?: unknown } | undefined;
  if (typeof response?.userHandle !== 'string') return undefined;
  const hex = Array.from(decodeB64(response.userHandle), (b) => b.toString(16).padStart(2, '0')).join('');
  return hex.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
}

/** What a passkey's answer brought, with its PRF output. */
interface Opening {
  deps: PasskeySignInDeps;
  email: string;
  /** False where the server didn't say the address: nothing is then kept under the typed one. */
  ownAddress: boolean;
  userId: string;
  credentialId: Uint8Array;
  prfOutput: Uint8Array;
  passkeyId: string;
  wrap: NonNullable<PasskeySignInResponse['prf']>;
}

/** Unlocks the worker with a root key it holds; the handle is spent, or released where that fails. */
async function unlock({ deps, userId, wrap }: Opening, root: Uint8Array) {
  try {
    const keys = await deps.api.accountKeys();
    await openWithRoot(deps.crypto, userId, root, wrap.keyVersion, keys);
    return keys;
  } catch (error) {
    await deps.crypto.release(root).catch(() => undefined);
    throw error;
  }
}

async function withSecretKey<T>(
  deps: PasskeySignInDeps,
  key: string,
  use: (handle: Uint8Array) => Promise<T>,
): Promise<T> {
  const handle = await deps.crypto.secretKeyV2Import(key);
  try {
    return await use(handle);
  } finally {
    await deps.crypto.release(handle).catch(() => undefined);
  }
}

/** A root key, and the Secret Key that opened it; `typed` where the person gave that one. */
interface Found {
  root: Uint8Array;
  key: string;
  typed?: { shared: boolean };
}

/** The root key of a new copy, with a key held here or one the person gives; undefined with neither. */
async function openWithSecretKey(opening: Opening): Promise<Found | undefined> {
  const { deps, email, userId, credentialId, prfOutput, wrap } = opening;
  const store = deps.secretKeys ?? secretKeys;
  const tryKey = (key: string) =>
    withSecretKey(deps, key, (handle) =>
      deps.crypto.prfOpenRootV2(
        prfOutput,
        credentialId,
        handle,
        userId,
        wrap.keyVersion,
        decodeB64(wrap.wrappedKey),
      ),
    ).catch(() => undefined);

  // Storage that can't be read may hold a key: the person is asked, and nothing is written over it.
  const held = await store.find(email).catch(() => ({ current: undefined, pending: undefined, carried: undefined }));
  for (const key of [held.current, held.pending, held.carried]) {
    if (key === undefined) continue;
    const root = await tryKey(key);
    if (root) return { root, key };
  }
  let wrong = false;
  while (deps.prompts) {
    const given = await deps.prompts.secretKey(wrong);
    if (!given) break;
    const { key } = readSecretKeyInput(given.text);
    const root = await tryKey(key);
    if (root) return { root, key, typed: { shared: given.shared } };
    wrong = true;
  }
  return undefined;
}

/**
 * With the vault open: keeps the key that opened it. A typed one takes the place of another held
 * here only where the account's own copy is of that very key.
 */
async function keepOpened(
  { deps, email, ownAddress, wrap }: Opening,
  { key, typed }: Found,
  sealedSecretKey: string | null | undefined,
): Promise<void> {
  if (!ownAddress) return;
  const store = deps.secretKeys ?? secretKeys;
  const held = await store.find(email);
  if (typed) {
    // An unticked box doesn't undo a "shared computer" said before.
    await store.setShared(email, typed.shared || held.shared);
    const own = sealedSecretKey
      ? await deps.crypto.openSecretKey(decodeB64(sealedSecretKey)).then(
          (opened) => opened.formatted,
          () => undefined,
        )
      : undefined;
    const another = held.current !== undefined && held.current !== key;
    if (own === undefined ? another : own !== key) return;
  }
  if (held.pending === key || held.earlier?.includes(key)) unsureNotes.proven(email);
  await store.confirm(email, key, wrap.keyVersion);
  if (held.pending !== undefined && held.pending !== key) await store.settle(email, held.pending);
}

/** With the vault open by an old copy: a new one takes its place, where all it needs is here. */
async function renew(opening: Opening): Promise<boolean> {
  const { deps, userId, email, ownAddress, credentialId, prfOutput, passkeyId } = opening;
  // The new copy is made with the key kept by the account's address, not by the one typed.
  if (!deps.replace || !ownAddress) return false;
  const key = await passkeyWrapKey(
    {
      api: deps.api,
      crypto: deps.crypto,
      features: deps.features,
      ...(deps.secretKeys ? { secretKeys: deps.secretKeys } : {}),
    },
    email,
  );
  if (key === undefined) return false;
  const { replace } = deps;
  // A new copy is made and stored only of keys this browser doesn't know to be replaced. The
  // Secret Key is read before that: the keys are held over no request without a time limit.
  return (deps.currentKeys ?? withKeys)(userId, async () => {
    const made = await withSecretKey(deps, key, (handle) => deps.crypto.prfWrapRootV2(prfOutput, credentialId, handle));
    await replace(passkeyId, {
      wrappedKey: encodeB64(made.wrappedKey),
      keyVersion: made.keyVersion,
      wrapVersion: 2,
    });
    (deps.marks ?? wrapMarks).note(credentialId);
    return true;
  });
}

type Opened =
  | { opened: true; renewed?: boolean; uncompared?: true }
  | { opened: false; reason?: PasskeyNotOpened };

/** Opens the vault with the passkey's copy of the root key. The session is not told here. */
async function open(opening: Opening): Promise<Opened> {
  const { deps, userId, credentialId, prfOutput, wrap } = opening;
  const marks = deps.marks ?? wrapMarks;
  const version = wrap.wrapVersion ?? 1;
  if (version === 2) {
    // Noted before anything is asked: from here on an older copy of this passkey is refused.
    marks.note(credentialId);
    const found = await openWithSecretKey(opening);
    if (!found) return { opened: false, reason: 'secretKeyNeeded' };
    const { sealedSecretKey } = await unlock(opening, found.root);
    // The vault is open whether or not the key could be kept.
    await keepOpened(opening, found, sealedSecretKey).catch(() => undefined);
    return { opened: true };
  }
  if (version !== 1) return { opened: false };
  const hadNewer = marks.has(credentialId);
  if (hadNewer && !(await deps.prompts?.useOlder?.())) return { opened: false, reason: 'oldCopyRefused' };
  const root = await deps.crypto.prfOpenRoot(
    prfOutput,
    credentialId,
    userId,
    wrap.keyVersion,
    decodeB64(wrap.wrappedKey),
  );
  await unlock(opening, root);
  let uncompared = false;
  try {
    const fingerprint = await deps.crypto.ownFingerprint();
    const pinned = await (deps.pinned ?? ((account) => resealJournal.marked(account)))(userId).catch(() => undefined);
    if (pinned?.id !== fingerprint) {
      const answer = await deps.prompts?.compare(fingerprint);
      if (!answer) {
        await deps.crypto.lock();
        return { opened: false, reason: hadNewer ? 'oldCopyRefused' : 'notCompared' };
      }
      uncompared = answer === 'uncompared';
    }
  } catch (error) {
    // The keys are not left open where they couldn't be checked.
    await deps.crypto.lock().catch(() => undefined);
    throw error;
  }
  // Said again, and held against the keys, until they have been replaced.
  (deps.copyNotes ?? oldCopyNotes).note(userId);
  // The vault is open whether or not a new copy could be stored.
  const renewed = await renew(opening).catch(() => false);
  return { opened: true, renewed, ...(uncompared ? { uncompared } : {}) };
}

/** `email` is what the person typed; it is only shown, the passkey says who signs in. */
export async function signInWithPasskey(
  deps: PasskeySignInDeps,
  email: string,
): Promise<PasskeySignInResult> {
  const now = deps.now ?? (() => Date.now());
  const { options, challenge } = await deps.passkeys.options();
  const answer = await deps.assert(options);
  try {
    const signed = await deps.passkeys.verify({
      challenge,
      credential: answer.credential,
      device: deps.device({ userId: userIdOf(answer.credential) }),
    });
    const { tokens } = signed;
    deps.session.tokenStore.set(tokensFromResponse(tokens, now()));
    rememberDeviceId(tokens.deviceId, { userId: tokens.userId });
    rememberAddress(email, tokens.userId);
    deps.session.signedIn({
      email,
      userId: tokens.userId,
      deviceId: tokens.deviceId,
      admin: tokens.admin,
    });
    if (!signed.prf || !answer.prfOutput) {
      return { status: 'needs-password', admin: tokens.admin };
    }
    let opened: Opened;
    try {
      const address = deps.address ? await deps.address().catch(() => undefined) : email;
      opened = await open({
        deps,
        email: address ?? email,
        ownAddress: address !== undefined,
        userId: tokens.userId,
        credentialId: answer.credentialId,
        prfOutput: answer.prfOutput,
        passkeyId: signed.passkeyId,
        wrap: signed.prf,
      });
    } catch (error) {
      // The copy did not open (a stale key version, say): signed in, vault shut.
      opened = { opened: false, ...(error instanceof KeysMismatchError ? { reason: 'keysMismatch' as const } : {}) };
    }
    if (!opened.opened) {
      return { status: 'needs-password', admin: tokens.admin, ...(opened.reason ? { reason: opened.reason } : {}) };
    }
    deps.session.unlocked();
    return {
      status: 'unlocked',
      admin: tokens.admin,
      ...(opened.renewed === undefined ? {} : { renewed: opened.renewed }),
      ...(opened.uncompared ? { uncompared: true as const } : {}),
    };
  } finally {
    wipe(answer.prfOutput);
  }
}
