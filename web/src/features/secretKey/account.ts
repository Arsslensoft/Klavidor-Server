// The Secret Key of an account, as the screens and the other models use it: a new one, the one to
// make a record with, the copy the server keeps for the person's other devices, and reading that
// copy once a vault is open. No React in here, so it is tested with fakes.
import { asKeyWriteError } from '@/api/errors';
import type { Api } from '@/api/client';
import type { ProfileApi } from '@/api/profile';
import type { Proof } from '@/api/twoStep';
import type { CryptoPort } from '@/crypto-port';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { SecretKeyCopyError, SecretKeyDiffersError, SecretKeyNotKeptError, SecretKeyReplaceError } from '@/lib/errors';
import { type SecretKeyStore, secretKeys } from './store';
import { unsureNotes } from '@/lib/unsureNotes';

/** What the server lists in `features` when it keeps and takes a Secret Key's copy. */
export const SECRET_KEY_FEATURE = 'secret-key';

/** What the server says it can do; `/kem/v1/config`. */
export type ServerFeatures = () => Promise<readonly string[]>;

/** Whether the server takes `name`: a server that can't be asked takes nothing new. */
export async function serverTakes(features: ServerFeatures | undefined, name: string): Promise<boolean> {
  if (!features) return false;
  return features().then(
    (listed) => listed.includes(name),
    () => false,
  );
}

/** A new Secret Key's text. The worker makes it; its handle is not needed yet. */
export async function newSecretKey(
  crypto: Pick<CryptoPort, 'secretKeyV2Generate' | 'release'>,
): Promise<string> {
  const made = await crypto.secretKeyV2Generate();
  await crypto.release(made.handle).catch(() => undefined);
  return made.formatted;
}

/**
 * The key to make an account's first record with: the one already sent for this address, whose
 * answer may have been lost, else a new one. So one address has one key on its way, also after a
 * reload.
 */
export async function keyToMake(
  crypto: Pick<CryptoPort, 'secretKeyV2Generate' | 'release'>,
  email: string,
  store: SecretKeyStore = secretKeys,
): Promise<string> {
  return (await store.find(email)).pending ?? newSecretKey(crypto);
}

/**
 * Every change but the vault key replacement keeps the account's Secret Key, or gives it its first
 * one: the key is never replaced without the vault key. `has` is the key the account is known to
 * have, `wanted` the one about to go with it.
 */
export function assertSecretKeyKept(has: string | undefined, wanted: string | undefined): void {
  if (has !== undefined && wanted !== has) throw new SecretKeyReplaceError();
}

/** The key a sealed copy opens to, with the vault open. */
async function openCopy(crypto: Pick<CryptoPort, 'openSecretKey'>, sealed: string): Promise<string> {
  try {
    return (await crypto.openSecretKey(decodeB64(sealed))).formatted;
  } catch {
    throw new SecretKeyCopyError();
  }
}

/**
 * The server's copy with the vault open: the key it opens to, none where it keeps none, or
 * `broken` where what it keeps does not open. Such a copy counts as absent, and is never trusted.
 */
async function readCopy(
  deps: CopyReadDeps,
): Promise<{ key?: string; broken: boolean }> {
  const { sealedSecretKey } = await deps.api.accountKeys();
  if (!sealedSecretKey) return { broken: false };
  try {
    return { key: await openCopy(deps.crypto, sealedSecretKey), broken: false };
  } catch {
    return { broken: true };
  }
}

/**
 * The key of a copy that does not open: the one that last opened the account here. With none, it is
 * an error: never a reason to make another key.
 */
async function heldInstead(store: SecretKeyStore, email: string): Promise<string> {
  const { current } = await store.find(email);
  if (current === undefined) throw new SecretKeyCopyError();
  return current;
}

/**
 * The account's key as far as a change to it has to keep it: what the server's copy opens to,
 * undefined where it keeps none, and for a copy that does not open the key held here.
 */
export async function copiedSecretKey(deps: CopyReadDeps, email: string): Promise<string | undefined> {
  const copy = await readCopy(deps);
  return copy.broken ? heldInstead(deps.secretKeys ?? secretKeys, email) : copy.key;
}

/**
 * Takes what the account's copy opened to into what this browser holds. A key held here stays unless
 * the copy is of a higher key version than the one it was kept at: the key was replaced on another
 * device. A key still waiting for its answer gives way to the copy once it
 * has waited long enough. `keyVersion` is that of the keys
 * the copy opened under, never a number the server named.
 */
async function settleCopy(
  store: SecretKeyStore,
  email: string,
  copy: string,
  keyVersion: number,
): Promise<'kept' | 'replaced' | 'differs'> {
  const held = await store.find(email);
  const other = held.current !== undefined && held.current !== copy;
  if (other && (held.version === undefined || keyVersion <= held.version)) return 'differs';
  if (held.pending === copy || held.earlier?.includes(copy)) unsureNotes.proven(email);
  await store.confirm(email, copy, keyVersion);
  if (held.pending !== undefined && held.pending !== copy) await store.settle(email, held.pending);
  return other ? 'replaced' : 'kept';
}

export interface CopyDeps {
  crypto: Partial<Pick<CryptoPort, 'secretKeyV2Import' | 'sealSecretKey' | 'release'>>;
  features?: ServerFeatures | undefined;
}

/** The account's copy of `key` for a server that takes it, and the key version it is sealed under. */
async function sealKeyCopy(
  deps: CopyDeps,
  key: string,
): Promise<{ sealedSecretKey: string; keyVersion: number } | undefined> {
  if (!(await serverTakes(deps.features, SECRET_KEY_FEATURE))) return undefined;
  const { secretKeyV2Import, sealSecretKey, release } = deps.crypto;
  if (!secretKeyV2Import || !sealSecretKey) return undefined;
  let handle: Uint8Array | undefined;
  try {
    handle = await secretKeyV2Import(key);
    const { sealed, keyVersion } = await sealSecretKey(handle);
    return { sealedSecretKey: encodeB64(sealed), keyVersion };
  } catch {
    return undefined;
  } finally {
    if (handle) await release?.(handle).catch(() => undefined);
  }
}

/**
 * The `sealedSecretKey` field of a request made with the vault open, for a server that takes it.
 * Left out where it can't be made: the next unlock hands the server its copy instead.
 */
export async function sealedCopy(deps: CopyDeps, key: string | undefined): Promise<{ sealedSecretKey?: string }> {
  const copy = key === undefined ? undefined : await sealKeyCopy(deps, key);
  return copy ? { sealedSecretKey: copy.sealedSecretKey } : {};
}

/** What reading the server's copy takes. */
export interface CopyReadDeps {
  api: Pick<Api, 'accountKeys'>;
  crypto: Pick<CryptoPort, 'openSecretKey'>;
  secretKeys?: SecretKeyStore;
}

export interface HeldDeps extends CopyReadDeps {
  /** Also which key version is open here: the one a copy that opens is of. */
  crypto: Pick<CryptoPort, 'openSecretKey' | 'ownKeyVersion'>;
}

export interface AccountSecretKey {
  key: string;
  /** The account's copy opened to it; or the server keeps none and this browser holds or sent it. */
  from: 'account' | 'here' | 'waiting';
  /** This browser has another key saved, which was left as it is. */
  differsHere: boolean;
  /** The server's copy does not open: the key is the one held here, and the copy is to be written again. */
  copyBroken?: boolean;
}

/**
 * The account's Secret Key, with the vault open: what the server's copy opens to, which is then kept
 * here unless this browser holds another; with no copy, the key held or sent from here. Undefined
 * where there is none of these. A copy that does not open gives the key held here, and is an error
 * where there is none: never a reason to make another key.
 */
export async function accountSecretKey(deps: HeldDeps, email: string): Promise<AccountSecretKey | undefined> {
  const store = deps.secretKeys ?? secretKeys;
  const { key, broken } = await readCopy(deps);
  if (broken) return { key: await heldInstead(store, email), from: 'here', differsHere: false, copyBroken: true };
  if (key !== undefined) {
    const settled = await settleCopy(store, email, key, await deps.crypto.ownKeyVersion());
    return { key, from: 'account', differsHere: settled === 'differs' };
  }
  const held = await store.find(email);
  if (held.current !== undefined) return { key: held.current, from: 'here', differsHere: false };
  const waiting = held.pending ?? held.carried;
  return waiting === undefined ? undefined : { key: waiting, from: 'waiting', differsHere: false };
}

/** What the server lists when a passkey's copy of the vault key takes the Secret Key too. */
export const PRF_WRAP_FEATURE = 'prf-wrap-2';

/**
 * The Secret Key a passkey's copy of the vault key is made with, with the vault open: the one the
 * server's copy opens to, else the one in use here. Undefined where no copy of the vault key can be
 * stored: a server that takes only older ones, or an account whose key can't be had. Where this
 * browser holds another key than the copy, and the copy is not known to be newer, nothing is made.
 * Nothing kept here is changed.
 */
export async function passkeyWrapKey(
  deps: HeldDeps & { features?: ServerFeatures | undefined },
  email: string,
): Promise<string | undefined> {
  if (!(await serverTakes(deps.features, PRF_WRAP_FEATURE))) return undefined;
  try {
    const { key: copy } = await readCopy(deps);
    const held = await (deps.secretKeys ?? secretKeys).find(email);
    // No copy, or one that does not open: the key in use here.
    if (copy === undefined) return held.current;
    const newer = held.version !== undefined && (await deps.crypto.ownKeyVersion()) > held.version;
    if (held.current !== undefined && held.current !== copy && !newer) throw new SecretKeyDiffersError();
    return copy;
  } catch (error) {
    if (error instanceof SecretKeyDiffersError) throw error;
    return undefined;
  }
}

export interface KeepDeps extends CopyDeps {
  api: Pick<Api, 'accountKeys'> & Pick<ProfileApi, 'putSecretKey'>;
  crypto: CopyDeps['crypto'] & Pick<CryptoPort, 'openSecretKey' | 'ownKeyVersion'>;
  secretKeys?: SecretKeyStore;
}

/**
 * Hands the server the account's copy of `key` and keeps the key here. An account with no password
 * gets its Secret Key this way. Where a copy is already there it is of this very key, and the server
 * takes it again only with a fresh proof of the owner. `here: false` leaves what this browser holds
 * as it is.
 */
export async function keepSecretKey(
  deps: KeepDeps,
  email: string,
  key: string,
  proof?: Proof,
  { here = true }: { here?: boolean } = {},
): Promise<void> {
  const store = deps.secretKeys ?? secretKeys;
  assertSecretKeyKept(await copiedSecretKey(deps, email), key);
  const copy = await sealKeyCopy(deps, key);
  if (!copy) throw new SecretKeyNotKeptError();
  // Kept before it is sent: a lost answer must not lose a key something may be wrapped under.
  if (here) await store.pend(email, key);
  await deps.api.putSecretKey({ ...copy, ...(proof !== undefined ? { proof } : {}) }).catch((error: unknown) => {
    throw here ? asKeyWriteError(error) : error;
  });
  if (here) await store.confirm(email, key, copy.keyVersion);
}

export interface SyncDeps {
  api: Pick<Api, 'accountKeys'> & Pick<ProfileApi, 'get' | 'putSecretKey'>;
  crypto: CopyDeps['crypto'] & Pick<CryptoPort, 'openSecretKey' | 'ownKeyVersion'>;
  features: ServerFeatures;
  secretKeys?: SecretKeyStore;
}

/**
 * What the account's copy said:
 *   none      there is none, or nothing to say about it
 *   kept      this browser holds what it holds
 *   replaced  it holds a newer key, which this browser has taken
 *   differs   it holds another key than the one kept here, which stays
 *   unreadable it does not open with this account's keys; what is kept here stays
 */
export type CopyState = 'none' | 'kept' | 'replaced' | 'differs' | 'unreadable';

/**
 * With the vault open (by any road: password, passkey, device approval, Recovery Kit): opens the
 * account's copy of the Secret Key and keeps the key here, or, where the server has none yet, gives
 * it one. A key held here gives way only to the copy of a later key version.
 */
export async function syncSecretKey(deps: SyncDeps): Promise<CopyState> {
  // A server that keeps no copy has nothing to read and takes none.
  if (!(await serverTakes(deps.features, SECRET_KEY_FEATURE))) return 'none';
  const store = deps.secretKeys ?? secretKeys;
  const [{ email, secretKeyVersion }, keys] = await Promise.all([deps.api.get(), deps.api.accountKeys()]);
  if (keys.sealedSecretKey) {
    let formatted: string;
    try {
      ({ formatted } = await deps.crypto.openSecretKey(decodeB64(keys.sealedSecretKey)));
    } catch {
      return 'unreadable';
    }
    return settleCopy(store, email, formatted, await deps.crypto.ownKeyVersion());
  }
  const key = (await store.find(email)).current;
  // The server says the account has no key beside its password: nothing to copy for one.
  if (key === undefined || secretKeyVersion === 0) return 'none';
  const copy = await sealKeyCopy(deps, key);
  if (!copy) return 'none';
  await deps.api.putSecretKey(copy);
  return 'kept';
}
