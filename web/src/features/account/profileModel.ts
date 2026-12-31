// What the Profile page does besides drawing: the checks on what was typed, and the two changes that
// replace the account's password record, a new master password and a new sign-in address. No React
// in here, so it is tested with fakes.
//
// Both changes make the OPAQUE record again (docs/crypto.md, "Changing the master password and the
// sign-in address"): the new master key comes from the typed password and a fresh salt, OPAQUE is
// registered again (under the new address for an address change), and the worker wraps the open
// root key under the new master key and export key. The root key does not change, so nothing else
// in the vault is touched. The server is told only the new record, the new KDF settings and the
// wrap, together with the ticket the registration's first message got (it binds the registration to
// this device and this use) and a fresh proof of the current password.
import { z } from 'zod';
import { ApiError, asKeyWriteError, isDeviceProofRefusal } from '@/api/errors';
import type { Api } from '@/api/client';
import type { Proof, WebauthnProof } from '@/api/twoStep';
import type { EmailChangeRequested, NewCredential, PasswordChanged, ProfileApi } from '@/api/profile';
import type { CryptoPort } from '@/crypto-port';
import {
  type PasswordLoginOptions,
  type RecheckApi,
  type RecheckCrypto,
  type RecordProtocol,
  activeRecord,
  derivePasswordAuthKeys,
} from '@/features/auth/signIn';
import { NEW_ACCOUNT_KDF } from '@/features/setup/registerAccount';
import { encodeB64 } from '@/lib/b64url';
import { CredentialsError } from '@/lib/errors';
import { type NewPasswordProblem, newPasswordProblem } from '@/lib/passwordRule';
import { type UnsureNotes, unsureNotes } from '@/lib/unsureNotes';
import { type ServerFeatures, assertSecretKeyKept, copiedSecretKey, sealedCopy } from '@/features/secretKey/account';
import { type SecretKeyStore, secretKeys } from '@/features/secretKey/store';
import { type RecordCrypto, assertCanRecord, registerRecord } from './newRecord';
import { proveWithKey } from './reauth';

/** The current password was not it: the OPAQUE exchange failed here, or the server refused the proof. */
export class WrongPasswordError extends Error {
  /** The Secret Key tried was the one kept here, which may have been replaced on another device. */
  readonly heldKey: boolean;
  constructor(cause?: unknown) {
    super('The current master password is wrong');
    this.name = 'WrongPasswordError';
    this.heldKey = cause instanceof CredentialsError && cause.tried === 'held';
  }
}

export interface ProfileDeps {
  api: Pick<ProfileApi, 'credentialsStart' | 'changePassword' | 'requestEmailChange'> & RecheckApi;
  crypto: RecheckCrypto &
    Partial<Pick<CryptoPort, 'opaque2RegisterStart' | 'opaque2RegisterFinish'>> &
    Pick<
      CryptoPort,
      | 'masterKey'
      | 'opaqueRegisterStart'
      | 'opaqueRegisterFinish'
      | 'opaqueLoginStart'
      | 'opaqueLoginFinish'
      | 'rewrapRoot'
      | 'release'
    > &
    Partial<Pick<CryptoPort, 'rewrapRootV3' | 'sealSecretKey'>>;
  /** The Secret Keys this browser holds; the browser's own store by default. */
  secretKeys?: SecretKeyStore;
  /** Where an outcome this browser doesn't know is noted for the next sign-in; its own by default. */
  unsure?: UnsureNotes;
  /** What the server lists in `features`: a Secret Key's copy goes only to one that takes it. */
  features?: ServerFeatures;
  /** Random bytes for the new salt; the browser's by default. */
  randomBytes?: (length: number) => Uint8Array;
}

/** Why a new master password is refused before anything is sent. */
export type PasswordProblem = NewPasswordProblem | 'mismatch' | 'same';

export function passwordProblem(
  current: string,
  next: string,
  again: string,
  userInputs: readonly string[] = [],
): PasswordProblem | undefined {
  const rule = newPasswordProblem(next, userInputs);
  if (rule === 'short') return 'short';
  if (next !== again) return 'mismatch';
  if (next === current) return 'same';
  return rule;
}

const emailShape = z.email();

/** An address the server will take: a full one, however it was cased and spaced. */
export function isEmail(value: string): boolean {
  return emailShape.safeParse(value.trim()).success;
}

/** Whether two addresses are one: the server keys accounts on the trimmed, lower-cased address. */
export function sameEmail(a: string, b: string): boolean {
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

/** The proof of the current password: a wrong one is the person's to fix, not a server fault. */
async function proveCurrent(
  deps: ProfileDeps,
  email: string,
  password: string,
  secretKey?: string,
  options?: PasswordLoginOptions,
) {
  try {
    return await proveWithKey(deps, email, password, secretKey, options);
  } catch (error) {
    const refused = error instanceof ApiError && error.status === 401 && !isDeviceProofRefusal(error);
    if (error instanceof CredentialsError || refused) {
      throw new WrongPasswordError(error);
    }
    throw error;
  }
}

/**
 * The record that replaces the account's password record: a master key from `password` and a fresh
 * salt (with the Secret Key when the account uses one: `secretKey` is its text), OPAQUE registered
 * again (under `email` when the address is changing), the ticket of that registration, and the open
 * root key wrapped under the new keys. Unspent handles are given back to the worker if anything fails.
 * `accountKey` is the Secret Key the account has now, which no record made here replaces.
 * `account` says the protocol the account is on and the address it signs in with now.
 */
export async function makeCredential(
  deps: ProfileDeps,
  password: string,
  email?: string,
  secretKey?: string,
  accountKey?: string,
  account: { record: RecordProtocol; email: string } = { record: { protocol: 1 }, email: '' },
): Promise<NewCredential> {
  assertSecretKeyKept(accountKey, secretKey);
  const { record } = account;
  assertCanRecord(record);
  const randomBytes = deps.randomBytes ?? ((n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)));
  const salt = randomBytes(16);
  const keys = await derivePasswordAuthKeys(deps.crypto, password, { ...NEW_ACCOUNT_KDF, salt }, secretKey);
  let exportKey: Uint8Array | undefined;
  let wrapped = false;
  try {
    const registered = await registerRecord(
      deps.crypto as RecordCrypto,
      record,
      email ?? account.email,
      keys.opaqueKey,
      (request) =>
        record.protocol === 2
          ? deps.api.credentialsStart(request, email, 2)
          : deps.api.credentialsStart(request, email),
    );
    exportKey = registered.exportKey;
    let wrap: Uint8Array;
    if (keys.secretKey) {
      if (!deps.crypto.rewrapRootV3) throw new Error('the Secret Key crypto is unavailable');
      wrap = await deps.crypto.rewrapRootV3(keys.passwordKey, keys.secretKey, exportKey);
    } else {
      wrap = await deps.crypto.rewrapRoot(keys.passwordKey, exportKey);
    }
    wrapped = true;
    const copy = await sealedCopy(deps, secretKey);
    return {
      ticket: registered.ticket,
      upload: registered.upload,
      ...(record.protocol === 2 ? { authProtocolVersion: 2 as const } : {}),
      kdf: { ...NEW_ACCOUNT_KDF, salt: encodeB64(salt) },
      wrappedRootKey: encodeB64(wrap),
      ...(secretKey !== undefined ? { secretKeyVersion: 2 as const } : {}),
      ...copy,
    };
  } finally {
    if (keys.opaqueKey !== keys.passwordKey) {
      await deps.crypto.release(keys.opaqueKey).catch(() => undefined);
    }
    if (keys.secretKey) await deps.crypto.release(keys.secretKey).catch(() => undefined);
    if (!wrapped) {
      // Not spent by the wrap: hand them back so the worker does not keep them.
      await deps.crypto.release(keys.passwordKey).catch(() => undefined);
      if (exportKey) await deps.crypto.release(exportKey).catch(() => undefined);
    }
  }
}

export interface PasswordChangeInput {
  /** The address the account signs in with now. */
  email: string;
  current: string;
  next: string;
  /** The Secret Key as typed, where this browser holds none. */
  secretKey?: string;
  signOutOthers: boolean;
  /** The second step's fresh proof, when the account has one on. */
  proof?: Proof;
}

/**
 * Changes the master password. The server swaps the record, the KDF settings and the wrap in one
 * write. When the other devices are signed out the answer carries this device's new tokens, which
 * the caller must take up: the old ones stopped working with the others.
 */
export async function changePassword(deps: ProfileDeps, input: PasswordChangeInput): Promise<PasswordChanged> {
  const { proof, secretKey, record } = await proveCurrent(deps, input.email, input.current, input.secretKey);
  // The key the current password has just been proven with stays with the new one.
  const credential = await makeCredential(deps, input.next, undefined, secretKey, secretKey, {
    record,
    email: input.email,
  });
  const notes = deps.unsure ?? unsureNotes;
  const putNoteBack = notes.raise(input.email, 'password');
  try {
    const changed = await deps.api.changePassword({
      ...proof,
      ...credential,
      signOutOthers: input.signOutOthers,
      ...(input.proof !== undefined ? { proof: input.proof } : {}),
    });
    notes.clear(input.email);
    return changed;
  } catch (error) {
    // The password was proven just before, so a 401 here is not a wrong one.
    const told = asKeyWriteError(error);
    if (told !== error) throw told;
    putNoteBack();
    throw error;
  }
}

export type FirstPasswordDeps = Omit<ProfileDeps, 'api' | 'crypto'> & {
  api: ProfileDeps['api'] & Pick<ProfileApi, 'firstPasswordStart' | 'firstPassword'> & Pick<Api, 'accountKeys'>;
  crypto: ProfileDeps['crypto'] & Pick<CryptoPort, 'openSecretKey'>;
};

/**
 * Gives an account that has no password record its first one. There is no password to prove, so
 * the proof is a passkey's or security key's answer. `secretKey` is the account's Secret Key, the
 * one this browser holds or a new one whose sheet the person has saved: a first password is never
 * set without one.
 */
export async function setFirstPassword(
  deps: FirstPasswordDeps,
  input: { email: string; password: string; secretKey: string; proof: WebauthnProof },
): Promise<void> {
  const store = deps.secretKeys ?? secretKeys;
  const registering: ProfileDeps = {
    ...deps,
    api: {
      ...deps.api,
      credentialsStart: (request, _email, protocol) =>
        protocol === undefined
          ? deps.api.firstPasswordStart(request)
          : deps.api.firstPasswordStart(request, protocol),
    },
  };
  // A first password keeps the protocol the account is on (4.9).
  const record = await activeRecord(deps, input.email);
  // An account signed into without a password may have its Secret Key already.
  const has = await copiedSecretKey(deps, input.email);
  const credential = await makeCredential(registering, input.password, undefined, input.secretKey, has, {
    record,
    email: input.email,
  });
  const before = (await store.find(input.email)).pending;
  // Kept before it is sent: a lost answer must not lose the key the account may now need.
  await store.pend(input.email, input.secretKey);
  const notes = deps.unsure ?? unsureNotes;
  const putNoteBack = notes.raise(input.email, 'password');
  try {
    await deps.api.firstPassword({ ...credential, proof: input.proof });
  } catch (error) {
    const told = asKeyWriteError(error);
    if (told !== error) throw told;
    putNoteBack();
    if (before !== input.secretKey) await store.dropPending(input.email, input.secretKey);
    throw error;
  }
  notes.clear(input.email);
  await store.confirm(input.email, input.secretKey);
}

/**
 * Adds a Secret Key to an account that signs in with its master password alone: the password is
 * proven, then its record is made again with the key.
 */
export async function addSecretKey(
  deps: ProfileDeps,
  input: { email: string; password: string; secretKey: string; proof?: Proof },
): Promise<void> {
  const store = deps.secretKeys ?? secretKeys;
  // An earlier try whose answer was lost may or may not have given the account this key.
  const { proof, secretKey, record } = await proveCurrent(deps, input.email, input.password, undefined, {
    withoutKey: 'also',
  });
  const credential = await makeCredential(deps, input.password, undefined, input.secretKey, secretKey, {
    record,
    email: input.email,
  });
  const before = (await store.find(input.email)).pending;
  await store.pend(input.email, input.secretKey, { passwordOnly: true });
  const notes = deps.unsure ?? unsureNotes;
  const putNoteBack = notes.raise(input.email, 'secretKey');
  try {
    await deps.api.changePassword({
      ...proof,
      ...credential,
      signOutOthers: false,
      ...(input.proof !== undefined ? { proof: input.proof } : {}),
    });
  } catch (error) {
    // The password was proven just before, so a 401 here is not a wrong one.
    const told = asKeyWriteError(error);
    if (told !== error) throw told;
    putNoteBack();
    // Refused, so not taken: unless an earlier try sent this very key and may have got through.
    if (before !== input.secretKey) await store.dropPending(input.email, input.secretKey);
    throw error;
  }
  notes.clear(input.email);
  await store.confirm(input.email, input.secretKey);
}

export interface EmailChangeInput {
  /** The address the account signs in with now. */
  email: string;
  newEmail: string;
  /** The current master password: the new record is made from it, under the new address. */
  current: string;
  /** The Secret Key as typed, where this browser holds none. */
  secretKey?: string;
  /** The second step's fresh proof, when the account has one on. */
  proof?: Proof;
}

/**
 * Asks to change the address. The server mails a link to the new one and changes nothing until it
 * is opened. The password stays the same; its record is made again because OPAQUE binds the record
 * to the address.
 */
export async function requestEmailChange(deps: ProfileDeps, input: EmailChangeInput): Promise<EmailChangeRequested> {
  const newEmail = input.newEmail.trim().toLowerCase();
  const { proof, secretKey, record } = await proveCurrent(deps, input.email, input.current, input.secretKey);
  const credential = await makeCredential(deps, input.current, newEmail, secretKey, secretKey, {
    record,
    email: input.email,
  });
  // The address changes when the link is opened, perhaps elsewhere: the key is found under both.
  await (deps.secretKeys ?? secretKeys).carry(input.email, newEmail);
  try {
    return await deps.api.requestEmailChange({
      ...proof,
      ...credential,
      email: newEmail,
      ...(input.proof !== undefined ? { proof: input.proof } : {}),
    });
  } catch (error) {
    if (error instanceof ApiError && error.status === 401 && !isDeviceProofRefusal(error)) throw new WrongPasswordError();
    throw error;
  }
}
