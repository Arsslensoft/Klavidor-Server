// The one place the web vault makes a passkey or a security key and hands it to the server
// (`POST /kem/v1/account/passkeys/options` and `POST /kem/v1/account/passkeys`). The browser calls
// and the base64url wire shape are in `passkey.ts`; this is the flow on top, shared by first-run
// setup and Account security, so neither repeats the PRF wrap step.
//
// The PRF output, the Secret Key and the root key never leave the browser: only the wrap of the root
// key under the first two goes to the server (docs/crypto.md, "The passkey PRF wrap of the root key").
import type { PasskeyDto, PasskeysApi, PrfWrapDto, SecurityKeyApi } from '@/api/passkeys';
import type { Proof, WebauthnProof } from '@/api/twoStep';
import type { CryptoPort } from '@/crypto-port';
import { encodeB64, wipe } from './b64url';
import {
  PasskeyError,
  assertWithPasskey,
  createPasskey,
  decodeCreationOptions,
  encodeNewCredential,
  passkeysAvailable,
} from './passkey';
import { type WrapMarks, wrapMarks } from './wrapMarks';

export { decodeB64 as fromBase64Url, encodeB64 as toBase64Url } from './b64url';
export {
  PasskeyError,
  assertWithPasskey,
  assertWithPasskeyAndPrf,
  createPasskey,
  passkeysAvailable,
} from './passkey';

export interface RegisterPasskeyDeps {
  passkeys: Pick<PasskeysApi, 'creationOptions' | 'register'>;
  crypto: Pick<CryptoPort, 'prfWrapRootV2' | 'secretKeyV2Import' | 'release'>;
  /**
   * The account's Secret Key, when a copy of the vault key can be stored: undefined, or no such
   * function, makes a passkey that signs in and does not open the vault.
   */
  secretKey?: () => Promise<string | undefined>;
  marks?: WrapMarks;
  /** Defaults to `createPasskey`; tests pass a fake authenticator. */
  create?: typeof createPasskey;
}

/**
 * A fresh proof, or the way to make one. The master password's proof works once and is made from
 * what was typed, so a flow that waits on the authenticator makes it after the touch, not before.
 */
export type ProofSource = Proof | (() => Promise<Proof>);

async function resolveProof(source: ProofSource | undefined): Promise<Proof | undefined> {
  return typeof source === 'function' ? source() : source;
}

/** A passkey made in this browser and not yet stored: it can be stored again if the server refuses the proof. */
export interface PreparedPasskey {
  /** Stores it. `proof` is the fresh proof the server asks for (or how to make it, right now). */
  register: (name: string, proof?: ProofSource) => Promise<PasskeyDto>;
}

/**
 * Asks the server for creation options and makes the credential, once. With the account's Secret Key,
 * an authenticator that gives a PRF output also gives a wrap of the open account's root key, which
 * opens the vault at sign-in; the output is wiped as soon as the wrap is made, so what is kept for a
 * retry holds no secret. Storing it (`register`) can be repeated when the server refuses a wrong
 * proof, without touching the authenticator again.
 */
export async function preparePasskey(deps: RegisterPasskeyDeps): Promise<PreparedPasskey> {
  // Together: the authenticator is asked soon after the press, which some browsers require.
  const [options, secretKey] = await Promise.all([deps.passkeys.creationOptions(), deps.secretKey?.()]);
  const made = await (deps.create ?? createPasskey)(options, secretKey !== undefined);
  let prf: PrfWrapDto | undefined;
  let handle: Uint8Array | undefined;
  try {
    if (made.prfOutput && secretKey !== undefined) {
      handle = await deps.crypto.secretKeyV2Import(secretKey);
      const wrap = await deps.crypto.prfWrapRootV2(made.prfOutput, made.credentialId, handle);
      prf = { wrappedKey: encodeB64(wrap.wrappedKey), keyVersion: wrap.keyVersion, wrapVersion: 2 };
    }
  } finally {
    wipe(made.prfOutput);
    if (handle) await deps.crypto.release(handle).catch(() => undefined);
  }
  return {
    register: async (name, source) => {
      const proof = await resolveProof(source);
      const passkey =
        proof === undefined
          ? await deps.passkeys.register(name, made.credential, prf)
          : await deps.passkeys.register(name, made.credential, prf, proof);
      if (prf) (deps.marks ?? wrapMarks).note(made.credentialId);
      return passkey;
    },
  };
}

/**
 * Asks the server for creation options, makes the credential, and stores it. An authenticator that
 * gives a PRF output also stores a wrap of the open account's root key, which opens the vault at
 * sign-in; one that does not stores a passkey that only proves who is asking.
 */
export async function registerPasskey(
  deps: RegisterPasskeyDeps,
  name: string,
  /** The fresh proof the server asks for when a passkey is added. */
  proof?: ProofSource,
): Promise<PasskeyDto> {
  return (await preparePasskey(deps)).register(name, proof);
}

/** Asks the person to touch a security key; no PRF, since a second step does not open the vault. */
export async function createSecurityKey(options: Record<string, unknown>): Promise<Record<string, unknown>> {
  if (!passkeysAvailable() || typeof navigator.credentials.create !== 'function') {
    throw new PasskeyError('unavailable');
  }
  let credential: Credential | null;
  try {
    credential = await navigator.credentials.create({ publicKey: decodeCreationOptions(options) });
  } catch (error) {
    if (error instanceof DOMException && (error.name === 'NotAllowedError' || error.name === 'AbortError')) {
      throw new PasskeyError('cancelled');
    }
    throw error;
  }
  if (!credential) throw new PasskeyError('cancelled');
  return encodeNewCredential(credential as PublicKeyCredential);
}

export interface RegisterSecurityKeyDeps {
  keys: Pick<SecurityKeyApi, 'creationOptions' | 'confirm'>;
  /** Defaults to `createSecurityKey`; tests pass a fake authenticator. */
  create?: typeof createSecurityKey;
}

/** Makes a security key and turns it on as a second step, on the fresh proof the server asks for. */
export async function registerSecurityKey(
  deps: RegisterSecurityKeyDeps,
  name: string,
  proof?: ProofSource,
): Promise<void> {
  const options = await deps.keys.creationOptions();
  const credential = await (deps.create ?? createSecurityKey)(options);
  const fresh = await resolveProof(proof);
  if (fresh === undefined) await deps.keys.confirm(name, credential);
  else await deps.keys.confirm(name, credential, fresh);
}

export interface ProveWithKeyDeps {
  /** `createSecondStepsApi(...).proofKeyOptions`: the options for the account's keys and passkeys. */
  options: () => Promise<Record<string, unknown>>;
  /** Defaults to `assertWithPasskey`; tests pass a fake authenticator. */
  assert?: typeof assertWithPasskey;
}

/**
 * Proves it is the account's owner with a security key or passkey: asks the server for options,
 * has the person touch the key, and returns the answer in the `{ webauthn }` shape every request
 * that takes a fresh proof accepts. The challenge is good once, for two minutes.
 */
export async function proveWithKey(deps: ProveWithKeyDeps): Promise<WebauthnProof> {
  if (!passkeysAvailable()) throw new PasskeyError('unavailable');
  const options = await deps.options();
  return { webauthn: await (deps.assert ?? assertWithPasskey)(options) };
}
