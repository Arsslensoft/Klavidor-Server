// The OPAQUE sign-in, start to unlocked vault, and the password proven again. Pure of React so it
// can be tested with fakes. Where the server offers the combined sign-in (`signIn: 2`), both
// protocols are tried at once and the server proves its identity (strongSignIn.ts); elsewhere it is
// `opaque1` as before.
//
// Secrets (the master key, the Secret Key's handle, and OPAQUE's export key) live in the closure
// only until the vault is open, then are overwritten. They are handles for the crypto worker, not
// the keys themselves.
//
// Whether an account's password goes with a Secret Key is decided here, by what this browser holds
// or was given, never by what the server answers.
import { type Api, type Prelogin, tokensFromResponse } from '@/api/client';
import { NetworkError, isApiError, isDeviceProofRefusal } from '@/api/errors';
import type { SecurityKeyStepApi } from '@/api/passkeys';
import type { AccountKeysResponse, DeviceDto, SignInResponse, TokenResponse } from '@/api/types';
import type { Session } from '@/app/session';
import { type SecretKeyStore, secretKeys as browserSecretKeys } from '@/features/secretKey/store';
import { readSecretKeyInput } from '@/features/secretKey/text';
import { LOGIN_RESPONSE, type ServerKeys, checkServerKeys, exactly } from '@/crypto/opaque2';
import type { Opaque2ServerKey } from '@/crypto/types';
import type { CryptoPort, OpaqueState } from '@/crypto-port';
import { decodeB64, encodeB64, wipe } from '@/lib/b64url';
import { type DeviceAccount, rememberDeviceId } from '@/lib/device';
import {
  CredentialsError,
  SecretKeyInvalidError,
  SecretKeyRequiredError,
  SignInAgainError,
  SignInEndedError,
  SignInKeysChangedError,
  WrongCodeError,
} from '@/lib/errors';
import { PasskeyError, SecurityKeyRejectedError, assertWithPasskey } from '@/lib/passkey';
import { unsureNotes } from '@/lib/unsureNotes';
import {
  type Answered,
  type Move,
  type StrongApi,
  type StrongCrypto,
  checkIdentity,
  moveAccount,
  moveGrantOf,
  startBoth,
} from './strongSignIn';

export type PasswordKeyCrypto = Pick<CryptoPort, 'masterKey'> &
  Partial<
    Pick<CryptoPort, 'release' | 'secretKeyV2Check' | 'secretKeyV2Import' | 'derive2skdAuthSecretV3'>
  >;

export type PreloginApi = Pick<Api, 'prelogin'>;

export interface DerivedPasswordKeys {
  /** The Argon2id master / password key handle. */
  passwordKey: Uint8Array;
  /** What OPAQUE runs with: `passwordKey`, or the secret derived from it and the Secret Key. */
  opaqueKey: Uint8Array;
  /** The imported Secret Key's handle, when one is used. */
  secretKey?: Uint8Array;
}

type KdfParameters = { memoryKib: number; iterations: number; parallelism: number; salt: Uint8Array };

/** A mistyped key fails here, before the password is stretched. */
async function checkSecretKey(crypto: PasswordKeyCrypto, secretKey: string | undefined): Promise<void> {
  if (secretKey === undefined) return;
  const check = await crypto.secretKeyV2Check?.(secretKey);
  if (check?.problem) throw new SecretKeyInvalidError(check.problem);
}

/** The OPAQUE secret of a password key and a Secret Key's text. The password key is the caller's. */
async function withSecretKey(
  crypto: PasswordKeyCrypto,
  passwordKey: Uint8Array,
  secretKey: string,
  salt: Uint8Array,
): Promise<{ opaqueKey: Uint8Array; secretKey: Uint8Array }> {
  if (!crypto.secretKeyV2Import || !crypto.derive2skdAuthSecretV3) {
    throw new Error('the Secret Key crypto is unavailable');
  }
  const handle = await crypto.secretKeyV2Import(secretKey);
  try {
    return { opaqueKey: await crypto.derive2skdAuthSecretV3(passwordKey, handle, salt), secretKey: handle };
  } catch (error) {
    void crypto.release?.(handle.slice()).catch(() => undefined);
    throw error;
  }
}

/**
 * Derives the password key and, with a Secret Key, the OPAQUE secret of the two. Releases every
 * handle it created if any step fails.
 */
export async function derivePasswordAuthKeys(
  crypto: PasswordKeyCrypto,
  password: string,
  kdf: KdfParameters,
  secretKey?: string,
): Promise<DerivedPasswordKeys> {
  await checkSecretKey(crypto, secretKey);
  const passwordKey = await crypto.masterKey(password.normalize('NFC'), kdf);
  if (secretKey === undefined) return { passwordKey, opaqueKey: passwordKey };
  try {
    return { passwordKey, ...(await withSecretKey(crypto, passwordKey, secretKey, kdf.salt)) };
  } catch (error) {
    void crypto.release?.(passwordKey.slice()).catch(() => undefined);
    throw error;
  }
}

/** Where the Secret Key that is tried came from. */
export type TriedKey = 'none' | 'held' | 'typed';

/**
 * What to try for an address, in order; `undefined` stands for the password alone. A key that was
 * typed is the one tried. Otherwise the keys this browser holds: the password alone only while no
 * key has opened this account here and none may be in use.
 */
export async function secretKeyCandidates(
  keys: SecretKeyStore,
  email: string,
  typed?: string,
): Promise<{ from: TriedKey; candidates: Array<string | undefined> }> {
  const given = typed?.trim() ?? '';
  if (given !== '') return { from: 'typed', candidates: [readSecretKeyInput(given).key] };
  const held = await keys.find(email);
  const candidates: Array<string | undefined> = [
    ...new Set(
      [held.current, held.pending, held.carried, ...(held.earlier ?? [])].filter((key): key is string => key !== undefined),
    ),
  ];
  const from: TriedKey = candidates.length > 0 ? 'held' : 'none';
  if (candidates.length === 0 && !held.used) candidates.push(undefined);
  return { from, candidates };
}

interface PasswordDeps {
  api: PreloginApi;
  crypto: PasswordKeyCrypto;
  /** The Secret Keys this browser holds. */
  secretKeys?: SecretKeyStore;
}

const kdfOf = (dto: Prelogin): KdfParameters => ({
  memoryKib: dto.memoryKib,
  iterations: dto.iterations,
  parallelism: dto.parallelism,
  salt: decodeB64(dto.salt),
});

/** The protocol and, for `opaque2`, the server key that a new password record is made with (4.9).
 * No key means the account's epoch is no longer the active one: nothing new can be made until the
 * person has signed in again. */
export type RecordProtocol = { protocol: 1 } | { protocol: 2; server: Opaque2ServerKey | undefined };

/** A password the server's record answered to: the login's last message, not sent yet. */
export interface PasswordLogin {
  loginState: string;
  finalization: Uint8Array;
  /** The handle is the caller's to use or release, as are those of `keys`. */
  exportKey: Uint8Array;
  keys: DerivedPasswordKeys;
  /** The Secret Key's text that answered; none for the password alone. */
  secretKey?: string;
  /** How a record that replaces this one is made. */
  record: RecordProtocol;
}

/** The server calls a signed-in device proves its password with. The last two are needed where the
 * server offers the combined sign-in, and for an account on `opaque2`. */
export type RecheckApi = PreloginApi &
  Pick<Api, 'opaqueStart'> &
  Partial<Pick<Api, 'accountProtocol' | 'loginStart2'>>;

export type RecheckCrypto = PasswordKeyCrypto &
  Pick<CryptoPort, 'opaqueLoginStart' | 'opaqueLoginFinish'> &
  Partial<Pick<CryptoPort, 'verifyOpaque2ServerKey' | 'opaque2LoginStart' | 'opaque2LoginFinish'>>;

export type PasswordLoginDeps = PasswordDeps & {
  api: RecheckApi;
  crypto: RecheckCrypto;
};

export interface PasswordLoginOptions {
  /**
   * The password alone, where nothing here says for certain that the account has a key: `only` when
   * the person says it has none, `also` after the keys held, to give such an account its key.
   */
  withoutKey?: 'only' | 'also';
  /** "This is a shared computer", applied once the password proved right. */
  shared?: boolean;
}

/** The login a record answered to, before the message that would send it anywhere. */
interface Exchanged {
  loginState: string;
  finalization: Uint8Array;
  exportKey: Uint8Array;
}

const dropper =
  (crypto: Partial<Pick<CryptoPort, 'release'>>) =>
  (handle: Uint8Array | OpaqueState | undefined): void => {
    if (handle === undefined) return;
    void crypto.release?.(handle instanceof Uint8Array ? handle.slice() : handle).catch(() => undefined);
  };

/**
 * The password tried with each Secret Key that may be beside it, until `exchange` finds the one a
 * record answers to; undefined from it means this one is not it. With no key left to try the
 * password, or the key, is wrong. The handles of `keys` are the caller's; `remember` keeps the key
 * that answered, once the caller is sure of the server.
 */
async function tryKeys<T>(
  deps: PasswordDeps,
  email: string,
  password: string,
  kdf: KdfParameters,
  typed: string | undefined,
  options: PasswordLoginOptions,
  exchange: (opaqueKey: Uint8Array) => Promise<T | undefined>,
): Promise<{ found: T; keys: DerivedPasswordKeys; secretKey: string | undefined; remember: () => Promise<void> }> {
  const store = deps.secretKeys ?? browserSecretKeys;
  let { from, candidates } = await secretKeyCandidates(store, email, typed);
  if (options.withoutKey && (await store.find(email)).mayBeWithout) {
    if (options.withoutKey === 'only') [from, candidates] = ['none', [undefined]];
    else if (!candidates.includes(undefined)) candidates = [...candidates, undefined];
  }
  if (candidates.length === 0) throw new SecretKeyRequiredError();
  if (from === 'typed') await checkSecretKey(deps.crypto, candidates[0]);
  const drop = dropper(deps.crypto);
  const passwordKey = await deps.crypto.masterKey(password.normalize('NFC'), kdf);
  let spent = false;
  try {
    for (const candidate of candidates) {
      const two = candidate === undefined ? undefined : await withSecretKey(deps.crypto, passwordKey, candidate, kdf.salt);
      const opaqueKey = two?.opaqueKey ?? passwordKey;
      try {
        const found = await exchange(opaqueKey);
        if (found === undefined) continue;
        spent = true;
        return {
          found,
          keys: { passwordKey, opaqueKey, ...(two ? { secretKey: two.secretKey } : {}) },
          secretKey: candidate,
          remember: async () => {
            if (options.shared !== undefined) await store.setShared(email, options.shared);
            if (candidate === undefined) await store.settle(email);
            else {
              const held = await store.find(email);
              if (candidate === held.pending || held.earlier?.includes(candidate)) unsureNotes.proven(email);
              await store.confirm(email, candidate);
            }
          },
        };
      } finally {
        if (!spent) {
          drop(two?.opaqueKey);
          drop(two?.secretKey);
        }
      }
    }
    throw new CredentialsError(from);
  } finally {
    if (!spent) drop(passwordKey);
  }
}

/** The `opaque1` login, up to its last message. */
async function firstExchange(
  api: Pick<Api, 'opaqueStart'>,
  crypto: Pick<CryptoPort, 'opaqueLoginStart' | 'opaqueLoginFinish'> & Partial<Pick<CryptoPort, 'release'>>,
  email: string,
  opaqueKey: Uint8Array,
): Promise<Exchanged | undefined> {
  let state: OpaqueState | undefined;
  try {
    const first = await crypto.opaqueLoginStart(opaqueKey);
    state = first.state;
    const started = await api.opaqueStart({ email, request: encodeB64(first.request) });
    // A wrong password fails here before anything more is sent. An unknown email fails the same way.
    const last = await crypto
      .opaqueLoginFinish(first.state, opaqueKey, decodeB64(started.response))
      .catch(() => undefined);
    if (!last) return undefined;
    state = undefined;
    return { loginState: started.loginState, ...last };
  } finally {
    dropper(crypto)(state);
  }
}

/** The `opaque2` login of a re-check, under the key of the account's own epoch. */
async function secondExchange(
  deps: { api: Partial<Pick<Api, 'loginStart2'>>; crypto: RecheckCrypto },
  email: string,
  server: Opaque2ServerKey,
  opaqueKey: Uint8Array,
): Promise<Exchanged | undefined> {
  const { loginStart2 } = deps.api;
  const { opaque2LoginStart, opaque2LoginFinish } = deps.crypto;
  if (!loginStart2 || !opaque2LoginStart || !opaque2LoginFinish) {
    throw new Error('the opaque2 re-check is unavailable');
  }
  let state: OpaqueState | undefined;
  try {
    const first = await opaque2LoginStart(opaqueKey, email, server);
    state = first.state;
    const started = await loginStart2({ email, request: encodeB64(first.request) });
    const response = exactly(started.response, LOGIN_RESPONSE);
    const last = await opaque2LoginFinish(first.state, opaqueKey, response).catch(() => undefined);
    if (!last) return undefined;
    state = undefined;
    return { loginState: started.loginState, ...last };
  } finally {
    dropper(deps.crypto)(state);
  }
}

/** The server's `opaque2` keys, each checked under the identity it advertises. */
async function serverKeysOf(crypto: RecheckCrypto | Partial<StrongCrypto>, dto: Prelogin): Promise<ServerKeys> {
  const { verifyOpaque2ServerKey } = crypto;
  if (!dto.stronger || !verifyOpaque2ServerKey) throw new Error('the combined sign-in is unavailable');
  return checkServerKeys({ verifyOpaque2ServerKey }, dto.stronger);
}

/** The login a signed-in account's password is proven with, and how a new record of it is made
 * (4.9): the account's protocol is read anew, never taken from the prelogin. */
async function recheckOf(deps: PasswordLoginDeps, dto: Prelogin, email: string) {
  const first = {
    record: { protocol: 1 } as RecordProtocol,
    exchange: (opaqueKey: Uint8Array) => firstExchange(deps.api, deps.crypto, email, opaqueKey),
  };
  if (!dto.stronger) return first;
  const { accountProtocol } = deps.api;
  if (!accountProtocol) throw new Error('the protocol of the account cannot be read');
  const account = await accountProtocol();
  if (account.authProtocolVersion !== 2) return first;
  const { keys } = await serverKeysOf(deps.crypto, dto);
  const server = keys.find((key) => key.epoch === account.opaqueEpoch);
  if (!server) throw new SignInAgainError();
  return {
    record: { protocol: 2, server: server === keys[0] ? server : undefined } as RecordProtocol,
    exchange: (opaqueKey: Uint8Array) => secondExchange(deps, email, server, opaqueKey),
  };
}

/** How the first record of an account with no password to prove is made (4.9): on the protocol
 * the account keeps, and for `opaque2` under the active key the server advertises. */
export async function activeRecord(
  deps: { api: PreloginApi & Partial<Pick<Api, 'accountProtocol'>>; crypto: RecheckCrypto },
  email: string,
): Promise<RecordProtocol> {
  const account = await deps.api.accountProtocol?.();
  if (account?.authProtocolVersion !== 2) return { protocol: 1 };
  const dto = await deps.api.prelogin(email);
  if (!dto.stronger) throw new SignInAgainError();
  const { keys } = await serverKeysOf(deps.crypto, dto);
  return { protocol: 2, server: keys[0] };
}

/** The candidates tried with one login, and the key that answered kept. */
async function loginWith(
  deps: PasswordDeps,
  dto: Prelogin,
  record: RecordProtocol,
  exchange: (opaqueKey: Uint8Array) => Promise<Exchanged | undefined>,
  email: string,
  password: string,
  typed: string | undefined,
  options: PasswordLoginOptions,
): Promise<PasswordLogin> {
  const tried = await tryKeys(deps, email, password, kdfOf(dto), typed, options, exchange);
  try {
    await tried.remember();
  } catch (error) {
    const drop = dropper(deps.crypto);
    drop(tried.keys.opaqueKey === tried.keys.passwordKey ? undefined : tried.keys.opaqueKey);
    drop(tried.keys.secretKey);
    drop(tried.keys.passwordKey);
    drop(tried.found.exportKey);
    throw error;
  }
  return {
    ...tried.found,
    keys: tried.keys,
    record,
    ...(tried.secretKey !== undefined ? { secretKey: tried.secretKey } : {}),
  };
}

/**
 * Proves a signed-in account's password up to the login's last message, with the protocol the
 * account is on and the Secret Key that its record answers to. A wrong one fails here, in the
 * client: the server's proof doesn't check out. The key that did is kept.
 */
export async function passwordLogin(
  deps: PasswordLoginDeps,
  email: string,
  password: string,
  typed?: string,
  options: PasswordLoginOptions = {},
): Promise<PasswordLogin> {
  const dto = await deps.api.prelogin(email);
  const { record, exchange } = await recheckOf(deps, dto, email);
  return loginWith(deps, dto, record, exchange, email, password, typed, options);
}

export interface SignInDeps {
  api: Pick<Api, 'prelogin' | 'opaqueStart' | 'opaqueFinish' | 'twoFactor' | 'accountKeys'> &
    Partial<Pick<Api, 'sendEmailStep' | 'emailStep' | 'recoveryStep'>> &
    Partial<StrongApi>;
  /** The Secret Keys this browser holds; the browser's own store by default. */
  secretKeys?: SecretKeyStore;
  crypto: Pick<CryptoPort, 'masterKey' | 'opaqueLoginStart' | 'opaqueLoginFinish' | 'unlock'> &
    Partial<
      Pick<
        CryptoPort,
        | 'release'
        | 'secretKeyV2Check'
        | 'secretKeyV2Import'
        | 'derive2skdAuthSecretV3'
        | 'unlockV3'
      >
    > &
    Partial<StrongCrypto>;
  /** The security key as a second step. */
  securityKey: SecurityKeyStepApi;
  /** Asks the person's authenticator: the browser's own by default, a fake in tests. */
  assert?: (options: Record<string, unknown>) => Promise<Record<string, unknown>>;
  session: Session;
  device: (account?: DeviceAccount) => DeviceDto;
  now?: () => number;
}

/** The second step was asked for with no first step behind it: it expired, was used or was dropped. */
export class NoSignInWaiting extends Error {
  constructor(what: 'code' | 'key') {
    super(`there is no sign-in waiting for a ${what}`);
    this.name = 'NoSignInWaiting';
  }
}

/** Where a typed second-step code comes from. */
export type StepCode = 'totp' | 'email' | 'recovery';

/** The second-step calls, which only some sign-ins make. */
export type StepApi = Pick<Api, 'twoFactor'> &
  Partial<Pick<Api, 'sendEmailStep' | 'emailStep' | 'recoveryStep'>>;

/** Trades a second-step code for tokens. */
export async function answerStep(api: StepApi, challenge: string, code: string, kind: StepCode): Promise<TokenResponse> {
  if (kind === 'totp') return api.twoFactor({ challenge, method: 'totp', code });
  const call = kind === 'email' ? api.emailStep : api.recoveryStep;
  if (!call) throw new Error('the second step is unavailable');
  try {
    return await call({ challenge, code });
  } catch (error) {
    // Not a wrong password: the challenge stands, and another code may be typed. Any other refusal,
    // a plain 401 among them, is not about the code, and another won't help: the step is over, as for
    // an authenticator code.
    if (isApiError(error, 'code-wrong')) throw new WrongCodeError();
    throw error;
  }
}

export type SignInStatus =
  | { status: 'signed-in'; admin: boolean }
  | { status: 'second-step'; methods: string[] };

export function createSignIn(deps: SignInDeps) {
  const now = deps.now ?? (() => Date.now());
  let email = '';
  let masterKey: Uint8Array | undefined;
  let secretKeyHandle: Uint8Array | undefined;
  let authKey: Uint8Array | undefined;
  let exportKey: Uint8Array | undefined;
  let loginState: OpaqueState | undefined;
  let wrappedRootKey: Uint8Array | undefined;
  let sealedPrivateKeys: Uint8Array | undefined;
  let challenge: string | undefined;
  /** A Secret Key proved right for a sign-in that has not become a session. */
  let keyKept = false;
  /** What this sign-in signed in with: another device may move the account before it unlocks. */
  let signedWith: { protocol: 1 | 2; epoch?: number } | undefined;
  /** The session key of a combined sign-in and the server's active key, for the account's move. */
  let sessionKey: Uint8Array | undefined;
  let activeKey: Opaque2ServerKey | undefined;

  function releaseHandle(handle: Uint8Array | OpaqueState | undefined): void {
    if (handle === undefined) return;
    const copy = handle instanceof Uint8Array ? handle.slice() : handle;
    void deps.crypto.release?.(copy).catch(() => undefined);
  }

  function forget(): void {
    releaseHandle(loginState);
    releaseHandle(authKey);
    releaseHandle(secretKeyHandle);
    releaseHandle(masterKey);
    releaseHandle(exportKey);
    releaseHandle(sessionKey);
    wipe(authKey, secretKeyHandle, masterKey, exportKey, sessionKey);
    loginState = authKey = secretKeyHandle = masterKey = exportKey = sessionKey = undefined;
    wrappedRootKey = sealedPrivateKeys = undefined;
    signedWith = activeKey = undefined;
    challenge = undefined;
  }

  /** The combined sign-in's calls, which a server that advertises it needs. */
  function strong(): { api: StrongApi; crypto: StrongCrypto } {
    if (!deps.api.signInStart || !deps.crypto.signInFinish) {
      throw new Error('the combined sign-in is unavailable');
    }
    return { api: deps.api as StrongApi, crypto: deps.crypto as StrongCrypto };
  }

  /** Begins the account's move, before unlocking spends the password key. */
  async function beginMove(): Promise<Move | undefined> {
    if (!sessionKey || !activeKey || !masterKey) return undefined;
    const session = sessionKey;
    sessionKey = undefined;
    try {
      const handle = await strong().crypto.accountMoveBegin(session, masterKey, authKey ?? masterKey);
      return { handle, email, server: activeKey };
    } catch {
      // The sign-in does not depend on it.
      releaseHandle(session);
      return undefined;
    }
  }

  /** The export key of the account's record as it is now, when it is not the one signed in with
   * (4.9). Nothing of this login is sent on: it only opens the wrap. */
  async function exportKeyNow(keys: AccountKeysResponse): Promise<Uint8Array> {
    const secret = authKey ?? masterKey;
    if (!secret) throw new Error('the sign-in lost its keys');
    try {
      let found: Exchanged | undefined;
      if (keys.authProtocolVersion === 2) {
        const dto = await deps.api.prelogin(email);
        const { keys: servers } = await serverKeysOf(deps.crypto, dto);
        const server = servers.find((key) => key.epoch === keys.opaqueEpoch);
        if (server) found = await secondExchange(deps, email, server, secret);
      } else {
        found = await firstExchange(deps.api, deps.crypto, email, secret);
      }
      if (found) return found.exportKey;
    } catch (error) {
      if (error instanceof NetworkError) throw error;
    }
    throw new SignInEndedError();
  }

  async function unlock(tokens: TokenResponse, grant = tokens.moveGrant ?? undefined): Promise<SignInStatus> {
    deps.session.tokenStore.set(tokensFromResponse(tokens, now()));
    rememberDeviceId(tokens.deviceId, { userId: tokens.userId, email });
    deps.session.signedIn({
      email,
      userId: tokens.userId,
      deviceId: tokens.deviceId,
      admin: tokens.admin,
    });
    let move: Move | undefined;
    try {
      if (!masterKey || !exportKey) throw new Error('the sign-in lost its keys');
      // The account's keys come from the server unless the caller made them a moment ago. With the
      // sealed private keys the worker also opens the exchange and signing keys, which spaces,
      // device approval and member confirmations need.
      let wrapped = wrappedRootKey;
      let sealed = sealedPrivateKeys;
      let keyVersion: number | undefined;
      let movedSince = false;
      if (grant !== undefined) move = await beginMove();
      if (!wrapped) {
        const keys = await deps.api.accountKeys();
        movedSince =
          signedWith !== undefined &&
          keys.authProtocolVersion !== undefined &&
          (keys.authProtocolVersion !== signedWith.protocol ||
            (keys.authProtocolVersion === 2 && keys.opaqueEpoch !== signedWith.epoch));
        if (movedSince) {
          const now = await exportKeyNow(keys);
          releaseHandle(exportKey);
          exportKey = now;
        }
        wrapped = decodeB64(keys.wrappedRootKey);
        keyVersion = keys.keyVersion;
        if (keys.sealedPrivateKeys) sealed = decodeB64(keys.sealedPrivateKeys);
      }
      const opts = {
        ...(keyVersion !== undefined ? { keyVersion } : {}),
        ...(sealed ? { sealedPrivateKeys: sealed } : {}),
      };
      try {
        if (secretKeyHandle) {
          if (!deps.crypto.unlockV3) throw new Error('the Secret Key crypto is unavailable');
          await deps.crypto.unlockV3(
            tokens.userId,
            wrapped,
            masterKey,
            secretKeyHandle,
            exportKey,
            opts,
          );
        } else {
          await deps.crypto.unlock(tokens.userId, wrapped, masterKey, exportKey, opts);
        }
      } catch (error) {
        // The record moved under this sign-in: not a damaged vault.
        throw movedSince ? new SignInEndedError() : error;
      }
      // `unlock` / `unlockV3` consumed masterKey and exportKey in the worker on success; wipe their
      // JS handles and clear them before `forget()` so they are not released twice.
      wipe(masterKey, exportKey);
      masterKey = exportKey = undefined;
      keyKept = false;
    } catch (error) {
      releaseHandle(move?.handle);
      deps.session.end();
      throw error;
    } finally {
      forget();
    }
    // After the sign-in, by itself, and it shows nothing.
    if (move && grant !== undefined) void moveAccount(strong(), move, grant, tokens.userId);
    deps.session.unlocked();
    return { status: 'signed-in', admin: tokens.admin };
  }

  /** What a finish answer comes to: signed in, or asked for a second step. */
  async function outcome(result: SignInResponse, grant?: string): Promise<SignInStatus> {
    if (result.status === 'signed_in' && result.tokens) return await unlock(result.tokens, grant);
    if (result.status === 'two_factor_required' && result.challenge) {
      challenge = result.challenge;
      return { status: 'second-step', methods: result.methods ?? ['totp'] };
    }
    throw new Error('the server answered the sign-in with something unexpected');
  }

  /** Sends the `opaque1` login's last message. */
  async function finish(loginStateBlob: string, finalization: Uint8Array): Promise<SignInStatus> {
    signedWith = { protocol: 1 };
    const result = await deps.api.opaqueFinish({
      email,
      loginState: loginStateBlob,
      finalization: encodeB64(finalization),
      device: deps.device({ email }),
    });
    return await outcome(result);
  }

  /** Where a combined sign-in is, which says what an error there is worth (4.7). */
  type Stage = { at: 'start' | 'finish' | 'done' };

  /** Sends a combined sign-in's last message and checks the server's proof before anything it
   * answered with is used. */
  async function finishBoth(
    server: ServerKeys,
    answered: Answered,
    stage: Stage,
    remember?: () => Promise<void>,
  ): Promise<SignInStatus> {
    const calls = strong();
    stage.at = 'finish';
    const deviceMac = await calls.crypto.signInDeviceMac(answered.session);
    const device = deps.device({ email });
    const result = await calls.api.signInFinish({
      email,
      loginState: answered.loginState,
      protocol: answered.protocol,
      ...(answered.epoch !== undefined ? { epoch: answered.epoch } : {}),
      finalization: encodeB64(answered.finalization),
      deviceMac,
      device,
    });
    stage.at = 'done';
    await checkIdentity(calls, answered, server.identityPublic, result, device.id != null);
    await remember?.();
    signedWith = { protocol: answered.protocol, ...(answered.epoch !== undefined ? { epoch: answered.epoch } : {}) };
    activeKey = server.keys[0];
    return await outcome(result, result.tokens ? moveGrantOf(result, result.tokens) : undefined);
  }

  /**
   * A combined sign-in from its prelogin on, started over where the server's answers say to (4.7);
   * `old` is the way of a server without it.
   */
  async function combined(
    address: string,
    first: Prelogin,
    attempt: (server: ServerKeys, dto: Prelogin, stage: Stage) => Promise<SignInStatus>,
    old: (dto: Prelogin) => Promise<SignInStatus>,
  ): Promise<SignInStatus> {
    let dto = first;
    let keysChanged = false;
    let missing = false;
    let again = false;
    for (;;) {
      if (!dto.stronger) return await old(dto);
      const stage: Stage = { at: 'start' };
      try {
        return await attempt(await serverKeysOf(deps.crypto, dto), dto, stage);
      } catch (error) {
        const atStart = stage.at === 'start';
        if (atStart && isApiError(error, 'sign-in-keys-changed')) {
          if (keysChanged) throw new SignInKeysChangedError();
          keysChanged = true;
        } else if (atStart && isApiError(error) && (error.status === 404 || error.status === 405)) {
          if (missing) return await old(dto);
          missing = true;
        } else if (
          stage.at === 'finish' &&
          !again &&
          // The password had proved right before the finish was sent, so a refusal means the account
          // changed since: another device moved it, or replaced its password.
          (error instanceof NetworkError || isApiError(error, 'invalid-request') || isApiError(error, 'unauthorized'))
        ) {
          again = true;
        } else {
          throw error;
        }
      }
      dto = await deps.api.prelogin(address);
    }
  }

  /**
   * Runs OPAQUE with a master key already derived. `wrapped` (with `sealed`, the sealed private
   * keys) skips asking the server for the account's keys.
   */
  async function start(
    address: string,
    key: Uint8Array,
    wrapped?: Uint8Array,
    sealed?: Uint8Array,
    twoSkd?: { opaqueKey: Uint8Array; secretKey: Uint8Array },
  ): Promise<SignInStatus> {
    forget();
    email = address;
    masterKey = key;
    authKey = twoSkd?.opaqueKey;
    secretKeyHandle = twoSkd?.secretKey;
    wrappedRootKey = wrapped;
    sealedPrivateKeys = sealed;
    const opaqueInput = authKey ?? key;
    try {
      return await combined(
        address,
        await deps.api.prelogin(address),
        async (server, _dto, stage) => {
          releaseHandle(exportKey);
          releaseHandle(sessionKey);
          exportKey = sessionKey = undefined;
          const answered = await startBoth(strong(), address, server, opaqueInput);
          if (!answered) throw new CredentialsError();
          exportKey = answered.exportKey;
          sessionKey = answered.session;
          return await finishBoth(server, answered, stage);
        },
        () => startFirst(address, opaqueInput),
      );
    } catch (error) {
      if (!challenge) forget();
      throw error;
    }
  }

  /** `opaque1` with a key already derived. */
  async function startFirst(address: string, opaqueInput: Uint8Array): Promise<SignInStatus> {
    const first = await deps.crypto.opaqueLoginStart(opaqueInput);
    loginState = first.state;
    const started = await deps.api.opaqueStart({
      email: address,
      request: encodeB64(first.request),
    });
    // A wrong password fails here, in the client, before anything more is sent: OPAQUE's
    // server proof doesn't check out. An unknown email fails the same way.
    const last = await deps.crypto
      .opaqueLoginFinish(first.state, opaqueInput, decodeB64(started.response))
      .catch(() => {
        throw new CredentialsError();
      });
    loginState = undefined;
    exportKey = last.exportKey;
    return await finish(started.loginState, last.finalization);
  }

  return {
    /**
     * Password sign-in: the server's KDF settings, the Secret Key typed or held here, then OPAQUE.
     * `shared` says the computer is a shared one, on which the key is not kept; `withoutKey` that
     * the person says the account has none.
     */
    async password(
      address: string,
      password: string,
      secretKey?: string,
      options: { shared?: boolean; withoutKey?: boolean } = {},
    ): Promise<SignInStatus> {
      forget();
      const wanted: PasswordLoginOptions = {
        ...(options.shared !== undefined ? { shared: options.shared } : {}),
        ...(options.withoutKey ? { withoutKey: 'only' as const } : {}),
      };
      /** Takes what a try made: the handles are this sign-in's to spend or release. */
      const take = (keys: DerivedPasswordKeys, used: string | undefined, exported: Uint8Array) => {
        forget();
        email = address;
        keyKept = used !== undefined;
        masterKey = keys.passwordKey;
        if (keys.secretKey) {
          authKey = keys.opaqueKey;
          secretKeyHandle = keys.secretKey;
        }
        exportKey = exported;
      };
      try {
        return await combined(
          address,
          await deps.api.prelogin(address),
          async (server, dto, stage) => {
            const tried = await tryKeys(deps, address, password, kdfOf(dto), secretKey, wanted, (secret) =>
              startBoth(strong(), address, server, secret),
            );
            take(tried.keys, tried.secretKey, tried.found.exportKey);
            sessionKey = tried.found.session;
            // The key is kept only once the server has proved who it is.
            return await finishBoth(server, tried.found, stage, tried.remember);
          },
          async (dto) => {
            const exchange = (opaqueKey: Uint8Array) => firstExchange(deps.api, deps.crypto, address, opaqueKey);
            const login = await loginWith(
              deps,
              dto,
              { protocol: 1 },
              exchange,
              address,
              password,
              secretKey,
              wanted,
            );
            take(login.keys, login.secretKey, login.exportKey);
            return await finish(login.loginState, login.finalization);
          },
        );
      } catch (error) {
        if (!challenge) forget();
        throw error;
      }
    },
    start,
    /** The second step, with the challenge the first one returned. */
    async secondStep(code: string, kind: StepCode = 'totp'): Promise<SignInStatus> {
      if (!challenge) throw new NoSignInWaiting('code');
      try {
        const tokens = await answerStep(deps.api, challenge, code, kind);
        return await unlock(tokens);
      } catch (error) {
        // An expired challenge takes no other code: what was derived for it goes now.
        const over = isApiError(error, 'challenge-expired');
        if (over || (!isApiError(error) && !(error instanceof WrongCodeError))) forget();
        throw error;
      }
    },
    /** Mails a code for the second step. */
    async sendMailedCode(): Promise<void> {
      if (!challenge) throw new NoSignInWaiting('code');
      if (!deps.api.sendEmailStep) throw new Error('the second step is unavailable');
      try {
        await deps.api.sendEmailStep({ challenge });
      } catch (error) {
        if (isApiError(error, 'challenge-expired')) forget();
        throw error;
      }
    },
    /**
     * The second step with a security key, when the first step listed `webauthn` among its
     * methods: the browser asks for the key and its answer is traded for tokens. A key that was
     * not touched (`PasskeyError`) or a refusal leaves the challenge, so it can be tried again.
     */
    async securityKey(): Promise<SignInStatus> {
      if (!challenge) throw new NoSignInWaiting('key');
      const assert = deps.assert ?? assertWithPasskey;
      try {
        const options = await deps.securityKey.options(challenge);
        const credential = await assert(options);
        const tokens = await deps.securityKey.verify({ challenge, credential });
        return await unlock(tokens);
      } catch (error) {
        // The challenge survives a refusal, a closed prompt or a dropped connection: the key can be
        // tried again. Anything else ends the sign-in.
        const over = isApiError(error, 'challenge-expired');
        if (over || (!isApiError(error) && !(error instanceof PasskeyError) && !(error instanceof NetworkError))) forget();
        if (isApiError(error) && error.status === 401 && !isDeviceProofRefusal(error)) {
          throw new SecurityKeyRejectedError();
        }
        throw error;
      }
    },
    /** Gives up on a sign-in that stopped at its second step. */
    abandon(): void {
      // No session began, so none will end and drop the Secret Key this page holds: on a shared
      // computer the next person in this tab would need none.
      if (keyKept && deps.session.getState().status === 'signed-out') {
        keyKept = false;
        void (deps.secretKeys ?? browserSecretKeys).signedOut();
      }
      forget();
    },
  };
}

export type SignIn = ReturnType<typeof createSignIn>;
