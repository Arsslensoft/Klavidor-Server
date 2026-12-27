// The OPAQUE sign-in, start to unlocked vault. Pure of React so it can be tested with fakes.
//
// Secrets (the master key, the Secret Key's handle, and OPAQUE's export key) live in the closure
// only until the vault is open, then are overwritten. They are handles for the crypto worker, not
// the keys themselves.
//
// Whether an account's password goes with a Secret Key is decided here, by what this browser holds
// or was given, never by what the server answers.
import { type Api, tokensFromResponse } from '@/api/client';
import { NetworkError, isApiError } from '@/api/errors';
import type { SecurityKeyStepApi } from '@/api/passkeys';
import type { DeviceDto, TokenResponse } from '@/api/types';
import type { Session } from '@/app/session';
import { type SecretKeyStore, secretKeys as browserSecretKeys } from '@/features/secretKey/store';
import { readSecretKeyInput } from '@/features/secretKey/text';
import type { CryptoPort, OpaqueState } from '@/crypto-port';
import { decodeB64, encodeB64, wipe } from '@/lib/b64url';
import { type DeviceAccount, rememberDeviceId } from '@/lib/device';
import { CredentialsError, SecretKeyInvalidError, SecretKeyRequiredError, WrongCodeError } from '@/lib/errors';
import { PasskeyError, SecurityKeyRejectedError, assertWithPasskey } from '@/lib/passkey';
import { unsureNotes } from '@/lib/unsureNotes';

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

const kdfOf = (dto: Awaited<ReturnType<Api['prelogin']>>): KdfParameters => ({
  memoryKib: dto.memoryKib,
  iterations: dto.iterations,
  parallelism: dto.parallelism,
  salt: decodeB64(dto.salt),
});

/** A password the server's record answered to: the login's last message, not sent yet. */
export interface PasswordLogin {
  loginState: string;
  finalization: Uint8Array;
  /** The handle is the caller's to use or release, as are those of `keys`. */
  exportKey: Uint8Array;
  keys: DerivedPasswordKeys;
  /** The Secret Key's text that answered; none for the password alone. */
  secretKey?: string;
}

export type PasswordLoginDeps = PasswordDeps & {
  api: PreloginApi & Pick<Api, 'opaqueStart'>;
  crypto: PasswordKeyCrypto & Pick<CryptoPort, 'opaqueLoginStart' | 'opaqueLoginFinish'>;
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

/**
 * Runs OPAQUE for a typed password up to its last message, with the Secret Key that the server's
 * record answers to. A wrong one fails here, in the client: the server's proof doesn't check out.
 * The key that did is kept; with no key left to try the password, or the key, is wrong.
 */
export async function passwordLogin(
  deps: PasswordLoginDeps,
  email: string,
  password: string,
  typed?: string,
  options: PasswordLoginOptions = {},
): Promise<PasswordLogin> {
  const store = deps.secretKeys ?? browserSecretKeys;
  const dto = await deps.api.prelogin(email);
  const kdf = kdfOf(dto);
  let { from, candidates } = await secretKeyCandidates(store, email, typed);
  if (options.withoutKey && (await store.find(email)).mayBeWithout) {
    if (options.withoutKey === 'only') [from, candidates] = ['none', [undefined]];
    else if (!candidates.includes(undefined)) candidates = [...candidates, undefined];
  }
  if (candidates.length === 0) throw new SecretKeyRequiredError();
  if (from === 'typed') await checkSecretKey(deps.crypto, candidates[0]);
  const drop = (handle: Uint8Array | OpaqueState | undefined) => {
    if (handle === undefined) return;
    void deps.crypto.release?.(handle instanceof Uint8Array ? handle.slice() : handle).catch(() => undefined);
  };
  const passwordKey = await deps.crypto.masterKey(password.normalize('NFC'), kdf);
  let spent = false;
  try {
    for (const candidate of candidates) {
      const two = candidate === undefined ? undefined : await withSecretKey(deps.crypto, passwordKey, candidate, kdf.salt);
      const opaqueKey = two?.opaqueKey ?? passwordKey;
      let state: OpaqueState | undefined;
      try {
        const first = await deps.crypto.opaqueLoginStart(opaqueKey);
        state = first.state;
        const started = await deps.api.opaqueStart({ email, request: encodeB64(first.request) });
        // A wrong password fails here before anything more is sent. An unknown email fails the same way.
        const last = await deps.crypto
          .opaqueLoginFinish(first.state, opaqueKey, decodeB64(started.response))
          .catch(() => undefined);
        if (!last) continue;
        state = undefined;
        if (options.shared !== undefined) await store.setShared(email, options.shared);
        if (candidate === undefined) await store.settle(email);
        else {
          const held = await store.find(email);
          if (candidate === held.pending || held.earlier?.includes(candidate)) unsureNotes.proven(email);
          await store.confirm(email, candidate);
        }
        spent = true;
        return {
          loginState: started.loginState,
          finalization: last.finalization,
          exportKey: last.exportKey,
          keys: { passwordKey, opaqueKey, ...(two ? { secretKey: two.secretKey } : {}) },
          ...(candidate !== undefined ? { secretKey: candidate } : {}),
        };
      } finally {
        drop(state);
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

export interface SignInDeps {
  api: Pick<Api, 'prelogin' | 'opaqueStart' | 'opaqueFinish' | 'twoFactor' | 'accountKeys'> &
    Partial<Pick<Api, 'sendEmailStep' | 'emailStep' | 'recoveryStep'>>;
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
    >;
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
    wipe(authKey, secretKeyHandle, masterKey, exportKey);
    loginState = authKey = secretKeyHandle = masterKey = exportKey = undefined;
    wrappedRootKey = sealedPrivateKeys = undefined;
    challenge = undefined;
  }

  async function unlock(tokens: TokenResponse): Promise<SignInStatus> {
    deps.session.tokenStore.set(tokensFromResponse(tokens, now()));
    rememberDeviceId(tokens.deviceId, { userId: tokens.userId, email });
    deps.session.signedIn({
      email,
      userId: tokens.userId,
      deviceId: tokens.deviceId,
      admin: tokens.admin,
    });
    try {
      if (!masterKey || !exportKey) throw new Error('the sign-in lost its keys');
      // The account's keys come from the server unless the caller made them a moment ago. With the
      // sealed private keys the worker also opens the exchange and signing keys, which spaces,
      // device approval and member confirmations need.
      let wrapped = wrappedRootKey;
      let sealed = sealedPrivateKeys;
      let keyVersion: number | undefined;
      if (!wrapped) {
        const keys = await deps.api.accountKeys();
        wrapped = decodeB64(keys.wrappedRootKey);
        keyVersion = keys.keyVersion;
        if (keys.sealedPrivateKeys) sealed = decodeB64(keys.sealedPrivateKeys);
      }
      const opts = {
        ...(keyVersion !== undefined ? { keyVersion } : {}),
        ...(sealed ? { sealedPrivateKeys: sealed } : {}),
      };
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
      // `unlock` / `unlockV3` consumed masterKey and exportKey in the worker on success; wipe their
      // JS handles and clear them before `forget()` so they are not released twice.
      wipe(masterKey, exportKey);
      masterKey = exportKey = undefined;
      keyKept = false;
    } catch (error) {
      deps.session.end();
      throw error;
    } finally {
      forget();
    }
    deps.session.unlocked();
    return { status: 'signed-in', admin: tokens.admin };
  }

  /** Sends the login's last message: signed in, or asked for a second step. */
  async function finish(loginStateBlob: string, finalization: Uint8Array): Promise<SignInStatus> {
    const result = await deps.api.opaqueFinish({
      email,
      loginState: loginStateBlob,
      finalization: encodeB64(finalization),
      device: deps.device({ email }),
    });
    if (result.status === 'signed_in' && result.tokens) return await unlock(result.tokens);
    if (result.status === 'two_factor_required' && result.challenge) {
      challenge = result.challenge;
      return { status: 'second-step', methods: result.methods ?? ['totp'] };
    }
    throw new Error('the server answered the sign-in with something unexpected');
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
    } catch (error) {
      if (!challenge) forget();
      throw error;
    }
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
      const login = await passwordLogin(deps, address, password, secretKey, {
        ...(options.shared !== undefined ? { shared: options.shared } : {}),
        ...(options.withoutKey ? { withoutKey: 'only' as const } : {}),
      });
      email = address;
      keyKept = login.secretKey !== undefined;
      masterKey = login.keys.passwordKey;
      if (login.keys.secretKey) {
        authKey = login.keys.opaqueKey;
        secretKeyHandle = login.keys.secretKey;
      }
      exportKey = login.exportKey;
      try {
        return await finish(login.loginState, login.finalization);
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
        if (isApiError(error) && error.status === 401) throw new SecurityKeyRejectedError();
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
