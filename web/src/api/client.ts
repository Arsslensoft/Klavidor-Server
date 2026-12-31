// The /kem/v1 client. Hand-written for the routes the server has today (see
// crates/kemlock-api-kem/src/routes); src/api/types.ts holds the wire shapes and
// src/api/wire.check.ts ties them to the generated OpenAPI types.
//
// Every authenticated call carries `Authorization: DPoP <token>` and a proof from the crypto
// worker, whose key the token is bound to. The server's DPoP nonce is remembered from every
// response and retried once on `use-dpop-nonce`; an expired access token is refreshed once.
import type { CryptoApi } from '@/crypto/types';
import {
  CLIENT_FEATURES,
  clientFeatures,
  noteServerFeatures,
  serverTakesFeatures,
  withoutClientFeatures,
} from '@/lib/clientFeatures';
import { DEVICE_PROOF_FEATURE, deviceAsk, startsSignIn } from './deviceProof';
import { ApiError, DeviceKeyBusyError, NetworkError, SessionRenewedError } from './errors';
import type { Proof } from './twoStep';
import type {
  AccountKeysResponse,
  BatchRequest,
  BatchResponse,
  ConfigResponse,
  ItemDto,
  KdfDto,
  MethodsResponse,
  MoveCommitRequest,
  MoveProveRequest,
  MoveProveResponse,
  MoveStartRequest,
  MoveStartResponse,
  OpaqueFinishRequest,
  OpaqueStartRequest,
  OpaqueStartResponse,
  PreloginResponse,
  ProblemBody,
  RegisterFinishRequest,
  RegisterFinishResponse,
  RegisterStartRequest,
  RegisterStartResponse,
  RegisterStart2Request,
  RegisterStart2Response,
  SetupVerifyResponse,
  SignInFinishRequest,
  SignInResponse,
  SignInStartRequest,
  SignInStartResponse,
  SyncResponse,
  TokenResponse,
  TotpEnrolResponse,
  TwoFactorRequest,
} from './types';

const BASE = '/kem/v1';
/** The `opaque2` sign-in's routes. */
const V2 = '/kem/v2';

/** What a password is derived with, and, where the server offers the combined sign-in
 * (`signIn: 2`), its whole prelogin answer. */
export type Prelogin = KdfDto & { stronger?: PreloginResponse };

/**
 * The server basics `POST /setup/finish` takes. The address is only recorded (the server's
 * `KEMLOCK_DOMAIN` is configuration); the file folder is not sent.
 */
export interface SetupBasicsBody {
  join: 'invite' | 'domains' | 'anyone';
  joinDomains: string;
  mailHost: string;
  mailPort: string;
  mailSecurity: 'starttls' | 'tls';
  mailFrom: string;
  mailUser: string;
  address: string;
  backups: boolean;
  backupEvery: 'night' | 'six-hours';
  backupKeep: '7' | '14' | '30';
  backupRecipient: string;
}

export interface Tokens {
  access: string;
  refresh: string;
  /** Milliseconds since the epoch. */
  accessExpiresAt: number;
  refreshExpiresAt: number;
  /** The hash of the second device key the server last answered this session's tokens to. */
  secondKey?: string;
}

export interface TokenStore {
  get(): Tokens | undefined;
  set(tokens: Tokens): void;
  clear(): void;
}

export interface ApiDeps {
  /** The page's origin, which is what a DPoP proof's `htu` names. */
  origin: string;
  tokens: TokenStore;
  /** Signs a DPoP proof (RFC 9449); the crypto client's `dpopProof`. */
  dpop: (htm: string, htu: string, nonce?: string, accessToken?: string) => Promise<string>;
  fetch?: typeof fetch;
  now?: () => number;
  /** Waits between the tries of a renewal, and for the server's request limit to end. */
  wait?: (ms: number) => Promise<void>;
  /** What a renewal says this client supports; `CLIENT_FEATURES` when left out. */
  clientFeatures?: readonly string[];
  /** Called when the refresh token no longer works: the person has to sign in again. */
  onSessionEnded?: () => void;
  /** The second device key (docs/crypto.md, "Device proofs"); without it no proof is sent. */
  device?: DeviceKeys;
  /** What became of the second key, for the page to say. */
  onDeviceProof?: (state: DeviceProofState) => void;
}

/** The crypto client's `dpopSign`, `dpopForSignIn` and `dpopRetire`. */
export interface DeviceKeys {
  sign: CryptoApi['dpopSign'];
  forSignIn: () => Promise<void>;
  retire: (hash?: string) => Promise<void>;
}

/**
 * `refused`: the server doesn't accept this browser's second key. `busy` and `stuck`: it couldn't
 * be used, once or again and again. `lost`: it is gone, and the session with it. `ok`: it signed.
 */
export type DeviceProofState = 'ok' | 'refused' | 'busy' | 'stuck' | 'lost';

export type Mode = 'public' | 'proof' | 'auth';

/** A call the feature modules make through `api.request`: authenticated unless it says otherwise. */
export type FeatureCall = Omit<Call, 'mode'> & { mode?: Mode };

export interface Call {
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  path: string;
  mode: Mode;
  query?: Record<string, string | number | undefined>;
  body?: unknown;
  headers?: Record<string, string>;
  /** Gives up after this long, as a network error. Without it the browser decides. */
  timeoutMs?: number;
  /** A 304 is an answer, not an error (sync). */
  allowNotModified?: boolean;
  /** With a renewal: the session whose refresh token is sent. */
  renews?: Tokens;
}

export type Precondition = { ifMatch: number } | { ifNoneMatch: true };

export interface PutResult {
  item: ItemDto;
  etag: string | null;
}

export type SyncResult =
  | { notModified: true; cursor: string | null }
  | { notModified: false; page: SyncResponse };

/** The second key each answered set of tokens was proven with. */
const provenBy = new WeakMap<object, string>();

function noteSecondKey(body: unknown, hash: string): void {
  if (typeof body !== 'object' || body === null) return;
  const { tokens } = body as { tokens?: unknown };
  provenBy.set(typeof tokens === 'object' && tokens !== null ? tokens : body, hash);
}

export function tokensFromResponse(response: TokenResponse, now: number): Tokens {
  const secondKey = provenBy.get(response);
  return {
    ...(secondKey === undefined ? {} : { secondKey }),
    access: response.accessToken,
    refresh: response.refreshToken,
    accessExpiresAt: now + response.expiresIn * 1000,
    refreshExpiresAt: now + response.refreshExpiresIn * 1000,
  };
}

/**
 * Tokens handed out for the same device with no proof asked (a new password, replaced keys): the
 * server still knows the second key it knew.
 */
export function renewedTokens(response: TokenResponse, now: number, held: Tokens | undefined): Tokens {
  const secondKey = held?.secondKey;
  return { ...tokensFromResponse(response, now), ...(secondKey === undefined ? {} : { secondKey }) };
}

/**
 * How long a call may take that is made while the account's keys are held (local/gate.ts): another
 * tab's unlock waits for it, so it must end.
 */
export const KEYED_CALL_MS = 30_000;

/** How long a page of a sync may take: one that never answers would hold back every sync after it. */
export const SYNC_CALL_MS = 60_000;

/** How long to wait before each further try of a renewal that got no answer or a server error. */
const RENEW_AGAIN_MS = [500, 2_000];

/** Refusals of the second key's proof after which the session and its token stay good. */
const SESSION_GOES_ON = new Set(['device-proof-required', 'device-proof-invalid']);

/** After this many requests in a row that the second key couldn't sign, the person is told so. */
const BUSY_LIMIT = 5;

/** What one request has done about the second key: each repeat happens at most once. */
interface Proving {
  /** The hash of the key whose signature went with the last try. */
  sent?: string;
  /** The server refused the member: the request goes without. */
  off?: boolean;
  refused?: boolean;
  /** The server asked for the proof that had not been sent. */
  required?: boolean;
  signedAgain?: boolean;
  /** The session the request was begun for: no other is ended over its second key. */
  of?: Tokens;
}

const ONE_SHOT_BODY_KEYS = new Set(['loginState', 'proof', 'code', 'credential']);

function isInvalidTokenResponse(res: Response): boolean {
  const header = res.headers.get('WWW-Authenticate');
  return header !== null && header.toLowerCase().includes('error="invalid_token"');
}

function hasOneShotBody(body: unknown): boolean {
  if (!body || typeof body !== 'object' || body instanceof Uint8Array || Array.isArray(body)) {
    return false;
  }
  return Object.entries(body).some(
    ([key, value]) => value !== undefined && ONE_SHOT_BODY_KEYS.has(key),
  );
}

/** The longest a call waits by itself for the server's request limit to end, and how often. */
const LIMIT_WAIT_SECONDS = 20;
const LIMIT_TRIES = 2;

/**
 * Seconds to wait before sending `call` again, or undefined where the person is to be told. The
 * server refuses a device that has made too many requests in a minute before it does anything with
 * the request, so what is read, and an item or a list that is written, can be sent again as it is.
 * Anything else may be a limit on guesses or on mail, which nothing here may use up.
 */
function limitWait(call: Call, error: ApiError): number | undefined {
  if (call.mode !== 'auth' || error.status !== 429 || error.slug !== 'rate-limited') return undefined;
  if (call.method !== 'GET') {
    if (!/^\/kem\/v1\/(items:batch$|items\/|manifests\/)/.test(call.path) || hasOneShotBody(call.body)) return undefined;
    // A write with a time limit of its own is made while something waits for it: it is not drawn out.
    if (call.timeoutMs !== undefined) return undefined;
  }
  const seconds = error.retryAfter;
  return seconds !== undefined && seconds <= LIMIT_WAIT_SECONDS ? seconds : undefined;
}

async function readProblem(res: Response): Promise<ApiError> {
  let problem: ProblemBody | undefined;
  try {
    const parsed: unknown = await res.json();
    if (parsed && typeof parsed === 'object' && 'type' in parsed) problem = parsed as ProblemBody;
  } catch {
    // Not JSON: a proxy's error page. The status is all there is.
  }
  return new ApiError(res.status, problem);
}

export function createApi(deps: ApiDeps) {
  const doFetch = deps.fetch ?? ((...args: Parameters<typeof fetch>) => fetch(...args));
  const now = deps.now ?? (() => Date.now());
  const wait = deps.wait ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  let nonce: string | undefined;
  let refreshing: Promise<Tokens> | undefined;
  /** The first tokens of the session that renewed ones belong to. */
  const sessions = new WeakMap<Tokens, Tokens>();
  const sessionOf = (tokens: Tokens | undefined) => (tokens ? (sessions.get(tokens) ?? tokens) : undefined);
  /** Whether the server lists `device-proof-2`; undefined before its config was read. */
  let proofListed: boolean | undefined;
  let busyInARow = 0;
  const sentBy = new WeakMap<Response, string>();
  /** Key replacements and password changes at work (`holdSession`): meanwhile a refused renewal ends nothing. */
  let held = 0;

  function end(): void {
    if (held > 0) return;
    deps.tokens.clear();
    deps.onSessionEnded?.();
  }

  /** The session cannot go on with the second key it had: the keys go, and it ends. */
  async function keyLost(hash: string | undefined): Promise<void> {
    await deps.device?.retire(hash).catch(() => undefined);
    deps.onDeviceProof?.('lost');
    end();
  }

  /** The DPoP proof of a request and, where it takes one, its body with the second key's proof. */
  async function prove(
    call: Call,
    htu: string,
    access: string | undefined,
    proving: Proving,
  ): Promise<{ proof: string; body: unknown }> {
    proving.sent = undefined;
    const ask = deps.device && proofListed && !proving.off ? deviceAsk(call.method, call.path, call.body) : undefined;
    if (!deps.device || !ask) {
      const token: [string?] = access === undefined ? [] : [access];
      return { proof: await deps.dpop(call.method, htu, nonce, ...token), body: call.body };
    }
    const enrolled =
      ask.purpose === 2 ? call.renews?.secondKey : ask.purpose === 4 ? deps.tokens.get()?.secondKey : undefined;
    const { proof, device } = await deps.device.sign(call.method, htu, nonce, access, {
      ...ask,
      ...(enrolled === undefined ? {} : { enrolled }),
      ...(proving.required ? { required: true } : {}),
    });
    if (device.status === 'signed') {
      busyInARow = 0;
      proving.sent = device.hash;
      const deviceProof = { publicKey: device.publicKey, signature: device.signature };
      return { proof, body: { ...(call.body as object), deviceProof } };
    }
    // A sign-in compares with nothing, so it goes without rather than not at all.
    if (ask.purpose !== 1 && device.status === 'busy') {
      busyInARow += 1;
      deps.onDeviceProof?.(busyInARow < BUSY_LIMIT ? 'busy' : 'stuck');
      throw new DeviceKeyBusyError();
    }
    if (ask.purpose !== 1 && device.status === 'lost') {
      // Another sign-in's tokens may be here by now: they are not ended over the key of these.
      if (deps.tokens.get() === proving.of) await keyLost(enrolled);
      throw new ApiError(401, undefined, 'The session has ended');
    }
    return { proof, body: call.body };
  }

  /** Whether a request refused over the second key is to be made again. */
  async function againAfterRefusal(call: Call, slug: string, proving: Proving): Promise<boolean> {
    if (!deps.device) return false;
    const purpose = deviceAsk(call.method, call.path, call.body)?.purpose;
    if (slug === 'device-proof-required') {
      if (proving.sent === undefined && !proving.required && !proving.refused) {
        proving.required = true;
        // A config that can't be read is what failed here, not the key.
        await readConfig();
        if (proofListed) return true;
      }
      deps.onDeviceProof?.('refused');
    } else if (slug === 'device-proof-invalid' && proving.sent !== undefined) {
      if (!proving.signedAgain) {
        proving.signedAgain = true;
        return true;
      }
      // During a sign-in the screen that made the request says so, and the pair that signed goes: a
      // sign-in would keep it, and the next try would be refused the same way.
      if (purpose === 1) await deps.device.retire(proving.sent).catch(() => undefined);
      else deps.onDeviceProof?.('refused');
    } else if (slug === 'device-proof-mismatch' && proving.sent !== undefined && purpose !== 1) {
      // Another sign-in's tokens are here by now: they are not ended over this one's key.
      if (deps.tokens.get() === proving.of) await keyLost(proving.sent);
    }
    return false;
  }

  /** `bearer` is an access token sent in place of the session's, with a proof bound to it. */
  async function once(call: Call, bearer?: string, proving: Proving = {}): Promise<Response> {
    const htu = `${deps.origin}${call.path}`;
    const headers: Record<string, string> = {
      Accept: 'application/json',
      // The answers this client reads beyond the ones every client does: a refused proof told apart
      // from a bad request or a session that is over. An older server ignores it.
      'x-kemlock-answers': 'proof-refused',
      ...call.headers,
    };
    // A Uint8Array goes as it is (a file Send's bytes); anything else is JSON.
    const binary = call.body instanceof Uint8Array;
    if (call.body !== undefined && !binary) headers['Content-Type'] = 'application/json';
    let access = bearer;
    if (call.mode === 'auth') {
      const tokens = deps.tokens.get();
      if (!tokens) throw new ApiError(401, undefined, 'Not signed in');
      access = tokens.access;
    }
    if (access !== undefined) headers['Authorization'] = `DPoP ${access}`;
    let body = call.body;
    if (call.mode !== 'public' || access !== undefined) {
      const proven = await prove(call, htu, access, proving);
      headers['DPoP'] = proven.proof;
      body = proven.body;
    }
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(call.query ?? {})) {
      if (value !== undefined) query.set(key, String(value));
    }
    const search = query.toString();
    const url = `${call.path}${search ? `?${search}` : ''}`;
    let res: Response;
    try {
      res = await doFetch(url, {
        method: call.method,
        headers,
        body: body === undefined ? undefined : binary ? (body as BodyInit) : JSON.stringify(body),
        cache: 'no-store',
        credentials: 'same-origin',
        referrerPolicy: 'no-referrer',
        ...(call.timeoutMs === undefined ? {} : { signal: AbortSignal.timeout(call.timeoutMs) }),
      });
    } catch (cause) {
      throw new NetworkError(cause);
    }
    nonce = res.headers.get('DPoP-Nonce') ?? nonce;
    if (res.ok && proving.sent !== undefined) {
      sentBy.set(res, proving.sent);
      deps.onDeviceProof?.('ok');
    }
    return res;
  }

  /**
   * Asks for new tokens. A lost answer or a server error is tried again with the same token: the
   * server answers a used token while its successor was never used, and the old one is kept here
   * until the new one is saved.
   */
  async function renewal(current: Tokens): Promise<Response> {
    const names = deps.clientFeatures ?? CLIENT_FEATURES;
    // An empty list says what no member says, so it isn't worth a config read of its own.
    if (names.length > 0 && serverTakesFeatures() === undefined) await readConfig().catch(() => undefined);
    for (let attempt = 0; ; attempt += 1) {
      try {
        return await run({
          method: 'POST',
          path: `${BASE}/auth/token`,
          mode: 'proof',
          body: { grantType: 'refresh_token', refreshToken: current.refresh, ...clientFeatures(names) },
          // Such a call may be the one that renews, and waits for this.
          timeoutMs: KEYED_CALL_MS,
          renews: current,
        });
      } catch (error) {
        const pause = RENEW_AGAIN_MS[attempt];
        const lost = error instanceof NetworkError || (error instanceof ApiError && error.status >= 500);
        if (!lost || pause === undefined) throw error;
        await wait(pause);
        // Signed out or signed in anew meanwhile.
        if (deps.tokens.get() !== current) throw error;
      }
    }
  }

  async function refresh(): Promise<Tokens> {
    refreshing ??= (async () => {
      const current = deps.tokens.get();
      if (!current || current.refreshExpiresAt <= now()) {
        if (deps.tokens.get() === current) end();
        throw new ApiError(401, undefined, 'The session has ended');
      }
      try {
        const res = await renewal(current);
        const tokens = tokensFromResponse((await res.json()) as TokenResponse, now());
        // Renewed without a proof, the session still has the key the server knows.
        const secondKey = sentBy.get(res) ?? current.secondKey;
        if (secondKey !== undefined) tokens.secondKey = secondKey;
        // If another session replaced or cleared the tokens while this refresh was in flight,
        // never clobber the newer session with stale tokens.
        if (deps.tokens.get() !== current) {
          throw new ApiError(401, undefined, 'The session has ended');
        }
        // Renewed tokens are the same session's.
        sessions.set(tokens, sessions.get(current) ?? current);
        deps.tokens.set(tokens);
        // With a proof or without one, nothing is wrong with the second key any more.
        busyInARow = 0;
        deps.onDeviceProof?.('ok');
        return tokens;
      } catch (error) {
        if (
          error instanceof ApiError &&
          error.status === 401 &&
          !SESSION_GOES_ON.has(error.slug) &&
          deps.tokens.get() === current
        ) {
          end();
        }
        throw error;
      }
    })().finally(() => {
      refreshing = undefined;
    });
    return refreshing;
  }

  /** `once`, plus the nonce retry, the request limit's wait and (for authenticated calls) one token refresh. */
  async function run(call: Call): Promise<Response> {
    if (call.mode === 'auth') {
      const tokens = deps.tokens.get();
      if (tokens && tokens.accessExpiresAt - now() < 15_000) await refresh();
    }
    if (deps.device && startsSignIn(call.path, deps.tokens.get() !== undefined)) {
      await deps.device.forSignIn().catch(() => undefined);
    }
    // Read before the config is: a sign-in may replace the session meanwhile.
    const proving: Proving = { of: call.renews ?? deps.tokens.get() };
    const asked =
      deps.device && proofListed === undefined ? deviceAsk(call.method, call.path, call.body) : undefined;
    if (asked) {
      const read = readConfig();
      // A sign-in compares with nothing, so it can go without one; the rest wait until it is read.
      await (asked.purpose === 1 ? read.catch(() => undefined) : read);
    }
    let refreshed = false;
    let nonceRetried = false;
    let limited = 0;
    for (;;) {
      const res = await once(call, undefined, proving);
      if (res.ok || (call.allowNotModified && res.status === 304)) return res;
      const error = await readProblem(res);
      if (error.slug === 'use-dpop-nonce' && call.mode !== 'public' && !nonceRetried) {
        nonceRetried = true;
        continue;
      }
      // A server rolled back to a release without `deviceProof` refuses the member: the config is
      // read again, and the request goes once more without it.
      if (proving.sent !== undefined && !proving.refused && error.status === 400 && error.slug === 'invalid-request') {
        proving.refused = true;
        proving.off = true;
        await readConfig().catch(() => undefined);
        const plain = serverTakesFeatures() === false ? withoutClientFeatures(call.body) : undefined;
        if (plain) call = { ...call, body: plain };
        continue;
      }
      if (error.status === 401 && (await againAfterRefusal(call, error.slug, proving))) continue;
      // A server rolled back to a release that does not know `clientFeatures` refuses the member:
      // its config is read again, and the call goes once more without it.
      if (error.status === 400) {
        const plain = withoutClientFeatures(call.body);
        if (plain && (await stoppedTakingFeatures())) {
          call = { ...call, body: plain };
          continue;
        }
      }
      const pause = limitWait(call, error);
      if (pause !== undefined && limited < LIMIT_TRIES) {
        limited += 1;
        const session = sessionOf(deps.tokens.get());
        await wait(pause * 1000);
        // Signed out meanwhile, or signed in anew: nothing of the old session is sent.
        if (session === undefined || sessionOf(deps.tokens.get()) !== session) throw error;
        continue;
      }
      // Renew only when the server refuses the access token via
      // WWW-Authenticate: DPoP error="invalid_token", and replay the call unless its body
      // carries a one-shot proof or challenge (loginState, proof, code, credential). A device
      // signed out from elsewhere is told `session-ended`: the refresh, refused too, ends it here.
      if (
        call.mode === 'auth' &&
        error.status === 401 &&
        (error.slug === 'unauthorized' || error.slug === 'session-ended') &&
        isInvalidTokenResponse(res) &&
        !refreshed &&
        deps.tokens.get()
      ) {
        refreshed = true;
        proving.of = await refresh();
        // The proof is not sent twice: the person is asked to try again with a new one.
        if (hasOneShotBody(call.body)) throw new SessionRenewedError();
        continue;
      }
      throw error;
    }
  }

  async function json<T>(call: Call): Promise<T> {
    const res = await run(call);
    const body = (await res.json()) as T;
    const secondKey = sentBy.get(res);
    if (secondKey !== undefined) noteSecondKey(body, secondKey);
    return body;
  }

  async function readConfig(query = ''): Promise<ConfigResponse> {
    const config = await json<ConfigResponse>({
      method: 'GET',
      path: `${BASE}/config${query}`,
      mode: 'public',
      // A renewal waits for it, and what waits for the renewal with it.
      timeoutMs: KEYED_CALL_MS,
    });
    noteServerFeatures(config.features);
    proofListed = config.features?.includes(DEVICE_PROOF_FEATURE) ?? false;
    return config;
  }

  /** Reads the config again: true when it no longer lists `client-features`. */
  async function stoppedTakingFeatures(): Promise<boolean> {
    try {
      await readConfig();
    } catch {
      return false;
    }
    return serverTakesFeatures() === false;
  }

  async function none(call: Call): Promise<void> {
    await run(call);
  }

  const methodsFor = (email: string) =>
    json<MethodsResponse>({
      method: 'POST',
      path: `${BASE}/auth/methods`,
      mode: 'public',
      body: { email },
    });

  /**
   * Opens the socket that says when something changed. A page can't set headers on a WebSocket, so
   * the token and its proof go as subprotocols, which the server reads as those headers.
   */
  async function live(): Promise<WebSocket> {
    const held = deps.tokens.get();
    if (held && held.accessExpiresAt - now() < 15_000) await refresh();
    const tokens = deps.tokens.get();
    if (!tokens) throw new ApiError(401, undefined, 'Not signed in');
    const url = `${deps.origin}${BASE}/live`;
    const proof = await deps.dpop('GET', url, nonce, tokens.access);
    return new WebSocket(url.replace(/^http/, 'ws'), [
      'kemlock-live',
      `kemlock-access.${tokens.access}`,
      `kemlock-proof.${proof}`,
    ]);
  }

  return {
    live,
    /**
     * The generic calls the feature modules (spaces, devices, Send, the admin console) build their
     * own clients on: `request` reads a JSON answer, `send` ignores the body (a 204), `raw` hands
     * back the Response (a file). Every one carries the DPoP proof and the refresh described above.
     */
    /**
     * For a step that ends this session's tokens and hands out others (a key replacement, a new password):
     * until the returned function is called, a refused renewal does not end the session. Calls
     * still fail meanwhile. A session that really ended is found by the next call after.
     */
    holdSession(): () => void {
      held += 1;
      let done = false;
      return () => {
        if (!done) held -= 1;
        done = true;
      };
    },

    request: <T>(call: FeatureCall) => json<T>({ mode: 'auth', ...call }),
    send: (call: FeatureCall) => none({ mode: 'auth', ...call }),
    raw: (call: FeatureCall) => run({ mode: 'auth', ...call }),

    /** What a client reads before signing in. */
    config: () => readConfig(),
    /** The same, with the servers of one vault (`space:<uuid>`), when it is federated. */
    vaultConfig: (vault: string) => readConfig(`?vault=${encodeURIComponent(vault)}`),

    /** Trades the setup code from the server's log for a grant to register the first admin. */
    setupVerify: (code: string) =>
      json<SetupVerifyResponse>({
        method: 'POST',
        path: `${BASE}/setup/verify`,
        mode: 'public',
        body: { code },
      }),
    /**
     * Closes setup, for an admin who has confirmed a two-step method. The server basics (who may
     * join, the outgoing mail) go with it and are saved as the admin Settings; the server checks
     * them first, so a bad value leaves setup open.
     */
    setupFinish: (basics?: SetupBasicsBody) =>
      none({
        method: 'POST',
        path: `${BASE}/setup/finish`,
        mode: 'auth',
        ...(basics ? { body: { basics } } : {}),
      }),

    /** The account's KDF settings, with the whole answer beside them where the server offers the
     * combined sign-in. */
    prelogin: async (email: string): Promise<Prelogin> => {
      const dto = await json<PreloginResponse>({
        method: 'POST',
        path: `${BASE}/auth/prelogin`,
        mode: 'public',
        body: { email },
      });
      return dto.signIn === 2 ? { ...dto.kdf, stronger: dto } : dto.kdf;
    },

    preloginInfo: (email: string): Promise<PreloginResponse> =>
      json<PreloginResponse>({
        method: 'POST',
        path: `${BASE}/auth/prelogin`,
        mode: 'public',
        body: { email },
      }),
    methods: async (email: string): Promise<string[]> => (await methodsFor(email)).methods,
    /** The ways in for an email, with the single sign-on provider's name when there is one. */
    methodsInfo: (email: string): Promise<MethodsResponse> => methodsFor(email),

    registerStart: (body: RegisterStartRequest) =>
      json<RegisterStartResponse>({
        method: 'POST',
        path: `${BASE}/accounts/register/start`,
        mode: 'public',
        body,
      }),
    registerFinish: (body: RegisterFinishRequest) =>
      json<RegisterFinishResponse>({
        method: 'POST',
        path: `${BASE}/accounts/register/finish`,
        mode: 'public',
        body,
      }),

    /** A sign-in with both protocols' first messages at once (docs/opaque2-pq-spec.md, 4.4). */
    signInStart: (body: SignInStartRequest) =>
      json<SignInStartResponse>({
        method: 'POST',
        path: `${V2}/auth/sign-in/start`,
        mode: 'proof',
        body,
      }),
    signInFinish: (body: SignInFinishRequest) =>
      json<SignInResponse>({
        method: 'POST',
        path: `${V2}/auth/sign-in/finish`,
        mode: 'proof',
        body,
      }),
    /**
     * Signs out the session a sign-in was handed, without ever keeping its tokens: the server did
     * not prove who it is. One try.
     */
    dropSession: async (tokens: TokenResponse): Promise<void> => {
      await once(
        { method: 'POST', path: `${BASE}/auth/sign-out`, mode: 'proof' },
        tokens.accessToken,
      );
    },
    /** A re-check with `opaque2`, for a signed-in account that is on it. */
    loginStart2: (body: { email: string; request: string }) =>
      json<{ loginState: string; response: string }>({
        method: 'POST',
        path: `${V2}/auth/login/start`,
        mode: 'proof',
        body,
      }),
    /** The protocol and epoch of the signed-in account's password record, read anew. */
    accountProtocol: () =>
      json<{ authProtocolVersion?: number; opaqueEpoch?: number }>({
        method: 'GET',
        path: `${BASE}/account/profile`,
        mode: 'auth',
      }),
    registerStart2: (body: RegisterStart2Request) =>
      json<RegisterStart2Response>({
        method: 'POST',
        path: `${V2}/auth/register/start`,
        mode: 'public',
        body,
      }),
    registerFinish2: (body: RegisterFinishRequest) =>
      json<RegisterFinishResponse>({
        method: 'POST',
        path: `${V2}/auth/register/finish`,
        mode: 'public',
        body,
      }),
    /** The three messages that move the account to `opaque2` (docs/opaque2-pq-spec.md, 4.10). */
    accountMoveStart: (body: MoveStartRequest) =>
      json<MoveStartResponse>({
        method: 'POST',
        path: `${V2}/account/sign-in/start`,
        mode: 'auth',
        body,
        timeoutMs: KEYED_CALL_MS,
      }),
    accountMoveProve: (body: MoveProveRequest) =>
      json<MoveProveResponse>({
        method: 'POST',
        path: `${V2}/account/sign-in/prove`,
        mode: 'auth',
        body,
        timeoutMs: KEYED_CALL_MS,
      }),
    accountMoveCommit: (body: MoveCommitRequest) =>
      none({
        method: 'POST',
        path: `${V2}/account/sign-in/commit`,
        mode: 'auth',
        body,
        // Cut off, it is an answer lost on the way: the move sends the commit once more.
        timeoutMs: KEYED_CALL_MS,
      }),

    opaqueStart: (body: OpaqueStartRequest) =>
      json<OpaqueStartResponse>({
        method: 'POST',
        path: `${BASE}/auth/opaque/start`,
        mode: 'proof',
        body,
      }),
    /** The last OPAQUE message, with a DPoP proof whose key the new tokens are bound to. */
    opaqueFinish: (body: OpaqueFinishRequest) =>
      json<SignInResponse>({
        method: 'POST',
        path: `${BASE}/auth/opaque/finish`,
        mode: 'proof',
        body,
      }),
    twoFactor: (body: TwoFactorRequest) =>
      json<TokenResponse>({
        method: 'POST',
        path: `${BASE}/auth/two-factor`,
        mode: 'proof',
        body,
      }),
    /** Mails a code to the address set up for two-step login, during a sign-in. */
    sendEmailStep: (body: { challenge: string }) =>
      none({ method: 'POST', path: `${BASE}/auth/two-factor/email/send`, mode: 'proof', body }),
    emailStep: (body: { challenge: string; code: string }) =>
      json<TokenResponse>({ method: 'POST', path: `${BASE}/auth/two-factor/email`, mode: 'proof', body }),
    /** The recovery code as the second step: it turns every two-step method off. */
    recoveryStep: (body: { challenge: string; code: string }) =>
      json<TokenResponse>({ method: 'POST', path: `${BASE}/auth/two-factor/recovery`, mode: 'proof', body }),
    refresh,

    totpEnrol: () =>
      json<TotpEnrolResponse>({
        method: 'POST',
        path: `${BASE}/account/two-factor/totp`,
        mode: 'auth',
      }),
    /** `proof` is the recovery code, asked for when another second step is on already. */
    totpConfirm: (code: string, proof?: Proof) =>
      none({
        method: 'POST',
        path: `${BASE}/account/two-factor/totp/confirm`,
        mode: 'auth',
        body: proof ? { code, proof } : { code },
      }),

    /** `DELETE /kem/v1/account/two-factor/totp`: turns the authenticator app off, on a fresh proof. */
    totpOff: (proof: Proof) =>
      none({
        method: 'DELETE',
        path: `${BASE}/account/two-factor/totp`,
        mode: 'auth',
        body: { proof },
      }),

    /** `GET /kem/v1/account/keys`: the wrapped root key and key material, for a browser that did not make the account. */
    accountKeys: () =>
      json<AccountKeysResponse>({ method: 'GET', path: `${BASE}/account/keys`, mode: 'auth' }),

    /** Creates (`ifNoneMatch`), replaces (`ifMatch`) or, with `deleted`, removes one item. */
    putItem: async (item: ItemDto, precondition: Precondition): Promise<PutResult> => {
      const headers: Record<string, string> =
        'ifMatch' in precondition
          ? { 'If-Match': String(precondition.ifMatch) }
          : { 'If-None-Match': '*' };
      const res = await run({
        method: 'PUT',
        path: `${BASE}/items/${item.id}`,
        mode: 'auth',
        body: item,
        headers,
      });
      return { item: (await res.json()) as ItemDto, etag: res.headers.get('ETag') };
    },
    /** Up to 500 puts and deletes, all or none. */
    putBatch: async (request: BatchRequest): Promise<ItemDto[]> =>
      (
        await json<BatchResponse>({
          method: 'POST',
          path: `${BASE}/items:batch`,
          mode: 'auth',
          body: request,
        })
      ).items,

    /** What changed since `since`. Throws `full-sync-required` (410) when the cursor is stale. */
    sync: async (since?: string, limit?: number): Promise<SyncResult> => {
      const res = await run({
        method: 'GET',
        path: `${BASE}/sync`,
        mode: 'auth',
        query: { since, limit },
        allowNotModified: true,
        timeoutMs: SYNC_CALL_MS,
      });
      if (res.status === 304) return { notModified: true, cursor: since ?? null };
      return { notModified: false, page: (await res.json()) as SyncResponse };
    },
  };
}

export type Api = ReturnType<typeof createApi>;
