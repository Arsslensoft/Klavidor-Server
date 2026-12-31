// The messages of the combined sign-in and of an account's move to `opaque2`
// (docs/opaque2-pq-spec.md, 4.4, 4.6, 4.7 and 4.10). The web vault keeps no pin and remembers no
// identity key: it makes every check of a sign-in and remembers nothing, since the server serves
// its code. No React in here, so it is tested with fakes.

import type { Api } from '@/api/client';
import { NetworkError } from '@/api/errors';
import type { SignInAttempt, SignInResponse, TokenResponse } from '@/api/types';
import { type ServerKeys, attemptOf, exactly, readIdentity, responseBytes, UnreadableSignInError } from '@/crypto/opaque2';
import type { Opaque2ServerKey } from '@/crypto/types';
import type { CryptoPort, OpaqueState } from '@/crypto-port';
import { encodeB64 } from '@/lib/b64url';
import { ServerChangedError } from '@/lib/errors';

/** `opaque1`'s credential response (RFC 9807's KE2). */
const OPAQUE1_RESPONSE = 320;

export type StrongCrypto = Pick<
  CryptoPort,
  | 'verifyOpaque2ServerKey'
  | 'opaqueLoginStart'
  | 'opaque2LoginStart'
  | 'opaque2LoginFinish'
  | 'signInFinish'
  | 'signInDeviceMac'
  | 'signInIdentityOk'
  | 'accountMoveBegin'
  | 'accountMoveRegisterStart'
  | 'accountMoveRecord'
  | 'accountMoveTrial'
  | 'release'
>;

export type StrongApi = Pick<
  Api,
  | 'signInStart'
  | 'signInFinish'
  | 'dropSession'
  | 'loginStart2'
  | 'opaqueStart'
  | 'accountMoveStart'
  | 'accountMoveProve'
  | 'accountMoveCommit'
>;

/** A password a record answered to: what the finish call takes, nothing of it sent yet. */
export interface Answered {
  protocol: 1 | 2;
  /** With protocol 2, the epoch of the record. */
  epoch?: number;
  loginState: string;
  finalization: Uint8Array;
  /** Handles of the worker: the export key and the session key. */
  exportKey: Uint8Array;
  session: Uint8Array;
}

function release(crypto: Partial<Pick<CryptoPort, 'release'>>, handle: Uint8Array | OpaqueState | undefined): void {
  if (handle === undefined) return;
  void crypto.release?.(handle instanceof Uint8Array ? handle.slice() : handle).catch(() => undefined);
}

/**
 * Asks with both protocols' first messages at once, then tries the `opaque2` answers from the
 * newest epoch to the oldest and the `opaque1` answer last. Undefined when none finishes: the
 * password is wrong.
 */
export async function startBoth(
  deps: { api: StrongApi; crypto: StrongCrypto },
  email: string,
  server: ServerKeys,
  secret: Uint8Array,
): Promise<Answered | undefined> {
  const { api, crypto } = deps;
  const states: OpaqueState[] = [];
  try {
    const first = await crypto.opaqueLoginStart(secret);
    states.push(first.state);
    const attempts: SignInAttempt[] = [];
    for (const key of server.keys) {
      const attempt = await crypto.opaque2LoginStart(secret, email, key);
      states.push(attempt.state);
      attempts.push(attemptOf(attempt.request));
    }
    const started = await api.signInStart({ email, opaque1Request: encodeB64(first.request), attempts });
    // The same epochs in the same order, and an `opaque1` answer for the request sent; anything
    // else is not an answer to this, and nothing of it is tried.
    const { answers } = started;
    if (
      typeof started.loginState !== 'string' ||
      !Array.isArray(answers) ||
      answers.length !== attempts.length ||
      answers.some((answer, i) => answer.epoch !== attempts[i]?.epoch)
    ) {
      throw new UnreadableSignInError();
    }
    const responses = answers.map(responseBytes);
    const old = exactly(started.opaque1Response, OPAQUE1_RESPONSE);
    const tries = [
      ...responses.map((response, i) => ({
        protocol: 2 as const,
        epoch: answers[i]!.epoch,
        state: states[i + 1]!,
        response,
      })),
      { protocol: 1 as const, epoch: undefined, state: states[0]!, response: old },
    ];
    for (const { protocol, epoch, state, response } of tries) {
      const done = await crypto.signInFinish(protocol, state, secret, response).catch(() => undefined);
      if (!done) continue;
      return { protocol, ...(epoch !== undefined ? { epoch } : {}), loginState: started.loginState, ...done };
    }
    return undefined;
  } finally {
    // A finished state is spent already; releasing it again does nothing.
    for (const state of states) release(crypto, state);
  }
}

/**
 * The server's proof of its identity: its key is the one advertised, and its MAC is this sign-in's.
 * Anything else ends the sign-in. The session it handed out is signed out without waiting, unless
 * the device named itself, in which case the tokens are only dropped.
 */
export async function checkIdentity(
  deps: { api: StrongApi; crypto: StrongCrypto },
  answered: Answered,
  advertised: string,
  result: SignInResponse,
  namedDevice: boolean,
): Promise<void> {
  let proven = false;
  try {
    const identity = readIdentity(result.identity ?? {});
    proven =
      identity.publicKey === advertised &&
      (await deps.crypto.signInIdentityOk(answered.session, identity.publicKey, identity.mac));
  } catch {
    proven = false;
  }
  if (proven) return;
  if (result.tokens && !namedDevice) void deps.api.dropSession(result.tokens).catch(() => undefined);
  throw new ServerChangedError();
}

/** What a move takes: its handle in the worker, and what the sign-in that earned it knew. */
export interface Move {
  handle: Uint8Array;
  email: string;
  /** The active epoch's key, which the proven identity signed. */
  server: Opaque2ServerKey;
}

export function moveGrantOf(result: SignInResponse | undefined, tokens: TokenResponse): string | undefined {
  return result?.moveGrant ?? tokens.moveGrant ?? undefined;
}

/**
 * Moves the open account to `opaque2`. It shows nothing and never fails the sign-in: on any refusal
 * the account works as before and a later sign-in may bring another grant. The commit goes only
 * after the worker finished the trial sign-in and opened the new wrap to the same root key.
 */
export async function moveAccount(
  deps: { api: StrongApi; crypto: StrongCrypto },
  move: Move,
  grant: string,
  accountId: string,
): Promise<void> {
  const { api, crypto } = deps;
  try {
    const request = await crypto.accountMoveRegisterStart(move.handle, move.email, move.server);
    const started = await api.accountMoveStart({ grant, request });
    if (started.epoch !== move.server.epoch) return;
    const made = await crypto.accountMoveRecord(move.handle, started.response, accountId);
    const proved = await api.accountMoveProve({ ticket: started.ticket, ...made });
    const finalization = await crypto.accountMoveTrial(move.handle, proved.loginResponse);
    const commit = { pending: proved.pending, finalization };
    try {
      await api.accountMoveCommit(commit);
    } catch (error) {
      // No answer: the same commit once more, which the server answers if the first got through.
      if (!(error instanceof NetworkError)) throw error;
      await api.accountMoveCommit(commit);
    }
  } catch {
    // Nothing to say: the account is as it was, or the server has the new record.
  } finally {
    release(crypto, move.handle);
  }
}
