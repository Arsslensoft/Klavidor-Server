import type { ProblemBody } from './types';

const PROBLEM_PREFIX = 'urn:kemlock:problem:';

/** A non-2xx answer from the server, read from its RFC 9457 problem body. */
export class ApiError extends Error {
  readonly status: number;
  /** The problem type without its `urn:kemlock:problem:` prefix, e.g. `setup-code-wrong`. */
  readonly slug: string;
  readonly detail: string | undefined;
  readonly problem: ProblemBody | undefined;

  constructor(status: number, problem: ProblemBody | undefined, fallback?: string) {
    const slug = problem?.type?.startsWith(PROBLEM_PREFIX)
      ? problem.type.slice(PROBLEM_PREFIX.length)
      : 'unknown';
    super(problem?.title ?? fallback ?? `HTTP ${status}`);
    this.name = 'ApiError';
    this.status = status;
    this.slug = slug;
    this.detail = problem?.detail;
    this.problem = problem;
  }

  /** Seconds to wait after a 429, when the server said. */
  get retryAfter(): number | undefined {
    const value = this.problem?.['retryAfter'];
    return typeof value === 'number' ? value : undefined;
  }

  /** The revision on the server after a 409 `stale-revision`; null when the item isn't there. */
  get currentRevision(): number | null | undefined {
    const value = this.problem?.['currentRevision'];
    return typeof value === 'number' || value === null ? value : undefined;
  }
}

/** The server couldn't be reached at all (offline, wrong address, blocked). */
export class NetworkError extends Error {
  constructor(cause: unknown) {
    super('The server could not be reached');
    this.name = 'NetworkError';
    this.cause = cause;
  }
}

/**
 * The access token ran out on a call whose body works once (a one-shot proof or challenge). The
 * session was renewed and the call was not made again. Not an {@link ApiError}: a screen that takes
 * a 401 for a wrong password must not take this for one.
 */
export class SessionRenewedError extends Error {
  constructor() {
    super('The session was renewed: try again');
    this.name = 'SessionRenewedError';
  }
}

/**
 * The second device key couldn't be used just now, so the request that needs it was not sent: the
 * session stays and it can be tried again.
 */
export class DeviceKeyBusyError extends Error {
  constructor() {
    super('The sign-in key of this browser could not be used');
    this.name = 'DeviceKeyBusyError';
  }
}

/** A refusal of the second key's proof, not of the password or the token sent beside it. */
export function isDeviceProofRefusal(error: unknown): boolean {
  return error instanceof ApiError && error.slug.startsWith('device-proof-');
}

/**
 * Whether a write that failed like this may have been stored all the same: the answer was lost, or
 * the server failed after it could have committed. Only a refusal (4xx) says nothing was written.
 */
export function mayHaveLanded(error: unknown): boolean {
  return !(error instanceof ApiError) || error.status >= 500 || error.status === 408;
}

/**
 * The same for a write that changes the account's keys, password, Secret Key or Recovery Kit, asked
 * about a request that was sent. Here a 401 says nothing either way: a browser may send a request
 * again by itself, and what refuses the second copy (the session the first one ended, the proof it
 * used) is not what became of the first. A renewed session is the same. Only a refusal of the
 * request itself says nothing was written.
 */
export function keysMayHaveChanged(error: unknown): boolean {
  if (!(error instanceof ApiError)) return true;
  // Too large is refused the same every time, also by a proxy that says no more than that.
  if (error.status === 413) return false;
  return !(error.slug !== 'unknown' && [400, 403, 409, 422, 429].includes(error.status));
}

/** Such a write was sent, and no answer says for certain whether it was carried out. */
export class KeyWriteUnknownError extends Error {
  constructor(cause: unknown) {
    super('It is not known whether the change was made');
    this.name = 'KeyWriteUnknownError';
    this.cause = cause;
  }
}

/**
 * `error`, or {@link KeyWriteUnknownError} where the outcome is open. `account-changed` is open too:
 * it can answer a second copy of the request itself.
 */
export function asKeyWriteError(error: unknown): unknown {
  const open = keysMayHaveChanged(error) || isApiError(error, 'account-changed');
  return open ? new KeyWriteUnknownError(error) : error;
}

/** Whether a request that failed may well get through later: the network, the server, or too many requests, not an answer. */
export function isPassing(error: unknown): boolean {
  if (error instanceof ApiError) return error.status >= 500 || error.status === 408 || error.status === 429;
  return error instanceof NetworkError || error instanceof DeviceKeyBusyError;
}

export function isApiError(error: unknown, slug?: string): error is ApiError {
  return error instanceof ApiError && (slug === undefined || error.slug === slug);
}
