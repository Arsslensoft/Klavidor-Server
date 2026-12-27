// The recipient's side of a Send (docs/crypto.md, "Sends"): a link is
// `https://<host>/#/send/<accessId>/<key>`, with `/2` after it for a format 2 Send. The key is read
// from the fragment, which a browser never sends, and goes only to the crypto worker: nothing here
// puts it in a request, a log line or a query. No React in here, so the whole flow is tested with
// fakes.
//
// The format comes from the link and never from the server: an answer that names another one is
// refused.
//
//   open    POST /kem/v1/send-access/{accessId}  (a password proof in the body, when there is a password)
//   payload the sealed payload, opened by the worker under the payload key from the key, and in
//           format 2 from the password too
//   file    POST /kem/v1/send-access/{accessId}/file, the KMA1 bytes, opened by the worker
import type { AccessDto, SendFormat } from '@/api/sends';
import { isApiError } from '@/api/errors';
import type { CryptoPort } from '@/crypto-port';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { type SendPayload, isSendKey, parsePayload } from './sendCrypto';

/** The link a recipient opened, read from `location.hash`; null when the hash is not a Send link. */
export interface SendLink {
  /** base64url of the Send's 16-byte id: 22 characters. */
  accessId: string;
  /** The link key, base64url: 43 characters. It stays on this side. */
  key: string;
  /** The link's last part: 2 for a format 2 Send, `newer` for one not known here. Absent is format 1. */
  format?: 2 | 'newer';
}

const LINK = /^#\/send\/([A-Za-z0-9_-]+)\/([A-Za-z0-9_-]+)(?:\/([^/]+))?\/?$/;

/** `#/send/<accessId>/<key>[/2]`, or null. A hash of the shape but not the lengths is null too. */
export function parseSendLink(hash: string): SendLink | null {
  const match = LINK.exec(hash);
  if (!match) return null;
  const [, accessId, key, last] = match;
  if (!accessId || !key) return null;
  try {
    if (decodeB64(accessId).length !== 16 || !isSendKey(key)) return null;
  } catch {
    return null;
  }
  if (last === undefined) return { accessId, key };
  return { accessId, key, format: last === '2' ? 2 : 'newer' };
}

/** Whether the hash starts a Send link, whether or not it is a good one. */
export function isSendHash(hash: string): boolean {
  return hash.startsWith('#/send/');
}

export interface RecipientDeps {
  access: {
    open(accessId: string, password?: string): Promise<AccessDto>;
    file(accessId: string, password?: string): Promise<Uint8Array>;
  };
  crypto: Pick<
    CryptoPort,
    | 'openSendPayload'
    | 'sendProof'
    | 'openSendFile'
    | 'sendPasswordKey'
    | 'sendProofV2'
    | 'openSendPayloadV2'
    | 'openSendFileV2'
    | 'release'
  >;
}

export type RecipientResult =
  | { state: 'opened'; send: OpenedSend }
  | { state: 'password'; wrong: boolean }
  /** The server's format is not the link's: the link lost its last part, or gained one. */
  | { state: 'incomplete' }
  /** The link, or the server, names a format not known here. */
  | { state: 'newer' }
  /** No such Send, one that is closed, expired or used up, or a link whose key does not open it. */
  | { state: 'unavailable' }
  | { state: 'rate-limited'; seconds: number | undefined }
  /** Only the sender's home server may open it (it counts the views), and that one can't be reached. */
  | { state: 'home-away' }
  | { state: 'failed' };

export interface OpenedSend {
  payload: SendPayload;
  /** The sender's email, unless they hid it. */
  senderEmail: string | null;
  /** Unix seconds. */
  deletionAt: number;
  expiresAt: number | null;
  /** The proof to send again with the file request; null when the Send has no password. */
  proof: string | null;
  /** The handle a format 2 file opens with; absent for format 1. */
  passwordKey?: Uint8Array | undefined;
}

/** What the server is shown for a password, and for format 2 what opens the Send with it. */
async function proofOf(
  deps: RecipientDeps,
  link: SendLink,
  password: string | undefined,
  format: SendFormat,
): Promise<{ proof?: string; passwordKey?: Uint8Array }> {
  if (password === undefined || password === '') return {};
  // The worker works the Argon2id proof out from the password, the access id and the key.
  const entered = password.normalize('NFC');
  if (format !== 2) {
    return { proof: encodeB64(await deps.crypto.sendProof(link.accessId, link.key, entered)) };
  }
  const passwordKey = await deps.crypto.sendPasswordKey(link.accessId, link.key, entered);
  return { proof: encodeB64(await deps.crypto.sendProofV2(passwordKey)), passwordKey };
}

/** What an answer that names another format than the link's means; undefined where it fits. */
function misfit(named: unknown, format: SendFormat): { state: 'incomplete' | 'newer' } | undefined {
  if (named === undefined || named === null || named === format) return undefined;
  return { state: typeof named === 'number' && named > 2 ? 'newer' : 'incomplete' };
}

/**
 * Opens a Send: asks the server for its sealed payload and opens it with the link key. A Send with a
 * password answers `password` until a proof is given; a wrong one answers `password` with `wrong`.
 */
export async function openSend(
  deps: RecipientDeps,
  link: SendLink,
  password?: string,
): Promise<RecipientResult> {
  if (link.format === 'newer') return { state: 'newer' };
  const format: SendFormat = link.format ?? 1;
  let proof: string | undefined;
  let passwordKey: Uint8Array | undefined;
  // The handle stays only with a Send that opened.
  const ended = async (result: RecipientResult) => {
    if (passwordKey) await deps.crypto.release(passwordKey);
    return result;
  };
  let access: AccessDto;
  try {
    ({ proof, passwordKey } = await proofOf(deps, link, password, format));
    access = await deps.access.open(link.accessId, proof);
  } catch (error) {
    if (isApiError(error)) {
      if (error.slug === 'send-password-required' || error.slug === 'send-wrong-password') {
        return ended(
          misfit(error.problem?.format, format) ?? {
            state: 'password',
            wrong: error.slug === 'send-wrong-password',
          },
        );
      }
      if (error.status === 404) return ended({ state: 'unavailable' });
      if (error.status === 429) return ended({ state: 'rate-limited', seconds: error.retryAfter });
      if (error.slug === 'send-home-unavailable') return ended({ state: 'home-away' });
    }
    return ended({ state: 'failed' });
  }
  // A format 2 Send never opens without its password, whatever the server hands over.
  const unproven = format === 2 && !passwordKey;
  const wrong = misfit(access.format, format) ?? (unproven ? { state: 'incomplete' as const } : undefined);
  if (wrong) return ended(wrong);
  let payload: SendPayload | null;
  const part = { id: link.accessId, kind: access.kind, linkKey: link.key };
  try {
    const sealed = decodeB64(access.payload);
    payload = parsePayload(
      access.kind,
      passwordKey
        ? await deps.crypto.openSendPayloadV2(passwordKey, { ...part, sealed })
        : await deps.crypto.openSendPayload({ ...part, sealed }),
    );
  } catch {
    // A key that is not the link's, or a payload altered on the way: both read as unopenable.
    return ended({ state: 'unavailable' });
  }
  if (!payload) return ended({ state: 'unavailable' });
  return {
    state: 'opened',
    send: {
      payload,
      senderEmail: access.senderEmail,
      deletionAt: access.deletionAt,
      expiresAt: access.expiresAt,
      proof: proof ?? null,
      ...(passwordKey ? { passwordKey } : {}),
    },
  };
}

export type FileResult =
  | { state: 'file'; name: string; mime: string; bytes: Uint8Array }
  | { state: 'unavailable' }
  | { state: 'password'; wrong: boolean }
  | { state: 'failed' };

/** Downloads a file Send's `KMA1` bytes and opens them with the link key. */
export async function downloadFile(
  deps: RecipientDeps,
  link: SendLink,
  send: OpenedSend,
): Promise<FileResult> {
  if (send.payload.kind !== 'file') return { state: 'failed' };
  const { name, mime, size } = send.payload;
  let sealed: Uint8Array;
  try {
    sealed = await deps.access.file(link.accessId, send.proof ?? undefined);
  } catch (error) {
    if (isApiError(error)) {
      if (error.slug === 'send-password-required') return { state: 'password', wrong: false };
      if (error.slug === 'send-wrong-password') return { state: 'password', wrong: true };
      if (error.status === 404) return { state: 'unavailable' };
    }
    return { state: 'failed' };
  }
  try {
    const bytes = send.passwordKey
      ? await deps.crypto.openSendFileV2(send.passwordKey, link.key, sealed)
      : await deps.crypto.openSendFile(link.key, sealed);
    // The payload says how long the file is: a file that opens to another length is not this one.
    if (bytes.length !== size) return { state: 'unavailable' };
    return { state: 'file', name, mime, bytes };
  } catch {
    return { state: 'unavailable' };
  }
}
