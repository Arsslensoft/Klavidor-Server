// What the page checks and puts together for the combined sign-in (docs/opaque2-pq-spec.md, 4.3
// and 4.4). Everything here is public: the passwords, keys and MACs are in the worker.

import type { PreloginResponse, SignInAnswer, SignInAttempt } from '@/api/types';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import type { Opaque2ServerKey } from './types';

const KX1_PUBLIC = 1600;
const SIGNATURE = 4691;
const IDENTITY_PUBLIC = 2624;
const MAC = 64;
/** `u32be(epoch) ‖ client_nonce ‖ ct_s ‖ eph_c_pk ‖ sealed_oprf_req`, after the epoch. */
const REQUEST_PARTS = [32, 1600, 1600, 60] as const;
export const LOGIN_REQUEST = 3296;
export const LOGIN_RESPONSE = 3608;
const MAX_SERVER_KEYS = 8;
const MAX_EPOCH = 0xffff_ffff;

/** The server's answer to a sign-in is not one this client can read, or its keys do not verify.
 * Nothing more is sent. */
export class UnreadableSignInError extends Error {
  constructor() {
    super('the server answered the sign-in with something unreadable');
    this.name = 'UnreadableSignInError';
  }
}

/** A binary member of exactly `length` bytes. */
export function exactly(text: unknown, length: number): Uint8Array {
  let bytes: Uint8Array | undefined;
  try {
    if (typeof text === 'string') bytes = decodeB64(text);
  } catch {
    bytes = undefined;
  }
  if (bytes?.length !== length) throw new UnreadableSignInError();
  return bytes;
}

export interface ServerKeys {
  /** Newest first: the first is the active epoch's. */
  keys: Opaque2ServerKey[];
  /** The server's identity key, base64url, which signed every one of them. */
  identityPublic: string;
}

/** The identity `mac` and key of a finish answer, with their lengths right. */
export function readIdentity(identity: { publicKey?: unknown; mac?: unknown }): { publicKey: string; mac: string } {
  exactly(identity.publicKey, IDENTITY_PUBLIC);
  exactly(identity.mac, MAC);
  return { publicKey: identity.publicKey as string, mac: identity.mac as string };
}

/** The keys a prelogin advertises, checked before anything is sent to them. */
export async function checkServerKeys(
  crypto: { verifyOpaque2ServerKey(key: Opaque2ServerKey, identityPublic: string): Promise<void> },
  dto: PreloginResponse,
): Promise<ServerKeys> {
  const listed = dto.serverKeys;
  if (!Array.isArray(listed) || listed.length < 1 || listed.length > MAX_SERVER_KEYS) {
    throw new UnreadableSignInError();
  }
  exactly(dto.serverIdentityPublic, IDENTITY_PUBLIC);
  const identityPublic = dto.serverIdentityPublic as string;
  let above = MAX_EPOCH + 1;
  for (const key of listed) {
    if (!Number.isInteger(key.epoch) || key.epoch < 1 || key.epoch >= above) throw new UnreadableSignInError();
    above = key.epoch;
    exactly(key.kx1Public, KX1_PUBLIC);
    exactly(key.signature, SIGNATURE);
  }
  if (dto.opaqueEpoch !== listed[0]?.epoch) throw new UnreadableSignInError();
  const keys = listed.map(({ epoch, kx1Public, signature }) => ({ epoch, kx1Public, signature }));
  for (const key of keys) {
    await crypto.verifyOpaque2ServerKey(key, identityPublic).catch(() => {
      throw new UnreadableSignInError();
    });
  }
  return { keys, identityPublic };
}

/** A 3,296-byte login request as the members of a sign-in attempt. */
export function attemptOf(request: Uint8Array): SignInAttempt {
  if (request.length !== LOGIN_REQUEST) throw new UnreadableSignInError();
  const epoch = new DataView(request.buffer, request.byteOffset, request.byteLength).getUint32(0);
  let at = 4;
  const [clientNonce, ctS, ephCPk, sealedOprfReq] = REQUEST_PARTS.map((length) => {
    const part = encodeB64(request.subarray(at, at + length));
    at += length;
    return part;
  }) as [string, string, string, string];
  return { epoch, clientNonce, ctS, ephCPk, sealedOprfReq };
}

/** An answer's members as the 3,608-byte login response the worker finishes. */
export function responseBytes(answer: SignInAnswer): Uint8Array {
  const parts = [
    exactly(answer.serverNonce, 32),
    exactly(answer.ctE, 1600),
    exactly(answer.ctC, 1600),
    exactly(answer.sealedOprfAndEnvelope, 312),
    exactly(answer.serverMac, MAC),
  ];
  const out = new Uint8Array(LOGIN_RESPONSE);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}
