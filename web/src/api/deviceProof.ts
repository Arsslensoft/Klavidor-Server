// Which requests carry the second device key's proof and what it signs (docs/crypto.md, "Device
// proofs: DPoP and the second device key"): always the decoded bytes of what the request presents.

import { decodeB64 } from '@/lib/b64url';
import type { DeviceAsk } from '@/crypto/types';

/** What `/config` lists on a server that takes `deviceProof`. */
export const DEVICE_PROOF_FEATURE = 'device-proof-2';

const REFRESH = '/kem/v1/auth/token';

/** The routes that give out tokens and take a proof, with the members its subject may be in. */
const SUBJECTS: Readonly<Record<string, readonly string[]>> = {
  '/kem/v1/auth/opaque/finish': ['loginState'],
  '/kem/v2/auth/sign-in/finish': ['loginState'],
  // `loginState` where that is the one the server reads.
  '/kem/v2/auth/login/finish': ['loginStateToken', 'loginState'],
  '/kem/v1/auth/passkey/verify': ['challenge'],
  '/kem/v1/auth/sso/finish': ['code'],
  '/kem/v1/auth/device/verify': ['challenge'],
  '/kem/v1/auth/two-factor': ['challenge'],
  '/kem/v1/auth/two-factor/email': ['challenge'],
  '/kem/v1/auth/two-factor/webauthn': ['challenge'],
  '/kem/v1/auth/two-factor/recovery': ['challenge'],
  [REFRESH]: ['refreshToken'],
};

const APPROVAL = /^\/kem\/v1\/devices\/approvals\/([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i;

/** The first request of each way of signing in, before which the stored keys are read anew. */
const SIGN_IN_STARTS = new Set([
  '/kem/v2/auth/sign-in/start',
  '/kem/v1/auth/passkey/options',
  '/kem/v1/auth/sso/start',
  '/kem/v1/auth/device/request',
]);

/** `opaque/start` also re-checks the password of someone signed in, which is no sign-in. */
export function startsSignIn(path: string, signedIn: boolean): boolean {
  return SIGN_IN_STARTS.has(path) || (path === '/kem/v1/auth/opaque/start' && !signedIn);
}

function uuidBytes(uuid: string): number[] {
  return (uuid.replace(/-/g, '').match(/../g) ?? []).map((pair) => Number.parseInt(pair, 16));
}

/** What the second key signs for this request; undefined for a request that takes no proof. */
export function deviceAsk(method: string, path: string, body: unknown): Pick<DeviceAsk, 'purpose' | 'subject'> | undefined {
  if (method !== 'POST' || typeof body !== 'object' || body === null) return undefined;
  const fields = body as Record<string, unknown>;
  try {
    const approval = APPROVAL.exec(path)?.[1];
    if (approval !== undefined) {
      const { decision, sealedKey } = fields;
      if (decision !== 'approve' || typeof sealedKey !== 'string') return undefined;
      return { purpose: 4, subject: new Uint8Array([...uuidBytes(approval), ...decodeB64(sealedKey)]) };
    }
    const value = SUBJECTS[path]?.map((member) => fields[member]).find((found) => typeof found === 'string');
    if (typeof value !== 'string') return undefined;
    return { purpose: path === REFRESH ? 2 : 1, subject: decodeB64(value) };
  } catch {
    // Not base64url: the server refuses the request for that itself.
    return undefined;
  }
}
