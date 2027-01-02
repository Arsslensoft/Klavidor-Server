// The grantor's signing key as their emergency contact knows it. What the server hands over of the
// grantor's vault carries their write signatures, but the bundle that checks them comes from the
// server too, so a signature is only as good as the fingerprint the contact compared with the
// grantor. This browser keeps the fingerprint that was compared.
import type { ContactKeysDto } from '@/api/emergency';
import type { CryptoApi } from '@/crypto/types';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { checkedFingerprint, parseBundle, uuidBytes } from '@/sharing/bundle';

export type GrantorKeyCrypto = Pick<CryptoApi, 'verifyBundle' | 'fingerprint'>;

export interface GrantorKey {
  /** The grantor's public bundle, base64url. */
  bundle: string;
  keyVersion: number;
  /** What the two of them compare. */
  fingerprint: string;
}

/**
 * The key of the bundle the server holds for the grantor, or null when none came, it isn't that
 * account's or isn't signed by its own key. It says nothing of who made the bundle: only the
 * comparison does.
 */
export async function grantorKey(
  keys: ContactKeysDto | null | undefined,
  grantorId: string,
  crypto: GrantorKeyCrypto,
): Promise<GrantorKey | null> {
  if (!keys) return null;
  try {
    const bytes = decodeB64(keys.publicBundle);
    const parsed = parseBundle(bytes);
    const account = uuidBytes(grantorId);
    if (!parsed || !parsed.accountId.every((byte, i) => byte === account[i])) return null;
    if (!(await crypto.verifyBundle(keys.publicBundle, keys.bundleSignature))) return null;
    const print = await checkedFingerprint(bytes, (bundle) => crypto.fingerprint(encodeB64(bundle)));
    return print?.consistent
      ? { bundle: keys.publicBundle, keyVersion: parsed.keyVersion, fingerprint: print.text }
      : null;
  } catch {
    return null;
  }
}

const KEPT = 'klavidor.grantorFingerprint.';

/** Keeps the fingerprint the signed-in account compared with a grantor, for this browser. */
export function rememberFingerprint(accountId: string | null, grantorId: string, fingerprint: string): void {
  if (!accountId) return;
  try {
    localStorage.setItem(`${KEPT}${accountId}.${grantorId}`, fingerprint);
  } catch {
    // Blocked or full: it is compared again next time.
  }
}

export function comparedFingerprint(accountId: string | null, grantorId: string): string | null {
  if (!accountId) return null;
  try {
    return localStorage.getItem(`${KEPT}${accountId}.${grantorId}`);
  } catch {
    return null;
  }
}
