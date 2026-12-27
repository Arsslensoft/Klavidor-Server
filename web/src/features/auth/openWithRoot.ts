// The one way a root key that came wrapped or boxed opens the vault: the Recovery Kit, a passkey,
// this browser's trusted copy, an approval from another device and a tab's reload copy. The wrap,
// the account's keys and the public bundle must all be of one key version.
import type { AccountKeysResponse } from '@/api/types';
import type { CryptoPort } from '@/crypto-port';
import { decodeB64 } from '@/lib/b64url';
import { KeysMismatchError } from '@/lib/errors';

export async function openWithRoot(
  crypto: Pick<CryptoPort, 'unlockWithRoot'>,
  accountId: string,
  /** The worker's handle to the root key, used up where the vault opens. */
  root: Uint8Array,
  /** The key version of the wrap the root key came out of. */
  wrapVersion: number,
  keys: Pick<AccountKeysResponse, 'keyVersion' | 'sealedPrivateKeys' | 'publicBundle'>,
): Promise<void> {
  // The server has both for every account; without them nothing says which keys these are.
  if (wrapVersion !== keys.keyVersion || !keys.sealedPrivateKeys || !keys.publicBundle) {
    throw new KeysMismatchError();
  }
  // With the bundle the worker refuses private keys that are not its own, or of another version.
  await crypto.unlockWithRoot(accountId, root, {
    keyVersion: keys.keyVersion,
    sealedPrivateKeys: decodeB64(keys.sealedPrivateKeys),
    publicBundle: decodeB64(keys.publicBundle),
  });
}
