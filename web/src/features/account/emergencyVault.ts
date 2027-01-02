// Emergency access from the contact's side: the grantor's items, opened read-only with the released
// root key. The key stays in the crypto worker behind a handle that is dropped as soon as the items
// are open; nothing read here is stored, cached or logged.
import type { ContactKeysDto, EmergencyApi, EmergencyItemDto } from '@/api/emergency';
import type { CryptoApi, EmergencyKeyHandle } from '@/crypto/types';
import { isHiddenKind } from '@/features/vault/kinds';
import type { ItemData, VaultItem } from '@/features/vault/vault';
import type { GrantorKey } from './grantorKey';

export type EmergencyVaultCrypto = Pick<
  CryptoApi,
  'openEmergencyKey' | 'openEmergencyItem' | 'release' | 'itemWriteVerify' | 'verifyBundle' | 'fingerprint'
>;

/**
 * What an item's write signature says, under the key the server names as the grantor's: `signed`
 * verifies; `unsigned` none came; `older` was made under a key version before that one, which can't
 * be checked here; `invalid` fails, or names another writer.
 */
export type Signature = 'signed' | 'unsigned' | 'older' | 'invalid';

export interface GrantorVault {
  items: VaultItem[];
  /** How many items the released key did not open. */
  unreadable: number;
  /** Per item id. */
  signatures: ReadonlyMap<string, Signature>;
}

export interface ReleasedGrant {
  grantId: string;
  grantorId: string;
  /** The root key sealed to this account, as the key route answered it. */
  sealedKey: string;
  /** What the grant view calls them, and their keys as it serves them. */
  grantor?: string;
  grantorKeys?: ContactKeysDto | null;
}

function bodyOf(json: string): ItemData | null {
  const value: unknown = JSON.parse(json);
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as ItemData) : null;
}

async function signatureOf(
  crypto: Pick<EmergencyVaultCrypto, 'itemWriteVerify'>,
  signer: GrantorKey | null,
  grantorId: string,
  dto: EmergencyItemDto,
): Promise<Signature> {
  const { id, kind, revision, keyVersion, ciphertext, itemKey, writer, writerKeyVersion, writeSignature } = dto;
  if (!writer && writerKeyVersion == null && !writeSignature) return 'unsigned';
  // A person's own vault is written by that person only.
  if (writer !== grantorId || writerKeyVersion == null || !writeSignature) return 'invalid';
  if (!signer || writerKeyVersion < signer.keyVersion) return 'older';
  const fields = { owner: `user:${grantorId}`, id, kind, revision, deleted: false, keyVersion, ciphertext, itemKey };
  try {
    return (await crypto.itemWriteVerify(signer.bundle, { ...fields, writer, writerKeyVersion }, writeSignature))
      ? 'signed'
      : 'invalid';
  } catch {
    return 'invalid';
  }
}

/**
 * Every item of the grantor's own vault. `closed` says the view was closed (or the vault locked):
 * reading stops and nothing is returned.
 */
export async function readGrantorVault(
  deps: { api: Pick<EmergencyApi, 'items'>; crypto: EmergencyVaultCrypto },
  grant: ReleasedGrant,
  closed: () => boolean,
  signer: GrantorKey | null = null,
): Promise<GrantorVault | null> {
  const owner = `user:${grant.grantorId}`;
  const items = new Map<string, VaultItem>();
  let unreadable = 0;
  const signatures = new Map<string, Signature>();
  let handle: EmergencyKeyHandle | undefined;
  try {
    if (!grant.grantorKeys?.publicBundle) return null;
    handle = await deps.crypto.openEmergencyKey(grant.sealedKey, grant.grantorKeys.publicBundle);
    const cursors = new Set<string>();
    let cursor: string | undefined;
    do {
      if (closed()) return null;
      const page = await deps.api.items(grant.grantId, cursor);
      for (const dto of page.items) {
        if (closed()) return null;
        // The account's own settings and chain memory are not things a person kept.
        if (isHiddenKind(dto.kind)) continue;
        const { id, kind, revision, keyVersion, ciphertext, itemKey } = dto;
        let data: ItemData | null = null;
        try {
          data = bodyOf(
            await deps.crypto.openEmergencyItem(handle, { id, owner, kind, revision, keyVersion, ciphertext, itemKey }),
          );
        } catch {
          data = null;
        }
        if (data === null) {
          unreadable += 1;
          continue;
        }
        items.set(id, { id, owner, kind, revision, keyVersion, data, sizes: { ciphertext: 0, itemKey: 0 } });
        signatures.set(id, await signatureOf(deps.crypto, signer, grant.grantorId, dto));
      }
      cursor = page.next ?? undefined;
      // A server that hands the same page out again would never end.
      if (cursor !== undefined && cursors.has(cursor)) throw new Error('the item list repeats itself');
      if (cursor !== undefined) cursors.add(cursor);
    } while (cursor !== undefined);
    return closed() ? null : { items: [...items.values()], unreadable, signatures };
  } finally {
    // Every item is open (or the read stopped), so the grantor's key is not needed any more. After a
    // lock the worker has already dropped it, and releasing again does nothing.
    if (handle !== undefined) await deps.crypto.release(handle).catch(() => undefined);
  }
}
