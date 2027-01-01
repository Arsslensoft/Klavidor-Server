// Where an item has to keep its type. A space can hide secrets from some members of a collection (a
// login's password, a safe code's secret, the hidden custom fields of any item: secrets.ts), and
// forbid a safe code's secret to leave it. As another type the secret would be an ordinary member,
// neither hidden nor kept. Both rules fail closed.
import { useQuery } from '@tanstack/react-query';
import { createPoliciesApi } from '@/api/policies';
import { type CollectionPermission, type SpaceViewDto, createSpacesApi } from '@/api/spaces';
import { api } from '@/app/services';
import { hasSecrets } from './secrets';
import { type VaultItem, spaceOf } from './vault';

const HIDING: readonly CollectionPermission[] = ['view-hide-passwords', 'edit-hide-passwords'];

/** The space whose grants decide for this item, or null where none do. */
const guardedSpace = (item: VaultItem): string | null =>
  item.kind === 'safe-code' || hasSecrets(item) ? spaceOf(item.owner) : null;

/**
 * Whether anyone's grant of the collection hides passwords: their own or a group's. Also true for a
 * collection the space's answer doesn't have, whose grants are not known.
 */
export function anyGrantHides(view: Pick<SpaceViewDto, 'collections' | 'grants'>, collection: string | undefined): boolean {
  if (!view.collections.some((each) => each.id === collection)) return true;
  return view.grants.some((grant) => grant.collection === collection && HIDING.includes(grant.permission));
}

/** Whether the item's space keeps it the type it is; so it is while that is still being asked. */
export function useTypeHeld(item: VaultItem | undefined): { held: boolean; checking: boolean } {
  const space = item ? guardedSpace(item) : null;
  const query = useQuery({
    // Under the spaces' own key, so that a change to them, and locking, reach it.
    queryKey: ['space-access', space, 'grants'],
    enabled: space !== null,
    queryFn: () => createSpacesApi(api).get(space ?? ''),
    staleTime: 60_000,
    retry: false,
  });
  if (space === null) return { held: false, checking: false };
  return {
    held: query.isError || query.data === undefined || anyGrantHides(query.data, item?.collectionId),
    checking: query.data === undefined && !query.isError,
  };
}

/**
 * The same rules read again, at the moment of saving: false when one keeps the type. Throws when one
 * can't be read, which keeps it too.
 */
export async function mayChangeType(item: VaultItem): Promise<boolean> {
  const space = guardedSpace(item);
  if (space === null) return true;
  if (anyGrantHides(await createSpacesApi(api).get(space), item.collectionId)) return false;
  return item.kind !== 'safe-code' || !(await createPoliciesApi(api).forSpace(space)).policies.disableExport;
}
