// Whether a safe code's secret may leave its space: the space's "no export" rule, which binds every
// member, as in the app (vault_controller.dart). It fails closed: a rule that is not known yet, or
// can't be read, keeps the secret where it is.
import { type UseQueryResult, useQueries, useQuery } from '@tanstack/react-query';
import { type SpacePoliciesDto, createPoliciesApi } from '@/api/policies';
import { api } from '@/app/services';
import { type VaultItem, spaceOf } from './vault';

const rule = (space: string) => ({
  queryKey: ['space-policies', space],
  queryFn: () => createPoliciesApi(api).forSpace(space),
  staleTime: 60_000,
  retry: false,
});

/** Undefined until the rule is known. */
function allows({ data, isError }: Pick<UseQueryResult<SpacePoliciesDto>, 'data' | 'isError'>): boolean | undefined {
  if (isError) return false;
  return data === undefined ? undefined : !data.policies.disableExport;
}

/** Whether the space lets its members share and export secrets; undefined while that is being asked. */
export function useSpaceShares(space: string): boolean | undefined {
  return allows(useQuery(rule(space)));
}

export interface ExportRule {
  /** Whether the item is a safe code whose secret may not leave its space. */
  stays: (item: VaultItem) => boolean;
  /** An answer is still on its way, and `stays` holds back what waits for it. */
  checking: boolean;
}

const spaceOfCode = (item: VaultItem): string | null => (item.kind === 'safe-code' ? spaceOf(item.owner) : null);

/** The rule for the safe codes among `items`; one that is not among them stays. */
export function useExportRule(items: readonly VaultItem[]): ExportRule {
  const spaces = [...new Set(items.flatMap((item) => spaceOfCode(item) ?? []))];
  const answers = useQueries({ queries: spaces.map(rule) }).map(allows);
  return {
    stays: (item) => {
      const space = spaceOfCode(item);
      return space !== null && answers[spaces.indexOf(space)] !== true;
    },
    checking: answers.includes(undefined),
  };
}
