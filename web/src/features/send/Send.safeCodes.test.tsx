// The Send page's choice of items: a safe code whose secret may not be handed over is not in it.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { VaultItem } from '@/features/vault/vault';
import { renderWithIntl } from '@/test/render';
import Send from './Send';

const FORBIDS = '00000000-0000-4000-8000-0000000000bb';
const ALLOWS = '00000000-0000-4000-8000-0000000000dd';

const state = vi.hoisted(() => ({
  active: [] as VaultItem[],
  hidden: new Set<string>(),
}));

vi.mock('@/app/services', () => ({
  api: {},
  configQuery: { queryKey: ['config'], queryFn: () => Promise.resolve({ features: [] }) },
}));
vi.mock('@/api/sends', () => ({ createSendsApi: () => ({ list: () => Promise.resolve([]) }) }));
vi.mock('@/api/policies', () => ({
  createPoliciesApi: () => ({
    forSpace: (space: string) =>
      Promise.resolve({ policies: { disableExport: space === '00000000-0000-4000-8000-0000000000bb' } }),
  }),
}));
vi.mock('@/manifest/instance', () => ({ manifestKeeper: { checking: () => false } }));
vi.mock('@/features/vault/hooks', () => ({
  useVault: () => ({ active: state.active }),
  useHidesSecrets: () => (item: VaultItem) => state.hidden.has(item.id),
}));

function code(id: string, name: string, owner: string): VaultItem {
  return {
    id,
    owner,
    kind: 'safe-code',
    revision: 1,
    keyVersion: 1,
    data: { name, secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', period: 300 },
    sizes: { ciphertext: 0, itemKey: 0 },
  };
}

describe('the safe codes a Send offers', () => {
  beforeEach(() => {
    state.active = [
      code('1', 'Mine', 'user:u1'),
      code('2', 'Allowed', `space:${ALLOWS}`),
      code('3', 'Kept in', `space:${FORBIDS}`),
      code('4', 'Hidden', `space:${ALLOWS}`),
    ];
    state.hidden = new Set(['4']);
  });

  it('leaves out one whose space forbids export, and one hidden from this person', async () => {
    renderWithIntl(
      <QueryClientProvider client={new QueryClient()}>
        <Send />
      </QueryClientProvider>,
    );
    await userEvent.setup().click(screen.getByRole('button', { name: 'Safe code' }));
    const picker = screen.getByLabelText('Item to send');
    // The space's own safe code is offered once its rule has been read.
    expect(await within(picker).findByRole('option', { name: 'Allowed' })).toBeInTheDocument();
    expect(within(picker).getAllByRole('option').slice(1).map((option) => option.textContent)).toEqual(['Allowed', 'Mine']);
  });
});
