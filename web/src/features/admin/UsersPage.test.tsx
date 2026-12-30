import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { SPACES, USERS } from './fixtures';
import { forgetGrant, rememberGrant } from './reauth';

const users = vi.hoisted(() => vi.fn());
const spaces = vi.hoisted(() => vi.fn(async (): Promise<{ spaces: unknown[] }> => ({ spaces: [] })));
const deleteSpace = vi.hoisted(() => vi.fn(async (..._args: unknown[]) => undefined));
vi.mock('./client', () => ({
  admin: {
    users,
    spaces,
    deleteSpace,
    invitations: () => Promise.resolve([]),
    stepUpTotp: vi.fn(),
  },
}));

import Users from './Users';

describe('the Users page', () => {
  it('keeps the search box mounted while a new search loads', async () => {
    users.mockImplementation(({ search }: { search?: string }) =>
      search === undefined
        ? Promise.resolve({ users: USERS, total: USERS.length })
        : new Promise((resolve) => setTimeout(() => resolve({ users: [], total: 0 }), 50)),
    );
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <I18nProvider>
          <Users />
        </I18nProvider>
      </QueryClientProvider>,
    );
    const box = await screen.findByRole('searchbox');
    const user = userEvent.setup();
    await user.type(box, 'ri');
    expect(screen.getByRole('searchbox')).toBe(box);
    expect(box).toHaveFocus();
    expect(box).toHaveValue('ri');
  });

  it('deletes a space with the step-up token, reads the spaces again and says so', async () => {
    users.mockResolvedValue({ users: USERS, total: USERS.length });
    spaces.mockResolvedValue({ spaces: SPACES });
    rememberGrant('T', Math.floor(Date.now() / 1000) + 600);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <I18nProvider>
          <Users />
        </I18nProvider>
      </QueryClientProvider>,
    );
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Delete s1aaaaaa' }));
    await user.type(screen.getByLabelText('Type s1aaaaaa to confirm'), 's1aaaaaa');
    const reads = spaces.mock.calls.length;
    await user.click(screen.getByRole('button', { name: 'Delete the space for good' }));
    expect(deleteSpace).toHaveBeenCalledWith('s1aaaaaaaa', 'T');
    expect(await screen.findByText('Space s1aaaaaa was deleted.')).toBeInTheDocument();
    await waitFor(() => expect(spaces.mock.calls.length).toBeGreaterThan(reads));
    forgetGrant();
  });
});
