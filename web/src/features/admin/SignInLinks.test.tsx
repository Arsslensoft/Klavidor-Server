import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { AdminUser } from '@/api/admin';
import { I18nProvider } from '@/i18n';
import { SignInLinks } from './SignInLinks';

const mocks = vi.hoisted(() => ({ list: vi.fn(), allow: vi.fn() }));

vi.mock('./client', () => ({
  admin: { signInLinks: mocks.list, removeSignInLink: vi.fn(), allowSignInLink: mocks.allow },
}));

const USER = { id: 'u1', email: 'sam@example.co' } as AdminUser;

describe('the sign-in links of a person, in the console', () => {
  it('lists the removed ones, and allows one again with a step-up', async () => {
    mocks.allow.mockResolvedValue(undefined);
    mocks.list.mockResolvedValue({
      links: [],
      removed: [{ id: 'gone-1', provider: 'login.example.org', email: 'old@example.org' }],
    });
    render(
      <I18nProvider>
        <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
          <SignInLinks user={USER} guard={async (action) => action('step-up-token')} onClose={() => undefined} />
        </QueryClientProvider>
      </I18nProvider>,
    );
    expect(await screen.findByText(/old@example.org at login.example.org/)).toBeInTheDocument();
    expect(screen.getByText(/only lets the link be made again/)).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Allow old@example.org at login.example.org again' }));
    expect(mocks.allow).toHaveBeenCalledWith('u1', 'gone-1', 'step-up-token');
    await waitFor(() => expect(mocks.list).toHaveBeenCalledTimes(2));
  });
});
