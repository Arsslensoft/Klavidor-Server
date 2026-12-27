import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { WaysIn } from './WaysIn';

const mocks = vi.hoisted(() => ({
  features: [] as string[],
  profileGet: vi.fn(),
  setChoices: vi.fn(async () => ({})),
  list: vi.fn(),
  remove: vi.fn(async () => undefined),
  allow: vi.fn(async () => undefined),
  wire: vi.fn(async (proof: unknown) => proof),
}));

vi.mock('@/api/profile', () => ({
  createProfileApi: () => ({ get: mocks.profileGet, setSignInChoices: mocks.setChoices }),
}));
vi.mock('@/api/signInLinks', () => ({
  createSignInLinksApi: () => ({ list: mocks.list, remove: mocks.remove, allow: mocks.allow }),
}));
vi.mock('@/app/services', () => ({
  api: {},
  configQuery: { queryKey: ['config'], queryFn: async () => ({ features: mocks.features }) },
}));
vi.mock('./useApprovalProof', () => ({
  useApprovalProof: () => ({
    approval: { password: false, keyOnly: false, onAsk: () => undefined },
    wire: mocks.wire,
    canMail: false,
    usesSecretKey: false,
  }),
}));

const LINK = {
  id: 'link-1',
  provider: 'login.example.org',
  email: 'sam@example.org',
  linkedAt: '2026-11-01T10:00:00Z',
};

function open() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <I18nProvider>
      <QueryClientProvider client={client}>
        <WaysIn />
      </QueryClientProvider>
    </I18nProvider>,
  );
}

describe('the ways into the account', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.features = ['approval-proof'];
    mocks.profileGet.mockResolvedValue({ allowWebVault: true });
    mocks.list.mockResolvedValue({ links: [LINK] });
  });

  it('lists the single sign-on links and removes one only with a proof', async () => {
    open();
    expect(await screen.findByText('sam@example.org at login.example.org')).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Remove link' }));
    expect(screen.getByRole('button', { name: 'Remove link' })).toBeDisabled();
    await user.type(screen.getByRole('textbox', { name: /code/i }), '123456');
    await user.click(screen.getByRole('button', { name: 'Remove link' }));
    expect(mocks.remove).toHaveBeenCalledWith('link-1', '123456');
  });

  it('lists a removed link and allows it again only with a proof', async () => {
    mocks.list.mockResolvedValue({
      links: [],
      removed: [{ id: 'gone-1', provider: 'login.example.org', email: 'old@example.org', removedAt: '2026-11-02T10:00:00Z' }],
    });
    open();
    expect(await screen.findByText('old@example.org at login.example.org')).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Allow again' }));
    expect(screen.getByRole('button', { name: 'Allow again' })).toBeDisabled();
    await user.type(screen.getByRole('textbox', { name: /code/i }), '123456');
    await user.click(screen.getByRole('button', { name: 'Allow again' }));
    expect(mocks.allow).toHaveBeenCalledWith('gone-1', '123456');
    expect(mocks.remove).not.toHaveBeenCalled();
  });

  it('turns the web vault back on with a proof', async () => {
    mocks.profileGet.mockResolvedValue({ allowWebVault: false });
    mocks.list.mockResolvedValue({ links: [] });
    open();
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Turn on' }));
    await user.type(screen.getByRole('textbox', { name: /code/i }), '123456');
    await user.click(screen.getByRole('button', { name: 'Turn on' }));
    expect(mocks.setChoices).toHaveBeenCalledWith({ allowWebVault: true, proof: '123456' });
  });

  it('asks a server without the feature nothing and shows nothing', async () => {
    mocks.features = [];
    const { container } = open();
    await vi.waitFor(() => expect(mocks.profileGet).toHaveBeenCalled());
    expect(mocks.list).not.toHaveBeenCalled();
    expect(container).toBeEmptyDOMElement();
  });
});
