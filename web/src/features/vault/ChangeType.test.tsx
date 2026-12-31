import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NO_DEFINITIONS } from '@/api/customFields';
import { renderWithIntl } from '@/test/render';
import type { VaultItem } from './vault';

const ME = '00000000-0000-4000-8000-0000000000aa';
const SOURCE = '00000000-0000-4000-8000-0000000000a1';
const NEW_ID = '00000000-0000-4000-8000-0000000000e1';

const state = vi.hoisted(() => ({
  item: undefined as VaultItem | undefined,
  search: {} as { changeOf?: string; to?: string },
  convert: vi.fn(),
  save: vi.fn(),
  navigate: vi.fn(),
}));

vi.mock('@/app/services', () => ({
  session: { getState: () => ({ userId: '00000000-0000-4000-8000-0000000000aa' }) },
}));
vi.mock('./exportRule', () => ({ useExportRule: () => ({ stays: () => false, checking: false }) }));
vi.mock('./hooks', () => ({
  useHidesSecrets: () => () => false,
  itemFiles: {},
  useVault: () => ({ active: [], all: [] }),
  useCanWrite: () => () => true,
  useCustomFieldDefinitions: () => NO_DEFINITIONS,
  useVaultItem: () => ({ item: state.item, isLoading: false }),
  useWritableCollections: () => ({ data: [], isPending: false }),
  useVaultActions: () => ({
    convert: { mutateAsync: state.convert },
    save: { mutateAsync: state.save },
    readBack: vi.fn(),
  }),
}));
vi.mock('@tanstack/react-router', async () => {
  const { createElement } = await import('react');
  return {
    useNavigate: () => state.navigate,
    useParams: () => ({}),
    useSearch: () => state.search,
    useRouter: () => ({ history: { back: vi.fn() } }),
    useCanGoBack: () => false,
    Link: ({ to, children, className }: { to: string; children: unknown; className?: string }) =>
      createElement('a', { href: to, className }, children as never),
  };
});

import NewItem from './NewItem';

function source(data: Record<string, unknown>, extra: Partial<VaultItem> = {}): VaultItem {
  return {
    id: SOURCE,
    owner: `user:${ME}`,
    kind: 'note',
    revision: 4,
    keyVersion: 1,
    data,
    sizes: { ciphertext: 1, itemKey: 1 },
    ...extra,
  };
}

const CODES = { title: 'GitHub recovery codes', name: 'GitHub recovery codes', text: 'a1b2c-d3e4f\n[x] f6g7h-8i9j0' };
const NOTICE = 'Check what was filled in. Saving moves the original to the Trash.';

beforeEach(() => {
  for (const fn of [state.convert, state.save, state.navigate]) fn.mockReset();
  state.convert.mockImplementation(async ({ request }: { request: { id: string; kind: string; source: VaultItem } }) => ({
    created: { ...request.source, id: NEW_ID, kind: request.kind, revision: 1 },
    undo: { sourceId: SOURCE, createdId: NEW_ID, createdRevision: 1, changed: [] },
  }));
  state.item = source(CODES);
  state.search = { changeOf: SOURCE, to: 'backupCodes' };
});

describe('Change type', () => {
  it('opens the type’s form filled in, and saves it in the item’s place', async () => {
    renderWithIntl(<NewItem />);
    expect(await screen.findByRole('heading', { name: 'New recovery codes' })).toBeInTheDocument();
    expect(screen.getByText(NOTICE)).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(state.convert).toHaveBeenCalledOnce());
    const [{ request }] = state.convert.mock.calls[0] as [{ request: Record<string, unknown> }];
    expect(request).toMatchObject({
      kind: 'backup-codes',
      filesStay: false,
      links: [],
      fields: {
        serviceName: 'GitHub',
        codes: [
          { code: 'a1b2c-d3e4f', used: false },
          { code: 'f6g7h-8i9j0', used: true },
        ],
      },
    });
    await waitFor(() =>
      expect(state.navigate).toHaveBeenCalledWith({ to: '/vault/$itemId', params: { itemId: NEW_ID }, replace: true }),
    );
    expect(state.save).not.toHaveBeenCalled();
  });

  it('writes nothing when the form is left', async () => {
    renderWithIntl(<NewItem />);
    await screen.findByText(NOTICE);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Cancel' }));
    expect(state.convert).not.toHaveBeenCalled();
  });

  it('says that a note with files is kept', async () => {
    state.item = source({ ...CODES, attachments: [{ id: 'a1', name: 'map.png', size: 3, key: 'k', addedAt: 1 }] });
    renderWithIntl(<NewItem />);
    expect(
      await screen.findByText('This note has attached files, which only a note can hold, so the note is kept too.'),
    ).toBeInTheDocument();
    expect(screen.queryByText(NOTICE)).not.toBeInTheDocument();
  });

  it('offers no form for an item in the Trash, though the address can be typed', () => {
    state.item = source({ ...CODES, trashedAt: '2026-12-30T00:00:00Z' });
    renderWithIntl(<NewItem />);
    expect(screen.getByText("This item can't be changed to that type.")).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
  });
});
