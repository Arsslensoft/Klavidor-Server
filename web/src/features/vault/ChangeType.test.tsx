import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NO_DEFINITIONS } from '@/api/customFields';
import { ApiError } from '@/api/errors';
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
  held: false,
  all: [] as VaultItem[],
  may: vi.fn(),
}));

vi.mock('@/app/services', () => ({
  session: { getState: () => ({ userId: '00000000-0000-4000-8000-0000000000aa' }) },
}));
vi.mock('./exportRule', () => ({ useExportRule: () => ({ stays: () => false, checking: false }) }));
vi.mock('./convertRule', () => ({
  useTypeHeld: () => ({ held: state.held, checking: false }),
  mayChangeType: state.may,
}));
vi.mock('./hooks', () => ({
  useHidesSecrets: () => () => false,
  itemFiles: {},
  useVault: () => ({ active: [], all: state.all }),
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

import { ConvertSaveError } from './convertSave';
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
  for (const fn of [state.convert, state.save, state.navigate, state.may]) fn.mockReset();
  state.held = false;
  state.all = [];
  state.may.mockResolvedValue(true);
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

  it('offers no form where the item’s space keeps it the type it is', () => {
    state.held = true;
    renderWithIntl(<NewItem />);
    expect(screen.getByText("This item can't be changed to that type.")).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
  });

  it('saves nothing when a rule read at saving forbids it', async () => {
    state.may.mockResolvedValue(false);
    renderWithIntl(<NewItem />);
    await screen.findByText(NOTICE);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText("This item can't be changed to that type.")).toBeInTheDocument();
    expect(state.convert).not.toHaveBeenCalled();
  });

  it('saves nothing when the rules can’t be read', async () => {
    state.may.mockRejectedValue(new Error('offline'));
    renderWithIntl(<NewItem />);
    await screen.findByText(NOTICE);
    const save = screen.getByRole('button', { name: 'Save' });
    await userEvent.setup().click(save);
    await waitFor(() => expect(state.may).toHaveBeenCalled());
    expect(state.convert).not.toHaveBeenCalled();
  });

  it('fills the form again when the item changed, and saves nothing old on the next press', async () => {
    state.convert.mockImplementationOnce(async () => {
      state.item = source({ ...CODES, text: 'z9y8x-w7v6u' }, { revision: 5 });
      throw new ConvertSaveError('changed');
    });
    renderWithIntl(<NewItem />);
    await screen.findByText(NOTICE);
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(
      await screen.findByText('The item changed meanwhile, so nothing was saved. The form is filled from it again: check it and save.'),
    ).toBeInTheDocument();
    await user.click(await screen.findByRole('button', { name: 'Save' }));
    await waitFor(() => expect(state.convert).toHaveBeenCalledTimes(2));
    const [{ request }] = state.convert.mock.calls[1] as [{ request: Record<string, unknown> }];
    expect(request).toMatchObject({ source: { revision: 5 }, fields: { codes: [{ code: 'z9y8x-w7v6u', used: false }] } });
  });

  it('keeps what was typed when another item of the change was written meanwhile', async () => {
    state.convert.mockRejectedValueOnce(
      new ApiError(409, { type: 'urn:kemlock:problem:stale-revision', title: 'stale', status: 409 }),
    );
    renderWithIntl(<NewItem />);
    await screen.findByText(NOTICE);
    const user = userEvent.setup();
    await user.type(screen.getByRole('textbox', { name: /service/i }), ' work');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(
      await screen.findByText('Another app changed this item first. It has been reloaded: look it over and save again.'),
    ).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(state.convert).toHaveBeenCalledTimes(2));
    const [{ request }] = state.convert.mock.calls[1] as [{ request: Record<string, unknown> }];
    expect(request).toMatchObject({ fields: { serviceName: 'GitHub work' } });
  });

  it('says nothing of a change once the new item of an earlier try is there', async () => {
    state.convert.mockImplementationOnce(async ({ request }: { request: { id: string } }) => {
      state.item = source({ ...CODES, trashedAt: '2026-12-31T00:00:00Z' }, { revision: 5 });
      state.all = [source(CODES, { id: request.id, kind: 'backup-codes', revision: 1 })];
      throw new Error('offline');
    });
    renderWithIntl(<NewItem />);
    await screen.findByText(NOTICE);
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled());
    expect(screen.queryByRole('button', { name: 'Reload latest' })).not.toBeInTheDocument();
  });

  it('offers no form for an item in the Trash, though the address can be typed', () => {
    state.item = source({ ...CODES, trashedAt: '2026-12-30T00:00:00Z' });
    renderWithIntl(<NewItem />);
    expect(screen.getByText("This item can't be changed to that type.")).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
  });
});
