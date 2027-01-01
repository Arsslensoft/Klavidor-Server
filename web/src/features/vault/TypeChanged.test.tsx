import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { offerUndo } from './convertSave';
import { TypeChanged } from './TypeChanged';
import type { VaultItem } from './vault';

const state = vi.hoisted(() => ({ navigate: vi.fn(), unconvert: vi.fn() }));
vi.mock('@tanstack/react-router', () => ({ useNavigate: () => state.navigate }));
vi.mock('./hooks', () => ({
  useCanWrite: () => () => true,
  useVaultActions: () => ({ unconvert: { mutateAsync: state.unconvert } }),
}));

const item: VaultItem = {
  id: '00000000-0000-4000-8000-0000000000e1',
  owner: 'user:00000000-0000-4000-8000-0000000000aa',
  kind: 'backup-codes',
  revision: 1,
  keyVersion: 1,
  data: { serviceName: 'GitHub', codes: [] },
  sizes: { ciphertext: 1, itemKey: 1 },
};

const conversion = { sourceId: '00000000-0000-4000-8000-0000000000a1', createdId: item.id, createdRevision: 1, changed: [] };

beforeEach(() => {
  state.navigate.mockReset();
  state.unconvert.mockReset();
});
afterEach(() => act(() => offerUndo(undefined)));

describe('Type changed', () => {
  it('undoes the change and goes back to the original', async () => {
    state.unconvert.mockResolvedValue({ id: conversion.sourceId });
    offerUndo(conversion);
    renderWithIntl(<TypeChanged item={item} />);
    expect(screen.getByRole('status')).toHaveTextContent('Type changed');
    await userEvent.setup().click(screen.getByRole('button', { name: 'Undo' }));
    await waitFor(() =>
      expect(state.navigate).toHaveBeenCalledWith({
        to: '/vault/$itemId',
        params: { itemId: conversion.sourceId },
        replace: true,
      }),
    );
    expect(state.unconvert.mock.calls[0]?.[0]).toMatchObject({ conversion });
    expect(screen.queryByText('Type changed')).not.toBeInTheDocument();
  });

  it('says when it could not be undone', async () => {
    state.unconvert.mockRejectedValue(new Error('offline'));
    offerUndo(conversion);
    renderWithIntl(<TypeChanged item={item} />);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Undo' }));
    expect(await screen.findByText('The change could not be undone.')).toBeInTheDocument();
  });

  it('is not offered once the new item has changed', () => {
    offerUndo(conversion);
    renderWithIntl(<TypeChanged item={{ ...item, revision: 2 }} />);
    expect(screen.queryByText('Type changed')).not.toBeInTheDocument();
  });
});
