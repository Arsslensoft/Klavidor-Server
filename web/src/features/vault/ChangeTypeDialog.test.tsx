import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { ChangeTypeDialog } from './ChangeTypeDialog';
import type { VaultItem } from './vault';

const navigate = vi.hoisted(() => vi.fn());
vi.mock('@tanstack/react-router', () => ({ useNavigate: () => navigate }));

const item: VaultItem = {
  id: '00000000-0000-4000-8000-0000000000a1',
  owner: 'user:00000000-0000-4000-8000-0000000000aa',
  kind: 'note',
  revision: 1,
  keyVersion: 1,
  data: { title: 'GitHub', text: 'a1b2c-d3e4f\n12345-67890' },
  sizes: { ciphertext: 1, itemKey: 1 },
};

beforeEach(() => navigate.mockReset());

describe('Change to', () => {
  it('lists the recognised type first, marked, with the keyboard on it', async () => {
    const onClose = vi.fn();
    renderWithIntl(<ChangeTypeDialog item={item} onClose={onClose} />);
    expect(screen.getByRole('dialog', { name: 'Change to' })).toBeInTheDocument();
    const first = await screen.findByRole('button', { name: /Recovery codes/ });
    expect(first).toHaveTextContent('Suggested');
    await waitFor(() => expect(first).toHaveFocus());

    await userEvent.setup().keyboard('{Enter}');

    expect(onClose).toHaveBeenCalled();
    // The address carries the item's id and the type, nothing of its content.
    expect(navigate).toHaveBeenCalledWith({ to: '/vault/new', search: { changeOf: item.id, to: 'backupCodes' } });
  });

  it('offers no code and no key where there is none', async () => {
    renderWithIntl(<ChangeTypeDialog item={item} onClose={vi.fn()} />);
    await screen.findByRole('button', { name: /Recovery codes/ });
    expect(screen.queryByRole('button', { name: /MFA|Authenticator|Key/ })).not.toBeInTheDocument();
  });
});
