// The copy button of a list row: what it puts on the clipboard, and what it is called.
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { copyText } from '@/lib/clipboard';
import { renderWithIntl } from '@/test/render';
import { RowCopy } from './ItemCopy';
import type { VaultItem } from './vault';

vi.mock('@/lib/clipboard', () => ({ copyText: vi.fn(() => Promise.resolve(true)) }));

const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

function item(kind: string, data: Record<string, unknown>): VaultItem {
  return { id: 'i1', owner: 'user:u1', kind, revision: 1, keyVersion: 1, data, sizes: { ciphertext: 0, itemKey: 0 } };
}

describe('the copy button of a row', () => {
  afterEach(() => vi.restoreAllMocks());

  it('copies the six digits of a safe code, as they are now', async () => {
    // The first second of window 5666667 of core's vectors.
    vi.spyOn(Date, 'now').mockReturnValue(1700000100000);
    renderWithIntl(<RowCopy item={item('safe-code', { name: 'Family', secret: SECRET, period: 300 })} />);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Copy the Family code' }));
    await waitFor(() => expect(copyText).toHaveBeenCalled());
    expect(vi.mocked(copyText).mock.calls).toEqual([['446085', { secret: true }]]);
  });

  it('does not call an item with no name by its kind in the middle of its label', () => {
    for (const [kind, data, label] of [
      ['login', { password: 'pw' }, 'Copy the password'],
      ['otp', { secret: 'JBSWY3DPEHPK3PXP' }, 'Copy the code'],
      ['safe-code', { secret: SECRET }, 'Copy the code'],
    ] as const) {
      const { unmount } = renderWithIntl(<RowCopy item={item(kind, data)} />);
      expect(screen.getByRole('button', { name: label })).toBeInTheDocument();
      unmount();
    }
  });
});
