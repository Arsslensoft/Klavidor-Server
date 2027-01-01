import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import type { FormResult } from '../saveFlow';
import type { ItemData, VaultItem } from '../vault';
import { KindForm } from './index';

const ID = '11111111-1111-4111-8111-111111111111';

function setup(kind: 'login' | 'note' | 'card', data: ItemData) {
  const prefill: VaultItem = { id: ID, owner: 'user:u', kind, revision: 1, keyVersion: 1, data, sizes: { ciphertext: 0, itemKey: 0 } };
  const onSubmit = vi.fn<(result: FormResult) => void>();
  renderWithIntl(<KindForm kind={kind} prefill={prefill} submitLabel="Save" onCancel={vi.fn()} onSubmit={onSubmit} />);
  return { onSubmit, user: userEvent.setup({ delay: null }) };
}

const save = () => screen.getByRole('button', { name: 'Save' });

describe('values longer than a form takes', () => {
  const long = 'k'.repeat(10_001);

  it('saves a long value the form opened with, untouched', async () => {
    const fields = [{ name: 'Key', kind: 'hidden', value: long }];
    const { onSubmit, user } = setup('card', { name: ' Card ', cardholder: 'Ana', note: long, fields });
    await user.click(save());
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    expect((onSubmit.mock.calls[0]?.[0] as FormResult).fields).toMatchObject({ name: 'Card', note: long, fields });
  });

  it('says that a long custom field is too long once it is changed', async () => {
    const { onSubmit, user } = setup('card', { name: 'Card', cardholder: 'Ana', fields: [{ name: 'Key', kind: 'text', value: long }] });
    await user.type(screen.getByRole('textbox', { name: 'Field 1 value' }), 'x');
    await user.click(save());
    expect(await screen.findByText("That's too long.")).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('says that there are too many websites', async () => {
    const urls = Array.from({ length: 51 }, (_, at) => `https://site${at}.example`);
    const { onSubmit, user } = setup('login', { name: 'Sites', urls });
    await user.click(save());
    expect(await screen.findByText("That's too long.")).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });
});
