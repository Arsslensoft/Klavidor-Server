import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { fakeSecretKey } from '@/test/fake-crypto';
import { renderWithIntl } from '@/test/render';
import { SecretKeyCard, type SecretKeyCardProps } from './SecretKeyCard';

const KEY = fakeSecretKey();

describe('after a Secret Key is added to an account', () => {
  it('offers to replace the vault key too', async () => {
    const actions = {
      askProof: vi.fn(async () => true),
      newKey: vi.fn(async () => KEY),
      add: vi.fn(async () => true),
      make: vi.fn(async () => true),
      look: vi.fn(async () => undefined),
      useHere: vi.fn(async () => true),
    } satisfies SecretKeyCardProps['actions'];
    const replaceKey = vi.fn();
    renderWithIntl(
      <SecretKeyCard email="ada@example.org" state="add" secondStep={false} busy={false} actions={actions} replaceKey={replaceKey} />,
    );
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add a Secret Key' }));
    await user.click(screen.getByRole('button', { name: 'Make my Secret Key' }));
    await user.type(await screen.findByLabelText(/type the last 5 characters/), KEY.slice(-5));
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.type(await screen.findByLabelText(/Your master password/), 'tarmac lantern pickle orbit');
    await user.click(screen.getByRole('button', { name: 'Add the Secret Key' }));
    await user.click(await screen.findByRole('button', { name: 'Replace vault key' }));
    expect(replaceKey).toHaveBeenCalled();
  });
});
