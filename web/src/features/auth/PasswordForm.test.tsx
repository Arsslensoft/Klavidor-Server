import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { createSecretKeyStore, memoryBackend } from '@/features/secretKey/store';
import { fakeSecretKey } from '@/test/fake-crypto';
import { renderWithIntl } from '@/test/render';
import { PasswordForm } from './PasswordForm';

const EMAIL = 'ada@example.org';
const NONE = 'This account has no Secret Key';

async function form(passwordOnly: boolean) {
  const store = createSecretKeyStore(memoryBackend());
  await store.pend(EMAIL, fakeSecretKey(), { passwordOnly });
  const onSubmit = vi.fn();
  const view = renderWithIntl(
    <PasswordForm email={EMAIL} store={store} onSubmit={onSubmit} submitLabel="Open" error={{ id: 'error.credentialsHeldKey' }} />,
  );
  await screen.findByRole('button', { name: 'Enter a different Secret Key' });
  return { onSubmit, view };
}

describe('the password form with a Secret Key on its way', () => {
  it('lets the person say the account has none, and sends the password on its own only then', async () => {
    const { onSubmit } = await form(true);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Master password'), 'tarmac lantern pickle orbit');
    await user.click(screen.getByRole('button', { name: 'Open' }));
    expect(onSubmit).toHaveBeenLastCalledWith('tarmac lantern pickle orbit');
    await user.click(screen.getByRole('checkbox', { name: NONE }));
    await user.click(screen.getByRole('button', { name: 'Open' }));
    expect(onSubmit).toHaveBeenLastCalledWith('tarmac lantern pickle orbit', undefined, { withoutKey: true });
  });

  it('offers no such thing for an account that was made with a key', async () => {
    await form(false);
    expect(screen.queryByRole('checkbox', { name: NONE })).toBeNull();
  });
});

describe('the password form of an account the server says has a key', () => {
  it('asks for it at once where this browser holds none', async () => {
    renderWithIntl(
      <PasswordForm email={EMAIL} store={createSecretKeyStore(memoryBackend())} accountHasKey onSubmit={vi.fn()} submitLabel="Open" />,
    );
    expect(await screen.findByLabelText('Secret Key')).toBeInTheDocument();
  });
});
