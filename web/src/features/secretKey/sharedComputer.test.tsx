import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { PasswordForm } from '@/features/auth/PasswordForm';
import { fakeSecretKey } from '@/test/fake-crypto';
import { renderWithIntl } from '@/test/render';
import { EmergencySheet } from './EmergencySheet';
import { createSecretKeyStore, memoryBackend, secretKeys } from './store';

const SHARED = "This is a shared computer. Don't keep the Secret Key here.";

describe('"This is a shared computer"', () => {
  it('is asked where a new key is made, and takes effect at once', async () => {
    const email = 'sheet@example.org';
    renderWithIntl(<EmergencySheet email={email} secretKey={fakeSecretKey()} doneLabel="Continue" onDone={vi.fn()} />);
    await userEvent.setup().click(screen.getByRole('checkbox', { name: SHARED }));
    await waitFor(async () => expect((await secretKeys.find(email)).shared).toBe(true));
  });

  it('counts on the sign-in form where this browser holds the key and none is typed', async () => {
    const email = 'held@example.org';
    const store = createSecretKeyStore(memoryBackend());
    await store.confirm(email, fakeSecretKey());
    const onSubmit = vi.fn();
    renderWithIntl(<PasswordForm email={email} store={store} onSubmit={onSubmit} submitLabel="Open" />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('checkbox', { name: SHARED }));
    await user.type(screen.getByLabelText('Master password'), 'tarmac lantern pickle orbit');
    await user.click(screen.getByRole('button', { name: 'Open' }));
    expect(onSubmit).toHaveBeenCalledWith('tarmac lantern pickle orbit', undefined, { shared: true });
  });
});
