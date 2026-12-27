import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { ProfileDto } from '@/api/profile';
import { renderWithIntl } from '@/test/render';
import { ProfileView, type ProfileViewProps } from './ProfileView';
import { RotateKeysCard } from './RotateKeysCard';

const PROFILE: ProfileDto = {
  userId: 'u1',
  email: 'sam@example.org',
  name: 'Sam Rivera',
  sso: false,
  hasPassword: true,
  pendingEmail: null,
  twoStep: false,
  mail: true,
};

function view(over: Partial<ProfileViewProps>) {
  const replaceKey = vi.fn();
  renderWithIntl(
    <ProfileView
      profile={PROFILE}
      busy={false}
      actions={{
        saveIdentity: vi.fn(async () => true),
        cancelEmailChange: vi.fn(async () => true),
        changePassword: vi.fn(async () => true),
        askProof: vi.fn(async () => true),
        replaceKey,
      }}
      {...over}
    />,
  );
  return replaceKey;
}

describe('after a password change', () => {
  it('says a new password does not help against a copy, and offers to replace the vault key', async () => {
    const replaceKey = view({ passwordNotice: 'changedOthers' });
    expect(screen.getByText(/also replace your vault key/)).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: 'Replace vault key' }));
    expect(replaceKey).toHaveBeenCalledOnce();
  });

  it('says nothing of it before a change', () => {
    view({});
    expect(screen.queryByRole('button', { name: 'Replace vault key' })).toBeNull();
  });
});

describe('arriving from the prompt', () => {
  it('opens the replacement form without another click', () => {
    renderWithIntl(
      <RotateKeysCard
        openNow
        impact={{ contacts: [], passkeys: 0, emergency: 0, asContact: 0, recovery: 0, hasKit: false, hasPassword: true }}
        blocked={null}
        twoStep={false}
        busy={false}
        progress={null}
        done={null}
        actions={{
          start: vi.fn(async () => true),
          askProof: vi.fn(async () => true),
          readdPasskey: vi.fn(async () => true),
          dismiss: vi.fn(),
        }}
      />,
    );
    expect(screen.getByLabelText('Master password')).toBeTruthy();
  });
});
