import { waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { clearLockMark, markLocked } from '@/app/lockMarks';
import { session } from '@/app/services';
import { renderWithIntl } from '@/test/render';
import SsoReturn from './SsoReturn';

const mocks = vi.hoisted(() => ({
  profile: vi.fn(),
  completeSso: vi.fn(),
  unlockWithTrustedDevice: vi.fn(),
  navigate: vi.fn(async (_to: unknown) => undefined),
  search: { code: 'code', state: 'state' } as { code: string; state: string },
}));

vi.mock('@/ui/AuthPage', () => ({
  AuthPage: ({ children }: { children: ReactNode }) => <main>{children}</main>,
}));
vi.mock('@tanstack/react-router', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@tanstack/react-router')>()),
  Link: ({ children }: { children: ReactNode }) => <a href="/sign-in">{children}</a>,
  getRouteApi: () => ({ useSearch: () => mocks.search }),
  useNavigate: () => mocks.navigate,
  useRouter: () => ({}),
}));
vi.mock('@/app/services', async () => {
  const { createSession } = await import('@/app/session');
  return { api: {}, session: createSession() };
});
vi.mock('@/api/profile', () => ({ createProfileApi: () => ({ get: mocks.profile }) }));
vi.mock('./ssoFlow', () => ({ completeSso: mocks.completeSso }));
vi.mock('./trustedDevice', () => ({ unlockWithTrustedDevice: mocks.unlockWithTrustedDevice }));

describe('back from single sign-on in a browser with no copy of the key', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.completeSso.mockResolvedValue({ status: 'signed-in', email: 'ada@example.co', admin: false });
    mocks.unlockWithTrustedDevice.mockResolvedValue(false);
  });

  // A code is finished once per page load, so each sign-in here has its own.
  it('asks for the master password of an account that has one', async () => {
    mocks.search = { code: 'first', state: 'state' };
    mocks.profile.mockResolvedValue({ hasPassword: true });
    renderWithIntl(<SsoReturn />);
    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith(expect.objectContaining({ to: '/unlock' })));
  });

  it('asks another device to approve an account with none', async () => {
    mocks.search = { code: 'second', state: 'state' };
    mocks.profile.mockResolvedValue({ hasPassword: false });
    renderWithIntl(<SsoReturn />);
    await waitFor(() =>
      expect(mocks.navigate).toHaveBeenCalledWith(expect.objectContaining({ to: '/sign-in/device' })),
    );
  });
});

describe('the address single sign-on came back to', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.profile.mockResolvedValue({ hasPassword: false });
    mocks.unlockWithTrustedDevice.mockResolvedValue(false);
  });

  it('does not act again on an outcome it has already acted on', async () => {
    mocks.search = { code: 'twice', state: 'state' };
    mocks.completeSso
      .mockResolvedValue({ status: 'lost' })
      .mockResolvedValueOnce({ status: 'signed-in', email: 'ada@example.co', admin: false });
    const first = renderWithIntl(<SsoReturn />);
    await waitFor(() => expect(mocks.unlockWithTrustedDevice).toHaveBeenCalledOnce());
    first.unmount();
    renderWithIntl(<SsoReturn />);
    await waitFor(() => expect(mocks.completeSso).toHaveBeenCalledTimes(2));
    expect(mocks.unlockWithTrustedDevice).toHaveBeenCalledOnce();
  });
});

describe('back from single sign-on to a vault that was locked here', () => {
  const signedIn = (proven?: boolean) => async () => {
    session.signedIn({ email: 'ada@example.co', userId: 'user-1', deviceId: 'device-1', admin: false });
    return { status: 'signed-in', email: 'ada@example.co', admin: false, proven };
  };

  beforeEach(() => {
    vi.clearAllMocks();
    clearLockMark('user-1');
    mocks.profile.mockResolvedValue({ hasPassword: false });
    mocks.unlockWithTrustedDevice.mockResolvedValue(false);
  });

  it('opens nothing with a sign-in the provider did not show to be a new one', async () => {
    markLocked('user-1');
    mocks.search = { code: 'stale', state: 'state' };
    mocks.completeSso.mockImplementation(signedIn());
    renderWithIntl(<SsoReturn />);
    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith(expect.objectContaining({ to: '/unlock' })));
    expect(mocks.unlockWithTrustedDevice).not.toHaveBeenCalled();
  });

  it('goes on with one it did', async () => {
    markLocked('user-1');
    mocks.search = { code: 'anew', state: 'state' };
    mocks.completeSso.mockImplementation(signedIn(true));
    renderWithIntl(<SsoReturn />);
    await waitFor(() => expect(mocks.unlockWithTrustedDevice).toHaveBeenCalled());
  });

  it('opens nothing with a sign-in the server says was not a new one', async () => {
    mocks.search = { code: 'kept', state: 'state' };
    mocks.completeSso.mockImplementation(signedIn(false));
    renderWithIntl(<SsoReturn />);
    await waitFor(() => expect(mocks.navigate).toHaveBeenCalledWith(expect.objectContaining({ to: '/unlock' })));
    expect(mocks.unlockWithTrustedDevice).not.toHaveBeenCalled();
  });
});
