import { screen } from '@testing-library/react';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DeviceKeyBanner } from '@/features/account/DeviceKeyBanner';
import { renderWithIntl } from '@/test/render';
import { clearProofStateWithSession, proofState } from './proofState';
import type { SessionStatus } from './session';

vi.mock('@/app/actions', () => ({ signOut: vi.fn() }));
vi.mock('@tanstack/react-router', () => ({ useNavigate: () => vi.fn() }));

afterEach(() => proofState.set('ok'));

describe('what the page says about the second device key', () => {
  it('says nothing while it signs, and offers no sign-in for a failure that may pass', () => {
    renderWithIntl(<DeviceKeyBanner />);
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
    act(() => proofState.set('busy'));
    expect(screen.getByRole('status')).toHaveTextContent("couldn't use its sign-in key just now");
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it.each(['refused', 'stuck', 'lost'] as const)('offers to sign in again when the key is %s', (state) => {
    renderWithIntl(<DeviceKeyBanner />);
    act(() => proofState.set(state));
    expect(screen.getByRole('button', { name: 'Sign in again' })).toBeInTheDocument();
  });

  it('keeps why a lost key signed the person out until the next sign-in', () => {
    let status: SessionStatus = 'unlocked';
    let notify = () => {};
    clearProofStateWithSession({
      getState: () => ({ status }) as never,
      subscribe: (listener) => {
        notify = listener;
        return () => {};
      },
    });
    const moveTo = (next: SessionStatus) => {
      status = next;
      notify();
    };
    proofState.set('lost');
    moveTo('signed-out');
    expect(proofState.get()).toBe('lost');
    moveTo('locked');
    expect(proofState.get()).toBe('ok');
    proofState.set('refused');
    moveTo('signed-out');
    expect(proofState.get()).toBe('ok');
  });
});
