import { renderHook, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { PasskeySignInDeps } from './passkeySignIn';
import { usePasskeySignIn } from './usePasskeySignIn';

const mocks = vi.hoisted(() => ({ answers: [] as unknown[] }));

vi.mock('./passkeySignIn', () => ({
  signInWithPasskey: vi.fn(async (deps: PasskeySignInDeps) => {
    mocks.answers.push(await deps.prompts?.compare('AAAA-BBBB'));
    mocks.answers.push(await deps.prompts?.secretKey(false));
    return { status: 'needs-password', reason: 'notCompared' };
  }),
}));

describe('the questions of a passkey sign-in', () => {
  it('are answered no when the screen goes away', async () => {
    const hook = renderHook(() => usePasskeySignIn());
    const signing = hook.result.current.signIn('ada@example.org');
    await waitFor(() => expect(hook.result.current.dialog).toBeTruthy());
    hook.unmount();
    await signing;
    expect(mocks.answers).toEqual([false, undefined]);
  });
});
