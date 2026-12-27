import { afterEach, describe, expect, it, vi } from 'vitest';
import { SETTLE_AFTER_MS, clearUnsureOnSignIn, unsureNotes } from './unsureNotes';

afterEach(() => localStorage.clear());

describe('the note of an outcome that is not known', () => {
  it('stays until it is cleared, and a refusal puts back what was noted before', () => {
    unsureNotes.raise('Sam@Example.org', 'vaultKey');
    const putBack = unsureNotes.raise('sam@example.org', 'password');
    putBack();
    expect(unsureNotes.all()).toEqual([{ email: 'sam@example.org', what: 'vaultKey' }]);
    unsureNotes.clear('sam@example.org');
    expect(unsureNotes.all()).toEqual([]);
  });

  it('is not settled by a sign-in soon after the write was sent, and is by one that used the new key', () => {
    const now = vi.spyOn(Date, 'now').mockReturnValue(1_000_000);
    unsureNotes.raise('sam@example.org', 'secretKey');
    unsureNotes.settle('sam@example.org');
    expect(unsureNotes.all()).toHaveLength(1);
    now.mockReturnValue(1_000_000 + SETTLE_AFTER_MS);
    unsureNotes.settle('sam@example.org');
    expect(unsureNotes.all()).toEqual([]);
    unsureNotes.raise('sam@example.org', 'vaultKey');
    unsureNotes.proven('sam@example.org');
    expect(unsureNotes.all()).toEqual([]);
    now.mockRestore();
  });

  it('goes when a sign-in opens the vault, not when this session is locked and opened again', () => {
    let state = { status: 'unlocked', email: 'sam@example.org' };
    let listener = () => undefined as void;
    const settle = vi.fn();
    clearUnsureOnSignIn(
      { getState: () => state, subscribe: (next: () => void) => (listener = next) },
      { settle },
    );
    const move = (status: string) => {
      state = { ...state, status };
      listener();
    };

    move('locked');
    move('unlocked');
    expect(settle).not.toHaveBeenCalled();
    move('signed-out');
    move('locked');
    expect(settle).not.toHaveBeenCalled();
    move('unlocked');
    expect(settle).toHaveBeenCalledTimes(1);
    expect(settle).toHaveBeenCalledWith('sam@example.org');
  });
});
