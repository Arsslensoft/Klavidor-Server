import { describe, expect, it } from 'vitest';
import { asksForSecretKey, secretKeyFace } from './useSecretKeyCard';

const state = { here: false, current: false, used: false, known: false, copy: false, takes: true };

describe('whether a password proof asks for the Secret Key', () => {
  it('does not ask a browser that holds it', () => {
    expect(asksForSecretKey({ ...state, here: true, used: true }, 2)).toBe(false);
  });

  it('asks where the account or this browser used one and none is held', () => {
    expect(asksForSecretKey(state, 2)).toBe(true);
    expect(asksForSecretKey({ ...state, used: true }, 0)).toBe(true);
    expect(asksForSecretKey(undefined, 2)).toBe(true);
  });

  it('asks nothing of an account that has none', () => {
    expect(asksForSecretKey(state, 0)).toBe(false);
    expect(asksForSecretKey(state, undefined)).toBe(false);
  });
});

describe('the Secret Key card', () => {
  it('offers one to an account whose master password stands alone', () => {
    expect(secretKeyFace(state, true, 0)).toBe('add');
  });

  it('never offers another where one is used, whatever the server says', () => {
    expect(secretKeyFace(state, true, 2)).toBe('show');
    expect(secretKeyFace({ ...state, used: true, known: true }, true, 0)).toBe('show');
    expect(secretKeyFace({ ...state, copy: true }, false, 0)).toBe('show');
  });

  it('can be added again where one was sent and never seen to open the account', () => {
    expect(secretKeyFace({ ...state, here: true, used: true }, true, 0)).toBe('add');
  });

  it('has one made for an account with no password, on a server that keeps it', () => {
    expect(secretKeyFace(state, false, 0)).toBe('make');
    expect(secretKeyFace({ ...state, takes: false }, false, 0)).toBeUndefined();
  });

  it('shows nothing until the account is known', () => {
    expect(secretKeyFace(undefined, true, 0)).toBeUndefined();
    expect(secretKeyFace(state, undefined, 0)).toBeUndefined();
  });
});
