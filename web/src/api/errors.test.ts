import { describe, expect, it, vi } from 'vitest';
import { problem } from '@/test/render';
import { createApi } from './client';
import {
  ApiError,
  KeyWriteUnknownError,
  NetworkError,
  SessionRenewedError,
  asKeyWriteError,
  keysMayHaveChanged,
} from './errors';

const answered = (status: number, slug?: string) =>
  new ApiError(status, slug ? ({ type: `urn:kemlock:problem:${slug}`, title: slug } as never) : undefined);

describe('a write of the account\'s keys that was sent', () => {
  it.each([
    ['no answer', new NetworkError(new Error('offline'))],
    ['a time limit', answered(504, 'request-timeout')],
    ['an older server\'s time limit', answered(408)],
    ['a server error', answered(500, 'internal')],
    ['a proof sent twice', answered(401, 'invalid-dpop-proof')],
    ['a session that is over', answered(401, 'session-ended')],
    ['a refused token', answered(401, 'unauthorized')],
    ['a renewed session', new SessionRenewedError()],
    ['a proxy\'s own refusal', answered(403)],
  ])('may have landed after %s', (_, error) => {
    expect(keysMayHaveChanged(error)).toBe(true);
  });

  it.each([
    answered(403, 'proof-refused'),
    answered(403, 'proof-required'),
    answered(409, 'rotation-conflicts'),
    answered(422, 'invalid-request'),
    answered(400, 'invalid-request'),
    answered(429, 'too-many-requests'),
    answered(413),
  ])('was not carried out after %s', (error) => {
    expect(keysMayHaveChanged(error)).toBe(false);
  });

  it('says every open outcome as not known, and a refusal as itself', () => {
    for (const open of [
      answered(401, 'invalid-dpop-proof'),
      new SessionRenewedError(),
      new NetworkError(new Error('offline')),
      answered(504, 'request-timeout'),
      answered(503, 'account-busy'),
      answered(409, 'account-changed'),
    ]) {
      expect(asKeyWriteError(open)).toBeInstanceOf(KeyWriteUnknownError);
    }
    const refused = answered(403, 'proof-refused');
    expect(asKeyWriteError(refused)).toBe(refused);
  });

  it('may have landed when the token is refused and the renewal too', async () => {
    const tokens = { access: 'a', refresh: 'r', accessExpiresAt: Date.now() + 600_000, refreshExpiresAt: Date.now() + 600_000 };
    const ended = vi.fn();
    const api = createApi({
      origin: 'https://vault.example.org',
      tokens: { get: () => tokens, set: () => undefined, clear: () => undefined },
      dpop: async () => 'proof',
      fetch: async () => problem(401, 'session-ended', {}, { 'WWW-Authenticate': 'DPoP error="invalid_token"' }),
      onSessionEnded: ended,
    });
    const sent = api.send({ method: 'POST', path: '/kem/v1/account/rotation', body: { loginState: 'state' } });
    await expect(sent).rejects.toSatisfy(keysMayHaveChanged);
    expect(ended).toHaveBeenCalled();
  });
});
