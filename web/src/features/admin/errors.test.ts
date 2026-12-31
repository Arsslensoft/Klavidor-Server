import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api/errors';
import { describeAdminError } from './errors';

const refused = (slug: string, detail?: string) =>
  new ApiError(409, { type: `urn:kemlock:problem:${slug}`, title: slug, status: 409, detail } as never);

describe('the words of the console for a refusal', () => {
  it('give the reason the server gives in words', () => {
    expect(describeAdminError(refused('wrong-state', 'this account has no authenticator app'))).toEqual({
      id: 'admin.refused.noApp',
    });
    expect(describeAdminError(refused('not-configured', "passkeys aren't set up on this server"))).toEqual({
      id: 'admin.refused.passkeysOff',
    });
    expect(describeAdminError(refused('setting-read-only'))).toEqual({ id: 'admin.refused.readOnly' });
    expect(describeAdminError(refused('home-change-waiting'))).toEqual({ id: 'admin.users.delete.homeWaiting' });
    const account = "another server asks to be the home of the account's vault, or of a space that goes with it: a server admin settles that first, then the account can be deleted";
    expect(describeAdminError(refused('home-change-waiting', account))).toEqual({ id: 'admin.users.erase.homeWaiting' });
    const issuer = 'issuer must be a public https:// address (set KEMLOCK_SSO_ALLOW_PRIVATE=true for a private or local provider)';
    expect(describeAdminError(refused('invalid-request', issuer))).toEqual({ id: 'admin.refused.ssoPrivate' });
  });

  it('are those of every page otherwise', () => {
    expect(describeAdminError(refused('wrong-state', 'something new'))).toEqual({ id: 'error.generic' });
    expect(describeAdminError(refused('not-found'))).toEqual({ id: 'error.notFound' });
  });
});
