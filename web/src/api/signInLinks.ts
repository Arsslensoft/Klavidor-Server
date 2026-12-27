// The single sign-on identities that can sign in to the account
// (crates/kemlock-api-kem, `/kem/v1/account/sign-in-links`). A server without `approval-proof` has
// no such route.
//
//   GET    /kem/v1/account/sign-in-links               -> { links, removed }
//   DELETE /kem/v1/account/sign-in-links/{id}          { proof? } -> 204, ends the sessions it started
//   DELETE /kem/v1/account/sign-in-links/removed/{id}  { proof? } -> 204, allows a removed link again
import type { Api } from './client';
import type { Proof } from './twoStep';

export interface SignInLinkDto {
  id: string;
  /** The host of the provider's address. */
  provider: string;
  email: string;
  /** RFC 3339. */
  linkedAt: string;
  lastSignInAt?: string | null | undefined;
}

/** A link that was removed: it is not made again until the account's owner allows it. */
export interface RemovedSignInLinkDto {
  /** The id the link had. */
  id: string;
  provider: string;
  email: string;
  /** RFC 3339. */
  removedAt?: string | null | undefined;
}

export interface SignInLinksDto {
  links: SignInLinkDto[];
  removed?: RemovedSignInLinkDto[] | undefined;
}

export function createSignInLinksApi(api: Pick<Api, 'request' | 'send'>) {
  const path = '/kem/v1/account/sign-in-links';
  return {
    list: () => api.request<SignInLinksDto>({ method: 'GET', path }),
    remove: (id: string, proof?: Proof) =>
      api.send({
        method: 'DELETE',
        path: `${path}/${encodeURIComponent(id)}`,
        body: proof === undefined ? {} : { proof },
      }),
    allow: (id: string, proof?: Proof) =>
      api.send({
        method: 'DELETE',
        path: `${path}/removed/${encodeURIComponent(id)}`,
        body: proof === undefined ? {} : { proof },
      }),
  };
}
