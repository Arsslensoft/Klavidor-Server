// Deleting a space for everyone in it (`DELETE /kem/v1/spaces/{id}`): the body is the one deleting
// the account takes (eraseAccount.ts), a fresh password login, with a proof beside it when a second
// step is on. An account with no password sends the proof alone, or nothing just after signing in
// with single sign-on. Only an owner may, and only at the space's home server.
import type { Api } from './client';
import type { PasswordProof } from './eraseAccount';
import type { Proof } from './twoStep';

type Http = Pick<Api, 'send'>;

export function createEraseSpaceApi(http: Http) {
  return {
    erase: (spaceId: string, password: PasswordProof | undefined, proof?: Proof) =>
      http.send({
        method: 'DELETE',
        path: `/kem/v1/spaces/${spaceId}`,
        body: proof === undefined ? { ...password } : { ...password, proof },
      }),
  };
}

export type EraseSpaceApi = ReturnType<typeof createEraseSpaceApi>;
