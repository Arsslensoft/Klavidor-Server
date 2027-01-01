// Wires the danger card of a space: how this account proves itself, and the request.
import { useState } from 'react';
import { isApiError } from '@/api/errors';
import { createEraseAccountApi } from '@/api/eraseAccount';
import { createEraseSpaceApi } from '@/api/eraseSpace';
import { api } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import '@/i18n/account';
import { type Described, describeAccountError } from '../account/errors';
import { ProofMailProvider } from '../account/proofMail';
import { useKeyProof } from '../account/useKeyProof';
import { useProofWays } from '../account/useProofWays';
import { useRun } from '../account/useRun';
import { useCanMail } from '../account/useWireProof';
import { DeleteSpaceCard, type DeleteSpaceProps } from './DeleteSpaceCard';
import { deleteSpace } from './deleteSpaceModel';

const eraseApi = createEraseSpaceApi(api);
const accountApi = createEraseAccountApi(api);

export function describeDeleteSpaceError(error: unknown): Described {
  if (isApiError(error, 'sign-in-again')) return { id: 'space.delete.signInAgain' };
  if (isApiError(error, 'home-change-waiting')) return { id: 'space.delete.homeWaiting' };
  // Deleted already, or this account was taken out of it.
  if (isApiError(error) && error.status === 404) return { id: 'space.error.gone' };
  return describeAccountError(error);
}

/** `onDeleted` runs once the server has deleted the space. */
export function DeleteSpace({ spaceId, name, onDeleted }: { spaceId: string; name: string | null; onDeleted: () => void }) {
  // Nothing about the account is read until someone wants to delete.
  const [open, setOpen] = useState(false);
  const ways = useProofWays(open);
  const { run, pending, error, clearError } = useRun(describeDeleteSpaceError);
  const keyProof = useKeyProof(run, open);
  const canMail = useCanMail(open);

  const actions: DeleteSpaceProps['actions'] = {
    opened: (next) => {
      clearError();
      setOpen(next);
    },
    askProof: () =>
      canMail
        ? accountApi
            .proofRequest()
            .then(() => true)
            .catch(() => false)
        : Promise.resolve(false),
    erase: async (typed, password, proof, secretKey) => {
      const done = await run(() =>
        deleteSpace(
          {
            api: {
              erase: eraseApi.erase,
              prelogin: api.prelogin,
              accountProtocol: api.accountProtocol,
              loginStart2: api.loginStart2,
              opaqueStart: api.opaqueStart,
            },
            crypto: vaultCrypto,
          },
          {
            spaceId,
            name,
            typed,
            email: ways.email,
            password,
            secretKey,
            proof,
            secondStep: ways.secondStep,
            passwordless: ways.passwordless,
          },
        ),
      );
      if (done) onDeleted();
      return done === true;
    },
  };

  return (
    <ProofMailProvider value={canMail}>
      <DeleteSpaceCard
        spaceId={spaceId}
        name={name}
        email={ways.email}
        secondStep={ways.secondStep}
        usesSecretKey={ways.usesSecretKey}
        passwordless={ways.passwordless}
        keyProof={keyProof}
        known={ways.known}
        busy={pending}
        error={error ?? (ways.error ? describeAccountError(ways.error) : undefined)}
        actions={actions}
      />
    </ProofMailProvider>
  );
}
