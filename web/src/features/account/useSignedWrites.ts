import { useQuery, useQueryClient } from '@tanstack/react-query';
import { isApiError } from '@/api/errors';
import { createEraseAccountApi } from '@/api/eraseAccount';
import { createOwnerSigningApi } from '@/api/ownerSigning';
import { api, session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { vaultCrypto } from '@/crypto-port';
import { forgetSignedOnly, rememberSignedOnly, signedOnlyOf } from '@/features/vault/signedOnly';
import { type Described, describeAccountError } from './errors';
import type { SignedWritesProps } from './SignedWritesCard';
import { SignedWritesLeft, clearSignedWrites, ownVault, requireSignedWrites } from './signedWritesModel';
import type { Passwordless } from './passwordless';
import { useKeyProof } from './useKeyProof';
import { useRun } from './useRun';
import { useCanMail } from './useWireProof';
import '@/i18n/account';

const owners = createOwnerSigningApi(api);
const eraseApi = createEraseAccountApi(api);

/** `sign-in-again` elsewhere is about a first passkey; here it is turning signed writes off. */
export function describeSignedWritesError(error: unknown): Described {
  if (isApiError(error, 'sign-in-again')) return { id: 'security.signed.signInAgain' };
  // The server holds items with no signature that this browser did not have to write again.
  if (isApiError(error, 'unsigned-items')) return { id: 'security.signed.unsignedItems' };
  if (error instanceof SignedWritesLeft) {
    return { id: 'security.signed.left', values: { count: error.names.length, names: error.names.join(', ') } };
  }
  return describeAccountError(error);
}

/** The signed-writes card of Account security. `secondStep` is whether a second step is on. */
export function useSignedWrites(
  email: string,
  secondStep: boolean,
  usesSecretKey = false,
  passwordless?: Passwordless,
) {
  const queryClient = useQueryClient();
  const userId = useSessionState(session).userId;
  const state = useQuery({
    queryKey: ['security', 'signed-writes', userId],
    queryFn: () => signedOnlyOf(ownVault(userId ?? ''), owners.required),
    enabled: userId != null,
  });
  const { run, pending, error } = useRun(describeSignedWritesError);
  const keyProof = useKeyProof(run);
  const canMail = useCanMail();
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['security', 'signed-writes'] });
  const wiring = {
    api: {
      require: owners.require,
      clear: owners.clear,
      prelogin: api.prelogin,
      accountProtocol: api.accountProtocol,
      loginStart2: api.loginStart2,
      opaqueStart: api.opaqueStart,
    },
    crypto: vaultCrypto,
  };

  const props: SignedWritesProps = {
    required: state.isPending ? undefined : (state.data ?? false),
    secondStep,
    usesSecretKey,
    passwordless,
    busy: pending,
    keyProof,
    actions: {
      turnOn: async () => {
        if (userId == null) return false;
        const done = await run(async () => {
          // The vault is asked for only now: the card itself needs none of it.
          const { unsignedItems } = await import('@/features/vault/hooks');
          await requireSignedWrites(wiring, userId, unsignedItems);
          rememberSignedOnly(ownVault(userId));
          return true;
        });
        await refresh();
        return done === true;
      },
      askProof: () =>
        canMail
          ? eraseApi
              .proofRequest()
              .then(() => true)
              .catch(() => false)
          : Promise.resolve(false),
      turnOff: async (password, proof, secretKey) => {
        if (userId == null) return false;
        const done = await run(() =>
          clearSignedWrites(wiring, { userId, email, password, secretKey, proof, secondStep, passwordless }).then(
            (cleared) => {
              if (cleared) forgetSignedOnly(ownVault(userId));
              return cleared;
            },
          ),
        );
        await refresh();
        return done === true;
      },
    },
  };
  return { props, error };
}
