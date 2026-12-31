import { useQuery, useQueryClient } from '@tanstack/react-query';
import { isApiError } from '@/api/errors';
import { createProfileApi } from '@/api/profile';
import { api } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import {
  SECRET_KEY_FEATURE,
  accountSecretKey,
  keepSecretKey,
  keyToMake,
  serverTakes,
} from '@/features/secretKey/account';
import { serverFeatures } from '@/features/secretKey/browser';
import { createSecretKeyStore, memoryBackend, secretKeys } from '@/features/secretKey/store';
import '@/i18n/account';
import { SecretKeyNotKeptError } from '@/lib/errors';
import type { Described } from './errors';
import type { Passwordless } from './passwordless';
import { describeProfileError } from './profileErrors';
import { addSecretKey } from './profileModel';
import { reauthenticate } from './reauth';
import type { SecretKeyCardProps } from './SecretKeyCard';
import { useKeyProof } from './useKeyProof';
import { useRun } from './useRun';
import { useCanMail, useWireProof } from './useWireProof';

const profileApi = createProfileApi(api);

export function describeSecretKeyError(error: unknown): Described {
  if (isApiError(error, 'sign-in-again')) return { id: 'secretKey.signInAgain' };
  return describeProfileError(error);
}

/**
 * What this browser knows of the account's Secret Key. The key itself stays out of the query cache.
 */
export function useSecretKeyState(email: string, hasPassword: boolean | undefined) {
  return useQuery({
    queryKey: ['secret-key-state', email, hasPassword],
    enabled: email !== '' && hasPassword !== undefined,
    staleTime: 0,
    queryFn: async () => {
      const held = await secretKeys.find(email);
      const takes = await serverTakes(serverFeatures, SECRET_KEY_FEATURE);
      // Only an account with no password needs asking: the others have their version in the profile.
      const copy = takes && !hasPassword ? (await api.accountKeys()).sealedSecretKey !== undefined : false;
      return {
        here: held.current !== undefined || held.pending !== undefined,
        current: held.current !== undefined,
        used: held.used,
        known: held.known,
        copy,
        takes,
      };
    },
  });
}

export type SecretKeyState = ReturnType<typeof useSecretKeyState>['data'];

/** Whether a password proof on this browser has to ask for the Secret Key. */
export function asksForSecretKey(state: SecretKeyState, version: number | undefined): boolean {
  if (state?.here) return false;
  return state?.used === true || (version ?? 0) >= 1;
}

/** Which of the card's three faces the account gets; undefined while that isn't known. */
export function secretKeyFace(
  state: SecretKeyState,
  hasPassword: boolean | undefined,
  version: number | undefined,
): SecretKeyCardProps['state'] | undefined {
  if (!state || hasPassword === undefined) return undefined;
  // A key that was only sent may not have been taken: such an account can still be given one.
  if (hasPassword) return (version ?? 0) >= 1 || state.known || state.current ? 'show' : 'add';
  if (state.here || state.copy) return 'show';
  // Such an account's key lives in the server's copy: a server that keeps none can't give it one.
  return state.takes ? 'make' : undefined;
}

export function useSecretKeyCard({
  email,
  hasPassword,
  version,
  state,
  secondStep,
  passwordless,
  askProof,
}: {
  email: string;
  hasPassword: boolean | undefined;
  version: number | undefined;
  state: SecretKeyState;
  secondStep: boolean;
  passwordless: Passwordless | undefined;
  askProof: () => Promise<boolean>;
}) {
  const queryClient = useQueryClient();
  const { run, pending, error } = useRun(describeSecretKeyError);
  const keyProof = useKeyProof(run);
  const canMail = useCanMail();
  const wire = useWireProof();
  const face = secretKeyFace(state, hasPassword, version);

  const changed = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: ['profile'] }),
      queryClient.invalidateQueries({ queryKey: ['secret-key-state'] }),
      queryClient.invalidateQueries({ queryKey: ['secret-key-copy'] }),
    ]);

  const deps = { api: { accountKeys: api.accountKeys }, crypto: vaultCrypto };
  const keeping = {
    api: { accountKeys: api.accountKeys, putSecretKey: profileApi.putSecretKey },
    crypto: vaultCrypto,
    features: serverFeatures,
  };

  const card: SecretKeyCardProps | undefined =
    face === undefined
      ? undefined
      : {
          email,
          state: face,
          version,
          secondStep,
          passwordless,
          keyProof,
          busy: pending,
          actions: {
            askProof: () => (canMail ? askProof() : Promise.resolve(false)),
            newKey: () => run(() => keyToMake(vaultCrypto, email)),
            add: async (password, secretKey, proof) => {
              const added = await run(async () => {
                await addSecretKey(
                  {
                    api: {
                      ...profileApi,
                      prelogin: api.prelogin,
                      accountProtocol: api.accountProtocol,
                      loginStart2: api.loginStart2,
                      opaqueStart: api.opaqueStart,
                    },
                    crypto: vaultCrypto,
                    features: serverFeatures,
                  },
                  { email, password, secretKey, ...(proof !== undefined ? { proof: await wire(proof) } : {}) },
                );
                return true;
              });
              if (added) await changed();
              return added === true;
            },
            make: async (secretKey) => {
              const made = await run(async () => {
                await keepSecretKey(keeping, email, secretKey);
                return true;
              });
              if (made) await changed();
              return made === true;
            },
            look: (password, proof) =>
              run(async () => {
                const found = await accountSecretKey(deps, email);
                if (password === undefined) {
                  if (!found) throw new SecretKeyNotKeptError();
                  // The server takes the same copy again only from the owner: that is the proof.
                  await keepSecretKey(keeping, email, found.key, proof, { here: !found.differsHere });
                  return found;
                }
                // The password is checked here, against the account, with the account's key. Where
                // this browser has another one saved, the check leaves it alone.
                const proven = await reauthenticate(
                  {
                    api,
                    crypto: vaultCrypto,
                    ...(found?.differsHere ? { secretKeys: createSecretKeyStore(memoryBackend()) } : {}),
                  },
                  email,
                  password,
                  found?.key,
                );
                if (!found) throw new SecretKeyNotKeptError();
                // The copy that did not open is written again, now that the owner has proven the
                // key. Should it not go through, the next look tries again.
                if (found.copyBroken) {
                  await keepSecretKey(keeping, email, found.key, { password: proven })
                    .then(changed)
                    .catch(() => undefined);
                }
                return found;
              }),
            useHere: async (key) => {
              const kept = await run(async () => {
                await secretKeys.confirm(email, key);
                return true;
              });
              if (kept) await changed();
              return kept === true;
            },
          },
        };
  return { card, error };
}
