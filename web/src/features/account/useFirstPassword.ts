import { useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { isApiError } from '@/api/errors';
import { createProfileApi } from '@/api/profile';
import { api } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import { accountSecretKey, newSecretKey } from '@/features/secretKey/account';
import { serverFeatures } from '@/features/secretKey/browser';
import type { Described } from './errors';
import type { FirstPasswordCardProps } from './FirstPasswordCard';
import type { Passwordless } from './passwordless';
import { describeProfileError } from './profileErrors';
import { setFirstPassword } from './profileModel';
import { useKeyProof } from './useKeyProof';
import { useRun } from './useRun';
import '@/i18n/account';

const profileApi = createProfileApi(api);

/** `no-password` here means the server does not give this account one. */
export function describeFirstPasswordError(error: unknown): Described {
  if (isApiError(error, 'no-password')) return { id: 'security.firstPassword.refused' };
  return describeProfileError(error);
}

/**
 * The first master password of an account that has none. `card` is undefined where there is
 * nothing to show: the account has a password and none was just set here.
 */
export function useFirstPassword(passwordless: Passwordless | undefined, email: string, name?: string) {
  const queryClient = useQueryClient();
  const { run, pending, error } = useRun(describeFirstPasswordError);
  const keyProof = useKeyProof(run);
  const [done, setDone] = useState(false);

  const card: FirstPasswordCardProps | undefined =
    passwordless === undefined && !done
      ? undefined
      : {
          done,
          hasKey: passwordless === 'key',
          email,
          name,
          keyProof,
          busy: pending,
          secretKey: () =>
            run(async () => {
              const held = await accountSecretKey(
                { api: { accountKeys: api.accountKeys }, crypto: vaultCrypto },
                email,
              );
              // A key that was only sent may never have had its sheet saved.
              return held !== undefined
                ? { key: held.key, made: held.from === 'waiting' }
                : { key: await newSecretKey(vaultCrypto), made: true };
            }),
          set: async (password, proof, secretKey) => {
            const set = await run(() =>
              setFirstPassword(
                {
                  api: {
                    ...profileApi,
                    accountKeys: api.accountKeys,
                    prelogin: api.prelogin,
                    accountProtocol: api.accountProtocol,
                    loginStart2: api.loginStart2,
                    opaqueStart: api.opaqueStart,
                  },
                  crypto: vaultCrypto,
                  features: serverFeatures,
                },
                { email, password, secretKey, proof },
              ).then(() => true),
            );
            if (!set) return false;
            setDone(true);
            // The page's other proofs ask for the password from here on.
            await queryClient.invalidateQueries({ queryKey: ['profile'] });
            await queryClient.invalidateQueries({ queryKey: ['secret-key-state'] });
            return true;
          },
        };
  return { card, error };
}
