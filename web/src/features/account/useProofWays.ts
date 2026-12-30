// What the signed-in account proves itself with before something is deleted for good, away from
// Account security: read as that page reads it, under the same query keys, so they share one cache.
import { useQuery } from '@tanstack/react-query';
import { createPasskeysApi } from '@/api/passkeys';
import { createProfileApi } from '@/api/profile';
import { createSecondStepsApi, createTwoStepApi, enabledMethods } from '@/api/twoStep';
import { api, session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { type Passwordless, passwordlessKind } from './passwordless';
import { asksForSecretKey, useSecretKeyState } from './useSecretKeyCard';

const passkeysApi = createPasskeysApi(api);
const profileApi = createProfileApi(api);
const twoStepApi = createTwoStepApi(api);
const stepsApi = createSecondStepsApi(api);

export interface ProofWays {
  /** False until all of it is read: nothing can be asked of the person before that. */
  known: boolean;
  /** Why it couldn't be read. */
  error: unknown;
  email: string;
  secondStep: boolean;
  usesSecretKey: boolean;
  passwordless: Passwordless | undefined;
}

/** Nothing is read while `enabled` is false. */
export function useProofWays(enabled: boolean): ProofWays {
  const signedIn = useSessionState(session).email ?? '';
  const methods = useQuery({
    queryKey: ['security', 'methods', signedIn],
    queryFn: () => twoStepApi.list(),
    enabled: enabled && signedIn !== '',
  });
  const passkeys = useQuery({ queryKey: ['security', 'passkeys'], queryFn: () => passkeysApi.list(), enabled });
  const profile = useQuery({
    queryKey: ['profile'],
    queryFn: () => profileApi.get(),
    staleTime: 60_000,
    enabled: enabled && signedIn !== '',
  });
  const hasPassword = profile.data?.hasPassword;
  // Only an account with no password is proven by a key.
  const keys = useQuery({
    queryKey: ['security', 'security-keys'],
    queryFn: () => stepsApi.securityKeys().then((r) => r.keys),
    enabled: enabled && hasPassword === false,
  });
  const email = profile.data?.email ?? signedIn;
  const secretKey = useSecretKeyState(enabled ? email : '', hasPassword);
  return {
    known:
      methods.data !== undefined &&
      profile.data !== undefined &&
      passkeys.data !== undefined &&
      (hasPassword !== false || keys.data !== undefined),
    error: methods.error ?? profile.error ?? passkeys.error ?? keys.error,
    email,
    secondStep: methods.data !== undefined && enabledMethods(methods.data).length > 0,
    usesSecretKey: asksForSecretKey(secretKey.data, profile.data?.secretKeyVersion),
    passwordless: passwordlessKind(hasPassword, (passkeys.data?.length ?? 0) + (keys.data?.length ?? 0)),
  };
}
