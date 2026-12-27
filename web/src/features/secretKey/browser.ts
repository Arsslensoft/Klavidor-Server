// The Secret Key's requests as this page makes them: what the server says it can do, and the
// account's copy. Loaded on demand by what the sign-in screen does not need.
import { createProfileApi } from '@/api/profile';
import { api, configQuery, queryClient } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import { type CopyState, type ServerFeatures, passkeyWrapKey, syncSecretKey } from './account';

export const serverFeatures: ServerFeatures = async () =>
  (await queryClient.fetchQuery(configQuery)).features;

/** With the vault open: keeps the account's Secret Key here, or gives the server its copy. */
export async function syncInBrowser(): Promise<CopyState> {
  const profile = createProfileApi(api);
  return syncSecretKey({
    api: { accountKeys: api.accountKeys, get: profile.get, putSecretKey: profile.putSecretKey },
    crypto: vaultCrypto,
    features: serverFeatures,
  });
}

/** The Secret Key a new passkey's copy of the vault key is made with, where one can be stored. */
export function passkeyKey(email: string): Promise<string | undefined> {
  return passkeyWrapKey({ api: { accountKeys: api.accountKeys }, crypto: vaultCrypto, features: serverFeatures }, email);
}
