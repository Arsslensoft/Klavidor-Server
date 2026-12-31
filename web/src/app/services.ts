// The app's singletons: the API client, the session, and the query cache.
import { QueryClient, queryOptions } from '@tanstack/react-query';
import { createApi, type DeviceKeys } from '@/api/client';
import { vaultCrypto } from '@/crypto-port';
import { forgetKeysOnSignOut, secretKeys } from '@/features/secretKey/store';
import { clearUnsureOnSignIn } from '@/lib/unsureNotes';
import { createReloadShare } from './reloadShare';
import { clearProofStateWithSession, proofState } from './proofState';
import { beforeAnotherTry, worthAnotherTry } from './retry';
import { createSession, tabStorage } from './session';
import { createTabSealer } from './tabSeal';

// A reload of the tab keeps the person signed in, so the session lives in the tab's storage, its
// tokens sealed under the tab's own key.
export const session = createSession({ storage: tabStorage(), seal: createTabSealer(vaultCrypto) });

// What the page holds of a Secret Key, on a shared computer the only copy, goes with the session.
forgetKeysOnSignOut(session, secretKeys);
// A sign-in that opens the vault settles what was not known of the account's keys.
clearUnsureOnSignIn(session);

// Only a reload of this tab, soon after the page left, takes the session back (see session.ts).
window.addEventListener('pagehide', () => session.leaving());
window.addEventListener('pageshow', (event) => {
  if (event.persisted) session.returned();
});

let sessionEndedHandler: (() => void) | undefined;

/**
 * Called after the session has ended because the server refused the refresh token. The router is
 * made in main.tsx, which services.ts must not import, so main.tsx registers what the page does:
 * forget the decrypted data and go to the sign-in.
 */
export function onSessionEndedPage(handler: () => void): void {
  sessionEndedHandler = handler;
}

/** The second device key, kept and used in the worker. */
export const deviceKeys: DeviceKeys = {
  sign: (htm, htu, nonce, accessToken, ask) => vaultCrypto.dpopSign(htm, htu, nonce, accessToken, ask),
  forSignIn: () => vaultCrypto.dpopForSignIn(),
  retire: (hash) => vaultCrypto.dpopRetire(hash),
};
clearProofStateWithSession(session);

export const api = createApi({
  origin: window.location.origin,
  tokens: session.tokenStore,
  dpop: (htm, htu, nonce, accessToken) => vaultCrypto.dpopProof(htm, htu, nonce, accessToken),
  device: deviceKeys,
  onDeviceProof: proofState.set,
  onSessionEnded: () => {
    session.end();
    void vaultCrypto.lock();
    sessionEndedHandler?.();
  },
});

/** The server's half of this tab's reload copy (reloadShare.ts): one for the page. */
export const reloadShare = createReloadShare(api);

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // Ciphertext and settings change rarely; refetching on focus is enough.
      staleTime: 10_000,
      retry: worthAnotherTry,
      retryDelay: beforeAnotherTry,
    },
  },
});

export const configQuery = queryOptions({
  queryKey: ['config'],
  queryFn: () => api.config(),
  staleTime: 5_000,
});

/** `https://vault.example.org/` -> `vault.example.org`. */
export function hostOf(domain: string | undefined): string {
  if (!domain) return window.location.host;
  try {
    return new URL(domain).host;
  } catch {
    return domain;
  }
}
